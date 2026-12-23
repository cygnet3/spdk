use std::collections::HashSet;
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context as _, Result, anyhow, bail};
use async_trait::async_trait;
use bitcoin::absolute::Height;
use bitcoin::consensus::Decodable as _;
use bitcoin::consensus::encode::VarInt;
use bitcoin::secp256k1::PublicKey;
use bitcoin::{Amount, BlockHash, OutPoint, Txid};
use futures::future::Shared;
use futures::{FutureExt as _, Stream, StreamExt as _, stream};
use spdk_core::chain::{BoxedBlockData, ChainBackend, SpentIndexData, UtxoData};

use crate::BackendInfo;
use crate::client::BlindbitClient;
use crate::structs::BlindbitV1BlockData;
use crate::utils::input_hashes_map;

const CONCURRENT_FILTER_REQUESTS: usize = 200;

/// Which tweaks endpoint the server actually serves, resolved once per
/// `get_block_data_for_range` call from the server's `/info` capabilities.
///
/// Blindbit deployments differ: cut-through builds serve `/tweaks` with a
/// dust filter, full-index builds serve `/tweak-index` (with or without
/// dust-filter support). Asking a server for an endpoint it does not support
/// yields either a hard rejection or a silent empty list — the latter once
/// made whole wallets scan "successfully" without discovering anything.
#[derive(Debug, Clone, Copy)]
enum TweakSource {
    /// Cut-through tweaks with the client's dust limit (`/tweaks?dustLimit=`).
    CutThrough,
    /// Full tweak index (`/tweak-index`), optionally dust-filtered.
    FullIndex { with_dust: bool },
}

async fn resolve_tweak_source(
    client: BlindbitClient,
    with_cutthrough: bool,
) -> Result<TweakSource> {
    let info = client.info().await?;
    if with_cutthrough && info.tweaks_cut_through_with_dust_filter {
        return Ok(TweakSource::CutThrough);
    }
    if info.tweaks_full_with_dust_filter {
        return Ok(TweakSource::FullIndex { with_dust: true });
    }
    if info.tweaks_full_basic {
        return Ok(TweakSource::FullIndex { with_dust: false });
    }
    bail!(
        "blindbit server serves no usable tweaks endpoint for full scanning \
         (tweaks_only={}, tweaks_full_basic={}, tweaks_full_with_dust_filter={}, \
         tweaks_cut_through_with_dust_filter={}) — refusing to scan blindly",
        info.tweaks_only,
        info.tweaks_full_basic,
        info.tweaks_full_with_dust_filter,
        info.tweaks_cut_through_with_dust_filter
    )
}

#[derive(Debug)]
pub struct BlindbitBackend {
    client: BlindbitClient,
}

impl BlindbitBackend {
    pub fn new(host_url: &str) -> Result<Self> {
        Ok(Self {
            client: BlindbitClient::new(host_url)?,
        })
    }

    pub async fn info(&self) -> Result<BackendInfo> {
        self.client.info().await
    }

    pub async fn block_height(&self) -> Result<Height> {
        self.client.block_height().await
    }

    pub async fn forward_tx(&self, tx_hex: String) -> Result<Txid> {
        self.client.forward_tx(tx_hex).await
    }
}

#[async_trait]
impl ChainBackend for BlindbitBackend {
    /// High-level function to get block data for a range of blocks.
    /// Block data includes all the information needed to determine if a block is relevant for
    /// scanning, but does not include utxos, or spent index.
    /// These need to be fetched separately afterwards, if it is determined this block is relevant.
    fn get_block_data_for_range(
        &self,
        range: RangeInclusive<Height>,
        dust_limit: Amount,
        with_cutthrough: bool,
    ) -> Pin<Box<dyn Stream<Item = Result<BoxedBlockData>> + Send>> {
        let client = self.client.clone();

        // convert range to u32 since Height does not implement Step
        let range = range.start().to_consensus_u32()..=range.end().to_consensus_u32();

        // Probe the server's capabilities once and share the result across
        // every block future (`Shared` starts the underlying future on the
        // first poll and hands the outcome to all clones; the `Arc` wrapper
        // keeps the shared output `Clone` despite `anyhow::Error`).
        let probe: Shared<_> = resolve_tweak_source(client.clone(), with_cutthrough)
            .map(Arc::new)
            .shared();

        let res = stream::iter(range)
            .filter_map(move |n| {
                let client = client.clone();
                let probe = probe.clone();

                async move {
                    // blindbit v1 never indexes the genesis block: its index
                    // starts at height 1 and the tweak/filter endpoints hard-
                    // error (500) for height 0. The genesis block provably
                    // contains no silent-payment data (a single unspendable
                    // coinbase output, no taproot, no tweaks), so skip it
                    // instead of failing every 0..=tip rescan at its first
                    // block.
                    if n == 0 {
                        return None;
                    }
                    Some(async move {
                        let blkheight = Height::from_consensus(n)?;
                        let source: TweakSource = match probe.clone().await.as_ref() {
                            Ok(source) => *source,
                            Err(e) => return Err(anyhow!("{e:#}")),
                        };
                        let tweaks = match source {
                            TweakSource::CutThrough => {
                                client.tweaks(blkheight, Some(dust_limit)).await?
                            }
                            TweakSource::FullIndex { with_dust } => {
                                client
                                    .tweak_index(blkheight, with_dust.then_some(dust_limit))
                                    .await?
                            }
                        };
                        let new_utxo_filter = client.filter_new_utxos(blkheight).await?;
                        let spent_filter = client.filter_spent(blkheight).await?;
                        let filter_n = filter_item_count(&new_utxo_filter.data.0)?;
                        assert_tweaks_match_filter(&client, source, blkheight, &tweaks, filter_n)
                            .await?;
                        let blkhash = new_utxo_filter.block_hash;
                        Ok(Box::new(BlindbitV1BlockData {
                            blkheight,
                            blkhash,
                            tweaks,
                            new_utxo_filter: new_utxo_filter.into(),
                            spent_filter: spent_filter.into(),
                        }) as BoxedBlockData)
                    })
                }
            })
            .buffered(CONCURRENT_FILTER_REQUESTS);

        Box::pin(res)
    }

    async fn detect_spent_outpoints(
        &self,
        block_height: Height,
        block_hash: BlockHash,
        outpoints: HashSet<OutPoint>,
    ) -> Result<HashSet<OutPoint>> {
        let response = self.client.spent_index(block_height).await?;
        if block_hash != response.block_hash {
            bail!("Mismatched block hash");
        }

        let index_data: SpentIndexData = response.into();

        let input_hashes_map = input_hashes_map(&outpoints, block_hash)?;

        let mut res = HashSet::new();

        for spent in index_data.data {
            let hex: &[u8] = spent.as_ref();
            if let Some(outpoint) = input_hashes_map.get(hex) {
                res.insert(*outpoint);
            }
        }

        Ok(res)
    }

    async fn utxos(&self, block_height: Height) -> Result<Vec<UtxoData>> {
        self.client
            .utxos(block_height)
            .await?
            .into_iter()
            .map(TryInto::try_into)
            .collect()
    }
}

/// Per-block filter/tweaks consistency: the leading BIP158 varint of a
/// serialized GCS filter is the item count N. The new-utxos filter counts
/// ALL taproot outputs of the block, so it constrains what the tweak index
/// may legitimately contain.
async fn assert_tweaks_match_filter(
    client: &BlindbitClient,
    source: TweakSource,
    blkheight: Height,
    tweaks: &[PublicKey],
    filter_n: u64,
) -> Result<()> {
    match source {
        TweakSource::FullIndex { with_dust: false } => {
            // Basic full index serves no dust filtering: filter items and
            // tweak-index entries must agree exactly, both directions.
            if filter_n > 0 && tweaks.is_empty() {
                bail!(
                    "tweaks missing for block with taproot outputs: \
                     block {blkheight} new-utxos filter has {filter_n} items but /tweak-index returned 0"
                );
            }
            if filter_n == 0 && !tweaks.is_empty() {
                bail!(
                    "inconsistent index data: block {blkheight} /tweak-index \
                     returned {} tweaks but the new-utxos filter is empty",
                    tweaks.len()
                );
            }
        }
        TweakSource::FullIndex { with_dust: true } => {
            if filter_n == 0 && !tweaks.is_empty() {
                bail!(
                    "inconsistent index data: block {blkheight} /tweak-index \
                     returned {} tweaks but the new-utxos filter is empty",
                    tweaks.len()
                );
            }
            // Dust-filtered index: an empty result on a filter with items is
            // AMBIGUOUS — every taproot output below the dust limit is
            // legitimate (the filter counts ALL taproot outputs). Resolve by
            // fetching the UNFILTERED index for that single block: non-empty
            // -> just dust, continue; empty -> real contradiction, the
            // backend is lying about its capabilities.
            if filter_n > 0 && tweaks.is_empty() {
                let cross_check = client.tweak_index(blkheight, None).await?;
                if cross_check.is_empty() {
                    bail!(
                        "backend lying about capabilities: /tweak-index \
                         (dust-filtered) returned 0 tweaks for block {blkheight} \
                         and the unfiltered /tweak-index returned 0 though the \
                         new-utxos filter has {filter_n} items"
                    );
                }
            }
        }
        TweakSource::CutThrough => {
            if filter_n == 0 && !tweaks.is_empty() {
                bail!(
                    "inconsistent index data: block {blkheight} /tweaks \
                     (cut-through) returned {} tweaks but the new-utxos filter is empty",
                    tweaks.len()
                );
            }
            // Cut-through serves only the SP-relevant, unspent-at-tip subset
            // of the block's tweaks: a block whose taproot outputs are all
            // already spent at tip (or below the dust limit) legitimately
            // yields an EMPTY /tweaks while the new-utxos filter and the
            // block-level /tweak-index still show the outputs. Empty
            // cut-through on a filter with items is therefore never an error
            // by itself — resolve it against the block-level /tweak-index:
            // non-empty -> the block IS indexed, cut-through just cut every
            // tweak away, continue; empty -> the filter counts taproot
            // outputs the index does not know about, the backend is lying
            // about its capabilities. (Rig t_addefa49: this check used to
            // bail on the NON-empty cross-check, fail-fast on every healthy
            // block with no surviving SP tweaks, and wedge fresh-wallet
            // birth scans at the first such block forever.)
            if filter_n > 0 && tweaks.is_empty() {
                let cross_check = client.tweak_index(blkheight, None).await?;
                if cross_check.is_empty() {
                    bail!(
                        "backend lying about capabilities: /tweaks \
                         (cut-through) returned 0 tweaks for block {blkheight} \
                         and /tweak-index returned 0 though the new-utxos \
                         filter has {filter_n} items"
                    );
                }
            }
        }
    }
    Ok(())
}

/// Decode the leading BIP158 varint of a serialized GCS filter: it is the
/// item count N of the filter. A filter with no items at all serializes as
/// a single zero byte, so any valid filter carries at least this varint.
fn filter_item_count(data: &[u8]) -> Result<u64> {
    let mut cursor = std::io::Cursor::new(data);
    let VarInt(n) = VarInt::consensus_decode_from_finite_reader(&mut cursor)
        .context("failed to decode BIP158 filter item-count varint")?;
    Ok(n)
}
