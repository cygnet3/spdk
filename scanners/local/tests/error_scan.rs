//! Scanner-level failure semantics (kanban `t_e93f85c2`, fix step 4): a scan
//! whose per-block data fetches or processing fail must abort immediately at
//! the first error (fail-fast) — no error aggregation, no thresholds, no
//! terminal-marker-at-stream-end. Blocks processed before the failure are
//! still emitted (their outpoints act as the checkpoint; the next scan tick
//! resumes from there). A failed scan must never report success over a range
//! it did not fully fetch and process; the failure surfaces through the scan
//! channel as a trailing `Err(..)` item (frigate-lineage typed-error channel).

use std::collections::HashSet;
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::atomic::AtomicBool;

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use bitcoin::absolute::Height;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Amount, BlockHash, Network, OutPoint};
use futures::{Stream, StreamExt as _, stream};
use local_scanner::SpScanner;
use spdk_core::chain::{BoxedBlockData, ChainBackend, UtxoData};
use spdk_core::scanner::Scanner as _;
use spdk_wallet::client::{SpClient, SpendKey};

const DUST_LIMIT: Amount = Amount::from_sat(546);

static KEEP_SCANNING: AtomicBool = AtomicBool::new(true);

/// Backend that serves minimal empty block data for `ok_heights` and a loud
/// error for every other height in the requested range.
struct FailingBackend {
    ok_heights: HashSet<u32>,
}

fn empty_block_data(n: u32) -> Result<BoxedBlockData> {
    use backend_blindbit_v1::structs::{BlindbitV1BlockData, FilterData};

    let blkhash = BlockHash::from_slice(&[0x11; 32])?;
    Ok(Box::new(BlindbitV1BlockData {
        blkheight: Height::from_consensus(n)?,
        blkhash,
        tweaks: vec![],
        new_utxo_filter: FilterData {
            block_hash: blkhash,
            data: vec![],
        },
        spent_filter: FilterData {
            block_hash: blkhash,
            data: vec![],
        },
    }))
}

#[async_trait]
impl ChainBackend for FailingBackend {
    fn get_block_data_for_range(
        &self,
        range: RangeInclusive<Height>,
        _dust_limit: Amount,
        _with_cutthrough: bool,
    ) -> Pin<Box<dyn Stream<Item = Result<BoxedBlockData>> + Send>> {
        let ok = self.ok_heights.clone();
        let range = range.start().to_consensus_u32()..=range.end().to_consensus_u32();
        let s = stream::iter(range).then(move |n| {
            let ok = ok.clone();
            async move {
                if ok.contains(&n) {
                    empty_block_data(n)
                } else {
                    Err(anyhow!("boom: block {n} unavailable"))
                }
            }
        });
        Box::pin(s)
    }

    async fn detect_spent_outpoints(
        &self,
        _block_height: Height,
        _block_hash: BlockHash,
        _outpoints: HashSet<OutPoint>,
    ) -> Result<HashSet<OutPoint>> {
        Ok(HashSet::new())
    }

    async fn utxos(&self, _block_height: Height) -> Result<Vec<UtxoData>> {
        Ok(vec![])
    }
}

fn scanner_for(backend: FailingBackend) -> SpScanner {
    let scan_sk = SecretKey::from_slice(&[0x01; 32]).unwrap();
    let spend_sk = SecretKey::from_slice(&[0x02; 32]).unwrap();
    let client = SpClient::new(scan_sk, SpendKey::Secret(spend_sk), Network::Bitcoin).unwrap();
    SpScanner::new(
        Box::new(backend),
        scan_sk,
        client.receiver(),
        HashSet::new(),
        DUST_LIMIT,
        true,
        &KEEP_SCANNING,
    )
}

#[tokio::test]
async fn scan_aborts_at_the_first_failing_block() {
    // Every block in the range errors: fail-fast means the scan dies at its
    // first block and emits no results — only the surfaced error item.
    let scanner = scanner_for(FailingBackend {
        ok_heights: HashSet::new(),
    });

    let start = Height::from_consensus(100).unwrap();
    let end = Height::from_consensus(102).unwrap();
    let updates: Vec<_> = scanner.scan_blocks(start..=end).collect().await;

    assert!(
        updates.iter().all(std::result::Result::is_err),
        "no results may be emitted when every block fails, got: {updates:?}"
    );
    assert_eq!(
        updates.len(),
        1,
        "fail-fast must abort at the FIRST per-block error (no aggregation), got: {updates:?}"
    );
    let err = updates[0].as_ref().expect_err("expected the abort error");
    assert!(
        format!("{err:#}").contains("boom: block 100 unavailable"),
        "the surfaced error must carry the first per-block error, got: {err:#}"
    );
}

#[tokio::test]
async fn scan_emits_only_the_healthy_prefix_before_the_failure() {
    // Block 100 is healthy, 101 and 102 error: exactly the healthy prefix is
    // emitted (its outpoints checkpoint the scan; the next tick resumes from
    // there), then the scan aborts with a trailing Err item. No terminal
    // marker may appear after the abort, and the failed range must not be
    // reported as completed.
    let scanner = scanner_for(FailingBackend {
        ok_heights: HashSet::from([100]),
    });

    let start = Height::from_consensus(100).unwrap();
    let end = Height::from_consensus(102).unwrap();
    let updates: Vec<_> = scanner.scan_blocks(start..=end).collect().await;

    assert_eq!(
        updates.len(),
        2,
        "expected exactly [Ok(block 100), Err(abort)], got: {updates:?}"
    );
    let ok = updates[0].as_ref().expect("first item must be block 100");
    assert_eq!(
        ok.blkheight.to_consensus_u32(),
        100,
        "the emitted result must be the healthy block, not a synthetic marker"
    );
    assert!(ok.discovered_outputs.is_empty());
    assert!(ok.discovered_inputs.is_empty());
    let err = updates[1]
        .as_ref()
        .expect_err("second item must be the abort error");
    assert!(
        format!("{err:#}").contains("boom: block 101 unavailable"),
        "the abort must carry the first failing block's error, got: {err:#}"
    );
}
