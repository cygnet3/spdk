use std::collections::HashSet;
use std::ops::RangeInclusive;
use std::pin::Pin;

use async_trait::async_trait;
use bitcoin::absolute::Height;
use bitcoin::secp256k1::PublicKey;
use bitcoin::{Amount, BlockHash, OutPoint, XOnlyPublicKey};
use futures::Stream;

use super::error::ChainResult;
use super::structs::UtxoData;

pub type BoxedBlockData = Box<dyn BlockData + Send + Sync>;

pub type BoxedChainBackend = Box<dyn ChainBackend + Send + Sync>;

#[async_trait]
pub trait ChainBackend {
    fn get_block_data_for_range(
        &self,
        range: RangeInclusive<Height>,
        dust_limit: Amount,
        with_cutthrough: bool,
    ) -> Pin<Box<dyn Stream<Item = ChainResult<BoxedBlockData>> + Send>>;

    /// returns all spent outpoints from a provided list of outpoints at this height.
    /// We also pass the `block_hash` here, to make sure the block data still matches the expected
    /// block from `get_block_data_for_range`.
    async fn detect_spent_outpoints(
        &self,
        block_height: Height,
        block_hash: BlockHash,
        outpoints: HashSet<OutPoint>,
    ) -> ChainResult<HashSet<OutPoint>>;

    async fn utxos(&self, block_height: Height) -> ChainResult<Vec<UtxoData>>;
}

pub trait BlockData {
    fn blkheight(&self) -> Height;

    fn blkhash(&self) -> BlockHash;

    /// Checks if any of the outputs in the block matches the provided list of scriptpubkeys
    fn check_match_outputs(&self, candidate_keys: Vec<XOnlyPublicKey>) -> ChainResult<bool>;

    /// Check if any of the provided set in outpoints are spent in this block
    fn check_match_inputs(&self, owned_outpoints: &HashSet<OutPoint>) -> ChainResult<bool>;

    /// Fetch the transaction tweaks from this block.
    fn tweaks(&self) -> Vec<PublicKey>;
}
