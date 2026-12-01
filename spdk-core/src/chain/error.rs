use std::error::Error as StdError;

use bitcoin::BlockHash;
use thiserror::Error;

/// A source error carried across the object-safe chain-backend boundary.
pub type BoxedError = Box<dyn StdError + Send + Sync + 'static>;

/// Errors returned by chain backends and block-data implementations.
///
/// Backend crates should keep their concrete error types in their own public APIs and convert
/// them to this type only when implementing [`super::ChainBackend`] or [`super::BlockData`].
#[derive(Debug, Error)]
pub enum ChainError {
    /// An error originating in a chain backend operation.
    #[error("chain backend error: {source}")]
    Backend { source: BoxedError },

    /// An error encountered while querying or interpreting block data.
    #[error("block data error: {source}")]
    BlockData { source: BoxedError },

    /// The block hash returned by a backend did not match the block being processed.
    #[error("block hash mismatch: expected {expected}, got {actual}")]
    BlockHashMismatch {
        expected: BlockHash,
        actual: BlockHash,
    },
}

impl ChainError {
    /// Wrap a backend-specific error at the chain trait boundary.
    pub fn backend<E>(source: E) -> Self
    where
        E: StdError + Send + Sync + 'static,
    {
        Self::Backend {
            source: Box::new(source),
        }
    }

    /// Wrap a block-data-specific error at the chain trait boundary.
    pub fn block_data<E>(source: E) -> Self
    where
        E: StdError + Send + Sync + 'static,
    {
        Self::BlockData {
            source: Box::new(source),
        }
    }
}

/// Result alias for chain backend and block-data operations.
pub type ChainResult<T> = Result<T, ChainError>;
