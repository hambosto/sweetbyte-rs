use std::path::Path;

use anyhow::{Context, Result};
use blake3::{Hash, Hasher};
use subtle::ConstantTimeEq;

pub(crate) fn compute_hash(path: &Path) -> Result<Hash> {
    let mut hasher = Hasher::new();
    hasher.update_mmap_rayon(path).context("failed to hash file")?;
    Ok(hasher.finalize())
}

pub(crate) fn verify_hash(path: &Path, expected: &[u8]) -> Result<bool> {
    let actual = compute_hash(path).context("failed to verify file hash")?;
    Ok(bool::from(actual.as_bytes().ct_eq(expected)))
}
