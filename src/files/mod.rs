mod filter;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
pub(crate) use filter::Filter;
use tokio::fs::File;

use crate::config::FILE_EXTENSION;
use crate::core::{Metadata, Operation};
use crate::crypto::compute_hash;
pub(crate) struct Files {
    path: PathBuf,
}

impl Files {
    pub(crate) fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn name(&self) -> String {
        self.path.file_name().map_or_default(|name| name.to_string_lossy().into_owned())
    }

    pub(crate) fn exists(&self) -> bool {
        self.path.exists()
    }

    pub(crate) fn output_path(&self, operation: Operation) -> PathBuf {
        match operation {
            Operation::Encryption => self.path.with_added_extension(FILE_EXTENSION),
            Operation::Decryption => self.path.with_extension(""),
        }
    }

    pub(crate) async fn reader(&self) -> Result<File> {
        File::open(&self.path).await.context("failed to open source file")
    }

    pub(crate) async fn writer(&self) -> Result<File> {
        File::create(&self.path).await.context("failed to create output file")
    }

    pub(crate) async fn delete(&self) -> Result<()> {
        tokio::fs::remove_file(&self.path).await.context("failed to remove source file")
    }

    pub(crate) async fn size(&self) -> Result<u64> {
        tokio::fs::metadata(&self.path).await.map(|metadata| metadata.len()).context("failed to stat source file")
    }

    pub(crate) async fn metadata(&self) -> Result<Metadata> {
        let file_hash = compute_hash(self.path()).context("failed to hash source file")?;
        let file_name = self.name();
        let file_size = self.size().await.context("failed to read source size")?;

        Metadata::new(file_name, file_size, file_hash.as_bytes())
    }
}
