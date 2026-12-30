use std::path::{Path, PathBuf};

use walkdir::DirEntry;

use crate::config::FILE_EXTENSION;

#[derive(Debug, Clone)]
pub(crate) struct FileItem {
    path: PathBuf,
    size: u64,
    is_encrypted: bool,
}

impl FileItem {
    pub(crate) fn from_entry(entry: DirEntry, size: u64) -> Self {
        let path = entry.into_path();
        let is_encrypted = path.extension().is_some_and(|extension| extension == FILE_EXTENSION);

        Self { path, size, is_encrypted }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn name(&self) -> String {
        self.path.file_name().unwrap_or_default().to_string_lossy().into_owned()
    }

    pub(crate) fn size(&self) -> u64 {
        self.size
    }

    pub(crate) fn is_encrypted(&self) -> bool {
        self.is_encrypted
    }
}
