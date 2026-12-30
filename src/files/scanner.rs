use std::path::PathBuf;

use walkdir::{DirEntry, WalkDir};

use crate::config::{EXCLUDED_PATTERNS, FILE_EXTENSION};
use crate::core::{FileItem, Operation};

pub(crate) struct Filter {
    root: PathBuf,
    operation: Operation,
}

impl Filter {
    pub(crate) fn new(root: impl Into<PathBuf>, operation: Operation) -> Self {
        Self { root: root.into(), operation }
    }

    pub(crate) fn scan(&self) -> Vec<FileItem> {
        WalkDir::new(&self.root)
            .same_file_system(true)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(Self::is_visible)
            .filter_map(Result::ok)
            .filter(Self::is_file)
            .filter(|entry| self.is_wanted(entry))
            .filter_map(Self::to_file_item)
            .collect()
    }

    fn is_visible(entry: &DirEntry) -> bool {
        entry.depth() == 0 || !Self::is_ignored(entry)
    }

    fn is_ignored(entry: &DirEntry) -> bool {
        let name = entry.file_name().to_string_lossy();
        name.starts_with('.') || EXCLUDED_PATTERNS.iter().any(|pattern| fast_glob::glob_match(*pattern, name.as_bytes()))
        
    }

    fn is_file(entry: &DirEntry) -> bool {
        entry.file_type().is_file()
    }

    fn is_encrypted(entry: &DirEntry) -> bool {
        entry.path().extension().is_some_and(|extension| extension == FILE_EXTENSION)
    }

    fn is_wanted(&self, entry: &DirEntry) -> bool {
        match self.operation {
            Operation::Encryption => !Self::is_encrypted(entry),
            Operation::Decryption => Self::is_encrypted(entry),
        }
    }

    fn to_file_item(entry: DirEntry) -> Option<FileItem> {
        let size = Self::non_empty_size(&entry)?;
        let encrypted = Self::is_encrypted(&entry);
        let path = entry.into_path();
        let name = path.file_name().map_or_default(|name| name.to_string_lossy().into_owned());
        Some(FileItem::new(path, name, size, encrypted))
    }

    fn non_empty_size(entry: &DirEntry) -> Option<u64> {
        let metadata = entry.metadata().ok()?;
        let size = metadata.len();
        (size > 0).then_some(size)
    }
}