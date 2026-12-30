use std::ffi::OsStr;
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
            .min_depth(1)
            .same_file_system(true)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(Self::is_visible)
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_file())
            .filter(|entry| self.is_wanted(entry))
            .filter_map(|entry| {
                let metadata = entry.metadata().ok()?;
                let size = metadata.len();
                (size > 0).then(|| FileItem::from_entry(entry, size))
            })
            .collect()
    }

    fn is_visible(entry: &DirEntry) -> bool {
        entry.depth() == 0 || !Self::is_ignored(entry.file_name())
    }

    fn is_ignored(name: &OsStr) -> bool {
        name.to_str()
            .is_none_or(|name| name.starts_with('.') || EXCLUDED_PATTERNS.iter().any(|pattern| fast_glob::glob_match(pattern, name)))
    }

    fn is_wanted(&self, entry: &DirEntry) -> bool {
        match self.operation {
            Operation::Encryption => !is_encrypted(entry.path()),
            Operation::Decryption => is_encrypted(entry.path()),
        }
    }
}

fn is_encrypted(path: &std::path::Path) -> bool {
    path.extension().is_some_and(|extension| extension == FILE_EXTENSION)
}
