use std::path::{Path, PathBuf};

use walkdir::WalkDir;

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
        let mut items = Vec::new();
        for entry in WalkDir::new(&self.root).min_depth(1).same_file_system(true).sort_by_file_name() {
            let Ok(entry) = entry else {
                continue;
            };
            
            let path = entry.into_path();
            if self.is_eligible(&path) {
                let name = path.file_name().map_or_default(|name| name.to_string_lossy().into_owned());
                let size = std::fs::metadata(&path).map_or(0, |metadata| metadata.len());
                let is_encrypted = Self::is_encrypted(&path);
                items.push(FileItem::new(path, name, size, is_encrypted));
            }
        }
        items
    }

    fn is_eligible(&self, path: &Path) -> bool {
        if !path.is_file() {
            return false;
        }

        if Self::is_empty(path) {
            return false;
        }

        if Self::is_hidden(path) {
            return false;
        }

        if Self::is_excluded(path) {
            return false;
        }

        match self.operation {
            Operation::Encryption => !Self::is_encrypted(path),
            Operation::Decryption => Self::is_encrypted(path),
        }
    }

    fn is_empty(path: &Path) -> bool {
        std::fs::metadata(path).is_ok_and(|metadata| metadata.len() == 0)
    }

    fn is_hidden(path: &Path) -> bool {
        let Some(raw) = path.file_name() else {
            return false;
        };

        let Some(name) = raw.to_str() else {
            return false;
        };

        name.starts_with('.')
    }

    fn is_excluded(path: &Path) -> bool {
        for component in path {
            let Some(segment) = component.to_str() else {
                continue;
            };

            for pattern in EXCLUDED_PATTERNS {
                if fast_glob::glob_match(pattern, segment) {
                    return true;
                }
            }
        }

        false
    }

    fn is_encrypted(path: &Path) -> bool {
        let Some(extension) = path.extension() else {
            return false;
        };

        let Some(name) = extension.to_str() else {
            return false;
        };

        name == FILE_EXTENSION
    }
}