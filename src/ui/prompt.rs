use std::path::PathBuf;

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::config::PASSWORD_LEN;
use crate::core::{FileItem, Operation, Secret};

pub(crate) fn read_password(operation: Operation) -> Result<Secret> {
    let (prompt, confirmation_prompt) = match operation {
        Operation::Encryption => ("Enter encryption password", Some("Confirm password")),
        Operation::Decryption => ("Enter decryption password", None),
    };

    loop {
        let validate = |password: &String| (password.len() >= PASSWORD_LEN).then_some(()).ok_or("password too short");
        let mut password = cliclack::password(prompt).validate_interactively(validate).interact().context("failed to read password")?;

        if let Some(label) = confirmation_prompt {
            let mut confirmation = match cliclack::password(label).validate_interactively(validate).interact().context("failed to read confirm password") {
                Ok(confirmation) => confirmation,
                Err(error) => {
                    password.zeroize();
                    return Err(error);
                }
            };

            if confirmation != password {
                password.zeroize();
                confirmation.zeroize();
                cliclack::log::error("Password mismatch").context("failed to display error")?;
                continue;
            }

            confirmation.zeroize();
        }

        let secret = Secret::from(Sha256::digest(password.as_bytes()).to_vec());
        password.zeroize();
        return Ok(secret);
    }
}

pub(crate) fn select_operation() -> Result<Operation> {
    let mut select = cliclack::select("Select operation");
    for operation in Operation::all() {
        select = select.item(operation, operation, "");
    }

    select.filter_mode().interact().context("failed to select operation")
}

pub(crate) fn select_file(entries: &[FileItem]) -> Result<PathBuf> {
    let mut select = cliclack::select("Select file");
    for entry in entries {
        select = select.item(entry.path().into(), entry.name(), humansize::format_size(entry.size(), humansize::DECIMAL));
    }

    select.filter_mode().max_rows(10).interact().context("failed to select file")
}

pub(crate) fn confirm_overwrite(file_name: &str) -> Result<bool> {
    cliclack::confirm(format!("Output file {file_name} already exists. Overwrite?"))
        .interact()
        .context("failed to confirm overwrite")
}

pub(crate) fn confirm_deletion(file_name: &str, operation: Operation) -> Result<bool> {
    let action = match operation {
        Operation::Encryption => "encrypted",
        Operation::Decryption => "decrypted",
    };

    cliclack::confirm(format!("Delete {action} file {file_name}?")).interact().context("failed to confirm deletion")
}
