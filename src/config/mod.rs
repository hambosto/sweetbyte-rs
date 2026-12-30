mod crypto;
mod encoding;
mod format;
mod fs;
mod mac;
mod pipeline;

pub(crate) use crypto::{ARGON2_KEY_LEN, ARGON2_M_COST, ARGON2_P_COST, ARGON2_SALT_LEN, ARGON2_T_COST, KDF_INFO, KEY_LEN};
pub(crate) use encoding::{CRC_LEN, MIN_SHARD, PREFIX_LEN};
pub(crate) use format::{COMPRESSION_LEVEL, CURRENT_VERSION, MAGIC_BYTES, MAX_SECTION_SIZE, ORIGINAL_COUNT, RECOVERY_COUNT};
pub(crate) use fs::{EXCLUDED_PATTERNS, FILE_EXTENSION, MAX_FILENAME_LEN, PASSWORD_LEN};
pub(crate) use mac::{MAX_PART_LEN, MAX_PARTS, MAX_TOTAL_LEN};
pub(crate) use pipeline::{BLOCK_SIZE, CHUNK_SIZE, MAX_CHUNK_SIZE};
