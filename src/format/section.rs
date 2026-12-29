use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::config::{MAX_SECTION_SIZE, PREFIX_LEN};
use crate::core::{DecodedSection, EncodedSection, Secret};
use crate::transform::{Compression, Encoding};

pub(super) struct Section {
    compressor: Compression,
    encoder: Encoding,
}

impl Section {
    pub(super) fn new(compression_level: i32, original_count: usize, recovery_count: usize) -> Result<Self> {
        let compressor = Compression::new(compression_level).context("failed to init header compressor")?;
        let encoder = Encoding::new(original_count, recovery_count).context("failed to init header encoder")?;

        Ok(Self { compressor, encoder })
    }

    pub(super) fn pack(&self, salt: &[u8], parameters: &[u8], metadata: &[u8], mac: &[u8]) -> Result<Vec<u8>> {
        let encoded_section = EncodedSection {
            salt: self.encoder.encode(salt).context("failed to encode header salt")?,
            parameters: self.encoder.encode(parameters).context("failed to encode header parameters")?,
            metadata: self.encoder.encode(metadata).context("failed to encode header metadata")?,
            mac: self.encoder.encode(mac).context("failed to encode header mac")?,
        };

        let serialized_section = postcard::to_allocvec(&encoded_section).context("failed to serialize header")?;
        let compressed_section = self.compressor.compress(&serialized_section).context("failed to compress header")?;
        let compressed_length = u32::try_from(compressed_section.len()).context("header length overflow")?;
        if compressed_length > MAX_SECTION_SIZE {
            anyhow::bail!("header exceeds limit");
        }

        let capacity = PREFIX_LEN.checked_add(compressed_section.len()).context("header length overflow")?;
        let mut packed_section = Vec::with_capacity(capacity);
        packed_section.extend_from_slice(&compressed_length.to_le_bytes());
        packed_section.extend_from_slice(&compressed_section);

        Ok(packed_section)
    }

    pub(super) async fn unpack<R: AsyncRead + Unpin>(&self, reader: &mut R) -> Result<DecodedSection> {
        let compressed_length = reader.read_u32_le().await.context("failed to read header length")?;
        if compressed_length > MAX_SECTION_SIZE {
            anyhow::bail!("header exceeds limit");
        }

        let mut compressed_section = vec![u8::MIN; compressed_length as usize];
        reader.read_exact(&mut compressed_section).await.context("failed to read header data")?;

        let decompressed_section = self.compressor.decompress(&compressed_section).context("failed to decompress header")?;
        let encoded_section: EncodedSection = postcard::from_bytes(&decompressed_section).context("failed to parse header")?;

        Ok(DecodedSection {
            salt: Secret::from_bytes(self.encoder.decode(&encoded_section.salt).context("failed to decode header salt")?),
            parameters: Secret::from_bytes(self.encoder.decode(&encoded_section.parameters).context("failed to decode header parameters")?),
            metadata: Secret::from_bytes(self.encoder.decode(&encoded_section.metadata).context("failed to decode header metadata")?),
            mac: Secret::from_bytes(self.encoder.decode(&encoded_section.mac).context("failed to decode header mac")?),
        })
    }
}
