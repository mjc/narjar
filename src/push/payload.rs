use std::io::{self, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;

use crate::cache::nar_compression::encode_and_measure_nar;

use super::nar_stream::{local_store_path, write_nar};
use super::{NarInfoMetadata, PushError};
use narjar::object::{
    CompressionCodec, NarHash, NarIdentity, NarRepresentation, NarSize, WireEncoding,
};

pub(super) const MAX_IN_MEMORY_ENCODED_NAR: usize = 2 * 1024 * 1024;
const SPILL_WRITE_BUFFER_SIZE: usize = 64 * 1024;

pub(super) struct PreparedNarPayload {
    representation: NarRepresentation,
    bytes: EncodedPayloadBytes,
}

impl PreparedNarPayload {
    pub(super) const fn representation(&self) -> NarRepresentation {
        self.representation
    }

    pub(super) fn open_reader(&self) -> Result<Box<dyn Read + Send>, PushError> {
        let expected_len = self.representation.encoded_size().get();
        match &self.bytes {
            EncodedPayloadBytes::InMemory(bytes) => {
                if bytes.len() as u64 != expected_len {
                    return Err(PushError::new(format!(
                        "prepared NAR buffer size mismatch: expected {expected_len}; got {}",
                        bytes.len()
                    )));
                }
                Ok(Box::new(Cursor::new(Arc::clone(bytes))))
            }
            EncodedPayloadBytes::Spilled(file) => {
                let mut reader = file.as_file().try_clone().map_err(|error| {
                    PushError::new(format!("cloning prepared NAR spool: {error}"))
                })?;
                let actual_len = reader
                    .metadata()
                    .map_err(|error| {
                        PushError::new(format!("checking prepared NAR spool size: {error}"))
                    })?
                    .len();
                if actual_len != expected_len {
                    return Err(PushError::new(format!(
                        "prepared NAR spool size mismatch: expected {expected_len}; got {actual_len}"
                    )));
                }
                reader.seek(SeekFrom::Start(0)).map_err(|error| {
                    PushError::new(format!("rewinding prepared NAR spool: {error}"))
                })?;
                Ok(Box::new(reader))
            }
        }
    }

    #[cfg(test)]
    pub(super) const fn is_spilled(&self) -> bool {
        matches!(self.bytes, EncodedPayloadBytes::Spilled(_))
    }
}

enum EncodedPayloadBytes {
    InMemory(Arc<[u8]>),
    Spilled(tempfile::NamedTempFile),
}

enum SpillingTarget {
    Memory(Vec<u8>),
    File(BufWriter<tempfile::NamedTempFile>),
}

struct SpillingWriter {
    target: SpillingTarget,
    max_in_memory: usize,
}

impl SpillingWriter {
    const fn new(max_in_memory: usize) -> Self {
        Self {
            target: SpillingTarget::Memory(Vec::new()),
            max_in_memory,
        }
    }

    fn finish(self) -> io::Result<(EncodedPayloadBytes, u64)> {
        match self.target {
            SpillingTarget::Memory(bytes) => {
                let len = bytes.len() as u64;
                Ok((EncodedPayloadBytes::InMemory(Arc::from(bytes)), len))
            }
            SpillingTarget::File(writer) => {
                let mut file = writer.into_inner().map_err(|error| error.into_error())?;
                file.flush()?;
                let len = file.as_file().seek(SeekFrom::End(0))?;
                file.as_file().seek(SeekFrom::Start(0))?;
                Ok((EncodedPayloadBytes::Spilled(file), len))
            }
        }
    }
}

impl Write for SpillingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let writer = match &mut self.target {
            SpillingTarget::File(writer) => return writer.write(buf),
            SpillingTarget::Memory(bytes) => {
                if buf.len() <= self.max_in_memory.saturating_sub(bytes.len()) {
                    bytes.extend_from_slice(buf);
                    return Ok(buf.len());
                }
                let temp = tempfile::NamedTempFile::new()?;
                let mut writer = BufWriter::with_capacity(SPILL_WRITE_BUFFER_SIZE, temp);
                writer.write_all(bytes)?;
                writer.write_all(buf)?;
                writer
            }
        };
        self.target = SpillingTarget::File(writer);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.target {
            SpillingTarget::Memory(_) => Ok(()),
            SpillingTarget::File(writer) => writer.flush(),
        }
    }
}

pub(super) fn prepare_encoded_nar(
    info: &NarInfoMetadata,
    codec: CompressionCodec,
) -> Result<PreparedNarPayload, PushError> {
    let path = local_store_path(info.claims().store_path())?;
    prepare_encoded_nar_with_limit(
        &path,
        info.claims().identity(),
        codec,
        MAX_IN_MEMORY_ENCODED_NAR,
    )
}

pub(super) fn prepare_encoded_nar_with_limit(
    path: &Path,
    expected: NarIdentity,
    codec: CompressionCodec,
    max_in_memory: usize,
) -> Result<PreparedNarPayload, PushError> {
    let mut sink = SpillingWriter::new(max_in_memory);
    let encoded = encode_and_measure_nar(codec, &mut sink, |output| {
        write_verified_raw_nar(path, expected, output)
    })
    .map_err(|error| {
        format!(
            "encoding {} NAR: {error}",
            WireEncoding::from(codec).compression()
        )
    })?;
    let (bytes, actual_len) = sink.finish().map_err(|error| {
        format!(
            "finalizing {} NAR payload: {error}",
            WireEncoding::from(codec).compression()
        )
    })?;
    if actual_len != encoded.size().get() {
        return Err(format!(
            "encoded {} NAR size mismatch for {}: measured {}; stored {actual_len}",
            WireEncoding::from(codec).compression(),
            path.display(),
            encoded.size().get(),
        )
        .into());
    }
    Ok(PreparedNarPayload {
        representation: NarRepresentation::compressed(encoded, expected),
        bytes,
    })
}

fn write_verified_raw_nar(
    path: &Path,
    expected: NarIdentity,
    output: &mut dyn Write,
) -> io::Result<()> {
    let summary = write_nar(path, output).map_err(io::Error::other)?;
    let actual = NarIdentity::new(
        NarHash::from_digest(summary.raw_sha256),
        NarSize::new(summary.raw_size),
    );
    if actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "NAR identity mismatch for {}: expected {}/{}; got {}/{}",
                path.display(),
                expected.hash(),
                expected.size(),
                actual.hash(),
                actual.size(),
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Read;

    use super::{MAX_IN_MEMORY_ENCODED_NAR, prepare_encoded_nar_with_limit, write_nar};
    use crate::cache::nar_compression::encode_and_measure_nar;
    use narjar::object::{CompressionCodec, NarHash, NarIdentity, NarRepresentation, NarSize};

    fn fixture_dir() -> (tempfile::TempDir, Vec<u8>, NarIdentity) {
        let dir = tempfile::tempdir().expect("create NAR fixture directory");
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let bytes: Vec<u8> = (0..(16 * 1024))
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect();
        fs::write(dir.path().join("blob"), bytes).expect("write fixture blob");

        let mut raw = Vec::new();
        let summary = write_nar(dir.path(), &mut raw).expect("serialize fixture NAR");
        let identity = NarIdentity::new(
            NarHash::from_digest(summary.raw_sha256),
            NarSize::new(summary.raw_size),
        );
        (dir, raw, identity)
    }

    #[test]
    fn prepared_compressed_payload_replays_from_memory_and_spool() {
        let (dir, expected_raw, decoded) = fixture_dir();

        for codec in [CompressionCodec::Zstd, CompressionCodec::Xz] {
            let mut expected = Vec::new();
            let encoded = encode_and_measure_nar(codec, &mut expected, |output| {
                output.write_all(&expected_raw)
            })
            .expect("encode reference compressed NAR");
            assert!(expected.len() > 64);
            assert!(expected.len() <= MAX_IN_MEMORY_ENCODED_NAR);
            let expected_repr = NarRepresentation::compressed(encoded, decoded);

            for (threshold, expect_spilled) in [
                (MAX_IN_MEMORY_ENCODED_NAR, false),
                (expected.len(), false),
                (expected.len() - 1, true),
            ] {
                let prepared =
                    prepare_encoded_nar_with_limit(dir.path(), decoded, codec, threshold)
                        .expect("prepare compressed payload");
                assert_eq!(prepared.is_spilled(), expect_spilled);
                assert_eq!(prepared.representation(), expected_repr);

                for attempt in 0..2 {
                    let mut actual = Vec::new();
                    prepared
                        .open_reader()
                        .expect("open prepared payload reader")
                        .read_to_end(&mut actual)
                        .expect("read prepared payload");
                    assert_eq!(
                        actual.len() as u64,
                        prepared.representation().encoded_size().get(),
                        "attempt {attempt}"
                    );
                    assert_eq!(actual, expected, "attempt {attempt}");
                }
            }
        }
    }

    #[test]
    fn prepared_compressed_payload_rejects_raw_nar_identity_mismatch() {
        let (dir, _expected_raw, decoded) = fixture_dir();
        let mut wrong_digest = *decoded.hash().as_bytes();
        wrong_digest[0] ^= 1;
        let wrong_expected = NarIdentity::new(NarHash::from_digest(wrong_digest), decoded.size());

        for codec in [CompressionCodec::Zstd, CompressionCodec::Xz] {
            for threshold in [MAX_IN_MEMORY_ENCODED_NAR, 0] {
                let Err(error) =
                    prepare_encoded_nar_with_limit(dir.path(), wrong_expected, codec, threshold)
                else {
                    panic!("raw NAR identity mismatch must fail preparation");
                };
                assert!(error.contains("NAR identity mismatch"), "{error}");
            }
        }
    }
}
