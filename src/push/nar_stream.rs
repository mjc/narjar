use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use super::{NarInfoMetadata, PushError};
use crate::{native_store::directory_entry::NativeDirectoryEntry, verified_stream::VerifiedStream};
use narjar::nar_encode::{EncodeSummary, Encoder, Event};
use narjar::object::{ContentIdentity, NarIdentity, NarRepresentation};

const FILE_BUFFER_SIZE: usize = 256 * 1024;

use std::cell::RefCell;

thread_local! {
    static NAR_READ_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn with_reusable_read_buf<T>(f: impl FnOnce(&mut Vec<u8>) -> T) -> T {
    NAR_READ_BUF.with(|cell| {
        if let Ok(mut borrowed) = cell.try_borrow_mut() {
            f(&mut borrowed)
        } else {
            let mut fallback = Vec::new();
            f(&mut fallback)
        }
    })
}

pub(super) fn write_nar<W: Write>(path: &Path, output: W) -> Result<EncodeSummary, PushError> {
    write_nar_with_stop(path, output, None)
}

pub(super) fn write_nar_unhashed<W: Write>(path: &Path, output: W) -> Result<u64, PushError> {
    let mut encoder =
        Encoder::new_unhashed(output).map_err(|error| format!("creating NAR encoder: {error}"))?;
    let mut path_buf = path.to_path_buf();
    with_reusable_read_buf(|read_buf| emit_path(&mut encoder, &mut path_buf, read_buf, None))
        .map_err(|error| format!("serializing {}: {error}", path.display()))?;
    encoder
        .finish_unhashed()
        .map(|(_, raw_size)| raw_size)
        .map_err(|error| PushError::new(format!("finishing {}: {error}", path.display())))
}

pub(super) fn write_nar_with_stop<W: Write>(
    path: &Path,
    output: W,
    stopping: Option<&AtomicBool>,
) -> Result<EncodeSummary, PushError> {
    let mut encoder =
        Encoder::new(output).map_err(|error| format!("creating NAR encoder: {error}"))?;
    let mut path_buf = path.to_path_buf();
    with_reusable_read_buf(|read_buf| emit_path(&mut encoder, &mut path_buf, read_buf, stopping))
        .map_err(|error| format!("serializing {}: {error}", path.display()))?;
    encoder
        .finish()
        .map(|(_, summary)| summary)
        .map_err(|error| PushError::new(format!("finishing {}: {error}", path.display())))
}

pub(super) fn local_store_path(store_path: &str) -> Result<PathBuf, PushError> {
    let relative = store_path
        .strip_prefix("/nix/store/")
        .filter(|relative| !relative.is_empty() && !relative.contains('/'))
        .ok_or_else(|| format!("invalid store path: {store_path}"))?;
    let root =
        std::env::var_os("NIX_STORE_DIR").unwrap_or_else(|| std::ffi::OsString::from("/nix/store"));
    crate::cache::storage::validate_store_basename(relative)
        .map_err(|_| PushError::new(format!("invalid store path: {store_path}")))?;
    Ok(PathBuf::from(root).join(relative))
}

pub(super) fn open_upload_reader(
    identity: NarIdentity,
    info: &NarInfoMetadata,
) -> Result<Box<dyn Read + Send>, PushError> {
    open_upload_reader_at(identity, local_store_path(info.claims().store_path())?)
}

fn open_upload_reader_at(
    identity: NarIdentity,
    path: PathBuf,
) -> Result<Box<dyn Read + Send>, PushError> {
    let representation = NarRepresentation::Raw(identity);
    let expected = ContentIdentity::new(
        representation.file_name().file_hash(),
        representation.encoded_size(),
    );
    let reader = VerifiedStream::spawn(expected, "narjar-nar-stream", move |writer| {
        write_nar_unhashed(&path, writer)
            .map(|_| ())
            .map_err(nar_producer_error)
    })
    .map_err(|error| PushError::new(format!("starting NAR serializer: {error}")))?;
    Ok(Box::new(reader))
}

fn nar_producer_error(error: PushError) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("NAR serializer failed: {error}"),
    )
}

fn check_stopping(stopping: Option<&AtomicBool>) -> io::Result<()> {
    if stopping.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "NAR serialization cancelled",
        ));
    }
    Ok(())
}

fn emit_path<W: Write>(
    encoder: &mut Encoder<W>,
    path: &mut PathBuf,
    read_buf: &mut Vec<u8>,
    stopping: Option<&AtomicBool>,
) -> io::Result<()> {
    check_stopping(stopping)?;
    let metadata = fs::symlink_metadata(path.as_path())?;
    let file_type = metadata.file_type();
    if file_type.is_dir() {
        emit_directory(encoder, path, read_buf, stopping)
    } else if file_type.is_file() {
        emit_regular_file(encoder, path, &metadata, read_buf, stopping)
    } else if file_type.is_symlink() {
        emit_symlink(encoder, path)
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "NAR cannot represent this filesystem object",
        ))
    }
}

fn emit_directory<W: Write>(
    encoder: &mut Encoder<W>,
    path: &mut PathBuf,
    read_buf: &mut Vec<u8>,
    stopping: Option<&AtomicBool>,
) -> io::Result<()> {
    encoder
        .push(Event::BeginDirectory)
        .map_err(encode_io_error)?;

    let mut entries = fs::read_dir(path.as_path())?
        .map(|entry| entry.map(|entry| NativeDirectoryEntry::new(entry.file_name())))
        .collect::<io::Result<Vec<_>>>()?;
    entries.sort_unstable_by(|left, right| {
        left.nar_name().as_bytes().cmp(right.nar_name().as_bytes())
    });

    for entry in entries {
        check_stopping(stopping)?;
        encoder
            .push(Event::Entry(entry.nar_name().as_bytes()))
            .map_err(encode_io_error)?;
        path.push(entry.filesystem_name());
        let result = emit_path(encoder, path, read_buf, stopping);
        path.pop();
        result?;
    }
    encoder.push(Event::EndDirectory).map_err(encode_io_error)
}

fn emit_regular_file<W: Write>(
    encoder: &mut Encoder<W>,
    path: &Path,
    metadata: &fs::Metadata,
    read_buf: &mut Vec<u8>,
    stopping: Option<&AtomicBool>,
) -> io::Result<()> {
    #[cfg(unix)]
    let executable = std::os::unix::fs::MetadataExt::mode(metadata) & 0o111 != 0;
    #[cfg(not(unix))]
    let executable = false;
    let size = metadata.len();

    encoder
        .push(Event::BeginFile { executable, size })
        .map_err(encode_io_error)?;
    let mut file = File::open(path)?;
    let target_len = usize::try_from(size)
        .unwrap_or(FILE_BUFFER_SIZE)
        .clamp(1, FILE_BUFFER_SIZE);
    if read_buf.len() < target_len {
        let next_cap = read_buf
            .capacity()
            .saturating_mul(2)
            .max(target_len)
            .min(FILE_BUFFER_SIZE);
        read_buf.reserve_exact(next_cap - read_buf.len());
        read_buf.resize(target_len, 0);
    }
    let buffer = &mut read_buf[..target_len];
    loop {
        check_stopping(stopping)?;
        let length = file.read(buffer)?;
        if length == 0 {
            break;
        }
        encoder
            .push(Event::FileChunk(&buffer[..length]))
            .map_err(encode_io_error)?;
    }
    encoder.push(Event::EndFile).map_err(encode_io_error)
}

fn emit_symlink<W: Write>(encoder: &mut Encoder<W>, path: &Path) -> io::Result<()> {
    let target = fs::read_link(path)?;
    #[cfg(unix)]
    let target = std::os::unix::ffi::OsStrExt::as_bytes(target.as_os_str()).to_vec();
    #[cfg(not(unix))]
    let target = target.to_string_lossy().into_owned().into_bytes();
    encoder
        .push(Event::Symlink(&target))
        .map_err(encode_io_error)
}

fn encode_io_error(error: narjar::nar_encode::EncodeError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::{
        fs,
        io::{self, Read, Write},
    };

    use super::{open_upload_reader_at, write_nar};
    use crate::cache::narinfo::NarInfoMetadata;
    use crate::verified_stream::VerifiedStream;
    use narjar::nar::{Decoder, Event};
    use narjar::object::{
        ContentIdentity, EncodedFile, EncodedSize, FileHash, NarHash, NarIdentity, NarSize,
    };
    use sha2::{Digest, Sha256};

    fn test_reader(
        output: Vec<u8>,
        expected: Vec<u8>,
        result: Result<(), super::PushError>,
    ) -> VerifiedStream<EncodedFile> {
        let expected = ContentIdentity::new(
            FileHash::from_digest(Sha256::digest(&expected).into()),
            EncodedSize::new(expected.len() as u64),
        );
        VerifiedStream::spawn(expected, "narjar-test-producer", move |writer| {
            writer.write_all(&output)?;
            result.map_err(super::nar_producer_error)
        })
        .expect("spawn test NAR producer")
    }

    #[test]
    fn emits_a_canonical_sorted_directory_stream() {
        let directory = tempfile::tempdir().expect("create NAR fixture directory");
        fs::write(directory.path().join("z"), b"last").expect("write z");
        fs::write(directory.path().join("a"), b"first").expect("write a");
        std::os::unix::fs::symlink("a", directory.path().join("link")).expect("write link");

        let mut archive = Vec::new();
        let summary = write_nar(directory.path(), &mut archive).expect("serialize fixture");
        assert_eq!(summary.entries, 3);
        assert_eq!(summary.files, 2);
        assert_eq!(summary.symlinks, 1);

        let mut names = Vec::<Vec<u8>>::new();
        let mut sink = |event: Event<'_>| -> Result<(), !> {
            if let Event::Entry { name } = event {
                names.push(name.to_vec());
            }
            Ok(())
        };
        Decoder::new(&archive[..])
            .decode(&mut sink)
            .expect("decode serialized fixture");
        assert_eq!(names, [b"a".to_vec(), b"link".to_vec(), b"z".to_vec()]);
    }

    #[test]
    fn nested_directory_traversal_matches_canonical_nar_and_restores_path_on_error() {
        use narjar::nar_encode::{Encoder, Event as EncodeEvent};
        use std::os::unix::{fs::PermissionsExt, net::UnixListener};

        let directory = tempfile::tempdir().expect("create nested NAR fixture");
        let alpha = directory.path().join("alpha");
        let nested = alpha.join("nested");
        let empty = directory.path().join("empty");
        fs::create_dir_all(&nested).expect("create nested directory");
        fs::create_dir_all(&empty).expect("create empty directory");

        let exec_bytes = b"#!/bin/sh\necho ok\n";
        let exec_path = alpha.join("exec");
        fs::write(&exec_path, exec_bytes).expect("write executable file");
        fs::set_permissions(&exec_path, fs::Permissions::from_mode(0o755))
            .expect("mark file executable");

        let data_bytes = b"nested bytes";
        fs::write(nested.join("data"), data_bytes).expect("write nested file");
        std::os::unix::fs::symlink("nested/data", alpha.join("to-data")).expect("write symlink");
        let beta_bytes = b"top";
        fs::write(directory.path().join("beta"), beta_bytes).expect("write top file");

        let mut expected_encoder = Encoder::new(Vec::new()).expect("fixture header");
        expected_encoder
            .push(EncodeEvent::BeginDirectory)
            .expect("root begin");
        expected_encoder
            .push(EncodeEvent::Entry(b"alpha"))
            .expect("alpha entry");
        expected_encoder
            .push(EncodeEvent::BeginDirectory)
            .expect("alpha begin");
        expected_encoder
            .push(EncodeEvent::Entry(b"exec"))
            .expect("exec entry");
        expected_encoder
            .push(EncodeEvent::BeginFile {
                executable: true,
                size: exec_bytes.len() as u64,
            })
            .expect("exec begin");
        expected_encoder
            .push(EncodeEvent::FileChunk(exec_bytes))
            .expect("exec chunk");
        expected_encoder
            .push(EncodeEvent::EndFile)
            .expect("exec end");
        expected_encoder
            .push(EncodeEvent::Entry(b"nested"))
            .expect("nested entry");
        expected_encoder
            .push(EncodeEvent::BeginDirectory)
            .expect("nested begin");
        expected_encoder
            .push(EncodeEvent::Entry(b"data"))
            .expect("data entry");
        expected_encoder
            .push(EncodeEvent::BeginFile {
                executable: false,
                size: data_bytes.len() as u64,
            })
            .expect("data begin");
        expected_encoder
            .push(EncodeEvent::FileChunk(data_bytes))
            .expect("data chunk");
        expected_encoder
            .push(EncodeEvent::EndFile)
            .expect("data end");
        expected_encoder
            .push(EncodeEvent::EndDirectory)
            .expect("nested end");
        expected_encoder
            .push(EncodeEvent::Entry(b"to-data"))
            .expect("symlink entry");
        expected_encoder
            .push(EncodeEvent::Symlink(b"nested/data"))
            .expect("symlink target");
        expected_encoder
            .push(EncodeEvent::EndDirectory)
            .expect("alpha end");
        expected_encoder
            .push(EncodeEvent::Entry(b"beta"))
            .expect("beta entry");
        expected_encoder
            .push(EncodeEvent::BeginFile {
                executable: false,
                size: beta_bytes.len() as u64,
            })
            .expect("beta begin");
        expected_encoder
            .push(EncodeEvent::FileChunk(beta_bytes))
            .expect("beta chunk");
        expected_encoder
            .push(EncodeEvent::EndFile)
            .expect("beta end");
        expected_encoder
            .push(EncodeEvent::Entry(b"empty"))
            .expect("empty entry");
        expected_encoder
            .push(EncodeEvent::BeginDirectory)
            .expect("empty begin");
        expected_encoder
            .push(EncodeEvent::EndDirectory)
            .expect("empty end");
        expected_encoder
            .push(EncodeEvent::EndDirectory)
            .expect("root end");
        let expected = expected_encoder.finish().expect("finish expected NAR").0;

        let mut actual = Vec::new();
        let summary = write_nar(directory.path(), &mut actual).expect("serialize nested fixture");
        assert_eq!(actual, expected);
        assert_eq!(summary.files, 3);
        assert_eq!(summary.symlinks, 1);
        assert_eq!(summary.entries, 7);

        let _socket = UnixListener::bind(alpha.join("sock")).expect("bind unsupported socket");
        let mut path_buf = directory.path().to_path_buf();
        let mut read_buf = Vec::new();
        let mut encoder = Encoder::new(Vec::new()).expect("error-test encoder");
        let io_error = super::emit_path(&mut encoder, &mut path_buf, &mut read_buf, None)
            .expect_err("unsupported socket must fail serialization");
        assert_eq!(io_error.kind(), io::ErrorKind::Unsupported);
        assert!(
            io_error
                .to_string()
                .contains("NAR cannot represent this filesystem object"),
            "{io_error}"
        );
        assert_eq!(path_buf, directory.path());

        let push_error = write_nar(directory.path(), Vec::new())
            .expect_err("write_nar must preserve unsupported object error");
        let message = push_error.to_string();
        assert!(
            message.contains(&format!("serializing {}", directory.path().display())),
            "{message}"
        );
        assert!(
            message.contains("NAR cannot represent this filesystem object"),
            "{message}"
        );
    }

    fn encode_directory_fixture(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
        use narjar::nar_encode::{Encoder, Event};
        let mut encoder = Encoder::new(Vec::new()).expect("fixture header");
        encoder
            .push(Event::BeginDirectory)
            .expect("fixture directory");
        for (name, contents) in entries {
            encoder
                .push(Event::Entry(name))
                .expect("canonical fixture name");
            encoder
                .push(Event::BeginFile {
                    executable: false,
                    size: contents.len() as u64,
                })
                .expect("fixture file");
            encoder
                .push(Event::FileChunk(contents))
                .expect("fixture contents");
            encoder.push(Event::EndFile).expect("fixture file end");
        }
        encoder
            .push(Event::EndDirectory)
            .expect("fixture directory end");
        encoder.finish().expect("complete fixture").0
    }

    #[test]
    fn reuses_read_buffer_across_varying_file_sizes() {
        use narjar::nar_encode::Encoder;

        let directory = tempfile::tempdir().expect("create varying-size NAR fixture");
        let empty = Vec::new();
        let small = vec![b's'; 10];
        let medium = vec![b'm'; 4 * 1024];
        let smaller = vec![b'x'; 512];
        let entries = [
            (b"0-empty".as_slice(), empty.as_slice()),
            (b"1-small".as_slice(), small.as_slice()),
            (b"2-medium".as_slice(), medium.as_slice()),
            (b"3-smaller".as_slice(), smaller.as_slice()),
        ];
        for (name, contents) in entries {
            use std::os::unix::ffi::OsStrExt;
            fs::write(
                directory.path().join(std::ffi::OsStr::from_bytes(name)),
                contents,
            )
            .expect("write fixture file");
        }
        let expected = encode_directory_fixture(&entries);

        let mut path_buf = directory.path().to_path_buf();
        let mut read_buf = Vec::new();
        let mut encoder = Encoder::new(Vec::new()).expect("create test encoder");
        super::emit_path(&mut encoder, &mut path_buf, &mut read_buf, None)
            .expect("serialize with shared read buffer");
        let (actual, summary) = encoder.finish().expect("finish test encoder");
        assert_eq!(actual, expected);
        assert_eq!(summary.files, 4);
        assert_eq!(read_buf.len(), medium.len());
        assert!(read_buf.capacity() <= super::FILE_BUFFER_SIZE);

        let ptr = read_buf.as_ptr();
        let cap = read_buf.capacity();
        let mut second_encoder = Encoder::new(Vec::new()).expect("create second test encoder");
        super::emit_path(&mut second_encoder, &mut path_buf, &mut read_buf, None)
            .expect("re-serialize with reused read buffer");
        let (second_actual, _) = second_encoder.finish().expect("finish second test encoder");
        assert_eq!(second_actual, expected);
        assert_eq!(read_buf.as_ptr(), ptr);
        assert_eq!(read_buf.capacity(), cap);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn non_darwin_push_preserves_literal_case_hack_markers_in_filenames() {
        let directory = tempfile::tempdir().expect("create fixture directory");
        let entries = [
            (b"readme".as_slice(), b"ordinary".as_slice()),
            (b"readme~nix~case~hack~1".as_slice(), b"literal".as_slice()),
        ];
        for (name, contents) in entries {
            use std::os::unix::ffi::OsStrExt;
            fs::write(
                directory.path().join(std::ffi::OsStr::from_bytes(name)),
                contents,
            )
            .unwrap();
        }
        let mut actual = Vec::new();
        write_nar(directory.path(), &mut actual).expect("serialize literal filenames");
        assert_eq!(actual, encode_directory_fixture(&entries));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_push_projects_and_sorts_nar_names_but_opens_original_paths_for_every_encoding() {
        use crate::cache::nar_compression::encode_and_measure_nar;
        use narjar::object::{CompressedNarIdentity, CompressionCodec, NarRepresentation};
        let directory = tempfile::tempdir().expect("create case-hacked Nix store fixture");
        for (name, contents) in [
            ("README", b"upper".as_slice()),
            ("readme~nix~case~hack~1", b"lower".as_slice()),
            ("a~nix~case~hack~1", b"projected first".as_slice()),
            ("az", b"physically first".as_slice()),
        ] {
            fs::write(directory.path().join(name), contents)
                .expect("write physical store filename");
        }
        let expected_raw = encode_directory_fixture(&[
            (b"README", b"upper"),
            (b"a", b"projected first"),
            (b"az", b"physically first"),
            (b"readme", b"lower"),
        ]);
        let decoded = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(&expected_raw).into()),
            NarSize::new(expected_raw.len() as u64),
        );
        let mut actual_raw = Vec::new();
        let summary =
            write_nar(directory.path(), &mut actual_raw).expect("serialize case-hacked tree");
        assert_eq!(actual_raw, expected_raw);
        assert_eq!(NarHash::from_digest(summary.raw_sha256), decoded.hash());
        assert_eq!(summary.raw_size, decoded.size().get());

        for codec in [
            None,
            Some(CompressionCodec::Xz),
            Some(CompressionCodec::Zstd),
        ] {
            let mut actual = Vec::new();
            match codec {
                None => {
                    open_upload_reader_at(decoded, directory.path().to_owned())
                        .expect("start verified producer")
                        .read_to_end(&mut actual)
                        .expect("raw upload encoding must match the canonical NAR identity");
                    assert_eq!(actual, expected_raw);
                }
                Some(codec) => {
                    let mut expected = Vec::new();
                    let identity = encode_and_measure_nar(codec, &mut expected, |output| {
                        output.write_all(&expected_raw)
                    })
                    .expect("encode independently constructed canonical NAR");
                    let expected_representation = NarRepresentation::Compressed(
                        CompressedNarIdentity::new(identity, decoded),
                    );
                    let prepared = super::super::payload::prepare_encoded_nar_with_limit(
                        directory.path(),
                        decoded,
                        codec,
                        super::super::payload::MAX_IN_MEMORY_ENCODED_NAR,
                    )
                    .expect("prepare compressed NAR payload");
                    assert_eq!(prepared.representation(), expected_representation);
                    prepared
                        .open_reader()
                        .expect("open prepared compressed NAR reader")
                        .read_to_end(&mut actual)
                        .expect("compressed upload encoding must match the canonical NAR identity");
                    assert_eq!(actual, expected);
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_push_rejects_two_physical_entries_with_the_same_projected_nar_name() {
        let directory = tempfile::tempdir().expect("create collision fixture");
        fs::write(directory.path().join("name"), b"first").unwrap();
        fs::write(
            directory.path().join("name~nix~case~hack~nonnumeric"),
            b"second",
        )
        .unwrap();
        let error = write_nar(directory.path(), Vec::new())
            .expect_err("distinct physical entries must not become duplicate NAR entries");
        assert!(error.to_string().contains("order"), "{error}");
    }

    #[test]
    fn verified_reader_reproduces_the_measured_nar_without_a_file() {
        let directory = tempfile::tempdir().expect("create NAR fixture directory");
        fs::write(directory.path().join("payload"), vec![b'x'; 128 * 1024])
            .expect("write NAR fixture");
        let mut expected = Vec::new();
        let summary = write_nar(directory.path(), &mut expected).expect("measure NAR fixture");
        let info = NarInfoMetadata::from_store_metadata(
            "/nix/store/00000000000000000000000000000000-fixture".to_owned(),
            None,
            None,
            NarIdentity::new(
                NarHash::from_digest(summary.raw_sha256),
                NarSize::new(summary.raw_size),
            ),
            Vec::new(),
            Vec::new(),
        )
        .expect("valid fixture metadata");

        let mut reader =
            open_upload_reader_at(info.claims().identity(), directory.path().to_owned())
                .expect("open NAR stream");
        let mut actual = Vec::new();
        reader
            .read_to_end(&mut actual)
            .expect("read verified NAR stream");
        assert_eq!(actual, expected);
        assert_eq!(
            info.claims().identity().hash(),
            NarHash::from_digest(summary.raw_sha256)
        );
    }

    #[test]
    fn verified_reader_requires_producer_success_after_the_expected_prefix() {
        let expected = b"verified prefix".to_vec();
        let mut reader = test_reader(
            expected.clone(),
            expected,
            Err("producer failed after writing the prefix".into()),
        );

        let error = io::copy(&mut reader, &mut io::sink()).expect_err("producer failure is hidden");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("producer failed"));
        assert_stays_failed(&mut reader);
    }

    #[test]
    fn verified_reader_rejects_trailing_bytes_after_the_expected_prefix() {
        let mut output = b"expected".to_vec();
        output.push(b'!');
        let mut reader = test_reader(output, b"expected".to_vec(), Ok(()));

        let error = io::copy(&mut reader, &mut io::sink()).expect_err("trailing bytes accepted");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("exceeded"));
        assert_stays_failed(&mut reader);
    }

    #[test]
    fn verified_reader_rejects_short_output_even_when_the_producer_succeeds() {
        let mut reader = test_reader(b"short".to_vec(), b"shorter".to_vec(), Ok(()));

        let error = io::copy(&mut reader, &mut io::sink()).expect_err("short output accepted");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert_stays_failed(&mut reader);
    }

    #[test]
    fn verified_reader_reports_producer_failure_when_output_is_short() {
        let mut reader = test_reader(
            b"short".to_vec(),
            b"longer than short".to_vec(),
            Err("source file could not be read".into()),
        );

        let error = io::copy(&mut reader, &mut io::sink())
            .expect_err("producer failure should explain the short stream");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("source file could not be read"));
        assert_stays_failed(&mut reader);
    }

    #[test]
    fn verified_reader_stays_failed_after_a_hash_mismatch() {
        let mut reader = test_reader(b"actual".to_vec(), b"expect".to_vec(), Ok(()));

        let error = io::copy(&mut reader, &mut io::sink()).expect_err("hash mismatch accepted");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("identity mismatch"));
        assert_stays_failed(&mut reader);
    }

    fn assert_stays_failed(reader: &mut VerifiedStream<EncodedFile>) {
        assert_eq!(reader.read(&mut []).unwrap(), 0);
        let error = reader
            .read(&mut [0; 1])
            .expect_err("failed reader returned a clean EOF");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("failed state"));
    }

    #[test]
    fn verified_reader_finishes_only_after_a_successful_exact_stream() {
        let expected = b"complete".to_vec();
        let mut reader = test_reader(expected.clone(), expected.clone(), Ok(()));
        let mut actual = Vec::new();

        reader
            .read_to_end(&mut actual)
            .expect("complete stream should read successfully");
        assert_eq!(actual, expected);
        assert_eq!(
            reader
                .read(&mut [0; 1])
                .expect("completed reader is readable"),
            0
        );
    }

    #[test]
    fn verified_reader_does_not_return_the_final_byte_before_producer_verification() {
        for (output, result) in [
            (b"ab".to_vec(), Err("producer failed".into())),
            (b"ab!".to_vec(), Ok(())),
        ] {
            let mut reader = test_reader(output, b"ab".to_vec(), result);
            let mut byte = [0; 1];
            assert_eq!(reader.read(&mut byte).unwrap(), 1);
            assert_eq!(byte, *b"a");
            let error = reader
                .read(&mut byte)
                .expect_err("the last byte must not complete a failed upload");
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_stays_failed(&mut reader);
        }
    }

    #[test]
    fn empty_reads_do_not_consume_or_complete_a_stream() {
        let mut reader = test_reader(b"a".to_vec(), b"a".to_vec(), Ok(()));
        assert_eq!(reader.read(&mut []).unwrap(), 0);
        assert_eq!(reader.read(&mut [0; 1]).unwrap(), 1);
        assert_eq!(reader.read(&mut []).unwrap(), 0);
        assert_eq!(reader.read(&mut [0; 1]).unwrap(), 0);
    }

    #[test]
    fn empty_streams_still_require_the_expected_hash_and_producer_success() {
        let empty_hash = FileHash::from_digest(Sha256::digest([]).into());
        let wrong_hash = FileHash::from_digest(Sha256::digest(b"not empty").into());
        for (hash, result, succeeds) in [
            (empty_hash, Ok(()), true),
            (wrong_hash, Ok(()), false),
            (empty_hash, Err("producer failed".into()), false),
        ] {
            let mut reader = VerifiedStream::spawn(
                ContentIdentity::new(hash, EncodedSize::new(0)),
                "narjar-test-empty-producer",
                move |_| result.map_err(super::nar_producer_error),
            )
            .unwrap();
            let read = reader.read(&mut [0; 1]);
            if succeeds {
                assert_eq!(read.unwrap(), 0);
                assert_eq!(reader.read(&mut [0; 1]).unwrap(), 0);
            } else {
                assert_eq!(read.unwrap_err().kind(), io::ErrorKind::InvalidData);
                assert_stays_failed(&mut reader);
            }
        }
    }
}
