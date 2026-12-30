use std::{
    env, fs,
    io::{self, Cursor, Read, Write},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    process,
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant, SystemTime},
};

use super::capacity::{StorageCapacity, reserve_staging_bytes_for_test};
use super::compression::{
    CheckedUploadReader, nar_file_size_matches, receive_uploaded_nar,
    verify_decoded_compressed_file, verify_encoded_compressed_file, xz_decoder_memory_requirement,
};
use super::egress::{EgressReceipt, EgressSlot};
use super::fs::{remove_temp, sync_dir};
use super::ids::nix32_sha256;
use super::publication::{DecoderMemoryLimit, Layout, PublishBoundary, PublishTarget};
use super::{
    CacheCreation, CapacityErrorKind, Directory, PublishOutcome, ReconcileClass, Storage,
    StorageBackend, StorageError, StoreHash, SupportedStorageBackend, capacity_error_kind,
};
use crate::cache::filesystem::{open_directory, validate_private_file};
use crate::cache::narinfo::NarInfoClaims;
use crate::cache::test_support::{
    InjectedIoFailure, make_private_file, make_public_file, private_directory, private_file,
    symlink,
};

use crate::cache::object::{
    CompressedNarIdentity, CompressionCodec, EncodedIdentity, EncodedSize, FileHash, NarFileName,
    NarHash, NarIdentity, NarRepresentation, NarSize, WireEncoding,
};
use lzma_rust2::{XzOptions, XzWriter};
use sha2::{Digest, Sha256};
use structured_zstd::decoding::{
    StreamingDecoder as StructuredZstdDecoder, read_frame_header_info,
};
use structured_zstd::encoding::{CompressionLevel, compress};

#[cfg(unix)]
#[path = "tests/unix.rs"]
mod unix;

const NAR_ID: &str = "0000000000000000000000000000000000000000000000000000";
const STORE_HASH: &str = "00000000000000000000000000000000";
const ZSTD_FIXED_WORKSPACE_ALLOWANCE_BYTES: u64 = 1024 * 1024;

#[test]
fn egress_receipt_round_trips_through_compact_binary_serialization() {
    let raw_hash = NarHash::parse(NAR_ID).expect("test NAR hash is valid");
    let encoded_hash = FileHash::parse(NAR_ID).expect("test file hash is valid");
    let raw_size = NarSize::new(17);
    let encoded_size = EncodedSize::new(23);
    let slot = EgressSlot::new(NarIdentity::new(raw_hash, raw_size), CompressionCodec::Zstd);
    let egress = EgressReceipt::for_slot(slot, encoded_hash, encoded_size);
    let egress =
        EgressReceipt::parse(&egress.bytes()).expect("typed egress receipt should be readable");
    assert!(egress.matches(slot));
    assert_eq!(
        egress.output(),
        EncodedIdentity::new(CompressionCodec::Zstd, encoded_hash, encoded_size)
    );

    let bytes = egress.bytes();
    assert!(EgressReceipt::parse(&bytes[..bytes.len() - 1]).is_none());
}

#[test]
fn compressed_receipts_reject_bytes_after_the_complete_record() {
    let raw = NarIdentity::new(NarHash::from_digest([1; 32]), NarSize::new(100));
    let output = EncodedIdentity::new(
        CompressionCodec::Zstd,
        FileHash::from_digest([2; 32]),
        EncodedSize::new(50),
    );
    let receipt = super::receipt::CompressedNarReceipt::<()>::new(output, raw);
    let mut bytes = receipt.bytes();
    bytes.push(0);
    assert!(
        super::receipt::CompressedNarReceipt::<()>::parse(&bytes).is_none(),
        "a valid prefix must not authorize a record with trailing bytes"
    );
}

fn initialize_storage(path: &Path) -> Result<Storage, StorageError> {
    initialize_storage_with_backend(path, SupportedStorageBackend::FLAT)
}

fn initialize_storage_with_backend(
    path: &Path,
    backend: SupportedStorageBackend,
) -> Result<Storage, StorageError> {
    CacheCreation::prepare(&Directory::open(path)?, backend)
        .and_then(|creation| creation.create_or_complete())
}

fn flat_storage_fixture() -> (TestDir, Storage) {
    storage_fixture(SupportedStorageBackend::FLAT)
}

#[test]
fn a_staged_publication_retains_its_collection_lease_until_cleanup() {
    let (_directory, storage) = flat_storage_fixture();
    let staged = storage
        .begin_publication(PublishTarget::CacheInfo, |_| Ok(()))
        .unwrap();
    assert!(matches!(
        storage.collection.snapshot(),
        Err(StorageError::CollectionBusy)
    ));
    assert!(
        matches!(storage.finish_recovery(), Err(StorageError::CollectionBusy)),
        "offline cleanup cannot clear a live publication journal"
    );
    drop(staged);
    assert!(
        storage.collection.snapshot().is_ok(),
        "abandonment releases the lease after cleanup"
    );
}

#[test]
fn a_failed_publication_invalidates_a_scan_before_any_final_commit() {
    let (_directory, storage) = flat_storage_fixture();
    let snapshot = storage.collection.snapshot().unwrap();
    let result = storage.begin_publication(PublishTarget::CacheInfo, |_| {
        Err(io::Error::other("publication rejected before streaming").into())
    });
    assert!(result.is_err());
    assert!(matches!(
        snapshot.authorize_deletion(),
        Err(StorageError::CollectionChanged)
    ));
}

#[test]
fn a_verified_canonical_source_is_pinned_through_metadata_binding() {
    let (_directory, storage) = flat_storage_fixture();
    let raw = b"canonical source";
    let identity = upload_raw_nar(&storage, raw, super::NarUploadPolicy::new(1024, 0));
    let verified = storage
        .open_verified_canonical_nar(NarRepresentation::Raw(identity))
        .unwrap();
    assert!(matches!(
        storage.collection.snapshot(),
        Err(StorageError::CollectionBusy)
    ));
    drop(verified);
    assert!(storage.collection.snapshot().is_ok());
}

#[test]
fn a_completed_narinfo_miss_does_not_invalidate_the_collection_snapshot() {
    let (_directory, storage) = flat_storage_fixture();
    let snapshot = storage.collection.snapshot().unwrap();
    let store = StoreHash::parse(STORE_HASH).unwrap();
    assert!(storage.read_advertised_narinfo(&store).unwrap().is_none());
    assert!(
        snapshot.authorize_deletion().is_ok(),
        "404 responses change neither content nor advertisement protection"
    );
}

#[test]
fn validating_local_read_through_payloads_does_not_invalidate_a_collection_scan() {
    let (_directory, storage) = flat_storage_fixture();
    let raw = vec![b'r'; 4096];
    let identity = upload_raw_nar(
        &storage,
        &raw,
        super::NarUploadPolicy::new(raw.len() as u64, 0),
    );
    let (name, size) = storage
        .compressed_representation_for_test(identity, CompressionCodec::Zstd, 0)
        .expect("compressed NAR should be generated");
    let encoded = EncodedIdentity::new(CompressionCodec::Zstd, name.file_hash(), size);
    let snapshot = storage.collection.snapshot().unwrap();

    storage
        .verify_read_through_payloads(NarRepresentation::Raw(identity))
        .unwrap();
    storage
        .verify_read_through_payloads(NarRepresentation::compressed(encoded, identity))
        .unwrap();
    assert!(
        snapshot.authorize_deletion().is_ok(),
        "a read-only cache-hit validation must not invalidate the GC snapshot"
    );
}

#[test]
#[cfg(target_os = "linux")]
fn a_lazy_chunk_reader_defers_collection_until_its_final_unopened_chunk_is_read() {
    let (_directory, storage) = storage_fixture(StorageBackend::Chunked.try_into().unwrap());
    let raw = (0..1_000_000)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    let identity = upload_raw_nar(
        &storage,
        &raw,
        super::NarUploadPolicy::new(raw.len() as u64, 0),
    );
    let manifest = storage
        .chunk_store()
        .unwrap()
        .validate_manifest(identity.hash())
        .unwrap()
        .unwrap();
    assert!(manifest.chunk_count() > 1);
    let mut reader = storage
        .open_nar_range(NarFileName::raw(identity.hash()), 0..raw.len() as u64)
        .unwrap()
        .unwrap()
        .body;
    let mut first = [0; 1];
    reader.read_exact(&mut first).unwrap();
    assert!(matches!(
        storage.collection.snapshot().unwrap().authorize_deletion(),
        Err(StorageError::CollectionBusy)
    ));
    let mut remainder = Vec::new();
    reader.read_to_end(&mut remainder).unwrap();
    assert_eq!(first[0], raw[0]);
    assert_eq!(remainder, raw[1..]);
    drop(reader);
    assert!(storage.collection.snapshot().is_ok());
}

#[test]
#[cfg(target_os = "linux")]
fn a_retained_lazy_chunk_reader_opens_its_remaining_chunks_during_an_unrelated_sweep() {
    let (_directory, storage) = storage_fixture(StorageBackend::Chunked.try_into().unwrap());
    let raw = (0..1_000_000)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    let retained = upload_raw_nar(
        &storage,
        &raw,
        super::NarUploadPolicy::new(raw.len() as u64, 0),
    );
    let retired = upload_raw_nar(
        &storage,
        b"unrelated old NAR",
        super::NarUploadPolicy::new(1024, 0),
    );
    let chunks = storage.chunk_store().unwrap();
    assert!(
        chunks
            .validate_manifest(retained.hash())
            .unwrap()
            .unwrap()
            .chunk_count()
            > 1
    );
    let sweep = chunks.mark_retained_manifests([retained.hash()]).unwrap();
    let permit = storage
        .collection
        .snapshot()
        .unwrap()
        .authorize_retirement(super::collection::ObjectSelection::Objects(
            std::collections::BTreeSet::from([super::collection::ProtectedObject::CanonicalNar(
                retired.hash(),
            )]),
        ))
        .unwrap();
    let mut reader = storage
        .open_nar_range(NarFileName::raw(retained.hash()), 0..raw.len() as u64)
        .unwrap()
        .unwrap()
        .body;
    let mut first = [0; 1];
    reader.read_exact(&mut first).unwrap();
    let swept = sweep.sweep().unwrap();
    assert_eq!(swept.deleted_manifests, 1);
    assert!(chunks.open_manifest(retired.hash()).unwrap().is_none());
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).unwrap();
    assert_eq!(first[0], raw[0]);
    assert_eq!(
        rest,
        raw[1..],
        "later chunks must remain readable even though they were unopened when sweeping started"
    );
    drop(reader);
    drop(permit);
    assert!(storage.collection.snapshot().is_ok());
}

#[test]
#[cfg(target_os = "linux")]
fn online_gc_cannot_sweep_incrementally_published_chunks_before_ingestion_commits_its_manifest() {
    struct PauseAtEnd<'a> {
        raw: Cursor<&'a [u8]>,
        entered: Option<mpsc::Sender<()>>,
        resume: mpsc::Receiver<()>,
    }
    impl Read for PauseAtEnd<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let count = self.raw.read(buffer)?;
            if count == 0
                && let Some(entered) = self.entered.take()
            {
                entered.send(()).unwrap();
                self.resume.recv_timeout(Duration::from_secs(10)).unwrap();
            }
            Ok(count)
        }
    }
    let (directory, storage) = storage_fixture(StorageBackend::Chunked.try_into().unwrap());
    let raw = vec![29_u8; 20 * 1024 * 1024];
    let hash = NarHash::from_digest(Sha256::digest(&raw).into());
    let (entered_tx, entered_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let trusted =
        crate::cache::narinfo::TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap())
            .unwrap();
    let online_options = || super::gc::GcOptions {
        retention: Default::default(),
        max_bytes: None,
        target_bytes: Some(0),
        max_age: None,
        min_age: Duration::ZERO,
        protected_roots: Default::default(),
        mode: super::gc::GcMode::Apply,
        backend: StorageBackend::Chunked,
    };
    std::thread::scope(|scope| {
        let storage = &storage;
        let raw = &raw;
        let upload = scope.spawn(move || {
            storage.publish_nar(
                NarFileName::raw(hash),
                PauseAtEnd {
                    raw: Cursor::new(raw.as_slice()),
                    entered: Some(entered_tx),
                    resume: resume_rx,
                },
                raw.len() as u64,
                super::NarUploadPolicy::new(raw.len() as u64, 0),
            )
        });
        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let chunks = storage.chunk_store().unwrap();
        assert!(
            chunks.physical_bytes().unwrap().chunks > 0,
            "the fixture must publish chunks before reaching its barrier"
        );
        assert!(
            chunks.open_manifest(hash).unwrap().is_none(),
            "the final manifest must not yet exist"
        );
        assert!(matches!(
            super::gc::run_online(online_options(), storage, &trusted),
            Err(StorageError::CollectionBusy)
        ));
        resume_tx.send(()).unwrap();
        assert_eq!(upload.join().unwrap().unwrap(), PublishOutcome::Created);
    });
    assert_eq!(
        super::gc::run_online(online_options(), &storage, &trusted)
            .unwrap()
            .deleted_orphans,
        0
    );
    let mut received = Vec::new();
    storage
        .open_nar_range(NarFileName::raw(hash), 0..raw.len() as u64)
        .unwrap()
        .unwrap()
        .body
        .read_to_end(&mut received)
        .unwrap();
    assert_eq!(received, raw);
}

fn storage_fixture(backend: SupportedStorageBackend) -> (TestDir, Storage) {
    let directory = TestDir::new();
    let storage = initialize_storage_with_backend(directory.path(), backend)
        .expect("initialize storage fixture");
    (directory, storage)
}

fn store_raw_nar(storage: &Storage, raw: &[u8]) -> NarIdentity {
    let identity = NarIdentity::new(
        NarHash::from_digest(Sha256::digest(raw).into()),
        NarSize::new(raw.len() as u64),
    );
    storage
        .publish(
            PublishTarget::Nar(NarFileName::raw(identity.hash())),
            Cursor::new(raw),
        )
        .expect("raw NAR should be stored");
    identity
}

fn upload_raw_nar(storage: &Storage, raw: &[u8], policy: super::NarUploadPolicy) -> NarIdentity {
    let identity = NarIdentity::new(
        NarHash::from_digest(Sha256::digest(raw).into()),
        NarSize::new(raw.len() as u64),
    );
    storage
        .publish_nar(
            NarFileName::raw(identity.hash()),
            Cursor::new(raw),
            raw.len() as u64,
            policy,
        )
        .expect("raw NAR should be uploaded");
    identity
}

#[test]
fn request_expiration_before_nar_commit_leaves_no_published_payload() {
    let (directory, storage) = flat_storage_fixture();
    let raw = b"request body completes before its deadline expires";
    let identity = NarIdentity::new(
        NarHash::from_digest(Sha256::digest(raw).into()),
        NarSize::new(raw.len() as u64),
    );
    let name = NarFileName::raw(identity.hash());
    let reservation = storage.reserve_staging(0, 0).unwrap();

    let result = storage.publish_nar_with_staging_checked(
        name,
        Cursor::new(raw),
        raw.len() as u64,
        super::NarUploadPolicy::new(raw.len() as u64, 0),
        reservation,
        || {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request deadline expired",
            ))
        },
    );

    std::assert_matches!(
        result,
        Err(StorageError::Io(error)) if error.kind() == io::ErrorKind::TimedOut
    );
    assert!(
        !directory
            .path()
            .join(format!("nar/{}.nar", identity.hash()))
            .exists(),
        "expired upload must not expose the final NAR"
    );
}

#[test]
fn request_cancellation_while_waiting_for_nar_publication_lock_prevents_visibility() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let (_directory, storage) = flat_storage_fixture();
    let storage = Arc::new(storage);
    let raw = b"a request can expire while its NAR waits for the destination lock";
    let identity = NarIdentity::new(
        NarHash::from_digest(Sha256::digest(raw).into()),
        NarSize::new(raw.len() as u64),
    );
    let name = NarFileName::raw(identity.hash());
    let destination = PublishTarget::Nar(name).destination();
    let publication_lock = storage.destination_lock(storage.destination_key(&destination));
    let publication_guard = publication_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let reservation = storage.reserve_staging(0, 0).unwrap();
    let cancelled = Arc::new(AtomicBool::new(false));
    let callback_ran = Arc::new(AtomicBool::new(false));
    let (checked_tx, checked_rx) = mpsc::channel();
    let publisher = {
        let storage = Arc::clone(&storage);
        let cancelled = Arc::clone(&cancelled);
        let callback_ran = Arc::clone(&callback_ran);
        std::thread::spawn(move || {
            storage.publish_nar_with_staging_checked(
                name,
                Cursor::new(raw),
                raw.len() as u64,
                super::NarUploadPolicy::new(raw.len() as u64, 0),
                reservation,
                || {
                    let was_cancelled = cancelled.load(Ordering::Acquire);
                    if !callback_ran.swap(true, Ordering::AcqRel) {
                        checked_tx.send(()).expect("signal the first request check");
                    }
                    if was_cancelled {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "request cancelled while waiting to publish",
                        ));
                    }
                    Ok(())
                },
            )
        })
    };
    checked_rx
        .recv()
        .expect("wait for the pre-lock request check");
    cancelled.store(true, Ordering::Release);
    drop(publication_guard);

    std::assert_matches!(
        publisher.join().expect("join the publisher"),
        Err(StorageError::Io(error)) if error.kind() == io::ErrorKind::ConnectionAborted
    );
    assert!(!storage.layout().nar_path(identity.hash()).exists());
}

#[test]
#[cfg(target_os = "linux")]
fn request_expiration_after_chunk_finalization_prevents_manifest_visibility() {
    use std::cell::Cell;

    let (directory, storage) = storage_fixture(StorageBackend::Chunked.try_into().unwrap());
    let raw = b"the chunk manifest must remain hidden after the request expires";
    let identity = NarIdentity::new(
        NarHash::from_digest(Sha256::digest(raw).into()),
        NarSize::new(raw.len() as u64),
    );
    let reservation = storage.reserve_staging(0, 0).unwrap();
    let checks = Cell::new(0);
    let result = storage.publish_nar_with_staging_checked(
        NarFileName::raw(identity.hash()),
        Cursor::new(raw),
        raw.len() as u64,
        super::NarUploadPolicy::new(raw.len() as u64, 0),
        reservation,
        || {
            checks.set(checks.get() + 1);
            match checks.get() {
                1 => Ok(()),
                _ => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "request expired during chunk finalization",
                )),
            }
        },
    );

    std::assert_matches!(
        result,
        Err(StorageError::Io(error)) if error.kind() == io::ErrorKind::TimedOut
    );
    assert!(
        !directory
            .path()
            .join(super::MANIFEST_DIRECTORY)
            .join(format!("{}.manifest", identity.hash()))
            .exists(),
        "a timed-out upload must not expose its chunk manifest"
    );
}

#[test]
#[cfg(target_os = "linux")]
fn request_expiration_before_identical_chunked_ingestion_receipt_prevents_visibility() {
    use std::cell::Cell;

    let (directory, storage) = storage_fixture(StorageBackend::Chunked.try_into().unwrap());
    let raw = b"an existing chunk manifest must not gain a receipt after expiry";
    let raw_hash = NarHash::from_digest(Sha256::digest(raw).into());
    storage
        .publish_nar(
            NarFileName::raw(raw_hash),
            Cursor::new(raw),
            raw.len() as u64,
            super::NarUploadPolicy::new(1024, 0),
        )
        .expect("publish the canonical chunk manifest");

    let encoding = WireEncoding::Compressed(CompressionCodec::Zstd);
    let compressed = compressed_bytes(encoding, raw);
    let encoded = FileHash::from_digest(Sha256::digest(&compressed).into());
    let reservation = storage
        .reserve_staging(compressed.len() as u64, 0)
        .expect("reserve compressed upload");
    let checks = Cell::new(0);
    let result = storage.publish_nar_with_staging_checked(
        NarFileName::new(encoded, encoding),
        Cursor::new(&compressed),
        compressed.len() as u64,
        super::NarUploadPolicy::new(1024, 0),
        reservation,
        || {
            checks.set(checks.get() + 1);
            if checks.get() == 4 {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "request expired before the identical upload receipt link",
                ))
            } else {
                Ok(())
            }
        },
    );

    std::assert_matches!(
        result,
        Err(StorageError::Io(error)) if error.kind() == io::ErrorKind::TimedOut
    );
    assert!(
        directory
            .path()
            .join(super::MANIFEST_DIRECTORY)
            .join(format!("{raw_hash}.manifest"))
            .exists(),
        "the preexisting canonical manifest remains available"
    );
    assert_eq!(
        directory_entry_count(storage.layout().ingestion_receipt_dir()),
        0,
        "the expired request must not publish a compressed identity receipt"
    );
}

fn directory_entry_count(path: impl AsRef<Path>) -> usize {
    fs::read_dir(path).expect("read fixture directory").count()
}

#[test]
fn population_scan_counts_recognized_files_without_retaining_names() {
    let (directory, storage) = flat_storage_fixture();
    let narinfo = format!(
        "StorePath: /nix/store/{STORE_HASH}-sample\nURL: nar/{NAR_ID}.nar\nCompression: none\nFileHash: sha256:{NAR_ID}\nFileSize: 11\nNarHash: sha256:{NAR_ID}\nNarSize: 11\nReferences: \n"
    );
    let second_store_hash = format!("{}1", &STORE_HASH[..STORE_HASH.len() - 1]);
    let second_narinfo = narinfo
        .replace(STORE_HASH, &second_store_hash)
        .replace("-sample", "-sample-two");
    let third_store_hash = format!("{}2", &STORE_HASH[..STORE_HASH.len() - 1]);
    let fourth_store_hash = format!("{}3", &STORE_HASH[..STORE_HASH.len() - 1]);
    fs::write(
        directory.path().join(format!("{STORE_HASH}.narinfo")),
        &narinfo,
    )
    .unwrap();
    fs::write(
        directory
            .path()
            .join(format!("{second_store_hash}.narinfo")),
        &second_narinfo,
    )
    .unwrap();
    fs::write(
        directory.path().join("malformed.narinfo"),
        b"invalid metadata",
    )
    .unwrap();
    fs::write(
        directory.path().join(format!("{third_store_hash}.narinfo")),
        b"broken narinfo",
    )
    .unwrap();
    symlink(
        directory.path().join(format!("{STORE_HASH}.narinfo")),
        directory
            .path()
            .join(format!("{fourth_store_hash}.narinfo")),
    )
    .unwrap();
    fs::write(
        directory.path().join("nar").join(format!("{NAR_ID}.nar")),
        b"raw payload",
    )
    .unwrap();
    fs::write(
        directory
            .path()
            .join("nar")
            .join(format!("{NAR_ID}.nar.xz")),
        b"xz payload",
    )
    .unwrap();
    fs::write(directory.path().join(".tmp").join("staged"), b"temporary").unwrap();
    fs::write(
        directory.path().join("nar").join("not-a-hash.nar"),
        b"bad payload name",
    )
    .unwrap();

    let population = storage
        .population_counts(&std::sync::atomic::AtomicBool::new(false))
        .unwrap();

    assert_eq!(population.structurally_valid_narinfo_entries, 2);
    assert_eq!(population.malformed_narinfo_filenames, 1);
    assert_eq!(population.malformed_narinfo_contents, 1);
    assert_eq!(population.narinfo_read_errors, 1);
    assert_eq!(population.narinfo_files, 4);
    assert_eq!(
        population.narinfo_bytes,
        narinfo.len() as u64
            + second_narinfo.len() as u64
            + b"invalid metadata".len() as u64
            + b"broken narinfo".len() as u64
    );
    assert_eq!(population.narinfo_claimed_nar_bytes, 22);
    assert_eq!((population.raw_files, population.raw_bytes), (1, 11));
    assert_eq!((population.xz_files, population.xz_bytes), (1, 10));
    assert_eq!(
        (
            population.malformed_nar_files,
            population.malformed_nar_bytes
        ),
        (1, 16)
    );
    assert_eq!(
        (population.temporary_files, population.temporary_bytes),
        (1, 9)
    );
    assert_eq!(
        population.apparent_file_bytes,
        population.narinfo_bytes
            + population.raw_bytes
            + population.xz_bytes
            + population.malformed_nar_bytes
            + population.temporary_bytes
    );
}

#[test]
fn population_scan_can_be_cancelled_without_returning_partial_totals() {
    let (_directory, storage) = flat_storage_fixture();
    let stopping = std::sync::atomic::AtomicBool::new(true);

    let error = storage.population_counts(&stopping).unwrap_err();

    assert!(
        matches!(error, StorageError::Io(ref error) if error.kind() == io::ErrorKind::Interrupted)
    );
}

#[test]
#[cfg(target_os = "linux")]
fn chunked_ingestion_publishes_a_verified_manifest() {
    let (_directory, storage) = storage_fixture(StorageBackend::Chunked.try_into().unwrap());
    let raw = vec![b'x'; 100_000];
    let identity = upload_raw_nar(&storage, &raw, super::NarUploadPolicy::new(200_000, 0));
    let hash = identity.hash();
    let manifest = storage
        .chunk_store()
        .unwrap()
        .validate_manifest(hash)
        .unwrap()
        .unwrap();

    assert_eq!(manifest.identity(), identity);
    assert!(
        storage
            .chunk_store()
            .unwrap()
            .open_manifest(hash)
            .unwrap()
            .is_some()
    );
    assert!(manifest.chunk_count() > 0);
    let population = storage
        .population_counts(&std::sync::atomic::AtomicBool::new(false))
        .unwrap();
    assert_eq!(population.manifest_files, 1);
    assert_eq!(population.chunked_nars, 1);
    assert_eq!(population.chunked_nar_bytes, raw.len() as u64);
    assert!(population.chunk_files > 0);
    assert!(population.chunk_files <= manifest.chunk_count());
}

#[test]
#[cfg(target_os = "linux")]
fn chunked_backend_routes_the_complete_nar_publication() {
    let (_directory, storage) = storage_fixture(StorageBackend::Chunked.try_into().unwrap());
    let raw = vec![b'c'; 100_000];
    let hash = NarHash::from_digest(Sha256::digest(&raw).into());
    let name = NarFileName::raw(hash);
    let policy = super::NarUploadPolicy::new(raw.len() as u64, 0);

    assert_eq!(
        storage
            .publish_nar(name, Cursor::new(&raw), raw.len() as u64, policy)
            .unwrap(),
        PublishOutcome::Created
    );
    storage.ensure_nar(&hash).unwrap();

    let opened = storage
        .open_nar_range(name, 12_345..54_321)
        .unwrap()
        .unwrap();
    let mut reconstructed = Vec::new();
    opened
        .body
        .take(54_321 - 12_345)
        .read_to_end(&mut reconstructed)
        .unwrap();
    assert_eq!(reconstructed, raw[12_345..54_321]);

    let (compressed_name, compressed_size) = storage
        .compressed_representation_for_test(
            NarIdentity::new(hash, (raw.len() as u64).into()),
            CompressionCodec::Zstd,
            0,
        )
        .unwrap();
    assert_eq!(
        storage
            .open_nar(compressed_name)
            .unwrap()
            .unwrap()
            .metadata()
            .unwrap()
            .len(),
        compressed_size.get()
    );

    assert_eq!(
        storage
            .publish_nar(name, Cursor::new(&raw), raw.len() as u64, policy)
            .unwrap(),
        PublishOutcome::Identical
    );
}

#[test]
#[cfg(target_os = "linux")]
fn chunked_upload_enforces_encoded_size_before_creating_staging() {
    let (directory, storage) = storage_fixture(StorageBackend::Chunked.try_into().unwrap());
    let raw = b"compressed body larger than encoded upload limit";
    let raw_hash = NarHash::from_digest(Sha256::digest(raw).into());
    let encoding = WireEncoding::Compressed(CompressionCodec::Zstd);
    let compressed = compressed_bytes(encoding, raw);
    let encoded_hash = FileHash::from_digest(Sha256::digest(&compressed).into());
    let name = NarFileName::new(encoded_hash, encoding);
    let policy = super::NarUploadPolicy::with_limits(
        5,
        raw.len() as u64,
        super::NarUploadPolicy::DEFAULT_MAX_DECODER_MEMORY_BYTES,
        0,
    );
    let reservation = storage.reserve_staging(0, 0).unwrap();

    assert!(
        matches!(
            storage.publish_nar_with_staging(
                name,
                Cursor::new(&compressed),
                compressed.len() as u64,
                policy,
                reservation,
            ),
            Err(StorageError::UploadTooLarge)
        ),
        "the chunked path applies encoded-size policy before ingest"
    );
    assert_eq!(
        storage.staging_budget.lock().unwrap().outstanding_bytes(),
        0
    );
    assert!(
        !directory
            .path()
            .join(format!("nar/{raw_hash}.nar"))
            .exists()
    );
}

#[test]
fn nar_upload_activity_counts_only_validated_and_committed_logical_bytes() {
    let check_backend = |backend: SupportedStorageBackend| {
        let (_directory, storage) = storage_fixture(backend);
        let raw = vec![b'u'; 100_000];
        let hash = NarHash::from_digest(Sha256::digest(&raw).into());
        let name = NarFileName::raw(hash);
        let policy = super::NarUploadPolicy::new(raw.len() as u64, 0);

        assert_eq!(
            storage
                .publish_nar(name, Cursor::new(&raw), raw.len() as u64, policy)
                .unwrap(),
            PublishOutcome::Created
        );
        assert_eq!(
            storage
                .publish_nar(name, Cursor::new(&raw), raw.len() as u64, policy)
                .unwrap(),
            PublishOutcome::Identical
        );

        let mut invalid = raw.clone();
        invalid[0] ^= 1;
        assert!(
            storage
                .publish_nar(name, Cursor::new(&invalid), invalid.len() as u64, policy)
                .is_err()
        );

        let activity = storage.activity_snapshot();
        assert_eq!(
            activity.upload_validated_logical_bytes,
            2 * raw.len() as u64
        );
        assert_eq!(activity.upload_created_logical_bytes, raw.len() as u64);
        assert_eq!(activity.upload_identical_logical_bytes, raw.len() as u64);
    };
    for backend in std::iter::once(SupportedStorageBackend::FLAT)
        .chain(SupportedStorageBackend::try_from(StorageBackend::Chunked).ok())
    {
        check_backend(backend);
    }
}

#[test]
#[cfg(target_os = "linux")]
fn corrupt_chunk_manifest_cannot_be_bound_as_a_canonical_nar() {
    let (directory, storage) = storage_fixture(StorageBackend::Chunked.try_into().unwrap());
    let raw = vec![b'm'; 100_000];
    let identity = upload_raw_nar(
        &storage,
        &raw,
        super::NarUploadPolicy::new(raw.len() as u64, 0),
    );
    let hash = identity.hash();

    let manifest_path = directory
        .path()
        .join(super::MANIFEST_DIRECTORY)
        .join(format!("{hash}.manifest"));
    let mut manifest = fs::read(&manifest_path).unwrap();
    let checksum = manifest.len() - 1;
    manifest[checksum] ^= 1;
    fs::write(manifest_path, manifest).unwrap();

    let result = storage.open_verified_canonical_nar(NarRepresentation::Raw(identity));
    assert!(matches!(
        result,
        Err(StorageError::Io(error)) if error.kind() == io::ErrorKind::InvalidData
    ));
}

#[test]
#[cfg(target_os = "linux")]
fn chunked_serving_rejects_a_corrupt_chunk_before_emitting_bytes() {
    let (directory, storage) = storage_fixture(StorageBackend::Chunked.try_into().unwrap());
    let raw = vec![b's'; 100_000];
    let identity = upload_raw_nar(
        &storage,
        &raw,
        super::NarUploadPolicy::new(raw.len() as u64, 0),
    );
    let name = NarFileName::raw(identity.hash());
    storage
        .verify_read_through_payloads(NarRepresentation::Raw(identity))
        .unwrap();

    let chunks = directory.path().join(super::CHUNK_DIRECTORY);
    let shard = fs::read_dir(&chunks)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.is_dir())
        .unwrap();
    let chunk = fs::read_dir(shard)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.is_file())
        .unwrap();
    let mut bytes = fs::read(&chunk).unwrap();
    bytes[0] ^= 1;
    fs::write(chunk, bytes).unwrap();

    let snapshot = storage.collection.snapshot().unwrap();
    std::assert_matches!(
        storage.verify_read_through_payloads(NarRepresentation::Raw(identity)),
        Err(StorageError::NarMismatch)
    );

    let mut opened = storage
        .open_nar_range(name, 0..raw.len() as u64)
        .unwrap()
        .unwrap()
        .body;
    let error = io::copy(&mut opened, &mut io::sink()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    drop(opened);
    assert!(snapshot.authorize_deletion().is_ok());
}

#[test]
fn flat_canonical_nar_rejects_same_size_corruption() {
    let (directory, storage) = flat_storage_fixture();
    let raw = vec![b'f'; 4096];
    let identity = upload_raw_nar(
        &storage,
        &raw,
        super::NarUploadPolicy::new(raw.len() as u64, 0),
    );
    let hash = identity.hash();
    let name = NarFileName::raw(hash);

    let payload = directory.path().join("nar").join(format!("{hash}.nar"));
    let mut corrupted = fs::read(&payload).unwrap();
    corrupted[0] ^= 1;
    fs::write(payload, corrupted).unwrap();

    assert!(matches!(
        storage.open_verified_canonical_nar(NarRepresentation::Raw(identity)),
        Err(StorageError::NarMismatch)
    ));
    std::assert_matches!(
        storage.verify_read_through_payloads(NarRepresentation::Raw(identity)),
        Err(StorageError::NarMismatch)
    );
    assert!(matches!(
        storage.open_nar_range(name, 0..raw.len() as u64),
        Err(StorageError::NarMismatch)
    ));
}

#[test]
fn evicted_delivery_validation_proof_is_recomputed() {
    let (_directory, storage) = flat_storage_fixture();
    let raw = vec![b'f'; 4096];
    let identity = upload_raw_nar(
        &storage,
        &raw,
        super::NarUploadPolicy::new(raw.len() as u64, 0),
    );
    let name = NarFileName::raw(identity.hash());
    let file = storage
        .open_nar(name)
        .expect("stored NAR should open")
        .expect("stored NAR should exist");

    let incorrect_identity = NarIdentity::new(
        NarHash::from_digest([0xa5; 32]),
        NarSize::new(raw.len() as u64),
    );
    storage
        .delivery_validation
        .insert(name, &file, incorrect_identity)
        .expect("seed proof for eviction regression");

    (0..super::state::DELIVERY_VALIDATION_CACHE_CAPACITY).for_each(|index| {
        let mut digest = [0; 32];
        digest[..8].copy_from_slice(&(index as u64).to_le_bytes());
        storage
            .delivery_validation
            .insert(
                NarFileName::raw(NarHash::from_digest(digest)),
                &file,
                identity,
            )
            .expect("additional proof should be cacheable");
    });

    assert_eq!(
        storage
            .validated_delivery_identity(name, &file)
            .expect("evicted proof should be recomputed"),
        identity
    );
}

#[test]
fn created_flat_nar_populates_delivery_validation_cache() {
    let (_directory, storage) = flat_storage_fixture();
    let raw = vec![b'v'; 4096];
    let identity = upload_raw_nar(
        &storage,
        &raw,
        super::NarUploadPolicy::new(raw.len() as u64, 0),
    );
    let name = NarFileName::raw(identity.hash());
    let file = storage
        .open_nar(name)
        .expect("stored NAR should open")
        .expect("stored NAR should exist");
    assert_eq!(
        storage
            .delivery_validation
            .get(name, &file)
            .expect("validation lookup should succeed"),
        Some(identity)
    );
}

#[test]
fn flat_canonical_nar_rejects_a_claimed_size_mismatch() {
    let (_directory, storage) = flat_storage_fixture();
    let raw = vec![b's'; 4096];
    let identity = upload_raw_nar(
        &storage,
        &raw,
        super::NarUploadPolicy::new(raw.len() as u64, 0),
    );

    let claimed = NarIdentity::new(identity.hash(), NarSize::new(raw.len() as u64 + 1));
    assert!(matches!(
        storage.open_verified_canonical_nar(NarRepresentation::Raw(claimed)),
        Err(StorageError::NarMismatch)
    ));
}

#[test]
fn compressed_delivery_rejects_same_size_corruption() {
    let (_directory, storage) = flat_storage_fixture();
    let raw = vec![b'c'; 4096];
    let identity = upload_raw_nar(
        &storage,
        &raw,
        super::NarUploadPolicy::new(raw.len() as u64, 0),
    );
    let (name, encoded_size) = storage
        .compressed_representation_for_test(identity, CompressionCodec::Zstd, 0)
        .expect("compressed NAR should be generated");
    let payload = storage.layout().nar_path_encoded(name);
    let mut corrupted = fs::read(&payload).expect("compressed payload should exist");
    corrupted[0] ^= 1;
    fs::write(payload, corrupted).expect("same-size corruption should be writable");

    let expected = NarRepresentation::compressed(
        EncodedIdentity::new(CompressionCodec::Zstd, name.file_hash(), encoded_size),
        identity,
    );
    std::assert_matches!(
        storage.verify_read_through_payloads(expected),
        Err(StorageError::NarMismatch)
    );
    assert!(matches!(
        storage.open_nar_range(name, 0..encoded_size.get()),
        Err(StorageError::NarMismatch)
    ));
}

#[test]
fn serving_a_compressed_derivative_records_use_of_its_shared_canonical_nar() {
    for codec in [CompressionCodec::Xz, CompressionCodec::Zstd] {
        let (_directory, storage) = flat_storage_fixture();
        storage.enable_access_tracking().unwrap();
        let raw = vec![b'c'; 4096];
        let identity = upload_raw_nar(
            &storage,
            &raw,
            super::NarUploadPolicy::new(raw.len() as u64, 0),
        );
        let (name, size) = storage
            .compressed_representation_for_test(identity, codec, 0)
            .unwrap();
        let keys = [
            super::access::AccessKey::Payload(name),
            super::access::AccessKey::Payload(NarFileName::raw(identity.hash())),
        ];
        assert_eq!(
            super::access::last_use(&storage.root, keys),
            None,
            "materialization is not a client read"
        );
        let opened = storage
            .open_nar_range(name, 0..size.get())
            .unwrap()
            .unwrap();
        assert_eq!(
            super::access::last_use(&storage.root, keys),
            None,
            "inspection must remain passive"
        );
        opened.record_served_access(&storage, name);
        for key in keys {
            assert!(super::access::last_use(&storage.root, [key]).is_some());
        }
    }
}

fn compressed_bytes(encoding: WireEncoding, raw: &[u8]) -> Vec<u8> {
    match encoding {
        WireEncoding::Compressed(CompressionCodec::Xz) => {
            let mut compressed = Vec::new();
            let mut writer = XzWriter::new(&mut compressed, XzOptions::with_preset(1)).unwrap();
            writer.write_all(raw).unwrap();
            writer.finish().unwrap();
            compressed
        }
        WireEncoding::Compressed(CompressionCodec::Zstd) => {
            let mut compressed = Vec::new();
            compress(Cursor::new(raw), &mut compressed, CompressionLevel::Fastest);
            compressed
        }
        WireEncoding::Raw => panic!("test helper only compresses XZ and Zstd"),
    }
}

fn begin_raw_upload<'storage>(
    storage: &'storage Storage,
    bytes: &[u8],
) -> super::ingest::Staged<'storage, super::typestate::Streaming<super::ingest::UploadRequest>> {
    let name = NarFileName::new(
        FileHash::from_digest(Sha256::digest(bytes).into()),
        WireEncoding::Raw,
    );
    let length = bytes.len() as u64;
    let reservation = storage.reserve_staging(length, 0).unwrap();
    storage
        .begin_upload(
            name,
            length,
            super::NarUploadPolicy::new(length, 0),
            reservation,
        )
        .unwrap()
}

fn assert_upload_resources_released(storage: &Storage) {
    assert_eq!(
        storage.temporary_objects(),
        0,
        "temporary accounting must be released"
    );
    assert_eq!(
        storage.staging_budget.lock().unwrap().outstanding_bytes(),
        0,
        "the upload must release its disk reservation"
    );
    assert_eq!(
        directory_entry_count(storage.layout().nar_temp_dir()),
        0,
        "dropping an upload must unlink its temporary file"
    );
}

fn transaction_record_count(storage: &Storage) -> usize {
    directory_entry_count(storage.layout().transaction_dir())
}

#[test]
fn abandoning_a_receiving_upload_releases_its_file_and_reservation() {
    let (_directory, storage) = flat_storage_fixture();
    let receiving = begin_raw_upload(&storage, b"raw NAR");
    assert_eq!(storage.temporary_objects(), 1);
    assert_eq!(
        storage.staging_budget.lock().unwrap().outstanding_bytes(),
        7
    );
    drop(receiving);
    assert_upload_resources_released(&storage);
}

#[test]
fn completing_an_upload_does_not_publish_it_and_abandonment_still_cleans_up() {
    let (_directory, storage) = flat_storage_fixture();
    let bytes = b"raw NAR";
    let complete = begin_raw_upload(&storage, bytes)
        .receive(bytes.as_slice())
        .unwrap();
    let hash = NarHash::from_digest(Sha256::digest(bytes).into());
    assert!(
        storage.open_nar(NarFileName::raw(hash)).unwrap().is_none(),
        "receive must not publish"
    );
    assert_eq!(
        storage.temporary_objects(),
        1,
        "the complete state still owns staging"
    );
    assert_eq!(
        storage.staging_budget.lock().unwrap().outstanding_bytes(),
        0,
        "materialized raw bytes must no longer occupy outstanding reservation capacity"
    );
    drop(complete);
    assert_upload_resources_released(&storage);
    assert!(storage.open_nar(NarFileName::raw(hash)).unwrap().is_none());
}

#[test]
fn generic_publication_commits_only_after_finishing_its_stream() {
    let (_directory, storage) = flat_storage_fixture();
    let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");
    let target = super::publication::PublishTarget::Nar(NarFileName::raw(nar));

    let streaming = storage
        .begin_publication(target, |_| Ok(()))
        .expect("begin publication");
    assert!(storage.open_nar(NarFileName::raw(nar)).unwrap().is_none());
    assert_eq!(storage.temporary_objects(), 1);
    let validated = streaming
        .finish_and_sync(Cursor::new(b"nar bytes"))
        .expect("finish publication stream");
    assert!(storage.open_nar(NarFileName::raw(nar)).unwrap().is_none());
    assert_eq!(storage.temporary_objects(), 1);

    assert_eq!(
        validated.commit().expect("commit publication"),
        PublishOutcome::Created
    );
    assert_eq!(storage.temporary_objects(), 0);
    assert_eq!(
        fs::read(storage.layout().nar_path(nar)).unwrap(),
        b"nar bytes"
    );
}

#[test]
fn abandoned_generic_publication_cleans_up_staging() {
    let (_directory, storage) = flat_storage_fixture();
    let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");
    let target = super::publication::PublishTarget::Nar(NarFileName::raw(nar));

    let streaming = storage.begin_publication(target, |_| Ok(())).unwrap();
    assert!(storage.recovery_required().unwrap());
    drop(streaming);
    assert!(!storage.recovery_required().unwrap());
    assert_eq!(storage.temporary_objects(), 0);

    let target = super::publication::PublishTarget::Nar(NarFileName::raw(nar));
    let validated = storage
        .begin_publication(target, |_| Ok(()))
        .unwrap()
        .finish_and_sync(Cursor::new(b"nar bytes"))
        .unwrap();
    assert_eq!(storage.temporary_objects(), 1);
    assert!(storage.recovery_required().unwrap());
    drop(validated);

    assert_eq!(storage.temporary_objects(), 0);
    assert!(!storage.recovery_required().unwrap());
    assert!(storage.open_nar(NarFileName::raw(nar)).unwrap().is_none());
    assert!(directory_entry_count(storage.layout().nar_temp_dir()) == 0);
}

#[test]
fn failed_generic_publication_stream_cleans_up_staging() {
    let (_directory, storage) = flat_storage_fixture();
    let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");
    let target = PublishTarget::Nar(NarFileName::raw(nar));

    let result = storage
        .begin_publication(target, |_| Ok(()))
        .unwrap()
        .finish_and_sync(BrokenReader::new(InjectedIoFailure::ReadFailure.code()));

    assert!(
        matches!(result, Err(StorageError::Io(error)) if error.raw_os_error() == Some(InjectedIoFailure::ReadFailure.code()))
    );
    assert_eq!(storage.temporary_objects(), 0);
    assert!(storage.open_nar(NarFileName::raw(nar)).unwrap().is_none());
    assert!(directory_entry_count(storage.layout().nar_temp_dir()) == 0);
    assert_eq!(transaction_record_count(&storage), 0);
    assert!(!storage.recovery_required().unwrap());
}

#[test]
fn conflicting_immutable_publications_do_not_accumulate_recovery_records() {
    let (_directory, storage) = flat_storage_fixture();
    let hash = NarHash::parse(NAR_ID).unwrap();
    let name = NarFileName::raw(hash);
    storage
        .publish(PublishTarget::Nar(name), Cursor::new(b"original"))
        .unwrap();

    for _ in 0..4 {
        std::assert_matches!(
            storage.publish(PublishTarget::Nar(name), Cursor::new(b"different")),
            Err(StorageError::Conflict)
        );
        assert_eq!(transaction_record_count(&storage), 0);
        assert_eq!(storage.temporary_objects(), 0);
        assert!(!storage.recovery_required().unwrap());
    }
    assert_eq!(
        fs::read(storage.layout().nar_path(hash)).unwrap(),
        b"original"
    );
}

#[test]
fn a_completed_upload_commits_its_own_bytes_and_releases_resources() {
    let (_directory, storage) = flat_storage_fixture();
    let bytes = b"raw NAR";
    let complete = begin_raw_upload(&storage, bytes)
        .receive(FailsIfReadAfterEof::new(bytes))
        .unwrap();
    assert_eq!(complete.commit().unwrap(), PublishOutcome::Created);
    assert_upload_resources_released(&storage);
    let hash = NarHash::from_digest(Sha256::digest(bytes).into());
    assert_eq!(fs::read(storage.layout().nar_path(hash)).unwrap(), bytes);
}

#[test]
fn source_errors_and_unwinding_release_upload_resources() {
    let (_directory, storage) = flat_storage_fixture();
    let failed = begin_raw_upload(&storage, b"raw NAR")
        .receive(BrokenReader::new(InjectedIoFailure::ReadFailure.code()));
    assert!(
        matches!(failed, Err(StorageError::Io(error)) if error.raw_os_error() == Some(InjectedIoFailure::ReadFailure.code()))
    );
    assert_upload_resources_released(&storage);
    assert_eq!(transaction_record_count(&storage), 0);

    struct PanickingReader;
    impl Read for PanickingReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("injected upload reader panic");
        }
    }
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = begin_raw_upload(&storage, b"raw NAR").receive(PanickingReader);
    }));
    assert!(unwound.is_err());
    assert_upload_resources_released(&storage);
    assert_eq!(transaction_record_count(&storage), 0);
}

#[test]
fn rejected_and_disconnected_uploads_do_not_accumulate_transactions() {
    let (_directory, storage) = flat_storage_fixture();
    let bytes = b"rejected NAR";
    let wrong_hash = FileHash::from_digest(Sha256::digest(b"different NAR").into());

    for _ in 0..8 {
        let reservation = storage.reserve_staging(bytes.len() as u64, 0).unwrap();
        let receiving = storage
            .begin_upload(
                NarFileName::new(wrong_hash, WireEncoding::Raw),
                bytes.len() as u64,
                super::NarUploadPolicy::new(bytes.len() as u64, 0),
                reservation,
            )
            .unwrap();
        let rejected = receiving.receive(bytes.as_slice());
        assert!(matches!(
            rejected,
            Err(StorageError::Io(error)) if error.kind() == io::ErrorKind::InvalidData
        ));
        assert_eq!(transaction_record_count(&storage), 0);

        let receiving = begin_raw_upload(&storage, bytes);
        assert!(
            receiving
                .receive(BrokenReader::new(InjectedIoFailure::ConnectionReset.code()))
                .is_err()
        );
        assert_eq!(transaction_record_count(&storage), 0);
    }

    assert_upload_resources_released(&storage);
}

#[test]
fn failure_before_publication_cancels_its_recovery_record() {
    let (_directory, storage) = flat_storage_fixture();
    let raw = b"raw NAR";
    let complete = begin_raw_upload(&storage, raw)
        .receive(raw.as_slice())
        .unwrap();

    assert!(
        complete
            .commit_fault(PublishBoundary::BeforeFinalLink)
            .is_err()
    );
    assert_eq!(transaction_record_count(&storage), 0);
    assert!(
        directory_entry_count(storage.layout().nar_temp_dir()) == 0,
        "failure before linking cannot leave a published destination"
    );
    assert_upload_resources_released(&storage);

    assert!(!storage.recovery_required().unwrap());
}

#[test]
fn a_failed_temporary_cleanup_preserves_the_original_publication_error() {
    let (_directory, storage) = flat_storage_fixture();
    let temporary_directory = storage.layout().nar_temp_dir();
    let result = storage.publish_with(
        PublishTarget::Nar(NarFileName::raw(NarHash::parse(NAR_ID).unwrap())),
        Cursor::new(b"NAR bytes"),
        |boundary| {
            if boundary == PublishBoundary::BeforeFinalLink {
                let temporary_path = fs::read_dir(&temporary_directory)?
                    .next()
                    .expect("one staging file")?
                    .path();
                fs::remove_file(&temporary_path)?;
                fs::create_dir(&temporary_path)?;
                return Err(
                    io::Error::new(io::ErrorKind::ConnectionReset, "publication failed").into(),
                );
            }
            Ok(())
        },
    );

    std::assert_matches!(
        result,
        Err(StorageError::Io(error)) if error.kind() == io::ErrorKind::ConnectionReset
    );
    assert_eq!(transaction_record_count(&storage), 1);
    assert!(storage.recovery_required().unwrap());
    let temporary_path = fs::read_dir(&temporary_directory)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::remove_dir(temporary_path).unwrap();
    storage.finish_recovery().unwrap();
    assert_eq!(transaction_record_count(&storage), 0);
}

#[test]
fn upload_setup_failure_cancels_transaction_after_temporary_cleanup() {
    let (_directory, storage) = flat_storage_fixture();
    let bytes = b"raw NAR";
    let name = NarFileName::new(
        FileHash::from_digest(Sha256::digest(bytes).into()),
        WireEncoding::Raw,
    );
    let reservation = storage.reserve_staging(bytes.len() as u64, 0).unwrap();

    let result = storage.begin_upload_with_temp_setup(
        name,
        bytes.len() as u64,
        super::NarUploadPolicy::new(bytes.len() as u64, 0),
        reservation,
        |_| Err(io::Error::other("injected setup failure")),
    );

    assert!(result.is_err());
    assert_eq!(transaction_record_count(&storage), 0);
    assert_upload_resources_released(&storage);
}

#[test]
fn upload_setup_failure_retains_transaction_when_temporary_cleanup_fails() {
    let (_directory, storage) = flat_storage_fixture();
    let bytes = b"raw NAR";
    let name = NarFileName::new(
        FileHash::from_digest(Sha256::digest(bytes).into()),
        WireEncoding::Raw,
    );
    let reservation = storage.reserve_staging(bytes.len() as u64, 0).unwrap();
    let temporary_directory = storage.layout().nar_temp_dir();
    let result = storage.begin_upload_with_temp_setup(
        name,
        bytes.len() as u64,
        super::NarUploadPolicy::new(bytes.len() as u64, 0),
        reservation,
        |temporary| {
            let temporary_path = temporary_directory.join(&temporary.name);
            fs::remove_file(&temporary_path)?;
            fs::create_dir(&temporary_path)?;
            fs::write(temporary_path.join("keep-unlink-failing"), b"block unlink")?;
            Err(io::Error::other("injected setup failure"))
        },
    );

    assert!(result.is_err());
    assert_eq!(transaction_record_count(&storage), 1);
    assert_eq!(
        directory_entry_count(&temporary_directory),
        1,
        "failed cleanup leaves the replacement path for recovery"
    );

    let temporary_path = fs::read_dir(&temporary_directory)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::remove_file(temporary_path.join("keep-unlink-failing")).unwrap();
    fs::remove_dir(&temporary_path).unwrap();
    storage.finish_recovery().unwrap();
    assert_eq!(transaction_record_count(&storage), 0);
}

#[test]
fn upload_reader_checks_encoded_hash_and_length() {
    let bytes = b"encoded NAR bytes";
    let expected =
        FileHash::parse(&nix32_sha256(&Sha256::digest(bytes))).expect("file hash is valid");
    let mut reader = CheckedUploadReader::new(Cursor::new(bytes), expected, bytes.len() as u64);
    let mut received = [0; 17];
    reader
        .read_exact(&mut received)
        .expect("matching upload should be readable");
    assert_eq!(&received, bytes);
    reader
        .finish()
        .expect("matching upload should complete successfully");

    let wrong_hash = FileHash::parse(NAR_ID).expect("file hash is valid");
    let mut reader = CheckedUploadReader::new(Cursor::new(bytes), wrong_hash, bytes.len() as u64);
    reader
        .read_exact(&mut [0; 17])
        .expect("reading the upload body should succeed before completion");
    let error = match reader.finish() {
        Ok(_) => panic!("wrong encoded hash should be rejected"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn upload_reader_finish_does_not_read_after_validating_eof() {
    let bytes = b"encoded NAR bytes";
    let expected =
        FileHash::parse(&nix32_sha256(&Sha256::digest(bytes))).expect("file hash is valid");
    let mut reader = CheckedUploadReader::new(
        FailsIfReadAfterEof::new(bytes),
        expected,
        bytes.len() as u64,
    );
    let mut received = Vec::new();
    reader
        .read_to_end(&mut received)
        .expect("matching upload should be readable");
    assert_eq!(received, bytes);
    reader
        .finish()
        .expect("finish should reuse the validated EOF");
}

struct FailsIfReadAfterEof {
    bytes: &'static [u8],
    delivered: bool,
    eof_reported: bool,
}

impl FailsIfReadAfterEof {
    fn new(bytes: &'static [u8]) -> Self {
        Self {
            bytes,
            delivered: false,
            eof_reported: false,
        }
    }
}

impl Read for FailsIfReadAfterEof {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if !self.delivered {
            buffer[..self.bytes.len()].copy_from_slice(self.bytes);
            self.delivered = true;
            return Ok(self.bytes.len());
        }
        if !self.eof_reported {
            self.eof_reported = true;
            return Ok(0);
        }
        Err(io::Error::other("read after EOF"))
    }
}

#[test]
fn normalized_compressed_source_errors_remain_io_errors() {
    for encoding in [
        WireEncoding::Compressed(CompressionCodec::Xz),
        WireEncoding::Compressed(CompressionCodec::Zstd),
    ] {
        for source_error in [
            InjectedIoFailure::ReadFailure.code(),
            InjectedIoFailure::Unsupported.code(),
        ] {
            let directory = TestDir::new();
            let destination_path = directory.path().join("raw.nar");
            let mut destination =
                fs::File::create(destination_path).expect("create raw staging file");
            let error = receive_uploaded_nar(
                BrokenReader::new(source_error),
                NarFileName::new(
                    FileHash::parse(NAR_ID).expect("file hash is valid"),
                    encoding,
                ),
                3,
                u64::MAX,
                DecoderMemoryLimit::new(super::NarUploadPolicy::DEFAULT_MAX_DECODER_MEMORY_BYTES),
                &mut destination,
            )
            .expect_err("source failure must not become invalid content");
            assert_eq!(error.raw_os_error(), Some(source_error), "{encoding:?}");
        }
    }
}

struct UnsupportedOutputWriter;

impl Write for UnsupportedOutputWriter {
    fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
        Err(io::Error::from_raw_os_error(
            InjectedIoFailure::Unsupported.code(),
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn compressed_output_writer_errors_remain_io_errors() {
    let raw = b"valid raw NAR bytes";
    for encoding in [
        WireEncoding::Compressed(CompressionCodec::Xz),
        WireEncoding::Compressed(CompressionCodec::Zstd),
    ] {
        let compressed = compressed_bytes(encoding, raw);
        let file_hash = FileHash::from_digest(Sha256::digest(&compressed).into());
        let nar_name = NarFileName::new(file_hash, encoding);

        let error = receive_uploaded_nar(
            Cursor::new(&compressed),
            nar_name,
            compressed.len() as u64,
            u64::MAX,
            DecoderMemoryLimit::new(super::NarUploadPolicy::DEFAULT_MAX_DECODER_MEMORY_BYTES),
            &mut UnsupportedOutputWriter,
        )
        .expect_err("output storage failure must not become invalid compressed input");

        assert_eq!(
            error.raw_os_error(),
            Some(InjectedIoFailure::Unsupported.code()),
            "{encoding:?}"
        );
    }
}

#[test]
fn xz_upload_decoder_rejects_memory_just_below_the_declared_dictionary_requirement() {
    let raw = b"XZ dictionary memory limit fixture";
    let compressed = compressed_bytes(WireEncoding::Compressed(CompressionCodec::Xz), raw);
    let dictionary_bytes = XzOptions::with_preset(1).lzma_options.dict_size as u64;
    let exact_limit = xz_decoder_memory_requirement(dictionary_bytes)
        .expect("fixed XZ workspace plus dictionary size fits u64");

    assert_compressed_upload_memory_limit(
        WireEncoding::Compressed(CompressionCodec::Xz),
        raw,
        &compressed,
        exact_limit - 1024,
        false,
    );
    assert_compressed_upload_memory_limit(
        WireEncoding::Compressed(CompressionCodec::Xz),
        raw,
        &compressed,
        exact_limit,
        true,
    );
    assert_compressed_upload_memory_limit(
        WireEncoding::Compressed(CompressionCodec::Xz),
        raw,
        &compressed,
        exact_limit + 1024,
        true,
    );
}

#[test]
fn xz_index_block_count_is_rejected_before_allocating_records() {
    const EXCESSIVE_XZ_BLOCK_COUNT: u64 = 16_777_216;

    let raw = b"a single XZ block";
    let mut compressed = compressed_bytes(WireEncoding::Compressed(CompressionCodec::Xz), raw);
    let footer_start = compressed.len() - 12;
    let backward_size = u32::from_le_bytes(
        compressed[footer_start + 4..footer_start + 8]
            .try_into()
            .expect("XZ footer contains its backward size"),
    ) as usize;
    let index_start = footer_start - (backward_size + 1) * 4;
    assert_eq!(
        compressed[index_start], 0,
        "XZ index starts with its marker"
    );
    assert_eq!(
        compressed[index_start + 1],
        1,
        "fixture has exactly one block"
    );
    compressed.splice(
        index_start + 1..index_start + 2,
        encode_xz_variable_integer(EXCESSIVE_XZ_BLOCK_COUNT),
    );

    let encoded_hash = FileHash::from_digest(Sha256::digest(&compressed).into());
    let mut decoded = Vec::new();
    let error = receive_uploaded_nar(
        Cursor::new(&compressed),
        NarFileName::new(encoded_hash, WireEncoding::Compressed(CompressionCodec::Xz)),
        compressed.len() as u64,
        u64::MAX,
        DecoderMemoryLimit::new(super::NarUploadPolicy::DEFAULT_MAX_DECODER_MEMORY_BYTES),
        &mut decoded,
    )
    .expect_err("index claiming more blocks than decoded must be rejected");

    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

fn encode_xz_variable_integer(mut value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    while value >= 0x80 {
        bytes.push(value as u8 | 0x80);
        value >>= 7;
    }
    bytes.push(value as u8);
    bytes
}

#[test]
fn zstd_upload_decoder_rejects_windows_above_the_configured_memory_limit() {
    let raw = vec![b'z'; 512 * 1024];
    let encoding = WireEncoding::Compressed(CompressionCodec::Zstd);
    let compressed = compressed_bytes(encoding, &raw);
    let window_bytes = read_frame_header_info(&compressed, false)
        .expect("fixture has a complete zstd frame header")
        .window_size;
    let exact_limit = window_bytes
        + 128 * 1024
        + ZSTD_FIXED_WORKSPACE_ALLOWANCE_BYTES
        + std::mem::size_of::<structured_zstd::decoding::FrameDecoder>() as u64;

    assert_compressed_upload_memory_limit(encoding, &raw, &compressed, exact_limit - 1, false);
    assert_compressed_upload_memory_limit(encoding, &raw, &compressed, exact_limit, true);
    assert_compressed_upload_memory_limit(encoding, &raw, &compressed, exact_limit + 1, true);
}

#[test]
fn zstd_upload_memory_limit_includes_decoder_workspace_beyond_its_window() {
    let mut state = 0x1234_5678_u32;
    let seed = (0..512 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect::<Vec<_>>();
    let raw = seed.repeat(4);
    let encoding = WireEncoding::Compressed(CompressionCodec::Zstd);
    let mut compressed = Vec::new();
    let mut encoder = structured_zstd::encoding::StreamingEncoder::new(
        &mut compressed,
        CompressionLevel::Default,
    );
    encoder.write_all(&raw).expect("encode zstd fixture");
    encoder.finish().expect("finish zstd fixture");
    let header = read_frame_header_info(&compressed, false)
        .expect("fixture has a complete zstd frame header");
    let old_window_only_limit = header.window_size + 128 * 1024;
    let mut decoder = StructuredZstdDecoder::new(Cursor::new(&compressed));
    io::copy(&mut decoder, &mut io::sink()).expect("fixture decodes");

    let actual_workspace_bytes =
        decoder.decoder.workspace_size() as u64 + std::mem::size_of_val(&decoder.decoder) as u64;
    assert!(
        actual_workspace_bytes > old_window_only_limit,
        "fixture workspace {actual_workspace_bytes} must exceed window-only limit \
         {old_window_only_limit} (window {})",
        header.window_size
    );
    let full_workspace_limit = old_window_only_limit
        + ZSTD_FIXED_WORKSPACE_ALLOWANCE_BYTES
        + std::mem::size_of::<structured_zstd::decoding::FrameDecoder>() as u64;
    assert!(
        actual_workspace_bytes <= full_workspace_limit,
        "fixture workspace {actual_workspace_bytes} must fit conservative limit \
         {full_workspace_limit}"
    );
    assert_compressed_upload_memory_limit(
        encoding,
        &raw,
        &compressed,
        old_window_only_limit,
        false,
    );
}

#[test]
fn upload_memory_rejection_publishes_no_nar_and_releases_staging() {
    let (directory, storage) = flat_storage_fixture();
    let raw = b"compressed upload rejected before decoder allocation";
    let decoded_hash = NarHash::from_digest(Sha256::digest(raw).into());
    let decoder_limit = 1024;

    for encoding in [
        WireEncoding::Compressed(CompressionCodec::Xz),
        WireEncoding::Compressed(CompressionCodec::Zstd),
    ] {
        let compressed = compressed_bytes(encoding, raw);
        let encoded_hash = FileHash::from_digest(Sha256::digest(&compressed).into());
        let policy = super::NarUploadPolicy::with_limits(
            compressed.len() as u64,
            raw.len() as u64,
            decoder_limit,
            0,
        );
        let result = storage.publish_nar(
            NarFileName::new(encoded_hash, encoding),
            Cursor::new(&compressed),
            compressed.len() as u64,
            policy,
        );

        assert!(
            matches!(&result, Err(StorageError::DecoderMemoryLimitExceeded)),
            "{encoding:?} decoder requirement should be a client content error: {result:?}"
        );
        assert!(
            !directory
                .path()
                .join(format!("nar/{decoded_hash}.nar"))
                .exists()
        );
        assert_eq!(
            directory_entry_count(directory.path().join(".tmp")),
            0,
            "rejection removes its staging file"
        );
        assert_eq!(
            storage.staging_budget.lock().unwrap().outstanding_bytes(),
            0,
            "rejection releases its staging reservation"
        );
    }
}

fn assert_compressed_upload_memory_limit(
    encoding: WireEncoding,
    raw: &[u8],
    compressed: &[u8],
    memory_limit: u64,
    should_decode: bool,
) {
    let hash = FileHash::from_digest(Sha256::digest(compressed).into());
    let mut decoded = Vec::new();
    let result = receive_uploaded_nar(
        Cursor::new(compressed),
        NarFileName::new(hash, encoding),
        compressed.len() as u64,
        raw.len() as u64,
        DecoderMemoryLimit::new(memory_limit),
        &mut decoded,
    );

    if should_decode {
        result.expect("frame at or below the configured memory limit is accepted");
        assert_eq!(decoded, raw);
    } else {
        let error = result.expect_err("frame above the configured memory limit is rejected");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(
            decoded.is_empty(),
            "decoder rejected the frame before output"
        );
    }
}

#[test]
fn xz_uploads_are_normalized_to_the_raw_nar() {
    let (directory, storage) = flat_storage_fixture();
    let raw = b"nar bytes";
    let compressed = compressed_bytes(WireEncoding::Compressed(CompressionCodec::Xz), raw);
    let encoded = FileHash::parse(&nix32_sha256(&Sha256::digest(&compressed)))
        .expect("compressed hash is a valid file hash");
    let raw =
        NarHash::parse(&nix32_sha256(&Sha256::digest(raw))).expect("raw hash is a valid NAR hash");

    let outcome = storage
        .publish_nar(
            NarFileName::new(encoded, WireEncoding::Compressed(CompressionCodec::Xz)),
            Cursor::new(&compressed),
            compressed.len() as u64,
            super::NarUploadPolicy::new(1024, 0),
        )
        .expect("publish XZ NAR");
    assert_eq!(outcome, PublishOutcome::Created);
    assert_eq!(
        fs::read(storage.layout().nar_path(raw)).expect("read stored raw NAR"),
        b"nar bytes"
    );
    assert!(!directory.path().join(format!("{encoded}.nar.xz")).exists());
}

#[test]
fn encoded_verification_precedes_xz_nar_identity_verification() {
    let directory = TestDir::new();
    let path = directory.path().join("nar.xz");
    let raw = b"nar bytes";
    let compressed = compressed_bytes(WireEncoding::Compressed(CompressionCodec::Xz), raw);
    fs::write(&path, &compressed).expect("write XZ NAR");
    let file = fs::File::open(path).expect("open XZ NAR");
    let nar_hash = NarHash::parse(&nix32_sha256(&Sha256::digest(raw))).expect("NAR hash is valid");
    let file_hash =
        FileHash::parse(&nix32_sha256(&Sha256::digest(&compressed))).expect("file hash is valid");

    let expectation = CompressedNarIdentity::new(
        EncodedIdentity::new(
            CompressionCodec::Xz,
            file_hash,
            EncodedSize::new(compressed.len() as u64),
        ),
        NarIdentity::new(nar_hash, NarSize::new(raw.len() as u64)),
    );
    let verified = verify_encoded_compressed_file(&file, expectation)
        .expect("verify encoded XZ NAR")
        .expect("encoded XZ NAR matches");

    assert_eq!(
        verify_decoded_compressed_file(verified)
            .expect("verify decoded XZ NAR")
            .expect("decoded XZ NAR matches"),
        NarIdentity::new(nar_hash, NarSize::new(raw.len() as u64))
    );
}

#[test]
fn reserved_xz_stream_flags_are_invalid_content() {
    let directory = TestDir::new();
    let path = directory.path().join("nar.xz");
    let raw = b"nar bytes";
    let mut compressed = compressed_bytes(WireEncoding::Compressed(CompressionCodec::Xz), raw);

    // Keep the stream-header CRC valid while setting a reserved flag bit.
    compressed[6] = 0x04;
    compressed[7] = 0x04;
    compressed[8..12].copy_from_slice(&[0xe2, 0x13, 0xd8, 0x22]);
    fs::write(&path, &compressed).expect("write malformed XZ NAR");
    let file = fs::File::open(path).expect("open malformed XZ NAR");
    let nar_hash = NarHash::parse(&nix32_sha256(&Sha256::digest(raw))).expect("NAR hash is valid");
    let file_hash =
        FileHash::parse(&nix32_sha256(&Sha256::digest(&compressed))).expect("file hash is valid");
    let expectation = CompressedNarIdentity::new(
        EncodedIdentity::new(
            CompressionCodec::Xz,
            file_hash,
            EncodedSize::new(compressed.len() as u64),
        ),
        NarIdentity::new(nar_hash, NarSize::new(raw.len() as u64)),
    );
    let verified = verify_encoded_compressed_file(&file, expectation)
        .expect("read encoded malformed XZ NAR")
        .expect("encoded malformed XZ NAR matches its hash");

    assert!(
        verify_decoded_compressed_file(verified)
            .expect("malformed XZ is classified as invalid content")
            .is_none()
    );
}

#[test]
fn compressed_matching_still_checks_both_hashes_and_sizes() {
    let raw = b"nar bytes";
    let xz = compressed_bytes(WireEncoding::Compressed(CompressionCodec::Xz), raw);
    let zstd = compressed_bytes(WireEncoding::Compressed(CompressionCodec::Zstd), raw);
    let nar_hash = NarHash::parse(&nix32_sha256(&Sha256::digest(raw))).unwrap();
    let wrong_file_hash = FileHash::parse(&"0".repeat(52)).unwrap();
    let wrong_nar_hash = NarHash::parse(&"0".repeat(52)).unwrap();

    for (encoding, compressed) in [
        (WireEncoding::Compressed(CompressionCodec::Xz), xz),
        (WireEncoding::Compressed(CompressionCodec::Zstd), zstd),
    ] {
        let directory = TestDir::new();
        let path = directory.path().join("compressed-nar");
        fs::write(&path, &compressed).unwrap();
        let file_hash = FileHash::parse(&nix32_sha256(&Sha256::digest(&compressed))).unwrap();
        let file_size = EncodedSize::new(compressed.len() as u64);
        let nar_size = NarSize::new(raw.len() as u64);
        let matches = |encoded_hash: &FileHash,
                       decoded_hash: &NarHash,
                       encoded_size: EncodedSize,
                       decoded_size: NarSize| {
            let expectation = CompressedNarIdentity::new(
                EncodedIdentity::new(
                    match encoding {
                        WireEncoding::Compressed(codec) => codec,
                        WireEncoding::Raw => {
                            unreachable!("test only supplies compressed encodings")
                        }
                    },
                    *encoded_hash,
                    encoded_size,
                ),
                NarIdentity::new(*decoded_hash, decoded_size),
            );
            let file = fs::File::open(&path).unwrap();
            let Some(verified) = verify_encoded_compressed_file(&file, expectation).unwrap() else {
                return false;
            };
            verify_decoded_compressed_file(verified).unwrap().is_some()
        };
        assert!(matches(&file_hash, &nar_hash, file_size, nar_size));
        assert!(!matches(&wrong_file_hash, &nar_hash, file_size, nar_size));
        assert!(!matches(&file_hash, &wrong_nar_hash, file_size, nar_size));
        assert!(!matches(
            &file_hash,
            &nar_hash,
            EncodedSize::new(file_size.get() + 1),
            nar_size
        ));
        assert!(!matches(
            &file_hash,
            &nar_hash,
            file_size,
            NarSize::new(nar_size.get() + 1)
        ));
    }
}

#[test]
fn zstd_uploads_are_normalized_to_the_raw_nar() {
    let (directory, storage) = flat_storage_fixture();
    let raw = b"nar bytes";
    let compressed = compressed_bytes(WireEncoding::Compressed(CompressionCodec::Zstd), raw);
    let encoded = FileHash::parse(&nix32_sha256(&Sha256::digest(&compressed)))
        .expect("compressed hash is a valid file hash");
    let raw_hash =
        NarHash::parse(&nix32_sha256(&Sha256::digest(raw))).expect("raw hash is a valid NAR hash");

    let outcome = storage
        .publish_nar(
            NarFileName::new(encoded, WireEncoding::Compressed(CompressionCodec::Zstd)),
            Cursor::new(&compressed),
            compressed.len() as u64,
            super::NarUploadPolicy::new(1024, 0),
        )
        .expect("publish zstd NAR");
    assert_eq!(outcome, PublishOutcome::Created);
    assert_eq!(
        fs::read(storage.layout().nar_path(raw_hash)).expect("read stored raw NAR"),
        b"nar bytes"
    );
    assert!(!directory.path().join(format!("{encoded}.nar.zst")).exists());
}

fn zstd_frame_with_optional_checksum(raw: &[u8], checksum: bool) -> Vec<u8> {
    let mut encoder =
        structured_zstd::encoding::StreamingEncoder::new(Vec::new(), CompressionLevel::Fastest);
    encoder
        .set_content_checksum(checksum)
        .expect("select fixture checksum policy before writing");
    encoder.write_all(raw).expect("encode fixture contents");
    let frame = encoder.finish().expect("finish fixture frame");
    assert_eq!(frame[4] & 4 != 0, checksum, "frame declares its checksum");
    frame
}

fn corrupt_zstd_checksum(frame: &mut [u8]) {
    assert_ne!(frame[4] & 4, 0, "fixture must include a checksum");
    *frame.last_mut().expect("checksum is present") ^= 1;
}

#[test]
fn zstd_checksum_mismatch_rejects_flat_upload_without_publishing_or_leaking_staging() {
    assert_zstd_checksum_mismatch_rejects_upload(SupportedStorageBackend::FLAT);
}

#[cfg(target_os = "linux")]
#[test]
fn zstd_checksum_mismatch_rejects_chunked_upload_without_publishing_or_leaking_staging() {
    assert_zstd_checksum_mismatch_rejects_upload(
        StorageBackend::Chunked
            .try_into()
            .expect("Linux supports chunked storage"),
    );
}

fn assert_zstd_checksum_mismatch_rejects_upload(backend: SupportedStorageBackend) {
    let directory = TestDir::new();
    let storage = initialize_storage_with_backend(directory.path(), backend)
        .expect("initialize checksum fixture storage");
    let raw = vec![b'x'; 256 * 1024 + 17];
    let mut frame = zstd_frame_with_optional_checksum(&raw, true);
    corrupt_zstd_checksum(&mut frame);
    // Recompute the encoded identity so only codec validation can reject it.
    let encoded_hash = FileHash::from_digest(Sha256::digest(&frame).into());
    let result = storage.publish_nar(
        NarFileName::new(
            encoded_hash,
            WireEncoding::Compressed(CompressionCodec::Zstd),
        ),
        Cursor::new(&frame),
        frame.len() as u64,
        super::NarUploadPolicy::new(raw.len() as u64, 0),
    );
    let StorageError::Io(error) = result.expect_err("a wrong frame checksum must fail upload")
    else {
        panic!("checksum mismatch must be an invalid-input I/O error");
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        directory_entry_count(storage.layout().nar_dir()),
        1,
        "only the staging directory remains"
    );
    assert_eq!(
        directory_entry_count(directory.path().join(".narjar-ingress")),
        0
    );
    assert_eq!(storage.temporary_objects(), 0);
    if backend.backend() == StorageBackend::Chunked {
        assert_eq!(
            directory_entry_count(directory.path().join(".narjar-manifests")),
            0
        );
    }
}

#[test]
fn zstd_checksum_mismatch_rejects_stored_payload_with_a_matching_encoded_hash() {
    let directory = TestDir::new();
    let raw = vec![b'x'; 256 * 1024 + 17];
    let mut frame = zstd_frame_with_optional_checksum(&raw, true);
    corrupt_zstd_checksum(&mut frame);
    let path = directory.path().join("checksum-mismatch.nar.zst");
    fs::write(&path, &frame).expect("write fixture frame");
    let file = fs::File::open(path).expect("open fixture frame");
    let expectation = CompressedNarIdentity::new(
        EncodedIdentity::new(
            CompressionCodec::Zstd,
            FileHash::from_digest(Sha256::digest(&frame).into()),
            EncodedSize::new(frame.len() as u64),
        ),
        NarIdentity::new(
            NarHash::from_digest(Sha256::digest(&raw).into()),
            NarSize::new(raw.len() as u64),
        ),
    );
    let verified = verify_encoded_compressed_file(&file, expectation)
        .expect("encoded verification should succeed")
        .expect("fixture hash and size match");
    assert!(
        verify_decoded_compressed_file(verified)
            .expect("content mismatch is not a storage I/O failure")
            .is_none()
    );
}

#[test]
fn zstd_checksums_are_optional_but_valid_when_present_for_uploads_and_stored_verification() {
    let raw = vec![b'x'; 256 * 1024 + 17];
    let decoded = NarIdentity::new(
        NarHash::from_digest(Sha256::digest(&raw).into()),
        NarSize::new(raw.len() as u64),
    );
    for checksum in [false, true] {
        let (_directory, storage) = flat_storage_fixture();
        let frame = zstd_frame_with_optional_checksum(&raw, checksum);
        let encoded = EncodedIdentity::new(
            CompressionCodec::Zstd,
            FileHash::from_digest(Sha256::digest(&frame).into()),
            EncodedSize::new(frame.len() as u64),
        );
        storage
            .publish_nar(
                encoded.file_name(),
                Cursor::new(&frame),
                frame.len() as u64,
                super::NarUploadPolicy::new(raw.len() as u64, 0),
            )
            .expect("valid checksummed and checksumless frames are accepted");
        assert_eq!(
            fs::read(storage.layout().nar_path(decoded.hash())).unwrap(),
            raw
        );

        let file = tempfile::tempfile().expect("create encoded verification fixture");
        (&file).write_all(&frame).expect("write frame");
        let verified =
            verify_encoded_compressed_file(&file, CompressedNarIdentity::new(encoded, decoded))
                .unwrap()
                .expect("valid encoded identity");
        assert_eq!(
            verify_decoded_compressed_file(verified).unwrap(),
            Some(decoded)
        );
    }
}

#[test]
fn a_restart_after_raw_commit_retries_receipt_publication() {
    for encoding in [
        WireEncoding::Compressed(CompressionCodec::Xz),
        WireEncoding::Compressed(CompressionCodec::Zstd),
    ] {
        let directory = TestDir::new();
        let raw = b"nar bytes";
        let compressed = compressed_bytes(encoding, raw);
        let encoded = FileHash::from_digest(Sha256::digest(&compressed).into());
        let storage = initialize_storage(directory.path()).expect("initialize storage");
        let reservation = storage
            .reserve_staging(compressed.len() as u64, 0)
            .expect("reserve compressed upload");
        let complete = storage
            .begin_upload(
                NarFileName::new(encoded, encoding),
                compressed.len() as u64,
                super::NarUploadPolicy::new(1024, 0),
                reservation,
            )
            .expect("begin compressed upload")
            .receive(Cursor::new(&compressed))
            .expect("receive compressed upload");

        assert!(
            complete
                .commit_fault(PublishBoundary::AfterNarPublication)
                .is_err(),
            "receipt boundary should simulate lost acknowledgement"
        );
        let raw_hash = NarHash::from_digest(Sha256::digest(raw).into());
        assert_eq!(
            fs::read(storage.layout().nar_path(raw_hash)).unwrap(),
            raw,
            "the canonical raw object is durable before receipt publication"
        );
        assert_eq!(
            directory_entry_count(storage.layout().ingestion_receipt_dir()),
            0,
            "the failed receipt publication must not leave partial evidence"
        );
        drop(storage);

        let restarted = initialize_storage(directory.path()).expect("restart storage");
        let outcome = restarted
            .publish_nar(
                NarFileName::new(encoded, encoding),
                Cursor::new(&compressed),
                compressed.len() as u64,
                super::NarUploadPolicy::new(1024, 0),
            )
            .expect("retry compressed upload");
        assert_eq!(outcome, PublishOutcome::Identical);
        assert_eq!(
            directory_entry_count(restarted.layout().ingestion_receipt_dir()),
            1,
            "the retry must publish exactly one durable receipt"
        );
    }
}

#[test]
fn request_expiration_before_ingestion_receipt_publication_keeps_receipt_hidden() {
    use std::cell::Cell;

    let directory = TestDir::new();
    let raw = b"canonical NAR is durable before its compressed receipt";
    let encoding = WireEncoding::Compressed(CompressionCodec::Zstd);
    let compressed = compressed_bytes(encoding, raw);
    let encoded = FileHash::from_digest(Sha256::digest(&compressed).into());
    let storage = initialize_storage(directory.path()).expect("initialize storage");
    let raw_hash = NarHash::from_digest(Sha256::digest(raw).into());
    storage
        .publish_nar(
            NarFileName::raw(raw_hash),
            Cursor::new(raw),
            raw.len() as u64,
            super::NarUploadPolicy::new(1024, 0),
        )
        .expect("publish the canonical NAR before the compressed upload");
    let reservation = storage
        .reserve_staging(compressed.len() as u64, 0)
        .expect("reserve compressed upload");
    let complete = storage
        .begin_upload(
            NarFileName::new(encoded, encoding),
            compressed.len() as u64,
            super::NarUploadPolicy::new(1024, 0),
            reservation,
        )
        .expect("begin compressed upload")
        .receive(Cursor::new(&compressed))
        .expect("receive compressed upload");
    let checks = Cell::new(0);
    let result = complete.commit_checked(&mut || {
        checks.set(checks.get() + 1);
        if checks.get() == 3 {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request expired before ingestion receipt publication",
            ))
        } else {
            Ok(())
        }
    });

    std::assert_matches!(
        result,
        Err(StorageError::Io(error)) if error.kind() == io::ErrorKind::TimedOut
    );
    assert_eq!(
        fs::read(storage.layout().nar_path(raw_hash)).unwrap(),
        raw,
        "the canonical NAR remains durable after request expiry"
    );
    assert_eq!(
        directory_entry_count(storage.layout().ingestion_receipt_dir()),
        0,
        "the expired request must not publish its ingestion receipt"
    );
}

#[test]
fn created_nar_publishes_its_ingestion_receipt_after_the_final_link() {
    use std::cell::Cell;

    let directory = TestDir::new();
    let raw = b"finish the durable payload and its compressed receipt together";
    let encoding = WireEncoding::Compressed(CompressionCodec::Zstd);
    let compressed = compressed_bytes(encoding, raw);
    let encoded = FileHash::from_digest(Sha256::digest(&compressed).into());
    let storage = initialize_storage(directory.path()).expect("initialize storage");
    let reservation = storage
        .reserve_staging(compressed.len() as u64, 0)
        .expect("reserve compressed upload");
    let complete = storage
        .begin_upload(
            NarFileName::new(encoded, encoding),
            compressed.len() as u64,
            super::NarUploadPolicy::new(1024, 0),
            reservation,
        )
        .expect("begin compressed upload")
        .receive(Cursor::new(&compressed))
        .expect("receive compressed upload");
    let checks = Cell::new(0);
    let outcome = complete
        .commit_checked(&mut || {
            checks.set(checks.get() + 1);
            if checks.get() > 1 {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "request expired after the canonical NAR was created",
                ))
            } else {
                Ok(())
            }
        })
        .expect("finish the receipt paired with a newly published NAR");

    assert_eq!(outcome, PublishOutcome::Created);
    assert_eq!(
        checks.get(),
        1,
        "the new payload needs one final-link check"
    );
    assert_eq!(
        directory_entry_count(storage.layout().ingestion_receipt_dir()),
        1,
        "the new payload must keep its receipt"
    );
}

#[test]
fn recovery_removes_receipts_without_a_usable_raw_object() {
    for encoding in [
        WireEncoding::Compressed(CompressionCodec::Xz),
        WireEncoding::Compressed(CompressionCodec::Zstd),
    ] {
        let directory = TestDir::new();
        let raw = b"nar bytes";
        let compressed = compressed_bytes(encoding, raw);
        let encoded = FileHash::from_digest(Sha256::digest(&compressed).into());
        let storage = initialize_storage(directory.path()).expect("initialize storage");
        storage
            .publish_nar(
                NarFileName::new(encoded, encoding),
                Cursor::new(&compressed),
                compressed.len() as u64,
                super::NarUploadPolicy::new(1024, 0),
            )
            .expect("publish compressed upload");
        storage
            .finish_recovery()
            .expect("retain a receipt with a usable raw object");
        let raw_hash = NarHash::from_digest(Sha256::digest(raw).into());
        fs::remove_file(storage.layout().nar_path(raw_hash)).expect("remove raw object");
        drop(storage);

        let restarted = initialize_storage(directory.path()).expect("restart storage");
        assert_eq!(
            directory_entry_count(restarted.layout().ingestion_receipt_dir()),
            1,
            "restart must see the stale receipt before recovery"
        );
        restarted
            .finish_recovery()
            .expect("clean the receipt for the missing raw object");
        assert_eq!(
            directory_entry_count(restarted.layout().ingestion_receipt_dir()),
            0,
            "recovery must remove unusable receipt evidence"
        );
    }
}

#[test]
#[cfg(target_os = "linux")]
fn chunked_recovery_retains_egress_receipts_for_manifest_backed_raw_objects() {
    let directory = TestDir::new();
    let raw = b"chunked raw NAR for egress recovery";
    let raw_hash = NarHash::from_digest(Sha256::digest(raw).into());
    let identity = NarIdentity::new(raw_hash, (raw.len() as u64).into());
    let output = {
        let storage = initialize_storage_with_backend(
            directory.path(),
            StorageBackend::Chunked.try_into().unwrap(),
        )
        .unwrap();
        upload_raw_nar(
            &storage,
            raw,
            super::NarUploadPolicy::new(raw.len() as u64, 0),
        );
        let output = storage
            .compressed_representation_for_test(identity, CompressionCodec::Zstd, 0)
            .unwrap();
        assert_eq!(storage.egress_generations(), 1);
        output
    };

    let restarted = initialize_storage_with_backend(
        directory.path(),
        StorageBackend::Chunked.try_into().unwrap(),
    )
    .unwrap();
    restarted.finish_recovery().unwrap();
    assert_eq!(
        directory_entry_count(restarted.layout().egress_receipt_dir()),
        1,
        "manifest-backed canonical raw storage must retain its egress receipt"
    );
    assert_eq!(
        restarted
            .compressed_representation_for_test(identity, CompressionCodec::Zstd, u64::MAX)
            .unwrap(),
        output
    );
    assert_eq!(restarted.egress_generations(), 0);
}

#[test]
fn compressed_uploads_converge_on_one_raw_object() {
    let (_directory, storage) = flat_storage_fixture();
    let raw = b"nar bytes";
    let compressed = compressed_bytes(WireEncoding::Compressed(CompressionCodec::Zstd), raw);
    let xz = compressed_bytes(WireEncoding::Compressed(CompressionCodec::Xz), raw);
    let xz_id = FileHash::parse(&nix32_sha256(&Sha256::digest(&xz))).unwrap();
    let zstd_id = FileHash::parse(&nix32_sha256(&Sha256::digest(&compressed))).unwrap();
    let raw_hash = NarHash::parse(&nix32_sha256(&Sha256::digest(raw))).unwrap();

    let xz_result = storage
        .publish_nar(
            NarFileName::new(xz_id, WireEncoding::Compressed(CompressionCodec::Xz)),
            Cursor::new(&xz),
            xz.len() as u64,
            super::NarUploadPolicy::new(1024, 0),
        )
        .expect("publish XZ NAR");
    let zstd_result = storage
        .publish_nar(
            NarFileName::new(zstd_id, WireEncoding::Compressed(CompressionCodec::Zstd)),
            Cursor::new(&compressed),
            compressed.len() as u64,
            super::NarUploadPolicy::new(1024, 0),
        )
        .expect("publish Zstd NAR");

    assert_eq!(xz_result, PublishOutcome::Created);
    assert_eq!(zstd_result, PublishOutcome::Identical);
    let activity = storage.activity_snapshot();
    assert_eq!(
        activity.upload_validated_logical_bytes,
        2 * raw.len() as u64
    );
    assert_eq!(activity.upload_created_logical_bytes, raw.len() as u64);
    assert_eq!(activity.upload_identical_logical_bytes, raw.len() as u64);
    assert_eq!(fs::read(storage.layout().nar_path(raw_hash)).unwrap(), raw);
    assert!(
        !storage
            .layout()
            .nar_path_encoded(NarFileName::new(
                xz_id,
                WireEncoding::Compressed(CompressionCodec::Xz),
            ))
            .exists()
    );
    assert!(
        !storage
            .layout()
            .nar_path_encoded(NarFileName::new(
                zstd_id,
                WireEncoding::Compressed(CompressionCodec::Zstd),
            ))
            .exists()
    );
}

#[test]
fn compressed_egress_respects_the_staging_capacity_reserve() {
    let (_directory, storage) = flat_storage_fixture();
    let raw = (0_u32..2_000_000)
        .map(|index| index.wrapping_mul(37) as u8)
        .collect::<Vec<_>>();
    let identity = store_raw_nar(&storage, &raw);
    let raw_file = storage
        .open_nar(NarFileName::raw(identity.hash()))
        .expect("raw NAR should open")
        .expect("raw NAR should exist");
    let min_free_bytes = u64::MAX;
    let result = storage.materialize_compressed_nar_for_test(
        &raw_file,
        identity,
        CompressionCodec::Zstd,
        min_free_bytes,
    );

    assert!(
        matches!(result, Err(StorageError::InsufficientSpace)),
        "egress must reject the configured free-space reserve before writing"
    );
    assert_eq!(storage.temporary_objects(), 0);
    let activity = storage.activity_snapshot();
    assert_eq!(activity.egress_generations_started, 1);
    assert_eq!(activity.egress_generations_failed, 1);
    assert_eq!(activity.egress_generations_succeeded, 0);
    assert_eq!(
        directory_entry_count(storage.layout().nar_temp_dir()),
        0,
        "failed egress must remove its temporary payload"
    );
}

#[test]
fn repeated_compressed_egress_reuses_its_durable_derivative() {
    let (_directory, storage) = flat_storage_fixture();
    let raw = b"raw NAR for durable egress reuse";
    let identity = store_raw_nar(&storage, raw);

    let first = storage
        .compressed_representation_for_test(identity, CompressionCodec::Zstd, 0)
        .expect("first derivative should be created");
    assert_eq!(storage.egress_generations(), 1);
    let second = storage
        .compressed_representation_for_test(identity, CompressionCodec::Zstd, u64::MAX)
        .expect("second publication should reuse the derivative");

    assert_eq!(second, first);
    assert_eq!(storage.egress_generations(), 1);
    let activity = storage.activity_snapshot();
    assert_eq!(activity.egress_generations_started, 1);
    assert_eq!(activity.egress_generations_succeeded, 1);
    assert_eq!(activity.egress_reuses, 1);
    assert_eq!(
        directory_entry_count(storage.layout().egress_receipt_dir()),
        1
    );
    assert!(storage.layout().nar_path_encoded(first.0).is_file());
}

#[test]
fn restarting_storage_reuses_a_durable_compressed_derivative() {
    let directory = TestDir::new();
    let raw = b"raw NAR for restart reuse";
    let raw_hash = NarHash::from_digest(Sha256::digest(raw).into());
    let identity = NarIdentity::new(raw_hash, (raw.len() as u64).into());
    let (first, initial_generations) = {
        let storage = initialize_storage(directory.path()).expect("storage should initialize");
        store_raw_nar(&storage, raw);
        let output = storage
            .compressed_representation_for_test(identity, CompressionCodec::Xz, 0)
            .expect("first derivative should be created");
        (output, storage.egress_generations())
    };
    assert_eq!(initial_generations, 1);

    let restarted = initialize_storage(directory.path()).expect("storage should restart");
    let second = restarted
        .compressed_representation_for_test(identity, CompressionCodec::Xz, u64::MAX)
        .expect("restart should reuse the derivative");

    assert_eq!(second, first);
    assert_eq!(restarted.egress_generations(), 0);
}

#[test]
fn missing_compressed_derivative_is_rebuilt_from_its_receipt() {
    let (_directory, storage) = flat_storage_fixture();
    let raw = b"raw NAR with a removable derivative";
    let identity = store_raw_nar(&storage, raw);

    let first = storage
        .compressed_representation_for_test(identity, CompressionCodec::Zstd, 0)
        .expect("first derivative should be created");
    fs::remove_file(storage.layout().nar_path_encoded(first.0))
        .expect("derivative should be removable for the recovery test");

    let rebuilt = storage
        .compressed_representation_for_test(identity, CompressionCodec::Zstd, 0)
        .expect("missing derivative should be rebuilt");

    assert_eq!(rebuilt, first);
    assert!(storage.layout().nar_path_encoded(rebuilt.0).is_file());
}

#[test]
fn missing_compressed_derivative_must_reproduce_its_receipt_identity() {
    let (_directory, storage) = flat_storage_fixture();
    let raw = b"raw NAR with a binding receipt";
    let identity = store_raw_nar(&storage, raw);

    let output = storage
        .compressed_representation_for_test(identity, CompressionCodec::Zstd, 0)
        .expect("derivative should be created");
    fs::remove_file(storage.layout().nar_path_encoded(output.0))
        .expect("derivative should be removable for the binding test");
    let receipt_path = fs::read_dir(storage.layout().egress_receipt_dir())
        .expect("egress receipt directory should be readable")
        .next()
        .expect("egress receipt should exist")
        .expect("egress receipt should be readable")
        .path();
    let wrong_output_hash = FileHash::from_digest([0xff; 32]);
    let wrong_receipt = EgressReceipt::for_slot(
        EgressSlot::new(identity, CompressionCodec::Zstd),
        wrong_output_hash,
        output.1,
    );
    fs::write(receipt_path, wrong_receipt.bytes())
        .expect("test should rewrite the receipt identity");

    std::assert_matches!(
        storage.compressed_representation_for_test(identity, CompressionCodec::Zstd, 0),
        Err(StorageError::NarMismatch)
    );
}

#[test]
fn same_size_corrupt_compressed_derivative_is_repaired() {
    assert_egress_derivative_is_repaired(|bytes| bytes[0] ^= 1, false);
}

#[test]
fn truncated_compressed_derivative_is_repaired() {
    assert_egress_derivative_is_repaired(|bytes| bytes.truncate(bytes.len() / 2), false);
}

#[test]
fn server_generated_derivative_is_repaired_without_a_receipt() {
    assert_egress_derivative_is_repaired(|bytes| bytes[0] ^= 1, true);
}

fn assert_egress_derivative_is_repaired(
    corrupt_derivative: impl FnOnce(&mut Vec<u8>),
    remove_receipt: bool,
) {
    let (_directory, storage) = flat_storage_fixture();
    let raw = b"raw NAR with a corrupt derivative";
    let identity = store_raw_nar(&storage, raw);

    let output = storage
        .compressed_representation_for_test(identity, CompressionCodec::Zstd, 0)
        .expect("derivative should be created");
    let output_path = storage.layout().nar_path_encoded(output.0);
    let original = fs::read(&output_path).expect("derivative should be readable");
    let mut corrupt = fs::read(&output_path).expect("derivative should be readable");
    corrupt_derivative(&mut corrupt);
    fs::write(&output_path, &corrupt).expect("test should corrupt the derivative");
    storage
        .finish_recovery()
        .expect("recovery should retain repair evidence for an existing raw NAR");
    assert_eq!(
        directory_entry_count(storage.layout().egress_receipt_dir()),
        1,
        "recovery must retain the receipt while its raw source exists"
    );
    if remove_receipt {
        let receipt = fs::read_dir(storage.layout().egress_receipt_dir())
            .expect("egress receipt directory should be readable")
            .next()
            .expect("egress receipt should exist")
            .expect("egress receipt should be readable")
            .path();
        fs::remove_file(receipt).expect("test should remove the egress receipt");
    }

    assert_eq!(
        storage
            .compressed_representation_for_test(identity, CompressionCodec::Zstd, 0)
            .expect("a server-generated corrupt derivative should be repaired"),
        output
    );
    assert_eq!(
        fs::read(output_path).expect("repaired derivative should be readable"),
        original
    );
    assert_eq!(storage.activity_snapshot().egress_repairs, 1);
    assert_eq!(storage.temporary_objects(), 0);
}

#[test]
fn concurrent_requests_coalesce_compressed_derivative_generation() {
    let directory = TestDir::new();
    let storage =
        Arc::new(initialize_storage(directory.path()).expect("storage should initialize"));
    let raw = b"raw NAR for concurrent egress generation";
    let identity = store_raw_nar(&storage, raw);

    let barrier = Arc::new(std::sync::Barrier::new(4));
    let workers = (0..4)
        .map(|_| {
            let storage = Arc::clone(&storage);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                storage
                    .compressed_representation_for_test(identity, CompressionCodec::Zstd, 0)
                    .expect("coalesced derivative generation should succeed")
            })
        })
        .collect::<Vec<_>>();
    let outputs = workers
        .into_iter()
        .map(|worker| worker.join().expect("worker should not panic"))
        .collect::<Vec<_>>();

    assert!(outputs.array_windows::<2>().all(|pair| pair[0] == pair[1]));
    assert_eq!(storage.egress_generations(), 1);
    let activity = storage.activity_snapshot();
    assert_eq!(activity.egress_generations_succeeded, 1);
    assert_eq!(activity.egress_reuses, 3);
    assert_eq!(
        directory_entry_count(storage.layout().egress_receipt_dir()),
        1
    );
}

#[test]
fn zstd_validation_rejects_bytes_after_the_frame() {
    let (_directory, storage) = flat_storage_fixture();
    let raw = b"nar bytes";
    let mut compressed = compressed_bytes(WireEncoding::Compressed(CompressionCodec::Zstd), raw);
    let frame_length = compressed.len();
    compressed.extend_from_slice(b"trailing bytes");
    let nar = FileHash::parse(&nix32_sha256(&Sha256::digest(&compressed[..frame_length])))
        .expect("compressed frame hash is a valid file hash");

    let result = storage.publish_nar(
        NarFileName::new(nar, WireEncoding::Compressed(CompressionCodec::Zstd)),
        Cursor::new(&compressed),
        compressed.len() as u64,
        super::NarUploadPolicy::new(1024, 0),
    );

    assert!(result.is_err(), "trailing bytes must not be accepted");
}

#[test]
fn xz_validation_rejects_bytes_after_the_stream() {
    let (_directory, storage) = flat_storage_fixture();
    let raw = b"nar bytes";
    let mut compressed = compressed_bytes(WireEncoding::Compressed(CompressionCodec::Xz), raw);
    let frame_length = compressed.len();
    compressed.extend_from_slice(b"trailing bytes");
    let nar = FileHash::parse(&nix32_sha256(&Sha256::digest(&compressed[..frame_length])))
        .expect("compressed frame hash is a valid file hash");

    let result = storage.publish_nar(
        NarFileName::new(nar, WireEncoding::Compressed(CompressionCodec::Xz)),
        Cursor::new(&compressed),
        compressed.len() as u64,
        super::NarUploadPolicy::new(1024, 0),
    );

    assert!(result.is_err(), "trailing bytes must not be accepted");
}

#[test]
fn compressed_nars_reject_truncated_frames() {
    let raw = b"nar bytes";
    let xz = compressed_bytes(WireEncoding::Compressed(CompressionCodec::Xz), raw);

    let zstd = compressed_bytes(WireEncoding::Compressed(CompressionCodec::Zstd), raw);

    for (encoding, mut compressed) in [
        (WireEncoding::Compressed(CompressionCodec::Xz), xz),
        (WireEncoding::Compressed(CompressionCodec::Zstd), zstd),
    ] {
        compressed.pop().expect("compressed frame is not empty");
        let nar = FileHash::parse(&nix32_sha256(&Sha256::digest(&compressed)))
            .expect("compressed hash is a valid file hash");
        let (_directory, storage) = flat_storage_fixture();

        let result = storage.publish_nar(
            NarFileName::new(nar, encoding),
            Cursor::new(&compressed),
            compressed.len() as u64,
            super::NarUploadPolicy::new(1024, 0),
        );

        let StorageError::Io(error) = result.expect_err("truncated frame was accepted") else {
            panic!("truncated {encoding:?} returned a non-I/O storage error");
        };
        assert_eq!(
            error.kind(),
            io::ErrorKind::InvalidData,
            "truncated {encoding:?} should be classified as invalid input: {error}"
        );
    }
}

#[test]
fn read_side_nar_check_only_requires_the_declared_file_size() {
    let directory = TestDir::new();
    let path = directory.path().join("opaque-nar");
    fs::write(&path, b"not an XZ stream").expect("write opaque NAR");
    let file = fs::File::open(path).expect("open opaque NAR");

    assert!(
        nar_file_size_matches(&file, b"not an XZ stream".len() as u64).expect("read file metadata")
    );
    assert!(!nar_file_size_matches(&file, 0).expect("read file metadata"));
}

#[test]
fn validated_ids_map_to_exact_layout_paths() {
    let layout = Layout::new(PathBuf::from("/cache"));
    let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");
    let store = StoreHash::parse(STORE_HASH).expect("valid store hash");

    assert_eq!(
        layout.nar_path(nar),
        PathBuf::from(format!("/cache/nar/{NAR_ID}.nar"))
    );
    assert_eq!(
        layout.narinfo_path(&store),
        PathBuf::from(format!("/cache/{STORE_HASH}.narinfo"))
    );
    assert_eq!(layout.temp_dir(), PathBuf::from("/cache/.tmp"));
}

#[test]
fn ids_reject_wrong_length_and_non_nix32_bytes() {
    for value in [
        "",
        "0",
        "0000000000000000000000000000000",
        "000000000000000000000000000000000",
        "0000000000000000000000000000000/",
        "0000000000000000000000000000000e",
        "0000000000000000000000000000000A",
    ] {
        assert!(
            StoreHash::parse(value).is_err(),
            "accepted invalid store hash: {value:?}"
        );
    }

    for value in [
        &NAR_ID[..51],
        "00000000000000000000000000000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000e",
        "../0000000000000000000000000000000000000000000000000",
    ] {
        assert!(
            FileHash::parse(value).is_err(),
            "accepted invalid NAR file hash: {value:?}"
        );
    }
}

#[test]
fn initialization_creates_only_the_fixed_layout() {
    let (directory, storage) = flat_storage_fixture();

    assert_eq!(
        fs::read(directory.path().join(super::LAYOUT_DESCRIPTOR)).unwrap(),
        StorageBackend::Flat.layout_descriptor()
    );
    assert!(directory.path().join("nar").is_dir());
    assert!(directory.path().join("nar/.tmp").is_dir());
    assert!(directory.path().join(".tmp").is_dir());
    assert!(directory.path().join("realisations").is_dir());
    assert!(directory.path().join("realisations/.tmp").is_dir());
    assert!(!directory.path().join(super::CHUNK_DIRECTORY).exists());
    assert!(!directory.path().join(super::MANIFEST_DIRECTORY).exists());
    assert_eq!(storage.layout(), &Layout::new(directory.path().to_owned()));
}

#[test]
fn interrupted_descriptor_staging_is_replaced_before_completing_creation() {
    let directory = TestDir::new();
    let staging = directory.path().join(".narjar-layout.next");
    fs::write(&staging, b"partial descriptor").unwrap();
    make_private_file(&staging).unwrap();
    drop(initialize_storage(directory.path()).unwrap());
    assert!(
        !staging.exists(),
        "initialization must not leave its abandoned descriptor draft"
    );
    let root = Directory::open(directory.path()).unwrap();
    assert!(Storage::open(&root, SupportedStorageBackend::FLAT).is_ok());
}

#[test]
fn explicit_creation_can_complete_a_layout_that_opening_refuses() {
    let directory = TestDir::new();
    drop(initialize_storage(directory.path()).unwrap());
    let receipts = directory.path().join(super::EGRESS_RECEIPT_DIRECTORY);
    fs::remove_dir(&receipts).unwrap();
    let root = Directory::open(directory.path()).unwrap();
    assert!(Storage::open(&root, SupportedStorageBackend::FLAT).is_err());
    assert!(!receipts.exists());
    drop(
        CacheCreation::prepare(&root, SupportedStorageBackend::FLAT)
            .unwrap()
            .create_or_complete()
            .unwrap(),
    );
    assert!(receipts.is_dir());
    assert!(Storage::open(&root, SupportedStorageBackend::FLAT).is_ok());
}

#[test]
fn opening_a_mismatched_layout_does_not_create_storage_entries() {
    let directory = TestDir::new();
    fs::write(
        directory.path().join(super::LAYOUT_DESCRIPTOR),
        b"wrong layout\n",
    )
    .unwrap();
    let root = Directory::open(directory.path()).unwrap();
    assert!(Storage::open(&root, SupportedStorageBackend::FLAT).is_err());
    let entries = fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    assert_eq!(
        entries,
        [std::ffi::OsString::from(super::LAYOUT_DESCRIPTOR)]
    );
}

#[test]
fn opening_existing_storage_does_not_recreate_a_missing_receipt_directory() {
    let directory = TestDir::new();
    drop(initialize_storage(directory.path()).unwrap());
    let receipt_directory = directory.path().join(super::EGRESS_RECEIPT_DIRECTORY);
    fs::remove_dir(&receipt_directory).unwrap();
    let root = Directory::open(directory.path()).unwrap();
    assert!(Storage::open(&root, SupportedStorageBackend::FLAT).is_err());
    assert!(!receipt_directory.exists());
}

#[test]
#[cfg(target_os = "linux")]
fn initialization_rejects_a_different_storage_backend() {
    let directory = TestDir::new();
    let root = Directory::open(directory.path()).unwrap();
    let storage = CacheCreation::prepare(&root, SupportedStorageBackend::FLAT)
        .and_then(|creation| creation.create_or_complete())
        .unwrap();
    drop(storage);

    let error = CacheCreation::prepare(&root, StorageBackend::Chunked.try_into().unwrap())
        .and_then(|creation| creation.create_or_complete())
        .expect_err("a populated root must retain its selected backend");
    assert!(error.to_string().contains("different storage backend"));
}

#[test]
#[cfg(not(target_os = "linux"))]
fn unsupported_backend_cannot_be_prepared_for_storage_initialization() {
    let directory = TestDir::new();
    let error = SupportedStorageBackend::try_from(StorageBackend::Chunked)
        .expect_err("chunked storage is unsupported on this platform");

    let expected = match std::env::consts::OS {
        "macos" => "chunked storage is not supported on macOS; choose flat",
        _ => "chunked storage is supported only on Linux",
    };
    assert_eq!(error.to_string(), expected);
    assert!(directory_entry_count(directory.path()) == 0);
}

#[test]
fn initialization_rejects_a_symlinked_data_directory() {
    let directory = TestDir::new();
    let target = directory.path().join("target");
    let link = directory.path().join("data");
    fs::create_dir(&target).expect("create symlink target");
    symlink(&target, &link).expect("create data directory symlink");

    let error = initialize_storage(&link).expect_err("symlinked data must be rejected");
    assert_invalid_filesystem_entry(error);
    assert!(!target.join("nar").exists());
    assert!(!target.join(".tmp").exists());
    assert!(!target.join("realisations").exists());
}

#[test]
fn initialization_rejects_a_symlinked_lock() {
    let (directory, storage) = flat_storage_fixture();
    drop(storage);

    let target = directory.path().join("lock-target");
    let lock = directory.path().join("lock");
    fs::write(&target, b"external lock").expect("create lock target");
    fs::remove_file(&lock).expect("remove original lock");
    symlink(&target, &lock).expect("create lock symlink");

    let error = initialize_storage(directory.path()).expect_err("symlinked lock must fail");
    assert!(error.to_string().contains("lock"), "{error}");
    assert_eq!(fs::read(&target).unwrap(), b"external lock");
}

#[test]
fn creation_rejects_a_public_lock_without_repairing_it() {
    let directory = TestDir::new();
    let lock = directory.path().join("lock");
    private_file(&lock, b"").unwrap();
    make_public_file(&lock).unwrap();
    assert!(
        initialize_storage(directory.path()).is_err(),
        "creation cannot approve a non-private lock"
    );
    assert!(
        validate_private_file(&crate::cache::filesystem::open_regular(&lock).unwrap()).is_err(),
        "rejected initialization must not repair the non-private lock"
    );
}

fn assert_invalid_filesystem_entry(error: StorageError) {
    let StorageError::Io(error) = error else {
        panic!("expected an invalid filesystem entry, got {error}");
    };
    assert!(matches!(
        crate::cache::filesystem::EntryOpenFailure::from(error),
        crate::cache::filesystem::EntryOpenFailure::Invalid
    ));
}

#[test]
fn temporary_publication_files_are_private() {
    let (_directory, storage) = flat_storage_fixture();
    let temporary = storage
        .create_temp(&PublishTarget::CacheInfo)
        .expect("create temporary publication file");

    validate_private_file(&temporary.file).expect("temporary publication file must be private");

    remove_temp(&temporary).expect("remove temporary publication file");
}

#[test]
fn nar_publication_uses_a_destination_local_temporary_directory() {
    let (_directory, storage) = flat_storage_fixture();
    let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");

    let temporary = storage
        .create_temp(&PublishTarget::Nar(NarFileName::raw(nar)))
        .expect("create NAR temporary publication file");
    assert_eq!(directory_entry_count(storage.layout().temp_dir()), 0);
    assert_eq!(directory_entry_count(storage.layout().nar_temp_dir()), 1);
    remove_temp(&temporary).expect("remove NAR temporary publication file");
}

#[test]
fn directory_sync_rejects_a_symlinked_directory() {
    let directory = TestDir::new();
    let target = directory.path().join("target");
    let link = directory.path().join("link");
    fs::create_dir(&target).expect("create sync target");
    symlink(&target, &link).expect("create sync directory symlink");

    assert!(sync_dir(&link).is_err());
}

#[test]
fn publication_rejects_a_symlinked_temporary_directory() {
    let (directory, storage) = flat_storage_fixture();
    let temporary = storage.layout.nar_temp_dir();
    let real_temporary = directory.path().join("nar-tmp-real");
    let target = directory.path().join("external");
    fs::rename(&temporary, &real_temporary).expect("move real temporary directory");
    fs::create_dir(&target).expect("create external directory");
    symlink(&target, &temporary).expect("create temporary directory symlink");

    let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");
    assert!(
        storage
            .publish(
                PublishTarget::Nar(NarFileName::raw(nar)),
                Cursor::new(b"must not escape"),
            )
            .is_err()
    );
    assert!(!storage.layout.nar_path(nar).exists());
    assert!(directory_entry_count(&target) == 0);
}

#[test]
fn publication_rejects_a_symlinked_destination_directory() {
    let (directory, storage) = flat_storage_fixture();
    let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");
    let nar_dir = storage.layout.nar_dir();
    let real_nar_dir = directory.path().join("nar-real");
    let external = directory.path().join("external");
    let external_nar = external.join(format!("{NAR_ID}.nar"));
    fs::rename(&nar_dir, &real_nar_dir).expect("move real NAR directory");
    fs::create_dir(&external).expect("create external directory");
    fs::write(&external_nar, b"must not be compared").expect("write external NAR");
    symlink(&external, &nar_dir).expect("create NAR directory symlink");

    assert!(
        storage
            .publish(
                PublishTarget::Nar(NarFileName::raw(nar)),
                Cursor::new(b"must not be compared"),
            )
            .is_err()
    );
    assert_eq!(
        fs::read(&external_nar).expect("read external NAR"),
        b"must not be compared"
    );
}

#[test]
fn reconciliation_rejects_a_symlinked_nar_directory() {
    let (directory, storage) = flat_storage_fixture();
    let nar_dir = storage.layout.nar_dir();
    let real_nar_dir = directory.path().join("nar-real");
    let external = directory.path().join("external");
    fs::rename(&nar_dir, &real_nar_dir).expect("move real NAR directory");
    fs::create_dir(&external).expect("create external directory");
    fs::write(
        external.join("0li9rfm1hh9f00632vd0m0ihhnmwn4yvqvwcvkrfbi47da5a80nl.nar"),
        b"external",
    )
    .expect("write external NAR");
    symlink(&external, &nar_dir).expect("create NAR directory symlink");

    assert!(
        storage
            .reconcile(
                NonZeroUsize::new(32).expect("non-zero limit"),
                SystemTime::now()
            )
            .is_err()
    );
}

#[test]
fn delete_rejects_a_symlinked_narinfo() {
    let (directory, storage) = flat_storage_fixture();
    let store = StoreHash::parse(STORE_HASH).expect("valid store hash");
    let target = directory.path().join("external-narinfo");
    let link = directory.path().join(format!("{STORE_HASH}.narinfo"));
    fs::write(&target, b"external narinfo").expect("write external narinfo");
    symlink(&target, &link).expect("create narinfo symlink");

    assert!(storage.delete_narinfo(&store).is_err());
    assert!(link.exists());
    assert_eq!(
        fs::read(&target).expect("read external narinfo"),
        b"external narinfo"
    );
}

#[test]
fn recovery_marker_distinguishes_clean_and_interrupted_publication() {
    let (_directory, storage) = flat_storage_fixture();
    let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");

    assert!(
        !storage
            .recovery_required()
            .expect("inspect clean recovery marker")
    );
    assert!(
        storage
            .publish_nar_fault(
                &nar,
                Cursor::new(b"nar bytes"),
                PublishBoundary::AfterTempCreate
            )
            .is_err()
    );
    assert!(
        !storage
            .recovery_required()
            .expect("a handled stream failure is completely cleaned up")
    );
    drop(
        storage
            .recovery
            .begin(Path::new("nar/.tmp/nar-interrupted.part"))
            .unwrap(),
    );
    assert!(
        storage
            .recovery_required()
            .expect("an interrupted operation retains its journal")
    );
}

#[test]
fn recovery_cleans_incomplete_publication_transactions() {
    let (directory, storage) = flat_storage_fixture();
    let trusted_keys = directory.path().join("trusted-public-keys");
    let temporary = directory.path().join(".tmp/cache-info-recovery.part");
    let nar_temporary = directory.path().join("nar/.tmp/nar-recovery.part");
    private_file(&trusted_keys, b"").expect("create trusted key file");
    fs::write(&temporary, b"partial publication").expect("create interrupted temporary file");
    fs::write(&nar_temporary, b"partial NAR publication")
        .expect("create interrupted NAR temporary file");
    storage
        .recovery
        .begin(Path::new(".tmp/cache-info-recovery.part"))
        .expect("record interrupted cache-info publication");
    storage
        .recovery
        .begin(Path::new("nar/.tmp/nar-recovery.part"))
        .expect("record interrupted NAR publication");

    assert!(storage.recovery_required().expect("inspect recovery state"));
    storage
        .finish_recovery()
        .expect("finish interrupted publication recovery");

    assert!(!temporary.exists());
    assert!(!nar_temporary.exists());
    assert!(directory_entry_count(directory.path().join(".narjar-transactions")) == 0);
    assert!(!storage.recovery_required().expect("inspect clean state"));
}

#[test]
fn recovery_discards_abandoned_transaction_drafts_before_parsing_records() {
    check_abandoned_transaction_draft_recovery(|_| Ok(()));
}

fn check_abandoned_transaction_draft_recovery(prepare_draft: impl FnOnce(&Path) -> io::Result<()>) {
    let (directory, storage) = flat_storage_fixture();
    let temporary = directory.path().join(".tmp/abandoned-draft.part");
    fs::write(&temporary, b"incomplete publication").expect("create publication temp");
    drop(
        storage
            .recovery
            .begin(Path::new(".tmp/abandoned-draft.part"))
            .expect("record interrupted publication"),
    );

    let transaction_directory = directory.path().join(".narjar-transactions");
    let record_name = fs::read_dir(&transaction_directory)
        .expect("read transaction directory")
        .next()
        .expect("transaction record exists")
        .expect("read transaction entry")
        .file_name();
    let abandoned_draft = transaction_directory.join(format!(
        "{}.next-0000000000000001",
        record_name.to_string_lossy()
    ));
    fs::write(&abandoned_draft, b"partial state=")
        .expect("simulate process termination during draft write");
    prepare_draft(&abandoned_draft).expect("prepare abandoned draft fixture");

    storage
        .finish_recovery()
        .expect("abandoned draft is not an authoritative transaction");

    assert!(
        !temporary.exists(),
        "authoritative record recovers its temp"
    );
    assert!(
        !abandoned_draft.exists(),
        "recovery removes the abandoned draft"
    );
    assert!(
        directory_entry_count(&transaction_directory) == 0,
        "recovery leaves no transaction entries"
    );
}

#[test]
fn recovery_handles_the_initial_record_hard_link_before_draft_unlink() {
    let (directory, storage) = flat_storage_fixture();
    let temporary = directory.path().join(".tmp/initial-link-window.part");
    fs::write(&temporary, b"interrupted publication").expect("create publication temp");
    drop(
        storage
            .recovery
            .begin(Path::new(".tmp/initial-link-window.part"))
            .expect("record interrupted publication"),
    );

    let transaction_directory = directory.path().join(".narjar-transactions");
    let record_path = fs::read_dir(&transaction_directory)
        .expect("read transaction directory")
        .next()
        .expect("transaction record exists")
        .expect("read transaction entry")
        .path();
    let draft_path = transaction_directory.join(format!(
        "{}.next-0000000000000002",
        record_path
            .file_name()
            .expect("record filename")
            .to_string_lossy()
    ));
    fs::hard_link(&record_path, &draft_path).expect("simulate crash after hard-link install");

    storage
        .finish_recovery()
        .expect("recovery handles the complete linked record and its draft");

    assert!(
        !temporary.exists(),
        "the authoritative record recovers its temp"
    );
    assert!(
        !draft_path.exists(),
        "recovery removes the leftover draft link"
    );
    assert!(
        directory_entry_count(&transaction_directory) == 0,
        "recovery leaves no transaction entries"
    );
}

#[test]
fn known_publication_destinations_reject_invalid_paths() {
    use super::location::StorePath;

    assert!(
        PublishTarget::CacheInfo
            .destination()
            .validate_path()
            .is_ok()
    );
    for path in [
        StorePath::Root("../outside".into()),
        StorePath::Root("unknown/object".into()),
        StorePath::Nar("..".into()),
    ] {
        let mut destination = PublishTarget::CacheInfo.destination();
        destination.path = path;
        assert!(
            destination.validate_path().is_err(),
            "known destination paths must be validated before record publication"
        );
    }
}

#[test]
fn recovery_requires_published_transaction_destinations() {
    let (directory, storage) = flat_storage_fixture();
    fs::write(
        directory.path().join("nix-cache-info"),
        b"Cache-Control: max-age=1\n",
    )
    .expect("create published destination");

    let mut transaction = storage
        .recovery
        .begin(Path::new(".tmp/published-recovery.part"))
        .expect("record publication");
    transaction
        .transition(super::recovery::PublicationState::Streaming)
        .expect("streaming transition");
    transaction
        .transition(super::recovery::PublicationState::Validated)
        .expect("validation transition");
    transaction
        .transition(super::recovery::PublicationState::Linked(
            super::location::StorePath::parse(Path::new("nix-cache-info")).unwrap(),
        ))
        .expect("linked transition");
    drop(transaction);

    storage
        .finish_recovery()
        .expect("published destination should make recovery safe");
    assert!(!storage.recovery_required().expect("inspect recovery state"));
}

#[test]
fn recovery_keeps_evidence_when_published_destination_is_missing() {
    let (_directory, storage) = flat_storage_fixture();
    let mut transaction = storage
        .recovery
        .begin(Path::new(".tmp/missing-destination.part"))
        .expect("record publication");
    transaction
        .transition(super::recovery::PublicationState::Streaming)
        .expect("streaming transition");
    transaction
        .transition(super::recovery::PublicationState::Validated)
        .expect("validation transition");
    transaction
        .transition(super::recovery::PublicationState::Published(
            super::location::StorePath::parse(Path::new("nix-cache-info")).unwrap(),
        ))
        .expect("published transition");
    drop(transaction);

    std::assert_matches!(
        storage.finish_recovery(),
        Err(StorageError::Io(error)) if error.kind() == io::ErrorKind::NotFound
    );
    assert!(
        storage
            .recovery_required()
            .expect("inspect recovery evidence")
    );
}

#[test]
fn text_publication_records_are_rejected_without_removing_their_files() {
    for state in ["linked", "published"] {
        let (directory, storage) = flat_storage_fixture();
        let trusted_keys = directory.path().join("trusted-public-keys");
        let temporary = directory.path().join(format!(".tmp/legacy-{state}.part"));
        let record = directory
            .path()
            .join(format!(".narjar-transactions/publish-legacy-{state}.txn"));
        private_file(&trusted_keys, b"").expect("create trusted key file");
        fs::write(&temporary, b"legacy temporary publication")
            .expect("create legacy temporary publication");
        fs::write(
            &record,
            format!("state={state}\npath=.tmp/legacy-{state}.part\n"),
        )
        .expect("create legacy transaction record");
        make_private_file(&record).expect("make legacy record private");

        assert!(
            storage.finish_recovery().is_err(),
            "only versioned binary records are accepted"
        );
        assert!(
            temporary.exists(),
            "invalid evidence must not remove a temporary file"
        );
        assert!(record.exists(), "retain rejected evidence");
    }
}

#[test]
fn current_terminal_publication_transactions_still_require_destinations() {
    let (directory, storage) = flat_storage_fixture();
    let temporary = directory.path().join(".tmp/missing-field.part");
    let record = directory
        .path()
        .join(".narjar-transactions/publish-missing-field.txn");
    fs::write(&temporary, b"temporary publication").expect("create temporary publication");
    fs::write(
        &record,
        postcard::to_allocvec(&(0_u8, ".tmp/missing-field.part", 4_u8, "")).unwrap(),
    )
    .expect("create incomplete current transaction record");
    make_private_file(&record).expect("make incomplete record private");

    assert!(storage.finish_recovery().is_err());
    assert!(temporary.exists());
    assert!(record.exists());
}

#[test]
fn recovery_records_publish_state_before_each_fault_boundary() {
    use super::recovery::{PublicationState, TransactionRecord, parse_transaction};
    for (boundary, expected_state) in [
        (PublishBoundary::BeforeTempCreate, PublicationState::Staging),
        (
            PublishBoundary::AfterTempCreate,
            PublicationState::Streaming,
        ),
        (PublishBoundary::AfterStream, PublicationState::Streaming),
        (PublishBoundary::AfterTempSync, PublicationState::Streaming),
        (
            PublishBoundary::BeforeFinalLink,
            PublicationState::Validated,
        ),
        (
            PublishBoundary::BeforeParentSync,
            PublicationState::Linked(
                super::location::StorePath::parse(Path::new(&format!("nar/{NAR_ID}.nar"))).unwrap(),
            ),
        ),
    ] {
        let (directory, storage) = flat_storage_fixture();
        let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");

        let mut observed = None;
        let result = storage.publish_with(
            PublishTarget::Nar(NarFileName::raw(nar)),
            Cursor::new(b"nar bytes"),
            |current| {
                if current == boundary {
                    let mut records = fs::read_dir(directory.path().join(".narjar-transactions"))?;
                    let record = records
                        .next()
                        .expect("publication is journaled before the fault")?;
                    assert!(
                        records.next().is_none(),
                        "one authoritative transaction record"
                    );
                    let TransactionRecord::V1 { state, .. } =
                        parse_transaction(&fs::read(record.path())?)?;
                    observed = Some(state);
                    return Err(io::Error::other("injected publication failure").into());
                }
                Ok(())
            },
        );
        assert!(result.is_err(), "{boundary:?} unexpectedly succeeded");
        assert_eq!(
            observed,
            Some(expected_state),
            "journal state at {boundary:?}"
        );
        assert_eq!(
            transaction_record_count(&storage),
            0,
            "handled failure at {boundary:?} is cleaned up"
        );
    }
}

#[test]
fn malformed_publication_transaction_blocks_recovery() {
    let (directory, storage) = flat_storage_fixture();
    let trusted_keys = directory.path().join("trusted-public-keys");
    let record = directory
        .path()
        .join(".narjar-transactions/publish-malformed.txn");
    private_file(&trusted_keys, b"").expect("create trusted key file");
    fs::write(&record, b"/outside/recovery.part\n").expect("create malformed record");
    make_private_file(&record).expect("make malformed record private");

    assert!(storage.recovery_required().expect("inspect recovery state"));
    assert!(storage.finish_recovery().is_err());
    assert!(record.exists(), "failed recovery must retain its evidence");
}

#[test]
fn malformed_publication_transaction_destination_blocks_recovery() {
    let (directory, storage) = flat_storage_fixture();
    let trusted_keys = directory.path().join("trusted-public-keys");
    let temporary = directory.path().join(".tmp/malformed-destination.part");
    let record = directory
        .path()
        .join(".narjar-transactions/publish-malformed-destination.txn");
    private_file(&trusted_keys, b"").expect("create trusted key file");
    fs::write(&temporary, b"temporary").expect("create temporary publication");
    fs::write(
        &record,
        postcard::to_allocvec(&(0_u8, ".tmp/malformed-destination.part", 3_u8, "../outside"))
            .unwrap(),
    )
    .expect("create malformed destination record");
    make_private_file(&record).expect("make malformed record private");

    assert!(storage.finish_recovery().is_err());
    assert!(record.exists(), "failed recovery must retain its evidence");
    assert!(
        temporary.exists(),
        "failed recovery must not remove the temporary publication"
    );
}

#[test]
fn unknown_publication_transaction_state_blocks_recovery() {
    let (directory, storage) = flat_storage_fixture();
    let trusted_keys = directory.path().join("trusted-public-keys");
    let temporary = directory.path().join(".tmp/unknown-state.part");
    let record = directory
        .path()
        .join(".narjar-transactions/publish-unknown-state.txn");
    private_file(&trusted_keys, b"").expect("create trusted key file");
    fs::write(&temporary, b"temporary").expect("create temporary publication");
    fs::write(
        &record,
        postcard::to_allocvec(&(0_u8, ".tmp/unknown-state.part", 5_u8)).unwrap(),
    )
    .expect("create unknown-state record");
    make_private_file(&record).expect("make unknown-state record private");

    assert!(storage.finish_recovery().is_err());
    assert!(record.exists(), "unknown state must retain its evidence");
    assert!(
        temporary.exists(),
        "failed recovery must not remove its temp"
    );
}

#[test]
fn publication_is_immutable_idempotent_and_pair_gated() {
    let (_directory, storage) = flat_storage_fixture();
    let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");
    let store = StoreHash::parse(STORE_HASH).expect("valid store hash");

    assert_eq!(
        storage
            .publish(
                PublishTarget::Nar(NarFileName::raw(nar)),
                Cursor::new(b"nar bytes"),
            )
            .expect("publish NAR"),
        PublishOutcome::Created
    );
    assert_eq!(
        storage
            .publish(
                PublishTarget::Nar(NarFileName::raw(nar)),
                Cursor::new(b"nar bytes"),
            )
            .expect("retry identical NAR"),
        PublishOutcome::Identical
    );
    std::assert_matches!(
        storage.publish(
            PublishTarget::Nar(NarFileName::raw(nar)),
            Cursor::new(b"different"),
        ),
        Err(StorageError::Conflict)
    );
    assert!(storage.open_narinfo(&store).unwrap().is_none());

    assert_eq!(
        storage
            .publish_narinfo_unchecked(&store, nar, Cursor::new(b"narinfo bytes"))
            .expect("publish narinfo"),
        PublishOutcome::Created
    );
    assert_eq!(
        storage
            .publish_narinfo_unchecked(&store, nar, Cursor::new(b"narinfo bytes"))
            .expect("retry identical narinfo"),
        PublishOutcome::Identical
    );
    std::assert_matches!(
        storage.publish_narinfo_unchecked(&store, nar, Cursor::new(b"different")),
        Err(StorageError::Conflict)
    );

    let mut nar_file = storage
        .open_nar(NarFileName::raw(nar))
        .expect("open durable NAR")
        .expect("NAR should be visible");
    let mut narinfo_file = storage
        .open_narinfo(&store)
        .expect("open durable narinfo")
        .expect("narinfo should be visible");
    let mut nar_bytes = Vec::new();
    let mut narinfo_bytes = Vec::new();
    nar_file.read_to_end(&mut nar_bytes).expect("read NAR");
    narinfo_file
        .read_to_end(&mut narinfo_bytes)
        .expect("read narinfo");
    assert_eq!(nar_bytes, b"nar bytes");
    assert_eq!(narinfo_bytes, b"narinfo bytes");
    assert!(
        directory_entry_count(storage.layout().temp_dir()) == 0,
        "completed attempts must not leave temporary files"
    );
}

#[test]
fn narinfo_publication_is_idempotent_for_matching_logical_claims() {
    let (_directory, storage) = flat_storage_fixture();
    let store = StoreHash::parse(STORE_HASH).expect("valid store hash");
    let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");
    let identity = NarIdentity::new(nar, NarSize::new(11));
    let claims = NarInfoClaims::new(
        format!("/nix/store/{STORE_HASH}-sample"),
        Vec::new(),
        identity,
    )
    .expect("valid narinfo claims");
    let existing = format!(
        "StorePath: /nix/store/{STORE_HASH}-sample\n\
         URL: nar/{NAR_ID}.nar\n\
         Compression: none\n\
         FileHash: sha256:{NAR_ID}\n\
         FileSize: 11\n\
         NarHash: sha256:{NAR_ID}\n\
         NarSize: 11\n\
         References: \n"
    );
    storage
        .publish(
            PublishTarget::NarInfo(&store),
            Cursor::new(existing.as_bytes()),
        )
        .expect("publish existing narinfo");

    let incoming = format!("{existing}Sig: another-key:signature\n").into_bytes();
    assert_eq!(
        storage
            .publish_narinfo_with_claims(&claims, incoming)
            .expect("matching claims should make publication idempotent"),
        PublishOutcome::Identical
    );
    assert_eq!(transaction_record_count(&storage), 0);
    assert!(!storage.recovery_required().unwrap());
}

#[test]
fn canonical_binding_waits_for_a_publisher_that_rolls_back_its_visible_nar() {
    let (_directory, storage) = flat_storage_fixture();
    let storage = Arc::new(storage);
    let raw = b"a fully written NAR is not yet a durable publication";
    let identity = NarIdentity::new(
        NarHash::from_digest(Sha256::digest(raw).into()),
        NarSize::new(raw.len() as u64),
    );
    let name = NarFileName::raw(identity.hash());
    let (linked_tx, linked_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let publisher = {
        let storage = Arc::clone(&storage);
        std::thread::spawn(move || {
            storage.publish_with(PublishTarget::Nar(name), Cursor::new(raw), |boundary| {
                if boundary == PublishBoundary::BeforeParentSync {
                    linked_tx
                        .send(())
                        .expect("the NAR is visible but not durable");
                    release_rx.recv().expect("release the failing publisher");
                    return Err(io::Error::other("injected parent sync failure").into());
                }
                Ok(())
            })
        })
    };
    linked_rx.recv().expect("wait for the visible NAR");
    let destination = PublishTarget::Nar(name).destination();
    let publication_lock = storage.destination_lock(storage.destination_key(&destination));
    let (result_tx, result_rx) = mpsc::channel();
    let binding = {
        let storage = Arc::clone(&storage);
        std::thread::spawn(move || {
            let result = storage
                .open_verified_canonical_nar(NarRepresentation::Raw(identity))
                .map(|_| ());
            result_tx.send(result).expect("send the binding result");
        })
    };
    let premature_binding =
        wait_for_destination_lock_contender_or_result(&publication_lock, &result_rx);
    release_tx.send(()).expect("allow the NAR rollback");
    assert!(publisher.join().expect("join the publisher").is_err());
    let result = premature_binding.unwrap_or_else(|| result_rx.recv().expect("binding result"));
    binding.join().expect("join canonical binding");

    assert!(
        matches!(result, Err(StorageError::MissingNar)),
        "narinfo binding must not retain a NAR removed by its failing publisher: {result:?}"
    );
    assert!(!storage.layout().nar_path(identity.hash()).exists());
}

// The publisher and this observer each own one lock reference. A third means
// the contender reached the same lock; an early result exposes a bypass.
// Waiting on that event, rather than a fixed delay, keeps the race controlled.
fn wait_for_destination_lock_contender_or_result<T>(
    lock: &Arc<Mutex<()>>,
    result: &mpsc::Receiver<T>,
) -> Option<T> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match result.try_recv() {
            Ok(result) => return Some(result),
            Err(mpsc::TryRecvError::Empty) => {}
            Err(mpsc::TryRecvError::Disconnected) => panic!("contender disconnected"),
        }
        if Arc::strong_count(lock) >= 3 {
            return None;
        }
        assert!(
            Instant::now() < deadline,
            "contender never reached publication"
        );
        std::thread::yield_now();
    }
}

#[test]
fn identical_nar_retry_cannot_succeed_when_its_directory_sync_fails() {
    let (_directory, storage) = flat_storage_fixture();
    let identity = store_raw_nar(&storage, b"retry the same immutable NAR");
    let result = storage.publish_nar_fault(
        &identity.hash(),
        Cursor::new(b"retry the same immutable NAR"),
        PublishBoundary::BeforeParentSync,
    );

    assert!(
        result.is_err(),
        "identical success must complete the durability barrier"
    );
    assert!(
        storage.layout().nar_path(identity.hash()).exists(),
        "a failed retry must not remove the existing immutable object"
    );
    assert_eq!(
        storage
            .publish(
                PublishTarget::Nar(NarFileName::raw(identity.hash())),
                Cursor::new(b"retry the same immutable NAR")
            )
            .expect("a retry with a working barrier succeeds"),
        PublishOutcome::Identical
    );
}

#[test]
fn failed_linked_journal_update_rolls_back_its_new_payload() {
    let (_directory, storage) = flat_storage_fixture();
    let nar = NarHash::parse(NAR_ID).unwrap();
    let result = storage.publish_with(
        PublishTarget::Nar(NarFileName::raw(nar)),
        Cursor::new(b"NAR bytes"),
        |boundary| {
            if boundary == PublishBoundary::BeforeFinalLink {
                obstruct_active_transaction_record_replacement(&storage);
            }
            Ok(())
        },
    );
    assert!(result.is_err());
    assert!(!storage.layout().nar_path(nar).exists());
    assert_eq!(storage.temporary_objects(), 0);
}

#[test]
fn failed_published_journal_update_keeps_its_durable_payload() {
    let (_directory, storage) = flat_storage_fixture();
    let nar = NarHash::parse(NAR_ID).unwrap();
    let result = storage.publish_with(
        PublishTarget::Nar(NarFileName::raw(nar)),
        Cursor::new(b"NAR bytes"),
        |boundary| {
            if boundary == PublishBoundary::BeforeParentSync {
                obstruct_active_transaction_record_replacement(&storage);
            }
            Ok(())
        },
    );
    assert!(result.is_err());
    assert_eq!(
        fs::read(storage.layout().nar_path(nar)).unwrap(),
        b"NAR bytes"
    );
    assert_eq!(storage.temporary_objects(), 0);
}

fn obstruct_active_transaction_record_replacement(storage: &Storage) {
    let entries = fs::read_dir(storage.layout().transaction_dir())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), 1, "one publication record is active");
    fs::remove_file(&entries[0]).unwrap();
    fs::create_dir(&entries[0]).unwrap();
}

#[test]
fn failed_publisher_cannot_invalidate_concurrent_identical_success() {
    let directory = TestDir::new();
    let storage = Arc::new(initialize_storage(directory.path()).expect("initialize storage"));
    let (linked_tx, linked_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    let winner = {
        let storage = Arc::clone(&storage);
        std::thread::spawn(move || {
            let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");
            storage.publish_with(
                PublishTarget::Nar(NarFileName::raw(nar)),
                Cursor::new(b"nar bytes"),
                |boundary| {
                    if boundary == PublishBoundary::BeforeParentSync {
                        linked_tx.send(()).expect("signal linked destination");
                        release_rx.recv().expect("release failing publisher");
                        return Err(io::Error::other("injected parent sync failure").into());
                    }
                    Ok(())
                },
            )
        })
    };

    linked_rx.recv().expect("wait for linked destination");
    let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");
    let destination = PublishTarget::Nar(NarFileName::raw(nar)).destination();
    let publication_lock = storage.destination_lock(storage.destination_key(&destination));
    let (started_tx, started_rx) = mpsc::channel();
    let (outcome_tx, outcome_rx) = mpsc::channel();
    let contender = {
        let storage = Arc::clone(&storage);
        std::thread::spawn(move || {
            let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");
            started_tx.send(()).expect("signal contender start");
            let outcome = storage.publish(
                PublishTarget::Nar(NarFileName::raw(nar)),
                Cursor::new(b"nar bytes"),
            );
            outcome_tx.send(outcome).expect("send contender outcome");
        })
    };

    started_rx.recv().expect("wait for contender");
    let early_outcome =
        wait_for_destination_lock_contender_or_result(&publication_lock, &outcome_rx);
    release_tx.send(()).expect("release failing publisher");

    assert!(winner.join().expect("join failing publisher").is_err());
    let outcome = match early_outcome {
        Some(outcome) => outcome,
        None => outcome_rx.recv().expect("wait for contender outcome"),
    };
    contender.join().expect("join contender");
    assert_eq!(
        outcome.expect("concurrent identical publication"),
        PublishOutcome::Created
    );

    let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");
    assert!(storage.layout().nar_path(nar).exists());
}

#[test]
fn each_failed_pre_durable_boundary_leaves_no_final_or_temp() {
    for boundary in [
        PublishBoundary::BeforeTempCreate,
        PublishBoundary::AfterTempCreate,
        PublishBoundary::AfterStream,
        PublishBoundary::AfterTempSync,
        PublishBoundary::BeforeFinalLink,
        PublishBoundary::BeforeParentSync,
    ] {
        let (_directory, storage) = flat_storage_fixture();
        let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");

        assert!(
            storage
                .publish_nar_fault(&nar, Cursor::new(b"nar bytes"), boundary)
                .is_err(),
            "{boundary:?} unexpectedly succeeded"
        );
        assert!(
            !storage.layout().nar_path(nar).exists(),
            "{boundary:?} left a final NAR"
        );
        assert!(
            directory_entry_count(storage.layout().temp_dir()) == 0,
            "{boundary:?} left a temporary file"
        );
        assert_eq!(
            directory_entry_count(storage.layout().nar_temp_dir()),
            0,
            "{boundary:?} left a temporary NAR"
        );
        assert_eq!(
            transaction_record_count(&storage),
            0,
            "{boundary:?} retained a record after completing cleanup"
        );
        assert!(!storage.recovery_required().unwrap());
    }
}

#[test]
fn response_loss_after_parent_sync_is_visible_and_idempotent() {
    let (directory, storage) = flat_storage_fixture();
    let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");
    let store = StoreHash::parse(STORE_HASH).expect("valid store hash");

    assert!(
        storage
            .publish_nar_fault(
                &nar,
                Cursor::new(b"nar bytes"),
                PublishBoundary::AfterParentSync,
            )
            .is_err()
    );
    assert_eq!(
        directory_entry_count(directory.path().join(".narjar-transactions")),
        0,
        "durable response loss must complete its transaction record"
    );
    assert_eq!(
        storage
            .publish(
                PublishTarget::Nar(NarFileName::raw(nar)),
                Cursor::new(b"nar bytes"),
            )
            .expect("retry durable NAR"),
        PublishOutcome::Identical
    );

    assert!(
        storage
            .publish_narinfo_fault(
                &store,
                nar,
                Cursor::new(b"narinfo bytes"),
                PublishBoundary::AfterParentSync,
            )
            .is_err()
    );
    assert!(storage.open_narinfo(&store).unwrap().is_some());
    assert!(storage.open_nar(NarFileName::raw(nar)).unwrap().is_some());
    assert_eq!(
        storage
            .publish_narinfo_unchecked(&store, nar, Cursor::new(b"narinfo bytes"))
            .expect("retry durable narinfo"),
        PublishOutcome::Identical
    );
}

#[test]
fn stream_resource_failures_leave_no_false_publication_state() {
    for raw_error in [
        InjectedIoFailure::ReadFailure.code(),
        InjectedIoFailure::NoSpace.code(),
    ] {
        let (_directory, storage) = flat_storage_fixture();
        let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");

        let error = storage
            .publish(
                PublishTarget::Nar(NarFileName::raw(nar)),
                BrokenReader::new(raw_error),
            )
            .expect_err("stream failure must reject publication");
        let StorageError::Io(error) = error else {
            panic!("stream failure returned a non-I/O error");
        };
        assert_eq!(error.raw_os_error(), Some(raw_error));
        assert!(!storage.layout().nar_path(nar).exists());
        assert!(directory_entry_count(storage.layout().temp_dir()) == 0);
    }
}

#[test]
fn destination_capacity_rejects_inode_exhaustion() {
    let space = StorageCapacity {
        total_bytes: u64::MAX,
        available_bytes: u64::MAX,
        inodes: crate::cache::storage::InodeCapacity::Measured {
            total: u64::MAX,
            available: 0,
        },
        read_only: false,
    };

    std::assert_matches!(
        space.required_capacity(1),
        Err(StorageError::InsufficientInodes)
    );
}

#[test]
fn staging_capacity_without_inode_counts_preserves_byte_and_read_only_checks() {
    let space = StorageCapacity {
        total_bytes: 100,
        available_bytes: 100,
        inodes: super::InodeCapacity::NotReported,
        read_only: false,
    };
    let budget = Arc::new(Mutex::new(Default::default()));
    let reservation = reserve_staging_bytes_for_test(&budget, 10, 90, || Ok(space))
        .expect("unknown inode counts must not pretend the filesystem is exhausted");
    assert_eq!(budget.lock().unwrap().outstanding_bytes(), 90);
    std::assert_matches!(
        reserve_staging_bytes_for_test(&budget, 10, 1, || Ok(space)),
        Err(StorageError::InsufficientSpace)
    );
    drop(reservation);
    assert_eq!(budget.lock().unwrap().outstanding_bytes(), 0);
    let read_only = StorageCapacity {
        read_only: true,
        ..space
    };
    let error = reserve_staging_bytes_for_test(&budget, 10, 1, || Ok(read_only))
        .expect_err("unknown inode counts do not make a read-only destination writable");
    assert!(
        matches!(error, StorageError::Io(error) if error.kind() == io::ErrorKind::ReadOnlyFilesystem)
    );
    assert_eq!(budget.lock().unwrap().outstanding_bytes(), 0);
}

#[test]
fn read_only_filesystems_are_not_ready() {
    let space = StorageCapacity {
        total_bytes: u64::MAX,
        available_bytes: u64::MAX,
        inodes: crate::cache::storage::InodeCapacity::Measured {
            total: u64::MAX,
            available: u64::MAX,
        },
        read_only: true,
    };

    std::assert_matches!(
        space.required_capacity(1),
        Err(StorageError::Io(error)) if error.kind() == io::ErrorKind::ReadOnlyFilesystem
    );
}

#[test]
fn capacity_errors_have_stable_categories() {
    assert_eq!(
        capacity_error_kind(&io::Error::from_raw_os_error(
            InjectedIoFailure::NoSpace.code()
        )),
        CapacityErrorKind::NoSpace
    );
    assert_eq!(
        capacity_error_kind(&io::Error::from_raw_os_error(
            InjectedIoFailure::QuotaExceeded.code()
        )),
        CapacityErrorKind::Quota
    );
    assert_eq!(
        capacity_error_kind(&io::Error::from_raw_os_error(
            InjectedIoFailure::ReadOnly.code()
        )),
        CapacityErrorKind::ReadOnly
    );
    for raw_error in [0, -1, 4096, i32::MIN, i32::MAX] {
        assert_eq!(
            capacity_error_kind(&io::Error::from_raw_os_error(raw_error)),
            CapacityErrorKind::Other
        );
    }
}

#[test]
fn staging_reservations_are_bounded_and_released() {
    let reservations = Arc::new(Mutex::new(Default::default()));
    let space = StorageCapacity {
        total_bytes: 100,
        available_bytes: 100,
        inodes: crate::cache::storage::InodeCapacity::Measured {
            total: 2,
            available: 2,
        },
        read_only: false,
    };
    let min_free_bytes = 10;
    let first = reserve_staging_bytes_for_test(&reservations, min_free_bytes, 90, || Ok(space))
        .expect("first reservation should fit");
    assert!(
        reserve_staging_bytes_for_test(&reservations, min_free_bytes, 1, || Ok(space)).is_err(),
        "reservations must not exceed available bytes after the free-space reserve"
    );

    drop(first);
    reserve_staging_bytes_for_test(&reservations, min_free_bytes, 1, || Ok(space))
        .expect("released staging capacity should be reusable");
}

#[test]
fn staging_admission_rejects_read_only_and_inode_exhausted_filesystems() {
    let read_only = StorageCapacity {
        total_bytes: 100,
        available_bytes: 100,
        inodes: crate::cache::storage::InodeCapacity::Measured {
            total: 2,
            available: 2,
        },
        read_only: true,
    };
    let inode_exhausted = StorageCapacity {
        total_bytes: 100,
        available_bytes: 100,
        inodes: crate::cache::storage::InodeCapacity::Measured {
            total: 2,
            available: 0,
        },
        read_only: false,
    };

    for (space, expected) in [
        (read_only, super::StorageReadiness::ReadOnly),
        (inode_exhausted, super::StorageReadiness::NoInodes),
    ] {
        let reservations = Arc::new(Mutex::new(Default::default()));
        let error = reserve_staging_bytes_for_test(&reservations, 10, 1, || Ok(space))
            .expect_err("staging admission must retain all filesystem capability checks");
        match expected {
            super::StorageReadiness::ReadOnly => std::assert_matches!(
                error, StorageError::Io(error) if error.kind() == io::ErrorKind::ReadOnlyFilesystem
            ),
            super::StorageReadiness::NoInodes => {
                std::assert_matches!(error, StorageError::InsufficientInodes)
            }
            _ => panic!("test fixture must describe a capacity failure"),
        }
        assert_eq!(super::StorageReadiness::from_capacity(space, 10), expected);
        assert_eq!(
            reservations.lock().unwrap().outstanding_bytes(),
            0,
            "rejected admission must not consume budget"
        );
    }
}

#[test]
fn staging_reservation_growth_is_atomic_and_monotonic() {
    let directory = TestDir::new();
    let directory_file = open_directory(directory.path()).unwrap();
    let reservations = Arc::new(Mutex::new(Default::default()));
    let mut reservation = super::publication::StagingReservation::empty(reservations.clone());

    reservation
        .grow_to(&directory_file, 10, 64)
        .expect("first growth should fit");
    assert_eq!(reservation.reserved_bytes(), 64);
    assert_eq!(reservations.lock().unwrap().outstanding_bytes(), 64);

    reservation
        .grow_to(&directory_file, 10, 32)
        .expect("smaller growth should be a no-op");
    assert_eq!(reservation.reserved_bytes(), 64);
    assert_eq!(reservations.lock().unwrap().outstanding_bytes(), 64);

    assert!(reservation.grow_to(&directory_file, u64::MAX, 100).is_err());
    assert_eq!(reservation.reserved_bytes(), 64);
    assert_eq!(reservations.lock().unwrap().outstanding_bytes(), 64);
}

#[test]
fn materialized_staging_bytes_are_not_counted_against_free_space() {
    let directory = TestDir::new();
    let directory_file = open_directory(directory.path()).unwrap();
    let reservations = Arc::new(Mutex::new(Default::default()));
    let mut first = super::publication::StagingReservation::empty(reservations.clone());

    first
        .grow_to(&directory_file, 10, 64)
        .expect("the first staging chunk should fit");
    first.record_materialized_bytes(64);
    assert_eq!(reservations.lock().unwrap().outstanding_bytes(), 0);

    let mut second = super::publication::StagingReservation::empty(reservations.clone());
    second
        .grow_to(&directory_file, 10, 64)
        .expect("the next chunk should be checked only against remaining free space");
    assert_eq!(reservations.lock().unwrap().outstanding_bytes(), 64);
}

struct BrokenReader {
    raw_error: i32,
    returned_prefix: bool,
}

impl BrokenReader {
    fn new(raw_error: i32) -> Self {
        Self {
            raw_error,
            returned_prefix: false,
        }
    }
}

impl Read for BrokenReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.returned_prefix {
            return Err(io::Error::from_raw_os_error(self.raw_error));
        }

        self.returned_prefix = true;
        buffer[..3].copy_from_slice(b"nar");
        Ok(3)
    }
}

struct BlockingReader {
    started: Option<mpsc::Sender<()>>,
    release: mpsc::Receiver<()>,
    returned_bytes: bool,
}

impl Read for BlockingReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.returned_bytes {
            return Ok(0);
        }

        self.started
            .take()
            .expect("blocking reader only starts once")
            .send(())
            .expect("signal blocked publication");
        self.release.recv().expect("release blocked publication");
        buffer[..3].copy_from_slice(b"nar");
        self.returned_bytes = true;
        Ok(3)
    }
}

#[test]
fn independent_publications_do_not_wait_for_another_body() {
    let directory = TestDir::new();
    let storage = Arc::new(initialize_storage(directory.path()).expect("initialize storage"));
    let first = NarHash::parse(NAR_ID).expect("valid first NAR hash");
    let second = NarHash::parse(&"1".repeat(52)).expect("valid second NAR hash");
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    let publisher = {
        let storage = Arc::clone(&storage);
        std::thread::spawn(move || {
            storage.publish_with(
                PublishTarget::Nar(NarFileName::raw(first)),
                BlockingReader {
                    started: Some(started_tx),
                    release: release_rx,
                    returned_bytes: false,
                },
                |_| Ok(()),
            )
        })
    };

    started_rx.recv().expect("wait for first publication body");
    let (staged_tx, staged_rx) = mpsc::channel();
    let contender = {
        let storage = Arc::clone(&storage);
        std::thread::spawn(move || {
            storage.publish_with(
                PublishTarget::Nar(NarFileName::raw(second)),
                Cursor::new(b"nar"),
                |boundary| match boundary {
                    PublishBoundary::AfterTempCreate => {
                        staged_tx
                            .send(())
                            .expect("signal second publication staged");
                        Ok(())
                    }
                    _ => Ok(()),
                },
            )
        })
    };

    let staged_while_first_body_is_blocked =
        staged_rx.recv_timeout(Duration::from_secs(30)).is_ok();
    release_tx.send(()).expect("release first publication");
    assert_eq!(
        publisher
            .join()
            .expect("join first publication")
            .expect("publish first NAR"),
        PublishOutcome::Created
    );
    assert!(
        staged_while_first_body_is_blocked,
        "second publication could not stage while the first body was blocked"
    );
    assert_eq!(
        contender
            .join()
            .expect("join second publication")
            .expect("publish second NAR"),
        PublishOutcome::Created
    );
}

#[test]
fn process_lock_is_exclusive_and_released_on_drop() {
    let directory = TestDir::new();
    let first = initialize_storage(directory.path()).expect("acquire first process lock");

    assert!(directory.path().join("lock").is_file());
    std::assert_matches!(
        initialize_storage(directory.path()),
        Err(StorageError::Locked)
    );

    drop(first);
    initialize_storage(directory.path()).expect("reacquire released process lock");
}

#[test]
fn process_lock_release_does_not_depend_on_storage_directory_handles() {
    let directory = TestDir::new();
    let first = initialize_storage(directory.path()).expect("acquire first process lock");
    let lingering_directory_handle = first.root.try_clone().expect("clone directory handle");

    drop(first);
    initialize_storage(directory.path()).expect("reacquire without waiting for directory handles");

    drop(lingering_directory_handle);
}

fn assert_lock_probe_status(path: &Path, expected: &str) {
    let output = crate::native_store::gc::test_output(
        process::Command::new(env::current_exe().expect("test executable path"))
            .args([
                "--exact",
                "cache::storage::tests::process_lock_replacement_probe",
                "--nocapture",
            ])
            .env("NARJAR_LOCK_PROBE_DATA", path)
            .env("NARJAR_LOCK_PROBE_EXPECTED", expected),
    )
    .expect("run lock probe child");
    assert!(
        output.status.success(),
        "child process should report the {expected} lease state: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("narjar-lock-probe-ran"),
        "child process must actually execute the lock probe: {}",
        String::from_utf8_lossy(&output.stdout),
    );
}

#[test]
fn process_lock_replacement_probe() {
    let Some(path) = env::var_os("NARJAR_LOCK_PROBE_DATA") else {
        return;
    };
    match env::var("NARJAR_LOCK_PROBE_EXPECTED").as_deref() {
        Ok("available") => {
            initialize_storage(Path::new(&path))
                .expect("lock should be available after lease release");
        }
        Ok("held") => std::assert_matches!(
            initialize_storage(Path::new(&path)),
            Err(StorageError::Locked)
        ),
        other => panic!("unexpected lock probe expectation: {other:?}"),
    }
    println!("narjar-lock-probe-ran");
}

#[test]
fn reconciliation_recognizes_all_initialized_storage_layout_artifacts() {
    let backends = std::iter::once(SupportedStorageBackend::FLAT)
        .chain(SupportedStorageBackend::try_from(StorageBackend::Chunked).ok());
    for backend in backends {
        let (_directory, storage) = storage_fixture(backend);
        let report = storage
            .reconcile(NonZeroUsize::new(64).unwrap(), SystemTime::now())
            .unwrap();
        assert!(
            report.entries().is_empty(),
            "normal layout artifacts are not anomalies: {:?}",
            report.entries()
        );
    }
}

#[test]
fn reconciliation_is_deterministic_bounded_and_reports_manual_changes() {
    let (directory, storage) = flat_storage_fixture();
    fs::write(directory.path().join("manual"), b"manual").expect("write manual file");
    fs::write(directory.path().join("nar/not-valid.nar"), b"bad").expect("write malformed NAR");
    fs::write(directory.path().join(".tmp/nar-manual.part"), b"temp")
        .expect("write temporary file");

    let stale_before = SystemTime::now() + Duration::from_secs(1);
    let full = storage
        .reconcile(NonZeroUsize::new(16).expect("nonzero limit"), stale_before)
        .expect("reconcile storage");
    let paths: Vec<_> = full
        .entries()
        .iter()
        .map(|entry| entry.relative_path().to_owned())
        .collect();
    assert!(paths.array_windows::<2>().all(|pair| pair[0] < pair[1]));
    assert!(full.entries().iter().any(|entry| {
        entry.relative_path() == Path::new("manual") && entry.class() == ReconcileClass::UnknownFile
    }));
    assert!(full.entries().iter().any(|entry| {
        entry.relative_path() == Path::new("nar/not-valid.nar")
            && entry.class() == ReconcileClass::InvalidFilename
    }));
    assert!(full.entries().iter().any(|entry| {
        entry.relative_path() == Path::new(".tmp/nar-manual.part")
            && entry.class() == ReconcileClass::TempStale
    }));

    let bounded = storage
        .reconcile(NonZeroUsize::new(1).expect("nonzero limit"), stale_before)
        .expect("bounded reconcile");
    assert_eq!(bounded.entries().len(), 1);
    assert!(bounded.truncated());
    assert_eq!(bounded.entries()[0].relative_path(), paths[0]);
}

#[test]
fn cleanup_removes_only_reported_stale_temps() {
    let (directory, storage) = flat_storage_fixture();
    let stale_path = directory.path().join(".tmp/nar-stale.part");
    fs::write(&stale_path, b"temp").expect("write stale temp");

    let stale_report = storage
        .reconcile(
            NonZeroUsize::new(16).expect("nonzero limit"),
            SystemTime::now() + Duration::from_secs(1),
        )
        .expect("classify stale temp");
    let stale = stale_report
        .entries()
        .iter()
        .find(|entry| entry.relative_path() == Path::new(".tmp/nar-stale.part"))
        .expect("stale temp entry");
    assert_eq!(stale.class(), ReconcileClass::TempStale);
    assert_eq!(
        storage
            .cleanup_stale_temp(stale)
            .expect("cleanup stale temp"),
        super::reconcile::CleanupOutcome::Removed
    );
    assert!(!stale_path.exists());

    let young_path = directory.path().join(".tmp/nar-young.part");
    fs::write(&young_path, b"temp").expect("write young temp");
    let young_report = storage
        .reconcile(
            NonZeroUsize::new(16).expect("nonzero limit"),
            SystemTime::now()
                .checked_sub(Duration::from_secs(1))
                .expect("past time"),
        )
        .expect("classify young temp");
    let young = young_report
        .entries()
        .iter()
        .find(|entry| entry.relative_path() == Path::new(".tmp/nar-young.part"))
        .expect("young temp entry");
    assert_eq!(young.class(), ReconcileClass::TempYoung);
    assert_eq!(
        storage.cleanup_stale_temp(young).expect("keep young temp"),
        super::reconcile::CleanupOutcome::Unchanged
    );
    assert!(young_path.exists());

    let validation_path = directory.path().join(".tmp/validation-repair.part");
    fs::write(&validation_path, b"temp").expect("write validation temp");
    let validation_report = storage
        .reconcile(
            NonZeroUsize::new(16).expect("nonzero limit"),
            SystemTime::now()
                .checked_sub(Duration::from_secs(1))
                .expect("past time"),
        )
        .expect("classify validation temp");
    let validation = validation_report
        .entries()
        .iter()
        .find(|entry| entry.relative_path() == Path::new(".tmp/validation-repair.part"))
        .expect("validation temp entry");
    assert_eq!(validation.class(), ReconcileClass::TempYoung);
    assert!(validation_path.exists());

    let egress_path = directory.path().join(".tmp/egress-receipt-stale.part");
    fs::write(&egress_path, b"temp").expect("write egress receipt temp");
    let egress_report = storage
        .reconcile(
            NonZeroUsize::new(16).expect("nonzero limit"),
            SystemTime::now() + Duration::from_secs(1),
        )
        .expect("classify egress receipt temp");
    let egress = egress_report
        .entries()
        .iter()
        .find(|entry| entry.relative_path() == Path::new(".tmp/egress-receipt-stale.part"))
        .expect("egress receipt temp entry");
    assert_eq!(egress.class(), ReconcileClass::TempStale);
    assert_eq!(
        storage
            .cleanup_stale_temp(egress)
            .expect("cleanup egress receipt temp"),
        super::reconcile::CleanupOutcome::Removed
    );
    assert!(!egress_path.exists());
}

#[test]
fn cleanup_does_not_remove_a_replaced_stale_temp() {
    let (directory, storage) = flat_storage_fixture();
    let path = directory.path().join(".tmp/nar-replaced.part");
    fs::write(&path, b"original").expect("write stale temp");

    let report = storage
        .reconcile(
            NonZeroUsize::new(16).expect("nonzero limit"),
            SystemTime::now() + Duration::from_secs(1),
        )
        .expect("classify stale temp");
    let stale = report
        .entries()
        .iter()
        .find(|entry| entry.relative_path() == Path::new(".tmp/nar-replaced.part"))
        .expect("stale temp entry");
    fs::remove_file(&path).expect("remove reported temp");
    fs::write(&path, b"replacement").expect("write replacement temp");

    assert_eq!(
        storage
            .cleanup_stale_temp(stale)
            .expect("replacement should not be removed"),
        super::reconcile::CleanupOutcome::Unchanged
    );
    assert_eq!(fs::read(&path).expect("read replacement"), b"replacement");
}

#[test]
fn safe_delete_removes_only_narinfo_and_syncs_visibility() {
    let (_directory, storage) = flat_storage_fixture();
    let nar = NarHash::parse(NAR_ID).expect("valid NAR hash");
    let store = StoreHash::parse(STORE_HASH).expect("valid store hash");
    storage
        .publish(
            PublishTarget::Nar(NarFileName::raw(nar)),
            Cursor::new(b"nar bytes"),
        )
        .expect("publish NAR");
    storage
        .publish_narinfo_unchecked(&store, nar, Cursor::new(b"narinfo bytes"))
        .expect("publish narinfo");

    assert_eq!(
        storage.delete_narinfo(&store).expect("delete narinfo"),
        super::operations::NarInfoDeletion::Deleted
    );
    assert!(storage.open_narinfo(&store).unwrap().is_none());
    assert!(storage.layout().nar_path(nar).is_file());
    assert_eq!(
        storage.delete_narinfo(&store).expect("repeat delete"),
        super::operations::NarInfoDeletion::Absent
    );
}

#[test]
fn a_committed_narinfo_keeps_a_private_publication_record_for_seven_days() {
    use std::ffi::OsStr;

    use super::{open_directory_at, open_regular_at};
    use crate::cache::filesystem::validate_private_directory;

    let (_directory, storage) = flat_storage_fixture();
    let store = StoreHash::parse(STORE_HASH).expect("valid store hash");
    let path = format!("/nix/store/{STORE_HASH}-sample");
    let claims = NarInfoClaims::new(
        path.clone(),
        Vec::new(),
        NarIdentity::new(
            NarHash::parse(NAR_ID).expect("valid NAR hash"),
            NarSize::new(11),
        ),
    )
    .expect("valid narinfo claims");
    let narinfo = format!(
        "StorePath: {path}\nURL: nar/{NAR_ID}.nar\nCompression: none\nFileHash: sha256:{NAR_ID}\nFileSize: 11\nNarHash: sha256:{NAR_ID}\nNarSize: 11\nReferences: \n"
    );
    storage
        .publish_narinfo_for(&claims, narinfo.clone().into_bytes(), Some("first-writer"))
        .expect("commit narinfo");

    let live = storage
        .publication_record(&store, SystemTime::now())
        .expect("read publication record")
        .expect("live publication");
    assert_eq!(live.store_path, path);
    assert_eq!(live.writer.as_deref(), Some("first-writer"));
    assert_eq!(
        live.nar_file.as_deref(),
        Some(format!("{NAR_ID}.nar").as_str())
    );
    assert!(live.removed_at.is_none());

    let root = storage.root_directory().expect("storage root");
    let records = open_directory_at(&root, OsStr::new(super::publication_record::DIRECTORY))
        .expect("publication record directory");
    validate_private_directory(&records).expect("record directory is private");
    let record_file = open_regular_at(&records, OsStr::new(store.as_str())).expect("record file");
    validate_private_file(&record_file).expect("record file is private");
    drop(record_file);
    drop(records);
    let names = open_directory_at(&root, OsStr::new(super::publication_record::NAR_NAMES))
        .expect("nar name index");
    validate_private_directory(&names).expect("nar name index is private");
    let nar_name = format!("{NAR_ID}.nar");
    let name_file = open_regular_at(&names, OsStr::new(&nar_name)).expect("nar name");
    validate_private_file(&name_file).expect("nar name file is private");
    drop(name_file);
    drop(names);

    let mut served = String::new();
    storage
        .open_narinfo(&store)
        .expect("open narinfo")
        .expect("narinfo is served")
        .read_to_string(&mut served)
        .expect("read served narinfo");
    assert_eq!(served, narinfo);
    assert!(!served.contains("first-writer"));

    let later = live.published_at + Duration::from_secs(30);
    storage
        .remember_publication(&store, &path, Some("clock-writer"), None, later)
        .expect("replace publication time");
    let replaced = storage
        .publication_record(&store, later)
        .expect("read replaced publication")
        .expect("replaced publication");
    assert_eq!(replaced.published_at, later);
    assert_eq!(replaced.writer.as_deref(), Some("clock-writer"));
    assert_eq!(
        replaced.nar_file.as_deref(),
        Some(format!("{NAR_ID}.nar").as_str())
    );
    assert!(replaced.removed_at.is_none());

    assert_eq!(
        storage.delete_narinfo(&store).expect("delete narinfo"),
        super::operations::NarInfoDeletion::Deleted
    );
    assert!(
        storage
            .open_narinfo(&store)
            .expect("open narinfo")
            .is_none()
    );
    let removed = storage
        .publication_record(&store, SystemTime::now())
        .expect("read removed publication")
        .expect("removed publication is retained");
    let removed_at = removed.removed_at.expect("removal time");
    assert_eq!(removed.writer.as_deref(), Some("clock-writer"));
    assert_eq!(removed.store_path, path);
    let one_day = storage
        .publication_record(&store, removed_at + Duration::from_secs(24 * 60 * 60))
        .expect("read one-day-old publication")
        .expect("one-day-old publication is retained");
    assert_eq!(one_day.store_path, path);

    storage
        .publish_narinfo_for(&claims, narinfo.into_bytes(), Some("second-writer"))
        .expect("republish narinfo");
    let republished = storage
        .publication_record(&store, SystemTime::now())
        .expect("read republished record")
        .expect("republished record");
    assert_eq!(republished.writer.as_deref(), Some("second-writer"));
    assert!(republished.removed_at.is_none());
    assert!(
        storage
            .open_narinfo(&store)
            .expect("open narinfo")
            .is_some()
    );

    storage
        .delete_narinfo(&store)
        .expect("delete republished narinfo");
    let removed_again = storage
        .publication_record(&store, SystemTime::now())
        .expect("read second removal")
        .expect("second removal is retained");
    let removed_again_at = removed_again.removed_at.expect("second removal time");
    assert!(
        storage
            .publication_record(
                &store,
                removed_again_at + Duration::from_secs(8 * 24 * 60 * 60),
            )
            .expect("read expired publication")
            .is_none()
    );
    assert!(
        storage
            .publication_record(&store, SystemTime::now())
            .expect("read after expiry")
            .is_none()
    );
    let root = storage.root_directory().expect("storage root");
    let names = open_directory_at(&root, OsStr::new(super::publication_record::NAR_NAMES))
        .expect("nar name index remains");
    assert!(
        matches!(
            open_regular_at(&names, OsStr::new(&format!("{NAR_ID}.nar"))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        ),
        "expired publication removes its nar name"
    );
}

#[test]
fn concurrent_publication_records_create_private_indexes_and_serialize_updates() {
    use std::{ffi::OsStr, sync::Barrier};

    use super::{open_directory_at, publication_record};
    use crate::cache::filesystem::validate_private_directory;

    let (_directory, storage) = flat_storage_fixture();
    let stores = (1..=8)
        .map(|value| StoreHash::parse(&format!("{value:032x}")).unwrap())
        .collect::<Vec<_>>();
    let gate = Arc::new(Barrier::new(stores.len()));

    std::thread::scope(|scope| {
        let storage = &storage;
        let writers = stores
            .iter()
            .copied()
            .map(|store| {
                let gate = Arc::clone(&gate);
                scope.spawn(move || {
                    gate.wait();
                    storage.remember_publication(
                        &store,
                        &format!("/nix/store/{}-sample", store.as_str()),
                        None,
                        Some(NarFileName::raw(NarHash::parse(NAR_ID).unwrap())),
                        SystemTime::now(),
                    )
                })
            })
            .collect::<Vec<_>>();
        for writer in writers {
            writer
                .join()
                .unwrap()
                .expect("concurrent record publication");
        }
    });

    let now = SystemTime::now();
    for store in stores {
        assert!(storage.publication_record(&store, now).unwrap().is_some());
    }
    let root = storage.root_directory().unwrap();
    for name in [publication_record::DIRECTORY, publication_record::NAR_NAMES] {
        let directory = open_directory_at(&root, OsStr::new(name)).unwrap();
        validate_private_directory(&directory).unwrap();
    }
}

#[test]
fn publication_records_do_not_block_independent_stores_during_publication() {
    use std::sync::mpsc;

    let (_directory, storage) = flat_storage_fixture();
    let store_a = StoreHash::parse(&"1".repeat(32)).unwrap();
    let store_b = StoreHash::parse(&"2".repeat(32)).unwrap();
    let store_c = StoreHash::parse(&"3".repeat(32)).unwrap();
    let now = SystemTime::now();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (read_tx, read_rx) = mpsc::channel();
    let (write_tx, write_rx) = mpsc::channel();

    let result = std::thread::scope(|scope| {
        let storage = &storage;
        let publisher = scope.spawn(move || {
            storage.remember_publication_with_checkpoint(
                &store_a,
                &format!("/nix/store/{}-first", store_a.as_str()),
                None,
                None,
                now,
                || {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                },
            )
        });
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("publisher reached checkpoint");

        scope.spawn(move || {
            let outcome = storage.publication_record(&store_b, now);
            let _ = read_tx.send(outcome);
        });
        scope.spawn(move || {
            let outcome = storage.remember_publication(
                &store_c,
                &format!("/nix/store/{}-third", store_c.as_str()),
                None,
                None,
                now,
            );
            let _ = write_tx.send(outcome);
        });

        let read_outcome = read_rx.recv_timeout(Duration::from_secs(2));
        let write_outcome = write_rx.recv_timeout(Duration::from_secs(2));
        let _ = release_tx.send(());
        let publish_outcome = publisher.join().unwrap();
        (read_outcome, write_outcome, publish_outcome)
    });

    assert!(
        result
            .0
            .expect("unrelated record lookup did not block")
            .unwrap()
            .is_none()
    );
    result
        .1
        .expect("unrelated record publication did not block")
        .expect("unrelated publication succeeded");
    result.2.expect("paused publication succeeded");
}

#[test]
fn remember_and_remove_publication_ignore_unrelated_records_while_gc_expires_them() {
    let (directory, storage) = flat_storage_fixture();
    let now = SystemTime::now();
    let eight_days = Duration::from_secs(8 * 24 * 60 * 60);
    let expired_store = StoreHash::parse(&"4".repeat(32)).unwrap();
    let active_store = StoreHash::parse(&"5".repeat(32)).unwrap();
    let expired_nar = NarFileName::raw(NarHash::from_digest([9; 32]));
    let records_dir = directory.path().join(super::publication_record::DIRECTORY);

    storage
        .remember_publication(
            &expired_store,
            &format!("/nix/store/{}-expired", expired_store.as_str()),
            None,
            Some(expired_nar),
            now - eight_days,
        )
        .unwrap();
    storage
        .note_publication_removed(&expired_store, now - eight_days)
        .unwrap();

    // An unrelated malformed record must not affect O(1) publication of active_store.
    let corrupt_store = StoreHash::parse(&"6".repeat(32)).unwrap();
    let corrupt_path = records_dir.join(corrupt_store.as_str());
    private_file(&corrupt_path, b"corrupt\n").unwrap();

    storage
        .remember_publication(
            &active_store,
            &format!("/nix/store/{}-active", active_store.as_str()),
            None,
            None,
            now,
        )
        .expect("remember_publication must not scan unrelated records");
    storage
        .note_publication_removed(&active_store, now)
        .expect("note_publication_removed must not scan unrelated records");

    assert!(
        records_dir.join(expired_store.as_str()).is_file(),
        "remember_publication and removal must not scan and unlink unrelated records"
    );

    std::fs::remove_file(&corrupt_path).unwrap();
    let trusted =
        crate::cache::narinfo::TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap())
            .unwrap();
    let options = super::gc::GcOptions {
        retention: Default::default(),
        max_bytes: None,
        target_bytes: Some(0),
        max_age: None,
        min_age: Duration::ZERO,
        protected_roots: Default::default(),
        mode: super::gc::GcMode::Apply,
        backend: StorageBackend::Flat,
    };
    super::gc::run_online(options, &storage, &trusted).unwrap();

    assert!(
        !records_dir.join(expired_store.as_str()).exists(),
        "GC apply must sweep elapsed publication records"
    );
    assert!(
        !directory
            .path()
            .join(super::publication_record::NAR_NAMES)
            .join(expired_nar.to_string())
            .exists(),
        "GC apply must sweep expired nar name index entries"
    );
    assert!(
        records_dir.join(active_store.as_str()).is_file(),
        "GC apply must keep non-expired removed publication records"
    );
}

#[test]
fn recent_fetch_failures_keep_seven_days_and_a_bounded_private_log() {
    use std::time::UNIX_EPOCH;

    use super::fetch_failure::{
        FetchFailureKind, FetchTarget, LOG_FILE, MAX_LOG_BYTES, read_recent_fetch_failures,
    };

    assert_eq!(MAX_LOG_BYTES, 1024 * 1024);
    let (directory, storage) = flat_storage_fixture();
    let store = StoreHash::parse(STORE_HASH).expect("valid store hash");
    let path = format!("/nix/store/{STORE_HASH}-sample");
    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let week = Duration::from_secs(7 * 24 * 60 * 60);
    let claims = NarInfoClaims::new(
        path.clone(),
        Vec::new(),
        NarIdentity::new(
            NarHash::parse(NAR_ID).expect("valid NAR hash"),
            NarSize::new(11),
        ),
    )
    .expect("valid narinfo claims");
    let narinfo = format!(
        "StorePath: {path}\nURL: nar/{NAR_ID}.nar\nCompression: none\nFileHash: sha256:{NAR_ID}\nFileSize: 11\nNarHash: sha256:{NAR_ID}\nNarSize: 11\nReferences: \n"
    );
    storage
        .publish_narinfo_for(&claims, narinfo.into_bytes(), Some("writer-token"))
        .expect("commit narinfo");
    let log = directory.path().join(LOG_FILE);
    let published_nar = NarFileName::raw(NarHash::parse(NAR_ID).expect("valid NAR hash"));

    let other = StoreHash::parse("11111111111111111111111111111111").expect("second store hash");
    storage
        .record_recent_fetch_failure(
            FetchFailureKind::MissingNarinfo,
            FetchTarget::NarInfo(&other),
            Some("reader-token"),
            now,
        )
        .expect("different hash");
    storage
        .record_recent_fetch_failure(
            FetchFailureKind::MissingNar,
            FetchTarget::Nar(NarFileName::raw(NarHash::from_digest([1; 32]))),
            Some("reader-token"),
            now,
        )
        .expect("unpublished nar");
    storage
        .remember_publication(
            &store,
            &path,
            None,
            None,
            now - week - Duration::from_secs(1),
        )
        .expect("backdate past seven days");
    storage
        .record_recent_fetch_failure(
            FetchFailureKind::MissingNarinfo,
            FetchTarget::NarInfo(&store),
            Some("reader-token"),
            now,
        )
        .expect("eight day publication");
    assert!(
        !log.exists(),
        "old and unpublished fetches are not recorded"
    );

    storage
        .remember_publication(&store, &path, None, None, now - week)
        .expect("backdate to exactly seven days");
    storage
        .record_recent_fetch_failure(
            FetchFailureKind::MissingNarinfo,
            FetchTarget::NarInfo(&store),
            Some("reader-aaaa"),
            now,
        )
        .expect("seven day publication");
    validate_private_file(&crate::cache::filesystem::open_regular(&log).expect("log file"))
        .expect("failure log is private");
    let kept = read_recent_fetch_failures(directory.path(), now + week).expect("read log");
    assert_eq!(kept.len(), 1);
    assert!(kept[0].contains("reader-aaaa"), "{}", kept[0]);
    assert!(kept[0].contains("\tnarinfo-miss\t"), "{}", kept[0]);
    assert!(kept[0].contains("writer-token"), "{}", kept[0]);
    assert!(
        read_recent_fetch_failures(directory.path(), now + week + Duration::from_secs(1))
            .expect("read expired log")
            .is_empty()
    );

    storage
        .remember_publication(&store, &path, Some("writer-token"), None, now)
        .expect("refresh publication");
    let one_line = fs::metadata(&log).expect("log length").len();
    storage
        .record_recent_fetch_failure_within(
            FetchFailureKind::MissingNarinfo,
            FetchTarget::NarInfo(&store),
            Some("reader-bbbb"),
            now,
            one_line,
        )
        .expect("bounded append");
    let bounded = fs::read_to_string(&log).expect("read bounded log");
    assert!(bounded.contains("reader-bbbb"), "{bounded}");
    assert!(!bounded.contains("reader-aaaa"), "{bounded}");
    assert_eq!(bounded.len() as u64, one_line);
    storage
        .record_recent_fetch_failure_within(
            FetchFailureKind::MissingNar,
            FetchTarget::Nar(published_nar),
            Some("reader-cccc"),
            now,
            1,
        )
        .expect("drop an oversized line");
    assert_eq!(fs::read(&log).expect("read emptied log"), b"");

    private_file(
        directory
            .path()
            .join(super::publication_record::DIRECTORY)
            .join(STORE_HASH),
        format!("v1\npath {path}\npublished 1700000000\nwriter writer-token\nremoved\n").as_bytes(),
    )
    .expect("write legacy publication record");
    let legacy = storage
        .publication_record(&store, now)
        .expect("read legacy record")
        .expect("legacy record");
    assert!(legacy.nar_file.is_none());
    storage
        .record_recent_fetch_failure(
            FetchFailureKind::MissingNar,
            FetchTarget::Nar(published_nar),
            Some("reader-dddd"),
            now,
        )
        .expect("legacy nar miss");
    assert_eq!(fs::read(&log).expect("legacy nar miss writes nothing"), b"");
    storage
        .record_recent_fetch_failure(
            FetchFailureKind::FailedNarinfo,
            FetchTarget::NarInfo(&store),
            None,
            now,
        )
        .expect("legacy narinfo failure");
    let anonymous = fs::read_to_string(&log).expect("read anonymous failure");
    assert!(anonymous.contains("narinfo-failure"), "{anonymous}");
    assert!(
        anonymous.contains(&format!("\t\t{STORE_HASH}\t")),
        "{anonymous}"
    );
    assert!(anonymous.contains("writer-token"), "{anonymous}");
    assert!(!anonymous.contains("reader-dddd"), "{anonymous}");
}

struct TestDir(tempfile::TempDir);

impl TestDir {
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("create test directory");
        private_directory(directory.path()).expect("make fixture directory private");
        Self(directory)
    }

    fn path(&self) -> &Path {
        self.0.path()
    }
}
