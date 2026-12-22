#[path = "storage/access.rs"]
mod access;
#[path = "storage/advertisement.rs"]
mod advertisement;
#[path = "storage/backend.rs"]
mod backend;
#[path = "storage/cache_info.rs"]
mod cache_info;
#[path = "storage/capacity.rs"]
mod capacity;
#[allow(dead_code)]
#[path = "storage/chunk_store.rs"]
pub(crate) mod chunk_store;
#[allow(dead_code)]
#[path = "storage/chunked.rs"]
pub(crate) mod chunked;
#[path = "storage/collection.rs"]
mod collection;
// ONLINE_GC_GRACE remains available from collection directly; no crate-root alias needed.
#[path = "storage/compression.rs"]
mod compression;
#[path = "storage/directory.rs"]
mod directory;
#[path = "storage/egress.rs"]
mod egress;
#[path = "storage/fetch_failure.rs"]
mod fetch_failure;
#[path = "storage/fs.rs"]
mod fs;
#[path = "storage/gc.rs"]
pub mod gc;
#[path = "storage/ids.rs"]
mod ids;
#[path = "storage/ingest.rs"]
mod ingest;
#[path = "storage/initialization.rs"]
mod initialization;
#[path = "storage/inspection.rs"]
pub(crate) mod inspection;
#[path = "storage/location.rs"]
mod location;
#[path = "storage/operations.rs"]
mod operations;
#[path = "storage/population.rs"]
mod population;
#[path = "storage/publication/mod.rs"]
mod publication;
#[path = "storage/publication_record.rs"]
mod publication_record;
#[path = "storage/receipt.rs"]
mod receipt;
#[path = "storage/reconcile.rs"]
mod reconcile;
#[path = "storage/recovery.rs"]
mod recovery;
#[path = "storage/state.rs"]
mod state;
#[path = "storage/typestate.rs"]
mod typestate;

#[derive(Clone, Copy, Eq, PartialEq)]
enum CleanupAction {
    Keep,
    Remove,
}

impl CleanupAction {
    fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Remove, _) | (_, Self::Remove) => Self::Remove,
            (Self::Keep, Self::Keep) => Self::Keep,
        }
    }
}

pub(crate) use advertisement::{AdvertisementEvidence, UpstreamNarSource};
pub(crate) use capacity::{CapacityErrorKind, capacity_error_kind, filesystem_space};
pub use capacity::{InodeCapacity, StorageCapacity};

pub(crate) use fs::{
    DirectoryEntryAction, DirectoryScanOutcome, entry_identity_at, entry_is_directory_at,
    entry_is_regular_at, for_each_dir_name, open_directory_at, open_regular_at, read_dir_names,
};

pub use crate::cache::object::{FileHash, NarFileName, NarHash};
pub use backend::{StorageBackend, SupportedStorageBackend, UnsupportedStorageBackend};
pub use directory::Directory;
pub(crate) use egress::{NarReadBody, VerifiedCanonicalNar};
pub use ids::{StoreHash, validate_store_basename};
pub use initialization::{
    CACHE_POLICY_DIRECTORIES, CACHE_POLICY_FILES, CACHE_RECOVERY_MARKERS, CacheCreation,
    CachePolicies, storage_directories, storage_root_entries,
};
pub use publication::{
    NarUploadPolicy, PublicationAbortReason, PublicationControl, PublishOutcome,
    StagingReservation, StorageError,
};
pub use recovery::RecoveryStatus;
pub use state::Storage;
pub(crate) use state::StorageActivitySnapshot;

pub(crate) use fetch_failure::{FetchFailureKind, FetchTarget, read_recent_fetch_failures};
pub(crate) use operations::AdvertisedNarInfo;
pub use operations::{RecoveredStorage, StorageReadiness};
pub use population::PopulationCounts;
pub use reconcile::{CleanupOutcome, ReconcileClass, ReconcileEntry};

pub(crate) fn receive_peer_nar<R: std::io::Read, W: std::io::Write>(
    source: R,
    destination: &mut W,
    representation: crate::cache::object::NarRepresentation,
    max_nar_bytes: u64,
    max_decoder_memory_bytes: u64,
) -> std::io::Result<crate::cache::object::NarIdentity> {
    let received = compression::receive_uploaded_nar(
        source,
        representation.file_name(),
        representation.encoded_size().get(),
        max_nar_bytes.min(representation.identity().size().get()),
        publication::DecoderMemoryLimit::new(max_decoder_memory_bytes),
        destination,
    )?;
    let identity = received.identity();
    if identity != representation.identity() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "peer NAR differs from its narinfo identity",
        ));
    }
    Ok(identity)
}

pub const NAR_DIRECTORY: &str = "nar";
pub const TEMPORARY_DIRECTORY: &str = ".tmp";
pub const VALIDATION_DIRECTORY: &str = ".narjar-validation";
pub const INGESTION_RECEIPT_DIRECTORY: &str = ".narjar-ingress";
pub const EGRESS_RECEIPT_DIRECTORY: &str = ".narjar-egress";
pub const CHUNK_DIRECTORY: &str = ".narjar-chunks";
pub const MANIFEST_DIRECTORY: &str = ".narjar-manifests";
pub const LAYOUT_DESCRIPTOR: &str = ".narjar-layout";

#[cfg(test)]
#[path = "storage/tests.rs"]
mod tests;
