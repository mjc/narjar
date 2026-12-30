use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    sync::{Condvar, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use super::{NarFileName, NarHash, StorageError, StoreHash};

pub const ONLINE_GC_GRACE: Duration = Duration::from_secs(600);
const RECENT_OBJECT_LIMIT: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum ProtectedObject {
    Publication(StoreHash),
    CanonicalNar(NarHash),
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
enum CollectionPhase {
    #[default]
    Idle,
    Scanning,
    Deleting(ObjectSelection),
}

#[derive(Debug)]
struct Activity {
    generation: u64,
    mutations: usize,
    readers: BTreeMap<ProtectedObject, usize>,
    phase: CollectionPhase,
    protect_all_until: Instant,
    recent: BTreeMap<ProtectedObject, Instant>,
}

impl Activity {
    fn retiring_object_has_a_reader(&self, retiring: &ObjectSelection) -> bool {
        self.readers.keys().any(|object| retiring.contains(*object))
    }

    fn retiring_object_gained_protection(
        &self,
        retiring: &ObjectSelection,
        snapshot: &CollectionSnapshot<'_>,
    ) -> bool {
        (!retiring.is_empty() && self.protect_all_until > snapshot.protect_all_until)
            || self
                .recent
                .keys()
                .any(|object| retiring.contains(*object) && !snapshot.protection.contains(*object))
    }

    fn invalidate_snapshot(&mut self) -> Result<(), StorageError> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| io::Error::other("collection mutation generation exhausted"))?;
        Ok(())
    }
    fn protect(&mut self, object: ProtectedObject, now: Instant) {
        // Protect objects read during a GC scan until the scan finishes, even if
        // their usual grace period expires before GC decides what to delete.
        match &self.phase {
            CollectionPhase::Scanning => {}
            CollectionPhase::Idle | CollectionPhase::Deleting(_) => {
                self.recent.retain(|_, until| *until > now);
            }
        }
        let until = now + ONLINE_GC_GRACE;
        let has_room = self.recent.len() < RECENT_OBJECT_LIMIT;
        match self.recent.get_mut(&object) {
            Some(existing) => *existing = (*existing).max(until),
            None if has_room => {
                self.recent.insert(object, until);
            }
            None => self.protect_all_until = self.protect_all_until.max(until),
        }
    }
}

#[derive(Debug)]
pub(super) struct CollectionCoordinator {
    activity: Mutex<Activity>,
    released: Condvar,
}

impl Default for CollectionCoordinator {
    fn default() -> Self {
        Self::new(Instant::now())
    }
}

impl CollectionCoordinator {
    #[cfg(test)]
    pub(super) fn expire_transient_protection_for_test(&self) {
        let mut activity = self.lock().unwrap();
        let expired = Instant::now() - Duration::from_secs(1);
        activity
            .recent
            .values_mut()
            .for_each(|until| *until = expired);
        activity.protect_all_until = expired;
    }

    #[cfg(test)]
    pub(super) fn without_startup_grace() -> Self {
        let mut coordinator = Self::default();
        coordinator
            .activity
            .get_mut()
            .expect("unshared test coordinator")
            .protect_all_until = Instant::now();
        coordinator
    }

    pub(super) fn new(now: Instant) -> Self {
        Self {
            activity: Mutex::new(Activity {
                generation: 0,
                mutations: 0,
                readers: BTreeMap::new(),
                phase: CollectionPhase::Idle,
                protect_all_until: now + ONLINE_GC_GRACE,
                recent: BTreeMap::new(),
            }),
            released: Condvar::new(),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, Activity>, StorageError> {
        self.activity
            .lock()
            .map_err(|_| io::Error::other("collection coordination lock poisoned").into())
    }

    pub(super) fn mutation(&self) -> Result<ActivityLease<'_>, StorageError> {
        let mut activity = self.wait_until_not_deleting()?;
        activity.invalidate_snapshot()?;
        self.admit_activity(activity, ActivityKind::Mutation)
    }

    pub(super) fn reader(
        &self,
        object: ProtectedObject,
    ) -> Result<Option<ActivityLease<'_>>, StorageError> {
        let activity = self.lock()?;
        let retiring = match &activity.phase {
            CollectionPhase::Deleting(retiring) => retiring.contains(object),
            CollectionPhase::Idle | CollectionPhase::Scanning => false,
        };
        if retiring {
            return Ok(None);
        }
        self.admit_activity(activity, ActivityKind::Reader(object))
            .map(Some)
    }

    fn wait_until_not_deleting(&self) -> Result<MutexGuard<'_, Activity>, StorageError> {
        self.released
            .wait_while(self.lock()?, |activity| match activity.phase {
                CollectionPhase::Deleting(_) => true,
                CollectionPhase::Idle | CollectionPhase::Scanning => false,
            })
            .map_err(|_| io::Error::other("collection coordination lock poisoned").into())
    }

    fn admit_activity(
        &self,
        mut activity: MutexGuard<'_, Activity>,
        kind: ActivityKind,
    ) -> Result<ActivityLease<'_>, StorageError> {
        let count = match kind {
            ActivityKind::Mutation => &mut activity.mutations,
            ActivityKind::Reader(object) => activity.readers.entry(object).or_default(),
        };
        *count = count
            .checked_add(1)
            .ok_or_else(|| io::Error::other("collection activity count exhausted"))?;
        Ok(ActivityLease {
            coordinator: self,
            kind,
            advertisement: None,
        })
    }

    pub(super) fn snapshot(&self) -> Result<CollectionSnapshot<'_>, StorageError> {
        self.snapshot_at(Instant::now())
    }

    fn snapshot_at(&self, now: Instant) -> Result<CollectionSnapshot<'_>, StorageError> {
        let mut activity = self.lock()?;
        if activity.phase != CollectionPhase::Idle || activity.mutations != 0 {
            return Err(StorageError::CollectionBusy);
        }
        activity.recent.retain(|_, until| *until > now);
        activity.phase = CollectionPhase::Scanning;
        let protection = if activity.protect_all_until > now {
            ObjectSelection::All
        } else {
            ObjectSelection::Objects(
                activity
                    .recent
                    .iter()
                    .filter(|(_, until)| **until > now)
                    .map(|(object, _)| *object)
                    .collect(),
            )
        };
        Ok(CollectionSnapshot {
            lease: CollectionLease { coordinator: self },
            generation: activity.generation,
            protect_all_until: activity.protect_all_until,
            protection,
            durable: super::advertisement::AdvertisementProtection::Absent,
        })
    }
}

#[derive(Clone, Copy)]
enum ActivityKind {
    Mutation,
    Reader(ProtectedObject),
}

pub(crate) struct ActivityLease<'coordinator> {
    coordinator: &'coordinator CollectionCoordinator,
    kind: ActivityKind,
    advertisement: Option<ProtectedObject>,
}

/// Allow a retention-record update while protecting the reader's object from GC.
pub(crate) struct AdvertisementRenewal<'reader> {
    store: StoreHash,
    _reader: &'reader ActivityLease<'reader>,
}

impl AdvertisementRenewal<'_> {
    pub(super) fn store(&self) -> StoreHash {
        self.store
    }
}

impl ActivityLease<'_> {
    pub(super) fn advertisement_renewal(&self) -> Result<AdvertisementRenewal<'_>, StorageError> {
        let store = match self.kind {
            ActivityKind::Reader(ProtectedObject::Publication(store)) => store,
            ActivityKind::Mutation | ActivityKind::Reader(ProtectedObject::CanonicalNar(_)) => {
                return Err(io::Error::other(
                    "advertisement renewal requires a publication reader",
                )
                .into());
            }
        };
        Ok(AdvertisementRenewal {
            store,
            _reader: self,
        })
    }

    pub(super) fn advertise(mut self, store: StoreHash) -> Result<Self, StorageError> {
        let object = ProtectedObject::Publication(store);
        let mut activity = self.coordinator.lock()?;
        activity.protect(object, Instant::now());
        drop(activity);
        self.advertisement = Some(object);
        Ok(self)
    }
    pub(super) fn protect(&self, object: ProtectedObject) -> Result<(), StorageError> {
        self.protect_at(object, Instant::now())
    }

    fn protect_at(&self, object: ProtectedObject, now: Instant) -> Result<(), StorageError> {
        let mut activity = self.coordinator.lock()?;
        activity.protect(object, now);
        Ok(())
    }
}

impl Drop for ActivityLease<'_> {
    fn drop(&mut self) {
        let mut activity = self
            .coordinator
            .activity
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(object) = self.advertisement {
            activity.protect(object, Instant::now());
        }
        match self.kind {
            ActivityKind::Mutation => activity.mutations -= 1,
            ActivityKind::Reader(object) => {
                let count = activity
                    .readers
                    .get_mut(&object)
                    .expect("reader lease owns its count");
                *count -= 1;
                if *count == 0 {
                    activity.readers.remove(&object);
                }
            }
        }
    }
}

pub(super) struct CollectionSnapshot<'coordinator> {
    lease: CollectionLease<'coordinator>,
    generation: u64,
    protect_all_until: Instant,
    pub(super) protection: ObjectSelection,
    pub(super) durable: super::advertisement::AdvertisementProtection,
}

impl<'coordinator> CollectionSnapshot<'coordinator> {
    pub(super) fn refresh_read_protection(&mut self) -> Result<(), StorageError> {
        let activity = self.lease.coordinator.lock()?;
        if activity.protect_all_until > self.protect_all_until {
            self.protection = ObjectSelection::All;
        }
        match &mut self.protection {
            ObjectSelection::All => {}
            ObjectSelection::Objects(objects) => objects.extend(activity.recent.keys().copied()),
        }
        Ok(())
    }

    pub(super) fn authorize_deletion(self) -> Result<CollectionLease<'coordinator>, StorageError> {
        self.authorize_retirement(ObjectSelection::All)
    }

    pub(super) fn authorize_retirement(
        self,
        retiring: ObjectSelection,
    ) -> Result<CollectionLease<'coordinator>, StorageError> {
        let mut activity = self.lease.coordinator.lock()?;
        if activity.mutations != 0 || activity.retiring_object_has_a_reader(&retiring) {
            return Err(StorageError::CollectionBusy);
        }
        if activity.generation != self.generation
            || activity.retiring_object_gained_protection(&retiring, &self)
        {
            return Err(StorageError::CollectionChanged);
        }
        activity.phase = CollectionPhase::Deleting(retiring);
        drop(activity);
        Ok(self.lease)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum ObjectSelection {
    All,
    Objects(BTreeSet<ProtectedObject>),
}

impl ObjectSelection {
    fn is_empty(&self) -> bool {
        match self {
            Self::All => false,
            Self::Objects(objects) => objects.is_empty(),
        }
    }

    pub(super) fn contains_nar_name(&self, name: &std::ffi::OsStr) -> bool {
        match self {
            Self::All => true,
            Self::Objects(_) => name
                .to_str()
                .and_then(|name| NarFileName::parse(name).ok())
                .and_then(NarFileName::raw_hash)
                .is_some_and(|hash| self.contains(ProtectedObject::CanonicalNar(hash))),
        }
    }
    pub(super) fn contains(&self, object: ProtectedObject) -> bool {
        match self {
            Self::All => true,
            Self::Objects(objects) => objects.contains(&object),
        }
    }
}

pub(super) struct CollectionLease<'coordinator> {
    coordinator: &'coordinator CollectionCoordinator,
}

impl CollectionLease<'_> {
    pub(super) fn authorize_retention_removal(
        &self,
        coordinator: &CollectionCoordinator,
        store: StoreHash,
    ) -> Result<(), StorageError> {
        if !std::ptr::eq(self.coordinator, coordinator) {
            return Err(io::Error::other("retention removal belongs to another cache").into());
        }
        match &self.coordinator.lock()?.phase {
            CollectionPhase::Deleting(retiring)
                if retiring.contains(ProtectedObject::Publication(store)) =>
            {
                Ok(())
            }
            CollectionPhase::Deleting(_) | CollectionPhase::Idle | CollectionPhase::Scanning => {
                Err(StorageError::CollectionBusy)
            }
        }
    }
}

impl Drop for CollectionLease<'_> {
    fn drop(&mut self) {
        self.coordinator
            .activity
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .phase = CollectionPhase::Idle;
        self.coordinator.released.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_removal_requires_the_selected_publication_in_the_same_cache() {
        let coordinator = CollectionCoordinator::without_startup_grace();
        let other = CollectionCoordinator::without_startup_grace();
        let store = StoreHash::parse("00000000000000000000000000000000").unwrap();
        let unselected = StoreHash::parse("11111111111111111111111111111111").unwrap();
        let lease = coordinator
            .snapshot()
            .unwrap()
            .authorize_retirement(ObjectSelection::Objects(
                [ProtectedObject::Publication(store)].into_iter().collect(),
            ))
            .unwrap();
        lease
            .authorize_retention_removal(&coordinator, store)
            .unwrap();
        assert!(lease.authorize_retention_removal(&other, store).is_err());
        assert!(
            lease
                .authorize_retention_removal(&coordinator, unselected)
                .is_err()
        );
    }

    fn publication(index: u8) -> ProtectedObject {
        ProtectedObject::Publication(StoreHash::parse(&format!("{index:032o}")).unwrap())
    }

    #[test]
    fn only_publication_readers_can_authorize_advertisement_renewal() {
        let coordinator = CollectionCoordinator::without_startup_grace();
        let object = publication(1);
        let reader = coordinator.reader(object).unwrap().unwrap();
        let renewal = reader.advertisement_renewal().unwrap();
        assert_eq!(ProtectedObject::Publication(renewal.store()), object);
        let payload = coordinator
            .reader(ProtectedObject::CanonicalNar(NarHash::from_digest([1; 32])))
            .unwrap()
            .unwrap();
        assert!(payload.advertisement_renewal().is_err());
        assert!(
            coordinator
                .mutation()
                .unwrap()
                .advertisement_renewal()
                .is_err()
        );
    }

    #[test]
    fn a_retained_reader_allows_scanning_and_retirement_of_an_unrelated_object() {
        let coordinator = CollectionCoordinator::without_startup_grace();
        let retained = publication(1);
        let retired = publication(2);
        let read = coordinator.reader(retained).unwrap().unwrap();
        let snapshot = coordinator
            .snapshot()
            .expect("retained traffic must not block scanning");
        let permit = snapshot
            .authorize_retirement(ObjectSelection::Objects([retired].into_iter().collect()))
            .expect("an unrelated active reader must not prevent reclamation");
        drop(permit);
        drop(read);
    }

    #[test]
    fn advertisements_of_retained_objects_do_not_invalidate_an_in_progress_scan() {
        let coordinator = CollectionCoordinator::without_startup_grace();
        let snapshot = coordinator.snapshot().unwrap();
        let retained = publication(1);
        for _ in 0..16 {
            drop(
                coordinator
                    .reader(retained)
                    .unwrap()
                    .unwrap()
                    .advertise(StoreHash::parse("00000000000000000000000000000001").unwrap())
                    .unwrap(),
            );
        }
        snapshot
            .authorize_retirement(ObjectSelection::Objects(
                [publication(2)].into_iter().collect(),
            ))
            .expect("steady reads of retained metadata must not starve online GC");
    }

    #[test]
    fn a_completed_advertisement_of_a_retiring_object_invalidates_its_selection() {
        let coordinator = CollectionCoordinator::without_startup_grace();
        let snapshot = coordinator.snapshot().unwrap();
        let retired = publication(1);
        drop(
            coordinator
                .reader(retired)
                .unwrap()
                .unwrap()
                .advertise(StoreHash::parse("00000000000000000000000000000001").unwrap())
                .unwrap(),
        );
        assert!(matches!(
            snapshot
                .authorize_retirement(ObjectSelection::Objects([retired].into_iter().collect())),
            Err(StorageError::CollectionChanged)
        ));
    }

    #[test]
    fn a_reader_of_a_retiring_object_blocks_retirement_until_its_lease_ends() {
        let coordinator = CollectionCoordinator::without_startup_grace();
        let snapshot = coordinator.snapshot().unwrap();
        let retired = publication(1);
        let read = coordinator.reader(retired).unwrap().unwrap();
        assert!(matches!(
            snapshot
                .authorize_retirement(ObjectSelection::Objects([retired].into_iter().collect())),
            Err(StorageError::CollectionBusy)
        ));
        drop(read);
        coordinator
            .snapshot()
            .unwrap()
            .authorize_retirement(ObjectSelection::Objects([retired].into_iter().collect()))
            .unwrap();
    }

    #[test]
    fn every_reader_of_a_selected_object_must_release_its_own_pin() {
        let coordinator = CollectionCoordinator::without_startup_grace();
        let retired = publication(1);
        let first = coordinator.reader(retired).unwrap().unwrap();
        let second = coordinator.reader(retired).unwrap().unwrap();
        drop(first);
        assert!(matches!(
            coordinator
                .snapshot()
                .unwrap()
                .authorize_retirement(ObjectSelection::Objects([retired].into_iter().collect())),
            Err(StorageError::CollectionBusy)
        ));
        drop(second);
        assert!(
            coordinator.lock().unwrap().readers.is_empty(),
            "finished readers must not leave a resident object catalog"
        );
        coordinator
            .snapshot()
            .unwrap()
            .authorize_retirement(ObjectSelection::Objects([retired].into_iter().collect()))
            .unwrap();
    }

    #[test]
    fn protection_overflow_during_a_scan_defers_nonempty_retirement() {
        let coordinator = CollectionCoordinator::without_startup_grace();
        let snapshot = coordinator.snapshot().unwrap();
        let protection = coordinator.reader(publication(1)).unwrap().unwrap();
        for index in 0..=RECENT_OBJECT_LIMIT {
            let mut digest = [0; 32];
            digest[..8].copy_from_slice(&(index as u64).to_le_bytes());
            protection
                .protect(ProtectedObject::CanonicalNar(NarHash::from_digest(digest)))
                .unwrap();
        }
        drop(protection);
        assert!(matches!(
            snapshot.authorize_retirement(ObjectSelection::Objects(
                [publication(2)].into_iter().collect()
            )),
            Err(StorageError::CollectionChanged)
        ));
    }

    #[test]
    fn a_completed_mutation_invalidates_an_unlocked_inventory_snapshot() {
        let now = Instant::now();
        let coordinator = CollectionCoordinator::new(now);
        let snapshot = coordinator.snapshot().unwrap();
        drop(coordinator.mutation().unwrap());
        assert!(matches!(
            snapshot.authorize_deletion(),
            Err(StorageError::CollectionChanged)
        ));
        assert!(
            coordinator.snapshot().is_ok(),
            "a rejected scan releases its lease"
        );
    }

    #[test]
    fn an_active_operation_defers_collection_without_holding_a_mutex() {
        let coordinator = CollectionCoordinator::default();
        let operation = coordinator.mutation().unwrap();
        assert!(matches!(
            coordinator.snapshot(),
            Err(StorageError::CollectionBusy)
        ));
        drop(operation);
        assert!(coordinator.snapshot().is_ok());
    }

    #[test]
    fn deletion_exclusion_releases_on_unwind_without_holding_the_coordination_mutex() {
        let coordinator = CollectionCoordinator::default();
        let failure = std::panic::catch_unwind(|| {
            let _deletion = coordinator
                .snapshot()
                .unwrap()
                .authorize_deletion()
                .unwrap();
            let activity = coordinator.activity.try_lock().unwrap();
            assert_eq!(
                activity.phase,
                CollectionPhase::Deleting(ObjectSelection::All)
            );
            assert_eq!(activity.mutations, 0);
            assert!(activity.readers.is_empty());
            drop(activity);
            assert!(matches!(
                coordinator.snapshot(),
                Err(StorageError::CollectionBusy)
            ));
            panic!("injected deletion failure");
        });
        assert!(failure.is_err());
        assert!(
            coordinator
                .reader(ProtectedObject::CanonicalNar(NarHash::from_digest(
                    [42; 32]
                )))
                .unwrap()
                .is_some()
        );
        assert!(coordinator.mutation().is_ok());
        assert!(coordinator.snapshot().is_ok());
    }

    #[test]
    fn retained_readers_are_admitted_before_retirement_finishes_and_victims_return_a_miss() {
        let coordinator = CollectionCoordinator::default();
        let retired = ProtectedObject::CanonicalNar(NarHash::from_digest([1; 32]));
        let retained = ProtectedObject::CanonicalNar(NarHash::from_digest([2; 32]));
        let permit = coordinator
            .snapshot()
            .unwrap()
            .authorize_retirement(ObjectSelection::Objects([retired].into_iter().collect()))
            .unwrap();
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                let _read = coordinator.reader(retained).unwrap().unwrap();
                assert!(coordinator.reader(retired).unwrap().is_none());
            });
            // The reader must finish while the collector still owns retirement.
            reader.join().unwrap();
            std::assert_matches!(
                coordinator.lock().unwrap().phase,
                CollectionPhase::Deleting(_)
            );
        });
        drop(permit);
        assert!(coordinator.reader(retired).unwrap().is_some());
    }

    #[test]
    fn recent_protection_expires_and_overflow_fails_closed_with_bounded_memory() {
        let now = Instant::now();
        let coordinator = CollectionCoordinator::new(now - ONLINE_GC_GRACE);
        let object = ProtectedObject::CanonicalNar(NarHash::from_digest([42; 32]));
        let operation = coordinator.reader(object).unwrap().unwrap();
        operation.protect_at(object, now).unwrap();
        drop(operation);
        let snapshot = coordinator.snapshot().unwrap();
        assert!(snapshot.protection.contains(object));
        drop(snapshot.authorize_deletion().unwrap());
        let snapshot = coordinator.snapshot_at(now + ONLINE_GC_GRACE).unwrap();
        assert!(!snapshot.protection.contains(object));
        drop(snapshot);

        let operation = coordinator.reader(object).unwrap().unwrap();
        for index in 0..=RECENT_OBJECT_LIMIT {
            let mut digest = [0; 32];
            digest[..8].copy_from_slice(&(index as u64).to_le_bytes());
            operation
                .protect_at(
                    ProtectedObject::CanonicalNar(NarHash::from_digest(digest)),
                    now,
                )
                .unwrap();
        }
        drop(operation);
        assert_eq!(
            coordinator.lock().unwrap().recent.len(),
            RECENT_OBJECT_LIMIT
        );
        let snapshot = coordinator.snapshot().unwrap();
        assert!(
            snapshot
                .protection
                .contains(ProtectedObject::CanonicalNar(NarHash::from_digest(
                    [255; 32]
                )))
        );
    }

    #[test]
    fn active_scan_pins_reads_beyond_grace_but_next_scan_expires_them() {
        let coordinator = CollectionCoordinator::without_startup_grace();
        let first = publication(1);
        let second = publication(2);
        let mut snapshot = coordinator.snapshot().unwrap();
        drop(
            coordinator
                .reader(first)
                .unwrap()
                .unwrap()
                .advertise(match first {
                    ProtectedObject::Publication(store) => store,
                    ProtectedObject::CanonicalNar(_) => unreachable!(),
                })
                .unwrap(),
        );
        coordinator.expire_transient_protection_for_test();
        // Another read must not remove expired protections still needed by this GC scan.
        coordinator
            .reader(second)
            .unwrap()
            .unwrap()
            .protect(second)
            .unwrap();
        snapshot.refresh_read_protection().unwrap();
        assert!(snapshot.protection.contains(first));
        assert!(snapshot.protection.contains(second));
        drop(snapshot);
        let next = coordinator
            .snapshot_at(Instant::now() + ONLINE_GC_GRACE * 2)
            .unwrap();
        assert!(!next.protection.contains(first));
        assert!(!next.protection.contains(second));
    }

    #[test]
    fn read_after_selection_still_blocks_retirement_after_grace_expires() {
        let coordinator = CollectionCoordinator::without_startup_grace();
        let retiring = publication(1);
        let snapshot = coordinator.snapshot().unwrap();
        coordinator
            .reader(retiring)
            .unwrap()
            .unwrap()
            .protect(retiring)
            .unwrap();
        coordinator.expire_transient_protection_for_test();
        assert!(matches!(
            snapshot
                .authorize_retirement(ObjectSelection::Objects([retiring].into_iter().collect())),
            Err(StorageError::CollectionChanged)
        ));
    }
}
