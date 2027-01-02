use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rustix::fs::{FlockOperation, OFlags, statvfs};
use serde::{Deserialize, Serialize};

use super::{
    DestinationClient, NativeCopyOptions, Push, PushBatchFailure, PushError, PushFailureKind,
    prepare_push_paths, run_dependency_waves,
    transfer::{GetResponse, LookupPurpose, get_bounded},
};
use crate::{
    cache::storage::validate_store_basename, error::Error, http_url::HttpUrl,
    native_store::gc::lock_file,
};

const SCHEMA_VERSION: u32 = 1;
const MAX_REQUEST_FILE_BYTES: u64 = 1024 * 1024;
const NON_SHAREABLE_DERIVATION_NAMES: &[&str] = &["devenv-shell", "devenv-shell-env"];

pub(super) fn is_queue_mode(args: &Push) -> bool {
    args.enqueue
        || args.drain
        || args.queue_status
        || args.retry_queued
        || !args.reconcile_links.is_empty()
        || !args.reconcile_dirs.is_empty()
        || !args.reconcile_request_dirs.is_empty()
}

pub(super) fn run(args: Push) -> Result<(), Error> {
    let roots_dir = args
        .queue_roots_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("/nix/var/nix/gcroots/narjar-publish"));
    let state_dir = args
        .queue_state_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("/var/lib/narjar-publish"));
    let layout = QueueLayout {
        roots_dir,
        state_dir,
        store_dir: args.store_dir.clone(),
    };

    if args.queue_status {
        let status = layout.status(
            args.to.as_ref().map(HttpUrl::as_str),
            args.verify_url.as_ref().map(HttpUrl::as_str),
            args.netrc_file.as_deref(),
            args.signing_key_file.as_deref(),
            args.min_free_bytes,
        );
        let json = serde_json::to_string_pretty(&status)
            .map_err(|error| Error::runtime(format!("serializing queue status: {error}")))?;
        println!("{json}");
        return Ok(());
    }

    if args.retry_queued {
        let count = layout
            .retry_items(
                &args.paths,
                args.retry_conflicts,
                args.retry_permanent,
                args.signal_cmd.as_deref(),
            )
            .map_err(|error| Error::runtime(error.to_string()))?;
        println!("{}", serde_json::json!({ "reset": count }));
        return Ok(());
    }

    if !args.reconcile_links.is_empty()
        || !args.reconcile_dirs.is_empty()
        || !args.reconcile_request_dirs.is_empty()
    {
        let summary = layout
            .reconcile(
                &args.reconcile_links,
                &args.reconcile_dirs,
                &args.reconcile_request_dirs,
                args.signal_cmd.as_deref(),
            )
            .map_err(Error::runtime)?;
        println!(
            "{}",
            serde_json::to_string(&summary).unwrap_or_else(|_| "{}".to_owned())
        );
        if !args.drain {
            return Ok(());
        }
    }

    if args.enqueue {
        let mut raw_paths = args.paths.clone();
        if raw_paths.is_empty()
            && let Ok(env_paths) = std::env::var("OUT_PATHS")
        {
            raw_paths.extend(env_paths.split_whitespace().map(str::to_owned));
        }
        let outcome = layout
            .enqueue_paths(
                &raw_paths,
                &args.source,
                args.enqueue_request_dir.as_deref(),
                args.signal_cmd.as_deref(),
            )
            .map_err(Error::runtime)?;
        if !args.paths.is_empty() && args.enqueue_request_dir.is_some() {
            println!(
                "{}",
                serde_json::to_string(&outcome).unwrap_or_else(|_| "{}".to_owned())
            );
        }
        if !args.drain {
            return Ok(());
        }
    }

    if args.drain {
        return drain(&layout, &args);
    }

    Ok(())
}

struct PendingTransition<'a> {
    name: &'a str,
    store_path: &'a str,
    status: &'a str,
    reason: &'a str,
    conflict: bool,
    permanent: bool,
    backoff: bool,
    retry_after_at: Option<u64>,
    base_backoff_secs: u64,
    max_backoff_secs: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RetryAfterDeferral {
    deadline_at: u64,
    reason: String,
}

#[derive(Deserialize, Serialize)]
struct DestinationCooldowns {
    schema: u32,
    deadlines: BTreeMap<String, u64>,
}

impl DestinationCooldowns {
    fn empty() -> Self {
        Self {
            schema: SCHEMA_VERSION,
            deadlines: BTreeMap::new(),
        }
    }

    fn merge(&mut self, other: Self) {
        for (destination_url, deadline_at) in other.deadlines {
            self.deadlines
                .entry(destination_url)
                .and_modify(|saved| *saved = (*saved).max(deadline_at))
                .or_insert(deadline_at);
        }
    }
}

#[derive(Clone)]
struct QueueLayout {
    roots_dir: PathBuf,
    state_dir: PathBuf,
    store_dir: PathBuf,
}

impl QueueLayout {
    fn pending_dir(&self) -> PathBuf {
        self.roots_dir.join("pending")
    }

    fn claimed_dir(&self) -> PathBuf {
        self.roots_dir.join("claimed")
    }

    fn active_dir(&self) -> PathBuf {
        self.roots_dir.join("active")
    }

    fn items_dir(&self) -> PathBuf {
        self.state_dir.join("items")
    }

    fn status_file(&self) -> PathBuf {
        self.state_dir.join("status.json")
    }

    fn destination_cooldowns_file(&self) -> PathBuf {
        self.state_dir.join("destination-cooldowns.json")
    }

    fn destination_cooldowns_backup_file(&self) -> PathBuf {
        self.roots_dir.join("destination-cooldowns.json")
    }

    fn destination_cooldowns_paths(&self) -> Vec<PathBuf> {
        // Persist the roots-side copy first so a failed state-directory write has a mirror.
        let roots_copy = self.destination_cooldowns_backup_file();
        let state_copy = self.destination_cooldowns_file();
        if roots_copy == state_copy {
            vec![roots_copy]
        } else {
            vec![roots_copy, state_copy]
        }
    }

    fn lock_file(&self) -> PathBuf {
        self.state_dir.join("drain.lock")
    }

    fn item_file(&self, name: &str) -> PathBuf {
        self.items_dir().join(format!("{name}.json"))
    }

    fn ensure_dirs(&self) -> io::Result<()> {
        for dir in [
            self.roots_dir.clone(),
            self.pending_dir(),
            self.claimed_dir(),
            self.active_dir(),
            self.state_dir.clone(),
            self.items_dir(),
        ] {
            ensure_private_dir(&dir)?;
        }
        Ok(())
    }

    fn enqueue_paths(
        &self,
        raw_paths: &[String],
        source: &str,
        request_dir: Option<&Path>,
        signal_cmd: Option<&str>,
    ) -> Result<EnqueueOutcome, PushError> {
        let mut valid = Vec::new();
        let mut rejected = Vec::new();
        let mut skipped_non_shareable = Vec::new();
        let mut seen = BTreeSet::new();

        for raw in raw_paths {
            for token in raw.split_whitespace() {
                match validate_store_path(token, &self.store_dir, true) {
                    Some(path) if is_non_shareable_store_path(&path) => {
                        if seen.insert(path.clone()) {
                            skipped_non_shareable.push(path);
                        }
                    }
                    Some(path) => {
                        if seen.insert(path.clone()) {
                            valid.push(path);
                        }
                    }
                    None => rejected.push(token.to_owned()),
                }
            }
        }

        if !rejected.is_empty() {
            eprintln!(
                "narjar push: rejected {} invalid store path(s)",
                rejected.len()
            );
        }

        if valid.is_empty() {
            return Ok(EnqueueOutcome {
                queued: 0,
                deduped: 0,
                rejected,
                skipped_non_shareable,
                mode: "noop".to_owned(),
            });
        }

        if let Err(error) = self.ensure_dirs() {
            if is_permission_or_readonly(&error) {
                if let Some(req_dir) = request_dir {
                    write_user_request_file(req_dir, &valid)
                        .map_err(|err| PushError::new(err.to_string()))?;
                    return Ok(EnqueueOutcome {
                        queued: valid.len(),
                        deduped: 0,
                        rejected,
                        skipped_non_shareable,
                        mode: "user_request".to_owned(),
                    });
                }
                eprintln!("Narjar publishing skipped: use nix-daemon to queue build outputs");
                return Ok(EnqueueOutcome {
                    queued: 0,
                    deduped: 0,
                    rejected,
                    skipped_non_shareable,
                    mode: "skipped_unprivileged".to_owned(),
                });
            }
            return Err(PushError::new(error.to_string()));
        }

        let mut queued = 0usize;
        let mut deduped = 0usize;
        let mut dirty_dirs = BTreeSet::new();
        let mut enqueue_err = None;
        for store_path in valid {
            let name = basename(&store_path);
            if self.has_identical_root(name, &store_path) {
                deduped += 1;
                continue;
            }
            let pending_link = self.pending_dir().join(name);
            if let Err(error) = atomic_symlink(&store_path, &pending_link) {
                enqueue_err = Some(PushError::new(error.to_string()));
                break;
            }
            let mut item = self.load_item(name, Some(&store_path));
            item.source = source.to_owned();
            item.store_path = store_path;
            item.updated_at = unix_now();
            if item.last_status != "retry_wait"
                && item.last_status != "conflict"
                && item.last_status != "permanent_failure"
            {
                item.last_status = "queued".to_owned();
            }
            if let Err(error) = self.save_item_deferring_dir_sync(&item, &mut dirty_dirs) {
                enqueue_err = Some(PushError::new(error.to_string()));
                break;
            }
            queued += 1;
        }
        let sync_result = sync_dirs(dirty_dirs);
        if let Some(err) = enqueue_err {
            return Err(err);
        }
        sync_result.map_err(|error| PushError::new(error.to_string()))?;

        if queued > 0
            && let Some(cmd) = signal_cmd
        {
            run_signal_cmd(cmd);
        }

        Ok(EnqueueOutcome {
            queued,
            deduped,
            rejected,
            skipped_non_shareable,
            mode: "direct".to_owned(),
        })
    }

    fn has_identical_root(&self, name: &str, expected_target: &str) -> bool {
        for dir in [self.claimed_dir(), self.pending_dir()] {
            let candidate = dir.join(name);
            if let Ok(target) = fs::read_link(&candidate)
                && target == Path::new(expected_target)
            {
                return true;
            }
        }
        false
    }

    fn recover_abandoned_claims(&self) -> io::Result<usize> {
        self.ensure_dirs()?;
        let mut recovered = 0usize;
        let mut entries = read_dir_names(&self.claimed_dir())?;
        entries.sort();
        for name in entries {
            let src = self.claimed_dir().join(&name);
            let dst = self.pending_dir().join(&name);
            let Ok(target) = fs::read_link(&src) else {
                continue;
            };
            if let Ok(existing) = fs::read_link(&dst)
                && existing == target
            {
                let _ = fs::remove_file(&src);
                recovered += 1;
                continue;
            }
            fs::rename(&src, &dst)?;
            recovered += 1;
        }
        Ok(recovered)
    }

    fn claim_items(&self, names: &[String]) -> Vec<(String, String)> {
        let mut claimed = Vec::new();
        let mut dirty_dirs = BTreeSet::new();
        for name in names {
            let src = self.pending_dir().join(name);
            let dst = self.claimed_dir().join(name);
            let Ok(target) = fs::read_link(&src) else {
                continue;
            };
            if fs::rename(&src, &dst).is_err() {
                continue;
            }
            let target_str = target.to_string_lossy().into_owned();
            let mut item = self.load_item(name, Some(&target_str));
            item.last_status = "uploading".to_owned();
            item.last_attempt_at = Some(unix_now());
            item.updated_at = unix_now();
            let _ = self.save_item_deferring_dir_sync(&item, &mut dirty_dirs);
            claimed.push((name.clone(), target_str));
        }
        let _ = sync_dirs(dirty_dirs);
        claimed
    }

    fn release_covered(&self, name: &str) {
        let _ = fs::remove_file(self.claimed_dir().join(name));
        let _ = fs::remove_file(self.pending_dir().join(name));
        let _ = fs::remove_file(self.item_file(name));
    }

    fn return_to_pending(&self, transition: PendingTransition<'_>) -> io::Result<()> {
        self.return_batch_to_pending(std::slice::from_ref(&transition))
            .map_err(|(_, error)| error)
    }

    fn return_batch_to_pending(
        &self,
        transitions: &[PendingTransition<'_>],
    ) -> Result<(), (String, io::Error)> {
        let mut dirty_dirs = BTreeSet::new();
        for transition in transitions {
            if let Err(error) =
                self.persist_pending_item_deferring_dir_sync(transition, &mut dirty_dirs)
            {
                let _ = sync_dirs(dirty_dirs);
                return Err((transition.name.to_owned(), error));
            }
        }
        if let Err(error) = sync_dirs(dirty_dirs) {
            let name = transitions
                .first()
                .map(|transition| transition.name.to_owned())
                .unwrap_or_default();
            return Err((name, error));
        }
        for transition in transitions {
            if let Err(error) = self.move_claimed_to_pending(transition.name, transition.store_path)
            {
                return Err((transition.name.to_owned(), error));
            }
        }
        Ok(())
    }

    fn persist_pending_item_deferring_dir_sync(
        &self,
        transition: &PendingTransition<'_>,
        dirty_dirs: &mut BTreeSet<PathBuf>,
    ) -> io::Result<()> {
        let PendingTransition {
            name,
            store_path,
            status,
            reason,
            conflict,
            permanent,
            backoff,
            retry_after_at,
            base_backoff_secs,
            max_backoff_secs,
        } = *transition;

        let mut item = self.load_item(name, Some(store_path));
        let wall_now = SystemTime::now();
        let now = wall_now
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        item.updated_at = now;
        item.last_status = status.to_owned();
        item.last_reason = reason.to_owned();
        item.conflict = conflict;
        item.permanent = permanent;
        if backoff && !conflict && !permanent {
            item.retry_count = item.retry_count.saturating_add(1);
            let delay = crate::retry::exponential_delay(
                item.retry_count.saturating_sub(1),
                Duration::from_secs(base_backoff_secs),
                Duration::from_secs(max_backoff_secs),
            );
            let jittered = crate::retry::randomized_delay(delay);
            item.next_retry_at = retry_deadline_at_after_failure(
                item.next_retry_at,
                wall_now,
                jittered,
                retry_after_at,
            );
        } else {
            item.next_retry_at = if conflict || permanent { 0 } else { now };
        }
        self.save_item_deferring_dir_sync(&item, dirty_dirs)
    }

    fn move_claimed_to_pending(&self, name: &str, store_path: &str) -> io::Result<()> {
        let claimed = self.claimed_dir().join(name);
        let pending = self.pending_dir().join(name);
        match fs::symlink_metadata(&claimed) {
            Ok(_) => match fs::symlink_metadata(&pending) {
                Ok(_) => fs::remove_file(&claimed)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    fs::rename(&claimed, &pending)?;
                }
                Err(error) => return Err(error),
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match fs::symlink_metadata(&pending) {
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        atomic_symlink(store_path, &pending)?;
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        }
        Ok(())
    }

    fn reconcile(
        &self,
        links: &[PathBuf],
        dirs: &[PathBuf],
        request_dirs: &[PathBuf],
        signal_cmd: Option<&str>,
    ) -> Result<ReconcileOutcome, PushError> {
        let mut by_source: Vec<(&str, String)> = Vec::new();
        let mut seen = BTreeSet::new();

        for link in links {
            if let Some(target) = read_symlink_store_path(link, &self.store_dir) {
                if seen.insert(target.clone()) {
                    by_source.push(("link", target.clone()));
                }
                // Home Manager generations expose home-path/home-files symlinks and optional manifest.json.
                let gen_dir = Path::new(&target);
                for sub in ["home-path", "home-files"] {
                    if let Some(sub_target) =
                        read_symlink_store_path(&gen_dir.join(sub), &self.store_dir)
                        && seen.insert(sub_target.clone())
                    {
                        by_source.push(("home", sub_target));
                    }
                }
            }
        }

        for dir in dirs {
            let Ok(names) = read_dir_names(dir) else {
                continue; // Missing optional dirs are treated as empty.
            };
            for name in names {
                if name.ends_with(".json") {
                    continue;
                }
                if let Some(target) = read_symlink_store_path(&dir.join(&name), &self.store_dir)
                    && seen.insert(target.clone())
                {
                    by_source.push(("dir", target));
                }
            }
        }

        let mut consumed_requests = Vec::new();
        for req_dir in request_dirs {
            let Ok(names) = read_dir_names(req_dir) else {
                continue; // Missing optional dirs are treated as empty.
            };
            for name in names {
                let entry = req_dir.join(&name);
                let Ok(meta) = fs::symlink_metadata(&entry) else {
                    continue;
                };
                if !meta.file_type().is_file() {
                    continue; // Strictly reject symlinks and special files in user request dirs.
                }
                if let Ok(paths) = read_request_file_nofollow(&entry, &self.store_dir) {
                    for p in paths {
                        if seen.insert(p.clone()) {
                            by_source.push(("request", p));
                        }
                    }
                }
                consumed_requests.push(entry);
            }
        }

        let mut queued = 0usize;
        let mut deduped = 0usize;
        for (source, path) in &by_source {
            let res = self.enqueue_paths(std::slice::from_ref(path), source, None, None)?;
            queued += res.queued;
            deduped += res.deduped;
        }
        for req in &consumed_requests {
            let _ = fs::remove_file(req);
        }
        if queued > 0
            && let Some(cmd) = signal_cmd
        {
            run_signal_cmd(cmd);
        }

        Ok(ReconcileOutcome {
            collected: by_source.len(),
            queued,
            deduped,
            consumed_requests: consumed_requests.len(),
        })
    }

    fn retry_items(
        &self,
        names: &[String],
        include_conflicts: bool,
        include_permanent: bool,
        signal_cmd: Option<&str>,
    ) -> io::Result<usize> {
        self.ensure_dirs()?;
        let filter: BTreeSet<&str> = names.iter().map(String::as_str).collect();
        let mut reset = 0usize;
        let mut dirty_dirs = BTreeSet::new();
        for name in read_dir_names(&self.pending_dir())? {
            let mut item = self.load_item(&name, None);
            let explicit = filter.contains(name.as_str());
            let matched = explicit
                || (filter.is_empty() && !item.conflict && !item.permanent)
                || (include_conflicts && item.conflict)
                || (include_permanent && item.permanent);
            if !matched {
                continue;
            }
            if item.conflict && !(include_conflicts || explicit) {
                continue;
            }
            if item.permanent && !(include_permanent || explicit) {
                continue;
            }
            item.next_retry_at = 0;
            if include_conflicts || explicit {
                item.conflict = false;
            }
            if include_permanent || explicit {
                item.permanent = false;
            }
            item.last_status = "queued".to_owned();
            item.updated_at = unix_now();
            if let Err(error) = self.save_item_deferring_dir_sync(&item, &mut dirty_dirs) {
                let _ = sync_dirs(dirty_dirs);
                return Err(error);
            }
            reset += 1;
        }
        sync_dirs(dirty_dirs)?;
        if reset > 0
            && let Some(cmd) = signal_cmd
        {
            run_signal_cmd(cmd);
        }
        Ok(reset)
    }

    fn load_item(&self, name: &str, store_path: Option<&str>) -> QueueItem {
        let file = self.item_file(name);
        if let Ok(text) = fs::read_to_string(&file)
            && let Ok(item) = serde_json::from_str::<QueueItem>(&text)
            && item.schema == SCHEMA_VERSION
        {
            return item;
        }
        let now = unix_now();
        QueueItem {
            schema: SCHEMA_VERSION,
            name: name.to_owned(),
            store_path: store_path
                .map(str::to_owned)
                .unwrap_or_else(|| self.store_dir.join(name).to_string_lossy().into_owned()),
            source: "unknown".to_owned(),
            enqueued_at: now,
            updated_at: now,
            last_attempt_at: None,
            retry_count: 0,
            next_retry_at: 0,
            last_status: "queued".to_owned(),
            last_reason: String::new(),
            permanent: false,
            conflict: false,
            bytes: 0,
        }
    }

    fn save_item_deferring_dir_sync(
        &self,
        item: &QueueItem,
        dirty_dirs: &mut BTreeSet<PathBuf>,
    ) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(item).map_err(io::Error::other)?;
        write_atomic_deferring_dir_sync(&self.item_file(&item.name), &bytes, dirty_dirs)
    }

    fn save_status(&self, status: &QueueStatus) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(status).map_err(io::Error::other)?;
        atomic_write_private(&self.status_file(), &bytes)
    }

    fn destination_retry_after_at(
        &self,
        destination_url: &str,
        now: u64,
    ) -> io::Result<Option<u64>> {
        let cooldowns = self.load_destination_cooldowns()?;
        Ok(cooldowns
            .deadlines
            .get(destination_url)
            .copied()
            .filter(|deadline| *deadline > now))
    }

    fn save_destination_retry_after_at(
        &self,
        destination_url: &str,
        deadline_at: u64,
    ) -> io::Result<()> {
        let now = unix_now();
        if deadline_at <= now {
            return Ok(());
        }
        let mut cooldowns = DestinationCooldowns::empty();
        let mut write_paths = Vec::new();
        let mut errors = Vec::new();
        for path in self.destination_cooldowns_paths() {
            match read_destination_cooldowns(&path) {
                Ok(Some(saved)) => {
                    cooldowns.merge(saved);
                    write_paths.push(path);
                }
                Ok(None) => write_paths.push(path),
                Err(error) => errors.push(format!("{}: {error}", path.display())),
            }
        }
        cooldowns.deadlines.retain(|_, deadline| *deadline > now);
        cooldowns
            .deadlines
            .entry(destination_url.to_owned())
            .and_modify(|saved| *saved = (*saved).max(deadline_at))
            .or_insert(deadline_at);
        let bytes = serde_json::to_vec_pretty(&cooldowns).map_err(io::Error::other)?;
        let mut dirty_dirs = BTreeSet::new();
        let mut staged = Vec::new();
        for path in write_paths {
            match write_atomic_deferring_dir_sync(&path, &bytes, &mut dirty_dirs) {
                Ok(()) => staged.push(path),
                Err(error) => errors.push(format!("{}: {error}", path.display())),
            }
        }
        let mut synced_dirs = BTreeSet::new();
        let mut dir_errors = BTreeMap::new();
        for dir in dirty_dirs {
            match sync_dir(&dir) {
                Ok(()) => {
                    synced_dirs.insert(dir);
                }
                Err(error) => {
                    dir_errors.insert(dir, error.to_string());
                }
            }
        }
        let mut persisted = false;
        for path in staged {
            let parent = path.parent();
            if parent.is_some_and(|dir| synced_dirs.contains(dir)) {
                persisted = true;
            } else if let Some(dir) = parent
                && let Some(error) = dir_errors.get(dir)
            {
                errors.push(format!("{}: {error}", path.display()));
            }
        }
        if persisted {
            if !errors.is_empty() {
                eprintln!(
                    "narjar push: one destination Retry-After record for {destination_url} could not be saved; another durable copy is available: {}",
                    errors.join("; ")
                );
            }
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "could not persist destination Retry-After for {destination_url}: {}",
                errors.join("; ")
            )))
        }
    }

    fn load_destination_cooldowns(&self) -> io::Result<DestinationCooldowns> {
        let mut merged = DestinationCooldowns::empty();
        let paths = self.destination_cooldowns_paths();
        let copies = paths
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        for path in paths {
            match read_destination_cooldowns(&path) {
                Ok(Some(saved)) => merged.merge(saved),
                Ok(None) => {}
                Err(error) => {
                    return Err(io::Error::new(
                        error.kind(),
                        format!(
                            "cannot safely read destination cooldown copy {}: {error}; refusing to drain because this copy may contain a later Retry-After deadline. Reconcile cooldown copies ({copies}) using any available backup, keep the maximum deadline per destination, and restore the merged record to every copy. Do not clear an unreadable copy until its later deadline is recovered or confirmed expired",
                            path.display()
                        ),
                    ));
                }
            }
        }
        Ok(merged)
    }

    fn eligible_items(
        &self,
        destination_url: &str,
        now: u64,
        attempted: &BTreeSet<String>,
    ) -> io::Result<Vec<(u64, String)>> {
        if self
            .destination_retry_after_at(destination_url, now)?
            .is_some()
        {
            return Ok(Vec::new());
        }
        let mut eligible = Vec::new();
        for name in read_dir_names(&self.pending_dir())? {
            if attempted.contains(&name) {
                continue;
            }
            let item = self.load_item(&name, None);
            if item.conflict || item.permanent || item.next_retry_at > now {
                continue;
            }
            eligible.push((item.enqueued_at, name));
        }
        Ok(eligible)
    }

    fn status(
        &self,
        destination_url: Option<&str>,
        verify_url: Option<&str>,
        netrc_file: Option<&Path>,
        signing_key_file: Option<&Path>,
        min_free_bytes: u64,
    ) -> QueueStatus {
        let now = unix_now();
        let mut items = Vec::new();
        let mut pending_count = 0usize;
        let mut claimed_count = 0usize;
        let mut retry_wait_count = 0usize;
        let mut conflict_count = 0usize;
        let mut permanent_count = 0usize;
        let mut total_bytes = 0u64;
        let mut oldest_age = 0u64;

        for (label, dir) in [
            ("pending", self.pending_dir()),
            ("claimed", self.claimed_dir()),
        ] {
            let Ok(names) = read_dir_names(&dir) else {
                continue;
            };
            for name in names {
                let item = self.load_item(&name, None);
                if label == "claimed" {
                    claimed_count += 1;
                } else {
                    pending_count += 1;
                }
                if item.conflict {
                    conflict_count += 1;
                } else if item.permanent {
                    permanent_count += 1;
                } else if item.last_status == "retry_wait" || item.next_retry_at > now {
                    retry_wait_count += 1;
                }
                total_bytes = total_bytes.saturating_add(item.bytes);
                oldest_age = oldest_age.max(now.saturating_sub(item.enqueued_at));
                items.push(QueueStatusItem {
                    name: item.name,
                    store_path: item.store_path,
                    queue_dir: label.to_owned(),
                    source: item.source,
                    retry_count: item.retry_count,
                    next_retry_at: item.next_retry_at,
                    last_status: item.last_status,
                    last_reason: item.last_reason,
                    conflict: item.conflict,
                    permanent: item.permanent,
                    bytes: item.bytes,
                });
            }
        }

        let free_bytes =
            free_space_bytes(&self.state_dir).or_else(|| free_space_bytes(&self.roots_dir));
        let low_space = free_bytes.is_some_and(|free| free < min_free_bytes);
        let credentials_ok =
            netrc_file.is_none_or(Path::is_file) && signing_key_file.is_none_or(Path::is_file);

        QueueStatus {
            schema: SCHEMA_VERSION,
            updated_at: now,
            destination_url: destination_url.map(str::to_owned),
            verify_url: verify_url.map(str::to_owned),
            credentials_ok,
            pending_count,
            claimed_count,
            retry_wait_count,
            conflict_count,
            permanent_failure_count: permanent_count,
            oldest_queue_age_seconds: oldest_age,
            total_queued_bytes: total_bytes,
            free_bytes,
            low_space,
            last_error: String::new(),
            items,
        }
    }
}

fn read_destination_cooldowns(path: &Path) -> io::Result<Option<DestinationCooldowns>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let cooldowns: DestinationCooldowns =
        serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    if cooldowns.schema != SCHEMA_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unsupported destination cooldown schema {}",
                cooldowns.schema
            ),
        ));
    }
    Ok(Some(cooldowns))
}

fn ceil_seconds(duration: Duration) -> u64 {
    duration
        .as_secs()
        .saturating_add(u64::from(duration.subsec_nanos() != 0))
}

fn retry_deadline_at(now: SystemTime, delay: Duration) -> u64 {
    let since_epoch = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    if delay.is_zero() {
        since_epoch.as_secs()
    } else {
        ceil_seconds(since_epoch.saturating_add(delay))
    }
}

fn retry_deadline_at_after_failure(
    previous: u64,
    now: SystemTime,
    delay: Duration,
    retry_after_at: Option<u64>,
) -> u64 {
    previous
        .max(retry_deadline_at(now, delay))
        .max(retry_after_at.unwrap_or_default())
}

fn order_eligible(eligible: &mut [(u64, String)]) {
    eligible.sort();
}

fn drain(layout: &QueueLayout, args: &Push) -> Result<(), Error> {
    layout
        .ensure_dirs()
        .map_err(|error| Error::runtime(format!("initializing queue directories: {error}")))?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(layout.lock_file())
        .map_err(|error| Error::runtime(format!("opening drain lock: {error}")))?;
    match lock_file(&lock, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            eprintln!("narjar push: another drain worker is active; coalescing");
            return Ok(());
        }
        Err(error) => return Err(Error::runtime(format!("locking drain worker: {error}"))),
    }

    let _recovered = layout
        .recover_abandoned_claims()
        .map_err(|error| Error::runtime(format!("recovering claimed queue roots: {error}")))?;

    let primary_url = args
        .to
        .clone()
        .ok_or_else(|| Error::usage("--to is required for --drain"))?;
    let destination_url = select_destination_url(
        &primary_url,
        args.lan_url.as_ref(),
        args.netrc_file.as_deref(),
        args.insecure_http,
        &layout.store_dir,
    );
    let verify_url = select_verify_url(
        &destination_url,
        args.lan_url.as_ref(),
        args.verify_url.as_ref(),
        &layout.store_dir,
    );

    let creds_ok = args.netrc_file.as_deref().is_none_or(Path::is_file)
        && args.signing_key_file.as_deref().is_none_or(Path::is_file);
    if !creds_ok {
        let mut status = layout.status(
            Some(destination_url.as_str()),
            Some(verify_url.as_str()),
            args.netrc_file.as_deref(),
            args.signing_key_file.as_deref(),
            args.min_free_bytes,
        );
        status.last_error = "missing_credentials".to_owned();
        let _ = layout.save_status(&status);
        return Err(Error::tempfail(
            "missing credentials; retaining pending roots for retry",
        ));
    }

    let mut copy_options =
        NativeCopyOptions::from_args_with_target(args, destination_url.clone(), true)?;
    // Never silently ignore immutable conflicts during queue draining.
    copy_options.ignore_conflicts = false;
    let verify_client = DestinationClient::new(&NativeCopyOptions::from_args_with_target(
        args,
        verify_url.clone(),
        true,
    )?)
    .map_err(Error::runtime)?;

    let signing_key = args.signing_key_file.as_deref();
    let jobs = args.jobs;
    let batch_size = args.batch_size.get();
    let base_backoff = args.base_backoff_secs;
    let max_backoff = args.max_backoff_secs;

    let mut attempted = BTreeSet::new();
    loop {
        let now = unix_now();
        let mut eligible = layout
            .eligible_items(destination_url.as_str(), now, &attempted)
            .map_err(|error| Error::runtime(format!("checking queued retry deadlines: {error}")))?;
        if eligible.is_empty() {
            break;
        }
        order_eligible(&mut eligible);
        let names = eligible
            .into_iter()
            .take(batch_size)
            .map(|(_, name)| name)
            .collect::<Vec<_>>();
        for n in &names {
            attempted.insert(n.clone());
        }
        let batch = layout.claim_items(&names);
        if batch.is_empty() {
            break;
        }

        let retry_after_deferral = drain_batch(
            layout,
            &batch,
            &copy_options,
            &verify_client,
            signing_key,
            jobs,
            base_backoff,
            max_backoff,
            &mut |paths| {
                let prepared = prepare_push_paths(paths, signing_key)
                    .map_err(|error| PushBatchFailure::from_message(error.to_string()))?;
                run_dependency_waves(&prepared.waves, &copy_options, jobs).map(|_| ())
            },
            &mut |base| check_cache_reachable(&verify_url, &layout.store_dir, base),
        )?;

        if retry_after_deferral.is_some() {
            break;
        }
        if !check_cache_reachable(&verify_url, &layout.store_dir, &verify_client) {
            break;
        }
    }

    let status = layout.status(
        Some(destination_url.as_str()),
        Some(verify_url.as_str()),
        args.netrc_file.as_deref(),
        args.signing_key_file.as_deref(),
        args.min_free_bytes,
    );
    let _ = layout.save_status(&status);

    let remaining = status.pending_count + status.claimed_count;
    if remaining == 0 {
        Ok(())
    } else if args.strict_exit {
        Err(Error::runtime(format!(
            "{remaining} queued path(s) remain (conflicts={}, permanent={}, retry_wait={})",
            status.conflict_count, status.permanent_failure_count, status.retry_wait_count
        )))
    } else {
        Err(Error::tempfail(format!(
            "{remaining} queued path(s) retained for retry or review (conflicts={}, permanent={})",
            status.conflict_count, status.permanent_failure_count
        )))
    }
}

#[allow(clippy::too_many_arguments)]
fn drain_batch(
    layout: &QueueLayout,
    batch: &[(String, String)],
    copy_options: &NativeCopyOptions,
    verify_client: &DestinationClient,
    _signing_key: Option<&Path>,
    _jobs: std::num::NonZeroUsize,
    base_backoff_secs: u64,
    max_backoff_secs: u64,
    run_push: &mut dyn FnMut(&[String]) -> Result<(), PushBatchFailure>,
    is_reachable: &mut dyn FnMut(&DestinationClient) -> bool,
) -> Result<Option<RetryAfterDeferral>, Error> {
    if batch.is_empty() {
        return Ok(None);
    }
    let paths = batch.iter().map(|(_, p)| p.clone()).collect::<Vec<_>>();
    match run_push(&paths) {
        Ok(()) => {
            for (name, _) in batch {
                layout.release_covered(name);
            }
            Ok(None)
        }
        Err(failure) => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if failure.kind == PushFailureKind::Transient
                && let Some(deadline_at) = failure.retry_after_at.filter(|deadline| *deadline > now)
            {
                let deferral = RetryAfterDeferral {
                    deadline_at,
                    reason: failure.short_reason.clone(),
                };
                layout
                    .save_destination_retry_after_at(copy_options.target.as_str(), deadline_at)
                    .map_err(|error| {
                        Error::runtime(format!(
                            "persisting destination retry deadline for {} failed: {error}",
                            copy_options.target
                        ))
                    })?;
                defer_batch_for_retry_after(
                    layout,
                    batch,
                    &deferral.reason,
                    deferral.deadline_at,
                    base_backoff_secs,
                    max_backoff_secs,
                )?;
                return Ok(Some(deferral));
            }
            if !is_reachable(verify_client) {
                let transitions = batch
                    .iter()
                    .map(|(name, path)| PendingTransition {
                        name,
                        store_path: path,
                        status: "retry_wait",
                        reason: "destination_unreachable",
                        conflict: false,
                        permanent: false,
                        backoff: true,
                        retry_after_at: failure.retry_after_at,
                        base_backoff_secs,
                        max_backoff_secs,
                    })
                    .collect::<Vec<_>>();
                layout
                    .return_batch_to_pending(&transitions)
                    .map_err(|(name, error)| {
                        Error::runtime(format!(
                            "persisting retry state for queued path {name}: {error}"
                        ))
                    })?;
                return Ok(None);
            }
            if batch.len() > 1 {
                let mid = batch.len() / 2;
                if let Some(deferral) = drain_batch(
                    layout,
                    &batch[..mid],
                    copy_options,
                    verify_client,
                    _signing_key,
                    _jobs,
                    base_backoff_secs,
                    max_backoff_secs,
                    run_push,
                    is_reachable,
                )? {
                    defer_batch_for_retry_after(
                        layout,
                        &batch[mid..],
                        &deferral.reason,
                        deferral.deadline_at,
                        base_backoff_secs,
                        max_backoff_secs,
                    )?;
                    return Ok(Some(deferral));
                }
                return drain_batch(
                    layout,
                    &batch[mid..],
                    copy_options,
                    verify_client,
                    _signing_key,
                    _jobs,
                    base_backoff_secs,
                    max_backoff_secs,
                    run_push,
                    is_reachable,
                );
            }
            let (name, path) = &batch[0];
            let (conflict, permanent) = match failure.kind {
                PushFailureKind::Conflict => (true, false),
                PushFailureKind::Permanent => (false, true),
                PushFailureKind::Transient => (false, false),
            };
            let status = if conflict {
                "conflict"
            } else if permanent {
                "permanent_failure"
            } else {
                "retry_wait"
            };
            layout
                .return_to_pending(PendingTransition {
                    name,
                    store_path: path,
                    status,
                    reason: &failure.short_reason,
                    conflict,
                    permanent,
                    backoff: !(conflict || permanent),
                    retry_after_at: failure.retry_after_at,
                    base_backoff_secs,
                    max_backoff_secs,
                })
                .map_err(|error| {
                    Error::runtime(format!(
                        "persisting retry state for queued path {name}: {error}"
                    ))
                })?;
            Ok(None)
        }
    }
}

fn defer_batch_for_retry_after(
    layout: &QueueLayout,
    batch: &[(String, String)],
    reason: &str,
    deadline_at: u64,
    base_backoff_secs: u64,
    max_backoff_secs: u64,
) -> Result<(), Error> {
    let transitions = batch
        .iter()
        .map(|(name, store_path)| PendingTransition {
            name,
            store_path,
            status: "retry_wait",
            reason,
            conflict: false,
            permanent: false,
            backoff: true,
            retry_after_at: Some(deadline_at),
            base_backoff_secs,
            max_backoff_secs,
        })
        .collect::<Vec<_>>();
    layout
        .return_batch_to_pending(&transitions)
        .map_err(|(name, error)| {
            Error::runtime(format!(
                "persisting retry state for queued path {name}: {error}"
            ))
        })
}

fn check_cache_reachable(base_url: &HttpUrl, store_dir: &Path, client: &DestinationClient) -> bool {
    let url = base_url.endpoint(&["nix-cache-info"]);
    let Ok(GetResponse::Found(body)) = get_bounded(
        &client.agent,
        &url,
        None,
        4096,
        LookupPurpose::UpstreamProbe,
    ) else {
        return false;
    };
    let expected = format!(
        "StoreDir: {}",
        store_dir.to_string_lossy().trim_end_matches('/')
    );
    String::from_utf8_lossy(&body)
        .lines()
        .any(|line| line.trim() == expected)
}

fn select_destination_url(
    primary: &HttpUrl,
    lan: Option<&HttpUrl>,
    netrc_file: Option<&Path>,
    allow_insecure_http: bool,
    store_dir: &Path,
) -> HttpUrl {
    let Some(lan_url) = lan else {
        return primary.clone();
    };
    if !lan_url.is_https() && !allow_insecure_http {
        return primary.clone();
    }
    let Some(netrc) = netrc_file else {
        return primary.clone();
    };
    if crate::operator::netrc_authorization(netrc, lan_url, allow_insecure_http)
        .ok()
        .flatten()
        .is_none()
    {
        return primary.clone();
    }
    let agent = crate::http_client::idle_agent(Duration::from_secs(2));
    let url = lan_url.endpoint(&["nix-cache-info"]);
    let expected = format!(
        "StoreDir: {}",
        store_dir.to_string_lossy().trim_end_matches('/')
    );
    match get_bounded(&agent, &url, None, 4096, LookupPurpose::UpstreamProbe) {
        Ok(GetResponse::Found(body))
            if String::from_utf8_lossy(&body)
                .lines()
                .any(|line| line.trim() == expected) =>
        {
            lan_url.clone()
        }
        _ => primary.clone(),
    }
}

fn select_verify_url(
    primary: &HttpUrl,
    lan: Option<&HttpUrl>,
    explicit_verify: Option<&HttpUrl>,
    store_dir: &Path,
) -> HttpUrl {
    if let Some(url) = explicit_verify {
        return url.clone();
    }
    if let Some(lan_url) = lan {
        let agent = crate::http_client::idle_agent(Duration::from_secs(2));
        let url = lan_url.endpoint(&["nix-cache-info"]);
        let expected = format!(
            "StoreDir: {}",
            store_dir.to_string_lossy().trim_end_matches('/')
        );
        if let Ok(GetResponse::Found(body)) =
            get_bounded(&agent, &url, None, 4096, LookupPurpose::UpstreamProbe)
            && String::from_utf8_lossy(&body)
                .lines()
                .any(|line| line.trim() == expected)
        {
            return lan_url.clone();
        }
    }
    primary.clone()
}

pub(super) fn is_non_shareable_store_path(store_path: &str) -> bool {
    let name = basename(store_path);
    match name.split_once('-') {
        Some((_, suffix)) => NON_SHAREABLE_DERIVATION_NAMES.contains(&suffix),
        None => false,
    }
}

fn validate_store_path(raw: &str, store_dir: &Path, require_exists: bool) -> Option<String> {
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let norm_store = store_dir.to_string_lossy().trim_end_matches('/').to_owned();
    let prefix = format!("{norm_store}/");
    let rest = raw.strip_prefix(&prefix)?;
    if rest.is_empty() || rest.contains('/') || rest.contains("..") || rest.ends_with(".drv") {
        return None;
    }
    validate_store_basename(rest).ok()?;
    let canonical = format!("{norm_store}/{rest}");
    if require_exists && fs::symlink_metadata(&canonical).is_err() {
        return None;
    }
    Some(canonical)
}

fn read_symlink_store_path(link_path: &Path, store_dir: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(link_path).ok()?;
    if !meta.file_type().is_symlink() {
        return None;
    }
    let target = fs::read_link(link_path).ok()?;
    if !target.is_absolute() {
        return None;
    }
    validate_store_path(&target.to_string_lossy(), store_dir, true)
}

fn read_request_file_nofollow(path: &Path, store_dir: &Path) -> io::Result<Vec<String>> {
    // Leaf-only O_NOFOLLOW keeps macOS /var -> /private/var and /tmp -> /private/tmp working.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::NOFOLLOW.bits() as i32)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.len() > MAX_REQUEST_FILE_BYTES {
        return Ok(Vec::new());
    }
    let mut text = String::new();
    file.take(MAX_REQUEST_FILE_BYTES)
        .read_to_string(&mut text)?;
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    for token in text.split_whitespace() {
        if let Some(valid) = validate_store_path(token, store_dir, true)
            && seen.insert(valid.clone())
        {
            found.push(valid);
        }
    }
    Ok(found)
}

fn write_user_request_file(req_dir: &Path, paths: &[String]) -> io::Result<PathBuf> {
    ensure_private_dir(req_dir)?;
    let mut content = String::new();
    for path in paths {
        content.push_str(path);
        content.push('\n');
    }
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let final_path = req_dir.join(format!("{stamp}-{}.paths", std::process::id()));
    atomic_write_private(&final_path, content.as_bytes())?;
    Ok(final_path)
}

fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    if !dir.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let meta = fs::metadata(dir)?;
    if meta.permissions().mode() & 0o777 != 0o700 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn atomic_write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut dirty_dirs = BTreeSet::new();
    write_atomic_deferring_dir_sync(path, bytes, &mut dirty_dirs)?;
    sync_dirs(dirty_dirs)
}

fn write_atomic_deferring_dir_sync(
    path: &Path,
    bytes: &[u8],
    dirty_dirs: &mut BTreeSet<PathBuf>,
) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let tmp = parent.join(format!(
        ".{name}.{}.{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    } else {
        dirty_dirs.insert(parent.to_path_buf());
    }
    result
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    OpenOptions::new().read(true).open(dir)?.sync_all()
}

fn sync_dirs(dirs: BTreeSet<PathBuf>) -> io::Result<()> {
    for dir in dirs {
        sync_dir(&dir)?;
    }
    Ok(())
}

fn atomic_symlink(target: &str, link_path: &Path) -> io::Result<()> {
    let parent = link_path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "symlink has no parent"))?;
    let name = link_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tmp");
    let tmp = parent.join(format!(
        ".{name}.{}.{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let result = (|| -> io::Result<()> {
        symlink(target, &tmp)?;
        fs::rename(&tmp, link_path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn read_dir_names(dir: &Path) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with('.') {
            names.push(name);
        }
    }
    Ok(names)
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn is_permission_or_readonly(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
    )
}

fn free_space_bytes(path: &Path) -> Option<u64> {
    let stats = statvfs(path).ok()?;
    Some(stats.f_bavail.saturating_mul(stats.f_frsize))
}

fn run_signal_cmd(cmd: &str) {
    let mut parts = cmd.split_whitespace();
    let Some(program) = parts.next() else {
        return;
    };
    let _ = Command::new(program)
        .args(parts)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

#[derive(Debug, Serialize)]
struct EnqueueOutcome {
    queued: usize,
    deduped: usize,
    rejected: Vec<String>,
    skipped_non_shareable: Vec<String>,
    mode: String,
}

#[derive(Debug, Serialize)]
struct ReconcileOutcome {
    collected: usize,
    queued: usize,
    deduped: usize,
    consumed_requests: usize,
}

#[derive(Debug, Serialize, Deserialize)]
struct QueueItem {
    schema: u32,
    name: String,
    store_path: String,
    source: String,
    #[serde(deserialize_with = "deserialize_timestamp")]
    enqueued_at: u64,
    #[serde(deserialize_with = "deserialize_timestamp")]
    updated_at: u64,
    #[serde(default, deserialize_with = "deserialize_opt_timestamp")]
    last_attempt_at: Option<u64>,
    #[serde(default)]
    retry_count: u32,
    #[serde(default, deserialize_with = "deserialize_timestamp")]
    next_retry_at: u64,
    #[serde(default)]
    last_status: String,
    #[serde(default)]
    last_reason: String,
    #[serde(default)]
    permanent: bool,
    #[serde(default)]
    conflict: bool,
    #[serde(default)]
    bytes: u64,
}

fn parse_timestamp_value(value: &serde_json::Value) -> u64 {
    if let Some(secs) = value.as_u64() {
        return secs;
    }
    let Some(s) = value.as_str() else {
        return 0;
    };
    if let Ok(secs) = s.parse::<u64>() {
        return secs;
    }
    // Parse UTC ISO-8601 "YYYY-MM-DDTHH:MM:SSZ" emitted by existing schema-1 files.
    let bytes = s.as_bytes();
    if bytes.len() == 20
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[19] == b'Z'
    {
        let parse2 = |i: usize| s.get(i..i + 2).and_then(|p| p.parse::<i64>().ok());
        let parse4 = |i: usize| s.get(i..i + 4).and_then(|p| p.parse::<i64>().ok());
        if let (Some(y), Some(m), Some(d), Some(hh), Some(mm), Some(ss)) = (
            parse4(0),
            parse2(5),
            parse2(8),
            parse2(11),
            parse2(14),
            parse2(17),
        ) {
            return days_from_civil(y, m, d)
                .saturating_mul(86_400)
                .saturating_add(hh * 3600 + mm * 60 + ss)
                .max(0) as u64;
        }
    }
    0
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn deserialize_timestamp<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    Ok(parse_timestamp_value(&val))
}

fn deserialize_opt_timestamp<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(val.map(|v| parse_timestamp_value(&v)).filter(|t| *t > 0))
}

#[derive(Debug, Serialize)]
struct QueueStatusItem {
    name: String,
    store_path: String,
    queue_dir: String,
    source: String,
    retry_count: u32,
    next_retry_at: u64,
    last_status: String,
    last_reason: String,
    conflict: bool,
    permanent: bool,
    bytes: u64,
}

#[derive(Debug, Serialize)]
struct QueueStatus {
    schema: u32,
    updated_at: u64,
    destination_url: Option<String>,
    verify_url: Option<String>,
    credentials_ok: bool,
    pending_count: usize,
    claimed_count: usize,
    retry_wait_count: usize,
    conflict_count: usize,
    permanent_failure_count: usize,
    oldest_queue_age_seconds: u64,
    total_queued_bytes: u64,
    free_bytes: Option<u64>,
    low_space: bool,
    last_error: String,
    items: Vec<QueueStatusItem>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_deadline_rounds_subsecond_jitter_up_to_one_second() {
        assert_eq!(ceil_seconds(Duration::from_millis(501)), 1);
        assert_eq!(ceil_seconds(Duration::from_secs(1)), 1);
        assert_eq!(ceil_seconds(Duration::from_millis(1501)), 2);
    }

    #[test]
    fn retry_deadline_ceil_uses_subsecond_current_time() {
        let now = UNIX_EPOCH + Duration::from_millis(999);
        assert_eq!(retry_deadline_at(now, Duration::from_millis(501)), 2);
        assert_eq!(retry_deadline_at(now, Duration::from_millis(1)), 1);
        assert_eq!(retry_deadline_at(now, Duration::ZERO), 0);
    }

    #[test]
    fn a_new_failure_never_shortens_a_persisted_retry_deadline() {
        let now = UNIX_EPOCH + Duration::from_millis(999);
        assert_eq!(
            retry_deadline_at_after_failure(60, now, Duration::from_secs(1), None),
            60
        );
        assert_eq!(
            retry_deadline_at_after_failure(1, now, Duration::from_secs(1), None),
            2
        );
        assert_eq!(
            retry_deadline_at_after_failure(1, now, Duration::from_secs(1), Some(90)),
            90
        );
        assert_eq!(
            retry_deadline_at_after_failure(120, now, Duration::from_secs(1), Some(90)),
            120
        );
        assert_eq!(
            retry_deadline_at_after_failure(1, now, Duration::from_secs(1), Some(u64::MAX)),
            u64::MAX
        );
    }

    #[test]
    fn server_retry_after_deadline_is_persisted_for_batch_and_blocks_unclaimed_roots() {
        let tmp = tempdir().unwrap();
        let l = layout(tmp.path());
        l.ensure_dirs().unwrap();
        let store_path = make_output(&l.store_dir, 900, "retry-after-overflow");
        let second_path = make_output(&l.store_dir, 901, "also-deferred");
        let unclaimed_path = make_output(&l.store_dir, 902, "shared-dependency-root");
        l.enqueue_paths(
            &[
                store_path.clone(),
                second_path.clone(),
                unclaimed_path.clone(),
            ],
            "system",
            None,
            None,
        )
        .unwrap();
        let names = [
            basename(&store_path).to_owned(),
            basename(&second_path).to_owned(),
        ];
        let unclaimed_name = basename(&unclaimed_path).to_owned();
        let claimed = l.claim_items(&names);
        let opts = test_copy_options();
        let dummy_client = DestinationClient::new(&opts).unwrap();
        let mut push_attempts = 0;
        let mut reachability_checks = 0;

        let deferral = drain_batch(
            &l,
            &claimed,
            &opts,
            &dummy_client,
            None,
            std::num::NonZeroUsize::new(2).unwrap(),
            1,
            60,
            &mut |_| {
                push_attempts += 1;
                Err(PushBatchFailure {
                    kind: PushFailureKind::Transient,
                    short_reason: "http_503_service_unavailable".to_owned(),
                    message: "HTTP 503 Service Unavailable".to_owned(),
                    retry_after_at: Some(u64::MAX),
                })
            },
            &mut |_| {
                reachability_checks += 1;
                true
            },
        )
        .expect("retry metadata should be persisted")
        .expect("a future server deadline should defer the batch");

        assert_eq!(deferral.deadline_at, u64::MAX);
        assert_eq!(
            push_attempts, 1,
            "do not split and retry before the server deadline"
        );
        assert_eq!(
            reachability_checks, 0,
            "do not probe before the server deadline"
        );
        for name in names {
            let loaded = l.load_item(&name, None);
            assert_eq!(loaded.next_retry_at, u64::MAX);
            let stored = fs::read_to_string(l.item_file(&name)).unwrap();
            let restored: QueueItem = serde_json::from_str(&stored).unwrap();
            assert_eq!(restored.next_retry_at, u64::MAX);
        }

        let next_drain = layout(tmp.path());
        next_drain
            .save_destination_retry_after_at(opts.target.as_str(), unix_now().saturating_add(1))
            .unwrap();
        assert_eq!(
            next_drain
                .destination_retry_after_at(opts.target.as_str(), unix_now())
                .unwrap(),
            Some(u64::MAX),
            "a later failure must not shorten a saved destination deadline"
        );
        assert!(
            next_drain
                .eligible_items(opts.target.as_str(), unix_now(), &BTreeSet::new())
                .unwrap()
                .is_empty(),
            "a later drain must honor the persisted destination deadline for unclaimed roots"
        );
        assert_eq!(
            next_drain
                .eligible_items("http://another-cache:1", unix_now(), &BTreeSet::new())
                .unwrap()
                .into_iter()
                .map(|(_, name)| name)
                .collect::<Vec<_>>(),
            vec![unclaimed_name],
            "the cooldown is scoped to the destination that returned Retry-After"
        );
    }

    #[test]
    fn retry_metadata_write_failure_keeps_the_root_claimed_and_propagates() {
        let tmp = tempdir().unwrap();
        let l = layout(tmp.path());
        l.ensure_dirs().unwrap();
        let store_path = make_output(&l.store_dir, 903, "retry-write-failure");
        let name = basename(&store_path).to_owned();
        l.enqueue_paths(std::slice::from_ref(&store_path), "system", None, None)
            .unwrap();
        let claimed = l.claim_items(std::slice::from_ref(&name));
        assert_eq!(claimed.len(), 1);

        fs::remove_file(l.item_file(&name)).unwrap();
        fs::create_dir(l.item_file(&name)).unwrap();
        let opts = test_copy_options();
        let client = DestinationClient::new(&opts).unwrap();
        let result = drain_batch(
            &l,
            &claimed,
            &opts,
            &client,
            None,
            std::num::NonZeroUsize::new(1).unwrap(),
            1,
            60,
            &mut |_| {
                Err(PushBatchFailure {
                    kind: PushFailureKind::Transient,
                    short_reason: "http_503_service_unavailable".to_owned(),
                    message: "HTTP 503 Service Unavailable".to_owned(),
                    retry_after_at: Some(u64::MAX),
                })
            },
            &mut |_| true,
        );

        assert!(
            result.is_err(),
            "metadata write errors must reach the drain"
        );
        assert!(l.claimed_dir().join(&name).exists());
        assert!(!l.pending_dir().join(&name).exists());
        assert_eq!(
            l.destination_retry_after_at(opts.target.as_str(), unix_now())
                .unwrap(),
            Some(u64::MAX),
            "the destination cooldown is persisted before any claimed root becomes eligible"
        );
    }

    #[test]
    fn primary_cooldown_failure_uses_mirror_for_unclaimed_and_new_roots() {
        let tmp = tempdir().unwrap();
        let l = layout(tmp.path());
        l.ensure_dirs().unwrap();
        let paths = [
            make_output(&l.store_dir, 904, "claimed-retry-after-a"),
            make_output(&l.store_dir, 905, "claimed-retry-after-b"),
            make_output(&l.store_dir, 906, "unclaimed-retry-after"),
        ];
        l.enqueue_paths(&paths, "system", None, None).unwrap();
        let claimed_names = [
            basename(&paths[0]).to_owned(),
            basename(&paths[1]).to_owned(),
        ];
        let unclaimed_name = basename(&paths[2]).to_owned();
        let claimed = l.claim_items(&claimed_names);
        assert_eq!(claimed.len(), 2);

        // Force the state-directory record to fail; the roots-directory mirror must succeed.
        fs::create_dir(l.destination_cooldowns_file()).unwrap();
        let opts = test_copy_options();
        let client = DestinationClient::new(&opts).unwrap();
        let result = drain_batch(
            &l,
            &claimed,
            &opts,
            &client,
            None,
            std::num::NonZeroUsize::new(2).unwrap(),
            1,
            60,
            &mut |_| {
                Err(PushBatchFailure {
                    kind: PushFailureKind::Transient,
                    short_reason: "http_503_service_unavailable".to_owned(),
                    message: "HTTP 503 Service Unavailable".to_owned(),
                    retry_after_at: Some(u64::MAX),
                })
            },
            &mut |_| true,
        );
        assert_eq!(
            result.expect("the mirrored cooldown should persist"),
            Some(RetryAfterDeferral {
                deadline_at: u64::MAX,
                reason: "http_503_service_unavailable".to_owned(),
            })
        );

        let newly_enqueued = make_output(&l.store_dir, 907, "queued-during-cooldown");
        let newly_enqueued_name = basename(&newly_enqueued).to_owned();
        l.enqueue_paths(std::slice::from_ref(&newly_enqueued), "system", None, None)
            .unwrap();

        let next_drain = layout(tmp.path());
        fs::remove_dir(next_drain.destination_cooldowns_file()).unwrap();
        let recovered = next_drain.recover_abandoned_claims().unwrap();
        assert_eq!(recovered, 0, "the failed batch was safely returned");
        assert!(
            next_drain
                .eligible_items(opts.target.as_str(), unix_now(), &BTreeSet::new())
                .unwrap()
                .is_empty(),
            "a later drain must not retry any root before the fallback deadline"
        );
        let other_destination = next_drain
            .eligible_items("http://another-cache:1", unix_now(), &BTreeSet::new())
            .unwrap()
            .into_iter()
            .map(|(_, name)| name)
            .collect::<BTreeSet<_>>();
        assert_eq!(
            other_destination,
            BTreeSet::from([unclaimed_name, newly_enqueued_name]),
            "the mirror blocks roots added after the failed batch for this destination only"
        );
    }

    #[test]
    fn corrupt_cooldown_copy_fails_closed_with_reconciliation_diagnostic() {
        let tmp = tempdir().unwrap();
        let l = layout(tmp.path());
        l.ensure_dirs().unwrap();
        let destination = "http://retry-after-cache:1";
        l.save_destination_retry_after_at(destination, u64::MAX)
            .unwrap();
        fs::write(l.destination_cooldowns_file(), b"not-json").unwrap();

        let error = l
            .eligible_items(destination, unix_now(), &BTreeSet::new())
            .expect_err("a readable mirror cannot prove the corrupt copy has no later deadline")
            .to_string();

        assert!(error.contains(&l.destination_cooldowns_file().display().to_string()));
        assert!(error.contains(&l.destination_cooldowns_backup_file().display().to_string()));
        assert!(error.contains("refusing to drain"));
        assert!(error.contains("may contain a later Retry-After deadline"));
        assert!(error.contains("keep the maximum deadline per destination"));
        assert!(error.contains("Do not clear an unreadable copy"));
    }

    #[test]
    fn retry_after_persistence_error_propagates_when_both_copies_fail() {
        let tmp = tempdir().unwrap();
        let l = layout(tmp.path());
        l.ensure_dirs().unwrap();
        let store_path = make_output(&l.store_dir, 908, "unpersistable-retry-after");
        let name = basename(&store_path).to_owned();
        l.enqueue_paths(std::slice::from_ref(&store_path), "system", None, None)
            .unwrap();
        let claimed = l.claim_items(std::slice::from_ref(&name));
        assert_eq!(claimed.len(), 1);
        fs::create_dir(l.destination_cooldowns_file()).unwrap();
        fs::create_dir(l.destination_cooldowns_backup_file()).unwrap();

        let opts = test_copy_options();
        let client = DestinationClient::new(&opts).unwrap();
        let result = drain_batch(
            &l,
            &claimed,
            &opts,
            &client,
            None,
            std::num::NonZeroUsize::new(1).unwrap(),
            1,
            60,
            &mut |_| {
                Err(PushBatchFailure {
                    kind: PushFailureKind::Transient,
                    short_reason: "http_503_service_unavailable".to_owned(),
                    message: "HTTP 503 Service Unavailable".to_owned(),
                    retry_after_at: Some(u64::MAX),
                })
            },
            &mut |_| true,
        );

        assert!(
            result.is_err(),
            "both failed durable copies must be reported"
        );
        assert!(l.claimed_dir().join(&name).exists());
        assert!(!l.pending_dir().join(&name).exists());
    }

    #[test]
    fn due_queue_items_are_ordered_by_enqueue_time_before_retry_history() {
        let mut eligible = vec![
            (2, "newer-low-retry-count".to_owned()),
            (1, "older-high-retry-count".to_owned()),
            (1, "older-stable-tie".to_owned()),
        ];
        order_eligible(&mut eligible);
        assert_eq!(
            eligible,
            [
                (1, "older-high-retry-count".to_owned()),
                (1, "older-stable-tie".to_owned()),
                (2, "newer-low-retry-count".to_owned()),
            ]
        );
    }

    use tempfile::tempdir;

    fn fake_name(idx: u32, suffix: &str) -> String {
        let alphabet = b"0123456789abcdfghijklmnpqrsvwxyz";
        let mut h = String::with_capacity(32);
        let mut v = idx;
        for _ in 0..32 {
            h.push(alphabet[(v as usize) % alphabet.len()] as char);
            v = v.wrapping_mul(31).wrapping_add(7);
        }
        format!("{h}-{suffix}")
    }

    fn make_output(store: &Path, idx: u32, suffix: &str) -> String {
        let p = store.join(fake_name(idx, suffix));
        fs::write(&p, suffix.as_bytes()).unwrap();
        p.to_string_lossy().into_owned()
    }

    fn layout(dir: &Path) -> QueueLayout {
        let store = dir.join("store");
        fs::create_dir_all(&store).unwrap();
        QueueLayout {
            roots_dir: dir.join("roots"),
            state_dir: dir.join("state"),
            store_dir: store,
        }
    }

    fn test_copy_options() -> NativeCopyOptions {
        NativeCopyOptions {
            target: "http://127.0.0.1:1".parse().unwrap(),
            netrc_file: None,
            insecure_http: true,
            destination_narinfo: super::super::DestinationNarinfoPolicy::ReuseExisting,
            destination_keys: None,
            verify_nar: false,
            verify_claims: false,
            ignore_conflicts: false,
            compression: narjar::object::WireEncoding::Raw,
            timeout_seconds: std::num::NonZeroU64::new(2).unwrap(),
            response_timeout_seconds: std::num::NonZeroU64::new(2).unwrap(),
            trusted_upstreams: super::super::TrustedUpstreams::from_configuration(&[], &[])
                .unwrap(),
        }
    }

    #[test]
    fn enqueue_skips_non_shareable_devenv_shell_wrappers_and_invalid_paths() {
        let tmp = tempdir().unwrap();
        let l = layout(tmp.path());
        let shell = make_output(&l.store_dir, 1, "devenv-shell");
        let shell_env = make_output(&l.store_dir, 2, "devenv-shell-env");
        let profile = make_output(&l.store_dir, 3, "devenv-profile");
        let hm = make_output(&l.store_dir, 4, "home-manager-generation");
        let helper = make_output(&l.store_dir, 5, "devenv-shell-helper");
        let drv = make_output(&l.store_dir, 6, "pkg.drv");

        let res = l
            .enqueue_paths(
                &[
                    shell.clone(),
                    shell_env.clone(),
                    profile.clone(),
                    hm.clone(),
                    helper.clone(),
                    drv,
                    "/etc/passwd".to_owned(),
                ],
                "post-build-hook",
                None,
                None,
            )
            .unwrap();
        assert_eq!(res.queued, 3);
        assert_eq!(res.rejected.len(), 2);
        assert_eq!(res.skipped_non_shareable.len(), 2);
        let pending = read_dir_names(&l.pending_dir()).unwrap();
        assert_eq!(pending.len(), 3);
        assert!(pending.contains(&basename(&profile).to_owned()));
        assert!(pending.contains(&basename(&hm).to_owned()));
        assert!(pending.contains(&basename(&helper).to_owned()));
    }

    #[test]
    fn upgrade_cutover_recovers_preexisting_pending_and_claimed_entries() {
        let tmp = tempdir().unwrap();
        let l = layout(tmp.path());
        l.ensure_dirs().unwrap();
        let p_pending = make_output(&l.store_dir, 10, "pending-before-cutover");
        let p_claimed = make_output(&l.store_dir, 11, "claimed-in-flight-cutover");
        let n_pending = basename(&p_pending);
        let n_claimed = basename(&p_claimed);

        symlink(&p_pending, l.pending_dir().join(n_pending)).unwrap();
        symlink(&p_claimed, l.claimed_dir().join(n_claimed)).unwrap();
        // Seed legacy schema-1 metadata files matching existing queue format.
        fs::write(
            l.item_file(n_claimed),
            serde_json::json!({
                "schema": 1,
                "name": n_claimed,
                "store_path": p_claimed,
                "source": "post-build-hook",
                "enqueued_at": "2026-12-27T19:00:00Z",
                "updated_at": "2026-12-27T19:00:05Z",
                "retry_count": 1,
                "last_status": "uploading"
            })
            .to_string(),
        )
        .unwrap();

        // Duplicate enqueue while claimed must preserve strictly one root.
        let dup = l
            .enqueue_paths(std::slice::from_ref(&p_claimed), "reconcile", None, None)
            .unwrap();
        assert_eq!(dup.deduped, 1);
        assert_eq!(dup.queued, 0);
        assert!(!l.pending_dir().join(n_claimed).exists());

        let recovered = l.recover_abandoned_claims().unwrap();
        assert_eq!(recovered, 1);
        assert!(l.pending_dir().join(n_pending).exists());
        assert!(l.pending_dir().join(n_claimed).exists());
        assert!(read_dir_names(&l.claimed_dir()).unwrap().is_empty());
        assert_eq!(l.load_item(n_claimed, None).retry_count, 1);
        assert!(l.load_item(n_claimed, None).enqueued_at > 1_700_000_000);
    }

    #[test]
    fn drain_splits_batch_to_isolate_permanent_error_and_retry_clears_hold() {
        let tmp = tempdir().unwrap();
        let l = layout(tmp.path());
        l.ensure_dirs().unwrap();
        let outputs = (0..130u32)
            .map(|i| make_output(&l.store_dir, 100 + i, &format!("pkg-{i:03}")))
            .collect::<Vec<_>>();
        let bad = outputs[64].clone();
        let bad_name = basename(&bad).to_owned();
        l.enqueue_paths(&outputs, "system", None, None).unwrap();

        let opts = NativeCopyOptions {
            target: "http://127.0.0.1:1".parse().unwrap(),
            netrc_file: None,
            insecure_http: true,
            destination_narinfo: super::super::DestinationNarinfoPolicy::ReuseExisting,
            destination_keys: None,
            verify_nar: true,
            verify_claims: true,
            ignore_conflicts: false,
            compression: narjar::object::WireEncoding::Raw,
            timeout_seconds: std::num::NonZeroU64::new(2).unwrap(),
            response_timeout_seconds: std::num::NonZeroU64::new(2).unwrap(),
            trusted_upstreams: super::super::TrustedUpstreams::from_configuration(&[], &[])
                .unwrap(),
        };
        let dummy_client = DestinationClient::new(&opts).unwrap();
        let claimed = l.claim_items(&read_dir_names(&l.pending_dir()).unwrap());
        let mut uploaded = 0usize;
        let _ = drain_batch(
            &l,
            &claimed,
            &opts,
            &dummy_client,
            None,
            std::num::NonZeroUsize::new(1).unwrap(),
            0,
            60,
            &mut |paths| {
                if paths.contains(&bad) {
                    Err(PushBatchFailure::from_message(format!(
                        "HTTP 400 Bad Request for {bad}"
                    )))
                } else {
                    uploaded += paths.len();
                    Ok(())
                }
            },
            &mut |_| true,
        );
        assert_eq!(uploaded, 129);
        let st = l.status(None, None, None, None, 0);
        assert_eq!(st.pending_count, 1);
        assert_eq!(st.permanent_failure_count, 1);
        assert_eq!(st.items[0].name, bad_name);
        assert_eq!(st.items[0].last_reason, "http_400_bad_request");

        let reset = l.retry_items(&[], false, true, None).unwrap();
        assert_eq!(reset, 1);
        let st2 = l.status(None, None, None, None, 0);
        assert_eq!(st2.permanent_failure_count, 0);
        assert_eq!(st2.items[0].last_status, "queued");
    }

    #[test]
    fn reconcile_handles_missing_dirs_and_rejects_request_symlinks() {
        let tmp = tempdir().unwrap();
        let l = layout(tmp.path());
        let ok = make_output(&l.store_dir, 500, "ai-codex");
        let shell = make_output(&l.store_dir, 501, "devenv-shell");
        let req_dir = tmp.path().join("requests");
        fs::create_dir_all(&req_dir).unwrap();
        fs::write(
            req_dir.join("001.paths"),
            format!("{ok}\n{shell}\n/etc/shadow\n"),
        )
        .unwrap();
        symlink("/etc/passwd", req_dir.join("evil.paths")).unwrap();

        let missing = tmp.path().join("does-not-exist");
        let summary = l
            .reconcile(
                std::slice::from_ref(&missing),
                std::slice::from_ref(&missing),
                std::slice::from_ref(&req_dir),
                None,
            )
            .unwrap();
        assert_eq!(summary.queued, 1);
        assert_eq!(summary.consumed_requests, 1);
        assert!(fs::symlink_metadata(req_dir.join("evil.paths")).is_ok());
        assert!(!req_dir.join("001.paths").exists());
    }

    #[test]
    fn drain_batch_marks_worker_conflict_without_retry_wait() {
        let tmp = tempdir().unwrap();
        let l = layout(tmp.path());
        l.ensure_dirs().unwrap();
        let conflict_path = make_output(&l.store_dir, 600, "conflict-pkg");
        let conflict_name = basename(&conflict_path).to_owned();
        l.enqueue_paths(std::slice::from_ref(&conflict_path), "system", None, None)
            .unwrap();

        let opts = NativeCopyOptions {
            target: "http://127.0.0.1:1".parse().unwrap(),
            netrc_file: None,
            insecure_http: true,
            destination_narinfo: super::super::DestinationNarinfoPolicy::ReuseExisting,
            destination_keys: None,
            verify_nar: true,
            verify_claims: true,
            ignore_conflicts: false,
            compression: narjar::object::WireEncoding::Raw,
            timeout_seconds: std::num::NonZeroU64::new(2).unwrap(),
            response_timeout_seconds: std::num::NonZeroU64::new(2).unwrap(),
            trusted_upstreams: super::super::TrustedUpstreams::from_configuration(&[], &[])
                .unwrap(),
        };
        let dummy_client = DestinationClient::new(&opts).unwrap();
        let claimed = l.claim_items(std::slice::from_ref(&conflict_name));
        let path_for_worker = conflict_path.clone();
        let _ = drain_batch(
            &l,
            &claimed,
            &opts,
            &dummy_client,
            None,
            std::num::NonZeroUsize::new(1).unwrap(),
            60,
            600,
            &mut |_| {
                let path = path_for_worker.clone();
                let worker = std::thread::spawn(move || {
                    Err(PushError::new(format!(
                        "immutable destination conflict for {path}"
                    )))
                });
                super::super::collect_copy_worker_results(vec![worker]).map(|_| ())
            },
            &mut |_| true,
        );

        let st = l.status(None, None, None, None, 0);
        assert_eq!(st.pending_count, 1);
        assert_eq!(st.conflict_count, 1);
        assert_eq!(st.retry_wait_count, 0);
        assert_eq!(st.items[0].name, conflict_name);
        assert_eq!(st.items[0].last_status, "conflict");
        assert_eq!(st.items[0].last_reason, "immutable_conflict");
        assert!(st.items[0].conflict);
        let item = l.load_item(&conflict_name, None);
        assert!(item.conflict);
        assert!(!item.permanent);
        assert_eq!(item.next_retry_at, 0);
    }

    #[test]
    fn drain_batch_isolates_mixed_conflict_and_transient_failures() {
        let tmp = tempdir().unwrap();
        let l = layout(tmp.path());
        l.ensure_dirs().unwrap();
        let conflict_path = make_output(&l.store_dir, 601, "conflict-pkg");
        let transient_path = make_output(&l.store_dir, 602, "transient-pkg");
        let conflict_name = basename(&conflict_path).to_owned();
        let transient_name = basename(&transient_path).to_owned();
        l.enqueue_paths(
            &[conflict_path.clone(), transient_path.clone()],
            "system",
            None,
            None,
        )
        .unwrap();

        let opts = NativeCopyOptions {
            target: "http://127.0.0.1:1".parse().unwrap(),
            netrc_file: None,
            insecure_http: true,
            destination_narinfo: super::super::DestinationNarinfoPolicy::ReuseExisting,
            destination_keys: None,
            verify_nar: true,
            verify_claims: true,
            ignore_conflicts: false,
            compression: narjar::object::WireEncoding::Raw,
            timeout_seconds: std::num::NonZeroU64::new(2).unwrap(),
            response_timeout_seconds: std::num::NonZeroU64::new(2).unwrap(),
            trusted_upstreams: super::super::TrustedUpstreams::from_configuration(&[], &[])
                .unwrap(),
        };
        let dummy_client = DestinationClient::new(&opts).unwrap();
        let claimed = l.claim_items(&[conflict_name.clone(), transient_name.clone()]);
        let conflict_clone = conflict_path.clone();
        let _ = drain_batch(
            &l,
            &claimed,
            &opts,
            &dummy_client,
            None,
            std::num::NonZeroUsize::new(2).unwrap(),
            60,
            600,
            &mut |paths| {
                let mut workers = Vec::new();
                if paths.contains(&conflict_clone) {
                    let path = conflict_clone.clone();
                    workers.push(std::thread::spawn(move || {
                        Err(PushError::new(format!(
                            "immutable destination conflict for {path}"
                        )))
                    }));
                }
                if paths.contains(&transient_path) {
                    workers.push(std::thread::spawn(|| {
                        Err(PushError::new("PUT https://cache/nar/x failed: timed out"))
                    }));
                }
                super::super::collect_copy_worker_results(workers).map(|_| ())
            },
            &mut |_| true,
        );

        let st = l.status(None, None, None, None, 0);
        assert_eq!(st.pending_count, 2);
        assert_eq!(st.conflict_count, 1);
        assert_eq!(st.retry_wait_count, 1);
        let conflict_item = st.items.iter().find(|i| i.name == conflict_name).unwrap();
        let transient_item = st.items.iter().find(|i| i.name == transient_name).unwrap();
        assert_eq!(conflict_item.last_status, "conflict");
        assert!(conflict_item.conflict);
        assert_eq!(transient_item.last_status, "retry_wait");
        assert!(!transient_item.conflict);
        assert!(transient_item.last_reason.contains("timed out"));

        // A single-item closure whose workers hit both a conflict and a transient error
        // stays retry_wait until the transient error clears.
        let single_claimed = l.claim_items(std::slice::from_ref(&conflict_name));
        let single_conflict = conflict_path.clone();
        let _ = drain_batch(
            &l,
            &single_claimed,
            &opts,
            &dummy_client,
            None,
            std::num::NonZeroUsize::new(2).unwrap(),
            60,
            600,
            &mut |_| {
                let path = single_conflict.clone();
                let w1 = std::thread::spawn(move || {
                    Err(PushError::new(format!(
                        "immutable destination conflict for {path}"
                    )))
                });
                let w2 = std::thread::spawn(|| {
                    Err(PushError::new("PUT https://cache/nar/y failed: timed out"))
                });
                super::super::collect_copy_worker_results(vec![w1, w2]).map(|_| ())
            },
            &mut |_| true,
        );
        let item = l.load_item(&conflict_name, None);
        assert_eq!(item.last_status, "retry_wait");
        assert!(!item.conflict);
        assert!(item.last_reason.contains("timed out"));
        assert!(item.last_reason.contains("1 conflict(s)"));
    }
}
