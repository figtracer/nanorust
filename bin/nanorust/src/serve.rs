use crate::config::{FileStamp, TokenSource, file_stamp};
use crate::http::{self, RequestBuffers, S3Client, S3Config, s3_manifest_prefix, s3_object_key};
use crate::mirror::{Mirror, object_path, store_object};
use crate::store::Store;
use nanorust::batch::{self, Record, Route, Slot, Status};
use nanorust::cas_core::{
    EvictedObject, FLIGHT_SLOTS_PER_SHARD_DEFAULT, FRESH_SLOTS_PER_SHARD_DEFAULT, FlightKey, FlightShard, FlightStep, FreshnessShard,
    INDEX_SLOTS_PER_SHARD_DEFAULT, LEASE_SLOTS_PER_SHARD_DEFAULT, LeaseShard, MANIFEST_RING_PER_KEY_MAX, ManifestEntry, ManifestShard,
    OBJECT_SLOTS_PER_SHARD_DEFAULT, ObjectKey, ObjectKind, ObjectShard, PutOutcome, Refusal, SHARD_COUNT, SHARD_MASK, SLAB_BYTES_MAX,
    shard_budget_bytes, shard_of_digest,
};
use nanorust::meet::{self, Answer, Ask, Verb};
use nanorust::remote::{self, Object};
use nanorust::sha256::Digest;
use nanorust::shard;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

macro_rules! say {
    ($($argument:tt)*) => {{
        use std::io::Write as _;
        let mut out = std::io::stdout();
        let _ = writeln!(out, $($argument)*);
        let _ = out.flush();
    }};
}

pub const SERVE_CONNECTIONS_MAX: usize = 2048;
pub const SERVE_WORKERS_MIN: usize = 8;
pub const SERVE_WORKERS_MAX: usize = 128;
pub const SERVE_SLAB_BYTES_INITIAL: usize = 256 * 1024;
pub const SERVE_SLAB_BYTES_RETAIN_MAX: usize = SLAB_BYTES_MAX;
pub const SERVE_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
pub const SERVE_LISTEN_DEFAULT: &str = "127.0.0.1:7878";
pub const FORWARD_QUEUE_MAX: usize = 4096;
pub const FORWARD_WORKERS_MAX: usize = 16;
pub const FLIGHT_WAIT_MAX: Duration = http::IO_TIMEOUT;
pub const UPSTREAM_IDLE_MAX: usize = 128;
pub const WATCH_INTERVAL: Duration = Duration::from_millis(500);

const ZERO_DIGEST: Digest = Digest([0u8; 32]);

pub struct Idle {
    pub bound_ms: u64,
    pub current: Box<dyn Fn() -> bool + Send>,
    pub retire: Box<dyn Fn() + Send>,
}

#[derive(Default)]
pub struct Hooks {
    pub listener: Option<http::Listener>,
    pub identity: Option<String>,
    pub upstream_down: Option<PathBuf>,
    pub idle: Option<Idle>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Read,
    Write,
}

#[derive(Default)]
struct TokenListCache {
    stamp: Option<FileStamp>,
    tokens: BTreeSet<String>,
}

struct TokenListFile {
    path: PathBuf,
    cache: RwLock<TokenListCache>,
}

impl TokenListFile {
    fn new(path: PathBuf) -> TokenListFile {
        let file = TokenListFile {
            path,
            cache: RwLock::new(TokenListCache::default()),
        };
        let _ = file.reload_if_changed(file_stamp(&file.path));
        file
    }

    fn reload_if_changed(&self, stamp: Option<FileStamp>) -> bool {
        let mut cache = self.cache.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        if cache.stamp == stamp && stamp.is_some() {
            return false;
        }
        if stamp.is_none() {
            cache.stamp = None;
            cache.tokens.clear();
            return true;
        }
        let tokens = fs::read_to_string(&self.path)
            .ok()
            .map(|text| remote::parse_token_list(&text).into_iter().collect())
            .unwrap_or_default();
        cache.tokens = tokens;
        cache.stamp = stamp;
        true
    }

    fn matches(&self, candidate: &str) -> bool {
        let stamp = file_stamp(&self.path);
        {
            let cache = self.cache.read().unwrap_or_else(|poisoned| poisoned.into_inner());
            if cache.stamp == stamp {
                return cache
                    .tokens
                    .iter()
                    .any(|token| remote::constant_time_eq(token.as_bytes(), candidate.as_bytes()));
            }
        }
        let _ = self.reload_if_changed(stamp);
        let cache = self.cache.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        cache
            .tokens
            .iter()
            .any(|token| remote::constant_time_eq(token.as_bytes(), candidate.as_bytes()))
    }
}

struct Auth {
    enabled: bool,
    write_tokens: BTreeSet<String>,
    read_tokens: BTreeSet<String>,
    write_files: Vec<TokenListFile>,
    read_files: Vec<TokenListFile>,
}

impl Auth {
    fn authenticate(&self, token: Option<&str>) -> Option<Role> {
        if !self.enabled {
            return Some(Role::Write);
        }
        let candidate = token.filter(|value| !value.is_empty())?;
        if self
            .write_tokens
            .iter()
            .any(|expected| remote::constant_time_eq(expected.as_bytes(), candidate.as_bytes()))
            || self.write_files.iter().any(|file| file.matches(candidate))
        {
            return Some(Role::Write);
        }
        if self
            .read_tokens
            .iter()
            .any(|expected| remote::constant_time_eq(expected.as_bytes(), candidate.as_bytes()))
            || self.read_files.iter().any(|file| file.matches(candidate))
        {
            return Some(Role::Read);
        }
        None
    }
}

#[derive(Default)]
struct Stats {
    entries: AtomicU64,
    bytes: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    uploads_accepted: AtomicU64,
    uploads_rejected: AtomicU64,
    quarantine_uploads: AtomicU64,
    requests: AtomicU64,
    connections_total: AtomicU64,
    connections_refused: AtomicU64,
    lookups: AtomicU64,
    lookup_hits: AtomicU64,
    coalesced: AtomicU64,
    upstream_lookups: AtomicU64,
    upstream_objects: AtomicU64,
    upstream_errors: AtomicU64,
    upstream_connects: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    forward_queued: AtomicU64,
    forward_sent: AtomicU64,
    forward_dropped: AtomicU64,
    lease_claims: AtomicU64,
    lease_granted: AtomicU64,
    lease_held: AtomicU64,
    lease_released: AtomicU64,
    lease_lost: AtomicU64,
    lease_forwarded: AtomicU64,
    open: AtomicUsize,
    peak: AtomicUsize,
    busy: AtomicUsize,
    last_ms: AtomicU64,
    identity: Option<String>,
}

impl Stats {
    fn write_json_into(&self, uptime_secs: u64, out: &mut Vec<u8>) {
        use std::io::Write as _;
        out.clear();
        let entries = self.entries.load(Ordering::Relaxed);
        let bytes = self.bytes.load(Ordering::Relaxed);
        let hits = self.hits.load(Ordering::Relaxed);
        let misses = self.misses.load(Ordering::Relaxed);
        let uploads_accepted = self.uploads_accepted.load(Ordering::Relaxed);
        let uploads_rejected = self.uploads_rejected.load(Ordering::Relaxed);
        let quarantine_uploads = self.quarantine_uploads.load(Ordering::Relaxed);
        match &self.identity {
            Some(identity) => {
                let _ = writeln!(
                    out,
                    "{{\"entries\":{entries},\"bytes\":{bytes},\"hits\":{hits},\"misses\":{misses},\"uploads_accepted\":{uploads_accepted},\"uploads_rejected\":{uploads_rejected},\"quarantine_uploads\":{quarantine_uploads},\"uptime_secs\":{uptime_secs},\"node\":\"{identity}\"}}"
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "{{\"entries\":{entries},\"bytes\":{bytes},\"hits\":{hits},\"misses\":{misses},\"uploads_accepted\":{uploads_accepted},\"uploads_rejected\":{uploads_rejected},\"quarantine_uploads\":{quarantine_uploads},\"uptime_secs\":{uptime_secs}}}"
                );
            }
        }
    }
}

struct Forward {
    family: Digest,
    objects: Vec<Object>,
}

struct FlightWaitShard {
    inner: Mutex<FlightShard>,
    landed: Condvar,
}

impl FlightWaitShard {
    fn new() -> Self {
        FlightWaitShard {
            inner: Mutex::new(FlightShard::new(FLIGHT_SLOTS_PER_SHARD_DEFAULT)),
            landed: Condvar::new(),
        }
    }
}

struct PendingShard {
    map: Mutex<BTreeMap<Digest, usize>>,
    drained: Condvar,
}

impl PendingShard {
    fn new() -> Self {
        PendingShard {
            map: Mutex::new(BTreeMap::new()),
            drained: Condvar::new(),
        }
    }
}

struct Tier {
    urls: String,
    token: Option<TokenSource>,
    queue: Mutex<VecDeque<Forward>>,
    queued: Condvar,
    pending: Box<[PendingShard]>,
    pending_total: AtomicUsize,
    idle: Mutex<Vec<Mirror>>,
    down: Option<PathBuf>,
}

struct ConnQueue {
    ring: Mutex<VecDeque<http::Stream>>,
    ready: Condvar,
    waiting: AtomicUsize,
}

impl ConnQueue {
    fn new() -> Self {
        ConnQueue {
            ring: Mutex::new(VecDeque::with_capacity(SERVE_CONNECTIONS_MAX)),
            ready: Condvar::new(),
            waiting: AtomicUsize::new(0),
        }
    }

    fn push(&self, stream: http::Stream) -> Result<(), http::Stream> {
        let mut ring = self.ring.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if ring.len() >= SERVE_CONNECTIONS_MAX {
            return Err(stream);
        }
        ring.push_back(stream);
        self.waiting.fetch_add(1, Ordering::Release);
        drop(ring);
        self.ready.notify_one();
        Ok(())
    }

    fn pop(&self) -> http::Stream {
        let mut ring = self.ring.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        loop {
            if let Some(stream) = ring.pop_front() {
                self.waiting.fetch_sub(1, Ordering::Release);
                return stream;
            }
            ring = self.ready.wait(ring).unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

struct WorkerSlabs {
    req: RequestBuffers,
    resp_body: Vec<u8>,
    resp_head: Vec<u8>,
    manifest_scratch: [Digest; MANIFEST_RING_PER_KEY_MAX],
    manifest_list: Vec<Digest>,
    evict_scratch: Vec<EvictedObject>,
}

impl WorkerSlabs {
    fn new() -> Self {
        WorkerSlabs {
            req: RequestBuffers::with_capacity(SERVE_SLAB_BYTES_INITIAL),
            resp_body: Vec::with_capacity(SERVE_SLAB_BYTES_INITIAL),
            resp_head: Vec::with_capacity(512),
            manifest_scratch: [ZERO_DIGEST; MANIFEST_RING_PER_KEY_MAX],
            manifest_list: Vec::with_capacity(MANIFEST_RING_PER_KEY_MAX),
            evict_scratch: Vec::with_capacity(16),
        }
    }

    fn trim(&mut self) {
        self.req.trim_to(SERVE_SLAB_BYTES_RETAIN_MAX);
        self.resp_body.clear();
        if self.resp_body.capacity() > SERVE_SLAB_BYTES_RETAIN_MAX {
            self.resp_body.shrink_to(SERVE_SLAB_BYTES_RETAIN_MAX);
        }
        self.resp_head.clear();
        self.manifest_list.clear();
        self.evict_scratch.clear();
    }
}

struct Server {
    store: Arc<Store>,
    quarantine: Option<Arc<Store>>,
    read_only: bool,
    max_bytes: Option<u64>,
    auth: Auth,
    stats: Stats,
    tier: Option<Tier>,
    s3: Option<Arc<S3Client>>,
    manifest_shards: Box<[Mutex<ManifestShard>]>,
    object_shards: Box<[Mutex<ObjectShard>]>,
    flight_shards: Box<[FlightWaitShard]>,
    fresh_shards: Box<[Mutex<FreshnessShard>]>,
    lease_shards: Box<[Mutex<LeaseShard>]>,
    disk_indexed: AtomicBool,
    conn_queue: ConnQueue,
    clock: Instant,
}

struct ReplyHead {
    status: u16,
    content_type: Option<&'static str>,
}

fn reply_text(out: &mut Vec<u8>, status: u16, text: &str) -> ReplyHead {
    out.clear();
    out.extend_from_slice(text.as_bytes());
    ReplyHead {
        status,
        content_type: None,
    }
}

fn reply_typed(out: &mut Vec<u8>, status: u16, content_type: &'static str, body: &[u8]) -> ReplyHead {
    out.clear();
    out.extend_from_slice(body);
    ReplyHead {
        status,
        content_type: Some(content_type),
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX))
}

fn metadata_mtime_ns(metadata: &fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |elapsed| u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX))
}

fn dir_has_any_entry(path: &Path) -> bool {
    fs::read_dir(path).ok().and_then(|mut entries| entries.next()).is_some()
}

fn store_has_existing_files(store: &Store) -> bool {
    dir_has_any_entry(&store.layout.blobs())
        || dir_has_any_entry(&store.layout.actions())
        || dir_has_any_entry(&store.layout.manifests())
        || dir_has_any_entry(&crate::incremental::records_dir(store))
}

fn verify_upload_object(object: &Object, bytes: &[u8]) -> Result<(), String> {
    if let Object::Blob(expected) = object {
        let actual = nanorust::sha256::digest(bytes);
        if actual != *expected {
            return Err(format!("blob sha256 mismatch: got {actual}, expected {expected}"));
        }
    }
    nanorust::tier::admit(object, bytes)
}

fn read_manifest_dir_entries(path: &Path) -> Vec<ManifestEntry> {
    let Ok(entries) = fs::read_dir(path) else {
        return Vec::new();
    };
    let mut out: Vec<ManifestEntry> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let digest = entry.file_name().to_str().and_then(Digest::from_hex)?;
            let mtime_ns = entry.metadata().ok().map_or(0, |meta| metadata_mtime_ns(&meta));
            Some(ManifestEntry { mtime_ns, digest })
        })
        .collect();
    out.sort_by_key(|entry| std::cmp::Reverse((entry.mtime_ns, entry.digest)));
    out.truncate(MANIFEST_RING_PER_KEY_MAX);
    out
}

impl Server {
    fn total_max_bytes(&self) -> u64 {
        self.max_bytes.unwrap_or(u64::MAX)
    }

    fn apply_evictions(&self, evicted: &[EvictedObject]) {
        if self.max_bytes.is_none() {
            return;
        }
        for item in evicted {
            let obj = item.key.to_object();
            let _ = fs::remove_file(object_path(&self.store, &obj));
            if item.key.kind == ObjectKind::Manifest {
                let m_shard = shard_of_digest(&item.key.primary);
                let mut guard = self.manifest_shards[m_shard]
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.remove_manifest(&item.key.primary, &item.key.secondary);
            }
        }
    }

    fn enforce_global_budget(&self, origin_shard: usize, scratch: &mut Vec<EvictedObject>) {
        let Some(limit) = self.max_bytes else { return };
        if self.stats.bytes.load(Ordering::Relaxed) <= limit {
            return;
        }
        scratch.clear();
        let mut cursor = (origin_shard + 1) & SHARD_MASK;
        for _ in 0..SHARD_COUNT {
            if self.stats.bytes.load(Ordering::Relaxed) <= limit {
                break;
            }
            if cursor != origin_shard {
                let mut shard = self.object_shards[cursor].lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                while self.stats.bytes.load(Ordering::Relaxed) > limit {
                    match shard.evict_one() {
                        Some(item) => {
                            self.stats.entries.fetch_sub(1, Ordering::Relaxed);
                            self.stats.bytes.fetch_sub(item.bytes, Ordering::Relaxed);
                            scratch.push(item);
                        }
                        None => break,
                    }
                }
            }
            cursor = (cursor + 1) & SHARD_MASK;
        }
        if !scratch.is_empty() {
            self.apply_evictions(scratch);
            scratch.clear();
        }
    }

    fn record_object(&self, object: &Object, size_bytes: u64, mtime_ns: u64, evicted: &mut Vec<EvictedObject>) -> Result<bool, Refusal> {
        let Some(key) = ObjectKey::from_object(object) else {
            return Ok(false);
        };
        evicted.clear();
        let shard_idx = key.shard();
        let total_limit = self.total_max_bytes();
        let created = {
            let mut shard = self.object_shards[shard_idx]
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let outcome = shard.put(key, size_bytes, total_limit, evicted)?;
            for item in evicted.iter() {
                self.stats.entries.fetch_sub(1, Ordering::Relaxed);
                self.stats.bytes.fetch_sub(item.bytes, Ordering::Relaxed);
            }
            match outcome {
                PutOutcome::Inserted => {
                    self.stats.entries.fetch_add(1, Ordering::Relaxed);
                    self.stats.bytes.fetch_add(size_bytes, Ordering::Relaxed);
                    true
                }
                PutOutcome::Existing { previous_bytes } => {
                    if size_bytes > previous_bytes {
                        self.stats.bytes.fetch_add(size_bytes - previous_bytes, Ordering::Relaxed);
                    } else if previous_bytes > size_bytes {
                        self.stats.bytes.fetch_sub(previous_bytes - size_bytes, Ordering::Relaxed);
                    }
                    false
                }
            }
        };
        if !evicted.is_empty() {
            self.apply_evictions(evicted);
            evicted.clear();
        }
        self.enforce_global_budget(shard_idx, evicted);
        if let Object::Manifest(pre_key, manifest) = object {
            let m_shard = shard_of_digest(pre_key);
            let indexed = self.disk_indexed.load(Ordering::Acquire);
            let mut guard = self.manifest_shards[m_shard]
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let _ = guard.record_manifest(*pre_key, mtime_ns, *manifest, indexed);
        }
        Ok(created)
    }

    fn object_size_fast(&self, object: &Object) -> Option<u64> {
        let key = ObjectKey::from_object(object)?;
        let shard_idx = key.shard();
        let (tracked, shard_entries) = {
            let shard = self.object_shards[shard_idx]
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (shard.contains(&key), shard.entries())
        };
        if let Some(size) = tracked {
            return Some(size);
        }
        if self.disk_indexed.load(Ordering::Acquire) && (self.max_bytes.is_some() || shard_entries < OBJECT_SLOTS_PER_SHARD_DEFAULT as u64)
        {
            return None;
        }
        let metadata = fs::metadata(object_path(&self.store, object)).ok()?;
        if !metadata.is_file() {
            return None;
        }
        let size = metadata.len();
        let mut scratch = Vec::new();
        let _ = self.record_object(object, size, metadata_mtime_ns(&metadata), &mut scratch);
        Some(size)
    }

    fn forget_missing_object(&self, object: &Object) {
        let Some(key) = ObjectKey::from_object(object) else { return };
        {
            let mut shard = self.object_shards[key.shard()]
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(bytes) = shard.remove(&key) {
                self.stats.entries.fetch_sub(1, Ordering::Relaxed);
                self.stats.bytes.fetch_sub(bytes, Ordering::Relaxed);
            }
        }
        if let Object::Manifest(pre_key, manifest) = object {
            let mut guard = self.manifest_shards[shard_of_digest(pre_key)]
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.remove_manifest(pre_key, manifest);
        }
    }

    fn touch_object_lru(&self, object: &Object) {
        let Some(key) = ObjectKey::from_object(object) else { return };
        let mut shard = self.object_shards[key.shard()]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = shard.touch(&key);
    }

    fn seed_store_background(self: Arc<Server>) {
        let mut evict_scratch = Vec::new();
        let mut walk_two_deep = |directory: &Path, kind: ObjectKind| {
            let Ok(fans) = fs::read_dir(directory) else { return };
            for fan in fans.filter_map(Result::ok) {
                let path = fan.path();
                if !path.is_dir() {
                    continue;
                }
                let Ok(children) = fs::read_dir(&path) else { continue };
                for child in children.filter_map(Result::ok) {
                    let Some(digest) = child.file_name().to_str().and_then(Digest::from_hex) else {
                        continue;
                    };
                    let Ok(metadata) = child.metadata() else { continue };
                    if !metadata.is_file() {
                        continue;
                    }
                    let obj = match kind {
                        ObjectKind::Blob => Object::Blob(digest),
                        ObjectKind::Action => Object::Action(digest),
                        ObjectKind::Incremental => Object::Incremental(digest),
                        ObjectKind::Manifest => continue,
                    };
                    let _ = self.record_object(&obj, metadata.len(), metadata_mtime_ns(&metadata), &mut evict_scratch);
                }
            }
        };
        walk_two_deep(&self.store.layout.blobs(), ObjectKind::Blob);
        walk_two_deep(&self.store.layout.actions(), ObjectKind::Action);
        walk_two_deep(&crate::incremental::records_dir(&self.store), ObjectKind::Incremental);
        if let Ok(fans) = fs::read_dir(self.store.layout.manifests()) {
            for fan in fans.filter_map(Result::ok) {
                let Ok(pre_keys) = fs::read_dir(fan.path()) else { continue };
                for pre_key_entry in pre_keys.filter_map(Result::ok) {
                    let Some(pre_key) = pre_key_entry.file_name().to_str().and_then(Digest::from_hex) else {
                        continue;
                    };
                    let entries = read_manifest_dir_entries(&pre_key_entry.path());
                    if let Ok(files) = fs::read_dir(pre_key_entry.path()) {
                        for file in files.filter_map(Result::ok) {
                            let Some(manifest) = file.file_name().to_str().and_then(Digest::from_hex) else {
                                continue;
                            };
                            let Ok(meta) = file.metadata() else { continue };
                            if !meta.is_file() {
                                continue;
                            }
                            let _ = self.record_object(
                                &Object::Manifest(pre_key, manifest),
                                meta.len(),
                                metadata_mtime_ns(&meta),
                                &mut evict_scratch,
                            );
                        }
                    }
                    let m_shard = shard_of_digest(&pre_key);
                    let mut guard = self.manifest_shards[m_shard]
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let _ = guard.seed(pre_key, &entries);
                }
            }
        }
        self.disk_indexed.store(true, Ordering::Release);
    }

    fn upstream<T>(&self, tier: &Tier, work: impl FnOnce(&Mirror) -> Result<T, String>) -> Result<T, String> {
        let pooled = tier.idle.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).pop();
        let mirror = match pooled {
            Some(mirror) => mirror,
            None => Mirror::new(&tier.urls, tier.token.clone(), tier.down.clone())?,
        };
        if mirror.recently_down() {
            tier.idle.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).push(mirror);
            return Err("upstream recently down".to_string());
        }
        let before = mirror.connects();
        let out = work(&mirror);
        self.stats
            .upstream_connects
            .fetch_add(mirror.connects() - before, Ordering::Relaxed);
        if out.is_ok() {
            let mut idle = tier.idle.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if idle.len() < UPSTREAM_IDLE_MAX {
                idle.push(mirror);
            }
        }
        out
    }

    fn manifests_newest_into(&self, pre_key: &Digest, scratch: &mut [Digest; MANIFEST_RING_PER_KEY_MAX], out: &mut Vec<Digest>) {
        out.clear();
        let shard_idx = shard_of_digest(pre_key);
        let indexed = self.disk_indexed.load(Ordering::Acquire);
        {
            let mut guard = self.manifest_shards[shard_idx]
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some((count, seeded)) = guard.lookup_touch_into(pre_key, scratch)
                && (seeded || indexed)
            {
                out.extend_from_slice(&scratch[..count]);
                return;
            }
        }
        if indexed {
            return;
        }
        let disk_entries = read_manifest_dir_entries(&self.store.layout.manifest_dir(pre_key));
        let mut guard = self.manifest_shards[shard_idx]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = guard.seed(*pre_key, &disk_entries);
        if let Some((count, _)) = guard.lookup_into(pre_key, scratch) {
            out.extend_from_slice(&scratch[..count]);
        }
    }

    fn records(&self, objects: &[Object]) -> Vec<Record> {
        let sizes: Vec<Option<u64>> = objects
            .iter()
            .map(|object| match object {
                Object::Manifests(_) => None,
                _ => self.object_size_fast(object),
            })
            .collect();
        objects
            .iter()
            .zip(batch::plan(&sizes))
            .map(|(object, slot)| {
                let status = match slot {
                    Slot::Missing => Status::Missing,
                    Slot::Deferred => Status::Deferred,
                    Slot::Large => Status::Large,
                    Slot::Inline => match fs::read(object_path(&self.store, object)) {
                        Ok(bytes) => {
                            self.touch_object_lru(object);
                            if let Object::Action(key) = object {
                                self.store.touch_action(key);
                            }
                            Status::Present(bytes)
                        }
                        Err(_) => {
                            self.forget_missing_object(object);
                            Status::Missing
                        }
                    },
                };
                match status {
                    Status::Missing => {
                        self.stats.misses.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        self.stats.hits.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Record {
                    object: object.clone(),
                    status,
                }
            })
            .collect()
    }

    fn wait_flights(&self, objects: &[Object]) {
        for object in objects {
            let key = FlightKey::from_object(object);
            let shard = &self.flight_shards[key.shard()];
            let mut guard = shard.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            while guard.in_flight(&key) {
                let (next, timeout) = shard
                    .landed
                    .wait_timeout(guard, FLIGHT_WAIT_MAX)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard = next;
                if timeout.timed_out() {
                    break;
                }
            }
        }
    }

    fn land_flights(&self, objects: &[Object]) {
        let mut total_joined = 0u64;
        for object in objects {
            let key = FlightKey::from_object(object);
            let shard = &self.flight_shards[key.shard()];
            let joined = {
                let mut guard = shard.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.finish(&key)
            };
            total_joined += joined;
            shard.landed.notify_all();
        }
        if total_joined > 0 {
            self.stats.coalesced.fetch_add(total_joined, Ordering::Relaxed);
        }
    }

    fn pull_object_from_s3(&self, s3: &S3Client, object: &Object, evict_scratch: &mut Vec<EvictedObject>) -> Result<bool, String> {
        let key = s3_object_key(object);
        let Some(bytes) = s3.get_object(&key)? else {
            return Ok(false);
        };
        store_object(&self.store, object, &bytes)?;
        let _ = self.record_object(object, bytes.len() as u64, now_ns(), evict_scratch);
        Ok(true)
    }

    fn obtain(&self, family: &Digest, objects: &[Object], evict_scratch: &mut Vec<EvictedObject>) {
        if self.tier.is_none() && self.s3.is_none() {
            return;
        }
        let (mut lead, mut wait) = (Vec::new(), Vec::new());
        for object in objects {
            let local = matches!(object, Object::Manifests(_)) || self.object_size_fast(object).is_some();
            let key = FlightKey::from_object(object);
            let shard = &self.flight_shards[key.shard()];
            let decision = {
                let mut guard = shard.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.plan(key, local)
            };
            match decision {
                Ok(FlightStep::Local) => {}
                Ok(FlightStep::Fetch) => lead.push(object.clone()),
                Ok(FlightStep::Wait) => wait.push(object.clone()),
                Err(_) => {}
            }
        }
        if !lead.is_empty() {
            let mut landed = 0u64;
            if let Some(tier) = &self.tier {
                let fetched = self.upstream(tier, |mirror| match lead.as_slice() {
                    [one] => mirror.fetch_any(&self.store, one).map(|_| ()),
                    _ => mirror.fetch_objects(&self.store, family, &lead),
                });
                if fetched.is_err() {
                    self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                }
                for object in &lead {
                    if let Ok(metadata) = fs::metadata(object_path(&self.store, object))
                        && metadata.is_file()
                    {
                        landed += 1;
                        let _ = self.record_object(object, metadata.len(), metadata_mtime_ns(&metadata), evict_scratch);
                    }
                }
            }
            if let Some(s3) = &self.s3 {
                for object in &lead {
                    if self.object_size_fast(object).is_some() {
                        continue;
                    }
                    match self.pull_object_from_s3(s3, object, evict_scratch) {
                        Ok(true) => {
                            landed += 1;
                        }
                        Ok(false) => {}
                        Err(_) => {
                            self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
            if landed > 0 {
                self.stats.upstream_objects.fetch_add(landed, Ordering::Relaxed);
            }
            self.land_flights(&lead);
        }
        if !wait.is_empty() {
            self.wait_flights(&wait);
        }
    }

    fn refresh(&self, pre_key: &Digest, evict_scratch: &mut Vec<EvictedObject>) {
        if self.tier.is_none() && self.s3.is_none() {
            return;
        }
        let f_shard = shard_of_digest(pre_key);
        {
            let guard = self.fresh_shards[f_shard].lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.fresh(pre_key, now_ms()) {
                return;
            }
        }
        let object = Object::Manifests(*pre_key);
        let key = FlightKey::from_object(&object);
        let step = {
            let mut guard = self.flight_shards[key.shard()]
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.plan(key, false)
        };
        match step {
            Ok(FlightStep::Local) | Err(_) => {}
            Ok(FlightStep::Wait) => self.wait_flights(std::slice::from_ref(&object)),
            Ok(FlightStep::Fetch) => {
                self.stats.upstream_lookups.fetch_add(1, Ordering::Relaxed);
                let mut ok = true;
                if let Some(tier) = &self.tier {
                    match self.upstream(tier, |mirror| mirror.pull_manifests(&self.store, pre_key)) {
                        Ok(_) => {
                            let entries = read_manifest_dir_entries(&self.store.layout.manifest_dir(pre_key));
                            for entry in &entries {
                                let m_obj = Object::Manifest(*pre_key, entry.digest);
                                if let Ok(meta) = fs::metadata(object_path(&self.store, &m_obj))
                                    && meta.is_file()
                                {
                                    let _ = self.record_object(&m_obj, meta.len(), entry.mtime_ns, evict_scratch);
                                }
                                let a_obj = Object::Action(nanorust::key::action_key(pre_key, &entry.digest));
                                if let Ok(meta) = fs::metadata(object_path(&self.store, &a_obj))
                                    && meta.is_file()
                                {
                                    let _ = self.record_object(&a_obj, meta.len(), metadata_mtime_ns(&meta), evict_scratch);
                                }
                            }
                            let mut guard = self.manifest_shards[f_shard]
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            let _ = guard.seed(*pre_key, &entries);
                        }
                        Err(_) => {
                            ok = false;
                            self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                if let Some(s3) = &self.s3 {
                    let prefix = s3_manifest_prefix(pre_key);
                    match s3.list_prefix(&prefix) {
                        Ok(keys) => {
                            let mut pulled_entries = Vec::new();
                            let ts = now_ns();
                            for s3_key in keys {
                                let Some(hex) = s3_key.strip_prefix(&prefix) else { continue };
                                let Some(manifest) = Digest::from_hex(hex) else { continue };
                                let m_obj = Object::Manifest(*pre_key, manifest);
                                if self.object_size_fast(&m_obj).is_none() && self.pull_object_from_s3(s3, &m_obj, evict_scratch).is_err() {
                                    ok = false;
                                    self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                let a_obj = Object::Action(nanorust::key::action_key(pre_key, &manifest));
                                if self.object_size_fast(&a_obj).is_none() && self.pull_object_from_s3(s3, &a_obj, evict_scratch).is_err() {
                                    ok = false;
                                    self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                pulled_entries.push(ManifestEntry {
                                    mtime_ns: ts,
                                    digest: manifest,
                                });
                            }
                            let mut guard = self.manifest_shards[f_shard]
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            let _ = guard.seed(*pre_key, &pulled_entries);
                        }
                        Err(_) => {
                            ok = false;
                            self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                if ok {
                    let mut guard = self.fresh_shards[f_shard].lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard.refreshed(pre_key, now_ms());
                }
                self.land_flights(std::slice::from_ref(&object));
            }
        }
    }

    fn forward(&self, family: Digest, objects: Vec<Object>) {
        let Some(tier) = &self.tier else { return };
        let mut queue = tier.queue.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if queue.len() >= FORWARD_QUEUE_MAX {
            self.stats.forward_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        queue.push_back(Forward { family, objects });
        drop(queue);
        let p_shard = &tier.pending[shard_of_digest(&family)];
        {
            let mut map = p_shard.map.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            *map.entry(family).or_insert(0) += 1;
        }
        tier.pending_total.fetch_add(1, Ordering::SeqCst);
        self.stats.forward_queued.fetch_add(1, Ordering::Relaxed);
        tier.queued.notify_one();
    }

    fn forwarder(self: Arc<Server>) {
        let Some(tier) = &self.tier else { return };
        let mut upstream: Option<Mirror> = None;
        loop {
            let next = {
                let mut queue = tier.queue.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                loop {
                    if let Some(next) = queue.pop_front() {
                        break next;
                    }
                    queue = tier.queued.wait(queue).unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            };
            if upstream.is_none() {
                upstream = Mirror::new(&tier.urls, tier.token.clone(), tier.down.clone()).ok();
            }
            let pushed = match &upstream {
                Some(mirror) => mirror.push_objects(&self.store, &next.family, &next.objects, None),
                None => Err("no upstream".to_string()),
            };
            match pushed {
                Ok(_) => {
                    self.stats.forward_sent.fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {
                    self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                    upstream = None;
                }
            }
            let p_shard = &tier.pending[shard_of_digest(&next.family)];
            {
                let mut map = p_shard.map.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(count) = map.get_mut(&next.family) {
                    *count -= 1;
                    if *count == 0 {
                        map.remove(&next.family);
                    }
                }
            }
            tier.pending_total.fetch_sub(1, Ordering::SeqCst);
            p_shard.drained.notify_all();
        }
    }

    fn pending(&self) -> usize {
        self.tier.as_ref().map_or(0, |tier| tier.pending_total.load(Ordering::SeqCst))
    }

    fn watch(self: Arc<Server>, idle: Idle) {
        let mut retired_ms: Option<u64> = None;
        loop {
            std::thread::sleep(WATCH_INTERVAL);
            let activity = nanorust::node::Activity {
                now_ms: now_ms(),
                last_ms: self.stats.last_ms.load(Ordering::SeqCst),
                retired_ms,
                open: self.stats.open.load(Ordering::SeqCst),
                pending: self.pending(),
                current: retired_ms.is_none() && (idle.current)(),
                bound_ms: idle.bound_ms,
            };
            match nanorust::node::watch(&activity) {
                nanorust::node::Watch::Stay => {}
                nanorust::node::Watch::Retire => {
                    (idle.retire)();
                    say!(
                        "nanorust node: idle {} ms, retiring",
                        activity.now_ms.saturating_sub(activity.last_ms)
                    );
                    retired_ms = Some(activity.now_ms);
                }
                nanorust::node::Watch::Exit => {
                    say!("nanorust node: exiting");
                    std::process::exit(0);
                }
            }
        }
    }

    fn lookup(&self, pre_key: &Digest, slabs: &mut WorkerSlabs) -> ReplyHead {
        self.stats.lookups.fetch_add(1, Ordering::Relaxed);
        self.refresh(pre_key, &mut slabs.evict_scratch);
        self.manifests_newest_into(pre_key, &mut slabs.manifest_scratch, &mut slabs.manifest_list);
        let mut objects = Vec::with_capacity(slabs.manifest_list.len() * 2);
        for manifest in &slabs.manifest_list {
            objects.push(Object::Manifest(*pre_key, *manifest));
            objects.push(Object::Action(nanorust::key::action_key(pre_key, manifest)));
        }
        if !slabs.manifest_list.is_empty() {
            self.stats.lookup_hits.fetch_add(1, Ordering::Relaxed);
        }
        let records = self.records(&objects);
        batch::encode_records_into(&records, &mut slabs.resp_body);
        ReplyHead {
            status: 200,
            content_type: None,
        }
    }

    fn batch(&self, role: Role, route: Route, family: &Digest, slabs: &mut WorkerSlabs) -> ReplyHead {
        match (slabs.req.method.as_str(), route) {
            ("GET", Route::Lookup) => self.lookup(family, slabs),
            ("POST", Route::Fetch) => match batch::decode_wants(&slabs.req.body) {
                Err(error) => reply_text(&mut slabs.resp_body, 400, &format!("{error}\n")),
                Ok(wants) => {
                    self.obtain(family, &wants, &mut slabs.evict_scratch);
                    let records = self.records(&wants);
                    batch::encode_records_into(&records, &mut slabs.resp_body);
                    ReplyHead {
                        status: 200,
                        content_type: None,
                    }
                }
            },
            ("POST", Route::Missing) => match batch::decode_wants(&slabs.req.body) {
                Err(error) => reply_text(&mut slabs.resp_body, 400, &format!("{error}\n")),
                Ok(wants) => {
                    let absent: Vec<Object> = wants.into_iter().filter(|object| self.object_size_fast(object).is_none()).collect();
                    batch::encode_wants_into(&absent, &mut slabs.resp_body);
                    ReplyHead {
                        status: 200,
                        content_type: None,
                    }
                }
            },
            ("POST", Route::Upload) if self.read_only => {
                self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                reply_text(&mut slabs.resp_body, 403, "read-only\n")
            }
            ("POST", Route::Upload) => self.upload(role, family, slabs),
            _ => reply_text(&mut slabs.resp_body, 405, ""),
        }
    }

    fn upload(&self, role: Role, family: &Digest, slabs: &mut WorkerSlabs) -> ReplyHead {
        let target_store = match role {
            Role::Write => self.store.as_ref(),
            Role::Read => match &self.quarantine {
                Some(quarantine) => quarantine.as_ref(),
                None => {
                    self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                    return reply_text(&mut slabs.resp_body, 403, "read-only token\n");
                }
            },
        };
        let records = match batch::decode_records(&slabs.req.body) {
            Ok(records) => records,
            Err(error) => {
                self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                return reply_text(&mut slabs.resp_body, 400, &format!("{error}\n"));
            }
        };
        for record in &records {
            let checked = match &record.status {
                Status::Present(bytes) => verify_upload_object(&record.object, bytes),
                _ => Err("an upload record has no bytes".to_string()),
            };
            if let Err(error) = checked {
                self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                return reply_text(&mut slabs.resp_body, 400, &format!("{:?}: {error}\n", record.object));
            }
        }
        let mut stored = 0u64;
        let ts = now_ns();
        for record in &records {
            let Status::Present(bytes) = &record.status else { continue };
            if role == Role::Write && (bytes.len() as u64) > self.total_max_bytes() {
                self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                return reply_text(
                    &mut slabs.resp_body,
                    503,
                    &format!(
                        "{}
",
                        Refusal::ObjectTooLarge {
                            bytes: bytes.len() as u64,
                            max_bytes: self.total_max_bytes(),
                        }
                    ),
                );
            }
            if role == Role::Write
                && let Some(s3) = &self.s3
                && let Err(error) = s3.put_object(&s3_object_key(&record.object), bytes)
            {
                self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                return reply_text(&mut slabs.resp_body, 503, &format!("{error}\n"));
            }
            match store_object(target_store, &record.object, bytes) {
                Ok(created) => {
                    if role == Role::Write {
                        if let Err(refusal) = self.record_object(&record.object, bytes.len() as u64, ts, &mut slabs.evict_scratch) {
                            self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                            return reply_text(&mut slabs.resp_body, 503, &format!("{refusal}\n"));
                        }
                        if created {
                            stored += 1;
                        }
                    } else if created {
                        stored += 1;
                    }
                }
                Err(error) => {
                    return reply_text(&mut slabs.resp_body, 500, &format!("{error}\n"));
                }
            }
        }
        let total_records = records.len() as u64;
        match role {
            Role::Write => {
                self.stats.uploads_accepted.fetch_add(total_records, Ordering::Relaxed);
                self.forward(*family, records.into_iter().map(|record| record.object).collect());
            }
            Role::Read => {
                self.stats.quarantine_uploads.fetch_add(total_records, Ordering::Relaxed);
            }
        }
        reply_text(&mut slabs.resp_body, 200, &format!("stored {stored}\n"))
    }

    fn object(&self, role: Role, object: &Object, slabs: &mut WorkerSlabs) -> ReplyHead {
        let path = object_path(&self.store, object);
        match (slabs.req.method.as_str(), object) {
            ("GET", Object::Manifests(pre_key)) => {
                self.refresh(pre_key, &mut slabs.evict_scratch);
                self.manifests_newest_into(pre_key, &mut slabs.manifest_scratch, &mut slabs.manifest_list);
                let mut names: Vec<String> = slabs.manifest_list.iter().map(Digest::hex).collect();
                names.sort();
                slabs.resp_body.clear();
                for name in &names {
                    slabs.resp_body.extend_from_slice(name.as_bytes());
                    slabs.resp_body.push(b'\n');
                }
                ReplyHead {
                    status: if names.is_empty() { 404 } else { 200 },
                    content_type: None,
                }
            }
            ("GET", _) => {
                self.obtain(&shard::key_of(object), std::slice::from_ref(object), &mut slabs.evict_scratch);
                match fs::read(&path) {
                    Ok(bytes) => {
                        self.touch_object_lru(object);
                        if let Object::Action(key) = object {
                            self.store.touch_action(key);
                        }
                        self.stats.hits.fetch_add(1, Ordering::Relaxed);
                        slabs.resp_body.clear();
                        slabs.resp_body.extend_from_slice(&bytes);
                        ReplyHead {
                            status: 200,
                            content_type: None,
                        }
                    }
                    Err(_) => {
                        self.forget_missing_object(object);
                        self.stats.misses.fetch_add(1, Ordering::Relaxed);
                        reply_text(&mut slabs.resp_body, 404, "")
                    }
                }
            }
            ("HEAD", _) => {
                let exists = self.object_size_fast(object).is_some()
                    || self
                        .s3
                        .as_ref()
                        .is_some_and(|s3| s3.head_object(&s3_object_key(object)).unwrap_or(false));
                reply_text(&mut slabs.resp_body, if exists { 200 } else { 404 }, "")
            }
            ("PUT", _) if self.read_only => {
                self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                reply_text(&mut slabs.resp_body, 403, "read-only\n")
            }
            ("PUT", _) => {
                let target_store = match role {
                    Role::Write => self.store.as_ref(),
                    Role::Read => match &self.quarantine {
                        Some(quarantine) => quarantine.as_ref(),
                        None => {
                            self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                            return reply_text(&mut slabs.resp_body, 403, "read-only token\n");
                        }
                    },
                };
                if let Err(error) = verify_upload_object(object, &slabs.req.body) {
                    self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                    return reply_text(&mut slabs.resp_body, 400, &format!("{error}\n"));
                }
                if role == Role::Write && (slabs.req.body.len() as u64) > self.total_max_bytes() {
                    self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                    return reply_text(
                        &mut slabs.resp_body,
                        503,
                        &format!(
                            "{}
",
                            Refusal::ObjectTooLarge {
                                bytes: slabs.req.body.len() as u64,
                                max_bytes: self.total_max_bytes(),
                            }
                        ),
                    );
                }
                if role == Role::Write
                    && let Some(s3) = &self.s3
                    && let Err(error) = s3.put_object(&s3_object_key(object), &slabs.req.body)
                {
                    self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                    return reply_text(&mut slabs.resp_body, 503, &format!("{error}\n"));
                }
                match store_object(target_store, object, &slabs.req.body) {
                    Err(error) => {
                        self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                        reply_text(&mut slabs.resp_body, 400, &format!("{error}\n"))
                    }
                    Ok(created) => {
                        match role {
                            Role::Write => {
                                if let Err(refusal) =
                                    self.record_object(object, slabs.req.body.len() as u64, now_ns(), &mut slabs.evict_scratch)
                                {
                                    self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                                    return reply_text(&mut slabs.resp_body, 503, &format!("{refusal}\n"));
                                }
                                if created {
                                    self.forward(shard::key_of(object), vec![object.clone()]);
                                }
                                self.stats.uploads_accepted.fetch_add(1, Ordering::Relaxed);
                            }
                            Role::Read => {
                                self.stats.quarantine_uploads.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        reply_text(&mut slabs.resp_body, if created { 201 } else { 200 }, "")
                    }
                }
            }
            _ => reply_text(&mut slabs.resp_body, 405, ""),
        }
    }

    fn drain(&self, tier: &Tier, family: &Digest) {
        let deadline = Instant::now() + FLIGHT_WAIT_MAX;
        let p_shard = &tier.pending[shard_of_digest(family)];
        let mut pending = p_shard.map.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        while pending.contains_key(family) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            pending = p_shard
                .drained
                .wait_timeout(pending, left)
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
    }

    fn lease(&self, role: Role, pre_key: &Digest, key: &Digest, slabs: &mut WorkerSlabs) -> ReplyHead {
        if self.read_only {
            return reply_text(&mut slabs.resp_body, 404, "no leases on a read-only server\n");
        }
        if role != Role::Write {
            return reply_text(&mut slabs.resp_body, 403, "read-only token\n");
        }
        if slabs.req.method != "POST" {
            return reply_text(&mut slabs.resp_body, 405, "");
        }
        let ask = match Ask::decode(&slabs.req.body) {
            Ok(ask) => ask,
            Err(error) => {
                return reply_text(&mut slabs.resp_body, 400, &format!("{error}\n"));
            }
        };
        if ask.verb == Verb::Claim {
            self.stats.lease_claims.fetch_add(1, Ordering::Relaxed);
        }
        let mut answer = None;
        if let Some(tier) = &self.tier {
            if ask.verb == Verb::Release {
                self.drain(tier, pre_key);
            }
            match self.upstream(tier, |mirror| mirror.meet(pre_key, key, &ask)) {
                Ok(Some(forwarded)) => {
                    self.stats.lease_forwarded.fetch_add(1, Ordering::Relaxed);
                    if matches!(forwarded, Answer::Granted { .. }) {
                        let mut guard = self.fresh_shards[shard_of_digest(pre_key)]
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        guard.forget(pre_key);
                    }
                    answer = Some(forwarded);
                }
                Ok(None) => {}
                Err(_) => {
                    self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let answer = answer.unwrap_or_else(|| {
            let now_ms = u64::try_from(self.clock.elapsed().as_millis()).unwrap_or(u64::MAX);
            let mut guard = self.lease_shards[shard_of_digest(key)]
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.decide(key, &ask, now_ms)
        });
        match answer {
            Answer::Granted { .. } => {
                self.stats.lease_granted.fetch_add(1, Ordering::Relaxed);
            }
            Answer::Held { .. } => {
                self.stats.lease_held.fetch_add(1, Ordering::Relaxed);
            }
            Answer::Released => {
                self.stats.lease_released.fetch_add(1, Ordering::Relaxed);
            }
            Answer::Lost => {
                self.stats.lease_lost.fetch_add(1, Ordering::Relaxed);
            }
            Answer::Full => {}
        }
        reply_text(&mut slabs.resp_body, answer.status(), &answer.encode())
    }

    fn handle(&self, slabs: &mut WorkerSlabs) -> ReplyHead {
        if slabs.req.path == remote::HEALTHZ_PATH {
            return match slabs.req.method.as_str() {
                "GET" => reply_typed(&mut slabs.resp_body, 200, "text/plain", b"ok\n"),
                _ => reply_text(&mut slabs.resp_body, 405, ""),
            };
        }
        let Some(role) = self.auth.authenticate(slabs.req.token.as_deref()) else {
            return reply_text(&mut slabs.resp_body, 401, "token required\n");
        };
        if slabs.req.path == batch::STATS_PATH {
            return match slabs.req.method.as_str() {
                "GET" => {
                    self.stats.write_json_into(self.clock.elapsed().as_secs(), &mut slabs.resp_body);
                    ReplyHead {
                        status: 200,
                        content_type: Some("application/json"),
                    }
                }
                _ => reply_text(&mut slabs.resp_body, 405, ""),
            };
        }
        if let Some((pre_key, key)) = meet::parse_path(&slabs.req.path) {
            return self.lease(role, &pre_key, &key, slabs);
        }
        if let Some((route, family)) = batch::parse_route(&slabs.req.path) {
            return self.batch(role, route, &family, slabs);
        }
        match remote::parse_path(&slabs.req.path) {
            Some(object) => self.object(role, &object, slabs),
            None => reply_text(&mut slabs.resp_body, 404, "no such object\n"),
        }
    }

    fn connection(&self, stream: http::Stream, slabs: &mut WorkerSlabs) -> std::io::Result<()> {
        stream.set_timeouts(SERVE_IDLE_TIMEOUT, http::IO_TIMEOUT)?;
        let mut writer = stream.try_clone()?;
        let mut reader = BufReader::new(stream);
        let body_max = remote::OBJECT_BYTES_MAX.max(batch::FRAME_BYTES_MAX);
        loop {
            match http::read_request_into(&mut reader, body_max, &mut slabs.req) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                    let message = format!("{error}\n");
                    let _ = http::respond_into(&mut writer, &mut slabs.resp_head, 400, None, message.as_bytes(), false);
                    slabs.trim();
                    return Ok(());
                }
                Err(_) => {
                    slabs.trim();
                    return Ok(());
                }
            }
            self.stats.requests.fetch_add(1, Ordering::Relaxed);
            self.stats.last_ms.store(now_ms(), Ordering::SeqCst);
            self.stats.bytes_in.fetch_add(slabs.req.body.len() as u64, Ordering::Relaxed);
            self.stats.busy.fetch_add(1, Ordering::SeqCst);
            let head = self.handle(slabs);
            self.stats.busy.fetch_sub(1, Ordering::SeqCst);
            self.stats.last_ms.store(now_ms(), Ordering::SeqCst);
            self.stats.bytes_out.fetch_add(slabs.resp_body.len() as u64, Ordering::Relaxed);
            let keep = !slabs.req.close && self.conn_queue.waiting.load(Ordering::Relaxed) == 0;
            let body: &[u8] = if slabs.req.method == "HEAD" { &[] } else { &slabs.resp_body };
            let result = http::respond_into(&mut writer, &mut slabs.resp_head, head.status, head.content_type, body, keep);
            slabs.trim();
            result?;
            if !keep {
                return Ok(());
            }
        }
    }

    fn worker_loop(self: Arc<Server>) {
        let mut slabs = WorkerSlabs::new();
        loop {
            let stream = self.conn_queue.pop();
            let _ = self.connection(stream, &mut slabs);
            self.stats.open.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

struct ServeArgs {
    listen: String,
    read_only: bool,
    limit: Option<u64>,
    workers: Option<usize>,
    upstream: Option<String>,
    s3_endpoint: Option<String>,
    s3_bucket: Option<String>,
    s3_region: Option<String>,
    write_tokens: BTreeSet<String>,
    read_tokens: BTreeSet<String>,
    write_token_files: Vec<PathBuf>,
    read_token_files: Vec<PathBuf>,
    quarantine_dir: Option<PathBuf>,
    explicit_auth: bool,
}

fn take_value<'a>(args: &'a [String], index: &mut usize, name: &str) -> Result<&'a str, String> {
    if let Some(rest) = args[*index].strip_prefix(&format!("{name}=")) {
        if rest.is_empty() {
            return Err(format!("nanorust store serve: {name} needs a value"));
        }
        return Ok(rest);
    }
    let Some(next) = args.get(*index + 1) else {
        return Err(format!("nanorust store serve: {name} needs a value"));
    };
    *index += 1;
    Ok(next.as_str())
}

fn parse_serve_args(args: &[String]) -> Result<ServeArgs, String> {
    let mut out = ServeArgs {
        listen: SERVE_LISTEN_DEFAULT.to_string(),
        read_only: false,
        limit: None,
        workers: None,
        upstream: None,
        s3_endpoint: None,
        s3_bucket: None,
        s3_region: None,
        write_tokens: BTreeSet::new(),
        read_tokens: BTreeSet::new(),
        write_token_files: Vec::new(),
        read_token_files: Vec::new(),
        quarantine_dir: None,
        explicit_auth: false,
    };
    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "--read-only" {
            out.read_only = true;
        } else if arg == "--listen" || arg.starts_with("--listen=") {
            out.listen = take_value(args, &mut index, "--listen")?.to_string();
        } else if arg == "--max-size" || arg.starts_with("--max-size=") {
            let text = take_value(args, &mut index, "--max-size")
                .map_err(|_| "nanorust store serve: --max-size needs a size like 40G".to_string())?;
            out.limit = Some(
                crate::storecmd::parse_size(text).ok_or_else(|| "nanorust store serve: --max-size needs a size like 40G".to_string())?,
            );
        } else if arg == "--workers" || arg.starts_with("--workers=") {
            let text = take_value(args, &mut index, "--workers")?;
            let count = text
                .parse::<usize>()
                .ok()
                .filter(|&value| (1..=SERVE_WORKERS_MAX).contains(&value))
                .ok_or_else(|| format!("nanorust store serve: --workers must be 1..={SERVE_WORKERS_MAX}"))?;
            out.workers = Some(count);
        } else if arg == "--upstream" || arg.starts_with("--upstream=") {
            let urls = take_value(args, &mut index, "--upstream")
                .map_err(|_| "nanorust store serve: --upstream needs a URL like http://cache:7878".to_string())?;
            out.upstream = Some(urls.to_string());
        } else if arg == "--s3-endpoint" || arg.starts_with("--s3-endpoint=") {
            out.s3_endpoint = Some(take_value(args, &mut index, "--s3-endpoint")?.to_string());
        } else if arg == "--s3-bucket" || arg.starts_with("--s3-bucket=") {
            out.s3_bucket = Some(take_value(args, &mut index, "--s3-bucket")?.to_string());
        } else if arg == "--s3-region" || arg.starts_with("--s3-region=") {
            out.s3_region = Some(take_value(args, &mut index, "--s3-region")?.to_string());
        } else if arg == "--token" || arg.starts_with("--token=") {
            let tok = take_value(args, &mut index, "--token")?;
            if let Some(tok) = remote::parse_token(tok) {
                out.write_tokens.insert(tok);
                out.explicit_auth = true;
            }
        } else if arg == "--write-token" || arg.starts_with("--write-token=") {
            let tok = take_value(args, &mut index, "--write-token")?;
            if let Some(tok) = remote::parse_token(tok) {
                out.write_tokens.insert(tok);
                out.explicit_auth = true;
            }
        } else if arg == "--write-tokens-file" || arg.starts_with("--write-tokens-file=") {
            let path = take_value(args, &mut index, "--write-tokens-file")?;
            out.write_token_files.push(PathBuf::from(path));
            out.explicit_auth = true;
        } else if arg == "--read-token" || arg.starts_with("--read-token=") {
            let tok = take_value(args, &mut index, "--read-token")?;
            if let Some(tok) = remote::parse_token(tok) {
                out.read_tokens.insert(tok);
                out.explicit_auth = true;
            }
        } else if arg == "--read-tokens-file" || arg.starts_with("--read-tokens-file=") {
            let path = take_value(args, &mut index, "--read-tokens-file")?;
            out.read_token_files.push(PathBuf::from(path));
            out.explicit_auth = true;
        } else if arg == "--quarantine-dir" || arg.starts_with("--quarantine-dir=") {
            let path = take_value(args, &mut index, "--quarantine-dir")?;
            out.quarantine_dir = Some(PathBuf::from(path));
        } else {
            return Err(format!("nanorust store serve: unknown flag {arg}"));
        }
        index += 1;
    }
    Ok(out)
}

pub fn serve(store: Store, args: &[String]) -> i32 {
    serve_with(store, args, Hooks::default())
}

pub fn serve_with(store: Store, args: &[String], hooks: Hooks) -> i32 {
    let mut parsed = match parse_serve_args(args) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("{error}");
            return 2;
        }
    };
    if let Ok(env_token) = std::env::var(remote::ENV_TOKEN)
        && let Some(token) = remote::parse_token(&env_token)
    {
        parsed.write_tokens.insert(token);
    } else if !parsed.explicit_auth
        && let Some(path) = std::env::var_os(remote::ENV_TOKEN_FILE).filter(|value| !value.is_empty())
    {
        parsed.write_token_files.push(PathBuf::from(path));
    }
    if let Ok(env_write) = std::env::var("NANORUST_WRITE_TOKENS") {
        for token in remote::parse_token_csv(&env_write) {
            parsed.write_tokens.insert(token);
        }
    }
    if let Ok(env_read) = std::env::var("NANORUST_READ_TOKENS") {
        for token in remote::parse_token_csv(&env_read) {
            parsed.read_tokens.insert(token);
        }
    }
    let write_files: Vec<TokenListFile> = parsed.write_token_files.into_iter().map(TokenListFile::new).collect();
    let read_files: Vec<TokenListFile> = parsed.read_token_files.into_iter().map(TokenListFile::new).collect();
    let auth_enabled =
        !parsed.write_tokens.is_empty() || !parsed.read_tokens.is_empty() || !write_files.is_empty() || !read_files.is_empty();
    let fallback_upstream_token = parsed.write_tokens.iter().next().cloned().map(TokenSource::Static);
    let auth = Auth {
        enabled: auth_enabled,
        write_tokens: parsed.write_tokens,
        read_tokens: parsed.read_tokens,
        write_files,
        read_files,
    };
    let quarantine = match parsed.quarantine_dir {
        Some(dir) => match Store::open(&dir) {
            Ok(qstore) => Some(Arc::new(qstore)),
            Err(error) => {
                eprintln!("nanorust store serve: cannot open quarantine {}: {error}", dir.display());
                return 1;
            }
        },
        None => None,
    };
    let s3_endpoint = parsed
        .s3_endpoint
        .or_else(|| std::env::var("NANORUST_S3_ENDPOINT").ok().filter(|value| !value.is_empty()));
    let s3_bucket = parsed
        .s3_bucket
        .or_else(|| std::env::var("NANORUST_S3_BUCKET").ok().filter(|value| !value.is_empty()));
    let s3_region = parsed
        .s3_region
        .or_else(|| std::env::var("NANORUST_S3_REGION").ok().filter(|value| !value.is_empty()))
        .unwrap_or_else(|| "us-east-1".to_string());
    let s3 = match (s3_endpoint, s3_bucket) {
        (Some(endpoint), Some(bucket)) => {
            let access_key = std::env::var("NANORUST_S3_ACCESS_KEY").ok();
            let secret_key = std::env::var("NANORUST_S3_SECRET_KEY").ok();
            match S3Client::new(S3Config {
                endpoint,
                bucket,
                region: s3_region,
                access_key,
                secret_key,
            }) {
                Ok(client) => Some(Arc::new(client)),
                Err(error) => {
                    eprintln!("nanorust store serve: s3 config error: {error}");
                    return 2;
                }
            }
        }
        (None, None) => None,
        _ => {
            eprintln!("nanorust store serve: --s3-endpoint and --s3-bucket must both be set");
            return 2;
        }
    };
    let tier = match parsed.upstream {
        None => None,
        Some(urls) => {
            let upstream_token = std::env::var("NANORUST_UPSTREAM_TOKEN")
                .ok()
                .filter(|token| !token.is_empty())
                .map(TokenSource::Static)
                .or_else(TokenSource::from_env)
                .or(fallback_upstream_token);
            if let Err(error) = Mirror::new(&urls, upstream_token.clone(), None) {
                eprintln!("nanorust store serve: --upstream {urls}: {error}");
                return 2;
            }
            let pending = (0..SHARD_COUNT).map(|_| PendingShard::new()).collect::<Vec<_>>().into_boxed_slice();
            Some(Tier {
                urls,
                token: upstream_token,
                queue: Mutex::new(VecDeque::with_capacity(FORWARD_QUEUE_MAX)),
                queued: Condvar::new(),
                pending,
                pending_total: AtomicUsize::new(0),
                idle: Mutex::new(Vec::new()),
                down: hooks.upstream_down.clone(),
            })
        }
    };
    let listener = match hooks.listener {
        Some(listener) => listener,
        None => match http::bind(&parsed.listen) {
            Ok(listener) => listener,
            Err(error) => {
                eprintln!("nanorust store serve: cannot listen on {}: {error}", parsed.listen);
                return 1;
            }
        },
    };
    let bound = listener.display_addr(&parsed.listen);
    let has_existing = store_has_existing_files(&store);
    let per_shard_bytes = shard_budget_bytes(parsed.limit.unwrap_or(u64::MAX));
    let manifest_shards = (0..SHARD_COUNT)
        .map(|_| Mutex::new(ManifestShard::new(INDEX_SLOTS_PER_SHARD_DEFAULT)))
        .collect::<Vec<_>>()
        .into_boxed_slice();
    let object_shards = (0..SHARD_COUNT)
        .map(|_| Mutex::new(ObjectShard::new(OBJECT_SLOTS_PER_SHARD_DEFAULT, per_shard_bytes)))
        .collect::<Vec<_>>()
        .into_boxed_slice();
    let flight_shards = (0..SHARD_COUNT)
        .map(|_| FlightWaitShard::new())
        .collect::<Vec<_>>()
        .into_boxed_slice();
    let fresh_shards = (0..SHARD_COUNT)
        .map(|_| Mutex::new(FreshnessShard::new(FRESH_SLOTS_PER_SHARD_DEFAULT)))
        .collect::<Vec<_>>()
        .into_boxed_slice();
    let lease_shards = (0..SHARD_COUNT)
        .map(|_| Mutex::new(LeaseShard::new(LEASE_SLOTS_PER_SHARD_DEFAULT)))
        .collect::<Vec<_>>()
        .into_boxed_slice();
    say!(
        "nanorust store serve: {} on http://{bound}{}{}{}{}{}",
        store.layout.root.display(),
        if parsed.read_only { ", read-only" } else { "" },
        if auth.enabled { ", token required" } else { "" },
        quarantine
            .as_ref()
            .map(|q| format!(", quarantine {}", q.layout.root.display()))
            .unwrap_or_default(),
        tier.as_ref().map(|tier| format!(", upstream {}", tier.urls)).unwrap_or_default(),
        s3.as_ref()
            .map(|client| format!(", s3 {}", client.display_target()))
            .unwrap_or_default()
    );
    let server = Arc::new(Server {
        store: Arc::new(store),
        quarantine,
        read_only: parsed.read_only,
        max_bytes: parsed.limit,
        auth,
        stats: Stats {
            last_ms: AtomicU64::new(now_ms()),
            identity: hooks.identity,
            ..Stats::default()
        },
        tier,
        s3,
        manifest_shards,
        object_shards,
        flight_shards,
        fresh_shards,
        lease_shards,
        disk_indexed: AtomicBool::new(!has_existing),
        conn_queue: ConnQueue::new(),
        clock: Instant::now(),
    });
    if has_existing {
        let seeder = server.clone();
        std::thread::spawn(move || seeder.seed_store_background());
    }
    let worker_count = parsed.workers.unwrap_or_else(|| {
        std::thread::available_parallelism()
            .map_or(SERVE_WORKERS_MIN, usize::from)
            .clamp(SERVE_WORKERS_MIN, SERVE_WORKERS_MAX)
    });
    for _ in 0..worker_count {
        let worker = server.clone();
        std::thread::spawn(move || worker.worker_loop());
    }
    if server.tier.is_some() {
        for _ in 0..FORWARD_WORKERS_MAX {
            let forwarder = server.clone();
            std::thread::spawn(move || forwarder.forwarder());
        }
    }
    if let Some(idle) = hooks.idle {
        let watcher = server.clone();
        std::thread::spawn(move || watcher.watch(idle));
    }
    loop {
        let Ok(mut stream) = listener.accept() else { continue };
        server.stats.connections_total.fetch_add(1, Ordering::Relaxed);
        if server.stats.open.load(Ordering::SeqCst) >= SERVE_CONNECTIONS_MAX {
            server.stats.connections_refused.fetch_add(1, Ordering::Relaxed);
            let _ = http::respond(&mut stream, 503, b"busy\n", false);
            continue;
        }
        let open = server.stats.open.fetch_add(1, Ordering::SeqCst) + 1;
        server.stats.peak.fetch_max(open, Ordering::SeqCst);
        if let Err(mut rejected) = server.conn_queue.push(stream) {
            server.stats.open.fetch_sub(1, Ordering::SeqCst);
            server.stats.connections_refused.fetch_add(1, Ordering::Relaxed);
            let _ = http::respond(&mut rejected, 503, b"busy\n", false);
        }
    }
}
