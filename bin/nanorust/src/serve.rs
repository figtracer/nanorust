use crate::config::{FileStamp, TokenSource, file_stamp};
use crate::http::{self, Request};
use crate::mirror::{Mirror, object_path, store_object};
use crate::store::Store;
use nanorust::batch::{self, Record, Route, Slot, Status};
use nanorust::meet::{self, Answer, Ask, Verb};
use nanorust::remote::{self, Object};
use nanorust::sha256::Digest;
use nanorust::shard;
use nanorust::tier::{Flights, Freshness, Step};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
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
pub const SERVE_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
pub const SERVE_GC_INTERVAL: Duration = Duration::from_secs(600);
pub const SERVE_LISTEN_DEFAULT: &str = "127.0.0.1:7878";
pub const FORWARD_QUEUE_MAX: usize = 4096;
pub const FLIGHT_WAIT_MAX: Duration = http::IO_TIMEOUT;
pub const UPSTREAM_IDLE_MAX: usize = 128;
pub const WATCH_INTERVAL: Duration = Duration::from_millis(500);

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
    fn render_json(&self, uptime_secs: u64) -> String {
        let entries = self.entries.load(Ordering::Relaxed);
        let bytes = self.bytes.load(Ordering::Relaxed);
        let hits = self.hits.load(Ordering::Relaxed);
        let misses = self.misses.load(Ordering::Relaxed);
        let uploads_accepted = self.uploads_accepted.load(Ordering::Relaxed);
        let uploads_rejected = self.uploads_rejected.load(Ordering::Relaxed);
        let quarantine_uploads = self.quarantine_uploads.load(Ordering::Relaxed);
        match &self.identity {
            Some(identity) => format!(
                "{{\"entries\":{entries},\"bytes\":{bytes},\"hits\":{hits},\"misses\":{misses},\"uploads_accepted\":{uploads_accepted},\"uploads_rejected\":{uploads_rejected},\"quarantine_uploads\":{quarantine_uploads},\"uptime_secs\":{uptime_secs},\"node\":\"{identity}\"}}\n"
            ),
            None => format!(
                "{{\"entries\":{entries},\"bytes\":{bytes},\"hits\":{hits},\"misses\":{misses},\"uploads_accepted\":{uploads_accepted},\"uploads_rejected\":{uploads_rejected},\"quarantine_uploads\":{quarantine_uploads},\"uptime_secs\":{uptime_secs}}}\n"
            ),
        }
    }
}

struct Forward {
    family: Digest,
    objects: Vec<Object>,
}

struct Tier {
    urls: String,
    token: Option<TokenSource>,
    flights: Mutex<Flights>,
    landed: Condvar,
    fresh: Mutex<Freshness>,
    queue: Mutex<VecDeque<Forward>>,
    queued: Condvar,
    pending: Mutex<BTreeMap<Digest, usize>>,
    drained: Condvar,
    idle: Mutex<Vec<Mirror>>,
    down: Option<PathBuf>,
}

struct Server {
    store: Arc<Store>,
    quarantine: Option<Arc<Store>>,
    read_only: bool,
    auth: Auth,
    stats: Stats,
    tier: Option<Tier>,
    leases: Mutex<meet::Table>,
    clock: Instant,
}

struct Reply {
    status: u16,
    content_type: Option<&'static str>,
    body: Vec<u8>,
}

fn reply(status: u16, body: impl Into<Vec<u8>>) -> Reply {
    Reply {
        status,
        content_type: None,
        body: body.into(),
    }
}

fn reply_typed(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Reply {
    Reply {
        status,
        content_type: Some(content_type),
        body: body.into(),
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

fn scan_two_deep(directory: &Path) -> (u64, u64) {
    let mut entries = 0u64;
    let mut bytes = 0u64;
    let Ok(fans) = fs::read_dir(directory) else {
        return (0, 0);
    };
    for fan in fans.filter_map(Result::ok) {
        let path = fan.path();
        if !path.is_dir() {
            continue;
        }
        let Ok(children) = fs::read_dir(&path) else {
            continue;
        };
        for child in children.filter_map(Result::ok) {
            if let Ok(metadata) = child.metadata()
                && metadata.is_file()
            {
                entries += 1;
                bytes = bytes.saturating_add(metadata.len());
            }
        }
    }
    (entries, bytes)
}

fn scan_manifests(directory: &Path) -> (u64, u64) {
    let mut entries = 0u64;
    let mut bytes = 0u64;
    let Ok(fans) = fs::read_dir(directory) else {
        return (0, 0);
    };
    for fan in fans.filter_map(Result::ok) {
        let Ok(pre_keys) = fs::read_dir(fan.path()) else {
            continue;
        };
        for pre_key in pre_keys.filter_map(Result::ok) {
            let Ok(manifests) = fs::read_dir(pre_key.path()) else {
                continue;
            };
            for manifest in manifests.filter_map(Result::ok) {
                if let Ok(metadata) = manifest.metadata()
                    && metadata.is_file()
                {
                    entries += 1;
                    bytes = bytes.saturating_add(metadata.len());
                }
            }
        }
    }
    (entries, bytes)
}

fn scan_store_inventory(store: &Store) -> (u64, u64) {
    let (b_entries, b_bytes) = scan_two_deep(&store.layout.blobs());
    let (a_entries, a_bytes) = scan_two_deep(&store.layout.actions());
    let (m_entries, m_bytes) = scan_manifests(&store.layout.manifests());
    let (i_entries, i_bytes) = scan_two_deep(&crate::incremental::records_dir(store));
    (
        b_entries + a_entries + m_entries + i_entries,
        b_bytes.saturating_add(a_bytes).saturating_add(m_bytes).saturating_add(i_bytes),
    )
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

impl Server {
    fn upstream<T>(&self, tier: &Tier, work: impl FnOnce(&Mirror) -> Result<T, String>) -> Result<T, String> {
        let pooled = tier.idle.lock().expect("idle").pop();
        let mirror = match pooled {
            Some(mirror) => mirror,
            None => Mirror::new(&tier.urls, tier.token.clone(), tier.down.clone())?,
        };
        if mirror.recently_down() {
            tier.idle.lock().expect("idle").push(mirror);
            return Err("upstream recently down".to_string());
        }
        let before = mirror.connects();
        let out = work(&mirror);
        self.stats
            .upstream_connects
            .fetch_add(mirror.connects() - before, Ordering::Relaxed);
        if out.is_ok() {
            let mut idle = tier.idle.lock().expect("idle");
            if idle.len() < UPSTREAM_IDLE_MAX {
                idle.push(mirror);
            }
        }
        out
    }

    fn manifests_newest(&self, pre_key: &Digest) -> Vec<Digest> {
        let mut entries: Vec<(SystemTime, Digest)> = fs::read_dir(self.store.layout.manifest_dir(pre_key))
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter_map(|entry| {
                        let digest = entry.file_name().to_str().and_then(Digest::from_hex)?;
                        let modified = entry.metadata().and_then(|metadata| metadata.modified()).unwrap_or(UNIX_EPOCH);
                        Some((modified, digest))
                    })
                    .collect()
            })
            .unwrap_or_default();
        entries.sort_by(|a, b| b.cmp(a));
        entries.truncate(batch::LOOKUP_MANIFESTS_MAX);
        entries.into_iter().map(|(_, digest)| digest).collect()
    }

    fn records(&self, objects: &[Object]) -> Vec<Record> {
        let sizes: Vec<Option<u64>> = objects
            .iter()
            .map(|object| match object {
                Object::Manifests(_) => None,
                _ => fs::metadata(object_path(&self.store, object))
                    .ok()
                    .filter(fs::Metadata::is_file)
                    .map(|metadata| metadata.len()),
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
                            if let Object::Action(key) = object {
                                self.store.touch_action(key);
                            }
                            Status::Present(bytes)
                        }
                        Err(_) => Status::Missing,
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

    fn wait_flights(&self, tier: &Tier, objects: &[Object]) {
        let mut flights = tier.flights.lock().expect("flights");
        for object in objects {
            while flights.in_flight(object) {
                let (next, timeout) = tier.landed.wait_timeout(flights, FLIGHT_WAIT_MAX).expect("flights");
                flights = next;
                if timeout.timed_out() {
                    break;
                }
            }
        }
    }

    fn land(&self, tier: &Tier, objects: &[Object]) {
        let mut flights = tier.flights.lock().expect("flights");
        let joined: u64 = objects.iter().map(|object| flights.finish(object)).sum();
        drop(flights);
        self.stats.coalesced.fetch_add(joined, Ordering::Relaxed);
        tier.landed.notify_all();
    }

    fn obtain(&self, family: &Digest, objects: &[Object]) {
        let Some(tier) = &self.tier else { return };
        let (mut lead, mut wait) = (Vec::new(), Vec::new());
        {
            let mut flights = tier.flights.lock().expect("flights");
            for object in objects {
                let local = matches!(object, Object::Manifests(_)) || object_path(&self.store, object).is_file();
                match flights.plan(object, local) {
                    Step::Local => {}
                    Step::Fetch => lead.push(object.clone()),
                    Step::Wait => wait.push(object.clone()),
                }
            }
        }
        if !lead.is_empty() {
            let fetched = self.upstream(tier, |mirror| match lead.as_slice() {
                [one] => mirror.fetch_any(&self.store, one).map(|_| ()),
                _ => mirror.fetch_objects(&self.store, family, &lead),
            });
            if fetched.is_err() {
                self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            }
            let mut landed = 0u64;
            let mut landed_bytes = 0u64;
            for object in &lead {
                if let Ok(metadata) = fs::metadata(object_path(&self.store, object))
                    && metadata.is_file()
                {
                    landed += 1;
                    landed_bytes = landed_bytes.saturating_add(metadata.len());
                }
            }
            self.stats.upstream_objects.fetch_add(landed, Ordering::Relaxed);
            self.stats.entries.fetch_add(landed, Ordering::Relaxed);
            self.stats.bytes.fetch_add(landed_bytes, Ordering::Relaxed);
            self.land(tier, &lead);
        }
        if !wait.is_empty() {
            self.wait_flights(tier, &wait);
        }
    }

    fn refresh(&self, pre_key: &Digest) {
        let Some(tier) = &self.tier else { return };
        if tier.fresh.lock().expect("fresh").fresh(pre_key, now_ms()) {
            return;
        }
        let object = Object::Manifests(*pre_key);
        let step = tier.flights.lock().expect("flights").plan(&object, false);
        match step {
            Step::Local => {}
            Step::Wait => self.wait_flights(tier, std::slice::from_ref(&object)),
            Step::Fetch => {
                self.stats.upstream_lookups.fetch_add(1, Ordering::Relaxed);
                let pulled = self.upstream(tier, |mirror| mirror.pull_manifests(&self.store, pre_key));
                match pulled {
                    Ok(_) => tier.fresh.lock().expect("fresh").refreshed(pre_key, now_ms()),
                    Err(_) => {
                        self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
                self.land(tier, std::slice::from_ref(&object));
            }
        }
    }

    fn forward(&self, family: Digest, objects: Vec<Object>) {
        let Some(tier) = &self.tier else { return };
        let mut queue = tier.queue.lock().expect("queue");
        if queue.len() >= FORWARD_QUEUE_MAX {
            self.stats.forward_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        queue.push_back(Forward { family, objects });
        *tier.pending.lock().expect("pending").entry(family).or_insert(0) += 1;
        drop(queue);
        self.stats.forward_queued.fetch_add(1, Ordering::Relaxed);
        tier.queued.notify_one();
    }

    fn forwarder(self: Arc<Server>) {
        let Some(tier) = &self.tier else { return };
        let mut upstream: Option<Mirror> = None;
        loop {
            let next = {
                let mut queue = tier.queue.lock().expect("queue");
                loop {
                    if let Some(next) = queue.pop_front() {
                        break next;
                    }
                    queue = tier.queued.wait(queue).expect("queue");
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
            let mut pending = tier.pending.lock().expect("pending");
            if let Some(count) = pending.get_mut(&next.family) {
                *count -= 1;
                if *count == 0 {
                    pending.remove(&next.family);
                }
            }
            drop(pending);
            tier.drained.notify_all();
        }
    }

    fn pending(&self) -> usize {
        self.tier
            .as_ref()
            .map_or(0, |tier| tier.pending.lock().expect("pending").values().sum())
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

    fn lookup(&self, pre_key: &Digest) -> Reply {
        self.stats.lookups.fetch_add(1, Ordering::Relaxed);
        self.refresh(pre_key);
        let manifests = self.manifests_newest(pre_key);
        let mut objects = Vec::with_capacity(manifests.len() * 2);
        for manifest in &manifests {
            objects.push(Object::Manifest(*pre_key, *manifest));
            objects.push(Object::Action(nanorust::key::action_key(pre_key, manifest)));
        }
        if !manifests.is_empty() {
            self.stats.lookup_hits.fetch_add(1, Ordering::Relaxed);
        }
        reply(200, batch::encode_records(&self.records(&objects)))
    }

    fn batch(&self, role: Role, route: Route, family: &Digest, request: &Request) -> Reply {
        match (request.method.as_str(), route) {
            ("GET", Route::Lookup) => self.lookup(family),
            ("POST", Route::Fetch) => match batch::decode_wants(&request.body) {
                Err(error) => reply(
                    400,
                    format!(
                        "{error}
"
                    ),
                ),
                Ok(wants) => {
                    self.obtain(family, &wants);
                    reply(200, batch::encode_records(&self.records(&wants)))
                }
            },
            ("POST", Route::Missing) => match batch::decode_wants(&request.body) {
                Err(error) => reply(
                    400,
                    format!(
                        "{error}
"
                    ),
                ),
                Ok(wants) => {
                    let absent: Vec<Object> = wants
                        .into_iter()
                        .filter(|object| !object_path(&self.store, object).is_file())
                        .collect();
                    reply(200, batch::encode_wants(&absent))
                }
            },
            ("POST", Route::Upload) if self.read_only => {
                self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                reply(
                    403,
                    "read-only
",
                )
            }
            ("POST", Route::Upload) => self.upload(role, family, &request.body),
            _ => reply(405, ""),
        }
    }

    fn upload(&self, role: Role, family: &Digest, body: &[u8]) -> Reply {
        let target_store = match role {
            Role::Write => self.store.as_ref(),
            Role::Read => match &self.quarantine {
                Some(quarantine) => quarantine.as_ref(),
                None => {
                    self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                    return reply(
                        403,
                        "read-only token
",
                    );
                }
            },
        };
        let records = match batch::decode_records(body) {
            Ok(records) => records,
            Err(error) => {
                self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                return reply(
                    400,
                    format!(
                        "{error}
"
                    ),
                );
            }
        };
        for record in &records {
            let checked = match &record.status {
                Status::Present(bytes) => verify_upload_object(&record.object, bytes),
                _ => Err("an upload record has no bytes".to_string()),
            };
            if let Err(error) = checked {
                self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                return reply(
                    400,
                    format!(
                        "{:?}: {error}
",
                        record.object
                    ),
                );
            }
        }
        let mut stored = 0u64;
        let mut stored_bytes = 0u64;
        for record in &records {
            let Status::Present(bytes) = &record.status else { continue };
            match store_object(target_store, &record.object, bytes) {
                Ok(true) => {
                    stored += 1;
                    stored_bytes = stored_bytes.saturating_add(bytes.len() as u64);
                }
                Ok(false) => {}
                Err(error) => {
                    return reply(
                        500,
                        format!(
                            "{error}
"
                        ),
                    );
                }
            }
        }
        let total_records = records.len() as u64;
        match role {
            Role::Write => {
                self.stats.entries.fetch_add(stored, Ordering::Relaxed);
                self.stats.bytes.fetch_add(stored_bytes, Ordering::Relaxed);
                self.stats.uploads_accepted.fetch_add(total_records, Ordering::Relaxed);
                self.forward(*family, records.into_iter().map(|record| record.object).collect());
            }
            Role::Read => {
                self.stats.quarantine_uploads.fetch_add(total_records, Ordering::Relaxed);
            }
        }
        reply(
            200,
            format!(
                "stored {stored}
"
            ),
        )
    }

    fn object(&self, role: Role, object: &Object, request: &Request) -> Reply {
        let path = object_path(&self.store, object);
        match (request.method.as_str(), object) {
            ("GET", Object::Manifests(pre_key)) => {
                self.refresh(pre_key);
                let mut names: Vec<String> = self.manifests_newest(pre_key).iter().map(Digest::hex).collect();
                names.sort();
                let body: String = names
                    .iter()
                    .map(|name| {
                        format!(
                            "{name}
"
                        )
                    })
                    .collect();
                reply(if names.is_empty() { 404 } else { 200 }, body)
            }
            ("GET", _) => {
                self.obtain(&shard::key_of(object), std::slice::from_ref(object));
                match fs::read(&path) {
                    Ok(bytes) => {
                        if let Object::Action(key) = object {
                            self.store.touch_action(key);
                        }
                        self.stats.hits.fetch_add(1, Ordering::Relaxed);
                        reply(200, bytes)
                    }
                    Err(_) => {
                        self.stats.misses.fetch_add(1, Ordering::Relaxed);
                        reply(404, "")
                    }
                }
            }
            ("HEAD", _) => reply(if path.is_file() { 200 } else { 404 }, ""),
            ("PUT", _) if self.read_only => {
                self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                reply(
                    403,
                    "read-only
",
                )
            }
            ("PUT", _) => {
                let target_store = match role {
                    Role::Write => self.store.as_ref(),
                    Role::Read => match &self.quarantine {
                        Some(quarantine) => quarantine.as_ref(),
                        None => {
                            self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                            return reply(
                                403,
                                "read-only token
",
                            );
                        }
                    },
                };
                if let Err(error) = verify_upload_object(object, &request.body) {
                    self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                    return reply(
                        400,
                        format!(
                            "{error}
"
                        ),
                    );
                }
                match store_object(target_store, object, &request.body) {
                    Err(error) => {
                        self.stats.uploads_rejected.fetch_add(1, Ordering::Relaxed);
                        reply(
                            400,
                            format!(
                                "{error}
"
                            ),
                        )
                    }
                    Ok(created) => {
                        match role {
                            Role::Write => {
                                if created {
                                    self.stats.entries.fetch_add(1, Ordering::Relaxed);
                                    self.stats.bytes.fetch_add(request.body.len() as u64, Ordering::Relaxed);
                                    self.forward(shard::key_of(object), vec![object.clone()]);
                                }
                                self.stats.uploads_accepted.fetch_add(1, Ordering::Relaxed);
                            }
                            Role::Read => {
                                self.stats.quarantine_uploads.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        reply(if created { 201 } else { 200 }, "")
                    }
                }
            }
            _ => reply(405, ""),
        }
    }

    fn drain(&self, tier: &Tier, family: &Digest) {
        let deadline = Instant::now() + FLIGHT_WAIT_MAX;
        let mut pending = tier.pending.lock().expect("pending");
        while pending.contains_key(family) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            pending = tier.drained.wait_timeout(pending, left).expect("pending").0;
        }
    }

    fn lease(&self, role: Role, pre_key: &Digest, key: &Digest, request: &Request) -> Reply {
        if self.read_only {
            return reply(
                404,
                "no leases on a read-only server
",
            );
        }
        if role != Role::Write {
            return reply(
                403,
                "read-only token
",
            );
        }
        if request.method != "POST" {
            return reply(405, "");
        }
        let ask = match Ask::decode(&request.body) {
            Ok(ask) => ask,
            Err(error) => {
                return reply(
                    400,
                    format!(
                        "{error}
"
                    ),
                );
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
                        tier.fresh.lock().expect("fresh").forget(pre_key);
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
            self.leases.lock().expect("leases").decide(key, &ask, now_ms)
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
        reply(answer.status(), answer.encode())
    }

    fn handle(&self, request: &Request) -> Reply {
        if request.path == remote::HEALTHZ_PATH {
            return match request.method.as_str() {
                "GET" => reply_typed(
                    200,
                    "text/plain",
                    "ok
",
                ),
                _ => reply(405, ""),
            };
        }
        let Some(role) = self.auth.authenticate(request.token.as_deref()) else {
            return reply(
                401,
                "token required
",
            );
        };
        if request.path == batch::STATS_PATH {
            return match request.method.as_str() {
                "GET" => reply_typed(200, "application/json", self.stats.render_json(self.clock.elapsed().as_secs())),
                _ => reply(405, ""),
            };
        }
        if let Some((pre_key, key)) = meet::parse_path(&request.path) {
            return self.lease(role, &pre_key, &key, request);
        }
        if let Some((route, family)) = batch::parse_route(&request.path) {
            return self.batch(role, route, &family, request);
        }
        match remote::parse_path(&request.path) {
            Some(object) => self.object(role, &object, request),
            None => reply(
                404,
                "no such object
",
            ),
        }
    }

    fn connection(&self, stream: http::Stream) -> std::io::Result<()> {
        stream.set_timeouts(SERVE_IDLE_TIMEOUT, http::IO_TIMEOUT)?;
        let mut writer = stream.try_clone()?;
        let mut reader = BufReader::new(stream);
        let body_max = remote::OBJECT_BYTES_MAX.max(batch::FRAME_BYTES_MAX);
        loop {
            let request = match http::read_request(&mut reader, body_max) {
                Ok(request) => request,
                Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                    return http::respond(
                        &mut writer,
                        400,
                        format!(
                            "{error}
"
                        )
                        .as_bytes(),
                        false,
                    );
                }
                Err(_) => return Ok(()),
            };
            self.stats.requests.fetch_add(1, Ordering::Relaxed);
            self.stats.last_ms.store(now_ms(), Ordering::SeqCst);
            self.stats.bytes_in.fetch_add(request.body.len() as u64, Ordering::Relaxed);
            self.stats.busy.fetch_add(1, Ordering::SeqCst);
            let answer = self.handle(&request);
            self.stats.busy.fetch_sub(1, Ordering::SeqCst);
            self.stats.last_ms.store(now_ms(), Ordering::SeqCst);
            self.stats.bytes_out.fetch_add(answer.body.len() as u64, Ordering::Relaxed);
            let body = if request.method == "HEAD" { &[][..] } else { &answer.body[..] };
            http::respond_with_content_type(&mut writer, answer.status, answer.content_type, body, !request.close)?;
            if request.close {
                return Ok(());
            }
        }
    }
}

struct ServeArgs {
    listen: String,
    read_only: bool,
    limit: Option<u64>,
    upstream: Option<String>,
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
        upstream: None,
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
        } else if arg == "--upstream" || arg.starts_with("--upstream=") {
            let urls = take_value(args, &mut index, "--upstream")
                .map_err(|_| "nanorust store serve: --upstream needs a URL like http://cache:7878".to_string())?;
            out.upstream = Some(urls.to_string());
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
            Some(Tier {
                urls,
                token: upstream_token,
                flights: Mutex::new(Flights::default()),
                landed: Condvar::new(),
                fresh: Mutex::new(Freshness::default()),
                queue: Mutex::new(VecDeque::new()),
                queued: Condvar::new(),
                pending: Mutex::new(BTreeMap::new()),
                drained: Condvar::new(),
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
    let (initial_entries, initial_bytes) = scan_store_inventory(&store);
    say!(
        "nanorust store serve: {} on http://{bound}{}{}{}{}",
        store.layout.root.display(),
        if parsed.read_only { ", read-only" } else { "" },
        if auth.enabled { ", token required" } else { "" },
        quarantine
            .as_ref()
            .map(|q| format!(", quarantine {}", q.layout.root.display()))
            .unwrap_or_default(),
        tier.as_ref().map(|tier| format!(", upstream {}", tier.urls)).unwrap_or_default()
    );
    let server = Arc::new(Server {
        store: Arc::new(store),
        quarantine,
        read_only: parsed.read_only,
        auth,
        stats: Stats {
            entries: AtomicU64::new(initial_entries),
            bytes: AtomicU64::new(initial_bytes),
            last_ms: AtomicU64::new(now_ms()),
            identity: hooks.identity,
            ..Stats::default()
        },
        tier,
        leases: Mutex::new(meet::Table::default()),
        clock: Instant::now(),
    });
    if let Some(limit) = parsed.limit {
        let collected = server.clone();
        std::thread::spawn(move || {
            loop {
                crate::storecmd::gc(&collected.store, limit);
                let (entries, bytes) = scan_store_inventory(&collected.store);
                collected.stats.entries.store(entries, Ordering::Relaxed);
                collected.stats.bytes.store(bytes, Ordering::Relaxed);
                std::thread::sleep(SERVE_GC_INTERVAL);
            }
        });
    }
    if server.tier.is_some() {
        let forwarder = server.clone();
        std::thread::spawn(move || forwarder.forwarder());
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
            let _ = http::respond(
                &mut stream,
                503,
                b"busy
",
                false,
            );
            continue;
        }
        let open = server.stats.open.fetch_add(1, Ordering::SeqCst) + 1;
        server.stats.peak.fetch_max(open, Ordering::SeqCst);
        let server = server.clone();
        std::thread::spawn(move || {
            let _ = server.connection(stream);
            server.stats.open.fetch_sub(1, Ordering::SeqCst);
        });
    }
}
