use crate::{enforce_strict_cold, nrx, rlib};
use nanorust_front::macros::MacroEnv;
use nanorust_front::program::{
    ColdConfig, PreparedCrate, SharedBaseDeps, SharedDepRecord, expand_file_with_library, has_macro_invocation, lower_and_finish_crate,
    parse_edition, prepare_and_check_crate, upgrade_prepared_deps, verify_and_prune_cold_program,
};
use nanorust_syntax::{Edition, File};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CrateKind {
    Lib,
    Bin,
}

#[derive(Clone, Debug)]
pub struct GraphNode {
    pub id: usize,
    pub package_name: String,
    pub crate_name: String,
    pub kind: CrateKind,
    pub manifest_dir: PathBuf,
    pub root: PathBuf,
    pub edition: Edition,
    pub deps: Vec<usize>,
}

#[derive(Clone, Debug)]
pub struct WorkspaceGraph {
    pub root: PathBuf,
    pub nodes: Vec<GraphNode>,
    pub levels: Vec<Vec<usize>>,
}

#[derive(Clone, Debug, Default)]
struct WorkspaceDepSpec {
    path: Option<PathBuf>,
    package: Option<String>,
}

#[derive(Clone, Debug, Default)]
struct WorkspaceManifest {
    members: Vec<String>,
    exclude: Vec<String>,
    edition: Option<Edition>,
    deps: BTreeMap<String, WorkspaceDepSpec>,
    has_package: bool,
}

#[derive(Clone, Debug)]
struct MemberDepRef {
    key: String,
    path: Option<String>,
    workspace: bool,
    package: Option<String>,
}

#[derive(Clone, Debug, Default)]
struct MemberManifest {
    package_name: Option<String>,
    edition: Option<Edition>,
    edition_workspace: bool,
    lib_name: Option<String>,
    lib_path: Option<String>,
    bins: Vec<(Option<String>, Option<String>)>,
    deps: Vec<MemberDepRef>,
}

#[derive(Clone)]
struct NodeOutcome {
    crate_name: String,
    ok: bool,
    bodies: usize,
    checked: usize,
    lowered: usize,
    funcs: usize,
    sig_err: usize,
    refused: usize,
    rlib_bytes: usize,
    nrx_bytes: usize,
    obj_bytes: usize,
    elapsed_ms: f64,
    error: Option<String>,
    dep_record: Option<Arc<SharedDepRecord>>,
}

struct DagState {
    ready_stage34: BinaryHeap<(u64, usize, Reverse<usize>)>,
    ready_stage12_final: BinaryHeap<(u64, usize, Reverse<usize>)>,
    ready_stage12_early: BinaryHeap<(u64, usize, Reverse<usize>)>,
    stage12_started: Vec<bool>,
    early_notified: Vec<bool>,
    final_notified: Vec<bool>,
    remaining_early_deps: Vec<usize>,
    remaining_final_deps: Vec<usize>,
    early_emitted: Vec<Option<Arc<SharedDepRecord>>>,
    final_emitted: Vec<Option<Arc<SharedDepRecord>>>,
    is_parked: Vec<bool>,
    parked_count: usize,
    outcomes: Vec<Option<NodeOutcome>>,
    in_flight: usize,
    completed: usize,
    idle_unparked: u64,
}

impl DagState {
    fn update_busy(&self, busy_ref: &AtomicUsize) {
        busy_ref.store(self.in_flight, Ordering::Relaxed);
    }
}

struct ThreadBudget {
    max_threads: usize,
    extra_used: AtomicUsize,
}

struct ExtraThreadsGuard<'a> {
    budget: &'a ThreadBudget,
    extra: usize,
}

impl Drop for ExtraThreadsGuard<'_> {
    fn drop(&mut self) {
        if self.extra > 0 {
            self.budget.extra_used.fetch_sub(self.extra, Ordering::AcqRel);
        }
    }
}

impl ThreadBudget {
    fn new(max_threads: usize) -> Self {
        Self {
            max_threads,
            extra_used: AtomicUsize::new(0),
        }
    }

    fn available_for(&self, busy_ref: &AtomicUsize, allow_burst: usize) -> usize {
        if self.max_threads <= 1 {
            return 1;
        }
        let busy = busy_ref.load(Ordering::Relaxed);
        let used = self.extra_used.load(Ordering::Relaxed);
        let cap = self.max_threads.saturating_add(allow_burst);
        (1 + cap.saturating_sub(busy.saturating_add(used))).min(self.max_threads)
    }

    fn acquire(&self, busy_ref: &AtomicUsize, want_total: usize, allow_burst: usize) -> (usize, ExtraThreadsGuard<'_>) {
        if self.max_threads <= 1 || want_total <= 1 {
            return (1, ExtraThreadsGuard { budget: self, extra: 0 });
        }
        let want_extra = want_total.min(self.max_threads).saturating_sub(1);
        let cap = self.max_threads.saturating_add(allow_burst);
        loop {
            let busy = busy_ref.load(Ordering::Relaxed);
            let used = self.extra_used.load(Ordering::Relaxed);
            let free = cap.saturating_sub(busy.saturating_add(used));
            let take = want_extra.min(free);
            if take == 0 {
                return (1, ExtraThreadsGuard { budget: self, extra: 0 });
            }
            if self
                .extra_used
                .compare_exchange_weak(used, used + take, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                return (1 + take, ExtraThreadsGuard { budget: self, extra: take });
            }
        }
    }
}

struct IoWriteJob {
    node_id: usize,
    crate_name: String,
    rlib_path: PathBuf,
    nrx_path: PathBuf,
    obj_path: Option<PathBuf>,
    obj: Vec<u8>,
    nrx_owned: Option<Vec<u8>>,
    nrx_static: Option<&'static [u8]>,
}

type IoQueue = Arc<(Mutex<(VecDeque<IoWriteJob>, bool)>, Condvar)>;

struct Stage12Task {
    node_id: usize,
    extra_deps: Vec<Arc<SharedDepRecord>>,
}

struct ParkedEntry {
    prepared: PreparedCrate,
    started: Instant,
}

fn estimate_node_weight(node: &GraphNode) -> u64 {
    let mut bytes = std::fs::metadata(&node.root).map_or(1024, |m| m.len());
    if let Some(root_dir) = node.root.parent() {
        let mut stack = vec![root_dir.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if p == node.root {
                    continue;
                }
                if let Ok(ft) = entry.file_type() {
                    if ft.is_dir() {
                        stack.push(p);
                    } else if ft.is_file()
                        && p.extension().and_then(|e| e.to_str()) == Some("rs")
                        && let Ok(m) = entry.metadata()
                    {
                        bytes = bytes.saturating_add(m.len());
                    }
                }
            }
        }
    }
    bytes.max(1024)
}

struct PreloadedCrate {
    edition: Edition,
    root_source: Option<String>,
    root_err: Option<String>,
    raw_files: HashMap<PathBuf, String>,
    ordered_paths: Vec<PathBuf>,
    env_vars: BTreeMap<String, String>,
    macro_lib: nanorust_syntax::expand::Library,
    parse_order: Vec<(PathBuf, bool)>,
    parse_cursor: AtomicUsize,
    parsed: Vec<Mutex<Option<nanorust_front::collect::SourceFile>>>,
    parsed_done: Vec<AtomicBool>,
}

impl PreloadedCrate {
    fn parse_entry(&self, idx: usize, host_cfg: &[(String, Option<String>)]) -> Option<nanorust_front::collect::SourceFile> {
        let (ref path, is_root) = self.parse_order[idx];
        let text = if is_root {
            self.root_source.as_deref()?
        } else {
            self.raw_files.get(path).map(String::as_str)?
        };
        let lib_ref = (!self.macro_lib.is_empty()).then_some(&self.macro_lib);
        let disk_read = |p: &str| std::fs::read(p).ok();
        let menv = MacroEnv {
            env: Some(&self.env_vars),
            read_file: Some(&disk_read),
        };
        let ps = path.to_string_lossy().into_owned();
        Some(expand_or_parse_source(
            &ps,
            text.to_string(),
            self.edition,
            host_cfg,
            &menv,
            lib_ref,
        ))
    }

    fn try_parse_one(&self, host_cfg: &[(String, Option<String>)]) -> bool {
        loop {
            let idx = self.parse_cursor.fetch_add(1, Ordering::Relaxed);
            if idx >= self.parse_order.len() {
                return false;
            }
            if self.parsed_done[idx].load(Ordering::Relaxed) {
                continue;
            }
            let Ok(mut slot) = self.parsed[idx].try_lock() else {
                continue;
            };
            if self.parsed_done[idx].load(Ordering::Acquire) || slot.is_some() {
                continue;
            }
            if let Some(sf) = self.parse_entry(idx, host_cfg) {
                *slot = Some(sf);
            }
            self.parsed_done[idx].store(true, Ordering::Release);
            return true;
        }
    }

    fn take_or_parse(&self, idx: usize, host_cfg: &[(String, Option<String>)]) -> Option<nanorust_front::collect::SourceFile> {
        let mut slot = self.parsed[idx].lock().expect("preparse slot lock");
        if let Some(sf) = slot.take() {
            return Some(sf);
        }
        if self.parsed_done[idx].load(Ordering::Acquire) {
            return None;
        }
        let sf = self.parse_entry(idx, host_cfg);
        self.parsed_done[idx].store(true, Ordering::Release);
        sf
    }
}

fn preload_crate_sources(node: &GraphNode) -> PreloadedCrate {
    let (root_source, root_err) = match std::fs::read_to_string(&node.root) {
        Ok(s) => (Some(s), None),
        Err(err) => (None, Some(format!("read {}: {err}", node.root.display()))),
    };
    let env_vars = discover_cargo_env(&node.root);
    let mut macro_lib = nanorust_syntax::expand::Library::default();
    let mut raw_files: HashMap<PathBuf, String> = HashMap::new();
    let mut ordered_paths: Vec<PathBuf> = Vec::new();
    if let (Some(source), Some(root_dir)) = (&root_source, node.root.parent()) {
        if source.contains("macro_rules!") {
            let rel = node.root.strip_prefix(root_dir).ok().and_then(|r| r.to_str()).unwrap_or("");
            let module = nanorust_syntax::expand::module_of(rel);
            macro_lib.add_crate_source_edition("crate", &module, source, node.edition);
        }
        let mut stack = vec![root_dir.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
            paths.sort();
            for p in paths {
                if p.is_dir() {
                    stack.push(p);
                } else if p != node.root
                    && p.extension().and_then(|e| e.to_str()) == Some("rs")
                    && let Ok(text) = std::fs::read_to_string(&p)
                {
                    if text.contains("macro_rules!") {
                        let rel = p.strip_prefix(root_dir).ok().and_then(|r| r.to_str()).unwrap_or("");
                        let module = nanorust_syntax::expand::module_of(rel);
                        macro_lib.add_crate_source_edition("crate", &module, &text, node.edition);
                    }
                    ordered_paths.push(p.clone());
                    raw_files.insert(p, text);
                }
            }
        }
    }
    let mut parse_order: Vec<(PathBuf, bool)> = Vec::new();
    if let Some(source) = &root_source {
        parse_order.push((node.root.clone(), true));
        if node.root.parent().is_some() {
            let mut mods = collect_mod_paths(&node.root, source, &raw_files);
            mods.sort_by(|a, b| {
                let la = raw_files.get(a).map_or(0, String::len);
                let lb = raw_files.get(b).map_or(0, String::len);
                lb.cmp(&la).then_with(|| a.cmp(b))
            });
            for p in mods {
                parse_order.push((p, false));
            }
        }
    }
    let len = parse_order.len();
    PreloadedCrate {
        edition: node.edition,
        root_source,
        root_err,
        raw_files,
        ordered_paths,
        env_vars,
        macro_lib,
        parse_order,
        parse_cursor: AtomicUsize::new(0),
        parsed: (0..len).map(|_| Mutex::new(None)).collect(),
        parsed_done: (0..len).map(|_| AtomicBool::new(false)).collect(),
    }
}

enum PreloadSlot {
    Empty,
    Loaded(Arc<PreloadedCrate>),
    Consumed,
}

struct PreloadPool {
    slots: Vec<Mutex<PreloadSlot>>,
    order: Vec<usize>,
    read_cursor: AtomicUsize,
    parse_cursor: AtomicUsize,
}

impl PreloadPool {
    fn new(nodes: &[GraphNode], levels: &[Vec<usize>], priorities: &[(u64, usize)]) -> Self {
        let n = nodes.len();
        let mut node_level = vec![0usize; n];
        for (lvl, ids) in levels.iter().enumerate() {
            for &id in ids {
                node_level[id] = lvl;
            }
        }
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by(|&a, &b| {
            node_level[a]
                .cmp(&node_level[b])
                .then_with(|| priorities[b].0.cmp(&priorities[a].0))
                .then_with(|| a.cmp(&b))
        });
        Self {
            slots: (0..n).map(|_| Mutex::new(PreloadSlot::Empty)).collect(),
            order,
            read_cursor: AtomicUsize::new(0),
            parse_cursor: AtomicUsize::new(0),
        }
    }

    fn has_idle_work(&self) -> bool {
        self.read_cursor.load(Ordering::Relaxed) < self.order.len() || self.parse_cursor.load(Ordering::Relaxed) < self.order.len()
    }

    fn do_one_idle_step(&self, nodes: &[GraphNode], host_cfg: &[(String, Option<String>)]) -> bool {
        loop {
            let pos = self.read_cursor.fetch_add(1, Ordering::Relaxed);
            if pos >= self.order.len() {
                break;
            }
            let id = self.order[pos];
            let Ok(mut guard) = self.slots[id].try_lock() else {
                continue;
            };
            if matches!(*guard, PreloadSlot::Empty) {
                *guard = PreloadSlot::Loaded(Arc::new(preload_crate_sources(&nodes[id])));
                return true;
            }
        }
        loop {
            let pos = self.parse_cursor.load(Ordering::Relaxed);
            if pos >= self.order.len() {
                return false;
            }
            let id = self.order[pos];
            let pre_opt = {
                let Ok(guard) = self.slots[id].try_lock() else {
                    return false;
                };
                match &*guard {
                    PreloadSlot::Loaded(arc) => Some(Arc::clone(arc)),
                    PreloadSlot::Consumed => None,
                    PreloadSlot::Empty => return false,
                }
            };
            if let Some(pre) = pre_opt {
                if pre.try_parse_one(host_cfg) {
                    return true;
                }
                let _ = self
                    .parse_cursor
                    .compare_exchange(pos, pos + 1, Ordering::AcqRel, Ordering::Relaxed);
            } else {
                let _ = self
                    .parse_cursor
                    .compare_exchange(pos, pos + 1, Ordering::AcqRel, Ordering::Relaxed);
            }
        }
    }

    fn get_or_load(&self, node: &GraphNode) -> Arc<PreloadedCrate> {
        let mut guard = self.slots[node.id].lock().expect("preload slot lock");
        match &*guard {
            PreloadSlot::Loaded(arc) => Arc::clone(arc),
            PreloadSlot::Empty | PreloadSlot::Consumed => {
                let arc = Arc::new(preload_crate_sources(node));
                *guard = PreloadSlot::Loaded(Arc::clone(&arc));
                arc
            }
        }
    }

    fn release(&self, node_id: usize) {
        let mut guard = self.slots[node_id].lock().expect("preload slot lock");
        *guard = PreloadSlot::Consumed;
    }
}

struct CriticalPriorities {
    dependents: Vec<Vec<usize>>,
    priorities: Vec<(u64, usize)>,
    self_weights: Vec<u64>,
}

fn compute_critical_priorities(nodes: &[GraphNode], levels: &[Vec<usize>]) -> CriticalPriorities {
    let n = nodes.len();
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    for node in nodes {
        for &dep in &node.deps {
            dependents[dep].push(node.id);
        }
    }
    for list in &mut dependents {
        list.sort_unstable();
    }
    let self_weight: Vec<u64> = nodes.iter().map(estimate_node_weight).collect();
    let mut cp_weight = vec![0u64; n];
    let mut downstream_count = vec![0usize; n];
    for level in levels.iter().rev() {
        for &u in level {
            let mut max_child = 0u64;
            let mut down = 0usize;
            for &v in &dependents[u] {
                max_child = max_child.max(cp_weight[v]);
                down = down.saturating_add(1 + downstream_count[v]);
            }
            cp_weight[u] = self_weight[u].saturating_add(max_child);
            downstream_count[u] = down;
        }
    }
    let priorities = (0..n).map(|i| (cp_weight[i], downstream_count[i])).collect();
    CriticalPriorities {
        dependents,
        priorities,
        self_weights: self_weight,
    }
}

pub fn run_compile_graph(args: &[String]) -> ExitCode {
    let mut workspace_arg: Option<PathBuf> = None;
    let mut dep_paths: Vec<PathBuf> = Vec::new();
    let mut packages: Vec<String> = Vec::new();
    let mut emit_dir: Option<PathBuf> = None;
    let mut emit_obj = false;
    let mut strict = std::env::var("NANORUST_FRONT_STRICT").ok().as_deref() == Some("1");
    let mut plan_only = false;
    let mut verbose = false;
    let mut jobs = nanorust_front::program::max_threads();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--deps" | "--sysroot-nrx" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    dep_paths.push(PathBuf::from(p));
                }
            }
            "--manifest-path" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    workspace_arg = Some(PathBuf::from(p));
                }
            }
            "-p" | "--package" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    packages.push(p.clone());
                }
            }
            "--jobs" => {
                i += 1;
                if let Some(val) = args.get(i).and_then(|s| s.parse::<usize>().ok()) {
                    jobs = val.max(1);
                }
            }
            "--emit-dir" | "--out-dir" => {
                i += 1;
                emit_dir = args.get(i).map(PathBuf::from);
            }
            "--emit-obj" => emit_obj = true,
            "--strict" => strict = true,
            "--plan" | "--dry-run" => plan_only = true,
            "-v" | "--verbose" => verbose = true,
            other if !other.starts_with('-') => {
                if workspace_arg.is_none() {
                    workspace_arg = Some(PathBuf::from(other));
                } else {
                    eprintln!("compile-graph: unexpected argument {other}");
                    return ExitCode::from(2);
                }
            }
            other => {
                eprintln!("compile-graph: unknown flag {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let workspace_path = workspace_arg.unwrap_or_else(|| PathBuf::from("."));
    let graph = match load_workspace_graph(&workspace_path, &packages) {
        Ok(g) => g,
        Err(err) => {
            if strict {
                panic!("strict compile-graph failed: {err}");
            }
            eprintln!("compile-graph: {err}");
            return ExitCode::from(1);
        }
    };

    if plan_only {
        println!(
            "compile-graph plan root={} crates={} levels={}",
            graph.root.display(),
            graph.nodes.len(),
            graph.levels.len()
        );
        for (lvl_idx, level) in graph.levels.iter().enumerate() {
            let mut entries = Vec::with_capacity(level.len());
            for &id in level {
                let node = &graph.nodes[id];
                let kind_tag = match node.kind {
                    CrateKind::Lib => "lib",
                    CrateKind::Bin => "bin",
                };
                if node.deps.is_empty() {
                    entries.push(format!("{}({kind_tag})", node.crate_name));
                } else {
                    let dep_names: Vec<&str> = node.deps.iter().map(|&d| graph.nodes[d].crate_name.as_str()).collect();
                    entries.push(format!("{}({kind_tag})[{}]", node.crate_name, dep_names.join(",")));
                }
            }
            println!("  level {lvl_idx}: {}", entries.join(" "));
        }
        return ExitCode::SUCCESS;
    }

    if let Some(dir) = &emit_dir
        && let Err(err) = std::fs::create_dir_all(dir)
    {
        if strict {
            panic!("strict compile-graph failed: create emit dir {}: {err}", dir.display());
        }
        eprintln!("compile-graph: create emit dir {}: {err}", dir.display());
        return ExitCode::from(1);
    }

    if strict {
        ColdConfig::set_strict_no_fallback(true);
    }

    dep_paths.sort();
    let base_dep_blobs = collect_dep_records(&dep_paths);
    let total_start = Instant::now();
    let shared_base = match SharedBaseDeps::from_blobs(&base_dep_blobs, false, jobs) {
        Ok(b) => b,
        Err(err) => {
            if strict {
                panic!("strict compile-graph failed: load deps: {err}");
            }
            eprintln!("compile-graph: load deps: {err}");
            return ExitCode::from(1);
        }
    };
    let transitive_deps = compute_transitive_deps(&graph.nodes);
    let CriticalPriorities {
        dependents,
        priorities,
        self_weights,
    } = compute_critical_priorities(&graph.nodes, &graph.levels);
    let preload_pool = PreloadPool::new(&graph.nodes, &graph.levels, &priorities);
    let host_cfg = default_host_cfg();

    let n_nodes = graph.nodes.len();
    let worker_count = jobs.min(n_nodes.max(1)).max(1);

    let max_parked = if worker_count <= 1 { 0 } else { (worker_count + 2).min(n_nodes) };
    let mut init_ready: BinaryHeap<(u64, usize, Reverse<usize>)> = BinaryHeap::new();
    let mut remaining_deps = vec![0usize; n_nodes];
    for node in &graph.nodes {
        remaining_deps[node.id] = node.deps.len();
        if node.deps.is_empty() {
            let (cp, down) = priorities[node.id];
            init_ready.push((cp, down, Reverse(node.id)));
        }
    }
    let init_ready_len = init_ready.len();
    let total_weight: u64 = self_weights.iter().copied().sum();
    let busy_crates = AtomicUsize::new(init_ready_len);
    let remaining_weight = AtomicU64::new(total_weight);
    let thread_budget = ThreadBudget::new(jobs);
    let intra_pool_lock = Mutex::new(());
    let abort = AtomicBool::new(false);
    let dag_lock = Mutex::new(DagState {
        ready_stage34: BinaryHeap::new(),
        ready_stage12_final: init_ready,
        ready_stage12_early: BinaryHeap::new(),
        stage12_started: vec![false; n_nodes],
        early_notified: vec![false; n_nodes],
        final_notified: vec![false; n_nodes],
        remaining_early_deps: remaining_deps.clone(),
        remaining_final_deps: remaining_deps,
        early_emitted: vec![None; n_nodes],
        final_emitted: vec![None; n_nodes],
        is_parked: vec![false; n_nodes],
        parked_count: 0,
        outcomes: (0..n_nodes).map(|_| None).collect(),
        in_flight: 0,
        completed: 0,
        idle_unparked: 0,
    });
    let dag_cvar = Condvar::new();

    let nodes_ref = &graph.nodes;
    let trans_ref = &transitive_deps;
    let deps_map_ref = &dependents;
    let prio_ref = &priorities;
    let weights_ref = &self_weights;
    let base_ref = &shared_base;
    let emit_dir_ref = emit_dir.as_deref();
    let io_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let io_rlib_lens: Arc<Vec<AtomicUsize>> = Arc::new((0..n_nodes).map(|_| AtomicUsize::new(0)).collect());
    let io_queue: Option<IoQueue> = if emit_dir.is_some() && worker_count >= 2 {
        Some(Arc::new((Mutex::new((VecDeque::with_capacity(32), false)), Condvar::new())))
    } else {
        None
    };
    let io_queue_ref = io_queue.as_ref();
    let preload_ref = &preload_pool;
    let host_cfg_ref = &host_cfg;
    let busy_ref = &busy_crates;
    let rem_weight_ref = &remaining_weight;
    let budget_ref = &thread_budget;
    let intra_lock_ref = &intra_pool_lock;
    let abort_ref = &abort;
    let lock_ref = &dag_lock;
    let cvar_ref = &dag_cvar;

    let collect_extra_deps = |st: &DagState, id: usize, require_final: bool| -> Vec<Arc<SharedDepRecord>> {
        let deps = &trans_ref[id];
        let mut extra = Vec::with_capacity(deps.len());
        for &dep_id in deps {
            let rec_opt = if require_final {
                st.final_emitted[dep_id].as_ref()
            } else {
                st.final_emitted[dep_id].as_ref().or(st.early_emitted[dep_id].as_ref())
            };
            if let Some(rec) = rec_opt {
                extra.push(Arc::clone(rec));
            } else if strict {
                abort_ref.store(true, Ordering::Release);
                cvar_ref.notify_all();
                panic!(
                    "strict compile-graph missing emitted .nrx for upstream dependency {} of {}",
                    nodes_ref[dep_id].crate_name, nodes_ref[id].crate_name
                );
            }
        }
        extra
    };

    let run_worker = |worker_idx: usize| {
        let my_bit = if worker_idx < 64 { 1u64 << worker_idx } else { 0 };
        let lower_mask = if worker_idx < 64 { my_bit - 1 } else { u64::MAX };
        loop {
            let task = {
                let mut st = lock_ref.lock().expect("dag lock");
                st.idle_unparked |= my_bit;
                loop {
                    if (strict && abort_ref.load(Ordering::Acquire)) || st.completed == n_nodes {
                        st.idle_unparked &= !my_bit;
                        return;
                    }
                    let is_lowest_idle = (st.idle_unparked & lower_mask) == 0;
                    if is_lowest_idle && st.in_flight < worker_count && st.ready_stage34.is_empty() {
                        while let Some(&(_, _, Reverse(id))) = st.ready_stage12_final.peek() {
                            if st.stage12_started[id] {
                                st.ready_stage12_final.pop();
                            } else {
                                break;
                            }
                        }
                        while let Some(&(_, _, Reverse(id))) = st.ready_stage12_early.peek() {
                            if st.stage12_started[id] {
                                st.ready_stage12_early.pop();
                            } else {
                                break;
                            }
                        }
                        let top_final = st.ready_stage12_final.peek().copied();
                        let top_early = if st.parked_count < max_parked {
                            st.ready_stage12_early.peek().copied()
                        } else {
                            None
                        };
                        let pick_early = match (top_final, top_early) {
                            (None, Some(_)) => true,
                            (Some((fcp, _, _)), Some((ecp, _, _))) => ecp > fcp.saturating_add(fcp / 8),
                            _ => false,
                        };
                        if pick_early {
                            if let Some((_, _, Reverse(id))) = st.ready_stage12_early.pop() {
                                st.idle_unparked &= !my_bit;
                                st.stage12_started[id] = true;
                                st.in_flight += 1;
                                st.update_busy(busy_ref);
                                if st.in_flight < worker_count {
                                    cvar_ref.notify_all();
                                }
                                let extra = collect_extra_deps(&st, id, false);
                                break Stage12Task {
                                    node_id: id,
                                    extra_deps: extra,
                                };
                            }
                        } else if let Some((_, _, Reverse(id))) = st.ready_stage12_final.pop() {
                            st.idle_unparked &= !my_bit;
                            st.stage12_started[id] = true;
                            st.in_flight += 1;
                            st.update_busy(busy_ref);
                            if st.in_flight < worker_count {
                                cvar_ref.notify_all();
                            }
                            let extra = collect_extra_deps(&st, id, true);
                            break Stage12Task {
                                node_id: id,
                                extra_deps: extra,
                            };
                        } else if worker_count >= 2 && preload_ref.has_idle_work() {
                            st.idle_unparked &= !my_bit;
                            st.in_flight += 1;
                            st.update_busy(busy_ref);
                            if st.in_flight < worker_count {
                                cvar_ref.notify_all();
                            }
                            drop(st);
                            let _ = preload_ref.do_one_idle_step(nodes_ref, host_cfg_ref);
                            st = lock_ref.lock().expect("dag lock");
                            st.in_flight -= 1;
                            st.idle_unparked |= my_bit;
                            st.update_busy(busy_ref);
                            cvar_ref.notify_all();
                            continue;
                        }
                    }
                    if st.in_flight == 0 && st.parked_count == 0 {
                        st.idle_unparked &= !my_bit;
                        return;
                    }
                    st = cvar_ref.wait(st).expect("dag cvar wait");
                }
            };

            let publish_early = |node_id: usize, rec: Option<Arc<SharedDepRecord>>| {
                let mut st = lock_ref.lock().expect("dag lock");
                if st.early_notified[node_id] {
                    return;
                }
                st.early_notified[node_id] = true;
                if let Some(r) = rec {
                    st.early_emitted[node_id] = Some(r);
                }
                for &v in &deps_map_ref[node_id] {
                    st.remaining_early_deps[v] -= 1;
                    if st.remaining_early_deps[v] == 0 && !st.stage12_started[v] && st.remaining_final_deps[v] > 0 {
                        let (cp, down) = prio_ref[v];
                        st.ready_stage12_early.push((cp, down, Reverse(v)));
                    }
                }
                st.update_busy(busy_ref);
                cvar_ref.notify_all();
            };

            let publish_final = |node_id: usize, rec: Option<Arc<SharedDepRecord>>| {
                let mut st = lock_ref.lock().expect("dag lock");
                if st.final_notified[node_id] {
                    return;
                }
                st.final_notified[node_id] = true;
                if !st.early_notified[node_id] {
                    st.early_notified[node_id] = true;
                    for &v in &deps_map_ref[node_id] {
                        st.remaining_early_deps[v] -= 1;
                    }
                }
                if let Some(r) = rec {
                    st.final_emitted[node_id] = Some(r);
                }
                for &v in &deps_map_ref[node_id] {
                    st.remaining_final_deps[v] -= 1;
                    if st.remaining_final_deps[v] == 0 {
                        let (cp, down) = prio_ref[v];
                        if st.is_parked[v] {
                            st.ready_stage34.push((cp, down, Reverse(v)));
                        } else if !st.stage12_started[v] {
                            st.ready_stage12_final.push((cp, down, Reverse(v)));
                        }
                    }
                }
                st.update_busy(busy_ref);
                cvar_ref.notify_all();
            };

            let node_id = task.node_id;
            let node = &nodes_ref[node_id];
            let has_dependents = !deps_map_ref[node_id].is_empty();
            let my_weight = weights_ref[node_id];
            let is_giant = my_weight >= 3_000_000;
            let w_s12 = my_weight / 3;
            let w_lo = my_weight / 3;
            let w_be = my_weight - w_s12 - w_lo;
            let cg_cap = |min_heavy: usize| -> usize {
                if jobs <= 1 {
                    return 1;
                }
                let rem = rem_weight_ref.load(Ordering::Relaxed);
                let is_straggler = my_weight.saturating_mul(jobs as u64) >= rem;
                if (is_giant || is_straggler) && min_heavy >= 2 {
                    let busy = busy_ref.load(Ordering::Relaxed);
                    if busy <= 2 {
                        return jobs;
                    }
                    if is_straggler {
                        return jobs;
                    }
                    return (jobs - 1).max(2);
                }
                budget_ref.available_for(busy_ref, 0)
            };
            let emit_early_for_node = has_dependents && worker_count >= 2;
            let mut on_early = |rec: Option<Arc<SharedDepRecord>>| {
                publish_early(node_id, rec);
            };
            let s12_res = run_stage12(
                node,
                preload_ref,
                base_ref,
                &task.extra_deps,
                emit_early_for_node,
                host_cfg_ref,
                strict,
                abort_ref,
                &cg_cap,
                intra_lock_ref,
                &mut on_early,
            );
            preload_ref.release(node_id);
            match s12_res {
                Ok(entry) => {
                    rem_weight_ref.fetch_sub(w_s12, Ordering::Relaxed);
                    let final_deps = {
                        let mut st = lock_ref.lock().expect("dag lock");
                        if st.remaining_final_deps[node_id] == 0 {
                            Some(collect_extra_deps(&st, node_id, true))
                        } else {
                            st.is_parked[node_id] = true;
                            st.parked_count += 1;
                            st.in_flight -= 1;
                            st.update_busy(busy_ref);
                            cvar_ref.notify_all();
                            loop {
                                if strict && abort_ref.load(Ordering::Acquire) {
                                    st.is_parked[node_id] = false;
                                    st.parked_count -= 1;
                                    cvar_ref.notify_all();
                                    return;
                                }
                                if st.remaining_final_deps[node_id] == 0
                                    && st.in_flight < worker_count
                                    && st.ready_stage34.peek().is_some_and(|&(_, _, Reverse(top))| top == node_id)
                                {
                                    st.ready_stage34.pop();
                                    st.is_parked[node_id] = false;
                                    st.parked_count -= 1;
                                    st.in_flight += 1;
                                    st.update_busy(busy_ref);
                                    cvar_ref.notify_all();
                                    break Some(collect_extra_deps(&st, node_id, true));
                                }
                                st = cvar_ref.wait(st).expect("dag cvar wait");
                            }
                        }
                    };
                    if let Some(final_deps) = final_deps {
                        let mut on_final = |rec: Option<Arc<SharedDepRecord>>| {
                            publish_final(node_id, rec);
                        };
                        let outcome = run_stage34(
                            node,
                            entry,
                            base_ref,
                            &final_deps,
                            has_dependents,
                            is_giant,
                            emit_dir_ref,
                            emit_obj,
                            strict,
                            abort_ref,
                            jobs,
                            my_weight,
                            w_lo,
                            busy_ref,
                            rem_weight_ref,
                            budget_ref,
                            &cg_cap,
                            intra_lock_ref,
                            io_queue_ref,
                            &mut on_final,
                        );
                        rem_weight_ref.fetch_sub(w_be, Ordering::Relaxed);
                        publish_final(node_id, outcome.dep_record.clone());
                        let mut st = lock_ref.lock().expect("dag lock");
                        st.in_flight -= 1;
                        st.completed += 1;
                        st.outcomes[node_id] = Some(outcome);
                        st.update_busy(busy_ref);
                        cvar_ref.notify_all();
                    }
                }
                Err(outcome) => {
                    rem_weight_ref.fetch_sub(my_weight, Ordering::Relaxed);
                    publish_final(node_id, None);
                    let mut st = lock_ref.lock().expect("dag lock");
                    st.in_flight -= 1;
                    st.completed += 1;
                    st.outcomes[node_id] = Some(*outcome);
                    st.update_busy(busy_ref);
                    cvar_ref.notify_all();
                }
            }
        }
    };

    let mut io_handles: Vec<std::thread::JoinHandle<()>> = Vec::new();
    if let Some(ref queue) = io_queue {
        let io_workers = if worker_count >= 2 { 2 } else { 1 };
        for io_idx in 0..io_workers {
            let q = Arc::clone(queue);
            let lens = Arc::clone(&io_rlib_lens);
            let err_slot = Arc::clone(&io_error);
            let h = std::thread::Builder::new()
                .name(format!("graph-io-{io_idx}"))
                .spawn(move || {
                    let (lock, cvar) = &*q;
                    loop {
                        let job = {
                            let mut guard = lock.lock().expect("io queue lock");
                            loop {
                                if let Some(j) = guard.0.pop_front() {
                                    break Some(j);
                                }
                                if guard.1 {
                                    break None;
                                }
                                guard = cvar.wait(guard).expect("io queue wait");
                            }
                        };
                        let Some(job) = job else {
                            break;
                        };
                        let write_err = match rlib::write_rlib_to_file(&job.rlib_path, &job.crate_name, &job.obj) {
                            Ok(len) => {
                                lens[job.node_id].store(len, Ordering::Relaxed);
                                let nrx_slice: &[u8] = match (&job.nrx_owned, job.nrx_static) {
                                    (_, Some(s)) => s,
                                    (Some(v), None) => v.as_slice(),
                                    (None, None) => &[],
                                };
                                if let Err(err) = std::fs::write(&job.nrx_path, nrx_slice) {
                                    Some(format!("write {}: {err}", job.nrx_path.display()))
                                } else if let Some(obj_path) = &job.obj_path
                                    && let Err(err) = std::fs::write(obj_path, &job.obj)
                                {
                                    Some(format!("write {}: {err}", obj_path.display()))
                                } else {
                                    None
                                }
                            }
                            Err(err) => Some(format!("write {}: {err}", job.rlib_path.display())),
                        };
                        drop(job);
                        if let Some(msg) = write_err {
                            let mut eg = err_slot.lock().expect("io err lock");
                            if eg.is_none() {
                                *eg = Some(msg);
                            }
                        }
                    }
                })
                .expect("spawn graph io thread");
            io_handles.push(h);
        }
    }

    if worker_count <= 1 {
        run_worker(0);
    } else {
        let total_threads = worker_count + max_parked;
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(total_threads - 1);
            for idx in 1..total_threads {
                let h = std::thread::Builder::new()
                    .name(format!("graph-dag-{idx}"))
                    .stack_size(nanorust_front::pool::WORKER_STACK_BYTES_MAX)
                    .spawn_scoped(scope, move || run_worker(idx))
                    .expect("spawn dag worker");
                handles.push(h);
            }
            run_worker(0);
            for h in handles {
                if let Err(payload) = h.join() {
                    std::panic::resume_unwind(payload);
                }
            }
        });
    }
    if let Some(ref queue) = io_queue {
        let (lock, cvar) = &**queue;
        let mut guard = lock.lock().expect("io queue close");
        guard.1 = true;
        cvar.notify_all();
    }
    for handle in io_handles {
        let _ = handle.join();
    }
    let io_err_opt = io_error.lock().expect("io err lock").take();
    if let Some(err) = io_err_opt {
        if strict {
            panic!("strict compile-graph failed: {err}");
        }
        eprintln!("compile-graph: {err}");
        return ExitCode::from(1);
    }

    let mut outcomes = dag_lock.into_inner().expect("dag into_inner").outcomes;
    for (idx, slot) in outcomes.iter_mut().enumerate() {
        let len = io_rlib_lens[idx].load(Ordering::Relaxed);
        if len > 0
            && let Some(outcome) = slot.as_mut()
        {
            outcome.rlib_bytes = len;
        }
    }
    let mut total_compiled = 0usize;
    let mut total_failed = 0usize;
    let mut total_bodies = 0usize;
    let mut total_checked = 0usize;
    let mut total_lowered = 0usize;
    let mut total_funcs = 0usize;
    let mut total_sig_err = 0usize;
    let mut total_refused = 0usize;
    let mut total_rlib_bytes = 0usize;
    let mut total_nrx_bytes = 0usize;
    let mut total_obj_bytes = 0usize;

    for (lvl_idx, level) in graph.levels.iter().enumerate() {
        let mut level_ok = 0usize;
        let mut level_fail = 0usize;
        let mut level_max_ms = 0.0f64;
        for &node_id in level {
            let Some(outcome) = outcomes[node_id].as_ref() else {
                continue;
            };
            if outcome.elapsed_ms > level_max_ms {
                level_max_ms = outcome.elapsed_ms;
            }
            if outcome.ok {
                level_ok += 1;
                total_compiled += 1;
                total_bodies += outcome.bodies;
                total_checked += outcome.checked;
                total_lowered += outcome.lowered;
                total_funcs += outcome.funcs;
                total_sig_err += outcome.sig_err;
                total_refused += outcome.refused;
                total_rlib_bytes += outcome.rlib_bytes;
                total_nrx_bytes += outcome.nrx_bytes;
                total_obj_bytes += outcome.obj_bytes;
                if verbose {
                    println!(
                        "  [L{lvl_idx}] ok {} bodies={} lowered={} funcs={} sig_err={} refused={} rlib={}B nrx={}B obj={}B {:.1}ms",
                        outcome.crate_name,
                        outcome.bodies,
                        outcome.lowered,
                        outcome.funcs,
                        outcome.sig_err,
                        outcome.refused,
                        outcome.rlib_bytes,
                        outcome.nrx_bytes,
                        outcome.obj_bytes,
                        outcome.elapsed_ms
                    );
                }
            } else {
                level_fail += 1;
                total_failed += 1;
                let msg = outcome.error.as_deref().unwrap_or("unknown error");
                if strict {
                    panic!("strict compile-graph failed on crate {}: {msg}", outcome.crate_name);
                }
                eprintln!("  [L{lvl_idx}] fail {}: {msg}", outcome.crate_name);
            }
        }
        if verbose {
            println!(
                "level {lvl_idx}: crates={} ok={} fail={} {:.1}ms",
                level.len(),
                level_ok,
                level_fail,
                level_max_ms
            );
        }
    }

    let total_ms = total_start.elapsed().as_secs_f64() * 1e3;
    println!(
        "compile-graph levels={} crates={} compiled={} failed={} strict={} jobs={} bodies={} checked={} lowered={} funcs={} sig_err={} refused={} rlib_bytes={} nrx_bytes={} obj_bytes={} total={total_ms:.1}ms",
        graph.levels.len(),
        graph.nodes.len(),
        total_compiled,
        total_failed,
        strict,
        jobs,
        total_bodies,
        total_checked,
        total_lowered,
        total_funcs,
        total_sig_err,
        total_refused,
        total_rlib_bytes,
        total_nrx_bytes,
        total_obj_bytes
    );

    if total_failed > 0 { ExitCode::from(1) } else { ExitCode::SUCCESS }
}

fn expand_or_parse_source(
    path: &str,
    text: String,
    edition: Edition,
    cfg: &[(String, Option<String>)],
    menv: &MacroEnv<'_>,
    lib_ref: Option<&nanorust_syntax::expand::Library>,
) -> nanorust_front::collect::SourceFile {
    if lib_ref.is_none() && !has_macro_invocation(&text) && !text.contains("derive") {
        let fallback = text.clone();
        if let Ok(parsed) = parse_edition(path, text, edition) {
            return parsed;
        }
        return expand_file_with_library(path, &fallback, edition, true, Some(cfg), menv, lib_ref);
    }
    expand_file_with_library(path, &text, edition, true, Some(cfg), menv, lib_ref)
}

fn collect_mod_paths(root_path: &Path, root_source: &str, raw_files_map: &HashMap<PathBuf, String>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    let mut queue: std::collections::VecDeque<(PathBuf, &str)> = std::collections::VecDeque::new();
    queue.push_back((root_path.to_path_buf(), root_source));
    while let Some((parent_path, src)) = queue.pop_front() {
        let Some(dir) = parent_path.parent() else {
            continue;
        };
        let stem = parent_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let is_dir_mod = matches!(stem, "lib" | "main" | "mod");
        for line in src.lines() {
            let t = line.trim();
            let rest = t
                .strip_prefix("pub mod ")
                .or_else(|| t.strip_prefix("pub(crate) mod "))
                .or_else(|| t.strip_prefix("pub(super) mod "))
                .or_else(|| t.strip_prefix("mod "));
            let Some(rest) = rest else {
                continue;
            };
            if !rest.ends_with(';') {
                continue;
            }
            let name = rest.trim_end_matches(';').trim();
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                continue;
            }
            let candidates = if is_dir_mod {
                [dir.join(format!("{name}.rs")), dir.join(name).join("mod.rs")]
            } else {
                [dir.join(stem).join(format!("{name}.rs")), dir.join(stem).join(name).join("mod.rs")]
            };
            for candidate in candidates {
                if let Some(child_src) = raw_files_map.get(&candidate) {
                    if seen.insert(candidate.clone()) {
                        out.push(candidate.clone());
                        queue.push_back((candidate, child_src.as_str()));
                    }
                    break;
                }
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn run_stage12(
    node: &GraphNode,
    preload_pool: &PreloadPool,
    base_deps: &SharedBaseDeps,
    extra_deps: &[Arc<SharedDepRecord>],
    emit_early: bool,
    host_cfg: &[(String, Option<String>)],
    strict: bool,
    abort: &AtomicBool,
    worker_cap: &(dyn Fn(usize) -> usize + Sync),
    intra_pool_lock: &Mutex<()>,
    publish_early: &mut dyn FnMut(Option<Arc<SharedDepRecord>>),
) -> Result<ParkedEntry, Box<NodeOutcome>> {
    let started = Instant::now();
    let pre = preload_pool.get_or_load(node);
    let Some(ref source) = pre.root_source else {
        let msg = pre.root_err.clone().unwrap_or_else(|| format!("read {}", node.root.display()));
        if strict {
            abort.store(true, Ordering::Release);
            panic!("strict compile-graph failed on crate {}: {msg}", node.crate_name);
        }
        return Err(Box::new(fail_outcome(node, started, msg)));
    };

    if strict {
        let mut check_file = File::default();
        if let Some(err) = check_file.parse(source, node.edition) {
            let msg = format!("parse {}: {err:?}", node.root.display());
            abort.store(true, Ordering::Release);
            panic!("strict compile-graph failed on crate {}: {msg}", node.crate_name);
        }
        for p in &pre.ordered_paths {
            if let Some(text) = pre.raw_files.get(p) {
                let mut cf = File::default();
                if let Some(err) = cf.parse(text, node.edition) {
                    let msg = format!("parse {}: {err:?}", p.display());
                    abort.store(true, Ordering::Release);
                    panic!("strict compile-graph failed on crate {}: {msg}", node.crate_name);
                }
            }
        }
    }

    let cfg = host_cfg.to_vec();
    let lib_ref = (!pre.macro_lib.is_empty()).then_some(&pre.macro_lib);
    let mod_count = pre.parse_order.len().saturating_sub(1);
    let mut preloaded: HashMap<PathBuf, nanorust_front::collect::SourceFile> = HashMap::with_capacity(mod_count);
    let mut mod_idx_map: HashMap<&Path, usize> = HashMap::with_capacity(mod_count);
    let mut pending_indices: Vec<usize> = Vec::new();
    for idx in 1..pre.parse_order.len() {
        let (ref p, _) = pre.parse_order[idx];
        mod_idx_map.insert(p.as_path(), idx);
        if pre.parsed_done[idx].load(Ordering::Acquire) {
            if let Some(sf) = pre.take_or_parse(idx, host_cfg) {
                preloaded.insert(p.clone(), sf);
            }
        } else {
            pending_indices.push(idx);
        }
    }
    if pending_indices.len() >= 4 {
        let parse_min = if pending_indices.len() >= 8 { usize::MAX } else { 2 };
        let cap_parse = worker_cap(parse_min);
        if cap_parse >= 2
            && let Ok(_guard) = intra_pool_lock.try_lock()
        {
            let p_workers =
                nanorust_front::pool::workers_for_cap(pending_indices.len(), nanorust_front::pool::MIN_ITEMS_PER_WORKER_PARSE, cap_parse);
            if p_workers >= 2 {
                let next = AtomicUsize::new(0);
                let mut slots: Vec<Vec<(PathBuf, nanorust_front::collect::SourceFile)>> = (0..p_workers).map(|_| Vec::new()).collect();
                let pending_ref = &pending_indices;
                let pre_ref = pre.as_ref();
                nanorust_front::pool::run_workers_mut(&mut slots, |_, out| {
                    loop {
                        let pos = next.fetch_add(1, Ordering::Relaxed);
                        if pos >= pending_ref.len() {
                            break;
                        }
                        let idx = pending_ref[pos];
                        if let Some(sf) = pre_ref.take_or_parse(idx, host_cfg) {
                            out.push((pre_ref.parse_order[idx].0.clone(), sf));
                        }
                    }
                });
                for part in slots {
                    for (p, sf) in part {
                        preloaded.insert(p, sf);
                    }
                }
            }
        }
    }
    let root = pre.take_or_parse(0, host_cfg).expect("preloaded root source");
    let edition = node.edition;
    let mut load = |parent: &str, name: &str, _: &str| {
        let parent_path = Path::new(parent);
        let dir = parent_path.parent()?;
        let stem = parent_path.file_stem()?.to_str()?;
        let candidates = if matches!(stem, "lib" | "main" | "mod") {
            [dir.join(format!("{name}.rs")), dir.join(name).join("mod.rs")]
        } else {
            [dir.join(stem).join(format!("{name}.rs")), dir.join(stem).join(name).join("mod.rs")]
        };
        for candidate in candidates {
            if let Some(sf) = preloaded.remove(&candidate) {
                return Some(sf);
            }
            if let Some(&idx) = mod_idx_map.get(candidate.as_path())
                && let Some(sf) = pre.take_or_parse(idx, host_cfg)
            {
                return Some(sf);
            }
            let text_opt = pre
                .raw_files
                .get(&candidate)
                .cloned()
                .or_else(|| std::fs::read_to_string(&candidate).ok());
            if let Some(text) = text_opt {
                let ps = candidate.to_string_lossy().into_owned();
                let mod_read = |p: &str| std::fs::read(p).ok();
                let mod_env = MacroEnv {
                    env: Some(&pre.env_vars),
                    read_file: Some(&mod_read),
                };
                return Some(expand_or_parse_source(&ps, text, edition, host_cfg, &mod_env, lib_ref));
            }
        }
        None
    };

    let config = ColdConfig {
        crate_name: node.crate_name.clone(),
        cfg: Some(cfg),
        overflow_checks: true,
        panic_symbols: BTreeMap::new(),
        workspace_deps: Vec::new(),
    };

    let crate_name = node.crate_name.as_str();
    let mut early_cb = |world: &mut nanorust_front::world::World| {
        if !emit_early {
            return;
        }
        let early_bytes = nrx::emit_early_nrx(crate_name, world);
        let leaked: &'static [u8] = Box::leak(early_bytes.into_boxed_slice());
        if let Ok(rec) = SharedDepRecord::from_bytes(leaked, false) {
            publish_early(Some(Arc::new(rec)));
        }
    };
    let prepared = match prepare_and_check_crate(
        root,
        &mut load,
        base_deps,
        extra_deps,
        config,
        Some(worker_cap),
        Some(intra_pool_lock),
        emit_early.then_some(&mut early_cb as &mut dyn FnMut(&mut nanorust_front::world::World)),
    ) {
        Ok(res) => res,
        Err(err) => {
            let msg = format!("front error: {err:?}");
            if strict {
                abort.store(true, Ordering::Release);
                panic!("strict compile-graph failed on crate {}: {msg}", node.crate_name);
            }
            return Err(Box::new(fail_outcome(node, started, msg)));
        }
    };
    Ok(ParkedEntry { prepared, started })
}

#[allow(clippy::too_many_arguments)]
fn run_stage34(
    node: &GraphNode,
    mut entry: ParkedEntry,
    base_deps: &SharedBaseDeps,
    final_deps: &[Arc<SharedDepRecord>],
    has_dependents: bool,
    is_giant: bool,
    emit_dir: Option<&Path>,
    emit_obj: bool,
    strict: bool,
    abort: &AtomicBool,
    jobs: usize,
    my_weight: u64,
    w_lo: u64,
    busy_ref: &AtomicUsize,
    rem_weight_ref: &AtomicU64,
    budget: &ThreadBudget,
    worker_cap: &(dyn Fn(usize) -> usize + Sync),
    intra_pool_lock: &Mutex<()>,
    io_queue: Option<&IoQueue>,
    publish_nrx: &mut dyn FnMut(Option<Arc<SharedDepRecord>>),
) -> NodeOutcome {
    let started = entry.started;
    if let Err(err) = upgrade_prepared_deps(&mut entry.prepared, base_deps, final_deps) {
        let msg = format!("front error: {err:?}");
        if strict {
            abort.store(true, Ordering::Release);
            panic!("strict compile-graph failed on crate {}: {msg}", node.crate_name);
        }
        return fail_outcome(node, started, msg);
    }
    let (mut built, to_verify, _cold_timings) = match lower_and_finish_crate(entry.prepared, Some(worker_cap), Some(intra_pool_lock), true)
    {
        Ok(res) => res,
        Err(err) => {
            let msg = format!("front error: {err:?}");
            if strict {
                abort.store(true, Ordering::Release);
                panic!("strict compile-graph failed on crate {}: {msg}", node.crate_name);
            }
            return fail_outcome(node, started, msg);
        }
    };

    let target = if cfg!(target_arch = "aarch64") {
        nanorust_backend::Target::Aarch64Linux
    } else {
        nanorust_backend::Target::X86_64Linux
    };
    let defined = built.module.funcs.iter().filter(|f| f.body.is_some()).count();
    let want_verify = if jobs <= 1 || defined < 32 {
        1
    } else {
        jobs.min(defined / 16).max(1)
    };
    let rem_vf = rem_weight_ref.load(Ordering::Relaxed);
    let is_straggler_vf = my_weight.saturating_mul(jobs as u64) >= rem_vf;
    let burst = if is_straggler_vf {
        jobs.saturating_sub(1)
    } else if is_giant {
        1
    } else {
        0
    };
    let (verify_threads, _verify_guard) = budget.acquire(busy_ref, want_verify, burst);
    if nanorust_ir::verify_module_threads(&built.module, verify_threads).is_err() {
        verify_and_prune_cold_program(&mut built, &node.crate_name, &to_verify, strict);
        if let Err(err) = nanorust_ir::verify_module_threads(&built.module, verify_threads) {
            let msg = format!("codegen error: verify failed: {err:?}");
            if strict {
                abort.store(true, Ordering::Release);
                panic!("strict compile-graph failed on crate {}: {msg}", node.crate_name);
            }
            return fail_outcome(node, started, msg);
        }
    }
    drop(_verify_guard);

    if strict {
        if built.signature_errors > 0 || !built.refused.is_empty() {
            abort.store(true, Ordering::Release);
        }
        enforce_strict_cold(&node.crate_name, &built);
    }

    let nrx_bytes = nrx::emit_nrx(&node.crate_name, &mut built);
    let nrx_len = nrx_bytes.len();
    let (nrx_owned, nrx_leak_opt, dep_record) = if has_dependents {
        let nrx_leak: &'static [u8] = Box::leak(nrx_bytes.into_boxed_slice());
        let rec = match SharedDepRecord::from_bytes(nrx_leak, false) {
            Ok(rec) => Arc::new(rec),
            Err(err) => {
                abort.store(true, Ordering::Release);
                panic!("compile-graph produced invalid .nrx for {}: {err:?}", node.crate_name);
            }
        };
        publish_nrx(Some(Arc::clone(&rec)));
        (None, Some(nrx_leak), Some(rec))
    } else {
        if let Err(err) = nanorust_export::Record::open(&nrx_bytes) {
            abort.store(true, Ordering::Release);
            panic!("compile-graph produced invalid .nrx for {}: {err:?}", node.crate_name);
        }
        publish_nrx(None);
        (Some(nrx_bytes), None, None)
    };

    let bodies_count = built.bodies;
    let checked_count = built.checked;
    let lowered_count = built.lowered;
    let sig_err_count = built.signature_errors;
    let refused_count = built.refused.len();
    let module = built.module;
    let funcs_count = module.funcs.len();
    drop(built.world);
    drop(built.items);
    drop(built.precompiled);
    drop(built.unresolved_extern_counts);
    drop(built.refused);

    rem_weight_ref.fetch_sub(w_lo, Ordering::Relaxed);
    let want_be = if jobs <= 1 || defined < 16 {
        1
    } else {
        jobs.min(defined / 8).max(1)
    };
    let rem_be = rem_weight_ref.load(Ordering::Relaxed);
    let is_straggler_be = my_weight.saturating_mul(jobs as u64) >= rem_be;
    let burst_be = if is_straggler_be {
        jobs.saturating_sub(1)
    } else if is_giant {
        1
    } else {
        0
    };
    let (cg_threads, _cg_guard) = budget.acquire(busy_ref, want_be, burst_be);
    let empty_precompiled = BTreeMap::new();
    let obj = match nanorust_backend::compile_verified_module_threads(
        &module,
        target,
        nanorust_backend::OptLevel::None,
        &empty_precompiled,
        cg_threads,
    ) {
        Ok(obj) => obj,
        Err(err) => {
            let msg = format!("codegen error: codegen failed: {err:?}");
            if strict {
                abort.store(true, Ordering::Release);
                panic!("strict compile-graph failed on crate {}: {msg}", node.crate_name);
            }
            return fail_outcome(node, started, msg);
        }
    };
    drop(_cg_guard);
    drop(module);
    let obj_len = obj.len();

    let rlib_len: usize;
    if let Some(dir) = emit_dir {
        let stem = if node.kind == CrateKind::Bin {
            node.package_name.replace('-', "_")
        } else {
            node.crate_name.clone()
        };
        let rlib_path = dir.join(format!("lib{stem}.rlib"));
        let nrx_path = dir.join(format!("{stem}.nrx"));
        let obj_path = emit_obj.then(|| dir.join(format!("{}.o", node.crate_name)));
        if let Some(queue) = io_queue {
            rlib_len = 0;
            let (lock, cvar) = &**queue;
            let mut guard = lock.lock().expect("io queue push");
            guard.0.push_back(IoWriteJob {
                node_id: node.id,
                crate_name: node.crate_name.clone(),
                rlib_path,
                nrx_path,
                obj_path,
                obj,
                nrx_owned,
                nrx_static: nrx_leak_opt,
            });
            cvar.notify_one();
        } else {
            let nrx_slice: &[u8] = match (&nrx_owned, nrx_leak_opt) {
                (_, Some(s)) => s,
                (Some(v), None) => v.as_slice(),
                (None, None) => &[],
            };
            match rlib::write_rlib_to_file(&rlib_path, &node.crate_name, &obj) {
                Ok(len) => rlib_len = len,
                Err(err) => {
                    let msg = format!("write {}: {err}", rlib_path.display());
                    if strict {
                        abort.store(true, Ordering::Release);
                        panic!("strict compile-graph failed on crate {}: {msg}", node.crate_name);
                    }
                    return fail_outcome(node, started, msg);
                }
            }
            if let Err(err) = std::fs::write(&nrx_path, nrx_slice) {
                let msg = format!("write {}: {err}", nrx_path.display());
                if strict {
                    abort.store(true, Ordering::Release);
                    panic!("strict compile-graph failed on crate {}: {msg}", node.crate_name);
                }
                return fail_outcome(node, started, msg);
            }
            if let Some(obj_path) = &obj_path
                && let Err(err) = std::fs::write(obj_path, &obj)
            {
                let msg = format!("write {}: {err}", obj_path.display());
                if strict {
                    abort.store(true, Ordering::Release);
                    panic!("strict compile-graph failed on crate {}: {msg}", node.crate_name);
                }
                return fail_outcome(node, started, msg);
            }
            drop(obj);
            drop(nrx_owned);
        }
    } else {
        rlib_len = rlib::measure_rlib_bytes(&node.crate_name, &obj);
        drop(obj);
        drop(nrx_owned);
    }

    NodeOutcome {
        crate_name: node.crate_name.clone(),
        ok: true,
        bodies: bodies_count,
        checked: checked_count,
        lowered: lowered_count,
        funcs: funcs_count,
        sig_err: sig_err_count,
        refused: refused_count,
        rlib_bytes: rlib_len,
        nrx_bytes: nrx_len,
        obj_bytes: obj_len,
        elapsed_ms: started.elapsed().as_secs_f64() * 1e3,
        error: None,
        dep_record,
    }
}

fn fail_outcome(node: &GraphNode, started: Instant, msg: String) -> NodeOutcome {
    NodeOutcome {
        crate_name: node.crate_name.clone(),
        ok: false,
        bodies: 0,
        checked: 0,
        lowered: 0,
        funcs: 0,
        sig_err: 0,
        refused: 0,
        rlib_bytes: 0,
        nrx_bytes: 0,
        obj_bytes: 0,
        elapsed_ms: started.elapsed().as_secs_f64() * 1e3,
        error: Some(msg),
        dep_record: None,
    }
}

fn collect_dep_records(dep_paths: &[PathBuf]) -> Vec<&'static [u8]> {
    let mut files: Vec<PathBuf> = Vec::new();
    for path in dep_paths {
        if path.is_dir() {
            if let Ok(entries) = std::fs::read_dir(path) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.extension().and_then(|e| e.to_str()) == Some("nrx") {
                        files.push(p);
                    }
                }
            }
        } else if path.is_file() {
            files.push(path.clone());
        }
    }
    files.sort();
    files.dedup();
    let mut records = Vec::with_capacity(files.len());
    for file in files {
        if let Some(bytes) = nanorust_front::import::map_file(&file) {
            records.push(bytes);
        }
    }
    records
}

fn default_host_cfg() -> Vec<(String, Option<String>)> {
    let mut cfg: Vec<(String, Option<String>)> = ["unix", "debug_assertions", "overflow_checks"]
        .iter()
        .map(|name| (name.to_string(), None))
        .collect();
    for (name, value) in [
        ("target_os", std::env::consts::OS),
        ("target_family", std::env::consts::FAMILY),
        ("target_arch", std::env::consts::ARCH),
        ("target_pointer_width", "64"),
        ("target_endian", "little"),
        ("panic", "unwind"),
    ] {
        cfg.push((name.to_string(), Some(value.to_string())));
    }
    cfg
}

fn discover_cargo_env(root_path: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut dir = root_path.parent();
    while let Some(d) = dir {
        let manifest = d.join("Cargo.toml");
        if manifest.is_file() {
            if let Ok(canon) = std::fs::canonicalize(d) {
                map.insert("CARGO_MANIFEST_DIR".to_string(), canon.to_string_lossy().into_owned());
            }
            if let Ok(text) = std::fs::read_to_string(&manifest) {
                let mut in_pkg = false;
                for raw in text.lines() {
                    let t = strip_toml_comment(raw).trim();
                    if t.starts_with('[') {
                        in_pkg = t == "[package]";
                        continue;
                    }
                    if in_pkg && let Some((k, v)) = t.split_once('=') {
                        let k = k.trim();
                        if let Some(val) = unquote_toml_str(v) {
                            match k {
                                "name" => {
                                    map.insert("CARGO_PKG_NAME".to_string(), val);
                                }
                                "version" => {
                                    map.insert("CARGO_PKG_VERSION".to_string(), val);
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            break;
        }
        dir = d.parent();
    }
    map
}

pub fn load_workspace_graph(path: &Path, filter_packages: &[String]) -> Result<WorkspaceGraph, String> {
    let manifest_path = if path.is_dir() {
        path.join("Cargo.toml")
    } else {
        path.to_path_buf()
    };
    let manifest_text = std::fs::read_to_string(&manifest_path).map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
    let root_dir = manifest_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()
        .unwrap_or_else(|_| manifest_path.parent().unwrap_or_else(|| Path::new(".")).to_path_buf());

    let ws = parse_workspace_manifest(&manifest_text, &root_dir);
    let mut member_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut excluded_dirs: BTreeSet<PathBuf> = BTreeSet::new();

    for pattern in &ws.exclude {
        for dir in expand_member_pattern(&root_dir, pattern) {
            excluded_dirs.insert(dir);
        }
    }

    if ws.members.is_empty() {
        if ws.has_package {
            member_dirs.insert(root_dir.clone());
        }
    } else {
        for pattern in &ws.members {
            for dir in expand_member_pattern(&root_dir, pattern) {
                if !excluded_dirs.contains(&dir) {
                    member_dirs.insert(dir);
                }
            }
        }
        if ws.has_package && !excluded_dirs.contains(&root_dir) {
            member_dirs.insert(root_dir.clone());
        }
    }

    if member_dirs.is_empty() {
        return Err(format!("no workspace members found in {}", manifest_path.display()));
    }

    let ws_edition = ws.edition.unwrap_or(Edition::E2024);
    let mut raw_members: Vec<(PathBuf, MemberManifest)> = Vec::with_capacity(member_dirs.len());
    for dir in member_dirs {
        let mpath = dir.join("Cargo.toml");
        let Ok(text) = std::fs::read_to_string(&mpath) else {
            continue;
        };
        let member = parse_member_manifest(&text);
        if member.package_name.is_none() {
            continue;
        }
        raw_members.push((dir, member));
    }

    let mut nodes: Vec<GraphNode> = Vec::with_capacity(raw_members.len());
    let mut parsed_deps: Vec<Vec<MemberDepRef>> = Vec::with_capacity(raw_members.len());

    for (dir, member) in raw_members {
        let Some(ref pkg_name) = member.package_name else {
            continue;
        };
        let edition = if member.edition_workspace {
            ws_edition
        } else {
            member.edition.unwrap_or(ws_edition)
        };
        let Some((kind, crate_name, root)) = resolve_member_target(&dir, pkg_name, &member) else {
            continue;
        };
        let pkg_name = pkg_name.clone();
        nodes.push(GraphNode {
            id: 0,
            package_name: pkg_name,
            crate_name,
            kind,
            manifest_dir: dir,
            root,
            edition,
            deps: Vec::new(),
        });
        parsed_deps.push(member.deps);
    }

    let mut order: Vec<usize> = (0..nodes.len()).collect();
    order.sort_by(|&a, &b| {
        nodes[a]
            .crate_name
            .cmp(&nodes[b].crate_name)
            .then_with(|| nodes[a].package_name.cmp(&nodes[b].package_name))
            .then_with(|| nodes[a].manifest_dir.cmp(&nodes[b].manifest_dir))
    });
    let mut sorted_nodes = Vec::with_capacity(nodes.len());
    let mut sorted_deps = Vec::with_capacity(parsed_deps.len());
    for (new_id, old_idx) in order.into_iter().enumerate() {
        let mut node = nodes[old_idx].clone();
        node.id = new_id;
        sorted_nodes.push(node);
        sorted_deps.push(parsed_deps[old_idx].clone());
    }

    let mut by_dir: BTreeMap<PathBuf, usize> = BTreeMap::new();
    let mut by_pkg: BTreeMap<String, usize> = BTreeMap::new();
    for node in &sorted_nodes {
        by_dir.insert(node.manifest_dir.clone(), node.id);
        by_pkg.insert(node.package_name.clone(), node.id);
    }

    for (idx, dep_refs) in sorted_deps.iter().enumerate() {
        let dir = &sorted_nodes[idx].manifest_dir;
        let mut resolved: BTreeSet<usize> = BTreeSet::new();
        for dep in dep_refs {
            if let Some(target_id) = resolve_dep_to_node(dir, dep, &ws.deps, &by_dir, &by_pkg)
                && target_id != idx
            {
                resolved.insert(target_id);
            }
        }
        sorted_nodes[idx].deps = resolved.into_iter().collect();
    }

    let final_nodes = if filter_packages.is_empty() {
        sorted_nodes
    } else {
        filter_subgraph(&sorted_nodes, filter_packages)?
    };

    let levels = topo_sort_levels(&final_nodes)?;
    Ok(WorkspaceGraph {
        root: root_dir,
        nodes: final_nodes,
        levels,
    })
}

fn filter_subgraph(nodes: &[GraphNode], wanted: &[String]) -> Result<Vec<GraphNode>, String> {
    let mut selected: BTreeSet<usize> = BTreeSet::new();
    let mut stack: Vec<usize> = Vec::new();
    for req in wanted {
        let req_ident = req.replace('-', "_");
        let found = nodes
            .iter()
            .find(|n| n.package_name == *req || n.crate_name == *req || n.crate_name == req_ident);
        let Some(node) = found else {
            return Err(format!("package {req:?} not found in workspace"));
        };
        if selected.insert(node.id) {
            stack.push(node.id);
        }
    }
    while let Some(id) = stack.pop() {
        for &dep in &nodes[id].deps {
            if selected.insert(dep) {
                stack.push(dep);
            }
        }
    }
    let old_to_new: BTreeMap<usize, usize> = selected.iter().enumerate().map(|(new_id, &old_id)| (old_id, new_id)).collect();
    let mut out = Vec::with_capacity(selected.len());
    for (new_id, &old_id) in selected.iter().enumerate() {
        let mut node = nodes[old_id].clone();
        node.id = new_id;
        node.deps = node.deps.iter().filter_map(|d| old_to_new.get(d).copied()).collect();
        node.deps.sort_unstable();
        node.deps.dedup();
        out.push(node);
    }
    Ok(out)
}

fn topo_sort_levels(nodes: &[GraphNode]) -> Result<Vec<Vec<usize>>, String> {
    let n = nodes.len();
    let mut in_degree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    for node in nodes {
        in_degree[node.id] = node.deps.len();
        for &dep in &node.deps {
            dependents[dep].push(node.id);
        }
    }

    let mut ready: Vec<usize> = (0..n).filter(|&i| in_degree[i] == 0).collect();
    sort_node_ids(&mut ready, nodes);

    let mut levels: Vec<Vec<usize>> = Vec::new();
    let mut scheduled = 0usize;
    while !ready.is_empty() {
        let current = ready;
        scheduled += current.len();
        let mut next_ready = Vec::new();
        for &u in &current {
            for &v in &dependents[u] {
                in_degree[v] -= 1;
                if in_degree[v] == 0 {
                    next_ready.push(v);
                }
            }
        }
        sort_node_ids(&mut next_ready, nodes);
        levels.push(current);
        ready = next_ready;
    }

    if scheduled != n {
        let cyclic: Vec<&str> = (0..n)
            .filter(|&i| in_degree[i] > 0)
            .map(|i| nodes[i].package_name.as_str())
            .collect();
        return Err(format!("workspace dependency cycle involving: {}", cyclic.join(", ")));
    }
    Ok(levels)
}

fn sort_node_ids(ids: &mut [usize], nodes: &[GraphNode]) {
    ids.sort_by(|&a, &b| {
        nodes[a]
            .crate_name
            .cmp(&nodes[b].crate_name)
            .then_with(|| nodes[a].package_name.cmp(&nodes[b].package_name))
            .then_with(|| nodes[a].manifest_dir.cmp(&nodes[b].manifest_dir))
    });
}

fn compute_transitive_deps(nodes: &[GraphNode]) -> Vec<Vec<usize>> {
    let mut out = Vec::with_capacity(nodes.len());
    for node in nodes {
        let mut seen: BTreeSet<usize> = BTreeSet::new();
        let mut stack: Vec<usize> = node.deps.clone();
        while let Some(d) = stack.pop() {
            if seen.insert(d) {
                for &dd in &nodes[d].deps {
                    if !seen.contains(&dd) {
                        stack.push(dd);
                    }
                }
            }
        }
        let mut dep_ids: Vec<usize> = seen.into_iter().collect();
        dep_ids.sort_unstable_by(|&a, &b| nodes[a].crate_name.cmp(&nodes[b].crate_name).then_with(|| a.cmp(&b)));
        out.push(dep_ids);
    }
    out
}

fn resolve_member_target(dir: &Path, pkg_name: &str, member: &MemberManifest) -> Option<(CrateKind, String, PathBuf)> {
    let lib_candidate = if let Some(path) = &member.lib_path {
        Some(dir.join(path))
    } else if dir.join("src/lib.rs").is_file() {
        Some(dir.join("src/lib.rs"))
    } else {
        None
    };
    if let Some(root) = lib_candidate
        && root.is_file()
    {
        let crate_name = member.lib_name.clone().unwrap_or_else(|| pkg_name.replace('-', "_"));
        return Some((CrateKind::Lib, crate_name, root));
    }
    for (bin_name, bin_path) in &member.bins {
        let candidate = if let Some(path) = bin_path {
            dir.join(path)
        } else if let Some(name) = bin_name {
            let p1 = dir.join("src/bin").join(format!("{name}.rs"));
            if p1.is_file() { p1 } else { dir.join("src/main.rs") }
        } else {
            dir.join("src/main.rs")
        };
        if candidate.is_file() {
            let crate_name = bin_name.clone().unwrap_or_else(|| pkg_name.to_string()).replace('-', "_");
            return Some((CrateKind::Bin, crate_name, candidate));
        }
    }
    let default_bin = dir.join("src/main.rs");
    if default_bin.is_file() {
        return Some((CrateKind::Bin, pkg_name.replace('-', "_"), default_bin));
    }
    None
}

fn resolve_dep_to_node(
    member_dir: &Path,
    dep: &MemberDepRef,
    ws_deps: &BTreeMap<String, WorkspaceDepSpec>,
    by_dir: &BTreeMap<PathBuf, usize>,
    by_pkg: &BTreeMap<String, usize>,
) -> Option<usize> {
    if let Some(rel) = &dep.path {
        let joined = member_dir.join(rel);
        let canon = joined.canonicalize().unwrap_or(joined);
        if let Some(&id) = by_dir.get(&canon) {
            return Some(id);
        }
    }
    if dep.workspace {
        let lookup_key = dep.package.as_deref().unwrap_or(dep.key.as_str());
        if let Some(spec) = ws_deps.get(lookup_key).or_else(|| ws_deps.get(&dep.key)) {
            if let Some(path) = &spec.path
                && let Some(&id) = by_dir.get(path)
            {
                return Some(id);
            }
            if let Some(pkg) = &spec.package
                && let Some(&id) = by_pkg.get(pkg)
            {
                return Some(id);
            }
        }
        if let Some(&id) = by_pkg.get(lookup_key) {
            return Some(id);
        }
    }
    if let Some(pkg) = &dep.package
        && dep.path.is_some()
        && let Some(&id) = by_pkg.get(pkg)
    {
        return Some(id);
    }
    None
}

fn expand_member_pattern(root: &Path, pattern: &str) -> Vec<PathBuf> {
    let clean = pattern.trim().trim_end_matches('/');
    if clean.is_empty() {
        return Vec::new();
    }
    let parts: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
    let mut current = vec![root.to_path_buf()];
    for part in parts {
        let mut next = Vec::new();
        for dir in current {
            if part.contains('*') {
                let Ok(rd) = std::fs::read_dir(&dir) else {
                    continue;
                };
                for entry in rd.flatten() {
                    let path = entry.path();
                    if !path.is_dir() {
                        continue;
                    }
                    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if name.starts_with('.') || name == "target" {
                        continue;
                    }
                    if wildcard_match(part, name) {
                        next.push(path);
                    }
                }
            } else {
                let cand = dir.join(part);
                if cand.is_dir() {
                    next.push(cand);
                }
            }
        }
        current = next;
    }
    let mut out = Vec::new();
    for dir in current {
        if dir.join("Cargo.toml").is_file() {
            let canon = dir.canonicalize().unwrap_or(dir);
            out.push(canon);
        }
    }
    out.sort();
    out.dedup();
    out
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else if ch == '"' {
            in_double = true;
        } else if ch == '\'' {
            in_single = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn unquote_toml_str(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        return Some(s[1..s.len() - 1].to_string());
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return Some(s[1..s.len() - 1].to_string());
    }
    None
}

fn extract_quoted_strings(text: &str, out: &mut Vec<String>) {
    let mut chars = text.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if ch == '"' || ch == '\'' {
            let quote = ch;
            let start = idx + 1;
            let mut end = start;
            let mut escaped = false;
            for (j, c) in chars.by_ref() {
                if quote == '"' && escaped {
                    escaped = false;
                    continue;
                }
                if quote == '"' && c == '\\' {
                    escaped = true;
                    continue;
                }
                if c == quote {
                    end = j;
                    break;
                }
            }
            if end >= start {
                out.push(text[start..end].to_string());
            }
        }
    }
}

fn parse_edition_str(s: &str) -> Option<Edition> {
    match s.trim() {
        "2018" => Some(Edition::E2018),
        "2021" => Some(Edition::E2021),
        "2024" => Some(Edition::E2024),
        _ => None,
    }
}

fn parse_inline_kv(inline: &str, wanted_key: &str) -> Option<String> {
    let inner = inline.trim().strip_prefix('{')?.strip_suffix('}')?;
    let mut depth = 0usize;
    let mut in_str: Option<char> = None;
    let mut start = 0usize;
    let bytes = inner.as_bytes();
    for (idx, ch) in inner.char_indices() {
        if let Some(q) = in_str {
            if ch == q && (idx == 0 || bytes[idx - 1] != b'\\') {
                in_str = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => in_str = Some(ch),
            '[' | '{' => depth += 1,
            ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if let Some(val) = match_kv_pair(&inner[start..idx], wanted_key) {
                    return Some(val);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    match_kv_pair(&inner[start..], wanted_key)
}

fn match_kv_pair(part: &str, wanted_key: &str) -> Option<String> {
    let (k, v) = part.split_once('=')?;
    if k.trim() == wanted_key { Some(v.trim().to_string()) } else { None }
}

fn parse_workspace_manifest(text: &str, root_dir: &Path) -> WorkspaceManifest {
    let mut ws = WorkspaceManifest::default();
    let mut section = String::new();
    let mut active_array: Option<&str> = None;

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(arr_name) = active_array {
            let mut items = Vec::new();
            extract_quoted_strings(line, &mut items);
            if arr_name == "members" {
                ws.members.extend(items);
            } else {
                ws.exclude.extend(items);
            }
            if line.contains(']') {
                active_array = None;
            }
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line.trim_matches(|c| c == '[' || c == ']').trim().to_string();
            if section == "package" {
                ws.has_package = true;
            }
            continue;
        }
        if section == "workspace" {
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                if key == "members" || key == "exclude" {
                    let mut items = Vec::new();
                    extract_quoted_strings(val, &mut items);
                    if key == "members" {
                        ws.members.extend(items);
                    } else {
                        ws.exclude.extend(items);
                    }
                    if val.contains('[') && !val.contains(']') {
                        active_array = Some(if key == "members" { "members" } else { "exclude" });
                    }
                }
            }
        } else if section == "workspace.package" {
            if let Some((k, v)) = line.split_once('=')
                && k.trim() == "edition"
                && let Some(s) = unquote_toml_str(v)
            {
                ws.edition = parse_edition_str(&s);
            }
        } else if section == "workspace.dependencies" {
            if let Some((k, v)) = line.split_once('=') {
                let raw_key = k.trim();
                let val = v.trim();
                if let Some((dep_key, field)) = raw_key.split_once('.') {
                    let entry = ws.deps.entry(dep_key.trim().to_string()).or_default();
                    if field.trim() == "path"
                        && let Some(rel) = unquote_toml_str(val)
                    {
                        let joined = root_dir.join(rel);
                        entry.path = Some(joined.canonicalize().unwrap_or(joined));
                    } else if field.trim() == "package"
                        && let Some(pkg) = unquote_toml_str(val)
                    {
                        entry.package = Some(pkg);
                    }
                } else {
                    let entry = ws.deps.entry(raw_key.to_string()).or_default();
                    if let Some(path_raw) = parse_inline_kv(val, "path")
                        && let Some(rel) = unquote_toml_str(&path_raw)
                    {
                        let joined = root_dir.join(rel);
                        entry.path = Some(joined.canonicalize().unwrap_or(joined));
                    }
                    if let Some(pkg_raw) = parse_inline_kv(val, "package")
                        && let Some(pkg) = unquote_toml_str(&pkg_raw)
                    {
                        entry.package = Some(pkg);
                    }
                }
            }
        } else if let Some(dep_key) = section.strip_prefix("workspace.dependencies.") {
            let entry = ws.deps.entry(dep_key.trim().to_string()).or_default();
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == "path"
                    && let Some(rel) = unquote_toml_str(v)
                {
                    let joined = root_dir.join(rel);
                    entry.path = Some(joined.canonicalize().unwrap_or(joined));
                } else if k.trim() == "package"
                    && let Some(pkg) = unquote_toml_str(v)
                {
                    entry.package = Some(pkg);
                }
            }
        }
    }
    ws
}

fn parse_member_manifest(text: &str) -> MemberManifest {
    let mut m = MemberManifest::default();
    let mut section = String::new();
    let mut dep_map: BTreeMap<String, MemberDepRef> = BTreeMap::new();

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("[[") && line.ends_with("]]") {
            section = line[2..line.len() - 2].trim().to_string();
            if section == "bin" {
                m.bins.push((None, None));
            }
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();

        if section == "package" {
            if key == "name" {
                m.package_name = unquote_toml_str(val);
            } else if key == "edition" {
                if let Some(s) = unquote_toml_str(val) {
                    m.edition = parse_edition_str(&s);
                } else if parse_inline_kv(val, "workspace").as_deref() == Some("true") {
                    m.edition_workspace = true;
                }
            } else if key == "edition.workspace" && val == "true" {
                m.edition_workspace = true;
            }
        } else if section == "lib" {
            if key == "name" {
                m.lib_name = unquote_toml_str(val);
            } else if key == "path" {
                m.lib_path = unquote_toml_str(val);
            }
        } else if section == "bin" {
            if let Some(last) = m.bins.last_mut() {
                if key == "name" {
                    last.0 = unquote_toml_str(val);
                } else if key == "path" {
                    last.1 = unquote_toml_str(val);
                }
            }
        } else if is_runtime_deps_section(&section) {
            if let Some((dep_key, field)) = key.split_once('.') {
                let entry = dep_map.entry(dep_key.trim().to_string()).or_insert_with(|| MemberDepRef {
                    key: dep_key.trim().to_string(),
                    path: None,
                    workspace: false,
                    package: None,
                });
                match field.trim() {
                    "workspace" if val == "true" => entry.workspace = true,
                    "path" => entry.path = unquote_toml_str(val),
                    "package" => entry.package = unquote_toml_str(val),
                    _ => {}
                }
            } else {
                let entry = dep_map.entry(key.to_string()).or_insert_with(|| MemberDepRef {
                    key: key.to_string(),
                    path: None,
                    workspace: false,
                    package: None,
                });
                if let Some(path_raw) = parse_inline_kv(val, "path") {
                    entry.path = unquote_toml_str(&path_raw);
                }
                if parse_inline_kv(val, "workspace").as_deref() == Some("true") {
                    entry.workspace = true;
                }
                if let Some(pkg_raw) = parse_inline_kv(val, "package") {
                    entry.package = unquote_toml_str(&pkg_raw);
                }
            }
        } else if let Some(dep_key) = runtime_dep_table_key(&section) {
            let entry = dep_map.entry(dep_key.to_string()).or_insert_with(|| MemberDepRef {
                key: dep_key.to_string(),
                path: None,
                workspace: false,
                package: None,
            });
            match key {
                "workspace" if val == "true" => entry.workspace = true,
                "path" => entry.path = unquote_toml_str(val),
                "package" => entry.package = unquote_toml_str(val),
                _ => {}
            }
        }
    }

    m.deps = dep_map.into_values().collect();
    m
}

fn is_runtime_deps_section(section: &str) -> bool {
    section == "dependencies" || (section.starts_with("target.") && section.ends_with(".dependencies"))
}

fn runtime_dep_table_key(section: &str) -> Option<&str> {
    if let Some(rest) = section.strip_prefix("dependencies.") {
        return Some(rest.trim());
    }
    if section.starts_with("target.")
        && let Some(pos) = section.find(".dependencies.")
    {
        return Some(section[pos + ".dependencies.".len()..].trim());
    }
    None
}
