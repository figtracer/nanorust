use crate::alias::{
    AllocKind, Root, alloc_kind, is_alloc_shim_marker, is_c_free_func, is_dealloc_func, is_realloc_func, is_rust_dealloc_func,
    is_safe_escape_nocapture_import, root_of,
};
use crate::cfg::{Cfg, borrow_cfg, for_each_successor, for_each_successor_block};
use crate::util::{def_data, iconst_of, remove_unreachable};
use nanorust_ir::{BinaryOp, Block, BlockCall, Body, Callee, CastOp, Inst, InstData, IntCC, Module, Type, Value, ValueDef};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const ALLOC_SIZE_BYTES_MAX: u32 = 4096;
pub const ALLOC_ALIGN_BYTES_MAX: u32 = 64;
pub const FUNC_PROMOTED_BYTES_MAX: u32 = 16384;
const ESCAPE_ROUNDS_MAX: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum DerivedKind {
    None,
    BasePtr,
    BaseInt,
    OffsetPtr,
    OffsetInt,
}

impl DerivedKind {
    fn is_some(self) -> bool {
        self != DerivedKind::None
    }

    fn is_base(self) -> bool {
        matches!(self, DerivedKind::BasePtr | DerivedKind::BaseInt)
    }

    fn is_ptr(self) -> bool {
        matches!(self, DerivedKind::BasePtr | DerivedKind::OffsetPtr)
    }

    fn join(self, other: DerivedKind) -> DerivedKind {
        match (self, other) {
            (DerivedKind::None, x) | (x, DerivedKind::None) => x,
            (a, b) if a == b => a,
            (DerivedKind::BasePtr, DerivedKind::OffsetPtr) | (DerivedKind::OffsetPtr, DerivedKind::BasePtr) => DerivedKind::OffsetPtr,
            (DerivedKind::BaseInt, DerivedKind::OffsetInt) | (DerivedKind::OffsetInt, DerivedKind::BaseInt) => DerivedKind::OffsetInt,
            _ => other,
        }
    }

    fn for_type(self, ty: Type) -> DerivedKind {
        if self == DerivedKind::None {
            return DerivedKind::None;
        }
        match (self.is_base(), ty) {
            (true, Type::Ptr) => DerivedKind::BasePtr,
            (true, Type::I64) => DerivedKind::BaseInt,
            (false, Type::Ptr) => DerivedKind::OffsetPtr,
            (false, Type::I64) => DerivedKind::OffsetInt,
            _ => DerivedKind::None,
        }
    }
}

#[derive(Clone, Copy)]
struct UseSite {
    inst: Inst,
    block: Block,
    pos: u32,
}

struct UseGraph {
    start: Vec<u32>,
    sites: Vec<UseSite>,
    inst_loc: Vec<(Block, u32)>,
    incoming: Vec<Vec<BlockCall>>,
    slot_addrs: Vec<Vec<(Value, Block, u32)>>,
}

impl UseGraph {
    fn build(body: &Body, cfg: &Cfg) -> UseGraph {
        let vcount = body.values.len();
        let icount = body.insts.len();
        let bcount = body.blocks.len();
        let scount = body.slots.len();
        let mut counts = vec![0u32; vcount];
        let mut inst_loc = vec![(Block(u32::MAX), 0u32); icount];
        let mut incoming: Vec<Vec<BlockCall>> = vec![Vec::new(); bcount];
        let mut slot_addrs: Vec<Vec<(Value, Block, u32)>> = vec![Vec::new(); scount];
        let mut seen_val: Vec<u32> = vec![0; vcount];
        let mut stamp = 0u32;
        for &block in &cfg.rpo {
            let insts = &body.blocks[block.index()].insts;
            for (pos, &inst) in insts.iter().enumerate() {
                inst_loc[inst.index()] = (block, pos as u32);
                let data = body.insts[inst.index()];
                if let InstData::StackAddr { slot, .. } = data {
                    if let Some(&res) = body.inst_results(inst).first() {
                        slot_addrs[slot.index()].push((res, block, pos as u32));
                    }
                }
                stamp = stamp.wrapping_add(1);
                if stamp == 0 {
                    seen_val.fill(0);
                    stamp = 1;
                }
                body.for_each_arg(inst, |v| {
                    let vi = v.index();
                    if seen_val[vi] != stamp {
                        seen_val[vi] = stamp;
                        counts[vi] += 1;
                    }
                });
                if data.is_terminator() {
                    for_each_successor(body, inst, |call| {
                        let target = body.block_call(call).block;
                        incoming[target.index()].push(call);
                        for &v in body.block_call_args(call) {
                            let vi = v.index();
                            if seen_val[vi] != stamp {
                                seen_val[vi] = stamp;
                                counts[vi] += 1;
                            }
                        }
                    });
                }
            }
        }
        let mut start = vec![0u32; vcount + 1];
        for i in 0..vcount {
            start[i + 1] = start[i] + counts[i];
        }
        let mut fill = start.clone();
        let mut sites = vec![
            UseSite {
                inst: Inst(0),
                block: Block(0),
                pos: 0,
            };
            start[vcount] as usize
        ];
        seen_val.fill(0);
        stamp = 0;
        for &block in &cfg.rpo {
            let insts = &body.blocks[block.index()].insts;
            for (pos, &inst) in insts.iter().enumerate() {
                let data = body.insts[inst.index()];
                let site = UseSite {
                    inst,
                    block,
                    pos: pos as u32,
                };
                stamp = stamp.wrapping_add(1);
                if stamp == 0 {
                    seen_val.fill(0);
                    stamp = 1;
                }
                body.for_each_arg(inst, |v| {
                    let vi = v.index();
                    if seen_val[vi] != stamp {
                        seen_val[vi] = stamp;
                        let idx = fill[vi] as usize;
                        sites[idx] = site;
                        fill[vi] += 1;
                    }
                });
                if data.is_terminator() {
                    for_each_successor(body, inst, |call| {
                        for &v in body.block_call_args(call) {
                            let vi = v.index();
                            if seen_val[vi] != stamp {
                                seen_val[vi] = stamp;
                                let idx = fill[vi] as usize;
                                sites[idx] = site;
                                fill[vi] += 1;
                            }
                        }
                    });
                }
            }
        }
        UseGraph {
            start,
            sites,
            inst_loc,
            incoming,
            slot_addrs,
        }
    }

    fn uses(&self, v: Value) -> &[UseSite] {
        let s = self.start[v.index()] as usize;
        let e = self.start[v.index() + 1] as usize;
        &self.sites[s..e]
    }
}

struct TrackedSlot {
    is_base: bool,
    stores: Vec<(Block, u32, Value)>,
    loads: Vec<(Block, u32, Value)>,
}

struct PromotionPlan {
    alloc_inst: Inst,
    alloc_block: Block,
    size: u32,
    align: u32,
    zeroed: bool,
    dealloc_insts: BTreeSet<Inst>,
    null_brifs: BTreeSet<Inst>,
    null_icmps: BTreeMap<Inst, bool>,
}

fn is_zero_value(body: &Body, v: Value) -> bool {
    if iconst_of(body, v) == Some(0) {
        return true;
    }
    if let Some(InstData::Cast {
        op: CastOp::Bitcast, arg, ..
    }) = def_data(body, v)
    {
        return iconst_of(body, arg) == Some(0);
    }
    false
}

fn strictly_precedes(cfg: &Cfg, a_block: Block, a_pos: u32, b_block: Block, b_pos: u32) -> bool {
    (a_block == b_block && a_pos < b_pos) || (a_block != b_block && cfg.dominates(a_block, b_block))
}

fn block_in_cycle(body: &Body, start: Block) -> bool {
    let mut visited = vec![false; body.blocks.len()];
    let mut stack = Vec::new();
    for_each_successor_block(body, start, |succ| {
        if !visited[succ.index()] {
            visited[succ.index()] = true;
            stack.push(succ);
        }
    });
    while let Some(b) = stack.pop() {
        if b == start {
            return true;
        }
        for_each_successor_block(body, b, |succ| {
            if !visited[succ.index()] {
                visited[succ.index()] = true;
                stack.push(succ);
            }
        });
    }
    false
}

fn extract_alloc_layout(body: &Body, kind: AllocKind, args: &[Value]) -> Option<(u32, u32, bool)> {
    match kind {
        AllocKind::RustAlloc | AllocKind::RustAllocZeroed => {
            if args.len() != 2 {
                return None;
            }
            let size = u32::try_from(iconst_of(body, args[0])?).ok()?;
            let align = u32::try_from(iconst_of(body, args[1])?).ok()?;
            if size == 0 || size > ALLOC_SIZE_BYTES_MAX || !align.is_power_of_two() || align > ALLOC_ALIGN_BYTES_MAX {
                return None;
            }
            Some((size, align, kind == AllocKind::RustAllocZeroed))
        }
        AllocKind::Malloc => {
            if args.len() != 1 {
                return None;
            }
            let size = u32::try_from(iconst_of(body, args[0])?).ok()?;
            if size == 0 || size > ALLOC_SIZE_BYTES_MAX {
                return None;
            }
            Some((size, 16, false))
        }
        AllocKind::Calloc => {
            if args.len() != 2 {
                return None;
            }
            let count = iconst_of(body, args[0])?;
            let elem = iconst_of(body, args[1])?;
            let total = count.checked_mul(elem)?;
            let size = u32::try_from(total).ok()?;
            if size == 0 || size > ALLOC_SIZE_BYTES_MAX {
                return None;
            }
            Some((size, 16, true))
        }
    }
}

fn matches_dealloc(module: &Module, kind: AllocKind, callee: nanorust_ir::FuncId) -> bool {
    match kind {
        AllocKind::RustAlloc | AllocKind::RustAllocZeroed => is_rust_dealloc_func(module, callee),
        AllocKind::Malloc | AllocKind::Calloc => is_c_free_func(module, callee),
    }
}

fn ranges_overlap(a_start: i64, a_len: u64, b_start: i64, b_len: u64) -> bool {
    let a_end = i128::from(a_start) + i128::from(a_len);
    let b_end = i128::from(b_start) + i128::from(b_len);
    i128::from(a_start) < b_end && i128::from(b_start) < a_end
}

fn validate_tracked_slot(body: &Body, graph: &UseGraph, slot: u32, byte_off: i64) -> Option<TrackedSlot> {
    let info = body.slots.get(slot as usize)?;
    if byte_off < 0 || u64::try_from(byte_off).ok()?.checked_add(8)? > u64::from(info.size) {
        return None;
    }
    let mut slot_vals: Vec<bool> = vec![false; body.values.len()];
    let mut work: VecDeque<Value> = VecDeque::new();
    for &(v, _, _) in &graph.slot_addrs[slot as usize] {
        if !slot_vals[v.index()] {
            slot_vals[v.index()] = true;
            work.push_back(v);
        }
    }
    let mut stores: Vec<(Block, u32, Value)> = Vec::new();
    let mut loads: Vec<(Block, u32, Value)> = Vec::new();
    while let Some(sv) = work.pop_front() {
        for &site in graph.uses(sv) {
            let data = body.insts[site.inst.index()];
            match data {
                InstData::Binary {
                    op: BinaryOp::Iadd | BinaryOp::Isub,
                    args,
                } => {
                    let res = body.inst_results(site.inst)[0];
                    if body.value_type(res) != Type::Ptr {
                        return None;
                    }
                    let ok = if args[0] == sv {
                        iconst_of(body, args[1]).is_some()
                    } else if args[1] == sv && matches!(data, InstData::Binary { op: BinaryOp::Iadd, .. }) {
                        iconst_of(body, args[0]).is_some()
                    } else {
                        false
                    };
                    if !ok {
                        return None;
                    }
                    if !slot_vals[res.index()] {
                        slot_vals[res.index()] = true;
                        work.push_back(res);
                    }
                }
                InstData::Cast {
                    op: CastOp::Bitcast,
                    to: Type::Ptr,
                    arg,
                } if arg == sv => {
                    let res = body.inst_results(site.inst)[0];
                    if !slot_vals[res.index()] {
                        slot_vals[res.index()] = true;
                        work.push_back(res);
                    }
                }
                InstData::Load { ty, flags, offset, addr } if !flags.volatile && addr == sv => {
                    let (r, loff) = root_of(body, addr, i64::from(offset));
                    if r != Root::Slot(slot) {
                        return None;
                    }
                    let sz = u64::from(ty.bytes());
                    if ranges_overlap(loff, sz, byte_off, 8) {
                        if loff == byte_off && sz == 8 && matches!(ty, Type::Ptr | Type::I64) {
                            loads.push((site.block, site.pos, body.inst_results(site.inst)[0]));
                        } else {
                            return None;
                        }
                    }
                }
                InstData::Store { flags, offset, args } if !flags.volatile && args[1] == sv && args[0] != sv => {
                    let (r, soff) = root_of(body, args[1], i64::from(offset));
                    if r != Root::Slot(slot) {
                        return None;
                    }
                    let vty = body.value_type(args[0]);
                    let sz = u64::from(vty.bytes());
                    if ranges_overlap(soff, sz, byte_off, 8) {
                        if soff == byte_off && sz == 8 && matches!(vty, Type::Ptr | Type::I64) {
                            stores.push((site.block, site.pos, args[0]));
                        } else {
                            return None;
                        }
                    }
                }
                InstData::Memcpy { args } | InstData::Memmove { args } if args[2] != sv => {
                    let len = u64::try_from(iconst_of(body, args[2])?).ok()?;
                    for &p in &[args[0], args[1]] {
                        if p == sv {
                            let (r, moff) = root_of(body, p, 0);
                            if r != Root::Slot(slot) || ranges_overlap(moff, len, byte_off, 8) {
                                return None;
                            }
                        }
                    }
                }
                InstData::Memset { args } if args[0] == sv && args[1] != sv && args[2] != sv => {
                    let len = u64::try_from(iconst_of(body, args[2])?).ok()?;
                    let (r, moff) = root_of(body, args[0], 0);
                    if r != Root::Slot(slot) || ranges_overlap(moff, len, byte_off, 8) {
                        return None;
                    }
                }
                _ => return None,
            }
        }
    }
    for &(_, _, sval) in &stores {
        if slot_vals[sval.index()] {
            return None;
        }
    }
    Some(TrackedSlot {
        is_base: true,
        stores,
        loads,
    })
}

fn analyze_alloc(
    module: &Module,
    body: &Body,
    cfg: &Cfg,
    graph: &UseGraph,
    nocapture: &[u64],
    alloc_inst: Inst,
    alloc_block: Block,
    alloc_pos: u32,
    kind: AllocKind,
) -> Option<PromotionPlan> {
    let args = match body.insts[alloc_inst.index()] {
        InstData::Call { args, .. } | InstData::Invoke { args, .. } => body.list(args),
        _ => return None,
    };
    let results = body.inst_results(alloc_inst);
    if results.len() != 1 || body.value_type(results[0]) != Type::Ptr {
        return None;
    }
    let ptr = results[0];
    let (size, align, zeroed) = extract_alloc_layout(body, kind, args)?;
    let in_cycle = block_in_cycle(body, alloc_block);

    let mut derived = vec![DerivedKind::None; body.values.len()];
    let mut work: VecDeque<Value> = VecDeque::new();
    let enqueue = |derived: &mut [DerivedKind], work: &mut VecDeque<Value>, v: Value, k: DerivedKind| {
        let next = derived[v.index()].join(k);
        if next != derived[v.index()] {
            derived[v.index()] = next;
            work.push_back(v);
        }
    };
    enqueue(&mut derived, &mut work, ptr, DerivedKind::BasePtr);

    let mut tracked_slots: BTreeMap<(u32, i64), TrackedSlot> = BTreeMap::new();
    let mut derived_params: BTreeSet<Value> = BTreeSet::new();
    let mut derived_selects: BTreeSet<Inst> = BTreeSet::new();
    let mut same_alloc_icmps: BTreeSet<Inst> = BTreeSet::new();
    let mut ptr_diffs: BTreeSet<Inst> = BTreeSet::new();
    let mut dealloc_insts: BTreeSet<Inst> = BTreeSet::new();
    let mut null_brifs: BTreeSet<Inst> = BTreeSet::new();
    let mut null_icmps: BTreeMap<Inst, (Value, bool)> = BTreeMap::new();

    while let Some(v) = work.pop_front() {
        let k = derived[v.index()];
        for &site in graph.uses(v) {
            let data = body.insts[site.inst.index()];
            if data.is_terminator() {
                let mut edge_bad = false;
                for_each_successor(body, site.inst, |call| {
                    let target = body.block_call(call).block;
                    let params = &body.blocks[target.index()].params;
                    let cargs = body.block_call_args(call);
                    for (&arg, &param) in cargs.iter().zip(params.iter()) {
                        if arg == v {
                            if in_cycle && (target == alloc_block || !cfg.dominates(alloc_block, target)) {
                                edge_bad = true;
                                return;
                            }
                            let pk = k.for_type(body.value_type(param));
                            if pk == DerivedKind::None {
                                edge_bad = true;
                                return;
                            }
                            derived_params.insert(param);
                            enqueue(&mut derived, &mut work, param, pk);
                        }
                    }
                });
                if edge_bad {
                    return None;
                }
            }
            match data {
                InstData::Load { flags, addr, .. } => {
                    if flags.volatile || addr != v || !k.is_ptr() {
                        return None;
                    }
                }
                InstData::Store { flags, offset, args } => {
                    if flags.volatile {
                        return None;
                    }
                    if args[0] == v {
                        if args[1] == v {
                            return None;
                        }
                        let (r, byte_off) = root_of(body, args[1], i64::from(offset));
                        let Root::Slot(slot) = r else {
                            return None;
                        };
                        let key = (slot, byte_off);
                        if !tracked_slots.contains_key(&key) {
                            let info = validate_tracked_slot(body, graph, slot, byte_off)?;
                            tracked_slots.insert(key, info);
                        }
                        let entry = tracked_slots.get_mut(&key).expect("tracked slot");
                        if !k.is_base() {
                            entry.is_base = false;
                        }
                        let slot_k = if entry.is_base {
                            DerivedKind::BasePtr
                        } else {
                            DerivedKind::OffsetPtr
                        };
                        for &(_, _, lv) in &entry.loads {
                            let lk = slot_k.for_type(body.value_type(lv));
                            if lk == DerivedKind::None {
                                return None;
                            }
                            enqueue(&mut derived, &mut work, lv, lk);
                        }
                    } else if args[1] == v {
                        if !k.is_ptr() {
                            return None;
                        }
                    } else {
                        return None;
                    }
                }
                InstData::Memcpy { args } | InstData::Memmove { args } => {
                    if args[2] == v || !k.is_ptr() {
                        return None;
                    }
                }
                InstData::Memset { args } => {
                    if args[0] != v || args[1] == v || args[2] == v || !k.is_ptr() {
                        return None;
                    }
                }
                InstData::Binary { op, args } => {
                    let res = body.inst_results(site.inst)[0];
                    let rty = body.value_type(res);
                    match op {
                        BinaryOp::Iadd if rty == Type::Ptr && k.is_ptr() => {
                            let other = if args[0] == v { args[1] } else { args[0] };
                            if args[0] == args[1] || derived[other.index()].is_some() {
                                return None;
                            }
                            let rk = if k == DerivedKind::BasePtr && is_zero_value(body, other) {
                                DerivedKind::BasePtr
                            } else {
                                DerivedKind::OffsetPtr
                            };
                            enqueue(&mut derived, &mut work, res, rk);
                        }
                        BinaryOp::Isub if rty == Type::Ptr && k.is_ptr() => {
                            if args[0] == v && args[1] == v {
                                ptr_diffs.insert(site.inst);
                            } else if args[1] == v {
                                ptr_diffs.insert(site.inst);
                            } else if args[0] == v {
                                if derived[args[1].index()].is_some() {
                                    ptr_diffs.insert(site.inst);
                                } else {
                                    let rk = if k == DerivedKind::BasePtr && is_zero_value(body, args[1]) {
                                        DerivedKind::BasePtr
                                    } else {
                                        DerivedKind::OffsetPtr
                                    };
                                    enqueue(&mut derived, &mut work, res, rk);
                                }
                            } else {
                                return None;
                            }
                        }
                        BinaryOp::Isub if rty == Type::I64 && !k.is_ptr() => {
                            ptr_diffs.insert(site.inst);
                        }
                        _ => return None,
                    }
                }
                InstData::Cast {
                    op: CastOp::Bitcast,
                    to,
                    arg,
                } if arg == v => {
                    let res = body.inst_results(site.inst)[0];
                    let rk = k.for_type(to);
                    if rk == DerivedKind::None {
                        return None;
                    }
                    enqueue(&mut derived, &mut work, res, rk);
                }
                InstData::Select { args } => {
                    if args[0] == v {
                        return None;
                    }
                    let res = body.inst_results(site.inst)[0];
                    let rk = k.for_type(body.value_type(res));
                    if rk == DerivedKind::None {
                        return None;
                    }
                    derived_selects.insert(site.inst);
                    enqueue(&mut derived, &mut work, res, rk);
                }
                InstData::Icmp { cond, args } => {
                    let other = if args[0] == v { args[1] } else { args[0] };
                    if matches!(cond, IntCC::Eq | IntCC::Ne) && args[0] != args[1] && is_zero_value(body, other) {
                        if !k.is_base() {
                            return None;
                        }
                        null_icmps.insert(site.inst, (v, cond == IntCC::Ne));
                    } else if matches!(cond, IntCC::Eq | IntCC::Ne | IntCC::Ult | IntCC::Ule | IntCC::Ugt | IntCC::Uge) {
                        same_alloc_icmps.insert(site.inst);
                    } else {
                        return None;
                    }
                }
                InstData::Brif { cond, .. } => {
                    if cond == v {
                        if !k.is_base() {
                            return None;
                        }
                        null_brifs.insert(site.inst);
                    }
                }
                InstData::Jump { .. } => {}
                InstData::Switch { arg, .. } => {
                    if arg == v {
                        return None;
                    }
                }
                InstData::Call {
                    callee: Callee::Direct(f),
                    args,
                }
                | InstData::Invoke {
                    callee: Callee::Direct(f),
                    args,
                    ..
                } => {
                    let call_args = body.list(args);
                    let used_as_call_arg = call_args.contains(&v);
                    if !used_as_call_arg {
                        continue;
                    }
                    if matches_dealloc(module, kind, f) {
                        if call_args[0] != v || call_args[1..].contains(&v) || k != DerivedKind::BasePtr {
                            return None;
                        }
                        dealloc_insts.insert(site.inst);
                    } else {
                        if is_dealloc_func(module, f) || is_realloc_func(module, f) {
                            return None;
                        }
                        let callee_fn = module.func(f);
                        let callee_safe = callee_fn.body.is_some() || is_safe_escape_nocapture_import(&callee_fn.name);
                        if !callee_safe || !k.is_ptr() {
                            return None;
                        }
                        let nc_mask = nocapture.get(f.index()).copied().unwrap_or(0);
                        for (arg_idx, &arg) in call_args.iter().enumerate() {
                            if arg == v && (arg_idx >= 64 || ((nc_mask >> arg_idx) & 1) == 0) {
                                return None;
                            }
                        }
                    }
                }
                _ => return None,
            }
        }
    }

    for &param in &derived_params {
        let ValueDef::Param(block, p_idx) = body.values[param.index()].def else {
            return None;
        };
        let pk = derived[param.index()];
        for &call in &graph.incoming[block.index()] {
            let cargs = body.block_call_args(call);
            let Some(&arg) = cargs.get(p_idx as usize) else {
                return None;
            };
            let ak = derived[arg.index()];
            if !ak.is_some() {
                return None;
            }
            if pk.is_base() && !ak.is_base() {
                return None;
            }
        }
    }

    for &sel_inst in &derived_selects {
        let InstData::Select { args } = body.insts[sel_inst.index()] else {
            return None;
        };
        let res = body.inst_results(sel_inst)[0];
        let rk = derived[res.index()];
        let k1 = derived[args[1].index()];
        let k2 = derived[args[2].index()];
        if !k1.is_some() || !k2.is_some() {
            return None;
        }
        if rk.is_base() && (!k1.is_base() || !k2.is_base()) {
            return None;
        }
    }

    for &icmp_inst in &same_alloc_icmps {
        let InstData::Icmp { args, .. } = body.insts[icmp_inst.index()] else {
            return None;
        };
        if !derived[args[0].index()].is_some() || !derived[args[1].index()].is_some() {
            return None;
        }
    }

    for &sub_inst in &ptr_diffs {
        let InstData::Binary { args, .. } = body.insts[sub_inst.index()] else {
            return None;
        };
        let res = body.inst_results(sub_inst)[0];
        if !derived[args[0].index()].is_some() || !derived[args[1].index()].is_some() || derived[res.index()].is_some() {
            return None;
        }
    }

    for entry in tracked_slots.values() {
        for &(_, _, sval) in &entry.stores {
            let sk = derived[sval.index()];
            if !sk.is_some() {
                return None;
            }
            if entry.is_base && !sk.is_base() {
                return None;
            }
        }
    }

    for &dealloc_inst in &dealloc_insts {
        let args = match body.insts[dealloc_inst.index()] {
            InstData::Call { args, .. } | InstData::Invoke { args, .. } => body.list(args),
            _ => return None,
        };
        if derived[args[0].index()] != DerivedKind::BasePtr {
            return None;
        }
    }

    for &(v, _) in null_icmps.values() {
        if !derived[v.index()].is_base() {
            return None;
        }
    }

    for &br_inst in &null_brifs {
        let InstData::Brif { cond, .. } = body.insts[br_inst.index()] else {
            return None;
        };
        if !derived[cond.index()].is_base() {
            return None;
        }
    }

    if in_cycle {
        for (vi, &k) in derived.iter().enumerate() {
            if !k.is_some() || Value::new(vi) == ptr {
                continue;
            }
            match body.values[vi].def {
                ValueDef::Param(b, _) => {
                    if b == alloc_block || !cfg.dominates(alloc_block, b) {
                        return None;
                    }
                }
                ValueDef::Result(inst, _) => {
                    let (ib, ip) = graph.inst_loc[inst.index()];
                    if ib.0 == u32::MAX || !strictly_precedes(cfg, alloc_block, alloc_pos, ib, ip) {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        for entry in tracked_slots.values() {
            if entry.loads.is_empty() {
                continue;
            }
            let has_dom_store = entry.stores.iter().any(|&(sb, sp, _)| {
                strictly_precedes(cfg, alloc_block, alloc_pos, sb, sp)
                    && entry.loads.iter().all(|&(lb, lp, _)| strictly_precedes(cfg, sb, sp, lb, lp))
            });
            if !has_dom_store {
                return None;
            }
        }
    }

    let mut folded_icmps = BTreeMap::new();
    for (inst, (_, is_ne)) in null_icmps {
        folded_icmps.insert(inst, is_ne);
    }

    Some(PromotionPlan {
        alloc_inst,
        alloc_block,
        size,
        align,
        zeroed,
        dealloc_insts,
        null_brifs,
        null_icmps: folded_icmps,
    })
}

fn strip_alloc_shim_markers(module: &Module, body: &mut Body) -> bool {
    let mut changed = false;
    let mut removed_any = false;
    for b_idx in 0..body.layout.len() {
        let block = body.layout[b_idx];
        let insts = &mut body.blocks[block.index()].insts;
        let mut w = 0usize;
        for r in 0..insts.len() {
            let inst = insts[r];
            match body.insts[inst.index()] {
                InstData::Call {
                    callee: Callee::Direct(f), ..
                } if module.func(f).sig.returns.is_empty() && is_alloc_shim_marker(&module.func(f).name) => {
                    changed = true;
                    continue;
                }
                InstData::Invoke {
                    callee: Callee::Direct(f),
                    normal,
                    ..
                } if module.func(f).sig.returns.is_empty() && is_alloc_shim_marker(&module.func(f).name) => {
                    body.insts[inst.index()] = InstData::Jump { dest: normal };
                    changed = true;
                    removed_any = true;
                }
                _ => {}
            }
            insts[w] = inst;
            w += 1;
        }
        insts.truncate(w);
    }
    if removed_any {
        remove_unreachable(body);
    }
    changed
}

fn apply_plan(body: &mut Body, plan: &PromotionPlan) {
    let slot = body.make_slot(plan.size, plan.align);
    let ptr = body.inst_results(plan.alloc_inst)[0];
    let invoke_normal = match body.insts[plan.alloc_inst.index()] {
        InstData::Invoke { normal, .. } => Some(normal),
        _ => None,
    };
    body.insts[plan.alloc_inst.index()] = InstData::StackAddr { slot, offset: 0 };

    let mut extra_insts: Vec<Inst> = Vec::new();
    if plan.zeroed {
        let z_inst = body.make_inst(InstData::Iconst { ty: Type::I8, imm: 0 }, &[Type::I8]);
        let z_val = body.inst_results(z_inst)[0];
        let len_inst = body.make_inst(
            InstData::Iconst {
                ty: Type::Ptr,
                imm: u128::from(plan.size),
            },
            &[Type::Ptr],
        );
        let len_val = body.inst_results(len_inst)[0];
        let ms_inst = body.make_inst(
            InstData::Memset {
                args: [ptr, z_val, len_val],
            },
            &[],
        );
        extra_insts.push(z_inst);
        extra_insts.push(len_inst);
        extra_insts.push(ms_inst);
    }
    if let Some(normal) = invoke_normal {
        let jmp_inst = body.make_inst(InstData::Jump { dest: normal }, &[]);
        extra_insts.push(jmp_inst);
    }
    if !extra_insts.is_empty() {
        let block_insts = &mut body.blocks[plan.alloc_block.index()].insts;
        if let Some(pos) = block_insts.iter().position(|&i| i == plan.alloc_inst) {
            block_insts.splice(pos + 1..pos + 1, extra_insts);
        }
    }

    for (&inst, &is_ne) in &plan.null_icmps {
        body.insts[inst.index()] = InstData::Iconst {
            ty: Type::I8,
            imm: u128::from(is_ne),
        };
    }

    for &inst in &plan.null_brifs {
        if let InstData::Brif { then_dest, .. } = body.insts[inst.index()] {
            body.insts[inst.index()] = InstData::Jump { dest: then_dest };
        }
    }

    let mut remove_calls: BTreeSet<Inst> = BTreeSet::new();
    for &inst in &plan.dealloc_insts {
        match body.insts[inst.index()] {
            InstData::Invoke { normal, .. } => {
                body.insts[inst.index()] = InstData::Jump { dest: normal };
            }
            InstData::Call { .. } => {
                remove_calls.insert(inst);
            }
            _ => {}
        }
    }
    if !remove_calls.is_empty() {
        for &block in &body.layout {
            body.blocks[block.index()].insts.retain(|i| !remove_calls.contains(i));
        }
    }
}

pub(crate) fn has_alloc_call(module: &Module, body: &Body) -> bool {
    for &block in &body.layout {
        for &inst in &body.blocks[block.index()].insts {
            let callee = match body.insts[inst.index()] {
                InstData::Call {
                    callee: Callee::Direct(f), ..
                }
                | InstData::Invoke {
                    callee: Callee::Direct(f), ..
                } => f,
                _ => continue,
            };
            if alloc_kind(module, callee).is_some() {
                return true;
            }
        }
    }
    false
}

pub fn run(module: &Module, body: &mut Body, nocapture: &[u64]) -> bool {
    let mut changed = strip_alloc_shim_markers(module, body);
    if !has_alloc_call(module, body) {
        return changed;
    }

    let mut total_promoted_bytes: u32 = 0;
    for _ in 0..ESCAPE_ROUNDS_MAX {
        remove_unreachable(body);
        let cfg = borrow_cfg(body);
        let graph = UseGraph::build(body, &cfg);
        let mut candidates: Vec<(Inst, Block, u32, AllocKind)> = Vec::new();
        for &block in &cfg.rpo {
            for (pos, &inst) in body.blocks[block.index()].insts.iter().enumerate() {
                let callee = match body.insts[inst.index()] {
                    InstData::Call {
                        callee: Callee::Direct(f), ..
                    }
                    | InstData::Invoke {
                        callee: Callee::Direct(f), ..
                    } => f,
                    _ => continue,
                };
                if let Some(kind) = alloc_kind(module, callee) {
                    candidates.push((inst, block, pos as u32, kind));
                }
            }
        }
        if candidates.is_empty() {
            break;
        }
        let mut plans: Vec<PromotionPlan> = Vec::new();
        let mut used_deallocs: BTreeSet<Inst> = BTreeSet::new();
        for (inst, block, pos, kind) in candidates {
            if let Some(plan) = analyze_alloc(module, body, &cfg, &graph, nocapture, inst, block, pos, kind) {
                if total_promoted_bytes.saturating_add(plan.size) > FUNC_PROMOTED_BYTES_MAX {
                    continue;
                }
                if plan.dealloc_insts.iter().any(|d| used_deallocs.contains(d)) {
                    continue;
                }
                for &d in &plan.dealloc_insts {
                    used_deallocs.insert(d);
                }
                total_promoted_bytes += plan.size;
                plans.push(plan);
            }
        }
        drop(cfg);
        if plans.is_empty() {
            break;
        }
        for plan in &plans {
            apply_plan(body, plan);
        }
        remove_unreachable(body);
        changed = true;
    }
    changed
}
