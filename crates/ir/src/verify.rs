use crate::entity::{Block, BlockCall, DataId, FuncId, Inst, Value};
use crate::function::{Body, ValueDef};
use crate::inst::{AtomicOrdering, Callee, CastOp, InstData};
use crate::module::{DataInit, Linkage, Module, ParamKind, Signature, SymbolRef};
use crate::types::Type;
use crate::{ALIGN_BYTES_MAX, BLOCK_PARAMS_MAX, CALL_ARGS_MAX, STACK_SLOT_BYTES_MAX, SYMBOL_NAME_BYTES_MAX};
use std::cell::RefCell;
use std::fmt;

static VERIFY_SCRATCH_POOL: std::sync::Mutex<Vec<VerifyScratch>> = std::sync::Mutex::new(Vec::new());

fn take_verify_scratch() -> VerifyScratch {
    if let Ok(mut pool) = VERIFY_SCRATCH_POOL.lock()
        && let Some(sc) = pool.pop()
    {
        return sc;
    }
    VerifyScratch::default()
}

fn return_verify_scratch(sc: VerifyScratch) {
    if let Ok(mut pool) = VERIFY_SCRATCH_POOL.lock()
        && pool.len() < 8
    {
        pool.push(sc);
    }
}

#[derive(Clone, Copy)]
struct NameSlot {
    stamp: u32,
    hash: u64,
    entry: u32,
}

struct NameTableScratch {
    slots: Vec<NameSlot>,
    stamp: u32,
}

impl NameTableScratch {
    const fn new() -> Self {
        Self {
            slots: Vec::new(),
            stamp: 0,
        }
    }

    fn reset(&mut self, count: usize) {
        let want = (count.saturating_mul(2)).max(16).next_power_of_two();
        if self.slots.len() < want {
            self.slots.resize(
                want,
                NameSlot {
                    stamp: 0,
                    hash: 0,
                    entry: 0,
                },
            );
        }
        self.stamp = self.stamp.wrapping_add(1);
        if self.stamp == 0 {
            for slot in &mut self.slots {
                slot.stamp = 0;
            }
            self.stamp = 1;
        }
    }

    #[inline(always)]
    fn hash_str(name: &str) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for &b in name.as_bytes() {
            h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
        h
    }

    fn insert(&mut self, module: &Module, name: &str, entry: u32) -> bool {
        let hash = Self::hash_str(name);
        let mask = self.slots.len() - 1;
        let stamp = self.stamp;
        let mut idx = (hash as usize) & mask;
        loop {
            let slot = self.slots[idx];
            if slot.stamp != stamp {
                self.slots[idx] = NameSlot { stamp, hash, entry };
                return true;
            }
            if slot.hash == hash {
                let existing = if (slot.entry & (1u32 << 31)) == 0 {
                    module.funcs[slot.entry as usize].name.as_str()
                } else {
                    module.datas[(slot.entry & !(1u32 << 31)) as usize].name.as_str()
                };
                if existing == name {
                    return false;
                }
            }
            idx = (idx + 1) & mask;
        }
    }
}

thread_local! {
    static VERIFY_SCRATCH: RefCell<VerifyScratch> = RefCell::new(VerifyScratch::default());
    static VERIFY_NAMES_SCRATCH: RefCell<NameTableScratch> = const { RefCell::new(NameTableScratch::new()) };
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Location {
    Module,
    Sig(usize),
    Func(FuncId),
    Data(DataId),
    Block(FuncId, Block),
    Inst(FuncId, Inst),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum VerifyReason {
    NameEmpty,
    NameTooLong { bytes: usize },
    NameDuplicate { name: String },
    LinkageBody { linkage: Linkage, has_body: bool },
    AlignInvalid { align: u32 },
    RelocOutOfBounds { offset: u32 },
    RelocUnsorted { offset: u32 },
    RelocInZeros,
    SymbolOutOfRange,
    ParamKindInvalid { index: usize },
    LayoutEmpty,
    LayoutDuplicate { block: Block },
    LayoutInvalid { block: Block },
    BlockEmpty,
    BlockUnterminated,
    TerminatorInMiddle { inst: Inst },
    InstPlacedTwice { inst: Inst },
    InstOutOfRange { inst: Inst },
    ValueOutOfRange { value: Value },
    ValueNotDefined { value: Value },
    ValueNotDominating { value: Value },
    ResultCount { expected: usize, found: usize },
    TypeMismatch { value: Value, expected: Type, found: Type },
    TypeInvalid { ty: Type },
    ArgCount { expected: usize, found: usize },
    EntryParams,
    EntryIsTarget,
    BranchTargetInvalid { block: Block },
    CasesUnsorted,
    CaseOutOfRange { case: u128 },
    SlotOutOfRange,
    SlotInvalid { size: u32, align: u32 },
    FuncOutOfRange { func: FuncId },
    SigOutOfRange,
    DataOutOfRange { data: DataId },
    AliasInvalid { target: DataId },
    TlsMismatch { data: DataId },
    OrderingInvalid { order: AtomicOrdering },
    CastInvalid { op: CastOp, from: Type, to: Type },
    InvokeNormalShared { block: Block },
    InvokeResultMisused { value: Value },
    BlockCallOutOfRange { call: BlockCall },
    CatchTarget { block: Block },
    TailCallReturnMismatch { expected: Type, found: Type },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerifyError {
    pub location: Location,
    pub reason: VerifyReason,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.location {
            Location::Module => write!(f, "module")?,
            Location::Sig(index) => write!(f, "sig{index}")?,
            Location::Func(func) => write!(f, "{func}")?,
            Location::Data(data) => write!(f, "{data}")?,
            Location::Block(func, block) => write!(f, "{func} {block}")?,
            Location::Inst(func, inst) => write!(f, "{func} {inst}")?,
        }
        write!(f, ": {:?}", self.reason)
    }
}

impl std::error::Error for VerifyError {}

#[cold]
#[inline(never)]
fn fail<T>(location: Location, reason: VerifyReason) -> Result<T, VerifyError> {
    Err(VerifyError { location, reason })
}

fn check_name(module: &Module, location: Location, name: &str, entry: u32, seen: &mut NameTableScratch) -> Result<(), VerifyError> {
    if name.is_empty() {
        return fail(location, VerifyReason::NameEmpty);
    }
    if name.len() > SYMBOL_NAME_BYTES_MAX {
        return fail(location, VerifyReason::NameTooLong { bytes: name.len() });
    }
    if !seen.insert(module, name, entry) {
        return fail(location, VerifyReason::NameDuplicate { name: name.to_string() });
    }
    Ok(())
}

fn check_align(location: Location, align: u32) -> Result<(), VerifyError> {
    if !align.is_power_of_two() || align > ALIGN_BYTES_MAX {
        return fail(location, VerifyReason::AlignInvalid { align });
    }
    Ok(())
}

fn check_sig(location: Location, sig: &Signature) -> Result<(), VerifyError> {
    if sig.params.len() > CALL_ARGS_MAX || sig.returns.len() > CALL_ARGS_MAX {
        return fail(
            location,
            VerifyReason::ArgCount {
                expected: CALL_ARGS_MAX,
                found: sig.params.len().max(sig.returns.len()),
            },
        );
    }
    if sig.variadic.is_some_and(|fixed| fixed as usize > sig.params.len()) {
        return fail(location, VerifyReason::ParamKindInvalid { index: sig.params.len() });
    }
    for (index, param) in sig.params.iter().enumerate() {
        let valid = match param.kind {
            ParamKind::Plain => true,
            ParamKind::Zext | ParamKind::Sext => param.ty.is_int() && param.ty != Type::Ptr,
            ParamKind::Sret => param.ty == Type::Ptr && index == 0,
            ParamKind::NoAlias { .. } => param.ty == Type::Ptr,
            ParamKind::Vector => matches!(param.ty, Type::I64 | Type::I128),
            ParamKind::ByVal { align, .. } => param.ty == Type::Ptr && align.is_power_of_two() && align <= ALIGN_BYTES_MAX,
        };
        if !valid {
            return fail(location, VerifyReason::ParamKindInvalid { index });
        }
    }
    for (index, param) in sig.returns.iter().enumerate() {
        let valid = match param.kind {
            ParamKind::Plain => true,
            ParamKind::Zext | ParamKind::Sext => param.ty.is_int() && param.ty != Type::Ptr,
            ParamKind::Vector => matches!(param.ty, Type::I64 | Type::I128),
            ParamKind::Sret | ParamKind::NoAlias { .. } | ParamKind::ByVal { .. } => false,
        };
        if !valid {
            return fail(location, VerifyReason::ParamKindInvalid { index });
        }
    }
    Ok(())
}

pub fn verify_module(module: &Module) -> Result<(), VerifyError> {
    verify_module_threads(module, 1)
}

pub const VERIFY_CHUNK_FUNCTIONS_MAX: usize = 64;

pub fn verify_module_threads(module: &Module, threads: usize) -> Result<(), VerifyError> {
    assert!(threads >= 1);
    verify_decls(module)?;
    let count = module.funcs.len();
    if threads == 1 || count < 2 {
        return VERIFY_SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            for index in 0..count {
                verify_function_scratch(module, FuncId::new(index), &mut scratch)?;
            }
            Ok(())
        });
    }
    let chunk = (count / (threads * 8)).clamp(1, VERIFY_CHUNK_FUNCTIONS_MAX);
    let last_error = nanorust_sim_core::armed(nanorust_sim_core::Canary::VerifyParallelLastError);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let first: std::sync::Mutex<Option<(usize, VerifyError)>> = std::sync::Mutex::new(None);
    std::thread::scope(|scope| {
        for _ in 0..threads.min(count.div_ceil(chunk)) {
            scope.spawn(|| {
                let mut scratch = take_verify_scratch();
                loop {
                    let start = next.fetch_add(chunk, std::sync::atomic::Ordering::Relaxed);
                    if start >= count {
                        break;
                    }
                    for index in start..(start + chunk).min(count) {
                        if let Err(error) = verify_function_scratch(module, FuncId::new(index), &mut scratch) {
                            let mut slot = first.lock().expect("verify error slot");
                            if slot.as_ref().is_none_or(|(at, _)| (index < *at) != last_error) {
                                *slot = Some((index, error));
                            }
                            break;
                        }
                    }
                }
                return_verify_scratch(scratch);
            });
        }
    });
    match first.into_inner().expect("verify error slot") {
        Some((_, error)) => Err(error),
        None => Ok(()),
    }
}

pub fn verify_decls(module: &Module) -> Result<(), VerifyError> {
    for (index, sig) in module.sigs.iter().enumerate() {
        check_sig(Location::Sig(index), sig)?;
    }
    VERIFY_NAMES_SCRATCH.with(|cell| {
        let mut names = cell.borrow_mut();
        names.reset(module.funcs.len() + module.datas.len());
        for (index, func) in module.funcs.iter().enumerate() {
            let location = Location::Func(FuncId::new(index));
            check_name(module, location, &func.name, index as u32, &mut names)?;
            check_sig(location, &func.sig)?;
            if (func.linkage == Linkage::Import) == func.body.is_some() {
                return fail(
                    location,
                    VerifyReason::LinkageBody {
                        linkage: func.linkage,
                        has_body: func.body.is_some(),
                    },
                );
            }
        }
        for (index, data) in module.datas.iter().enumerate() {
            let location = Location::Data(DataId::new(index));
            check_name(module, location, &data.name, (index as u32) | (1u32 << 31), &mut names)?;
            if (data.linkage == Linkage::Import) == data.init.is_some() {
                return fail(
                    location,
                    VerifyReason::LinkageBody {
                        linkage: data.linkage,
                        has_body: data.init.is_some(),
                    },
                );
            }
            check_align(location, data.align)?;
            if data
                .section
                .as_ref()
                .is_some_and(|section| section.is_empty() || section.len() > SYMBOL_NAME_BYTES_MAX)
            {
                return fail(location, VerifyReason::NameEmpty);
            }
        }
        Ok(())
    })?;
    for (index, data) in module.datas.iter().enumerate() {
        let location = Location::Data(DataId::new(index));
        if let Some(DataInit::Alias(target)) = &data.init {
            let mut cur = *target;
            let mut resolved = false;
            for _ in 0..module.datas.len() {
                if cur.index() >= module.datas.len() {
                    return fail(location, VerifyReason::DataOutOfRange { data: cur });
                }
                if cur == DataId::new(index) {
                    return fail(location, VerifyReason::AliasInvalid { target: *target });
                }
                let target_data = &module.datas[cur.index()];
                if target_data.tls != data.tls {
                    return fail(location, VerifyReason::TlsMismatch { data: cur });
                }
                match target_data.init {
                    None => return fail(location, VerifyReason::AliasInvalid { target: *target }),
                    Some(DataInit::Alias(next)) => cur = next,
                    Some(DataInit::Zeros(_) | DataInit::Bytes { .. }) => {
                        resolved = true;
                        break;
                    }
                }
            }
            if !resolved {
                return fail(location, VerifyReason::AliasInvalid { target: *target });
            }
        }
        if let Some(DataInit::Bytes { bytes, relocs }) = &data.init {
            let mut end: u64 = 0;
            for reloc in relocs {
                if u64::from(reloc.offset) < end {
                    return fail(location, VerifyReason::RelocUnsorted { offset: reloc.offset });
                }
                end = u64::from(reloc.offset) + u64::from(Type::POINTER_BYTES);
                if end > bytes.len() as u64 {
                    return fail(location, VerifyReason::RelocOutOfBounds { offset: reloc.offset });
                }
                let in_range = match reloc.target {
                    SymbolRef::Func(func) => func.index() < module.funcs.len(),
                    SymbolRef::Data(target) => target.index() < module.datas.len(),
                };
                if !in_range {
                    return fail(location, VerifyReason::SymbolOutOfRange);
                }
            }
        }
    }
    Ok(())
}

struct Checker<'a, 's> {
    module: &'a Module,
    func: FuncId,
    body: &'a Body,
    sig: &'a Signature,
    scratch: &'s mut VerifyScratch,
    entry_raw: u32,
    use_block: Block,
    use_index: u32,
    use_last_index: u32,
    use_reachable: bool,
    use_tin: u32,
    use_tout: u32,
    fast: bool,
}

const NONE_U32: u32 = u32::MAX;
const INVOKE_BIT: u32 = 1 << 31;

#[derive(Default)]
pub struct VerifyScratch {
    position: Vec<(u32, u32)>,
    block_order: Vec<u32>,
    idom: Vec<u32>,
    rpo_index: Vec<u32>,
    pred_offsets: Vec<u32>,
    pred_counts: Vec<u32>,
    pred_edges: Vec<Block>,
    raw_edges: Vec<(Block, Block)>,
    pred_seen_gen: Vec<u32>,
    visited_gen: Vec<u32>,
    finished_gen: Vec<u32>,
    stamp: u32,
    post: Vec<Block>,
    dfs_stack: Vec<(Block, usize)>,
    dom_head: Vec<u32>,
    dom_next: Vec<u32>,
    dom_range: Vec<(u32, u32)>,
}

impl VerifyScratch {
    fn next_stamp(&mut self) -> u32 {
        if self.stamp == u32::MAX {
            self.pred_seen_gen.fill(0);
            self.visited_gen.fill(0);
            self.finished_gen.fill(0);
            self.stamp = 1;
        } else {
            self.stamp += 1;
        }
        self.stamp
    }

    #[inline]
    fn preds(&self, block: Block) -> &[Block] {
        let start = self.pred_offsets[block.index()] as usize;
        let end = self.pred_offsets[block.index() + 1] as usize;
        &self.pred_edges[start..end]
    }
}

pub fn verify_function(module: &Module, func: FuncId) -> Result<(), VerifyError> {
    VERIFY_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        verify_function_scratch(module, func, &mut scratch)
    })
}

#[inline]
fn reset<T: Copy>(vector: &mut Vec<T>, len: usize, value: T) {
    vector.clear();
    vector.resize(len, value);
}

pub fn verify_function_scratch(module: &Module, func: FuncId, scratch: &mut VerifyScratch) -> Result<(), VerifyError> {
    let function = module.func(func);
    let Some(body) = &function.body else {
        return Ok(());
    };
    let blocks = body.blocks.len();
    reset(&mut scratch.position, body.insts.len(), (NONE_U32, 0));
    if body.layout.len() == 1 && blocks == 1 && body.layout[0] == Block(0) {
        let mut checker = Checker {
            module,
            func,
            body,
            sig: &function.sig,
            scratch,
            entry_raw: 0,
            use_block: Block(0),
            use_index: 0,
            use_last_index: 0,
            use_reachable: true,
            use_tin: 1,
            use_tout: 1,
            fast: false,
        };
        return checker.check_single_block();
    }
    reset(&mut scratch.block_order, blocks, NONE_U32);
    reset(&mut scratch.idom, blocks, NONE_U32);
    reset(&mut scratch.rpo_index, blocks, NONE_U32);
    reset(&mut scratch.pred_counts, blocks, 0);
    if scratch.pred_seen_gen.len() < blocks {
        scratch.pred_seen_gen.resize(blocks, 0);
    }
    if scratch.visited_gen.len() < blocks {
        scratch.visited_gen.resize(blocks, 0);
    }
    if scratch.finished_gen.len() < blocks {
        scratch.finished_gen.resize(blocks, 0);
    }
    let entry_raw = body.layout.first().map_or(0, |b| b.0);
    let mut checker = Checker {
        module,
        func,
        body,
        sig: &function.sig,
        scratch,
        entry_raw,
        use_block: Block(0),
        use_index: 0,
        use_last_index: 0,
        use_reachable: false,
        use_tin: 0,
        use_tout: 0,
        fast: false,
    };
    checker.check_layout().and_then(|()| {
        checker.compute_dominators();
        checker.check_insts()
    })
}

pub fn verify_function_fast_scratch(module: &Module, func: FuncId, scratch: &mut VerifyScratch) -> Result<(), VerifyError> {
    let function = module.func(func);
    let Some(body) = &function.body else {
        return Ok(());
    };
    let entry_raw = body.layout.first().map_or(0, |b| b.0);
    let mut checker = Checker {
        module,
        func,
        body,
        sig: &function.sig,
        scratch,
        entry_raw,
        use_block: Block(0),
        use_index: 0,
        use_last_index: 0,
        use_reachable: false,
        use_tin: 0,
        use_tout: 0,
        fast: true,
    };
    checker.check_fast()
}

impl<'a, 's> Checker<'a, 's> {
    fn check_single_block(&mut self) -> Result<(), VerifyError> {
        let body = self.body;
        if body.values.len() >= u32::MAX as usize || body.pool.len() >= u32::MAX as usize {
            return fail(self.at_func(), VerifyReason::LayoutEmpty);
        }
        let block = Block(0);
        let data = &body.blocks[0];
        if data.params.len() > BLOCK_PARAMS_MAX {
            return fail(
                self.at_block(block),
                VerifyReason::ArgCount {
                    expected: BLOCK_PARAMS_MAX,
                    found: data.params.len(),
                },
            );
        }
        for (param_index, param) in data.params.iter().enumerate() {
            if param.index() >= body.values.len() {
                return fail(self.at_block(block), VerifyReason::ValueOutOfRange { value: *param });
            }
            if body.values[param.index()].def != ValueDef::Param(block, param_index as u32) {
                return fail(self.at_block(block), VerifyReason::ValueNotDefined { value: *param });
            }
        }
        if data.params.len() != self.sig.params.len()
            || data
                .params
                .iter()
                .zip(&self.sig.params)
                .any(|(value, param)| body.value_type(*value) != param.ty)
        {
            return fail(self.at_block(block), VerifyReason::EntryParams);
        }
        if data.insts.is_empty() {
            return fail(self.at_block(block), VerifyReason::BlockEmpty);
        }
        let last_idx = data.insts.len() - 1;
        let insts_len = body.insts.len();
        for (inst_index, &inst) in data.insts[..last_idx].iter().enumerate() {
            let idx = inst.index();
            if idx >= insts_len {
                return fail(self.at_block(block), VerifyReason::InstOutOfRange { inst });
            }
            if self.scratch.position[idx].0 != NONE_U32 {
                return fail(self.at_block(block), VerifyReason::InstPlacedTwice { inst });
            }
            self.scratch.position[idx] = (0, inst_index as u32);
        }
        let last_inst = data.insts[last_idx];
        let last_inst_idx = last_inst.index();
        if last_inst_idx >= insts_len {
            return fail(self.at_block(block), VerifyReason::InstOutOfRange { inst: last_inst });
        }
        if self.scratch.position[last_inst_idx].0 != NONE_U32 {
            return fail(self.at_block(block), VerifyReason::InstPlacedTwice { inst: last_inst });
        }
        let last_data = &body.insts[last_inst_idx];
        if !last_data.is_terminator() {
            return fail(self.at_block(block), VerifyReason::BlockUnterminated);
        }
        if matches!(
            last_data,
            InstData::Jump { .. } | InstData::Brif { .. } | InstData::Switch { .. } | InstData::Invoke { .. }
        ) {
            let mut err: Option<VerifyError> = None;
            let location = self.at_inst(last_inst);
            body.for_each_successor(last_inst, |call| {
                if err.is_some() {
                    return;
                }
                if call.index() >= body.block_calls.len() {
                    err = Some(VerifyError {
                        location,
                        reason: VerifyReason::BlockCallOutOfRange { call },
                    });
                    return;
                }
                let target = body.block_calls[call.index()].block;
                if target != block {
                    err = Some(VerifyError {
                        location,
                        reason: VerifyReason::BranchTargetInvalid { block: target },
                    });
                } else {
                    err = Some(VerifyError {
                        location,
                        reason: VerifyReason::EntryIsTarget,
                    });
                }
            });
            if let Some(e) = err {
                return Err(e);
            }
        }
        self.scratch.position[last_inst_idx] = (0, last_idx as u32);
        if self.scratch.block_order.is_empty() {
            self.scratch.block_order.push(0);
        } else {
            self.scratch.block_order[0] = 0;
        }
        self.use_last_index = last_idx as u32;
        for (idx, &inst) in data.insts.iter().enumerate() {
            self.use_index = idx as u32;
            self.check_inst(inst)?;
        }
        Ok(())
    }
    fn check_fast(&mut self) -> Result<(), VerifyError> {
        let body = self.body;
        if body.layout.is_empty() {
            return fail(self.at_func(), VerifyReason::LayoutEmpty);
        }
        if body.values.len() >= u32::MAX as usize || body.pool.len() >= u32::MAX as usize {
            return fail(self.at_func(), VerifyReason::LayoutEmpty);
        }
        let entry = body.entry();
        if entry.index() >= body.blocks.len() {
            return fail(self.at_func(), VerifyReason::LayoutInvalid { block: entry });
        }
        let entry_params = body.block_params(entry);
        if entry_params.len() != self.sig.params.len()
            || entry_params
                .iter()
                .zip(&self.sig.params)
                .any(|(value, param)| body.value_type(*value) != param.ty)
        {
            return fail(self.at_block(entry), VerifyReason::EntryParams);
        }
        let blocks_len = body.blocks.len();
        let insts_len = body.insts.len();
        let values_len = body.values.len();
        for &block in &body.layout {
            if block.index() >= blocks_len {
                return fail(self.at_func(), VerifyReason::LayoutInvalid { block });
            }
            let data = &body.blocks[block.index()];
            if data.params.len() > BLOCK_PARAMS_MAX {
                return fail(
                    self.at_block(block),
                    VerifyReason::ArgCount {
                        expected: BLOCK_PARAMS_MAX,
                        found: data.params.len(),
                    },
                );
            }
            for &param in &data.params {
                if param.index() >= values_len {
                    return fail(self.at_block(block), VerifyReason::ValueOutOfRange { value: param });
                }
            }
            if data.insts.is_empty() {
                return fail(self.at_block(block), VerifyReason::BlockEmpty);
            }
            self.use_block = block;
            let last_idx = data.insts.len() - 1;
            self.use_last_index = last_idx as u32;
            for (inst_index, &inst) in data.insts[..last_idx].iter().enumerate() {
                if inst.index() >= insts_len {
                    return fail(self.at_block(block), VerifyReason::InstOutOfRange { inst });
                }
                self.use_index = inst_index as u32;
                self.check_inst(inst)?;
            }
            let last_inst = data.insts[last_idx];
            if last_inst.index() >= insts_len {
                return fail(self.at_block(block), VerifyReason::InstOutOfRange { inst: last_inst });
            }
            if !body.insts[last_inst.index()].is_terminator() {
                return fail(self.at_block(block), VerifyReason::BlockUnterminated);
            }
            self.use_index = last_idx as u32;
            self.check_inst(last_inst)?;
        }
        Ok(())
    }
    fn at_func(&self) -> Location {
        Location::Func(self.func)
    }

    fn at_block(&self, block: Block) -> Location {
        Location::Block(self.func, block)
    }

    fn at_inst(&self, inst: Inst) -> Location {
        Location::Inst(self.func, inst)
    }

    fn check_layout(&mut self) -> Result<(), VerifyError> {
        let body = self.body;
        if body.layout.is_empty() {
            return fail(self.at_func(), VerifyReason::LayoutEmpty);
        }
        if body.values.len() >= u32::MAX as usize || body.pool.len() >= u32::MAX as usize {
            return fail(self.at_func(), VerifyReason::LayoutEmpty);
        }
        for (order, block) in body.layout.iter().enumerate() {
            if block.index() >= body.blocks.len() {
                return fail(self.at_func(), VerifyReason::LayoutInvalid { block: *block });
            }
            if self.scratch.block_order[block.index()] != NONE_U32 {
                return fail(self.at_func(), VerifyReason::LayoutDuplicate { block: *block });
            }
            self.scratch.block_order[block.index()] = order as u32;
        }
        for (index, data) in body.blocks.iter().enumerate() {
            let block = Block::new(index);
            if self.scratch.block_order[index] == NONE_U32 {
                if !data.insts.is_empty() || !data.params.is_empty() {
                    return fail(self.at_func(), VerifyReason::LayoutInvalid { block });
                }
                continue;
            }
            if data.params.len() > BLOCK_PARAMS_MAX {
                return fail(
                    self.at_block(block),
                    VerifyReason::ArgCount {
                        expected: BLOCK_PARAMS_MAX,
                        found: data.params.len(),
                    },
                );
            }
            for (param_index, param) in data.params.iter().enumerate() {
                if param.index() >= body.values.len() {
                    return fail(self.at_block(block), VerifyReason::ValueOutOfRange { value: *param });
                }
                if body.values[param.index()].def != ValueDef::Param(block, param_index as u32) {
                    return fail(self.at_block(block), VerifyReason::ValueNotDefined { value: *param });
                }
            }
            if data.insts.is_empty() {
                return fail(self.at_block(block), VerifyReason::BlockEmpty);
            }
            let last_idx = data.insts.len() - 1;
            let insts_len = body.insts.len();
            let pos_slice = self.scratch.position.as_mut_slice();
            for (inst_index, &inst) in data.insts[..last_idx].iter().enumerate() {
                let idx = inst.index();
                if idx >= insts_len {
                    return fail(self.at_block(block), VerifyReason::InstOutOfRange { inst });
                }
                if pos_slice[idx].0 != NONE_U32 {
                    return fail(self.at_block(block), VerifyReason::InstPlacedTwice { inst });
                }
                pos_slice[idx] = (block.0, inst_index as u32);
            }
            let last_inst = data.insts[last_idx];
            let last_inst_idx = last_inst.index();
            if last_inst_idx >= insts_len {
                return fail(self.at_block(block), VerifyReason::InstOutOfRange { inst: last_inst });
            }
            if self.scratch.position[last_inst_idx].0 != NONE_U32 {
                return fail(self.at_block(block), VerifyReason::InstPlacedTwice { inst: last_inst });
            }
            let last_data = &body.insts[last_inst_idx];
            if !last_data.is_terminator() {
                return fail(self.at_block(block), VerifyReason::BlockUnterminated);
            }
            let pos_flags = if matches!(last_data, InstData::Invoke { .. }) {
                (last_idx as u32) | INVOKE_BIT
            } else {
                last_idx as u32
            };
            self.scratch.position[last_inst_idx] = (block.0, pos_flags);
        }
        let entry = body.entry();
        let entry_params = body.block_params(entry);
        if entry_params.len() != self.sig.params.len()
            || entry_params
                .iter()
                .zip(&self.sig.params)
                .any(|(value, param)| body.value_type(*value) != param.ty)
        {
            return fail(self.at_block(entry), VerifyReason::EntryParams);
        }
        self.scratch.raw_edges.clear();
        let bc_len = body.block_calls.len();
        let blks_len = body.blocks.len();
        for &block in &body.layout {
            let inst = *body.blocks[block.index()].insts.last().expect("checked non-empty");
            match body.insts[inst.index()] {
                InstData::Jump { dest } => {
                    let ci = dest.index();
                    if ci >= bc_len {
                        return fail(self.at_inst(inst), VerifyReason::BlockCallOutOfRange { call: dest });
                    }
                    let target = body.block_calls[ci].block;
                    let ti = target.index();
                    if ti >= blks_len || self.scratch.block_order[ti] == NONE_U32 {
                        return fail(self.at_inst(inst), VerifyReason::BranchTargetInvalid { block: target });
                    }
                    if target == entry {
                        return fail(self.at_inst(inst), VerifyReason::EntryIsTarget);
                    }
                    if body.blocks[ti].catch {
                        return fail(self.at_inst(inst), VerifyReason::CatchTarget { block: target });
                    }
                    self.scratch.pred_counts[ti] += 1;
                    self.scratch.raw_edges.push((target, block));
                }
                InstData::Brif { then_dest, else_dest, .. } => {
                    let t_ci = then_dest.index();
                    if t_ci >= bc_len {
                        return fail(self.at_inst(inst), VerifyReason::BlockCallOutOfRange { call: then_dest });
                    }
                    let t_blk = body.block_calls[t_ci].block;
                    let t_ti = t_blk.index();
                    if t_ti >= blks_len || self.scratch.block_order[t_ti] == NONE_U32 {
                        return fail(self.at_inst(inst), VerifyReason::BranchTargetInvalid { block: t_blk });
                    }
                    if t_blk == entry {
                        return fail(self.at_inst(inst), VerifyReason::EntryIsTarget);
                    }
                    if body.blocks[t_ti].catch {
                        return fail(self.at_inst(inst), VerifyReason::CatchTarget { block: t_blk });
                    }
                    self.scratch.pred_counts[t_ti] += 1;
                    self.scratch.raw_edges.push((t_blk, block));

                    let e_ci = else_dest.index();
                    if e_ci >= bc_len {
                        return fail(self.at_inst(inst), VerifyReason::BlockCallOutOfRange { call: else_dest });
                    }
                    let e_blk = body.block_calls[e_ci].block;
                    let e_ti = e_blk.index();
                    if e_ti >= blks_len || self.scratch.block_order[e_ti] == NONE_U32 {
                        return fail(self.at_inst(inst), VerifyReason::BranchTargetInvalid { block: e_blk });
                    }
                    if e_blk == entry {
                        return fail(self.at_inst(inst), VerifyReason::EntryIsTarget);
                    }
                    if body.blocks[e_ti].catch {
                        return fail(self.at_inst(inst), VerifyReason::CatchTarget { block: e_blk });
                    }
                    if e_blk != t_blk {
                        self.scratch.pred_counts[e_ti] += 1;
                        self.scratch.raw_edges.push((e_blk, block));
                    }
                }
                InstData::Invoke { normal, cleanup, .. } => {
                    let n_ci = normal.index();
                    if n_ci >= bc_len {
                        return fail(self.at_inst(inst), VerifyReason::BlockCallOutOfRange { call: normal });
                    }
                    let n_blk = body.block_calls[n_ci].block;
                    let n_ti = n_blk.index();
                    if n_ti >= blks_len || self.scratch.block_order[n_ti] == NONE_U32 {
                        return fail(self.at_inst(inst), VerifyReason::BranchTargetInvalid { block: n_blk });
                    }
                    if n_blk == entry {
                        return fail(self.at_inst(inst), VerifyReason::EntryIsTarget);
                    }
                    if body.blocks[n_ti].catch {
                        return fail(self.at_inst(inst), VerifyReason::CatchTarget { block: n_blk });
                    }
                    self.scratch.pred_counts[n_ti] += 1;
                    self.scratch.raw_edges.push((n_blk, block));

                    let c_ci = cleanup.index();
                    if c_ci >= bc_len {
                        return fail(self.at_inst(inst), VerifyReason::BlockCallOutOfRange { call: cleanup });
                    }
                    let c_blk = body.block_calls[c_ci].block;
                    let c_ti = c_blk.index();
                    if c_ti >= blks_len || self.scratch.block_order[c_ti] == NONE_U32 {
                        return fail(self.at_inst(inst), VerifyReason::BranchTargetInvalid { block: c_blk });
                    }
                    if c_blk == entry {
                        return fail(self.at_inst(inst), VerifyReason::EntryIsTarget);
                    }
                    self.scratch.pred_counts[c_ti] += 1;
                    self.scratch.raw_edges.push((c_blk, block));
                }
                InstData::Switch { table, .. } => {
                    let stamp = self.scratch.next_stamp();
                    let jt = &body.jump_tables[table.index()];
                    for &(_, call) in &jt.cases {
                        let ci = call.index();
                        if ci >= bc_len {
                            return fail(self.at_inst(inst), VerifyReason::BlockCallOutOfRange { call });
                        }
                        let target = body.block_calls[ci].block;
                        let ti = target.index();
                        if ti >= blks_len || self.scratch.block_order[ti] == NONE_U32 {
                            return fail(self.at_inst(inst), VerifyReason::BranchTargetInvalid { block: target });
                        }
                        if target == entry {
                            return fail(self.at_inst(inst), VerifyReason::EntryIsTarget);
                        }
                        if body.blocks[ti].catch {
                            return fail(self.at_inst(inst), VerifyReason::CatchTarget { block: target });
                        }
                        if self.scratch.pred_seen_gen[ti] != stamp {
                            self.scratch.pred_seen_gen[ti] = stamp;
                            self.scratch.pred_counts[ti] += 1;
                            self.scratch.raw_edges.push((target, block));
                        }
                    }
                    let call = jt.default;
                    let ci = call.index();
                    if ci >= bc_len {
                        return fail(self.at_inst(inst), VerifyReason::BlockCallOutOfRange { call });
                    }
                    let target = body.block_calls[ci].block;
                    let ti = target.index();
                    if ti >= blks_len || self.scratch.block_order[ti] == NONE_U32 {
                        return fail(self.at_inst(inst), VerifyReason::BranchTargetInvalid { block: target });
                    }
                    if target == entry {
                        return fail(self.at_inst(inst), VerifyReason::EntryIsTarget);
                    }
                    if body.blocks[ti].catch {
                        return fail(self.at_inst(inst), VerifyReason::CatchTarget { block: target });
                    }
                    if self.scratch.pred_seen_gen[ti] != stamp {
                        self.scratch.pred_seen_gen[ti] = stamp;
                        self.scratch.pred_counts[ti] += 1;
                        self.scratch.raw_edges.push((target, block));
                    }
                }
                _ => {}
            }
        }
        if body.layout.len() == 1 || self.scratch.raw_edges.is_empty() {
            self.scratch.pred_edges.clear();
            return Ok(());
        }
        let blocks = body.blocks.len();
        self.scratch.pred_offsets.clear();
        self.scratch.pred_offsets.reserve(blocks + 1);
        let mut total = 0u32;
        for count in self.scratch.pred_counts.iter_mut() {
            self.scratch.pred_offsets.push(total);
            total += *count;
            *count = 0;
        }
        self.scratch.pred_offsets.push(total);
        self.scratch.pred_edges.resize(total as usize, Block(0));
        for &(target, pred) in &self.scratch.raw_edges {
            let ti = target.index();
            let slot = (self.scratch.pred_offsets[ti] + self.scratch.pred_counts[ti]) as usize;
            self.scratch.pred_edges[slot] = pred;
            self.scratch.pred_counts[ti] += 1;
        }
        Ok(())
    }

    fn compute_dominators(&mut self) {
        let body = self.body;
        let blocks = body.blocks.len();
        let entry = body.entry();
        if body.layout.len() == 1 || self.scratch.pred_edges.is_empty() {
            self.scratch.rpo_index[entry.index()] = 0;
            self.scratch.idom[entry.index()] = entry.0;
            reset(&mut self.scratch.dom_range, blocks, (0, 0));
            self.scratch.dom_range[entry.index()] = (1, 1);
            return;
        }
        let stamp = self.scratch.next_stamp();
        self.scratch.post.clear();
        self.scratch.dfs_stack.clear();
        self.scratch.dfs_stack.push((entry, 0));
        self.scratch.visited_gen[entry.index()] = stamp;
        let mut has_back_edge = false;
        while let Some((block, next)) = self.scratch.dfs_stack.pop() {
            let term = *body.blocks[block.index()].insts.last().expect("checked non-empty");
            let succ_opt = match body.insts[term.index()] {
                InstData::Jump { dest } => (next == 0).then(|| body.block_calls[dest.index()].block),
                InstData::Brif { then_dest, else_dest, .. } => match next {
                    0 => Some(body.block_calls[then_dest.index()].block),
                    1 => Some(body.block_calls[else_dest.index()].block),
                    _ => None,
                },
                InstData::Invoke { normal, cleanup, .. } => match next {
                    0 => Some(body.block_calls[normal.index()].block),
                    1 => Some(body.block_calls[cleanup.index()].block),
                    _ => None,
                },
                InstData::Switch { table, .. } => {
                    let jt = &body.jump_tables[table.index()];
                    if next < jt.cases.len() {
                        Some(body.block_calls[jt.cases[next].1.index()].block)
                    } else if next == jt.cases.len() {
                        Some(body.block_calls[jt.default.index()].block)
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(succ) = succ_opt {
                self.scratch.dfs_stack.push((block, next + 1));
                let si = succ.index();
                if self.scratch.visited_gen[si] != stamp {
                    self.scratch.visited_gen[si] = stamp;
                    self.scratch.dfs_stack.push((succ, 0));
                } else if self.scratch.finished_gen[si] != stamp {
                    has_back_edge = true;
                }
            } else {
                self.scratch.finished_gen[block.index()] = stamp;
                self.scratch.post.push(block);
            }
        }
        self.scratch.post.reverse();
        for (index, block) in self.scratch.post.iter().enumerate() {
            self.scratch.rpo_index[block.index()] = index as u32;
        }
        self.scratch.idom[entry.index()] = entry.0;
        let post_len = self.scratch.post.len();
        let mut changed = true;
        while changed {
            changed = false;
            for i in 1..post_len {
                let block = self.scratch.post[i];
                let bi = block.index();
                let start = self.scratch.pred_offsets[bi] as usize;
                let end = self.scratch.pred_offsets[bi + 1] as usize;
                let new_idom = if end - start == 1 {
                    let pred = self.scratch.pred_edges[start];
                    if self.scratch.idom[pred.index()] != NONE_U32 {
                        pred.0
                    } else {
                        NONE_U32
                    }
                } else {
                    let mut acc = NONE_U32;
                    for edge in start..end {
                        let pred = self.scratch.pred_edges[edge];
                        if self.scratch.idom[pred.index()] == NONE_U32 {
                            continue;
                        }
                        acc = if acc == NONE_U32 {
                            pred.0
                        } else {
                            self.intersect(pred, Block(acc)).0
                        };
                    }
                    acc
                };
                if new_idom != NONE_U32 && self.scratch.idom[bi] != new_idom {
                    self.scratch.idom[bi] = new_idom;
                    changed = true;
                }
            }
            if !has_back_edge {
                break;
            }
        }
        reset(&mut self.scratch.dom_head, blocks, NONE_U32);
        reset(&mut self.scratch.dom_next, blocks, NONE_U32);
        reset(&mut self.scratch.dom_range, blocks, (0, 0));
        for i in 1..post_len {
            let block = self.scratch.post[i];
            let parent_raw = self.scratch.idom[block.index()];
            if parent_raw != NONE_U32 && parent_raw != block.0 {
                let parent = Block(parent_raw);
                self.scratch.dom_next[block.index()] = self.scratch.dom_head[parent.index()];
                self.scratch.dom_head[parent.index()] = block.0;
            }
        }
        self.scratch.dfs_stack.clear();
        let mut timer = 1u32;
        self.scratch.dom_range[entry.index()].0 = timer;
        self.scratch.dfs_stack.push((entry, self.scratch.dom_head[entry.index()] as usize));
        while let Some((block, child_raw)) = self.scratch.dfs_stack.pop() {
            let child_u32 = child_raw as u32;
            if child_u32 != NONE_U32 {
                let child = Block(child_u32);
                self.scratch.dfs_stack.push((block, self.scratch.dom_next[child.index()] as usize));
                timer += 1;
                self.scratch.dom_range[child.index()].0 = timer;
                self.scratch.dfs_stack.push((child, self.scratch.dom_head[child.index()] as usize));
            } else {
                self.scratch.dom_range[block.index()].1 = timer;
            }
        }
    }

    fn intersect(&self, mut a: Block, mut b: Block) -> Block {
        while a != b {
            while self.scratch.rpo_index[a.index()] > self.scratch.rpo_index[b.index()] {
                a = Block(self.scratch.idom[a.index()]);
            }
            while self.scratch.rpo_index[b.index()] > self.scratch.rpo_index[a.index()] {
                b = Block(self.scratch.idom[b.index()]);
            }
        }
        a
    }

    #[inline]
    fn dominates(&self, a: Block, b: Block) -> bool {
        if a == b {
            return true;
        }
        let (ta_in, ta_out) = self.scratch.dom_range[a.index()];
        let (tb_in, tb_out) = self.scratch.dom_range[b.index()];
        ta_in != 0 && tb_in != 0 && ta_in <= tb_in && tb_out <= ta_out
    }

    #[inline]
    fn reachable(&self, block: Block) -> bool {
        self.scratch.rpo_index[block.index()] != NONE_U32
    }

    #[cold]
    #[inline(never)]
    fn check_invoke_use(&self, inst: Inst, value: Value, def_inst: Inst, ty: Type) -> Result<Type, VerifyError> {
        if let InstData::Invoke { normal, .. } = self.body.insts[def_inst.index()] {
            let normal_block = self.body.block_calls[normal.index()].block;
            if def_inst == inst || (self.use_reachable && !self.dominates(normal_block, self.use_block)) {
                return fail(self.at_inst(inst), VerifyReason::InvokeResultMisused { value });
            }
        }
        Ok(ty)
    }

    #[inline(always)]
    fn use_value(&self, inst: Inst, value: Value) -> Result<Type, VerifyError> {
        let body = self.body;
        let idx = value.index();
        if idx >= body.values.len() {
            return fail(self.at_inst(inst), VerifyReason::ValueOutOfRange { value });
        }
        let data = body.values[idx];
        match data.def {
            ValueDef::Result(def_inst, _) => {
                if self.fast {
                    if def_inst == inst || def_inst.index() >= body.insts.len() {
                        return fail(self.at_inst(inst), VerifyReason::ValueNotDefined { value });
                    }
                    return Ok(data.ty);
                }
                let (def_block_raw, def_index) = self.scratch.position[def_inst.index()];
                if def_block_raw == NONE_U32 {
                    return fail(self.at_inst(inst), VerifyReason::ValueNotDefined { value });
                }
                if (def_index & INVOKE_BIT) != 0 {
                    return self.check_invoke_use(inst, value, def_inst, data.ty);
                }
                if self.use_reachable {
                    let dominated = if def_block_raw == self.use_block.0 {
                        def_index < self.use_index
                    } else if def_block_raw == self.entry_raw {
                        true
                    } else {
                        let (ta_in, ta_out) = self.scratch.dom_range[def_block_raw as usize];
                        ta_in != 0 && ta_in <= self.use_tin && self.use_tout <= ta_out
                    };
                    if !dominated {
                        return fail(self.at_inst(inst), VerifyReason::ValueNotDominating { value });
                    }
                }
                Ok(data.ty)
            }
            ValueDef::Param(block, _) => {
                if self.fast {
                    if block.index() >= body.blocks.len() {
                        return fail(self.at_inst(inst), VerifyReason::ValueNotDefined { value });
                    }
                    return Ok(data.ty);
                }
                if self.scratch.block_order[block.index()] == NONE_U32 {
                    return fail(self.at_inst(inst), VerifyReason::ValueNotDefined { value });
                }
                if self.use_reachable && block != self.use_block && block.0 != self.entry_raw {
                    let (ta_in, ta_out) = self.scratch.dom_range[block.index()];
                    if ta_in == 0 || ta_in > self.use_tin || self.use_tout > ta_out {
                        return fail(self.at_inst(inst), VerifyReason::ValueNotDominating { value });
                    }
                }
                Ok(data.ty)
            }
            ValueDef::Alias(_) | ValueDef::Unused => fail(self.at_inst(inst), VerifyReason::ValueNotDefined { value }),
        }
    }

    #[inline(always)]
    fn expect_type(&self, inst: Inst, value: Value, expected: Type) -> Result<(), VerifyError> {
        let found = self.use_value(inst, value)?;
        if found != expected {
            return fail(self.at_inst(inst), VerifyReason::TypeMismatch { value, expected, found });
        }
        Ok(())
    }

    #[inline(always)]
    fn expect_int(&self, inst: Inst, value: Value) -> Result<Type, VerifyError> {
        let ty = self.use_value(inst, value)?;
        if !ty.is_int() {
            return fail(self.at_inst(inst), VerifyReason::TypeInvalid { ty });
        }
        Ok(ty)
    }

    #[inline(always)]
    fn expect_results(&self, inst: Inst, expected: &[Type]) -> Result<(), VerifyError> {
        let results = self.body.inst_results(inst);
        if results.len() != expected.len() {
            return fail(
                self.at_inst(inst),
                VerifyReason::ResultCount {
                    expected: expected.len(),
                    found: results.len(),
                },
            );
        }
        if expected.len() == 1 {
            let value = results[0];
            let data = self.body.values[value.index()];
            if data.def != ValueDef::Result(inst, 0) {
                return fail(self.at_inst(inst), VerifyReason::ValueNotDefined { value });
            }
            if data.ty != expected[0] {
                return fail(
                    self.at_inst(inst),
                    VerifyReason::TypeMismatch {
                        value,
                        expected: expected[0],
                        found: data.ty,
                    },
                );
            }
            return Ok(());
        }
        for (index, value) in results.iter().enumerate() {
            let data = self.body.values[value.index()];
            if data.def != ValueDef::Result(inst, index as u32) {
                return fail(self.at_inst(inst), VerifyReason::ValueNotDefined { value: *value });
            }
            if data.ty != expected[index] {
                return fail(
                    self.at_inst(inst),
                    VerifyReason::TypeMismatch {
                        value: *value,
                        expected: expected[index],
                        found: data.ty,
                    },
                );
            }
        }
        Ok(())
    }

    fn check_block_call(&self, inst: Inst, call: BlockCall, allow_invoke_results: bool) -> Result<(), VerifyError> {
        self.check_block_call_from(inst, call, allow_invoke_results, 0)
    }

    #[inline(always)]
    fn expect_no_results(&self, inst: Inst) -> Result<(), VerifyError> {
        let len = self.body.results[inst.index()].len as usize;
        if len != 0 {
            return fail(self.at_inst(inst), VerifyReason::ResultCount { expected: 0, found: len });
        }
        Ok(())
    }

    #[inline(always)]
    fn expect_result1(&self, inst: Inst, expected: Type) -> Result<(), VerifyError> {
        let list = self.body.results[inst.index()];
        if list.len != 1 {
            return fail(
                self.at_inst(inst),
                VerifyReason::ResultCount {
                    expected: 1,
                    found: list.len as usize,
                },
            );
        }
        let value = self.body.pool[list.start as usize];
        let data = self.body.values[value.index()];
        if data.def != ValueDef::Result(inst, 0) {
            return fail(self.at_inst(inst), VerifyReason::ValueNotDefined { value });
        }
        if data.ty != expected {
            return fail(
                self.at_inst(inst),
                VerifyReason::TypeMismatch {
                    value,
                    expected,
                    found: data.ty,
                },
            );
        }
        Ok(())
    }

    fn check_block_call_from(&self, inst: Inst, call: BlockCall, allow_invoke_results: bool, skip: usize) -> Result<(), VerifyError> {
        let body = self.body;
        if self.fast && call.index() >= body.block_calls.len() {
            return fail(self.at_inst(inst), VerifyReason::BlockCallOutOfRange { call });
        }
        let data = body.block_calls[call.index()];
        if self.fast {
            if data.block.index() >= body.blocks.len() {
                return fail(self.at_inst(inst), VerifyReason::BranchTargetInvalid { block: data.block });
            }
            if data.block == body.entry() {
                return fail(self.at_inst(inst), VerifyReason::EntryIsTarget);
            }
            if body.blocks[data.block.index()].catch && skip == 0 {
                return fail(self.at_inst(inst), VerifyReason::CatchTarget { block: data.block });
            }
        }
        let all_params = body.block_params(data.block);
        if skip == 0 && all_params.is_empty() && data.args.is_empty() {
            return Ok(());
        }
        if all_params.len() < skip {
            return fail(
                self.at_inst(inst),
                VerifyReason::ArgCount {
                    expected: skip,
                    found: all_params.len(),
                },
            );
        }
        for param in &all_params[..skip] {
            let found = body.value_type(*param);
            if found != Type::Ptr {
                return fail(
                    self.at_inst(inst),
                    VerifyReason::TypeMismatch {
                        value: *param,
                        expected: Type::Ptr,
                        found,
                    },
                );
            }
        }
        let params = &all_params[skip..];
        let args = body.list(data.args);
        if params.len() != args.len() {
            return fail(
                self.at_inst(inst),
                VerifyReason::ArgCount {
                    expected: params.len(),
                    found: args.len(),
                },
            );
        }
        let own_results = body.inst_results(inst);
        for (param, arg) in params.iter().zip(args) {
            let expected = body.value_type(*param);
            if own_results.contains(arg) {
                if !allow_invoke_results {
                    return fail(self.at_inst(inst), VerifyReason::InvokeResultMisused { value: *arg });
                }
                let found = body.value_type(*arg);
                if found != expected {
                    return fail(
                        self.at_inst(inst),
                        VerifyReason::TypeMismatch {
                            value: *arg,
                            expected,
                            found,
                        },
                    );
                }
                continue;
            }
            self.expect_type(inst, *arg, expected)?;
        }
        Ok(())
    }

    fn expect_abi_results(&self, inst: Inst, expected: &[crate::module::AbiParam]) -> Result<(), VerifyError> {
        let results = self.body.inst_results(inst);
        if results.len() != expected.len() {
            return fail(
                self.at_inst(inst),
                VerifyReason::ResultCount {
                    expected: expected.len(),
                    found: results.len(),
                },
            );
        }
        for (index, value) in results.iter().enumerate() {
            let data = self.body.values[value.index()];
            if data.def != ValueDef::Result(inst, index as u32) {
                return fail(self.at_inst(inst), VerifyReason::ValueNotDefined { value: *value });
            }
            if data.ty != expected[index].ty {
                return fail(
                    self.at_inst(inst),
                    VerifyReason::TypeMismatch {
                        value: *value,
                        expected: expected[index].ty,
                        found: data.ty,
                    },
                );
            }
        }
        Ok(())
    }

    fn check_call_args(&self, inst: Inst, callee: Callee, args: &[Value]) -> Result<&'a [crate::module::AbiParam], VerifyError> {
        let (sig, args) = match callee {
            Callee::Direct(func) => {
                if func.index() >= self.module.funcs.len() {
                    return fail(self.at_inst(inst), VerifyReason::FuncOutOfRange { func });
                }
                (&self.module.func(func).sig, args)
            }
            Callee::Indirect(sig) => {
                if sig.index() >= self.module.sigs.len() {
                    return fail(self.at_inst(inst), VerifyReason::SigOutOfRange);
                }
                let Some((target, rest)) = args.split_first() else {
                    return fail(self.at_inst(inst), VerifyReason::ArgCount { expected: 1, found: 0 });
                };
                self.expect_type(inst, *target, Type::Ptr)?;
                (self.module.sig(sig), rest)
            }
        };
        if sig.params.len() != args.len() {
            return fail(
                self.at_inst(inst),
                VerifyReason::ArgCount {
                    expected: sig.params.len(),
                    found: args.len(),
                },
            );
        }
        for (param, arg) in sig.params.iter().zip(args) {
            self.expect_type(inst, *arg, param.ty)?;
        }
        Ok(&sig.returns)
    }

    fn check_insts(&mut self) -> Result<(), VerifyError> {
        for &block in &self.body.layout {
            self.use_block = block;
            self.use_reachable = self.reachable(block);
            let (tin, tout) = self.scratch.dom_range[block.index()];
            self.use_tin = tin;
            self.use_tout = tout;
            let insts = &self.body.blocks[block.index()].insts;
            self.use_last_index = (insts.len() - 1) as u32;
            for (idx, &inst) in insts.iter().enumerate() {
                self.use_index = idx as u32;
                self.check_inst(inst)?;
            }
        }
        Ok(())
    }

    fn check_inst(&self, inst: Inst) -> Result<(), VerifyError> {
        let body = self.body;
        let location = self.at_inst(inst);
        match body.insts[inst.index()] {
            InstData::Iconst { ty, imm } => {
                if !ty.is_int() && !ty.is_vector() {
                    return fail(location, VerifyReason::TypeInvalid { ty });
                }
                if imm & !ty.mask() != 0 {
                    return fail(location, VerifyReason::CaseOutOfRange { case: imm });
                }
                self.expect_result1(inst, ty)
            }
            InstData::Fconst { ty, bits } => {
                if !ty.is_float() {
                    return fail(location, VerifyReason::TypeInvalid { ty });
                }
                if ty == Type::F32 && bits > u64::from(u32::MAX) {
                    return fail(location, VerifyReason::CaseOutOfRange { case: u128::from(bits) });
                }
                self.expect_result1(inst, ty)
            }
            InstData::Unary { op, arg } => {
                let ty = self.use_value(inst, arg)?;
                if op.is_float() != ty.is_float() || ty.is_vector() {
                    return fail(location, VerifyReason::TypeInvalid { ty });
                }
                self.expect_result1(inst, ty)
            }
            InstData::Binary { op, args } => {
                let ty = self.use_value(inst, args[0])?;
                if op.is_float() != ty.is_float() || ty.is_vector() {
                    return fail(location, VerifyReason::TypeInvalid { ty });
                }
                if op.is_shift() {
                    self.expect_int(inst, args[1])?;
                } else {
                    self.expect_type(inst, args[1], ty)?;
                }
                self.expect_result1(inst, ty)
            }
            InstData::Overflow { args, .. } => {
                let ty = self.expect_int(inst, args[0])?;
                self.expect_type(inst, args[1], ty)?;
                self.expect_results(inst, &[ty, Type::I8])
            }
            InstData::Icmp { args, .. } => {
                let ty = self.expect_int(inst, args[0])?;
                self.expect_type(inst, args[1], ty)?;
                self.expect_result1(inst, Type::I8)
            }
            InstData::Fcmp { args, .. } => {
                let ty = self.use_value(inst, args[0])?;
                if !ty.is_float() {
                    return fail(location, VerifyReason::TypeInvalid { ty });
                }
                self.expect_type(inst, args[1], ty)?;
                self.expect_result1(inst, Type::I8)
            }
            InstData::Select { args } => {
                self.expect_int(inst, args[0])?;
                let ty = self.use_value(inst, args[1])?;
                self.expect_type(inst, args[2], ty)?;
                self.expect_result1(inst, ty)
            }
            InstData::Cast { op, to, arg } => {
                let from = self.use_value(inst, arg)?;
                let valid = match op {
                    CastOp::Zext | CastOp::Sext => from.is_int() && to.is_int() && to.bits() > from.bits(),
                    CastOp::Trunc => from.is_int() && to.is_int() && to.bits() < from.bits(),
                    CastOp::Fpromote => from == Type::F32 && to == Type::F64,
                    CastOp::Fdemote => from == Type::F64 && to == Type::F32,
                    CastOp::FtoUSat | CastOp::FtoSSat => from.is_float() && to.is_int(),
                    CastOp::UtoF | CastOp::StoF => from.is_int() && to.is_float(),
                    CastOp::Bitcast => from.bits() == to.bits() && from != to,
                };
                if !valid {
                    return fail(location, VerifyReason::CastInvalid { op, from, to });
                }
                self.expect_result1(inst, to)
            }
            InstData::Load { ty, flags, addr, .. } => {
                check_align(location, flags.align())?;
                self.expect_type(inst, addr, Type::Ptr)?;
                self.expect_result1(inst, ty)
            }
            InstData::Store { flags, args, .. } => {
                check_align(location, flags.align())?;
                self.use_value(inst, args[0])?;
                self.expect_type(inst, args[1], Type::Ptr)?;
                self.expect_no_results(inst)
            }
            InstData::StackAddr { slot, .. } => {
                let Some(data) = body.slots.get(slot.index()) else {
                    return fail(location, VerifyReason::SlotOutOfRange);
                };
                if data.size > STACK_SLOT_BYTES_MAX || !data.align.is_power_of_two() || data.align > ALIGN_BYTES_MAX {
                    return fail(
                        location,
                        VerifyReason::SlotInvalid {
                            size: data.size,
                            align: data.align,
                        },
                    );
                }
                self.expect_result1(inst, Type::Ptr)
            }
            InstData::FuncAddr { func } => {
                if func.index() >= self.module.funcs.len() {
                    return fail(location, VerifyReason::FuncOutOfRange { func });
                }
                self.expect_result1(inst, Type::Ptr)
            }
            InstData::DataAddr { data, .. } | InstData::TlsAddr { data } => {
                let Some(object) = self.module.datas.get(data.index()) else {
                    return fail(location, VerifyReason::DataOutOfRange { data });
                };
                let wants_tls = matches!(body.insts[inst.index()], InstData::TlsAddr { .. });
                if object.tls != wants_tls {
                    return fail(location, VerifyReason::TlsMismatch { data });
                }
                self.expect_result1(inst, Type::Ptr)
            }
            InstData::Call { callee, args } => {
                let returns = self.check_call_args(inst, callee, body.list(args))?;
                self.expect_abi_results(inst, returns)
            }
            InstData::TailCall { callee, args } => {
                if self.use_index != self.use_last_index {
                    return fail(self.at_block(self.use_block), VerifyReason::TerminatorInMiddle { inst });
                }
                let returns = self.check_call_args(inst, callee, body.list(args))?;
                if returns.len() != self.sig.returns.len() {
                    return fail(
                        location,
                        VerifyReason::ArgCount {
                            expected: self.sig.returns.len(),
                            found: returns.len(),
                        },
                    );
                }
                for (found, expected) in returns.iter().zip(&self.sig.returns) {
                    if found.ty != expected.ty {
                        return fail(
                            location,
                            VerifyReason::TailCallReturnMismatch {
                                expected: expected.ty,
                                found: found.ty,
                            },
                        );
                    }
                }
                self.expect_no_results(inst)
            }
            InstData::Memcpy { args } | InstData::Memmove { args } => {
                self.expect_type(inst, args[0], Type::Ptr)?;
                self.expect_type(inst, args[1], Type::Ptr)?;
                self.expect_int(inst, args[2])?;
                self.expect_no_results(inst)
            }
            InstData::Memset { args } => {
                self.expect_type(inst, args[0], Type::Ptr)?;
                self.expect_type(inst, args[1], Type::I8)?;
                self.expect_int(inst, args[2])?;
                self.expect_no_results(inst)
            }
            InstData::AtomicLoad { ty, order, addr } => {
                if matches!(order, AtomicOrdering::Release | AtomicOrdering::AcqRel | AtomicOrdering::Compiler) {
                    return fail(location, VerifyReason::OrderingInvalid { order });
                }
                if !ty.is_int() {
                    return fail(location, VerifyReason::TypeInvalid { ty });
                }
                self.expect_type(inst, addr, Type::Ptr)?;
                self.expect_result1(inst, ty)
            }
            InstData::AtomicStore { order, args } => {
                if matches!(order, AtomicOrdering::Acquire | AtomicOrdering::AcqRel | AtomicOrdering::Compiler) {
                    return fail(location, VerifyReason::OrderingInvalid { order });
                }
                self.expect_int(inst, args[0])?;
                self.expect_type(inst, args[1], Type::Ptr)?;
                self.expect_no_results(inst)
            }
            InstData::AtomicRmw { ty, order, args, .. } => {
                if order == AtomicOrdering::Compiler {
                    return fail(location, VerifyReason::OrderingInvalid { order });
                }
                if !ty.is_int() {
                    return fail(location, VerifyReason::TypeInvalid { ty });
                }
                self.expect_type(inst, args[0], Type::Ptr)?;
                self.expect_type(inst, args[1], ty)?;
                self.expect_result1(inst, ty)
            }
            InstData::AtomicCas {
                ty,
                success,
                failure,
                args,
                ..
            } => {
                if success == AtomicOrdering::Compiler {
                    return fail(location, VerifyReason::OrderingInvalid { order: success });
                }
                if matches!(failure, AtomicOrdering::Release | AtomicOrdering::AcqRel | AtomicOrdering::Compiler) {
                    return fail(location, VerifyReason::OrderingInvalid { order: failure });
                }
                if !ty.is_int() {
                    return fail(location, VerifyReason::TypeInvalid { ty });
                }
                self.expect_type(inst, args[0], Type::Ptr)?;
                self.expect_type(inst, args[1], ty)?;
                self.expect_type(inst, args[2], ty)?;
                self.expect_results(inst, &[ty, Type::I8])
            }
            InstData::Fence { order } => {
                if order == AtomicOrdering::Relaxed {
                    return fail(location, VerifyReason::OrderingInvalid { order });
                }
                self.expect_no_results(inst)
            }
            InstData::Jump { dest } => {
                if self.use_index != self.use_last_index {
                    return fail(self.at_block(self.use_block), VerifyReason::TerminatorInMiddle { inst });
                }
                self.check_block_call(inst, dest, false)?;
                self.expect_no_results(inst)
            }
            InstData::Brif {
                cond,
                then_dest,
                else_dest,
            } => {
                if self.use_index != self.use_last_index {
                    return fail(self.at_block(self.use_block), VerifyReason::TerminatorInMiddle { inst });
                }
                self.expect_int(inst, cond)?;
                self.check_block_call(inst, then_dest, false)?;
                self.check_block_call(inst, else_dest, false)?;
                self.expect_no_results(inst)
            }
            InstData::Switch { arg, table } => {
                if self.use_index != self.use_last_index {
                    return fail(self.at_block(self.use_block), VerifyReason::TerminatorInMiddle { inst });
                }
                let ty = self.expect_int(inst, arg)?;
                let Some(data) = body.jump_tables.get(table.index()) else {
                    return fail(location, VerifyReason::BlockCallOutOfRange { call: BlockCall(table.0) });
                };
                let mut previous: Option<u128> = None;
                for (case, call) in &data.cases {
                    if previous.is_some_and(|last| last >= *case) {
                        return fail(location, VerifyReason::CasesUnsorted);
                    }
                    if *case & !ty.mask() != 0 {
                        return fail(location, VerifyReason::CaseOutOfRange { case: *case });
                    }
                    previous = Some(*case);
                    self.check_block_call(inst, *call, false)?;
                }
                self.check_block_call(inst, data.default, false)?;
                self.expect_no_results(inst)
            }
            InstData::Return { args } => {
                if self.use_index != self.use_last_index {
                    return fail(self.at_block(self.use_block), VerifyReason::TerminatorInMiddle { inst });
                }
                let values = body.list(args);
                if values.len() != self.sig.returns.len() {
                    return fail(
                        location,
                        VerifyReason::ArgCount {
                            expected: self.sig.returns.len(),
                            found: values.len(),
                        },
                    );
                }
                for (value, param) in values.iter().zip(&self.sig.returns) {
                    self.expect_type(inst, *value, param.ty)?;
                }
                self.expect_no_results(inst)
            }
            InstData::Unreachable | InstData::Trap => {
                if self.use_index != self.use_last_index {
                    return fail(self.at_block(self.use_block), VerifyReason::TerminatorInMiddle { inst });
                }
                self.expect_no_results(inst)
            }
            InstData::Vector { op, lanes, args } => {
                if !op.legal(lanes) {
                    return fail(location, VerifyReason::TypeInvalid { ty: Type::V128 });
                }
                self.expect_type(inst, args[0], Type::V128)?;
                self.expect_type(inst, args[1], Type::V128)?;
                self.expect_results(inst, &[Type::V128])
            }
            InstData::VectorShift { op, lanes, args } => {
                if !op.legal(lanes) {
                    return fail(location, VerifyReason::TypeInvalid { ty: Type::V128 });
                }
                self.expect_type(inst, args[0], Type::V128)?;
                self.expect_int(inst, args[1])?;
                self.expect_results(inst, &[Type::V128])
            }
            InstData::Splat { lanes, arg } => {
                self.expect_type(inst, arg, lanes.lane())?;
                self.expect_results(inst, &[Type::V128])
            }
            InstData::ExtractLane { lanes, lane, arg } => {
                if u32::from(lane) >= lanes.count() {
                    return fail(location, VerifyReason::CaseOutOfRange { case: u128::from(lane) });
                }
                self.expect_type(inst, arg, Type::V128)?;
                self.expect_results(inst, &[lanes.lane()])
            }
            InstData::InsertLane { lanes, lane, args } => {
                if u32::from(lane) >= lanes.count() {
                    return fail(location, VerifyReason::CaseOutOfRange { case: u128::from(lane) });
                }
                self.expect_type(inst, args[0], Type::V128)?;
                self.expect_type(inst, args[1], lanes.lane())?;
                self.expect_results(inst, &[Type::V128])
            }
            InstData::Shuffle { args, mask } => {
                let Some(bytes) = body.shuffles.get(mask as usize) else {
                    return fail(location, VerifyReason::CaseOutOfRange { case: u128::from(mask) });
                };
                if let Some(byte) = bytes.iter().find(|byte| **byte >= 32) {
                    return fail(location, VerifyReason::CaseOutOfRange { case: u128::from(*byte) });
                }
                self.expect_type(inst, args[0], Type::V128)?;
                self.expect_type(inst, args[1], Type::V128)?;
                self.expect_results(inst, &[Type::V128])
            }
            InstData::Movemask { lanes, arg } => {
                if lanes == crate::vector::Lanes::I16x8 {
                    return fail(location, VerifyReason::TypeInvalid { ty: Type::V128 });
                }
                self.expect_type(inst, arg, Type::V128)?;
                self.expect_results(inst, &[Type::I32])
            }
            InstData::Arm { op, args } => {
                let values = body.list(args);
                if values.len() != op.arity() {
                    return fail(
                        location,
                        VerifyReason::ArgCount {
                            expected: op.arity(),
                            found: values.len(),
                        },
                    );
                }
                let types = op.operand_types();
                for (value, ty) in values.iter().zip(types.iter()) {
                    self.expect_type(inst, *value, *ty)?;
                }
                self.expect_results(inst, &[op.result_type()])
            }
            InstData::X86 { op, imm, args } => {
                let values = body.list(args);
                if values.len() != op.arity() {
                    return fail(
                        location,
                        VerifyReason::ArgCount {
                            expected: op.arity(),
                            found: values.len(),
                        },
                    );
                }
                if !op.takes_imm() && imm != 0 {
                    return fail(location, VerifyReason::CaseOutOfRange { case: u128::from(imm) });
                }
                let types = op.operand_types();
                for (value, ty) in values.iter().zip(types.iter()) {
                    self.expect_type(inst, *value, *ty)?;
                }
                self.expect_results(inst, &[op.result_type()])
            }
            InstData::Invoke {
                callee,
                args,
                normal,
                cleanup,
            } => {
                if self.use_index != self.use_last_index {
                    return fail(self.at_block(self.use_block), VerifyReason::TerminatorInMiddle { inst });
                }
                let returns = self.check_call_args(inst, callee, body.list(args))?;
                self.expect_abi_results(inst, returns)?;
                if self.fast && (normal.index() >= body.block_calls.len() || cleanup.index() >= body.block_calls.len()) {
                    return fail(location, VerifyReason::BlockCallOutOfRange { call: normal });
                }
                let normal_block = body.block_calls[normal.index()].block;
                let cleanup_block = body.block_calls[cleanup.index()].block;
                if normal_block == cleanup_block || (!self.fast && self.scratch.preds(normal_block).len() != 1) {
                    return fail(location, VerifyReason::InvokeNormalShared { block: normal_block });
                }
                self.check_block_call(inst, normal, true)?;
                self.check_block_call_from(inst, cleanup, false, 1)
            }
        }
    }
}
