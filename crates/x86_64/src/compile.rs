use crate::emit::{EmitScratch, Frame, STACK_ALIGN_BYTES, emit_function};
use crate::encode::{Encoder, RelocKind};
use crate::inst::{AluOp, Label};
use crate::lower::{
    ArgLoc, Lower, LowerScratch, Lowered, LoweredFunction, RelocTarget, XMM_COUNT, callee_saved_for, classify_params, classify_returns,
    int_arg_regs_for, unsupported,
};
use crate::minst::{Amode, LANDING_PAD_NONE, MInst};
use crate::minst::{gpr_preg, xmm_preg};
use crate::regs::Gpr;
use crate::regs::{Cond, Width};
use nanorust_codegen::{
    Allocation, Allocator, LocalAllocator, MachFunction, MachInst, MachineEnv, Operand, OperandKind, PReg, PRegSet, Reg, RegClass,
};
use nanorust_ir::{FuncId, Module};
use nanorust_object::unwind::{Action, CallSite, Cfi};

pub const ALLOCATABLE_GPRS: [Gpr; 14] = [
    Gpr::Rax,
    Gpr::Rcx,
    Gpr::Rdx,
    Gpr::Rsi,
    Gpr::Rdi,
    Gpr::R8,
    Gpr::R9,
    Gpr::R10,
    Gpr::R11,
    Gpr::Rbx,
    Gpr::R12,
    Gpr::R13,
    Gpr::R14,
    Gpr::R15,
];
pub const STENCIL_REGISTERS_MIN: usize = 4;
pub const STENCIL_FLOAT_REGISTERS_MIN: usize = 2;
pub const FUNCTION_ALIGN_BYTES: u64 = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CodeReloc {
    pub offset: u32,
    pub kind: RelocKind,
    pub target: RelocTarget,
    pub addend: i64,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct CompiledCode {
    pub code: Vec<u8>,
    pub relocs: Vec<CodeReloc>,
    pub cfi: Vec<(u32, Cfi)>,
    pub call_sites: Vec<CallSite>,
    pub personality: Option<RelocTarget>,
}

pub const PERSONALITY: &str = "rust_eh_personality";

pub fn frameless_env() -> MachineEnv {
    let mut env = machine_env();
    env.order[RegClass::Int.index()].push(gpr_preg(Gpr::Rbp));
    env
}

pub fn machine_env() -> MachineEnv {
    let ints = ALLOCATABLE_GPRS.iter().map(|gpr| gpr_preg(*gpr)).collect();
    let floats = (0..XMM_COUNT).map(xmm_preg).collect();
    let _ = RegClass::Int;
    MachineEnv {
        order: [ints, floats],
        scratch: [None, None],
    }
}

pub fn local_machine_env() -> MachineEnv {
    let ints = ALLOCATABLE_GPRS
        .iter()
        .copied()
        .filter(|&gpr| gpr != Gpr::R11)
        .map(gpr_preg)
        .collect();
    let floats = (0..XMM_COUNT - 1).map(xmm_preg).collect();
    MachineEnv {
        order: [ints, floats],
        scratch: [Some(gpr_preg(Gpr::R11)), Some(xmm_preg(XMM_COUNT - 1))],
    }
}

pub fn local_frameless_env() -> MachineEnv {
    let mut env = local_machine_env();
    env.order[RegClass::Int.index()].push(gpr_preg(Gpr::Rbp));
    env
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    Lowered,
    Allocated,
}

pub struct StencilRewire {
    pub inputs: Vec<PReg>,
    pub outputs: Vec<PReg>,
    pub scratch: Option<PRegSet>,
}

fn rewire_stencil(func: &mut MachFunction<MInst>, module: &Module, id: FuncId, rewire: &StencilRewire) -> Lowered<()> {
    let sig = &module.func(id).sig;
    let params = classify_params(int_arg_regs_for(sig.call_conv), &sig.params)?;
    let mut map: Vec<(PReg, PReg)> = Vec::new();
    for (loc, pin) in params.locs.iter().zip(&rewire.inputs) {
        match *loc {
            ArgLoc::Int(gpr) => map.push((gpr_preg(gpr), *pin)),
            ArgLoc::Float(number) => map.push((xmm_preg(number), *pin)),
            _ => return unsupported("stencil input in an unsupported ABI location"),
        }
    }
    if params.locs.len() != rewire.inputs.len() {
        return unsupported("stencil inputs and parameters differ");
    }
    let returns = classify_returns(&sig.returns)?;
    let mut back: Vec<(PReg, PReg)> = Vec::new();
    if !rewire.outputs.is_empty() && returns.len() != rewire.outputs.len() {
        return unsupported("stencil outputs and returns differ");
    }
    for (loc, pin) in returns.iter().zip(&rewire.outputs) {
        match *loc {
            ArgLoc::Int(gpr) => back.push((gpr_preg(gpr), *pin)),
            ArgLoc::Float(number) => back.push((xmm_preg(number), *pin)),
            _ => return unsupported("stencil output in an unsupported ABI location"),
        }
    }
    let entry = func.blocks[0];
    for index in entry.insts_start..entry.insts_end {
        let MInst::Copy { src, .. } = &mut func.insts[index as usize] else {
            break;
        };
        let Reg::Physical(preg) = *src else {
            break;
        };
        if let Some(&(_, pin)) = map.iter().find(|(from, _)| *from == preg) {
            *src = Reg::Physical(pin);
        }
    }
    if !back.is_empty() {
        for block in &func.blocks {
            let start = block.insts_start as usize;
            let end = block.insts_end as usize;
            for index in start..end {
                if let MInst::Ret { uses } = &mut func.insts[index] {
                    let orig_uses = *uses;
                    let mut renamed = PRegSet::EMPTY;
                    for preg in orig_uses.iter() {
                        let target = back.iter().find(|(from, _)| *from == preg).map_or(preg, |(_, pin)| *pin);
                        renamed.insert(target);
                    }
                    *uses = renamed;
                    let mut at = index;
                    while at > start {
                        at -= 1;
                        let dst = match &mut func.insts[at] {
                            MInst::Copy { dst, .. }
                            | MInst::MovImm { dst, .. }
                            | MInst::Lea {
                                dst,
                                src: Amode::Slot { .. } | Amode::Symbol { .. },
                            }
                            | MInst::Load {
                                dst,
                                src: Amode::Symbol { .. },
                                ..
                            }
                            | MInst::AluImm { op: AluOp::Add, dst, .. } => dst,
                            _ => break,
                        };
                        let Reg::Physical(preg) = *dst else {
                            break;
                        };
                        if !orig_uses.contains(preg) {
                            break;
                        }
                        if let Some(&(_, pin)) = back.iter().find(|(from, _)| *from == preg) {
                            *dst = Reg::Physical(pin);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn reads_flags_minst(inst: &MInst) -> bool {
    matches!(
        inst,
        MInst::Jcc { .. }
            | MInst::Cmov { .. }
            | MInst::CmovMem { .. }
            | MInst::Setcc { .. }
            | MInst::Alu {
                op: AluOp::Adc | AluOp::Sbb,
                ..
            }
            | MInst::AluImm {
                op: AluOp::Adc | AluOp::Sbb,
                ..
            }
            | MInst::AluMem {
                op: AluOp::Adc | AluOp::Sbb,
                ..
            }
            | MInst::AluMemReg {
                op: AluOp::Adc | AluOp::Sbb,
                ..
            }
    )
}

fn flags_dead_from(insts: &[MInst], from: usize, end: usize) -> bool {
    for inst in &insts[from..end] {
        if reads_flags_minst(inst) {
            return false;
        }
        if !inst.preserves_flags() {
            return true;
        }
    }
    true
}

fn inst_touches_vreg(inst: &MInst, vreg: nanorust_codegen::VReg, ops: &mut Vec<Operand>) -> bool {
    ops.clear();
    inst.collect_operands(ops);
    ops.iter().any(|op| op.reg == Reg::Virtual(vreg))
}

#[derive(Default)]
struct PeepholeScratch {
    def_count: Vec<u32>,
    use_count: Vec<u32>,
    vreg_stamp: Vec<u32>,
    vreg_epoch: u32,
    dead_stamp: Vec<u32>,
    dead_epoch: u32,
    ops: Vec<Operand>,
    seen_use: Vec<u32>,
    chain: Vec<usize>,
}

impl PeepholeScratch {
    fn reset(&mut self, vreg_count: usize, inst_count: usize) {
        if self.def_count.len() < vreg_count {
            self.def_count.resize(vreg_count, 0);
            self.use_count.resize(vreg_count, 0);
            self.vreg_stamp.resize(vreg_count, 0);
        }
        self.vreg_epoch = self.vreg_epoch.wrapping_add(1);
        if self.vreg_epoch == 0 {
            self.vreg_stamp.fill(0);
            self.vreg_epoch = 1;
        }
        if self.dead_stamp.len() < inst_count {
            self.dead_stamp.resize(inst_count, 0);
        }
        self.dead_epoch = self.dead_epoch.wrapping_add(1);
        if self.dead_epoch == 0 {
            self.dead_stamp.fill(0);
            self.dead_epoch = 1;
        }
    }

    #[inline]
    fn touch(&mut self, vi: usize) {
        if self.vreg_stamp[vi] != self.vreg_epoch {
            self.vreg_stamp[vi] = self.vreg_epoch;
            self.def_count[vi] = 0;
            self.use_count[vi] = 0;
        }
    }

    #[inline]
    fn defs(&self, vi: usize) -> u32 {
        if self.vreg_stamp[vi] == self.vreg_epoch {
            self.def_count[vi]
        } else {
            0
        }
    }

    #[inline]
    fn uses(&self, vi: usize) -> u32 {
        if self.vreg_stamp[vi] == self.vreg_epoch {
            self.use_count[vi]
        } else {
            0
        }
    }

    #[inline]
    fn is_dead(&self, idx: usize) -> bool {
        self.dead_stamp[idx] == self.dead_epoch
    }

    #[inline]
    fn mark_dead(&mut self, idx: usize) {
        self.dead_stamp[idx] = self.dead_epoch;
    }
}

fn peephole_minst(func: &mut MachFunction<MInst>, ps: &mut PeepholeScratch) {
    let vreg_count = func.vreg_classes.len();
    if vreg_count == 0 || func.insts.is_empty() {
        return;
    }
    ps.reset(vreg_count, func.insts.len());
    for &p in &func.params {
        let vi = p.index();
        ps.touch(vi);
        ps.def_count[vi] = ps.def_count[vi].saturating_add(1);
    }
    for &a in &func.edge_args {
        let vi = a.index();
        ps.touch(vi);
        ps.use_count[vi] = ps.use_count[vi].saturating_add(1);
    }
    for inst in &func.insts {
        ps.ops.clear();
        inst.collect_operands(&mut ps.ops);
        ps.seen_use.clear();
        for k in 0..ps.ops.len() {
            let op = ps.ops[k];
            if let Reg::Virtual(v) = op.reg {
                let vi = v.index();
                ps.touch(vi);
                if op.kind != OperandKind::Use {
                    ps.def_count[vi] = ps.def_count[vi].saturating_add(1);
                }
                if op.kind != OperandKind::Def && !ps.seen_use.contains(&v.0) {
                    ps.seen_use.push(v.0);
                    ps.use_count[vi] = ps.use_count[vi].saturating_add(1);
                }
            }
        }
    }
    let mut any_dead = false;
    for block_idx in 0..func.blocks.len() {
        let start = func.blocks[block_idx].insts_start as usize;
        let end = func.blocks[block_idx].insts_end as usize;
        for i in start..end {
            if ps.is_dead(i) {
                continue;
            }
            match func.insts[i] {
                MInst::Copy { dst, src, .. } if dst == src => {
                    ps.mark_dead(i);
                    any_dead = true;
                }
                MInst::Copy { dst: Reg::Virtual(v), .. }
                | MInst::MovImm { dst: Reg::Virtual(v), .. }
                | MInst::Lea { dst: Reg::Virtual(v), .. }
                | MInst::Lea32 { dst: Reg::Virtual(v), .. }
                | MInst::Extend { dst: Reg::Virtual(v), .. }
                    if ps.uses(v.index()) == 0 =>
                {
                    ps.mark_dead(i);
                    any_dead = true;
                    continue;
                }
                MInst::Copy {
                    class,
                    dst: Reg::Virtual(v1),
                    src: Reg::Virtual(v0),
                } if ps.defs(v1.index()) == 1 && ps.uses(v1.index()) == 1 && i + 1 < end => {
                    if let MInst::Copy {
                        class: c2,
                        src: Reg::Virtual(s2),
                        ..
                    } = func.insts[i + 1]
                        && c2 == class
                        && s2 == v1
                    {
                        if let MInst::Copy { src, .. } = &mut func.insts[i + 1] {
                            *src = Reg::Virtual(v0);
                        }
                        ps.mark_dead(i);
                        any_dead = true;
                    }
                }
                MInst::Setcc {
                    cond,
                    dst: Reg::Virtual(v),
                } => {
                    let vi = v.index();
                    if ps.uses(vi) == 0 {
                        ps.mark_dead(i);
                        any_dead = true;
                        continue;
                    }
                    ps.chain.clear();
                    ps.chain.push(i);
                    let mut cur_v = v;
                    let mut cur_w = Width::W8;
                    let mut cur_cond = cond;
                    let mut seen_defs: u32 = 1;
                    let mut seen_uses: u32 = 0;
                    let mut clobbered_flags = false;
                    let mut j = i + 1;
                    while j < end {
                        if ps.is_dead(j) {
                            j += 1;
                            continue;
                        }
                        let cur_idx = cur_v.index();
                        let cur_final_use = ps.defs(cur_idx) == seen_defs && ps.uses(cur_idx) == seen_uses + 1;
                        let mut invert_cmp = false;
                        match func.insts[j] {
                            MInst::Copy {
                                class: RegClass::Int,
                                dst: Reg::Virtual(d),
                                src: Reg::Virtual(s),
                            } if s == cur_v && cur_final_use => {
                                cur_v = d;
                                seen_defs = 1;
                                seen_uses = 0;
                                ps.chain.push(j);
                                j += 1;
                                continue;
                            }
                            MInst::Extend {
                                signed: false,
                                from: Width::W8,
                                to,
                                dst: Reg::Virtual(d),
                                src: Reg::Virtual(s),
                            } if s == cur_v && cur_final_use => {
                                cur_v = d;
                                cur_w = to;
                                seen_defs = 1;
                                seen_uses = 0;
                                ps.chain.push(j);
                                j += 1;
                                continue;
                            }
                            MInst::AluImm {
                                op: op @ (AluOp::Xor | AluOp::And),
                                width,
                                dst: Reg::Virtual(d),
                                imm: 1,
                            } if d == cur_v
                                && (width == Width::W8 || width == cur_w)
                                && ps.defs(cur_idx) > seen_defs
                                && ps.uses(cur_idx) > seen_uses + 1 =>
                            {
                                seen_defs += 1;
                                seen_uses += 1;
                                if op == AluOp::Xor {
                                    cur_cond = cur_cond.invert();
                                }
                                clobbered_flags = true;
                                ps.chain.push(j);
                                j += 1;
                                continue;
                            }
                            MInst::Test {
                                width,
                                left: Reg::Virtual(l),
                                right: Reg::Virtual(r),
                            } if l == cur_v && r == cur_v && cur_final_use && (width == Width::W8 || width == cur_w) => {}
                            MInst::TestImm {
                                width,
                                left: Reg::Virtual(l),
                                imm: 1,
                            } if l == cur_v && cur_final_use && (width == Width::W8 || width == cur_w) => {}
                            MInst::AluImm {
                                op: AluOp::Cmp,
                                width,
                                dst: Reg::Virtual(d),
                                imm,
                            } if d == cur_v && cur_final_use && (imm == 0 || imm == 1) && (width == Width::W8 || width == cur_w) => {
                                invert_cmp = imm == 1;
                            }
                            _ => {
                                let reads_flags = matches!(
                                    func.insts[j],
                                    MInst::Jcc { .. } | MInst::Cmov { .. } | MInst::CmovMem { .. } | MInst::Setcc { .. }
                                );
                                if func.insts[j].preserves_flags()
                                    && !(clobbered_flags && reads_flags)
                                    && !inst_touches_vreg(&func.insts[j], cur_v, &mut ps.ops)
                                {
                                    j += 1;
                                    continue;
                                }
                                break;
                            }
                        }
                        if j + 1 < end {
                            let eff_cond = if invert_cmp { cur_cond.invert() } else { cur_cond };
                            let flags_ok = flags_dead_from(&func.insts, j + 2, end);
                            let fused = match &mut func.insts[j + 1] {
                                MInst::Jcc { cond: jc, .. } if matches!(*jc, Cond::E | Cond::Ne) => {
                                    *jc = if *jc == Cond::Ne { eff_cond } else { eff_cond.invert() };
                                    true
                                }
                                MInst::Cmov { cond: cc, .. } | MInst::CmovMem { cond: cc, .. }
                                    if matches!(*cc, Cond::E | Cond::Ne) && flags_ok =>
                                {
                                    *cc = if *cc == Cond::Ne { eff_cond } else { eff_cond.invert() };
                                    true
                                }
                                MInst::Setcc { cond: sc, .. } if matches!(*sc, Cond::E | Cond::Ne) && flags_ok => {
                                    *sc = if *sc == Cond::Ne { eff_cond } else { eff_cond.invert() };
                                    true
                                }
                                _ => false,
                            };
                            if fused {
                                for k in 0..ps.chain.len() {
                                    let idx = ps.chain[k];
                                    ps.mark_dead(idx);
                                }
                                ps.mark_dead(j);
                                any_dead = true;
                            }
                        }
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    if !any_dead {
        return;
    }
    let mut write = 0usize;
    for block in &mut func.blocks {
        let old_start = block.insts_start as usize;
        let old_end = block.insts_end as usize;
        block.insts_start = write as u32;
        for read in old_start..old_end {
            if !ps.is_dead(read) {
                if write != read {
                    func.insts[write] = func.insts[read];
                }
                write += 1;
            }
        }
        block.insts_end = write as u32;
    }
    func.insts.truncate(write);
}

fn written_registers(func: &MachFunction<MInst>, allocation: &Allocation, env: &MachineEnv) -> PRegSet {
    let mut writes = PRegSet::EMPTY;
    for (index, inst) in func.insts.iter().enumerate() {
        if allocation.is_remat_dead(index as u32) {
            continue;
        }
        let pregs = allocation.inst_pregs(index as u32);
        if let MInst::Copy { .. } = inst
            && pregs.len() == 2
            && pregs[0] == pregs[1]
        {
            continue;
        }
        let mut cursor = 0usize;
        let mut copy = *inst;
        copy.visit(&mut |_, kind| {
            if kind != nanorust_codegen::OperandKind::Use {
                writes.insert(pregs[cursor]);
            }
            cursor += 1;
        });
        for preg in inst.clobbers().iter() {
            writes.insert(preg);
        }
    }
    let edits = &allocation.edits;
    let mut ei = 0usize;
    while ei < edits.len() {
        let inst = edits[ei].inst;
        let mut end = ei + 1;
        while end < edits.len() && edits[end].inst == inst {
            end += 1;
        }
        let slice = &edits[ei..end];
        let is_branch = matches!(func.insts[inst as usize], MInst::Jmp { .. } | MInst::Jcc { .. });
        let mut k = 0usize;
        while k < slice.len() {
            let e0 = slice[k];
            if is_branch
                && !e0.after
                && e0.stage == nanorust_codegen::regalloc::EDIT_STAGE_EDGE
                && e0.class == RegClass::Int
                && let (nanorust_codegen::Location::Reg(a_p), nanorust_codegen::Location::Reg(tmp_p)) = (e0.from, e0.to)
                && a_p != tmp_p
                && let Some(j1) = ((k + 1)..slice.len()).find(|&j| !slice[j].after)
                && let Some(j2) = ((j1 + 1)..slice.len()).find(|&j| !slice[j].after)
                && slice[j1].stage == nanorust_codegen::regalloc::EDIT_STAGE_EDGE
                && slice[j2].stage == nanorust_codegen::regalloc::EDIT_STAGE_EDGE
                && slice[j1].class == RegClass::Int
                && slice[j2].class == RegClass::Int
                && let (nanorust_codegen::Location::Reg(b_p), nanorust_codegen::Location::Reg(a2_p)) = (slice[j1].from, slice[j1].to)
                && let (nanorust_codegen::Location::Reg(tmp2_p), nanorust_codegen::Location::Reg(b2_p)) = (slice[j2].from, slice[j2].to)
                && a2_p == a_p
                && tmp2_p == tmp_p
                && b2_p == b_p
                && b_p != a_p
                && b_p != tmp_p
                && !allocation.inst_pregs(inst).contains(&tmp_p)
                && !slice[(j2 + 1)..]
                    .iter()
                    .any(|e| !e.after && e.from == nanorust_codegen::Location::Reg(tmp_p))
            {
                writes.insert(a_p);
                writes.insert(b_p);
                for mid in &slice[(k + 1)..j2] {
                    if mid.after
                        && let nanorust_codegen::Location::Reg(preg) = mid.to
                    {
                        writes.insert(preg);
                    }
                }
                k = j2 + 1;
                continue;
            }
            if let nanorust_codegen::Location::Reg(preg) = e0.to {
                writes.insert(preg);
            }
            k += 1;
        }
        ei = end;
    }
    for preg in env.scratch.into_iter().flatten() {
        writes.insert(preg);
    }
    writes
}

const SCRATCH_POOL_CAP_MAX: usize = 4;

struct CompilerSlabs {
    scratch: LowerScratch,
    emit_scratch: EmitScratch,
    peephole_scratch: PeepholeScratch,
    env: MachineEnv,
    env_frameless: MachineEnv,
    local_env: MachineEnv,
    local_env_frameless: MachineEnv,
    allocator: Allocator,
    local_allocator: LocalAllocator,
    allocation: Allocation,
    encoder: Encoder,
    frame: Frame,
}

impl CompilerSlabs {
    fn new() -> CompilerSlabs {
        CompilerSlabs {
            scratch: LowerScratch::default(),
            emit_scratch: EmitScratch::default(),
            peephole_scratch: PeepholeScratch::default(),
            env: machine_env(),
            env_frameless: frameless_env(),
            local_env: local_machine_env(),
            local_env_frameless: local_frameless_env(),
            allocator: Allocator::new(),
            local_allocator: LocalAllocator::new(),
            allocation: Allocation::default(),
            encoder: Encoder::new(),
            frame: Frame::default(),
        }
    }
}

thread_local! {
    static SLAB_POOL: std::cell::RefCell<Vec<CompilerSlabs>> = const { std::cell::RefCell::new(Vec::new()) };
    static LOWER_POOL: std::cell::RefCell<Vec<LowerScratch>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub struct Compiler {
    pub local: bool,
    pub stencil_writes: PRegSet,
    slabs: Option<CompilerSlabs>,
}

impl Drop for Compiler {
    fn drop(&mut self) {
        if let Some(slabs) = self.slabs.take() {
            let _ = SLAB_POOL.try_with(|pool| {
                if let Ok(mut p) = pool.try_borrow_mut()
                    && p.len() < SCRATCH_POOL_CAP_MAX
                {
                    p.push(slabs);
                }
            });
        }
    }
}

impl Default for Compiler {
    fn default() -> Self {
        Compiler::new()
    }
}

impl Compiler {
    pub fn new() -> Compiler {
        let slabs = SLAB_POOL
            .try_with(|pool| pool.try_borrow_mut().ok().and_then(|mut p| p.pop()))
            .ok()
            .flatten()
            .unwrap_or_else(CompilerSlabs::new);
        Compiler {
            local: false,
            stencil_writes: PRegSet::EMPTY,
            slabs: Some(slabs),
        }
    }

    pub fn lower(&self, module: &Module, func: FuncId) -> Lowered<LoweredFunction> {
        let mut scratch = LOWER_POOL
            .try_with(|pool| pool.try_borrow_mut().ok().and_then(|mut p| p.pop()))
            .ok()
            .flatten()
            .unwrap_or_default();
        let result = Lower::new(module, func, &mut scratch, false).and_then(Lower::lower_function);
        let _ = LOWER_POOL.try_with(|pool| {
            if let Ok(mut p) = pool.try_borrow_mut()
                && p.len() < SCRATCH_POOL_CAP_MAX
            {
                p.push(scratch);
            }
        });
        result
    }

    pub fn compile_function(&mut self, module: &Module, func: FuncId) -> Lowered<CompiledCode> {
        self.compile_function_observed(module, func, &mut |_| {})
    }

    pub fn compile_function_observed(&mut self, module: &Module, func: FuncId, observe: &mut dyn FnMut(Phase)) -> Lowered<CompiledCode> {
        self.compile_inner(module, func, observe, None)
    }

    pub fn compile_stencil(&mut self, module: &Module, func: FuncId, slot_markers: &[u32]) -> Lowered<CompiledCode> {
        let rewire = StencilRewire {
            inputs: Vec::new(),
            outputs: Vec::new(),
            scratch: None,
        };
        self.compile_inner(module, func, &mut |_| {}, Some((slot_markers, &rewire)))
    }

    pub fn compile_stencil_rewired(
        &mut self,
        module: &Module,
        func: FuncId,
        slot_markers: &[u32],
        rewire: &StencilRewire,
    ) -> Lowered<CompiledCode> {
        self.compile_inner(module, func, &mut |_| {}, Some((slot_markers, rewire)))
    }

    fn compile_inner(
        &mut self,
        module: &Module,
        func: FuncId,
        observe: &mut dyn FnMut(Phase),
        stencil: Option<(&[u32], &StencilRewire)>,
    ) -> Lowered<CompiledCode> {
        let slot_markers = stencil.map(|(markers, _)| markers);
        let use_local = self.local && stencil.is_none();
        let s = self.slabs.as_mut().expect("compiler slabs");
        s.scratch.allow_tail_calls = stencil.is_none();
        let fast_lower = use_local;
        let mut lowered = Lower::new(module, func, &mut s.scratch, fast_lower)?.lower_function()?;
        observe(Phase::Lowered);
        let mut stencil_env: Option<MachineEnv> = None;
        if let Some((_, rewire)) = stencil {
            rewire_stencil(&mut lowered.func, module, func, rewire)?;
            if let Some(scratch) = rewire.scratch {
                let pinned: Vec<PReg> = rewire.inputs.iter().chain(rewire.outputs.iter()).copied().collect();
                let mut ints: Vec<PReg> = ALLOCATABLE_GPRS
                    .iter()
                    .map(|gpr| gpr_preg(*gpr))
                    .filter(|preg| scratch.contains(*preg))
                    .collect();
                ints.sort_by_key(|preg| pinned.contains(preg));
                let floats: Vec<PReg> = (0..XMM_COUNT).map(xmm_preg).filter(|preg| scratch.contains(*preg)).collect();
                let uses_floats = lowered.func.vreg_classes.contains(&RegClass::Float);
                if uses_floats && floats.len() < STENCIL_FLOAT_REGISTERS_MIN {
                    return unsupported("a pinned float stencil needs STENCIL_FLOAT_REGISTERS_MIN allowed vector registers");
                }
                if ints.len() < STENCIL_REGISTERS_MIN {
                    return unsupported("a pinned stencil needs at least STENCIL_REGISTERS_MIN allowed general registers");
                }
                stencil_env = Some(MachineEnv {
                    order: [ints, floats],
                    scratch: s.env.scratch,
                });
            }
        }
        let mut realigned = lowered.outgoing_align > STACK_ALIGN_BYTES;
        for &(_, align) in &lowered.slots {
            if align > STACK_ALIGN_BYTES {
                realigned = true;
            }
        }
        if !use_local {
            peephole_minst(&mut lowered.func, &mut s.peephole_scratch);
        }
        let reserve_rbp = realigned && !nanorust_sim_core::armed(nanorust_sim_core::Canary::X86RbpUnderFramePointer);
        let env = if reserve_rbp {
            if use_local { &s.local_env } else { &s.env }
        } else if use_local {
            &s.local_env_frameless
        } else {
            &s.env_frameless
        };
        let env = stencil_env.as_ref().unwrap_or(env);
        if use_local {
            s.local_allocator.allocate(&lowered.func, env, &mut s.allocation);
        } else {
            s.allocator.allocate(&lowered.func, env, &mut s.allocation);
        }
        if stencil.is_some() {
            self.stencil_writes = written_registers(&lowered.func, &s.allocation, env);
        }
        observe(Phase::Allocated);
        let func_csr = callee_saved_for(module.func(func).sig.call_conv);
        let leaf = !lowered
            .func
            .insts
            .iter()
            .any(|inst| matches!(inst, MInst::Call { .. } | MInst::TlsGetAddr { .. }));
        if !s.frame.layout_for_func(
            &lowered.slots,
            s.allocation.spill_slots,
            &s.allocation.edits,
            &lowered.func.insts,
            lowered.outgoing_bytes,
            lowered.outgoing_align,
            s.allocation.used,
            leaf,
            slot_markers.is_some(),
            use_local,
            func_csr,
            &mut s.emit_scratch,
        ) {
            s.scratch.reclaim(lowered);
            return unsupported("stack frame larger than FRAME_BYTES_MAX");
        }
        s.frame.preserve_none = module.func(func).sig.call_conv == nanorust_ir::CallConv::PreserveNone;
        if let Some(markers) = slot_markers {
            if !lowered.constants.is_empty() {
                s.scratch.reclaim(lowered);
                return unsupported("stencil needs a vector constant pool");
            }
            if s.allocation.spill_slots > 0 || !s.frame.saved.is_empty() || lowered.outgoing_bytes > 0 || s.frame.frame_pointer {
                s.scratch.reclaim(lowered);
                return unsupported("stencil needs spill slots, callee-saved registers or stack arguments");
            }
            assert!(markers.len() == s.frame.slot_offsets.len(), "one marker per stencil slot");
            s.frame.slot_offsets.copy_from_slice(markers);
            s.frame.frame_bytes = 0;
        }
        s.emit_scratch.stencil = slot_markers.is_some();
        s.emit_scratch.fold_spills = !use_local && slot_markers.is_none();
        s.emit_scratch.fast = use_local;
        s.encoder.clear();
        s.encoder.fast = use_local && slot_markers.is_none();
        s.encoder.reserve_bytes(
            lowered
                .func
                .insts
                .len()
                .saturating_mul(6)
                .saturating_add(s.allocation.edits.len().saturating_mul(5)),
        );
        let cfi_cap = if slot_markers.is_none() && (s.frame.frame_pointer || s.frame.frame_bytes > 0 || !s.frame.saved.is_empty()) {
            3 + s.frame.saved.len() * 2
        } else {
            0
        };
        let mut cfi = Vec::with_capacity(cfi_cap);
        emit_function(&lowered, &s.allocation, &s.frame, &mut s.encoder, &mut cfi, &mut s.emit_scratch);
        let enc_result = if s.encoder.fast {
            s.encoder.finish_fast()
        } else if use_local {
            s.encoder.finish()
        } else {
            s.encoder.finish_optimized()
        };
        if enc_result.is_err() {
            s.scratch.reclaim(lowered);
            return unsupported("function code larger than CODE_BYTES_MAX");
        }
        for entry in &mut cfi {
            entry.0 = s.encoder.final_offset_end(entry.0);
        }
        let mut call_sites: Vec<CallSite> = Vec::new();
        let mut any_landing_pad = false;
        if lowered.has_landing_pads && s.emit_scratch.calls.iter().any(|&(_, _, pad)| pad != LANDING_PAD_NONE) {
            call_sites.reserve(s.emit_scratch.calls.len());
            for &(start, end, pad) in &s.emit_scratch.calls {
                let start = s.encoder.final_offset(start);
                let end = s.encoder.final_offset_end(end);
                let landing_pad = if pad == LANDING_PAD_NONE {
                    None
                } else {
                    any_landing_pad = true;
                    let resolved = s.emit_scratch.forward_of(pad);
                    Some(s.encoder.label_offset(Label(resolved)))
                };
                let action = if landing_pad.is_none() {
                    Action::Cleanup
                } else if lowered.catch_pads.binary_search(&pad).is_ok() {
                    Action::CatchAll
                } else {
                    Action::Cleanup
                };
                if let Some(last) = call_sites.last_mut()
                    && last.landing_pad == landing_pad
                    && last.action == action
                    && start >= last.start + last.length
                {
                    last.length = end - last.start;
                    continue;
                }
                call_sites.push(CallSite {
                    start,
                    length: end - start,
                    landing_pad,
                    action,
                });
            }
            if !any_landing_pad {
                call_sites.clear();
            }
        }
        let relocs = s
            .encoder
            .relocs
            .iter()
            .map(|reloc| CodeReloc {
                offset: reloc.offset,
                kind: reloc.kind,
                target: lowered.symbols[reloc.symbol.0 as usize],
                addend: reloc.addend,
            })
            .collect();
        let personality = any_landing_pad;
        s.scratch.reclaim(lowered);
        Ok(CompiledCode {
            code: s.encoder.bytes.clone(),
            relocs,
            cfi,
            call_sites,
            personality: if personality {
                Some(RelocTarget::Extern(PERSONALITY))
            } else {
                None
            },
        })
    }
}

pub fn object_reloc_kind(kind: RelocKind) -> nanorust_object::RelocKind {
    match kind {
        RelocKind::Pc32 => nanorust_object::RelocKind::Pc32,
        RelocKind::Plt32 => nanorust_object::RelocKind::X86Plt32,
        RelocKind::GotPcRel => nanorust_object::RelocKind::X86GotPcRel,
        RelocKind::GotPcRelX => nanorust_object::RelocKind::X86GotPcRelX,
        RelocKind::RexGotPcRelX => nanorust_object::RelocKind::X86RexGotPcRelX,
        RelocKind::TlsGd => nanorust_object::RelocKind::X86TlsGd,
    }
}

thread_local! {
    static COMPILER: std::cell::RefCell<Compiler> = std::cell::RefCell::new(Compiler::new());
}

pub fn compile_function(module: &Module, func: FuncId) -> Lowered<CompiledCode> {
    COMPILER.with(|compiler| compiler.borrow_mut().compile_function(module, func))
}
