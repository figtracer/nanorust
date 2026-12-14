use crate::inst::{VexBroadcastOp, VexPackedImmOp, VexPackedOp, VexShiftImmOp, VexShuffleImmOp};
use crate::lower::{Lower, Lowered, Vals};
use crate::minst::{Amode, MInst};
use crate::packed::MovmskOp;
use crate::regs::{Cond, Width};
use nanorust_codegen::{Reg, RegClass, VReg};
use nanorust_ir::{
    BinaryOp, Block, BlockCall, Inst, InstData, Lanes, MemFlags, Type, Value, ValueDef, VectorOp, VectorShiftOp, X86Op, features,
};
use std::collections::BTreeMap;

pub const PAIR_NONE: u32 = u32::MAX;
const LOOKAHEAD_MAX: usize = 32;

fn virt(reg: VReg) -> Reg {
    Reg::Virtual(reg)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PairOperand {
    Pair(u32),
    Broadcast(Value),
    Assemble(Value, Value),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PairKind {
    Load32 {
        addr: Value,
        offset: i32,
        lo_inst: Inst,
        hi_inst: Inst,
    },
    Load32I64x4 {
        addr: Value,
        offset: i32,
        emit_at: Inst,
    },
    Broadcast {
        v: Value,
    },
    Binary {
        op: VexPackedOp,
        lhs: PairOperand,
        rhs: PairOperand,
        commutative: bool,
        folded_load: Option<u32>,
    },
    ShiftImm {
        op: VexShiftImmOp,
        src: PairOperand,
        imm: u8,
    },
    ShiftReg {
        op: VexPackedOp,
        src: PairOperand,
        count: Value,
    },
    PackedImm {
        op: VexPackedImmOp,
        lhs: PairOperand,
        rhs: PairOperand,
        imm: u8,
    },
    ShuffleImm {
        op: VexShuffleImmOp,
        src: PairOperand,
        imm: u8,
    },
    ShuffleBytes {
        src: PairOperand,
        mask: u128,
    },
    Pblendvb {
        a: PairOperand,
        b: PairOperand,
        mask: PairOperand,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct YmmPair {
    pub lo: Value,
    pub hi: Value,
    pub kind: PairKind,
    pub hi_needs_extract: bool,
    pub folded_away: bool,
    pub reg: Option<VReg>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InstAction {
    Normal,
    Skip,
    EmitPair(u32),
    EmitBroadcast {
        pair_idx: u32,
        skip_scalar_def: bool,
    },
    EmitMovemask {
        op: MovmskOp,
        pair_idx: u32,
    },
    EmitStore32 {
        addr: Value,
        offset: i32,
        src: PairOperand,
    },
    EmitSplitBrif {
        op: MovmskOp,
        pair_idx: u32,
        hit_dest: BlockCall,
        miss_dest: BlockCall,
    },
    EmitI64PairBind {
        block: Block,
        slot_idx: u32,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct I64PairParam {
    pub p0_idx: u32,
    pub p1_idx: u32,
    pub vec_val: Value,
    pub vreg: VReg,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct V128PairParam {
    pub lo_idx: u32,
    pub hi_idx: u32,
    pub pair_idx: u32,
}

#[derive(Default)]
pub struct Avx2Plan {
    pub active: bool,
    pub pairs: Vec<YmmPair>,
    pub pair_lookup: BTreeMap<(u32, u32), u32>,
    pub value_pair: Vec<(u32, u8)>,
    pub inst_action: Vec<InstAction>,
    pub block_skip: Vec<bool>,
    pub i64_pair_params: Vec<Vec<I64PairParam>>,
    pub v128_pair_params: Vec<Vec<V128PairParam>>,
    pub i64_param_skip: Vec<Vec<bool>>,
    pub v128_param_skip: Vec<Vec<bool>>,
    pub i64_edge_vec: BTreeMap<(u32, u32), Value>,
    pub v128_edge_pair: BTreeMap<(u32, u32), PairOperand>,
}

impl Avx2Plan {
    pub fn clear(&mut self) {
        self.active = false;
        self.pairs.clear();
        self.pair_lookup.clear();
        self.value_pair.clear();
        self.inst_action.clear();
        self.block_skip.clear();
        self.i64_pair_params.clear();
        self.v128_pair_params.clear();
        self.i64_param_skip.clear();
        self.v128_param_skip.clear();
        self.i64_edge_vec.clear();
        self.v128_edge_pair.clear();
    }

    pub fn is_block_skipped(&self, block: Block) -> bool {
        self.active && self.block_skip.get(block.index()).copied().unwrap_or(false)
    }

    pub fn lookup_pair(&self, lo: Value, hi: Value) -> Option<u32> {
        self.pair_lookup.get(&(lo.0, hi.0)).copied()
    }
}

fn has_memory_effect(data: &InstData) -> bool {
    match *data {
        InstData::Load { flags, .. } => flags.volatile,
        InstData::Store { .. }
        | InstData::Call { .. }
        | InstData::TailCall { .. }
        | InstData::Invoke { .. }
        | InstData::Memcpy { .. }
        | InstData::Memmove { .. }
        | InstData::Memset { .. }
        | InstData::AtomicLoad { .. }
        | InstData::AtomicStore { .. }
        | InstData::AtomicRmw { .. }
        | InstData::AtomicCas { .. }
        | InstData::Fence { .. } => true,
        _ => false,
    }
}

fn is_pure_x86_call(module: &nanorust_ir::Module, data: &InstData) -> bool {
    if let InstData::Call {
        callee: nanorust_ir::Callee::Direct(func),
        ..
    } = *data
    {
        let name = module.func(func).name.as_str();
        return matches!(
            name,
            "__nanorust_x86_pmaddubsw" | "__nanorust_x86_vptestz256" | "__nanorust_x86_vptestc256" | "__nanorust_x86_vptestnzc256"
        );
    }
    false
}

fn has_mem_barrier(module: &nanorust_ir::Module, data: &InstData) -> bool {
    has_memory_effect(data) && !is_pure_x86_call(module, data)
}

fn map_vector_op(op: VectorOp, lanes: Lanes) -> Option<(VexPackedOp, bool)> {
    use VexPackedOp as V;
    match (op, lanes) {
        (VectorOp::And, _) => Some((V::Vpand, true)),
        (VectorOp::Or, _) => Some((V::Vpor, true)),
        (VectorOp::Xor, _) => Some((V::Vpxor, true)),
        (VectorOp::AndNot, _) => Some((V::Vpandn, false)),
        (VectorOp::Add, Lanes::I8x16) => Some((V::Vpaddb, true)),
        (VectorOp::Add, Lanes::I16x8) => Some((V::Vpaddw, true)),
        (VectorOp::Add, Lanes::I32x4) => Some((V::Vpaddd, true)),
        (VectorOp::Add, Lanes::I64x2) => Some((V::Vpaddq, true)),
        (VectorOp::Add, Lanes::F32x4) => Some((V::Vaddps, true)),
        (VectorOp::Add, Lanes::F64x2) => Some((V::Vaddpd, true)),
        (VectorOp::Sub, Lanes::I8x16) => Some((V::Vpsubb, false)),
        (VectorOp::Sub, Lanes::I16x8) => Some((V::Vpsubw, false)),
        (VectorOp::Sub, Lanes::I32x4) => Some((V::Vpsubd, false)),
        (VectorOp::Sub, Lanes::I64x2) => Some((V::Vpsubq, false)),
        (VectorOp::Sub, Lanes::F32x4) => Some((V::Vsubps, false)),
        (VectorOp::Sub, Lanes::F64x2) => Some((V::Vsubpd, false)),
        (VectorOp::Mul, Lanes::I16x8) => Some((V::Vpmullw, true)),
        (VectorOp::Mul, Lanes::I32x4) => Some((V::Vpmulld, true)),
        (VectorOp::Mul, Lanes::F32x4) => Some((V::Vmulps, true)),
        (VectorOp::Mul, Lanes::F64x2) => Some((V::Vmulpd, true)),
        (VectorOp::Div, Lanes::F32x4) => Some((V::Vdivps, false)),
        (VectorOp::Div, Lanes::F64x2) => Some((V::Vdivpd, false)),
        (VectorOp::FMin, Lanes::F32x4) => Some((V::Vminps, false)),
        (VectorOp::FMin, Lanes::F64x2) => Some((V::Vminpd, false)),
        (VectorOp::FMax, Lanes::F32x4) => Some((V::Vmaxps, false)),
        (VectorOp::FMax, Lanes::F64x2) => Some((V::Vmaxpd, false)),
        (VectorOp::CmpEq, Lanes::I8x16) => Some((V::Vpcmpeqb, true)),
        (VectorOp::CmpEq, Lanes::I16x8) => Some((V::Vpcmpeqw, true)),
        (VectorOp::CmpEq, Lanes::I32x4) => Some((V::Vpcmpeqd, true)),
        (VectorOp::CmpEq, Lanes::I64x2) => Some((V::Vpcmpeqq, true)),
        (VectorOp::CmpGtS, Lanes::I8x16) => Some((V::Vpcmpgtb, false)),
        (VectorOp::CmpGtS, Lanes::I16x8) => Some((V::Vpcmpgtw, false)),
        (VectorOp::CmpGtS, Lanes::I32x4) => Some((V::Vpcmpgtd, false)),
        (VectorOp::CmpGtS, Lanes::I64x2) => Some((V::Vpcmpgtq, false)),
        (VectorOp::MinS, Lanes::I8x16) => Some((V::Vpminsb, true)),
        (VectorOp::MaxS, Lanes::I8x16) => Some((V::Vpmaxsb, true)),
        (VectorOp::MinU, Lanes::I8x16) => Some((V::Vpminub, true)),
        (VectorOp::MaxU, Lanes::I8x16) => Some((V::Vpmaxub, true)),
        (VectorOp::MinS, Lanes::I16x8) => Some((V::Vpminsw, true)),
        (VectorOp::MaxS, Lanes::I16x8) => Some((V::Vpmaxsw, true)),
        (VectorOp::MinU, Lanes::I16x8) => Some((V::Vpminuw, true)),
        (VectorOp::MaxU, Lanes::I16x8) => Some((V::Vpmaxuw, true)),
        (VectorOp::MinS, Lanes::I32x4) => Some((V::Vpminsd, true)),
        (VectorOp::MaxS, Lanes::I32x4) => Some((V::Vpmaxsd, true)),
        (VectorOp::MinU, Lanes::I32x4) => Some((V::Vpminud, true)),
        (VectorOp::MaxU, Lanes::I32x4) => Some((V::Vpmaxud, true)),
        (VectorOp::AvgU, Lanes::I8x16) => Some((V::Vpavgb, true)),
        (VectorOp::AvgU, Lanes::I16x8) => Some((V::Vpavgw, true)),
        (VectorOp::AddSatS, Lanes::I8x16) => Some((V::Vpaddsb, true)),
        (VectorOp::AddSatS, Lanes::I16x8) => Some((V::Vpaddsw, true)),
        (VectorOp::AddSatU, Lanes::I8x16) => Some((V::Vpaddusb, true)),
        (VectorOp::AddSatU, Lanes::I16x8) => Some((V::Vpaddusw, true)),
        (VectorOp::SubSatS, Lanes::I8x16) => Some((V::Vpsubsb, false)),
        (VectorOp::SubSatS, Lanes::I16x8) => Some((V::Vpsubsw, false)),
        (VectorOp::SubSatU, Lanes::I8x16) => Some((V::Vpsubusb, false)),
        (VectorOp::SubSatU, Lanes::I16x8) => Some((V::Vpsubusw, false)),
        (VectorOp::MulHiS, Lanes::I16x8) => Some((V::Vpmulhw, true)),
        (VectorOp::MulHiU, Lanes::I16x8) => Some((V::Vpmulhuw, true)),
        (VectorOp::PackS, Lanes::I16x8) => Some((V::Vpacksswb, false)),
        (VectorOp::PackS, Lanes::I32x4) => Some((V::Vpackssdw, false)),
        (VectorOp::PackU, Lanes::I16x8) => Some((V::Vpackuswb, false)),
        (VectorOp::PackU, Lanes::I32x4) => Some((V::Vpackusdw, false)),
        (VectorOp::UnpackLo, Lanes::I8x16) => Some((V::Vpunpcklbw, false)),
        (VectorOp::UnpackLo, Lanes::I16x8) => Some((V::Vpunpcklwd, false)),
        (VectorOp::UnpackLo, Lanes::I32x4 | Lanes::F32x4) => Some((V::Vpunpckldq, false)),
        (VectorOp::UnpackLo, Lanes::I64x2 | Lanes::F64x2) => Some((V::Vpunpcklqdq, false)),
        (VectorOp::UnpackHi, Lanes::I8x16) => Some((V::Vpunpckhbw, false)),
        (VectorOp::UnpackHi, Lanes::I16x8) => Some((V::Vpunpckhwd, false)),
        (VectorOp::UnpackHi, Lanes::I32x4 | Lanes::F32x4) => Some((V::Vpunpckhdq, false)),
        (VectorOp::UnpackHi, Lanes::I64x2 | Lanes::F64x2) => Some((V::Vpunpckhqdq, false)),
        _ => None,
    }
}

fn map_shift_imm_op(op: VectorShiftOp, lanes: Lanes) -> Option<VexShiftImmOp> {
    match (op, lanes) {
        (VectorShiftOp::Shl, Lanes::I16x8) => Some(VexShiftImmOp::Vpsllw),
        (VectorShiftOp::Shl, Lanes::I32x4) => Some(VexShiftImmOp::Vpslld),
        (VectorShiftOp::Shl, Lanes::I64x2) => Some(VexShiftImmOp::Vpsllq),
        (VectorShiftOp::ShrU, Lanes::I16x8) => Some(VexShiftImmOp::Vpsrlw),
        (VectorShiftOp::ShrU, Lanes::I32x4) => Some(VexShiftImmOp::Vpsrld),
        (VectorShiftOp::ShrU, Lanes::I64x2) => Some(VexShiftImmOp::Vpsrlq),
        (VectorShiftOp::ShrS, Lanes::I16x8) => Some(VexShiftImmOp::Vpsraw),
        (VectorShiftOp::ShrS, Lanes::I32x4) => Some(VexShiftImmOp::Vpsrad),
        _ => None,
    }
}

fn map_shift_reg_op(op: VectorShiftOp, lanes: Lanes) -> Option<VexPackedOp> {
    match (op, lanes) {
        (VectorShiftOp::Shl, Lanes::I16x8) => Some(VexPackedOp::Vpsllw),
        (VectorShiftOp::Shl, Lanes::I32x4) => Some(VexPackedOp::Vpslld),
        (VectorShiftOp::Shl, Lanes::I64x2) => Some(VexPackedOp::Vpsllq),
        (VectorShiftOp::ShrU, Lanes::I16x8) => Some(VexPackedOp::Vpsrlw),
        (VectorShiftOp::ShrU, Lanes::I32x4) => Some(VexPackedOp::Vpsrld),
        (VectorShiftOp::ShrU, Lanes::I64x2) => Some(VexPackedOp::Vpsrlq),
        (VectorShiftOp::ShrS, Lanes::I16x8) => Some(VexPackedOp::Vpsraw),
        (VectorShiftOp::ShrS, Lanes::I32x4) => Some(VexPackedOp::Vpsrad),
        _ => None,
    }
}

fn movemask_op(lanes: Lanes) -> Option<(MovmskOp, u32)> {
    match lanes {
        Lanes::I8x16 => Some((MovmskOp::Pmovmskb, 16)),
        Lanes::F32x4 => Some((MovmskOp::Movmskps, 4)),
        Lanes::F64x2 => Some((MovmskOp::Movmskpd, 2)),
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum ShufflePlan {
    Palignr { first_is_b: bool, imm: u8 },
    Psrldq { from_b: bool, imm: u8 },
    Pslldq { from_b: bool, imm: u8 },
    Pshufd { from_b: bool, imm: u8 },
    Unpack { op: VexPackedOp, swap: bool },
    Pblendw { imm: u8 },
    Pshufb { from_b: bool, mask: u128 },
}

fn classify_shuffle(bytes: &[u8; 16], a_is_zero: bool, b_is_zero: bool) -> Option<ShufflePlan> {
    let all_a = bytes.iter().all(|&s| s < 16);
    let all_b = bytes.iter().all(|&s| s >= 16);
    if all_a || all_b {
        let base = if all_a { 0u8 } else { 16u8 };
        let from_b = all_b;
        let mut dwords_ok = true;
        let mut imm = 0u8;
        for lane in 0..4usize {
            let start = bytes[lane * 4] - base;
            if start % 4 != 0
                || bytes[lane * 4 + 1] - base != start + 1
                || bytes[lane * 4 + 2] - base != start + 2
                || bytes[lane * 4 + 3] - base != start + 3
            {
                dwords_ok = false;
                break;
            }
            imm |= (start / 4) << (lane * 2);
        }
        if dwords_ok {
            return Some(ShufflePlan::Pshufd { from_b, imm });
        }
        let mut mask_bytes = [0u8; 16];
        for i in 0..16 {
            mask_bytes[i] = bytes[i] - base;
        }
        return Some(ShufflePlan::Pshufb {
            from_b,
            mask: u128::from_le_bytes(mask_bytes),
        });
    }
    if b_is_zero {
        let k = bytes[0];
        if k > 0
            && k < 16
            && (0..16usize).all(|i| {
                if i < (16 - k as usize) {
                    bytes[i] == k + i as u8
                } else {
                    bytes[i] >= 16
                }
            })
        {
            return Some(ShufflePlan::Psrldq { from_b: false, imm: k });
        }
        let mut zeros = 0usize;
        while zeros < 16 && bytes[zeros] >= 16 {
            zeros += 1;
        }
        if zeros > 0 && zeros < 16 && (zeros..16).all(|i| bytes[i] == (i - zeros) as u8) {
            return Some(ShufflePlan::Pslldq {
                from_b: false,
                imm: zeros as u8,
            });
        }
    }
    if a_is_zero {
        let k = bytes[0].saturating_sub(16);
        if bytes[0] >= 16
            && k > 0
            && k < 16
            && (0..16usize).all(|i| {
                if i < (16 - k as usize) {
                    bytes[i] == 16 + k + i as u8
                } else {
                    bytes[i] < 16
                }
            })
        {
            return Some(ShufflePlan::Psrldq { from_b: true, imm: k });
        }
        let mut zeros = 0usize;
        while zeros < 16 && bytes[zeros] < 16 {
            zeros += 1;
        }
        if zeros > 0 && zeros < 16 && (zeros..16).all(|i| bytes[i] == 16 + (i - zeros) as u8) {
            return Some(ShufflePlan::Pslldq {
                from_b: true,
                imm: zeros as u8,
            });
        }
    }
    if bytes == &[0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23] {
        return Some(ShufflePlan::Unpack {
            op: VexPackedOp::Vpunpcklbw,
            swap: false,
        });
    }
    if bytes == &[16, 0, 17, 1, 18, 2, 19, 3, 20, 4, 21, 5, 22, 6, 23, 7] {
        return Some(ShufflePlan::Unpack {
            op: VexPackedOp::Vpunpcklbw,
            swap: true,
        });
    }
    if bytes == &[8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31] {
        return Some(ShufflePlan::Unpack {
            op: VexPackedOp::Vpunpckhbw,
            swap: false,
        });
    }
    if bytes == &[24, 8, 25, 9, 26, 10, 27, 11, 28, 12, 29, 13, 30, 14, 31, 15] {
        return Some(ShufflePlan::Unpack {
            op: VexPackedOp::Vpunpckhbw,
            swap: true,
        });
    }
    if bytes == &[0, 1, 16, 17, 2, 3, 18, 19, 4, 5, 20, 21, 6, 7, 22, 23] {
        return Some(ShufflePlan::Unpack {
            op: VexPackedOp::Vpunpcklwd,
            swap: false,
        });
    }
    if bytes == &[8, 9, 24, 25, 10, 11, 26, 27, 12, 13, 28, 29, 14, 15, 30, 31] {
        return Some(ShufflePlan::Unpack {
            op: VexPackedOp::Vpunpckhwd,
            swap: false,
        });
    }
    if bytes == &[0, 1, 2, 3, 16, 17, 18, 19, 4, 5, 6, 7, 20, 21, 22, 23] {
        return Some(ShufflePlan::Unpack {
            op: VexPackedOp::Vpunpckldq,
            swap: false,
        });
    }
    if bytes == &[8, 9, 10, 11, 24, 25, 26, 27, 12, 13, 14, 15, 28, 29, 30, 31] {
        return Some(ShufflePlan::Unpack {
            op: VexPackedOp::Vpunpckhdq,
            swap: false,
        });
    }
    if bytes == &[0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 23] {
        return Some(ShufflePlan::Unpack {
            op: VexPackedOp::Vpunpcklqdq,
            swap: false,
        });
    }
    if bytes == &[8, 9, 10, 11, 12, 13, 14, 15, 24, 25, 26, 27, 28, 29, 30, 31] {
        return Some(ShufflePlan::Unpack {
            op: VexPackedOp::Vpunpckhqdq,
            swap: false,
        });
    }
    let start = bytes[0];
    if start > 0 && start < 16 && bytes.iter().enumerate().all(|(i, &s)| s == start + i as u8) {
        return Some(ShufflePlan::Palignr {
            first_is_b: true,
            imm: start,
        });
    }
    if start > 16
        && start < 32
        && bytes.iter().enumerate().all(|(i, &s)| {
            let off = (start - 16) + i as u8;
            s == if off < 16 { 16 + off } else { off - 16 }
        })
    {
        return Some(ShufflePlan::Palignr {
            first_is_b: false,
            imm: start - 16,
        });
    }
    let mut blend_mask = 0u8;
    let mut words_ok = true;
    for word in 0..8usize {
        let lo = bytes[word * 2];
        let hi = bytes[word * 2 + 1];
        if lo == (word * 2) as u8 && hi == (word * 2 + 1) as u8 {
            continue;
        }
        if lo == 16 + (word * 2) as u8 && hi == 16 + (word * 2 + 1) as u8 {
            blend_mask |= 1 << word;
            continue;
        }
        words_ok = false;
        break;
    }
    if words_ok {
        return Some(ShufflePlan::Pblendw { imm: blend_mask });
    }
    None
}

impl Lower<'_> {
    fn is_zero_v128(&self, v: Value) -> bool {
        let v = self.body.resolve(v);
        match self.defining(v) {
            Some(InstData::Iconst { ty: Type::V128, imm: 0 }) => true,
            Some(InstData::Splat { arg, .. }) => self.const_of(*arg) == Some(0),
            Some(InstData::InsertLane {
                lanes: Lanes::I64x2,
                lane: 1,
                args,
            }) => self.is_zero_v128(args[0]) && self.const_of(args[1]) == Some(0),
            _ => false,
        }
    }

    fn is_all_ones_v128(&self, v: Value) -> bool {
        let v = self.body.resolve(v);
        match self.defining(v) {
            Some(InstData::Iconst {
                ty: Type::V128,
                imm: u128::MAX,
            }) => true,
            Some(InstData::Splat { lanes, arg }) => {
                let mask = lanes.lane().mask();
                self.const_of(*arg).is_some_and(|c| (c & mask) == mask)
            }
            _ => false,
        }
    }

    fn decode_i64x2_build(&self, inst: Inst) -> Option<(Inst, Value, Value)> {
        let InstData::InsertLane {
            lanes: Lanes::I64x2,
            lane: 1,
            args,
        } = self.body.insts[inst.index()]
        else {
            return None;
        };
        let splat_val = self.body.resolve(args[0]);
        let hi_val = self.body.resolve(args[1]);
        let ValueDef::Result(splat_inst, 0) = self.body.values[splat_val.index()].def else {
            return None;
        };
        let InstData::Splat {
            lanes: Lanes::I64x2,
            arg: lo_arg,
        } = self.body.insts[splat_inst.index()]
        else {
            return None;
        };
        Some((splat_inst, self.body.resolve(lo_arg), hi_val))
    }

    fn decode_load_i64(&self, val: Value) -> Option<(Inst, Value, i32)> {
        let val = self.body.resolve(val);
        let ValueDef::Result(inst, 0) = self.body.values[val.index()].def else {
            return None;
        };
        let InstData::Load {
            ty: Type::I64,
            flags: MemFlags { volatile: false, .. },
            offset,
            addr,
        } = self.body.insts[inst.index()]
        else {
            return None;
        };
        Some((inst, self.body.resolve(addr), offset))
    }

    fn decode_extract_i64(&self, val: Value, want_lane: u8) -> Option<(Inst, Value)> {
        let val = self.body.resolve(val);
        let ValueDef::Result(inst, 0) = self.body.values[val.index()].def else {
            return None;
        };
        let InstData::ExtractLane {
            lanes: Lanes::I64x2,
            lane,
            arg,
        } = self.body.insts[inst.index()]
        else {
            return None;
        };
        if lane != want_lane {
            return None;
        }
        Some((inst, self.body.resolve(arg)))
    }

    pub fn build_avx2_plan(&mut self) {
        self.s.avx2.clear();
        if (self.features & features::AVX2) != features::AVX2 {
            return;
        }
        let body = self.body;
        let has_v128 = body.values.iter().any(|v| v.ty == Type::V128);
        if !has_v128 {
            return;
        }

        let num_values = body.values.len();
        let num_insts = body.insts.len();
        let num_blocks = body.blocks.len();

        let mut inst_block: Vec<u32> = vec![u32::MAX; num_insts];
        let mut inst_pos: Vec<u32> = vec![0; num_insts];
        for &block in &body.layout {
            let bi = block.index() as u32;
            for (pos, &inst) in body.blocks[block.index()].insts.iter().enumerate() {
                inst_block[inst.index()] = bi;
                inst_pos[inst.index()] = pos as u32;
            }
        }

        let mut plan = std::mem::take(&mut self.s.avx2);
        plan.value_pair.resize(num_values, (PAIR_NONE, 0));
        plan.inst_action.resize(num_insts, InstAction::Normal);
        plan.block_skip.resize(num_blocks, false);
        plan.i64_pair_params.resize_with(num_blocks, Vec::new);
        plan.v128_pair_params.resize_with(num_blocks, Vec::new);
        plan.i64_param_skip.resize_with(num_blocks, Vec::new);
        plan.v128_param_skip.resize_with(num_blocks, Vec::new);

        let mut i64_param_pair_owner: Vec<Option<(Block, usize)>> = vec![None; num_values];
        if !self.fast {
            let mut incoming_calls: Vec<Vec<BlockCall>> = vec![Vec::new(); num_blocks];
            for &block in &body.layout {
                if let Some(term) = body.terminator(block) {
                    body.for_each_successor(term, |call| {
                        let target = body.block_call(call).block;
                        incoming_calls[target.index()].push(call);
                    });
                }
            }
            for &block in &body.layout {
                let bi = block.index();
                let params = body.block_params(block);
                if params.len() < 2 || self.s.incoming[bi] <= 1 {
                    continue;
                }
                plan.i64_param_skip[bi].resize(params.len(), false);
                let mut used_param = vec![false; params.len()];
                let mut p_idx = 0usize;
                while p_idx + 1 < params.len() {
                    let p0 = body.resolve(params[p_idx]);
                    let p1 = body.resolve(params[p_idx + 1]);
                    if used_param[p_idx]
                        || used_param[p_idx + 1]
                        || body.value_type(p0) != Type::I64
                        || body.value_type(p1) != Type::I64
                        || self.s.use_counts[p0.index()] != 1
                        || self.s.use_counts[p1.index()] != 1
                    {
                        p_idx += 1;
                        continue;
                    }
                    let mut found_build: Option<(Inst, Inst, Value)> = None;
                    for &b_scan in &body.layout {
                        for &inst in &body.blocks[b_scan.index()].insts {
                            if let Some((splat_inst, lo_v, hi_v)) = self.decode_i64x2_build(inst)
                                && lo_v == p0
                                && hi_v == p1
                            {
                                let splat_val = body.inst_results(splat_inst)[0];
                                if self.s.use_counts[splat_val.index()] == 1 {
                                    found_build = Some((splat_inst, inst, body.inst_results(inst)[0]));
                                }
                            }
                        }
                    }
                    let Some((splat_inst, insert_inst, vec_val)) = found_build else {
                        p_idx += 1;
                        continue;
                    };
                    let calls = &incoming_calls[bi];
                    if calls.is_empty() {
                        p_idx += 1;
                        continue;
                    }
                    let mut edge_vecs: Vec<(BlockCall, Inst, Inst, Value)> = Vec::with_capacity(calls.len());
                    let mut all_ok = true;
                    for &call in calls {
                        let args = body.block_call_args(call);
                        if p_idx + 1 >= args.len() {
                            all_ok = false;
                            break;
                        }
                        if let (Some((e0_inst, v0)), Some((e1_inst, v1))) =
                            (self.decode_extract_i64(args[p_idx], 0), self.decode_extract_i64(args[p_idx + 1], 1))
                            && v0 == v1
                        {
                            edge_vecs.push((call, e0_inst, e1_inst, v0));
                        } else {
                            all_ok = false;
                            break;
                        }
                    }
                    if !all_ok {
                        p_idx += 1;
                        continue;
                    }
                    let slot_idx = plan.i64_pair_params[bi].len();
                    let vreg = self.s.func.vreg(RegClass::Float);
                    plan.i64_pair_params[bi].push(I64PairParam {
                        p0_idx: p_idx as u32,
                        p1_idx: (p_idx + 1) as u32,
                        vec_val,
                        vreg,
                    });
                    plan.i64_param_skip[bi][p_idx + 1] = true;
                    used_param[p_idx] = true;
                    used_param[p_idx + 1] = true;
                    i64_param_pair_owner[p0.index()] = Some((block, slot_idx));
                    i64_param_pair_owner[p1.index()] = Some((block, slot_idx));
                    plan.inst_action[splat_inst.index()] = InstAction::Skip;
                    plan.inst_action[insert_inst.index()] = InstAction::EmitI64PairBind {
                        block,
                        slot_idx: slot_idx as u32,
                    };
                    for (call, e0_inst, e1_inst, src_v) in edge_vecs {
                        plan.i64_edge_vec.insert((call.0, p_idx as u32), src_v);
                        let e0_val = body.inst_results(e0_inst)[0];
                        let e1_val = body.inst_results(e1_inst)[0];
                        if self.s.use_counts[e0_val.index()] == 1 {
                            plan.inst_action[e0_inst.index()] = InstAction::Skip;
                        }
                        if self.s.use_counts[e1_val.index()] == 1 {
                            plan.inst_action[e1_inst.index()] = InstAction::Skip;
                        }
                    }
                    p_idx += 2;
                }
            }
        }

        let mut broadcast_needed: Vec<Value> = Vec::new();
        let register_pair = |plan: &mut Avx2Plan, lo: Value, hi: Value, kind: PairKind| -> u32 {
            let lo = body.resolve(lo);
            let hi = body.resolve(hi);
            let idx = plan.pairs.len() as u32;
            plan.pairs.push(YmmPair {
                lo,
                hi,
                kind,
                hi_needs_extract: false,
                folded_away: false,
                reg: None,
            });
            plan.pair_lookup.insert((lo.0, hi.0), idx);
            if lo != hi {
                if plan.value_pair[lo.index()].0 == PAIR_NONE {
                    plan.value_pair[lo.index()] = (idx, 0);
                }
                if plan.value_pair[hi.index()].0 == PAIR_NONE {
                    plan.value_pair[hi.index()] = (idx, 1);
                }
            }
            idx
        };

        let resolve_operand = |plan: &Avx2Plan, a: Value, b: Value, bcast: &mut Vec<Value>| -> PairOperand {
            let a = body.resolve(a);
            let b = body.resolve(b);
            if let Some(idx) = plan.lookup_pair(a, b) {
                return PairOperand::Pair(idx);
            }
            if a == b {
                if !bcast.contains(&a) {
                    bcast.push(a);
                }
                return PairOperand::Broadcast(a);
            }
            PairOperand::Assemble(a, b)
        };

        for &block in &body.layout {
            let insts = &body.blocks[block.index()].insts;
            let len = insts.len();
            let mut idx = 0usize;
            while idx < len {
                let i_lo = insts[idx];
                if plan.inst_action[i_lo.index()] != InstAction::Normal {
                    idx += 1;
                    continue;
                }
                let d_lo = body.insts[i_lo.index()];

                if let InstData::Load {
                    ty: Type::V128,
                    flags: MemFlags { volatile: false, .. },
                    offset: off_lo,
                    addr: addr_lo,
                } = d_lo
                {
                    let base_lo = body.resolve(addr_lo);
                    let v_lo = body.inst_results(i_lo)[0];
                    let limit = (idx + LOOKAHEAD_MAX).min(len);
                    let mut matched = None;
                    for (j, &i_hi) in insts.iter().enumerate().take(limit).skip(idx + 1) {
                        if plan.inst_action[i_hi.index()] != InstAction::Normal {
                            continue;
                        }
                        let d_hi = body.insts[i_hi.index()];
                        if let InstData::Load {
                            ty: Type::V128,
                            flags: MemFlags { volatile: false, .. },
                            offset: off_hi,
                            addr: addr_hi,
                        } = d_hi
                            && body.resolve(addr_hi) == base_lo
                            && off_lo.checked_add(16) == Some(off_hi)
                        {
                            matched = Some((j, i_hi));
                            break;
                        }
                        if has_mem_barrier(self.module, &d_hi) {
                            break;
                        }
                    }
                    if let Some((_j, i_hi)) = matched {
                        let v_hi = body.inst_results(i_hi)[0];
                        let pair_idx = register_pair(
                            &mut plan,
                            v_lo,
                            v_hi,
                            PairKind::Load32 {
                                addr: base_lo,
                                offset: off_lo,
                                lo_inst: i_lo,
                                hi_inst: i_hi,
                            },
                        );
                        plan.inst_action[i_lo.index()] = InstAction::EmitPair(pair_idx);
                        plan.inst_action[i_hi.index()] = InstAction::Skip;
                        idx += 1;
                        continue;
                    }
                }

                if let Some((s_lo, l0_v, l1_v)) = self.decode_i64x2_build(i_lo)
                    && let (Some((ld0, b0, o0)), Some((ld1, b1, o1))) = (self.decode_load_i64(l0_v), self.decode_load_i64(l1_v))
                    && b0 == b1
                    && o0.checked_add(8) == Some(o1)
                    && inst_block[ld0.index()] == inst_block[ld1.index()]
                    && plan.inst_action[s_lo.index()] == InstAction::Normal
                {
                    let limit = (idx + LOOKAHEAD_MAX).min(len);
                    let mut matched = None;
                    for &i_hi in &insts[(idx + 1)..limit] {
                        if plan.inst_action[i_hi.index()] != InstAction::Normal {
                            continue;
                        }
                        if let Some((s_hi, l2_v, l3_v)) = self.decode_i64x2_build(i_hi)
                            && let (Some((ld2, b2, o2)), Some((ld3, b3, o3))) = (self.decode_load_i64(l2_v), self.decode_load_i64(l3_v))
                            && b2 == b0
                            && b3 == b0
                            && o0.checked_add(16) == Some(o2)
                            && o0.checked_add(24) == Some(o3)
                            && inst_block[ld2.index()] == inst_block[ld0.index()]
                            && inst_block[ld3.index()] == inst_block[ld0.index()]
                            && plan.inst_action[s_hi.index()] == InstAction::Normal
                            && plan.inst_action[ld0.index()] == InstAction::Normal
                            && plan.inst_action[ld1.index()] == InstAction::Normal
                            && plan.inst_action[ld2.index()] == InstAction::Normal
                            && plan.inst_action[ld3.index()] == InstAction::Normal
                        {
                            let lb = inst_block[ld0.index()] as usize;
                            let p0 = inst_pos[ld0.index()] as usize;
                            let p1 = inst_pos[ld1.index()] as usize;
                            let p2 = inst_pos[ld2.index()] as usize;
                            let p3 = inst_pos[ld3.index()] as usize;
                            let min_p = p0.min(p1).min(p2).min(p3);
                            let max_p = p0.max(p1).max(p2).max(p3);
                            let lb_insts = &body.blocks[lb].insts;
                            let clean = (min_p..=max_p).all(|k| !has_mem_barrier(self.module, &body.insts[lb_insts[k].index()]));
                            if clean {
                                let emit_at = lb_insts[min_p];
                                matched = Some((i_hi, s_hi, [ld0, ld1, ld2, ld3], emit_at));
                                break;
                            }
                        }
                    }
                    if let Some((i_hi, s_hi, lds, emit_at)) = matched {
                        let v_lo = body.inst_results(i_lo)[0];
                        let v_hi = body.inst_results(i_hi)[0];
                        let pair_idx = register_pair(
                            &mut plan,
                            v_lo,
                            v_hi,
                            PairKind::Load32I64x4 {
                                addr: b0,
                                offset: o0,
                                emit_at,
                            },
                        );
                        plan.inst_action[i_lo.index()] = InstAction::Skip;
                        plan.inst_action[i_hi.index()] = InstAction::Skip;
                        let sl_val = body.inst_results(s_lo)[0];
                        let sh_val = body.inst_results(s_hi)[0];
                        if self.s.use_counts[sl_val.index()] == 1 {
                            plan.inst_action[s_lo.index()] = InstAction::Skip;
                        }
                        if self.s.use_counts[sh_val.index()] == 1 {
                            plan.inst_action[s_hi.index()] = InstAction::Skip;
                        }
                        let mut any_ld_used_elsewhere = false;
                        for ld in lds {
                            let lv = body.inst_results(ld)[0];
                            if self.s.use_counts[lv.index()] > 1 {
                                any_ld_used_elsewhere = true;
                            }
                        }
                        if !any_ld_used_elsewhere {
                            for ld in lds {
                                plan.inst_action[ld.index()] = InstAction::Skip;
                            }
                            plan.inst_action[emit_at.index()] = InstAction::EmitPair(pair_idx);
                        } else {
                            plan.pairs[pair_idx as usize].kind = PairKind::Load32I64x4 {
                                addr: b0,
                                offset: o0,
                                emit_at: i_lo,
                            };
                            plan.inst_action[i_lo.index()] = InstAction::EmitPair(pair_idx);
                        }
                        idx += 1;
                        continue;
                    }
                }

                if let InstData::Vector { op, lanes, args: args_lo } = d_lo
                    && let Some((vex_op, commutative)) = map_vector_op(op, lanes)
                {
                    let v_lo = body.inst_results(i_lo)[0];
                    let limit = (idx + LOOKAHEAD_MAX).min(len);
                    let mut matched = None;
                    let mut intervening_uses_lo = false;
                    for &i_hi in &insts[(idx + 1)..limit] {
                        if plan.inst_action[i_hi.index()] == InstAction::Skip {
                            continue;
                        }
                        if plan.inst_action[i_hi.index()] == InstAction::Normal
                            && let InstData::Vector {
                                op: op2,
                                lanes: l2,
                                args: args_hi,
                            } = body.insts[i_hi.index()]
                            && op2 == op
                            && l2 == lanes
                            && body.resolve(args_hi[0]) != v_lo
                            && body.resolve(args_hi[1]) != v_lo
                            && !intervening_uses_lo
                        {
                            let a0 = body.resolve(args_lo[0]);
                            let a1 = body.resolve(args_hi[0]);
                            let b0 = body.resolve(args_lo[1]);
                            let b1 = body.resolve(args_hi[1]);
                            let lhs_rel = plan.lookup_pair(a0, a1).is_some() || a0 == a1;
                            let rhs_rel = plan.lookup_pair(b0, b1).is_some() || b0 == b1;
                            let (a1_ok, b1_ok) = if lhs_rel || rhs_rel {
                                (true, true)
                            } else if commutative && (plan.lookup_pair(a0, b1).is_some() || plan.lookup_pair(b0, a1).is_some()) {
                                (true, false)
                            } else {
                                (false, false)
                            };
                            if a1_ok {
                                let (fa_hi, fb_hi) = if b1_ok { (a1, b1) } else { (b1, a1) };
                                matched = Some((i_hi, fa_hi, fb_hi));
                                break;
                            }
                        }
                        body.for_each_arg(i_hi, |arg| {
                            if body.resolve(arg) == v_lo {
                                intervening_uses_lo = true;
                            }
                        });
                    }
                    if let Some((i_hi, a_hi, b_hi)) = matched {
                        let v_hi = body.inst_results(i_hi)[0];
                        let lhs = resolve_operand(&plan, args_lo[0], a_hi, &mut broadcast_needed);
                        let rhs = resolve_operand(&plan, args_lo[1], b_hi, &mut broadcast_needed);
                        let pair_idx = register_pair(
                            &mut plan,
                            v_lo,
                            v_hi,
                            PairKind::Binary {
                                op: vex_op,
                                lhs,
                                rhs,
                                commutative,
                                folded_load: None,
                            },
                        );
                        plan.inst_action[i_lo.index()] = InstAction::Skip;
                        plan.inst_action[i_hi.index()] = InstAction::EmitPair(pair_idx);
                        idx += 1;
                        continue;
                    }
                }

                if let InstData::VectorShift { op, lanes, args: args_lo } = d_lo {
                    let cnt_lo = body.resolve(args_lo[1]);
                    let const_cnt = self.const_of(cnt_lo);
                    let imm_op = const_cnt.and_then(|_| map_shift_imm_op(op, lanes));
                    let reg_op = if imm_op.is_none() { map_shift_reg_op(op, lanes) } else { None };
                    if imm_op.is_some() || reg_op.is_some() {
                        let v_lo = body.inst_results(i_lo)[0];
                        let limit = (idx + LOOKAHEAD_MAX).min(len);
                        let mut matched = None;
                        let mut intervening_uses_lo = false;
                        for &i_hi in &insts[(idx + 1)..limit] {
                            if plan.inst_action[i_hi.index()] == InstAction::Skip {
                                continue;
                            }
                            if plan.inst_action[i_hi.index()] == InstAction::Normal
                                && let InstData::VectorShift {
                                    op: op2,
                                    lanes: l2,
                                    args: args_hi,
                                } = body.insts[i_hi.index()]
                                && op2 == op
                                && l2 == lanes
                                && !intervening_uses_lo
                                && body.resolve(args_hi[0]) != v_lo
                            {
                                let cnt_hi = body.resolve(args_hi[1]);
                                let same_cnt = cnt_lo == cnt_hi || (const_cnt.is_some() && const_cnt == self.const_of(cnt_hi));
                                let a0 = body.resolve(args_lo[0]);
                                let a1 = body.resolve(args_hi[0]);
                                if same_cnt && (plan.lookup_pair(a0, a1).is_some() || a0 == a1) {
                                    matched = Some((i_hi, a1));
                                    break;
                                }
                            }
                            body.for_each_arg(i_hi, |arg| {
                                if body.resolve(arg) == v_lo {
                                    intervening_uses_lo = true;
                                }
                            });
                        }
                        if let Some((i_hi, a_hi)) = matched {
                            let v_hi = body.inst_results(i_hi)[0];
                            let src = resolve_operand(&plan, args_lo[0], a_hi, &mut broadcast_needed);
                            let kind = if let (Some(sop), Some(c)) = (imm_op, const_cnt) {
                                PairKind::ShiftImm {
                                    op: sop,
                                    src,
                                    imm: c.min(255) as u8,
                                }
                            } else {
                                PairKind::ShiftReg {
                                    op: reg_op.expect("checked"),
                                    src,
                                    count: cnt_lo,
                                }
                            };
                            let pair_idx = register_pair(&mut plan, v_lo, v_hi, kind);
                            plan.inst_action[i_lo.index()] = InstAction::Skip;
                            plan.inst_action[i_hi.index()] = InstAction::EmitPair(pair_idx);
                            idx += 1;
                            continue;
                        }
                    }
                }

                if let InstData::X86 { op, imm, args: list_lo } = d_lo
                    && matches!(
                        op,
                        X86Op::Pshufb | X86Op::Palignr | X86Op::Pblendw | X86Op::Pblendvb | X86Op::Pmaddwd | X86Op::Psadbw
                    )
                {
                    let v_lo = body.inst_results(i_lo)[0];
                    let a_lo = body.list(list_lo);
                    let limit = (idx + LOOKAHEAD_MAX).min(len);
                    let mut matched = None;
                    let mut intervening_uses_lo = false;
                    for &i_hi in &insts[(idx + 1)..limit] {
                        if plan.inst_action[i_hi.index()] == InstAction::Skip {
                            continue;
                        }
                        if plan.inst_action[i_hi.index()] == InstAction::Normal
                            && let InstData::X86 {
                                op: op2,
                                imm: imm2,
                                args: list_hi,
                            } = body.insts[i_hi.index()]
                            && op2 == op
                            && imm2 == imm
                            && !intervening_uses_lo
                        {
                            let a_hi = body.list(list_hi);
                            if a_hi.len() == a_lo.len() && a_hi.iter().all(|&x| body.resolve(x) != v_lo) {
                                matched = Some((i_hi, list_hi));
                                break;
                            }
                        }
                        body.for_each_arg(i_hi, |arg| {
                            if body.resolve(arg) == v_lo {
                                intervening_uses_lo = true;
                            }
                        });
                    }
                    if let Some((i_hi, list_hi)) = matched {
                        let a_lo = body.list(list_lo);
                        let a_hi = body.list(list_hi);
                        let v_hi = body.inst_results(i_hi)[0];
                        let kind = match op {
                            X86Op::Pshufb => PairKind::Binary {
                                op: VexPackedOp::Vpshufb,
                                lhs: resolve_operand(&plan, a_lo[0], a_hi[0], &mut broadcast_needed),
                                rhs: resolve_operand(&plan, a_lo[1], a_hi[1], &mut broadcast_needed),
                                commutative: false,
                                folded_load: None,
                            },
                            X86Op::Pmaddwd => PairKind::Binary {
                                op: VexPackedOp::Vpmaddwd,
                                lhs: resolve_operand(&plan, a_lo[0], a_hi[0], &mut broadcast_needed),
                                rhs: resolve_operand(&plan, a_lo[1], a_hi[1], &mut broadcast_needed),
                                commutative: true,
                                folded_load: None,
                            },
                            X86Op::Psadbw => PairKind::Binary {
                                op: VexPackedOp::Vpsadbw,
                                lhs: resolve_operand(&plan, a_lo[0], a_hi[0], &mut broadcast_needed),
                                rhs: resolve_operand(&plan, a_lo[1], a_hi[1], &mut broadcast_needed),
                                commutative: true,
                                folded_load: None,
                            },
                            X86Op::Palignr => PairKind::PackedImm {
                                op: VexPackedImmOp::Vpalignr,
                                lhs: resolve_operand(&plan, a_lo[0], a_hi[0], &mut broadcast_needed),
                                rhs: resolve_operand(&plan, a_lo[1], a_hi[1], &mut broadcast_needed),
                                imm,
                            },
                            X86Op::Pblendw => PairKind::PackedImm {
                                op: VexPackedImmOp::Vpblendw,
                                lhs: resolve_operand(&plan, a_lo[0], a_hi[0], &mut broadcast_needed),
                                rhs: resolve_operand(&plan, a_lo[1], a_hi[1], &mut broadcast_needed),
                                imm,
                            },
                            X86Op::Pblendvb => PairKind::Pblendvb {
                                a: resolve_operand(&plan, a_lo[0], a_hi[0], &mut broadcast_needed),
                                b: resolve_operand(&plan, a_lo[1], a_hi[1], &mut broadcast_needed),
                                mask: resolve_operand(&plan, a_lo[2], a_hi[2], &mut broadcast_needed),
                            },
                            _ => unreachable!(),
                        };
                        let pair_idx = register_pair(&mut plan, v_lo, v_hi, kind);
                        plan.inst_action[i_lo.index()] = InstAction::Skip;
                        plan.inst_action[i_hi.index()] = InstAction::EmitPair(pair_idx);
                        idx += 1;
                        continue;
                    }
                }

                if let InstData::Call {
                    callee: nanorust_ir::Callee::Direct(f_lo),
                    args: list_lo,
                } = d_lo
                    && self.module.func(f_lo).name == "__nanorust_x86_pmaddubsw"
                {
                    let v_lo = body.inst_results(i_lo)[0];
                    let a_lo = body.list(list_lo);
                    let limit = (idx + LOOKAHEAD_MAX).min(len);
                    let mut matched = None;
                    let mut intervening_uses_lo = false;
                    for &i_hi in &insts[(idx + 1)..limit] {
                        if plan.inst_action[i_hi.index()] == InstAction::Skip {
                            continue;
                        }
                        if plan.inst_action[i_hi.index()] == InstAction::Normal
                            && let InstData::Call {
                                callee: nanorust_ir::Callee::Direct(f_hi),
                                args: list_hi,
                            } = body.insts[i_hi.index()]
                            && f_hi == f_lo
                            && !intervening_uses_lo
                        {
                            let a_hi = body.list(list_hi);
                            if a_hi.len() == 2 && body.resolve(a_hi[0]) != v_lo && body.resolve(a_hi[1]) != v_lo {
                                matched = Some((i_hi, list_hi));
                                break;
                            }
                        }
                        body.for_each_arg(i_hi, |arg| {
                            if body.resolve(arg) == v_lo {
                                intervening_uses_lo = true;
                            }
                        });
                    }
                    if let Some((i_hi, list_hi)) = matched {
                        let a_hi = body.list(list_hi);
                        let v_hi = body.inst_results(i_hi)[0];
                        let kind = PairKind::Binary {
                            op: VexPackedOp::Vpmaddubsw,
                            lhs: resolve_operand(&plan, a_lo[0], a_hi[0], &mut broadcast_needed),
                            rhs: resolve_operand(&plan, a_lo[1], a_hi[1], &mut broadcast_needed),
                            commutative: false,
                            folded_load: None,
                        };
                        let pair_idx = register_pair(&mut plan, v_lo, v_hi, kind);
                        plan.inst_action[i_lo.index()] = InstAction::Skip;
                        plan.inst_action[i_hi.index()] = InstAction::EmitPair(pair_idx);
                        idx += 1;
                        continue;
                    }
                }

                if let InstData::Shuffle { args: args_lo, mask } = d_lo {
                    let bytes = &body.shuffles[mask as usize];
                    let a0_zero = self.is_zero_v128(args_lo[0]);
                    let b0_zero = self.is_zero_v128(args_lo[1]);
                    let v_lo = body.inst_results(i_lo)[0];
                    let limit = (idx + LOOKAHEAD_MAX).min(len);
                    let mut matched = None;
                    let mut intervening_uses_lo = false;
                    for &i_hi in &insts[(idx + 1)..limit] {
                        if plan.inst_action[i_hi.index()] == InstAction::Skip {
                            continue;
                        }
                        if plan.inst_action[i_hi.index()] == InstAction::Normal
                            && let InstData::Shuffle {
                                args: args_hi,
                                mask: mask2,
                            } = body.insts[i_hi.index()]
                            && mask2 == mask
                            && !intervening_uses_lo
                            && body.resolve(args_hi[0]) != v_lo
                            && body.resolve(args_hi[1]) != v_lo
                        {
                            let a_zero = a0_zero && self.is_zero_v128(args_hi[0]);
                            let b_zero = b0_zero && self.is_zero_v128(args_hi[1]);
                            if let Some(shuf) = classify_shuffle(bytes, a_zero, b_zero) {
                                matched = Some((i_hi, args_hi, shuf));
                                break;
                            }
                        }
                        body.for_each_arg(i_hi, |arg| {
                            if body.resolve(arg) == v_lo {
                                intervening_uses_lo = true;
                            }
                        });
                    }
                    if let Some((i_hi, args_hi, shuf)) = matched {
                        let v_hi = body.inst_results(i_hi)[0];
                        let kind = match shuf {
                            ShufflePlan::Palignr { first_is_b, imm } => {
                                let (lhs, rhs) = if first_is_b {
                                    (
                                        resolve_operand(&plan, args_lo[1], args_hi[1], &mut broadcast_needed),
                                        resolve_operand(&plan, args_lo[0], args_hi[0], &mut broadcast_needed),
                                    )
                                } else {
                                    (
                                        resolve_operand(&plan, args_lo[0], args_hi[0], &mut broadcast_needed),
                                        resolve_operand(&plan, args_lo[1], args_hi[1], &mut broadcast_needed),
                                    )
                                };
                                PairKind::PackedImm {
                                    op: VexPackedImmOp::Vpalignr,
                                    lhs,
                                    rhs,
                                    imm,
                                }
                            }
                            ShufflePlan::Psrldq { from_b, imm } => {
                                let src = if from_b {
                                    resolve_operand(&plan, args_lo[1], args_hi[1], &mut broadcast_needed)
                                } else {
                                    resolve_operand(&plan, args_lo[0], args_hi[0], &mut broadcast_needed)
                                };
                                PairKind::ShiftImm {
                                    op: VexShiftImmOp::Vpsrldq,
                                    src,
                                    imm,
                                }
                            }
                            ShufflePlan::Pslldq { from_b, imm } => {
                                let src = if from_b {
                                    resolve_operand(&plan, args_lo[1], args_hi[1], &mut broadcast_needed)
                                } else {
                                    resolve_operand(&plan, args_lo[0], args_hi[0], &mut broadcast_needed)
                                };
                                PairKind::ShiftImm {
                                    op: VexShiftImmOp::Vpslldq,
                                    src,
                                    imm,
                                }
                            }
                            ShufflePlan::Pshufd { from_b, imm } => {
                                let src = if from_b {
                                    resolve_operand(&plan, args_lo[1], args_hi[1], &mut broadcast_needed)
                                } else {
                                    resolve_operand(&plan, args_lo[0], args_hi[0], &mut broadcast_needed)
                                };
                                PairKind::ShuffleImm {
                                    op: VexShuffleImmOp::Vpshufd,
                                    src,
                                    imm,
                                }
                            }
                            ShufflePlan::Unpack { op, swap } => {
                                let (lhs, rhs) = if swap {
                                    (
                                        resolve_operand(&plan, args_lo[1], args_hi[1], &mut broadcast_needed),
                                        resolve_operand(&plan, args_lo[0], args_hi[0], &mut broadcast_needed),
                                    )
                                } else {
                                    (
                                        resolve_operand(&plan, args_lo[0], args_hi[0], &mut broadcast_needed),
                                        resolve_operand(&plan, args_lo[1], args_hi[1], &mut broadcast_needed),
                                    )
                                };
                                PairKind::Binary {
                                    op,
                                    lhs,
                                    rhs,
                                    commutative: false,
                                    folded_load: None,
                                }
                            }
                            ShufflePlan::Pblendw { imm } => PairKind::PackedImm {
                                op: VexPackedImmOp::Vpblendw,
                                lhs: resolve_operand(&plan, args_lo[0], args_hi[0], &mut broadcast_needed),
                                rhs: resolve_operand(&plan, args_lo[1], args_hi[1], &mut broadcast_needed),
                                imm,
                            },
                            ShufflePlan::Pshufb { from_b, mask } => {
                                let src = if from_b {
                                    resolve_operand(&plan, args_lo[1], args_hi[1], &mut broadcast_needed)
                                } else {
                                    resolve_operand(&plan, args_lo[0], args_hi[0], &mut broadcast_needed)
                                };
                                PairKind::ShuffleBytes { src, mask }
                            }
                        };
                        let pair_idx = register_pair(&mut plan, v_lo, v_hi, kind);
                        plan.inst_action[i_lo.index()] = InstAction::Skip;
                        plan.inst_action[i_hi.index()] = InstAction::EmitPair(pair_idx);
                        idx += 1;
                        continue;
                    }
                }

                if let InstData::Store {
                    flags: MemFlags { volatile: false, .. },
                    offset: off_lo,
                    args: sargs_lo,
                } = d_lo
                    && body.value_type(sargs_lo[0]) == Type::V128
                {
                    let val_lo = body.resolve(sargs_lo[0]);
                    let base_lo = body.resolve(sargs_lo[1]);
                    let limit = (idx + LOOKAHEAD_MAX).min(len);
                    let mut matched = None;
                    for &i_hi in &insts[(idx + 1)..limit] {
                        if plan.inst_action[i_hi.index()] != InstAction::Normal {
                            continue;
                        }
                        let d_hi = body.insts[i_hi.index()];
                        if let InstData::Store {
                            flags: MemFlags { volatile: false, .. },
                            offset: off_hi,
                            args: sargs_hi,
                        } = d_hi
                            && body.value_type(sargs_hi[0]) == Type::V128
                            && body.resolve(sargs_hi[1]) == base_lo
                            && off_lo.checked_add(16) == Some(off_hi)
                        {
                            let val_hi = body.resolve(sargs_hi[0]);
                            if plan.lookup_pair(val_lo, val_hi).is_some() || val_lo == val_hi {
                                matched = Some((i_hi, val_hi));
                                break;
                            }
                        }
                        if has_mem_barrier(self.module, &d_hi) {
                            break;
                        }
                        if matches!(d_hi, InstData::Load { .. }) {
                            break;
                        }
                    }
                    if let Some((i_hi, val_hi)) = matched {
                        let src = resolve_operand(&plan, val_lo, val_hi, &mut broadcast_needed);
                        plan.inst_action[i_lo.index()] = InstAction::Skip;
                        plan.inst_action[i_hi.index()] = InstAction::EmitStore32 {
                            addr: base_lo,
                            offset: off_lo,
                            src,
                        };
                        idx += 1;
                        continue;
                    }
                }

                idx += 1;
            }
        }

        for &block in &body.layout {
            let insts = &body.blocks[block.index()].insts;
            for &inst in insts {
                if plan.inst_action[inst.index()] != InstAction::Normal {
                    continue;
                }
                if let InstData::Binary { op: BinaryOp::Bor, args } = body.insts[inst.index()] {
                    let a = body.resolve(args[0]);
                    let b = body.resolve(args[1]);
                    let try_match = |lo_v: Value, sh_v: Value| -> Option<(Inst, Inst, Inst, MovmskOp, u32)> {
                        let ValueDef::Result(lo_inst, 0) = body.values[lo_v.index()].def else {
                            return None;
                        };
                        let ValueDef::Result(sh_inst, 0) = body.values[sh_v.index()].def else {
                            return None;
                        };
                        let InstData::Movemask {
                            lanes: lo_lanes,
                            arg: v_lo,
                        } = body.insts[lo_inst.index()]
                        else {
                            return None;
                        };
                        let InstData::Binary {
                            op: BinaryOp::Ishl,
                            args: sh_args,
                        } = body.insts[sh_inst.index()]
                        else {
                            return None;
                        };
                        let (mop, shift_bits) = movemask_op(lo_lanes)?;
                        if self.const_of(sh_args[1]) != Some(u128::from(shift_bits)) {
                            return None;
                        }
                        let hi_v = body.resolve(sh_args[0]);
                        let ValueDef::Result(hi_inst, 0) = body.values[hi_v.index()].def else {
                            return None;
                        };
                        let InstData::Movemask {
                            lanes: hi_lanes,
                            arg: v_hi,
                        } = body.insts[hi_inst.index()]
                        else {
                            return None;
                        };
                        if hi_lanes != lo_lanes {
                            return None;
                        }
                        let pair_idx = plan.lookup_pair(body.resolve(v_lo), body.resolve(v_hi))?;
                        Some((lo_inst, hi_inst, sh_inst, mop, pair_idx))
                    };
                    if let Some((lo_inst, hi_inst, sh_inst, mop, pair_idx)) = try_match(a, b).or_else(|| try_match(b, a)) {
                        plan.inst_action[inst.index()] = InstAction::EmitMovemask { op: mop, pair_idx };
                        let lo_v = body.inst_results(lo_inst)[0];
                        let hi_v = body.inst_results(hi_inst)[0];
                        let sh_v = body.inst_results(sh_inst)[0];
                        if self.s.use_counts[lo_v.index()] == 1 {
                            plan.inst_action[lo_inst.index()] = InstAction::Skip;
                        }
                        if self.s.use_counts[hi_v.index()] == 1 {
                            plan.inst_action[hi_inst.index()] = InstAction::Skip;
                        }
                        if self.s.use_counts[sh_v.index()] == 1 {
                            plan.inst_action[sh_inst.index()] = InstAction::Skip;
                        }
                    }
                }
            }

            if let Some(term) = body.terminator(block)
                && plan.inst_action[term.index()] == InstAction::Normal
                && let InstData::Brif {
                    cond,
                    then_dest,
                    else_dest,
                } = body.insts[term.index()]
            {
                let cond_v = body.resolve(cond);
                let else_call = body.block_call(else_dest);
                let else_blk = else_call.block;
                if self.s.use_counts[cond_v.index()] == 1
                    && self.s.incoming[else_blk.index()] == 1
                    && body.block_params(else_blk).is_empty()
                    && !body.blocks[else_blk.index()].catch
                    && !(self.has_invoke && self.s.cleanup_targets[else_blk.index()])
                    && let ValueDef::Result(lo_inst, 0) = body.values[cond_v.index()].def
                    && inst_block[lo_inst.index()] == block.index() as u32
                    && let InstData::Movemask {
                        lanes: lo_lanes,
                        arg: v_lo,
                    } = body.insts[lo_inst.index()]
                    && let Some((mop, shift_bits)) = movemask_op(lo_lanes)
                {
                    let eb_insts = &body.blocks[else_blk.index()].insts;
                    let matched_split = match eb_insts.len() {
                        2 => {
                            if let (
                                InstData::Movemask {
                                    lanes: hi_lanes,
                                    arg: v_hi,
                                },
                                InstData::Brif {
                                    cond: c2,
                                    then_dest: hit2,
                                    else_dest: miss2,
                                },
                            ) = (body.insts[eb_insts[0].index()], body.insts[eb_insts[1].index()])
                                && hi_lanes == lo_lanes
                                && body.resolve(c2) == body.inst_results(eb_insts[0])[0]
                                && self.same_block_call(then_dest, hit2)
                            {
                                plan.lookup_pair(body.resolve(v_lo), body.resolve(v_hi)).map(|p| (p, miss2))
                            } else {
                                None
                            }
                        }
                        3 => {
                            if let (
                                InstData::Movemask {
                                    lanes: hi_lanes,
                                    arg: v_hi,
                                },
                                InstData::Binary {
                                    op: BinaryOp::Ishl,
                                    args: sh_args,
                                },
                                InstData::Brif {
                                    cond: c2,
                                    then_dest: hit2,
                                    else_dest: miss2,
                                },
                            ) = (
                                body.insts[eb_insts[0].index()],
                                body.insts[eb_insts[1].index()],
                                body.insts[eb_insts[2].index()],
                            ) && hi_lanes == lo_lanes
                                && body.resolve(sh_args[0]) == body.inst_results(eb_insts[0])[0]
                                && self.const_of(sh_args[1]) == Some(u128::from(shift_bits))
                                && body.resolve(c2) == body.inst_results(eb_insts[1])[0]
                                && self.same_block_call(then_dest, hit2)
                            {
                                plan.lookup_pair(body.resolve(v_lo), body.resolve(v_hi)).map(|p| (p, miss2))
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    if let Some((pair_idx, miss_dest)) = matched_split {
                        plan.inst_action[lo_inst.index()] = InstAction::Skip;
                        plan.inst_action[term.index()] = InstAction::EmitSplitBrif {
                            op: mop,
                            pair_idx,
                            hit_dest: then_dest,
                            miss_dest,
                        };
                        plan.block_skip[else_blk.index()] = true;
                        for &ei in eb_insts {
                            plan.inst_action[ei.index()] = InstAction::Skip;
                        }
                    }
                }
            }
        }

        if plan.pairs.is_empty() && plan.i64_pair_params.iter().all(Vec::is_empty) {
            self.s.avx2 = plan;
            return;
        }

        let mut pair_uses: Vec<u32> = vec![0; plan.pairs.len()];
        let mut scalar_uses: Vec<u32> = vec![0; num_values];

        let count_op = |op: PairOperand, pu: &mut [u32], su: &mut [u32]| match op {
            PairOperand::Pair(p) => pu[p as usize] += 1,
            PairOperand::Broadcast(_) => {}
            PairOperand::Assemble(lo, hi) => {
                su[lo.index()] += 1;
                su[hi.index()] += 1;
            }
        };

        for p in &plan.pairs {
            match p.kind {
                PairKind::Binary { lhs, rhs, .. } | PairKind::PackedImm { lhs, rhs, .. } => {
                    count_op(lhs, &mut pair_uses, &mut scalar_uses);
                    count_op(rhs, &mut pair_uses, &mut scalar_uses);
                }
                PairKind::ShiftImm { src, .. }
                | PairKind::ShiftReg { src, .. }
                | PairKind::ShuffleImm { src, .. }
                | PairKind::ShuffleBytes { src, .. } => {
                    count_op(src, &mut pair_uses, &mut scalar_uses);
                }
                PairKind::Pblendvb { a, b, mask } => {
                    count_op(a, &mut pair_uses, &mut scalar_uses);
                    count_op(b, &mut pair_uses, &mut scalar_uses);
                    count_op(mask, &mut pair_uses, &mut scalar_uses);
                }
                _ => {}
            }
        }
        for &action in &plan.inst_action {
            match action {
                InstAction::EmitMovemask { pair_idx, .. } | InstAction::EmitSplitBrif { pair_idx, .. } => {
                    pair_uses[pair_idx as usize] += 1;
                }
                InstAction::EmitStore32 { src, .. } => {
                    count_op(src, &mut pair_uses, &mut scalar_uses);
                }
                _ => {}
            }
        }

        for &block in &body.layout {
            if plan.block_skip[block.index()] {
                continue;
            }
            for &inst in &body.blocks[block.index()].insts {
                match plan.inst_action[inst.index()] {
                    InstAction::Normal => {
                        let data = body.insts[inst.index()];
                        if let InstData::Call {
                            callee: nanorust_ir::Callee::Direct(func),
                            args,
                        } = data
                            && matches!(
                                self.module.func(func).name.as_str(),
                                "__nanorust_x86_vptestz256" | "__nanorust_x86_vptestc256" | "__nanorust_x86_vptestnzc256"
                            )
                        {
                            let list = body.list(args);
                            if list.len() == 4 {
                                let a0 = body.resolve(list[0]);
                                let a1 = body.resolve(list[1]);
                                let b0 = body.resolve(list[2]);
                                let b1 = body.resolve(list[3]);
                                if let Some(p) = plan.lookup_pair(a0, a1) {
                                    pair_uses[p as usize] += 1;
                                } else if a0 == a1 {
                                    if !broadcast_needed.contains(&a0) {
                                        broadcast_needed.push(a0);
                                    }
                                } else {
                                    scalar_uses[a0.index()] += 1;
                                    scalar_uses[a1.index()] += 1;
                                }
                                if let Some(p) = plan.lookup_pair(b0, b1) {
                                    pair_uses[p as usize] += 1;
                                } else if b0 == b1 {
                                    if !broadcast_needed.contains(&b0) {
                                        broadcast_needed.push(b0);
                                    }
                                } else {
                                    scalar_uses[b0.index()] += 1;
                                    scalar_uses[b1.index()] += 1;
                                }
                            }
                            continue;
                        }
                        body.for_each_arg(inst, |arg| {
                            let v = body.resolve(arg);
                            scalar_uses[v.index()] += 1;
                        });
                    }
                    InstAction::EmitSplitBrif { hit_dest, miss_dest, .. } => {
                        for &arg in body.block_call_args(hit_dest) {
                            scalar_uses[body.resolve(arg).index()] += 1;
                        }
                        for &arg in body.block_call_args(miss_dest) {
                            scalar_uses[body.resolve(arg).index()] += 1;
                        }
                    }
                    _ => {}
                }
            }
        }
        for &src_v in plan.i64_edge_vec.values() {
            scalar_uses[src_v.index()] += 1;
        }

        for p in &mut plan.pairs {
            if p.lo != p.hi && scalar_uses[p.hi.index()] > 0 {
                p.hi_needs_extract = true;
            }
        }

        for v in broadcast_needed {
            if plan.lookup_pair(v, v).is_some() {
                continue;
            }
            let pair_idx = plan.pairs.len() as u32;
            plan.pairs.push(YmmPair {
                lo: v,
                hi: v,
                kind: PairKind::Broadcast { v },
                hi_needs_extract: false,
                folded_away: false,
                reg: None,
            });
            plan.pair_lookup.insert((v.0, v.0), pair_idx);
            if let ValueDef::Result(def_inst, 0) = body.values[v.index()].def
                && plan.inst_action[def_inst.index()] == InstAction::Normal
            {
                let is_const_or_splat = matches!(
                    body.insts[def_inst.index()],
                    InstData::Iconst { ty: Type::V128, .. } | InstData::Splat { .. }
                );
                let is_zero_insert = self.is_zero_v128(v);
                if is_const_or_splat || is_zero_insert {
                    self.s.val_flags[v.index()] |= crate::lower::VAL_HOISTED;
                    plan.inst_action[def_inst.index()] = InstAction::EmitBroadcast {
                        pair_idx,
                        skip_scalar_def: true,
                    };
                    if is_zero_insert
                        && let InstData::InsertLane { args, .. } = body.insts[def_inst.index()]
                        && let prev = body.resolve(args[0])
                        && self.s.use_counts[prev.index()] == 1
                        && let ValueDef::Result(prev_inst, 0) = body.values[prev.index()].def
                        && plan.inst_action[prev_inst.index()] == InstAction::Normal
                    {
                        plan.inst_action[prev_inst.index()] = InstAction::Skip;
                    }
                } else {
                    plan.inst_action[def_inst.index()] = InstAction::EmitBroadcast {
                        pair_idx,
                        skip_scalar_def: false,
                    };
                }
            }
        }

        for i in 0..plan.pairs.len() {
            let PairKind::Binary {
                op: VexPackedOp::Vpand,
                lhs,
                rhs,
                folded_load: None,
                ..
            } = plan.pairs[i].kind
            else {
                continue;
            };
            let try_fold_not = |cand: PairOperand, other: PairOperand| -> Option<(u32, PairOperand, PairOperand)> {
                let PairOperand::Pair(xor_idx) = cand else {
                    return None;
                };
                if xor_idx as usize >= pair_uses.len() || pair_uses[xor_idx as usize] != 1 {
                    return None;
                }
                let xp = plan.pairs[xor_idx as usize];
                if scalar_uses[xp.lo.index()] != 0 || scalar_uses[xp.hi.index()] != 0 {
                    return None;
                }
                let PairKind::Binary {
                    op: VexPackedOp::Vpxor,
                    lhs: xl,
                    rhs: xr,
                    folded_load: None,
                    ..
                } = xp.kind
                else {
                    return None;
                };
                if let PairOperand::Broadcast(v) = xr
                    && self.is_all_ones_v128(v)
                {
                    return Some((xor_idx, xl, other));
                }
                if let PairOperand::Broadcast(v) = xl
                    && self.is_all_ones_v128(v)
                {
                    return Some((xor_idx, xr, other));
                }
                None
            };
            if let Some((xor_idx, not_op, other_op)) = try_fold_not(lhs, rhs).or_else(|| try_fold_not(rhs, lhs)) {
                plan.pairs[xor_idx as usize].folded_away = true;
                plan.pairs[i].kind = PairKind::Binary {
                    op: VexPackedOp::Vpandn,
                    lhs: not_op,
                    rhs: other_op,
                    commutative: false,
                    folded_load: None,
                };
            }
        }

        for i in 0..plan.pairs.len() {
            let PairKind::Binary {
                op, lhs, rhs, commutative, ..
            } = plan.pairs[i].kind
            else {
                continue;
            };
            if op.is_xmm_count() {
                continue;
            }
            let bin_inst = match body.values[plan.pairs[i].hi.index()].def {
                ValueDef::Result(inst, 0) => inst,
                _ => continue,
            };
            let bin_blk = inst_block[bin_inst.index()];
            let bin_pos = inst_pos[bin_inst.index()] as usize;
            let try_fold_load = |cand: PairOperand, other: PairOperand, swap: bool| -> Option<(u32, PairOperand)> {
                let PairOperand::Pair(load_idx) = cand else {
                    return None;
                };
                if load_idx as usize >= pair_uses.len() || pair_uses[load_idx as usize] != 1 {
                    return None;
                }
                let lp = plan.pairs[load_idx as usize];
                if scalar_uses[lp.lo.index()] != 0 || scalar_uses[lp.hi.index()] != 0 {
                    return None;
                }
                let PairKind::Load32 { lo_inst, .. } = lp.kind else {
                    return None;
                };
                if inst_block[lo_inst.index()] != bin_blk {
                    return None;
                }
                let load_pos = inst_pos[lo_inst.index()] as usize;
                if load_pos >= bin_pos {
                    return None;
                }
                let blk_insts = &body.blocks[bin_blk as usize].insts;
                for k in (load_pos + 1)..bin_pos {
                    if has_mem_barrier(self.module, &body.insts[blk_insts[k].index()]) {
                        return None;
                    }
                }
                if swap && !commutative {
                    return None;
                }
                Some((load_idx, other))
            };
            if let Some((load_idx, reg_op)) = try_fold_load(rhs, lhs, false).or_else(|| try_fold_load(lhs, rhs, true)) {
                let PairKind::Load32 { lo_inst, .. } = plan.pairs[load_idx as usize].kind else {
                    unreachable!();
                };
                plan.pairs[load_idx as usize].folded_away = true;
                plan.inst_action[lo_inst.index()] = InstAction::Skip;
                plan.pairs[i].kind = PairKind::Binary {
                    op,
                    lhs: reg_op,
                    rhs: PairOperand::Pair(load_idx),
                    commutative,
                    folded_load: Some(load_idx),
                };
            }
        }

        plan.active = true;
        self.s.avx2 = plan;
    }

    fn same_block_call(&self, a: BlockCall, b: BlockCall) -> bool {
        let ca = self.body.block_call(a);
        let cb = self.body.block_call(b);
        if ca.block != cb.block {
            return false;
        }
        let la = self.body.list(ca.args);
        let lb = self.body.list(cb.args);
        if la.len() != lb.len() {
            return false;
        }
        la.iter()
            .zip(lb.iter())
            .all(|(&x, &y)| self.body.resolve(x) == self.body.resolve(y))
    }

    pub fn avx2_push_block_params(&mut self, block: Block, out: &mut Vec<VReg>) {
        let bi = block.index();
        let params = self.body.block_params(block);
        if !self.s.avx2.active || self.s.avx2.i64_pair_params[bi].is_empty() {
            for &param in params {
                let vals = self.result_vals(param);
                vals.push_into(out);
            }
            return;
        }
        let pairs = self.s.avx2.i64_pair_params[bi].clone();
        let skips = self.s.avx2.i64_param_skip[bi].clone();
        for (idx, &param) in params.iter().enumerate() {
            if skips[idx] {
                continue;
            }
            if let Some(pp) = pairs.iter().find(|p| p.p0_idx as usize == idx) {
                out.push(pp.vreg);
                continue;
            }
            let vals = self.result_vals(param);
            vals.push_into(out);
        }
    }

    pub fn avx2_push_edge_args(&mut self, call: BlockCall, out: &mut Vec<VReg>) -> Lowered<()> {
        let data = self.body.block_call(call);
        let bi = data.block.index();
        let args = self.body.list(data.args);
        if !self.s.avx2.active || self.s.avx2.i64_pair_params[bi].is_empty() {
            for &arg in args {
                let vals = self.get(arg)?;
                vals.push_into(out);
            }
            return Ok(());
        }
        let skips = self.s.avx2.i64_param_skip[bi].clone();
        for (idx, &arg) in args.iter().enumerate() {
            if skips[idx] {
                continue;
            }
            if let Some(&src_v) = self.s.avx2.i64_edge_vec.get(&(call.0, idx as u32)) {
                let r = self.get_one(src_v)?;
                out.push(r);
                continue;
            }
            let vals = self.get(arg)?;
            vals.push_into(out);
        }
        Ok(())
    }

    fn emit_ymm_const_broadcast(&mut self, dst: VReg, imm: u128) {
        if imm == 0 {
            self.push(MInst::FloatZero { dst: virt(dst) });
            return;
        }
        if imm == u128::MAX {
            self.push(MInst::VexOnesYmm { dst: virt(dst) });
            return;
        }
        let index = match self.s.constants.iter().position(|c| *c == imm) {
            Some(index) => index,
            None => {
                self.s.constants.push(imm);
                self.s.constants.len() - 1
            }
        };
        let label = crate::inst::Label(crate::lower_inst::VECTOR_CONSTANT_LABEL_BASE + index as u32);
        self.push(MInst::VexBroadcastI128 {
            dst: virt(dst),
            src: Amode::Label { label, addend: 0 },
        });
    }

    fn emit_broadcast_value(&mut self, v: Value, dst: VReg) -> Lowered<()> {
        let v = self.body.resolve(v);
        if self.is_zero_v128(v) {
            self.push(MInst::FloatZero { dst: virt(dst) });
            return Ok(());
        }
        if self.is_all_ones_v128(v) {
            self.push(MInst::VexOnesYmm { dst: virt(dst) });
            return Ok(());
        }
        match self.defining(v).copied() {
            Some(InstData::Iconst { ty: Type::V128, imm }) => {
                self.emit_ymm_const_broadcast(dst, imm);
                Ok(())
            }
            Some(InstData::Splat { lanes, arg }) => {
                let constant = match self.defining(arg) {
                    Some(InstData::Iconst { imm, .. }) => Some(*imm),
                    Some(InstData::Fconst { bits, .. }) => Some(u128::from(*bits)),
                    _ => None,
                };
                if let Some(lane) = constant {
                    let pattern = Self::avx2_lane_pattern(lanes, lane);
                    self.emit_ymm_const_broadcast(dst, pattern);
                    return Ok(());
                }
                let scalar = self.get_one(arg)?;
                match lanes {
                    Lanes::I8x16 => {
                        let tmp = self.float();
                        self.push(MInst::VexMovToXmm {
                            width: Width::W32,
                            dst: virt(tmp),
                            src: virt(scalar),
                        });
                        self.push(MInst::VexBroadcast {
                            op: VexBroadcastOp::B,
                            wide: true,
                            dst: virt(dst),
                            src: virt(tmp),
                        });
                    }
                    Lanes::I16x8 => {
                        let tmp = self.float();
                        self.push(MInst::VexMovToXmm {
                            width: Width::W32,
                            dst: virt(tmp),
                            src: virt(scalar),
                        });
                        self.push(MInst::VexBroadcast {
                            op: VexBroadcastOp::W,
                            wide: true,
                            dst: virt(dst),
                            src: virt(tmp),
                        });
                    }
                    Lanes::I32x4 => {
                        let tmp = self.float();
                        self.push(MInst::VexMovToXmm {
                            width: Width::W32,
                            dst: virt(tmp),
                            src: virt(scalar),
                        });
                        self.push(MInst::VexBroadcast {
                            op: VexBroadcastOp::D,
                            wide: true,
                            dst: virt(dst),
                            src: virt(tmp),
                        });
                    }
                    Lanes::I64x2 => {
                        let tmp = self.float();
                        self.push(MInst::VexMovToXmm {
                            width: Width::W64,
                            dst: virt(tmp),
                            src: virt(scalar),
                        });
                        self.push(MInst::VexBroadcast {
                            op: VexBroadcastOp::Q,
                            wide: true,
                            dst: virt(dst),
                            src: virt(tmp),
                        });
                    }
                    Lanes::F32x4 => {
                        self.push(MInst::VexBroadcast {
                            op: VexBroadcastOp::D,
                            wide: true,
                            dst: virt(dst),
                            src: virt(scalar),
                        });
                    }
                    Lanes::F64x2 => {
                        self.push(MInst::VexBroadcast {
                            op: VexBroadcastOp::Q,
                            wide: true,
                            dst: virt(dst),
                            src: virt(scalar),
                        });
                    }
                }
                Ok(())
            }
            _ => {
                let src = self.get_one(v)?;
                self.push(MInst::VexInsertI128 {
                    dst: virt(dst),
                    src1: virt(src),
                    src2: virt(src),
                    imm: 1,
                });
                Ok(())
            }
        }
    }

    fn avx2_lane_pattern(lanes: Lanes, lane: u128) -> u128 {
        let bits = lanes.lane_bits();
        let masked = lane & lanes.lane().mask();
        let mut out = 0u128;
        for index in 0..lanes.count() {
            out |= masked << (index * bits);
        }
        out
    }

    pub fn get_ymm_operand(&mut self, op: PairOperand) -> Lowered<VReg> {
        match op {
            PairOperand::Pair(idx) => {
                if let Some(reg) = self.s.avx2.pairs[idx as usize].reg {
                    return Ok(reg);
                }
                let p = self.s.avx2.pairs[idx as usize];
                let dst = self.float();
                self.emit_pair_into(idx, p.kind, dst)?;
                self.s.avx2.pairs[idx as usize].reg = Some(dst);
                Ok(dst)
            }
            PairOperand::Broadcast(v) => {
                let v = self.body.resolve(v);
                if let Some(idx) = self.s.avx2.lookup_pair(v, v)
                    && let Some(reg) = self.s.avx2.pairs[idx as usize].reg
                {
                    return Ok(reg);
                }
                let dst = self.float();
                self.emit_broadcast_value(v, dst)?;
                Ok(dst)
            }
            PairOperand::Assemble(lo, hi) => self.get_ymm_pair(lo, hi),
        }
    }

    pub fn get_ymm_pair(&mut self, lo: Value, hi: Value) -> Lowered<VReg> {
        let lo = self.body.resolve(lo);
        let hi = self.body.resolve(hi);
        if let Some(idx) = self.s.avx2.lookup_pair(lo, hi)
            && let Some(reg) = self.s.avx2.pairs[idx as usize].reg
        {
            return Ok(reg);
        }
        if lo == hi {
            let dst = self.float();
            self.emit_broadcast_value(lo, dst)?;
            return Ok(dst);
        }
        let (p_lo, half_lo) = self.s.avx2.value_pair[lo.index()];
        let (p_hi, half_hi) = self.s.avx2.value_pair[hi.index()];
        if p_lo != PAIR_NONE
            && p_hi != PAIR_NONE
            && let (Some(r_lo), Some(r_hi)) = (self.s.avx2.pairs[p_lo as usize].reg, self.s.avx2.pairs[p_hi as usize].reg)
            && (half_lo == 1 || half_hi == 1)
        {
            let imm = half_lo | ((2 + half_hi) << 4);
            let dst = self.float();
            self.push(MInst::VexPackedImmRR {
                op: VexPackedImmOp::Vperm2i128,
                wide: true,
                dst: virt(dst),
                src1: virt(r_lo),
                src2: virt(r_hi),
                imm,
            });
            return Ok(dst);
        }
        let lo_reg = self.get_one(lo)?;
        let hi_reg = self.get_one(hi)?;
        let dst = self.float();
        self.push(MInst::VexInsertI128 {
            dst: virt(dst),
            src1: virt(lo_reg),
            src2: virt(hi_reg),
            imm: 1,
        });
        Ok(dst)
    }

    fn emit_pair_into(&mut self, pair_idx: u32, kind: PairKind, dst: VReg) -> Lowered<()> {
        match kind {
            PairKind::Load32 { addr, offset, .. } | PairKind::Load32I64x4 { addr, offset, .. } => {
                let src = self.amode(addr, offset)?;
                self.push(MInst::VexLoadDquYmm { dst: virt(dst), src });
            }
            PairKind::Broadcast { v } => {
                self.emit_broadcast_value(v, dst)?;
            }
            PairKind::Binary {
                op, lhs, rhs, folded_load, ..
            } => {
                let a = self.get_ymm_operand(lhs)?;
                if let Some(load_idx) = folded_load {
                    let PairKind::Load32 { addr, offset, .. } = self.s.avx2.pairs[load_idx as usize].kind else {
                        unreachable!();
                    };
                    let src2 = self.amode(addr, offset)?;
                    self.push(MInst::VexPackedRM {
                        op,
                        wide: true,
                        dst: virt(dst),
                        src1: virt(a),
                        src2,
                    });
                } else {
                    let b = self.get_ymm_operand(rhs)?;
                    self.push(MInst::VexPackedRR {
                        op,
                        wide: true,
                        dst: virt(dst),
                        src1: virt(a),
                        src2: virt(b),
                    });
                }
            }
            PairKind::ShiftImm { op, src, imm } => {
                let a = self.get_ymm_operand(src)?;
                self.push(MInst::VexShiftImm {
                    op,
                    wide: true,
                    dst: virt(dst),
                    src: virt(a),
                    imm,
                });
            }
            PairKind::ShiftReg { op, src, count } => {
                let a = self.get_ymm_operand(src)?;
                let cnt_gpr = self.get_one(count)?;
                let cnt_ty = self.body.value_type(count);
                let cnt_w = if cnt_ty == Type::I64 { Width::W64 } else { Width::W32 };
                let cnt_xmm = self.float();
                self.push(MInst::VexMovToXmm {
                    width: cnt_w,
                    dst: virt(cnt_xmm),
                    src: virt(cnt_gpr),
                });
                self.push(MInst::VexPackedRR {
                    op,
                    wide: true,
                    dst: virt(dst),
                    src1: virt(a),
                    src2: virt(cnt_xmm),
                });
            }
            PairKind::PackedImm { op, lhs, rhs, imm } => {
                let a = self.get_ymm_operand(lhs)?;
                let b = self.get_ymm_operand(rhs)?;
                self.push(MInst::VexPackedImmRR {
                    op,
                    wide: true,
                    dst: virt(dst),
                    src1: virt(a),
                    src2: virt(b),
                    imm,
                });
            }
            PairKind::ShuffleImm { op, src, imm } => {
                let a = self.get_ymm_operand(src)?;
                self.push(MInst::VexShuffleImm {
                    op,
                    wide: true,
                    dst: virt(dst),
                    src: virt(a),
                    imm,
                });
            }
            PairKind::ShuffleBytes { src, mask } => {
                let a = self.get_ymm_operand(src)?;
                let m = self.float();
                self.emit_ymm_const_broadcast(m, mask);
                self.push(MInst::VexPackedRR {
                    op: VexPackedOp::Vpshufb,
                    wide: true,
                    dst: virt(dst),
                    src1: virt(a),
                    src2: virt(m),
                });
            }
            PairKind::Pblendvb { a, b, mask } => {
                let ra = self.get_ymm_operand(a)?;
                let rb = self.get_ymm_operand(b)?;
                let rm = self.get_ymm_operand(mask)?;
                self.push(MInst::VexPblendvb {
                    wide: true,
                    dst: virt(dst),
                    src1: virt(ra),
                    src2: virt(rb),
                    mask: virt(rm),
                });
            }
        }
        let p = self.s.avx2.pairs[pair_idx as usize];
        self.s.avx2.pairs[pair_idx as usize].reg = Some(dst);
        if p.lo != p.hi {
            self.s.vals[p.lo.index()] = Some(Vals::One(dst));
            if p.hi_needs_extract {
                let hi_reg = self.float();
                self.push(MInst::VexExtractI128 {
                    dst: virt(hi_reg),
                    src: virt(dst),
                    imm: 1,
                });
                self.s.vals[p.hi.index()] = Some(Vals::One(hi_reg));
            }
        }
        Ok(())
    }

    pub fn try_lower_avx2_inst(&mut self, inst: Inst) -> Lowered<bool> {
        if !self.s.avx2.active {
            return Ok(false);
        }
        let action = self.s.avx2.inst_action[inst.index()];
        match action {
            InstAction::Normal => Ok(false),
            InstAction::Skip => Ok(true),
            InstAction::EmitPair(pair_idx) => {
                let p = self.s.avx2.pairs[pair_idx as usize];
                if p.folded_away {
                    return Ok(true);
                }
                let dst = self.float();
                self.emit_pair_into(pair_idx, p.kind, dst)?;
                Ok(true)
            }
            InstAction::EmitBroadcast { pair_idx, skip_scalar_def } => {
                let p = self.s.avx2.pairs[pair_idx as usize];
                if skip_scalar_def {
                    let dst = self.float();
                    self.emit_broadcast_value(p.lo, dst)?;
                    self.s.avx2.pairs[pair_idx as usize].reg = Some(dst);
                    self.s.vals[p.lo.index()] = Some(Vals::One(dst));
                    Ok(true)
                } else {
                    self.s.avx2.inst_action[inst.index()] = InstAction::Normal;
                    self.lower_inst(inst)?;
                    self.s.avx2.inst_action[inst.index()] = action;
                    let src = self.get_one(p.lo)?;
                    let dst = self.float();
                    self.push(MInst::VexInsertI128 {
                        dst: virt(dst),
                        src1: virt(src),
                        src2: virt(src),
                        imm: 1,
                    });
                    self.s.avx2.pairs[pair_idx as usize].reg = Some(dst);
                    Ok(true)
                }
            }
            InstAction::EmitMovemask { op, pair_idx } => {
                let src = self.get_ymm_operand(PairOperand::Pair(pair_idx))?;
                let dst = self.result(inst, 0).one();
                self.push(MInst::VexMovmsk {
                    op,
                    wide: true,
                    dst: virt(dst),
                    src: virt(src),
                });
                Ok(true)
            }
            InstAction::EmitStore32 { addr, offset, src } => {
                let ymm = self.get_ymm_operand(src)?;
                let dst = self.amode(addr, offset)?;
                self.push(MInst::VexStoreDquYmm { src: virt(ymm), dst });
                self.s.recent_stores.clear();
                Ok(true)
            }
            InstAction::EmitSplitBrif {
                op,
                pair_idx,
                hit_dest,
                miss_dest,
            } => {
                let ymm = self.get_ymm_operand(PairOperand::Pair(pair_idx))?;
                let tmp = self.int();
                self.push(MInst::VexMovmsk {
                    op,
                    wide: true,
                    dst: virt(tmp),
                    src: virt(ymm),
                });
                let taken = self.block_target(hit_dest, false)?;
                let not_taken = self.block_target(miss_dest, false)?;
                let deferred = std::mem::take(&mut self.s.deferred_sunk);
                self.push(MInst::Test {
                    width: Width::W32,
                    left: virt(tmp),
                    right: virt(tmp),
                });
                for &sunk_inst in &deferred {
                    self.lower_sunk_add(sunk_inst)?;
                }
                self.s.deferred_sunk = deferred;
                self.s.deferred_sunk.clear();
                self.push(MInst::Jcc {
                    cond: Cond::Ne,
                    taken,
                    not_taken,
                });
                self.end();
                Ok(true)
            }
            InstAction::EmitI64PairBind { block, slot_idx } => {
                let pp = self.s.avx2.i64_pair_params[block.index()][slot_idx as usize];
                self.s.vals[pp.vec_val.index()] = Some(Vals::One(pp.vreg));
                Ok(true)
            }
        }
    }
}
