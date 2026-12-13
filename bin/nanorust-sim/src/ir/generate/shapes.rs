use super::{FUNCTION_COST_MAX, FunctionGen, scalar_bits};
use nanorust_ir::{BinaryOp, FunctionBuilder, IntCC, Type, Value};

pub const SHAPE_SEED_SALT: u64 = 0x7368_6170_6573_0001;
pub const SHAPE_MODULE_PER_MILLE: u64 = 600;
pub const SHAPE_PER_MILLE: u64 = 60;
pub const SHAPE_STEP_COST: u64 = 12;
pub const FLAT_PER_MILLE: u64 = 120;
pub const FLAT_HUGE_PER_MILLE: u64 = 300;
pub const FLAT_INSTS: u64 = 90;
pub const FLAT_HUGE_INSTS: u64 = 500;
pub const VARIABLE_LENGTH_PER_MILLE: u64 = 150;
pub const VARIABLE_LENGTH_MAX: u64 = 31;
pub const WIDE_ATOMIC_PER_MILLE: u64 = 150;

type Emit<G> = dyn Fn(&mut G, &mut FunctionBuilder);

impl FunctionGen<'_> {
    pub(super) fn shape(&mut self, builder: &mut FunctionBuilder, depth: u32) {
        let loops = u64::from(!self.flat);
        let libc = u64::from(self.libc.is_some());
        let frame = u64::from(!self.big_frame);
        let table: &[(u64, &Emit<Self>)] = &[
            (6 * loops, &Self::byte_scan),
            (5 * loops, &Self::byte_compare),
            (5 * loops, &Self::reduce_loop),
            (3 * loops, &Self::zero_check),
            (3, &Self::select_slots),
            (3 * loops, &move |this, builder| this.phased_loop(builder, depth)),
            (4 * libc, &Self::libc_compare),
            (3 * libc, &Self::heap),
            (4, &Self::idiom),
            (3 * loops, &Self::range_facts),
            (2, &Self::unreachable_arm),
            (4, &Self::fused),
            (3, &Self::const_load),
            (3, &Self::record_call),
            (frame, &Self::big_frame),
            (2 * loops, &Self::fill_single),
            (2 * loops, &Self::promoted_cell),
        ];
        let weights: Vec<u64> = table.iter().map(|(weight, _)| *weight).collect();
        table[self.shape.weighted(&weights)].1(self, builder);
    }

    pub(super) fn spend(&mut self, units: u64) -> bool {
        let total = self.multiplier * units;
        if self.cost + total > FUNCTION_COST_MAX {
            return false;
        }
        self.cost += total;
        true
    }

    pub(super) fn shape_value(&mut self, builder: &mut FunctionBuilder, ty: Type) -> Value {
        let candidates = self.of_type(builder, ty);
        if candidates.is_empty() || self.shape.chance(200) {
            let bits = scalar_bits(self.shape, ty);
            return builder.iconst(ty, bits);
        }
        candidates[self.shape.index(candidates.len())]
    }

    pub(super) fn shape_condition(&mut self, builder: &mut FunctionBuilder) -> Value {
        let ty = *self.shape.pick(&[Type::I8, Type::I32, Type::I64]);
        let a = self.shape_value(builder, ty);
        let b = self.shape_value(builder, ty);
        let cc = *self.shape.pick(IntCC::ALL);
        builder.icmp(cc, a, b)
    }

    pub(super) fn masked(&mut self, builder: &mut FunctionBuilder, ty: Type, mask: u64) -> Value {
        let raw = self.shape_value(builder, ty);
        let mask = builder.iconst(ty, u128::from(mask));
        builder.binary(BinaryOp::Band, raw, mask)
    }
}

pub(super) fn swapped(cc: IntCC) -> IntCC {
    match cc {
        IntCC::Ult => IntCC::Ugt,
        IntCC::Ugt => IntCC::Ult,
        IntCC::Ule => IntCC::Uge,
        IntCC::Uge => IntCC::Ule,
        IntCC::Slt => IntCC::Sgt,
        IntCC::Sgt => IntCC::Slt,
        IntCC::Sle => IntCC::Sge,
        IntCC::Sge => IntCC::Sle,
        other => other,
    }
}

pub(super) fn inverse(cc: IntCC) -> IntCC {
    match cc {
        IntCC::Eq => IntCC::Ne,
        IntCC::Ne => IntCC::Eq,
        IntCC::Ult => IntCC::Uge,
        IntCC::Uge => IntCC::Ult,
        IntCC::Ule => IntCC::Ugt,
        IntCC::Ugt => IntCC::Ule,
        IntCC::Slt => IntCC::Sge,
        IntCC::Sge => IntCC::Slt,
        IntCC::Sle => IntCC::Sgt,
        IntCC::Sgt => IntCC::Sle,
    }
}
