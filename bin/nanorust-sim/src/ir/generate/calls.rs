use super::loops::SCAN_BYTES;
use super::shapes::SHAPE_STEP_COST;
use super::{FunctionGen, SLOT_BYTES};
use nanorust_ir::{BinaryOp, CastOp, FuncId, FunctionBuilder, IntCC, Linkage, MemFlags, Module, Signature, Type, Value, Visibility};

pub const LIBC_PER_MILLE: u64 = 600;
pub const COMPARE_LENGTHS: [u64; 17] = [0, 1, 2, 3, 4, 6, 7, 8, 10, 12, 16, 20, 24, 28, 32, 33, 64];
pub const COMPARE_VARIABLE_LENGTH_MAX: u64 = 31;
pub const HEAP_SIZES: [u64; 6] = [8, 16, 32, 64, 8192, 8193];

#[derive(Clone, Copy)]
pub(super) struct Libc {
    memcmp: FuncId,
    bcmp: FuncId,
    malloc: FuncId,
    calloc: FuncId,
    free: FuncId,
}

pub(super) fn declare_libc(module: &mut Module) -> Libc {
    let mut import = |name: &str, params: &[Type], returns: &[Type]| {
        module.declare_func(name, Signature::new(params, returns), Linkage::Import, Visibility::Default)
    };
    Libc {
        memcmp: import("memcmp", &[Type::Ptr, Type::Ptr, Type::Ptr], &[Type::I32]),
        bcmp: import("bcmp", &[Type::Ptr, Type::Ptr, Type::Ptr], &[Type::I32]),
        malloc: import("malloc", &[Type::I64], &[Type::Ptr]),
        calloc: import("calloc", &[Type::I64, Type::I64], &[Type::Ptr]),
        free: import("free", &[Type::Ptr], &[]),
    }
}

impl FunctionGen<'_> {
    fn compare_operand(&mut self, builder: &mut FunctionBuilder, length: u64) -> Value {
        let offset = i32::try_from(self.shape.below(u64::from(SLOT_BYTES) - length + 1)).expect("small");
        if self.region_count() > 0 && self.shape.chance(600) {
            let region = self.shape.index(self.region_count());
            return self.region_addr(builder, region, offset);
        }
        let common = *self.shape.pick(&SCAN_BYTES);
        let (slot, _) = self.scan_buffer(builder, common, common, 1);
        builder.stack_addr(slot, offset)
    }

    pub(super) fn libc_compare(&mut self, builder: &mut FunctionBuilder) {
        let libc = self.libc.expect("weighted 0 without imports");
        if !self.spend(SHAPE_STEP_COST) {
            return;
        }
        let variable = self.shape.chance(100);
        let length = if variable {
            COMPARE_VARIABLE_LENGTH_MAX
        } else {
            *self.shape.pick(&COMPARE_LENGTHS)
        };
        let a = self.compare_operand(builder, length);
        let b = if self.shape.chance(300) {
            a
        } else {
            self.compare_operand(builder, length)
        };
        let count = if variable {
            let masked = self.masked(builder, Type::I64, COMPARE_VARIABLE_LENGTH_MAX);
            builder.cast(CastOp::Bitcast, Type::Ptr, masked)
        } else if self.shape.chance(300) {
            let wide = builder.iconst(Type::I64, u128::from(length));
            builder.cast(CastOp::Bitcast, Type::Ptr, wide)
        } else {
            builder.iconst(Type::Ptr, u128::from(length))
        };
        let ordered = self.shape.chance(600);
        let callee = if ordered { libc.memcmp } else { libc.bcmp };
        let order = builder.call(callee, &[a, b, count], &[Type::I32])[0];
        let zero = builder.iconst(Type::I32, 0);
        match self.shape.below(if ordered { 8 } else { 5 }) {
            0 => {
                let cc = *self.shape.pick(&[IntCC::Eq, IntCC::Ne]);
                let seen = builder.icmp(cc, order, zero);
                self.pool.push(seen);
            }
            1 => {
                let x = self.shape_value(builder, Type::I64);
                let y = self.shape_value(builder, Type::I64);
                let seen = builder.select(order, x, y);
                self.pool.push(seen);
            }
            2 => {
                let differs = builder.create_block();
                let join = builder.create_block();
                let seen = builder.append_block_param(join, Type::I64);
                let x = self.shape_value(builder, Type::I64);
                let y = self.shape_value(builder, Type::I64);
                builder.brif(order, differs, &[], join, &[x]);
                builder.switch_to_block(differs);
                builder.seal_block(differs);
                builder.jump(join, &[y]);
                builder.switch_to_block(join);
                builder.seal_block(join);
                self.pool.push(seen);
            }
            3 => {
                let twice = builder.binary(BinaryOp::Band, order, order);
                let seen = builder.icmp(IntCC::Ne, twice, zero);
                self.pool.push(seen);
            }
            4 => {
                let next = builder.create_block();
                let carried = builder.append_block_param(next, Type::I32);
                builder.jump(next, &[order]);
                builder.switch_to_block(next);
                builder.seal_block(next);
                let seen = builder.icmp(IntCC::Eq, carried, zero);
                self.pool.push(seen);
            }
            5 => {
                let cc = *self.shape.pick(&[IntCC::Slt, IntCC::Sgt, IntCC::Sle, IntCC::Sge]);
                let seen = builder.icmp(cc, order, zero);
                self.pool.push(seen);
            }
            6 => {
                let less = builder.icmp(IntCC::Slt, order, zero);
                let same = builder.icmp(IntCC::Eq, order, zero);
                self.pool.extend([less, same]);
            }
            _ => {
                let amount = builder.iconst(Type::I32, 31);
                let sign = builder.binary(BinaryOp::Sshr, order, amount);
                self.pool.push(sign);
            }
        }
    }

    pub(super) fn heap(&mut self, builder: &mut FunctionBuilder) {
        let libc = self.libc.expect("weighted 0 without imports");
        if !self.spend(2 * SHAPE_STEP_COST) {
            return;
        }
        let size = *self.shape.pick(&HEAP_SIZES);
        let used = size.min(u64::from(SLOT_BYTES));
        let zeroed = self.shape.chance(400);
        let block = if zeroed {
            let (count, element) = if size.is_multiple_of(8) && self.shape.chance(500) {
                (size / 8, 8)
            } else {
                (1, size)
            };
            let count = builder.iconst(Type::I64, u128::from(count));
            let element = builder.iconst(Type::I64, u128::from(element));
            builder.call(libc.calloc, &[count, element], &[Type::Ptr])[0]
        } else {
            let size = builder.iconst(Type::I64, u128::from(size));
            builder.call(libc.malloc, &[size], &[Type::Ptr])[0]
        };
        if !zeroed || self.shape.chance(400) {
            let byte = self.shape_value(builder, Type::I8);
            let length = builder.iconst(Type::I64, u128::from(used));
            builder.memset(block, byte, length);
        }
        let mut through = block;
        let mut volatile = false;
        match self.shape.below(8) {
            0 => {
                let null = builder.iconst(Type::Ptr, 0);
                let is_null = builder.icmp(IntCC::Eq, block, null);
                self.pool.push(is_null);
            }
            1 => {
                let cond = self.shape_condition(builder);
                let sentinel = builder.iconst(Type::Ptr, 8);
                let either = builder.select(cond, block, sentinel);
                let dangling = builder.icmp(IntCC::Eq, either, sentinel);
                self.pool.push(dangling);
            }
            2 => {
                let near = builder.iconst(Type::Ptr, u128::from(self.shape.below(used)));
                let far = builder.iconst(Type::Ptr, u128::from(self.shape.below(used)));
                let near = builder.binary(BinaryOp::Iadd, block, near);
                let far = builder.binary(BinaryOp::Iadd, block, far);
                let distance = builder.binary(BinaryOp::Isub, far, near);
                let distance = builder.cast(CastOp::Bitcast, Type::I64, distance);
                self.pool.push(distance);
            }
            3 => {
                let holder = builder.create_slot(8, 8);
                let addr = builder.stack_addr(holder, 0);
                builder.store(MemFlags::aligned(8), block, addr, 0);
                through = builder.load(Type::Ptr, MemFlags::aligned(8), addr, 0);
            }
            4 => {
                let cell = builder.data_addr(self.cell, 0);
                builder.store(MemFlags::aligned(8), block, cell, 0);
            }
            5 => volatile = true,
            _ => {}
        }
        for _ in 0..self.shape.between(1, 3) {
            let ty = *self.shape.pick(&[Type::I8, Type::I16, Type::I32, Type::I64]);
            let bytes = ty.bytes();
            let offset = self.shape.below(used / u64::from(bytes)) * u64::from(bytes);
            let (addr, offset) = if self.shape.chance(500) {
                let delta = builder.iconst(Type::Ptr, u128::from(offset));
                (builder.binary(BinaryOp::Iadd, through, delta), 0)
            } else {
                (through, i32::try_from(offset).expect("small"))
            };
            if self.shape.chance(600) {
                let value = self.shape_value(builder, ty);
                builder.store(MemFlags::aligned(bytes), value, addr, offset);
            }
            let flags = MemFlags {
                align_log2: bytes.trailing_zeros() as u8,
                volatile,
            };
            let loaded = builder.load(ty, flags, addr, offset);
            self.pool.push(loaded);
        }
        if !self.slots.is_empty() && self.shape.chance(400) {
            let slot = self.slots[self.shape.index(self.slots.len())];
            let addr = builder.stack_addr(slot, 0);
            let length = builder.iconst(Type::I64, u128::from(used.min(32)));
            if self.shape.chance(500) {
                builder.memcpy(addr, block, length);
            } else {
                builder.memcpy(block, addr, length);
            }
        }
        builder.call(libc.free, &[block], &[]);
    }
}
