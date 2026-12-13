use super::shapes::{SHAPE_STEP_COST, swapped};
use super::{FunctionGen, SLOT_BYTES};
use nanorust_ir::{BinaryOp, Block, CastOp, FunctionBuilder, IntCC, MemFlags, StackSlot, Type, Value};

pub const SCAN_BYTES: [u8; 8] = [0, 1, 0x20, 0x7f, 0x80, 0x81, 0xfe, 0xff];
pub const SCAN_NOISE_PER_MILLE: u64 = 60;
pub const SCAN_PLANT_PER_MILLE: u64 = 700;
pub const SCAN_CHAIN_MAX: u64 = 3;
pub const PREDICATE_DEPTH_MAX: u32 = 3;

impl FunctionGen<'_> {
    fn bounded(&mut self, builder: &mut FunctionBuilder, ty: Type, max: u64) -> Value {
        if self.shape.chance(400) {
            let quarter = max / 4;
            let choices = [0, 1, quarter.saturating_sub(1), quarter, quarter + 1, max / 2, max - 1, max];
            let count = (*self.shape.pick(&choices)).min(max);
            return builder.iconst(ty, u128::from(count));
        }
        self.masked(builder, ty, max - 1)
    }

    pub(super) fn scan_buffer(&mut self, builder: &mut FunctionBuilder, common: u8, stop: u8, align: u32) -> (StackSlot, Value) {
        let slot = builder.create_slot(SLOT_BYTES, align);
        let base = builder.stack_addr(slot, 0);
        let mut bytes = [common; SLOT_BYTES as usize];
        for byte in &mut bytes {
            if self.shape.chance(SCAN_NOISE_PER_MILLE) {
                *byte = *self.shape.pick(&SCAN_BYTES);
            }
        }
        if self.shape.chance(SCAN_PLANT_PER_MILLE) {
            bytes[self.shape.index(bytes.len())] = stop;
        }
        for (index, chunk) in bytes.as_chunks::<8>().0.iter().enumerate() {
            let word = u64::from_le_bytes(*chunk);
            let value = builder.iconst(Type::I64, u128::from(word));
            builder.store(MemFlags::aligned(1), value, base, i32::try_from(index * 8).expect("small"));
        }
        if self.shape.chance(250) {
            let value = self.shape_value(builder, Type::I64);
            let offset = self.shape.below(u64::from(SLOT_BYTES / 8)) * 8;
            builder.store(MemFlags::aligned(1), value, base, i32::try_from(offset).expect("small"));
        }
        (slot, base)
    }

    fn element_addr(&mut self, builder: &mut FunctionBuilder, base: Value, iv: Value, bytes: u32) -> Value {
        let index = match builder.body.value_type(iv) {
            Type::I64 => builder.cast(CastOp::Bitcast, Type::Ptr, iv),
            Type::Ptr => iv,
            _ => builder.cast(CastOp::Zext, Type::Ptr, iv),
        };
        let scaled = if bytes == 1 {
            index
        } else if self.shape.chance(500) {
            let amount = builder.iconst(Type::Ptr, u128::from(bytes.trailing_zeros()));
            builder.binary(BinaryOp::Ishl, index, amount)
        } else {
            let size = builder.iconst(Type::Ptr, u128::from(bytes));
            builder.binary(BinaryOp::Imul, index, size)
        };
        if self.shape.chance(500) {
            builder.binary(BinaryOp::Iadd, base, scaled)
        } else {
            builder.binary(BinaryOp::Iadd, scaled, base)
        }
    }

    fn loop_test(&mut self, builder: &mut FunctionBuilder, iv: Value, end: Value, stay: (Block, &[Value]), leave: (Block, &[Value])) {
        let (cc, stay_on_true) = *self
            .shape
            .pick(&[(IntCC::Ult, true), (IntCC::Ne, true), (IntCC::Uge, false), (IntCC::Eq, false)]);
        let cond = if self.shape.chance(300) {
            builder.icmp(swapped(cc), end, iv)
        } else {
            builder.icmp(cc, iv, end)
        };
        if stay_on_true {
            builder.brif(cond, stay.0, stay.1, leave.0, leave.1);
        } else {
            builder.brif(cond, leave.0, leave.1, stay.0, stay.1);
        }
    }

    fn byte_predicate(&mut self, builder: &mut FunctionBuilder, byte: Value, invariant: Value, depth: u32) -> Value {
        let nested = if depth < PREDICATE_DEPTH_MAX { 2 } else { 0 };
        match self.shape.weighted(&[8, 2, 2, 3, 2 * nested, nested]) {
            0 => {
                let cc = *self.shape.pick(IntCC::ALL);
                let constant = builder.iconst(Type::I8, u128::from(*self.shape.pick(&SCAN_BYTES)));
                if self.shape.chance(300) {
                    builder.icmp(cc, constant, byte)
                } else {
                    builder.icmp(cc, byte, constant)
                }
            }
            1 => {
                let cc = *self.shape.pick(&[IntCC::Eq, IntCC::Ne]);
                builder.icmp(cc, byte, invariant)
            }
            2 => {
                let mask = *self.shape.pick(&[0x80u8, 0xc0, 0x0f]);
                let key = *self.shape.pick(&[0, 0x80, mask]);
                let mask = builder.iconst(Type::I8, u128::from(mask));
                let masked = builder.binary(BinaryOp::Band, byte, mask);
                let key = builder.iconst(Type::I8, u128::from(key));
                let cc = *self.shape.pick(&[IntCC::Eq, IntCC::Ne]);
                builder.icmp(cc, masked, key)
            }
            3 => {
                let op = *self.shape.pick(&[BinaryOp::Iadd, BinaryOp::Isub]);
                let delta = builder.iconst(Type::I8, u128::from(*self.shape.pick(&[1u8, 0x30, 0x41, 0x61, 0x80])));
                let moved = builder.binary(op, byte, delta);
                let bound = builder.iconst(Type::I8, u128::from(*self.shape.pick(&[1u8, 10, 26, 0x80, 0xff])));
                let cc = *self.shape.pick(&[IntCC::Ult, IntCC::Ule, IntCC::Uge, IntCC::Ugt]);
                builder.icmp(cc, moved, bound)
            }
            4 => {
                let op = if self.shape.chance(500) { BinaryOp::Bor } else { BinaryOp::Band };
                let p = self.byte_predicate(builder, byte, invariant, depth + 1);
                let q = self.byte_predicate(builder, byte, invariant, depth + 1);
                builder.binary(op, p, q)
            }
            _ => {
                let p = self.byte_predicate(builder, byte, invariant, depth + 1);
                let one = builder.iconst(Type::I8, 1);
                builder.binary(BinaryOp::Bxor, p, one)
            }
        }
    }

    pub(super) fn byte_scan(&mut self, builder: &mut FunctionBuilder) {
        if !self.spend(u64::from(SLOT_BYTES) * SHAPE_STEP_COST) {
            return;
        }
        let stop = *self.shape.pick(&SCAN_BYTES);
        let common = *self.shape.pick(&SCAN_BYTES);
        let (_, base) = self.scan_buffer(builder, common, stop, 1);
        let iv_ty = *self.shape.pick(&[Type::I64, Type::I64, Type::I32, Type::Ptr]);
        let count_ty = if iv_ty == Type::I32 { Type::I32 } else { Type::I64 };
        let count = self.bounded(builder, count_ty, u64::from(SLOT_BYTES));
        let invariant = self.shape_value(builder, Type::I8);
        let switch_mode = self.shape.chance(250);
        let with_args = !switch_mode && self.shape.chance(500);
        let dirty = with_args && self.shape.chance(300);
        let cell = if iv_ty != Type::Ptr && self.shape.chance(250) {
            Some(if self.shape.chance(400) {
                let offset = builder.iconst(Type::Ptr, u128::from(self.shape.below(u64::from(SLOT_BYTES / 8)) * 8));
                builder.binary(BinaryOp::Iadd, base, offset)
            } else {
                let slot = builder.create_slot(8, 8);
                let addr = builder.stack_addr(slot, 0);
                let zero = builder.iconst(Type::I64, 0);
                builder.store(MemFlags::aligned(8), zero, addr, 0);
                addr
            })
        } else {
            None
        };
        let (start, end) = if iv_ty == Type::Ptr {
            let length = builder.cast(CastOp::Bitcast, Type::Ptr, count);
            (base, builder.binary(BinaryOp::Iadd, base, length))
        } else {
            (builder.iconst(iv_ty, 0), count)
        };
        let header = builder.create_block();
        let iv = builder.append_block_param(header, iv_ty);
        let taint = dirty.then(|| builder.append_block_param(header, Type::I64));
        let first = builder.create_block();
        let latch = builder.create_block();
        let found = builder.create_block();
        let done = builder.create_block();
        let join = builder.create_block();
        let position = builder.append_block_param(join, iv_ty);
        let tag = builder.append_block_param(join, Type::I64);
        if with_args {
            for block in [found, done] {
                builder.append_block_param(block, iv_ty);
                if dirty {
                    builder.append_block_param(block, Type::I64);
                }
            }
        }
        let mut initial = vec![start];
        if dirty {
            initial.push(self.shape_value(builder, Type::I64));
        }
        builder.jump(header, &initial);
        builder.switch_to_block(header);
        let mut exit_args = Vec::new();
        if with_args {
            exit_args.push(iv);
            exit_args.extend(taint);
        }
        self.loop_test(builder, iv, end, (first, &[]), (done, &exit_args));
        let chain = self.shape.between(1, SCAN_CHAIN_MAX);
        let switch_at = if switch_mode { self.shape.below(chain) } else { chain };
        let mut block = first;
        let mut byte = None;
        for step in 0..chain {
            builder.switch_to_block(block);
            builder.seal_block(block);
            let loaded = match byte {
                Some(loaded) => loaded,
                None => {
                    let addr = if iv_ty == Type::Ptr {
                        iv
                    } else {
                        self.element_addr(builder, base, iv, 1)
                    };
                    builder.load(Type::I8, MemFlags::aligned(1), addr, 0)
                }
            };
            byte = Some(loaded);
            let next = if step + 1 == chain { latch } else { builder.create_block() };
            if step == switch_at {
                let first_case = self.shape.index(SCAN_BYTES.len());
                let cases = self.shape.between(1, 4) as usize;
                let to_found = self.shape.chance(500);
                let target = if to_found { found } else { next };
                let cases: Vec<(u128, Block)> = (0..cases)
                    .map(|case| (u128::from(SCAN_BYTES[(first_case + case) % SCAN_BYTES.len()]), target))
                    .collect();
                builder.switch(loaded, &cases, if to_found { next } else { found });
            } else {
                let stops = self.byte_predicate(builder, loaded, invariant, 0);
                if self.shape.chance(700) {
                    builder.brif(stops, found, &exit_args, next, &[]);
                } else {
                    builder.brif(stops, next, &[], found, &exit_args);
                }
            }
            block = next;
        }
        builder.switch_to_block(latch);
        builder.seal_block(latch);
        let one = builder.iconst(iv_ty, 1);
        let next = builder.binary(BinaryOp::Iadd, iv, one);
        if let Some(cell) = cell {
            builder.store(MemFlags::aligned(1), next, cell, 0);
        }
        let mut back = vec![next];
        if dirty {
            back.push(builder.iconst(Type::I64, u128::from(self.shape.below(4))));
        }
        builder.jump(header, &back);
        builder.seal_block(header);
        for (block, marker) in [(found, 1u128), (done, 2)] {
            builder.switch_to_block(block);
            builder.seal_block(block);
            let params = builder.block_params(block).to_vec();
            let marker = builder.iconst(Type::I64, marker);
            let at = params.first().copied().unwrap_or(iv);
            let marker = match params.get(1) {
                Some(taint) => builder.binary(BinaryOp::Bxor, *taint, marker),
                None => marker,
            };
            builder.jump(join, &[at, marker]);
        }
        builder.switch_to_block(join);
        builder.seal_block(join);
        let position = match iv_ty {
            Type::I64 => position,
            Type::I32 => builder.cast(CastOp::Zext, Type::I64, position),
            _ => {
                let distance = builder.binary(BinaryOp::Isub, position, base);
                builder.cast(CastOp::Bitcast, Type::I64, distance)
            }
        };
        self.pool.push(position);
        self.pool.push(tag);
        if let Some(cell) = cell {
            let seen = builder.load(Type::I64, MemFlags::aligned(1), cell, 0);
            self.pool.push(seen);
        }
    }
}
