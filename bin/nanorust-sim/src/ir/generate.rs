use nanorust_ir::{
    AbiParam, ArmOp, AtomicOrdering, BinaryOp, Block, Callee, CastOp, Data, DataId, DataInit, FloatCC, FuncId, FunctionBuilder, IntCC,
    Lanes, Linkage, MemFlags, Module, OverflowOp, ParamKind, Reloc, RmwOp, SigId, Signature, StackSlot, SymbolRef, Type, UnaryOp, Value,
    VectorOp, VectorShiftOp, Visibility, X86Op,
};
use nanorust_sim_core::Prng;

pub const FUNCTIONS_MAX: u64 = 5;
pub const ARM_SEED_SALT: u64 = 0x6172_6d6f_7073_0001;
pub const ARM_MODULE_PER_MILLE: u64 = 250;
pub const ARM_CONSTANT_OPERAND_PER_MILLE: u64 = 500;
pub const ARM_CONSTANT_OPERAND_MAX: u64 = 64;
pub const WIDE_SEED_SALT: u64 = 0x7769_6465_6e65_0001;
pub const TAIL_CALL_PER_MILLE: u64 = 500;
pub const SYSV_INT_ARG_REGISTERS: u32 = 6;
pub const SYSV_FLOAT_ARG_REGISTERS: u32 = 8;
pub const AAPCS64_INT_ARG_REGISTERS: u32 = 8;
pub const AAPCS64_FLOAT_ARG_REGISTERS: u32 = 8;
pub const STACK_ALIGN_BYTES: u32 = 16;
pub const INDEX_VARIABLE_MIN: u64 = 4;
pub const PTR_ARITHMETIC_IN_I64_PER_MILLE: u64 = 300;
pub const SHARED_SWITCH_PER_MILLE: u64 = 300;
pub const SHARED_SWITCH_CASES_MIN: u64 = 3;
pub const SHARED_SWITCH_START_MAX: u64 = 8;
pub const OFFSET_INDEX_PER_MILLE: u64 = 330;
pub const ODD_STRIDE: u64 = 3;
pub const ODD_STRIDE_PER_MILLE: u64 = 150;
pub const STRUCTURED_SHUFFLE_PER_MILLE: u64 = 500;
pub const SWAP_CHUNKS: [u32; 3] = [2, 2, 4];
pub const SHAPE_SEED_SALT: u64 = 0x7368_6170_6573_0001;
pub const SHAPE_MODULE_PER_MILLE: u64 = 600;
pub const SHAPE_PER_MILLE: u64 = 60;
pub const SHAPE_NEGATIVE_PER_MILLE: u64 = 150;
pub const SHAPE_STEP_COST: u64 = 12;
pub const LIBC_PER_MILLE: u64 = 600;
pub const SCAN_BYTES: [u8; 8] = [0, 1, 0x20, 0x7f, 0x80, 0x81, 0xfe, 0xff];
pub const SCAN_NOISE_PER_MILLE: u64 = 60;
pub const SCAN_PLANT_PER_MILLE: u64 = 700;
pub const SCAN_CHAIN_MAX: u64 = 3;
pub const PREDICATE_DEPTH_MAX: u32 = 3;
pub const COMPARE_TRIPS: [u64; 14] = [1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 48];
pub const COMPARE_LENGTHS: [u64; 17] = [0, 1, 2, 3, 4, 6, 7, 8, 10, 12, 16, 20, 24, 28, 32, 33, 64];
pub const COMPARE_VARIABLE_LENGTH_MAX: u64 = 31;
pub const ZERO_CHECK_LENGTHS: [u64; 10] = [1, 2, 3, 4, 7, 8, 9, 16, 33, 64];
pub const ZERO_CHECK_HEADER_VALUE_PER_MILLE: u64 = 300;
pub const ZERO_CHECK_HEADER_CURSOR_PER_MILLE: u64 = 0;
pub const ZERO_CHECK_BURST: u64 = 52;
pub const ZERO_CHECK_BURST_PER_MILLE: u64 = 50;
pub const ZERO_CHECK_STEP_COST: u64 = 6;
pub const SCAN_LIMIT_PAST_BUFFER_PER_MILLE: u64 = 0;
pub const SCAN_PAST_LIMIT: u64 = 80;
pub const HEAP_SIZES: [u64; 6] = [8, 16, 32, 64, 8192, 8193];
pub const PHASED_TRIPS_MIN: u64 = 3;
pub const PHASED_TRIPS_MAX: u64 = 12;
pub const FLAT_PER_MILLE: u64 = 120;
pub const FLAT_HUGE_PER_MILLE: u64 = 300;
pub const FLAT_INSTS: u64 = 90;
pub const FLAT_HUGE_INSTS: u64 = 500;
pub const VOLATILE_PER_MILLE: u64 = 80;
pub const SPECIAL_FLOAT_PER_MILLE: u64 = 80;
pub const SPECIAL_FLOATS: [u64; 6] = [
    0x7ff8_0000_0000_0000,
    0xfff8_0000_0000_0000,
    0x7ff4_0000_0000_0001,
    0xfff0_0000_0000_0000,
    0x0000_0000_0000_0001,
    0x8000_0000_0000_0000,
];
pub const VARIABLE_LENGTH_PER_MILLE: u64 = 150;
pub const VARIABLE_LENGTH_MAX: u64 = 31;
pub const WIDE_ATOMIC_PER_MILLE: u64 = 150;
pub const ARM_RUN_MAX: u64 = 8;
pub const RECURSION_DEPTH_MAX: u64 = 7;
pub const RECORD_FIELDS: u32 = 4;
pub const CONST_DATA_RELOC_BYTES: u64 = 24;
pub const BIG_FRAME_BYTES: [u32; 3] = [8192, 8192, 70_000];
pub const BIG_FRAME_ALIGNS: [u32; 5] = [16, 4096, 8192, 8192, 65536];
pub const LEAF_PARAMS_MAX: u64 = 6;
pub const LEAF_STEPS_MAX: u64 = 60;
pub const LEAF_LOCALS_MAX: u64 = 4;
pub const LEAF_TRIPS_MASK: u128 = 15;
pub const FILL_UNIFORM_PER_MILLE: u64 = 400;
pub const FRESH_SELECT_SLOTS_PER_MILLE: u64 = 600;
pub const PARAMS_MAX: u64 = 9;
pub const DATAS_MAX: u64 = 2;
pub const DATA_BYTES: u32 = 64;
pub const REGION_DEPTH_MAX: u32 = 3;
pub const INSTS_PER_REGION_MAX: u64 = 12;
pub const LOOP_ITERATIONS_MAX: u64 = 6;
pub const SLOTS_MAX: u64 = 3;
pub const SLOT_BYTES: u32 = 64;
pub const RECORD_BYTES: u32 = 32;
pub const NOALIAS_PER_MILLE: u64 = 300;
pub const NOALIAS_SEED_SALT: u64 = 0x6e6f_616c_6961_7300;
pub const INVOKE_SEED_SALT: u64 = 0x696e_766f_6b65_0001;
pub const INVOKE_PER_MILLE: u64 = 750;
pub const FILL_PER_MILLE: u64 = 300;
pub const ROTATE_PER_MILLE: u64 = 400;
pub const MERGE_PARAMS_MAX: u64 = 3;
pub const CALLS_PER_FUNCTION_MAX: u32 = 3;
pub const LOOP_MULTIPLIER_MAX: u64 = 64;
pub const FUNCTION_COST_MAX: u64 = 40_000;
pub const SWITCH_CASES_MAX: u64 = 12;
pub const SWITCH_SPAN: u64 = 16;
pub const SLOT_ALIGNS: [u32; 6] = [16, 16, 16, 32, 64, 128];
pub const DIVISORS: [u128; 16] = [
    1,
    2,
    3,
    5,
    7,
    8,
    10,
    16,
    25,
    60,
    100,
    125,
    641,
    1000,
    0x7fff_ffff,
    0xffff_ffff_0000_0001,
];

pub const SCALARS: [Type; 7] = [Type::I8, Type::I16, Type::I32, Type::I64, Type::I128, Type::F32, Type::F64];
pub const ABI_SCALARS: [Type; 6] = [Type::I8, Type::I16, Type::I32, Type::I64, Type::F32, Type::F64];

pub struct Generated {
    pub module: Module,
    pub exports: Vec<FuncId>,
}

#[derive(Clone, Copy)]
struct Features {
    wide: bool,
    floats: bool,
    rounding: bool,
    frem: bool,
    atomics: bool,
    vectors: bool,
    arm: bool,
}

impl Features {
    fn scalars(self) -> Vec<Type> {
        SCALARS
            .iter()
            .copied()
            .filter(|ty| (self.wide || *ty != Type::I128) && (self.floats || !ty.is_float()))
            .collect()
    }

    fn abi_scalars(self) -> Vec<Type> {
        ABI_SCALARS.iter().copied().filter(|ty| self.floats || !ty.is_float()).collect()
    }
}

struct FunctionGen<'a> {
    features: Features,
    scalars: Vec<Type>,
    prng: &'a mut Prng,
    arm_prng: &'a mut Prng,
    arm_next: &'a mut usize,
    wide: &'a mut Prng,
    pool: Vec<Value>,
    slots: Vec<StackSlot>,
    callees: &'a [(FuncId, Signature, u64, SigId)],
    datas: Vec<(DataId, bool)>,
    noalias: Option<Value>,
    cell: DataId,
    rotate: bool,
    calls: u32,
    multiplier: u64,
    cost: u64,
    tiny: bool,
    shape: &'a mut Prng,
    shapes: bool,
    libc: Option<Libc>,
    helpers: Option<Helpers>,
    flat: bool,
    big_frame: bool,
}

#[derive(Clone, Copy)]
struct Helpers {
    record: FuncId,
    forward: FuncId,
    recurse: FuncId,
    recurse_sig: SigId,
    constants: DataId,
}

#[derive(Clone, Copy)]
struct Libc {
    memcmp: FuncId,
    bcmp: FuncId,
    malloc: FuncId,
    calloc: FuncId,
    free: FuncId,
}

pub fn generate(seed: u64) -> Generated {
    let mut prng = Prng::new(seed);
    let mut arm_prng = Prng::new(seed ^ ARM_SEED_SALT);
    let mut wide = Prng::new(seed ^ WIDE_SEED_SALT);
    let arm = arm_prng.chance(ARM_MODULE_PER_MILLE);
    let mut arm_next = arm_prng.index(ArmOp::ALL.len());
    let features = Features {
        wide: prng.chance(500),
        floats: prng.chance(700),
        rounding: prng.chance(500),
        frem: prng.chance(500),
        atomics: prng.chance(400),
        vectors: prng.chance(300),
        arm,
    };
    let scalars = features.scalars();
    let abi_scalars = features.abi_scalars();
    let mut module = Module::new();
    let mut shape = Prng::new(seed ^ SHAPE_SEED_SALT);
    let shapes = shape.chance(SHAPE_MODULE_PER_MILLE);
    let libc = (shapes && shape.chance(LIBC_PER_MILLE)).then(|| declare_libc(&mut module));
    let helper_funcs = shapes.then(|| declare_helpers(&mut module, &mut shape));
    let count = prng.between(1, FUNCTIONS_MAX);
    let mut declared: Vec<(FuncId, Signature, u64, SigId)> = Vec::new();
    let mut datas = Vec::new();
    for index in 0..prng.between(0, DATAS_MAX) {
        let bytes: Vec<u8> = (0..DATA_BYTES).map(|_| prng.next_u64() as u8).collect();
        let tls = prng.chance(300);
        let id = module.declare_data(Data {
            name: format!("d{index}"),
            linkage: Linkage::Local,
            visibility: Visibility::Default,
            align: 16,
            mutable: true,
            tls,
            section: None,
            init: Some(DataInit::Bytes { bytes, relocs: Vec::new() }),
        });
        datas.push((id, tls));
    }
    let cell = module.declare_data(Data {
        name: "cell".to_string(),
        linkage: Linkage::Local,
        visibility: Visibility::Default,
        align: 8,
        mutable: true,
        tls: false,
        section: None,
        init: Some(DataInit::Bytes {
            bytes: vec![0; 8],
            relocs: Vec::new(),
        }),
    });
    let helpers = helper_funcs.map(|(record, forward, recurse, recurse_sig, _)| {
        let zeros = module.declare_data(Data {
            name: "zeros".to_string(),
            linkage: Linkage::Local,
            visibility: Visibility::Default,
            align: 16,
            mutable: true,
            tls: false,
            section: None,
            init: Some(DataInit::Zeros(u64::from(DATA_BYTES))),
        });
        let constants = DataId::new(module.datas.len());
        let mut bytes: Vec<u8> = (0..DATA_BYTES).map(|_| shape.next_u64() as u8).collect();
        bytes[..CONST_DATA_RELOC_BYTES as usize].fill(0);
        let relocs = vec![
            Reloc {
                offset: 0,
                target: SymbolRef::Func(recurse),
                addend: 0,
            },
            Reloc {
                offset: 8,
                target: SymbolRef::Data(zeros),
                addend: 8,
            },
            Reloc {
                offset: 16,
                target: SymbolRef::Data(constants),
                addend: 32,
            },
        ];
        module.declare_data(Data {
            name: "constants".to_string(),
            linkage: Linkage::Local,
            visibility: Visibility::Default,
            align: *shape.pick(&[8, 16]),
            mutable: false,
            tls: false,
            section: None,
            init: Some(DataInit::Bytes { bytes, relocs }),
        });
        datas.push((zeros, false));
        Helpers {
            record,
            forward,
            recurse,
            recurse_sig,
            constants,
        }
    });
    let mut side = Prng::new(seed ^ NOALIAS_SEED_SALT);
    let mut invoke_prng = Prng::new(seed ^ INVOKE_SEED_SALT);
    let mut exports = Vec::new();
    for index in 0..count {
        let export = index + 1 == count || prng.chance(400);
        let tiny = !export && prng.chance(300);
        let palette: &[Type] = if export { &abi_scalars } else { &scalars };
        let params: Vec<Type> = (0..prng.between(0, PARAMS_MAX)).map(|_| *prng.pick(palette)).collect();
        let returns: Vec<Type> = if export {
            vec![*prng.pick(palette)]
        } else {
            let mut returns: Vec<Type> = (0..prng.between(1, 2)).map(|_| *prng.pick(palette)).collect();
            if returns.len() > 1 && returns.contains(&Type::I128) {
                returns.truncate(1);
            }
            returns
        };
        let mut sig = Signature::new(&params, &returns);
        let noalias = !export && side.chance(NOALIAS_PER_MILLE);
        if noalias {
            sig.params.push(AbiParam {
                ty: Type::Ptr,
                kind: ParamKind::NoAlias { bytes: SLOT_BYTES },
            });
        }
        let linkage = if export { Linkage::Export } else { Linkage::Local };
        let id = module.declare_func(&format!("f{index}"), sig.clone(), linkage, Visibility::Default);
        let sig_id = module.add_sig(sig.clone());
        let mut builder = FunctionBuilder::new(&sig);
        let entry = builder.entry_block();
        let mut pool: Vec<Value> = builder.block_params(entry).to_vec();
        let noalias = if noalias { pool.pop() } else { None };
        let flat = shapes && !tiny && shape.chance(FLAT_PER_MILLE);
        let mut function = FunctionGen {
            features,
            scalars: scalars.clone(),
            prng: &mut prng,
            arm_prng: &mut arm_prng,
            arm_next: &mut arm_next,
            wide: &mut wide,
            pool,
            slots: Vec::new(),
            callees: &declared,
            datas: datas.clone(),
            noalias,
            cell,
            rotate: side.chance(ROTATE_PER_MILLE),
            calls: 0,
            multiplier: 1,
            cost: 0,
            tiny,
            shape: &mut shape,
            shapes,
            libc,
            helpers,
            flat,
            big_frame: false,
        };
        let slots = function.prng.between(0, SLOTS_MAX);
        let mut aligns = Vec::new();
        for _ in 0..slots {
            let align = *function.prng.pick(&SLOT_ALIGNS);
            let slot = builder.create_slot(SLOT_BYTES, align);
            function.slots.push(slot);
            aligns.push(align);
        }
        for slot in function.slots.clone() {
            let addr = builder.stack_addr(slot, 0);
            let zero = builder.iconst(Type::I8, 0);
            let length = builder.iconst(Type::I64, u128::from(SLOT_BYTES));
            builder.memset(addr, zero, length);
        }
        let filled = if side.chance(FILL_PER_MILLE) && !flat {
            let variants = if shapes { Some(&mut *function.shape) } else { None };
            fill_loop(&mut builder, &mut side, &function.pool, variants)
        } else {
            Vec::new()
        };
        function.region(&mut builder, 0);
        let invoke_vals = if !declared.is_empty() && !tiny && invoke_prng.chance(INVOKE_PER_MILLE) && !flat {
            function.emit_invoke_patterns(&mut builder, &mut invoke_prng)
        } else {
            Vec::new()
        };
        let mut observed = function.pool.clone();
        observed.extend(invoke_vals);
        observed.extend(filled);
        for (slot, align) in function.slots.clone().into_iter().zip(aligns) {
            if align > 16 {
                let addr = builder.stack_addr(slot, 0);
                let bits = builder.cast(CastOp::Bitcast, Type::I64, addr);
                let mask = builder.iconst(Type::I64, u128::from(align - 1));
                observed.push(builder.binary(BinaryOp::Band, bits, mask));
            }
            for offset in (0..SLOT_BYTES).step_by(8) {
                let addr = builder.stack_addr(slot, 0);
                observed.push(builder.load(Type::I64, MemFlags::aligned(8), addr, i32::try_from(offset).expect("small")));
            }
        }
        let folded = function.fold(&mut builder, &observed);
        match tail_callee(&declared, &sig, function.cost, function.wide) {
            Some((callee, callee_sig, callee_cost, callee_sig_id)) => {
                function.cost += callee_cost;
                let mut args = Vec::with_capacity(callee_sig.params.len());
                let mut carried = false;
                for ty in callee_sig.param_types() {
                    if !carried && ty.is_int() {
                        args.push(function.narrow(&mut builder, folded, ty));
                        carried = true;
                    } else {
                        args.push(function.value(&mut builder, ty));
                    }
                }
                if function.wide.chance(300) {
                    let target = builder.func_addr(callee);
                    builder.tail_call_indirect(callee_sig_id, target, &args);
                } else {
                    builder.tail_call(callee, &args);
                }
            }
            None => {
                let first = function.narrow(&mut builder, folded, returns[0]);
                let mut values = vec![first];
                values.extend(returns[1..].iter().map(|ty| function.value(&mut builder, *ty)));
                builder.ret(&values);
            }
        }
        let cost = function.cost + 1;
        module.funcs[id.index()].body = Some(builder.finish());
        declared.push((id, sig, cost, sig_id));
        if export {
            exports.push(id);
        }
    }
    if let Some((_, _, _, _, leaf)) = helper_funcs {
        exports.push(leaf);
    }
    Generated { module, exports }
}

fn declare_libc(module: &mut Module) -> Libc {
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

fn declare_helpers(module: &mut Module, shape: &mut Prng) -> (FuncId, FuncId, FuncId, SigId, FuncId) {
    let mut record_sig = Signature::new(&[Type::Ptr, Type::I64, Type::I64], &[]);
    record_sig.params[0].kind = ParamKind::Sret;
    let record = module.declare_func("record", record_sig.clone(), Linkage::Local, Visibility::Default);
    let mut builder = FunctionBuilder::new(&record_sig);
    let params = builder.block_params(builder.entry_block()).to_vec();
    let (out, x, y) = (params[0], params[1], params[2]);
    let mixed = builder.binary(BinaryOp::Bxor, x, y);
    let sum = builder.binary(BinaryOp::Iadd, x, y);
    let fields = [x, y, mixed, sum];
    let through = if shape.chance(500) {
        let slot = builder.create_slot(RECORD_FIELDS * 8, 8);
        Some(builder.stack_addr(slot, 0))
    } else {
        None
    };
    for (index, field) in fields.into_iter().enumerate() {
        let at = i32::try_from(index * 8).expect("small");
        builder.store(MemFlags::aligned(8), field, through.unwrap_or(out), at);
    }
    if let Some(local) = through {
        let length = builder.iconst(Type::I64, u128::from(RECORD_FIELDS * 8));
        builder.memcpy(out, local, length);
    }
    builder.ret(&[]);
    module.funcs[record.index()].body = Some(builder.finish());

    let forward = module.declare_func("forward", record_sig.clone(), Linkage::Local, Visibility::Default);
    let mut builder = FunctionBuilder::new(&record_sig);
    let params = builder.block_params(builder.entry_block()).to_vec();
    let (out, x, y) = (params[0], params[1], params[2]);
    let temporary = builder.create_slot(RECORD_FIELDS * 8, 8);
    let local = builder.stack_addr(temporary, 0);
    let swapped = builder.binary(BinaryOp::Isub, y, x);
    builder.call(record, &[local, swapped, x], &[]);
    if shape.chance(300) {
        builder.store(MemFlags::aligned(8), y, out, 0);
    }
    let length = builder.iconst(Type::I64, u128::from(RECORD_FIELDS * 8));
    builder.memcpy(out, local, length);
    builder.ret(&[]);
    module.funcs[forward.index()].body = Some(builder.finish());

    let recurse_sig = Signature::new(&[Type::I32, Type::I64], &[Type::I64]);
    let recurse = module.declare_func("recurse", recurse_sig.clone(), Linkage::Local, Visibility::Default);
    let recurse_sig_id = module.add_sig(recurse_sig.clone());
    let mut builder = FunctionBuilder::new(&recurse_sig);
    let params = builder.block_params(builder.entry_block()).to_vec();
    let (depth, acc) = (params[0], params[1]);
    let slot = builder.create_slot(16, 8);
    let local = builder.stack_addr(slot, 0);
    builder.store(MemFlags::aligned(8), acc, local, 0);
    let zero = builder.iconst(Type::I32, 0);
    let done = builder.icmp(IntCC::Eq, depth, zero);
    let base = builder.create_block();
    let step = builder.create_block();
    builder.brif(done, base, &[], step, &[]);
    builder.switch_to_block(base);
    builder.seal_block(base);
    let seen = builder.load(Type::I64, MemFlags::aligned(8), local, 0);
    builder.ret(&[seen]);
    builder.switch_to_block(step);
    builder.seal_block(step);
    let one = builder.iconst(Type::I32, 1);
    let less = builder.binary(BinaryOp::Isub, depth, one);
    let seen = builder.load(Type::I64, MemFlags::aligned(8), local, 0);
    let factor = builder.iconst(Type::I64, 31);
    let scaled = builder.binary(BinaryOp::Imul, seen, factor);
    let wide = builder.cast(CastOp::Zext, Type::I64, depth);
    let next = builder.binary(BinaryOp::Iadd, scaled, wide);
    let inner = builder.call(recurse, &[less, next], &[Type::I64])[0];
    if shape.chance(500) {
        builder.ret(&[inner]);
    } else {
        let mixed = builder.binary(BinaryOp::Bxor, inner, seen);
        builder.ret(&[mixed]);
    }
    module.funcs[recurse.index()].body = Some(builder.finish());
    let leaf = declare_leaf(module, shape);
    (record, forward, recurse, recurse_sig_id, leaf)
}

fn declare_leaf(module: &mut Module, shape: &mut Prng) -> FuncId {
    let params: Vec<Type> = (0..shape.between(2, LEAF_PARAMS_MAX))
        .map(|_| *shape.pick(&[Type::I32, Type::I64]))
        .collect();
    let sig = Signature::new(&params, &[Type::I64]);
    let leaf = module.declare_func("leaf", sig.clone(), Linkage::Export, Visibility::Default);
    let mut builder = FunctionBuilder::new(&sig);
    let mut values = builder.block_params(builder.entry_block()).to_vec();
    let profile = shape.below(3);
    let locals: Vec<Value> = if profile == 0 {
        Vec::new()
    } else {
        (0..shape.between(1, LEAF_LOCALS_MAX))
            .map(|index| {
                let slot = builder.create_slot(8, 8);
                let addr = builder.stack_addr(slot, 0);
                let value = values[index as usize % values.len()];
                let wide = leaf_cast(&mut builder, value, Type::I64);
                builder.store(MemFlags::aligned(8), wide, addr, 0);
                addr
            })
            .collect()
    };
    let exit = if profile == 2 {
        let header = builder.create_block();
        let index = builder.append_block_param(header, Type::I64);
        let body = builder.create_block();
        let exit = builder.create_block();
        let first = leaf_cast(&mut builder, values[0], Type::I64);
        let mask = builder.iconst(Type::I64, LEAF_TRIPS_MASK);
        let trips = builder.binary(BinaryOp::Band, first, mask);
        let zero = builder.iconst(Type::I64, 0);
        builder.jump(header, &[zero]);
        builder.switch_to_block(header);
        let more = builder.icmp(IntCC::Ult, index, trips);
        builder.brif(more, body, &[], exit, &[]);
        builder.switch_to_block(body);
        builder.seal_block(body);
        values.push(index);
        Some((header, index, exit))
    } else {
        None
    };
    let entry_values = values.len();
    for _ in 0..shape.between(8, LEAF_STEPS_MAX) {
        let ty = *shape.pick(&[Type::I32, Type::I64]);
        let pick = values[shape.index(values.len())];
        let a = if locals.is_empty() || shape.chance(500) {
            leaf_cast(&mut builder, pick, ty)
        } else {
            builder.load(ty, MemFlags::aligned(ty.bytes()), locals[shape.index(locals.len())], 0)
        };
        let pick = values[shape.index(values.len())];
        let b = if shape.chance(300) {
            builder.iconst(ty, u128::from(shape.below(1 << 16)))
        } else {
            leaf_cast(&mut builder, pick, ty)
        };
        let made = match shape.below(10) {
            0 => builder.binary(BinaryOp::Iadd, a, b),
            1 => builder.binary(BinaryOp::Isub, a, b),
            2 => builder.binary(BinaryOp::Band, a, b),
            3 => builder.binary(BinaryOp::Bor, a, b),
            4 => builder.binary(BinaryOp::Bxor, a, b),
            5 => builder.binary(BinaryOp::Imul, a, b),
            6 => {
                let op = *shape.pick(&[BinaryOp::Ishl, BinaryOp::Ushr, BinaryOp::Sshr]);
                let amount = builder.iconst(ty, u128::from(shape.below(u64::from(ty.bits()))));
                builder.binary(op, a, amount)
            }
            7 => builder.unary(UnaryOp::Ineg, a),
            8 => builder.unary(UnaryOp::Bnot, a),
            _ => {
                if ty == Type::I32 {
                    let op = if shape.chance(500) { CastOp::Sext } else { CastOp::Zext };
                    builder.cast(op, Type::I64, a)
                } else {
                    builder.cast(CastOp::Trunc, Type::I32, a)
                }
            }
        };
        if !locals.is_empty() && shape.chance(600) {
            let local = locals[shape.index(locals.len())];
            let bytes = builder.body.value_type(made).bytes();
            builder.store(MemFlags::aligned(bytes), made, local, 0);
        }
        if exit.is_none() || locals.is_empty() {
            values.push(made);
        }
    }
    if let Some((header, index, exit)) = exit {
        let one = builder.iconst(Type::I64, 1);
        let next = builder.binary(BinaryOp::Iadd, index, one);
        builder.jump(header, &[next]);
        builder.seal_block(header);
        builder.switch_to_block(exit);
        builder.seal_block(exit);
        values.truncate(entry_values - 1);
    }
    let mut result = builder.iconst(Type::I64, 0);
    for local in &locals {
        let seen = builder.load(Type::I64, MemFlags::aligned(8), *local, 0);
        result = builder.binary(BinaryOp::Bxor, result, seen);
    }
    let tail = values.len().saturating_sub(6);
    for value in values[tail..].iter().copied() {
        let wide = leaf_cast(&mut builder, value, Type::I64);
        result = builder.binary(BinaryOp::Iadd, result, wide);
    }
    builder.ret(&[result]);
    module.funcs[leaf.index()].body = Some(builder.finish());
    leaf
}

fn leaf_cast(builder: &mut FunctionBuilder, value: Value, ty: Type) -> Value {
    match (builder.body.value_type(value), ty) {
        (Type::I32, Type::I64) => builder.cast(CastOp::Zext, Type::I64, value),
        (Type::I64, Type::I32) => builder.cast(CastOp::Trunc, Type::I32, value),
        _ => value,
    }
}

fn swapped(cc: IntCC) -> IntCC {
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

fn inverse(cc: IntCC) -> IntCC {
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

fn index_spread(range: u64) -> u64 {
    if range < 2 { 0 } else { 1 << (63 - (range - 1).leading_zeros()) }
}

fn arm_shift_operand(op: ArmOp) -> Option<(usize, u64, u64)> {
    match op {
        ArmOp::Shrn16 => Some((1, 1, 8)),
        ArmOp::Shrn32 => Some((1, 1, 16)),
        ArmOp::Shrn64 => Some((1, 1, 32)),
        ArmOp::Sli8 => Some((2, 0, 7)),
        ArmOp::Sli16 => Some((2, 0, 15)),
        ArmOp::Sli32 => Some((2, 0, 31)),
        ArmOp::Sli64 => Some((2, 0, 63)),
        _ => None,
    }
}

fn sysv_stack_bytes(types: &[Type]) -> u32 {
    let (mut ints, mut floats, mut stack) = (0u32, 0u32, 0u32);
    for ty in types {
        match ty {
            Type::F32 | Type::F64 => {
                if floats < SYSV_FLOAT_ARG_REGISTERS {
                    floats += 1;
                } else {
                    stack += 8;
                }
            }
            Type::I128 => {
                if ints + 2 <= SYSV_INT_ARG_REGISTERS {
                    ints += 2;
                } else {
                    stack = stack.next_multiple_of(16) + 16;
                }
            }
            _ => {
                if ints < SYSV_INT_ARG_REGISTERS {
                    ints += 1;
                } else {
                    stack += 8;
                }
            }
        }
    }
    stack.next_multiple_of(STACK_ALIGN_BYTES)
}

fn aapcs64_stack_bytes(types: &[Type], darwin: bool) -> u32 {
    let (mut ints, mut floats, mut stack) = (0u32, 0u32, 0u32);
    let slot = |stack: &mut u32, ty: Type| {
        let size = if darwin { ty.bytes() } else { 8 };
        *stack = stack.next_multiple_of(size) + size;
    };
    for ty in types {
        match ty {
            Type::F32 | Type::F64 => {
                if floats < AAPCS64_FLOAT_ARG_REGISTERS {
                    floats += 1;
                } else {
                    slot(&mut stack, *ty);
                }
            }
            Type::I128 => {
                let aligned = if darwin { ints } else { ints.next_multiple_of(2) };
                if aligned + 2 <= AAPCS64_INT_ARG_REGISTERS {
                    ints = aligned + 2;
                } else {
                    ints = AAPCS64_INT_ARG_REGISTERS;
                    stack = stack.next_multiple_of(16) + 16;
                }
            }
            _ => {
                if ints < AAPCS64_INT_ARG_REGISTERS {
                    ints += 1;
                } else {
                    slot(&mut stack, *ty);
                }
            }
        }
    }
    stack.next_multiple_of(STACK_ALIGN_BYTES)
}

fn stack_fits(callee: &Signature, caller: &Signature) -> bool {
    let (callee, caller) = (callee.param_types(), caller.param_types());
    sysv_stack_bytes(&callee) <= sysv_stack_bytes(&caller)
        && aapcs64_stack_bytes(&callee, false) <= aapcs64_stack_bytes(&caller, false)
        && aapcs64_stack_bytes(&callee, true) <= aapcs64_stack_bytes(&caller, true)
}

fn tail_callee(
    declared: &[(FuncId, Signature, u64, SigId)],
    sig: &Signature,
    cost: u64,
    wide: &mut Prng,
) -> Option<(FuncId, Signature, u64, SigId)> {
    if !wide.chance(TAIL_CALL_PER_MILLE) {
        return None;
    }
    let candidates: Vec<&(FuncId, Signature, u64, SigId)> = declared
        .iter()
        .filter(|(_, callee, callee_cost, _)| {
            callee.return_types() == sig.return_types()
                && !callee.params.iter().any(|param| matches!(param.kind, ParamKind::NoAlias { .. }))
                && callee.param_types().iter().any(|ty| ty.is_int())
                && stack_fits(callee, sig)
                && cost + callee_cost <= FUNCTION_COST_MAX
        })
        .collect();
    if candidates.is_empty() {
        return None;
    }
    Some(candidates[wide.index(candidates.len())].clone())
}

pub fn arguments(prng: &mut Prng, params: &[Type]) -> Vec<u128> {
    params.iter().map(|ty| scalar_bits(prng, *ty)).collect()
}

pub fn scalar_bits(prng: &mut Prng, ty: Type) -> u128 {
    match ty {
        Type::F32 => u128::from((float_value(prng) as f32).to_bits()),
        Type::F64 => u128::from(float_value(prng).to_bits()),
        _ => {
            let raw = match prng.weighted(&[4, 4, 2, 2, 4]) {
                0 => u128::from(prng.below(4)),
                1 => u128::from(prng.below(1000)),
                2 => u128::MAX,
                3 => 1u128 << (ty.bits() - 1),
                _ => u128::from(prng.next_u64()) | (u128::from(prng.next_u64()) << 64),
            };
            raw & ty.mask()
        }
    }
}

fn float_value(prng: &mut Prng) -> f64 {
    match prng.weighted(&[3, 2, 1, 1, 1, 4]) {
        0 => prng.below(10) as f64,
        1 => -(prng.below(1000) as f64) / 8.0,
        2 => -0.0,
        3 => f64::INFINITY,
        4 => f64::MIN_POSITIVE,
        _ => (prng.next_u64() >> 11) as f64 / 1e6 - 4e6,
    }
}

impl FunctionGen<'_> {
    fn of_type(&self, builder: &FunctionBuilder, ty: Type) -> Vec<Value> {
        self.pool
            .iter()
            .copied()
            .filter(|value| builder.body.value_type(*value) == ty)
            .collect()
    }

    fn constant(&mut self, builder: &mut FunctionBuilder, ty: Type) -> Value {
        if self.shapes && ty.is_float() && self.shape.chance(SPECIAL_FLOAT_PER_MILLE) {
            let bits = *self.shape.pick(&SPECIAL_FLOATS);
            return if ty == Type::F64 {
                builder.fconst(Type::F64, bits)
            } else {
                builder.fconst(Type::F32, u64::from((f64::from_bits(bits) as f32).to_bits()))
            };
        }
        match ty {
            Type::F32 => {
                let value = float_value(self.prng) as f32;
                builder.f32const(value)
            }
            Type::F64 => {
                let value = float_value(self.prng);
                builder.f64const(value)
            }
            _ => {
                let bits = scalar_bits(self.prng, ty);
                builder.iconst(ty, bits)
            }
        }
    }

    fn value(&mut self, builder: &mut FunctionBuilder, ty: Type) -> Value {
        let candidates = self.of_type(builder, ty);
        if candidates.is_empty() || self.prng.chance(150) {
            let value = self.constant(builder, ty);
            self.pool.push(value);
            return value;
        }
        candidates[self.prng.index(candidates.len())]
    }

    fn canonical(&mut self, builder: &mut FunctionBuilder, value: Value) -> Value {
        let ty = builder.body.value_type(value);
        let unordered = builder.fcmp(FloatCC::Uno, value, value);
        let nan = if ty == Type::F32 {
            builder.fconst(Type::F32, 0x7fc0_0000)
        } else {
            builder.fconst(Type::F64, 0x7ff8_0000_0000_0000)
        };
        builder.select(unordered, nan, value)
    }

    fn nonzero(&mut self, builder: &mut FunctionBuilder, ty: Type) -> Value {
        let raw = self.value(builder, ty);
        let one = builder.iconst(ty, 1);
        let shifted = builder.binary(BinaryOp::Ushr, raw, one);
        builder.binary(BinaryOp::Bor, shifted, one)
    }

    fn scalar(&mut self) -> Type {
        self.scalars[self.prng.index(self.scalars.len())]
    }

    fn int_type(&mut self) -> Type {
        let ints: Vec<Type> = self.scalars.iter().copied().filter(|ty| ty.is_int()).collect();
        ints[self.prng.index(ints.len())]
    }

    fn fold(&mut self, builder: &mut FunctionBuilder, values: &[Value]) -> Value {
        let mut acc = builder.iconst(Type::I64, 0x9e37_79b9_7f4a_7c15);
        let seven = builder.iconst(Type::I64, 7);
        for value in values {
            let wide = self.widen(builder, *value);
            let rotated = builder.binary(BinaryOp::Rotl, acc, seven);
            acc = builder.binary(BinaryOp::Bxor, rotated, wide);
        }
        acc
    }

    fn widen(&mut self, builder: &mut FunctionBuilder, value: Value) -> Value {
        match builder.body.value_type(value) {
            Type::I64 => value,
            Type::I8 | Type::I16 | Type::I32 => builder.cast(CastOp::Zext, Type::I64, value),
            Type::I128 => {
                let low = builder.cast(CastOp::Trunc, Type::I64, value);
                let shift = builder.iconst(Type::I128, 64);
                let high = builder.binary(BinaryOp::Ushr, value, shift);
                let high = builder.cast(CastOp::Trunc, Type::I64, high);
                builder.binary(BinaryOp::Bxor, low, high)
            }
            Type::F64 => {
                let canonical = self.canonical(builder, value);
                builder.cast(CastOp::Bitcast, Type::I64, canonical)
            }
            Type::F32 => {
                let canonical = self.canonical(builder, value);
                let bits = builder.cast(CastOp::Bitcast, Type::I32, canonical);
                builder.cast(CastOp::Zext, Type::I64, bits)
            }
            Type::V128 => {
                let wide = builder.cast(CastOp::Bitcast, Type::I128, value);
                self.widen(builder, wide)
            }
            Type::Ptr => unreachable!("pointers stay out of the pool"),
        }
    }

    fn narrow(&mut self, builder: &mut FunctionBuilder, value: Value, ty: Type) -> Value {
        match ty {
            Type::I64 => value,
            Type::I8 | Type::I16 | Type::I32 => builder.cast(CastOp::Trunc, ty, value),
            Type::I128 => builder.cast(CastOp::Zext, ty, value),
            Type::V128 => {
                let wide = builder.cast(CastOp::Zext, Type::I128, value);
                builder.cast(CastOp::Bitcast, Type::V128, wide)
            }
            Type::F64 => {
                let float = builder.cast(CastOp::Bitcast, Type::F64, value);
                self.canonical(builder, float)
            }
            Type::F32 => {
                let bits = builder.cast(CastOp::Trunc, Type::I32, value);
                let float = builder.cast(CastOp::Bitcast, Type::F32, bits);
                self.canonical(builder, float)
            }
            Type::Ptr => unreachable!("no pointer results"),
        }
    }

    fn condition(&mut self, builder: &mut FunctionBuilder) -> Value {
        let flags = self.of_type(builder, Type::I8);
        if !flags.is_empty() && self.prng.chance(250) {
            return flags[self.prng.index(flags.len())];
        }
        let ty = self.scalar();
        let a = self.value(builder, ty);
        let b = self.value(builder, ty);
        if ty.is_float() {
            let cond = *self.prng.pick(FloatCC::ALL);
            builder.fcmp(cond, a, b)
        } else {
            let cond = *self.prng.pick(IntCC::ALL);
            builder.icmp(cond, a, b)
        }
    }

    fn region_count(&self) -> usize {
        self.slots.len() + self.datas.len() + usize::from(self.noalias.is_some())
    }

    fn region_addr(&mut self, builder: &mut FunctionBuilder, region: usize, offset: i32) -> Value {
        if let Some(base) = self.noalias
            && region == self.slots.len() + self.datas.len()
        {
            if offset == 0 {
                return base;
            }
            let delta = builder.iconst(Type::Ptr, u128::from(offset as u32));
            return builder.binary(BinaryOp::Iadd, base, delta);
        }
        if region < self.slots.len() {
            return builder.stack_addr(self.slots[region], offset);
        }
        let (data, tls) = self.datas[region - self.slots.len()];
        if !tls {
            return builder.data_addr(data, offset);
        }
        let base = builder.tls_addr(data);
        if offset == 0 {
            return base;
        }
        let delta = builder.iconst(Type::Ptr, u128::from(offset as u32));
        builder.binary(BinaryOp::Iadd, base, delta)
    }

    fn indexed(&mut self, builder: &mut FunctionBuilder, ty: Type) -> Option<Value> {
        let region = self.prng.index(self.region_count());
        let bytes = ty.bytes();
        let half = u64::from(SLOT_BYTES / bytes) / 2;
        let wide = self.prng.chance(500);
        let raw = self.value(builder, if wide { Type::I64 } else { Type::I32 });
        let odd = index_spread(half / ODD_STRIDE) >= INDEX_VARIABLE_MIN && self.wide.chance(ODD_STRIDE_PER_MILLE);
        let stride = if odd { ODD_STRIDE } else { 1 };
        let range = half / stride;
        let spread = index_spread(range);
        let offset_index = spread >= INDEX_VARIABLE_MIN && (odd || self.wide.chance(OFFSET_INDEX_PER_MILLE));
        let index_ty = if self.wide.chance(PTR_ARITHMETIC_IN_I64_PER_MILLE) {
            Type::I64
        } else {
            Type::Ptr
        };
        let index = match (wide, index_ty) {
            (true, Type::I64) => raw,
            (true, _) => builder.cast(CastOp::Bitcast, index_ty, raw),
            (false, _) => builder.cast(CastOp::Zext, index_ty, raw),
        };
        let limit = if offset_index { spread } else { range };
        let mask = builder.iconst(index_ty, u128::from(limit - 1));
        let mut index = builder.binary(BinaryOp::Band, index, mask);
        if offset_index {
            let k = builder.iconst(index_ty, u128::from(self.wide.between(1, range - spread)));
            index = builder.binary(BinaryOp::Iadd, index, k);
        }
        let scaled = if stride > 1 {
            let size = builder.iconst(index_ty, u128::from(u64::from(bytes) * stride));
            builder.binary(BinaryOp::Imul, index, size)
        } else if self.prng.chance(600) && bytes > 1 {
            let amount = builder.iconst(index_ty, u128::from(bytes.trailing_zeros()));
            builder.binary(BinaryOp::Ishl, index, amount)
        } else {
            let size = builder.iconst(index_ty, u128::from(bytes));
            builder.binary(BinaryOp::Imul, index, size)
        };
        let scaled = if index_ty == Type::Ptr {
            scaled
        } else {
            builder.cast(CastOp::Bitcast, Type::Ptr, scaled)
        };
        let base = self.region_addr(builder, region, 0);
        let mut addr = if self.prng.chance(500) {
            builder.binary(BinaryOp::Iadd, base, scaled)
        } else {
            builder.binary(BinaryOp::Iadd, scaled, base)
        };
        let displacement = self.prng.below(half) * u64::from(bytes);
        let mut offset = 0;
        if self.prng.chance(500) {
            let delta = builder.iconst(Type::Ptr, u128::from(displacement));
            addr = builder.binary(BinaryOp::Iadd, addr, delta);
        } else {
            offset = i32::try_from(displacement).expect("small");
        }
        let flags = MemFlags::aligned(bytes);
        let store = self.prng.chance(500);
        if store || self.prng.chance(300) {
            let value = self.value(builder, ty);
            let value = if ty.is_float() { self.canonical(builder, value) } else { value };
            builder.store(flags, value, addr, offset);
            if store {
                return None;
            }
        }
        let loaded = builder.load(ty, flags, addr, offset);
        Some(if ty.is_float() { self.canonical(builder, loaded) } else { loaded })
    }

    fn atomic(&mut self, builder: &mut FunctionBuilder) -> Option<Value> {
        let region = self.prng.index(self.region_count());
        let ty = if self.features.wide && self.prng.chance(WIDE_ATOMIC_PER_MILLE) {
            Type::I128
        } else {
            *self.prng.pick(&[Type::I8, Type::I16, Type::I32, Type::I64])
        };
        let bytes = ty.bytes();
        let offset = self.prng.below(u64::from(SLOT_BYTES / bytes)) as u32 * bytes;
        let addr = self.region_addr(builder, region, i32::try_from(offset).expect("small"));
        let loads = [AtomicOrdering::Relaxed, AtomicOrdering::Acquire, AtomicOrdering::SeqCst];
        let stores = [AtomicOrdering::Relaxed, AtomicOrdering::Release, AtomicOrdering::SeqCst];
        match self.prng.below(5) {
            0 => {
                let order = *self.prng.pick(&loads);
                Some(builder.atomic_load(ty, order, addr))
            }
            1 => {
                let order = *self.prng.pick(&stores);
                let value = self.value(builder, ty);
                builder.atomic_store(order, value, addr);
                None
            }
            2 => {
                let op = *self.prng.pick(RmwOp::ALL);
                let order = *self.prng.pick(&AtomicOrdering::ALL[..5]);
                let value = self.value(builder, ty);
                Some(builder.atomic_rmw(op, order, addr, value))
            }
            3 => {
                let expected = if self.prng.chance(500) {
                    builder.load(ty, MemFlags::aligned(bytes), addr, 0)
                } else {
                    self.value(builder, ty)
                };
                let replacement = self.value(builder, ty);
                let success = *self.prng.pick(&AtomicOrdering::ALL[..5]);
                let failure = *self.prng.pick(&loads);
                let (old, swapped) = builder.atomic_cas(success, failure, addr, expected, replacement);
                self.pool.push(swapped);
                Some(old)
            }
            _ => {
                let order = *self.prng.pick(&AtomicOrdering::ALL[1..]);
                builder.fence(order);
                None
            }
        }
    }

    fn vector_value(&mut self, builder: &mut FunctionBuilder) -> Value {
        let vectors = self.of_type(builder, Type::V128);
        if !vectors.is_empty() && self.prng.chance(600) {
            return vectors[self.prng.index(vectors.len())];
        }
        if self.prng.chance(150) {
            let imm = (u128::from(self.prng.next_u64()) << 64) | u128::from(self.prng.next_u64());
            return builder.iconst(Type::V128, imm);
        }
        let wide = self.value(builder, Type::I128);
        builder.cast(CastOp::Bitcast, Type::V128, wide)
    }

    fn lane_value(&mut self, builder: &mut FunctionBuilder, lanes: Lanes) -> Value {
        let value = self.value(builder, lanes.lane());
        if lanes.is_float() { self.canonical(builder, value) } else { value }
    }

    fn vector(&mut self, builder: &mut FunctionBuilder) -> Value {
        let a = self.vector_value(builder);
        let lanes = *self.prng.pick(Lanes::ALL);
        match self.prng.weighted(&[8, 3, 2, 3, 2, 2, 2, 1]) {
            0 => {
                let legal: Vec<VectorOp> = VectorOp::ALL
                    .iter()
                    .copied()
                    .filter(|op| op.legal(lanes))
                    .filter(|op| !(*op == VectorOp::PackU && lanes == Lanes::I32x4))
                    .filter(|op| {
                        !lanes.is_float()
                            || (self.shapes && matches!(op, VectorOp::Add | VectorOp::Sub | VectorOp::Mul | VectorOp::Div))
                            || matches!(
                                op,
                                VectorOp::And
                                    | VectorOp::Or
                                    | VectorOp::Xor
                                    | VectorOp::AndNot
                                    | VectorOp::CmpEq
                                    | VectorOp::CmpLt
                                    | VectorOp::CmpLe
                                    | VectorOp::CmpUnord
                                    | VectorOp::UnpackLo
                                    | VectorOp::UnpackHi
                            )
                    })
                    .collect();
                let op = legal[self.prng.index(legal.len())];
                let b = self.vector_value(builder);
                let made = builder.vector(op, lanes, a, b);
                if lanes.is_float() && matches!(op, VectorOp::Add | VectorOp::Sub | VectorOp::Mul | VectorOp::Div) {
                    let ordered = builder.vector(VectorOp::CmpEq, lanes, made, made);
                    let kept = builder.vector(VectorOp::And, lanes, made, ordered);
                    let unordered = builder.vector(VectorOp::CmpUnord, lanes, made, made);
                    let nan = if lanes.lane() == Type::F32 {
                        builder.fconst(Type::F32, 0x7fc0_0000)
                    } else {
                        builder.fconst(Type::F64, 0x7ff8_0000_0000_0000)
                    };
                    let nan = builder.splat(lanes, nan);
                    let patch = builder.vector(VectorOp::And, lanes, unordered, nan);
                    builder.vector(VectorOp::Or, lanes, kept, patch)
                } else {
                    made
                }
            }
            1 => {
                let legal: Vec<VectorShiftOp> = VectorShiftOp::ALL.iter().copied().filter(|op| op.legal(lanes)).collect();
                if legal.is_empty() {
                    return builder.vector(VectorOp::Xor, Lanes::I8x16, a, a);
                }
                let op = legal[self.prng.index(legal.len())];
                let amount = if self.prng.chance(700) {
                    let bits = self.prng.below(u64::from(lanes.lane_bits()) + 2);
                    builder.iconst(Type::I32, u128::from(bits))
                } else {
                    self.value(builder, Type::I32)
                };
                builder.vector_shift(op, lanes, a, amount)
            }
            2 => {
                let scalar = self.lane_value(builder, lanes);
                builder.splat(lanes, scalar)
            }
            3 => {
                let lane = self.prng.below(u64::from(lanes.count())) as u8;
                let scalar = builder.extract_lane(lanes, a, lane);
                if lanes.is_float() {
                    self.canonical(builder, scalar)
                } else {
                    scalar
                }
            }
            4 => {
                let lane = self.prng.below(u64::from(lanes.count())) as u8;
                let scalar = self.lane_value(builder, lanes);
                builder.insert_lane(lanes, a, scalar, lane)
            }
            5 => {
                let b = self.vector_value(builder);
                let mut mask = [0u8; 16];
                for byte in &mut mask {
                    *byte = self.prng.below(32) as u8;
                }
                if self.wide.chance(STRUCTURED_SHUFFLE_PER_MILLE) {
                    mask = self.structured_mask();
                }
                builder.shuffle(a, b, mask)
            }
            6 => {
                let lanes = if lanes == Lanes::I16x8 { Lanes::I8x16 } else { lanes };
                builder.movemask(lanes, a)
            }
            _ => {
                let op = *self.prng.pick(&[X86Op::Pmaddwd, X86Op::Psadbw]);
                let b = self.vector_value(builder);
                builder.x86(op, &[a, b], 0)
            }
        }
    }

    fn structured_mask(&mut self) -> [u8; 16] {
        let source = if self.wide.chance(500) { 0u8 } else { 16u8 };
        let mut mask = [0u8; 16];
        match self.wide.below(6) {
            0 => {
                for word in 0..8 {
                    let pick = self.wide.below(16) as u8;
                    mask[2 * word] = 2 * pick;
                    mask[2 * word + 1] = 2 * pick + 1;
                }
            }
            1 | 2 => {
                let low_half = self.wide.chance(500);
                for word in 0..8u8 {
                    let fixed = if low_half { word >= 4 } else { word < 4 };
                    let pick = if fixed {
                        word
                    } else if low_half {
                        self.wide.below(4) as u8
                    } else {
                        4 + self.wide.below(4) as u8
                    };
                    let byte = source + 2 * pick;
                    mask[2 * usize::from(word)] = byte;
                    mask[2 * usize::from(word) + 1] = byte + 1;
                }
            }
            3 => {
                for dword in 0..4 {
                    let pick = self.wide.below(8) as u8;
                    for byte in 0..4 {
                        mask[4 * dword + byte] = 4 * pick + byte as u8;
                    }
                }
            }
            4 => {
                let width = 1u8 << self.wide.below(4);
                let high = if self.wide.chance(500) { 8u8 } else { 0 };
                let (first, second) = if self.wide.chance(500) { (0u8, 16u8) } else { (16, 0) };
                let mut at = 0usize;
                for element in 0..8 / width {
                    for side in [first, second] {
                        for byte in 0..width {
                            mask[at] = side + high + element * width + byte;
                            at += 1;
                        }
                    }
                }
            }
            _ => {
                let start = 1 + self.wide.below(15) as u8;
                let single = self.wide.chance(500);
                for (index, byte) in mask.iter_mut().enumerate() {
                    let at = start + index as u8;
                    *byte = if single { source + at % 16 } else { at };
                }
            }
        }
        mask
    }

    fn arm(&mut self, builder: &mut FunctionBuilder) -> Value {
        let op = ArmOp::ALL[*self.arm_next % ArmOp::ALL.len()];
        *self.arm_next += 1;
        let types = op.operand_types();
        let mut operands = Vec::with_capacity(op.arity());
        let shift = arm_shift_operand(op);
        for (position, ty) in types[..op.arity()].iter().enumerate() {
            let operand = if let Some((_, low, high)) = shift.filter(|(at, _, _)| *at == position) {
                builder.iconst(*ty, u128::from(self.arm_prng.between(low, high)) & ty.mask())
            } else if *ty == Type::V128 {
                self.vector_value(builder)
            } else if ty.is_int() && self.arm_prng.chance(ARM_CONSTANT_OPERAND_PER_MILLE) {
                let amount = self.arm_prng.below(ARM_CONSTANT_OPERAND_MAX);
                if *ty == Type::I64 && self.arm_prng.chance(300) {
                    let narrow = builder.iconst(Type::I32, u128::from(amount));
                    builder.cast(CastOp::Zext, Type::I64, narrow)
                } else {
                    builder.iconst(*ty, u128::from(amount) & ty.mask())
                }
            } else {
                self.value(builder, *ty)
            };
            operands.push(operand);
        }
        let result = builder.arm(op, &operands);
        match op.result_type() {
            Type::V128 => result,
            Type::I64 => builder.splat(Lanes::I64x2, result),
            Type::I16 => builder.splat(Lanes::I16x8, result),
            Type::I8 => builder.splat(Lanes::I8x16, result),
            Type::F32 => builder.splat(Lanes::F32x4, result),
            Type::F64 => builder.splat(Lanes::F64x2, result),
            _ => builder.splat(Lanes::I32x4, result),
        }
    }

    fn inst(&mut self, builder: &mut FunctionBuilder) {
        self.cost += self.multiplier;
        let ty = self.scalar();
        let memory = if self.region_count() == 0 { 0 } else { 3 };
        let atomics = if self.features.atomics { memory } else { 0 };
        let vectors = if self.features.vectors { 3 } else { 0 };
        let calls = if self.callees.is_empty() || self.calls >= CALLS_PER_FUNCTION_MAX {
            0
        } else {
            2
        };
        let escapes = if self.noalias.is_some() { 40 } else { 0 };
        let arm = if self.features.arm { 4 } else { 0 };
        let swaps = if self.slots.is_empty() { 0 } else { 2 };
        let made = match self.prng.weighted(&[
            12, 5, 3, 4, 3, 6, memory, memory, calls, 2, calls, memory, memory, memory, atomics, vectors, 2, escapes, arm, swaps,
        ]) {
            0 => self.binary(builder, ty),
            1 => self.unary(builder, ty),
            2 => {
                if ty.is_float() {
                    return;
                }
                let op = *self.prng.pick(OverflowOp::ALL);
                let a = self.value(builder, ty);
                let b = self.value(builder, ty);
                let (value, flag) = builder.overflow(op, a, b);
                self.pool.push(flag);
                value
            }
            3 => {
                let cond = self.condition(builder);
                self.pool.push(cond);
                cond
            }
            4 => {
                let cond = self.condition(builder);
                let a = self.value(builder, ty);
                let b = self.value(builder, ty);
                builder.select(cond, a, b)
            }
            5 => self.cast(builder, ty),
            6 => {
                let region = self.prng.index(self.region_count());
                let bytes = ty.bytes();
                let offset = self.prng.below(u64::from(SLOT_BYTES / bytes)) as u32 * bytes;
                let value = self.value(builder, ty);
                let value = if ty.is_float() { self.canonical(builder, value) } else { value };
                let addr = self.region_addr(builder, region, 0);
                let flags = self.flags(bytes);
                builder.store(flags, value, addr, i32::try_from(offset).expect("small"));
                return;
            }
            7 => {
                let region = self.prng.index(self.region_count());
                let bytes = ty.bytes();
                let offset = self.prng.below(u64::from(SLOT_BYTES / bytes)) as u32 * bytes;
                let addr = self.region_addr(builder, region, 0);
                let flags = self.flags(bytes);
                let loaded = builder.load(ty, flags, addr, i32::try_from(offset).expect("small"));
                if ty.is_float() { self.canonical(builder, loaded) } else { loaded }
            }
            8 | 10 => {
                let (callee, sig, cost, sig_id) = self.callees[self.prng.index(self.callees.len())].clone();
                if self.cost + self.multiplier * cost > FUNCTION_COST_MAX {
                    return;
                }
                self.cost += self.multiplier * cost;
                let mut fresh: Option<Value> = None;
                let mut args: Vec<Value> = Vec::with_capacity(sig.params.len());
                for param in &sig.params {
                    if matches!(param.kind, ParamKind::NoAlias { .. }) {
                        let slot = builder.create_slot(SLOT_BYTES, 8);
                        let addr = builder.stack_addr(slot, 0);
                        let zero = builder.iconst(Type::I8, 0);
                        let length = builder.iconst(Type::I64, u128::from(SLOT_BYTES));
                        builder.memset(addr, zero, length);
                        fresh = Some(addr);
                        args.push(addr);
                    } else {
                        args.push(self.value(builder, param.ty));
                    }
                }
                let results = if self.prng.chance(300) {
                    let target = builder.func_addr(callee);
                    builder.call_indirect(sig_id, target, &args, &sig.return_types())
                } else {
                    builder.call(callee, &args, &sig.return_types())
                };
                self.calls += 1;
                self.pool.extend(results);
                if let Some(addr) = fresh {
                    let offset = self.prng.below(u64::from(SLOT_BYTES / 8)) * 8;
                    let seen = builder.load(Type::I64, MemFlags::aligned(8), addr, i32::try_from(offset).expect("small"));
                    self.pool.push(seen);
                }
                return;
            }
            12 => {
                let region = self.prng.index(self.region_count());
                let bytes = ty.bytes();
                let offset = self.prng.below(u64::from(SLOT_BYTES / bytes)) * u64::from(bytes);
                let base = self.region_addr(builder, region, 0);
                let delta = builder.iconst(Type::Ptr, u128::from(offset));
                let addr = builder.binary(BinaryOp::Iadd, base, delta);
                let value = self.value(builder, ty);
                let value = if ty.is_float() { self.canonical(builder, value) } else { value };
                builder.store(MemFlags::aligned(bytes), value, addr, 0);
                let again = builder.iconst(Type::Ptr, u128::from(offset));
                let other = builder.binary(BinaryOp::Iadd, base, again);
                builder.load(ty, MemFlags::aligned(bytes), other, 0)
            }
            11 => {
                let destination = self.prng.index(self.region_count());
                let source = self.prng.index(self.region_count());
                let length = self.prng.between(0, u64::from(SLOT_BYTES / 2));
                let start = self.prng.below(u64::from(SLOT_BYTES) - length);
                let variable = self.shapes && self.shape.chance(VARIABLE_LENGTH_PER_MILLE);
                let start = if variable {
                    start.min(u64::from(SLOT_BYTES) - VARIABLE_LENGTH_MAX)
                } else {
                    start
                };
                let dst = self.region_addr(builder, destination, i32::try_from(start).expect("small"));
                let len = if variable {
                    let raw = self.shape_value(builder, Type::I64);
                    let mask = builder.iconst(Type::I64, u128::from(VARIABLE_LENGTH_MAX));
                    builder.binary(BinaryOp::Band, raw, mask)
                } else {
                    builder.iconst(Type::I64, u128::from(length))
                };
                match self.prng.below(3) {
                    0 => {
                        let byte = self.value(builder, Type::I8);
                        builder.memset(dst, byte, len);
                    }
                    1 if destination != source => {
                        let src = self.region_addr(builder, source, 0);
                        builder.memcpy(dst, src, len);
                    }
                    _ => {
                        let src = self.region_addr(builder, source, 0);
                        builder.memmove(dst, src, len);
                    }
                }
                return;
            }
            13 => match self.indexed(builder, ty) {
                Some(value) => value,
                None => return,
            },
            14 => match self.atomic(builder) {
                Some(value) => value,
                None => return,
            },
            15 => self.vector(builder),
            16 => match self.record(builder, ty) {
                Some(value) => value,
                None => return,
            },
            17 => match self.escape(builder, ty) {
                Some(value) => value,
                None => return,
            },
            18 => {
                let extra = if self.shapes { self.shape.between(0, ARM_RUN_MAX) } else { 0 };
                for _ in 0..extra {
                    let made = self.arm(builder);
                    self.pool.push(made);
                }
                self.arm(builder)
            }
            19 => {
                self.swap(builder);
                return;
            }
            _ => self.constant(builder, ty),
        };
        self.pool.push(made);
    }

    fn swap(&mut self, builder: &mut FunctionBuilder) {
        let vector = self.features.vectors && self.wide.chance(400);
        let (ty, chunk, chunks) = if vector {
            (Type::V128, 16u32, 2u32)
        } else {
            (Type::I64, 8u32, *self.wide.pick(&SWAP_CHUNKS))
        };
        let span = chunk * chunks;
        let first = self.wide.index(self.slots.len());
        let (a, offset_a, b, offset_b) = if self.slots.len() == 1 || self.wide.chance(250) {
            let base = builder.stack_addr(self.slots[first], 0);
            (base, 0, base, span)
        } else {
            let second = (first + 1 + self.wide.index(self.slots.len() - 1)) % self.slots.len();
            let slots_fit = u64::from((SLOT_BYTES - span) / chunk) + 1;
            let offset_a = self.wide.below(slots_fit) as u32 * chunk;
            let offset_b = self.wide.below(slots_fit) as u32 * chunk;
            let a = builder.stack_addr(self.slots[first], 0);
            let b = builder.stack_addr(self.slots[second], 0);
            (a, offset_a, b, offset_b)
        };
        let flags = MemFlags::aligned(chunk);
        for index in 0..chunks {
            let at_a = i32::try_from(offset_a + index * chunk).expect("small");
            let at_b = i32::try_from(offset_b + index * chunk).expect("small");
            let from_a = builder.load(ty, flags, a, at_a);
            let from_b = builder.load(ty, flags, b, at_b);
            builder.store(flags, from_b, a, at_a);
            builder.store(flags, from_a, b, at_b);
        }
    }

    fn escape(&mut self, builder: &mut FunctionBuilder, ty: Type) -> Option<Value> {
        let base = self.noalias?;
        if !ty.is_int() || ty.bytes() > 8 {
            return None;
        }
        let bytes = ty.bytes();
        let offset = i32::try_from(self.prng.below(u64::from(SLOT_BYTES / bytes)) * u64::from(bytes)).expect("small");
        let before = builder.load(ty, MemFlags::aligned(bytes), base, offset);
        let cell = builder.data_addr(self.cell, 0);
        let volatile = MemFlags {
            align_log2: 3,
            volatile: true,
        };
        builder.store(volatile, base, cell, 0);
        let copy = builder.load(Type::Ptr, MemFlags::aligned(8), cell, 0);
        let value = self.value(builder, ty);
        builder.store(MemFlags::aligned(bytes), value, copy, offset);
        self.pool.push(before);
        Some(builder.load(ty, MemFlags::aligned(bytes), base, offset))
    }

    fn record(&mut self, builder: &mut FunctionBuilder, ty: Type) -> Option<Value> {
        let fields: [(Type, i32); 7] = [
            (Type::I8, 0),
            (Type::I8, 1),
            (Type::I16, 2),
            (Type::I32, 4),
            (Type::I64, 8),
            (Type::I64, 16),
            (Type::I64, 24),
        ];
        let first = builder.create_slot(RECORD_BYTES, 8);
        let second = builder.create_slot(RECORD_BYTES, 8);
        let source = builder.stack_addr(first, 0);
        for (field_ty, offset) in fields {
            let value = self.value(builder, field_ty);
            builder.store(MemFlags::aligned(field_ty.bytes()), value, source, offset);
        }
        let len = builder.iconst(Type::I64, u128::from(RECORD_BYTES));
        let copy = builder.stack_addr(second, 0);
        builder.memcpy(copy, source, len);
        if self.region_count() > 0 && self.prng.chance(500) {
            let region = self.prng.index(self.region_count());
            let dst = self.region_addr(builder, region, 0);
            builder.memcpy(dst, copy, len);
        }
        let (field_ty, offset) = *fields.iter().find(|(field_ty, _)| *field_ty == ty)?;
        Some(builder.load(field_ty, MemFlags::aligned(field_ty.bytes()), copy, offset))
    }

    fn binary(&mut self, builder: &mut FunctionBuilder, ty: Type) -> Value {
        let a = self.value(builder, ty);
        if ty.is_float() {
            let mut ops = vec![
                BinaryOp::Fadd,
                BinaryOp::Fsub,
                BinaryOp::Fmul,
                BinaryOp::Fdiv,
                BinaryOp::Fmin,
                BinaryOp::Fmax,
                BinaryOp::Fcopysign,
            ];
            if self.features.frem {
                ops.push(BinaryOp::Frem);
            }
            let op = ops[self.prng.index(ops.len())];
            let b = self.value(builder, ty);
            return match op {
                BinaryOp::Fmin | BinaryOp::Fmax => {
                    let r = builder.binary(op, a, b);
                    let zero = if ty == Type::F32 {
                        builder.f32const(0.0)
                    } else {
                        builder.f64const(0.0)
                    };
                    builder.binary(BinaryOp::Fadd, r, zero)
                }
                BinaryOp::Fcopysign => {
                    let sign = self.canonical(builder, b);
                    builder.binary(op, a, sign)
                }
                _ => builder.binary(op, a, b),
            };
        }
        let op = *self.prng.pick(&[
            BinaryOp::Iadd,
            BinaryOp::Isub,
            BinaryOp::Imul,
            BinaryOp::Umulhi,
            BinaryOp::Smulhi,
            BinaryOp::Udiv,
            BinaryOp::Sdiv,
            BinaryOp::Urem,
            BinaryOp::Srem,
            BinaryOp::Band,
            BinaryOp::Bor,
            BinaryOp::Bxor,
            BinaryOp::Ishl,
            BinaryOp::Ushr,
            BinaryOp::Sshr,
            BinaryOp::Rotl,
            BinaryOp::Rotr,
        ]);
        let mut a = a;
        let b = match op {
            BinaryOp::Udiv | BinaryOp::Sdiv | BinaryOp::Urem | BinaryOp::Srem if self.prng.chance(500) => {
                let signed = matches!(op, BinaryOp::Sdiv | BinaryOp::Srem);
                let divisor = self.divisor(ty, signed);
                let constant = builder.iconst(ty, divisor);
                if self.prng.chance(400) {
                    let small = self.value(builder, ty);
                    let mask = builder.iconst(ty, 0xff);
                    let small = builder.binary(BinaryOp::Band, small, mask);
                    let multiple = builder.binary(BinaryOp::Imul, small, constant);
                    let nudge = builder.iconst(ty, u128::from(self.prng.below(3)));
                    a = builder.binary(BinaryOp::Isub, multiple, nudge);
                }
                constant
            }
            BinaryOp::Udiv | BinaryOp::Sdiv | BinaryOp::Urem | BinaryOp::Srem => self.nonzero(builder, ty),
            _ => self.value(builder, ty),
        };
        builder.binary(op, a, b)
    }

    fn divisor(&mut self, ty: Type, signed: bool) -> u128 {
        let mask = ty.mask();
        let top = 1u128 << (ty.bits() - 1);
        let magnitude = match self.prng.weighted(&[6, 2, 2, 1]) {
            0 => *self.prng.pick(&DIVISORS),
            1 => 1u128 << self.prng.below(u64::from(ty.bits())),
            2 => top - 1 - self.prng.below(3) as u128,
            _ => u128::from(self.prng.next_u64()) | 1,
        };
        let negate = signed && self.prng.chance(400);
        let divisor = if negate { magnitude.wrapping_neg() } else { magnitude } & mask;
        if divisor == 0 || (signed && divisor == mask) {
            return 3;
        }
        divisor
    }

    fn unary(&mut self, builder: &mut FunctionBuilder, ty: Type) -> Value {
        let a = self.value(builder, ty);
        let op = if ty.is_float() {
            let mut ops = vec![UnaryOp::Fneg, UnaryOp::Fabs, UnaryOp::Sqrt];
            if self.features.rounding {
                ops.extend([UnaryOp::Floor, UnaryOp::Ceil, UnaryOp::Ftrunc, UnaryOp::Nearest]);
            }
            ops[self.prng.index(ops.len())]
        } else {
            *self.prng.pick(&[
                UnaryOp::Ineg,
                UnaryOp::Bnot,
                UnaryOp::Clz,
                UnaryOp::Ctz,
                UnaryOp::Popcnt,
                UnaryOp::Bswap,
                UnaryOp::Bitrev,
            ])
        };
        if op == UnaryOp::Bswap && ty == Type::I8 {
            return builder.unary(UnaryOp::Bnot, a);
        }
        builder.unary(op, a)
    }

    fn cast(&mut self, builder: &mut FunctionBuilder, to: Type) -> Value {
        let from = self.scalar();
        let value = self.value(builder, from);
        match (from.is_float(), to.is_float()) {
            (false, false) => {
                if from.bits() < to.bits() {
                    let op = if self.prng.chance(500) { CastOp::Zext } else { CastOp::Sext };
                    builder.cast(op, to, value)
                } else if from.bits() > to.bits() {
                    builder.cast(CastOp::Trunc, to, value)
                } else {
                    value
                }
            }
            (true, true) => {
                if from == to {
                    value
                } else if from == Type::F32 {
                    builder.cast(CastOp::Fpromote, to, value)
                } else {
                    builder.cast(CastOp::Fdemote, to, value)
                }
            }
            (true, false) => {
                if from.bits() == to.bits() && self.prng.chance(300) {
                    let canonical = self.canonical(builder, value);
                    return builder.cast(CastOp::Bitcast, to, canonical);
                }
                let op = if self.prng.chance(500) { CastOp::FtoUSat } else { CastOp::FtoSSat };
                builder.cast(op, to, value)
            }
            (false, true) => {
                if from.bits() == to.bits() && self.prng.chance(300) {
                    let cast = builder.cast(CastOp::Bitcast, to, value);
                    return self.canonical(builder, cast);
                }
                let op = if self.prng.chance(500) { CastOp::UtoF } else { CastOp::StoF };
                builder.cast(op, to, value)
            }
        }
    }

    fn region(&mut self, builder: &mut FunctionBuilder, depth: u32) {
        let count = self.prng.between(1, if self.tiny { 4 } else { INSTS_PER_REGION_MAX });
        let count = if self.flat && depth == 0 {
            if self.shape.chance(FLAT_HUGE_PER_MILLE) {
                FLAT_HUGE_INSTS
            } else {
                FLAT_INSTS
            }
        } else {
            count
        };
        for _ in 0..count {
            if self.shapes && !self.tiny && self.shape.chance(SHAPE_PER_MILLE) {
                self.shape(builder, depth);
            }
            let nested = if depth < REGION_DEPTH_MAX && !self.tiny { 1 } else { 0 };
            let nested = if self.flat && depth > 0 { 0 } else { nested };
            let loops = if self.flat { 0 } else { 2 * nested };
            match self.prng.weighted(&[20, 2 * nested, loops, nested]) {
                0 => self.inst(builder),
                1 => self.diamond(builder, depth),
                2 => self.counted_loop(builder, depth),
                _ => self.switch(builder, depth),
            }
        }
    }

    fn merge_types(&mut self) -> Vec<Type> {
        (0..self.prng.between(0, MERGE_PARAMS_MAX)).map(|_| self.scalar()).collect()
    }

    fn values_for(&mut self, builder: &mut FunctionBuilder, types: &[Type]) -> Vec<Value> {
        types.iter().map(|ty| self.value(builder, *ty)).collect()
    }

    fn enter(&mut self, builder: &mut FunctionBuilder, block: Block, depth: u32, merge: Block, types: &[Type]) {
        let saved = self.pool.len();
        builder.switch_to_block(block);
        builder.seal_block(block);
        self.region(builder, depth + 1);
        let mut args = self.values_for(builder, &types[..types.len() - 1]);
        let created = self.pool[saved..].to_vec();
        args.push(self.fold(builder, &created));
        builder.jump(merge, &args);
        self.pool.truncate(saved);
    }

    fn open_merge(&mut self, builder: &mut FunctionBuilder, types: &[Type]) -> Block {
        let merge = builder.create_block();
        for ty in types {
            builder.append_block_param(merge, *ty);
        }
        merge
    }

    fn land(&mut self, builder: &mut FunctionBuilder, merge: Block, saved: usize) {
        builder.switch_to_block(merge);
        builder.seal_block(merge);
        self.pool.truncate(saved);
        self.pool.extend(builder.block_params(merge).to_vec());
    }

    fn diamond(&mut self, builder: &mut FunctionBuilder, depth: u32) {
        let mut types = self.merge_types();
        types.push(Type::I64);
        let cond = self.condition(builder);
        let saved = self.pool.len();
        let then_block = builder.create_block();
        let else_block = builder.create_block();
        let merge = self.open_merge(builder, &types);
        builder.brif(cond, then_block, &[], else_block, &[]);
        self.enter(builder, then_block, depth, merge, &types);
        self.enter(builder, else_block, depth, merge, &types);
        self.land(builder, merge, saved);
    }

    fn switch(&mut self, builder: &mut FunctionBuilder, depth: u32) {
        let mut types = self.merge_types();
        types.push(Type::I64);
        let ty = self.int_type();
        let scrutinee = self.value(builder, ty);
        let mask = builder.iconst(ty, u128::from(SWITCH_SPAN - 1));
        let mut arg = builder.binary(BinaryOp::Band, scrutinee, mask);
        let shared = self.wide.chance(SHARED_SWITCH_PER_MILLE);
        let stride = u128::from(*self.prng.pick(&[1u64, 1, 1, 2, 3, 16]));
        let stride = if shared && stride > 3 { 1 } else { stride };
        if stride != 1 {
            let factor = builder.iconst(ty, stride);
            arg = builder.binary(BinaryOp::Imul, arg, factor);
        }
        let start = match self.prng.below(4) {
            0 => 0,
            1 => ty.mask() - self.prng.below(SWITCH_SPAN) as u128,
            2 => (1u128 << (ty.bits() - 1)) - self.prng.below(SWITCH_SPAN) as u128,
            _ => scalar_bits(self.prng, ty),
        } & ty.mask();
        let start = if shared {
            u128::from(self.wide.below(SHARED_SWITCH_START_MAX))
        } else {
            start
        };
        if start != 0 {
            let offset = builder.iconst(ty, start);
            arg = builder.binary(BinaryOp::Iadd, arg, offset);
        }
        let saved = self.pool.len();
        let count = self.prng.between(1, SWITCH_CASES_MAX);
        let count = if shared { count.max(SHARED_SWITCH_CASES_MIN) } else { count };
        let mut steps: Vec<u64> = (0..SWITCH_SPAN).collect();
        for index in 0..steps.len() {
            let other = index + self.prng.index(steps.len() - index);
            steps.swap(index, other);
        }
        steps.truncate(count as usize);
        let target = shared.then(|| builder.create_block());
        let cases: Vec<(u128, Block)> = steps
            .iter()
            .map(|step| {
                let block = target.unwrap_or_else(|| builder.create_block());
                ((start + u128::from(*step) * stride) & ty.mask(), block)
            })
            .collect();
        let default = builder.create_block();
        let merge = self.open_merge(builder, &types);
        builder.switch(arg, &cases, default);
        let mut entered: Vec<Block> = Vec::new();
        for (_, block) in cases {
            if !entered.contains(&block) {
                entered.push(block);
                self.enter(builder, block, depth, merge, &types);
            }
        }
        self.enter(builder, default, depth, merge, &types);
        self.land(builder, merge, saved);
    }

    fn counted_loop(&mut self, builder: &mut FunctionBuilder, depth: u32) {
        let mut types = self.merge_types();
        types.push(Type::I64);
        let dynamic = self.prng.chance(400);
        let iterations = if dynamic { 7 } else { self.prng.between(0, LOOP_ITERATIONS_MAX) };
        if self.multiplier * (iterations + 1) > LOOP_MULTIPLIER_MAX {
            return;
        }
        let bound = if dynamic {
            let ty = self.int_type();
            let raw = self.value(builder, ty);
            let narrow = match ty.bits() {
                32 => raw,
                bits if bits > 32 => builder.cast(CastOp::Trunc, Type::I32, raw),
                _ => builder.cast(CastOp::Zext, Type::I32, raw),
            };
            let mask = builder.iconst(Type::I32, 7);
            Some(builder.binary(BinaryOp::Band, narrow, mask))
        } else {
            None
        };
        let saved = self.pool.len();
        let header = builder.create_block();
        let counter = builder.append_block_param(header, Type::I32);
        let carried: Vec<Value> = types.iter().map(|ty| builder.append_block_param(header, *ty)).collect();
        let rotated = self.rotate && bound.is_none() && iterations > 0;
        let exit = self.open_merge(builder, &types);
        let zero = builder.iconst(Type::I32, 0);
        let mut initial = vec![zero];
        initial.extend(self.values_for(builder, &types[..types.len() - 1]));
        let start = builder.iconst(Type::I64, 0);
        initial.push(start);
        builder.jump(header, &initial);
        builder.switch_to_block(header);
        if !rotated {
            let body = builder.create_block();
            let limit = match bound {
                Some(bound) => bound,
                None => builder.iconst(Type::I32, u128::from(iterations)),
            };
            let more = builder.icmp(IntCC::Ult, counter, limit);
            builder.brif(more, body, &[], exit, &carried);
            builder.switch_to_block(body);
            builder.seal_block(body);
        }
        self.pool.push(counter);
        self.pool.extend(carried.iter().copied());
        let outer = self.multiplier;
        self.multiplier = outer * (iterations + 1);
        self.region(builder, depth + 1);
        self.multiplier = outer;
        let one = builder.iconst(Type::I32, 1);
        let next = builder.binary(BinaryOp::Iadd, counter, one);
        let mut back = vec![next];
        back.extend(self.values_for(builder, &types[..types.len() - 1]));
        let created = self.pool[saved..].to_vec();
        back.push(self.fold(builder, &created));
        if rotated {
            let limit = builder.iconst(Type::I32, u128::from(iterations));
            let more = builder.icmp(IntCC::Ult, next, limit);
            builder.brif(more, header, &back, exit, &back[1..]);
        } else {
            builder.jump(header, &back);
        }
        builder.seal_block(header);
        self.land(builder, exit, saved);
    }

    fn pick_invoke_callee(&self, prng: &mut Prng) -> Option<(FuncId, Signature, u64, SigId)> {
        let mut choices = Vec::new();
        for (id, sig, cost, sig_id) in self.callees {
            if self.cost + *cost * 4 <= FUNCTION_COST_MAX {
                choices.push((*id, sig.clone(), *cost, *sig_id));
            }
        }
        if choices.is_empty() {
            return None;
        }
        Some(choices.swap_remove(prng.index(choices.len())))
    }

    fn make_cleanup(&mut self, builder: &mut FunctionBuilder, tag: u64) -> Block {
        let cleanup = builder.create_block();
        builder.set_catch(cleanup);
        let _exc = builder.append_block_param(cleanup, Type::Ptr);
        let saved_block = builder.current_block();
        builder.switch_to_block(cleanup);
        let addr = builder.data_addr(self.cell, 0);
        let marker = builder.iconst(Type::I64, u128::from(tag));
        builder.store(MemFlags::aligned(8), marker, addr, 0);
        builder.trap();
        if let Some(prev) = saved_block {
            builder.switch_to_block(prev);
        }
        cleanup
    }

    fn emit_single_invoke(
        &mut self,
        builder: &mut FunctionBuilder,
        prng: &mut Prng,
        callee_info: &(FuncId, Signature, u64, SigId),
        cleanup: Block,
        pass_result_as_param: bool,
    ) -> (Block, Value) {
        let (callee_id, sig, cost, sig_id) = callee_info;
        let indirect = prng.chance(700);
        let mut args = Vec::with_capacity(sig.params.len() + usize::from(indirect));
        let callee = if indirect {
            let fn_slot = builder.create_slot(8, 8);
            let fn_addr = builder.stack_addr(fn_slot, 0);
            let fptr = builder.func_addr(*callee_id);
            builder.atomic_store(AtomicOrdering::Relaxed, fptr, fn_addr);
            let opaque_fptr = builder.atomic_load(Type::Ptr, AtomicOrdering::Relaxed, fn_addr);
            args.push(opaque_fptr);
            Callee::Indirect(*sig_id)
        } else {
            Callee::Direct(*callee_id)
        };
        for param in &sig.params {
            if matches!(param.kind, ParamKind::NoAlias { .. }) {
                let slot = builder.create_slot(SLOT_BYTES, 8);
                let addr = builder.stack_addr(slot, 0);
                let zero = builder.iconst(Type::I8, 0);
                let len = builder.iconst(Type::I64, u128::from(SLOT_BYTES));
                builder.memset(addr, zero, len);
                args.push(addr);
            } else {
                args.push(self.value(builder, param.ty));
            }
        }
        let normal = builder.create_block();
        let ret_ty = sig.returns[0].ty;
        let ret_types: Vec<Type> = sig.returns.iter().map(|p| p.ty).collect();
        let results = builder.invoke(callee, &args, &ret_types, (normal, &[]), (cleanup, &[]));
        if pass_result_as_param {
            let raw0 = results[0];
            let next_block = builder.create_block();
            let next_param = builder.append_block_param(next_block, ret_ty);
            builder.switch_to_block(normal);
            builder.seal_block(normal);
            builder.jump(next_block, &[raw0]);
            builder.switch_to_block(next_block);
            builder.seal_block(next_block);
            self.cost += *cost;
            let value = if ret_ty.is_float() {
                self.canonical(builder, next_param)
            } else {
                next_param
            };
            return (next_block, value);
        }
        self.cost += *cost;
        builder.switch_to_block(normal);
        builder.seal_block(normal);
        let value = results[0];
        let value = if ret_ty.is_float() { self.canonical(builder, value) } else { value };
        (normal, value)
    }

    fn emit_invoke_patterns(&mut self, builder: &mut FunctionBuilder, prng: &mut Prng) -> Vec<Value> {
        let Some(callee_info) = self.pick_invoke_callee(prng) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut cleanups = Vec::new();
        let shared_cleanup = self.make_cleanup(builder, 0x1001);
        cleanups.push(shared_cleanup);

        let cond = self.condition(builder);
        let left = builder.create_block();
        let right = builder.create_block();
        let merge = builder.create_block();
        let merge_param = builder.append_block_param(merge, Type::I64);
        builder.brif(cond, left, &[], right, &[]);

        let saved_diamond = self.pool.len();
        builder.switch_to_block(left);
        builder.seal_block(left);
        let (_, left_val) = self.emit_single_invoke(builder, prng, &callee_info, shared_cleanup, false);
        let left_wide = self.widen(builder, left_val);
        builder.jump(merge, &[left_wide]);
        self.pool.truncate(saved_diamond);

        builder.switch_to_block(right);
        builder.seal_block(right);
        if prng.chance(600) {
            let right_cleanup = if prng.chance(500) {
                shared_cleanup
            } else {
                let c = self.make_cleanup(builder, 0x1002);
                cleanups.push(c);
                c
            };
            let (_, right_val) = self.emit_single_invoke(builder, prng, &callee_info, right_cleanup, false);
            let right_wide = self.widen(builder, right_val);
            builder.jump(merge, &[right_wide]);
        } else {
            let fallback = self.value(builder, Type::I64);
            builder.jump(merge, &[fallback]);
        }
        self.pool.truncate(saved_diamond);
        builder.switch_to_block(merge);
        builder.seal_block(merge);
        out.push(merge_param);

        if self.cost + callee_info.2 * 4 <= FUNCTION_COST_MAX {
            let pre_cleanup = self.make_cleanup(builder, 0x1003);
            cleanups.push(pre_cleanup);
            let (_, init_val) = self.emit_single_invoke(builder, prng, &callee_info, pre_cleanup, false);
            let init_wide = self.widen(builder, init_val);
            let header = builder.create_block();
            let counter = builder.append_block_param(header, Type::I32);
            let acc = builder.append_block_param(header, Type::I64);
            let body = builder.create_block();
            let exit = builder.create_block();
            let exit_val = builder.append_block_param(exit, Type::I64);
            let zero = builder.iconst(Type::I32, 0);
            builder.jump(header, &[zero, init_wide]);

            builder.switch_to_block(header);
            let limit = builder.iconst(Type::I32, 2);
            let more = builder.icmp(IntCC::Ult, counter, limit);
            builder.brif(more, body, &[], exit, &[acc]);

            let saved_loop = self.pool.len();
            builder.switch_to_block(body);
            builder.seal_block(body);
            let body_cleanup = if prng.chance(500) { shared_cleanup } else { pre_cleanup };
            let (_, step_val) = self.emit_single_invoke(builder, prng, &callee_info, body_cleanup, false);
            let step_wide = self.widen(builder, step_val);
            let next_acc = builder.binary(BinaryOp::Bxor, acc, step_wide);
            let one = builder.iconst(Type::I32, 1);
            let next_counter = builder.binary(BinaryOp::Iadd, counter, one);
            builder.jump(header, &[next_counter, next_acc]);
            builder.seal_block(header);
            self.pool.truncate(saved_loop);

            builder.switch_to_block(exit);
            builder.seal_block(exit);
            out.push(exit_val);
        }

        if self.cost + callee_info.2 * 3 <= FUNCTION_COST_MAX {
            let ft_cond = self.condition(builder);
            let fast_arm = builder.create_block();
            let invoke_arm = builder.create_block();
            let cont = builder.create_block();
            let cont_val = builder.append_block_param(cont, Type::I64);
            builder.brif(ft_cond, fast_arm, &[], invoke_arm, &[]);

            let saved_ft = self.pool.len();
            builder.switch_to_block(fast_arm);
            builder.seal_block(fast_arm);
            let base = self.value(builder, Type::I64);
            builder.jump(cont, &[base]);
            self.pool.truncate(saved_ft);

            builder.switch_to_block(invoke_arm);
            builder.seal_block(invoke_arm);
            let (_, first_val) = self.emit_single_invoke(builder, prng, &callee_info, shared_cleanup, true);
            let first_wide = self.widen(builder, first_val);
            let (_, second_val) = self.emit_single_invoke(builder, prng, &callee_info, shared_cleanup, false);
            let second_wide = self.widen(builder, second_val);
            let combined = builder.binary(BinaryOp::Iadd, first_wide, second_wide);
            builder.jump(cont, &[combined]);
            self.pool.truncate(saved_ft);

            builder.switch_to_block(cont);
            builder.seal_block(cont);
            out.push(cont_val);
        }

        for cleanup in cleanups {
            builder.seal_block(cleanup);
        }
        out
    }
}

impl FunctionGen<'_> {
    fn shape(&mut self, builder: &mut FunctionBuilder, depth: u32) {
        let libc = if self.libc.is_some() { 1 } else { 0 };
        let loops = if self.flat { 0 } else { 1 };
        match self.shape.weighted(&[
            6 * loops,
            5 * loops,
            5 * loops,
            3 * loops,
            3,
            3 * loops,
            4 * libc,
            3 * libc,
            4,
            3 * loops,
            2,
            4,
            3,
            3,
            2 * loops,
            1,
            2 * loops,
        ]) {
            0 => self.byte_scan(builder),
            1 => self.byte_compare(builder),
            2 => self.reduce_loop(builder),
            3 => self.zero_check(builder),
            4 => self.select_slots(builder),
            5 => self.phased_loop(builder, depth),
            6 => self.libc_compare(builder),
            7 => self.heap(builder),
            8 => self.idiom(builder),
            9 => self.range_facts(builder),
            10 => self.unreachable_arm(builder),
            11 => self.fused(builder),
            12 => self.const_load(builder),
            13 => self.record_call(builder),
            14 => self.recurse_call(builder),
            15 => self.big_frame(builder),
            _ => self.fill_single(builder),
        }
    }

    fn flags(&mut self, bytes: u32) -> MemFlags {
        MemFlags {
            align_log2: bytes.trailing_zeros() as u8,
            volatile: self.shapes && self.shape.chance(VOLATILE_PER_MILLE),
        }
    }

    fn const_load(&mut self, builder: &mut FunctionBuilder) {
        let Some(helpers) = self.helpers else {
            return;
        };
        if !self.spend(RECURSION_DEPTH_MAX * SHAPE_STEP_COST) {
            return;
        }
        let base = builder.data_addr(helpers.constants, 0);
        let made = match self.shape.below(5) {
            0 => {
                let target = builder.load(Type::Ptr, MemFlags::aligned(8), base, 0);
                let raw = self.shape_value(builder, Type::I32);
                let mask = builder.iconst(Type::I32, u128::from(RECURSION_DEPTH_MAX));
                let depth = builder.binary(BinaryOp::Band, raw, mask);
                let acc = self.shape_value(builder, Type::I64);
                builder.call_indirect(helpers.recurse_sig, target, &[depth, acc], &[Type::I64])[0]
            }
            1 => {
                let at = *self.shape.pick(&[8, 16]);
                let target = builder.load(Type::Ptr, MemFlags::aligned(8), base, at);
                builder.load(Type::I64, MemFlags::aligned(8), target, 0)
            }
            _ => {
                let ty = *self.shape.pick(&[Type::I8, Type::I16, Type::I32, Type::I64]);
                let bytes = ty.bytes();
                let room = (u64::from(DATA_BYTES) - CONST_DATA_RELOC_BYTES) / u64::from(bytes);
                let offset = CONST_DATA_RELOC_BYTES + self.shape.below(room) * u64::from(bytes);
                let offset = i32::try_from(offset).expect("small");
                if self.shape.chance(500) {
                    let addr = builder.data_addr(helpers.constants, offset);
                    builder.load(ty, MemFlags::aligned(bytes), addr, 0)
                } else {
                    builder.load(ty, MemFlags::aligned(1), base, offset)
                }
            }
        };
        self.pool.push(made);
    }

    fn record_call(&mut self, builder: &mut FunctionBuilder) {
        let Some(helpers) = self.helpers else {
            return;
        };
        if !self.spend(4 * SHAPE_STEP_COST) {
            return;
        }
        let bytes = RECORD_FIELDS * 8;
        let temporary = builder.create_slot(bytes, 8);
        let out = builder.stack_addr(temporary, 0);
        let x = self.shape_value(builder, Type::I64);
        let y = self.shape_value(builder, Type::I64);
        let callee = if self.shape.chance(500) { helpers.forward } else { helpers.record };
        builder.call(callee, &[out, x, y], &[]);
        let destination = builder.create_slot(SLOT_BYTES, 8);
        let offset = *self.shape.pick(&[0i32, 8, 32]);
        let target = builder.stack_addr(destination, offset);
        let length = builder.iconst(Type::I64, u128::from(bytes));
        match self.shape.below(4) {
            0 => {
                for field in 0..RECORD_FIELDS {
                    let at = i32::try_from(field * 8).expect("small");
                    let value = builder.load(Type::I64, MemFlags::aligned(8), out, at);
                    builder.store(MemFlags::aligned(8), value, target, at);
                }
            }
            1 => {
                builder.memcpy(target, out, length);
                let cell = builder.data_addr(self.cell, 0);
                let volatile = MemFlags {
                    align_log2: 3,
                    volatile: true,
                };
                builder.store(volatile, target, cell, 0);
            }
            _ => builder.memcpy(target, out, length),
        }
        for field in 0..RECORD_FIELDS {
            if self.shape.chance(700) {
                let at = offset + i32::try_from(field * 8).expect("small");
                let base = builder.stack_addr(destination, 0);
                let seen = builder.load(Type::I64, MemFlags::aligned(8), base, at);
                self.pool.push(seen);
            }
        }
    }

    fn recurse_call(&mut self, builder: &mut FunctionBuilder) {
        let Some(helpers) = self.helpers else {
            return;
        };
        if !self.spend(RECURSION_DEPTH_MAX * SHAPE_STEP_COST) {
            return;
        }
        let raw = self.shape_value(builder, Type::I32);
        let mask = builder.iconst(Type::I32, u128::from(RECURSION_DEPTH_MAX));
        let depth = builder.binary(BinaryOp::Band, raw, mask);
        let acc = self.shape_value(builder, Type::I64);
        let made = builder.call(helpers.recurse, &[depth, acc], &[Type::I64])[0];
        self.pool.push(made);
    }

    fn big_frame(&mut self, builder: &mut FunctionBuilder) {
        if self.big_frame {
            return;
        }
        self.big_frame = true;
        self.cost += self.multiplier * 8;
        let bytes = *self.shape.pick(&BIG_FRAME_BYTES);
        let align = *self.shape.pick(&BIG_FRAME_ALIGNS);
        let slot = builder.create_slot(bytes, align);
        let first = builder.stack_addr(slot, 0);
        let last = builder.stack_addr(slot, i32::try_from(bytes - 8).expect("small"));
        let x = self.shape_value(builder, Type::I64);
        let y = self.shape_value(builder, Type::I64);
        builder.store(MemFlags::aligned(8), x, first, 0);
        builder.store(MemFlags::aligned(8), y, last, 0);
        let bits = builder.cast(CastOp::Bitcast, Type::I64, first);
        let mask = builder.iconst(Type::I64, u128::from(align - 1));
        let low = builder.binary(BinaryOp::Band, bits, mask);
        let x = builder.load(Type::I64, MemFlags::aligned(8), first, 0);
        let y = builder.load(Type::I64, MemFlags::aligned(8), last, 0);
        self.pool.extend([low, x, y]);
    }

    fn fill_single(&mut self, builder: &mut FunctionBuilder) {
        if !self.spend(u64::from(SLOT_BYTES) * SHAPE_STEP_COST) {
            return;
        }
        let shift = self.shape.below(4) as u32;
        let stride = 1u32 << shift;
        let ty = Type::int_of_bytes(stride).expect("power of two up to 8");
        let elements = u64::from(SLOT_BYTES / stride);
        let slot = builder.create_slot(SLOT_BYTES, 8);
        let base = builder.stack_addr(slot, 0);
        let zero = builder.iconst(Type::I8, 0);
        let length = builder.iconst(Type::I64, u128::from(SLOT_BYTES));
        builder.memset(base, zero, length);
        let last = self.shape.below(elements);
        let value = if self.shape.chance(FILL_UNIFORM_PER_MILLE) {
            u128::from(*self.shape.pick(&SCAN_BYTES)) * (ty.mask() / 0xff)
        } else {
            u128::from(self.shape.next_u64()) & ty.mask()
        };
        let value = builder.iconst(ty, value);
        let header = builder.create_block();
        let index = builder.append_block_param(header, Type::I64);
        let exit = builder.create_block();
        let start = builder.iconst(Type::I64, 0);
        builder.jump(header, &[start]);
        builder.switch_to_block(header);
        let addr = self.element_addr(builder, base, index, stride);
        builder.store(MemFlags::aligned(stride), value, addr, 0);
        let one = builder.iconst(Type::I64, 1);
        let next = if self.shape.chance(300) {
            builder.binary(BinaryOp::Iadd, one, index)
        } else {
            builder.binary(BinaryOp::Iadd, index, one)
        };
        let last = builder.iconst(Type::I64, u128::from(last));
        let more = if self.shape.chance(300) {
            builder.icmp(IntCC::Ne, last, index)
        } else {
            builder.icmp(IntCC::Ne, index, last)
        };
        builder.brif(more, header, &[next], exit, &[]);
        builder.seal_block(header);
        builder.switch_to_block(exit);
        builder.seal_block(exit);
        for offset in (0..SLOT_BYTES).step_by(8) {
            if self.shape.chance(400) {
                let seen = builder.load(Type::I64, MemFlags::aligned(8), base, i32::try_from(offset).expect("small"));
                self.pool.push(seen);
            }
        }
    }

    fn spend(&mut self, units: u64) -> bool {
        let total = self.multiplier * units;
        if self.cost + total > FUNCTION_COST_MAX {
            return false;
        }
        self.cost += total;
        true
    }

    fn shape_value(&mut self, builder: &mut FunctionBuilder, ty: Type) -> Value {
        let candidates = self.of_type(builder, ty);
        if candidates.is_empty() || self.shape.chance(200) {
            let bits = scalar_bits(self.shape, ty);
            return builder.iconst(ty, bits);
        }
        candidates[self.shape.index(candidates.len())]
    }

    fn shape_condition(&mut self, builder: &mut FunctionBuilder) -> Value {
        let ty = *self.shape.pick(&[Type::I8, Type::I32, Type::I64]);
        let a = self.shape_value(builder, ty);
        let b = self.shape_value(builder, ty);
        let cc = *self.shape.pick(IntCC::ALL);
        builder.icmp(cc, a, b)
    }

    fn bounded(&mut self, builder: &mut FunctionBuilder, ty: Type, max: u64) -> Value {
        if self.shape.chance(400) {
            let quarter = max / 4;
            let choices = [0, 1, quarter.saturating_sub(1), quarter, quarter + 1, max / 2, max - 1, max];
            let count = (*self.shape.pick(&choices)).min(max);
            return builder.iconst(ty, u128::from(count));
        }
        let raw = self.shape_value(builder, ty);
        let mask = builder.iconst(ty, u128::from(max - 1));
        builder.binary(BinaryOp::Band, raw, mask)
    }

    fn scan_buffer(&mut self, builder: &mut FunctionBuilder, common: u8, stop: u8, align: u32) -> (StackSlot, Value) {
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

    fn loop_test(
        &mut self,
        builder: &mut FunctionBuilder,
        iv: Value,
        end: Value,
        stay: (Block, &[Value]),
        leave: (Block, &[Value]),
        exact: bool,
    ) {
        let forms: &[(IntCC, bool)] = if exact {
            &[(IntCC::Ult, true), (IntCC::Ne, true), (IntCC::Uge, false), (IntCC::Eq, false)]
        } else {
            &[(IntCC::Ult, true), (IntCC::Uge, false)]
        };
        let (cc, stay_on_true) = *self.shape.pick(forms);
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
        match self.shape.weighted(&[8, 2, 2, 3, nested, nested, nested]) {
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
            4 | 5 => {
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

    fn byte_scan(&mut self, builder: &mut FunctionBuilder) {
        if !self.spend(u64::from(SLOT_BYTES) * SHAPE_STEP_COST) {
            return;
        }
        if self.shape.chance(SCAN_LIMIT_PAST_BUFFER_PER_MILLE) {
            self.byte_scan_past(builder);
            return;
        }
        let stop = *self.shape.pick(&SCAN_BYTES);
        let common = *self.shape.pick(&SCAN_BYTES);
        let (_, base) = self.scan_buffer(builder, common, stop, 1);
        let iv_ty = *self.shape.pick(&[Type::I64, Type::I64, Type::I32, Type::Ptr]);
        let count_ty = if iv_ty == Type::I32 { Type::I32 } else { Type::I64 };
        let negative = if self.shape.chance(SHAPE_NEGATIVE_PER_MILLE) {
            1 + self.shape.below(4)
        } else {
            0
        };
        let limit_in_header = negative == 4 && iv_ty != Type::Ptr;
        let raw = self.shape_value(builder, count_ty);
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
        let side = if negative == 3 {
            let slot = builder.create_slot(8, 8);
            Some(builder.stack_addr(slot, 0))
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
        let end = if limit_in_header {
            let mask = builder.iconst(count_ty, u128::from(SLOT_BYTES - 1));
            builder.binary(BinaryOp::Band, raw, mask)
        } else {
            end
        };
        let mut exit_args = Vec::new();
        if with_args {
            exit_args.push(iv);
            exit_args.extend(taint);
        }
        self.loop_test(builder, iv, end, (first, &[]), (done, &exit_args), true);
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
                    let flags = MemFlags {
                        align_log2: 0,
                        volatile: negative == 2,
                    };
                    builder.load(Type::I8, flags, addr, 0)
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
                let stops = if negative == 1 {
                    let other = builder.load(Type::I8, MemFlags::aligned(1), base, 0);
                    builder.icmp(IntCC::Eq, loaded, other)
                } else {
                    self.byte_predicate(builder, loaded, invariant, 0)
                };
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
        if let Some(side) = side {
            let marker = builder.iconst(Type::I64, u128::from(self.shape.next_u64()));
            builder.store(MemFlags::aligned(8), marker, side, 0);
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

    fn byte_scan_past(&mut self, builder: &mut FunctionBuilder) {
        let slot = builder.create_slot(SLOT_BYTES, 1);
        let base = builder.stack_addr(slot, 0);
        let filler = builder.iconst(Type::I8, 0x41);
        let length = builder.iconst(Type::I64, u128::from(SLOT_BYTES));
        builder.memset(base, filler, length);
        let stop = builder.iconst(Type::I8, 0x20);
        let at = self.shape.between(u64::from(SLOT_BYTES) - 8, u64::from(SLOT_BYTES) - 1);
        builder.store(MemFlags::aligned(1), stop, base, i32::try_from(at).expect("small"));
        let skip = self.shape.between(1, 7);
        let start = builder.stack_addr(slot, i32::try_from(skip).expect("small"));
        let raw = self.shape_value(builder, Type::I64);
        let mask = builder.iconst(Type::I64, 15);
        let extra = builder.binary(BinaryOp::Band, raw, mask);
        let least = builder.iconst(Type::I64, u128::from(SCAN_PAST_LIMIT));
        let limit = builder.binary(BinaryOp::Iadd, extra, least);
        let header = builder.create_block();
        let index = builder.append_block_param(header, Type::I64);
        let body = builder.create_block();
        let latch = builder.create_block();
        let join = builder.create_block();
        let position = builder.append_block_param(join, Type::I64);
        let zero = builder.iconst(Type::I64, 0);
        builder.jump(header, &[zero]);
        builder.switch_to_block(header);
        let more = builder.icmp(IntCC::Ult, index, limit);
        builder.brif(more, body, &[], join, &[index]);
        builder.switch_to_block(body);
        builder.seal_block(body);
        let offset = builder.cast(CastOp::Bitcast, Type::Ptr, index);
        let addr = builder.binary(BinaryOp::Iadd, start, offset);
        let byte = builder.load(Type::I8, MemFlags::aligned(1), addr, 0);
        let hit = builder.icmp(IntCC::Eq, byte, stop);
        builder.brif(hit, join, &[index], latch, &[]);
        builder.switch_to_block(latch);
        builder.seal_block(latch);
        let one = builder.iconst(Type::I64, 1);
        let next = builder.binary(BinaryOp::Iadd, index, one);
        builder.jump(header, &[next]);
        builder.seal_block(header);
        builder.switch_to_block(join);
        builder.seal_block(join);
        self.pool.push(position);
    }

    fn byte_compare(&mut self, builder: &mut FunctionBuilder) {
        if !self.spend(u64::from(SLOT_BYTES) * SHAPE_STEP_COST) {
            return;
        }
        let common = *self.shape.pick(&SCAN_BYTES);
        let stop = *self.shape.pick(&SCAN_BYTES);
        let (slot, base) = self.scan_buffer(builder, common, stop, 1);
        let start = self.shape.below(9);
        let displacement = if self.shape.chance(300) { self.shape.between(1, 4) } else { 0 };
        let room = u64::from(SLOT_BYTES) - start - displacement;
        let trip = (*self.shape.pick(&COMPARE_TRIPS)).min(room);
        let end = start + trip;
        let displacement = i32::try_from(displacement).expect("small");
        let kind = self.shape.below(4);
        let iv_ty = if kind == 3 {
            Type::I64
        } else {
            *self.shape.pick(&[Type::I64, Type::I64, Type::I32, Type::Ptr])
        };
        let zero_key = self.shape.chance(500);
        let invariant = self.shape_value(builder, Type::I8);
        let other = if kind == 3 {
            let copy = builder.create_slot(SLOT_BYTES, 1);
            let addr = builder.stack_addr(copy, 0);
            let length = builder.iconst(Type::I64, u128::from(SLOT_BYTES));
            builder.memcpy(addr, base, length);
            if self.shape.chance(500) {
                let changed = builder.iconst(Type::I8, u128::from(*self.shape.pick(&SCAN_BYTES)));
                let at = self.shape.below(u64::from(SLOT_BYTES));
                builder.store(MemFlags::aligned(1), changed, addr, i32::try_from(at).expect("small"));
            }
            Some(addr)
        } else {
            None
        };
        let exits = self.shape.below(if iv_ty == Type::I64 { 3 } else { 2 });
        let outside = [self.shape_value(builder, Type::I64), self.shape_value(builder, Type::I64)];
        let (first, last) = if iv_ty == Type::Ptr {
            let first = builder.stack_addr(slot, i32::try_from(start).expect("small"));
            let last = builder.stack_addr(slot, i32::try_from(end).expect("small"));
            (first, Some(last))
        } else {
            (builder.iconst(iv_ty, u128::from(start)), None)
        };
        let header = builder.create_block();
        let iv = builder.append_block_param(header, iv_ty);
        let latch = builder.create_block();
        let join = builder.create_block();
        let result = builder.append_block_param(join, Type::I64);
        builder.jump(header, &[first]);
        builder.switch_to_block(header);
        let last = match last {
            Some(last) => last,
            None => builder.iconst(iv_ty, u128::from(end)),
        };
        let done_arg = match exits {
            0 => builder.iconst(Type::I64, 1),
            1 => outside[0],
            _ => iv,
        };
        self.loop_test(builder, iv, last, (latch, &[]), (join, &[done_arg]), true);
        builder.switch_to_block(latch);
        builder.seal_block(latch);
        let addr = if iv_ty == Type::Ptr {
            iv
        } else {
            self.element_addr(builder, base, iv, 1)
        };
        let byte = builder.load(Type::I8, MemFlags::aligned(1), addr, displacement);
        let key = match kind {
            0 => builder.iconst(Type::I8, u128::from(common)),
            1 => builder.iconst(Type::I8, if zero_key { 0 } else { 0xff }),
            2 => invariant,
            _ => {
                let addr = self.element_addr(builder, other.expect("second buffer"), iv, 1);
                builder.load(Type::I8, MemFlags::aligned(1), addr, displacement)
            }
        };
        let one = builder.iconst(iv_ty, 1);
        let next = builder.binary(BinaryOp::Iadd, iv, one);
        let early_arg = match exits {
            0 => builder.iconst(Type::I64, 0),
            1 => outside[1],
            _ => iv,
        };
        match self.shape.below(if kind == 1 && zero_key { 3 } else { 2 }) {
            0 => {
                let same = builder.icmp(IntCC::Eq, byte, key);
                builder.brif(same, header, &[next], join, &[early_arg]);
            }
            1 => {
                let differs = builder.icmp(IntCC::Ne, byte, key);
                builder.brif(differs, join, &[early_arg], header, &[next]);
            }
            _ => builder.brif(byte, join, &[early_arg], header, &[next]),
        }
        builder.seal_block(header);
        builder.switch_to_block(join);
        builder.seal_block(join);
        self.pool.push(result);
    }

    fn reduce_loop(&mut self, builder: &mut FunctionBuilder) {
        if !self.spend(u64::from(SLOT_BYTES) * SHAPE_STEP_COST) {
            return;
        }
        let ty = *self.shape.pick(&[Type::I8, Type::I8, Type::I16, Type::I32, Type::I64]);
        let bytes = ty.bytes();
        let common = *self.shape.pick(&SCAN_BYTES);
        let stop = *self.shape.pick(&SCAN_BYTES);
        let (_, base) = self.scan_buffer(builder, common, stop, 16);
        let elements = u64::from(SLOT_BYTES / bytes);
        let displaced = elements >= 2 && self.shape.chance(200);
        let displacement = if displaced { i32::try_from(bytes).expect("small") } else { 0 };
        let iv_ty = *self.shape.pick(&[Type::I64, Type::I64, Type::I32, Type::Ptr]);
        let count_ty = if iv_ty == Type::I32 { Type::I32 } else { Type::I64 };
        let count = self.bounded(builder, count_ty, if displaced { elements / 2 } else { elements });
        let negative = if self.shape.chance(SHAPE_NEGATIVE_PER_MILLE) {
            1 + self.shape.below(4)
        } else {
            0
        };
        let wide_step = (negative == 1 || negative == 4) && iv_ty != Type::Ptr;
        let kind = self.shape.below(if ty == Type::I8 { 3 } else { 2 });
        let acc_ty = if kind == 2 { *self.shape.pick(&[Type::I32, Type::I64]) } else { ty };
        let initial = self.shape_value(builder, acc_ty);
        let needle = if self.shape.chance(500) {
            builder.iconst(Type::I8, u128::from(common))
        } else {
            self.shape_value(builder, Type::I8)
        };
        let side = if negative == 3 {
            let slot = builder.create_slot(8, 8);
            Some(builder.stack_addr(slot, 0))
        } else {
            None
        };
        let post_test = self.shape.chance(350);
        let (start, end) = if iv_ty == Type::Ptr {
            let length = builder.cast(CastOp::Bitcast, Type::Ptr, count);
            let size = builder.iconst(Type::Ptr, u128::from(bytes));
            let length = builder.binary(BinaryOp::Imul, length, size);
            (base, builder.binary(BinaryOp::Iadd, base, length))
        } else {
            (builder.iconst(iv_ty, 0), count)
        };
        let header = builder.create_block();
        let iv = builder.append_block_param(header, iv_ty);
        let acc = builder.append_block_param(header, acc_ty);
        let exit = builder.create_block();
        let result = builder.append_block_param(exit, acc_ty);
        if post_test {
            let zero = builder.iconst(count_ty, 0);
            let any = builder.icmp(IntCC::Ne, count, zero);
            builder.brif(any, header, &[start, initial], exit, &[initial]);
            builder.switch_to_block(header);
        } else {
            let body = builder.create_block();
            builder.jump(header, &[start, initial]);
            builder.switch_to_block(header);
            self.loop_test(builder, iv, end, (body, &[]), (exit, &[acc]), !wide_step);
            builder.switch_to_block(body);
            builder.seal_block(body);
        }
        let loaded = if iv_ty == Type::Ptr {
            builder.load(ty, MemFlags::aligned(bytes), iv, displacement)
        } else {
            let addr = self.element_addr(builder, base, iv, bytes);
            builder.load(ty, MemFlags::aligned(bytes), addr, displacement)
        };
        let loaded = if negative == 2 {
            let again = builder.load(ty, MemFlags::aligned(1), base, 0);
            builder.binary(BinaryOp::Bxor, loaded, again)
        } else {
            loaded
        };
        let flip = self.shape.chance(500);
        let (left, right) = if flip { (loaded, acc) } else { (acc, loaded) };
        let reduced = match kind {
            0 => {
                let op = *self.shape.pick(&[BinaryOp::Iadd, BinaryOp::Bxor, BinaryOp::Bor, BinaryOp::Band]);
                builder.binary(op, left, right)
            }
            1 => {
                let cc = *self.shape.pick(&[
                    IntCC::Ult,
                    IntCC::Ule,
                    IntCC::Ugt,
                    IntCC::Uge,
                    IntCC::Slt,
                    IntCC::Sle,
                    IntCC::Sgt,
                    IntCC::Sge,
                ]);
                let keep = builder.icmp(cc, left, right);
                if self.shape.chance(500) {
                    builder.select(keep, acc, loaded)
                } else {
                    builder.select(keep, loaded, acc)
                }
            }
            _ => {
                let hit = if flip {
                    builder.icmp(IntCC::Eq, needle, loaded)
                } else {
                    builder.icmp(IntCC::Eq, loaded, needle)
                };
                if self.shape.chance(500) {
                    let wide = builder.cast(CastOp::Zext, acc_ty, hit);
                    builder.binary(BinaryOp::Iadd, acc, wide)
                } else {
                    let one = builder.iconst(acc_ty, 1);
                    let more = builder.binary(BinaryOp::Iadd, acc, one);
                    builder.select(hit, more, acc)
                }
            }
        };
        if let Some(side) = side {
            let wide = self.widen(builder, reduced);
            builder.store(MemFlags::aligned(8), wide, side, 0);
        }
        let stride = if iv_ty == Type::Ptr {
            u128::from(bytes)
        } else if wide_step {
            2
        } else {
            1
        };
        let step = builder.iconst(iv_ty, stride);
        let next = if self.shape.chance(300) {
            builder.binary(BinaryOp::Iadd, step, iv)
        } else {
            builder.binary(BinaryOp::Iadd, iv, step)
        };
        if post_test {
            let cc = if wide_step || self.shape.chance(500) {
                IntCC::Ult
            } else {
                IntCC::Ne
            };
            let more = builder.icmp(cc, next, end);
            builder.brif(more, header, &[next, reduced], exit, &[reduced]);
        } else {
            builder.jump(header, &[next, reduced]);
        }
        builder.seal_block(header);
        builder.switch_to_block(exit);
        builder.seal_block(exit);
        self.pool.push(result);
    }

    fn zero_check(&mut self, builder: &mut FunctionBuilder) {
        let burst = if self.multiplier == 1 && self.shape.chance(ZERO_CHECK_BURST_PER_MILLE) {
            ZERO_CHECK_BURST
        } else {
            1
        };
        for _ in 0..burst {
            self.zero_check_loop(builder);
        }
    }

    fn zero_check_loop(&mut self, builder: &mut FunctionBuilder) {
        let length = *self.shape.pick(&ZERO_CHECK_LENGTHS);
        if !self.spend((length + 4) * ZERO_CHECK_STEP_COST) {
            return;
        }
        let slot = builder.create_slot(SLOT_BYTES, 8);
        let base = builder.stack_addr(slot, 0);
        let zero = builder.iconst(Type::I8, 0);
        let whole = builder.iconst(Type::I64, u128::from(SLOT_BYTES));
        builder.memset(base, zero, whole);
        if self.shape.chance(500) {
            let value = self.shape_value(builder, Type::I8);
            let at = self.shape.below(u64::from(SLOT_BYTES));
            builder.store(MemFlags::aligned(1), value, base, i32::try_from(at).expect("small"));
        }
        let offset = self.shape.below(u64::from(SLOT_BYTES) - length + 1);
        let start = builder.stack_addr(slot, i32::try_from(offset).expect("small"));
        let length = builder.iconst(Type::Ptr, u128::from(length));
        let end = builder.binary(BinaryOp::Iadd, start, length);
        let header = builder.create_block();
        let cursor = builder.append_block_param(header, Type::Ptr);
        let body = builder.create_block();
        let all_zero = builder.create_block();
        let non_zero = builder.create_block();
        let join = builder.create_block();
        let result = builder.append_block_param(join, Type::I64);
        builder.jump(header, &[start]);
        builder.switch_to_block(header);
        let in_header = self.shape.chance(ZERO_CHECK_HEADER_VALUE_PER_MILLE);
        let marker = u128::from(self.shape.next_u64());
        let from_cursor = in_header && self.shape.chance(ZERO_CHECK_HEADER_CURSOR_PER_MILLE);
        let header_value = in_header.then(|| {
            if from_cursor {
                builder.cast(CastOp::Bitcast, Type::I64, cursor)
            } else {
                builder.iconst(Type::I64, marker)
            }
        });
        if self.shape.chance(500) {
            let at_end = builder.icmp(IntCC::Eq, cursor, end);
            builder.brif(at_end, all_zero, &[], body, &[]);
        } else {
            let more = builder.icmp(IntCC::Ne, cursor, end);
            builder.brif(more, body, &[], all_zero, &[]);
        }
        builder.switch_to_block(body);
        builder.seal_block(body);
        let byte = builder.load(Type::I8, MemFlags::aligned(1), cursor, 0);
        let one = builder.iconst(Type::Ptr, 1);
        let next = builder.binary(BinaryOp::Iadd, cursor, one);
        match self.shape.below(3) {
            0 => {
                let zero = builder.iconst(Type::I8, 0);
                let clear = builder.icmp(IntCC::Eq, byte, zero);
                builder.brif(clear, header, &[next], non_zero, &[]);
            }
            1 => {
                let zero = builder.iconst(Type::I8, 0);
                let set = builder.icmp(IntCC::Ne, byte, zero);
                builder.brif(set, non_zero, &[], header, &[next]);
            }
            _ => builder.brif(byte, non_zero, &[], header, &[next]),
        }
        builder.seal_block(header);
        builder.switch_to_block(all_zero);
        builder.seal_block(all_zero);
        let value = match header_value {
            Some(value) if from_cursor => {
                let origin = builder.cast(CastOp::Bitcast, Type::I64, start);
                builder.binary(BinaryOp::Isub, value, origin)
            }
            Some(value) => value,
            None => builder.iconst(Type::I64, marker),
        };
        builder.jump(join, &[value]);
        builder.switch_to_block(non_zero);
        builder.seal_block(non_zero);
        let value = builder.iconst(Type::I64, 2);
        builder.jump(join, &[value]);
        builder.switch_to_block(join);
        builder.seal_block(join);
        self.pool.push(result);
    }

    fn select_slots(&mut self, builder: &mut FunctionBuilder) {
        self.cost += self.multiplier * 4;
        let (first, second) = if self.slots.len() < 2 || self.shape.chance(FRESH_SELECT_SLOTS_PER_MILLE) {
            let mut fresh = [builder.create_slot(SLOT_BYTES, 8), builder.create_slot(SLOT_BYTES, 8)];
            for slot in &mut fresh {
                let base = builder.stack_addr(*slot, 0);
                for offset in (0..SLOT_BYTES).step_by(8) {
                    let value = self.shape_value(builder, Type::I64);
                    builder.store(MemFlags::aligned(8), value, base, i32::try_from(offset).expect("small"));
                }
            }
            (fresh[0], fresh[1])
        } else {
            let first = self.shape.index(self.slots.len());
            let second = (first + 1 + self.shape.index(self.slots.len() - 1)) % self.slots.len();
            (self.slots[first], self.slots[second])
        };
        let offsets = [self.shape.below(7) * 8, self.shape.below(7) * 8];
        let cond = self.shape_condition(builder);
        let a = builder.stack_addr(first, i32::try_from(offsets[0]).expect("small"));
        let b = builder.stack_addr(second, i32::try_from(offsets[1]).expect("small"));
        let mut chosen = builder.select(cond, a, b);
        if self.shape.chance(300) {
            let eight = builder.iconst(Type::Ptr, 8);
            chosen = builder.binary(BinaryOp::Iadd, chosen, eight);
        }
        let ty = *self.shape.pick(&[Type::I8, Type::I16, Type::I32, Type::I64]);
        let bytes = ty.bytes();
        let offset = i32::try_from(self.shape.below(u64::from(8 / bytes)) * u64::from(bytes)).expect("small");
        match self.shape.below(8) {
            0 => {
                let value = self.shape_value(builder, ty);
                builder.store(MemFlags::aligned(bytes), value, chosen, offset);
            }
            1 => {
                let third = builder.stack_addr(first, 56);
                let length = builder.iconst(Type::I64, 8);
                builder.memmove(chosen, third, length);
            }
            2 => {
                let byte = self.shape_value(builder, Type::I8);
                let length = builder.iconst(Type::I64, 8);
                builder.memset(chosen, byte, length);
            }
            3 => {
                let null = builder.iconst(Type::Ptr, 0);
                let is_null = builder.icmp(IntCC::Eq, chosen, null);
                self.pool.push(is_null);
            }
            4 => {
                let other = self.shape_condition(builder);
                let third = builder.stack_addr(first, 48);
                chosen = builder.select(other, chosen, third);
            }
            _ => {}
        }
        let loaded = builder.load(ty, MemFlags::aligned(bytes), chosen, offset);
        self.pool.push(loaded);
    }

    fn phased_loop(&mut self, builder: &mut FunctionBuilder, depth: u32) {
        let trips = self.shape.between(PHASED_TRIPS_MIN, PHASED_TRIPS_MAX);
        if depth >= REGION_DEPTH_MAX || self.multiplier * (trips + 1) > LOOP_MULTIPLIER_MAX {
            return;
        }
        let phase = if self.shape.chance(SHAPE_NEGATIVE_PER_MILLE) {
            *self.shape.pick(&[0, trips])
        } else {
            self.shape.between(1, trips - 1)
        };
        let saved = self.pool.len();
        let outer = builder.create_block();
        let outer_index = builder.append_block_param(outer, Type::I32);
        let outer_acc = builder.append_block_param(outer, Type::I64);
        let test = builder.create_block();
        let index = builder.append_block_param(test, Type::I32);
        let acc = builder.append_block_param(test, Type::I64);
        let split = builder.create_block();
        let inner = builder.create_block();
        let exit = self.open_merge(builder, &[Type::I64]);
        let zero = builder.iconst(Type::I32, 0);
        let initial = self.shape_value(builder, Type::I64);
        builder.jump(outer, &[zero, initial]);
        builder.switch_to_block(outer);
        builder.jump(test, &[outer_index, outer_acc]);
        builder.switch_to_block(test);
        let limit = builder.iconst(Type::I32, u128::from(trips));
        if self.shape.chance(500) {
            let more = builder.icmp(IntCC::Ult, index, limit);
            builder.brif(more, split, &[], exit, &[acc]);
        } else {
            let over = builder.icmp(IntCC::Uge, index, limit);
            builder.brif(over, exit, &[acc], split, &[]);
        }
        builder.switch_to_block(split);
        builder.seal_block(split);
        let one = builder.iconst(Type::I32, 1);
        let next = builder.binary(BinaryOp::Iadd, index, one);
        let key = builder.iconst(Type::I32, u128::from(phase));
        match self.shape.below(3) {
            0 => {
                let late = builder.icmp(IntCC::Uge, index, key);
                builder.brif(late, inner, &[], outer, &[next, acc]);
            }
            1 => {
                let early = builder.icmp(IntCC::Ult, index, key);
                builder.brif(early, outer, &[next, acc], inner, &[]);
            }
            _ => {
                let late = builder.icmp(IntCC::Ule, key, index);
                builder.brif(late, inner, &[], outer, &[next, acc]);
            }
        }
        builder.seal_block(outer);
        builder.switch_to_block(inner);
        builder.seal_block(inner);
        self.pool.extend([index, next, acc]);
        let before = self.multiplier;
        self.multiplier = before * (trips + 1);
        self.region(builder, depth + 1);
        self.multiplier = before;
        let step = builder.iconst(Type::I32, 1);
        let stepped = builder.binary(BinaryOp::Iadd, index, step);
        let created = self.pool[saved..].to_vec();
        let folded = self.fold(builder, &created);
        builder.jump(test, &[stepped, folded]);
        builder.seal_block(test);
        self.land(builder, exit, saved);
    }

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

    fn libc_compare(&mut self, builder: &mut FunctionBuilder) {
        let Some(libc) = self.libc else {
            return;
        };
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
            let raw = self.shape_value(builder, Type::I64);
            let mask = builder.iconst(Type::I64, u128::from(COMPARE_VARIABLE_LENGTH_MAX));
            let masked = builder.binary(BinaryOp::Band, raw, mask);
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

    fn heap(&mut self, builder: &mut FunctionBuilder) {
        let Some(libc) = self.libc else {
            return;
        };
        if !self.spend(2 * SHAPE_STEP_COST) {
            return;
        }
        let size = *self.shape.pick(&HEAP_SIZES);
        let used = size.min(u64::from(SLOT_BYTES));
        let zeroed = self.shape.chance(400);
        let block = if zeroed {
            let (count, element) = if size % 8 == 0 && self.shape.chance(500) {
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

    fn unreachable_arm(&mut self, builder: &mut FunctionBuilder) {
        self.cost += self.multiplier * 4;
        let ty = *self.shape.pick(&[Type::I8, Type::I32, Type::I64]);
        let raw = self.shape_value(builder, ty);
        let arms = *self.shape.pick(&[2u64, 4]);
        let mask = builder.iconst(ty, u128::from(arms - 1));
        let key = builder.binary(BinaryOp::Band, raw, mask);
        let holder = builder.create_slot(ty.bytes(), ty.bytes());
        let holder = builder.stack_addr(holder, 0);
        let opaque = MemFlags {
            align_log2: ty.bytes().trailing_zeros() as u8,
            volatile: true,
        };
        builder.store(opaque, key, holder, 0);
        let key = builder.load(ty, opaque, holder, 0);
        let dead = builder.create_block();
        let join = builder.create_block();
        let result = builder.append_block_param(join, Type::I64);
        if self.shape.chance(400) {
            let live = builder.create_block();
            let limit = builder.iconst(ty, u128::from(arms));
            let inside = builder.icmp(IntCC::Ult, key, limit);
            builder.brif(inside, live, &[], dead, &[]);
            builder.switch_to_block(live);
            builder.seal_block(live);
            let value = self.shape_value(builder, Type::I64);
            builder.jump(join, &[value]);
        } else {
            let cases: Vec<(u128, Block)> = (0..arms).map(|arm| (u128::from(arm), builder.create_block())).collect();
            builder.switch(key, &cases, dead);
            for (_, block) in cases {
                builder.switch_to_block(block);
                builder.seal_block(block);
                let value = self.shape_value(builder, Type::I64);
                builder.jump(join, &[value]);
            }
        }
        builder.switch_to_block(dead);
        builder.seal_block(dead);
        builder.unreachable();
        builder.switch_to_block(join);
        builder.seal_block(join);
        self.pool.push(result);
    }
}

impl FunctionGen<'_> {
    fn idiom(&mut self, builder: &mut FunctionBuilder) {
        self.cost += self.multiplier * 8;
        let ty = *self.shape.pick(&[Type::I8, Type::I16, Type::I32, Type::I32, Type::I64, Type::I64]);
        let bits = u64::from(ty.bits());
        let a = self.shape_value(builder, ty);
        let b = self.shape_value(builder, ty);
        let flip = self.shape.chance(500);
        let made = match self.shape.below(14) {
            0 => {
                let cc = *self.shape.pick(IntCC::ALL);
                let outer = builder.icmp(cc, a, b);
                let inner = match self.shape.below(3) {
                    0 => outer,
                    1 => builder.icmp(inverse(cc), a, b),
                    _ => builder.icmp(swapped(inverse(cc)), b, a),
                };
                let c = self.shape_value(builder, ty);
                if flip {
                    let nested = builder.select(inner, a, b);
                    builder.select(outer, nested, c)
                } else {
                    let nested = builder.select(inner, b, c);
                    builder.select(outer, a, nested)
                }
            }
            1 => {
                let delta = scalar_bits(self.shape, ty);
                let up = builder.iconst(ty, delta);
                let down = builder.iconst(ty, delta.wrapping_neg() & ty.mask());
                let left = builder.binary(BinaryOp::Iadd, a, up);
                let right = builder.binary(BinaryOp::Iadd, b, down);
                builder.binary(BinaryOp::Iadd, left, right)
            }
            2 => {
                let (outer, inner) = if self.shape.chance(500) {
                    (BinaryOp::Band, BinaryOp::Bor)
                } else {
                    (BinaryOp::Bor, BinaryOp::Band)
                };
                let mixed = if self.shape.chance(500) {
                    builder.binary(inner, a, b)
                } else {
                    builder.binary(inner, b, a)
                };
                if flip {
                    builder.binary(outer, mixed, a)
                } else {
                    builder.binary(outer, a, mixed)
                }
            }
            3 => {
                let (outer, inner) = if self.shape.chance(500) {
                    (BinaryOp::Bor, BinaryOp::Band)
                } else {
                    (BinaryOp::Band, BinaryOp::Bor)
                };
                let mask = self.shape_value(builder, ty);
                let left = if self.shape.chance(500) {
                    builder.binary(inner, a, mask)
                } else {
                    builder.binary(inner, mask, a)
                };
                let right = if self.shape.chance(500) {
                    builder.binary(inner, b, mask)
                } else {
                    builder.binary(inner, mask, b)
                };
                builder.binary(outer, left, right)
            }
            4 => {
                let amount = self.shape.between(1, bits - 1);
                let other = if self.shape.chance(800) {
                    bits - amount
                } else {
                    self.shape.between(1, bits - 1)
                };
                let right = builder.iconst(ty, u128::from(amount));
                let left = builder.iconst(ty, u128::from(other));
                let low = builder.binary(BinaryOp::Ushr, a, right);
                let high = builder.binary(BinaryOp::Ishl, a, left);
                let op = if self.shape.chance(500) { BinaryOp::Bor } else { BinaryOp::Iadd };
                if flip {
                    builder.binary(op, high, low)
                } else {
                    builder.binary(op, low, high)
                }
            }
            5 => {
                let factor = builder.iconst(ty, u128::from(self.shape.between(0, 20)));
                let op = *self.shape.pick(&[OverflowOp::Umul, OverflowOp::Uadd]);
                let (value, flag) = match self.shape.below(3) {
                    0 => builder.overflow(op, a, factor),
                    1 => builder.overflow(op, factor, a),
                    _ => builder.overflow(op, a, a),
                };
                let limit = match self.shape.below(4) {
                    0 => 0,
                    1 => ty.mask(),
                    _ => u128::from(self.shape.below(5000)) & ty.mask(),
                };
                let limit = builder.iconst(ty, limit);
                let zero = builder.iconst(Type::I8, 0);
                if self.shape.chance(500) {
                    let clean = if self.shape.chance(500) {
                        builder.icmp(IntCC::Eq, flag, zero)
                    } else {
                        let one = builder.iconst(Type::I8, 1);
                        builder.binary(BinaryOp::Bxor, flag, one)
                    };
                    let cc = *self.shape.pick(&[IntCC::Ule, IntCC::Ult]);
                    let fits = builder.icmp(cc, value, limit);
                    if flip {
                        builder.binary(BinaryOp::Band, fits, clean)
                    } else {
                        builder.binary(BinaryOp::Band, clean, fits)
                    }
                } else {
                    let wrapped = builder.icmp(IntCC::Ne, flag, zero);
                    let cc = *self.shape.pick(&[IntCC::Ugt, IntCC::Uge]);
                    let over = builder.icmp(cc, value, limit);
                    if flip {
                        builder.binary(BinaryOp::Bor, over, wrapped)
                    } else {
                        builder.binary(BinaryOp::Bor, wrapped, over)
                    }
                }
            }
            6 => {
                let (above, below) = if self.shape.chance(500) {
                    (IntCC::Sgt, IntCC::Slt)
                } else {
                    (IntCC::Ugt, IntCC::Ult)
                };
                let narrow = *self.shape.pick(&[Type::I8, Type::I32]);
                let greater = builder.icmp(above, a, b);
                let less = if flip {
                    builder.icmp(swapped(below), b, a)
                } else {
                    builder.icmp(below, a, b)
                };
                let (greater, less) = if narrow == Type::I8 {
                    (greater, less)
                } else {
                    (
                        builder.cast(CastOp::Zext, narrow, greater),
                        builder.cast(CastOp::Zext, narrow, less),
                    )
                };
                let order = builder.binary(BinaryOp::Isub, greater, less);
                let key = *self.shape.pick(&[0u128, 1, narrow.mask()]);
                let key = builder.iconst(narrow, key);
                let cc = *self.shape.pick(IntCC::ALL);
                builder.icmp(cc, order, key)
            }
            7 => {
                let cond = self.shape_condition(builder);
                let key = scalar_bits(self.shape, ty);
                let constant = builder.iconst(ty, key);
                let other = match self.shape.below(3) {
                    0 => builder.iconst(ty, (key + 1) & ty.mask()),
                    1 => {
                        let one = builder.iconst(ty, 1);
                        let odd = builder.binary(BinaryOp::Bor, a, one);
                        let even = builder.iconst(ty, key & !1 & ty.mask());
                        let inner = self.shape_condition(builder);
                        builder.select(inner, odd, even)
                    }
                    _ => a,
                };
                let picked = if flip {
                    builder.select(cond, other, constant)
                } else {
                    builder.select(cond, constant, other)
                };
                let again = builder.iconst(ty, key);
                let cc = *self.shape.pick(&[IntCC::Eq, IntCC::Ne]);
                builder.icmp(cc, picked, again)
            }
            8 => {
                let mask = builder.iconst(ty, u128::from(self.shape.below(64)) & ty.mask());
                let small = builder.binary(BinaryOp::Band, a, mask);
                let delta = builder.iconst(ty, u128::from(self.shape.below(100)) & ty.mask());
                let moved = builder.binary(BinaryOp::Iadd, small, delta);
                let key = builder.iconst(ty, u128::from(self.shape.below(120)) & ty.mask());
                let cc = *self.shape.pick(IntCC::ALL);
                builder.icmp(cc, moved, key)
            }
            9 => {
                let ops = [BinaryOp::Ishl, BinaryOp::Ushr, BinaryOp::Sshr];
                let first = builder.iconst(ty, u128::from(self.shape.below(bits)));
                let second = builder.iconst(ty, u128::from(self.shape.below(bits)));
                let inner = builder.binary(*self.shape.pick(&ops), a, first);
                builder.binary(*self.shape.pick(&ops), inner, second)
            }
            10 => {
                let op = if self.shape.chance(500) { BinaryOp::Band } else { BinaryOp::Bor };
                let masks = [0u128, ty.mask(), 0x0f, ty.mask() ^ 0x0f, scalar_bits(self.shape, ty)];
                let first = builder.iconst(ty, *self.shape.pick(&masks));
                let second = builder.iconst(ty, *self.shape.pick(&masks));
                let inner = builder.binary(op, a, first);
                builder.binary(op, inner, second)
            }
            11 => {
                if ty == Type::I8 {
                    builder.unary(UnaryOp::Bnot, a)
                } else {
                    let covering = builder.iconst(ty, 0xff | scalar_bits(self.shape, ty));
                    let kept = match self.shape.below(3) {
                        0 => builder.binary(BinaryOp::Band, a, covering),
                        1 => builder.unary(UnaryOp::Bnot, a),
                        _ => builder.binary(BinaryOp::Bxor, covering, a),
                    };
                    builder.cast(CastOp::Trunc, Type::I8, kept)
                }
            }
            12 => {
                let slot = builder.create_slot(16, 8);
                let low = self.shape_value(builder, Type::I64);
                let high = self.shape_value(builder, Type::I64);
                let first = builder.stack_addr(slot, 0);
                let second = builder.stack_addr(slot, 0);
                builder.store(MemFlags::aligned(8), low, first, 0);
                builder.store(MemFlags::aligned(8), high, second, 8);
                let third = builder.stack_addr(slot, 0);
                let fourth = builder.stack_addr(slot, 0);
                let low = builder.load(Type::I64, MemFlags::aligned(8), third, 0);
                let high = builder.load(Type::I64, MemFlags::aligned(8), fourth, 8);
                self.pool.push(low);
                high
            }
            _ => {
                let narrow = *self.shape.pick(&[Type::I8, Type::I16]);
                let small = self.shape_value(builder, narrow);
                let other = self.shape_value(builder, narrow);
                let wide = builder.cast(CastOp::Zext, Type::I32, small);
                let cc = *self.shape.pick(IntCC::ALL);
                if self.shape.chance(500) {
                    let wide_other = builder.cast(CastOp::Zext, Type::I32, other);
                    builder.icmp(cc, wide, wide_other)
                } else {
                    let key = builder.iconst(Type::I32, u128::from(self.shape.below(0x1_0100)));
                    builder.icmp(cc, wide, key)
                }
            }
        };
        self.pool.push(made);
    }

    fn range_facts(&mut self, builder: &mut FunctionBuilder) {
        if !self.spend(u64::from(SLOT_BYTES) * SHAPE_STEP_COST) {
            return;
        }
        let ty = *self.shape.pick(&[Type::I32, Type::I64]);
        let masked = |this: &mut Self, builder: &mut FunctionBuilder, mask: u128| {
            let raw = this.shape_value(builder, ty);
            let mask = builder.iconst(ty, mask);
            builder.binary(BinaryOp::Band, raw, mask)
        };
        let length = masked(self, builder, 63);
        let join = builder.create_block();
        let result = builder.append_block_param(join, Type::I64);
        if self.shape.chance(400) {
            let chunk = *self.shape.pick(&[2u128, 4, 8]);
            let step = *self.shape.pick(&[1u128, chunk]);
            let chunk = builder.iconst(ty, chunk);
            let header = builder.create_block();
            let index = builder.append_block_param(header, ty);
            let acc = builder.append_block_param(header, Type::I64);
            let zero = builder.iconst(ty, 0);
            let initial = self.shape_value(builder, Type::I64);
            let enough = builder.icmp(IntCC::Ule, chunk, length);
            builder.brif(enough, header, &[zero, initial], join, &[initial]);
            builder.switch_to_block(header);
            let inside = builder.icmp(IntCC::Ult, index, length);
            let end = builder.binary(BinaryOp::Iadd, index, chunk);
            let whole = builder.icmp(IntCC::Ule, end, length);
            let inside = builder.cast(CastOp::Zext, Type::I64, inside);
            let whole = builder.cast(CastOp::Zext, Type::I64, whole);
            let three = builder.iconst(Type::I64, 3);
            let mixed = builder.binary(BinaryOp::Imul, acc, three);
            let mixed = builder.binary(BinaryOp::Iadd, mixed, inside);
            let mixed = builder.binary(BinaryOp::Iadd, mixed, whole);
            let step = builder.iconst(ty, step);
            let next = builder.binary(BinaryOp::Iadd, index, step);
            let reach = builder.binary(BinaryOp::Iadd, next, chunk);
            let cc = if self.shape.chance(700) { IntCC::Ule } else { IntCC::Ult };
            let more = builder.icmp(cc, reach, length);
            builder.brif(more, header, &[next, mixed], join, &[mixed]);
            builder.seal_block(header);
        } else {
            let index = masked(self, builder, 63);
            let count = masked(self, builder, 15);
            let other = masked(self, builder, 63);
            let inner = builder.create_block();
            let innermost = builder.create_block();
            let last = builder.create_block();
            let zero = builder.iconst(Type::I64, 0);
            let inside = builder.icmp(IntCC::Ult, index, length);
            builder.brif(inside, inner, &[], join, &[zero]);
            builder.switch_to_block(inner);
            builder.seal_block(inner);
            let delta = builder.iconst(ty, u128::from(self.shape.below(4)));
            let moved = builder.binary(BinaryOp::Iadd, index, delta);
            let cc = *self.shape.pick(IntCC::ALL);
            let first = builder.icmp(cc, index, moved);
            let first = builder.cast(CastOp::Zext, Type::I64, first);
            let rest = builder.binary(BinaryOp::Isub, length, index);
            let fits = builder.icmp(IntCC::Ule, count, rest);
            builder.brif(fits, innermost, &[], join, &[first]);
            builder.switch_to_block(innermost);
            builder.seal_block(innermost);
            let end = builder.binary(BinaryOp::Iadd, index, count);
            let delta = builder.iconst(ty, u128::from(self.shape.below(4)));
            let end = builder.binary(BinaryOp::Iadd, end, delta);
            let cc = *self.shape.pick(IntCC::ALL);
            let second = builder.icmp(cc, end, length);
            let second = builder.cast(CastOp::Zext, Type::I64, second);
            let two = builder.iconst(Type::I64, 2);
            let second = builder.binary(BinaryOp::Iadd, second, two);
            let before = builder.icmp(IntCC::Ult, other, index);
            builder.brif(before, last, &[], join, &[second]);
            builder.switch_to_block(last);
            builder.seal_block(last);
            let cc = *self.shape.pick(IntCC::ALL);
            let third = builder.icmp(cc, other, length);
            let third = builder.cast(CastOp::Zext, Type::I64, third);
            let four = builder.iconst(Type::I64, 4);
            let third = builder.binary(BinaryOp::Iadd, third, four);
            builder.jump(join, &[third]);
        }
        builder.switch_to_block(join);
        builder.seal_block(join);
        self.pool.push(result);
    }

    fn fused(&mut self, builder: &mut FunctionBuilder) {
        self.cost += self.multiplier * 8;
        let ty = *self.shape.pick(&[Type::I8, Type::I16, Type::I32, Type::I32, Type::I64, Type::I64]);
        let bytes = ty.bytes();
        let bits = u64::from(ty.bits());
        let a = self.shape_value(builder, ty);
        let b = self.shape_value(builder, ty);
        let ops = [
            BinaryOp::Iadd,
            BinaryOp::Isub,
            BinaryOp::Band,
            BinaryOp::Bor,
            BinaryOp::Bxor,
            BinaryOp::Imul,
        ];
        let made = match self.shape.below(if self.features.vectors { 17 } else { 15 }) {
            11 => {
                let holder = builder.create_slot(8, 8);
                let pair = builder.create_slot(16, 8);
                let holder = builder.stack_addr(holder, 0);
                let target = builder.stack_addr(pair, 0);
                let low = self.shape_value(builder, Type::I64);
                let high = self.shape_value(builder, Type::I64);
                builder.store(MemFlags::aligned(8), low, target, 0);
                builder.store(MemFlags::aligned(8), high, target, 8);
                builder.atomic_store(AtomicOrdering::Relaxed, target, holder);
                let chased = builder.atomic_load(Type::Ptr, AtomicOrdering::Relaxed, holder);
                let first = builder.load(Type::I64, MemFlags::aligned(8), chased, 0);
                let second = builder.load(Type::I64, MemFlags::aligned(8), chased, 8);
                self.pool.push(first);
                second
            }
            12 => {
                let wide = if ty == Type::I8 { Type::I16 } else { ty };
                let narrow = Type::int_of_bytes(wide.bytes() / 2).expect("half width");
                let source = self.shape_value(builder, wide);
                let amount = builder.iconst(wide, u128::from(self.shape.between(1, u64::from(narrow.bits()))));
                let op = if self.shape.chance(500) { BinaryOp::Ushr } else { BinaryOp::Sshr };
                let moved = builder.binary(op, source, amount);
                builder.cast(CastOp::Trunc, narrow, moved)
            }
            13 => {
                let narrow = *self.shape.pick(&[Type::I8, Type::I16, Type::I32]);
                let x = self.shape_value(builder, narrow);
                let y = self.shape_value(builder, narrow);
                let op = if self.shape.chance(500) { CastOp::Zext } else { CastOp::Sext };
                let x = builder.cast(op, Type::I64, x);
                let y = builder.cast(op, Type::I64, y);
                let product = builder.binary(BinaryOp::Imul, x, y);
                let acc = self.shape_value(builder, Type::I64);
                builder.binary(BinaryOp::Iadd, acc, product)
            }
            14 => {
                if !self.features.wide {
                    builder.binary(BinaryOp::Bxor, a, b)
                } else {
                    let wide = self.shape_value(builder, Type::I128);
                    let high = u128::from(self.shape.next_u64()) << 64;
                    match self.shape.below(3) {
                        0 => {
                            let constant = builder.iconst(Type::I128, high);
                            builder.binary(BinaryOp::Iadd, wide, constant)
                        }
                        1 => {
                            let constant = builder.iconst(Type::I128, high);
                            builder.binary(BinaryOp::Isub, wide, constant)
                        }
                        _ => {
                            let divisor = builder.iconst(Type::I128, high | (1 << 127) | 1);
                            let op = if self.shape.chance(500) { BinaryOp::Udiv } else { BinaryOp::Urem };
                            builder.binary(op, wide, divisor)
                        }
                    }
                }
            }
            15 => {
                let lanes = *self.shape.pick(&[Lanes::I8x16, Lanes::I16x8, Lanes::I32x4, Lanes::I64x2]);
                let lane = lanes.lane();
                let local = builder.create_slot(8, 8);
                let addr = builder.stack_addr(local, 0);
                let seed = self.shape_value(builder, Type::I64);
                builder.store(MemFlags::aligned(8), seed, addr, 0);
                let loaded = builder.load(lane, MemFlags::aligned(lane.bytes()), addr, 0);
                builder.splat(lanes, loaded)
            }
            0 => {
                let op = *self.shape.pick(&ops[..5]);
                let dead = builder.binary(op, a, b);
                let zero = builder.iconst(ty, 0);
                let cc = *self.shape.pick(IntCC::ALL);
                builder.icmp(cc, dead, zero)
            }
            1..=3 => {
                let local = builder.create_slot(8, 8);
                let addr = builder.stack_addr(local, 0);
                let seed = self.shape_value(builder, Type::I64);
                builder.store(MemFlags::aligned(8), seed, addr, 0);
                let mut last = a;
                for _ in 0..self.shape.between(1, 3) {
                    let loaded = builder.load(ty, MemFlags::aligned(bytes), addr, 0);
                    let op = *self.shape.pick(&ops);
                    let operand = if self.shape.chance(300) {
                        builder.iconst(ty, u128::from(self.shape.below(200)))
                    } else {
                        self.shape_value(builder, ty)
                    };
                    last = if self.shape.chance(700) {
                        builder.binary(op, loaded, operand)
                    } else {
                        builder.binary(op, operand, loaded)
                    };
                    if self.shape.chance(700) {
                        builder.store(MemFlags::aligned(bytes), last, addr, 0);
                    }
                }
                if ty != Type::I64 && self.shape.chance(500) {
                    builder.store(MemFlags::aligned(bytes), last, addr, 0);
                    let again = builder.load(ty, MemFlags::aligned(bytes), addr, 0);
                    let op = if self.shape.chance(500) { CastOp::Sext } else { CastOp::Zext };
                    builder.cast(op, Type::I64, again)
                } else {
                    last
                }
            }
            4 => {
                let amount = if self.shape.chance(500) {
                    builder.iconst(ty, u128::from(self.shape.below(bits)))
                } else {
                    let mask = builder.iconst(ty, u128::from(bits - 1));
                    builder.binary(BinaryOp::Band, b, mask)
                };
                let one = builder.iconst(ty, 1);
                match self.shape.below(3) {
                    0 => {
                        let moved = builder.binary(BinaryOp::Ushr, a, amount);
                        builder.binary(BinaryOp::Band, moved, one)
                    }
                    1 => {
                        let bit = builder.binary(BinaryOp::Ishl, one, amount);
                        let kept = builder.binary(BinaryOp::Band, a, bit);
                        let zero = builder.iconst(ty, 0);
                        let cc = *self.shape.pick(&[IntCC::Eq, IntCC::Ne]);
                        builder.icmp(cc, kept, zero)
                    }
                    _ => {
                        let moved = builder.binary(BinaryOp::Ushr, a, amount);
                        if ty == Type::I8 {
                            moved
                        } else {
                            let narrow = builder.cast(CastOp::Trunc, Type::I8, moved);
                            let one = builder.iconst(Type::I8, 1);
                            builder.binary(BinaryOp::Band, narrow, one)
                        }
                    }
                }
            }
            5 => {
                let bit = builder.iconst(ty, 1u128 << self.shape.below(bits));
                let kept = builder.binary(BinaryOp::Band, a, bit);
                let zero = builder.iconst(ty, 0);
                let cc = *self.shape.pick(&[IntCC::Eq, IntCC::Ne]);
                let set = builder.icmp(cc, kept, zero);
                if self.shape.chance(500) {
                    let x = self.shape_value(builder, Type::I64);
                    let y = self.shape_value(builder, Type::I64);
                    builder.select(set, x, y)
                } else {
                    set
                }
            }
            6 => {
                let cond = self.shape_condition(builder);
                let other = match self.shape.below(3) {
                    0 => {
                        let one = builder.iconst(ty, 1);
                        builder.binary(BinaryOp::Iadd, b, one)
                    }
                    1 => builder.unary(UnaryOp::Bnot, b),
                    _ => builder.unary(UnaryOp::Ineg, b),
                };
                if self.shape.chance(500) {
                    builder.select(cond, a, other)
                } else {
                    builder.select(cond, other, a)
                }
            }
            7 => {
                let product = builder.binary(BinaryOp::Imul, a, b);
                builder.unary(UnaryOp::Ineg, product)
            }
            8 => {
                let shift = self.shape.below(bits);
                let mask = builder.iconst(ty, (scalar_bits(self.shape, ty) << shift) & ty.mask());
                let amount = builder.iconst(ty, u128::from(shift));
                let kept = builder.binary(BinaryOp::Band, a, mask);
                builder.binary(BinaryOp::Ushr, kept, amount)
            }
            9 => {
                let product = builder.binary(BinaryOp::Imul, a, b);
                let acc = self.shape_value(builder, ty);
                if self.shape.chance(500) {
                    builder.binary(BinaryOp::Iadd, acc, product)
                } else {
                    builder.binary(BinaryOp::Isub, acc, product)
                }
            }
            10 => {
                let cond = self.shape_condition(builder);
                let target = builder.create_block();
                let join = builder.create_block();
                let result = builder.append_block_param(join, ty);
                builder.brif(cond, target, &[], target, &[]);
                builder.switch_to_block(target);
                builder.seal_block(target);
                let bit = builder.iconst(ty, 1u128 << self.shape.below(bits));
                let kept = builder.binary(BinaryOp::Band, a, bit);
                builder.brif(kept, join, &[a], join, &[b]);
                builder.switch_to_block(join);
                builder.seal_block(join);
                result
            }
            _ => {
                let x = self.vector_value(builder);
                let y = self.vector_value(builder);
                if self.shape.chance(500) {
                    let cond = self.shape_condition(builder);
                    builder.select(cond, x, y)
                } else {
                    let lanes = *self.shape.pick(&[Lanes::I8x16, Lanes::I16x8, Lanes::I32x4, Lanes::I64x2]);
                    let from = self.shape.below(u64::from(lanes.count())) as u8;
                    let to = self.shape.below(u64::from(lanes.count())) as u8;
                    let lane = builder.extract_lane(lanes, x, from);
                    builder.insert_lane(lanes, y, lane, to)
                }
            }
        };
        self.pool.push(made);
    }
}

fn fill_loop(builder: &mut FunctionBuilder, side: &mut Prng, params: &[Value], mut variants: Option<&mut Prng>) -> Vec<Value> {
    let mut variant = |per_mille: u64| variants.as_mut().is_some_and(|shape| shape.chance(per_mille));
    let uniform = variant(FILL_UNIFORM_PER_MILLE);
    let displaced = variant(300);
    let commuted = variant(300);
    let multiplied = variant(300);
    let volatile = variant(SHAPE_NEGATIVE_PER_MILLE);
    let shift = side.below(4) as u32;
    let stride = 1u32 << shift;
    let ty = Type::int_of_bytes(stride).expect("power of two up to 8");
    let elements = SLOT_BYTES / stride;
    let slot = builder.create_slot(SLOT_BYTES, 8);
    let base = builder.stack_addr(slot, 0);
    let zero_byte = builder.iconst(Type::I8, 0);
    let length = builder.iconst(Type::I64, u128::from(SLOT_BYTES));
    builder.memset(base, zero_byte, length);
    let source = params.iter().copied().find(|value| {
        let param_ty = builder.body.value_type(*value);
        param_ty.is_int() && param_ty != Type::Ptr
    });
    let raw = match source {
        Some(value) => match builder.body.value_type(value).bits() {
            64 => value,
            bits if bits > 64 => builder.cast(CastOp::Trunc, Type::I64, value),
            _ => builder.cast(CastOp::Zext, Type::I64, value),
        },
        None => builder.iconst(Type::I64, u128::from(side.below(u64::from(elements)))),
    };
    let displaced = displaced && elements >= 2;
    let mask = builder.iconst(Type::I64, u128::from(if displaced { elements / 2 - 1 } else { elements - 1 }));
    let bound = builder.binary(BinaryOp::Band, raw, mask);
    let bits = u128::from(side.next_u64()) & ty.mask();
    let value = builder.iconst(ty, if uniform { (bits & 0xff) * (ty.mask() / 0xff) } else { bits });
    let header = builder.create_block();
    let index = builder.append_block_param(header, Type::I64);
    let body = builder.create_block();
    let exit = builder.create_block();
    let start = builder.iconst(Type::I64, 0);
    builder.jump(header, &[start]);
    builder.switch_to_block(header);
    let more = builder.icmp(IntCC::Ult, index, bound);
    builder.brif(more, body, &[], exit, &[]);
    builder.switch_to_block(body);
    builder.seal_block(body);
    let wide = builder.cast(CastOp::Bitcast, Type::Ptr, index);
    let scaled = if shift == 0 {
        wide
    } else if multiplied {
        let size = builder.iconst(Type::Ptr, u128::from(stride));
        builder.binary(BinaryOp::Imul, wide, size)
    } else {
        let amount = builder.iconst(Type::Ptr, u128::from(shift));
        builder.binary(BinaryOp::Ishl, wide, amount)
    };
    let addr = if commuted {
        builder.binary(BinaryOp::Iadd, scaled, base)
    } else {
        builder.binary(BinaryOp::Iadd, base, scaled)
    };
    let flags = MemFlags {
        align_log2: shift as u8,
        volatile,
    };
    builder.store(
        flags,
        value,
        addr,
        if displaced { i32::try_from(stride).expect("small") } else { 0 },
    );
    let one = builder.iconst(Type::I64, 1);
    let next = if commuted {
        builder.binary(BinaryOp::Iadd, one, index)
    } else {
        builder.binary(BinaryOp::Iadd, index, one)
    };
    builder.jump(header, &[next]);
    builder.seal_block(header);
    builder.switch_to_block(exit);
    builder.seal_block(exit);
    (0..SLOT_BYTES)
        .step_by(8)
        .map(|offset| builder.load(Type::I64, MemFlags::aligned(8), base, i32::try_from(offset).expect("small")))
        .collect()
}
