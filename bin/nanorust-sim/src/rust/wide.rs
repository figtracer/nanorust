use super::neon::{self, Vt};
use nanorust_sim_core::Prng;

pub const WIDE_STREAM: u64 = 0x7769_6465_5f73_7472;
pub const WIDE_PROGRAM_PER_MILLE: u64 = 450;
pub const WIDE_SECOND_PER_MILLE: u64 = 300;
pub const WIDE_INTRINSICS_PER_MILLE: u64 = 150;
pub const WIDE_STMT_PER_MILLE: u64 = 250;
pub const NEON_TYPES_MAX: usize = 3;
pub const CABI_FUNCTIONS_MAX: u64 = 5;
pub const CABI_AGGREGATES_MAX: u64 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Neon64,
    FloatNeon,
    WideNeon,
    Intrinsics,
    CAbi,
}

const FAMILIES: [Family; 5] = [
    Family::Neon64,
    Family::FloatNeon,
    Family::WideNeon,
    Family::Intrinsics,
    Family::CAbi,
];

pub struct Wide {
    prng: Prng,
    families: Vec<Family>,
    neon_selectors: u64,
    cabi_calls: u64,
}

const INTRINSIC_CALLS: [&str; 6] = ["volatile", "floats32", "floats64", "atomics", "hints", "powers"];

const INTRINSIC_ITEMS: &str = r#"pub mod wi {
    use super::*;
    use std::sync::atomic::{
        AtomicBool, AtomicI8, AtomicI16, AtomicI32, AtomicI64, AtomicIsize, AtomicU8, AtomicU16, AtomicU32, AtomicUsize, compiler_fence, fence,
    };

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Pair {
        pub a: u32,
        pub b: u16,
    }

    #[derive(Clone, Copy)]
    pub struct Unit;

    #[inline(never)]
    pub fn volatile(x: u64, y: u64) -> u64 {
        let mut b8 = x as u8;
        let mut b16 = (x >> 8) as u16;
        let mut b32 = y as u32;
        let mut b64 = x ^ y;
        let mut b128 = (x as u128) << 64 | y as u128;
        let mut f = (y >> 11) as f64 * 0.5;
        let mut g = (x >> 40) as f32 * 0.25;
        let mut p = Pair { a: x as u32, b: y as u16 };
        let mut arr = [x, y, x ^ y, !x];
        unsafe {
            let r8 = std::ptr::read_volatile(&b8);
            std::ptr::write_volatile(&mut b8, r8.wrapping_mul(3) ^ 0x5a);
            let r16 = std::ptr::read_volatile(&b16);
            std::ptr::write_volatile(&mut b16, r16.rotate_left(3));
            let r32 = (&raw const b32).read_volatile();
            (&raw mut b32).write_volatile(r32.wrapping_add(r16 as u32));
            let r64 = std::ptr::read_volatile(&b64);
            std::ptr::write_volatile(&mut b64, r64.wrapping_mul(0x9e37_79b9));
            let r128 = std::ptr::read_volatile(&b128);
            std::ptr::write_volatile(&mut b128, r128.rotate_left(37) ^ r64 as u128);
            let rf = std::ptr::read_volatile(&f);
            std::ptr::write_volatile(&mut f, rf + 1.25);
            let rg = std::ptr::read_volatile(&g);
            std::ptr::write_volatile(&mut g, rg - 0.5);
            let q = std::ptr::read_volatile(&p);
            std::ptr::write_volatile(&mut p, Pair { a: q.a.rotate_left(5), b: q.b ^ 0x1234 });
            let i = (x % 4) as usize;
            let v = std::ptr::read_volatile(arr.as_ptr().add(i));
            std::ptr::write_volatile(arr.as_mut_ptr().add(3 - i), v.wrapping_add(1));
        }
        let scalars = [b8 as u64, b16 as u64, b32 as u64, b64, b128.hsh(), f.hsh(), g.hsh(), p.a as u64, p.b as u64];
        g_fold(&arr, g_fold(&scalars, 9))
    }

    fn pick32(x: u64, i: u32) -> f32 {
        let n = x.rotate_right(i * 9 + 1);
        let w = (n >> 8) as u32;
        match n & 7 {
            0 => {
                let v = f32::from_bits(w);
                if v.is_nan() { f32::NAN } else { v }
            }
            1 => (w as i16 as f32) / 4.0,
            2 => f32::NAN,
            3 => if n & 8 == 0 { 0.0 } else { -0.0 },
            4 => if n & 8 == 0 { f32::INFINITY } else { f32::NEG_INFINITY },
            5 => f32::from_bits(w & 0x807f_ffff),
            6 => w as i32 as f32,
            _ => (w as u8 as f32) + 0.5,
        }
    }

    fn pick64(x: u64, i: u32) -> f64 {
        let n = x.rotate_right(i * 9 + 1);
        let w = n >> 8 ^ n << 56;
        match n & 7 {
            0 => {
                let v = f64::from_bits(w);
                if v.is_nan() { f64::NAN } else { v }
            }
            1 => (w as i16 as f64) / 4.0,
            2 => f64::NAN,
            3 => if n & 8 == 0 { 0.0 } else { -0.0 },
            4 => if n & 8 == 0 { f64::INFINITY } else { f64::NEG_INFINITY },
            5 => f64::from_bits(w & 0x800f_ffff_ffff_ffff),
            6 => w as i64 as f64,
            _ => (w as u8 as f64) + 0.5,
        }
    }

    #[inline(never)]
    pub fn floats32(x: u64, y: u64) -> u64 {
        let mut acc = 0u64;
        for round in 0..4u32 {
            let (a, b, c) = (pick32(x, round), pick32(y, round + 1), pick32(x ^ y, round + 2));
            let values = [
                a.sqrt(),
                a.abs(),
                a.floor(),
                a.ceil(),
                a.trunc(),
                a.round(),
                a.round_ties_even(),
                a.mul_add(b, c),
                a.copysign(b),
                a.min(b) + 0.0,
                a.max(b) + 0.0,
                a.fract(),
                a.signum(),
                a.recip(),
                a % b,
                a + b * c,
                a / b,
                -a,
                a as f64 as f32,
                (x.rotate_left(round) as i64) as f32,
                (y.rotate_left(round)) as f32,
            ];
            let ints = [
                a as i32 as u64,
                a as u32 as u64,
                a as i64 as u64,
                a as u8 as u64,
                a as i16 as u64,
                (a < b) as u64,
                (a == b) as u64,
                (a >= c) as u64,
                a.partial_cmp(&b).map_or(7, |o| o as i8 as u64),
                a.total_cmp(&b) as i8 as u64,
                a.is_nan() as u64,
                a.is_infinite() as u64,
                a.is_subnormal() as u64,
                a.is_sign_negative() as u64,
                (a as f64).hsh(),
            ];
            acc = mix(acc, g_fold(&values, g_fold(&ints, round as u64)));
        }
        acc
    }

    #[inline(never)]
    pub fn floats64(x: u64, y: u64) -> u64 {
        let mut acc = 0u64;
        for round in 0..4u32 {
            let (a, b, c) = (pick64(x, round), pick64(y, round + 1), pick64(x ^ y, round + 2));
            let values = [
                a.sqrt(),
                a.abs(),
                a.floor(),
                a.ceil(),
                a.trunc(),
                a.round(),
                a.round_ties_even(),
                a.mul_add(b, c),
                a.copysign(b),
                a.min(b) + 0.0,
                a.max(b) + 0.0,
                a.fract(),
                a.signum(),
                a.recip(),
                a % b,
                a + b * c,
                a / b,
                -a,
                (x.rotate_left(round) as i64) as f64,
                (y.rotate_left(round)) as f64,
            ];
            let ints = [
                a as i32 as u64,
                a as u32 as u64,
                a as i64 as u64,
                a as u64,
                a as u8 as u64,
                (a < b) as u64,
                (a == b) as u64,
                (a >= c) as u64,
                a.partial_cmp(&b).map_or(7, |o| o as i8 as u64),
                a.total_cmp(&b) as i8 as u64,
                a.is_nan() as u64,
                a.is_infinite() as u64,
                a.is_subnormal() as u64,
                a.is_sign_negative() as u64,
                (a as f32).hsh(),
            ];
            acc = mix(acc, g_fold(&values, g_fold(&ints, round as u64)));
        }
        acc
    }

    #[inline(never)]
    pub fn powers(x: u64, y: u64) -> u64 {
        let mut acc = 0u64;
        for round in 0..6u64 {
            let base = ((x >> (round * 5)) % 17) as i32 - 8;
            let exponent = ((y >> (round * 3)) % 7) as i32;
            acc = mix(acc, (base as f32).powi(exponent).hsh());
            acc = mix(acc, (base as f64).powi(exponent).hsh());
            acc = mix(acc, (base as f64 * 0.5).powi(exponent).hsh());
        }
        acc
    }

    #[inline(never)]
    pub fn atomics(x: u64, y: u64) -> u64 {
        let (s8, s16, s32, s64) = (AtomicI8::new(x as i8), AtomicI16::new(x as i16), AtomicI32::new(x as i32), AtomicI64::new(x as i64));
        let (u8a, u16a, u32a, u64a) = (AtomicU8::new(y as u8), AtomicU16::new(y as u16), AtomicU32::new(y as u32), AtomicU64::new(y));
        let (size, flag, word) = (AtomicIsize::new(x as isize), AtomicBool::new(x & 1 == 0), AtomicUsize::new(y as usize));
        let mut acc = 0u64;
        for i in 0..6u32 {
            let v = y.rotate_left(i * 11) ^ x.rotate_right(i * 7);
            acc = mix(acc, s8.fetch_max(v as i8, Ordering::SeqCst) as u64);
            acc = mix(acc, s8.fetch_min((v >> 8) as i8, Ordering::Relaxed) as u64);
            acc = mix(acc, s16.fetch_max(v as i16, Ordering::AcqRel) as u64);
            acc = mix(acc, s16.fetch_min((v >> 16) as i16, Ordering::SeqCst) as u64);
            acc = mix(acc, s32.fetch_max(v as i32, Ordering::SeqCst) as u64);
            acc = mix(acc, s32.fetch_min((v >> 32) as i32, Ordering::Acquire) as u64);
            acc = mix(acc, s64.fetch_max(v as i64, Ordering::Release) as u64);
            acc = mix(acc, s64.fetch_min(!v as i64, Ordering::SeqCst) as u64);
            acc = mix(acc, size.fetch_min(v as isize, Ordering::SeqCst) as u64);
            acc = mix(acc, u8a.fetch_nand(v as u8, Ordering::SeqCst) as u64);
            acc = mix(acc, u8a.fetch_and((v >> 3) as u8 | 0x11, Ordering::Relaxed) as u64);
            acc = mix(acc, u16a.fetch_nand(v as u16, Ordering::SeqCst) as u64);
            acc = mix(acc, u16a.fetch_and((v >> 5) as u16 | 0x1001, Ordering::SeqCst) as u64);
            acc = mix(acc, u32a.fetch_nand(v as u32, Ordering::AcqRel) as u64);
            acc = mix(acc, u32a.fetch_max((v >> 7) as u32, Ordering::SeqCst) as u64);
            acc = mix(acc, u64a.fetch_nand(v, Ordering::SeqCst));
            acc = mix(acc, u64a.fetch_min(v.rotate_left(9), Ordering::SeqCst));
            acc = mix(acc, word.fetch_nand(v as usize, Ordering::SeqCst) as u64);
            acc = mix(acc, flag.fetch_nand(v & 2 == 0, Ordering::SeqCst) as u64);
            acc = mix(acc, flag.fetch_xor(v & 4 == 0, Ordering::SeqCst) as u64);
            compiler_fence(Ordering::SeqCst);
            fence(Ordering::SeqCst);
        }
        let tail = [
            s8.into_inner() as u64,
            s16.into_inner() as u64,
            s32.into_inner() as u64,
            s64.into_inner() as u64,
            u8a.into_inner() as u64,
            u16a.into_inner() as u64,
            u32a.into_inner() as u64,
            u64a.into_inner(),
            size.into_inner() as u64,
            word.into_inner() as u64,
            flag.into_inner() as u64,
        ];
        g_fold(&tail, acc)
    }

    #[inline(never)]
    pub fn hints(x: u64, y: u64) -> u64 {
        let t = core::hint::black_box((x, y as u8, [x as u16; 3]));
        let s = core::hint::black_box(Pair { a: y as u32, b: x as u16 });
        let _unit = core::hint::black_box(Unit);
        core::hint::black_box(());
        let n = (x % 100) as usize + 1;
        unsafe { core::hint::assert_unchecked(n > 0 && n <= 100) };
        let table = [3u8; 101];
        let f = (y % 1000) as f64 + 0.25;
        let i: i32 = unsafe { f.to_int_unchecked() };
        let g = (x % 200) as f32 - 100.5;
        let j: i64 = unsafe { g.to_int_unchecked() };
        let k: u8 = unsafe { ((y % 255) as f32 + 0.5).to_int_unchecked() };
        let boxed: Box<dyn Hsh> = if x & 1 == 0 { Box::new(x) } else { Box::new(y as u8) };
        let slice: &[u16] = &t.2[..(x % 4) as usize];
        let sizes = [std::mem::size_of_val(&*boxed), std::mem::align_of_val(&*boxed), std::mem::size_of_val(slice), table[n] as usize];
        let scalars = [t.0, t.1 as u64, s.a as u64, s.b as u64, i as u64, j as u64, k as u64, boxed.hsh()];
        g_fold(&sizes, g_fold(&scalars, g_fold(&t.2, n as u64)))
    }
}
"#;

const CABI_FIXED: &str = r#"    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct LDiv {
        pub quot: core::ffi::c_long,
        pub rem: core::ffi::c_long,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct IDiv {
        pub quot: core::ffi::c_int,
        pub rem: core::ffi::c_int,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct C64 {
        pub re: f64,
        pub im: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct C32 {
        pub re: f32,
        pub im: f32,
    }

    unsafe extern "C" {
        fn ldiv(a: core::ffi::c_long, b: core::ffi::c_long) -> LDiv;
        fn div(a: core::ffi::c_int, b: core::ffi::c_int) -> IDiv;
        fn conj(z: C64) -> C64;
        fn conjf(z: C32) -> C32;
        fn creal(z: C64) -> f64;
        fn cimagf(z: C32) -> f32;
    }

    #[inline(never)]
    pub fn system(x: u64, y: u64) -> u64 {
        let a = (x >> 3) as core::ffi::c_long;
        let b = (y % 1000) as core::ffi::c_long + 1;
        let (p, q) = (x as core::ffi::c_int >> 1, (y % 97) as core::ffi::c_int + 1);
        let z = C64 { re: (x % 4096) as f64 * 0.5, im: (y % 4096) as f64 - 9.25 };
        let w = C32 { re: (y % 512) as f32 - 3.5, im: (x % 512) as f32 * 0.125 };
        unsafe {
            let l = ldiv(a, b);
            let i = div(p, q);
            let (zc, wc) = (conj(z), conjf(w));
            let values = [zc.re, zc.im, creal(zc), wc.re as f64, wc.im as f64, cimagf(wc) as f64];
            let ints = [l.quot as u64, l.rem as u64, i.quot as u64, i.rem as u64];
            g_fold(&values, g_fold(&ints, 4))
        }
    }

"#;

const CABI_STRUCTS: &[(&str, &[&str])] = &[
    ("F2", &["f32", "f32"]),
    ("F3", &["f32", "f32", "f32"]),
    ("F4", &["f32", "f32", "f32", "f32"]),
    ("FA3", &["[f32; 3]"]),
    ("D2", &["f64", "f64"]),
    ("D3", &["f64", "f64", "f64"]),
    ("D4", &["f64", "f64", "f64", "f64"]),
    ("F5", &["f32", "f32", "f32", "f32", "f32"]),
    ("I2", &["u64", "u64"]),
    ("I12", &["u32", "u32", "u32"]),
    ("I9", &["u64", "u8"]),
    ("S3", &["u8", "u8", "u8"]),
    ("M16", &["u64", "f64"]),
    ("M8", &["f32", "u32"]),
    ("M12", &["f32", "f32", "i32"]),
    ("MD", &["f64", "f32"]),
    ("B24", &["[u8; 24]"]),
    ("B40", &["u64", "[u32; 6]", "f64"]),
    ("B17", &["u64", "u64", "u8"]),
];

const CABI_SCALARS: [&str; 7] = ["u64", "f64", "u32", "f32", "u8", "i64", "i16"];

fn scalar_from(ty: &str, word: &str) -> String {
    match ty {
        "f32" => format!("(({word} % 2001) as f32 - 1000.0) * 0.25"),
        "f64" => format!("(({word} % 200_001) as f64 - 100_000.0) * 0.125"),
        _ => format!("{word} as {ty}"),
    }
}

fn field_from(ty: &str, word: &str) -> String {
    match ty.strip_prefix('[').and_then(|rest| rest.split_once(';')) {
        Some((element, _)) => format!(
            "core::array::from_fn(|j| {{ let w = mix({word}, j as u64); {} }})",
            scalar_from(element, "w")
        ),
        None => scalar_from(ty, word),
    }
}

fn struct_text(name: &str, fields: &[&str]) -> String {
    let mut out = format!("    #[repr(C)]\n    #[derive(Clone, Copy)]\n    pub struct {name} {{\n");
    for (index, ty) in fields.iter().enumerate() {
        out.push_str(&format!("        pub f{index}: {ty},\n"));
    }
    out.push_str(&format!(
        "    }}\n\n    impl {name} {{\n        pub fn make(s: u64) -> {name} {{\n            {name} {{\n"
    ));
    for (index, ty) in fields.iter().enumerate() {
        out.push_str(&format!(
            "                f{index}: {{ let v = mix(s, {index}); {} }},\n",
            field_from(ty, "v")
        ));
    }
    out.push_str("            }\n        }\n\n        pub fn h(&self) -> u64 {\n            let mut acc = 0u64;\n");
    for index in 0..fields.len() {
        out.push_str(&format!("            acc = mix(acc, self.f{index}.hsh());\n"));
    }
    out.push_str("            acc\n        }\n    }\n\n");
    out
}

impl Wide {
    pub fn new(seed: u64) -> Wide {
        let mut prng = Prng::new(seed ^ WIDE_STREAM);
        let mut families = Vec::new();
        if prng.chance(WIDE_PROGRAM_PER_MILLE) {
            families.push(*prng.pick(&FAMILIES));
            let second = *prng.pick(&FAMILIES);
            if prng.chance(WIDE_SECOND_PER_MILLE) && !families.contains(&second) {
                families.push(second);
            }
        }
        if prng.chance(WIDE_INTRINSICS_PER_MILLE) && !families.contains(&Family::Intrinsics) {
            families.push(Family::Intrinsics);
        }
        Wide {
            prng,
            families,
            neon_selectors: 0,
            cabi_calls: 0,
        }
    }

    fn choose(&mut self, types: &[Vt], out: &mut Vec<Vt>) {
        let mut pool = types.to_vec();
        for _ in 0..NEON_TYPES_MAX.min(pool.len()) {
            let index = self.prng.index(pool.len());
            out.push(pool.remove(index));
        }
    }

    pub fn items(&mut self) -> Vec<String> {
        let mut items = Vec::new();
        let mut types = Vec::new();
        for family in self.families.clone() {
            match family {
                Family::Neon64 => self.choose(&neon::D_INT_TYPES, &mut types),
                Family::WideNeon => self.choose(&neon::Q_INT_TYPES, &mut types),
                Family::FloatNeon => self.choose(&neon::FLOAT_TYPES, &mut types),
                Family::Intrinsics => items.push(INTRINSIC_ITEMS.to_string()),
                Family::CAbi => items.push(self.cabi_items()),
            }
        }
        if !types.is_empty() {
            self.neon_selectors = types.len() as u64 * 2;
            items.push(neon::module(&mut self.prng, &types));
        }
        items
    }

    fn cabi_items(&mut self) -> String {
        let mut out = String::from("pub mod wc {\n    use super::*;\n\n");
        out.push_str(CABI_FIXED);
        for (name, fields) in CABI_STRUCTS {
            out.push_str(&struct_text(name, fields));
        }
        let count = self.prng.between(2, CABI_FUNCTIONS_MAX);
        for index in 0..count {
            out.push_str(&self.cabi_function(index));
        }
        out.push_str("}\n");
        self.cabi_calls = count;
        out
    }

    fn cabi_function(&mut self, index: u64) -> String {
        let mut params: Vec<String> = Vec::new();
        let lead = *self.prng.pick(&[0u64, 2, 6, 7, 8, 9]);
        let uniform = match self.prng.below(3) {
            0 => Some("u64"),
            1 => Some("f64"),
            _ => None,
        };
        for _ in 0..lead {
            params.push(uniform.unwrap_or_else(|| *self.prng.pick(&CABI_SCALARS)).to_string());
        }
        for _ in 0..self.prng.between(1, CABI_AGGREGATES_MAX) {
            params.push(self.prng.pick(CABI_STRUCTS).0.to_string());
            if self.prng.chance(300) {
                params.push(self.prng.pick(&CABI_SCALARS).to_string());
            }
        }
        let ret = if self.prng.chance(750) {
            self.prng.pick(CABI_STRUCTS).0.to_string()
        } else {
            self.prng.pick(&CABI_SCALARS).to_string()
        };
        let aggregate = |ty: &str| CABI_STRUCTS.iter().any(|(name, _)| *name == ty);
        let signature: Vec<String> = params.iter().enumerate().map(|(i, ty)| format!("p{i}: {ty}")).collect();
        let types = params.join(", ");
        let salt = self.prng.next_u64();
        let mut out = format!(
            "    #[inline(never)]\n    pub extern \"C\" fn c{index}({}) -> {ret} {{\n        let mut acc = {salt:#x}u64;\n",
            signature.join(", ")
        );
        for (i, ty) in params.iter().enumerate() {
            let hash = if aggregate(ty) { "h" } else { "hsh" };
            out.push_str(&format!("        acc = mix(acc, p{i}.{hash}());\n"));
        }
        let make = |ty: &str, word: &str| {
            if aggregate(ty) {
                format!("{ty}::make({word})")
            } else {
                scalar_from(ty, word)
            }
        };
        out.push_str(&format!("        {}\n    }}\n\n", make(&ret, "acc")));
        let arguments = |seed: &str| -> String {
            let list: Vec<String> = params
                .iter()
                .enumerate()
                .map(|(i, ty)| format!("{{ let w = mix({seed}, {i}); {} }}", make(ty, "w")))
                .collect();
            list.join(", ")
        };
        let result = if aggregate(&ret) { "h" } else { "hsh" };
        out.push_str(&format!(
            "    #[inline(never)]\n    pub fn call{index}(x: u64, y: u64) -> u64 {{\n        let direct = c{index}({});\n        let pointer = core::hint::black_box(c{index} as extern \"C\" fn({types}) -> {ret});\n        let indirect = pointer({});\n        mix(direct.{result}(), indirect.{result}())\n    }}\n\n",
            arguments("x"),
            arguments("y")
        ));
        out
    }

    fn call(&mut self, family: Family) -> String {
        let a = self.prng.next_u64();
        let b = self.prng.next_u64();
        let rotate = self.prng.between(1, 63);
        let inputs = format!("let x: u64 = *h ^ {a:#x}; let y: u64 = x.rotate_left({rotate}) ^ {b:#x};");
        match family {
            Family::Neon64 | Family::FloatNeon | Family::WideNeon => {
                let z = self.prng.next_u64();
                if self.prng.chance(200) {
                    format!("{{ {inputs} for sel in 0..wn::SELECTORS {{ *h = mix(*h, wn::sweep(sel, x ^ sel, y, {z:#x})); }} }}")
                } else {
                    let selector = self.prng.below(self.neon_selectors);
                    format!("{{ {inputs} *h = mix(*h, wn::sweep({selector}, x, y, {z:#x})); }}")
                }
            }
            Family::Intrinsics => {
                let name = self.prng.pick(&INTRINSIC_CALLS);
                format!("{{ {inputs} *h = mix(*h, wi::{name}(x, y)); }}")
            }
            Family::CAbi => {
                if self.prng.chance(150) {
                    format!("{{ {inputs} *h = mix(*h, wc::system(x, y)); }}")
                } else {
                    let index = self.prng.below(self.cabi_calls);
                    format!("{{ {inputs} *h = mix(*h, wc::call{index}(x, y)); }}")
                }
            }
        }
    }

    pub fn stmt(&mut self) -> Option<String> {
        if self.families.is_empty() || !self.prng.chance(WIDE_STMT_PER_MILLE) {
            return None;
        }
        let family = *self.prng.pick(&self.families);
        Some(self.call(family))
    }

    pub fn closing(&mut self) -> Vec<String> {
        self.families.clone().into_iter().map(|family| self.call(family)).collect()
    }
}
