use Ret::*;
use nanorust_sim_core::Prng;

pub const NEON_AVOID: &[&str] = &["vaddvq_f32"];
pub const NEON_EMIT_REFUSED: bool = false;

pub const FIXED_PER_TYPE: u64 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    S,
    U,
    F,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Vt {
    pub kind: Kind,
    pub bits: u32,
    pub lanes: u32,
}

#[derive(Clone, Copy)]
enum Ret {
    Same,
    Uns,
    Sgn,
    Wide,
    PairWide,
    Narrow,
    NarrowUns,
    NarrowDouble,
    Half,
    Double,
    Scalar,
    Exact(Kind, u32, u32),
}

struct Spec(&'static str, Ret, &'static str, u32, u32);

const D: u32 = 1;
const Q: u32 = 2;
const DQ: u32 = 3;
const L2: u32 = 4;
const RF: u32 = 8;
const ALL: u32 = 8 | 16 | 32 | 64;
const N64: u32 = 8 | 16 | 32;
const W: u32 = 16 | 32;
const WN: u32 = 16 | 32 | 64;
const F: u32 = 32 | 64;

const INT_SPECS: &[Spec] = &[
    Spec("vadd{q}_{s}(a, b)", Same, "su", ALL, DQ),
    Spec("vsub{q}_{s}(a, b)", Same, "su", ALL, DQ),
    Spec("vand{q}_{s}(a, b)", Same, "su", ALL, DQ),
    Spec("vorr{q}_{s}(a, b)", Same, "su", ALL, DQ),
    Spec("veor{q}_{s}(a, b)", Same, "su", ALL, DQ),
    Spec("vbic{q}_{s}(a, b)", Same, "su", ALL, DQ),
    Spec("vorn{q}_{s}(a, b)", Same, "su", ALL, DQ),
    Spec("vqadd{q}_{s}(a, b)", Same, "su", ALL, DQ),
    Spec("vqsub{q}_{s}(a, b)", Same, "su", ALL, DQ),
    Spec("vmul{q}_{s}(a, b)", Same, "su", N64, DQ),
    Spec("vmax{q}_{s}(a, b)", Same, "su", N64, DQ),
    Spec("vmin{q}_{s}(a, b)", Same, "su", N64, DQ),
    Spec("vabd{q}_{s}(a, b)", Same, "su", N64, DQ),
    Spec("vhadd{q}_{s}(a, b)", Same, "su", N64, DQ),
    Spec("vrhadd{q}_{s}(a, b)", Same, "su", N64, DQ),
    Spec("vhsub{q}_{s}(a, b)", Same, "su", N64, DQ | RF),
    Spec("vaba{q}_{s}(a, b, c)", Same, "su", N64, DQ),
    Spec("vmla{q}_{s}(a, b, c)", Same, "su", N64, DQ),
    Spec("vmls{q}_{s}(a, b, c)", Same, "su", N64, DQ),
    Spec("vpadd_{s}(a, b)", Same, "su", N64, D),
    Spec("vpaddq_{s}(a, b)", Same, "su", ALL, Q),
    Spec("vpmax{q}_{s}(a, b)", Same, "su", N64, DQ),
    Spec("vpmin{q}_{s}(a, b)", Same, "su", N64, DQ),
    Spec("vqdmulh{q}_{s}(a, b)", Same, "s", W, DQ),
    Spec("vqrdmulh{q}_{s}(a, b)", Same, "s", W, DQ),
    Spec("vshl{q}_{s}(a, {sb})", Same, "su", ALL, DQ),
    Spec("vqshl{q}_{s}(a, {sb})", Same, "su", ALL, DQ | RF),
    Spec("vrshl{q}_{s}(a, {sb})", Same, "su", ALL, DQ | RF),
    Spec("vqrshl{q}_{s}(a, {sb})", Same, "su", ALL, DQ | RF),
    Spec("vzip1{q}_{s}(a, b)", Same, "su", ALL, DQ | L2),
    Spec("vzip2{q}_{s}(a, b)", Same, "su", ALL, DQ | L2),
    Spec("vuzp1{q}_{s}(a, b)", Same, "su", ALL, DQ | L2),
    Spec("vuzp2{q}_{s}(a, b)", Same, "su", ALL, DQ | L2),
    Spec("vtrn1{q}_{s}(a, b)", Same, "su", ALL, DQ | L2),
    Spec("vtrn2{q}_{s}(a, b)", Same, "su", ALL, DQ | L2),
    Spec("vext{q}_{s}::<{x}>(a, b)", Same, "su", ALL, DQ | L2),
    Spec("vrev64{q}_{s}(a)", Same, "su", N64, DQ),
    Spec("vrev32{q}_{s}(a)", Same, "su", 8 | 16, DQ),
    Spec("vrev16{q}_{s}(a)", Same, "su", 8, DQ),
    Spec("vbsl{q}_{s}(vcgt{q}_{s}(a, c), a, b)", Same, "su", ALL, DQ),
    Spec("vshl{q}_n_{s}::<{n0}>(a)", Same, "su", ALL, DQ),
    Spec("vshr{q}_n_{s}::<{n1}>(a)", Same, "su", ALL, DQ),
    Spec("vsra{q}_n_{s}::<{n1}>(a, b)", Same, "su", ALL, DQ),
    Spec("vrshr{q}_n_{s}::<{n1}>(a)", Same, "su", ALL, DQ | RF),
    Spec("vrsra{q}_n_{s}::<{n1}>(a, b)", Same, "su", ALL, DQ | RF),
    Spec("vsli{q}_n_{s}::<{n0}>(a, b)", Same, "su", ALL, DQ),
    Spec("vsri{q}_n_{s}::<{n1}>(a, b)", Same, "su", ALL, DQ),
    Spec("vqshl{q}_n_{s}::<{n0}>(a)", Same, "su", ALL, DQ | RF),
    Spec("vqshlu{q}_n_{s}::<{n0}>(a)", Uns, "s", ALL, DQ | RF),
    Spec("vmvn{q}_{s}(a)", Same, "su", N64, DQ),
    Spec("vneg{q}_{s}(a)", Same, "s", ALL, DQ),
    Spec("vabs{q}_{s}(a)", Same, "s", ALL, DQ),
    Spec("vqabs{q}_{s}(a)", Same, "s", ALL, DQ | RF),
    Spec("vqneg{q}_{s}(a)", Same, "s", ALL, DQ | RF),
    Spec("vcls{q}_{s}(a)", Same, "s", N64, DQ | RF),
    Spec("vclz{q}_{s}(a)", Same, "su", N64, DQ),
    Spec("vcnt{q}_{s}(a)", Same, "su", 8, DQ),
    Spec("vrbit{q}_{s}(a)", Same, "su", 8, DQ),
    Spec("vdup_lane_{s}::<{l}>(a)", Same, "su", ALL, D),
    Spec("vdupq_laneq_{s}::<{l}>(a)", Same, "su", ALL, Q),
    Spec("vset{q}_lane_{s}::<{l}>(vget{q}_lane_{s}::<{l}>(b), a)", Same, "su", ALL, DQ),
    Spec("vcopy_lane_{s}::<{l}, {l}>(a, b)", Same, "su", ALL, D),
    Spec("vcopyq_laneq_{s}::<{l}, {l}>(a, b)", Same, "su", ALL, Q),
    Spec("vmul{q}_n_{s}(a, vget{q}_lane_{s}::<{l}>(b))", Same, "su", W, DQ),
    Spec("vdup{q}_n_{s}(vget{q}_lane_{s}::<{l}>(a))", Same, "su", ALL, DQ),
    Spec("vceq{q}_{s}(a, b)", Uns, "su", ALL, DQ),
    Spec("vcgt{q}_{s}(a, b)", Uns, "su", ALL, DQ),
    Spec("vcge{q}_{s}(a, b)", Uns, "su", ALL, DQ),
    Spec("vclt{q}_{s}(a, b)", Uns, "su", ALL, DQ),
    Spec("vcle{q}_{s}(a, b)", Uns, "su", ALL, DQ),
    Spec("vtst{q}_{s}(a, b)", Uns, "su", ALL, DQ),
    Spec("vceqz{q}_{s}(a)", Uns, "su", ALL, DQ),
    Spec("vcgtz{q}_{s}(a)", Uns, "s", ALL, DQ),
    Spec("vcltz{q}_{s}(a)", Uns, "s", ALL, DQ),
    Spec("vclez{q}_{s}(a)", Uns, "s", ALL, DQ),
    Spec("vcgez{q}_{s}(a)", Uns, "s", ALL, DQ),
    Spec("vaddv{q}_{s}(a)", Scalar, "su", ALL, DQ | L2),
    Spec("vmaxv{q}_{s}(a)", Scalar, "su", N64, DQ),
    Spec("vminv{q}_{s}(a)", Scalar, "su", N64, DQ),
    Spec("vaddlv{q}_{s}(a)", Scalar, "su", N64, DQ),
    Spec("vget{q}_lane_{s}::<{l}>(a)", Scalar, "su", ALL, DQ),
    Spec(
        "vqadd{w}_{s}(vget{q}_lane_{s}::<{l}>(a), vget{q}_lane_{s}::<{l}>(b))",
        Scalar,
        "su",
        8 | 16,
        DQ,
    ),
    Spec(
        "vqadd{w}_{s}(vget{q}_lane_{s}::<{l}>(a), vget{q}_lane_{s}::<{l}>(b))",
        Scalar,
        "su",
        32 | 64,
        DQ | RF,
    ),
    Spec(
        "vqsub{w}_{s}(vget{q}_lane_{s}::<{l}>(a), vget{q}_lane_{s}::<{l}>(b))",
        Scalar,
        "su",
        8 | 16,
        DQ,
    ),
    Spec(
        "vqsub{w}_{s}(vget{q}_lane_{s}::<{l}>(a), vget{q}_lane_{s}::<{l}>(b))",
        Scalar,
        "su",
        32 | 64,
        DQ | RF,
    ),
    Spec("vmovl_{s}(a)", Wide, "su", N64, D),
    Spec("vmull_{s}(a, b)", Wide, "su", N64, D),
    Spec("vaddl_{s}(a, b)", Wide, "su", N64, D),
    Spec("vsubl_{s}(a, b)", Wide, "su", N64, D),
    Spec("vabdl_{s}(a, b)", Wide, "su", N64, D),
    Spec("vshll_n_{s}::<{n0}>(a)", Wide, "su", N64, D),
    Spec("vqdmull_{s}(a, b)", Wide, "s", W, D | RF),
    Spec("vmlal_{s}(vmovl_{s}(c), a, b)", Wide, "su", N64, D),
    Spec("vmlsl_{s}(vmovl_{s}(c), a, b)", Wide, "su", N64, D),
    Spec("vabal_{s}(vmovl_{s}(c), a, b)", Wide, "su", N64, D),
    Spec("vaddw_{s}(vmovl_{s}(c), a)", Wide, "su", N64, D),
    Spec("vcombine_{s}(a, b)", Double, "su", ALL, D),
    Spec("vpaddl_{s}(a)", PairWide, "su", N64, D),
    Spec("vpadal_{s}(vpaddl_{s}(c), a)", PairWide, "su", N64, D),
    Spec("vmovn_{s}(a)", Narrow, "su", WN, Q),
    Spec("vqmovn_{s}(a)", Narrow, "su", WN, Q),
    Spec("vqmovun_{s}(a)", NarrowUns, "s", WN, Q),
    Spec("vshrn_n_{s}::<{nh}>(a)", Narrow, "su", WN, Q),
    Spec("vqshrn_n_{s}::<{nh}>(a)", Narrow, "su", WN, Q),
    Spec("vrshrn_n_{s}::<{nh}>(a)", Narrow, "su", WN, Q | RF),
    Spec("vqrshrn_n_{s}::<{nh}>(a)", Narrow, "su", WN, Q),
    Spec("vqshrun_n_{s}::<{nh}>(a)", NarrowUns, "s", WN, Q),
    Spec("vqrshrun_n_{s}::<{nh}>(a)", NarrowUns, "s", WN, Q),
    Spec("vaddhn_{s}(a, b)", Narrow, "su", WN, Q),
    Spec("vsubhn_{s}(a, b)", Narrow, "su", WN, Q),
    Spec("vraddhn_{s}(a, b)", Narrow, "su", WN, Q | RF),
    Spec("vrsubhn_{s}(a, b)", Narrow, "su", WN, Q | RF),
    Spec("vshrn_high_n_{s}::<{nh}>(vmovn_{s}(b), a)", NarrowDouble, "su", WN, Q),
    Spec("vget_low_{s}(a)", Half, "su", ALL, Q),
    Spec("vget_high_{s}(a)", Half, "su", ALL, Q),
    Spec("vpaddlq_{s}(a)", PairWide, "su", N64, Q),
    Spec("vpadalq_{s}(vpaddlq_{s}(c), a)", PairWide, "su", N64, Q),
    Spec("vmull_high_{s}(a, b)", PairWide, "su", N64, Q),
    Spec("vmovl_high_{s}(a)", PairWide, "su", N64, Q),
    Spec("vmlal_high_{s}(vpaddlq_{s}(c), a, b)", PairWide, "su", N64, Q),
    Spec("vqtbl1q_{s}(a, {ub})", Same, "su", 8, Q),
    Spec("vqtbx1q_{s}(c, a, {ub})", Same, "su", 8, Q),
    Spec("vqtbl2q_u8(uint8x16x2_t(a, c), b)", Same, "u", 8, Q),
    Spec("vqtbl1_{s}(vcombine_{s}(a, c), {ub})", Same, "su", 8, D),
    Spec("vtbl1_{s}(a, b)", Same, "su", 8, D),
    Spec("vtbx1_{s}(c, a, b)", Same, "su", 8, D),
    Spec(
        "{ let m = [vget{q}_lane_{s}::<{l}>(a), vget{q}_lane_{s}::<{l}>(b)]; vld1{q}_dup_{s}(m.as_ptr().add(1)) }",
        Same,
        "su",
        ALL,
        DQ,
    ),
    Spec(
        "{ let mut m = [0 as {e}; {ll}]; vst2{q}_{s}(m.as_mut_ptr(), {tn}x2_t(a, b)); veor{q}_{s}(vld1{q}_{s}(m.as_ptr()), vshl{q}_n_{s}::<1>(vld1{q}_{s}(m.as_ptr().add({lanes})))) }",
        Same,
        "su",
        N64,
        DQ,
    ),
    Spec(
        "{ let mut m = [0 as {e}; {ll}]; vst1{q}_{s}(m.as_mut_ptr(), a); vst1{q}_{s}(m.as_mut_ptr().add({lanes}), b); let r = vld2{q}_{s}(m.as_ptr()); vsub{q}_{s}(r.0, vshl{q}_n_{s}::<1>(r.1)) }",
        Same,
        "su",
        N64,
        DQ,
    ),
    Spec(
        "{ let mut m = [0 as {e}; {l3}]; vst3{q}_{s}(m.as_mut_ptr(), {tn}x3_t(a, b, c)); veor{q}_{s}(vld1{q}_{s}(m.as_ptr().add(1)), vld1{q}_{s}(m.as_ptr().add({ll}))) }",
        Same,
        "su",
        N64,
        DQ,
    ),
    Spec(
        "{ let mut m = [0 as {e}; {l4}]; vst4{q}_{s}(m.as_mut_ptr(), {tn}x4_t(a, b, c, a)); veor{q}_{s}(vld1{q}_{s}(m.as_ptr().add(3)), vld1{q}_{s}(m.as_ptr().add({l3}))) }",
        Same,
        "su",
        N64,
        DQ,
    ),
    Spec(
        "{ let mut m = [0 as {e}; {l3}]; vst1{q}_{s}_x3(m.as_mut_ptr(), {tn}x3_t(c, a, b)); veor{q}_{s}(vld1{q}_{s}(m.as_ptr().add(1)), vld1{q}_{s}(m.as_ptr().add({ll}))) }",
        Same,
        "su",
        N64,
        DQ,
    ),
    Spec(
        "{ let mut m = [0 as {e}; {l3}]; vst1{q}_{s}(m.as_mut_ptr(), a); vst1{q}_{s}(m.as_mut_ptr().add({lanes}), b); vst1{q}_{s}(m.as_mut_ptr().add({ll}), c); let r = vld3{q}_{s}(m.as_ptr()); vsub{q}_{s}(veor{q}_{s}(r.0, r.2), r.1) }",
        Same,
        "su",
        N64,
        DQ,
    ),
    Spec(
        "{ let mut m = [0 as {e}; {ll}]; vst1{q}_{s}(m.as_mut_ptr(), b); vst1{q}_{s}(m.as_mut_ptr().add({lanes}), a); let r = vld1{q}_{s}_x2(m.as_ptr()); vsub{q}_{s}(r.0, vshl{q}_n_{s}::<1>(r.1)) }",
        Same,
        "su",
        N64,
        DQ,
    ),
];

const FLOAT_SPECS: &[Spec] = &[
    Spec("vadd{q}_{s}(a, b)", Same, "f", F, DQ),
    Spec("vsub{q}_{s}(a, b)", Same, "f", F, DQ),
    Spec("vmul{q}_{s}(a, b)", Same, "f", F, DQ),
    Spec("vdiv{q}_{s}(a, b)", Same, "f", F, DQ),
    Spec("vmax{q}_{s}(a, b)", Same, "f", F, DQ),
    Spec("vmin{q}_{s}(a, b)", Same, "f", F, DQ),
    Spec("vmaxnm{q}_{s}(a, b)", Same, "f", F, DQ),
    Spec("vminnm{q}_{s}(a, b)", Same, "f", F, DQ),
    Spec("vabd{q}_{s}(a, b)", Same, "f", F, DQ | RF),
    Spec("vmulx{q}_{s}(a, b)", Same, "f", F, DQ | RF),
    Spec("vrecps{q}_{s}(a, b)", Same, "f", F, DQ | RF),
    Spec("vrsqrts{q}_{s}(a, b)", Same, "f", F, DQ | RF),
    Spec("vpadd_{s}(a, b)", Same, "f", 32, D),
    Spec("vpaddq_{s}(a, b)", Same, "f", F, Q),
    Spec("vpmax{q}_{s}(a, b)", Same, "f", F, DQ | L2),
    Spec("vpmin{q}_{s}(a, b)", Same, "f", F, DQ | L2),
    Spec("vpmaxnm{q}_{s}(a, b)", Same, "f", F, DQ | L2),
    Spec("vpminnm{q}_{s}(a, b)", Same, "f", F, DQ | L2),
    Spec("vfma{q}_{s}(a, b, c)", Same, "f", F, DQ),
    Spec("vfms{q}_{s}(a, b, c)", Same, "f", F, DQ),
    Spec("vmla{q}_{s}(a, b, c)", Same, "f", F, DQ),
    Spec("vmls{q}_{s}(a, b, c)", Same, "f", F, DQ),
    Spec("vabs{q}_{s}(a)", Same, "f", F, DQ),
    Spec("vneg{q}_{s}(a)", Same, "f", F, DQ),
    Spec("vsqrt{q}_{s}(a)", Same, "f", F, DQ),
    Spec("vrnd{q}_{s}(a)", Same, "f", F, DQ),
    Spec("vrnda{q}_{s}(a)", Same, "f", F, DQ),
    Spec("vrndm{q}_{s}(a)", Same, "f", F, DQ),
    Spec("vrndn{q}_{s}(a)", Same, "f", F, DQ),
    Spec("vrndp{q}_{s}(a)", Same, "f", F, DQ),
    Spec("vrndx{q}_{s}(a)", Same, "f", F, DQ),
    Spec("vrndi{q}_{s}(a)", Same, "f", F, DQ | RF),
    Spec("vrecpe{q}_{s}(a)", Same, "f", F, DQ),
    Spec("vrsqrte{q}_{s}(a)", Same, "f", F, DQ),
    Spec("vbsl{q}_{s}(vcgt{q}_{s}(a, c), a, b)", Same, "f", F, DQ),
    Spec("vzip1{q}_{s}(a, b)", Same, "f", F, DQ | L2),
    Spec("vzip2{q}_{s}(a, b)", Same, "f", F, DQ | L2),
    Spec("vuzp1{q}_{s}(a, b)", Same, "f", F, DQ | L2),
    Spec("vuzp2{q}_{s}(a, b)", Same, "f", F, DQ | L2),
    Spec("vtrn1{q}_{s}(a, b)", Same, "f", F, DQ | L2),
    Spec("vtrn2{q}_{s}(a, b)", Same, "f", F, DQ | L2),
    Spec("vext{q}_{s}::<{x}>(a, b)", Same, "f", F, DQ | L2),
    Spec("vrev64{q}_{s}(a)", Same, "f", 32, DQ),
    Spec("vdup_lane_{s}::<{l}>(a)", Same, "f", F, D),
    Spec("vdupq_laneq_{s}::<{l}>(a)", Same, "f", F, Q),
    Spec("vset{q}_lane_{s}::<{l}>(vget{q}_lane_{s}::<{l}>(b), a)", Same, "f", F, DQ),
    Spec("vmul{q}_n_{s}(a, vget{q}_lane_{s}::<{l}>(b))", Same, "f", F, DQ),
    Spec("vfma{q}_n_{s}(a, b, vget{q}_lane_{s}::<{l}>(c))", Same, "f", F, DQ),
    Spec("vceq{q}_{s}(a, b)", Uns, "f", F, DQ),
    Spec("vcgt{q}_{s}(a, b)", Uns, "f", F, DQ),
    Spec("vcge{q}_{s}(a, b)", Uns, "f", F, DQ),
    Spec("vclt{q}_{s}(a, b)", Uns, "f", F, DQ),
    Spec("vcle{q}_{s}(a, b)", Uns, "f", F, DQ),
    Spec("vcagt{q}_{s}(a, b)", Uns, "f", F, DQ | RF),
    Spec("vcage{q}_{s}(a, b)", Uns, "f", F, DQ | RF),
    Spec("vcalt{q}_{s}(a, b)", Uns, "f", F, DQ | RF),
    Spec("vcale{q}_{s}(a, b)", Uns, "f", F, DQ | RF),
    Spec("vceqz{q}_{s}(a)", Uns, "f", F, DQ),
    Spec("vcgtz{q}_{s}(a)", Uns, "f", F, DQ),
    Spec("vcltz{q}_{s}(a)", Uns, "f", F, DQ),
    Spec("vclez{q}_{s}(a)", Uns, "f", F, DQ),
    Spec("vcgez{q}_{s}(a)", Uns, "f", F, DQ),
    Spec("vcvt{q}_{us}_{s}(a)", Uns, "f", F, DQ),
    Spec("vcvtn{q}_{us}_{s}(a)", Uns, "f", F, DQ),
    Spec("vcvtp{q}_{us}_{s}(a)", Uns, "f", F, DQ),
    Spec("vcvtm{q}_{us}_{s}(a)", Uns, "f", F, DQ),
    Spec("vcvta{q}_{us}_{s}(a)", Uns, "f", F, DQ),
    Spec("vcvt{q}_n_{us}_{s}::<{n1}>(a)", Uns, "f", F, DQ | RF),
    Spec("vcvt{q}_{ss}_{s}(a)", Sgn, "f", F, DQ),
    Spec("vcvtn{q}_{ss}_{s}(a)", Sgn, "f", F, DQ),
    Spec("vcvtp{q}_{ss}_{s}(a)", Sgn, "f", F, DQ),
    Spec("vcvtm{q}_{ss}_{s}(a)", Sgn, "f", F, DQ),
    Spec("vcvta{q}_{ss}_{s}(a)", Sgn, "f", F, DQ),
    Spec("vcvt{q}_n_{ss}_{s}::<{n1}>(a)", Sgn, "f", F, DQ | RF),
    Spec("vcvt{q}_{s}_{ss}(transmute(a))", Same, "f", F, DQ),
    Spec("vcvt{q}_{s}_{us}(transmute(b))", Same, "f", F, DQ),
    Spec("vcvt{q}_n_{s}_{ss}::<{n1}>(transmute(a))", Same, "f", F, DQ | RF),
    Spec("vcvt{q}_n_{s}_{us}::<{n1}>(transmute(b))", Same, "f", F, DQ | RF),
    Spec("vmaxv{q}_{s}(a)", Scalar, "f", F, DQ | L2),
    Spec("vminv{q}_{s}(a)", Scalar, "f", F, DQ | L2),
    Spec("vmaxnmv{q}_{s}(a)", Scalar, "f", F, DQ | L2),
    Spec("vminnmv{q}_{s}(a)", Scalar, "f", F, DQ | L2),
    Spec("vaddv{q}_{s}(a)", Scalar, "f", F, DQ | L2),
    Spec("vget{q}_lane_{s}::<{l}>(a)", Scalar, "f", F, DQ),
    Spec("vcvtns_s32_f32(vget{q}_lane_f32::<{l}>(a))", Scalar, "f", 32, DQ),
    Spec("vcvtas_u32_f32(vget{q}_lane_f32::<{l}>(a))", Scalar, "f", 32, DQ),
    Spec("vcvtms_s32_f32(vget{q}_lane_f32::<{l}>(a))", Scalar, "f", 32, DQ),
    Spec("vcvtps_u32_f32(vget{q}_lane_f32::<{l}>(a))", Scalar, "f", 32, DQ),
    Spec("vcvtns_u32_f32(vget{q}_lane_f32::<{l}>(a))", Scalar, "f", 32, DQ),
    Spec("vcvtas_s32_f32(vget{q}_lane_f32::<{l}>(a))", Scalar, "f", 32, DQ),
    Spec("vcvtms_u32_f32(vget{q}_lane_f32::<{l}>(a))", Scalar, "f", 32, DQ),
    Spec("vcvtps_s32_f32(vget{q}_lane_f32::<{l}>(a))", Scalar, "f", 32, DQ),
    Spec("vcvtnd_u64_f64(vget{q}_lane_f64::<{l}>(a))", Scalar, "f", 64, DQ),
    Spec("vcvtad_s64_f64(vget{q}_lane_f64::<{l}>(a))", Scalar, "f", 64, DQ),
    Spec("vcvtmd_s64_f64(vget{q}_lane_f64::<{l}>(a))", Scalar, "f", 64, DQ),
    Spec("vcvtmd_u64_f64(vget{q}_lane_f64::<{l}>(a))", Scalar, "f", 64, DQ),
    Spec("vcvtpd_s64_f64(vget{q}_lane_f64::<{l}>(a))", Scalar, "f", 64, DQ),
    Spec("vcvtpd_u64_f64(vget{q}_lane_f64::<{l}>(a))", Scalar, "f", 64, DQ),
    Spec("vrecpes_f32(vget{q}_lane_f32::<{l}>(a))", Scalar, "f", 32, DQ),
    Spec("vrsqrtes_f32(vget{q}_lane_f32::<{l}>(a))", Scalar, "f", 32, DQ),
    Spec("vcvtnd_s64_f64(vget{q}_lane_f64::<{l}>(a))", Scalar, "f", 64, DQ),
    Spec("vcvtad_u64_f64(vget{q}_lane_f64::<{l}>(a))", Scalar, "f", 64, DQ),
    Spec("vrecped_f64(vget{q}_lane_f64::<{l}>(a))", Scalar, "f", 64, DQ),
    Spec("vrsqrted_f64(vget{q}_lane_f64::<{l}>(a))", Scalar, "f", 64, DQ),
    Spec("vpadds_f32(a)", Scalar, "f", 32, D),
    Spec("vpmaxs_f32(a)", Scalar, "f", 32, D),
    Spec("vpminnms_f32(a)", Scalar, "f", 32, D),
    Spec("vpaddd_f64(a)", Scalar, "f", 64, Q),
    Spec("vpmaxqd_f64(a)", Scalar, "f", 64, Q),
    Spec("vpminnmqd_f64(a)", Scalar, "f", 64, Q),
    Spec("vcvt_f64_f32(a)", Exact(Kind::F, 64, 2), "f", 32, D),
    Spec("vcvt_high_f64_f32(a)", Exact(Kind::F, 64, 2), "f", 32, Q),
    Spec("vcvt_f32_f64(a)", Exact(Kind::F, 32, 2), "f", 64, Q),
    Spec("vcvtx_f32_f64(a)", Exact(Kind::F, 32, 2), "f", 64, Q | RF),
    Spec("vcombine_{s}(a, b)", Double, "f", F, D),
    Spec("vget_low_{s}(a)", Half, "f", F, Q),
    Spec("vget_high_{s}(a)", Half, "f", F, Q),
];

fn f32_specials() -> [u32; 16] {
    let values = [1.5f32, -2.5, 0.5, 2147483648.0, -3.0e9, 4294967296.0, f32::MAX, -0.5];
    let mut bits = [
        0x7fc0_0000,
        0xffc0_0000,
        0,
        0x8000_0000,
        0x7f80_0000,
        0xff80_0000,
        1,
        0x007f_ffff,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    for (slot, value) in bits[8..].iter_mut().zip(values) {
        *slot = value.to_bits();
    }
    bits
}

fn f64_specials() -> [u64; 16] {
    let values = [
        1.5f64,
        -2.5,
        0.5,
        9223372036854775808.0,
        -1.0e19,
        18446744073709551616.0,
        f64::MAX,
        -0.5,
    ];
    let mut bits = [
        0x7ff8_0000_0000_0000,
        0xfff8_0000_0000_0000,
        0,
        0x8000_0000_0000_0000,
        0x7ff0_0000_0000_0000,
        0xfff0_0000_0000_0000,
        1,
        0x000f_ffff_ffff_ffff,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    for (slot, value) in bits[8..].iter_mut().zip(values) {
        *slot = value.to_bits();
    }
    bits
}

struct Arm {
    text: String,
    ret: Option<Vt>,
}

struct Family {
    vt: Vt,
    same: Vec<Arm>,
    other: Vec<Arm>,
}

impl Kind {
    fn letter(self) -> &'static str {
        match self {
            Kind::S => "s",
            Kind::U => "u",
            Kind::F => "f",
        }
    }
}

impl Vt {
    pub const fn new(kind: Kind, bits: u32, lanes: u32) -> Vt {
        Vt { kind, bits, lanes }
    }

    fn quad(self) -> bool {
        self.bits * self.lanes == 128
    }

    fn stem(self) -> String {
        let prefix = match self.kind {
            Kind::S => "int",
            Kind::U => "uint",
            Kind::F => "float",
        };
        format!("{prefix}{}x{}", self.bits, self.lanes)
    }

    fn name(self) -> String {
        format!("{}_t", self.stem())
    }

    fn suffix(self) -> String {
        format!("{}{}", self.kind.letter(), self.bits)
    }

    fn element(self) -> String {
        let prefix = match self.kind {
            Kind::S => "i",
            Kind::U => "u",
            Kind::F => "f",
        };
        format!("{prefix}{}", self.bits)
    }

    fn with(self, kind: Kind) -> Vt {
        Vt { kind, ..self }
    }

    fn result(self, ret: Ret) -> Option<Vt> {
        let Vt { kind, bits, lanes } = self;
        match ret {
            Same => Some(self),
            Uns => Some(self.with(Kind::U)),
            Sgn => Some(self.with(Kind::S)),
            Wide => Some(Vt::new(kind, bits * 2, lanes)),
            PairWide => Some(Vt::new(kind, bits * 2, lanes / 2)),
            Narrow => Some(Vt::new(kind, bits / 2, lanes)),
            NarrowUns => Some(Vt::new(Kind::U, bits / 2, lanes)),
            NarrowDouble => Some(Vt::new(kind, bits / 2, lanes * 2)),
            Half => Some(Vt::new(kind, bits, lanes / 2)),
            Double => Some(Vt::new(kind, bits, lanes * 2)),
            Scalar => None,
            Exact(kind, bits, lanes) => Some(Vt::new(kind, bits, lanes)),
        }
    }
}

pub const D_INT_TYPES: [Vt; 8] = [
    Vt::new(Kind::S, 8, 8),
    Vt::new(Kind::U, 8, 8),
    Vt::new(Kind::S, 16, 4),
    Vt::new(Kind::U, 16, 4),
    Vt::new(Kind::S, 32, 2),
    Vt::new(Kind::U, 32, 2),
    Vt::new(Kind::S, 64, 1),
    Vt::new(Kind::U, 64, 1),
];

pub const Q_INT_TYPES: [Vt; 8] = [
    Vt::new(Kind::S, 8, 16),
    Vt::new(Kind::U, 8, 16),
    Vt::new(Kind::S, 16, 8),
    Vt::new(Kind::U, 16, 8),
    Vt::new(Kind::S, 32, 4),
    Vt::new(Kind::U, 32, 4),
    Vt::new(Kind::S, 64, 2),
    Vt::new(Kind::U, 64, 2),
];

pub const FLOAT_TYPES: [Vt; 4] = [
    Vt::new(Kind::F, 32, 4),
    Vt::new(Kind::F, 64, 2),
    Vt::new(Kind::F, 32, 2),
    Vt::new(Kind::F, 64, 1),
];

fn avoided(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|token| NEON_AVOID.contains(&token))
}

fn expand(prng: &mut Prng, vt: Vt, pattern: &str) -> String {
    let q = if vt.quad() { "q" } else { "" };
    let suffix = vt.suffix();
    let signed = vt.with(Kind::S).suffix();
    let unsigned = vt.with(Kind::U).suffix();
    let mut out = String::new();
    let mut rest = pattern;
    while let Some(open) = rest.find('{') {
        let close = open + rest[open..].find('}').expect("placeholder closes");
        let key = &rest[open + 1..close];
        let bits = u64::from(vt.bits);
        let lanes = u64::from(vt.lanes);
        let value = match key {
            "q" => Some(q.to_string()),
            "s" => Some(suffix.clone()),
            "ss" => Some(signed.clone()),
            "us" => Some(unsigned.clone()),
            "e" => Some(vt.element()),
            "w" => Some(["b", "h", "s", "d"][vt.bits.trailing_zeros() as usize - 3].to_string()),
            "tn" => Some(vt.stem()),
            "lanes" => Some(lanes.to_string()),
            "ll" => Some((lanes * 2).to_string()),
            "l3" => Some((lanes * 3).to_string()),
            "l4" => Some((lanes * 4).to_string()),
            "sb" if vt.kind == Kind::S => Some("b".to_string()),
            "sb" => Some(format!("vreinterpret{q}_{signed}_{suffix}(b)")),
            "ub" if vt.kind == Kind::U => Some("b".to_string()),
            "ub" => Some(format!("vreinterpret{q}_{unsigned}_{suffix}(b)")),
            "l" => Some(prng.below(lanes).to_string()),
            "x" => Some(prng.between(1, lanes - 1).to_string()),
            "n0" => Some(prng.below(bits).to_string()),
            "n1" => Some(prng.between(1, bits).to_string()),
            "nh" => Some(prng.between(1, bits / 2).to_string()),
            _ => None,
        };
        match value {
            Some(value) => {
                out.push_str(&rest[..open]);
                out.push_str(&value);
                rest = &rest[close + 1..];
            }
            None => {
                out.push_str(&rest[..=open]);
                rest = &rest[open + 1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn family(prng: &mut Prng, vt: Vt) -> Family {
    let specs = if vt.kind == Kind::F { FLOAT_SPECS } else { INT_SPECS };
    let shape = if vt.quad() { Q } else { D };
    let mut same = Vec::new();
    let mut other = Vec::new();
    for Spec(pattern, ret, kinds, bits, flags) in specs {
        if !kinds.contains(vt.kind.letter()) || bits & vt.bits == 0 || flags & shape == 0 {
            continue;
        }
        if flags & L2 != 0 && vt.lanes < 2 {
            continue;
        }
        if flags & RF != 0 && !NEON_EMIT_REFUSED {
            continue;
        }
        let text = expand(prng, vt, pattern);
        if avoided(&text) {
            continue;
        }
        let ret = vt.result(*ret);
        if ret == Some(vt) {
            same.push(Arm { text, ret });
        } else {
            other.push(Arm { text, ret });
        }
    }
    Family { vt, same, other }
}

fn folded(arm: &Arm) -> String {
    match arm.ret {
        Some(vt) => format!("fold_{}({})", vt.stem(), arm.text),
        None => format!("({}).hsh()", arm.text),
    }
}

fn lane_literal(prng: &mut Prng, vt: Vt) -> u64 {
    let mask = if vt.bits == 64 { u64::MAX } else { (1 << vt.bits) - 1 };
    if vt.kind == Kind::F {
        let index = prng.index(16);
        return if vt.bits == 32 {
            u64::from(f32_specials()[index])
        } else {
            f64_specials()[index]
        };
    }
    let top = 1u64 << (vt.bits - 1);
    match prng.below(8) {
        0 => 0,
        1 => 1,
        2 => mask,
        3 => top,
        4 => top - 1,
        5 => top | 1,
        _ => prng.next_u64() & mask,
    }
}

fn literal(prng: &mut Prng, vt: Vt, opaque: bool) -> String {
    let lanes: Vec<String> = (0..vt.lanes).map(|_| format!("{:#x}", lane_literal(prng, vt))).collect();
    let array = format!("[{}]", lanes.join(", "));
    let source = if opaque { format!("core::hint::black_box({array})") } else { array };
    format!("transmute::<[u{}; {}], {}>({source})", vt.bits, vt.lanes, vt.name())
}

fn builder(vt: Vt, word: &str) -> String {
    let name = vt.name();
    match (vt.kind, vt.quad()) {
        (Kind::F, _) => format!(
            "transmute::<[u{bits}; {lanes}], {name}>(core::array::from_fn(|i| lane{bits}({word}, i as u32)))",
            bits = vt.bits,
            lanes = vt.lanes
        ),
        (_, false) => format!("transmute::<u64, {name}>({word})"),
        (_, true) => format!("transmute::<[u64; 2], {name}>([{word}, mix({word}, {})])", vt.bits),
    }
}

fn passes(vt: Vt) -> String {
    if vt.kind == Kind::F {
        return "[(x, y, z), (x, x, y), (y, z, x)]".to_string();
    }
    let top = match vt.bits {
        8 => "0x8080_8080_8080_8080u64",
        16 => "0x8000_8000_8000_8000u64",
        32 => "0x8000_0000_8000_0000u64",
        _ => "0x8000_0000_0000_0000u64",
    };
    format!("[(x, y, z), (edge(x), edge(y), z), (x, x, edge(z)), (x & {top}, y & {top}, z), (edge(y) ^ {top}, x, y)]")
}

fn result_types(families: &[Family]) -> Vec<Vt> {
    let mut types: Vec<Vt> = Vec::new();
    for family in families {
        for vt in std::iter::once(family.vt).chain(family.same.iter().chain(family.other.iter()).filter_map(|arm| arm.ret)) {
            if !types.contains(&vt) {
                types.push(vt);
            }
        }
    }
    types
}

fn specials_text() -> String {
    let singles: Vec<String> = f32_specials().iter().map(|bits| format!("{bits:#x}")).collect();
    let doubles: Vec<String> = f64_specials().iter().map(|bits| format!("{bits:#x}")).collect();
    format!(
        r#"    const F32S: [u32; 16] = [{}];
    const F64S: [u64; 16] = [{}];

    fn lane32(x: u64, i: u32) -> u32 {{
        let n = x.rotate_right(i * 11 + 3);
        if n & 3 != 0 {{ F32S[(n >> 2 & 15) as usize] }} else {{ (((n >> 6) as i16 as f32) / 8.0).to_bits() }}
    }}

    fn lane64(x: u64, i: u32) -> u64 {{
        let n = x.rotate_right(i * 23 + 5);
        if n & 3 != 0 {{ F64S[(n >> 2 & 15) as usize] }} else {{ (((n >> 6) as i16 as f64) / 8.0).to_bits() }}
    }}

    fn edge(v: u64) -> u64 {{
        ((v >> 7) & 0x0101_0101_0101_0101).wrapping_mul(0xff)
    }}

"#,
        singles.join(", "),
        doubles.join(", ")
    )
}

pub fn module(prng: &mut Prng, types: &[Vt]) -> String {
    let families: Vec<Family> = types.iter().map(|vt| family(prng, *vt)).collect();
    let mut out = format!(
        "#[cfg(target_arch = \"aarch64\")]\npub mod wn {{\n    use super::*;\n    use core::arch::aarch64::*;\n    use core::mem::transmute;\n\n    pub const SELECTORS: u64 = {};\n\n",
        types.len() * 2
    );
    out.push_str(&specials_text());
    for vt in result_types(&families) {
        out.push_str(&format!(
            "    fn fold_{stem}(v: {name}) -> u64 {{\n        let lanes: [{element}; {lanes}] = unsafe {{ transmute(v) }};\n        g_fold(&lanes, {lanes})\n    }}\n\n",
            stem = vt.stem(),
            name = vt.name(),
            element = vt.element(),
            lanes = vt.lanes
        ));
    }
    let mut selectors = Vec::new();
    for family in &families {
        let vt = family.vt;
        let (stem, name) = (vt.stem(), vt.name());
        out.push_str(&format!(
            "    #[inline(never)]\n    fn same_{stem}(k: u32, a: {name}, b: {name}, c: {name}) -> {name} {{\n        unsafe {{\n            match k {{\n"
        ));
        for (index, arm) in family.same.iter().enumerate() {
            out.push_str(&format!("                {index} => {},\n", arm.text));
        }
        out.push_str("                _ => a,\n            }\n        }\n    }\n\n");
        out.push_str(&format!(
            "    #[inline(never)]\n    fn other_{stem}(k: u32, a: {name}, b: {name}, c: {name}) -> u64 {{\n        unsafe {{\n            match k {{\n"
        ));
        for (index, arm) in family.other.iter().enumerate() {
            out.push_str(&format!("                {index} => {},\n", folded(arm)));
        }
        out.push_str("                _ => 0,\n            }\n        }\n    }\n\n");
        out.push_str(&format!(
            "    #[inline(never)]\n    fn spill_{stem}(n: u8, v0: {name}, v1: {name}, v2: {name}, v3: {name}, w: u64, v4: {name}, v5: {name}, v6: {name}, v7: {name}, v8: {name}, v9: {name}) -> {name} {{\n        match (n as u64 ^ w) % 10 {{\n            0 => v0,\n            1 => v1,\n            2 => v2,\n            3 => v3,\n            4 => v4,\n            5 => v5,\n            6 => v6,\n            7 => v7,\n            8 => v8,\n            _ => v9,\n        }}\n    }}\n\n"
        ));
        out.push_str(&format!(
            "    pub fn sweep_{stem}(x: u64, y: u64, z: u64) -> u64 {{\n        let mut acc = 0u64;\n        for (p, q, r) in {passes} {{\n            let (a, b, c) = unsafe {{ ({a}, {b}, {c}) }};\n            let d = same_{stem}(0, c, b, a);\n            acc = mix(acc, fold_{stem}(spill_{stem}(p as u8, a, b, c, d, q, d, c, b, a, d, c)));\n            for k in 0..{same}u32 {{\n                acc = mix(acc, fold_{stem}(same_{stem}(k, a, b, c)));\n            }}\n            for k in 0..{other}u32 {{\n                acc = mix(acc, other_{stem}(k, a, b, c));\n            }}\n        }}\n        acc\n    }}\n\n",
            passes = passes(vt),
            a = builder(vt, "p"),
            b = builder(vt, "q"),
            c = builder(vt, "r"),
            same = family.same.len(),
            other = family.other.len()
        ));
        selectors.push(format!("sweep_{stem}(x, y, z)"));
        let mut fixed = Vec::new();
        for _ in 0..FIXED_PER_TYPE {
            let arms: Vec<&Arm> = family.same.iter().chain(family.other.iter()).collect();
            let arm = arms[prng.index(arms.len())];
            let opaque = prng.chance(500);
            let (a, b, c) = (literal(prng, vt, opaque), literal(prng, vt, opaque), literal(prng, vt, opaque));
            fixed.push(format!(
                "unsafe {{\n            let (a, b, c) = ({a}, {b}, {c});\n            {}\n        }}",
                folded(arm)
            ));
        }
        out.push_str(&format!("    pub fn fixed_{stem}() -> u64 {{\n        let mut acc = 0u64;\n"));
        for block in fixed {
            out.push_str(&format!("        acc = mix(acc, {block});\n"));
        }
        out.push_str("        acc\n    }\n\n");
        selectors.push(format!("fixed_{stem}()"));
    }
    out.push_str("    pub fn sweep(sel: u64, x: u64, y: u64, z: u64) -> u64 {\n        match sel {\n");
    for (index, call) in selectors.iter().enumerate() {
        out.push_str(&format!("            {index} => {call},\n"));
    }
    out.push_str("            _ => 0,\n        }\n    }\n}\n\n");
    out.push_str(&format!(
        "#[cfg(not(target_arch = \"aarch64\"))]\npub mod wn {{\n    pub const SELECTORS: u64 = {count};\n\n    pub fn sweep(sel: u64, x: u64, y: u64, z: u64) -> u64 {{\n        sel ^ x ^ y ^ z\n    }}\n}}\n",
        count = selectors.len()
    ));
    out
}
