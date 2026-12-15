// SPDX-License-Identifier: Apache-2.0
//
// Derived from Crossbar's daric-sdk (drivers/Src/sce/pke_rsa.c and
// pke_curve.c), Copyright 2024-2026 CrossBar, Inc., licensed under the Apache
// License, Version 2.0. Changed for baohsm: rewritten in Rust and adapted to
// the chip; LICENSE.md says more.

//! Modular exponentiation on the public-key engine (PKE) in the chip's
//! security engine (SCE), for RSA, and a benchmark that times it against
//! crypto-bigint.
//!
//! The register sequence follows Crossbar's C SDK, `crossbar-inc/daric-sdk`
//! at `082321b`, `drivers/Src/sce/pke_rsa.c` (`bn_init` in advance mode and
//! `bn_expo_mod_sn`), and xous-core's `primordial/src/sce_rsa.rs`, which
//! found on silicon that the SDK's dummy 6144-bit multiply before each new
//! modulus is needed: without it results come out wrong.
//!
//! The engine runs for as many rounds as the exponent has bits, so the time
//! gives away the exponent's length; at 1 ms resolution it gives away nothing
//! else. The caller blinds the base and the exponent and checks the result.
//! Operands are zeroed in SCE RAM after each use, but what the engine keeps
//! inside it between operations is not known.

use std::sync::atomic::{Ordering, fence};
use std::time::{Duration, Instant};

use zeroize::Zeroize;

use utra::pke as reg;
use utralib::{CSR, utra};

/// The SCE RAM window, and the offsets of the PKE's segments in it, from
/// the SDK's `auth.h`. The constants and key buffer share their start.
const SCE_RAM: usize = utralib::HW_SEG_LKEY_MEM;
const SCE_RAM_LEN: usize = 0x2000;
const PCON: usize = 0x800 / 4;
const PKB: usize = 0x800 / 4;
const PIB: usize = 0xc00 / 4;
const POB: usize = 0x1400 / 4;
const PKB_WORDS: usize = 1024 / 4;
const PIB_WORDS: usize = 2048 / 4;
const POB_WORDS: usize = 1024 / 4;
/// The PKE's whole share of SCE RAM, to the end of its secure output
/// buffer at 0x1C00. The RNG buffers follow it.
const PKE_END: usize = 0x1c00 / 4;

/// Operations, from `enum PIR_CFUN` in `auth.h`.
pub const EC_INIT: u32 = 0x01;
#[cfg(feature = "pke-bench")]
pub const EC_ADD: u32 = 0x05;
pub const EC_TO_MONTGOMERY_FOR_DOUBLE: u32 = 0x04;
pub const EC_DOUBLE: u32 = 0x06;
pub const EC_FROM_MONTGOMERY: u32 = 0x07;
pub const EC_MULTIPLY: u32 = 0x0b;
const RSA_INIT: u32 = 0x11;
const RSA_MOD_MUL: u32 = 0x12;
const RSA_MOD_EXP: u32 = 0x13;

/// Four modular multipliers in parallel, for moduli of 256 to 6144 bits;
/// and one, for the dummy multiply.
const MIMMCR_FOUR: u32 = 0x103;
const MIMMCR_ONE: u32 = 0x100;
/// What the curve operations take: measured, 0x100 and 0x103 give wrong
/// points.
const MIMMCR_ZERO: u32 = 0;

/// The PKE clock enable in the SCE's `SFR_SUBEN`.
const SUBEN_PKE: u32 = 1 << 2;
const SUBEN_AES: u32 = 1 << 1;

/// Longer than any operation here should take: a 4096-bit exponentiation
/// in software takes seconds, and the engine should be faster.
const TIMEOUT: Duration = Duration::from_secs(5);

// The fields are for the log, through `Debug`.
#[allow(dead_code)]
#[derive(Debug)]
pub enum Error {
    Map(&'static str, xous::Error),
    Modulus,
    Reset,
    Engine(u32),
    Timeout {
        op: u32,
        fr: u32,
        mfsm: u32,
        glb_err: u32,
    },
}

/// A curve y^2 = x^3 + ax + b over a prime field, as the engine takes it.
pub struct Curve {
    /// For the bench's log.
    #[cfg_attr(not(feature = "pke-bench"), allow(dead_code))]
    pub name: &'static str,
    /// The prime's length.
    pub bits: u32,
    /// Words a coordinate takes in the engine's buffers: a whole number of
    /// 64-bit words.
    pub words: usize,
    /// Words that hold a coordinate.
    pub coord: usize,
    /// The prime and a, each `words` long.
    pub p: &'static [u32],
    pub a: &'static [u32],
}

#[cfg(feature = "pke-bench")]
pub const P256: Curve = Curve {
    name: "P-256",
    bits: 256,
    words: 8,
    coord: 8,
    p: &[0xffffffff, 0xffffffff, 0xffffffff, 0, 0, 0, 1, 0xffffffff],
    a: &[0xfffffffc, 0xffffffff, 0xffffffff, 0, 0, 0, 1, 0xffffffff],
};

pub const P384: Curve = Curve {
    name: "P-384",
    bits: 384,
    words: 12,
    coord: 12,
    p: &[
        0xffffffff, 0, 0, 0xffffffff, 0xfffffffe, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
        0xffffffff, 0xffffffff, 0xffffffff,
    ],
    a: &[
        0xfffffffc, 0, 0, 0xffffffff, 0xfffffffe, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
        0xffffffff, 0xffffffff, 0xffffffff,
    ],
};

pub const P521: Curve = Curve {
    name: "P-521",
    bits: 521,
    words: 18,
    coord: 17,
    p: &[
        0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
        0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
        0xffffffff, 0xffffffff, 0x1ff, 0,
    ],
    a: &[
        0xfffffffc, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
        0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
        0xffffffff, 0xffffffff, 0x1ff, 0,
    ],
};

/// A curve's base point G, 2n + 3 for its group order n, and 3G. The
/// scalar is one bit longer than n, as in signing. 2n + 1 would not do: its
/// ladder passes through n·G, the point at infinity, which the engine's
/// formulas do not handle.
struct CurveCheck {
    curve: &'static Curve,
    gx: &'static [u32],
    gy: &'static [u32],
    k: &'static [u32],
    x: &'static [u32],
    y: &'static [u32],
}

const CURVE_CHECKS: [CurveCheck; 2] = [
    CurveCheck {
        curve: &P384,
        gx: &[
            0x72760ab7, 0x3a545e38, 0xbf55296c, 0x5502f25d, 0x82542a38, 0x59f741e0, 0x8ba79b98,
            0x6e1d3b62, 0xf320ad74, 0x8eb1c71e, 0xbe8b0537, 0xaa87ca22,
        ],
        gy: &[
            0x90ea0e5f, 0x7a431d7c, 0x1d7e819d, 0x0a60b1ce, 0xb5f0b8c0, 0xe9da3113, 0x289a147c,
            0xf8f41dbd, 0x9292dc29, 0x5d9e98bf, 0x96262c6f, 0x3617de4a,
        ],
        k: &[
            0x998a52e9, 0xd9d832d5, 0x91614ef5, 0xb0341b64, 0xe86e5bbe, 0x8ec69b03, 0xffffffff,
            0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0x00000001,
        ],
        x: &[
            0x0500c831, 0x02d7e5c7, 0x5026580d, 0xb408bbae, 0xd3566da6, 0xbea4f240, 0x202dcd06,
            0xcb9d3910, 0x5fdc7d98, 0x64793c7e, 0x606ffa14, 0x077a41d4,
        ],
        y: &[
            0x0a2f1df1, 0xb65f2860, 0xe4b5d298, 0xc24abd6b, 0xdc111eac, 0xf7684c0e, 0x85115aa5,
            0x8520b41c, 0x02a9fc99, 0x7d0bbe96, 0x0b0c4283, 0xc995f7ca,
        ],
    },
    CurveCheck {
        curve: &P521,
        gx: &[
            0xc2e5bd66, 0xf97e7e31, 0x856a429b, 0x3348b3c1, 0xa2ffa8de, 0xfe1dc127, 0xefe75928,
            0xa14b5e77, 0x6b4d3dba, 0xf828af60, 0x053fb521, 0x9c648139, 0x2395b442, 0x9e3ecb66,
            0x0404e9cd, 0x858e06b7, 0x000000c6,
        ],
        gy: &[
            0x9fd16650, 0x88be9476, 0xa272c240, 0x353c7086, 0x3fad0761, 0xc550b901, 0x5ef42640,
            0x97ee7299, 0x273e662c, 0x17afbd17, 0x579b4468, 0x98f54449, 0x2c7d1bd9, 0x5c8a5fb4,
            0x9a3bc004, 0x39296a78, 0x00000118,
        ],
        k: &[
            0x2270c815, 0x76df6e3d, 0x13388f5d, 0x776b9371, 0xee134ba0, 0xff980291, 0x7e5f2cd6,
            0xa30d0f07, 0xfffffff4, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
            0xffffffff, 0xffffffff, 0x000003ff,
        ],
        x: &[
            0xde37ad7d, 0xa5919d2e, 0x2c32ea05, 0xaeb49086, 0xb59fe21b, 0x1da6bd16, 0x3a483205,
            0xad3f164a, 0x2d7a8dd1, 0xe5ad7a11, 0x123d9ab9, 0xb52a6e5b, 0xb5959479, 0xd91d6a64,
            0xde29195d, 0x3d352443, 0x000001a7,
        ],
        y: &[
            0xee86c0e5, 0x5f588ca1, 0x93a59042, 0xf105c9bc, 0xdec3c70c, 0x2d5aced1, 0x8dc575b0,
            0x2e2dd4cf, 0xa355ceec, 0xd2f8ab1f, 0x2a9d0317, 0xf1557fa8, 0xcab814f2, 0x979f86c6,
            0xfa62ddd9, 0x9b03b97d, 0x0000013e,
        ],
    },
];

pub struct Pke {
    pke: CSR<u32>,
    glb: CSR<u32>,
    ram: *mut u32,
    /// The modulus `init` loaded: its length in words and bits.
    words: usize,
    /// The modulus `init` last loaded, to load it once for a run of
    /// exponentiations.
    loaded: Vec<u32>,
    /// Whether point multiplication passed its known answers at start-up.
    pub curves: bool,
    /// The SCE's AES engine, on the same SCE RAM.
    aes: Option<crate::aes_engine::AesEngine>,
    /// Whether the AES engine passed its known answers at start-up.
    pub aes_ok: bool,
}

fn map(name: &'static str, phys: usize, len: usize) -> Result<xous::MemoryRange, Error> {
    xous::syscall::map_memory(
        xous::MemoryAddress::new(phys),
        None,
        len,
        xous::MemoryFlags::R | xous::MemoryFlags::W,
    )
    .map_err(|e| Error::Map(name, e))
}

/// Bit length of a little-endian number.
pub fn bit_len(words: &[u32]) -> u32 {
    match words.iter().rposition(|&w| w != 0) {
        Some(top) => top as u32 * 32 + (32 - words[top].leading_zeros()),
        None => 0,
    }
}

/// The fastest clock the engine is good for. bunnie: "supposedly this thing
/// can clock up to 200MHz", guaranteed across corners.
const MAX_HZ: u32 = 200_000_000;

/// The PKE's clock gate setting and frequency, from the HAL service, which
/// owns the clock registers.
///
/// The PKE runs from PLL1 through a gate, `SFR_CGUFDPKE`, that drops ticks
/// without widening them, so the gate must stay at 0xff and PLL1's two
/// post-dividers, bits 10:8 and 14:12 of `SFR_IPCPLLQ`, each a divisor less
/// one, set the frequency. With PLL1 undivided at the 2.1 GHz VCO the engine
/// hangs or returns at random.
fn clock(clocks: &bao1x_hal_service::ClockManager) -> Option<(u8, u32)> {
    let pke = clocks.get_pke().ok()?;
    let q = pke.ipcpllq as u32;
    let hz = clocks.get_vco() / (((q >> 8) & 7) + 1) / (((q >> 12) & 7) + 1);
    Some((pke.divider, hz))
}

/// Whether the clock is one the engine works on.
fn clock_usable(clocks: &bao1x_hal_service::ClockManager) -> bool {
    matches!(clock(clocks), Some((0xff, hz)) if hz <= MAX_HZ)
}

/// The clock registers and measured frequencies, for the log.
#[cfg(feature = "pke-bench")]
pub fn clock_report(clocks: &bao1x_hal_service::ClockManager) -> String {
    match clocks.get_pke() {
        Ok(c) => format!(
            "gate {:#x}, IPCPLLQ {:#x}, pke {:?} MHz, pll1 {:?} MHz, CGUSEC pke bits {:#x}",
            c.divider, c.ipcpllq, c.measured_mhz, c.pll1_mhz, c.cgusec
        ),
        Err(e) => format!("unknown: {e:?}"),
    }
}

/// Little-endian words of a big-endian number, without leading zeros.
fn words(bytes: &[u8]) -> Vec<u32> {
    let mut words: Vec<u32> = bytes
        .rchunks(4)
        .map(|chunk| chunk.iter().fold(0, |word, &byte| word << 8 | byte as u32))
        .collect();
    while words.last() == Some(&0) {
        words.pop();
    }
    words
}

/// RSA-1024 known answer from xous-core's `primordial/src/sce_rsa.rs`: the
/// modulus, d, m and m^d mod n, computed there with Python's `pow`.
fn known_answer_vectors() -> [Vec<u32>; 4] {
    fn hex(hex: &str) -> Vec<u32> {
        let hex: String = hex.split_whitespace().collect();
        hex.as_bytes()
            .rchunks(8)
            .map(|c| u32::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }
    [
        hex(
            "a9d516433f4198f3d8e5a2081adb5e04f1c3460a532a070d08c7ebbc938720ea
             ea97997251670d61e02df16d2e9cd568ec0ad9f6b3888276d7dde8eda59886dab3564e8ae4529f659bc432dd161dbb0b
             9633cea9b40f75eb3fd53bb0379c7841d72ee1ceaaf8ab9cdb873b3b3f316ac517c3223a32aef40269a4d67ae935ab67",
        ),
        hex(
            "126c17e721847717f46e2c5e5eb36f0670473360c956a4bf2835af7f9c2d2b47
             f03c939b8ff2f2c3ac32af9e9d50cbe17ec14a957532189cd59bafb99f9de4fac4bb10546f17aab970c2758f747d0beb
             57fb844da749c4c24739152d1eef9f982861b420f5720d862e894144471f8b1f6937c1c6e1f26692de7c1a46f8d75101",
        ),
        hex(
            "0000000000000000000000000000000000000000000000000000000000007072
             696d6f726469616c20504b4520776972696e67204b41543a205253412d3130323420726177206d5e64206d6f64204e
             7072696d6f726469616c20504b4520776972696e67204b41543a205253412d3130323420726177206d5e64206d6f64204e",
        ),
        hex(
            "9071790ebabe488da201221b434be78de74a45b13fb62e63747818965977ceff
             d8754e287963f849e981d57310c9137a1f96833f04abf0c88ee79a9ada61f6988dc819a3e91c559945343443438c2567
             6cac09ed0b01278bb7b9c9cf67558b0260953ade581c0e924f1df1ca2ae7b17e57f6330e878e7c6a22222ebd7d045296",
        ),
    ]
}

// The mappings are this process's own, and the engine is used by one thread
// at a time, behind a lock.
unsafe impl Send for Pke {}

impl Pke {
    pub fn open() -> Result<Self, Error> {
        let pke = map("pke", reg::HW_PKE_BASE, 4096)?;
        let glb = map("sce_glbsfr", utra::sce_glbsfr::HW_SCE_GLBSFR_BASE, 4096)?;
        let ram = map("sce ram", SCE_RAM, SCE_RAM_LEN)?;
        let mut this = Self {
            pke: CSR::new(pke.as_mut_ptr() as *mut u32),
            glb: CSR::new(glb.as_mut_ptr() as *mut u32),
            ram: ram.as_mut_ptr() as *mut u32,
            words: 0,
            loaded: Vec::new(),
            curves: false,
            aes: None,
            aes_ok: false,
        };
        // The loader turns on every SCE block; check rather than assume.
        let suben = this.glb.r(utra::sce_glbsfr::SFR_SUBEN);
        if suben & (SUBEN_PKE | SUBEN_AES) != SUBEN_PKE | SUBEN_AES {
            this.glb
                .wo(utra::sce_glbsfr::SFR_SUBEN, suben | SUBEN_PKE | SUBEN_AES);
        }
        this.aes = match crate::aes_engine::AesEngine::new(this.ram, glb.as_mut_ptr() as *mut u32) {
            Ok(aes) => Some(aes),
            Err(e) => {
                log::warn!("AES engine: {e}");
                None
            }
        };
        Ok(this)
    }

    /// Opens the engine for use, if its clock is right and it gets a known
    /// answer right. Says in the log why not otherwise.
    pub fn start() -> Option<Self> {
        let clocks = bao1x_hal_service::ClockManager::new();
        if !clock_usable(&clocks) {
            log::warn!("no public-key engine: its clock is {:?}", clock(&clocks));
            return None;
        }
        let mut pke = match Self::open() {
            Ok(pke) => pke,
            Err(e) => {
                log::warn!("no public-key engine: {e:?}");
                return None;
            }
        };
        match pke.known_answer() {
            Ok(true) => {
                pke.aes_ok = pke.aes_known_answers();
                if !pke.aes_ok {
                    log::warn!("AES engine: known answers failed; AES-GCM in software");
                }
                pke.curves = pke.curve_known_answers();
                if !pke.curves {
                    log::warn!("public-key engine: curve known answers failed; ECDSA in software");
                    pke.recover();
                }
                Some(pke)
            }
            other => {
                log::warn!("no public-key engine: known answer {other:?}");
                pke.recover();
                None
            }
        }
    }

    /// Whether the AES engine's counter mode gives the answers of test cases
    /// 14 and 15 in the GCM specification (McGrew and Viega): H for the
    /// all-zero key, and the ciphertext of case 15.
    pub fn aes_known_answers(&mut self) -> bool {
        fn unhex(text: &str) -> Vec<u8> {
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                .collect()
        }
        let h = unhex("dc95c078a2408989ad48a21492842087");
        let key: [u8; 32] =
            unhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
                .try_into()
                .unwrap();
        let mut counter = [0u8; 16];
        counter[..12].copy_from_slice(&unhex("cafebabefacedbaddecaf888"));
        counter[15] = 2;
        let plaintext = unhex(concat!(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72",
            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
        ));
        let ciphertext = unhex(concat!(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa",
            "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad"
        ));
        self.aes_ctr(&[0; 32], &[0; 16], &[0; 16])
            .is_some_and(|out| out[..] == h[..])
            && self
                .aes_ctr(&key, &counter, &plaintext)
                .is_some_and(|out| out[..] == ciphertext[..])
            && self.aes_chunks_follow_on(&key, &counter)
    }

    /// Whether a message longer than the 256 bytes the engine takes at once
    /// gets one unbroken keystream. The known answers above fit in one
    /// piece. Were the counter to start again with each piece, the
    /// keystream would repeat inside a message, which gives the plaintext
    /// away. So three pieces' worth, the last one short, is compared block
    /// by block with what the engine gives for each block's own counter,
    /// asked for alone.
    fn aes_chunks_follow_on(&mut self, key: &[u8; 32], counter: &[u8; 16]) -> bool {
        const LEN: usize = 2 * crate::aes_engine::CHUNK + 40;
        let Some(whole) = self.aes_ctr(key, counter, &[0; LEN]) else {
            return false;
        };
        if whole.len() != LEN {
            return false;
        }
        let start = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
        whole.chunks(16).enumerate().all(|(i, block)| {
            let mut own = *counter;
            own[12..].copy_from_slice(&start.wrapping_add(i as u32).to_be_bytes());
            self.aes_ctr(key, &own, &[0; 16])
                .is_some_and(|alone| alone[..block.len()] == *block)
        })
    }

    /// `data` XORed with the AES-256 keystream from `counter`, GCM's way,
    /// on the AES engine. `None` if there is no AES engine or it failed.
    pub fn aes_ctr(
        &mut self,
        key: &[u8; 32],
        counter: &[u8; 16],
        data: &[u8],
    ) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        match self.aes.as_mut()?.ctr(key, counter, data) {
            Ok(out) => Some(out),
            Err(e) => {
                log::error!("AES engine: {e}");
                self.aes_ok = false;
                self.recover();
                None
            }
        }
    }

    /// Whether (2n + 3) times the base point comes out as 3G on each curve.
    pub fn curve_known_answers(&mut self) -> bool {
        let good = CURVE_CHECKS.iter().all(|check| {
            let Ok((x, y)) = self.ec_mul(check.curve, check.k, check.gx, check.gy) else {
                return false;
            };
            x == check.x && y == check.y
        });
        self.clear();
        good
    }

    /// The base point of P-384 or P-521 times `k`, big-endian: x then y,
    /// big-endian, each as long as the curve's field elements. The SCE's
    /// RAM is zeroed before this returns.
    pub fn base_mul(&mut self, bits: u32, k: &[u8]) -> Option<Vec<u8>> {
        let check = CURVE_CHECKS.iter().find(|check| check.curve.bits == bits)?;
        self.mul(bits, check.gx, check.gy, k)
    }

    /// The point x‖y (big-endian, as `base_mul` gives them) on P-384 or
    /// P-521 times `k`, in the form `base_mul` gives. The engine does not
    /// check that the point is on the curve; the caller does.
    pub fn point_mul(&mut self, bits: u32, point: &[u8], k: &[u8]) -> Option<Vec<u8>> {
        let len = (bits as usize).div_ceil(8);
        if point.len() != 2 * len {
            return None;
        }
        let (x, y) = point.split_at(len);
        self.mul(bits, &words(x), &words(y), k)
    }

    fn mul(&mut self, bits: u32, x: &[u32], y: &[u32], k: &[u8]) -> Option<Vec<u8>> {
        use zeroize::Zeroizing;
        let check = CURVE_CHECKS.iter().find(|check| check.curve.bits == bits)?;
        let curve = check.curve;
        let k = Zeroizing::new(words(k));
        if k.is_empty()
            || k.len() > 2 * curve.words
            || x.len() > curve.coord
            || y.len() > curve.coord
        {
            return None;
        }
        let result = self.ec_mul(curve, &k, x, y);
        self.clear();
        let (x, y) = match result {
            Ok(point) => point,
            Err(e) => {
                log::error!("public-key engine: {e:?}");
                self.recover();
                return None;
            }
        };
        let len = (bits as usize).div_ceil(8);
        let mut out = Vec::with_capacity(2 * len);
        for coordinate in [x, y] {
            let bytes: Vec<u8> = coordinate
                .iter()
                .rev()
                .flat_map(|w| w.to_be_bytes())
                .collect();
            out.extend_from_slice(&bytes[bytes.len() - len..]);
        }
        Some(out)
    }

    /// Whether the engine gets an RSA-1024 private operation right.
    pub fn known_answer(&mut self) -> Result<bool, Error> {
        let [n, d, m, expect] = known_answer_vectors();
        let mut out = vec![0u32; n.len()];
        self.init(&n)?;
        self.exp(&m, &d, &mut out)?;
        self.clear();
        Ok(out == expect)
    }

    /// `base^exponent mod modulus`, all big-endian, the result as long as
    /// the modulus. `None` if the engine cannot take the modulus or failed.
    /// The operands are zeroed in SCE RAM before this returns.
    pub fn mod_exp(
        &mut self,
        modulus: &[u8],
        base: &[u8],
        exponent: &[u8],
    ) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        use zeroize::Zeroizing;
        // The modulus is secret while a key is being made: it is then a
        // candidate prime.
        let n = Zeroizing::new(words(modulus));
        let x = Zeroizing::new(words(base));
        let e = Zeroizing::new(words(exponent));
        if n.is_empty()
            || !modulus.len().is_multiple_of(4)
            || x.len() > n.len()
            || e.is_empty()
            || e.len() > PKB_WORDS
        {
            return None;
        }
        let mut out = Zeroizing::new(vec![0u32; n.len()]);
        let result = if self.loaded == *n {
            Ok(())
        } else {
            self.init(&n)
        }
        .and_then(|()| self.exp(&x, &e, &mut out));
        self.clear();
        if let Err(e) = result {
            log::error!("public-key engine: {e:?}");
            self.recover();
            self.loaded.zeroize();
            return None;
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(modulus.len()));
        bytes.resize(modulus.len() - n.len() * 4, 0);
        for word in out.iter().rev() {
            bytes.extend_from_slice(&word.to_be_bytes());
        }
        Some(bytes)
    }

    /// Replaces the modulus the engine holds with the known answer's, which
    /// is public, and checks that answer. False if the engine got it wrong.
    pub fn forget(&mut self) -> bool {
        self.loaded.zeroize();
        let good = self.known_answer().unwrap_or(false);
        self.clear();
        if !good {
            self.recover();
        }
        good
    }

    /// The SCE's mode, enables and error flags, for the log.
    #[cfg(feature = "pke-bench")]
    pub fn state(&self) -> String {
        format!(
            "SCEMODE {:#x}, SUBEN {:#x}, FRERR {:#x}, OPTLTX {:#x}, OPTMASK {:#x}",
            self.glb.r(utralib::Register::new(0, 0x3)),
            self.glb.r(utra::sce_glbsfr::SFR_SUBEN),
            self.glb.r(utra::sce_glbsfr::SFR_FRERR),
            self.pke.r(reg::SFR_OPTLTX),
            self.pke.r(reg::SFR_OPTMASK),
        )
    }

    fn write(&mut self, at: usize, words: &[u32]) {
        for (i, &w) in words.iter().enumerate() {
            unsafe { self.ram.add(at + i).write_volatile(w) };
        }
    }

    fn zero(&mut self, at: usize, len: usize) {
        for i in 0..len {
            unsafe { self.ram.add(at + i).write_volatile(0) };
        }
    }

    fn read(&self, at: usize, out: &mut [u32]) {
        for (i, w) in out.iter_mut().enumerate() {
            *w = unsafe { self.ram.add(at + i).read_volatile() };
        }
    }

    /// The SCE's error flags.
    pub fn errors(&self) -> u32 {
        self.glb.r(utra::sce_glbsfr::SFR_FRERR)
    }

    /// Every SCE and PKE status register, for the log.
    #[cfg(feature = "pke-bench")]
    pub fn probe(&self) -> String {
        use utra::sce_glbsfr as g;
        format!(
            "glb SRBUSY {:#x} FRDONE {:#x} FRERR {:#x} FFEN {:#x} SUBEN {:#x}; \
             pke CRFUNC {:#x} FR {:#x} SRMFSM {:#x} OPTNW {:#x} MIMMCR {:#x}",
            self.glb.r(g::SFR_SRBUSY),
            self.glb.r(g::SFR_FRDONE),
            self.glb.r(g::SFR_FRERR),
            self.glb.r(g::SFR_FFEN),
            self.glb.r(g::SFR_SUBEN),
            self.pke.r(reg::SFR_CRFUNC),
            self.pke.r(reg::SFR_FR),
            self.pke.r(reg::SFR_SRMFSM),
            self.pke.r(reg::SFR_OPTNW),
            self.pke.r(reg::SFR_MIMMCR),
        )
    }

    /// `SCE_CLR_RESET_RAM`, as xous-core's port does before its first
    /// operation: resets the SCE's cores and clears its settings, which are
    /// then put back as they were, with the PKE enabled. The loader set the
    /// FIFO enables for the random number generator, so they matter.
    ///
    /// This runs before every modulus and every point multiplication, so
    /// what it resets matters. In the published RTL (`sce.sv` in
    /// `baochip/baochip-1x`) the write drives `sceresetn`, which the PKE,
    /// AES, hash and ALU cores, the DMA and these registers take. The TRNG
    /// takes the chip's reset, not this one, so the kernel's settings for
    /// it and its state are left alone.
    pub fn reset_cores(&mut self) -> bool {
        use utra::sce_glbsfr as g;
        self.loaded.zeroize();
        let suben = self.glb.r(g::SFR_SUBEN);
        let ffen = self.glb.r(g::SFR_FFEN);
        self.glb.wo(g::SFR_ARCLR, 0x5a);
        let start = Instant::now();
        let mut reset = true;
        while self.glb.r(g::SFR_SRBUSY) & (1 << 8) != 0 {
            if start.elapsed() > TIMEOUT {
                reset = false;
                break;
            }
        }
        self.glb.wo(utralib::Register::new(0, 0x3), 0);
        self.glb.wo(g::SFR_SUBEN, suben | SUBEN_PKE);
        self.glb.wo(g::SFR_FFEN, ffen);
        reset
    }

    /// Starts an operation and waits for it, as `SCE_PKE_AR` and
    /// `SCE_PKE_DONE` do.
    fn run(&mut self, op: u32) -> Result<(), Error> {
        self.pke.wo(reg::SFR_CRFUNC, op);
        self.pke.wo(reg::SFR_FR, 0xf);
        fence(Ordering::SeqCst);
        self.pke.wo(reg::SFR_AR2, 0x5a);
        fence(Ordering::SeqCst);
        let start = Instant::now();
        while self.pke.r(reg::SFR_FR) & 1 == 0 {
            if start.elapsed() > TIMEOUT {
                return Err(Error::Timeout {
                    op,
                    fr: self.pke.r(reg::SFR_FR),
                    mfsm: self.pke.r(reg::SFR_SRMFSM),
                    glb_err: self.glb.r(utra::sce_glbsfr::SFR_FRERR),
                });
            }
        }
        let fr = self.pke.r(reg::SFR_FR);
        self.pke.wo(reg::SFR_FR, fr | 1);
        match self.errors() {
            0 => Ok(()),
            flags => Err(Error::Engine(flags)),
        }
    }

    /// `bn_mult_mod_EX`: a 6144-bit multiply of zeros with one multiplier,
    /// which Crossbar's SDK runs to clear state the engine keeps between
    /// moduli ("used for accelerator bugs, clearing cache").
    fn flush(&mut self) -> Result<(), Error> {
        self.pke.wo(reg::SFR_OPTNW, 6144);
        self.zero(PIB, 6144 / 32);
        self.pke.wo(reg::SFR_SEGPTR_PTRID_PIB0, 0);
        self.pke.wo(reg::SFR_SEGPTR_PTRID_PIB1, 6144 / 32);
        self.pke.wo(reg::SFR_MIMMCR, MIMMCR_ONE);
        self.pke.wo(reg::SFR_SEGPTR_PTRID_POB, 0);
        self.run(RSA_MOD_MUL)
    }

    /// `bn_init` in advance mode: loads an odd modulus whose length is a
    /// multiple of 256 bits, from 256 to 6144, with its top bit set. The SDK
    /// pads other lengths up to that, so they cost the same as the next one.
    pub fn init(&mut self, n: &[u32]) -> Result<(), Error> {
        let bits = bit_len(n);
        if n.first().map_or(true, |w| w & 1 == 0)
            || bits % 256 != 0
            || !(256..=6144).contains(&bits)
            || n.len() != bits as usize / 32
        {
            return Err(Error::Modulus);
        }
        self.loaded.zeroize();
        // Measured on a Dabao: without a reset, a modulus loaded after a
        // longer one, or after another of the same length, gives wrong
        // results. Going to a longer one works; with a reset every order does.
        if !self.reset_cores() {
            return Err(Error::Reset);
        }
        self.flush()?;
        self.pke.wo(reg::SFR_MIMMCR, MIMMCR_FOUR);
        self.pke.wo(reg::SFR_OPTNW, bits);
        self.pke.wo(reg::SFR_SEGPTR_PTRID_PCON, 0);
        self.write(PCON, n);
        // H = 2^bits follows the modulus, starting on an even word.
        let h = PCON + ((n.len() + 1) & !1);
        self.zero(h, bits as usize / 32);
        self.write(h + bits as usize / 32, &[1, 0]);
        self.run(RSA_INIT)?;
        self.words = n.len();
        // Kept in the buffer just zeroed, when it is long enough.
        self.loaded.extend_from_slice(n);
        Ok(())
    }

    /// `bn_expo_mod_sn`: out = x^e mod n, for the modulus `init` loaded, with
    /// x below it.
    pub fn exp(&mut self, x: &[u32], e: &[u32], out: &mut [u32]) -> Result<(), Error> {
        assert!(x.len() <= self.words && out.len() == self.words && e.len() <= PKB_WORDS);
        self.pke.wo(reg::SFR_OPTEW, bit_len(e));
        self.zero(PIB, PIB_WORDS);
        self.zero(PKB, PKB_WORDS);
        self.zero(POB, POB_WORDS);
        self.write(PIB, x);
        self.pke.wo(reg::SFR_SEGPTR_PTRID_PIB0, 0);
        self.write(PKB, e);
        self.pke.wo(reg::SFR_SEGPTR_PTRID_PKB, 0);
        self.pke.wo(reg::SFR_SEGPTR_PTRID_POB, 0);
        self.run(RSA_MOD_EXP)?;
        self.read(POB, out);
        Ok(())
    }

    /// `pke_init` in the SDK's `pke_curve.c`: loads a curve's prime and its
    /// coefficient a, with H = 2^bits after them.
    pub fn ec_init(&mut self, curve: &Curve, mimmcr: u32) -> Result<(), Error> {
        let w = curve.words;
        self.loaded.zeroize();
        if !self.reset_cores() {
            return Err(Error::Reset);
        }
        self.pke.wo(reg::SFR_MIMMCR, mimmcr);
        self.pke.wo(reg::SFR_OPTNW, curve.bits);
        self.pke.wo(reg::SFR_OPTEW, 0);
        self.pke.wo(reg::SFR_OPTLTX, 0);
        self.zero(PCON, 3 * w + 2);
        self.write(PCON, curve.p);
        self.write(PCON + w, curve.a);
        self.write(
            PCON + 2 * w + curve.bits as usize / 32,
            &[1 << (curve.bits % 32)],
        );
        self.pke.wo(reg::SFR_SEGPTR_PTRID_PCON, 0);
        self.run(EC_INIT)
    }

    /// Copies a point in the engine's own form from the output buffer to
    /// the input buffer, as the SDK's `Ich_TranData` has the SCE do.
    fn ec_feed(&mut self, to: usize, len: usize) {
        let mut point = zeroize::Zeroizing::new(vec![0u32; len]);
        self.read(POB, &mut point);
        self.write(PIB + to, &point);
    }

    /// Loads the affine point (x, y) at the start of the input buffer,
    /// zeroing what a point in the engine's form takes there.
    #[cfg(feature = "pke-bench")]
    pub fn ec_load(&mut self, curve: &Curve, x: &[u32], y: &[u32]) {
        let w = curve.words;
        self.zero(PIB, 3 * w);
        self.write(PIB, x);
        self.write(PIB + w, y);
    }

    /// Runs one curve operation with the given input pointers, output at 0.
    #[cfg(feature = "pke-bench")]
    pub fn ec_op(&mut self, op: u32, pib0: u32, pib1: u32) -> Result<(), Error> {
        self.pke.wo(reg::SFR_OPTLTX, 0);
        self.pke.wo(reg::SFR_SEGPTR_PTRID_PIB0, pib0);
        self.pke.wo(reg::SFR_SEGPTR_PTRID_PIB1, pib1);
        self.pke.wo(reg::SFR_SEGPTR_PTRID_POB, 0);
        self.run(op)
    }

    /// Copies the output buffer's point, in the engine's form, into the
    /// input buffer at word `to`.
    #[cfg(feature = "pke-bench")]
    pub fn ec_keep(&mut self, curve: &Curve, to: usize) {
        self.ec_feed(to, 3 * curve.words);
    }

    /// The affine point in the output buffer.
    #[cfg(feature = "pke-bench")]
    pub fn ec_out(&self, curve: &Curve) -> (Vec<u32>, Vec<u32>) {
        let mut out = (vec![0; curve.coord], vec![0; curve.coord]);
        self.read(POB, &mut out.0);
        self.read(POB + curve.words, &mut out.1);
        out
    }

    /// `ecc_PointMul`: k times the point (x, y), for the curve `ec_init`
    /// loaded. `stop_after` ends early, for bring-up, and the output buffer
    /// is returned as it is.
    pub fn ec_mul(
        &mut self,
        curve: &Curve,
        k: &[u32],
        x: &[u32],
        y: &[u32],
    ) -> Result<(Vec<u32>, Vec<u32>), Error> {
        let w = curve.words;
        // Converting a point into the engine's form converts a, in place,
        // as well: a second conversion without loading the curve again
        // leaves a wrong and doublings come out wrong. One multiplier only;
        // with four the conversions come out wrong.
        self.ec_init(curve, MIMMCR_ZERO)?;
        self.pke.wo(reg::SFR_OPTEW, bit_len(k));
        self.zero(PKB, 2 * w);
        self.write(PKB, k);
        self.zero(PIB, 6 * w);
        self.zero(POB, 3 * w);
        self.write(PIB, x);
        self.write(PIB + w, y);
        self.pke.wo(reg::SFR_OPTLTX, 0);
        self.pke.wo(reg::SFR_SEGPTR_PTRID_PKB, 0);
        self.pke.wo(reg::SFR_SEGPTR_PTRID_PIB0, 0);
        self.pke.wo(reg::SFR_SEGPTR_PTRID_POB, 0);
        self.run(EC_TO_MONTGOMERY_FOR_DOUBLE)?;
        self.ec_feed(0, 3 * w);
        self.run(EC_DOUBLE)?;
        self.ec_feed(3 * w, 3 * w);
        self.pke.wo(reg::SFR_SEGPTR_PTRID_PIB1, 3 * w as u32);
        self.run(EC_MULTIPLY)?;
        self.ec_feed(0, 3 * w);
        self.run(EC_FROM_MONTGOMERY)?;
        let mut out = (vec![0; curve.coord], vec![0; curve.coord]);
        self.read(POB, &mut out.0);
        self.read(POB + w, &mut out.1);
        self.zero(PKB, 2 * w);
        Ok(out)
    }

    /// Zeroes the PKE's segments, from the constants to the end of the
    /// output buffer.
    pub fn clear(&mut self) {
        self.zero(PCON, PKE_END - PCON);
    }

    /// Resets the SCE's cores and zeroes the PKE's RAM from the CPU.
    /// Returns the error flags as they were.
    pub fn recover(&mut self) -> u32 {
        let errors = self.errors();
        if !self.reset_cores() {
            self.aes_ok = false;
            self.curves = false;
            log::error!("SCE reset timed out");
        }
        self.clear();
        errors
    }

    /// The SDK's whole start-up, `sce_Sysinit_Pke`: reset the cores, then
    /// have the hardware zero all of SCE RAM (`SCE_CLR_RAM`). That clears
    /// the RNG buffers too, so it is for the bench only.
    #[cfg(feature = "pke-bench")]
    pub fn sysinit(&mut self) -> bool {
        use utra::sce_glbsfr as g;
        if !self.reset_cores() {
            return false;
        }
        self.glb.wo(g::SFR_ARCLR, 0xa5);
        let start = Instant::now();
        while self.glb.r(g::SFR_SRBUSY) & (1 << 8) != 0 {
            if start.elapsed() > TIMEOUT {
                return false;
            }
        }
        true
    }
}

/// The benchmark: logs each result as `BENCH ...` and ends with
/// `BENCH done`.
#[cfg(feature = "pke-bench")]
pub mod bench {
    use std::time::{Duration, Instant};

    use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
    use crypto_bigint::{BoxedUint, Odd, Resize};

    use super::{Curve, P256, P384, P521, Pke, bit_len, clock_report};

    /// A random number of exactly `bits` bits.
    fn random(bits: usize) -> Vec<u32> {
        let mut bytes = vec![0u8; bits.div_ceil(32) * 4];
        getrandom::getrandom(&mut bytes).expect("no randomness");
        let mut words: Vec<u32> = bytes
            .chunks(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect();
        let top = (bits - 1) % 32;
        let last = words.last_mut().unwrap();
        *last &= if top == 31 { u32::MAX } else { (2 << top) - 1 };
        *last |= 1 << top;
        words
    }

    fn software(n: &BoxedMontyParams, x: &[u32], e: &[u32]) -> Vec<u32> {
        let mut x = x.to_vec();
        x.resize(n.modulus().as_words().len(), 0);
        let x = BoxedMontyForm::new(BoxedUint::from_words(x), n);
        x.pow(&BoxedUint::from_words(e.to_vec()))
            .retrieve()
            .as_words()
            .to_vec()
    }

    fn params(n: &[u32]) -> BoxedMontyParams {
        BoxedMontyParams::new(Odd::new(BoxedUint::from_words(n.to_vec())).unwrap())
    }

    fn median(times: &mut [Duration]) -> Duration {
        times.sort();
        times[times.len() / 2]
    }

    /// The driver's known answer, timed and logged.
    fn known_answer(pke: &mut Pke) -> bool {
        let start = Instant::now();
        let result = pke.known_answer();
        let took = start.elapsed();
        match result {
            Ok(pass) => {
                log::info!(
                    "BENCH known answer rsa1024 m^d mod n: {} in {took:?}",
                    if pass { "pass" } else { "FAIL" }
                );
                pass
            }
            Err(e) => {
                log::info!("BENCH known answer rsa1024: error {e:?}; {}", pke.probe());
                pke.recover();
                false
            }
        }
    }

    /// A 256-bit modulus load, then the known answer, three times. True if
    /// all pass.
    fn trials(pke: &mut Pke, label: &str) -> bool {
        let mut passed = 0;
        for i in 0..3 {
            let mut n = random(256);
            n[0] |= 1;
            let start = Instant::now();
            let small = pke.init(&n);
            log::info!(
                "BENCH {label} try {i}: 256-bit init {small:?} in {:?}; {}",
                start.elapsed(),
                pke.probe()
            );
            if small.is_err() {
                pke.recover();
                continue;
            }
            if known_answer(pke) {
                passed += 1;
            }
        }
        log::info!("BENCH {label}: {passed}/3 passed");
        passed == 3
    }

    /// Times x^e mod n for a random n of `bits` bits and random exponents
    /// of `exp_bits` bits, in hardware and in software, and compares them.
    fn size(pke: &mut Pke, bits: usize, exp_bits: usize, rounds: usize, sw_rounds: usize) {
        let mut n = random(bits);
        n[0] |= 1;
        let start = Instant::now();
        if let Err(e) = pke.init(&n) {
            log::info!("BENCH {bits}: init error {e:?}; {}", pke.probe());
            pke.recover();
            return;
        }
        let init = start.elapsed();
        let p = params(&n);
        let (mut hw, mut sw) = (Vec::new(), Vec::new());
        let mut matched = 0;
        let mut out = vec![0u32; n.len()];
        for round in 0..rounds {
            let x = random(bits - 1);
            let e = random(exp_bits);
            let start = Instant::now();
            if let Err(err) = pke.exp(&x, &e, &mut out) {
                log::info!("BENCH {bits}: exp error {err:?}; {}", pke.probe());
                pke.recover();
                return;
            }
            hw.push(start.elapsed());
            if round < sw_rounds {
                let start = Instant::now();
                let expect = software(&p, &x, &e);
                sw.push(start.elapsed());
                if expect == out {
                    matched += 1;
                } else {
                    log::info!("BENCH {bits}: round {round} MISMATCH");
                }
            }
        }
        let (min, max) = (*hw.iter().min().unwrap(), *hw.iter().max().unwrap());
        let hw_med = median(&mut hw);
        let sw_med = median(&mut sw);
        log::info!(
            "BENCH {bits}-bit modulus, {exp_bits}-bit exponent: init {init:?}; \
             pke median {hw_med:?} ({min:?} to {max:?}, n={rounds}); \
             crypto-bigint median {sw_med:?} (n={}); {:.1}x; {matched}/{} match; FRERR {:#x}",
            sw.len(),
            sw_med.as_secs_f64() / hw_med.as_secs_f64(),
            sw.len(),
            pke.errors(),
        );
    }

    /// Does the time depend on the exponent's length or its bits? Same
    /// modulus and base throughout.
    fn timing(pke: &mut Pke, bits: usize, exp_bits: usize) {
        let mut n = random(bits);
        n[0] |= 1;
        if let Err(e) = pke.init(&n) {
            log::info!("BENCH timing: init error {e:?}");
            pke.recover();
            return;
        }
        let x = random(bits - 1);
        let words = exp_bits / 32;
        let mut sparse = vec![0u32; words];
        sparse[0] = 1;
        sparse[words - 1] = 1 << 31;
        let cases: [(&str, Vec<u32>); 5] = [
            ("random", random(exp_bits)),
            ("random again", random(exp_bits)),
            ("two bits set", sparse),
            ("all bits set", vec![u32::MAX; words]),
            ("random, two-thirds length", random(exp_bits * 2 / 3)),
        ];
        let mut out = vec![0u32; n.len()];
        for (name, e) in cases {
            let mut times = Vec::new();
            for _ in 0..5 {
                let start = Instant::now();
                if pke.exp(&x, &e, &mut out).is_err() {
                    return;
                }
                times.push(start.elapsed());
            }
            let (min, max) = (*times.iter().min().unwrap(), *times.iter().max().unwrap());
            log::info!(
                "BENCH timing {bits}: exponent {name} ({} bits): median {:?} ({min:?} to {max:?})",
                bit_len(&e),
                median(&mut times),
            );
        }
    }

    /// What the software around an RSA private operation costs on the chip.
    fn software_costs(bits: usize) {
        use crypto_bigint::NonZero;
        let time = |name: &str, f: &mut dyn FnMut()| {
            let start = Instant::now();
            f();
            log::info!("BENCH software {bits}: {name}: {:?}", start.elapsed());
        };
        let mut n = random(bits);
        n[0] |= 1;
        let n = BoxedUint::from_words(n);
        let odd = Odd::new(n.clone()).unwrap();
        let nz = NonZero::new(n.clone()).unwrap();
        let x = BoxedUint::from_words(random(bits - 1));
        let y = BoxedUint::from_words(random(bits - 1));
        let e = BoxedUint::from(65537u32);
        let mut p = None;
        time("Montgomery parameters", &mut || {
            p = Some(BoxedMontyParams::new(odd.clone()))
        });
        let p = p.unwrap();
        time("inverse", &mut || {
            let _ = x.invert_mod(&nz);
        });
        time("inverse of 65537", &mut || {
            let _ = e.clone().resize(bits as u32).invert_mod(&nz);
        });
        time("x^65537", &mut || {
            let _ = BoxedMontyForm::new(x.clone(), &p)
                .pow_bounded_exp(&e, 17)
                .retrieve();
        });
        time("multiply", &mut || {
            let _ = x.mul_mod(&y, &nz);
        });
        time("multiply, Montgomery", &mut || {
            let _ = (BoxedMontyForm::new(x.clone(), &p) * BoxedMontyForm::new(y.clone(), &p))
                .retrieve();
        });
    }

    /// Big-endian bytes as little-endian words.
    fn to_words(bytes: &[u8], words: usize) -> Vec<u32> {
        let mut out = super::words(bytes);
        out.resize(words, 0);
        out
    }

    fn to_bytes(words: &[u32], len: usize) -> Vec<u8> {
        let mut words = words.to_vec();
        words.resize(words.len().max(len.div_ceil(4)), 0);
        let all: Vec<u8> = words.iter().rev().flat_map(|w| w.to_be_bytes()).collect();
        all[all.len() - len..].to_vec()
    }

    /// k times the base point in software, and the group order.
    fn soft_base(curve: &Curve, k: &[u32]) -> Option<(Vec<u32>, Vec<u32>)> {
        let len = (curve.bits as usize).div_ceil(8);
        let k = to_bytes(k, len);
        let point = if curve.bits == 256 {
            use p256::elliptic_curve::sec1::ToSec1Point;
            let key = p256::SecretKey::from_slice(&k).ok()?;
            key.public_key().to_sec1_point(false).as_bytes().to_vec()
        } else if curve.bits == 384 {
            use p384::elliptic_curve::sec1::ToSec1Point;
            let key = p384::SecretKey::from_slice(&k).ok()?;
            key.public_key().to_sec1_point(false).as_bytes().to_vec()
        } else {
            use p521::elliptic_curve::sec1::ToSec1Point;
            let key = p521::SecretKey::from_slice(&k).ok()?;
            key.public_key().to_sec1_point(false).as_bytes().to_vec()
        };
        Some((
            to_words(&point[1..1 + len], curve.coord),
            to_words(&point[1 + len..], curve.coord),
        ))
    }

    fn order(curve: &Curve) -> BoxedUint {
        use p384::elliptic_curve::Curve as _;
        if curve.bits == 256 {
            BoxedUint::from_words(p256::NistP256::ORDER.as_ref().to_words())
        } else if curve.bits == 384 {
            BoxedUint::from_words(p384::NistP384::ORDER.as_ref().to_words())
        } else {
            BoxedUint::from_words(p521::NistP521::ORDER.as_ref().to_words())
        }
    }

    /// One exponentiation with a fresh random modulus of `bits` bits, and
    /// whether it matches software.
    fn one(pke: &mut Pke, bits: usize) -> Option<bool> {
        let mut n = random(bits);
        n[0] |= 1;
        let x = random(bits - 1);
        let e = random(bits);
        let mut out = vec![0u32; n.len()];
        if let Err(err) = pke.init(&n).and_then(|()| pke.exp(&x, &e, &mut out)) {
            log::info!("BENCH switch {bits}: error {err:?}");
            pke.recover();
            return None;
        }
        Some(out == software(&params(&n), &x, &e))
    }

    /// Whether a modulus loaded after another, shorter or of the same
    /// length, gives right answers, as key generation needs: it tries many
    /// 1536- and 2048-bit candidates after 3072- and 4096-bit keys.
    fn switching(pke: &mut Pke) {
        let start = Instant::now();
        for _ in 0..10 {
            pke.reset_cores();
        }
        log::info!("BENCH core reset: {:?} each", start.elapsed() / 10);
        for (first, then) in [
            (1536, 2048),
            (1536, 1536),
            (2048, 1536),
            (3072, 1536),
            (4096, 2048),
            (4096, 1024),
        ] {
            for reset in [false, true] {
                let a = one(pke, first);
                if reset {
                    pke.reset_cores();
                }
                let b = one(pke, then);
                let c = one(pke, then);
                log::info!(
                    "BENCH switch {first} then {then}{}: {a:?} {b:?} {c:?}; known answer {:?}",
                    if reset { ", cores reset between" } else { "" },
                    pke.known_answer()
                );
            }
        }
    }

    /// Each step of a point multiplication on its own: into the engine's
    /// form and back, a doubling and an addition.
    fn steps(pke: &mut Pke, curve: &Curve, mimmcr: u32, sysinit: bool) {
        use super::{EC_ADD, EC_DOUBLE, EC_FROM_MONTGOMERY, EC_TO_MONTGOMERY_FOR_DOUBLE as I2M};
        let tag = format!(
            "BENCH {} steps MIMMCR {mimmcr:#x}{}",
            curve.name,
            if sysinit { ", sysinit" } else { "" }
        );
        if sysinit {
            pke.sysinit();
        }
        if let Err(e) = pke.ec_init(curve, mimmcr) {
            log::info!("{tag}: init {e:?}");
            return;
        }
        let w = curve.words as u32;
        let p1 = soft_base(curve, &[1]).unwrap();
        let p2 = soft_base(curve, &[2]).unwrap();
        let p3 = soft_base(curve, &[3]).unwrap();
        let show = |got: &(Vec<u32>, Vec<u32>), want: &(Vec<u32>, Vec<u32>)| {
            if got == want {
                "right".to_string()
            } else {
                format!("wrong: x {:08x?} y {:08x?}", &got.0[..2], &got.1[..2])
            }
        };
        let r = (|| {
            pke.ec_load(curve, &p1.0, &p1.1);
            pke.ec_op(I2M, 0, 0)?;
            pke.ec_keep(curve, 0);
            pke.ec_op(EC_FROM_MONTGOMERY, 0, 0)?;
            let round = pke.ec_out(curve);
            pke.ec_init(curve, mimmcr)?;
            pke.ec_load(curve, &p1.0, &p1.1);
            pke.ec_op(I2M, 0, 0)?;
            pke.ec_keep(curve, 0);
            pke.ec_op(EC_DOUBLE, 0, 0)?;
            pke.ec_keep(curve, 0);
            pke.ec_op(EC_FROM_MONTGOMERY, 0, 0)?;
            let double = pke.ec_out(curve);
            pke.ec_init(curve, mimmcr)?;
            pke.ec_load(curve, &p2.0, &p2.1);
            pke.ec_op(I2M, 0, 0)?;
            pke.ec_keep(curve, 3 * w as usize);
            pke.ec_load(curve, &p1.0, &p1.1);
            pke.ec_op(I2M, 0, 0)?;
            pke.ec_keep(curve, 0);
            pke.ec_op(EC_ADD, 0, 3 * w)?;
            pke.ec_keep(curve, 0);
            pke.ec_op(EC_FROM_MONTGOMERY, 0, 0)?;
            let add = pke.ec_out(curve);
            Ok::<_, super::Error>((round, double, add))
        })();
        match r {
            Ok((round, double, add)) => log::info!(
                "{tag}: round trip {}; double {}; add {}; FRERR {:#x}",
                show(&round, &p1),
                show(&double, &p2),
                show(&add, &p3),
                pke.errors()
            ),
            Err(e) => log::info!("{tag}: {e:?}"),
        }
    }

    /// Point multiplication on the engine for one curve.
    fn curve(pke: &mut Pke, curve: &Curve, mimmcr: u32) -> bool {
        let name = curve.name;
        let tag = format!("BENCH {name} MIMMCR {mimmcr:#x}");
        let start = Instant::now();
        if let Err(e) = pke.ec_init(curve, mimmcr) {
            log::info!("{tag}: init failed: {e:?}");
            return false;
        }
        log::info!(
            "{tag}: init {:?}, FRERR {:#x}",
            start.elapsed(),
            pke.errors()
        );
        let one = [1u32];
        let g = soft_base(curve, &one).expect("the base point");
        let n = order(curve);
        let bits = curve.bits as usize;
        let mul = |pke: &mut Pke, k: &[u32], point: &(Vec<u32>, Vec<u32>)| {
            let start = Instant::now();
            let out = pke.ec_mul(curve, k, &point.0, &point.1);
            (out, start.elapsed())
        };

        // Small multiples, then random scalars of full length.
        let mut good = 0;
        let mut tried = 0;
        let mut scalars: Vec<Vec<u32>> = [2u32, 3, 5, 0xffff].iter().map(|&k| vec![k]).collect();
        for _ in 0..4 {
            scalars.push(random(bits));
        }
        scalars.push(random(200));
        for k in &scalars {
            tried += 1;
            let (out, took) = mul(pke, k, &g);
            let expected = soft_base(curve, k);
            match out {
                Ok(out) if Some(&out) == expected.as_ref() => good += 1,
                Ok(out) => log::info!(
                    "{tag}: {}-bit k: wrong in {took:?}: x {:08x?} for {:08x?}",
                    bit_len(k),
                    &out.0[..2],
                    expected.map(|e| e.0[..2].to_vec())
                ),
                Err(e) => {
                    log::info!("{tag}: {}-bit k: {e:?}", bit_len(k));
                    return false;
                }
            }
        }
        log::info!("{tag}: {good}/{tried} multiples of the base point right");
        if good != tried {
            return false;
        }

        // Times, and whether they depend on the scalar's bits.
        let mut sparse = vec![0u32; bits.div_ceil(32)];
        sparse[0] = 1;
        sparse[(bits - 1) / 32] |= 1 << ((bits - 1) % 32);
        let mut dense = vec![u32::MAX; bits.div_ceil(32)];
        if bits % 32 != 0 {
            *dense.last_mut().unwrap() = (1 << (bits % 32)) - 1;
        }
        for (label, k) in [
            ("random", random(bits)),
            ("two bits set", sparse),
            ("all bits set", dense),
            ("random, 200 bits", random(200)),
            ("random, 64 bits", random(64)),
        ] {
            let mut times: Vec<Duration> = (0..5).map(|_| mul(pke, &k, &g).1).collect();
            times.sort();
            log::info!(
                "{tag}: {label}: median {:?} ({:?} to {:?})",
                times[2],
                times[0],
                times[4]
            );
        }
        let k = random(bits);
        let start = Instant::now();
        let _ = soft_base(curve, &k);
        log::info!("{tag}: software: {:?}", start.elapsed());

        // k + n, one bit longer than the order, and n - k.
        let wide = (bits as u32 + 64).next_multiple_of(64);
        let k = BoxedUint::from_words(random(bits - 2)).resize(wide);
        let n_wide = n.clone().resize(wide);
        let expected = soft_base(curve, &k.as_words()[..bits.div_ceil(32)]);
        let longer = k.wrapping_add(&n_wide);
        let (out, took) = mul(pke, &longer.as_words()[..(bits + 1).div_ceil(32)], &g);
        log::info!(
            "{tag}: k + n, {} bits: {} in {took:?}",
            longer.bit_width(),
            if out.ok() == expected {
                "right"
            } else {
                "wrong"
            }
        );
        let negated = n_wide.wrapping_sub(&k);
        let (out, _) = mul(pke, &negated.as_words()[..bits.div_ceil(32)], &g);
        log::info!(
            "{tag}: n - k: x {}",
            if out.ok().map(|o| o.0) == expected.clone().map(|e| e.0) {
                "the same"
            } else {
                "differs"
            }
        );

        // A point other than the base point: k2 * (k1 * G).
        let k1 = BoxedUint::from_words(random(bits - 2)).resize(wide);
        let k2 = BoxedUint::from_words(random(bits - 2)).resize(wide);
        let product = k1.mul_mod(&k2, &crypto_bigint::NonZero::new(n_wide).unwrap());
        let coord = bits.div_ceil(32);
        let expected = soft_base(curve, &product.as_words()[..coord]);
        let q = mul(pke, &k1.as_words()[..coord], &g).0.ok();
        let out = q.and_then(|q| mul(pke, &k2.as_words()[..coord], &q).0.ok());
        log::info!(
            "{tag}: another point: {}; FRERR {:#x}",
            if out == expected { "right" } else { "wrong" },
            pke.errors()
        );
        true
    }

    pub fn run() {
        log::info!("BENCH start");
        let clocks = bao1x_hal_service::ClockManager::new();
        log::info!(
            "BENCH clocks: fclk {} Hz, hclk {} Hz, vco {} Hz",
            clocks.get_fclk(),
            clocks.get_hclk(),
            clocks.get_vco()
        );
        log::info!("BENCH pke clock as booted: {}", clock_report(&clocks));
        let mut pke = match Pke::open() {
            Ok(pke) => pke,
            Err(e) => {
                log::info!("BENCH cannot open the PKE: {e:?}");
                log::info!("BENCH done");
                return;
            }
        };
        log::info!("BENCH sce: {}", pke.state());
        for bits in [1536, 3072, 4096] {
            software_costs(bits);
        }
        // The clock gate must pass every tick, and PLL1's post-dividers must
        // bring the VCO to 200 MHz or less: see `clock_report`.
        log::info!(
            "BENCH pke clock gate and PLL1 frequency: {:?}",
            super::clock(&clocks)
        );
        if !super::clock_usable(&clocks) {
            log::info!("BENCH the PKE clock is not usable; trying anyway");
        }
        let mut good = trials(&mut pke, "as booted");
        if !good {
            log::info!("BENCH recovering, errors were {:#x}", pke.recover());
            good = trials(&mut pke, "after reset");
        }
        if good {
            // RSA-3072 and RSA-4096 halves, plain and as rsa 0.10 runs them:
            // exponents 128 bits longer, moduli 129 bits longer, which the PKE
            // pads to the next multiple of 256.
            for (bits, exp_bits) in [
                (1536, 1536),
                (1536, 1664),
                (1792, 1664),
                (2048, 2048),
                (2048, 2176),
                (2304, 2176),
            ] {
                size(&mut pke, bits, exp_bits, 5, 3);
            }
            // Whole moduli: public operations, or private ones without CRT.
            for bits in [3072, 4096] {
                size(&mut pke, bits, bits, 3, 1);
            }
            timing(&mut pke, 1536, 1664);
        }
        switching(&mut pke);
        // Point multiplication, with RSA between to see that each leaves
        // the engine fit for the other.
        for sysinit in [false, true] {
            for mimmcr in [0x103, 0x100, 0] {
                for c in [&P256, &P384, &P521] {
                    steps(&mut pke, c, mimmcr, sysinit);
                }
            }
        }
        for mimmcr in [0] {
            for c in [&P256, &P384, &P521] {
                curve(&mut pke, c, mimmcr);
            }
            log::info!(
                "BENCH RSA known answer after curves: {:?}",
                pke.known_answer()
            );
        }
        pke.clear();
        log::info!("BENCH sce after: {}", pke.state());
        log::info!("BENCH done");
    }
}
