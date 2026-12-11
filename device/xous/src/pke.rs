//! Modular exponentiation on the public-key engine (PKE) in the chip's
//! security engine (SCE), and a benchmark that times it against crypto-bigint.
//!
//! Measurement only, for LAB-272: nothing in the device logic calls this yet.
//! The register sequence follows Crossbar's C SDK, `crossbar-inc/daric-sdk`
//! at `082321b`, `drivers/Src/sce/pke_rsa.c` (`bn_init` in advance mode and
//! `bn_expo_mod_sn`), and xous-core's `primordial/src/sce_rsa.rs`, which
//! found on silicon that the SDK's dummy 6144-bit multiply before each new
//! modulus is needed: without it results come out wrong.
//!
//! This driver does not protect secrets. The engine runs for as many rounds
//! as the exponent has bits, so the time gives away the exponent's length,
//! and the bench measures whether it gives away more. Operands are left in
//! SCE RAM until `clear`.

use std::sync::atomic::{Ordering, fence};
use std::time::{Duration, Instant};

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
const RSA_INIT: u32 = 0x11;
const RSA_MOD_MUL: u32 = 0x12;
const RSA_MOD_EXP: u32 = 0x13;

/// Four modular multipliers in parallel, for moduli of 256 to 6144 bits;
/// and one, for the dummy multiply.
const MIMMCR_FOUR: u32 = 0x103;
const MIMMCR_ONE: u32 = 0x100;

/// The PKE clock enable in the SCE's `SFR_SUBEN`.
const SUBEN_PKE: u32 = 1 << 2;

/// Longer than any operation here should take: a 4096-bit exponentiation
/// in software takes seconds, and the engine should be faster.
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub enum Error {
    Map(&'static str, xous::Error),
    Modulus,
    Timeout {
        op: u32,
        fr: u32,
        mfsm: u32,
        glb_err: u32,
    },
}

pub struct Pke {
    pke: CSR<u32>,
    glb: CSR<u32>,
    ram: *mut u32,
    /// The modulus `init` loaded: its length in words and bits.
    words: usize,
    /// Whether `init` runs the dummy multiply first, as the SDK does.
    pub flush_first: bool,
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

/// The PKE's clock, from the HAL service, which owns the clock registers.
///
/// The PKE runs from PLL1 through a gate, `SFR_CGUFDPKE`, that drops ticks
/// without widening them, so the gate must stay at 0xff and PLL1's two
/// post-dividers, bits 10:8 and 14:12 of `SFR_IPCPLLQ`, each a divisor less
/// one, set the frequency. The engine is good for about 200 MHz. With PLL1
/// undivided at the 2.1 GHz VCO it hangs or returns at random.
pub fn clock_report(clocks: &bao1x_hal_service::ClockManager) -> String {
    match clocks.get_pke() {
        Ok(c) => format!(
            "gate {:#x}, IPCPLLQ {:#x}, pke {:?} MHz, pll1 {:?} MHz, CGUSEC pke bits {:#x}",
            c.divider, c.ipcpllq, c.measured_mhz, c.pll1_mhz, c.cgusec
        ),
        Err(e) => format!("unknown: {e:?}"),
    }
}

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
            flush_first: true,
        };
        // The loader turns on every SCE block; check rather than assume.
        let suben = this.glb.r(utra::sce_glbsfr::SFR_SUBEN);
        if suben & SUBEN_PKE == 0 {
            this.glb.wo(utra::sce_glbsfr::SFR_SUBEN, suben | SUBEN_PKE);
        }
        Ok(this)
    }

    /// The SCE's mode, enables and error flags, for the log.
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
    pub fn reset_cores(&mut self) -> bool {
        use utra::sce_glbsfr as g;
        let suben = self.glb.r(g::SFR_SUBEN);
        let ffen = self.glb.r(g::SFR_FFEN);
        self.glb.wo(g::SFR_ARCLR, 0x5a);
        let start = Instant::now();
        while self.glb.r(g::SFR_SRBUSY) & (1 << 8) != 0 {
            if start.elapsed() > TIMEOUT {
                return false;
            }
        }
        self.glb.wo(utralib::Register::new(0, 0x3), 0);
        self.glb.wo(g::SFR_SUBEN, suben | SUBEN_PKE);
        self.glb.wo(g::SFR_FFEN, ffen);
        true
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
        Ok(())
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
        if self.flush_first {
            self.flush()?;
        }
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

    /// Zeroes the PKE's segments, from the constants to the end of the
    /// output buffer.
    pub fn clear(&mut self) {
        self.zero(PCON, PKE_END - PCON);
    }

    /// Resets the SCE's cores and zeroes the PKE's RAM from the CPU.
    /// Returns the error flags as they were.
    pub fn recover(&mut self) -> u32 {
        let errors = self.errors();
        self.reset_cores();
        self.clear();
        errors
    }

    /// The SDK's whole start-up, `sce_Sysinit_Pke`: reset the cores, then
    /// have the hardware zero all of SCE RAM (`SCE_CLR_RAM`). That clears
    /// the RNG buffers too, so it is for the bench only.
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
pub mod bench {
    use std::time::{Duration, Instant};

    use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
    use crypto_bigint::{BoxedUint, Odd};

    use super::{Pke, bit_len, clock_report};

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

    /// RSA-1024 known answer from xous-core's `primordial/src/sce_rsa.rs`:
    /// m^d mod n, computed there with Python's `pow`.
    fn known_answer(pke: &mut Pke) -> bool {
        fn words(hex: &str) -> Vec<u32> {
            let hex: String = hex.split_whitespace().collect();
            hex.as_bytes()
                .rchunks(8)
                .map(|c| u32::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
                .collect()
        }
        let n = words(
            "a9d516433f4198f3d8e5a2081adb5e04f1c3460a532a070d08c7ebbc938720ea
             ea97997251670d61e02df16d2e9cd568ec0ad9f6b3888276d7dde8eda59886dab3564e8ae4529f659bc432dd161dbb0b
             9633cea9b40f75eb3fd53bb0379c7841d72ee1ceaaf8ab9cdb873b3b3f316ac517c3223a32aef40269a4d67ae935ab67",
        );
        let d = words(
            "126c17e721847717f46e2c5e5eb36f0670473360c956a4bf2835af7f9c2d2b47
             f03c939b8ff2f2c3ac32af9e9d50cbe17ec14a957532189cd59bafb99f9de4fac4bb10546f17aab970c2758f747d0beb
             57fb844da749c4c24739152d1eef9f982861b420f5720d862e894144471f8b1f6937c1c6e1f26692de7c1a46f8d75101",
        );
        let m = words(
            "0000000000000000000000000000000000000000000000000000000000007072
             696d6f726469616c20504b4520776972696e67204b41543a205253412d3130323420726177206d5e64206d6f64204e
             7072696d6f726469616c20504b4520776972696e67204b41543a205253412d3130323420726177206d5e64206d6f64204e",
        );
        let expect = words(
            "9071790ebabe488da201221b434be78de74a45b13fb62e63747818965977ceff
             d8754e287963f849e981d57310c9137a1f96833f04abf0c88ee79a9ada61f6988dc819a3e91c559945343443438c2567
             6cac09ed0b01278bb7b9c9cf67558b0260953ade581c0e924f1df1ca2ae7b17e57f6330e878e7c6a22222ebd7d045296",
        );
        let mut out = vec![0u32; n.len()];
        let start = Instant::now();
        let result = pke.init(&n).and_then(|_| pke.exp(&m, &d, &mut out));
        let took = start.elapsed();
        match result {
            Ok(()) => {
                log::info!(
                    "BENCH known answer rsa1024 m^d mod n: {} in {took:?}",
                    if out == expect { "pass" } else { "FAIL" }
                );
                out == expect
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
        // The clock gate must pass every tick, and PLL1's post-dividers must
        // bring the VCO to 200 MHz or less: see `clock_report`.
        let pll1 = clocks.get_pke().map(|c| {
            let q = c.ipcpllq as u32;
            (
                c.divider,
                clocks.get_vco() / (((q >> 8) & 7) + 1) / (((q >> 12) & 7) + 1),
            )
        });
        log::info!("BENCH pke clock gate and PLL1 frequency from its dividers: {pll1:?}");
        let clock_ok = matches!(pll1, Ok((0xff, hz)) if hz <= 200_000_000);
        if !clock_ok {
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
        pke.clear();
        log::info!("BENCH sce after: {}", pke.state());
        log::info!("BENCH done");
    }
}
