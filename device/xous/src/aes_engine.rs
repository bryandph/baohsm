// SPDX-License-Identifier: Apache-2.0
//
// Derived from Crossbar's daric-sdk (drivers/Src/sce/aes.c), Copyright 2024-2026
// CrossBar, Inc., licensed under the Apache License, Version 2.0. Changed for
// baohsm: rewritten in Rust and adapted to the chip; LICENSE.md says more.

//! The SCE's AES engine, after `aes.c` in Crossbar's SDK: AES-256 in GCM's
//! counter mode for the token, and a bench that checks it against the aes
//! crate and times it.
//!
//! The engine takes its key, input and output through SCE RAM, 256 bytes at
//! a time: AKEY at 0x1C00, AIB at 0x1D00, AOB at 0x1E00. The SDK's OPT1,
//! OPT2 and OPT3 are utralib's `SFR_OPT` (mode, key length, first-segment
//! flag), `SFR_OPT1` (blocks less one) and `SFR_OPTLTX` (byte order and
//! counter flags).

use std::sync::atomic::{Ordering, fence};
use std::time::{Duration, Instant};

use utralib::{CSR, utra};

use utra::aes as reg;

#[cfg(feature = "soft-bench")]
const SCE_RAM: usize = utralib::HW_SEG_LKEY_MEM;
#[cfg(feature = "soft-bench")]
const SCE_RAM_LEN: usize = 0x2000;
const AKEY: usize = 0x1c00 / 4;
const AIB: usize = 0x1d00 / 4;
const AOB: usize = 0x1e00 / 4;
/// The end of the AES segments; the RNG's buffers follow.
const AES_END: usize = 0x1f00 / 4;
/// Bytes the engine takes at once.
pub const CHUNK: usize = 256;

#[cfg(feature = "soft-bench")]
const SUBEN_AES: u32 = 1 << 1;

const AF_KS: u32 = 0;
const AF_ENC: u32 = 1;
const AES_256: u32 = 0x02;
#[cfg(feature = "soft-bench")]
pub const MODE_ECB: u32 = 0x00;
pub const MODE_CTR: u32 = 0x20;
const FIRST_SEG: u32 = 0x100;
/// `SFR_OPTLTX`: the key, IV, input and output taken in the CPU's byte
/// order, as the SDK sets with `AES_LITTLE`.
const LTX_NATIVE: u32 = 0xf;
const LTX_CTR_ZERO: u32 = 1 << 5;

const TIMEOUT: Duration = Duration::from_millis(100);

pub struct AesEngine {
    aes: CSR<u32>,
    glb: CSR<u32>,
    ram: *mut u32,
}

fn map(phys: usize, len: usize) -> Result<xous::MemoryRange, String> {
    xous::syscall::map_memory(
        xous::MemoryAddress::new(phys),
        None,
        len,
        xous::MemoryFlags::R | xous::MemoryFlags::W,
    )
    .map_err(|e| format!("map {phys:#x}: {e:?}"))
}

impl AesEngine {
    /// The engine's registers, with SCE RAM as the public-key engine's
    /// driver has mapped it. The AES block must be enabled in `SFR_SUBEN`.
    pub fn new(ram: *mut u32, global: *mut u32) -> Result<Self, String> {
        let aes = map(reg::HW_AES_BASE, 4096)?;
        Ok(Self {
            aes: CSR::new(aes.as_mut_ptr() as *mut u32),
            glb: CSR::new(global),
            ram,
        })
    }

    #[cfg(feature = "soft-bench")]
    pub fn open() -> Result<Self, String> {
        let aes = map(reg::HW_AES_BASE, 4096)?;
        let glb = map(utra::sce_glbsfr::HW_SCE_GLBSFR_BASE, 4096)?;
        let ram = map(SCE_RAM, SCE_RAM_LEN)?;
        let mut glb = CSR::new(glb.as_mut_ptr() as *mut u32);
        let suben = glb.r(utra::sce_glbsfr::SFR_SUBEN);
        log::info!("AES SFR_SUBEN {suben:#x}");
        if suben & SUBEN_AES == 0 {
            glb.wo(utra::sce_glbsfr::SFR_SUBEN, suben | SUBEN_AES);
        }
        Ok(Self {
            aes: CSR::new(aes.as_mut_ptr() as *mut u32),
            glb,
            ram: ram.as_mut_ptr() as *mut u32,
        })
    }

    fn write(&mut self, at: usize, bytes: &[u8]) {
        for (i, word) in bytes.chunks(4).enumerate() {
            let mut w = [0u8; 4];
            w[..word.len()].copy_from_slice(word);
            unsafe { self.ram.add(at + i).write_volatile(u32::from_le_bytes(w)) };
        }
    }

    fn read(&self, at: usize, out: &mut [u8]) {
        for (i, chunk) in out.chunks_mut(4).enumerate() {
            let w = unsafe { self.ram.add(at + i).read_volatile() }.to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
    }

    /// Starts a function and waits for it, as `SCE_AES_AR` and
    /// `SCE_AES_DONE` do.
    fn run(&mut self, func: u32) -> Result<(), String> {
        self.aes.wo(reg::SFR_CRFUNC, func);
        self.aes.wo(reg::SFR_FR, 0xf);
        fence(Ordering::SeqCst);
        self.aes.wo(reg::SFR_AR, 0x5a);
        fence(Ordering::SeqCst);
        let start = Instant::now();
        while self.aes.r(reg::SFR_FR) & 1 == 0 {
            if start.elapsed() > TIMEOUT {
                return Err(format!(
                    "timeout: func {func} FR {:#x} MFSM {:#x}",
                    self.aes.r(reg::SFR_FR),
                    self.aes.r(reg::SFR_SRMFSM)
                ));
            }
        }
        let fr = self.aes.r(reg::SFR_FR);
        self.aes.wo(reg::SFR_FR, fr | 1);
        let errors = self.glb.r(utra::sce_glbsfr::SFR_FRERR);
        if errors != 0 {
            return Err(format!("func {func} SCE error {errors:#x}"));
        }
        Ok(())
    }

    /// Loads an AES-256 key and runs the key schedule.
    pub fn key(&mut self, key: &[u8; 32]) -> Result<(), String> {
        self.aes.wo(reg::SFR_OPTLTX, LTX_NATIVE);
        self.write(AKEY, key);
        self.aes.wo(reg::SFR_OPT, AES_256);
        self.run(AF_KS)
    }

    /// Puts the IV where the SDK puts it, over the key.
    pub fn iv(&mut self, iv: &[u8; 16]) {
        self.write(AKEY, iv);
    }

    /// Encrypts up to 256 bytes, a whole number of blocks, in `mode`.
    /// `first` marks the first chunk of a message in a mode with an IV.
    pub fn chunk(
        &mut self,
        mode: u32,
        first: bool,
        ctr_zero: bool,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<(), String> {
        assert!(input.len() % 16 == 0 && !input.is_empty() && input.len() <= CHUNK);
        let ltx = LTX_NATIVE | if ctr_zero { LTX_CTR_ZERO } else { 0 };
        self.aes.wo(reg::SFR_OPTLTX, ltx);
        self.write(AIB, input);
        let first = if first { FIRST_SEG } else { 0 };
        self.aes.wo(reg::SFR_OPT, first | mode | AES_256);
        self.aes.wo(reg::SFR_OPT1, (input.len() / 16 - 1) as u32);
        self.run(AF_ENC)?;
        self.read(AOB, &mut out[..input.len()]);
        Ok(())
    }

    /// `data` XORed with the keystream of `key` from the counter block
    /// `counter`, whose low 32 bits count up big-endian, as in GCM. The
    /// key, input and output segments are zeroed before this returns.
    pub fn ctr(
        &mut self,
        key: &[u8; 32],
        counter: &[u8; 16],
        data: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        let result = self.ctr_inner(key, counter, data);
        self.clear();
        result
    }

    fn ctr_inner(
        &mut self,
        key: &[u8; 32],
        counter: &[u8; 16],
        data: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        let mut out = zeroize::Zeroizing::new(vec![0u8; data.len().next_multiple_of(16)]);
        if data.is_empty() {
            return Ok(out);
        }
        self.key(key)?;
        self.iv(counter);
        let mut padded = zeroize::Zeroizing::new([0u8; CHUNK]);
        for (i, (chunk, out)) in data.chunks(CHUNK).zip(out.chunks_mut(CHUNK)).enumerate() {
            let len = chunk.len().next_multiple_of(16);
            padded[..chunk.len()].copy_from_slice(chunk);
            padded[chunk.len()..len].fill(0);
            self.chunk(MODE_CTR, i == 0, true, &padded[..len], out)?;
        }
        out.truncate(data.len());
        Ok(out)
    }

    /// Zeroes the key, input and output segments.
    pub fn clear(&mut self) {
        for i in AKEY..AES_END {
            unsafe { self.ram.add(i).write_volatile(0) };
        }
    }
}

#[cfg(feature = "soft-bench")]
pub mod bench {
    use super::*;
    use aes_gcm::aes::Aes256;
    use aes_gcm::aes::cipher::{BlockCipherEncrypt, KeyInit};

    fn soft_ecb(key: &[u8; 32], data: &mut [u8]) {
        let cipher = Aes256::new_from_slice(key).unwrap();
        for block in data.chunks_mut(16) {
            let mut b = aes_gcm::aes::Block::try_from(&*block).unwrap();
            cipher.encrypt_block(&mut b);
            block.copy_from_slice(&b);
        }
    }

    /// The keystream of GCM's counter mode: the counter block, its low 32
    /// bits incremented big-endian, encrypted.
    fn soft_ctr32(key: &[u8; 32], iv: &[u8; 16], len: usize) -> Vec<u8> {
        let mut counter = *iv;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len / 16 {
            out.extend_from_slice(&counter);
            let low = u32::from_be_bytes(counter[12..].try_into().unwrap()).wrapping_add(1);
            counter[12..].copy_from_slice(&low.to_be_bytes());
        }
        soft_ecb(key, &mut out);
        out
    }

    /// The same with all 128 bits incremented.
    fn soft_ctr128(key: &[u8; 32], iv: &[u8; 16], len: usize) -> Vec<u8> {
        let mut counter = u128::from_be_bytes(*iv);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len / 16 {
            out.extend_from_slice(&counter.to_be_bytes());
            counter = counter.wrapping_add(1);
        }
        soft_ecb(key, &mut out);
        out
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn engine_message(
        e: &mut AesEngine,
        mode: u32,
        ctr_zero: bool,
        iv: Option<&[u8; 16]>,
        input: &[u8],
    ) -> Result<Vec<u8>, String> {
        if let Some(iv) = iv {
            e.iv(iv);
        }
        let mut out = vec![0u8; input.len()];
        for (i, (chunk, out)) in input.chunks(CHUNK).zip(out.chunks_mut(CHUNK)).enumerate() {
            e.chunk(mode, i == 0 && iv.is_some(), ctr_zero, chunk, out)?;
        }
        Ok(out)
    }

    fn first_difference(a: &[u8], b: &[u8]) -> String {
        match a.iter().zip(b).position(|(x, y)| x != y) {
            None => "same".into(),
            Some(at) => format!("differ from block {}", at / 16),
        }
    }

    fn checks(e: &mut AesEngine) -> Result<(), String> {
        // FIPS-197 appendix C.3.
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let plain: [u8; 16] = core::array::from_fn(|i| (i as u8) * 0x11);
        e.key(&key)?;
        let mut out = [0u8; 16];
        e.chunk(MODE_ECB, false, false, &plain, &mut out)?;
        log::info!(
            "AES ECB FIPS-197 C.3: {} ({})",
            if hex(&out) == "8ea2b7ca516745bfeafc49904b496089" {
                "right"
            } else {
                "wrong"
            },
            hex(&out)
        );

        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));
        let data: Vec<u8> = (0..12 * 1024).map(|i| (i * 7 + 3) as u8).collect();
        e.key(&key)?;
        let engine = engine_message(e, MODE_ECB, false, None, &data)?;
        let mut soft = data.clone();
        soft_ecb(&key, &mut soft);
        log::info!(
            "AES ECB 12 KiB against software: {}",
            first_difference(&engine, &soft)
        );

        let zeros = vec![0u8; 12 * 1024];
        for (name, iv) in [
            ("counter 2", {
                let mut iv = [0xa5u8; 16];
                iv[12..].copy_from_slice(&2u32.to_be_bytes());
                iv
            }),
            ("low word wraps", {
                let mut iv = [0x3cu8; 16];
                iv[12..].copy_from_slice(&0xffff_fff0u32.to_be_bytes());
                iv
            }),
        ] {
            let ctr32 = soft_ctr32(&key, &iv, zeros.len());
            let ctr128 = soft_ctr128(&key, &iv, zeros.len());
            for ctr_zero in [true, false] {
                e.key(&key)?;
                let engine = engine_message(e, MODE_CTR, ctr_zero, Some(&iv), &zeros)?;
                log::info!(
                    "AES CTR, {name}, CTR_ZERO {ctr_zero}: against 32-bit counter {}, against 128-bit counter {}",
                    first_difference(&engine, &ctr32),
                    first_difference(&engine, &ctr128)
                );
                if engine[..16] != ctr32[..16] {
                    log::info!(
                        "AES CTR first block {} expected {}",
                        hex(&engine[..16]),
                        hex(&ctr32[..16])
                    );
                }
            }
        }
        Ok(())
    }

    fn timing(e: &mut AesEngine) -> Result<(), String> {
        let key = [0x42u8; 32];
        let data = vec![0x5au8; 12 * 1024];
        let start = Instant::now();
        for _ in 0..100 {
            e.key(&key)?;
        }
        log::info!("AES engine key schedule: {:?} each", start.elapsed() / 100);
        e.key(&key)?;
        for (name, mode, iv) in [("ECB", MODE_ECB, None), ("CTR", MODE_CTR, Some([1u8; 16]))] {
            let start = Instant::now();
            for _ in 0..20 {
                core::hint::black_box(engine_message(e, mode, true, iv.as_ref(), &data)?);
            }
            log::info!(
                "AES engine {name} 12 KiB, copies included: {:?} each",
                start.elapsed() / 20
            );
        }
        let mut soft = data.clone();
        let start = Instant::now();
        for _ in 0..20 {
            soft_ecb(&key, &mut soft);
        }
        log::info!("AES software ECB 12 KiB: {:?} each", start.elapsed() / 20);
        Ok(())
    }

    pub fn run() {
        log::info!("AES start");
        let mut e = match AesEngine::open() {
            Ok(e) => e,
            Err(err) => {
                log::info!("AES cannot open the engine: {err}");
                return;
            }
        };
        if let Err(err) = checks(&mut e) {
            log::info!("AES checks failed: {err}");
        }
        if let Err(err) = timing(&mut e) {
            log::info!("AES timing failed: {err}");
        }
        e.clear();
        log::info!("AES done");
    }
}
