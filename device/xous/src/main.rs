//! baohsm on the Baochip-1x: the device logic bound to the Xous keystore,
//! random number generator and USB serial port.
//!
//! Everything that decides anything is in `baohsm-core`, which the emulator
//! runs too. This crate only connects it to the chip.

// The self-test leaves the token and the port alone.
#![cfg_attr(feature = "self-test", allow(dead_code))]

/// Notes kept in memory during bring-up, since the log cannot share the port
/// with the protocol.
#[cfg(feature = "usb-log")]
pub static TRACE: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

#[macro_export]
macro_rules! trace {
    ($($arg:tt)*) => {
        #[cfg(feature = "usb-log")]
        $crate::TRACE.lock().unwrap().push(format!($($arg)*));
    };
}

mod aes_engine;
mod keystore;
mod pke;
mod platform;
mod port;
#[cfg(feature = "soft-bench")]
mod soft_bench;

use baohsm_core::Hsm;

/// Stack for the thread that does the work. A Xous process starts with 32 KiB,
/// which the public-key code overruns: ML-DSA-87 signing uses about 300 KiB.
/// Only the part that is used takes RAM.
const STACK_LEN: usize = 768 * 1024;

/// The most heap the process may use. Xous allows 512 KiB unless asked. An
/// ML-DSA-87 operation takes about 280 KiB of it, and each stored ML-DSA key
/// keeps up to 2.6 KiB of public key in memory. About 1,000 KiB of the chip's
/// RAM is free when the app starts.
const HEAP_LEN: usize = 1024 * 1024;

/// Raises the heap limit. The kernel changes it only when told the current
/// value, which a first call with a wrong one returns.
fn raise_heap_limit() -> usize {
    let limit = xous::Limits::HeapMaximum as usize;
    let current = match xous::rsyscall(xous::SysCall::AdjustProcessLimit(limit, 0, 0)) {
        Ok(xous::Result::Scalar2(_, current)) => current,
        _ => return 0,
    };
    if current >= HEAP_LEN {
        return current;
    }
    match xous::rsyscall(xous::SysCall::AdjustProcessLimit(limit, current, HEAP_LEN)) {
        Ok(xous::Result::Scalar2(_, now)) => now,
        _ => 0,
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("baohsm PID is {}", xous::process::id());
    let heap = raise_heap_limit();
    log::info!("heap limit is {heap} bytes");
    trace!("heap limit {heap}");

    #[cfg(feature = "usb-log")]
    let bring_up = std::thread::Builder::new()
        .stack_size(STACK_LEN)
        .spawn(bring_up)
        .unwrap();
    // The self-test measures memory, so the token is left unloaded for it.
    #[cfg(feature = "self-test")]
    let worker = bring_up;
    #[cfg(all(feature = "usb-log", not(feature = "self-test")))]
    drop(bring_up);

    #[cfg(not(feature = "self-test"))]
    let worker = std::thread::Builder::new()
        .name("baohsm".into())
        .stack_size(STACK_LEN)
        .spawn(run)
        .expect("no memory for the worker's stack");
    #[cfg(not(feature = "self-test"))]
    supervise(&worker);
    let result = worker.join();
    // The port has no end, so this is not reached in normal running.
    log::error!("baohsm stopped: {:?}", result);
    trace!("stopped: {:?}", result);
    #[cfg(feature = "usb-log")]
    std::thread::sleep(std::time::Duration::from_secs(300));
    #[cfg(not(feature = "self-test"))]
    restart();
    xous::terminate_process(1)
}

// Only the worker advances this generation. Odd means busy, even means
// waiting for USB input. Initialise busy so startup is supervised too.
#[cfg(not(feature = "self-test"))]
static PROGRESS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);

#[cfg(not(feature = "self-test"))]
fn supervise(worker: &std::thread::JoinHandle<std::io::Result<()>>) {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    // RSA-4096 key generation already has a one-hour host allowance.
    let mut last = PROGRESS.load(Ordering::Relaxed);
    let mut since = Instant::now();
    while !worker.is_finished() {
        std::thread::sleep(Duration::from_secs(30));
        let now = PROGRESS.load(Ordering::Relaxed);
        if now != last || now % 2 == 0 {
            last = now;
            since = Instant::now();
        } else if since.elapsed() >= Duration::from_secs(2 * 60 * 60) {
            // Recheck before requesting a reset. Never log request bytes.
            if PROGRESS.load(Ordering::Relaxed) == now {
                restart();
            }
            since = Instant::now();
        }
    }
}

#[cfg(not(feature = "self-test"))]
fn restart() {
    if let Ok(names) = xous_names::XousNames::new() {
        if let Ok(service) = susres::Susres::new_without_hook(&names) {
            let _ = service.reboot(true);
        }
    }
}

fn run() -> std::io::Result<()> {
    let names = xous_names::XousNames::new().unwrap();
    let port = port::Port::open();
    trace!("port open");
    let platform = platform::Chip::new(&names);
    let keystore = keystore::ChipKeyStore::new(&names);
    // This reads the token state and every stored key.
    let mut hsm = Hsm::new(platform, keystore);
    log::info!("baohsm ready");
    trace!("ready");

    let mut reader = port.clone();
    let mut writer = port;
    baohsm_core::serve::serial(&mut reader, &mut writer, &mut hsm)
}

/// How much RAM the chip has left, in KiB. Claims single pages of device
/// memory, which the kernel hands out at once and refuses when there is
/// none, then gives them all back.
#[cfg(feature = "self-test")]
pub fn free_ram_kib() -> usize {
    let flags = xous::MemoryFlags::R | xous::MemoryFlags::W | xous::MemoryFlags::DEV;
    let mut pages = Vec::with_capacity(600);
    while pages.len() < 600 {
        match xous::map_memory(None, None, 4096, flags) {
            Ok(page) => pages.push(page),
            Err(_) => break,
        }
    }
    let count = pages.len();
    for page in pages {
        xous::unmap_memory(page).ok();
    }
    count * 4
}

/// Lets the protocol run for a while, then puts the log on the USB serial
/// port, prints what the port saw and restarts the chip, which leaves it in
/// the boot loader.
#[cfg(feature = "usb-log")]
fn bring_up() {
    use std::time::Duration;

    std::panic::set_hook(Box::new(|info| {
        // Logged now as well, since the trace goes out only at the end.
        log::error!("panic: {info}");
        if let Ok(mut trace) = TRACE.try_lock() {
            trace.push(format!("panic: {info}"));
        }
        // A panic may end the process. Hold it here so the trace gets out.
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }));
    #[cfg(not(feature = "self-test"))]
    {
        let wait: u64 = option_env!("BAOHSM_TRACE_SECS")
            .and_then(|s| s.parse().ok())
            .unwrap_or(150);
        std::thread::sleep(Duration::from_secs(wait));
    }
    #[cfg(feature = "self-test")]
    std::thread::sleep(Duration::from_secs(5));
    let names = xous_names::XousNames::new().unwrap();
    let usb = usb_bao1x::UsbHid::new();
    usb.serial_console_input_injection();
    // Time for the host to open the port.
    for left in (1..=8).rev() {
        log::info!("trace follows in {left} s");
        std::thread::sleep(Duration::from_secs(1));
    }
    #[cfg(feature = "pke-bench")]
    pke::bench::run();
    #[cfg(feature = "soft-bench")]
    soft_bench::run();
    #[cfg(feature = "engine-check")]
    engine_check(&names);
    #[cfg(feature = "timing")]
    timing(&names);
    #[cfg(all(
        feature = "self-test",
        not(feature = "pke-bench"),
        not(feature = "soft-bench"),
        not(feature = "engine-check"),
        not(feature = "timing")
    ))]
    self_test(&names);
    let trace = TRACE.lock().map(|trace| trace.clone()).unwrap_or_default();
    log::info!("{} trace lines", trace.len());
    for line in trace.iter().skip(trace.len().saturating_sub(250)) {
        log::info!("{line}");
        std::thread::sleep(Duration::from_millis(5));
    }
    for left in (1..=3).rev() {
        log::info!("restarting in {left} s");
        std::thread::sleep(Duration::from_secs(1));
    }
    susres::Susres::new_without_hook(&names)
        .unwrap()
        .reboot(true)
        .unwrap();
}

/// Compares the chip's engines with software on random inputs and logs what
/// disagreed. The last line says whether everything agreed.
#[cfg(feature = "engine-check")]
fn engine_check(names: &xous_names::XousNames) {
    use baohsm_core::engine_check::{Rounds, run_on};
    use std::time::Instant;

    let rounds = Rounds {
        mod_exp: 6,
        rsa: 4,
        curves: 16,
        aes: 4,
    };
    let mut chip = platform::Chip::new(names);
    let start = Instant::now();
    let report = run_on(&mut chip, rounds, &mut |line| log::info!("{line}"));
    log::info!(
        "engine check {}: {} compared, {} disagreed, {:?}",
        if report.passed() { "passed" } else { "FAILED" },
        report.compared,
        report.disagreed,
        start.elapsed()
    );
}

/// The RISC-V `cycle` counter, read as user code: the system clock, 350 MHz
/// on a Dabao.
#[cfg(feature = "timing")]
struct CycleCsr;

#[cfg(feature = "timing")]
impl baohsm_core::timing::Clock for CycleCsr {
    fn now(&mut self) -> u64 {
        loop {
            let (high, low, again): (u32, u32, u32);
            // SAFETY: reads the counter, which Xous lets user code read.
            unsafe {
                core::arch::asm!(
                    "csrr {0}, cycleh",
                    "csrr {1}, cycle",
                    "csrr {2}, cycleh",
                    out(reg) high,
                    out(reg) low,
                    out(reg) again,
                );
            }
            if high == again {
                return (u64::from(high) << 32) | u64::from(low);
            }
        }
    }
}

/// Measures whether the time the PIN check, signing and decryption take
/// depends on secrets, timed with the cycle counter, and logs each result.
#[cfg(feature = "timing")]
fn timing(names: &xous_names::XousNames) {
    use baohsm_core::timing::{Clock, Rounds, THRESHOLD, run_on};
    use std::time::{Duration, Instant};

    // Timer 0 is not free to map (MemoryInUse), but user code may read the
    // cycle counter.
    let clock: &mut dyn Clock = &mut CycleCsr;
    let (start, wall) = (clock.now(), Instant::now());
    std::thread::sleep(Duration::from_millis(1000));
    let per_us = (clock.now() - start) as f64 / wall.elapsed().as_micros() as f64;
    log::info!("timing: the clock counts {per_us:.1} per microsecond");
    if per_us < 1.0 {
        log::info!("timing: the clock is too coarse");
        return;
    }
    // Each count can be set when building, such as BAOHSM_TIMING_RSA=0 to
    // leave RSA out.
    let count =
        |set: Option<&str>, default: usize| set.and_then(|s| s.parse().ok()).unwrap_or(default);
    let rounds = Rounds {
        pin: count(option_env!("BAOHSM_TIMING_PIN"), 4000),
        aes: count(option_env!("BAOHSM_TIMING_AES"), 4000),
        ecdsa: count(option_env!("BAOHSM_TIMING_ECDSA"), 400),
        nonce: count(option_env!("BAOHSM_TIMING_NONCE"), 4000),
        rsa: count(option_env!("BAOHSM_TIMING_RSA"), 400),
    };
    let mut chip = platform::Chip::new(names);
    let wall = Instant::now();
    let found = run_on(&mut chip, clock, rounds, &mut |line| log::info!("{line}"));
    let leaks = found.iter().filter(|m| m.leaks()).count();
    log::info!(
        "timing {}: {} measured, {} over |t| {THRESHOLD}, {:?}",
        if leaks == 0 {
            "passed"
        } else {
            "FOUND A DIFFERENCE"
        },
        found.len(),
        leaks,
        wall.elapsed()
    );
}

/// Sends a fixed list of requests to the device logic, with keys held in
/// memory so the chip's slots are left alone, and logs each one.
#[cfg(feature = "self-test")]
fn self_test(names: &xous_names::XousNames) {
    use std::time::{Duration, Instant};

    use baohsm_proto::message::{HashAlg, KeyKind, Request, Response, Role, Usage};

    // Exercise the actual keystore service without touching persistent slots.
    // The in-memory keystore below cannot detect a missing firmware patch.
    {
        use baohsm_core::KeyStore;
        let mut store = keystore::ChipKeyStore::new(names);
        let data = b"domain check";
        let token = "baohsm.token-state.v3";
        let other = "baohsm.self-test";
        for (domain, wrong) in [(token, other), (other, token)] {
            let blob = store.wrap(domain, data).unwrap();
            assert_eq!(store.unwrap(domain, &blob).unwrap(), data);
            assert!(store.unwrap(wrong, &blob).is_err());
        }
        log::info!("keystore wrap domains ok");
        // Only read the real token. Never initialise it or try a PIN here.
        let mut device = Hsm::new(platform::Chip::new(names), store);
        if let Response::Hello(info) = device.handle(Request::Hello) {
            log::info!("security check: developer {}", info.developer);
        }
        match device.handle(Request::Status) {
            Response::Status(status) => {
                log::info!("token state readable: initialized {}", status.initialized);
            }
            Response::Error(code) => log::error!("token state unreadable: {code:?}"),
            _ => log::error!("unexpected token status response"),
        }
    }
    let mut hsm = Hsm::new(
        platform::Chip::new(names),
        baohsm_core::MemoryKeyStore::new(),
    );
    // Logs the time a request takes and the RAM left before and after it.
    let mut step = |name: &str, request: Request| -> Response {
        let before = free_ram_kib();
        let start = Instant::now();
        let response = hsm.handle(request);
        let during = free_ram_kib();
        let took = start.elapsed();
        let ok = !matches!(response, Response::Error(_));
        log::info!("{name}: {took:?} ok {ok}, free RAM {before} -> {during} KiB");
        std::thread::sleep(Duration::from_millis(60));
        response
    };
    let sign = Usage {
        sign: true,
        verify: true,
        ..Usage::default()
    };
    step(
        "init token",
        Request::InitToken {
            so_pin: b"so-secret".to_vec(),
            label: "test".into(),
        },
    );
    step(
        "so login",
        Request::Login {
            role: Role::SecurityOfficer,
            pin: b"so-secret".to_vec(),
        },
    );
    step(
        "init pin",
        Request::InitPin {
            pin: b"123456".to_vec(),
        },
    );
    step("logout", Request::Logout);
    step(
        "login",
        Request::Login {
            role: Role::User,
            pin: b"123456".to_vec(),
        },
    );
    let handle = |response: Response| match response {
        Response::Object(info) => info.handle,
        _ => 0,
    };
    for (name, kind, len) in [
        ("P-384", KeyKind::EcP384, 48usize),
        ("P-521", KeyKind::EcP521, 64),
    ] {
        let key = handle(step(
            &format!("{name} key"),
            Request::GenerateKey {
                kind,
                label: name.into(),
                key_id: vec![1],
                usage: sign,
            },
        ));
        step(
            &format!("{name} sign"),
            Request::EcdsaSign {
                handle: key,
                digest: vec![1; len],
            },
        );
    }
    let key = handle(step(
        "Ed25519 key",
        Request::GenerateKey {
            kind: KeyKind::Ed25519,
            label: "Ed25519".into(),
            key_id: vec![1],
            usage: sign,
        },
    ));
    step(
        "Ed25519 sign",
        Request::Ed25519Sign {
            handle: key,
            message: vec![1; 600],
        },
    );
    // Making the key takes about a minute. The ciphertext is not one the
    // key made, so the decryption is refused, but only after the private
    // operation it times.
    let key = handle(step(
        "RSA-3072 key",
        Request::GenerateKey {
            kind: KeyKind::Rsa3072,
            label: "RSA-3072".into(),
            key_id: vec![1],
            usage: Usage {
                decrypt: true,
                ..sign
            },
        },
    ));
    step(
        "RSA-3072 PKCS#1 v1.5 sign",
        Request::RsaPkcs1Sign {
            handle: key,
            data: vec![1; 51],
        },
    );
    step(
        "RSA-3072 PSS sign",
        Request::RsaPssSign {
            handle: key,
            hash: HashAlg::Sha256,
            salt_len: 32,
            digest: vec![1; 32],
        },
    );
    step(
        "RSA-3072 OAEP decrypt (refused)",
        Request::RsaOaepDecrypt {
            handle: key,
            hash: HashAlg::Sha256,
            label: vec![],
            ciphertext: vec![1; 384],
        },
    );
    for round in 0..2u8 {
        for (name, kind) in [
            ("ML-DSA-44", KeyKind::MlDsa44),
            ("ML-DSA-65", KeyKind::MlDsa65),
            ("ML-DSA-87", KeyKind::MlDsa87),
        ] {
            let key = handle(step(
                &format!("{name} key {round}"),
                Request::GenerateKey {
                    kind,
                    label: name.into(),
                    key_id: vec![round],
                    usage: sign,
                },
            ));
            step(
                &format!("{name} sign {round}"),
                Request::MlDsaSign {
                    handle: key,
                    context: vec![],
                    message: vec![round; 600],
                },
            );
        }
    }
    log::info!("self-test done");
}
