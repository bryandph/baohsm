//! baohsm on the Baochip-1x: the device logic bound to the Xous keystore,
//! random number generator and USB serial port.
//!
//! Everything that decides anything is in `baohsm-core`, which the emulator
//! runs too. This crate only connects it to the chip.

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

mod keystore;
mod platform;
mod port;

use std::io::BufReader;

use baohsm_core::Hsm;

/// Stack for the thread that does the work. A Xous process starts with 32 KiB,
/// which the public-key code overruns: ML-DSA signing alone keeps several
/// hundred kilobytes of polynomials on the stack.
const STACK_LEN: usize = 768 * 1024;

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("baohsm PID is {}", xous::process::id());

    #[cfg(feature = "usb-log")]
    std::thread::spawn(bring_up);

    let worker = std::thread::Builder::new()
        .name("baohsm".into())
        .stack_size(STACK_LEN)
        .spawn(run)
        .expect("no memory for the worker's stack");
    let result = worker.join();
    // The port has no end, so this is not reached in normal running.
    log::error!("baohsm stopped: {:?}", result);
    trace!("stopped: {:?}", result);
    #[cfg(feature = "usb-log")]
    std::thread::sleep(std::time::Duration::from_secs(300));
    xous::terminate_process(1)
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

    let mut reader = BufReader::new(port.clone());
    let mut writer = port;
    baohsm_core::serve::serial(&mut reader, &mut writer, &mut hsm)
}

/// Lets the protocol run for a while, then puts the log on the USB serial
/// port, prints what the port saw and restarts the chip, which leaves it in
/// the boot loader.
#[cfg(feature = "usb-log")]
fn bring_up() {
    use std::time::Duration;

    std::panic::set_hook(Box::new(|info| {
        if let Ok(mut trace) = TRACE.try_lock() {
            trace.push(format!("panic: {info}"));
        }
    }));
    std::thread::sleep(Duration::from_secs(100));
    let names = xous_names::XousNames::new().unwrap();
    let usb = usb_bao1x::UsbHid::new();
    usb.serial_console_input_injection();
    // Time for the host to open the port.
    for left in (1..=8).rev() {
        log::info!("trace follows in {left} s");
        std::thread::sleep(Duration::from_secs(1));
    }
    let trace = TRACE.lock().map(|trace| trace.clone()).unwrap_or_default();
    log::info!("{} trace lines", trace.len());
    for line in trace.iter().take(200) {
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
