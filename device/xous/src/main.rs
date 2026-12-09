//! baohsm on the Baochip-1x: the device logic bound to the Xous keystore,
//! random number generator and USB serial port.
//!
//! Everything that decides anything is in `baohsm-core`, which the emulator
//! runs too. This crate only connects it to the chip.

mod keystore;
mod platform;
mod port;

use std::io::BufReader;

use baohsm_core::Hsm;

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("baohsm PID is {}", xous::process::id());

    let names = xous_names::XousNames::new().unwrap();
    let port = port::Port::open();
    let platform = platform::Chip::new(&names);
    let keystore = keystore::ChipKeyStore::new(&names);
    // This reads the token state and every stored key.
    let mut hsm = Hsm::new(platform, keystore);
    log::info!("baohsm ready");

    let mut reader = BufReader::new(port.clone());
    let mut writer = port;
    let result = baohsm_core::serve::serial(&mut reader, &mut writer, &mut hsm);
    // The port has no end, so this is not reached in normal running.
    log::error!("baohsm stopped: {:?}", result);
    xous::terminate_process(1)
}
