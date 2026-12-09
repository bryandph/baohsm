//! The chip's identity and random numbers.

use bao1x_hal_service::trng::Trng;
use baohsm_core::{Platform, PlatformError};
use keystore::Keystore;

pub struct Chip {
    trng: Trng,
    serial: String,
    developer: bool,
}

impl Chip {
    pub fn new(names: &xous_names::XousNames) -> Self {
        let trng = Trng::new(names).expect("no random number generator");
        // The loader passes the board's public serial number in the
        // environment.
        let serial = std::env::var("PUBLIC_SERIAL").unwrap_or_else(|_| "unknown".into());
        // If the keystore cannot say, assume the worse: a developer board,
        // which cannot keep a secret.
        let developer = Keystore::new(names).is_developer().unwrap_or(true);
        Self {
            trng,
            serial,
            developer,
        }
    }
}

impl Platform for Chip {
    fn model(&self) -> &str {
        "Dabao"
    }

    fn serial(&self) -> String {
        self.serial.clone()
    }

    fn is_developer(&self) -> bool {
        self.developer
    }

    fn fill_random(&mut self, buf: &mut [u8]) -> Result<(), PlatformError> {
        self.trng.fill_bytes_via_next(buf);
        Ok(())
    }
}
