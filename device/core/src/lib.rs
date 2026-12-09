//! Device-side HSM logic.
//!
//! This crate knows nothing about Xous, USB or files. Everything it needs
//! from its surroundings comes through [`Platform`] and, once keys exist,
//! [`KeyStore`]. The same code runs in the workstation emulator, in Xous
//! hosted mode and on the chip.

#![no_std]

extern crate alloc;

mod platform;

use alloc::vec;
use alloc::vec::Vec;

use baohsm_proto::frame;
use baohsm_proto::message::{
    self, ErrorCode, HelloInfo, MAX_RANDOM, Request, Response, StatusInfo, Version,
};

pub use platform::{KeyStore, Platform, PlatformError};

const fn parse_u8(text: &str) -> u8 {
    let bytes = text.as_bytes();
    let mut value = 0u8;
    let mut i = 0;
    while i < bytes.len() {
        value = value * 10 + (bytes[i] - b'0');
        i += 1;
    }
    value
}

/// Version reported to the host, taken from the crate version.
pub const FIRMWARE_VERSION: Version = Version {
    major: parse_u8(env!("CARGO_PKG_VERSION_MAJOR")),
    minor: parse_u8(env!("CARGO_PKG_VERSION_MINOR")),
    patch: parse_u8(env!("CARGO_PKG_VERSION_PATCH")),
};

/// The HSM state machine.
pub struct Hsm<P> {
    platform: P,
}

impl<P: Platform> Hsm<P> {
    pub fn new(platform: P) -> Self {
        Self { platform }
    }

    /// Handles one request.
    pub fn handle(&mut self, request: Request) -> Response {
        match request {
            Request::Hello => Response::Hello(HelloInfo {
                protocol: frame::VERSION,
                firmware: FIRMWARE_VERSION,
                model: self.platform.model().into(),
                serial: self.platform.serial(),
                developer: self.platform.is_developer(),
            }),
            Request::Status => Response::Status(StatusInfo {
                initialized: false,
                logged_in: false,
                objects: 0,
            }),
            Request::GetRandom { len } => {
                if len > MAX_RANDOM {
                    return Response::Error(ErrorCode::InvalidArgument);
                }
                let mut bytes = vec![0u8; usize::from(len)];
                match self.platform.fill_random(&mut bytes) {
                    Ok(()) => Response::Random(bytes),
                    Err(PlatformError) => Response::Error(ErrorCode::Device),
                }
            }
        }
    }

    /// Handles one serialised request and returns the serialised response.
    pub fn handle_bytes(&mut self, request: &[u8]) -> Vec<u8> {
        let response = match message::decode::<Request>(request) {
            Ok(request) => self.handle(request),
            Err(_) => Response::Error(ErrorCode::Malformed),
        };
        // Encoding into a growable buffer does not fail for these types. An
        // empty body is undecodable, so the host reports a device error.
        message::encode(&response).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    struct TestPlatform {
        rng_ok: bool,
    }

    impl Platform for TestPlatform {
        fn model(&self) -> &str {
            "test"
        }
        fn serial(&self) -> String {
            "T0000001".into()
        }
        fn is_developer(&self) -> bool {
            true
        }
        fn fill_random(&mut self, buf: &mut [u8]) -> Result<(), PlatformError> {
            if !self.rng_ok {
                return Err(PlatformError);
            }
            buf.fill(0x5A);
            Ok(())
        }
    }

    fn hsm() -> Hsm<TestPlatform> {
        Hsm::new(TestPlatform { rng_ok: true })
    }

    #[test]
    fn hello_reports_identity() {
        let Response::Hello(info) = hsm().handle(Request::Hello) else {
            panic!("expected a hello response");
        };
        assert_eq!(info.protocol, frame::VERSION);
        assert_eq!(info.firmware, FIRMWARE_VERSION);
        assert_eq!(info.model, "test");
        assert_eq!(info.serial, "T0000001");
        assert!(info.developer);
    }

    #[test]
    fn firmware_version_matches_the_crate() {
        let text = alloc::format!(
            "{}.{}.{}",
            FIRMWARE_VERSION.major,
            FIRMWARE_VERSION.minor,
            FIRMWARE_VERSION.patch
        );
        assert_eq!(text, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn random_respects_the_limit() {
        assert_eq!(
            hsm().handle(Request::GetRandom { len: 4 }),
            Response::Random(vec![0x5A; 4])
        );
        assert_eq!(
            hsm().handle(Request::GetRandom {
                len: MAX_RANDOM + 1
            }),
            Response::Error(ErrorCode::InvalidArgument)
        );
        let mut broken = Hsm::new(TestPlatform { rng_ok: false });
        assert_eq!(
            broken.handle(Request::GetRandom { len: 4 }),
            Response::Error(ErrorCode::Device)
        );
    }

    #[test]
    fn malformed_bytes_get_an_error_response() {
        let reply = hsm().handle_bytes(&[0xFF, 0xFF]);
        assert_eq!(
            message::decode::<Response>(&reply),
            Ok(Response::Error(ErrorCode::Malformed))
        );
    }
}
