//! Messages exchanged between the host module and the device.

use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize, de::DeserializeOwned};

/// Most random bytes one [`Request::GetRandom`] may ask for.
pub const MAX_RANDOM: u16 = 1024;

/// A request from the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    /// Identify the device and agree on a protocol version.
    Hello,
    /// Report token state.
    Status,
    /// Return `len` bytes from the device's random number generator.
    GetRandom { len: u16 },
}

/// The device's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    Hello(HelloInfo),
    Status(StatusInfo),
    Random(Vec<u8>),
    Error(ErrorCode),
}

/// A three-part version number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
    pub major: u8,
    pub minor: u8,
    pub patch: u8,
}

/// Device identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloInfo {
    /// Protocol version the device speaks.
    pub protocol: u8,
    pub firmware: Version,
    /// Hardware model, such as `Dabao`, or `emulator`.
    pub model: String,
    pub serial: String,
    /// True when the device cannot keep a secret: a developer-mode chip, or
    /// the emulator.
    pub developer: bool,
}

/// Token state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusInfo {
    /// A user PIN has been set.
    pub initialized: bool,
    pub logged_in: bool,
    pub objects: u16,
}

/// Why a request failed. The host module maps these onto `CKR_*` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    /// The request could not be decoded.
    Malformed,
    /// A field was out of range.
    InvalidArgument,
    /// The device hit an internal failure.
    Device,
}

/// A message could not be serialised or parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodecError;

impl core::fmt::Display for CodecError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("message could not be encoded or decoded")
    }
}

#[cfg(feature = "std")]
impl std::error::Error for CodecError {}

/// Serialises a message.
pub fn encode<T: Serialize>(message: &T) -> Result<Vec<u8>, CodecError> {
    postcard::to_allocvec(message).map_err(|_| CodecError)
}

/// Parses a message.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, CodecError> {
    postcard::from_bytes(bytes).map_err(|_| CodecError)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn round_trips() {
        for request in [
            Request::Hello,
            Request::Status,
            Request::GetRandom { len: 32 },
        ] {
            assert_eq!(decode::<Request>(&encode(&request).unwrap()), Ok(request));
        }
        let responses = [
            Response::Hello(HelloInfo {
                protocol: 1,
                firmware: Version {
                    major: 0,
                    minor: 1,
                    patch: 0,
                },
                model: "emulator".into(),
                serial: "EMU00001".into(),
                developer: true,
            }),
            Response::Status(StatusInfo {
                initialized: false,
                logged_in: false,
                objects: 0,
            }),
            Response::Random(vec![1, 2, 3]),
            Response::Error(ErrorCode::InvalidArgument),
        ];
        for response in responses {
            assert_eq!(
                decode::<Response>(&encode(&response).unwrap()),
                Ok(response)
            );
        }
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(decode::<Request>(&[0xFF, 0xFF, 0xFF]), Err(CodecError));
        assert_eq!(decode::<Request>(&[]), Err(CodecError));
    }
}
