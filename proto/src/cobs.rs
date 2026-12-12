//! Consistent Overhead Byte Stuffing.
//!
//! Encoded data contains no zero byte, so zero can delimit frames.

use alloc::vec::Vec;

/// The input was not valid COBS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeError;

/// Encodes `input`. The result has no zero byte and no trailing delimiter.
/// It has room for the delimiter, and is never moved while it is built, so
/// no copy of it is left behind for the caller to miss when zeroing it.
pub fn encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + input.len() / 254 + 3);
    let mut code_index = 0;
    let mut code = 1u8;
    out.push(0);
    for &byte in input {
        if byte == 0 {
            out[code_index] = code;
            code_index = out.len();
            out.push(0);
            code = 1;
        } else {
            out.push(byte);
            code += 1;
            if code == 0xFF {
                out[code_index] = code;
                code_index = out.len();
                out.push(0);
                code = 1;
            }
        }
    }
    out[code_index] = code;
    out
}

/// Decodes `input`, which must not include the trailing delimiter.
pub fn decode(input: &[u8]) -> Result<Vec<u8>, DecodeError> {
    // Zeroed if decoding fails part way; never grows, so never leaves a copy.
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(input.len()));
    let mut i = 0;
    while i < input.len() {
        let code = input[i];
        if code == 0 {
            return Err(DecodeError);
        }
        i += 1;
        let len = usize::from(code) - 1;
        let block = input.get(i..i + len).ok_or(DecodeError)?;
        if block.contains(&0) {
            return Err(DecodeError);
        }
        out.extend_from_slice(block);
        i += len;
        if code != 0xFF && i < input.len() {
            out.push(0);
        }
    }
    Ok(core::mem::take(&mut *out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn round_trip(input: &[u8]) {
        let encoded = encode(input);
        assert!(!encoded.contains(&0), "encoded data contains a zero");
        assert_eq!(decode(&encoded).unwrap(), input);
    }

    #[test]
    fn known_vectors() {
        assert_eq!(encode(&[]), [0x01]);
        assert_eq!(encode(&[0x00]), [0x01, 0x01]);
        assert_eq!(
            encode(&[0x11, 0x22, 0x00, 0x33]),
            [0x03, 0x11, 0x22, 0x02, 0x33]
        );
        assert_eq!(
            encode(&[0x11, 0x00, 0x00, 0x00]),
            [0x02, 0x11, 0x01, 0x01, 0x01]
        );
    }

    #[test]
    fn round_trips() {
        round_trip(&[]);
        round_trip(&[0]);
        round_trip(&[0, 0, 0]);
        round_trip(&[1, 2, 3]);
        round_trip(&[1, 0, 2, 0]);
        for len in [253, 254, 255, 256, 508, 509, 1000] {
            round_trip(&vec![0xAA; len]);
            let mixed: Vec<u8> = (0..len).map(|i| (i % 7) as u8).collect();
            round_trip(&mixed);
        }
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(decode(&[0x00]), Err(DecodeError));
        assert_eq!(decode(&[0x05, 0x01]), Err(DecodeError));
        assert_eq!(decode(&[0x03, 0x01, 0x00]), Err(DecodeError));
    }
}

/// Proofs for Kani (`cargo kani -Z stubbing -p baohsm-proto`), for every
/// input of each length up to four bytes: encoding gives no zero byte and
/// adds exactly one, and decoding any bytes neither panics nor grows them.
///
/// The round trip is left to the tests and to fuzzing. Each length is its own
/// proof, since a length left open makes every buffer's size symbolic; even
/// so, decoding what the encoder made took Kani over 16 GB for one byte,
/// more than a CI runner holds.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// `zeroize`'s barrier is an empty assembly block that keeps the
    /// compiler from dropping the zeroing. It changes no value, and Kani
    /// cannot read assembly, so the proofs run with it removed.
    fn no_barrier<T: ?Sized>(_: &T) {}

    fn encode_any<const N: usize>() {
        let input: [u8; N] = kani::any();
        let encoded = encode(&input);
        assert!(encoded.len() == N + 1);
        assert!(encoded.iter().all(|&byte| byte != 0));
    }

    fn decode_any<const N: usize>() {
        let input: [u8; N] = kani::any();
        if let Ok(decoded) = decode(&input) {
            assert!(decoded.len() <= N);
        }
    }

    macro_rules! proofs {
        ($($len:literal: $encode:ident, $decode:ident;)*) => {
            $(
                #[kani::proof]
                #[kani::unwind(6)]
                fn $encode() {
                    encode_any::<$len>();
                }

                #[kani::proof]
                #[kani::unwind(6)]
                #[kani::stub(zeroize::optimization_barrier, no_barrier)]
                fn $decode() {
                    decode_any::<$len>();
                }
            )*
        };
    }

    proofs! {
        0: encode_0, decode_0;
        1: encode_1, decode_1;
        2: encode_2, decode_2;
        3: encode_3, decode_3;
        4: encode_4, decode_4;
    }
}
