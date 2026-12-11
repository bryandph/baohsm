//! ECDSA signatures and EC public keys whose point multiplication the
//! platform does, for a chip with a public-key engine.
//!
//! The signature is the one the `ecdsa` crate makes: the same RFC 6979
//! nonce and the same arithmetic modulo the group order, here in software.
//! Only k times the base point goes to the engine, as k + n or k + 2n,
//! whichever is one bit longer than n, so that the engine's time, which
//! follows the scalar's length, is the same for every k. The point that
//! comes back must be on the curve, or the signature is made in software.

use alloc::vec::Vec;

use crypto_bigint::{BitOps, BoxedUint, CtSelect};
use ecdsa::{EcdsaCurve, Signature};
use elliptic_curve::bigint::Encoding;
use elliptic_curve::ff::PrimeField;
use elliptic_curve::ops::{Invert, Reduce};
use elliptic_curve::subtle::CtOption;
use elliptic_curve::{CurveArithmetic, FieldBytes, NonZeroScalar, Scalar};
use zeroize::Zeroizing;

/// The leftmost bits of a digest as a scalar, as the `ecdsa` crate takes
/// them (`bits2scalar`).
fn digest_scalar<C: EcdsaCurve + CurveArithmetic>(digest: &[u8]) -> Scalar<C> {
    let bits = Scalar::<C>::NUM_BITS;
    let len = bits.div_ceil(8) as usize;
    let bytes = &digest[..digest.len().min(len)];
    let mut uint = C::Uint::from_be_slice_truncated(bytes, bits.next_multiple_of(8));
    if bytes.len() == len {
        uint >>= (bits.next_multiple_of(8) - bits) as usize;
    }
    <Scalar<C> as Reduce<C::Uint>>::reduce(&uint)
}

/// An x-coordinate as a scalar (`bytes2scalar`).
fn x_scalar<C: EcdsaCurve + CurveArithmetic>(x: &[u8]) -> Scalar<C> {
    let bits = Scalar::<C>::NUM_BITS;
    let len = bits.div_ceil(8) as usize;
    let x = &x[..x.len().min(len)];
    <Scalar<C> as Reduce<C::Uint>>::reduce(&C::Uint::from_be_slice_truncated(x, bits))
}

/// k + n or k + 2n, whichever is one bit longer than n, big-endian.
fn fixed_length<C: EcdsaCurve + CurveArithmetic>(k: &NonZeroScalar<C>) -> Zeroizing<Vec<u8>> {
    let bits = C::ORDER.as_ref().bit_width_vartime();
    let width = (bits + 2).next_multiple_of(64);
    let n = C::ORDER.as_ref().to_be_bytes();
    let n = BoxedUint::from_be_slice(n.as_ref(), width).expect("n fits");
    let k = Zeroizing::new(BoxedUint::from_be_slice(&k.to_repr(), width).expect("k fits"));
    let once = Zeroizing::new(k.wrapping_add(&n));
    let twice = Zeroizing::new(once.wrapping_add(&n));
    let chosen = Zeroizing::new(BoxedUint::ct_select(&twice, &once, once.bit(bits)));
    let bytes = Zeroizing::new(chosen.to_be_bytes());
    let len = (bits as usize + 1).div_ceil(8);
    Zeroizing::new(bytes[bytes.len() - len..].to_vec())
}

/// `k` times the base point, worked out by `base_mul`, as an uncompressed
/// SEC1 point. `None` if `base_mul` fails or its point is not on the curve,
/// as `on_curve` judges an uncompressed SEC1 point.
fn base_point_times<C: EcdsaCurve + CurveArithmetic>(
    k: &NonZeroScalar<C>,
    base_mul: &mut impl FnMut(&[u8]) -> Option<Vec<u8>>,
    on_curve: &impl Fn(&[u8]) -> bool,
) -> Option<Vec<u8>> {
    let field = FieldBytes::<C>::default().len();
    let point = base_mul(&fixed_length(k))?;
    if point.len() != 2 * field {
        return None;
    }
    let mut sec1 = Vec::with_capacity(1 + point.len());
    sec1.push(4);
    sec1.extend_from_slice(&point);
    on_curve(&sec1).then_some(sec1)
}

/// The public key of `d`, as an uncompressed SEC1 point, with `base_mul`
/// multiplying the base point; `None` as for signing.
pub fn public_key<C: EcdsaCurve + CurveArithmetic>(
    d: &NonZeroScalar<C>,
    mut base_mul: impl FnMut(&[u8]) -> Option<Vec<u8>>,
    on_curve: impl Fn(&[u8]) -> bool,
) -> Option<Vec<u8>> {
    base_point_times(d, &mut base_mul, &on_curve)
}

/// Signs `digest` with `d`, as `ecdsa::hazmat::sign_prehashed_rfc6979` does
/// with no added data, with `base_mul` multiplying the base point.
/// `on_curve` checks an uncompressed SEC1 point. `None` if `base_mul` fails
/// or returns a point not on the curve.
pub fn sign<C>(
    d: &NonZeroScalar<C>,
    digest: &[u8],
    mut base_mul: impl FnMut(&[u8]) -> Option<Vec<u8>>,
    on_curve: impl Fn(&[u8]) -> bool,
) -> Option<Signature<C>>
where
    C: EcdsaCurve + CurveArithmetic + ecdsa::DigestAlgorithm,
    Scalar<C>: Invert<Output = CtOption<Scalar<C>>>,
{
    let field = FieldBytes::<C>::default().len();
    let order = C::ORDER;
    let mut kgen =
        rfc6979::KGenerator::<C::Digest, C::Uint>::new(&d.to_repr(), digest, &[], &order);
    loop {
        let mut k = FieldBytes::<C>::default();
        kgen.fill_next_k(&mut k);
        let Some(k) = NonZeroScalar::<C>::from_repr(k).into_option() else {
            continue;
        };
        let point = base_point_times(&k, &mut base_mul, &on_curve)?;
        let r = x_scalar::<C>(&point[1..1 + field]);
        let z = digest_scalar::<C>(digest);
        let s = *k.invert() * (z + r * d.as_ref());
        if let Ok(signature) = Signature::from_scalars(r, s) {
            return Some(if C::NORMALIZE_S {
                signature.normalize_s()
            } else {
                signature
            });
        }
    }
}
