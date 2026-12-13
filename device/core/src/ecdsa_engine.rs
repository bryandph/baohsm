//! ECDSA signatures and EC public keys whose point multiplication the
//! platform does, for a chip with a public-key engine.
//!
//! The signature is the one the `ecdsa` crate makes: the same RFC 6979
//! nonce and the same arithmetic modulo the group order, here in software.
//! The engine never sees k. Its multiplication takes a time that depends
//! on the scalar in a way not published (measured in `docs/security.md`,
//! TIMING), so k·G is worked out as k1·G + (k - k1)·G, for a k1 drawn at
//! random for each signature, each share multiplied on the engine and the
//! points added in software. Each share is uniform and unrelated to k.
//! Each goes as k + n or k + 2n, whichever is one bit longer than n, so
//! that its length does not show either. The points that come back must be
//! on the curve, or the signature is made in software.
//!
//! An EC key's public key, d·G, is split the same way, so the engine never
//! sees d either.
//!
//! A point on the curve need not be k times the base point, and two
//! signatures of one digest with the same k but different r give away the
//! key. So every signature is verified against the stored public key before
//! it is returned, with u1·G and u2·Q also worked out on the engine: their
//! scalars are unrelated to k, so a fault that gives a wrong k·G does not
//! also give a sum that matches it.

use alloc::vec::Vec;

use crypto_bigint::{BitOps, BoxedUint, CtSelect};
use ecdsa::{EcdsaCurve, Signature};
use elliptic_curve::bigint::Encoding;
use elliptic_curve::ff::{Field, PrimeField};
use elliptic_curve::group::Curve as _;
use elliptic_curve::ops::{Invert, Reduce};
use elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};
use elliptic_curve::subtle::CtOption;
use elliptic_curve::{
    AffinePoint, CurveArithmetic, FieldBytes, FieldBytesSize, NonZeroScalar, ProjectivePoint,
    Scalar,
};
use rsa::rand_core::TryCryptoRng;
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
pub(crate) fn fixed_length<C: EcdsaCurve + CurveArithmetic>(
    k: &NonZeroScalar<C>,
) -> Zeroizing<Vec<u8>> {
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

/// A random nonzero scalar, the share a nonce is split by. The bits above
/// the group order's are cleared before each draw is tried, so that at most
/// about half are refused: the curves' own generators draw whole bytes, and
/// on P-521 refuse 127 in 128. `None` if `rng` fails.
pub fn random_share<C: EcdsaCurve + CurveArithmetic>(
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> Option<NonZeroScalar<C>> {
    let bits = C::ORDER.as_ref().bit_width_vartime() as usize;
    let mut bytes = Zeroizing::new(FieldBytes::<C>::default());
    let excess = bytes.len() * 8 - bits;
    loop {
        rng.try_fill_bytes(&mut bytes).ok()?;
        bytes[0] &= 0xff >> excess;
        if let Some(share) = NonZeroScalar::<C>::from_repr(*bytes).into_option() {
            return Some(share);
        }
    }
}

/// `k` times the base point as `mask`·G + (`k` - `mask`)·G, each share
/// multiplied by `base_mul` and the points added in software, as an
/// uncompressed SEC1 point. `None` if either multiplication fails, or in
/// the one case in about 2^384 that `mask` is `k`.
pub(crate) fn split_base_point_times<C>(
    k: &NonZeroScalar<C>,
    mask: &NonZeroScalar<C>,
    base_mul: &mut impl FnMut(&[u8]) -> Option<Vec<u8>>,
    on_curve: &impl Fn(&[u8]) -> bool,
) -> Option<Vec<u8>>
where
    C: EcdsaCurve + CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    let rest = NonZeroScalar::<C>::new(*k.as_ref() - *mask.as_ref()).into_option()?;
    let first = base_point_times(mask, base_mul, on_curve)?;
    let second = base_point_times(&rest, base_mul, on_curve)?;
    let sum = ProjectivePoint::<C>::from(affine::<C>(&first[1..])?)
        + ProjectivePoint::<C>::from(affine::<C>(&second[1..])?);
    // The sum is k·G, never the point at infinity, since k is not zero.
    Some(sum.to_affine().to_sec1_point(false).as_bytes().to_vec())
}

/// The public key of `d`, as an uncompressed SEC1 point: `mask`·G +
/// (`d` - `mask`)·G, each share multiplied by `base_mul`, as for a nonce.
/// `None` as for signing.
pub fn public_key<C>(
    d: &NonZeroScalar<C>,
    mask: &NonZeroScalar<C>,
    mut base_mul: impl FnMut(&[u8]) -> Option<Vec<u8>>,
    on_curve: impl Fn(&[u8]) -> bool,
) -> Option<Vec<u8>>
where
    C: EcdsaCurve + CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    split_base_point_times(d, mask, &mut base_mul, &on_curve)
}

/// Why the engine gave no signature.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// The engine did not answer, or answered with something that is not a
    /// point on the curve.
    NoAnswer,
    /// The signature did not verify: the engine got a multiplication wrong.
    Wrong,
}

/// x‖y from the engine as an affine point, if it is one on the curve.
fn affine<C>(xy: &[u8]) -> Option<AffinePoint<C>>
where
    C: CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    let mut sec1 = Vec::with_capacity(1 + xy.len());
    sec1.push(4);
    sec1.extend_from_slice(xy);
    AffinePoint::<C>::from_sec1_bytes(&sec1).ok()
}

/// Whether (r, s) is a signature of the digest scalar `z` under `public`
/// (uncompressed SEC1), with u1·G and u2·Q worked out by the engine and
/// added in software. `None` if the engine gave no point.
fn verify<C>(
    r: &Scalar<C>,
    s: &NonZeroScalar<C>,
    z: &Scalar<C>,
    public: &[u8],
    mul: &mut impl FnMut(Option<&[u8]>, &[u8]) -> Option<Vec<u8>>,
) -> Option<bool>
where
    C: EcdsaCurve + CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    let q = public
        .strip_prefix(&[4])
        .filter(|q| affine::<C>(q).is_some())?;
    let w = *s.invert();
    let u1 = *z * w;
    let u2 = *r * w;
    // u1 is zero only when the digest is; zero times G adds nothing.
    let mut sum = ProjectivePoint::<C>::from(AffinePoint::<C>::default());
    if !bool::from(u1.is_zero()) {
        sum += ProjectivePoint::<C>::from(affine::<C>(&mul(None, &u1.to_repr())?)?);
    }
    sum += ProjectivePoint::<C>::from(affine::<C>(&mul(Some(q), &u2.to_repr())?)?);
    let sum = sum.to_affine().to_sec1_point(false);
    Some(sum.x().is_some_and(|x| x_scalar::<C>(x) == *r))
}

/// Signs `digest` with `d`, as `ecdsa::hazmat::sign_prehashed_rfc6979` does
/// with no added data. `mask` is a random scalar, drawn for this signature
/// alone, that splits the nonce. `mul(None, k)` multiplies the base point
/// by `k` and `mul(Some(point), k)` another point, x‖y; the signature is
/// verified against `public`, uncompressed SEC1. `on_curve` checks an
/// uncompressed SEC1 point.
pub fn sign<C>(
    d: &NonZeroScalar<C>,
    digest: &[u8],
    public: &[u8],
    mask: &NonZeroScalar<C>,
    mut mul: impl FnMut(Option<&[u8]>, &[u8]) -> Option<Vec<u8>>,
    on_curve: impl Fn(&[u8]) -> bool,
) -> Result<Signature<C>, Failure>
where
    C: EcdsaCurve + CurveArithmetic + ecdsa::DigestAlgorithm,
    Scalar<C>: Invert<Output = CtOption<Scalar<C>>>,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    let field = FieldBytes::<C>::default().len();
    let order = C::ORDER;
    let mut kgen =
        rfc6979::KGenerator::<C::Digest, C::Uint>::new(&d.to_repr(), digest, &[], &order);
    let z = digest_scalar::<C>(digest);
    loop {
        let mut k = FieldBytes::<C>::default();
        kgen.fill_next_k(&mut k);
        let Some(k) = NonZeroScalar::<C>::from_repr(k).into_option() else {
            continue;
        };
        let point = split_base_point_times(&k, mask, &mut |k: &[u8]| mul(None, k), &on_curve)
            .ok_or(Failure::NoAnswer)?;
        let r = x_scalar::<C>(&point[1..1 + field]);
        let s = *k.invert() * (z + r * d.as_ref());
        let Ok(signature) = Signature::<C>::from_scalars(r, s) else {
            continue;
        };
        let (r, s) = signature.split_scalars();
        match verify::<C>(&r, &s, &z, public, &mut mul) {
            None => return Err(Failure::NoAnswer),
            Some(false) => return Err(Failure::Wrong),
            Some(true) => {}
        }
        return Ok(if C::NORMALIZE_S {
            signature.normalize_s()
        } else {
            signature
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p384::NistP384;
    use sha2::Digest;

    /// The engine: the base point times a 49-byte scalar, taken modulo n.
    fn base_mul(k: &[u8]) -> Option<Vec<u8>> {
        assert_eq!(k.len(), 49);
        let k = <p384::Scalar as Reduce<p384::U384>>::reduce(&p384::U384::from_be_slice(&k[1..]))
            + p384::Scalar::from(u64::from(k[0])) * shift();
        let point = (p384::ProjectivePoint::GENERATOR * k).to_affine();
        Some(point.to_sec1_point(false).as_bytes()[1..].to_vec())
    }

    /// 2^384 modulo n, the weight of the scalar's top byte.
    fn shift() -> p384::Scalar {
        let mut x = p384::Scalar::ONE;
        for _ in 0..384 {
            x = x.double();
        }
        x
    }

    fn on_curve(point: &[u8]) -> bool {
        p384::PublicKey::from_sec1_bytes(point).is_ok()
    }

    #[test]
    fn the_split_shares_add_up_to_k_times_the_base_point() {
        let scalar = |label: &str, i: u8| {
            let bytes = sha2::Sha384::new()
                .chain_update(label)
                .chain_update([i])
                .finalize();
            p384::NonZeroScalar::try_from(&bytes[..]).unwrap()
        };
        for i in 0..16 {
            let k = scalar("k", i);
            let mask = scalar("mask", i);
            let expected = (p384::ProjectivePoint::GENERATOR * *k)
                .to_affine()
                .to_sec1_point(false);
            let got = split_base_point_times::<NistP384>(&k, &mask, &mut base_mul, &on_curve);
            assert_eq!(got.as_deref(), Some(expected.as_bytes()));
        }
    }

    /// Counts its draws, from SHAKE256 of a label.
    struct Draws(shake::Shake256Reader, usize);

    impl rsa::rand_core::TryRng for Draws {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut bytes = [0; 4];
            self.try_fill_bytes(&mut bytes)?;
            Ok(u32::from_le_bytes(bytes))
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut bytes = [0; 8];
            self.try_fill_bytes(&mut bytes)?;
            Ok(u64::from_le_bytes(bytes))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            use shake::XofReader;
            self.0.read(dst);
            self.1 += 1;
            Ok(())
        }
    }

    impl TryCryptoRng for Draws {}

    #[test]
    fn a_p521_share_takes_few_draws() {
        use shake::{ExtendableOutput, Update};
        let mut rng = Draws(
            shake::Shake256::default().chain(b"shares").finalize_xof(),
            0,
        );
        let shares: Vec<_> = (0..64)
            .map(|_| random_share::<p521::NistP521>(&mut rng).unwrap())
            .collect();
        // Half or more of the draws are kept; whole bytes would keep 1 in 128.
        assert!(rng.1 < 64 * 3, "{} draws", rng.1);
        assert!(shares.windows(2).all(|pair| pair[0] != pair[1]));
    }

    /// The public key is d·G, and neither scalar the engine gets is d.
    #[test]
    fn the_engine_never_sees_the_secret_key() {
        let d = p384::NonZeroScalar::try_from(&sha2::Sha384::digest(b"d")[..]).unwrap();
        let mask = p384::NonZeroScalar::try_from(&sha2::Sha384::digest(b"mask")[..]).unwrap();
        let whole = fixed_length::<NistP384>(&d);
        let mut seen = Vec::new();
        let public = public_key::<NistP384>(
            &d,
            &mask,
            |k| {
                seen.push(k.to_vec());
                base_mul(k)
            },
            on_curve,
        );
        let expected = (p384::ProjectivePoint::GENERATOR * *d)
            .to_affine()
            .to_sec1_point(false);
        assert_eq!(public.as_deref(), Some(expected.as_bytes()));
        assert_eq!(seen.len(), 2);
        assert!(seen.iter().all(|k| k[..] != whole[..]));
    }

    #[test]
    fn a_mask_equal_to_k_is_refused() {
        let k = p384::NonZeroScalar::new(p384::Scalar::from(7u64)).unwrap();
        assert_eq!(
            split_base_point_times::<NistP384>(&k, &k, &mut base_mul, &on_curve),
            None
        );
    }
}
