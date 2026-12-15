//! How the device's keys appear as PKCS#11 objects.
//!
//! The device stores one record per key. PKCS#11 wants a key pair to be two
//! objects, so each such record is presented as a private key object and a
//! public key object. A symmetric key is one secret key object.
//!
//! Every key is a token object, private, sensitive and not extractable. A
//! template that asks for a capability the token lacks, such as an
//! extractable key, is refused, so that no caller is told it got something
//! it did not. Key derivation is the exception: `pkcs11-tool` and others ask
//! for it on every EC key by default, so it is accepted and ignored. A
//! template that only asks for weaker protection, such as a key that is not
//! sensitive, is accepted and the key gets the stronger protection anyway;
//! common tools ask for that by default without meaning it. Either way the
//! attributes read back say what the key really is.

use std::mem::size_of;

use baohsm_proto::message::{
    KeyFamily, KeyKind, MAX_KEY_ID_LEN, MAX_OBJECT_LABEL_LEN, ObjectInfo, RSA_PUBLIC_EXPONENT,
    Usage,
};
use cryptoki_sys::*;

/// DER encoding of the named-curve object identifiers.
const OID_P384: &[u8] = &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23];
/// Ed25519's object identifier, 1.3.101.112, which is what this token reports.
const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2B, 0x65, 0x70];
/// The curve name PKCS#11 3.0 also allows for Ed25519, as a DER printable
/// string; some applications send it bare.
const NAME_ED25519: &[u8] = b"\x13\x0cedwards25519";

/// AES key length this token generates, in bytes.
pub const AES_KEY_LEN: CK_ULONG = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Secret,
    Private,
    Public,
}

/// One PKCS#11 object: a device key seen as one class.
pub struct Object {
    pub info: ObjectInfo,
    pub class: Class,
}

/// Whether a device handle has PKCS#11 handles. Each key takes two, so a
/// `CK_OBJECT_HANDLE` of 64 bits has room for any device handle, and one of
/// 32 bits, as on Windows, for those below 2^31. Device handles count up and
/// are never reused, so a token would have to make two billion keys to reach
/// that.
pub fn has_handle(device_handle: u32) -> bool {
    CK_OBJECT_HANDLE::from(device_handle)
        .checked_mul(2)
        .and_then(|base| base.checked_add(1))
        .is_some()
}

/// The largest device handle with PKCS#11 handles.
#[cfg(test)]
// On Windows a `CK_OBJECT_HANDLE` is a `u32` already.
#[allow(clippy::unnecessary_cast)]
pub const MAX_DEVICE_HANDLE: u32 = if CK_OBJECT_HANDLE::BITS > u32::BITS {
    u32::MAX
} else {
    (CK_OBJECT_HANDLE::MAX / 2) as u32
};

/// The PKCS#11 handle for a device key seen as `class`. Device handles start
/// at one, so zero, PKCS#11's invalid handle, is never produced. A device
/// handle without PKCS#11 handles (see [`has_handle`]) is kept from the
/// module by [`plausible`]; here it would be a bug, so it panics rather than
/// wrap round to another key's handle.
pub fn handle(device_handle: u32, class: Class) -> CK_OBJECT_HANDLE {
    let base = CK_OBJECT_HANDLE::from(device_handle)
        .checked_mul(2)
        .expect("a device handle with no PKCS#11 handle");
    if class == Class::Public {
        base.checked_add(1)
            .expect("a device handle with no PKCS#11 handle")
    } else {
        base
    }
}

/// The device handle behind a PKCS#11 handle, and whether the handle names
/// the public half.
// On Windows a `CK_OBJECT_HANDLE` is a `u32` already.
#[allow(clippy::useless_conversion)]
pub fn device_handle(handle: CK_OBJECT_HANDLE) -> Option<(u32, bool)> {
    let device = u32::try_from(handle / 2).ok()?;
    (device != 0).then_some((device, handle % 2 == 1))
}

/// Most keys a device is believed to hold. The token has room for 188.
pub const MAX_OBJECTS: usize = 256;

/// Length of the public part of a key of this kind, in bytes, as the device
/// reports it. `None` for a kind the device no longer reports.
fn public_len(kind: KeyKind) -> Option<usize> {
    match kind {
        KeyKind::Aes256 => Some(0),
        // An uncompressed point: a byte, then two coordinates.
        KeyKind::EcP384 => Some(97),
        KeyKind::EcP521 => Some(133),
        // The encoded public keys of FIPS 204.
        KeyKind::MlDsa44 => Some(1312),
        KeyKind::MlDsa65 => Some(1952),
        KeyKind::MlDsa87 => Some(2592),
        // The modulus, as long as the key.
        KeyKind::Rsa3072 => Some(384),
        KeyKind::Rsa4096 => Some(512),
        KeyKind::Ed25519 => Some(32),
        KeyKind::RetiredEcP256 => None,
    }
}

/// Whether what the device said of an object could be true. The device is
/// not taken on trust: these fields are handed on to the application, and
/// the encodings built from them assume their lengths.
pub fn plausible(info: &ObjectInfo) -> bool {
    info.handle != 0
        && has_handle(info.handle)
        && info.label.len() <= MAX_OBJECT_LABEL_LEN
        && info.key_id.len() <= MAX_KEY_ID_LEN
        && public_len(info.kind) == Some(info.public.len())
}

/// The PKCS#11 objects one device key appears as.
pub fn objects_of(info: ObjectInfo) -> Vec<Object> {
    match info.kind {
        KeyKind::Aes256 => vec![Object {
            info,
            class: Class::Secret,
        }],
        _ => vec![
            Object {
                info: info.clone(),
                class: Class::Private,
            },
            Object {
                info,
                class: Class::Public,
            },
        ],
    }
}

impl Object {
    /// The object a PKCS#11 handle names, given the device key behind it.
    pub fn resolve(info: ObjectInfo, public: bool) -> Option<Self> {
        let class = match (info.kind, public) {
            (KeyKind::Aes256, false) => Class::Secret,
            (KeyKind::Aes256, true) => return None,
            (_, false) => Class::Private,
            (_, true) => Class::Public,
        };
        Some(Self { info, class })
    }

    pub fn handle(&self) -> CK_OBJECT_HANDLE {
        handle(self.info.handle, self.class)
    }
}

/// What reading one attribute gives.
#[derive(Debug, PartialEq, Eq)]
pub enum Value {
    Bytes(Vec<u8>),
    /// The attribute exists but may not leave the token.
    Sensitive,
    /// The object has no such attribute.
    Absent,
}

fn boolean(value: bool) -> Value {
    Value::Bytes(vec![if value { CK_TRUE } else { CK_FALSE }])
}

fn number(value: CK_ULONG) -> Value {
    Value::Bytes(value.to_ne_bytes().to_vec())
}

fn curve_oid(kind: KeyKind) -> Option<&'static [u8]> {
    match kind {
        KeyKind::EcP384 => Some(OID_P384),
        KeyKind::EcP521 => Some(OID_P521),
        KeyKind::Ed25519 => Some(OID_ED25519),
        _ => None,
    }
}

/// Whether a `CKA_EC_PARAMS` value names Ed25519, in any of the ways
/// PKCS#11 allows.
fn is_ed25519(params: &[u8]) -> bool {
    params == OID_ED25519 || params == NAME_ED25519 || params == &NAME_ED25519[2..]
}

/// The public exponent as PKCS#11 gives it: big-endian, without leading
/// zeros.
fn public_exponent() -> Vec<u8> {
    let bytes = RSA_PUBLIC_EXPONENT.to_be_bytes();
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    bytes[start..].to_vec()
}

fn parameter_set(kind: KeyKind) -> Option<CK_ULONG> {
    match kind {
        KeyKind::MlDsa44 => Some(CKP_ML_DSA_44),
        KeyKind::MlDsa65 => Some(CKP_ML_DSA_65),
        KeyKind::MlDsa87 => Some(CKP_ML_DSA_87),
        _ => None,
    }
}

/// The ML-DSA variant a `CKA_PARAMETER_SET` value names.
fn kind_from_parameter_set(set: CK_ULONG) -> Result<KeyKind, CK_RV> {
    match set {
        CKP_ML_DSA_44 => Ok(KeyKind::MlDsa44),
        CKP_ML_DSA_65 => Ok(KeyKind::MlDsa65),
        CKP_ML_DSA_87 => Ok(KeyKind::MlDsa87),
        _ => Err(CKR_ATTRIBUTE_VALUE_INVALID),
    }
}

/// The curve a `CKA_EC_PARAMS` value names. P-256 is no longer supported.
pub fn curve_from_params(params: &[u8]) -> Result<KeyKind, CK_RV> {
    match params {
        OID_P384 => Ok(KeyKind::EcP384),
        OID_P521 => Ok(KeyKind::EcP521),
        _ => Err(CKR_CURVE_NOT_SUPPORTED),
    }
}

/// `CKA_EC_POINT` is the point wrapped in a DER octet string. A length under
/// 128 fits in one byte. A P-521 point is 133 bytes, which takes the long
/// form: a byte saying one length byte follows, then the length.
fn ec_point(point: &[u8]) -> Value {
    let mut der = Vec::with_capacity(point.len() + 3);
    der.push(0x04);
    if point.len() >= 0x80 {
        der.push(0x81);
    }
    der.push(point.len() as u8);
    der.extend_from_slice(point);
    Value::Bytes(der)
}

impl Object {
    /// Reads one attribute.
    pub fn attribute(&self, kind: CK_ATTRIBUTE_TYPE) -> Value {
        let info = &self.info;
        let usage = info.usage;
        let (secret, private, public) = (
            self.class == Class::Secret,
            self.class == Class::Private,
            self.class == Class::Public,
        );
        let family = info.kind.family();
        let (elliptic, lattice) = (family == KeyFamily::Ec, family == KeyFamily::MlDsa);
        let (rsa, edwards) = (family == KeyFamily::Rsa, family == KeyFamily::Ed25519);
        match kind {
            CKA_CLASS => number(match self.class {
                Class::Secret => CKO_SECRET_KEY,
                Class::Private => CKO_PRIVATE_KEY,
                Class::Public => CKO_PUBLIC_KEY,
            }),
            // The device does not report keys of a retired kind.
            CKA_KEY_TYPE => number(match family {
                KeyFamily::Aes => CKK_AES,
                KeyFamily::Ec | KeyFamily::Retired => CKK_EC,
                KeyFamily::MlDsa => CKK_ML_DSA,
                KeyFamily::Rsa => CKK_RSA,
                KeyFamily::Ed25519 => CKK_EC_EDWARDS,
            }),
            CKA_KEY_GEN_MECHANISM => number(match family {
                KeyFamily::Aes => CKM_AES_KEY_GEN,
                KeyFamily::Ec | KeyFamily::Retired => CKM_EC_KEY_PAIR_GEN,
                KeyFamily::MlDsa => CKM_ML_DSA_KEY_PAIR_GEN,
                KeyFamily::Rsa => CKM_RSA_PKCS_KEY_PAIR_GEN,
                KeyFamily::Ed25519 => CKM_EC_EDWARDS_KEY_PAIR_GEN,
            }),
            CKA_LABEL => Value::Bytes(info.label.as_bytes().to_vec()),
            CKA_ID => Value::Bytes(info.key_id.clone()),
            // Every object lives on the token and is hidden until the user
            // logs in, the public half included.
            CKA_TOKEN | CKA_PRIVATE | CKA_LOCAL => boolean(true),
            CKA_MODIFIABLE | CKA_COPYABLE | CKA_DERIVE => boolean(false),
            // A pair is destroyed through its private key.
            CKA_DESTROYABLE => boolean(!public),

            CKA_SENSITIVE | CKA_ALWAYS_SENSITIVE | CKA_NEVER_EXTRACTABLE if !public => {
                boolean(true)
            }
            CKA_EXTRACTABLE | CKA_WRAP_WITH_TRUSTED if !public => boolean(false),
            CKA_VALUE if !public => Value::Sensitive,
            // The value of an ML-DSA public key object is the public key.
            CKA_VALUE if lattice => Value::Bytes(info.public.clone()),
            CKA_SEED if private && lattice => Value::Sensitive,
            CKA_PARAMETER_SET if lattice => parameter_set(info.kind).map_or(Value::Absent, number),

            // An RSA key pair encrypts with its public half and decrypts
            // with its private one.
            CKA_ENCRYPT if !private => boolean((secret || rsa) && usage.encrypt),
            CKA_WRAP if !private => boolean(secret && usage.wrap),
            CKA_VERIFY if !private => boolean(public && usage.verify),
            CKA_DECRYPT if !public => boolean((secret || rsa) && usage.decrypt),
            CKA_UNWRAP if !public => boolean(secret && usage.unwrap),
            CKA_SIGN if !public => boolean(private && usage.sign),
            CKA_SIGN_RECOVER | CKA_ALWAYS_AUTHENTICATE if private => boolean(false),
            CKA_VERIFY_RECOVER if public => boolean(false),
            CKA_TRUSTED if !private => boolean(false),

            CKA_VALUE_LEN if secret => number(AES_KEY_LEN),
            CKA_EC_PARAMS if elliptic || edwards => {
                curve_oid(info.kind).map_or(Value::Absent, |oid| Value::Bytes(oid.to_vec()))
            }
            CKA_EC_POINT if public && (elliptic || edwards) => ec_point(&info.public),

            // Both halves of an RSA pair show the public values.
            CKA_MODULUS if rsa => Value::Bytes(info.public.clone()),
            CKA_MODULUS_BITS if rsa => info
                .kind
                .rsa_bits()
                .map_or(Value::Absent, |bits| number(bits as CK_ULONG)),
            CKA_PUBLIC_EXPONENT if rsa => Value::Bytes(public_exponent()),
            CKA_PRIVATE_EXPONENT | CKA_PRIME_1 | CKA_PRIME_2 | CKA_EXPONENT_1 | CKA_EXPONENT_2
            | CKA_COEFFICIENT
                if private && rsa =>
            {
                Value::Sensitive
            }
            _ => Value::Absent,
        }
    }

    /// Whether the object has every attribute in a search template.
    pub fn matches(&self, template: &[(CK_ATTRIBUTE_TYPE, &[u8])]) -> bool {
        template.iter().all(
            |&(kind, wanted)| matches!(self.attribute(kind), Value::Bytes(have) if have == wanted),
        )
    }
}

/// Borrows a template the caller passed as type and value pairs.
pub unsafe fn template<'a>(
    attributes: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
) -> Result<Vec<(CK_ATTRIBUTE_TYPE, &'a [u8])>, CK_RV> {
    // SAFETY: the caller passes `count` attributes, each with a value of the
    // length it states.
    let attributes = unsafe { crate::caller_items(attributes, count)? };
    attributes
        .iter()
        .map(|attribute| {
            // SAFETY: as above.
            let value =
                unsafe { crate::caller_items(attribute.pValue.cast::<u8>(), attribute.ulValueLen) }
                    .map_err(|_| CKR_ATTRIBUTE_VALUE_INVALID)?;
            Ok((attribute.type_, value))
        })
        .collect()
}

/// What a key generation template asks for.
#[derive(Debug, Default)]
pub struct Spec {
    pub token: Option<bool>,
    pub key_type: Option<CK_ULONG>,
    pub label: Option<String>,
    pub key_id: Option<Vec<u8>>,
    pub encrypt: Option<bool>,
    pub decrypt: Option<bool>,
    pub sign: Option<bool>,
    pub verify: Option<bool>,
    pub wrap: Option<bool>,
    pub unwrap: Option<bool>,
    pub value_len: Option<CK_ULONG>,
    pub ec_params: Option<Vec<u8>>,
    pub parameter_set: Option<CK_ULONG>,
    pub modulus_bits: Option<CK_ULONG>,
    pub public_exponent: Option<Vec<u8>>,
}

fn read_bool(value: &[u8]) -> Result<bool, CK_RV> {
    match value {
        [byte] => Ok(*byte != CK_FALSE),
        _ => Err(CKR_ATTRIBUTE_VALUE_INVALID),
    }
}

fn read_number(value: &[u8]) -> Result<CK_ULONG, CK_RV> {
    let bytes: [u8; size_of::<CK_ULONG>()] =
        value.try_into().map_err(|_| CKR_ATTRIBUTE_VALUE_INVALID)?;
    Ok(CK_ULONG::from_ne_bytes(bytes))
}

/// Accepts a boolean attribute only if it asks for what the token does
/// anyway.
fn fixed(value: &[u8], always: bool) -> Result<(), CK_RV> {
    if read_bool(value)? == always {
        Ok(())
    } else {
        Err(CKR_ATTRIBUTE_VALUE_INVALID)
    }
}

impl Spec {
    /// Reads a generation template for an object of `class`.
    pub fn parse(template: &[(CK_ATTRIBUTE_TYPE, &[u8])], class: Class) -> Result<Self, CK_RV> {
        Self::parse_inner(template, class).inspect_err(|code| {
            // Which attribute a caller's template tripped over is hard to
            // find from the return code alone.
            if std::env::var_os("BAOHSM_DEBUG").is_some() {
                eprintln!("baohsm: {class:?} key template refused with {code:#x}:");
                for (kind, value) in template {
                    eprintln!("baohsm:   attribute {kind:#x} = {value:02x?}");
                }
            }
        })
    }

    fn parse_inner(template: &[(CK_ATTRIBUTE_TYPE, &[u8])], class: Class) -> Result<Self, CK_RV> {
        let mut spec = Self::default();
        let public = class == Class::Public;
        for &(kind, value) in template {
            match kind {
                CKA_CLASS => {
                    let expected = match class {
                        Class::Secret => CKO_SECRET_KEY,
                        Class::Private => CKO_PRIVATE_KEY,
                        Class::Public => CKO_PUBLIC_KEY,
                    };
                    if read_number(value)? != expected {
                        return Err(CKR_TEMPLATE_INCONSISTENT);
                    }
                }
                CKA_KEY_TYPE => spec.key_type = Some(read_number(value)?),
                CKA_TOKEN => spec.token = Some(read_bool(value)?),
                CKA_LABEL => {
                    let label =
                        std::str::from_utf8(value).map_err(|_| CKR_ATTRIBUTE_VALUE_INVALID)?;
                    spec.label = Some(label.into());
                }
                CKA_ID => spec.key_id = Some(value.to_vec()),
                CKA_ENCRYPT => spec.encrypt = Some(read_bool(value)?),
                CKA_DECRYPT => spec.decrypt = Some(read_bool(value)?),
                CKA_SIGN => spec.sign = Some(read_bool(value)?),
                CKA_VERIFY => spec.verify = Some(read_bool(value)?),
                CKA_WRAP => spec.wrap = Some(read_bool(value)?),
                CKA_UNWRAP => spec.unwrap = Some(read_bool(value)?),
                CKA_VALUE_LEN => spec.value_len = Some(read_number(value)?),
                CKA_EC_PARAMS => spec.ec_params = Some(value.to_vec()),
                CKA_PARAMETER_SET => spec.parameter_set = Some(read_number(value)?),
                CKA_MODULUS_BITS => spec.modulus_bits = Some(read_number(value)?),
                CKA_PUBLIC_EXPONENT => spec.public_exponent = Some(value.to_vec()),

                // Asking for less protection than the token gives is allowed.
                // See the module comment.
                CKA_PRIVATE => drop(read_bool(value)?),
                CKA_SENSITIVE if !public => drop(read_bool(value)?),
                CKA_EXTRACTABLE if !public => fixed(value, false)?,
                CKA_MODIFIABLE | CKA_COPYABLE => fixed(value, false)?,
                // Asked for by default; the key cannot derive and reads back
                // as such.
                CKA_DERIVE => drop(read_bool(value)?),
                CKA_SIGN_RECOVER | CKA_VERIFY_RECOVER | CKA_ALWAYS_AUTHENTICATE => {
                    fixed(value, false)?
                }
                CKA_DESTROYABLE => fixed(value, true)?,
                _ => return Err(CKR_ATTRIBUTE_TYPE_INVALID),
            }
        }
        // PKCS#11 makes session objects the default. This token only has
        // token objects, so the caller has to ask for one.
        match spec.token {
            Some(true) => {}
            Some(false) => return Err(CKR_ATTRIBUTE_VALUE_INVALID),
            None if public => {}
            None => return Err(CKR_TEMPLATE_INCOMPLETE),
        }
        Ok(spec)
    }

    fn any(flags: &[Option<bool>]) -> bool {
        flags.contains(&Some(true))
    }

    /// The device request for an AES key.
    pub fn aes(self) -> Result<(KeyKind, String, Vec<u8>, Usage), CK_RV> {
        if self.key_type.is_some_and(|kind| kind != CKK_AES)
            || self.ec_params.is_some()
            || self.parameter_set.is_some()
            || self.modulus_bits.is_some()
            || self.public_exponent.is_some()
        {
            return Err(CKR_TEMPLATE_INCONSISTENT);
        }
        match self.value_len {
            None => return Err(CKR_TEMPLATE_INCOMPLETE),
            Some(AES_KEY_LEN) => {}
            Some(_) => return Err(CKR_KEY_SIZE_RANGE),
        }
        if Self::any(&[self.sign, self.verify, self.wrap, self.unwrap]) {
            return Err(CKR_ATTRIBUTE_VALUE_INVALID);
        }
        let usage = Usage {
            encrypt: self.encrypt.unwrap_or(true),
            decrypt: self.decrypt.unwrap_or(true),
            wrap: false,
            unwrap: false,
            sign: false,
            verify: false,
        };
        Ok((
            KeyKind::Aes256,
            self.label.unwrap_or_default(),
            self.key_id.unwrap_or_default(),
            usage,
        ))
    }

    /// What the two templates of a key pair agree on: the label, the
    /// identifier and the usage. The pair is one key on the device, so it
    /// has one label and one identifier. Only an RSA pair encrypts, with its
    /// public half, and decrypts, with its private one; no pair wraps.
    fn pair(
        public: &mut Self,
        private: &mut Self,
        key_type: CK_ULONG,
    ) -> Result<(String, Vec<u8>, Usage), CK_RV> {
        let rsa = key_type == CKK_RSA;
        for spec in [&*public, &*private] {
            if spec.key_type.is_some_and(|kind| kind != key_type) || spec.value_len.is_some() {
                return Err(CKR_TEMPLATE_INCONSISTENT);
            }
            if !rsa && (spec.modulus_bits.is_some() || spec.public_exponent.is_some()) {
                return Err(CKR_TEMPLATE_INCONSISTENT);
            }
            if Self::any(&[spec.wrap, spec.unwrap]) {
                return Err(CKR_ATTRIBUTE_VALUE_INVALID);
            }
            if !rsa && Self::any(&[spec.encrypt, spec.decrypt]) {
                return Err(CKR_ATTRIBUTE_VALUE_INVALID);
            }
        }
        if Self::any(&[public.sign, private.verify, public.decrypt, private.encrypt]) {
            return Err(CKR_TEMPLATE_INCONSISTENT);
        }
        fn agreed<T: PartialEq + Default>(a: Option<T>, b: Option<T>) -> Result<T, CK_RV> {
            match (a, b) {
                (Some(a), Some(b)) if a != b => Err(CKR_TEMPLATE_INCONSISTENT),
                (a, b) => Ok(a.or(b).unwrap_or_default()),
            }
        }
        let usage = Usage {
            sign: private.sign.unwrap_or(true),
            verify: public.verify.unwrap_or(true),
            encrypt: public.encrypt.unwrap_or(false),
            decrypt: private.decrypt.unwrap_or(false),
            ..Usage::default()
        };
        Ok((
            agreed(private.label.take(), public.label.take())?,
            agreed(private.key_id.take(), public.key_id.take())?,
            usage,
        ))
    }

    /// The device request for an elliptic-curve pair, from the public and
    /// private templates.
    pub fn ec_pair(
        mut public: Self,
        mut private: Self,
    ) -> Result<(KeyKind, String, Vec<u8>, Usage), CK_RV> {
        let (label, key_id, usage) = Self::pair(&mut public, &mut private, CKK_EC)?;
        if private.ec_params.is_some()
            || public.parameter_set.is_some()
            || private.parameter_set.is_some()
        {
            return Err(CKR_TEMPLATE_INCONSISTENT);
        }
        let kind = curve_from_params(&public.ec_params.ok_or(CKR_TEMPLATE_INCOMPLETE)?)?;
        Ok((kind, label, key_id, usage))
    }

    /// The device request for an ML-DSA pair. The parameter set normally
    /// comes in the public template; if both templates give one they must
    /// agree.
    pub fn ml_dsa_pair(
        mut public: Self,
        mut private: Self,
    ) -> Result<(KeyKind, String, Vec<u8>, Usage), CK_RV> {
        let (label, key_id, usage) = Self::pair(&mut public, &mut private, CKK_ML_DSA)?;
        if public.ec_params.is_some() || private.ec_params.is_some() {
            return Err(CKR_TEMPLATE_INCONSISTENT);
        }
        let set = match (public.parameter_set, private.parameter_set) {
            (Some(a), Some(b)) if a != b => return Err(CKR_TEMPLATE_INCONSISTENT),
            (a, b) => a.or(b).ok_or(CKR_TEMPLATE_INCOMPLETE)?,
        };
        Ok((kind_from_parameter_set(set)?, label, key_id, usage))
    }

    /// The device request for an RSA pair. The modulus length normally
    /// comes in the public template and must be 3072 or 4096. A public
    /// exponent, if given, must be 65537.
    pub fn rsa_pair(
        mut public: Self,
        mut private: Self,
    ) -> Result<(KeyKind, String, Vec<u8>, Usage), CK_RV> {
        let (label, key_id, usage) = Self::pair(&mut public, &mut private, CKK_RSA)?;
        for spec in [&public, &private] {
            if spec.ec_params.is_some() || spec.parameter_set.is_some() {
                return Err(CKR_TEMPLATE_INCONSISTENT);
            }
        }
        let bits = match (public.modulus_bits, private.modulus_bits) {
            (Some(a), Some(b)) if a != b => return Err(CKR_TEMPLATE_INCONSISTENT),
            (a, b) => a.or(b).ok_or(CKR_TEMPLATE_INCOMPLETE)?,
        };
        let kind = match bits {
            3072 => KeyKind::Rsa3072,
            4096 => KeyKind::Rsa4096,
            _ => return Err(CKR_KEY_SIZE_RANGE),
        };
        for exponent in [&public.public_exponent, &private.public_exponent]
            .into_iter()
            .flatten()
        {
            let start = exponent
                .iter()
                .position(|&b| b != 0)
                .unwrap_or(exponent.len());
            if exponent[start..] != public_exponent() {
                return Err(CKR_ATTRIBUTE_VALUE_INVALID);
            }
        }
        Ok((kind, label, key_id, usage))
    }

    /// The device request for an Ed25519 pair. The curve comes in the public
    /// template.
    pub fn ed25519_pair(
        mut public: Self,
        mut private: Self,
    ) -> Result<(KeyKind, String, Vec<u8>, Usage), CK_RV> {
        let (label, key_id, usage) = Self::pair(&mut public, &mut private, CKK_EC_EDWARDS)?;
        if private.ec_params.is_some()
            || public.parameter_set.is_some()
            || private.parameter_set.is_some()
        {
            return Err(CKR_TEMPLATE_INCONSISTENT);
        }
        if !is_ed25519(&public.ec_params.ok_or(CKR_TEMPLATE_INCOMPLETE)?) {
            return Err(CKR_CURVE_NOT_SUPPORTED);
        }
        Ok((KeyKind::Ed25519, label, key_id, usage))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ec_info() -> ObjectInfo {
        ObjectInfo {
            handle: 5,
            kind: KeyKind::EcP384,
            label: "ca".into(),
            key_id: vec![1, 2],
            usage: Usage {
                sign: true,
                verify: true,
                ..Usage::default()
            },
            public: vec![4; 97],
        }
    }

    const TRUE: &[u8] = &[CK_TRUE];
    const FALSE: &[u8] = &[CK_FALSE];

    #[test]
    fn handles_round_trip() {
        assert_eq!(handle(5, Class::Private), 10);
        assert_eq!(handle(5, Class::Public), 11);
        assert_eq!(device_handle(10), Some((5, false)));
        assert_eq!(device_handle(11), Some((5, true)));
        assert_eq!(device_handle(0), None);
        assert_eq!(device_handle(1), None);
    }

    #[test]
    fn what_the_device_says_of_an_object_is_checked() {
        assert!(plausible(&ec_info()));
        let aes = ObjectInfo {
            kind: KeyKind::Aes256,
            public: vec![],
            ..ec_info()
        };
        assert!(plausible(&aes));
        let largest = ObjectInfo {
            handle: MAX_DEVICE_HANDLE,
            ..ec_info()
        };
        assert!(plausible(&largest));
        // A device handle no PKCS#11 handle has room for, as on Windows,
        // where they are 32 bits.
        if let Some(beyond) = MAX_DEVICE_HANDLE.checked_add(1) {
            assert!(!plausible(&ObjectInfo {
                handle: beyond,
                ..ec_info()
            }));
        }
        for wrong in [
            ObjectInfo {
                handle: 0,
                ..ec_info()
            },
            ObjectInfo {
                label: "x".repeat(MAX_OBJECT_LABEL_LEN + 1),
                ..ec_info()
            },
            ObjectInfo {
                key_id: vec![0; MAX_KEY_ID_LEN + 1],
                ..ec_info()
            },
            // A point too long for its one length byte.
            ObjectInfo {
                public: vec![4; 300],
                ..ec_info()
            },
            ObjectInfo {
                kind: KeyKind::EcP521,
                ..ec_info()
            },
            ObjectInfo {
                kind: KeyKind::RetiredEcP256,
                public: vec![4; 65],
                ..ec_info()
            },
            ObjectInfo {
                public: vec![1],
                ..aes
            },
        ] {
            assert!(!plausible(&wrong), "{wrong:?}");
        }
    }

    #[test]
    fn a_pair_is_two_objects() {
        let objects = objects_of(ec_info());
        assert_eq!(objects.len(), 2);
        let (private, public) = (&objects[0], &objects[1]);
        assert_eq!(private.attribute(CKA_CLASS), number(CKO_PRIVATE_KEY));
        assert_eq!(public.attribute(CKA_CLASS), number(CKO_PUBLIC_KEY));
        assert_eq!(private.attribute(CKA_SIGN), boolean(true));
        assert_eq!(public.attribute(CKA_VERIFY), boolean(true));
        assert_eq!(private.attribute(CKA_VALUE), Value::Sensitive);
        assert_eq!(private.attribute(CKA_EC_POINT), Value::Absent);
        assert_eq!(
            private.attribute(CKA_EC_PARAMS),
            Value::Bytes(OID_P384.to_vec())
        );
        let Value::Bytes(point) = public.attribute(CKA_EC_POINT) else {
            panic!("expected a point");
        };
        assert_eq!((point[0], point[1], point.len()), (0x04, 97, 99));
        assert!(Object::resolve(ec_info(), true).is_some());
    }

    #[test]
    fn a_p521_point_has_a_long_form_length() {
        let info = ObjectInfo {
            kind: KeyKind::EcP521,
            public: vec![4; 133],
            ..ec_info()
        };
        let objects = objects_of(info);
        let Value::Bytes(point) = objects[1].attribute(CKA_EC_POINT) else {
            panic!("expected a point");
        };
        assert_eq!(point[..3], [0x04, 0x81, 133]);
        assert_eq!(point.len(), 136);
        assert_eq!(
            objects[0].attribute(CKA_EC_PARAMS),
            Value::Bytes(OID_P521.to_vec())
        );
        assert_eq!(curve_from_params(OID_P521), Ok(KeyKind::EcP521));
    }

    #[test]
    fn search_templates_match_on_every_attribute() {
        let objects = objects_of(ec_info());
        let class = CKO_PRIVATE_KEY.to_ne_bytes();
        assert!(objects[0].matches(&[(CKA_CLASS, &class), (CKA_LABEL, b"ca")]));
        assert!(!objects[1].matches(&[(CKA_CLASS, &class), (CKA_LABEL, b"ca")]));
        assert!(!objects[0].matches(&[(CKA_LABEL, b"other")]));
        assert!(objects[0].matches(&[]));
        // An attribute the object lacks, or will not reveal, never matches.
        assert!(!objects[0].matches(&[(CKA_VALUE_LEN, &class)]));
        assert!(!objects[0].matches(&[(CKA_VALUE, b"")]));
    }

    #[test]
    fn aes_templates() {
        let len = AES_KEY_LEN.to_ne_bytes();
        let good = [
            (CKA_TOKEN, TRUE),
            (CKA_VALUE_LEN, &len[..]),
            (CKA_LABEL, b"seal"),
        ];
        let (kind, label, key_id, usage) =
            Spec::parse(&good, Class::Secret).unwrap().aes().unwrap();
        assert_eq!(
            (kind, label.as_str(), key_id.len()),
            (KeyKind::Aes256, "seal", 0)
        );
        assert!(usage.encrypt && usage.decrypt && !usage.wrap);

        let parse = |template: &[(CK_ATTRIBUTE_TYPE, &[u8])]| {
            Spec::parse(template, Class::Secret)
                .and_then(Spec::aes)
                .err()
        };
        let short = (16 as CK_ULONG).to_ne_bytes();
        assert_eq!(
            parse(&[(CKA_TOKEN, TRUE), (CKA_VALUE_LEN, &short)]),
            Some(CKR_KEY_SIZE_RANGE)
        );
        assert_eq!(parse(&[(CKA_TOKEN, TRUE)]), Some(CKR_TEMPLATE_INCOMPLETE));
        assert_eq!(
            parse(&[(CKA_VALUE_LEN, &len)]),
            Some(CKR_TEMPLATE_INCOMPLETE)
        );
        assert_eq!(
            parse(&[(CKA_TOKEN, FALSE), (CKA_VALUE_LEN, &len)]),
            Some(CKR_ATTRIBUTE_VALUE_INVALID)
        );
        // Asking for a key that could leave the token is refused, not ignored.
        for (kind, value) in [
            (CKA_EXTRACTABLE, TRUE),
            (CKA_SIGN, TRUE),
            (CKA_WRAP, TRUE),
            (CKA_UNWRAP, TRUE),
        ] {
            let template = [(CKA_TOKEN, TRUE), (CKA_VALUE_LEN, &len[..]), (kind, value)];
            assert_eq!(parse(&template), Some(CKR_ATTRIBUTE_VALUE_INVALID));
        }
        // Asking for weaker protection is accepted; the key is protected anyway.
        let weaker = [
            (CKA_TOKEN, TRUE),
            (CKA_VALUE_LEN, &len[..]),
            (CKA_SENSITIVE, FALSE),
            (CKA_PRIVATE, FALSE),
        ];
        assert_eq!(parse(&weaker), None);
        // Derivation is asked for by default and ignored.
        let derive = [
            (CKA_TOKEN, TRUE),
            (CKA_VALUE_LEN, &len[..]),
            (CKA_DERIVE, TRUE),
        ];
        assert_eq!(parse(&derive), None);
        let unknown = [
            (CKA_TOKEN, TRUE),
            (CKA_VALUE_LEN, &len[..]),
            (CKA_START_DATE, b"x"),
        ];
        assert_eq!(parse(&unknown), Some(CKR_ATTRIBUTE_TYPE_INVALID));
    }

    #[test]
    fn pair_templates() {
        let pair = |public: &[(CK_ATTRIBUTE_TYPE, &[u8])],
                    private: &[(CK_ATTRIBUTE_TYPE, &[u8])]| {
            Spec::ec_pair(
                Spec::parse(public, Class::Public)?,
                Spec::parse(private, Class::Private)?,
            )
        };
        let (kind, label, key_id, usage) = pair(
            &[(CKA_EC_PARAMS, OID_P384), (CKA_LABEL, b"leaf")],
            &[(CKA_TOKEN, TRUE), (CKA_ID, &[7])],
        )
        .unwrap();
        assert_eq!(
            (kind, label.as_str(), key_id),
            (KeyKind::EcP384, "leaf", vec![7])
        );
        assert!(usage.sign && usage.verify);

        let private: &[(CK_ATTRIBUTE_TYPE, &[u8])] = &[(CKA_TOKEN, TRUE)];
        assert_eq!(pair(&[], private).err(), Some(CKR_TEMPLATE_INCOMPLETE));
        assert_eq!(
            pair(&[(CKA_EC_PARAMS, &[6, 1, 1])], private).err(),
            Some(CKR_CURVE_NOT_SUPPORTED)
        );
        // P-256 is no longer supported.
        let p256 = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
        assert_eq!(
            pair(&[(CKA_EC_PARAMS, &p256)], private).err(),
            Some(CKR_CURVE_NOT_SUPPORTED)
        );
        assert_eq!(
            pair(
                &[(CKA_EC_PARAMS, OID_P384), (CKA_LABEL, b"a")],
                &[(CKA_TOKEN, TRUE), (CKA_LABEL, b"b")]
            )
            .err(),
            Some(CKR_TEMPLATE_INCONSISTENT)
        );
        assert_eq!(
            pair(&[(CKA_EC_PARAMS, OID_P384), (CKA_ENCRYPT, TRUE)], private).err(),
            Some(CKR_ATTRIBUTE_VALUE_INVALID)
        );
    }

    #[test]
    fn ml_dsa_objects_and_templates() {
        let info = ObjectInfo {
            handle: 6,
            kind: KeyKind::MlDsa65,
            label: "pq".into(),
            key_id: vec![],
            usage: Usage {
                sign: true,
                verify: true,
                ..Usage::default()
            },
            public: vec![7; 1952],
        };
        let objects = objects_of(info);
        let (private, public) = (&objects[0], &objects[1]);
        assert_eq!(private.attribute(CKA_KEY_TYPE), number(CKK_ML_DSA));
        assert_eq!(public.attribute(CKA_PARAMETER_SET), number(CKP_ML_DSA_65));
        assert_eq!(public.attribute(CKA_VALUE), Value::Bytes(vec![7; 1952]));
        assert_eq!(private.attribute(CKA_VALUE), Value::Sensitive);
        assert_eq!(private.attribute(CKA_SEED), Value::Sensitive);
        assert_eq!(public.attribute(CKA_SEED), Value::Absent);
        assert_eq!(public.attribute(CKA_EC_POINT), Value::Absent);
        assert_eq!(public.attribute(CKA_EC_PARAMS), Value::Absent);

        let pair = |public: &[(CK_ATTRIBUTE_TYPE, &[u8])],
                    private: &[(CK_ATTRIBUTE_TYPE, &[u8])]| {
            Spec::ml_dsa_pair(
                Spec::parse(public, Class::Public)?,
                Spec::parse(private, Class::Private)?,
            )
        };
        let (set87, set44) = (CKP_ML_DSA_87.to_ne_bytes(), CKP_ML_DSA_44.to_ne_bytes());
        let private: &[(CK_ATTRIBUTE_TYPE, &[u8])] = &[(CKA_TOKEN, TRUE), (CKA_LABEL, b"pq")];
        let (kind, label, _, usage) = pair(&[(CKA_PARAMETER_SET, &set87)], private).unwrap();
        assert_eq!((kind, label.as_str()), (KeyKind::MlDsa87, "pq"));
        assert!(usage.sign && usage.verify);
        assert_eq!(pair(&[], private).err(), Some(CKR_TEMPLATE_INCOMPLETE));
        let unknown = (99 as CK_ULONG).to_ne_bytes();
        assert_eq!(
            pair(&[(CKA_PARAMETER_SET, &unknown)], private).err(),
            Some(CKR_ATTRIBUTE_VALUE_INVALID)
        );
        assert_eq!(
            pair(
                &[(CKA_PARAMETER_SET, &set87)],
                &[(CKA_TOKEN, TRUE), (CKA_PARAMETER_SET, &set44)]
            )
            .err(),
            Some(CKR_TEMPLATE_INCONSISTENT)
        );
        // A curve has no place in an ML-DSA template, nor a parameter set in
        // an elliptic-curve one.
        assert_eq!(
            pair(
                &[(CKA_PARAMETER_SET, &set87), (CKA_EC_PARAMS, OID_P384)],
                private
            )
            .err(),
            Some(CKR_TEMPLATE_INCONSISTENT)
        );
        let ec = Spec::ec_pair(
            Spec::parse(
                &[(CKA_EC_PARAMS, OID_P384), (CKA_PARAMETER_SET, &set87)],
                Class::Public,
            )
            .unwrap(),
            Spec::parse(private, Class::Private).unwrap(),
        );
        assert_eq!(ec.err(), Some(CKR_TEMPLATE_INCONSISTENT));
    }

    fn rsa_info(kind: KeyKind) -> ObjectInfo {
        ObjectInfo {
            handle: 8,
            kind,
            label: "tls".into(),
            key_id: vec![3],
            usage: Usage {
                sign: true,
                verify: true,
                decrypt: true,
                encrypt: true,
                ..Usage::default()
            },
            public: vec![0xC1; 384],
        }
    }

    #[test]
    fn rsa_objects() {
        let objects = objects_of(rsa_info(KeyKind::Rsa3072));
        let (private, public) = (&objects[0], &objects[1]);
        for object in [private, public] {
            assert_eq!(object.attribute(CKA_KEY_TYPE), number(CKK_RSA));
            assert_eq!(object.attribute(CKA_MODULUS), Value::Bytes(vec![0xC1; 384]));
            assert_eq!(object.attribute(CKA_MODULUS_BITS), number(3072));
            assert_eq!(
                object.attribute(CKA_PUBLIC_EXPONENT),
                Value::Bytes(vec![1, 0, 1])
            );
            assert_eq!(object.attribute(CKA_EC_POINT), Value::Absent);
        }
        assert_eq!(private.attribute(CKA_DECRYPT), boolean(true));
        assert_eq!(private.attribute(CKA_ENCRYPT), Value::Absent);
        assert_eq!(public.attribute(CKA_ENCRYPT), boolean(true));
        assert_eq!(public.attribute(CKA_DECRYPT), Value::Absent);
        for secret in [CKA_PRIVATE_EXPONENT, CKA_PRIME_1, CKA_COEFFICIENT] {
            assert_eq!(private.attribute(secret), Value::Sensitive);
            assert_eq!(public.attribute(secret), Value::Absent);
        }
        assert_eq!(
            private.attribute(CKA_KEY_GEN_MECHANISM),
            number(CKM_RSA_PKCS_KEY_PAIR_GEN)
        );
    }

    #[test]
    fn rsa_templates() {
        let pair = |public: &[(CK_ATTRIBUTE_TYPE, &[u8])],
                    private: &[(CK_ATTRIBUTE_TYPE, &[u8])]| {
            Spec::rsa_pair(
                Spec::parse(public, Class::Public)?,
                Spec::parse(private, Class::Private)?,
            )
        };
        let (bits3072, bits4096, bits2048) = (
            (3072 as CK_ULONG).to_ne_bytes(),
            (4096 as CK_ULONG).to_ne_bytes(),
            (2048 as CK_ULONG).to_ne_bytes(),
        );
        let private: &[(CK_ATTRIBUTE_TYPE, &[u8])] = &[(CKA_TOKEN, TRUE), (CKA_DECRYPT, TRUE)];
        let (kind, _, _, usage) = pair(
            &[
                (CKA_MODULUS_BITS, &bits4096),
                (CKA_PUBLIC_EXPONENT, &[1, 0, 1]),
                (CKA_ENCRYPT, TRUE),
            ],
            private,
        )
        .unwrap();
        assert_eq!(kind, KeyKind::Rsa4096);
        assert!(usage.sign && usage.verify && usage.encrypt && usage.decrypt && !usage.wrap);
        // Without asking, the pair only signs.
        let (kind, _, _, usage) =
            pair(&[(CKA_MODULUS_BITS, &bits3072)], &[(CKA_TOKEN, TRUE)]).unwrap();
        assert_eq!(kind, KeyKind::Rsa3072);
        assert!(usage.sign && !usage.decrypt);
        // A leading zero in the exponent is the same number.
        assert!(
            pair(
                &[
                    (CKA_MODULUS_BITS, &bits3072),
                    (CKA_PUBLIC_EXPONENT, &[0, 1, 0, 1])
                ],
                private
            )
            .is_ok()
        );

        assert_eq!(pair(&[], private).err(), Some(CKR_TEMPLATE_INCOMPLETE));
        assert_eq!(
            pair(&[(CKA_MODULUS_BITS, &bits2048)], private).err(),
            Some(CKR_KEY_SIZE_RANGE)
        );
        assert_eq!(
            pair(
                &[(CKA_MODULUS_BITS, &bits3072), (CKA_PUBLIC_EXPONENT, &[3])],
                private
            )
            .err(),
            Some(CKR_ATTRIBUTE_VALUE_INVALID)
        );
        assert_eq!(
            pair(&[(CKA_MODULUS_BITS, &bits3072), (CKA_WRAP, TRUE)], private).err(),
            Some(CKR_ATTRIBUTE_VALUE_INVALID)
        );
        assert_eq!(
            pair(
                &[(CKA_MODULUS_BITS, &bits3072)],
                &[(CKA_TOKEN, TRUE), (CKA_ENCRYPT, TRUE)]
            )
            .err(),
            Some(CKR_TEMPLATE_INCONSISTENT)
        );
        // RSA attributes have no place in another kind of pair.
        let ec = Spec::ec_pair(
            Spec::parse(
                &[(CKA_EC_PARAMS, OID_P384), (CKA_MODULUS_BITS, &bits3072)],
                Class::Public,
            )
            .unwrap(),
            Spec::parse(&[(CKA_TOKEN, TRUE)], Class::Private).unwrap(),
        );
        assert_eq!(ec.err(), Some(CKR_TEMPLATE_INCONSISTENT));
        // Encryption is for RSA only.
        let ec = Spec::ec_pair(
            Spec::parse(
                &[(CKA_EC_PARAMS, OID_P384), (CKA_ENCRYPT, TRUE)],
                Class::Public,
            )
            .unwrap(),
            Spec::parse(&[(CKA_TOKEN, TRUE)], Class::Private).unwrap(),
        );
        assert_eq!(ec.err(), Some(CKR_ATTRIBUTE_VALUE_INVALID));
    }

    #[test]
    fn ed25519_objects_and_templates() {
        let info = ObjectInfo {
            kind: KeyKind::Ed25519,
            public: vec![5; 32],
            ..ec_info()
        };
        let objects = objects_of(info);
        let (private, public) = (&objects[0], &objects[1]);
        assert_eq!(private.attribute(CKA_KEY_TYPE), number(CKK_EC_EDWARDS));
        assert_eq!(
            public.attribute(CKA_EC_PARAMS),
            Value::Bytes(OID_ED25519.to_vec())
        );
        let Value::Bytes(point) = public.attribute(CKA_EC_POINT) else {
            panic!("expected a point");
        };
        assert_eq!((point[0], point[1], point.len()), (0x04, 32, 34));
        assert_eq!(private.attribute(CKA_EC_POINT), Value::Absent);

        let pair = |public: &[(CK_ATTRIBUTE_TYPE, &[u8])]| {
            Spec::ed25519_pair(
                Spec::parse(public, Class::Public)?,
                Spec::parse(&[(CKA_TOKEN, TRUE)], Class::Private)?,
            )
        };
        for params in [OID_ED25519, NAME_ED25519, b"edwards25519"] {
            let (kind, ..) = pair(&[(CKA_EC_PARAMS, params)]).unwrap();
            assert_eq!(kind, KeyKind::Ed25519);
        }
        // Ed448's identifier, and an ordinary curve.
        let ed448 = [0x06, 0x03, 0x2B, 0x65, 0x71];
        for params in [&ed448[..], OID_P384] {
            assert_eq!(
                pair(&[(CKA_EC_PARAMS, params)]).err(),
                Some(CKR_CURVE_NOT_SUPPORTED)
            );
        }
        assert_eq!(pair(&[]).err(), Some(CKR_TEMPLATE_INCOMPLETE));
    }
}

/// Kani proofs that object handles encode and decode exactly, for every
/// device handle and every PKCS#11 handle.
#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn every_device_handle_comes_back() {
        let device: u32 = kani::any();
        kani::assume(device != 0);
        let public: bool = kani::any();
        let class = if public {
            Class::Public
        } else {
            Class::Private
        };
        let encoded = handle(device, class);
        assert!(encoded != CK_INVALID_HANDLE);
        assert!(device_handle(encoded) == Some((device, public)));
    }

    #[kani::proof]
    fn every_handle_decodes_to_itself_or_nothing() {
        let encoded: CK_OBJECT_HANDLE = kani::any();
        if let Some((device, public)) = device_handle(encoded) {
            assert!(device != 0);
            let class = if public {
                Class::Public
            } else {
                Class::Private
            };
            assert!(handle(device, class) == encoded);
        } else {
            assert!(encoded < 2 || encoded / 2 > CK_OBJECT_HANDLE::from(u32::MAX));
        }
    }
}
