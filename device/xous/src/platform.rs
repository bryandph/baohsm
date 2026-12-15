//! The chip's identity, random numbers and public-key engine.

use bao1x_hal_service::trng::Trng;
use baohsm_core::{Platform, PlatformError};
use keystore::Keystore;
use zeroize::Zeroizing;

/// The one public-key engine, opened at first use and shared by every
/// `Chip`. `None` if it is not usable, and RSA then runs in software. The
/// benchmark has the engine to itself.
/// The field size of a curve the engine signs on.
fn curve_bits(kind: baohsm_proto::message::KeyKind) -> Option<u32> {
    match kind {
        baohsm_proto::message::KeyKind::EcP384 => Some(384),
        baohsm_proto::message::KeyKind::EcP521 => Some(521),
        _ => None,
    }
}

fn engine() -> &'static std::sync::Mutex<Option<crate::pke::Pke>> {
    static ENGINE: std::sync::OnceLock<std::sync::Mutex<Option<crate::pke::Pke>>> =
        std::sync::OnceLock::new();
    ENGINE.get_or_init(|| {
        let pke = if cfg!(feature = "pke-bench") {
            None
        } else {
            crate::pke::Pke::start()
        };
        log::info!(
            "public-key engine: {}",
            match &pke {
                Some(pke) => format!(
                    "in use; curves {}, AES {}",
                    if pke.curves { "yes" } else { "no" },
                    if pke.aes_ok { "yes" } else { "no" }
                ),
                None => "not used".into(),
            }
        );
        std::sync::Mutex::new(pke)
    })
}

pub struct Chip {
    trng: Trng,
    keystore: Keystore,
    serial: String,
}

impl Chip {
    pub fn new(names: &xous_names::XousNames) -> Self {
        let trng = Trng::new(names).expect("no random number generator");
        // The loader passes the board's public serial number in the
        // environment.
        let serial = std::env::var("PUBLIC_SERIAL").unwrap_or_else(|_| "unknown".into());
        let keystore = Keystore::new(names);
        engine();
        Self {
            trng,
            keystore,
            serial,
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
        // In OEM mode the collateral is the only secret in the root.
        // Treat either failed query as an inability to protect keys.
        self.keystore.is_developer().unwrap_or(true)
            || !self.keystore.collateral_audit().is_ok_and(|audit| {
                audit.oem_mode == 0 || matches!(audit.state, keystore::CollateralState::Keyed)
            })
    }

    fn collateral(&mut self) -> Option<baohsm_core::CollateralInfo> {
        use baohsm_core::CollateralState;
        let audit = self
            .keystore
            .collateral_audit()
            .inspect_err(|e| log::warn!("collateral audit: {e:?}"))
            .ok()?;
        Some(baohsm_core::CollateralInfo {
            oem_mode: audit.oem_mode,
            secret: match audit.state {
                keystore::CollateralState::Keyed => CollateralState::Keyed,
                keystore::CollateralState::Erased => CollateralState::Erased,
                keystore::CollateralState::Mixed => CollateralState::Mixed,
            },
            public: audit.public,
        })
    }

    fn fill_random(&mut self, buf: &mut [u8]) -> Result<(), PlatformError> {
        self.trng.fill_bytes_via_next(buf);
        Ok(())
    }

    fn has_mod_exp(&self) -> bool {
        engine().lock().is_ok_and(|pke| pke.is_some())
    }

    fn mod_exp(
        &mut self,
        modulus: &[u8],
        base: &[u8],
        exponent: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        engine()
            .lock()
            .ok()?
            .as_mut()?
            .mod_exp(modulus, base, exponent)
    }

    fn has_aes_ctr(&self) -> bool {
        engine()
            .lock()
            .is_ok_and(|pke| pke.as_ref().is_some_and(|pke| pke.aes_ok))
    }

    fn aes_ctr(
        &mut self,
        key: &[u8; 32],
        counter: &[u8; 16],
        data: &[u8],
    ) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        let out = engine().lock().ok()?.as_mut()?.aes_ctr(key, counter, data);
        if out.is_none() {
            log::warn!("AES engine: no keystream");
        }
        out
    }

    fn has_base_mul(&self, kind: baohsm_proto::message::KeyKind) -> bool {
        curve_bits(kind).is_some()
            && engine()
                .lock()
                .is_ok_and(|pke| pke.as_ref().is_some_and(|pke| pke.curves))
    }

    fn base_mul(&mut self, kind: baohsm_proto::message::KeyKind, k: &[u8]) -> Option<Vec<u8>> {
        let point = engine()
            .lock()
            .ok()?
            .as_mut()?
            .base_mul(curve_bits(kind)?, k);
        if point.is_none() {
            log::warn!("public-key engine: no point for {kind:?}");
        }
        point
    }

    fn point_mul(
        &mut self,
        kind: baohsm_proto::message::KeyKind,
        point: &[u8],
        k: &[u8],
    ) -> Option<Vec<u8>> {
        let product = engine()
            .lock()
            .ok()?
            .as_mut()?
            .point_mul(curve_bits(kind)?, point, k);
        if product.is_none() {
            log::warn!("public-key engine: no product for {kind:?}");
        }
        product
    }

    fn curve_fault(&mut self, kind: baohsm_proto::message::KeyKind) {
        log::error!("public-key engine: a {kind:?} signature did not verify; curves in software");
        if let Ok(mut engine) = engine().lock() {
            if let Some(pke) = engine.as_mut() {
                pke.curves = false;
            }
        }
    }

    fn forget_modulus(&mut self) {
        if let Ok(mut engine) = engine().lock() {
            if engine.as_mut().is_some_and(|pke| !pke.forget()) {
                log::error!("public-key engine: not used from here on");
                *engine = None;
            }
        }
    }
}
