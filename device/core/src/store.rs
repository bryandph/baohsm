//! The token's persistent record.
//!
//! The record is small and rewritten often (every login attempt updates a
//! failure count), so it is kept in two copies and each save overwrites the
//! older one. A write cut short by power loss damages only the copy being
//! written; the other still unwraps and the token carries on from it.
//!
//! Each copy is a two-byte length followed by the wrapped bytes of
//! `sequence (4, LE) | data`. The sequence number is inside the wrapping, so
//! it cannot be altered without the device's root key.

use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::platform::KeyStore;

/// Slots in one copy.
const COPY_SLOTS: usize = 16;
const SLOT_LEN: usize = 32;
const COPY_LEN: usize = COPY_SLOTS * SLOT_LEN;
const LEN_PREFIX: usize = 2;
const SEQUENCE_LEN: usize = 4;
pub(crate) const DOMAIN: &str = "baohsm.token-state.v3";

/// Slots this module owns, starting at slot zero.
pub const SLOTS_USED: usize = 2 * COPY_SLOTS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// The key store failed.
    Platform,
    /// The slots hold data, but no copy of the record can be read.
    Corrupt,
    /// The record does not fit in a copy.
    TooLarge,
}

/// A record as read back.
pub struct Loaded {
    pub sequence: u32,
    /// The record unwrapped, zeroed when dropped.
    pub data: Zeroizing<Vec<u8>>,
}

enum Copy {
    Blank,
    Valid(Loaded),
    Damaged,
}

fn read_copy<K: KeyStore>(keystore: &mut K, copy: usize) -> Result<Copy, StoreError> {
    let mut bytes = Vec::with_capacity(COPY_LEN);
    for slot in 0..COPY_SLOTS {
        let data = keystore
            .read_slot(copy * COPY_SLOTS + slot)
            .map_err(|_| StoreError::Platform)?;
        bytes.extend_from_slice(&data);
    }
    // Never-written storage reads as one repeated value, whatever the chip's
    // erase value is.
    if bytes.iter().all(|&b| b == bytes[0]) {
        return Ok(Copy::Blank);
    }
    let len = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
    let Some(wrapped) = bytes.get(LEN_PREFIX..LEN_PREFIX + len) else {
        return Ok(Copy::Damaged);
    };
    let Ok(plain) = keystore.unwrap(DOMAIN, wrapped).map(Zeroizing::new) else {
        return Ok(Copy::Damaged);
    };
    if plain.len() < SEQUENCE_LEN {
        return Ok(Copy::Damaged);
    }
    let (sequence, data) = plain.split_at(SEQUENCE_LEN);
    Ok(Copy::Valid(Loaded {
        sequence: u32::from_le_bytes([sequence[0], sequence[1], sequence[2], sequence[3]]),
        data: Zeroizing::new(data.to_vec()),
    }))
}

/// Reads the newest readable copy. `None` means the storage has never been
/// written.
pub fn load<K: KeyStore>(keystore: &mut K) -> Result<Option<Loaded>, StoreError> {
    let copies = [read_copy(keystore, 0)?, read_copy(keystore, 1)?];
    if copies.iter().all(|copy| matches!(copy, Copy::Blank)) {
        return Ok(None);
    }
    copies
        .into_iter()
        .filter_map(|copy| match copy {
            Copy::Valid(loaded) => Some(loaded),
            _ => None,
        })
        .max_by_key(|loaded| loaded.sequence)
        .map(Some)
        .ok_or(StoreError::Corrupt)
}

/// Writes `data` as record number `sequence`, over the copy that does not
/// hold the previous record.
pub fn save<K: KeyStore>(keystore: &mut K, sequence: u32, data: &[u8]) -> Result<(), StoreError> {
    let mut plain = Zeroizing::new(Vec::with_capacity(SEQUENCE_LEN + data.len()));
    plain.extend_from_slice(&sequence.to_le_bytes());
    plain.extend_from_slice(data);
    let wrapped = keystore
        .wrap(DOMAIN, &plain)
        .map_err(|_| StoreError::Platform)?;
    if LEN_PREFIX + wrapped.len() > COPY_LEN {
        return Err(StoreError::TooLarge);
    }
    let mut bytes = Vec::with_capacity(COPY_LEN);
    bytes.extend_from_slice(&(wrapped.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&wrapped);

    let copy = (sequence % 2) as usize;
    for (slot, chunk) in bytes.chunks(SLOT_LEN).enumerate() {
        let mut data = [0u8; SLOT_LEN];
        data[..chunk.len()].copy_from_slice(chunk);
        keystore
            .write_slot(copy * COPY_SLOTS + slot, &data)
            .map_err(|_| StoreError::Platform)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::MemoryKeyStore;
    use alloc::vec;

    #[test]
    fn fresh_storage_has_no_record() {
        assert!(load(&mut MemoryKeyStore::new()).unwrap().is_none());
    }

    #[test]
    fn newest_copy_wins() {
        let mut keystore = MemoryKeyStore::new();
        save(&mut keystore, 1, b"first").unwrap();
        assert_eq!(&load(&mut keystore).unwrap().unwrap().data[..], b"first");
        save(&mut keystore, 2, b"second").unwrap();
        save(&mut keystore, 3, b"third").unwrap();
        let loaded = load(&mut keystore).unwrap().unwrap();
        assert_eq!(
            (loaded.sequence, loaded.data.as_slice()),
            (3, &b"third"[..])
        );
    }

    #[test]
    fn a_torn_write_falls_back_to_the_other_copy() {
        let mut keystore = MemoryKeyStore::new();
        save(&mut keystore, 4, &[7; 100]).unwrap();
        save(&mut keystore, 5, &[8; 100]).unwrap();
        // Sequence 5 lives in copy 1. Damage one of its slots.
        let slot = COPY_SLOTS + 1;
        let mut data = keystore.read_slot(slot).unwrap();
        data[3] ^= 0xFF;
        keystore.write_slot(slot, &data).unwrap();
        let loaded = load(&mut keystore).unwrap().unwrap();
        assert_eq!((loaded.sequence, loaded.data.to_vec()), (4, vec![7; 100]));
    }

    #[test]
    fn unreadable_storage_is_an_error_not_a_fresh_token() {
        let mut keystore = MemoryKeyStore::new();
        save(&mut keystore, 1, b"only").unwrap();
        let slot = COPY_SLOTS;
        let mut data = keystore.read_slot(slot).unwrap();
        data[5] ^= 0xFF;
        keystore.write_slot(slot, &data).unwrap();
        assert!(matches!(load(&mut keystore), Err(StoreError::Corrupt)));
    }

    #[test]
    fn oversized_records_are_refused() {
        let mut keystore = MemoryKeyStore::new();
        assert_eq!(
            save(&mut keystore, 1, &vec![0; COPY_LEN]),
            Err(StoreError::TooLarge)
        );
    }
}
