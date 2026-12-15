//! PIN attempts, counted on the chip's one-way counters.
//!
//! A stored failure count can be wound back by anyone able to put an older
//! copy of storage back, which would buy fresh guesses. A one-way counter
//! cannot go back. So every attempt raises a counter before the PIN is
//! tried, and a PIN record keeps only a baseline: the counter's value when
//! the PIN last worked. The attempts used are the counter less the baseline.
//! An older record has an older, lower baseline, so putting one back only
//! makes the count worse.
//!
//! Setting a PIN puts its baseline `max_tries` past the counter and then
//! raises the counter to meet it. Every record made before then, including
//! those holding the PINs it replaced, reads as locked.
//!
//! A counter wears out at 10,000 increments, so each role has a bank of
//! them and moves to the next once its counter passes [`ROTATE_AT`]. The
//! move raises the new counter, and a raised counter retires the one before
//! it: a record that names a counter whose successor has moved is locked.

use core::ops::Range;

use baohsm_proto::message::{ErrorCode, Role};
use serde::{Deserialize, Serialize};

use crate::platform::KeyStore;
use crate::token::max_tries;

/// Counters given to each role.
pub const BANK: usize = 16;
/// The value at which a role moves to its next counter.
pub const ROTATE_AT: u32 = 9_000;
/// The chip's counters stop here.
pub const LIMIT: u32 = 10_000;

/// The counters a role's attempts are counted on.
pub fn bank(role: Role) -> Range<usize> {
    let start = match role {
        Role::User => 0,
        Role::SecurityOfficer => BANK,
    };
    start..start + BANK
}

/// Where a PIN's attempts are counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tally {
    /// The counter.
    pub counter: u8,
    /// The counter's value when the PIN was set or last worked.
    pub baseline: u32,
}

fn read<K: KeyStore>(keystore: &mut K, counter: usize) -> Result<u32, ErrorCode> {
    keystore.counter(counter).map_err(|_| ErrorCode::Device)
}

fn raise<K: KeyStore>(keystore: &mut K, counter: usize) -> Result<u32, ErrorCode> {
    let expected = read(keystore, counter)?
        .checked_add(1)
        .ok_or(ErrorCode::Device)?;
    keystore
        .increment_counter(counter)
        .map_err(|_| ErrorCode::Device)?;
    if read(keystore, counter)? != expected {
        return Err(ErrorCode::Device);
    }
    Ok(expected)
}

/// The tally's counter, checked against the role's bank.
fn counter(role: Role, tally: Tally) -> Result<usize, ErrorCode> {
    let counter = usize::from(tally.counter);
    if bank(role).contains(&counter) {
        Ok(counter)
    } else {
        Err(ErrorCode::StorageCorrupt)
    }
}

/// Attempts used since the baseline. A retired counter counts as locked.
pub fn used<K: KeyStore>(keystore: &mut K, role: Role, tally: Tally) -> Result<u32, ErrorCode> {
    let counter = counter(role, tally)?;
    let next = counter + 1;
    if bank(role).contains(&next) && read(keystore, next)? > 0 {
        return Ok(u32::from(max_tries(role)));
    }
    // Below the baseline means a PIN was set and power failed before the
    // counter was raised to meet it. Nothing has been tried since.
    Ok(read(keystore, counter)?.saturating_sub(tally.baseline))
}

/// Raises the tally's counter to its baseline. A no-op unless power failed
/// while a PIN was being set.
pub fn settle<K: KeyStore>(keystore: &mut K, role: Role, tally: Tally) -> Result<(), ErrorCode> {
    let counter = counter(role, tally)?;
    let mut value = read(keystore, counter)?;
    if tally.baseline.saturating_sub(value) > u32::from(max_tries(role)) {
        return Err(ErrorCode::StorageCorrupt);
    }
    while value < tally.baseline {
        value = raise(keystore, counter)?;
    }
    Ok(())
}

/// Counts an attempt. Returns the counter's new value.
pub fn count<K: KeyStore>(keystore: &mut K, role: Role, tally: Tally) -> Result<u32, ErrorCode> {
    let counter = counter(role, tally)?;
    raise(keystore, counter)
}

/// The tally for a PIN that just worked: the attempts so far are forgiven,
/// on the same counter unless it is worn.
pub fn forgive<K: KeyStore>(
    keystore: &mut K,
    role: Role,
    tally: Tally,
    value: u32,
) -> Result<Tally, ErrorCode> {
    let next = counter(role, tally)? + 1;
    if value >= ROTATE_AT && bank(role).contains(&next) {
        fresh(keystore, role, Some(tally))
    } else {
        Ok(Tally {
            counter: tally.counter,
            baseline: value,
        })
    }
}

/// The tally for a PIN being set. The caller stores it, then calls
/// [`settle`] to raise the counter to the baseline.
///
/// `current` is the tally of the record being replaced, if there is one. It
/// is settled first: a record stored just before power failed has a
/// baseline above its counter, and a new baseline worked out from that
/// counter would be the same one, which would leave the old record unlocked
/// once the new one settled.
pub fn fresh<K: KeyStore>(
    keystore: &mut K,
    role: Role,
    current: Option<Tally>,
) -> Result<Tally, ErrorCode> {
    if let Some(current) = current {
        settle(keystore, role, current)?;
    }
    let bank = bank(role);
    // The newest counter is the last one that has moved.
    let mut counter = bank.start;
    for index in bank.clone().rev() {
        if read(keystore, index)? > 0 {
            counter = index;
            break;
        }
    }
    let mut value = read(keystore, counter)?;
    if value >= ROTATE_AT && bank.contains(&(counter + 1)) {
        counter += 1;
        value = read(keystore, counter)?;
    }
    let baseline = value + u32::from(max_tries(role));
    // The burn and at least one attempt have to fit under the limit.
    if baseline >= LIMIT {
        return Err(ErrorCode::Device);
    }
    Ok(Tally {
        counter: counter as u8,
        baseline,
    })
}

/// Locks every record of the role, for when its PIN is removed. `current`
/// is the tally of the record being removed, as for [`fresh`].
pub fn retire<K: KeyStore>(
    keystore: &mut K,
    role: Role,
    current: Option<Tally>,
) -> Result<(), ErrorCode> {
    let tally = fresh(keystore, role, current)?;
    settle(keystore, role, tally)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::MemoryKeyStore;
    use crate::token::USER_MAX_TRIES;

    const MAX: u32 = USER_MAX_TRIES as u32;

    fn wear(keystore: &mut MemoryKeyStore, counter: usize, to: u32) {
        while keystore.counter(counter).unwrap() < to {
            keystore.increment_counter(counter).unwrap();
        }
    }

    #[test]
    fn successful_logins_exhaust_only_their_own_bank() {
        let mut store = MemoryKeyStore::new();
        for role in [Role::User, Role::SecurityOfficer] {
            let mut tally = fresh(&mut store, role, None).unwrap();
            settle(&mut store, role, tally).unwrap();
            let capacity =
                (BANK as u32 - 1) * ROTATE_AT + LIMIT - BANK as u32 * u32::from(max_tries(role));
            for _ in 0..capacity {
                let value = count(&mut store, role, tally).unwrap();
                tally = forgive(&mut store, role, tally, value).unwrap();
                settle(&mut store, role, tally).unwrap();
            }
            assert_eq!(usize::from(tally.counter), bank(role).end - 1);
            assert_eq!(count(&mut store, role, tally), Err(ErrorCode::Device));
        }
    }

    #[test]
    fn banks_do_not_overlap() {
        let user = bank(Role::User);
        let so = bank(Role::SecurityOfficer);
        assert!(user.end <= so.start);
    }

    #[test]
    fn a_fresh_tally_burns_past_older_records() {
        let mut keystore = MemoryKeyStore::new();
        let old = Tally {
            counter: 0,
            baseline: 0,
        };
        let new = fresh(&mut keystore, Role::User, None).unwrap();
        assert_eq!(
            new,
            Tally {
                counter: 0,
                baseline: MAX
            }
        );
        // Before settling nothing is counted against the new record.
        assert_eq!(used(&mut keystore, Role::User, new).unwrap(), 0);
        settle(&mut keystore, Role::User, new).unwrap();
        assert_eq!(used(&mut keystore, Role::User, new).unwrap(), 0);
        assert_eq!(used(&mut keystore, Role::User, old).unwrap(), MAX);
    }

    #[test]
    fn settling_twice_raises_nothing_more() {
        let mut keystore = MemoryKeyStore::new();
        let tally = fresh(&mut keystore, Role::User, None).unwrap();
        settle(&mut keystore, Role::User, tally).unwrap();
        settle(&mut keystore, Role::User, tally).unwrap();
        assert_eq!(keystore.counter(0).unwrap(), MAX);
    }

    #[test]
    fn a_worn_counter_moves_on_and_retires() {
        let mut keystore = MemoryKeyStore::new();
        wear(&mut keystore, 0, ROTATE_AT);
        let old = Tally {
            counter: 0,
            baseline: ROTATE_AT,
        };
        assert_eq!(used(&mut keystore, Role::User, old).unwrap(), 0);
        let new = forgive(&mut keystore, Role::User, old, ROTATE_AT).unwrap();
        assert_eq!(
            new,
            Tally {
                counter: 1,
                baseline: MAX
            }
        );
        settle(&mut keystore, Role::User, new).unwrap();
        assert_eq!(used(&mut keystore, Role::User, new).unwrap(), 0);
        assert_eq!(used(&mut keystore, Role::User, old).unwrap(), MAX);
        // A PIN set later starts on the newest counter.
        assert_eq!(fresh(&mut keystore, Role::User, None).unwrap().counter, 1);
    }

    #[test]
    fn the_last_counter_keeps_going_until_it_cannot() {
        let mut keystore = MemoryKeyStore::new();
        let last = bank(Role::User).end - 1;
        wear(&mut keystore, last, LIMIT - MAX);
        assert_eq!(
            fresh(&mut keystore, Role::User, None),
            Err(ErrorCode::Device)
        );
    }

    #[test]
    fn a_record_cut_off_before_settling_is_locked_by_the_next() {
        let mut keystore = MemoryKeyStore::new();
        let first = fresh(&mut keystore, Role::User, None).unwrap();
        settle(&mut keystore, Role::User, first).unwrap();
        // A second PIN is stored, and power fails before its counter is
        // raised to meet it.
        let cut = fresh(&mut keystore, Role::User, Some(first)).unwrap();
        // Then a third replaces it.
        let next = fresh(&mut keystore, Role::User, Some(cut)).unwrap();
        settle(&mut keystore, Role::User, next).unwrap();
        assert_eq!(used(&mut keystore, Role::User, next).unwrap(), 0);
        assert!(used(&mut keystore, Role::User, cut).unwrap() >= MAX);
        assert!(used(&mut keystore, Role::User, first).unwrap() >= MAX);
    }

    #[test]
    fn a_tally_outside_the_bank_is_refused() {
        let mut keystore = MemoryKeyStore::new();
        let so = Tally {
            counter: BANK as u8,
            baseline: 0,
        };
        assert_eq!(
            used(&mut keystore, Role::User, so),
            Err(ErrorCode::StorageCorrupt)
        );
    }
}

/// Proofs for Kani (`cargo kani -p baohsm-core`). Each holds for every value
/// of every counter in the bank, not for chosen examples.
#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::platform::PlatformError;
    use alloc::vec::Vec;

    /// The counters of both banks. These functions touch nothing else.
    struct Counters([u32; 2 * BANK]);

    impl KeyStore for Counters {
        fn wrap(&mut self, _: &str, _: &[u8]) -> Result<Vec<u8>, PlatformError> {
            unreachable!()
        }
        fn unwrap(&mut self, _: &str, _: &[u8]) -> Result<Vec<u8>, PlatformError> {
            unreachable!()
        }
        fn read_slot(&mut self, _: usize) -> Result<[u8; 32], PlatformError> {
            unreachable!()
        }
        fn write_slot(&mut self, _: usize, _: &[u8; 32]) -> Result<(), PlatformError> {
            unreachable!()
        }
        fn slot_count(&self) -> usize {
            0
        }
        fn counter(&mut self, index: usize) -> Result<u32, PlatformError> {
            self.0.get(index).copied().ok_or(PlatformError)
        }
        fn increment_counter(&mut self, index: usize) -> Result<(), PlatformError> {
            let counter = self.0.get_mut(index).ok_or(PlatformError)?;
            if *counter >= LIMIT {
                return Err(PlatformError);
            }
            *counter += 1;
            Ok(())
        }
    }

    fn any_role() -> Role {
        if kani::any() {
            Role::User
        } else {
            Role::SecurityOfficer
        }
    }

    /// Any counters the chip could hold.
    fn any_counters() -> Counters {
        let counters: [u32; 2 * BANK] = kani::any();
        for value in counters {
            kani::assume(value <= LIMIT);
        }
        Counters(counters)
    }

    /// Any tally a record could hold: a counter of the role's bank, and a
    /// baseline of at least one, as every baseline made is.
    fn any_tally(role: Role) -> Tally {
        let tally = Tally {
            counter: kani::any(),
            baseline: kani::any(),
        };
        kani::assume(bank(role).contains(&usize::from(tally.counter)));
        kani::assume(tally.baseline >= 1 && tally.baseline <= LIMIT);
        tally
    }

    /// Attempts left, as the token reports them. A locked record's `used`
    /// may be anything from the limit up, so this, not `used`, is what has
    /// to be compared.
    fn left<K: KeyStore>(keystore: &mut K, role: Role, tally: Tally) -> u32 {
        u32::from(max_tries(role)).saturating_sub(used(keystore, role, tally).unwrap())
    }

    /// Counters move in order: none has moved unless the one before it has.
    fn moved_in_order(counters: &Counters, role: Role) -> bool {
        bank(role)
            .skip(1)
            .all(|index| counters.0[index] == 0 || counters.0[index - 1] > 0)
    }

    /// The last counter of the bank that has moved, or the first if none.
    fn newest(counters: &Counters, role: Role) -> usize {
        bank(role)
            .rev()
            .find(|&index| counters.0[index] > 0)
            .unwrap_or(bank(role).start)
    }

    /// Putting back older storage cannot help: storage holds records, and
    /// the attempts a record has left only fall as the counters rise.
    #[kani::proof]
    #[kani::unwind(34)]
    #[kani::solver(cadical)]
    fn tries_left_never_rise_as_counters_do() {
        let role = any_role();
        let tally = any_tally(role);
        let mut low = any_counters();
        let mut high = any_counters();
        for index in 0..2 * BANK {
            kani::assume(high.0[index] >= low.0[index]);
        }
        assert!(left(&mut high, role, tally) <= left(&mut low, role, tally));
    }

    /// An attempt counts against every live record on its counter, so
    /// switching to another copy of the record gains nothing.
    #[kani::proof]
    #[kani::unwind(34)]
    #[kani::solver(cadical)]
    fn an_attempt_counts_against_every_live_record() {
        let role = any_role();
        let counted = any_tally(role);
        let other = any_tally(role);
        let mut counters = any_counters();
        let index = usize::from(other.counter);
        let settled = counters.0[index] >= other.baseline;
        let retired = bank(role).contains(&(index + 1)) && counters.0[index + 1] > 0;
        let before = used(&mut counters, role, other).unwrap();
        let left_before = left(&mut counters, role, other);
        if count(&mut counters, role, counted).is_err() {
            // The counter is at its limit; nothing was tried.
            return;
        }
        let after = used(&mut counters, role, other).unwrap();
        assert!(left(&mut counters, role, other) <= left_before);
        if other.counter == counted.counter && settled && !retired {
            assert_eq!(after, before + 1);
        }
    }

    /// Once a new record is made and settled, every older record of the
    /// role reads as locked, including the one it replaces even if power
    /// failed before that one was settled; and the new one has every try.
    #[kani::proof]
    #[kani::unwind(34)]
    #[kani::solver(cadical)]
    fn a_new_record_locks_every_older_one() {
        let role = any_role();
        let max = u32::from(max_tries(role));
        let mut counters = any_counters();
        kani::assume(moved_in_order(&counters, role));
        let newest = newest(&counters, role);

        // The record being replaced, if any. It may have been stored just
        // before power failed, so that its counter is still below it: it
        // was made at most `max` past its counter, on the newest counter or
        // the one after it.
        let current = if kani::any() {
            None
        } else {
            let tally = any_tally(role);
            let index = usize::from(tally.counter);
            kani::assume(index <= newest + 1);
            kani::assume(tally.baseline <= counters.0[index] + max);
            Some(tally)
        };
        // Any older record. Every record but the current one has been
        // settled: its counter was raised to meet it.
        let old = any_tally(role);
        kani::assume(counters.0[usize::from(old.counter)] >= old.baseline);

        let Ok(new) = fresh(&mut counters, role, current) else {
            return;
        };
        if settle(&mut counters, role, new).is_err() {
            return;
        }
        assert_eq!(used(&mut counters, role, new), Ok(0));
        assert!(used(&mut counters, role, old).unwrap() >= max);
        if let Some(current) = current {
            assert!(used(&mut counters, role, current).unwrap() >= max);
        }
    }

    /// A record that names another role's counter, or none, is refused.
    #[kani::proof]
    #[kani::unwind(34)]
    #[kani::solver(cadical)]
    fn a_tally_outside_the_bank_is_refused() {
        let role = any_role();
        let tally = Tally {
            counter: kani::any(),
            baseline: kani::any(),
        };
        kani::assume(!bank(role).contains(&usize::from(tally.counter)));
        let mut counters = any_counters();
        assert_eq!(
            used(&mut counters, role, tally),
            Err(ErrorCode::StorageCorrupt)
        );
        assert_eq!(
            settle(&mut counters, role, tally),
            Err(ErrorCode::StorageCorrupt)
        );
        assert_eq!(
            count(&mut counters, role, tally),
            Err(ErrorCode::StorageCorrupt)
        );
    }
}
