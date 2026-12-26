//! Signer safety rules for a position key that can sign 256 times (XMSS).
//!
//! **This crate contains no cryptography.** Signing is supplied by the caller.
//! It models the bookkeeping that keeps a hash-based key safe: a leaf is
//! recorded as used before it signs, and is never used twice.

#![forbid(unsafe_code)]

/// Leaves in one key. Each signs once.
pub const LEAVES: u16 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// An ordinary action on a position.
    Action,
    /// Moves the account to a fresh key. The only use for the last leaf.
    Migrate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    pub leaf: u16,
    pub purpose: Purpose,
    pub message: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Everything that must survive a restart.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    pub next_leaf: u16,
    pub in_flight: Option<Signed>,
    pub retired: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// One signature is already waiting to land. Send those bytes again.
    InFlight,
    /// Only the last leaf is left, and it is reserved for migration.
    MustMigrate,
    /// The key has migrated or has no leaves left.
    Retired,
    /// The state could not be saved, so nothing was signed.
    NotSaved,
    /// There is nothing to confirm or send again.
    NothingInFlight,
}

/// Durable storage. `save` must not return until the state is on disk.
pub trait Store {
    fn save(&mut self, state: &State) -> Result<(), ()>;
}

/// A one-time signature scheme, such as an XMSS implementation.
pub trait Signer {
    fn sign(&mut self, leaf: u16, message: &[u8]) -> Vec<u8>;
}

pub struct PositionKey<S: Store> {
    state: State,
    store: S,
}

impl<S: Store> PositionKey<S> {
    /// A new key, or one restored from its own latest saved state. Restoring an
    /// older copy is unsafe and cannot be detected here.
    pub fn new(state: State, store: S) -> Self {
        Self { state, store }
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    pub fn leaves_left(&self) -> u16 {
        if self.state.retired {
            0
        } else {
            LEAVES - self.state.next_leaf
        }
    }

    pub fn sign(&mut self, message: &[u8], purpose: Purpose, signer: &mut impl Signer) -> Result<&Signed, KeyError> {
        if self.state.retired {
            return Err(KeyError::Retired);
        }
        if self.state.in_flight.is_some() {
            return Err(KeyError::InFlight);
        }
        let leaf = self.state.next_leaf;
        if leaf >= LEAVES {
            return Err(KeyError::Retired);
        }
        if leaf == LEAVES - 1 && purpose != Purpose::Migrate {
            return Err(KeyError::MustMigrate);
        }
        // Spend the leaf on disk first: a crash may waste it, never reuse it.
        self.state.next_leaf = leaf + 1;
        self.store.save(&self.state).map_err(|()| KeyError::NotSaved)?;

        let signature = signer.sign(leaf, message);
        let signed = Signed { leaf, purpose, message: message.to_vec(), signature };
        self.state.in_flight = Some(signed);
        self.store.save(&self.state).map_err(|()| KeyError::NotSaved)?;
        self.state.in_flight.as_ref().ok_or(KeyError::NothingInFlight)
    }

    /// The same bytes, for sending again after a dropped transaction.
    pub fn rebroadcast(&self) -> Result<&Signed, KeyError> {
        self.state.in_flight.as_ref().ok_or(KeyError::NothingInFlight)
    }

    /// Call once the transaction is final on chain.
    pub fn confirm(&mut self) -> Result<(), KeyError> {
        let signed = self.state.in_flight.take().ok_or(KeyError::NothingInFlight)?;
        self.state.retired = signed.purpose == Purpose::Migrate;
        self.store.save(&self.state).map_err(|()| KeyError::NotSaved)
    }
}
