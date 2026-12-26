use coldseal_quantum::{KeyError, PositionKey, Purpose, Signer, State, Store, LEAVES};

#[derive(Default)]
struct Disk {
    broken: bool,
}

impl Store for Disk {
    fn save(&mut self, _: &State) -> Result<(), ()> {
        if self.broken {
            Err(())
        } else {
            Ok(())
        }
    }
}

/// Records which leaves were asked to sign. Not cryptography.
#[derive(Default)]
struct Recorder(Vec<u16>);

impl Signer for Recorder {
    fn sign(&mut self, leaf: u16, message: &[u8]) -> Vec<u8> {
        self.0.push(leaf);
        message.to_vec()
    }
}

#[test]
fn only_one_signature_is_in_flight() {
    let mut key = PositionKey::new(State::default(), Disk::default());
    let mut signer = Recorder::default();
    let first = key.sign(b"open", Purpose::Action, &mut signer).unwrap().clone();
    assert_eq!(key.sign(b"close", Purpose::Action, &mut signer), Err(KeyError::InFlight));
    assert_eq!(key.rebroadcast().unwrap(), &first);
    key.confirm().unwrap();
    assert_eq!(key.sign(b"close", Purpose::Action, &mut signer).unwrap().leaf, 1);
}

#[test]
fn nothing_is_signed_when_the_state_cannot_be_saved() {
    let mut key = PositionKey::new(State::default(), Disk { broken: true });
    let mut signer = Recorder::default();
    assert_eq!(key.sign(b"open", Purpose::Action, &mut signer), Err(KeyError::NotSaved));
    assert!(signer.0.is_empty());
}

#[test]
fn the_last_leaf_only_migrates_and_no_leaf_repeats() {
    let mut key = PositionKey::new(State::default(), Disk::default());
    let mut signer = Recorder::default();
    for _ in 0..LEAVES - 1 {
        key.sign(b"act", Purpose::Action, &mut signer).unwrap();
        key.confirm().unwrap();
    }
    assert_eq!(key.sign(b"act", Purpose::Action, &mut signer), Err(KeyError::MustMigrate));
    key.sign(b"next key", Purpose::Migrate, &mut signer).unwrap();
    key.confirm().unwrap();
    assert_eq!(key.leaves_left(), 0);
    assert_eq!(key.sign(b"act", Purpose::Action, &mut signer), Err(KeyError::Retired));
    assert_eq!(signer.0, (0..LEAVES).collect::<Vec<_>>());
}
