//! A post-quantum key that owns a Solana account.
//!
//! An XMSS public key (hash-based, 256 signatures) is registered in a state
//! account. Its authority is a program address: it holds SOL and tokens and
//! signs cross-program calls, but only for instructions the XMSS key signed.
//! Fee payers never gain control: they only carry the signed bytes.
//!
//! Unaudited. The upgrade authority of this program is an ordinary Ed25519 key,
//! so the protection is only as strong as that key until it is removed.

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    clock::Clock,
    entrypoint::ProgramResult,
    hash::hashv,
    instruction::{AccountMeta, Instruction},
    program::invoke_signed,
    program_error::ProgramError,
    pubkey::Pubkey,
    sysvar::Sysvar,
};
use solana_xmss::{Signature, VerifyingKey, LEAVES, PUBLIC_KEY_LEN, SIGNATURE_LEN};

#[cfg(not(feature = "no-entrypoint"))]
solana_program::entrypoint!(process_instruction);

/// Flag, public key, lowest leaf that may sign next.
pub const STATE_LEN: usize = 1 + PUBLIC_KEY_LEN + 4;
/// Writer address, then one signature. Signatures are too large for one
/// transaction, so they are uploaded in pieces.
pub const BUFFER_LEN: usize = 32 + SIGNATURE_LEN;
pub const EXECUTE_DOMAIN: &[u8] = b"coldseal-quantum:execute:v1";
pub const ROTATE_DOMAIN: &[u8] = b"coldseal-quantum:rotate:v1";

#[repr(u32)]
pub enum QuantumError {
    BadSignature = 1,
    LeafUsed = 2,
    Expired = 3,
    LastLeafIsForRotation = 4,
    NotTheWriter = 5,
}

impl From<QuantumError> for ProgramError {
    fn from(e: QuantumError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

pub fn process_instruction(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let (&tag, data) = data.split_first().ok_or(ProgramError::InvalidInstructionData)?;
    match tag {
        0 => register(program_id, accounts, data),
        1 => write(program_id, accounts, data),
        2 => execute(program_id, accounts, data),
        3 => rotate(program_id, accounts, data),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

fn owned(program_id: &Pubkey, account: &AccountInfo, len: usize) -> ProgramResult {
    if account.owner != program_id || !account.is_writable || account.data_len() != len {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(())
}

/// `[0][public key]`. The new state account signs, so nobody else can claim it.
fn register(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let state = next_account_info(&mut accounts.iter())?;
    owned(program_id, state, STATE_LEN)?;
    if !state.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let key = VerifyingKey::ref_from_bytes(data).map_err(|_| ProgramError::InvalidInstructionData)?;
    let mut bytes = state.try_borrow_mut_data()?;
    if bytes[0] != 0 {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    bytes[0] = 1;
    bytes[1..1 + PUBLIC_KEY_LEN].copy_from_slice(key.as_bytes());
    Ok(())
}

/// `[1][offset u16][bytes]`. The first writer owns the buffer.
fn write(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let buffer = next_account_info(iter)?;
    let writer = next_account_info(iter)?;
    owned(program_id, buffer, BUFFER_LEN)?;
    if !writer.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let (offset, chunk) = data.split_first_chunk::<2>().ok_or(ProgramError::InvalidInstructionData)?;
    let start = 32 + u16::from_le_bytes(*offset) as usize;
    let end = start.checked_add(chunk.len()).filter(|e| *e <= BUFFER_LEN).ok_or(ProgramError::InvalidInstructionData)?;
    let mut bytes = buffer.try_borrow_mut_data()?;
    if bytes[..32] == [0; 32] {
        bytes[..32].copy_from_slice(writer.key.as_ref());
    } else if bytes[..32] != writer.key.to_bytes() {
        return Err(QuantumError::NotTheWriter.into());
    }
    bytes[start..end].copy_from_slice(chunk);
    Ok(())
}

/// Checks expiry, leaf order and the signature over `digest`; returns the leaf.
fn verify(state: &[u8], buffer: &[u8], digest: &[u8; 32], expiry: u64) -> Result<u32, ProgramError> {
    if state[0] != 1 {
        return Err(ProgramError::UninitializedAccount);
    }
    if Clock::get()?.slot > expiry {
        return Err(QuantumError::Expired.into());
    }
    let signature = Signature::ref_from_bytes(&buffer[32..]).map_err(|_| QuantumError::BadSignature)?;
    let next = u32::from_le_bytes(state[1 + PUBLIC_KEY_LEN..].try_into().map_err(|_| ProgramError::InvalidAccountData)?);
    // Leaves only move forward, which also stops replays. Skipping is allowed,
    // so a transaction that failed never locks the key.
    if signature.leaf() < next {
        return Err(QuantumError::LeafUsed.into());
    }
    VerifyingKey::ref_from_bytes(&state[1..1 + PUBLIC_KEY_LEN])
        .map_err(|_| ProgramError::InvalidAccountData)?
        .verify(digest, signature)
        .map_err(|_| QuantumError::BadSignature)?;
    Ok(signature.leaf())
}

fn set_next_leaf(state: &mut [u8], next: u32) {
    state[1 + PUBLIC_KEY_LEN..].copy_from_slice(&next.to_le_bytes());
}

/// `[2][expiry u64][n][n flags][instruction data]`
/// Accounts: state, authority, buffer, target program, then the n accounts of
/// the instruction. Flag 1 = writable. Only the authority ever signs.
fn execute(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [state, authority, buffer, target, inner @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    owned(program_id, state, STATE_LEN)?;
    owned(program_id, buffer, BUFFER_LEN)?;
    let (expiry, rest) = data.split_first_chunk::<8>().ok_or(ProgramError::InvalidInstructionData)?;
    let (&n, rest) = rest.split_first().ok_or(ProgramError::InvalidInstructionData)?;
    if rest.len() < n as usize || inner.len() != n as usize || target.key == program_id {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (flags, instruction_data) = rest.split_at(n as usize);
    let (expected, bump) = Pubkey::find_program_address(&[b"authority", state.key.as_ref()], program_id);
    if *authority.key != expected {
        return Err(ProgramError::InvalidSeeds);
    }

    let count = [n];
    let mut parts: Vec<&[u8]> = vec![EXECUTE_DOMAIN, program_id.as_ref(), state.key.as_ref(), expiry, target.key.as_ref(), &count];
    for (account, flag) in inner.iter().zip(flags) {
        parts.push(account.key.as_ref());
        parts.push(std::slice::from_ref(flag));
    }
    parts.push(instruction_data);
    let digest = hashv(&parts).to_bytes();

    let leaf = verify(&state.try_borrow_data()?, &buffer.try_borrow_data()?, &digest, u64::from_le_bytes(*expiry))?;
    if leaf >= LEAVES - 1 {
        return Err(QuantumError::LastLeafIsForRotation.into());
    }
    set_next_leaf(&mut state.try_borrow_mut_data()?, leaf + 1);

    let metas = inner
        .iter()
        .zip(flags)
        .map(|(a, flag)| AccountMeta { pubkey: *a.key, is_signer: *a.key == expected, is_writable: *flag & 1 == 1 })
        .collect();
    let mut infos = inner.to_vec();
    infos.push(target.clone());
    invoke_signed(
        &Instruction { program_id: *target.key, accounts: metas, data: instruction_data.to_vec() },
        &infos,
        &[&[b"authority", state.key.as_ref(), &[bump]]],
    )
}

/// `[3][expiry u64][new public key]`. Accounts: state, buffer. Any unused leaf,
/// including the last, can move the account to a fresh key.
fn rotate(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let state = next_account_info(iter)?;
    let buffer = next_account_info(iter)?;
    owned(program_id, state, STATE_LEN)?;
    owned(program_id, buffer, BUFFER_LEN)?;
    let (expiry, new_key) = data.split_first_chunk::<8>().ok_or(ProgramError::InvalidInstructionData)?;
    let key = VerifyingKey::ref_from_bytes(new_key).map_err(|_| ProgramError::InvalidInstructionData)?;
    let digest = hashv(&[ROTATE_DOMAIN, program_id.as_ref(), state.key.as_ref(), expiry, new_key]).to_bytes();
    verify(&state.try_borrow_data()?, &buffer.try_borrow_data()?, &digest, u64::from_le_bytes(*expiry))?;
    let mut bytes = state.try_borrow_mut_data()?;
    bytes[1..1 + PUBLIC_KEY_LEN].copy_from_slice(key.as_bytes());
    set_next_leaf(&mut bytes, 0);
    Ok(())
}
