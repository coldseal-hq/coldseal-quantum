// Client for the Coldseal quantum account program.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  ComputeBudgetProgram, Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction,
} from '@solana/web3.js';

export const PROGRAM_ID = new PublicKey('2nQYj3yWUBUhvDszHCX2FPMxV3321XGBHEiZTScePjTT');
export const STATE_LEN = 46;
export const BUFFER_LEN = 1069;
const CHUNK = 900;

export const authorityOf = (state) =>
  PublicKey.findProgramAddressSync([Buffer.from('authority'), state.toBuffer()], PROGRAM_ID)[0];

const u64 = (v) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(v));
  return b;
};
const sha256 = (parts) => createHash('sha256').update(Buffer.concat(parts)).digest();

/** Runs the Rust signer. The key file never leaves this machine. */
export function signer(args) {
  const bin = process.env.COLDSEAL_SIGNER || 'target/release/coldseal-quantum-signer';
  const r = spawnSync(bin, args, { encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`signer: ${r.stderr || r.error?.message}`);
  return Buffer.from(r.stdout.trim(), 'hex');
}

/** Creates the state and signature buffer accounts for a public key. */
export async function registerIxs(connection, payer, publicKey) {
  const state = Keypair.generate();
  const buffer = Keypair.generate();
  const create = async (account, space) =>
    SystemProgram.createAccount({
      fromPubkey: payer, newAccountPubkey: account.publicKey, space, programId: PROGRAM_ID,
      lamports: await connection.getMinimumBalanceForRentExemption(space),
    });
  return {
    state,
    buffer,
    instructions: [
      await create(state, STATE_LEN),
      new TransactionInstruction({
        programId: PROGRAM_ID,
        keys: [{ pubkey: state.publicKey, isSigner: true, isWritable: true }],
        data: Buffer.concat([Buffer.from([0]), publicKey]),
      }),
      await create(buffer, BUFFER_LEN),
    ],
  };
}

/** One upload instruction per transaction-sized piece of a signature. */
export function writeIxs(buffer, writer, signature) {
  const out = [];
  for (let offset = 0; offset < signature.length; offset += CHUNK) {
    const header = Buffer.from([1, offset & 0xff, offset >> 8]);
    out.push(new TransactionInstruction({
      programId: PROGRAM_ID,
      keys: [{ pubkey: buffer, isSigner: false, isWritable: true }, { pubkey: writer, isSigner: true, isWritable: false }],
      data: Buffer.concat([header, signature.subarray(offset, offset + CHUNK)]),
    }));
  }
  return out;
}

/** What the XMSS key signs to authorize `inner` as this account. */
export function executeDigest(state, inner, expirySlot) {
  const flags = inner.keys.map((k) => Buffer.from([k.isWritable ? 1 : 0]));
  return sha256([
    Buffer.from('coldseal-quantum:execute:v1'), PROGRAM_ID.toBuffer(), state.toBuffer(), u64(expirySlot),
    inner.programId.toBuffer(), Buffer.from([inner.keys.length]),
    ...inner.keys.flatMap((k, i) => [k.pubkey.toBuffer(), flags[i]]),
    inner.data,
  ]);
}

export function executeIx(state, buffer, inner, expirySlot) {
  const authority = authorityOf(state);
  const stranger = inner.keys.find((k) => k.isSigner && !k.pubkey.equals(authority));
  if (stranger) throw new Error('Only the quantum authority may sign the inner instruction');
  return new TransactionInstruction({
    programId: PROGRAM_ID,
    keys: [
      { pubkey: state, isSigner: false, isWritable: true },
      { pubkey: authority, isSigner: false, isWritable: inner.keys.some((k) => k.pubkey.equals(authority) && k.isWritable) },
      { pubkey: buffer, isSigner: false, isWritable: true },
      { pubkey: inner.programId, isSigner: false, isWritable: false },
      ...inner.keys.map((k) => ({ pubkey: k.pubkey, isSigner: false, isWritable: k.isWritable })),
    ],
    data: Buffer.concat([
      Buffer.from([2]), u64(expirySlot), Buffer.from([inner.keys.length]),
      Buffer.from(inner.keys.map((k) => (k.isWritable ? 1 : 0))), inner.data,
    ]),
  });
}

export const rotateDigest = (state, newPublicKey, expirySlot) =>
  sha256([Buffer.from('coldseal-quantum:rotate:v1'), PROGRAM_ID.toBuffer(), state.toBuffer(), u64(expirySlot), newPublicKey]);

export const rotateIx = (state, buffer, newPublicKey, expirySlot) =>
  new TransactionInstruction({
    programId: PROGRAM_ID,
    keys: [{ pubkey: state, isSigner: false, isWritable: true }, { pubkey: buffer, isSigner: false, isWritable: true }],
    data: Buffer.concat([Buffer.from([3]), u64(expirySlot), newPublicKey]),
  });

export const computeLimitIx = () => ComputeBudgetProgram.setComputeUnitLimit({ units: 400_000 });

/**
 * Signs `inner` with the key file, uploads the signature and executes it.
 * `send(instructions)` submits a transaction paid and signed by `payer`.
 */
export async function runAsQuantum({ send, payer, state, buffer, keyFile, inner, expirySlot }) {
  const signature = signer(['sign', keyFile, executeDigest(state, inner, expirySlot).toString('hex')]);
  // The pieces do not overlap, so they can be uploaded together.
  await Promise.all(writeIxs(buffer, payer, signature).map((ix) => send([ix])));
  return send([computeLimitIx(), executeIx(state, buffer, inner, expirySlot)]);
}
