// Devnet demo: an XMSS key opens and closes a sealed position, then withdraws.
// PAYER_KEYPAIR pays fees only; it cannot touch the quantum account's funds.
import { mkdirSync, readFileSync } from 'node:fs';
import * as c from '@coldseal/program/client';
import { Connection, Keypair, PublicKey, SystemProgram, TransactionInstruction } from '@solana/web3.js';
import * as q from '../client/index.mjs';

const RPC = process.env.SOLANA_DEVNET_RPC_URL || 'https://api.devnet.solana.com';
const FAUCET = process.env.COLDSEAL_FAUCET_URL || 'https://coldseal.xyz/api/faucet';
const U = 1_000_000n;
const deployment = JSON.parse(readFileSync(new URL('../deployment.devnet.json', import.meta.url)));
// The public devnet RPC limits bursts: wait and try again.
async function patientFetch(url, options) {
  for (let attempt = 0; ; attempt++) {
    const r = await fetch(url, options).catch((error) => (attempt < 8 ? null : Promise.reject(error)));
    if (r && ((r.status !== 429 && r.status < 500) || attempt >= 8)) return r;
    await new Promise((resolve) => setTimeout(resolve, 600 * (attempt + 1)));
  }
}
const connection = new Connection(RPC, { commitment: 'confirmed', fetch: patientFetch, disableRetryOnRateLimit: true });
if ((await connection.getGenesisHash()) !== 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG') throw new Error('Devnet only');
if (!process.env.PAYER_KEYPAIR) throw new Error('Set PAYER_KEYPAIR to a devnet-only secret key (JSON array)');
const payer = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(process.env.PAYER_KEYPAIR)));
const mint = new PublicKey(deployment.mint);
const ix = c.instructions(c.makeProgram(connection));
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const log = (text) => console.log(`${new Date().toISOString()}  ${text}`);
const send = (instructions, ...extra) => c.sendWithKeys(connection, instructions, [payer, ...extra]);

async function balance(owner) {
  const a = await connection.getAccountInfo(c.ata(mint, owner), 'confirmed');
  return a ? c.tokenAmount(a.data) : 0n;
}
const read = async (name, key) => {
  const a = await connection.getAccountInfo(key, 'confirmed');
  return a && c.decode(name, a.data);
};
const transferTokens = (from, to, authority, amount) => {
  const data = Buffer.alloc(9);
  data[0] = 3;
  data.writeBigUInt64LE(amount, 1);
  return new TransactionInstruction({
    programId: c.TOKEN_PROGRAM, data,
    keys: [{ pubkey: from, isSigner: false, isWritable: true }, { pubkey: to, isSigner: false, isWritable: true }, { pubkey: authority, isSigner: true, isWritable: false }],
  });
};

if ((await balance(payer.publicKey)) < 100n * U) {
  const r = await fetch(FAUCET, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ address: payer.publicKey.toBase58() }) });
  log(`faucet ${r.status}`);
  for (let i = 0; i < 20 && (await balance(payer.publicKey)) < 100n * U; i++) await sleep(2000);
  if ((await balance(payer.publicKey)) < 100n * U) throw new Error('The payer needs 100 devnet tUSDC');
}

mkdirSync('.keys', { recursive: true, mode: 0o700 });
const keyFile = `.keys/quantum-${Date.now()}.key`;
const reg = await q.registerIxs(connection, payer.publicKey, q.signer(['keygen', keyFile]));
const state = reg.state.publicKey;
const buffer = reg.buffer.publicKey;
const owner = q.authorityOf(state);
log(`registered ${await send(reg.instructions, reg.state, reg.buffer)}`);
log(`quantum account ${owner.toBase58()}`);
await send([
  SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey: owner, lamports: 50_000_000 }),
  c.createAtaIx(payer.publicKey, owner, mint),
  transferTokens(c.ata(mint, payer.publicKey), c.ata(mint, owner), payer.publicKey, 100n * U),
]);

async function run(label, inner) {
  const expirySlot = (await connection.getSlot('confirmed')) + 150;
  const signature = await q.runAsQuantum({ send, payer: payer.publicKey, state, buffer, keyFile, inner, expirySlot });
  log(`${label} ${signature}`);
}

async function sealedOrder(label, terms) {
  const market = c.pdas.market(0);
  const m = await read('Market', market);
  const [genesis, size] = [Number(m.genesis_slot), Number(m.batch_slots)];
  const batchId = BigInt(Math.floor(((await connection.getSlot('confirmed')) + 175 - genesis) / size));
  const order = { limitPrice: 0n, salt: crypto.getRandomValues(new Uint8Array(32)), ...terms };
  const hash = await c.orderHash({ owner, market, batchId, ...order });
  await run(`${label}: sealed`, await ix.commitOrder({ owner, id: 0, batchId, hash, bond: BigInt(deployment.bond) }));
  const close = genesis + (Number(batchId) + 1) * size;
  while ((await connection.getSlot('confirmed')) < close) await sleep(2000);
  await run(`${label}: revealed`, await ix.revealOrder({ owner, id: 0, batchId, ...order }));
  const commitment = c.pdas.commitment(market, batchId, owner);
  for (let i = 0; i < 90; i++) {
    await sleep(3000);
    if (!(await connection.getAccountInfo(commitment, 'confirmed'))) return log(`${label}: settled by the keeper`);
  }
  throw new Error('Not settled: is a keeper running?');
}

const position = async () => BigInt((await read('UserAccount', c.pdas.user(owner))).positions[0].size.toString());

await run('account opened', await ix.initUser({ owner }));
await run('deposited 50 tUSDC', await ix.deposit({ owner, mint, amount: 50n * U }));
await sealedOrder('long 0.5 SOL', { side: 0, size: U / 2n, leverage: 2, reduceOnly: false });
if ((await position()) !== U / 2n) throw new Error('The order did not fill');
await sealedOrder('close', { side: 1, size: U / 2n, leverage: 1, reduceOnly: true });
if ((await position()) !== 0n) throw new Error('The position did not close');

const free = BigInt((await read('UserAccount', c.pdas.user(owner))).collateral.toString());
await run('withdrew collateral', await ix.withdraw({ owner, mint, amount: free }));
await run('returned tUSDC to the payer', transferTokens(c.ata(mint, owner), c.ata(mint, payer.publicKey), owner, await balance(owner)));
const left = await connection.getBalance(owner, 'confirmed');
await run('returned SOL to the payer', SystemProgram.transfer({ fromPubkey: owner, toPubkey: payer.publicKey, lamports: left }));
log('done');
