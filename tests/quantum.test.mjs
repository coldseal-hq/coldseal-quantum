// Both programs in LiteSVM: a post-quantum key owns a Coldseal position.
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { it } from 'node:test';
import { fileURLToPath } from 'node:url';
import * as c from '@coldseal/program/client';
import { getTransactionDecoder } from '@solana/kit';
import { Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction } from '@solana/web3.js';
import { Clock, FailedTransactionMetadata, LiteSVM } from 'litesvm';
import * as q from '../client/index.mjs';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
process.env.COLDSEAL_SIGNER ||= path.join(root, 'target/release/coldseal-quantum-signer');
const QUANTUM_SO = process.env.QUANTUM_SO || path.join(root, 'target/deploy/coldseal_quantum.so');
const COLDSEAL_SO = process.env.COLDSEAL_SO || path.join(root, '../coldseal-program/target/deploy/coldseal.so');
const U = 1_000_000n;

it('a quantum key deposits, trades and withdraws; forgeries are rejected', async () => {
  const svm = new LiteSVM();
  svm.addProgramFromFile(c.PROGRAM_ID.toBase58(), COLDSEAL_SO);
  svm.addProgramFromFile(q.PROGRAM_ID.toBase58(), QUANTUM_SO);
  let slot = 1000n;
  let time = 1_800_000_000n;
  const warp = (slots = 0n) => {
    slot += slots;
    time += 1n;
    svm.setClock(new Clock(slot, 0n, 0n, 0n, time));
  };
  warp();
  const connection = { getMinimumBalanceForRentExemption: async (n) => Number(svm.minimumBalanceForRentExemption(BigInt(n))) };
  const send = async (instructions, ...signers) => {
    svm.expireBlockhash();
    const tx = new Transaction().add(...instructions);
    tx.recentBlockhash = svm.latestBlockhash();
    tx.feePayer = signers[0].publicKey;
    tx.sign(...signers);
    const r = svm.sendTransaction(getTransactionDecoder().decode(tx.serialize()));
    if (r instanceof FailedTransactionMetadata) throw new Error(`${r.err()}\n${r.meta().logs().join('\n')}`);
  };
  const read = (name, key) => c.decode(name, svm.getAccount(key.toBase58()).data);
  const tokens = (key) => c.tokenAmount(Uint8Array.from(svm.getAccount(key.toBase58()).data));

  // A market with a funded vault, run by ordinary keys.
  const [admin, keeper, mint, payer] = [0, 1, 2, 3].map(() => Keypair.generate());
  for (const k of [admin, keeper, payer]) svm.airdrop(k.publicKey.toBase58(), 100_000_000_000n);
  const ix = c.instructions(c.makeProgram({}));
  await send(c.createMintIxs(admin.publicKey, mint.publicKey, admin.publicKey, await connection.getMinimumBalanceForRentExemption(82)), admin, mint);
  await send([await ix.initializeConfig({ admin: admin.publicKey, mint: mint.publicKey, oracleAuthority: keeper.publicKey, keepers: [keeper.publicKey], bond: U })], admin);
  await send([await ix.createMarket({ admin: admin.publicKey, id: 0, symbol: 'SOL-PERP', maxLeverage: 10, maintenanceBps: 500, takerFeeBps: 5, oiCap: 1_000_000n * U, batchSlots: 25, revealSlots: 200 })], admin);
  const price = async (p) => {
    warp(1n);
    await send([await ix.setOraclePrice({ oracleAuthority: keeper.publicKey, id: 0, price: p, publishTime: time })], keeper);
  };
  await price(100n * U);
  await send([c.createAtaIx(admin.publicKey, admin.publicKey, mint.publicKey), c.mintToIx(mint.publicKey, c.ata(mint.publicKey, admin.publicKey), admin.publicKey, 10_000n * U),
    await ix.lpDeposit({ owner: admin.publicKey, mint: mint.publicKey, amount: 10_000n * U })], admin);

  // The quantum account.
  const dir = mkdtempSync(path.join(os.tmpdir(), 'xmss-'));
  const keyFile = path.join(dir, 'first.key');
  const reg = await q.registerIxs(connection, payer.publicKey, q.signer(['keygen', keyFile]));
  await send(reg.instructions, payer, reg.state, reg.buffer);
  const state = reg.state.publicKey;
  const buffer = reg.buffer.publicKey;
  const owner = q.authorityOf(state);
  await send([
    SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey: owner, lamports: 100_000_000 }),
    c.createAtaIx(payer.publicKey, owner, mint.publicKey),
    c.mintToIx(mint.publicKey, c.ata(mint.publicKey, owner), admin.publicKey, 500n * U),
  ], payer, admin);

  const paid = (instructions) => send(instructions, payer);
  const expiry = () => slot + 100n;
  const run = (inner, key = keyFile) => q.runAsQuantum({ send: paid, payer: payer.publicKey, state, buffer, keyFile: key, inner, expirySlot: expiry() });

  await run(await ix.initUser({ owner }));
  await run(await ix.deposit({ owner, mint: mint.publicKey, amount: 500n * U }));
  assert.equal(String(read('UserAccount', c.pdas.user(owner)).collateral), String(500n * U));

  // Sealed order owned by the quantum account.
  const market = c.pdas.market(0);
  const genesis = BigInt(read('Market', market).genesis_slot.toString());
  const batchId = (slot - genesis) / 25n + 2n;
  const order = { side: 0, size: 2n * U, limitPrice: 0n, leverage: 5, reduceOnly: false, salt: new Uint8Array(32).fill(7) };
  const hash = await c.orderHash({ owner, market, batchId, ...order });
  await run(await ix.commitOrder({ owner, id: 0, batchId, hash, bond: U }));
  warp(genesis + (batchId + 1n) * 25n - slot);
  await run(await ix.revealOrder({ owner, id: 0, batchId, ...order }));
  warp(200n);
  await price(100n * U);
  const rentPayer = read('Batch', c.pdas.batch(market, batchId)).rent_payer;
  await send([await ix.settleBatch({ caller: keeper.publicKey, id: 0, batchId, rentPayer, owners: [owner] })], keeper);
  assert.equal(String(read('UserAccount', c.pdas.user(owner)).positions[0].size), String(2n * U));

  // Forgeries.
  const withdraw = await ix.withdraw({ owner, mint: mint.publicKey, amount: 10n * U });
  const signature = q.signer(['sign', keyFile, q.executeDigest(state, withdraw, expiry()).toString('hex')]);
  const exp = expiry();
  const fresh = q.signer(['sign', keyFile, q.executeDigest(state, withdraw, exp).toString('hex')]);
  for (const w of q.writeIxs(buffer, payer.publicKey, fresh)) await paid([w]);
  const bigger = await ix.withdraw({ owner, mint: mint.publicKey, amount: 400n * U });
  await assert.rejects(paid([q.computeLimitIx(), q.executeIx(state, buffer, bigger, exp)]), /custom program error: 0x1\b/, 'changed amount');
  await assert.rejects(paid([q.computeLimitIx(), q.executeIx(state, buffer, withdraw, exp + 1n)]), /0x1\b/, 'changed expiry');
  await paid([q.computeLimitIx(), q.executeIx(state, buffer, withdraw, exp)]);
  await assert.rejects(paid([q.computeLimitIx(), q.executeIx(state, buffer, withdraw, exp)]), /0x2\b/, 'replay');
  assert.ok(signature.length === 1037);
  for (const w of q.writeIxs(buffer, payer.publicKey, signature)) await paid([w]);
  await assert.rejects(paid([q.computeLimitIx(), q.executeIx(state, buffer, withdraw, exp)]), /0x2\b/, 'older leaf');

  // The authority cannot sign without the key: an ordinary wallet has no path.
  const stolen = new TransactionInstruction({ programId: withdraw.programId, data: withdraw.data, keys: withdraw.keys.map((k) => ({ ...k, isSigner: k.pubkey.equals(owner) ? false : k.isSigner })) });
  await assert.rejects(paid([stolen]), /signature|0xbc2|3010/i);

  // Rotate to a new key; the old one stops working.
  const nextFile = path.join(dir, 'second.key');
  const nextKey = q.signer(['keygen', nextFile]);
  const until = expiry();
  const rotation = q.signer(['sign', keyFile, q.rotateDigest(state, nextKey, until).toString('hex')]);
  for (const w of q.writeIxs(buffer, payer.publicKey, rotation)) await paid([w]);
  await paid([q.computeLimitIx(), q.rotateIx(state, buffer, nextKey, until)]);
  await assert.rejects(run(withdraw), /0x1\b/, 'old key');
  await run(withdraw, nextFile);
  assert.equal(tokens(c.ata(mint.publicKey, owner)), 20n * U);
});
