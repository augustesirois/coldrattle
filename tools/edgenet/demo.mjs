#!/usr/bin/env node
// Live Coldrattle demo on Solana Edgenet, run by .github/workflows/deploy-edgenet.yml.
//
// A throwaway ML-DSA-44 key (typed signer, SIMD-0759) pays for everything. The vault address is a
// fresh Ed25519 key that signs only the create and init transactions. WOTS keys and signatures come
// from tools/wots.py (one implementation, no port), with a fresh random seed handed over in the
// environment. Every step reads the accounts back and checks the exact expected values.
//
// Environment:
//   TYPEDSIGNER   path to curbline's packages/typedsigner/dist/index.js
//   RPC           Edgenet RPC URL
//   PROGRAM_ID    the deployed Coldrattle program
//   PAYER         plaintext typedsigner keystore of the ML-DSA payer (runner temp only)
//   WOTS          path to tools/wots.py
//   OUT_JSON      where to write the results (JSON)
//   OUT_MD        where to write the Markdown report
// Nothing secret is printed or written: the WOTS seed and the Ed25519 vault key live in memory only.
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const env = (k) => {
  const v = process.env[k];
  if (!v) throw new Error(`missing env ${k}`);
  return v;
};
const ts = await import(pathToFileURL(env('TYPEDSIGNER')).href);
const { Rpc, Sender, loadSigner, generate, createAccount, transferSol, addressBytes, toHex, fromHex, concat } = ts;

const rpc = new Rpc(env('RPC'));
const sender = new Sender(rpc);
const PROGRAM_ID = env('PROGRAM_ID');
const WOTS = env('WOTS');

const RENT = 1_224_960n; // src/Vault.antt RENT: the rent-exempt minimum of a 48-byte account
const DEPOSIT = 5_000_000_000n;
const SPEND0 = 1_000_000_000n;
const SPEND1 = 1_500_000_000n;
const SPEND_CU = 1_400_000; // README bound: at most 1,277,498 CU
const SMALL_CU = 200_000;
const LOADED = 524_288; // loaded-accounts data limit (the program's ProgramData is ~162 KB)
const MAGIC = new TextEncoder().encode('coldvlt1');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex = (a) => toHex(addressBytes(a));
const u64le = (n) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), true);
  return b;
};
const vaultData = (c, commit) => toHex(concat(MAGIC, u64le(c), fromHex(commit)));
const eq = (got, want, what) => {
  if (String(got) !== String(want)) throw new Error(`${what}: got ${got}, expected ${want}`);
};

// WOTS through tools/wots.py; the seed goes in the child's environment, never on a command line
const wotsSeed = randomBytes(32).toString('hex');
const wots = (...args) =>
  execFileSync('python3', [WOTS, ...args.map(String)], {
    env: { ...process.env, COLDRATTLE_WOTS_SEED: wotsSeed },
    encoding: 'utf8',
  }).trim();

const payer = await loadSigner(env('PAYER'), { allowPlaintext: true, warn: () => {} });
if (payer.kind !== 'ml-dsa-44') throw new Error('the payer must be an ML-DSA-44 typed signer');
const vault = generate('ed25519').signer;
const recipient0 = generate('ed25519').signer.address;
const recipient1 = generate('ed25519').signer.address;

const steps = [];
const results = {
  cluster: 'edgenet',
  programId: PROGRAM_ID,
  payer: payer.address,
  payerKind: payer.kind,
  vault: vault.address,
  recipients: [recipient0, recipient1],
  steps,
};

async function account(a) {
  for (let i = 0; i < 5; i++) {
    try {
      return await rpc.getAccountInfo(a);
    } catch (e) {
      if (i === 4) throw e;
      await sleep(2000);
    }
  }
}
async function balance(a) {
  const acc = await account(a);
  return acc ? acc.lamports : 0n;
}
async function txMeta(txid) {
  for (let i = 0; i < 30; i++) {
    const tx = await rpc.getTransaction(txid).catch(() => null);
    if (tx && tx.meta) return tx.meta;
    await sleep(1500);
  }
  throw new Error(`getTransaction(${txid}) returned nothing`);
}

async function send(name, ixs, { signers = [], cu = SMALL_CU, expectErr = null } = {}) {
  const r = await sender.send(ixs, {
    feePayer: payer,
    signers,
    mode: 'v2',
    computeUnitLimit: cu,
    loadedAccountsDataSizeLimit: LOADED,
    commitment: 'confirmed',
    timeoutMs: 120_000,
  });
  const meta = await txMeta(r.txid);
  const step = {
    step: name,
    txid: r.txid,
    slot: r.slot,
    bytes: r.bytes,
    cuLimit: cu,
    computeUnitsConsumed: meta.computeUnitsConsumed ?? null,
    fee: meta.fee,
    err: r.err,
  };
  steps.push(step);
  console.log(`${name}: ${r.txid} slot ${r.slot}, ${r.bytes} B, ${step.computeUnitsConsumed} CU, err ${JSON.stringify(r.err)}`);
  if (expectErr === null) {
    if (r.err !== null) throw new Error(`${name} failed onchain: ${JSON.stringify(r.err)}`);
  } else if (JSON.stringify(r.err) !== JSON.stringify(expectErr)) {
    throw new Error(`${name}: expected ${JSON.stringify(expectErr)}, got ${JSON.stringify(r.err)}`);
  }
  return step;
}

async function simulate(name, ixs, expectErr) {
  const built = await sender.build(ixs, {
    feePayer: payer,
    mode: 'v2',
    computeUnitLimit: SPEND_CU,
    loadedAccountsDataSizeLimit: LOADED,
  });
  const v = await rpc.simulateRaw(built.wire, { sigVerify: true });
  const step = {
    step: name,
    simulated: true,
    txid: null,
    computeUnitsConsumed: v.unitsConsumed ?? null,
    err: v.err,
    logs: (v.logs ?? []).slice(-4),
  };
  steps.push(step);
  console.log(`${name} (simulated): ${step.computeUnitsConsumed} CU, err ${JSON.stringify(v.err)}`);
  if (JSON.stringify(v.err) !== JSON.stringify(expectErr)) {
    throw new Error(`${name}: expected ${JSON.stringify(expectErr)}, got ${JSON.stringify(v.err)}`);
  }
  return step;
}

const vaultIx = (accounts, data) => ({ programId: PROGRAM_ID, accounts, data: fromHex(data) });
const spendIx = (recipient, data) =>
  vaultIx(
    [
      { address: vault.address, isSigner: false, isWritable: true },
      { address: recipient, isSigner: false, isWritable: true },
    ],
    data,
  );
const custom = (n) => ({ InstructionError: [0, { Custom: n }] });

async function expectVault(lamports, data, what) {
  const acc = await account(vault.address);
  if (!acc) throw new Error(`${what}: vault account missing`);
  eq(acc.owner, PROGRAM_ID, `${what}: vault owner`);
  eq(acc.lamports, lamports, `${what}: vault lamports`);
  eq(toHex(acc.data), data, `${what}: vault data`);
  return acc;
}

// --- 0. the starting point ---
const rentRpc = await rpc.getMinimumBalanceForRentExemption(48);
eq(rentRpc, RENT, 'rent-exempt minimum of 48 bytes (the program hard-codes it)');
const vk = hex(vault.address);
const C = [0, 1, 2].map((k) => wots('commit', vk, k));
const payerBefore = await balance(payer.address);
eq(await account(vault.address), null, 'vault address is fresh');
eq(await balance(recipient0), 0n, 'recipient 0 is fresh');
eq(await balance(recipient1), 0n, 'recipient 1 is fresh');
results.commitments = C;
results.payerBefore = String(payerBefore);

// --- 1. create the vault account: System CreateAccount, 48 bytes, owner = the program ---
await send(
  'create vault account (System CreateAccount, 48 B, owner = Coldrattle)',
  [createAccount({ from: payer.address, newAccount: vault.address, lamports: RENT, space: 48, owner: PROGRAM_ID })],
  { signers: [vault] },
);
await expectVault(RENT, '00'.repeat(48), 'after create');

// --- 2. init (op 0): the vault key signs once, stores magic, counter 0, C0 ---
await send(
  'init (op 0): counter 0, commitment C0',
  [vaultIx([{ address: vault.address, isSigner: true, isWritable: true }], '00' + C[0])],
  { signers: [vault] },
);
await expectVault(RENT, vaultData(0, C[0]), 'after init');

// --- 3. deposit: a plain System transfer, signed by the ML-DSA payer ---
await send('deposit 5 SOL (System transfer from the ML-DSA payer)', [transferSol(payer.address, vault.address, DEPOSIT)]);
await expectVault(RENT + DEPOSIT, vaultData(0, C[0]), 'after deposit');

// --- 4. spend (op 1) at counter 0: 1 SOL to a fresh recipient, WOTS signature, next = C1 ---
const s0 = JSON.parse(wots('spend', vk, 0, hex(recipient0), SPEND0, C[1]));
const st0 = await send('spend 1 SOL at counter 0 (WOTS signature), next commitment C1', [spendIx(recipient0, s0.data)], {
  cu: SPEND_CU,
});
st0.chainHashes = s0.chain_hashes;
st0.cuModel = 134 * s0.chain_hashes + 149_888;
await expectVault(RENT + DEPOSIT - SPEND0, vaultData(1, C[1]), 'after spend 0');
eq(await balance(recipient0), SPEND0, 'recipient 0 balance');

// --- 5. rejected attempts ---
// 5a. replay of the same spend data, simulated: its "next" is now the stored commitment (error 13)
await simulate('replay spend 0 (simulated)', [spendIx(recipient0, s0.data)], custom(13));
// 5b. the same replay sent for real: it lands, fails with error 13, the payer pays the fee, nothing moves
await send('replay spend 0 (sent; refused onchain, Custom 13)', [spendIx(recipient0, s0.data)], {
  cu: SPEND_CU,
  expectErr: custom(13),
});
await expectVault(RENT + DEPOSIT - SPEND0, vaultData(1, C[1]), 'after the refused replay');
eq(await balance(recipient0), SPEND0, 'recipient 0 balance after the refused replay');
// 5c. the old signature with another next commitment, simulated: full verify, bad signature (error 14)
const tampered = s0.data.slice(0, 2 * 9) + C[2] + s0.data.slice(2 * 41);
await simulate('old counter-0 signature, next commitment changed (simulated)', [spendIx(recipient0, tampered)], custom(14));

// --- 6. second spend at counter 1: 1.5 SOL to another fresh recipient, next = C2 ---
const s1 = JSON.parse(wots('spend', vk, 1, hex(recipient1), SPEND1, C[2]));
const st1 = await send('spend 1.5 SOL at counter 1 (WOTS signature), next commitment C2', [spendIx(recipient1, s1.data)], {
  cu: SPEND_CU,
});
st1.chainHashes = s1.chain_hashes;
st1.cuModel = 134 * s1.chain_hashes + 149_888;
const vaultEnd = RENT + DEPOSIT - SPEND0 - SPEND1;
await expectVault(vaultEnd, vaultData(2, C[2]), 'after spend 1');
eq(await balance(recipient1), SPEND1, 'recipient 1 balance');

// --- 7. the payer paid exactly rent + deposit + the fees ---
const payerAfter = await balance(payer.address);
const fees = steps.filter((s) => !s.simulated).reduce((n, s) => n + BigInt(s.fee), 0n);
eq(payerBefore - payerAfter, RENT + DEPOSIT + fees, 'payer spent rent + deposit + fees');

Object.assign(results, {
  payerAfter: String(payerAfter),
  feesTotal: String(fees),
  final: {
    vault: { lamports: String(vaultEnd), counter: 2, commitment: C[2] },
    recipient0: String(SPEND0),
    recipient1: String(SPEND1),
  },
});
writeFileSync(env('OUT_JSON'), JSON.stringify(results, null, 1));

// --- the report ---
const sol = (l) => (Number(l) / 1e9).toFixed(9).replace(/0+$/, '').replace(/\.$/, '');
const md = [];
md.push('## Live demo on Edgenet');
md.push('');
md.push(`Paid and signed by the ML-DSA-44 typed signer \`${payer.address}\`. Vault \`${vault.address}\` (its Ed25519 key signed only create and init).`);
md.push('');
md.push('| # | step | txid (hex, as typedsigner computes it) | CU used | fee | result |');
md.push('|---|---|---|---:|---:|---|');
steps.forEach((s, i) => {
  const id = s.simulated ? '(simulateTransaction, not sent)' : `\`${s.txid}\``;
  const res = s.err === null ? 'ok' : `\`${JSON.stringify(s.err)}\``;
  md.push(`| ${i + 1} | ${s.step} | ${id} | ${s.computeUnitsConsumed ?? '?'} | ${s.fee ?? '-'} | ${res} |`);
});
md.push('');
md.push(`Spend at counter 0: ${st0.chainHashes} chain hashes, ${st0.computeUnitsConsumed} CU used (README model \`134 × hashes + 149,888\` = ${st0.cuModel}).`);
md.push(`Spend at counter 1: ${st1.chainHashes} chain hashes, ${st1.computeUnitsConsumed} CU used (model ${st1.cuModel}).`);
md.push('');
md.push('| account | before | after |');
md.push('|---|---:|---:|');
md.push(`| payer (ML-DSA) | ${sol(payerBefore)} SOL | ${sol(payerAfter)} SOL |`);
md.push(`| vault | 0 | ${sol(vaultEnd)} SOL (counter 2, commitment C2) |`);
md.push(`| recipient 0 \`${recipient0}\` | 0 | ${sol(SPEND0)} SOL |`);
md.push(`| recipient 1 \`${recipient1}\` | 0 | ${sol(SPEND1)} SOL |`);
md.push('');
md.push(`Every balance and the vault's 48 data bytes were read back after each step and matched exactly. The payer spent rent + deposit + ${fees} lamports of fees.`);
md.push('');
writeFileSync(env('OUT_MD'), md.join('\n'));
console.log('demo ok');
