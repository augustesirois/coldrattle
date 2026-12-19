#!/usr/bin/env node
// Live token vault demo on Solana Edgenet, run by .github/workflows/deploy-edgenet.yml (program
// coldtokens). See docs/TOKENS.md.
//
// A throwaway ML-DSA-44 key (typed signer, SIMD-0759) pays for everything. A fresh Ed25519 key makes
// a test mint (6 decimals) and holds its authority; the vault address is a fresh Ed25519 key that
// signs only the create and init transactions. The vault's tokens sit in a token account owned by the
// PDA [vault] of the program. WOTS keys and signatures come from tools/wots.py, with a fresh random
// seed handed over in the environment. Every step reads the accounts back and checks exact values.
//
// Then a Token-2022 test mint: the same vault spends from a Token-2022 token account owned by the same PDA.
//
// Environment: TYPEDSIGNER, RPC, PROGRAM_ID, PAYER, WOTS, OUT_JSON, OUT_MD (as tools/edgenet/demo.mjs).
// Nothing secret is printed or written: the WOTS seed and the Ed25519 keys live in memory only.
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
const { Rpc, Sender, loadSigner, generate, createAccount, addressBytes, findProgramAddress, toHex, fromHex, concat } = ts;

const rpc = new Rpc(env('RPC'));
const sender = new Sender(rpc);
const PROGRAM_ID = env('PROGRAM_ID');
const WOTS = env('WOTS');

const TOKEN = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const MEMO = 'MemoSq4gqABAXKb96qnH8TYDA1nDsMRbUQAMBQ2xhn5S';
const TOKEN_2022 = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';
const TLEN = 56; // the token vault account
const MINT_LEN = 82;
const ACC_LEN = 165;
const DECIMALS = 6;
const SUPPLY = 1_000_000_000n; // 1,000 tokens
const DEPOSIT = 600_000_000n; // 600 tokens
const SPEND0 = 100_000_000n;
const SPEND1 = 250_000_000n;
const DEPOSIT22 = 400_000_000n;
const SPEND22 = 150_000_000n;
const SPEND_CU = 1_400_000;
const SMALL_CU = 200_000;
const LOADED = 1_048_576; // loaded-accounts data limit: the program's and the Token program's code
const MAGIC = new TextEncoder().encode('coldtkv1');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex = (a) => toHex(addressBytes(a));
const u64le = (n) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), true);
  return b;
};
const rdU64 = (d, o) => new DataView(d.buffer, d.byteOffset).getBigUint64(o, true);
const vaultData = (c, commit, bump) => toHex(concat(MAGIC, u64le(c), fromHex(commit), u64le(bump)));
const eq = (got, want, what) => {
  if (String(got) !== String(want)) throw new Error(`${what}: got ${got}, expected ${want}`);
};

const wotsSeed = randomBytes(32).toString('hex');
const wots = (...args) =>
  execFileSync('python3', [WOTS, ...args.map(String)], {
    env: { ...process.env, COLDRATTLE_WOTS_SEED: wotsSeed },
    encoding: 'utf8',
  }).trim();

const payer = await loadSigner(env('PAYER'), { allowPlaintext: true, warn: () => {} });
if (payer.kind !== 'ml-dsa-44') throw new Error('the payer must be an ML-DSA-44 typed signer');
const vault = generate('ed25519').signer;
const mintKey = generate('ed25519').signer;
const mintAuth = generate('ed25519').signer;
const pda = findProgramAddress([addressBytes(vault.address)], PROGRAM_ID);
const recipient0 = generate('ed25519').signer.address;
const recipient1 = generate('ed25519').signer.address;
const mint22 = generate('ed25519').signer;
const tok = {
  funder22: generate('ed25519').signer,
  vault22: generate('ed25519').signer,
  r22: generate('ed25519').signer,
  funder: generate('ed25519').signer, // owned by the mint authority
  vault: generate('ed25519').signer, // owned by the PDA
  r0: generate('ed25519').signer,
  r1: generate('ed25519').signer,
};

const steps = [];
const results = {
  cluster: 'edgenet',
  programId: PROGRAM_ID,
  payer: payer.address,
  payerKind: payer.kind,
  vault: vault.address,
  authorityPda: pda.address,
  bump: pda.bump,
  mint: mintKey.address,
  mint22: mint22.address,
  tokenAccounts: Object.fromEntries(Object.entries(tok).map(([k, s]) => [k, s.address])),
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
  // expectErr "any": any error, recorded as it came
  if (expectErr === 'any' ? v.err === null : JSON.stringify(v.err) !== JSON.stringify(expectErr)) {
    throw new Error(`${name}: expected ${JSON.stringify(expectErr)}, got ${JSON.stringify(v.err)}`);
  }
  return step;
}

// ---- SPL Token instructions (classic program)
const meta = (address, isSigner, isWritable) => ({ address, isSigner, isWritable });
const initMint2 = (mint, auth, programId = TOKEN) => ({
  programId,
  accounts: [meta(mint, false, true)],
  data: concat(Uint8Array.of(20, DECIMALS), addressBytes(auth), Uint8Array.of(0)),
});
const initAccount3 = (acc, mint, owner, programId = TOKEN) => ({
  programId,
  accounts: [meta(acc, false, true), meta(mint, false, false)],
  data: concat(Uint8Array.of(18), addressBytes(owner)),
});
const mintTo = (mint, dst, auth, amount, programId = TOKEN) => ({
  programId,
  accounts: [meta(mint, false, true), meta(dst, false, true), meta(auth, true, false)],
  data: concat(Uint8Array.of(7), u64le(amount)),
});
const splTransfer = (src, dst, auth, amount) => ({
  programId: TOKEN,
  accounts: [meta(src, false, true), meta(dst, false, true), meta(auth, true, false)],
  data: concat(Uint8Array.of(3), u64le(amount)),
});

const transferChecked = (src, mint, dst, auth, amount, programId) => ({
  programId,
  accounts: [meta(src, false, true), meta(mint, false, false), meta(dst, false, true), meta(auth, true, false)],
  data: concat(Uint8Array.of(12), u64le(amount), Uint8Array.of(DECIMALS)),
});

// ---- the token vault
const vaultIx = (accounts, data) => ({ programId: PROGRAM_ID, accounts, data: fromHex(data) });
const spendIx = (dst, data, { program = TOKEN, mint = mintKey.address, src = tok.vault.address } = {}) =>
  vaultIx(
    [
      meta(vault.address, false, true),
      meta(src, false, true),
      meta(mint, false, false),
      meta(dst, false, true),
      meta(pda.address, false, false),
      meta(program, false, false),
    ],
    data,
  );
const custom = (n) => ({ InstructionError: [0, { Custom: n }] });

const programOf = (k) => (k.endsWith('22') ? TOKEN_2022 : TOKEN);
async function tokenAmount(a, program = TOKEN) {
  const acc = await account(a);
  if (!acc) throw new Error(`token account ${a} missing`);
  eq(acc.owner, program, `owner of token account ${a}`);
  eq(acc.data.length, ACC_LEN, `size of token account ${a}`);
  return rdU64(acc.data, 64);
}
async function expectVault(data, what) {
  const acc = await account(vault.address);
  if (!acc) throw new Error(`${what}: vault account missing`);
  eq(acc.owner, PROGRAM_ID, `${what}: vault owner`);
  eq(toHex(acc.data), data, `${what}: vault data`);
  return acc;
}
async function expectTokens(want, what) {
  for (const [k, v] of Object.entries(want)) eq(await tokenAmount(tok[k].address, programOf(k)), v, `${what}: ${k} tokens`);
}

// --- 0. the starting point: the classic Token program is deployed on Edgenet ---
const tp = await account(TOKEN);
if (!tp || !tp.executable) throw new Error('the classic Token program is not deployed on this cluster');
const tp22 = await account(TOKEN_2022);
if (!tp22 || !tp22.executable) throw new Error('Token-2022 is not deployed on this cluster');
const [rentVault, rentMint, rentAcc] = await Promise.all([TLEN, MINT_LEN, ACC_LEN].map((n) => rpc.getMinimumBalanceForRentExemption(n)));
const vk = hex(vault.address);
const C = [0, 1, 2, 3].map((k) => wots('commit', vk, k));
eq(await account(vault.address), null, 'vault address is fresh');
results.commitments = C;
results.rent = { vault: String(rentVault), mint: String(rentMint), tokenAccount: String(rentAcc) };

// --- 1. a test mint (6 decimals), its authority a fresh Ed25519 key ---
await send(
  'create the test mint (System CreateAccount 82 B + InitializeMint2, 6 decimals)',
  [
    createAccount({ from: payer.address, newAccount: mintKey.address, lamports: rentMint, space: MINT_LEN, owner: TOKEN }),
    initMint2(mintKey.address, mintAuth.address),
  ],
  { signers: [mintKey] },
);

// --- 2. token accounts: the funder's, the vault's (owned by the PDA), two recipients' ---
const owners = { funder: mintAuth.address, vault: pda.address, r0: recipient0, r1: recipient1 };
for (const k of ['funder', 'vault', 'r0', 'r1']) {
  await send(
    `create token account "${k}" (owner ${k === 'vault' ? 'the vault PDA' : k})`,
    [
      createAccount({ from: payer.address, newAccount: tok[k].address, lamports: rentAcc, space: ACC_LEN, owner: TOKEN }),
      initAccount3(tok[k].address, mintKey.address, owners[k]),
    ],
    { signers: [tok[k]] },
  );
}
await send('mint 1,000 tokens to the funder', [mintTo(mintKey.address, tok.funder.address, mintAuth.address, SUPPLY)], {
  signers: [mintAuth],
});

// --- 3. the vault: create (56 B, owner = coldtokens) and init (op 0) with C0 and the PDA bump ---
await send(
  'create vault account (System CreateAccount, 56 B, owner = coldtokens)',
  [createAccount({ from: payer.address, newAccount: vault.address, lamports: rentVault, space: TLEN, owner: PROGRAM_ID })],
  { signers: [vault] },
);
await expectVault('00'.repeat(TLEN), 'after create');
await send(
  'init (op 0): counter 0, commitment C0, PDA bump',
  [vaultIx([meta(vault.address, true, true)], '00' + C[0] + toHex(u64le(pda.bump)))],
  { signers: [vault] },
);
await expectVault(vaultData(0, C[0], pda.bump), 'after init');

// --- 4. deposit: a plain SPL transfer into the PDA's token account ---
await send('deposit 600 tokens (SPL Transfer to the PDA-owned token account)', [splTransfer(tok.funder.address, tok.vault.address, mintAuth.address, DEPOSIT)], {
  signers: [mintAuth],
});
await expectTokens({ funder: SUPPLY - DEPOSIT, vault: DEPOSIT, r0: 0n, r1: 0n }, 'after deposit');

// --- 5. token spend at counter 0: 100 tokens to recipient 0, WOTS signature, next = C1 ---
const tspend = (k, dst, amount, next) =>
  JSON.parse(wots('tspend', vk, k, hex(mintKey.address), hex(tok.vault.address), hex(dst), amount, next));
const s0 = tspend(0, tok.r0.address, SPEND0, C[1]);
// refusals before the real spend, simulated: a program that is not a token program in its place (15)
await simulate('token spend 0 with the Memo program as the token program (simulated)', [spendIx(tok.r0.address, s0.data, { program: MEMO })], custom(15));
const st0 = await send('token spend: 100 tokens at counter 0 (WOTS signature, CPI TransferChecked), next C1', [spendIx(tok.r0.address, s0.data)], {
  cu: SPEND_CU,
});
st0.chainHashes = s0.chain_hashes;
await expectVault(vaultData(1, C[1], pda.bump), 'after token spend 0');
await expectTokens({ vault: DEPOSIT - SPEND0, r0: SPEND0, r1: 0n }, 'after token spend 0');

// --- 6. rejected attempts ---
await simulate('replay token spend 0 (simulated)', [spendIx(tok.r0.address, s0.data)], custom(13));
await send('replay token spend 0 (sent; refused onchain, Custom 13)', [spendIx(tok.r0.address, s0.data)], {
  cu: SPEND_CU,
  expectErr: custom(13),
});
await expectVault(vaultData(1, C[1], pda.bump), 'after the refused replay');
await expectTokens({ vault: DEPOSIT - SPEND0, r0: SPEND0 }, 'after the refused replay');
const tampered = s0.data.slice(0, 2 * 9) + C[2] + s0.data.slice(2 * 41);
await simulate('old counter-0 signature, next commitment changed (simulated)', [spendIx(tok.r0.address, tampered)], custom(14));
const s1x = tspend(1, tok.r0.address, SPEND1, C[2]);
await simulate('counter-1 signature for recipient 0, sent to recipient 1 (simulated)', [spendIx(tok.r1.address, s1x.data)], custom(14));

// --- 7. second token spend at counter 1: 250 tokens to recipient 1, next = C2 ---
const s1 = tspend(1, tok.r1.address, SPEND1, C[2]);
const st1 = await send('token spend: 250 tokens at counter 1 (WOTS signature), next C2', [spendIx(tok.r1.address, s1.data)], {
  cu: SPEND_CU,
});
st1.chainHashes = s1.chain_hashes;
await expectVault(vaultData(2, C[2], pda.bump), 'after token spend 1');
const final = { funder: SUPPLY - DEPOSIT, vault: DEPOSIT - SPEND0 - SPEND1, r0: SPEND0, r1: SPEND1 };
await expectTokens(final, 'after token spend 1');

// --- 8. Token-2022: a second mint under Token-2022, the same vault and PDA, the next counter ---
await send(
  'Token-2022: create a test mint (82 B + InitializeMint2, 6 decimals)',
  [
    createAccount({ from: payer.address, newAccount: mint22.address, lamports: rentMint, space: MINT_LEN, owner: TOKEN_2022 }),
    initMint2(mint22.address, mintAuth.address, TOKEN_2022),
  ],
  { signers: [mint22] },
);
const owners22 = { funder22: mintAuth.address, vault22: pda.address, r22: recipient0 };
for (const k of ['funder22', 'vault22', 'r22']) {
  await send(
    `Token-2022: create token account "${k}" (owner ${k === 'vault22' ? 'the vault PDA' : k})`,
    [
      createAccount({ from: payer.address, newAccount: tok[k].address, lamports: rentAcc, space: ACC_LEN, owner: TOKEN_2022 }),
      initAccount3(tok[k].address, mint22.address, owners22[k], TOKEN_2022),
    ],
    { signers: [tok[k]] },
  );
}
await send('Token-2022: mint 1,000 tokens to the funder', [mintTo(mint22.address, tok.funder22.address, mintAuth.address, SUPPLY, TOKEN_2022)], {
  signers: [mintAuth],
});
await send(
  'Token-2022: deposit 400 tokens (TransferChecked to the PDA-owned token account)',
  [transferChecked(tok.funder22.address, mint22.address, tok.vault22.address, mintAuth.address, DEPOSIT22, TOKEN_2022)],
  { signers: [mintAuth] },
);
await expectTokens({ funder22: SUPPLY - DEPOSIT22, vault22: DEPOSIT22, r22: 0n }, 'after the Token-2022 deposit');
const s2 = JSON.parse(wots('tspend', vk, 2, hex(mint22.address), hex(tok.vault22.address), hex(tok.r22.address), SPEND22, C[3]));
const t22 = { program: TOKEN_2022, mint: mint22.address, src: tok.vault22.address };
await simulate('Token-2022 spend named with the classic Token program (simulated; the classic program refuses)', [spendIx(tok.r22.address, s2.data, { ...t22, program: TOKEN })], 'any');
const st2 = await send('token spend: 150 Token-2022 tokens at counter 2 (WOTS signature, CPI to Token-2022), next C3', [spendIx(tok.r22.address, s2.data, t22)], {
  cu: SPEND_CU,
});
st2.chainHashes = s2.chain_hashes;
await expectVault(vaultData(3, C[3], pda.bump), 'after the Token-2022 spend');
const final22 = { funder22: SUPPLY - DEPOSIT22, vault22: DEPOSIT22 - SPEND22, r22: SPEND22 };
await expectTokens(final22, 'after the Token-2022 spend');
await expectTokens(final, 'classic accounts after the Token-2022 spend');
await send('replay the Token-2022 spend (sent; refused onchain, Custom 13)', [spendIx(tok.r22.address, s2.data, t22)], {
  cu: SPEND_CU,
  expectErr: custom(13),
});
await expectTokens(final22, 'after the refused Token-2022 replay');
Object.assign(final, final22);

Object.assign(results, {
  final: Object.fromEntries(Object.entries(final).map(([k, v]) => [k, String(v)])),
  vaultEnd: { counter: 3, commitment: C[3], bump: pda.bump },
});
writeFileSync(env('OUT_JSON'), JSON.stringify(results, null, 1));

// --- the report ---
const toks = (n) => (Number(n) / 10 ** DECIMALS).toFixed(DECIMALS).replace(/0+$/, '').replace(/\.$/, '');
const md = [];
md.push('## Live token vault demo on Edgenet');
md.push('');
md.push(`Paid and signed by the ML-DSA-44 typed signer \`${payer.address}\`. Vault \`${vault.address}\` (its Ed25519 key signed only create and init); authority PDA \`${pda.address}\` (bump ${pda.bump}); classic test mint \`${mintKey.address}\` and Token-2022 test mint \`${mint22.address}\` (${DECIMALS} decimals each).`);
md.push('');
md.push('| # | step | txid (hex, as typedsigner computes it) | bytes | CU used | fee | result |');
md.push('|---|---|---|---:|---:|---:|---|');
steps.forEach((s, i) => {
  const id = s.simulated ? '(simulateTransaction, not sent)' : `\`${s.txid}\``;
  const res = s.err === null ? 'ok' : `\`${JSON.stringify(s.err)}\``;
  md.push(`| ${i + 1} | ${s.step} | ${id} | ${s.bytes ?? '-'} | ${s.computeUnitsConsumed ?? '?'} | ${s.fee ?? '-'} | ${res} |`);
});
md.push('');
md.push(`Token spend at counter 0: ${st0.chainHashes} chain hashes, ${st0.computeUnitsConsumed} CU. At counter 1: ${st1.chainHashes} chain hashes, ${st1.computeUnitsConsumed} CU. Token-2022 spend at counter 2: ${st2.chainHashes} chain hashes, ${st2.computeUnitsConsumed} CU.`);
md.push('');
md.push('| token account | owner | after |');
md.push('|---|---|---:|');
md.push(`| funder \`${tok.funder.address}\` | mint authority | ${toks(final.funder)} |`);
md.push(`| vault \`${tok.vault.address}\` | vault PDA | ${toks(final.vault)} |`);
md.push(`| recipient 0 \`${tok.r0.address}\` | \`${recipient0}\` | ${toks(final.r0)} |`);
md.push(`| recipient 1 \`${tok.r1.address}\` | \`${recipient1}\` | ${toks(final.r1)} |`);
md.push(`| Token-2022 funder \`${tok.funder22.address}\` | mint authority | ${toks(final.funder22)} |`);
md.push(`| Token-2022 vault \`${tok.vault22.address}\` | vault PDA | ${toks(final.vault22)} |`);
md.push(`| Token-2022 recipient \`${tok.r22.address}\` | \`${recipient0}\` | ${toks(final.r22)} |`);
md.push('');
md.push("Every token balance and the vault's 56 data bytes were read back after each step and matched exactly.");
md.push('');
writeFileSync(env('OUT_MD'), md.join('\n'));
console.log('token demo ok');
