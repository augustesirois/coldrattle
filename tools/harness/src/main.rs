//! coldrattle-harness: run the Coldrattle vault (an sBPF ELF) in LiteSVM through a scenario of
//! transactions, check each outcome, and print a Markdown report.
//!
//!   coldrattle-harness keys NAME...                       print the public keys of the named accounts
//!   coldrattle-harness run SCENARIO.json PROGRAM.so REPORT.md
//!   coldrattle-harness crosscheck SCENARIO.json PROGRAM.so N SEED DIR
//!                                       the scenario and N seeded mutations of it, each run's exact
//!                                       input region and LiteSVM's answer, for rattlesnake (see
//!                                       tools/rattlesnake/compare.py)
//!
//! Adapted from svm-antt's tools/sbpf/harness (Anatoly Yakovenko, Apache-2.0): same LiteSVM, same
//! key convention (an account `name` is the keypair seeded by sha256(name); the program is
//! "program"), same feature-set setup.
//!
//! Scenario: {"accounts": [{name, owner, lamports, data (hex)}],
//!            "steps": [{name, ixs: [ix...], expect, post?, expire?}]}
//!   ix: {"vault": {"metas": [[name, signer, writable], ...], "data": hex}}
//!     | {"create": {"from": name, "to": name, "lamports": n, "space": n}}   (System create_account, owner = the program)
//!     | {"transfer": {"from": name, "to": name, "lamports": n}}            (System transfer)
//!   expect: "ok" | {"custom": n}
//!   post: {"lamports": {name: n}, "data": {name: hex}}
//! Every transaction is paid by "payer", asks for 1,400,000 compute units, and is a legacy
//! transaction (its size is reported and must fit the 1232-byte packet).
use {
    litesvm::LiteSVM,
    serde_json::{json, Value},
    sha2::{Digest, Sha256},
    solana_account::{Account, AccountSharedData},
    solana_address::Address,
    solana_instruction::{account_meta::AccountMeta, Instruction},
    solana_keypair::Keypair,
    solana_message::Message,
    solana_program_runtime::serialization::serialize_parameters,
    solana_rent::Rent,
    solana_signer::Signer,
    solana_transaction::Transaction,
    solana_transaction_context::{instruction_accounts::InstructionAccount, transaction::TransactionContext, IndexOfAccount},
    std::fmt::Write as _,
};

const PACKET: usize = 1232;
const CU_LIMIT: u32 = 1_400_000;

fn seed_kp(name: &str) -> Keypair {
    let d: [u8; 32] = Sha256::digest(name.as_bytes()).into();
    Keypair::new_from_array(d)
}

fn hex_bytes(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("bad hex")).collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn b58_decode(s: &str) -> [u8; 32] {
    const A: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut n: Vec<u8> = vec![0; 32]; // big-endian
    for c in s.bytes() {
        let mut carry = A.iter().position(|&x| x == c).expect("base58") as u32;
        for b in n.iter_mut().rev() {
            carry += (*b as u32) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        assert_eq!(carry, 0, "base58 overflow");
    }
    n.try_into().unwrap()
}

struct World {
    svm: LiteSVM,
    prog: Address,
}

impl World {
    fn key(&self, name: &str) -> Address {
        match name {
            "$prog" => self.prog,
            "system" => Address::default(),
            _ => seed_kp(name).pubkey(),
        }
    }
}

fn u32le(x: u32) -> Vec<u8> {
    x.to_le_bytes().to_vec()
}
fn u64le(x: u64) -> Vec<u8> {
    x.to_le_bytes().to_vec()
}

fn build_ix(w: &World, ix: &Value, signers: &mut Vec<String>) -> Instruction {
    if let Some(v) = ix.get("vault") {
        let metas = v["metas"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| {
                let name = m[0].as_str().unwrap();
                let (s, wr) = (m[1].as_bool().unwrap(), m[2].as_bool().unwrap());
                if s {
                    signers.push(name.to_string());
                }
                let k = w.key(name);
                if wr { AccountMeta::new(k, s) } else { AccountMeta::new_readonly(k, s) }
            })
            .collect();
        Instruction { program_id: w.prog, accounts: metas, data: hex_bytes(v["data"].as_str().unwrap()) }
    } else if let Some(c) = ix.get("create") {
        let (from, to) = (c["from"].as_str().unwrap(), c["to"].as_str().unwrap());
        signers.push(from.to_string());
        signers.push(to.to_string());
        let mut data = u32le(0);
        data.extend(u64le(c["lamports"].as_u64().unwrap()));
        data.extend(u64le(c["space"].as_u64().unwrap()));
        data.extend(w.prog.as_ref());
        Instruction {
            program_id: Address::default(),
            accounts: vec![AccountMeta::new(w.key(from), true), AccountMeta::new(w.key(to), true)],
            data,
        }
    } else if let Some(t) = ix.get("transfer") {
        let (from, to) = (t["from"].as_str().unwrap(), t["to"].as_str().unwrap());
        signers.push(from.to_string());
        let mut data = u32le(2);
        data.extend(u64le(t["lamports"].as_u64().unwrap()));
        Instruction {
            program_id: Address::default(),
            accounts: vec![AccountMeta::new(w.key(from), true), AccountMeta::new(w.key(to), false)],
            data,
        }
    } else {
        panic!("unknown instruction {ix}")
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("keys") => {
            let mut m = serde_json::Map::new();
            for n in &args[2..] {
                let k = if n == "$prog" { seed_kp("program").pubkey() } else { seed_kp(n).pubkey() };
                m.insert(n.clone(), Value::String(to_hex(k.as_ref())));
            }
            println!("{}", serde_json::to_string_pretty(&Value::Object(m)).unwrap());
        }
        Some("run") => std::process::exit(run(&args[2], &args[3], &args[4])),
        Some("crosscheck") => std::process::exit(crosscheck(
            &args[2],
            &args[3],
            args[4].parse().expect("N"),
            args[5].parse().expect("SEED"),
            &args[6],
        )),
        _ => {
            eprintln!("usage: coldrattle-harness keys NAME... | run SCENARIO.json PROGRAM.so REPORT.md | crosscheck SCENARIO.json PROGRAM.so N SEED DIR");
            std::process::exit(2)
        }
    }
}

fn run(scenario: &str, so: &str, report: &str) -> i32 {
    let sc: Value = serde_json::from_str(&std::fs::read_to_string(scenario).unwrap()).unwrap();
    let elf = std::fs::read(so).unwrap();
    let mut w = world(&sc, &elf);
    let payer = seed_kp("payer");
    let cb_id = Address::new_from_array(b58_decode("ComputeBudget111111111111111111111111111111"));

    let mut out = String::new();
    writeln!(out, "| # | step | expected | result | CU | tx bytes | |").unwrap();
    writeln!(out, "|---|---|---|---|---:|---:|---|").unwrap();
    let mut failures = 0;
    for (i, st) in sc["steps"].as_array().unwrap().iter().enumerate() {
        let name = st["name"].as_str().unwrap();
        w.svm.expire_blockhash();
        let mut signer_names: Vec<String> = Vec::new();
        let mut ixs = vec![Instruction { program_id: cb_id, accounts: vec![], data: [vec![2u8], u32le(CU_LIMIT)].concat() }];
        for ix in st["ixs"].as_array().unwrap() {
            ixs.push(build_ix(&w, ix, &mut signer_names));
        }
        let mut kps: Vec<Keypair> = vec![seed_kp("payer")];
        for n in signer_names {
            if n != "payer" && !kps.iter().any(|k| k.pubkey() == seed_kp(&n).pubkey()) {
                kps.push(seed_kp(&n));
            }
        }
        let refs: Vec<&Keypair> = kps.iter().collect();
        let msg = Message::new(&ixs, Some(&payer.pubkey()));
        let size = 1 + 64 * kps.len() + msg.serialize().len();
        let tx = Transaction::new(&refs, msg, w.svm.latest_blockhash());
        let (got, cu, logs) = match w.svm.send_transaction(tx) {
            Ok(m) => ("ok".to_string(), m.compute_units_consumed, m.logs),
            Err(f) => (format!("{:?}", f.err), f.meta.compute_units_consumed, f.meta.logs),
        };
        let expect = &st["expect"];
        let (exp_s, mut pass) = if expect.as_str() == Some("ok") {
            ("ok".to_string(), got == "ok")
        } else if let Some(c) = expect.get("custom") {
            let c = c.as_u64().unwrap();
            (format!("Custom({c})"), got.contains(&format!("Custom({c})")))
        } else {
            panic!("bad expect in {name}")
        };
        let mut notes = Vec::new();
        if size > PACKET {
            pass = false;
            notes.push(format!("tx {size} > {PACKET} bytes"));
        }
        if let Some(post) = st.get("post") {
            for (acc, want) in post["lamports"].as_object().cloned().unwrap_or_default() {
                let have = w.svm.get_account(&w.key(&acc)).map(|a| a.lamports).unwrap_or(0);
                if have != want.as_u64().unwrap() {
                    pass = false;
                    notes.push(format!("{acc} lamports {have} != {want}"));
                }
            }
            for (acc, want) in post["data"].as_object().cloned().unwrap_or_default() {
                let have = w.svm.get_account(&w.key(&acc)).map(|a| to_hex(&a.data)).unwrap_or_default();
                if have != want.as_str().unwrap() {
                    pass = false;
                    notes.push(format!("{acc} data {have} != {want}"));
                }
            }
        }
        if !pass {
            failures += 1;
            eprintln!("FAIL {name}: got {got}; {}", notes.join("; "));
            for l in logs.iter().take(20) {
                eprintln!("  {l}");
            }
        }
        writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} |",
            i + 1,
            name,
            exp_s,
            got.replace('|', "/"),
            cu,
            size,
            if pass { "pass".to_string() } else { format!("FAIL {}", notes.join("; ")) }
        )
        .unwrap();
    }
    writeln!(out, "\n{} of {} steps as expected.", sc["steps"].as_array().unwrap().len() - failures, sc["steps"].as_array().unwrap().len()).unwrap();
    std::fs::write(report, &out).unwrap();
    print!("{out}");
    if failures > 0 { 1 } else { 0 }
}

/// The LiteSVM of every run: mainnet features, the program at seed_kp("program") under the
/// upgradeable loader, a funded payer and the scenario's accounts.
fn world(sc: &Value, elf: &[u8]) -> World {
    let svm = LiteSVM::default()
        .with_feature_set(LiteSVM::mainnet_feature_set())
        .with_builtins()
        .with_lamports(1_000_000_000_000_000)
        .with_sysvars()
        .with_feature_accounts()
        .with_default_programs()
        .with_sigverify(true)
        .with_blockhash_check(true);
    let prog = seed_kp("program").pubkey();
    let mut w = World { svm, prog };
    w.svm.add_program(prog, &elf).expect("program load");
    let payer = seed_kp("payer");
    w.svm.airdrop(&payer.pubkey(), 1_000_000_000_000).unwrap();
    for a in sc["accounts"].as_array().cloned().unwrap_or_default() {
        let k = w.key(a["name"].as_str().unwrap());
        let owner = w.key(a["owner"].as_str().unwrap_or("system"));
        w.svm
            .set_account(
                k,
                Account {
                    lamports: a["lamports"].as_u64().unwrap(),
                    data: hex_bytes(a["data"].as_str().unwrap_or("")),
                    owner,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
    }
    w
}

// ---- crosscheck: every run's exact input and LiteSVM's answer, for tools/rattlesnake/compare.py

/// Where Agave maps the input region, and the heap a transaction gets without RequestHeapFrame.
const MM_INPUT_START: u64 = 0x4_0000_0000;
const HEAP: u64 = 32 * 1024;

/// A run of the vault's instruction in the scenario: the base of the mutated runs.
struct Base {
    ix: Instruction,
    signers: Vec<String>,
    pre: Vec<(Address, Account)>,
}

/// splitmix64, so that a seed fixes every mutated run.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// The accounts of an instruction as they are now, each key once.
fn snapshot(w: &World, ix: &Instruction) -> Vec<(Address, Account)> {
    let mut out: Vec<(Address, Account)> = Vec::new();
    for m in &ix.accounts {
        if !out.iter().any(|(k, _)| *k == m.pubkey) {
            out.push((m.pubkey, w.svm.get_account(&m.pubkey).unwrap_or_default()));
        }
    }
    out
}

/// The input region that Agave 4.3.2 gives the program for `ix` in the transaction `msg`, written by
/// Agave's own `serialize_parameters` from the accounts as LiteSVM holds them now. It is written as
/// one flat buffer (virtual address space adjustments and direct mapping off): those two features only
/// split the same bytes into regions with their own permissions, and every byte stays at the address
/// where the program reads it. Also returns where each account's lamports and data are.
fn serialize(w: &World, msg: &Message, ix: &Instruction, pointers: bool) -> (Vec<u8>, Vec<Value>) {
    let pre = snapshot(w, ix);
    let keys: Vec<Address> = pre.iter().map(|(k, _)| *k).collect();
    let mut accounts: Vec<(Address, AccountSharedData)> =
        pre.into_iter().map(|(k, a)| (k, AccountSharedData::from(a))).collect();
    let loader = Address::new_from_array(b58_decode("BPFLoaderUpgradeab1e11111111111111111111111"));
    accounts.push((
        w.prog,
        AccountSharedData::from(Account { lamports: 1, data: vec![], owner: loader, executable: true, rent_epoch: 0 }),
    ));
    // The runtime takes signer and writable from the transaction, as Agave does.
    let metas: Vec<InstructionAccount> = ix
        .accounts
        .iter()
        .map(|m| {
            let t = keys.iter().position(|k| *k == m.pubkey).unwrap();
            let i = msg.account_keys.iter().position(|k| *k == m.pubkey).unwrap();
            #[allow(deprecated)]
            let writable = msg.is_maybe_writable(i, None);
            InstructionAccount::new(t as IndexOfAccount, msg.is_signer(i), writable)
        })
        .collect();
    let mut tc = TransactionContext::new(accounts, Rent::default(), 5, 64, 1);
    tc.configure_top_level_instruction_for_tests(keys.len() as IndexOfAccount, metas, ix.data.clone()).unwrap();
    tc.push().unwrap();
    let ic = tc.get_current_instruction_context().unwrap();
    let (mem, _regions, placed, _) = serialize_parameters(&ic, false, false, pointers).unwrap();
    let input = mem.as_slice().to_vec();
    let mut seen: Vec<Address> = Vec::new();
    let mut layout = Vec::new();
    for (j, (m, p)) in ix.accounts.iter().zip(placed.iter()).enumerate() {
        let dup = seen.contains(&m.pubkey);
        seen.push(m.pubkey);
        layout.push(json!({
            "index": j,
            "key": to_hex(m.pubkey.as_ref()),
            "dup": dup,
            "lamports_at": p.vm_lamports_addr - MM_INPUT_START,
            "data_at": p.vm_data_addr - MM_INPUT_START,
            "data_len": p.original_data_len,
        }));
    }
    (input, layout)
}

/// Sends the instructions, paid by "payer" and signed by the named accounts: (status, logs).
fn send(w: &mut World, ixs: &[Instruction], signers: &[String]) -> (String, Vec<String>) {
    let payer = seed_kp("payer");
    let mut kps: Vec<Keypair> = vec![seed_kp("payer")];
    for n in signers {
        if n != "payer" && !kps.iter().any(|k| k.pubkey() == seed_kp(n).pubkey()) {
            kps.push(seed_kp(n));
        }
    }
    let refs: Vec<&Keypair> = kps.iter().collect();
    let msg = Message::new(ixs, Some(&payer.pubkey()));
    let tx = Transaction::new(&refs, msg, w.svm.latest_blockhash());
    match w.svm.send_transaction(tx) {
        Ok(m) => ("ok".to_string(), m.logs),
        Err(f) => (format!("{:?}", f.err), f.meta.logs),
    }
}

/// "Program P consumed N of M compute units": the units the program used, and its budget.
fn consumed(logs: &[String], prog: &Address) -> Option<(u64, u64)> {
    let head = format!("Program {prog} consumed ");
    logs.iter().find_map(|l| {
        let mut it = l.strip_prefix(&head)?.split(' ');
        let n = it.next()?.parse().ok()?;
        if it.next()? != "of" {
            return None;
        }
        let m = it.next()?.parse().ok()?;
        Some((n, m))
    })
}

/// Changes a base run in one seeded way, and says how.
fn mutate(w: &World, rng: &mut Rng, ix: &mut Instruction, pre: &mut [(Address, Account)]) -> String {
    let d = &mut ix.data;
    let flip_any = |d: &mut Vec<u8>, rng: &mut Rng| -> String {
        if d.is_empty() {
            d.push(rng.next() as u8);
            return "one random byte".to_string();
        }
        let i = rng.below(d.len() as u64) as usize;
        let b = rng.below(8);
        d[i] ^= 1 << b;
        format!("data bit {i}.{b}")
    };
    match rng.below(10) {
        0 | 1 => {
            if d.len() > 41 {
                let i = 41 + rng.below((d.len() - 41) as u64) as usize;
                let b = rng.below(8);
                d[i] ^= 1 << b;
                format!("signature bit {i}.{b}")
            } else {
                flip_any(d, rng)
            }
        }
        2 => {
            let n = 1 + rng.below(4);
            (0..n).map(|_| flip_any(d, rng)).collect::<Vec<_>>().join(", ")
        }
        3 => {
            if d.is_empty() {
                return flip_any(d, rng);
            }
            let i = rng.below(d.len() as u64) as usize;
            let v = rng.next() as u8;
            d[i] = v;
            format!("data byte {i} = {v}")
        }
        4 => {
            if d.len() < 9 {
                return flip_any(d, rng);
            }
            let a = if rng.below(2) == 0 { rng.next() } else { rng.below(10_000_000_000) };
            d[1..9].copy_from_slice(&a.to_le_bytes());
            format!("amount = {a}")
        }
        5 => {
            let n = rng.below(d.len() as u64 + 17) as usize;
            let old = d.len();
            if n <= old {
                d.truncate(n);
            } else {
                for _ in old..n {
                    d.push(rng.next() as u8);
                }
            }
            format!("length {old} -> {n}")
        }
        6 => {
            if d.is_empty() {
                return flip_any(d, rng);
            }
            let v = if rng.below(2) == 0 { rng.below(3) as u8 } else { rng.next() as u8 };
            d[0] = v;
            format!("opcode = {v}")
        }
        7 => {
            let a = &mut pre[0].1;
            if a.data.is_empty() {
                return flip_any(d, rng);
            }
            let i = rng.below(a.data.len() as u64) as usize;
            let b = rng.below(8);
            a.data[i] ^= 1 << b;
            format!("first account's data bit {i}.{b}")
        }
        8 => {
            let a = &mut pre[0].1;
            let floor = w.svm.minimum_balance_for_rent_exemption(a.data.len());
            a.lamports = floor + rng.below(20_000_000_000);
            format!("first account's lamports = {}", a.lamports)
        }
        _ => "none (the base again)".to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn record(
    w: &World,
    cases: &mut Vec<u8>,
    lines: &mut String,
    id: usize,
    kind: &str,
    name: &str,
    mutation: &str,
    input: &[u8],
    layout: &[Value],
    status: &str,
    logs: &[String],
) -> bool {
    let Some((cu, budget)) = consumed(logs, &w.prog) else {
        eprintln!("not invoked: {kind} {name} {mutation}: {status}");
        return false;
    };
    cases.extend(budget.to_le_bytes());
    cases.extend(HEAP.to_le_bytes());
    cases.extend((input.len() as u64).to_le_bytes());
    cases.extend(input);
    let accounts: Vec<Value> = layout
        .iter()
        .map(|l| {
            let mut l = l.clone();
            let key = Address::new_from_array(hex_bytes(l["key"].as_str().unwrap()).try_into().unwrap());
            let a = w.svm.get_account(&key).unwrap_or_default();
            l["post_lamports"] = json!(a.lamports);
            l["post_data"] = json!(to_hex(&a.data));
            l
        })
        .collect();
    let line = json!({
        "id": id, "kind": kind, "name": name, "mutation": mutation, "status": status,
        "cu": cu, "budget": budget, "heap": HEAP, "input_len": input.len(), "accounts": accounts,
    });
    lines.push_str(&line.to_string());
    lines.push('\n');
    true
}

/// crosscheck SCENARIO.json PROGRAM.so N SEED DIR: runs the scenario, then N seeded mutations of its
/// vault instructions, each in LiteSVM. For every run that reaches the program it writes the exact input
/// region (DIR/cases.bin, in the `budget, heap, len, input` format of rattlesnake's `runner exec`) and
/// LiteSVM's answer: status, the units the program used, its budget and the accounts after (DIR/cases.jsonl).
fn crosscheck(scenario: &str, so: &str, fuzz: usize, seed: u64, dir: &str) -> i32 {
    let sc: Value = serde_json::from_str(&std::fs::read_to_string(scenario).unwrap()).unwrap();
    let elf = std::fs::read(so).unwrap();
    let mut w = world(&sc, &elf);
    let features = LiteSVM::mainnet_feature_set().runtime_features();
    let pointers = features.direct_account_pointers_in_program_input;
    let payer = seed_kp("payer").pubkey();
    let cb_id = Address::new_from_array(b58_decode("ComputeBudget111111111111111111111111111111"));
    let cb = Instruction { program_id: cb_id, accounts: vec![], data: [vec![2u8], u32le(CU_LIMIT)].concat() };
    let (mut cases, mut lines, mut bases) = (Vec::new(), String::new(), Vec::new());
    let (mut id, mut missed) = (0usize, 0usize);
    for st in sc["steps"].as_array().unwrap() {
        let name = st["name"].as_str().unwrap();
        w.svm.expire_blockhash();
        let mut signers: Vec<String> = Vec::new();
        let mut ixs = vec![cb.clone()];
        let mut vault = None;
        for ix in st["ixs"].as_array().unwrap() {
            let mut own = Vec::new();
            let built = build_ix(&w, ix, &mut own);
            if ix.get("vault").is_some() {
                vault = Some((built.clone(), own.clone()));
            }
            signers.extend(own);
            ixs.push(built);
        }
        let msg = Message::new(&ixs, Some(&payer));
        let before = vault.map(|(ix, own)| {
            let (input, layout) = serialize(&w, &msg, &ix, pointers);
            (Base { pre: snapshot(&w, &ix), ix, signers: own }, input, layout)
        });
        let (status, logs) = send(&mut w, &ixs, &signers);
        if let Some((base, input, layout)) = before {
            if record(&w, &mut cases, &mut lines, id, "scenario", name, "", &input, &layout, &status, &logs) {
                id += 1;
            } else {
                missed += 1;
            }
            bases.push(base);
        }
    }
    let scenario_runs = id;
    let mut rng = Rng(seed);
    for _ in 0..fuzz {
        let b = &bases[rng.below(bases.len() as u64) as usize];
        let (mut ix, mut pre, signers) = (b.ix.clone(), b.pre.clone(), b.signers.clone());
        let mutation = mutate(&w, &mut rng, &mut ix, &mut pre);
        for (k, a) in &pre {
            w.svm.set_account(*k, a.clone()).unwrap();
        }
        w.svm.expire_blockhash();
        let ixs = vec![cb.clone(), ix.clone()];
        let msg = Message::new(&ixs, Some(&payer));
        let (input, layout) = serialize(&w, &msg, &ix, pointers);
        let (status, logs) = send(&mut w, &ixs, &signers);
        if record(&w, &mut cases, &mut lines, id, "mutated", "", &mutation, &input, &layout, &status, &logs) {
            id += 1;
        } else {
            missed += 1;
        }
    }
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(format!("{dir}/cases.bin"), &cases).unwrap();
    std::fs::write(format!("{dir}/cases.jsonl"), &lines).unwrap();
    let meta = json!({
        "program": to_hex(w.prog.as_ref()),
        "scenario_runs": scenario_runs,
        "mutated_runs": id - scenario_runs,
        "not_invoked": missed,
        "seed": seed,
        "litesvm_features": {
            "virtual_address_space_adjustments": features.virtual_address_space_adjustments,
            "account_data_direct_mapping": features.account_data_direct_mapping,
            "direct_account_pointers_in_program_input": pointers,
        },
    });
    std::fs::write(format!("{dir}/meta.json"), serde_json::to_string_pretty(&meta).unwrap()).unwrap();
    println!("{}", serde_json::to_string_pretty(&meta).unwrap());
    0
}
