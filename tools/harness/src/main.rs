//! coldrattle-harness: run the Coldrattle vault (an sBPF ELF) in LiteSVM through a scenario of
//! transactions, check each outcome, and print a Markdown report.
//!
//!   coldrattle-harness keys NAME...                       print the public keys of the named accounts
//!                                                         (pda:V is the token vault V's authority PDA;
//!                                                          its bump is printed as bump:V)
//!   coldrattle-harness run SCENARIO.json PROGRAM.so REPORT.md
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
//!     | {"spl_transfer": {"from": name, "to": name, "authority": name, "amount": n}}  (Token Transfer)
//!     | {"spl_transfer": {..., "program": "token2022", "mint": name, "decimals": n}}  (TransferChecked)
//!   expect: "ok" | {"custom": n} | {"error": substring of the error} | "fail" (any error)
//!   post: {"lamports": {name: n}, "token": {name: token amount}, "data": {name: hex}}
//!   names: "token" and "token2022" are the Token programs, "pda:V" the PDA of seeds [key of V].
//! Every transaction is paid by "payer", asks for 1,400,000 compute units, and is a legacy
//! transaction (its size is reported and must fit the 1232-byte packet, or the scenario's "packet").
use {
    litesvm::LiteSVM,
    serde_json::Value,
    sha2::{Digest, Sha256},
    solana_account::Account,
    solana_address::Address,
    solana_instruction::{account_meta::AccountMeta, Instruction},
    solana_keypair::Keypair,
    solana_message::Message,
    solana_signer::Signer,
    solana_transaction::Transaction,
    std::fmt::Write as _,
};

const PACKET: usize = 1232;
const CU_LIMIT: u32 = 1_400_000;
const TOKEN: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TOKEN_2022: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

// the token vault's authority: the PDA of seeds [vault key] (and the bump) under the program
fn pda(vault: &Address, prog: &Address) -> (Address, u8) {
    Address::find_program_address(&[vault.as_ref()], prog)
}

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
            "token" => Address::new_from_array(b58_decode(TOKEN)),
            "token2022" => Address::new_from_array(b58_decode(TOKEN_2022)),
            n if n.starts_with("pda:") => pda(&seed_kp(&n[4..]).pubkey(), &self.prog).0,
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
    } else if let Some(t) = ix.get("spl_transfer") {
        let (from, to, auth) = (t["from"].as_str().unwrap(), t["to"].as_str().unwrap(), t["authority"].as_str().unwrap());
        signers.push(auth.to_string());
        let prog = w.key(t.get("program").and_then(|p| p.as_str()).unwrap_or("token"));
        let amount = u64le(t["amount"].as_u64().unwrap());
        if let Some(mint) = t.get("mint").and_then(|m| m.as_str()) {
            // TransferChecked: [source, mint, destination, authority], data [12, amount, decimals]
            let mut data = vec![12u8];
            data.extend(amount);
            data.push(t["decimals"].as_u64().unwrap() as u8);
            Instruction {
                program_id: prog,
                accounts: vec![
                    AccountMeta::new(w.key(from), false),
                    AccountMeta::new_readonly(w.key(mint), false),
                    AccountMeta::new(w.key(to), false),
                    AccountMeta::new_readonly(w.key(auth), true),
                ],
                data,
            }
        } else {
            let mut data = vec![3u8];
            data.extend(amount);
            Instruction {
                program_id: prog,
                accounts: vec![AccountMeta::new(w.key(from), false), AccountMeta::new(w.key(to), false), AccountMeta::new_readonly(w.key(auth), true)],
                data,
            }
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
            let prog = seed_kp("program").pubkey();
            for n in &args[2..] {
                let k = if n == "$prog" {
                    prog
                } else if let Some(v) = n.strip_prefix("pda:") {
                    let (a, b) = pda(&seed_kp(v).pubkey(), &prog);
                    m.insert(format!("bump:{v}"), Value::String(format!("{b:02x}")));
                    a
                } else {
                    seed_kp(n).pubkey()
                };
                m.insert(n.clone(), Value::String(to_hex(k.as_ref())));
            }
            println!("{}", serde_json::to_string_pretty(&Value::Object(m)).unwrap());
        }
        Some("run") => std::process::exit(run(&args[2], &args[3], &args[4])),
        _ => {
            eprintln!("usage: coldrattle-harness keys NAME... | run SCENARIO.json PROGRAM.so REPORT.md");
            std::process::exit(2)
        }
    }
}

fn run(scenario: &str, so: &str, report: &str) -> i32 {
    let sc: Value = serde_json::from_str(&std::fs::read_to_string(scenario).unwrap()).unwrap();
    let elf = std::fs::read(so).unwrap();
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
    let cb_id = Address::new_from_array(b58_decode("ComputeBudget111111111111111111111111111111"));
    // the size limit the scenario's transactions are held to: the legacy packet unless it names
    // another (the token vault's spends need 1,265 bytes: a v0 transaction with a lookup table, or
    // the larger formats of Edgenet)
    let packet = sc["packet"].as_u64().map(|p| p as usize).unwrap_or(PACKET);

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
        } else if expect.as_str() == Some("fail") {
            ("any error".to_string(), got != "ok")
        } else if let Some(e) = expect.get("error").and_then(|e| e.as_str()) {
            (e.to_string(), got != "ok" && got.contains(e))
        } else {
            panic!("bad expect in {name}")
        };
        let mut notes = Vec::new();
        if size > packet {
            pass = false;
            notes.push(format!("tx {size} > {packet} bytes"));
        }
        if let Some(post) = st.get("post") {
            for (acc, want) in post["lamports"].as_object().cloned().unwrap_or_default() {
                let have = w.svm.get_account(&w.key(&acc)).map(|a| a.lamports).unwrap_or(0);
                if have != want.as_u64().unwrap() {
                    pass = false;
                    notes.push(format!("{acc} lamports {have} != {want}"));
                }
            }
            for (acc, want) in post["token"].as_object().cloned().unwrap_or_default() {
                let have = w
                    .svm
                    .get_account(&w.key(&acc))
                    .filter(|a| a.data.len() >= 72)
                    .map(|a| u64::from_le_bytes(a.data[64..72].try_into().unwrap()))
                    .unwrap_or(u64::MAX);
                if have != want.as_u64().unwrap() {
                    pass = false;
                    notes.push(format!("{acc} tokens {have} != {want}"));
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
