#!/usr/bin/env python3
"""Coldrattle WOTS, offchain: key generation, signing, and the test scenario.

This is a second, independent implementation of the math in src/Wots.antt (Python hashlib only):
  F(vk, tw, x)  = SHA-256(vk ‖ tw ‖ x)[:24]           vk 32 bytes, tw u64 LE, x 24 bytes
  tbase(c, i)   = (c · 2^16 mod 2^64 + 256 · i) mod 2^64; step j uses tweak (tbase + j) mod 2^64
  digest        = SHA-256("coldrat1" ‖ vault ‖ recipient ‖ amount u64 ‖ next commitment ‖ counter u64)
  digits        = the digest's 32 bytes, then the checksum Σ(255 − byte) as 2 bytes LE: 34 chains
  chain i       = secret sk_i walked through steps 0..254: public end; a signature reveals the
                  value after steps 0..d_i−1, the verifier walks steps d_i..254
  commitment    = A_34 with A_0 = 0^32, A_{i+1} = SHA-256(end_i ‖ A_i)

Keys are derived from a seed: sk(k, i) = SHA-256("coldrattle sk" ‖ seed ‖ k u64 ‖ i u8)[:24], where k
is the vault counter the key is for. THE TEST SEED IS PUBLIC: never hold real funds with it.

  wots.py scenario KEYS.json   print the LiteSVM test scenario (KEYS.json from `coldrattle-harness keys`)
  wots.py scenario-tokens KEYS.json   print the token vault scenario
  wots.py selftest             check sign/verify round trips and print a test vector

With the seed taken from $COLDRATTLE_WOTS_SEED (64 hex chars, never on the command line):
  wots.py commit VAULT K                          print the commitment for counter K (hex)
  wots.py spend VAULT K RECIPIENT AMOUNT NEXT     print JSON: the spend instruction data and its digest
  wots.py tspend VAULT K MINT SOURCE DEST AMOUNT NEXT   the same for a token spend (docs/TOKENS.md)
VAULT, RECIPIENT and NEXT are 32-byte hex strings. Used by tools/edgenet/demo.mjs.
"""
import hashlib
import json
import os
import sys

TAG = b"coldrat1"
MAGIC = b"coldvlt1"
RENT = 1224960
NCH, W = 34, 255
U64 = 1 << 64


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def F(vk: bytes, tw: int, x: bytes) -> bytes:
    return sha(vk + (tw % U64).to_bytes(8, "little") + x)[:24]


def tbase(c: int, i: int) -> int:
    return ((c * 65536) % U64 + 256 * i) % U64


def walk(vk: bytes, tb: int, frm: int, to: int, x: bytes) -> bytes:
    """apply steps j = frm .. to-1"""
    for j in range(frm, to):
        x = F(vk, tb + j, x)
    return x


def digits(m: bytes) -> list:
    d = list(m)
    cs = sum(W - b for b in d)
    return d + [cs & 255, cs >> 8]


def verifier_hashes(m: bytes) -> int:
    """chain-step hashes the onchain verifier makes for digest m (plus 34 fold hashes, 1 digest)"""
    return sum(W - d for d in digits(m))


def digest(vault: bytes, recip: bytes, amount: int, nxt: bytes, c: int) -> bytes:
    return sha(TAG + vault + recip + amount.to_bytes(8, "little") + nxt + c.to_bytes(8, "little"))


def sk(seed: bytes, k: int, i: int) -> bytes:
    return sha(b"coldrattle sk" + seed + k.to_bytes(8, "little") + bytes([i]))[:24]


def fold(ends: list) -> bytes:
    a = bytes(32)
    for y in ends:
        a = sha(y + a)
    return a


def commitment(seed: bytes, vk: bytes, k: int) -> bytes:
    return fold([walk(vk, tbase(k, i), 0, W, sk(seed, k, i)) for i in range(NCH)])


def sign(seed: bytes, vk: bytes, k: int, m: bytes) -> bytes:
    d = digits(m)
    return b"".join(walk(vk, tbase(k, i), 0, d[i], sk(seed, k, i)) for i in range(NCH))


def verify_pk(vk: bytes, c: int, m: bytes, sig: bytes) -> bytes:
    d = digits(m)
    return fold([walk(vk, tbase(c, i), d[i], W, sig[24 * i:24 * i + 24]) for i in range(NCH)])


def spend_data(amount: int, nxt: bytes, sig: bytes) -> bytes:
    return bytes([1]) + amount.to_bytes(8, "little") + nxt + sig


def vault_data(c: int, commit: bytes) -> bytes:
    return MAGIC + c.to_bytes(8, "little") + commit


SEED = b"coldrattle public test seed - do not use"


def scenario(keys: dict) -> dict:
    vk = bytes.fromhex(keys["vault"])
    rk = bytes.fromhex(keys["alice"])
    bk = bytes.fromhex(keys["bob"])
    C = [commitment(SEED, vk, k) for k in range(4)]
    dep = 5_000_000_000
    funded = RENT + dep

    def spend(c, recip_key, amount, nxt, seed=SEED):
        return sign(seed, vk, c, digest(vk, recip_key, amount, nxt, c))

    def hashes(c, recip_key, amount, nxt):
        return verifier_hashes(digest(vk, recip_key, amount, nxt, c))

    def vix(metas, data):
        return {"vault": {"metas": metas, "data": data.hex()}}

    V = ["vault", False, True]
    A = ["alice", False, True]
    B = ["bob", False, True]
    steps = []

    def step(name, ixs, expect, post=None):
        s = {"name": name, "ixs": ixs, "expect": expect}
        if post:
            s["post"] = post
        steps.append(s)

    create = {"create": {"from": "payer", "to": "vault", "lamports": RENT, "space": 48}}
    init_ok = bytes([0]) + C[0]
    step("create the vault account (System, owner = program, 48 bytes)", [create], "ok")
    step("init without the vault's signature", [vix([V], init_ok)], {"custom": 3})
    step("init (counter 0, commitment C0)", [vix([["vault", True, True]], init_ok)], "ok",
         {"data": {"vault": vault_data(0, C[0]).hex()}, "lamports": {"vault": RENT}})
    step("init again", [vix([["vault", True, True]], bytes([0]) + C[1])], {"custom": 7})
    step("deposit 5 SOL (System transfer)", [{"transfer": {"from": "payer", "to": "vault", "lamports": dep}}], "ok",
         {"lamports": {"vault": funded}})

    amt = 1_000_000_000
    good = spend(0, rk, amt, C[1])
    bad = bytearray(good)
    bad[24 * 7 + 3] ^= 1
    step("spend: one signature bit flipped", [vix([V, A], spend_data(amt, C[1], bytes(bad)))], {"custom": 14})
    step("spend: amount changed after signing", [vix([V, A], spend_data(amt + 1, C[1], good))], {"custom": 14})
    step("spend: recipient changed after signing", [vix([V, B], spend_data(amt, C[1], good))], {"custom": 14})
    step("spend: next commitment changed after signing", [vix([V, A], spend_data(amt, C[2], good))], {"custom": 14})
    other = b"another seed, not the vault's key"
    step("spend: signed with another key", [vix([V, A], spend_data(amt, C[1], spend(0, rk, amt, C[1], other)))],
         {"custom": 14})
    too_much = funded - RENT + 1
    step("spend: would leave less than the rent minimum",
         [vix([V, A], spend_data(too_much, C[1], spend(0, rk, too_much, C[1])))], {"custom": 11})
    step("spend: recipient is the vault",
         [vix([V, V], spend_data(amt, C[1], spend(0, vk, amt, C[1])))], {"custom": 9})
    step("spend: next commitment = current (key reuse)",
         [vix([V, A], spend_data(amt, C[0], spend(0, rk, amt, C[0])))], {"custom": 13})
    step("spend: wrong data length", [vix([V, A], spend_data(amt, C[1], good)[:-1])], {"custom": 1})
    step(f"spend 1 SOL to alice (counter 0; {hashes(0, rk, amt, C[1])} chain hashes)",
         [vix([V, A], spend_data(amt, C[1], good))], "ok",
         {"lamports": {"vault": funded - amt, "alice": 1_000_000_000 + amt},
          "data": {"vault": vault_data(1, C[1]).hex()}})
    # the replayed data now names the stored commitment as "next": refused before the signature check
    step("replay the same spend (refused: its next commitment is now the stored one)",
         [vix([V, A], spend_data(amt, C[1], good))], {"custom": 13})
    step("replay with another next commitment (refused: bad signature)",
         [vix([V, A], spend_data(amt, C[2], good))], {"custom": 14})
    amt2 = 2_500_000_000
    step(f"spend 2.5 SOL to bob (counter 1; {hashes(1, bk, amt2, C[2])} chain hashes)",
         [vix([V, B], spend_data(amt2, C[2], spend(1, bk, amt2, C[2])))], "ok",
         {"lamports": {"vault": funded - amt - amt2, "bob": 1_000_000_000 + amt2},
          "data": {"vault": vault_data(2, C[2]).hex()}})
    step("spend with the old counter-0 key again", [vix([V, A], spend_data(amt, C[3], spend(0, rk, amt, C[3])))],
         {"custom": 14})
    step("spend from an account that is not a vault",
         [vix([["notvault", False, True], A], spend_data(amt, C[1], good))], {"custom": 8})
    # CU calibration: more spends, each listing how many chain hashes its digest costs
    bal = funded - amt - amt2
    for k in range(2, 6):
        a = 1000 + k
        nxt = commitment(SEED, vk, k + 1)
        bal -= a
        step(f"spend {a} lamports to alice (counter {k}; {hashes(k, rk, a, nxt)} chain hashes)",
             [vix([V, A], spend_data(a, nxt, spend(k, rk, a, nxt)))], "ok",
             {"lamports": {"vault": bal}, "data": {"vault": vault_data(k + 1, nxt).hex()}})
    return {
        "accounts": [
            {"name": "alice", "owner": "system", "lamports": 1_000_000_000},
            {"name": "bob", "owner": "system", "lamports": 1_000_000_000},
            {"name": "notvault", "owner": "$prog", "lamports": funded, "data": "00" * 48},
        ],
        "steps": steps,
    }


def selftest():
    vk = bytes(range(32))
    for c in (0, 1, 7, U64 - 2):
        nxt = sha(b"next" + bytes([c % 256]))
        m = digest(vk, bytes(32), 12345, nxt, c)
        assert verify_pk(vk, c, m, sign(SEED, vk, c, m)) == commitment(SEED, vk, c)
        m2 = digest(vk, bytes(32), 12346, nxt, c)
        assert verify_pk(vk, c, m2, sign(SEED, vk, c, m)) != commitment(SEED, vk, c)
    print("selftest ok; worst case chain hashes:", 32 * W + (W - (32 * W & 255)) + (W - (32 * W >> 8)))


def env_seed() -> bytes:
    seed = bytes.fromhex(os.environ.get("COLDRATTLE_WOTS_SEED", ""))
    if len(seed) != 32:
        sys.exit("COLDRATTLE_WOTS_SEED must be 32 bytes of hex")
    return seed


def h32(s: str) -> bytes:
    b = bytes.fromhex(s)
    if len(b) != 32:
        sys.exit(f"expected 32 bytes of hex, got {len(b)}")
    return b


def cli_spend(vk: bytes, k: int, recip: bytes, amount: int, nxt: bytes) -> dict:
    seed = env_seed()
    m = digest(vk, recip, amount, nxt, k)
    sig = sign(seed, vk, k, m)
    # the signature must verify against the key's commitment, as the program checks it
    assert verify_pk(vk, k, m, sig) == commitment(seed, vk, k)
    data = spend_data(amount, nxt, sig)
    assert len(data) == 857
    return {"digest": m.hex(), "chain_hashes": verifier_hashes(m), "data": data.hex()}


# ---- token vaults (docs/TOKENS.md, src/TokVault.antt)
TTAG = b"coldtok1"
TMAGIC = b"coldtkv1"
TRENT = 1280640  # rent-exempt minimum of a 56-byte account
TOKEN_RENT = 2039280  # of a 165-byte token account
MINT_RENT = 1461600  # of an 82-byte mint


def digest_tok(vault: bytes, mint: bytes, src: bytes, dst: bytes, amount: int, nxt: bytes, c: int) -> bytes:
    return sha(TTAG + vault + mint + src + dst + amount.to_bytes(8, "little") + nxt + c.to_bytes(8, "little"))


def tok_vault_data(c: int, commit: bytes, bump: int) -> bytes:
    return TMAGIC + c.to_bytes(8, "little") + commit + bump.to_bytes(8, "little")


def mint_data(decimals: int, supply: int) -> bytes:
    # COption<Pubkey> mint authority (none), supply, decimals, is_initialized, COption<Pubkey> freeze authority (none)
    return bytes(36) + supply.to_bytes(8, "little") + bytes([decimals, 1]) + bytes(36)


def token_acc_data(mint: bytes, owner: bytes, amount: int, state: int = 1) -> bytes:
    # mint, owner, amount, COption delegate, state, COption is_native, delegated amount, COption close authority
    return mint + owner + amount.to_bytes(8, "little") + bytes(36) + bytes([state]) + bytes(12) + bytes(8) + bytes(36)


# ---- Token-2022 (TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb): the same base layouts, then for an
# account with extensions the account type at byte 165 (1 mint, 2 account; a mint is zero-padded to 165)
# and TLV entries (u16 type, u16 length, value)
def rent(n: int) -> int:
    return (128 + n) * 6960


def tlv(t: int, v: bytes = b"") -> bytes:
    return t.to_bytes(2, "little") + len(v).to_bytes(2, "little") + v


def mint22(decimals: int, supply: int, exts) -> bytes:
    base = mint_data(decimals, supply)
    return base if exts is None else base + bytes(165 - 82) + b"\x01" + exts


def acc22(mint: bytes, owner: bytes, amount: int, exts) -> bytes:
    base = token_acc_data(mint, owner, amount)
    return base if exts is None else base + b"\x02" + exts


def fee_config(bps: int, maximum: int) -> bytes:
    # TransferFeeConfig: config authority, withdraw authority, withheld amount, older fee, newer fee
    # (TransferFee = epoch u64, maximum fee u64, basis points u16)
    fee = (0).to_bytes(8, "little") + maximum.to_bytes(8, "little") + bps.to_bytes(2, "little")
    return bytes(32) + bytes(32) + bytes(8) + fee + fee


def scenario_tokens(keys: dict) -> dict:
    """the LiteSVM scenario of the token vault program (keys from `coldrattle-harness keys`)"""
    import random

    K = {n: bytes.fromhex(v) for n, v in keys.items() if not n.startswith("bump:")}
    bump = int(keys["bump:vault"], 16)
    vk, pda = K["vault"], K["pda:vault"]
    usdc, other = K["usdc"], K["other"]
    NK = 64
    C = [commitment(SEED, vk, k) for k in range(NK)]
    bal = {"vault_usdc": 0, "alice_usdc": 1_000_000_000, "bob_usdc": 0, "carol_usdc": 0,
           "vault_other": 0, "alice_other": 9_000_000_000, "bob_other": 0}
    bal0 = dict(bal)
    mint_of = {n: (usdc if n.endswith("_usdc") else other) for n in bal}
    owner_of = {"vault_usdc": pda, "vault_other": pda, "alice_usdc": K["alice"], "alice_other": K["alice"],
                "bob_usdc": K["bob"], "bob_other": K["bob"], "carol_usdc": K["carol"]}
    mint_name = {usdc: "usdc", other: "other"}
    # Token-2022 mints: name -> (decimals, mint extensions); extension types: 1 TransferFeeConfig,
    # 2 TransferFeeAmount, 7 ImmutableOwner, 9 NonTransferable, 12 PermanentDelegate,
    # 13 NonTransferableAccount, 14 TransferHook, 15 TransferHookAccount, 18 MetadataPointer
    M22 = {
        "t22": (6, None),
        "meta22": (6, tlv(18, bytes(32) + K["meta22"])),
        "fee22": (6, tlv(1, fee_config(100, 2**64 - 1))),
        "hook22": (6, tlv(14, bytes(32) + K["fake"])),
        "nt22": (6, tlv(9)),
        "pd22": (6, tlv(12, K["alice"])),
    }
    # Token-2022 token accounts: name -> (mint, owner, balance, account extensions)
    A22 = {
        "vault_t22": ("t22", pda, 0, None),
        "alice_t22": ("t22", K["alice"], 500_000_000, tlv(7)),
        "bob_t22": ("t22", K["bob"], 0, tlv(7)),
        "vault_meta22": ("meta22", pda, 400_000_000, tlv(7)),
        "bob_meta22": ("meta22", K["bob"], 0, tlv(7)),
        "vault_fee22": ("fee22", pda, 400_000_000, tlv(2, bytes(8))),
        "bob_fee22": ("fee22", K["bob"], 0, tlv(2, bytes(8))),
        "vault_hook22": ("hook22", pda, 400_000_000, tlv(15, b"\x00")),
        "bob_hook22": ("hook22", K["bob"], 0, tlv(15, b"\x00")),
        "vault_nt22": ("nt22", pda, 400_000_000, tlv(7) + tlv(13)),
        "bob_nt22": ("nt22", K["bob"], 0, tlv(7) + tlv(13)),
        "vault_pd22": ("pd22", pda, 400_000_000, None),
        "bob_pd22": ("pd22", K["bob"], 0, None),
    }
    for n, (m, ow, b, _) in A22.items():
        bal[n] = b
        bal0[n] = b
        mint_of[n] = K[m]
        owner_of[n] = ow
    for m in M22:
        mint_name[K[m]] = m
    prog_of = {n: "token2022" for n in A22}
    steps = []
    ctr = [0]

    def step(name, ixs, expect, post=None):
        s = {"name": name, "ixs": ixs, "expect": expect}
        if post:
            s["post"] = post
        steps.append(s)

    def vix(metas, data):
        return {"vault": {"metas": metas, "data": data.hex()}}

    def tmetas(src, mint, dst, auth="pda:vault", prog="token", vault="vault", w_src=True, w_dst=True):
        return [[vault, False, True], [src, False, w_src], [mint, False, False], [dst, False, w_dst],
                [auth, False, False], [prog, False, False]]

    def tsign(c, src, dst, amount, nxt, mint=None, seed=SEED):
        m = mint if mint is not None else mint_of[src]
        return sign(seed, vk, c, digest_tok(vk, m, K[src], K[dst], amount, nxt, c))

    def hashes(c, src, dst, amount, nxt):
        return verifier_hashes(digest_tok(vk, mint_of[src], K[src], K[dst], amount, nxt, c))

    def state_post():
        return {"token": {n: bal[n] for n in bal},
                "data": {"vault": tok_vault_data(ctr[0], C[ctr[0]], bump).hex()},
                "lamports": {"vault": TRENT}}

    create = {"create": {"from": "payer", "to": "vault", "lamports": TRENT, "space": 56}}
    init_ok = bytes([0]) + C[0] + bump.to_bytes(8, "little")
    step("create the vault account (System, owner = program, 56 bytes)", [create], "ok")
    step("init without the vault's signature", [vix([["vault", False, True]], init_ok)], {"custom": 3})
    step("init with a wrong data length", [vix([["vault", True, True]], init_ok[:-1])], {"custom": 1})
    step("init (counter 0, commitment C0, bump)", [vix([["vault", True, True]], init_ok)], "ok",
         {"data": {"vault": tok_vault_data(0, C[0], bump).hex()}, "lamports": {"vault": TRENT}})
    step("init again", [vix([["vault", True, True]], bytes([0]) + C[1] + bump.to_bytes(8, "little"))], {"custom": 7})

    dep = 250_000_000
    bal["alice_usdc"] -= dep
    bal["vault_usdc"] += dep
    step("deposit 250 USDC (SPL Transfer from alice to the authority's token account)",
         [{"spl_transfer": {"from": "alice_usdc", "to": "vault_usdc", "authority": "alice", "amount": dep}}], "ok",
         {"token": {"vault_usdc": bal["vault_usdc"], "alice_usdc": bal["alice_usdc"]}})
    dep2 = 3_000_000_000
    bal["alice_other"] -= dep2
    bal["vault_other"] += dep2
    step("deposit 3 OTHER (a second mint, same authority)",
         [{"spl_transfer": {"from": "alice_other", "to": "vault_other", "authority": "alice", "amount": dep2}}], "ok",
         {"token": {"vault_other": bal["vault_other"]}})

    amt = 100_000_000
    good = tsign(0, "vault_usdc", "bob_usdc", amt, C[1])
    T = tmetas("vault_usdc", "usdc", "bob_usdc")
    bad = bytearray(good)
    bad[24 * 11 + 5] ^= 0x80
    step("token spend: one signature bit flipped", [vix(T, spend_data(amt, C[1], bytes(bad)))], {"custom": 14}, state_post())
    step("token spend: amount changed after signing", [vix(T, spend_data(amt + 1, C[1], good))], {"custom": 14})
    step("token spend: destination changed after signing",
         [vix(tmetas("vault_usdc", "usdc", "carol_usdc"), spend_data(amt, C[1], good))], {"custom": 14})
    step("token spend: mint changed after signing",
         [vix(tmetas("vault_usdc", "other", "bob_usdc"), spend_data(amt, C[1], good))], {"custom": 14})
    step("token spend: source changed after signing",
         [vix(tmetas("vault_other", "usdc", "bob_usdc"), spend_data(amt, C[1], good))], {"custom": 14})
    step("token spend: next commitment changed after signing", [vix(T, spend_data(amt, C[2], good))], {"custom": 14})
    step("token spend: signed with another key",
         [vix(T, spend_data(amt, C[1], tsign(0, "vault_usdc", "bob_usdc", amt, C[1], seed=b"not the vault's seed")))],
         {"custom": 14})
    step("token spend: a SOL-vault signature (tag coldrat1) over the same fields",
         [vix(T, spend_data(amt, C[1], sign(SEED, vk, 0, digest(vk, K["bob_usdc"], amt, C[1], 0))))], {"custom": 14})
    step("token spend: Token-2022 named as the token program for classic accounts (Token-2022 refuses)",
         [vix(tmetas("vault_usdc", "usdc", "bob_usdc", prog="token2022"), spend_data(amt, C[1], good))], "fail", state_post())
    step("token spend: a fake token program",
         [vix(tmetas("vault_usdc", "usdc", "bob_usdc", prog="fake"), spend_data(amt, C[1], good))], {"custom": 15})
    step("token spend: source = destination",
         [vix(tmetas("vault_usdc", "usdc", "vault_usdc"),
              spend_data(amt, C[1], tsign(0, "vault_usdc", "vault_usdc", amt, C[1])))], {"custom": 9})
    step("token spend: next commitment = current (key reuse)",
         [vix(T, spend_data(amt, C[0], tsign(0, "vault_usdc", "bob_usdc", amt, C[0])))], {"custom": 13})
    step("token spend: wrong data length", [vix(T, spend_data(amt, C[1], good)[:-1])], {"custom": 1})
    step("token spend: source passed read-only",
         [vix(tmetas("vault_usdc", "usdc", "bob_usdc", w_src=False), spend_data(amt, C[1], good))], {"custom": 4})
    step("token spend: only 5 accounts", [vix(T[:5], spend_data(amt, C[1], good))], {"custom": 2})
    step("token spend: a vault account of another program (not owned by this one)",
         [vix(tmetas("vault_usdc", "usdc", "bob_usdc", vault="foreign"), spend_data(amt, C[1], good))], {"custom": 5})
    step("token spend: a wrong authority account (alice; the program signs only for its PDA)",
         [vix(tmetas("vault_usdc", "usdc", "bob_usdc", auth="alice"), spend_data(amt, C[1], good))],
         {"error": "PrivilegeEscalation"}, state_post())

    def ok_spend(label, src, dst, a):
        c = ctr[0]
        sig = tsign(c, src, dst, a, C[c + 1])
        h = hashes(c, src, dst, a, C[c + 1])
        bal[src] -= a
        bal[dst] += a
        ctr[0] += 1
        step(f"{label} (counter {c}; {h} chain hashes)",
             [vix(tmetas(src, mint_name[mint_of[src]], dst, prog=prog_of.get(src, "token")), spend_data(a, C[c + 1], sig))],
             "ok", state_post())
        return sig

    good = ok_spend("token spend 100 USDC to bob", "vault_usdc", "bob_usdc", amt)
    step("replay the same spend (refused: its next commitment is now the stored one)",
         [vix(T, spend_data(amt, C[1], good))], {"custom": 13}, state_post())
    step("replay with another next commitment (refused: bad signature)",
         [vix(T, spend_data(amt, C[2], good))], {"custom": 14})
    step("spend with the old counter-0 key again",
         [vix(T, spend_data(amt, C[2], tsign(0, "vault_usdc", "bob_usdc", amt, C[2])))], {"custom": 14})
    c = ctr[0]
    step("valid signature over a source the authority does not own (the Token program refuses: owner mismatch)",
         [vix(tmetas("alice_usdc", "usdc", "bob_usdc"), spend_data(5, C[c + 1], tsign(c, "alice_usdc", "bob_usdc", 5, C[c + 1])))],
         {"custom": 4}, state_post())
    big = bal["vault_usdc"] + 1
    step("valid signature, more than the balance (the Token program refuses: insufficient funds)",
         [vix(T, spend_data(big, C[c + 1], tsign(c, "vault_usdc", "bob_usdc", big, C[c + 1])))], {"custom": 1}, state_post())
    step("valid signature, destination of another mint (the Token program refuses: mint mismatch)",
         [vix(tmetas("vault_usdc", "usdc", "bob_other"),
              spend_data(5, C[c + 1], tsign(c, "vault_usdc", "bob_other", 5, C[c + 1])))], {"custom": 3}, state_post())
    ok_spend("token spend 2 OTHER to bob (second mint, same vault)", "vault_other", "bob_other", 2_000_000_000)
    ok_spend("token spend 0 USDC to carol (a zero amount is a valid transfer)", "vault_usdc", "carol_usdc", 0)

    # randomized differential cases: a Python model of the program and the Token program predicts each outcome
    rng = random.Random(20261219)
    srcs = ["vault_usdc", "vault_other"]
    dsts = {"vault_usdc": ["bob_usdc", "carol_usdc", "alice_usdc"], "vault_other": ["bob_other", "alice_other"]}
    for n in range(24):
        c = ctr[0]
        src = rng.choice(srcs)
        dst = rng.choice(dsts[src])
        a = rng.choice([1, rng.randrange(1, 10_000_000), rng.randrange(0, bal[src] + 2)])
        kind = rng.choice(["ok", "ok", "ok", "amount", "dest", "flip", "next", "over"])
        if kind == "over":
            a = bal[src] + rng.randrange(1, 1000)
        sig = tsign(c, src, dst, a, C[c + 1])
        data, metas, expect = spend_data(a, C[c + 1], sig), tmetas(src, mint_name[mint_of[src]], dst), "ok"
        if kind == "amount":
            data, expect = spend_data(a + rng.randrange(1, 1000), C[c + 1], sig), {"custom": 14}
        elif kind == "dest":
            alt = [d for d in dsts[src] if d != dst][0]
            metas, expect = tmetas(src, mint_name[mint_of[src]], alt), {"custom": 14}
        elif kind == "flip":
            b = bytearray(sig)
            b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
            data, expect = spend_data(a, C[c + 1], bytes(b)), {"custom": 14}
        elif kind == "next":
            data, expect = spend_data(a, C[c + 2], sig), {"custom": 14}
        elif a > bal[src]:
            expect = {"custom": 1}
        if expect == "ok":
            bal[src] -= a
            bal[dst] += a
            ctr[0] += 1
        step(f"random {n}: {kind}, {a} from {src} to {dst} (counter {c})", [vix(metas, data)], expect, state_post())

    # ---- Token-2022
    def t22(src, dst, **kw):
        return tmetas(src, mint_name[mint_of[src]], dst, prog="token2022", **kw)

    dep = 300_000_000
    bal["alice_t22"] -= dep
    bal["vault_t22"] += dep
    step("Token-2022: deposit 300 T22 (TransferChecked from alice to the vault's 165-byte token account)",
         [{"spl_transfer": {"from": "alice_t22", "to": "vault_t22", "authority": "alice", "amount": dep,
                            "program": "token2022", "mint": "t22", "decimals": 6}}], "ok", state_post())
    c = ctr[0]
    a = 1_000_000
    sig = tsign(c, "vault_t22", "bob_t22", a, C[c + 1])
    step("Token-2022: the classic Token program named for Token-2022 accounts (the classic program refuses)",
         [vix(tmetas("vault_t22", "t22", "bob_t22", prog="token"), spend_data(a, C[c + 1], sig))], "fail", state_post())
    ok_spend("Token-2022: token spend 1 T22 to bob's 170-byte account (ImmutableOwner)", "vault_t22", "bob_t22", a)
    ok_spend("Token-2022: token spend 25 META22 (a mint with a metadata pointer)", "vault_meta22", "bob_meta22", 25_000_000)
    c = ctr[0]
    a = 1_000_000
    fee = (a * 100 + 9_999) // 10_000
    sig = tsign(c, "vault_fee22", "bob_fee22", a, C[c + 1])
    bal["vault_fee22"] -= a
    bal["bob_fee22"] += a - fee
    ctr[0] += 1
    step(f"Token-2022: token spend of a 1% transfer-fee mint: the vault sends {a}, bob receives {a - fee} (counter {c})",
         [vix(t22("vault_fee22", "bob_fee22"), spend_data(a, C[c + 1], sig))], "ok", state_post())
    for m, what in [("hook22", "a transfer-hook mint (the hook's accounts are not passed)"), ("nt22", "a non-transferable mint")]:
        c = ctr[0]
        sig = tsign(c, f"vault_{m}", f"bob_{m}", 5, C[c + 1])
        step(f"Token-2022: token spend of {what}: Token-2022 refuses and nothing changes, the counter included",
             [vix(t22(f"vault_{m}", f"bob_{m}"), spend_data(5, C[c + 1], sig))], "fail", state_post())
    ok_spend("Token-2022: token spend 10 PD22 (a mint with a permanent delegate)", "vault_pd22", "bob_pd22", 10_000_000)
    pdx = 50_000_000
    bal["vault_pd22"] -= pdx
    bal["bob_pd22"] += pdx
    step("Token-2022: the mint's PERMANENT DELEGATE (alice) moves the vault's tokens with no WOTS signature "
         "(a property of such mints that no vault can stop: docs/TOKENS.md)",
         [{"spl_transfer": {"from": "vault_pd22", "to": "bob_pd22", "authority": "alice", "amount": pdx,
                            "program": "token2022", "mint": "pd22", "decimals": 6}}], "ok", state_post())
    assert ctr[0] + 2 < NK

    accounts = [
        {"name": "alice", "owner": "system", "lamports": 1_000_000_000},
        {"name": "bob", "owner": "system", "lamports": 1_000_000_000},
        {"name": "carol", "owner": "system", "lamports": 1_000_000_000},
        {"name": "foreign", "owner": "system", "lamports": TRENT, "data": tok_vault_data(0, C[0], bump).hex()},
        {"name": "usdc", "owner": "token", "lamports": MINT_RENT, "data": mint_data(6, 1_000_000_000).hex()},
        {"name": "other", "owner": "token", "lamports": MINT_RENT, "data": mint_data(9, 9_000_000_000).hex()},
    ]
    for m, (dec, ext) in M22.items():
        d = mint22(dec, sum(b for (mm, _, b, _) in A22.values() if mm == m), ext)
        accounts.append({"name": m, "owner": "token2022", "lamports": rent(len(d)), "data": d.hex()})
    for n in bal:
        if n in A22:
            m, ow, b, ext = A22[n]
            d = acc22(K[m], ow, b, ext)
            accounts.append({"name": n, "owner": "token2022", "lamports": rent(len(d)), "data": d.hex()})
            continue
        accounts.append({"name": n, "owner": "token", "lamports": TOKEN_RENT,
                         "data": token_acc_data(mint_of[n], owner_of[n], bal0[n]).hex()})
    return {"packet": 4096, "accounts": accounts, "steps": steps}


def cli_tspend(vk: bytes, k: int, mint: bytes, src: bytes, dst: bytes, amount: int, nxt: bytes) -> dict:
    seed = env_seed()
    m = digest_tok(vk, mint, src, dst, amount, nxt, k)
    sig = sign(seed, vk, k, m)
    assert verify_pk(vk, k, m, sig) == commitment(seed, vk, k)
    data = spend_data(amount, nxt, sig)
    assert len(data) == 857
    return {"digest": m.hex(), "chain_hashes": verifier_hashes(m), "data": data.hex()}


if __name__ == "__main__":
    if sys.argv[1:2] == ["scenario"]:
        print(json.dumps(scenario(json.load(open(sys.argv[2]))), indent=1))
    elif sys.argv[1:2] == ["scenario-tokens"]:
        print(json.dumps(scenario_tokens(json.load(open(sys.argv[2]))), indent=1))
    elif sys.argv[1:2] == ["selftest"]:
        selftest()
    elif sys.argv[1:2] == ["commit"] and len(sys.argv) == 4:
        print(commitment(env_seed(), h32(sys.argv[2]), int(sys.argv[3])).hex())
    elif sys.argv[1:2] == ["spend"] and len(sys.argv) == 7:
        a = sys.argv
        print(json.dumps(cli_spend(h32(a[2]), int(a[3]), h32(a[4]), int(a[5]), h32(a[6]))))
    elif sys.argv[1:2] == ["tspend"] and len(sys.argv) == 9:
        a = sys.argv
        print(json.dumps(cli_tspend(h32(a[2]), int(a[3]), h32(a[4]), h32(a[5]), h32(a[6]), int(a[7]), h32(a[8]))))
    else:
        sys.exit(__doc__)
