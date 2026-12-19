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
  wots.py selftest             check sign/verify round trips and print a test vector

With the seed taken from $COLDRATTLE_WOTS_SEED (64 hex chars, never on the command line):
  wots.py commit VAULT K                          print the commitment for counter K (hex)
  wots.py spend VAULT K RECIPIENT AMOUNT NEXT     print JSON: the spend instruction data and its digest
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


if __name__ == "__main__":
    if sys.argv[1:2] == ["scenario"]:
        print(json.dumps(scenario(json.load(open(sys.argv[2]))), indent=1))
    elif sys.argv[1:2] == ["selftest"]:
        selftest()
    elif sys.argv[1:2] == ["commit"] and len(sys.argv) == 4:
        print(commitment(env_seed(), h32(sys.argv[2]), int(sys.argv[3])).hex())
    elif sys.argv[1:2] == ["spend"] and len(sys.argv) == 7:
        a = sys.argv
        print(json.dumps(cli_spend(h32(a[2]), int(a[3]), h32(a[4]), int(a[5]), h32(a[6]))))
    else:
        sys.exit(__doc__)
