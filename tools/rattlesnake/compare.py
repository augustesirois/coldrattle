#!/usr/bin/env python3
"""compare.py CASES_DIR PROGRAM.so RUNNER AGAVE_RUN OUT_DIR

Runs every case that `coldrattle-harness crosscheck` wrote (CASES_DIR/cases.bin and cases.jsonl: the
exact input region of each run of the vault in LiteSVM, and LiteSVM's answer) through
  - rattlesnake's runner (`runner show`), the proved interpreter,
  - rattlesnake's `agave-run show` on Agave 4.3.2's interpreter, and again with AGAVE_JIT=1 on its JIT,
and compares:
  1. rattlesnake with Agave's interpreter and JIT, line for line: load line of the ELF, then per run the
     result (exit and r0, or the fault), compute units, pc, call depth, a hash of all memory, every log
     line, and the input region after the run byte for byte;
  2. rattlesnake with LiteSVM: r0 against LiteSVM's status (0 for success, N for Custom(N)), the units
     against LiteSVM's "consumed N of M" log, and, on success, each account's lamports and data as the
     program left them in the input region against LiteSVM's accounts after the transaction.
Writes OUT_DIR/report.json and OUT_DIR/report.md, and exits 1 on any difference.
Run with python3 in CI only; it reads its inputs as data.
"""
import json
import os
import re
import struct
import subprocess
import sys
import time

CHUNK = 100


def read_cases(path):
    data = open(path, "rb").read()
    out, at = [], 0
    while at < len(data):
        budget, heap, n = struct.unpack_from("<QQQ", data, at)
        out.append(data[at:at + 24 + n])
        at += 24 + n
    return out


def parse(text, count):
    """The load line, then per case (answer, input region after the run or None)."""
    lines = text.split("\n")
    load, rest = lines[0], lines[1:]
    runs, i = [], 0
    while len(runs) < count:
        ans = rest[i]
        i += 1
        mem = None
        if i < len(rest) and rest[i].startswith("M "):
            mem = rest[i][2:]
            i += 1
        runs.append((ans, mem))
    return load, runs


def run_all(cmd, env, so, chunks):
    load, runs, secs = None, [], 0.0
    for path, count in chunks:
        t = time.monotonic()
        p = subprocess.run(cmd + ["show", so, path], env=env, capture_output=True, text=True)
        secs += time.monotonic() - t
        if p.returncode != 0:
            sys.exit(f"{cmd[0]} failed ({p.returncode}) on {path}:\n{p.stderr[-3000:]}")
        l, r = parse(p.stdout, count)
        if load is None:
            load = l
        elif l != load:
            sys.exit(f"{cmd[0]}: the load line changed between chunks")
        runs += r
    return load, runs, secs


def answer(line):
    """('E', r0, used) or ('F', code, used) or ('0', None, None) for a refused program."""
    f = line.split(" ")
    if f[0] != "1" or len(f) < 4:
        return ("0", None, None)
    if f[1] == "E":
        return ("E", int(f[2]), int(f[3]))
    if f[1] == "F":
        return ("F", f[2], int(f[3]))
    return (f[1], None, None)


def main():
    cases_dir, so, runner, agave, out = sys.argv[1:6]
    os.makedirs(out, exist_ok=True)
    cases = read_cases(os.path.join(cases_dir, "cases.bin"))
    meta = [json.loads(l) for l in open(os.path.join(cases_dir, "cases.jsonl")) if l.strip()]
    assert len(cases) == len(meta), (len(cases), len(meta))
    chunks = []
    for k in range(0, len(cases), CHUNK):
        path = os.path.join(out, f"chunk{k // CHUNK:04d}.bin")
        with open(path, "wb") as f:
            f.write(b"".join(cases[k:k + CHUNK]))
        chunks.append((path, len(cases[k:k + CHUNK])))

    env = dict(os.environ)
    env.pop("AGAVE_JIT", None)
    rs_load, rs, rs_s = run_all([runner], env, so, chunks)
    ag_load, ag, ag_s = run_all([agave], env, so, chunks)
    jit_env = dict(env, AGAVE_JIT="1")
    jt_load, jt, jt_s = run_all([agave], jit_env, so, chunks)

    diffs = []
    def diff(i, what, a, b):
        diffs.append({"case": i, "what": what, "a": str(a)[:400], "b": str(b)[:400]})

    if rs_load != ag_load:
        diff(-1, "load line: rattlesnake vs Agave", rs_load, ag_load)
    if rs_load != jt_load:
        diff(-1, "load line: rattlesnake vs Agave JIT", rs_load, jt_load)

    stats = {"runs": len(cases), "same_as_interpreter": 0, "same_as_jit": 0, "status_agrees": 0,
             "cu_agrees": 0, "post_state_checked": 0, "post_state_agrees": 0, "statuses": {},
             "kinds": {}, "units_in_rattlesnake": 0}
    cu_rows = []
    for i, m in enumerate(meta):
        (ra, rm), (aa, am), (ja, jm) = rs[i], ag[i], jt[i]
        stats["kinds"][m["kind"]] = stats["kinds"].get(m["kind"], 0) + 1
        if ra == aa and rm == am:
            stats["same_as_interpreter"] += 1
        else:
            diff(i, "rattlesnake vs Agave interpreter", ra if ra != aa else "(memory after)", aa if ra != aa else "")
        if ra == ja and rm == jm:
            stats["same_as_jit"] += 1
        else:
            diff(i, "rattlesnake vs Agave JIT", ra if ra != ja else "(memory after)", ja if ra != ja else "")

        kind, val, used = answer(ra)
        status = m["status"]
        stats["statuses"][status] = stats["statuses"].get(status, 0) + 1
        if used is not None:
            stats["units_in_rattlesnake"] += used
        custom = re.fullmatch(r"InstructionError\(1, Custom\((\d+)\)\)", status)
        if status == "ok":
            ok = kind == "E" and val == 0
        elif custom:
            ok = kind == "E" and val == int(custom.group(1))
        elif status.startswith("InstructionError(1,"):
            ok = kind == "F" or (kind == "E" and val != 0)
        else:
            ok = False
        if ok:
            stats["status_agrees"] += 1
        else:
            diff(i, "status: rattlesnake vs LiteSVM", ra.split(" L ")[0], status)
        if used == m["cu"]:
            stats["cu_agrees"] += 1
        else:
            diff(i, "compute units: rattlesnake vs LiteSVM", used, m["cu"])
        cu_rows.append((m["kind"], m["name"] or m["mutation"], status, used, m["cu"]))

        if status == "ok" and rm is not None:
            stats["post_state_checked"] += 1
            region = bytes.fromhex(rm)
            good = True
            for a in m["accounts"]:
                if a["dup"]:
                    continue
                lam = struct.unpack_from("<Q", region, a["lamports_at"])[0]
                data = region[a["data_at"]:a["data_at"] + a["data_len"]].hex()
                if lam != a["post_lamports"] or data != a["post_data"]:
                    good = False
                    diff(i, f"account {a['key'][:8]}… after the run: rattlesnake vs LiteSVM",
                         f"{lam} {data}", f"{a['post_lamports']} {a['post_data']}")
            if good:
                stats["post_state_agrees"] += 1

    stats["seconds"] = {"rattlesnake": round(rs_s, 1), "agave_interpreter": round(ag_s, 1), "agave_jit": round(jt_s, 1)}
    stats["load_line"] = rs_load
    report = {"stats": stats, "differences": diffs}
    with open(os.path.join(out, "report.json"), "w") as f:
        json.dump(report, f, indent=1)

    n = stats["runs"]
    md = ["| check | agree | of |", "|---|---:|---:|"]
    md.append(f"| rattlesnake = Agave 4.3.2 interpreter (result, CU, pc, depth, memory hash, logs, input region after) | {stats['same_as_interpreter']} | {n} |")
    md.append(f"| rattlesnake = Agave 4.3.2 JIT (same fields) | {stats['same_as_jit']} | {n} |")
    md.append(f"| rattlesnake r0 = LiteSVM status (0 = success, N = Custom(N)) | {stats['status_agrees']} | {n} |")
    md.append(f"| rattlesnake CU = LiteSVM \"consumed\" | {stats['cu_agrees']} | {n} |")
    md.append(f"| accounts after a success: rattlesnake = LiteSVM (lamports and data) | {stats['post_state_agrees']} | {stats['post_state_checked']} |")
    md.append("")
    md.append(f"Runs: {stats['kinds']}. ELF load line (rattlesnake {'=' if rs_load == ag_load else '!='} Agave): `{rs_load}`")
    md.append(f"Compute units executed in rattlesnake: {stats['units_in_rattlesnake']:,}. Wall time: {stats['seconds']}.")
    md.append("")
    md.append("| LiteSVM status | runs |")
    md.append("|---|---:|")
    for s, c in sorted(stats["statuses"].items(), key=lambda x: -x[1]):
        md.append(f"| {s} | {c} |")
    md.append("")
    md.append("Scenario runs:")
    md.append("")
    md.append("| step | LiteSVM | rattlesnake CU | LiteSVM CU |")
    md.append("|---|---|---:|---:|")
    for kind, name, status, used, cu in cu_rows:
        if kind == "scenario":
            md.append(f"| {name} | {status} | {used} | {cu} |")
    md.append("")
    md.append(f"**Differences: {len(diffs)}**")
    for d in diffs[:50]:
        md.append(f"- case {d['case']}, {d['what']}: `{d['a']}` vs `{d['b']}`")
    with open(os.path.join(out, "report.md"), "w") as f:
        f.write("\n".join(md) + "\n")
    print("\n".join(md))
    for path, _ in chunks:
        os.remove(path)
    sys.exit(1 if diffs else 0)


if __name__ == "__main__":
    main()
