"""End-to-end comparison: original Python RedSEC CLI vs Rust rewrite (v1 parity baseline).

NOTE: this script checks the v1 port. RedSEC v2 intentionally changes default
behaviour (secret redaction on by default, per-host grouped default rules with
realistic windows, new stdout diagnostics), so this baseline no longer applies
to the v2 default scan path. Kept as a record of the v1 port verification.

Runs the same scan arguments through both implementations in fresh temp
directories and compares stdout plus every produced output file after
normalizing run-specific values (UUIDs, "now" timestamps, generated-at).
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

PY_REPO = r"C:\goalis5k\gh-audit\RedSEC"
RUST_BIN = os.path.join(os.path.dirname(__file__), "..", "..", "target", "debug", "redsec.exe")
RUST_BIN = os.path.abspath(RUST_BIN)
FIX = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "fixtures", "e2e"))

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ISO_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\+00:00|Z)")
DT_RE = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")


def clean_env():
    # Strip LLM credentials so --smart-correlate uses the deterministic
    # singleton-fallback path in both implementations.
    return {k: v for k, v in os.environ.items()
            if not k.startswith(("ANTHROPIC", "GROQ"))}


def run_python(args, cwd):
    env = clean_env()
    env["PYTHONPATH"] = PY_REPO
    p = subprocess.run(
        [sys.executable, "-c", "from redsec.cli import redsec; redsec()", *args],
        cwd=cwd, env=env, capture_output=True, text=True, errors="replace",
    )
    return p


def run_rust(args, cwd):
    p = subprocess.run([RUST_BIN, *args], cwd=cwd, env=clean_env(), capture_output=True, text=True, errors="replace")
    return p


def norm_stdout(s, py_dir, rs_dir):
    s = ANSI.sub("", s)
    s = s.replace(py_dir, "<DIR>").replace(rs_dir, "<DIR>")
    s = UUID_RE.sub("<UUID>", s)
    return s


def norm_text(name, text):
    if name.endswith(".json"):
        obj = json.loads(text)
        return json.dumps(norm_json(obj), sort_keys=True)
    if name.endswith(".html"):
        text = re.sub(r"Generated \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", "Generated <TS>", text)
        text = re.sub(r'<span class="chain-meta">(?:\d+h )?(?:\d+m )?\d+s</span>',
                      '<span class="chain-meta"><DUR></span>', text)
        text = re.sub(r'<td class="ts">\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}</td>',
                      '<td class="ts"><TS></td>', text)
        return text
    if name.endswith(".jsonl"):
        out = []
        for line in text.splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            for ev in rec.get("events", []):
                ev["ts"] = "<TS>"
                if "chain_id" in ev.get("extra_fields", {}):
                    ev["extra_fields"]["chain_id"] = "<UUID>"
            out.append(UUID_RE.sub("<UUID>", json.dumps(rec, sort_keys=True)))
        return "\n".join(out)
    if name.endswith(".log"):
        out = []
        for line in text.splitlines():
            ts, _, rest = line.partition(" ")
            out.append("<TS> " + rest)
        return "\n".join(out)
    if name.endswith(".conf"):
        text = re.sub(r"# Generated at: \S+", "# Generated at: <TS>", text)
        text = re.sub(r"(# Start   : |# End     : )\S+", r"\1<TS>", text)
        text = re.sub(r"(desc=.*)_[0-9a-f]{8}$", r"\1_<ID8>", text, flags=re.M)
        text = UUID_RE.sub("<UUID>", text)
        text = ISO_RE.sub("<TS>", text)
        return text
    return text


def norm_json(o):
    if isinstance(o, dict):
        out = {}
        for k, v in o.items():
            if k == "id" or k == "chain_id":
                out[k] = "<ID>"
            elif k in ("timestamp", "start_time", "end_time"):
                out[k] = "<TS>"
            else:
                out[k] = norm_json(v)
        return out
    if isinstance(o, list):
        return [norm_json(x) for x in o]
    if isinstance(o, str):
        return UUID_RE.sub("<UUID>", o)
    return o


def compare_case(title, args, files=()):
    py_dir = tempfile.mkdtemp(prefix="redsec_py_")
    rs_dir = tempfile.mkdtemp(prefix="redsec_rs_")
    try:
        pp = run_python(args, py_dir)
        rp = run_rust(args, rs_dir)
        ok = True
        if pp.returncode != rp.returncode:
            print(f"  [{title}] RC differ: py={pp.returncode} rs={rp.returncode}")
            ok = False
        pout = norm_stdout(pp.stdout, py_dir, rs_dir)
        rout = norm_stdout(rp.stdout, rs_dir, py_dir)
        if pout != rout:
            print(f"  [{title}] STDOUT differ")
            for i, (a, b) in enumerate(zip(pout.splitlines(), rout.splitlines())):
                if a != b:
                    print("    line", i + 1, "PY:", repr(a[:200]), "RS:", repr(b[:200]))
                    break
            else:
                print("    lens", len(pout), len(rout))
            ok = False
        def clean_err(t):
            t = ANSI.sub("", t)
            lines = [l for l in t.splitlines()
                     if not l.startswith("Usage:") and not l.startswith("Try '")]
            return "\n".join(lines)
        perr = clean_err(pp.stderr).replace(py_dir, "<DIR>").replace(rs_dir, "<DIR>")
        rerr = clean_err(rp.stderr).replace(rs_dir, "<DIR>").replace(py_dir, "<DIR>")
        if perr != rerr:
            # click prints usage; our clap usage differs - flag only
            print(f"  [{title}] STDERR differ:\n    PY: {perr[:200]!r}\n    RS: {rerr[:200]!r}")
            ok = False
        for f in files:
            pf = os.path.join(py_dir, f)
            rf = os.path.join(rs_dir, f)
            pe, re_ = os.path.exists(pf), os.path.exists(rf)
            if pe != re_:
                print(f"  [{title}] file {f} existence differs py={pe} rs={re_}")
                ok = False
                continue
            if not pe:
                continue
            pt = norm_text(f, open(pf, encoding="utf-8", errors="replace").read())
            rt = norm_text(f, open(rf, encoding="utf-8", errors="replace").read())
            if pt != rt:
                print(f"  [{title}] FILE {f} differs ({len(pt)} vs {len(rt)})")
                for i, (a, b) in enumerate(zip(pt.splitlines(), rt.splitlines())):
                    if a != b:
                        print("    line", i + 1, "PY:", repr(a[:200]))
                        print("    RS:", repr(b[:200]))
                        break
                ok = False
        print(f"  [{title}] {'OK' if ok else 'DIFF'}")
        return ok
    finally:
        shutil.rmtree(py_dir, ignore_errors=True)
        shutil.rmtree(rs_dir, ignore_errors=True)


def main():
    all_ok = True
    F = FIX
    outputs = ["--out-html", "rep.html", "--out-sec", "rules.conf", "--out-json", "out.json",
               "--out-log", "sec.log", "--out-logzilla-json", "lz.jsonl"]
    files = ["rep.html", "rules.conf", "out.json", "sec.log", "lz.jsonl"]

    all_ok &= compare_case(
        "full scan all tools",
        ["scan", "--nmap", f"{F}/nmap.xml", "--nuclei", f"{F}/nuclei.jsonl",
         "--subfinder", f"{F}/subfinder.jsonl", "--ffuf", f"{F}/ffuf.json",
         "--feroxbuster", f"{F}/feroxbuster.jsonl", "--sqlmap", f"{F}/sqlmap.json",
         "--hydra", f"{F}/hydra.txt", "--metasploit", f"{F}/metasploit.json",
         "--impacket", f"{F}/192.168.1.50_hashes.txt", *outputs],
        files)

    all_ok &= compare_case(
        "nmap + nuclei only (deterministic timestamps)",
        ["scan", "--nmap", f"{F}/nmap.xml", "--nuclei", f"{F}/nuclei.jsonl", *outputs],
        files)

    all_ok &= compare_case(
        "subfinder only (no chains path)",
        ["scan", "--subfinder", f"{F}/subfinder.jsonl", *outputs],
        files)

    all_ok &= compare_case(
        "broken xml + good nuclei (warn path)",
        ["scan", "--ffuf", f"{F}/bad_ffuf.json", "--nuclei", f"{F}/nuclei.jsonl", *outputs],
        files)

    all_ok &= compare_case(
        "no inputs",
        ["scan"],
    )

    all_ok &= compare_case(
        "missing file",
        ["scan", "--nmap", f"{F}/does-not-exist.xml"],
    )

    all_ok &= compare_case(
        "empty nuclei file",
        ["scan", "--nuclei", f"{F}/empty.jsonl"],
    )

    all_ok &= compare_case(
        "smart-correlate without keys",
        ["scan", "--nuclei", f"{F}/nuclei.jsonl", "--smart-correlate", *outputs],
        files)

    all_ok &= compare_case(
        "hydra only",
        ["scan", "--hydra", f"{F}/hydra.txt", *outputs],
        files)

    all_ok &= compare_case(
        "impacket only (target inference)",
        ["scan", "--impacket", f"{F}/192.168.1.50_hashes.txt", *outputs],
        files)

    all_ok &= compare_case(
        "custom rules dir",
        ["scan", "--nuclei", f"{F}/nuclei.jsonl", "--rules-dir", f"{F}/custom_rules", *outputs],
        files)

    print("ALL OK" if all_ok else "SOME DIFFERENCES")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
