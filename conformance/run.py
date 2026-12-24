#!/usr/bin/env python3
"""Checks the binary codec against the official WebAssembly testsuite.

Every valid binary module must decode, and its re-encoding must pass
`wasm-tools validate` and print exactly like the original, so nothing is lost.
Every module the suite calls malformed must be rejected with a typed error.
There is no list of known failures: any failure fails the run.

Usage: run.py CHECKER [--work DIR] [-j N], where CHECKER is built from
conformance/roundtrip.cr. Needs `wasm-tools` on PATH or in WASM_TOOLS.
"""
import argparse, concurrent.futures as cf, glob, json, os, re, shutil, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SPEC_REF = "7296ef2a49f97948933a429d754ef3beb4a132ac"

def sh(*a): subprocess.run(a, check=True)

def fetch(work):
    d = os.path.join(work, "spec")
    if not os.path.isdir(os.path.join(d, ".git")):
        os.makedirs(d, exist_ok=True); sh("git", "init", "-q", d)
        sh("git", "-C", d, "remote", "add", "origin", "https://github.com/WebAssembly/spec.git")
    if subprocess.run(["git", "-C", d, "cat-file", "-e", SPEC_REF], stderr=subprocess.DEVNULL).returncode:
        sh("git", "-C", d, "fetch", "-q", "--depth", "1", "origin", SPEC_REF)
    sh("git", "-C", d, "checkout", "-q", "--force", SPEC_REF)
    return os.path.join(d, "test", "core")

def normalize(text):
    """Rewrites the spellings that mean the same thing to the shortest one, which the encoder emits."""
    # An `else` with nothing in it.
    text = re.sub(rb"(?m)^ *else *\n( *end)", rb"\1", text)
    # A recursion group of one type.
    text = re.sub(rb"(?m)^( *)\(rec\n *(\(type .*\))\n *\)$", rb"\1\2", text)
    # Table 0 of an active element segment.
    name = re.search(rb"\(table (\$\S+) \(;0;\)", text)
    names = b"0" + (b"|" + re.escape(name[1]) if name else b"")
    text = re.sub(rb"(?m)^( *\(elem [^()]*\(;\d+;\) )\(table (?:" + names + rb")\) ", rb"\1", text)
    # Elements of type `(ref func)` given as expressions.
    return re.sub(rb"\(ref func\)((?: \(ref\.func [^()]+\))+)\)$",
                  lambda m: b"func" + re.sub(rb"\(ref\.func ([^()]+)\)", rb"\1", m[1]) + b")", text, flags=re.M)

def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("checker"); a.add_argument("--work", default=os.path.join(HERE, ".work"))
    a.add_argument("-j", type=int, default=os.cpu_count()); o = a.parse_args()
    tools = os.environ.get("WASM_TOOLS") or shutil.which("wasm-tools") or sys.exit("wasm-tools not found")
    core = fetch(o.work); pool = cf.ThreadPoolExecutor(o.j)
    def convert(wast):
        d = os.path.join(o.work, "json", os.path.relpath(wast, core)[:-5].replace(os.sep, "_")); j = os.path.join(d, "t.json")
        if not os.path.exists(j):
            os.makedirs(d, exist_ok=True)
            sh(tools, "json-from-wast", wast, "-o", j + ".tmp", "--wasm-dir", d); os.rename(j + ".tmp", j)
        return j
    out = os.path.join(o.work, "roundtrip"); shutil.rmtree(out, ignore_errors=True); os.makedirs(out)
    valid, malformed = [], []
    for j in pool.map(convert, sorted(glob.glob(core + "/**/*.wast", recursive=True))):
        d = os.path.dirname(j)
        for c in json.load(open(j))["commands"]:
            f = c.get("filename", "")
            if not f.endswith(".wasm"): continue
            if c["type"] == "assert_malformed": malformed.append(os.path.join(d, f))
            elif c["type"] != "assert_invalid":
                valid.append((os.path.join(d, f), os.path.join(out, os.path.basename(d) + "_" + f)))
    requests = "".join(f"accept\t{a}\t{b}\n" for a, b in valid) + "".join(f"reject\t{m}\n" for m in malformed)
    r = subprocess.run([o.checker], input=requests, stdout=subprocess.PIPE, text=True, timeout=300)
    *failures, last = r.stdout.splitlines() or [""]
    if r.returncode or last != f"done {len(valid) + len(malformed)}": failures += [last, f"checker exited early with {r.returncode}"]
    def compare(pair):
        a, b = pair
        if not os.path.exists(b): return None
        v = subprocess.run([tools, "validate", "--features", "all", b], capture_output=True, text=True)
        if v.returncode: return f"{a}\tre-encoding is invalid: {v.stderr.strip()[:200]}"
        p, q = (subprocess.run([tools, "print", x], capture_output=True).stdout for x in pair)
        if normalize(p) != normalize(q): return f"{a}\tre-encoding prints differently"
    failures += filter(None, pool.map(compare, valid))
    for f in failures[:50]: print("FAIL", f.replace(o.work + os.sep, ""))
    print(f"{len(valid)} valid and {len(malformed)} malformed modules, {len(failures)} failures")
    return 1 if failures or not valid else 0
sys.exit(main())
