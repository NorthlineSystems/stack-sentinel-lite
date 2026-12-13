#!/usr/bin/env python3
"""Stack Sentinel Lite - free RLS and secret-exposure check for Next.js + Supabase + Stripe repos.
Northline Systems · Free Sampler License · Pro version: https://payhip.com/b/tRcCu
Python 3.8+, standard library only, offline, read-only.
Technical pre-install check - not a substitute for a formal security audit.

Lite checks: S01 table without row level security, S04 secret env var with NEXT_PUBLIC_ prefix,
S10 hardcoded live Stripe secret."""
import argparse, os, re, sys

VERSION = "1.0.0"
PRO_URL = "https://payhip.com/b/tRcCu"
PRO_CHECKS = "S02 open RLS policies, S03 service-role key in client code, S05/S06 Stripe webhook signature and raw body, S07 client-set checkout amount, S08 webhook idempotency, S09 API routes without auth"
DISCLAIMER = "Technical pre-install check - not a substitute for a formal security audit."
SKIP_DIRS = {"node_modules", ".git", ".next", "dist", "build", "out", "coverage", ".vercel", ".turbo"}
CODE_EXT = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
SEV = {"FAIL": 0, "WARN": 1, "INFO": 2}
SECRET_ENV = re.compile(r"NEXT_PUBLIC_[A-Z0-9_]*(SECRET|SERVICE_ROLE|PRIVATE|SK_|STRIPE_SECRET|WEBHOOK)[A-Z0-9_]*")
HARD_KEY = re.compile(r"\b(sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,})")


def iter_files(root):
    for d, dirs, fs in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for fn in sorted(fs):
            yield os.path.join(d, fn)


def read(p):
    try:
        with open(p, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def line_of(text, idx):
    return text.count("\n", 0, idx) + 1


def audit(root):
    findings, stats = [], {"sql": 0, "code": 0, "env": 0}

    def add(cid, sev, path, line, msg, fix):
        findings.append({"id": cid, "severity": sev, "file": path, "line": line, "message": msg, "fix": fix})
    for p in iter_files(root):
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        base = os.path.basename(p)
        if p.endswith(".sql"):
            stats["sql"] += 1
            low = re.sub(r"--[^\n]*", "", read(p)).lower()
            for m in re.finditer(r"create\s+table\s+(?:if\s+not\s+exists\s+)?([a-z0-9_\.\"]+)", low):
                name = m.group(1).replace('"', "")
                short = name.split(".")[-1]
                if name.startswith(("auth.", "storage.")):
                    continue
                rx = re.compile(r"alter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?(?:public\.)?\"?" + re.escape(short) + r"\"?\s+enable\s+row\s+level\s+security")
                if not rx.search(low):
                    add("S01", "FAIL", rel, line_of(low, m.start()), "Table '" + short + "' created without ENABLE ROW LEVEL SECURITY (readable via the anon key)",
                        "alter table " + short + " enable row level security; then add policies")
            continue
        if p.endswith(CODE_EXT):
            stats["code"] += 1
        elif base.startswith(".env"):
            stats["env"] += 1
        else:
            continue
        text = read(p)
        for m in SECRET_ENV.finditer(text):
            add("S04", "FAIL", rel, line_of(text, m.start()), "Secret exposed to the browser via " + m.group(0), "Drop the NEXT_PUBLIC_ prefix; read it only on the server")
        for m in HARD_KEY.finditer(text):
            add("S10", "FAIL", rel, line_of(text, m.start()), "Hardcoded live Stripe secret (" + m.group(1)[:8] + "...)", "Move it to an env var and rotate the key in the Stripe dashboard")
    if stats["sql"] == 0:
        add("S00", "INFO", "-", 0, "No SQL migrations found: RLS check skipped", "Point at the repo root that contains supabase/migrations")
    findings.sort(key=lambda x: (SEV[x["severity"]], x["id"], x["file"], x["line"]))
    return stats, findings


def main(argv=None):
    ap = argparse.ArgumentParser(description="Free RLS and secret-exposure check for Next.js + Supabase + Stripe (offline, read-only).")
    ap.add_argument("root", nargs="?", default=".")
    ap.add_argument("--fail-on", choices=["FAIL", "WARN", "never"], default="FAIL")
    ap.add_argument("--no-pro-hint", action="store_true")
    a = ap.parse_args(argv)
    stats, fnd = audit(a.root)
    print("Stack Sentinel Lite %s  files: %d code, %d sql, %d env" % (VERSION, stats["code"], stats["sql"], stats["env"]))
    for x in fnd:
        print(x["severity"].ljust(4) + " " + x["id"] + "  " + x["file"] + ":" + str(x["line"]) + "  " + x["message"])
        print("       fix: " + x["fix"])
    n = sum(1 for x in fnd if x["severity"] == "FAIL")
    print("result: %d blocking, %d other" % (n, len(fnd) - n))
    if not a.no_pro_hint:
        print("Not checked by Lite (Stack Sentinel Pro): " + PRO_CHECKS)
        print("Pro version: " + PRO_URL)
    print(DISCLAIMER)
    if a.fail_on == "never":
        return 0
    return 1 if any(SEV[x["severity"]] <= SEV[a.fail_on] for x in fnd) else 0


if __name__ == "__main__":
    sys.exit(main())
