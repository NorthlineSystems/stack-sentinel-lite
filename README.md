# Stack Sentinel Lite: find Supabase tables without RLS and leaked secrets in your Next.js app

**Free, offline check for vibe-coded Next.js + Supabase + Stripe apps.** Your AI agent adds a table and forgets row level security, or puts a secret behind a `NEXT_PUBLIC_` prefix so it ships to every browser. Stack Sentinel Lite finds those in seconds, with file, line and fix. One Python file, standard library only, read-only.

> **Technical pre-install check — not a substitute for a formal security audit.**

[![tests](https://github.com/NorthlineSystems/stack-sentinel-lite/actions/workflows/tests.yml/badge.svg)](https://github.com/NorthlineSystems/stack-sentinel-lite/actions/workflows/tests.yml) ![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-1F5BFF.svg) ![License: Free Sampler](https://img.shields.io/badge/License-Free%20Sampler-1F5BFF.svg) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-1F5BFF.svg) ![Network: none](https://img.shields.io/badge/network-none-1F5BFF.svg)

## What it checks

| ID | Level | Finds |
|---|---|---|
| S01 | FAIL | Table created in a SQL migration without `ENABLE ROW LEVEL SECURITY` (readable with the public anon key) |
| S04 | FAIL | Secret env var with a `NEXT_PUBLIC_` prefix (service role, Stripe secret, webhook secret, private keys), in code or `.env*` files |
| S10 | FAIL | Hardcoded live Stripe secret or webhook secret in code |

## Short example

```text
$ python3 sentinel_lite.py examples/demo-app
FAIL S01  supabase/migrations/001_init.sql:5  Table 'orders' created without ENABLE ROW LEVEL SECURITY (readable via the anon key)
       fix: alter table orders enable row level security; then add policies
```

## Quick start (30 seconds)

```bash
git clone https://github.com/NorthlineSystems/stack-sentinel-lite.git
cd your-nextjs-app
python3 /path/to/stack-sentinel-lite/sentinel_lite.py .
python3 /path/to/stack-sentinel-lite/sentinel_lite.py . --fail-on WARN   # for CI
```

## Example output (bundled demo app)

`python3 sentinel_lite.py examples/demo-app`

```text
Stack Sentinel Lite 1.0.0  files: 1 code, 1 sql, 1 env
FAIL S01  supabase/migrations/001_init.sql:5  Table 'orders' created without ENABLE ROW LEVEL SECURITY (readable via the anon key)
       fix: alter table orders enable row level security; then add policies
FAIL S04  .env.example:3  Secret exposed to the browser via NEXT_PUBLIC_STRIPE_SECRET_KEY
       fix: Drop the NEXT_PUBLIC_ prefix; read it only on the server
FAIL S04  lib/supabase-admin.ts:6  Secret exposed to the browser via NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY
       fix: Drop the NEXT_PUBLIC_ prefix; read it only on the server
result: 3 blocking, 0 other
Not checked by Lite (Stack Sentinel Pro): S02 open RLS policies, S03 service-role key in client code, S05/S06 Stripe webhook signature and raw body, S07 client-set checkout amount, S08 webhook idempotency, S09 API routes without auth
Technical pre-install check - not a substitute for a formal security audit.
```

## Lite vs Pro

| | Lite (this repo, free) | Stack Sentinel Pro |
|---|:---:|:---:|
| S01 missing RLS, S04 `NEXT_PUBLIC_` secrets, S10 hardcoded live Stripe keys | ✅ | ✅ |
| S02 RLS policies open to everyone (`USING (true)` for insert/update/delete, anon write access) | | ✅ |
| S03 Supabase service-role key used in client components | | ✅ |
| S05 Stripe webhook without signature verification | | ✅ |
| S06 webhook parses JSON before `constructEvent` (raw body required) | | ✅ |
| S07 checkout amount taken from the request body (buyers set their own price) | | ✅ |
| S08 webhook without idempotency guard, S09 mutating API routes without an auth check | | ✅ |
| Fix recipes (RLS policy patterns, App Router webhook with raw body + idempotency, server-side prices) | | ✅ |
| Vulnerable + fixed demo apps, JSON output, agent skill for Claude Code / Codex and a Cursor rule | | ✅ |

Stack Sentinel Pro details and purchase: see the primary link at the end of this README.

## Honest limits

Static, pattern-based check of your source files. No findings does not mean your app is secure. It does not connect to your Supabase project or Stripe account. Supabase, Stripe and Next.js are trademarks of their owners; this project is independent.

## Support

Questions, bug reports or a false positive? Open an issue in this repository, or email northlinesystems@proton.me with the command you ran, the output (secrets masked) and your Python version. Please do not paste private code or credentials into a public issue.

**Primary link: [Stack Sentinel Pro: features and purchase](https://northlinesystems.pages.dev/stack-sentinel?utm_source=github&utm_medium=readme&utm_campaign=stack-sentinel-lite)**

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

Free to use, modify and share (Northline Systems Free Sampler License v1.0, see [LICENSE](LICENSE)); not for resale. Stack Sentinel Pro is a separate, paid product by Northline Systems. Questions: northlinesystems@proton.me
