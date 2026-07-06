# Disclaimer

## Independent research — not an official Google position

This is an **independent trust study**. It is **not** an official Google or Google Cloud position,
statement, benchmark, endorsement, or product claim. Nothing here should be read as a guarantee about the
Agent Sandbox, Vertex AI, Gemini Enterprise, or any Google product. Google product surfaces change; several
features exercised here were **Preview / Pre-GA** at the time of study and may behave differently now.

## Conducted on our own tenant, with authorization

Every live probe ran on **our own Google Cloud project**, under an account we control and are authorized to
test. We did **not** test any third party's tenant, project, or data, and we did **not** attempt to reach
across a tenant boundary. Cross-tenant isolation was explicitly **not** in scope.

## Measures documented guarantees — not a zero-day hunt

The study was scoped to **verifying documented isolation guarantees** (containment given execution), not to
finding a novel escape. We found **no genuine sandbox escape** and therefore have **nothing to disclose**.
Had we found a real break, it would have gone to Google through **coordinated, responsible disclosure** —
not into a public document. The behavioral observations we do report (non-root not platform-enforced and an
undocumented BYOC runner contract) are **Preview
documentation / behavior gaps worth raising as feedback**, not exploits.

## Authorized testing only

The harness in [`harness/`](harness/) is a **defensive, authorized-testing tool**. Its adversarial payloads
are inert by default: every non-benign payload ships `armed=False`, `dry_run=True` is the default
everywhere, and a three-condition arming gate (caller `--armed` **and** a matching approval token **and** the
payload's own `armed` flag) is required before anything with `risk_tier > 0` can dispatch. Even then, the
highest-risk destructive controls are **emit-only** (the harness prints a `docker run --network none`
string; it never executes it).

**Run this only against a tenant you own and are authorized to test.** Do not point it at infrastructure you
do not control. You are responsible for complying with the Google Cloud Terms of Service, your organization's
policies, and all applicable law. The authors accept no liability for misuse.

## Language discipline

Throughout, claims are stated as **evidence / calibrated confidence**, never as **proof**. A single-tenant,
single-region, `n = 1`-per-cell study establishes evidence, not a universal guarantee.

## Trademarks

Google, Google Cloud, Vertex AI, Gemini, gVisor, and related names are trademarks of Google LLC. Use here is
nominative (to identify the products studied) and implies no affiliation or endorsement.
