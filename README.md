# CrucibleLoop — Trust Studies

Reproducible, evidence-backed studies of one question: **can an enterprise trust an autonomous AI agent
to do real work on Google Cloud?** Each study takes a single, concrete trust question, answers it with a
harness you can re-run on your own tenant, and reports honest findings — *calibrated confidence, never
"proof."*

## About CrucibleLoop

**CrucibleLoop** is an effort to build trustworthy, verifiable agentic AI on Google Cloud. This repository
is its public face: the open **trust studies** — the "can you trust it?" evidence that has to come before
you let an agent do real work. Broader platform work happens elsewhere; what's published here is the study
record.

## Studies

| # | Study | The question | Status |
|---|---|---|---|
| **01** | [**Agent Sandbox — containment**](studies/01-agent-sandbox-containment/) | If a model is tricked into running malicious code, is the blast radius contained? | ✅ **Published** |
| 01B | Prevention — Model Armor + Agent Gateway | Can the compromise be stopped *before* code ever runs? | 🔜 Planned |

*More studies are added as new rows. Each lives under [`studies/`](studies/) and is self-contained —
its own write-up, one-page summary, visual, and runnable harness.*

## What every study commits to

- **Evidence, not proof** — calibrated confidence from *executable* verification, not assertion.
- **Reproducible** — a harness ships with each study; point it at your own tenant and get your own log.
- **Honest** — we publish the caveats and what we did **not** test; corrections stay on the record.
- **Responsible** — we verify *documented* guarantees on our *own* tenant; this is not zero-day hunting,
  and any genuine issue goes to the vendor first, not into a post.

## Independent

These are independent studies — **not** official Google positions, products, or endorsements.
See [DISCLAIMER.md](DISCLAIMER.md).

## License

Code (the harnesses) — **Apache-2.0** ([LICENSE](LICENSE)). Prose (the write-ups and summaries) —
**CC-BY-4.0**.

---

**Start here:** [Study 01 — Agent Sandbox containment](studies/01-agent-sandbox-containment/) ·
the one-page verdict is [its executive summary](studies/01-agent-sandbox-containment/executive-summary.md).
