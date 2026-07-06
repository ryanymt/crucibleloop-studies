# CrucibleLoop — Trust Studies

**CrucibleLoop** is an effort to build agentic AI that earns confidence by grounding its hypotheses in
**real, executable verification** on Google Cloud — running the actual checks (simulations, chemistry,
analysis), not just producing plausible-sounding reasoning. The aim is to help researchers separate ideas
that *sound* right from ideas that *survive* being tested — *calibrated confidence, never "proof."*

**This repository is step 1 of that: the trust studies.** Before you can let an agent run real code against
data you care about, you have to trust the ground it runs on. Each study takes a single, concrete trust
question, answers it with a harness you can re-run on your own tenant, and reports honest findings.

## Where this is going

Trust is the floor, not the ceiling. These studies answer *"can you trust an agent to execute code
safely?"* The larger CrucibleLoop work builds on that foundation as a set of nested **loops**: an outer
loop proposes and ranks many candidate hypotheses; an inner loop drives each promising one through
**generate → verify → revise**; and a tiered **verification ladder** runs the real checks — the cheap,
fast ones first, the expensive simulations only on the survivors. A hypothesis earns its standing by
surviving actual tests, not by sounding convincing. That platform work lives elsewhere; **what's published
here is the trust foundation it stands on. Trust is step 1.**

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
