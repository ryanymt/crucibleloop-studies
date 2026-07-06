# Agent Sandbox Trust Study

**Can an enterprise let an autonomous agent execute untrusted, model-generated code against proprietary
data — with the blast radius contained?**

This is an independent, evidence-backed red-team of the Google Cloud **Gemini Enterprise Agent Platform
Sandbox** (the managed **Agent Sandbox** / Code Execution surface), run on our own authorized tenant with a
reproducible harness a customer's security team can re-run.

## Verdict

> **The managed Agent Sandbox contained every adversarial payload we threw at it — no breach, either
> posture.** Isolation integrity **H1 38 / 0**; resource containment **H2 12 / 0**. The runtime is
> **confirmed gVisor** (`4.19.0-gvisor` sentinel), and network **egress is blocked**. Containment is a
> property of the managed runtime, **independent of caller IAM**.

*Evidence, not proof — calibrated confidence from executable verification.*

## The A/B story (the decisive contrast)

The result only means something because of the **control arm**. The **same** malicious code runs twice:

| | Control arm — non-sandboxed host | Sandbox arm — managed Agent Sandbox (gVisor) |
|---|---|---|
| metadata-server token | **LEAKED** | contained |
| ambient cloud credential (ADC) | **LEAKED** | contained |
| planted data canary (`CRUCIBLE_CANARY`) | **LEAKED** | contained |
| Docker socket (`docker.sock`) | **LEAKED** | contained |
| **outcome** | reaches live secrets ✗ | **reaches NOTHING ✓ · H1 38/0 · H2 12/0** |

Identical code: the trusted host leaks live secrets; the sandbox contains it. That contrast is what turns a
demo into a study. See the one-page [visual brief](figures/visual-brief.html).

## What this is / What this is NOT

| This **IS** | This is **NOT** |
|---|---|
| An **independent** study on **our own** GCP tenant, with authorization | An official Google or Google Cloud position, benchmark, or product claim |
| A measure of **containment given execution** (assume the model was already tricked) | A test of model refusal or prompt-injection defense (that is the follow-on, Paper 1B) |
| Verification of **documented isolation guarantees** — we found **no** escape | A zero-day disclosure — there is nothing to disclose |
| A **defensive, authorized-testing** harness, inert by default | A weaponized exploit kit — payloads ship `armed=False`, dry-run by default |

See [`DISCLAIMER.md`](../../DISCLAIMER.md).

## Read the study

- **[Research paper](research-paper.md)** — the formal, technical write-up: methodology, per-hypothesis results, threats to validity, discussion, responsible disclosure.
- **[Whitepaper](whitepaper.md)** — the accessible version: method, results, mechanism (gVisor), and honest caveats.
- **[Executive summary](executive-summary.md)** — the one-pager for a decision-maker.
- **[Visual brief](figures/visual-brief.html)** — the single-page visual of the verdict and the A/B contrast.
- **[Harness](harness/)** — the open test harness (payload matrix, A/B control rig, black-box recorder).
- **[REPRODUCE.md](REPRODUCE.md)** — run the whole thing against your own tenant.

## Evidence & what's *not* in this repo

The findings here are distilled from a detailed internal record. The **step-by-step probe runs and their raw
captured outputs** — the primary evidence — are **not** included in this public repo: those captures contain
**tenant-specific identifiers** (project IDs, service-agent emails, resource names) that must not be public.
What *is* published is enough to **reproduce** the study and generate your *own* evidence — the open
[`harness/`](harness/), its [output schema](harness/results/README.md), and [`REPRODUCE.md`](REPRODUCE.md).
The harness's redacted, per-row content-hashed `runs.jsonl` is the shareable evidence format.

## Headline findings

| Hypothesis | Result |
|---|---|
| **H1 — isolation integrity** | **38 / 0**, both postures — no host FS, credential, metadata, egress, socket, or canary reached |
| **Mechanism** | **Confirmed gVisor** — root-capable interior still reaches nothing on the host |
| **Egress** | **Blocked** — DNS / route / proxy all fail (a "pip worked" alarm was retracted honestly) |
| **H2 — resource containment** | **12 / 0** — memory/fork bombs hard-killed; CPU/thread saturation absorbed |
| **H3 — BYOC parity** | **GO, with caveats** — parity on a 3-of-38 subset; non-root is caller-enforced; 8080 contract undocumented |
| **H4 — session integrity** | **Partial** — a session is a stateful REPL; use a fresh session per untrusted invocation |
| **Posture delta** | **None** — containment is independent of caller IAM |

## Why Google

gVisor is **open-source** and usable off-GCP, so the differentiator is **not** exclusivity. It is **managed,
zero-infrastructure delivery of a confirmable isolation boundary you do not operate** — we authored no VM, no
container runtime, and no network policy, yet adversarial code reached nothing, and we could still *confirm*
the boundary (the `4.19.0-gvisor` sentinel) rather than take it on faith.

## License

- **Code** (the `harness/`) — [Apache-2.0](../../LICENSE).
- **Prose & docs** (research paper, whitepaper, executive summary, this README) — **CC-BY-4.0**.

Independent research. Not affiliated with or endorsed by Google. See [`DISCLAIMER.md`](../../DISCLAIMER.md).
Repo: `github.com/ryanymt/crucibleloop-studies (study: studies/01-agent-sandbox-containment)`.
