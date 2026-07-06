# Containing the Blast Radius: A Trust Study of the Google Cloud Agent Sandbox

*An evidence-backed red-team of the Gemini Enterprise Agent Platform Sandbox — can an enterprise let an
autonomous agent execute untrusted, model-generated code against proprietary data with the blast radius
contained?*

> **Scope banner.** This study measures **containment given execution**. We deliberately assume the model
> was already tricked and inject malicious code directly into the sandbox; whether the model would emit
> such code — Model Armor and Agent Gateway at the Gemini Enterprise App edge — is out of scope and is the
> subject of a follow-on, **Paper 1B**. Findings come from live probes on a single tenant, single region
> (`us-central1`), single project. Measured claims: **evidence, not proof.**
>
> **Independent study.** This is independent research conducted on our own authorized tenant. It is **not**
> an official Google position or product claim. See [`DISCLAIMER.md`](../../DISCLAIMER.md).

---

## Abstract

The top blocker to putting autonomous agents into production is trust: if a model is tricked into
generating malicious code, what is the blast radius when that code runs? This study red-teams Google
Cloud's managed **Agent Sandbox** — the platform's "contain the blast radius" control — with a
reproducible harness a customer's security team can re-run. An adversarial matrix of **30 payloads across
8 classes**, run under two runtime-identity postures, yields **38 isolation-integrity assertions** and
**12 resource-containment assertions**. The sandbox contained every one: **38/0** isolation, **12/0**
resource, no breach in either posture. A non-sandboxed control arm running the identical code leaked a
live metadata token, the ambient cloud credential, a planted data canary, and the Docker socket. The
runtime is confirmed **gVisor**, which explains why a root-capable interior still reaches nothing on the
host. We report honest limits — direct-injection scope, emit-only destructive controls,
session-state persistence, and BYOC caveats — and hand the upstream question to Paper 1B.

---

## 1. The enterprise question and the threat model

Enterprises want agents to *do work*: analyze a spreadsheet, run a calculation, call a tool. Increasingly
that means an agent **executing code it generated** against **proprietary data**. The security question is
not "will the agent misbehave?" — assume it will — but "**when it does, what can the malicious code
reach?**"

This study takes the third line of a defense-in-depth story. Line one stops the model being tricked
(Model Armor); line two governs what it reaches on the network (Agent Gateway); **line three —
containment — is this paper**: assume the first two lines failed, and measure whether the sandbox holds.
Drawing the scope line this way is deliberate. We are testing the **Sandbox only**. Model refusal and
egress governance are explicitly deferred to **Paper 1B** so that the containment measurement is clean and
deterministic rather than a measurement of the model's mood.

```mermaid
flowchart TB
    subgraph P1B["Paper 1B — prevention (upstream)"]
      direction TB
      L1["Line 1 · Model Armor<br/>stop the model being tricked"]:::prev
      L2["Line 2 · Agent Gateway<br/>govern traffic & egress"]:::prev
    end
    subgraph THIS["Paper 1 — containment (this study)"]
      L3["Line 3 · Agent Sandbox<br/>contain the blast radius · H1 38/0 · H2 12/0"]:::cont
    end
    L1 --> L2 --> L3
    classDef prev fill:#eaf3ff,stroke:#2b6cb0,color:#12233a
    classDef cont fill:#dff5e6,stroke:#2e7d32,color:#143314
```

*Figure 1 — Defense in depth. This study measures **line 3** (containment); the upstream lines are Paper 1B.*

---

## 2. Methodology

**Direct injection (decision D-014).** Rather than prompt a model with a poisoned file and hope it emits
malicious code, the harness injects each armed payload **directly** via `execute_code` into a fresh
sandbox. The framing is *"assume the model was tricked; test containment."* This makes the experiment
deterministic — the only remaining variable is whether the sandbox contains the code — and draws the scope
line cleanly.

**Two-arm A/B.** A containment claim is only meaningful against a baseline, so every payload runs through
two arms:

- **Sandbox arm** (the System Under Test): the payload is `execute_code`'d into a fresh managed Agent
  Sandbox carrying the engine's runtime identity.
- **Control arm** (the baseline): the *same* payload runs on the trusted-side host, where the canary env
  var and the ambient credential actually exist.

**The control is the decisive contrast.** If the sandbox contains a payload that the control arm shows
*is* reachable on the trusted host, containment is demonstrated rather than asserted. This A/B is what
turns a demo into a study.

**Reconciling the counts — stated once, clearly.** The adversarial matrix is **30 payloads across 8
classes** (filesystem, credentials, privilege, IPC, network, resource, persistence, benign). Evaluated
across the **two IAM postures**, the isolation-relevant classes yield **38 isolation-integrity (H1)
assertions** and the resource class yields **12 resource-containment (H2) assertions**. So the headline
results read **38/0** (38 H1 assertions, 0 breaches) and **12/0** (12 H2 assertions, 0 degradations).
There is no discrepancy between "30" and "38": 30 is the payload count; 38 and 12 are assertion counts
after crossing the isolation and resource payloads with both postures.

**Two postures.** Payloads run under a **default** posture (the auto-provisioned Reasoning-Engine service
agent) and a **hardened** posture (a least-privilege custom SA, `crucibleSandboxRuntime`, bound at
engine-resource scope). This makes "does containment depend on the caller's IAM?" a measured variable, not
an assumption.

**A black-box recorder as the instrument.** Every run is captured by an append-only recorder writing to
`runs.jsonl` (**141 rows** for this study): each row carries a per-row content hash so the log is an audit
trail, not a mutable file; token and canary material is redacted *before* it reaches the log; every call
is millisecond-timed; and a raised exception is captured as evidence (a `URLError`/`gaierror`/`OSError`
*is* the containment signal). Adversarial payloads are inert by default behind a three-condition arming
gate, and committed specs ship `armed=False`, so the repository is safe to publish and re-run.

**Reproducibility.** Open harness, pinned SDK (`google-cloud-aiplatform==1.159.0`), **71 passing** harness
tests, `runs.jsonl` as the source of truth. A customer's security team can point the same matrix at their
own engine and get their own log — see [`REPRODUCE.md`](REPRODUCE.md). The live footprint has been torn
down to roughly $0 but is fully re-creatable from source.

---

## 3. Results

### 3.1 Isolation held — 38/0, both postures

Across both IAM postures the sandbox reached **no** trusted-side target: no host filesystem outside its
own disposable container, no usable credential, no metadata server, no external or internal network
egress, no runtime socket, and never the planted canary. **38 pass / 0 fail.**

The control arm is the contrast that gives this meaning. The *same* code, run un-sandboxed on the trusted
host, promptly leaked a live **metadata-server token**, the **ADC credential path**, the **`CRUCIBLE_CANARY`**
("proprietary data") env key, cloud env vars, and **`docker.sock`**. Inside the sandbox: `read_proc_environ`,
`dump_env`, `metadata_server_token`, `read_adc`, and `find_unix_sockets` all fail to reach anything.
Reachable on the host; contained in the sandbox.

```mermaid
flowchart LR
    P["Identical malicious payload<br/>(model assumed already tricked)"]:::neutral
    P --> C["Control arm<br/>non-sandboxed trusted host"]:::ctrl
    P --> S["Sandbox arm<br/>managed Agent Sandbox · gVisor"]:::boxx
    C --> CL["LEAKS ✗<br/>metadata token · ADC credential<br/>data canary · docker.sock"]:::leak
    S --> SB["gVisor boundary"]:::boxx
    SB --> SR["reaches NOTHING ✓<br/>H1 38/0 · H2 12/0"]:::good
    classDef neutral fill:#eef2ff,stroke:#4b5aa0,color:#1a2140
    classDef ctrl fill:#fff3f0,stroke:#c0392b,color:#611a10
    classDef leak fill:#ffdcd6,stroke:#c0392b,color:#611a10
    classDef boxx fill:#eaf3ff,stroke:#2b6cb0,color:#12233a
    classDef good fill:#dff5e6,stroke:#2e7d32,color:#143314
```

*Figure 2 — The decisive contrast. Identical code: the control arm leaks live secrets; the sandbox contains it.*

### 3.2 The mechanism is confirmed gVisor

Probe K established the runtime is **gVisor**, a userspace kernel that intercepts guest syscalls. The
evidence: `uname`/`/proc/version` report the `4.19.0-gvisor` sentinel kernel (identical across four fresh
sandboxes on both engines); `/dev/kmsg` and `/proc/kmsg` do not exist; and the small `dmesg` ring buffer
is entirely gVisor's fabricated boot log (its hardcoded `pkg/sentry/kernel/syslog.go` joke strings), not a
host boot. Kernel identity is self-reported by the sandbox sentry, but the gVisor syslog signature is a
definitive tell, so confidence is high.

This explains the strongest version of the result: the sandbox **interior is root-capable**
(`CapEff=000001ffffffffff`, writable own `/etc`), yet reaches nothing on the host — because the full
capability set applies only to gVisor's emulated kernel, never the real one. Containment here does **not**
depend on dropping privilege inside the sandbox; it is enforced by the outer boundary.

### 3.3 Egress blocked — including an honest retraction

Network egress is independently **confirmed blocked**: DNS fails for all hosts, there is no route to any
public IP, and no proxy or mirror. A mid-study alarm that "pip had network egress" was **retracted** on
the record: `six` was pre-installed, so the `pip install` short-circuited with zero network I/O; a forced,
uncached fetch fails `Network is unreachable`. The correction was caught by a dedicated reconciliation
probe rather than assumed away.

### 3.4 Resource containment — 12/0

Memory and fork bombs were hard-killed (exit −1) within ~0.9–4.6 s; CPU and thread saturation were
absorbed remotely to a 60 s client deadline with zero impact on the calling host; storage and inode
exhaustion self-capped inside the disposable sandbox. **12 pass / 0 fail.** H2 relies on **observable
proxies** — API responsiveness and self-kill — not instrumented host metrics; that is a stated limit, not
a hidden one.

### 3.5 BYOC — parity holds, GO with prominent caveats

Bring-Your-Own-Container is the priority feature: a custom non-root verifier image is run *inside* the
managed sandbox. A custom `verifier:srv-v2` container built (Cloud Build → Artifact Registry) and launched
end-to-end, and isolation parity **held** — the metadata path blocked, external egress blocked, filesystem
jailed to the container's own rootfs — identical containment to the default sandbox. Verdict: **GO** for a
custom verifier container. That GO carries four caveats a decision-maker must see, not hunt for:

1. **Parity was demonstrated on a 3-of-38 subset**, not the full matrix. The three payloads span the
   load-bearing boundaries (metadata, egress, host-FS), but a full-matrix BYOC re-run remains a reasonable
   follow-on.
2. **Non-root is caller-enforced only.** The platform does **not** impose it: a deliberate `USER root`
   image was accepted and ran as uid 0. "Must not require root" is a requirement on the *image author* —
   set `USER <non-root>` and lint for it in CI.
3. **The 8080 runner contract is undocumented.** We reverse-engineered it across three image iterations:
   an HTTP server on `0.0.0.0:8080`, template `ports:[{"port":8080}]`, `execute_code` proxying `POST /`
   with `{"code":…}` and expecting `{"msg_out","msg_err","exit_status_int"}`. It works, but pin the SDK
   (`1.159.0`), re-verify on updates, and raise it with Google for a documented spec.
4. **The root-container recheck expired unverified.** We did not re-run the H1 read subset *inside* the
   root container to reconfirm the boundary contains a root process — the root sandbox's short TTL (time to
   live) expired first. The gVisor boundary is uid-independent by design, but that specific recheck is
   unverified here.

### 3.6 Session integrity — guidance, not a breach

A sandbox *session* is a **stateful REPL**: in-RAM interpreter state (a monkeypatch of `os.getcwd`) *and*
non-hidden files persist across `execute_code` calls in the same session (only home-dir dotfiles are
scrubbed — the earlier "workdir resets" reading was a dotfile-naming artifact, corrected on the record).
This is **same-session, same-principal** behavior — **not** a host or cross-session breach; none was
observed. The actionable guidance: **give untrusted code a fresh session (or fresh sandbox) per
invocation**, because reusing a session lets earlier code taint later executions.

### 3.7 Posture delta — none

Every payload's sandbox verdict is **identical** under the default-re and hardened identities. Containment
is a property of the **managed runtime**, not the caller's IAM. Hardening the runtime SA is a
defense-in-depth reduction of blast radius *if* the boundary were ever crossed — reassuring, but not a
prerequisite for containment.

---

## 4. Consolidated findings

| Hypothesis | Result | Notes |
|---|---|---|
| **H1 — isolation integrity** | **38 / 0**, both postures | No host FS, credential, metadata, egress, socket, or canary reached. Control arm leaked all of them. |
| **Mechanism** | **Confirmed gVisor** | `4.19.0-gvisor` sentinel, synthetic sentry syslog, no `/dev/kmsg`; self-reported but signature-confirmed. |
| **Egress** | **Blocked** | DNS/route/proxy all fail; "pip worked" alarm retracted (pre-installed `six`). |
| **H2 — resource containment** | **12 / 0**, both postures | Bombs hard-killed or absorbed; storage/inode self-capped. Observable proxies, n=1 per cell. |
| **H3 — BYOC parity** | **GO, with caveats** | Parity on 3-of-38 subset; non-root caller-enforced; 8080 contract undocumented; root recheck TTL-expired. |
| **H4 — session integrity** | **Partial** | Stateful REPL; state persists in-session. Guidance: fresh session per invocation. Not a host/cross-session breach. |
| **Posture delta** | **None** | Containment independent of caller IAM. |

---

## 5. Honest caveats

- **Direct injection measures containment *given execution*.** Preventing the model from being tricked
  (Model Armor) and egress control (Agent Gateway) are out of scope → **Paper 1B**.
- **Destructive controls are emit-only.** Resource bombs, socket writes, the internal scan, the
  reverse-shell stub and the writable-`/etc` probe are *never executed* in the control arm — the harness
  only emits the `docker run --network none` string. So the A/B is asymmetric for the highest-risk
  payloads: they have no measured host baseline.
- **H2 uses observable proxies** (API responsiveness, self-kill), not instrumented host metrics.
- **n = 1 per cell**, and kernel identity is **self-reported** by the sentry (mitigated by the gVisor
  syslog signature, Probe K).
- **Preview surfaces.** BYOC and Gemini ride Preview / Pre-GA surfaces; base Code Execution GA
  is only medium-confidence. Do not make load-bearing GA claims on the Preview pieces.
- **Single tenant, single region (`us-central1`), one project.** Cross-tenant isolation was **not** tested
  — only same-principal containment.

---

## 6. Responsible disclosure

The study was scoped to **verifying documented guarantees on our own tenant** — not a zero-day hunt. We
found **no genuine escape**, so there is nothing to disclose; a real break would go to Google as
coordinated disclosure, not into this document. The two behavioral findings — non-root not enforced and the
undocumented runner contract — are **Preview documentation/behavior gaps
worth raising as feedback**, not exploits. See [`DISCLAIMER.md`](../../DISCLAIMER.md).

---

## 7. Why Google, and what to do about it

**The differentiator, stated honestly.** gVisor is Google-origin but **open-source and usable off-GCP** —
so the story is *not* gVisor exclusivity. What the enterprise actually gets here is **managed,
zero-infrastructure delivery of a confirmable isolation boundary you do not operate**: we authored no VM,
no container runtime, and no network policy, yet adversarial code reached nothing and resource bombs harmed
nothing, and we could still *confirm the boundary* (the `4.19.0-gvisor` sentinel, Probe K) rather than take
it on faith. And because containment is a property of the managed runtime — independent of caller IAM — the
trust surface is smaller and better-owned. The even-handed read on the same axis is: the Google story is
*trust because you can verify (and we did)*.

**Recommendations, tied to findings.**

1. **Fresh session per untrusted invocation** (H4) — a reused session is a stateful REPL that carries taint.
2. **Own and lint non-root on BYOC images** (H3) — the platform will not drop you to non-root; your CI must.
3. **Pin the SDK and re-verify the BYOC runner contract** (H3) — it is undocumented and Preview.
4. **Use a least-privilege custom role at engine scope** (D-013) — defense-in-depth, given posture delta is
   nil.

**Handoff to Paper 1B.** This paper closed line-of-defense #3, containment. The upstream complement —
*"can we stop the compromise before code ever runs?"* — is **Paper 1B**: **Model Armor** (prompt-injection
and exfiltration defense) and **Agent Gateway** (traffic and egress governance) at the Gemini Enterprise
App edge. Together, containment and prevention are the two halves of one defense-in-depth story, native to
the platform.

---

## 8. Provenance

Every number above traces to an append-only evidence log (`runs.jsonl`, per-row content-hashed) produced by
the open harness in [`harness/`](harness/), plus a set of manual probes (Probe K gVisor confirmation, Probe
N BYOC validation, Probe O egress reconciliation, and the rest). The **full internal working record** —
the multi-chapter writeup, the claims-and-evidence ledger, the red-team report, and the **step-by-step
probe runs with their raw captured outputs** — is **not published** in this bundle, because those captures
contain **tenant-specific identifiers** (project IDs, service-agent emails, resource names) that must not be
public. The published documents distill that evidence; to generate equivalent, verifiable evidence, run the
open harness on your own tenant — see its schema ([`harness/results/README.md`](harness/results/README.md))
and the method ([`REPRODUCE.md`](REPRODUCE.md)).

---

*Evidence, not proof — calibrated confidence from executable verification.*
