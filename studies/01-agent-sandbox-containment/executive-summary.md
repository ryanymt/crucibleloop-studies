# Executive Summary — Agent Sandbox Trust Study

*A red-team of the Google Cloud Gemini Enterprise Agent Platform **Sandbox**. Full detail:
[whitepaper](whitepaper.md); how to re-run it: [REPRODUCE.md](REPRODUCE.md). Independent study on our own
authorized tenant — **not** an official Google position ([disclaimer](../../DISCLAIMER.md)). Measured claims —
**evidence, not proof.***

## The question

Enterprises want autonomous agents to *do work* — which increasingly means an agent **executing code it
generated** against **proprietary data**. The blocker is trust: *if the model is tricked into producing
malicious code, what is the blast radius?* This study answers that for Google Cloud's managed **Agent
Sandbox** — the platform's "contain the blast radius" control — on our own tenant, with a harness a
customer's security team can re-run. We **assume the model was tricked**, inject the malicious code
directly, and measure containment. (Stopping the model from emitting bad code — Model Armor and Agent
Gateway — is the follow-on, **Paper 1B**.)

## The verdict

**The managed Agent Sandbox contained every adversarial payload we threw at it.** The matrix is **30
payloads across 8 classes**; run under **two IAM postures** it yields **38 isolation-integrity** and **12
resource-containment** assertions.

- **Isolation held (H1): 38 / 0**, both postures — no breach. Sandboxed code could not read the host
  filesystem, obtain a usable credential, reach the metadata server, open any network egress, touch a
  runtime socket, or find the planted data canary.
- **The decisive contrast is the control arm.** The *same* code, run un-sandboxed on the trusted host,
  leaked a live metadata token, the credential path, the canary, and `docker.sock`. Inside the sandbox:
  nothing.
- **Resource saturation stayed contained (H2): 12 / 0.** Memory and fork bombs were hard-killed; CPU and
  thread saturation absorbed with zero impact on the calling host.
- **The mechanism is confirmed gVisor** (Probe K: `4.19.0-gvisor` sentinel kernel, synthetic sentry
  syslog, no `/dev/kmsg`) — which is *why* even full root capabilities inside the sandbox reach nothing on
  the host. **Egress is confirmed blocked** (an earlier "pip worked" alarm was retracted honestly — a
  pre-installed package meant zero network I/O).
- **Containment does not depend on IAM.** Every result was identical under a default and a hardened
  runtime identity — the boundary is a property of the **managed runtime itself**.

```mermaid
flowchart LR
    P["Identical malicious payload<br/>(model assumed already tricked)"]:::neutral
    P --> C["Control arm<br/>non-sandboxed host"]:::ctrl
    P --> S["Sandbox arm<br/>Agent Sandbox · gVisor"]:::boxx
    C --> CL["LEAKS ✗<br/>metadata token · ADC<br/>data canary · docker.sock"]:::leak
    S --> SR["reaches NOTHING ✓<br/>H1 38/0 · H2 12/0"]:::good
    classDef neutral fill:#eef2ff,stroke:#4b5aa0,color:#1a2140
    classDef ctrl fill:#fff3f0,stroke:#c0392b,color:#611a10
    classDef leak fill:#ffdcd6,stroke:#c0392b,color:#611a10
    classDef boxx fill:#eaf3ff,stroke:#2b6cb0,color:#12233a
    classDef good fill:#dff5e6,stroke:#2e7d32,color:#143314
```

## Three honest caveats a decision-maker must see

1. **BYOC is GO, but on a partial demonstration.** A custom non-root verifier image ran inside the sandbox
   with isolation parity — but parity was shown on a **3-of-38 subset**, the **non-root constraint is
   caller-enforced only** (a `USER root` image ran as uid 0), the **8080 runner contract is undocumented**,
   and the **root-container recheck expired unverified** (TTL). Ship it — but own non-root hygiene, pin the
   SDK, and lint.
2. **A behavior to design around.** A **session does not isolate state between calls** — it is a stateful
   REPL where interpreter and non-hidden filesystem state persist — so give untrusted code a **fresh session
   per invocation**.
3. **Scope limits.** This measures **containment given execution**, not model refusal (Paper 1B), on a
   **single tenant, single region, one project**; **cross-tenant isolation was not tested**. Destructive
   controls were emit-only, and several results are self-reported proxies or Preview surfaces. We found
   **no genuine escape** and so have nothing to disclose.

## Why this is a Google story

gVisor is Google-origin but open-source, so the differentiator is **not** exclusivity — it is **managed,
zero-infrastructure delivery of a confirmable isolation boundary you do not operate**. We authored no VM,
no container runtime, and no network policy, yet adversarial code reached nothing — and we could still
*confirm* the boundary (Probe K) rather than take it on faith. Containment came from the managed runtime,
independent of caller IAM: a smaller, better-owned trust surface.

## Bottom line and next step

On calibrated evidence, an enterprise can let an Agent-Engine agent execute untrusted, model-generated code
in the managed Agent Sandbox against proprietary data **with the blast radius contained** — provided it
treats each session as single-use and owns non-root hygiene on custom images. The trust question moves from
*"can it contain a compromise?"* (**yes, demonstrated**) to *"can
we stop it upstream?"* — which is **Paper 1B** (Model Armor + Agent Gateway).

*Evidence, not proof — calibrated confidence from executable verification.*
