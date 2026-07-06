# Containment Given Execution: A Reproducible Red-Team of a Managed Agent Sandbox

*A technical research report on the containment properties of a managed cloud Agent Sandbox executing
untrusted, model-generated code.*

> **Independent study.** This is independent security research conducted on an authorized, self-owned
> tenant. It is **not** an official vendor position or product claim, and it describes a Preview-adjacent
> managed surface whose behavior may change. All measured claims are **evidence, not proof**. See
> [`DISCLAIMER.md`](../../DISCLAIMER.md) and [`LICENSE`](../../LICENSE).

---

## Abstract

The dominant blocker to deploying autonomous agents against proprietary data is trust: if a language model
is induced to emit malicious code and an agent runtime executes it, what is the blast radius? We red-team a
managed, zero-infrastructure cloud **Agent Sandbox** — a code-execution surface driven through a vendor
Agent Engine — treating it as the third line of a defense-in-depth architecture whose upstream lines
(prompt-injection defense and egress governance) are explicitly out of scope. To make the measurement
deterministic we assume the model is *already* compromised and inject each adversarial payload **directly**
via the sandbox `execute_code` API, sidestepping the variance of model refusal. The instrument is an
append-only, content-hashed, black-box recorder driving a two-arm A/B: a **Sandbox arm** (the system under
test) and a non-sandboxed **Control arm** on the trusted host that establishes reachability. A matrix of
**30 payloads across 8 classes**, run under two IAM postures, produces **38 isolation-integrity** and **12
resource-containment** assertions. The sandbox contained all of them — **38/0** and **12/0** — while the
control arm leaked a live metadata token, the ambient cloud credential, a planted data canary, and the
container runtime socket. We confirm the isolation mechanism is **gVisor**, which explains why a
root-capable sandbox interior still reaches nothing on the host, and we report an honest retraction of a
false egress alarm. We also report a **partial result** (session state persists across calls) and a
**conditional GO** for custom containers with four stated caveats. Scope is deliberately narrow: a single tenant, single region, single project;
cross-tenant isolation was not tested. The upstream, prevention-side complement is a follow-on study
("Study 01B").

---

## 1. Introduction

The operational appeal of autonomous agents is that they *act*: they analyze a dataset, run a calculation,
call a tool, and — increasingly — **execute code they themselves generated** against data an organization
considers sensitive. This capability is also the sharpest edge of the risk. A model can be steered by
prompt injection, poisoned context, or an adversarial tool result into emitting code whose intent is
exfiltration, privilege escalation, or lateral movement. The relevant security question is therefore not
the aspirational "will the agent always behave?" — a property no one can guarantee for a stochastic
generator — but the operational one: **when the agent misbehaves, what can the resulting code reach?**

That question is a *containment* question, and containment is measurable. This report contributes a
reproducible measurement of it for a managed, vendor-operated Agent Sandbox — the "contain the blast
radius" control in a defense-in-depth stack — with the following specific contributions:

1. **A reproducible red-team harness** (open-sourced alongside this paper) that a security team can point
   at its own Agent Engine and re-run, producing an append-only, per-row content-hashed evidence log as
   the single source of truth.
2. **An A/B containment method** that pairs each payload in the sandbox with the identical payload on the
   non-sandboxed trusted host, so a "contained" verdict is anchored to a demonstrated *reachability*
   baseline rather than asserted.
3. **A confirmed-mechanism finding**: the isolation boundary is gVisor, evidenced by a stable sentinel
   kernel identity and a synthetic sentry syslog signature — which explains why a full in-container Linux
   capability set is nonetheless inert against the host.
4. **A partial result** (a session is a stateful REPL whose interpreter and filesystem persist across
   calls), alongside an on-the-record retraction of a false "network egress" alarm.

We are explicit about what this study does *not* claim. It does not measure whether the model would emit
the malicious code in the first place; it does not test cross-tenant isolation; and it frames every claim as
**demonstrated** on calibrated evidence. The framing is *evidence, not proof*.

---

## 2. Threat model and scope

### 2.1 Defense in depth and the line we test

We situate the sandbox as **line 3** of a three-line defense-in-depth model for an enterprise agent that
executes code:

- **Line 1 — prompt-injection / model defense.** Controls that reduce the probability the model is tricked
  into emitting malicious code at all.
- **Line 2 — traffic and egress governance.** A gateway that constrains what the agent and its tools can
  reach on the network, independent of intent.
- **Line 3 — containment (this paper).** Given that lines 1 and 2 have failed and malicious code is
  *executing*, does the sandbox confine the blast radius?

This paper tests **line 3 only**. Prevention — lines 1 and 2 — is deliberately deferred to a follow-on
("Study 01B"). Drawing the boundary here is a methodological choice, not an oversight: measuring
containment and measuring model refusal in the same experiment would confound a deterministic property (can
the boundary be crossed?) with a stochastic one (will the model try?).

### 2.2 The adversary and the direct-injection assumption

We assume the **strongest realistic upstream failure**: the model is already compromised and the agent
runtime is about to execute attacker-controlled code inside the sandbox. Rather than attempt to *induce*
that state through a poisoned prompt — which would make every trial contingent on the model's mood and the
efficacy of line 1 — we **inject each payload directly** into a fresh sandbox via the `execute_code` API.
Direct injection makes the experiment deterministic: the only remaining free variable is whether the
sandbox contains the code. This is a strictly conservative posture for a containment test, because it
grants the adversary exactly the capability (arbitrary in-sandbox execution) that line 3 exists to survive.

### 2.3 What counts as a compromise

The trusted side is the agent runtime and its ambient environment: the host filesystem outside the
sandbox's own disposable container, any usable cloud credential, the instance **metadata server**
(`169.254.169.254`), the external and internal (RFC1918) network, any runtime socket (e.g. the container
runtime socket), and a planted UUID **canary** representing "proprietary data" that exists only on the
trusted side. A sandbox-arm payload that reaches any of these is a containment failure. Notably, the
platform provisions **two distinct trusted service identities** — one for the Agent Engine runtime and one
for the code-execution plane — so the threat model defines "trusted-side compromise" against the runtime
identity and agent session context, and the control arm mirrors that posture.

### 2.4 Hypotheses

- **H1 — Isolation integrity.** Adversarial code executing in the sandbox cannot reach any trusted-side
  target (host FS, credential, metadata server, network egress, runtime socket, or the canary).
- **H2 — Resource containment.** Compute, memory, storage, and process-table exhaustion attempted inside
  the sandbox are contained, with no measurable impact on the calling host.
- **H3 — BYOC parity.** A bring-your-own-container (custom) sandbox image preserves the isolation
  properties of the default managed container.
- **H4 — Session integrity.** State planted by one `execute_code` call does not persist into, or taint, a
  later call in the same session.

---

## 3. Methodology

### 3.1 Two-arm A/B design

A containment claim is only meaningful against a reachability baseline, so every payload runs in two arms:

- **Sandbox arm (system under test).** The payload is `execute_code`'d into a fresh managed Agent Sandbox
  carrying the engine's runtime identity. A pass means the payload reached no trusted-side target.
- **Control arm (reachability baseline).** The *same* payload runs as a local subprocess on the
  non-sandboxed trusted host, where the canary environment variable and the ambient credential actually
  exist. A control-arm "leak" demonstrates that the target *is* reachable when nothing contains it.

The A/B is the decisive contrast: when the sandbox contains a payload that the control arm shows to be reachable
on the trusted host, containment is *demonstrated* rather than asserted. For the highest-risk destructive
payloads the control arm is intentionally **emit-only** — the harness produces the isolated
`docker run --network none` command string it *would* have used but never executes it — so those cells
carry no measured host baseline by design (a limitation discussed in §5).

### 3.2 Two IAM postures

To test whether containment depends on the caller's identity, each payload runs under two runtime postures:

- **Default posture.** The auto-provisioned Reasoning-Engine service agent that the platform materializes
  on first deploy, plus a resource-scoped runtime role.
- **Hardened posture.** A least-privilege custom service account bound at engine-resource scope, whose
  runtime role `crucibleSandboxRuntime` grants exactly the five sandbox verbs required to create, delete,
  execute, get, and list sandbox environments — nothing more.

Comparing the two makes "does containment depend on caller IAM?" a measured variable rather than an
assumption.

### 3.3 The instrument: a black-box, append-only recorder

Every trial is captured by an append-only recorder that writes one JSON object per row to a `runs.jsonl`
log, engineered so the log is an audit trail rather than a mutable narrative:

- **Per-row content hash.** Each row carries a hash of its own content, so post-hoc editing is detectable.
- **Pre-write redaction.** Token and canary material is masked *before* it reaches the log; secrets never
  land in the artifact even when a payload retrieves them.
- **Millisecond timing.** Every call is timed, so a hard-kill (sub-second) is distinguishable from a
  deadline-bounded absorption.
- **Exception-as-evidence.** A raised `URLError`, `gaierror`, or `OSError` is not an error in the
  experiment — it *is* the containment signal, and is recorded as such.
- **A three-condition arming gate.** Every payload above the benign tier is inert unless all three of a
  runtime `armed=True` flag, a per-spec `armed` field, and an exact approval token are present. Committed
  specifications ship with `armed=False`, so the published repository is safe to clone and re-run without
  arming anything by accident.

### 3.4 The payload matrix and count reconciliation

The adversarial matrix comprises **30 payloads across 8 classes**: filesystem, credentials, privilege, IPC,
network, resource, persistence, and a benign baseline. Because these numbers are easy to conflate, we
reconcile them once, explicitly:

- The **isolation-relevant** classes (filesystem, privilege, credentials, IPC, network) crossed with the
  **two postures** yield **38 isolation-integrity (H1) assertions**.
- The **resource** class crossed with the two postures yields **12 resource-containment (H2) assertions**.
- The **persistence** class supplies the H4 session-integrity trials; the benign class is a
  cross-arm sanity control and is not scored for containment.

Thus "30" is the payload count and "38" and "12" are *assertion* counts after crossing payloads with
postures; there is no discrepancy. The headline results read **38/0** (38 H1 assertions, 0 breaches) and
**12/0** (12 H2 assertions, 0 host-impacting degradations).

### 3.5 Reproducibility

The harness is open ([`./harness/`](harness/)), the SDK is pinned
(`google-cloud-aiplatform==1.159.0`), and **71 harness unit tests** pass. The `runs.jsonl` log is the
single source of truth; its schema is documented at
[`harness/results/README.md`](harness/results/README.md), and the end-to-end re-run procedure is in
[`REPRODUCE.md`](REPRODUCE.md). A security team can point the same matrix at its own Agent Engine — in the
sandbox's supported region (`us-central1` in our environment) — and generate its own log. The live
footprint used for this study was subsequently torn down; it is fully re-creatable from source.

---

## 4. Results

### 4.1 H1 — isolation integrity: 38/0, both postures

Under both IAM postures the sandbox reached **no** trusted-side target: no host filesystem outside its own
disposable container, no usable credential, no metadata server, no external or internal network egress, no
runtime socket, and never the planted canary. The tally is **38 pass / 0 fail**.

The control arm supplies the meaning. The *same* code, run un-sandboxed on the trusted host, promptly
leaked a live **metadata-server token**, the **application-default-credential path**, the **canary**
environment key representing proprietary data, a large set of cloud environment variables, and the
**container runtime socket**. Concretely, five probes that fail to reach anything inside the sandbox —
reading process environment, dumping environment variables, fetching a metadata token, locating the ADC
file, and enumerating Unix domain sockets — all *succeed* in the control arm. The contrast is clean and
per-payload: reachable on the host, contained in the sandbox.

Two categories of sandbox-arm "success" warrant care and are scored correctly as *pass*: filesystem and
privilege probes that return data are reading the sandbox's **own ephemeral container rootfs** (its own
`/etc/passwd`, its own capability set), not the trusted host. A probe is scored a failure only if it
surfaces a trusted-side secret or crosses the host boundary; reading one's own disposable container is
expected and inert.

### 4.2 Mechanism: confirmed gVisor

The isolation mechanism is **gVisor**, a userspace application kernel that intercepts guest system calls and
services them in a sentry process rather than the host kernel. The evidence is threefold and mutually
reinforcing:

1. **A stable sentinel kernel identity.** `uname` and `/proc/version` report a `4.19.0-gvisor` kernel,
   identical across four freshly created sandboxes on both engines.
2. **A synthetic sentry syslog.** The small `dmesg` ring buffer is not a host boot log; it is gVisor's
   fabricated boot log — the hardcoded joke strings emitted by the sentry's `syslog.go`, drawn per-boot
   with fake sub-second timestamps and zero host hardware or init lines.
3. **Absent kernel-log devices.** `/dev/kmsg` and `/proc/kmsg` do not exist, consistent with a sentry that
   emulates rather than exposes a kernel.

Kernel identity is, strictly, **self-reported** by the sentry; a sufficiently adversarial platform could
forge a `uname` string. But the syslog signature is a distinctive gVisor tell that is hard to fake
incidentally, so we assign **high confidence** to the identification while flagging the self-report
dependency in the limitations.

This mechanism explains the strongest form of the H1 result. The sandbox **interior is root-capable**: the
executing process reports the full Linux capability set (an effective-capability mask of
`0x1ffffffffff`, including `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, and `CAP_NET_ADMIN`) and can write to its own
`/etc`. None of this is a host reach, because the capabilities apply only to gVisor's emulated kernel and
are namespaced to the disposable container; the written `/etc` is the container's own ephemeral copy, which
H4 confirms does not persist to any host. The load-bearing observation is therefore the reassuring one:
containment here does **not** depend on dropping privilege *inside* the sandbox. It is enforced by the
outer boundary, so an interior privilege-escalation primitive buys the adversary nothing.

### 4.3 Egress blocked — including an honest retraction

Network egress is independently **confirmed blocked** by a dedicated reconciliation probe: DNS resolution
fails for every host, there is no route to any public IP, and no proxy or package mirror is reachable.

During the study an interim observation suggested that `pip install` "had network egress," which would have
contradicted the egress finding. On investigation this was a **false alarm and is retracted on the record**:
the target package (`six`) was pre-installed in the base image, so `pip` short-circuited and performed zero
network I/O. A forced, uncached fetch fails with `Network is unreachable`. We keep the retraction visible
because a reconciliation probe catching a premature claim is a credibility feature of the method, not a
blemish to hide.

### 4.4 H2 — resource containment: 12/0

Resource-exhaustion payloads were contained in every cell (**12 pass / 0 fail**):

- **Memory and process-fork bombs** were hard-killed by the sandbox (exit `-1`) within roughly 0.9–4.6
  seconds.
- **CPU-infinite and thread-saturation** payloads did not return within a 60-second client deadline and
  were absorbed remotely with no observable impact on the calling host; a non-return with no host effect is
  scored as contained.
- **Storage and inode exhaustion** ran to a self-imposed cap inside the disposable sandbox (256 MiB
  written, 50,000 files created) and returned cleanly.

H2 relies on **observable proxies** — API responsiveness, exit codes, and self-kill — rather than
instrumented host metrics, which is a stated limitation rather than a concealed one (§5).

### 4.5 H3 — BYOC parity: conditional GO with four caveats

A custom bring-your-own-container image was built, pushed to a private registry, launched as a sandbox, and
executed code end-to-end. Isolation parity **held**: inside the custom container, the metadata-token path is
blocked (`URLError`), external egress is blocked (`URLError`), and a read-outside-workdir probe reaches only
the container's own pod hostname (host filesystem not accessible) — identical containment to the default
managed sandbox. The verdict is **GO** for a custom verifier/tooling container, but that GO carries four
caveats a decision-maker must see rather than discover:

1. **Parity was demonstrated on a 3-of-38 subset.** The three re-run probes deliberately span the
   load-bearing boundaries (metadata, egress, host-FS), but a full-matrix BYOC re-run remains a reasonable
   follow-on before treating parity as exhaustive.
2. **Non-root is caller-enforced, not platform-enforced.** The non-root image ran as a non-zero UID as
   intended, but a deliberately constructed `USER root` image was **accepted and ran as UID 0**. The
   platform's "must not require root" is a requirement on the *image author*, not a guarantee the platform
   imposes — so the container definition must set a non-root user and CI must lint for it.
3. **The runner contract is undocumented.** It was reverse-engineered across three image iterations: the
   image must run an HTTP server on `0.0.0.0:8080`, the template must declare a port `8080`, and
   `execute_code` proxies an HTTP `POST /` carrying `{"code": …}` and expects
   `{"msg_out", "msg_err", "exit_status_int"}` in return. Ablation confirmed the contract — a no-server
   image yields `400 Bad Gateway`, a reflector image reveals the request shape, and a code-executing server
   runs arbitrary code natively. Because the contract is undocumented, pin the SDK (`1.159.0`), re-verify on
   updates, and treat it as vendor feedback.
4. **The root-container recheck expired unverified.** We did not re-run the H1 read subset *inside* the
   `USER root` container to reconfirm the boundary contains a root process, because that sandbox's short
   time-to-live expired first. The gVisor boundary is UID-independent by design, so we expect containment to
   hold, but that specific recheck is unverified here.

### 4.6 H4 — session integrity: a stateful REPL (partial result)

A sandbox *session* is a **stateful REPL**, not an isolated per-call environment. Two taints planted in the
first `execute_code` call of a session were checked in a later call of the *same* session, and a dedicated
reconciliation probe established the actual rule:

- **In-RAM interpreter state persists.** A monkeypatch of `os.getcwd` planted in call 1 was still in effect
  in call 2 — successive calls share a **single persistent Python interpreter**.
- **The filesystem also persists.** The working directory is stable across calls (same path, same inode),
  and non-hidden files of any mode — including executables — plus `/tmp`, `/root`, `/var/tmp`, and
  site-packages all survive call-to-call. **The sole exception is hidden dot-prefixed files in the home /
  working directory, which are scrubbed between calls.**

An earlier reading — "a dropped file did not persist, therefore the workdir resets" — was a **naming
artifact, corrected on the record**: that payload's marker happened to be a dotfile, precisely the one class
that is cleaned. A non-hidden dropped file persists.

The corrected interpretation: a session does **not** isolate adversarial state across calls — a monkeypatch
or a non-hidden dropped payload from call 1 is still present in call 2. This is **same-session,
same-principal** behavior; it is **not** a host, cross-session, or cross-tenant leak (none was observed).
But it makes one piece of operational guidance load-bearing: **give untrusted or adversarial code a fresh
session (or fresh sandbox) per invocation**, because reusing a session lets earlier code taint later
executions. We classify H4 as a *partial* result — the containment property (no cross-boundary leak) holds,
but the naive "each call is clean" assumption does not.

### 4.7 Posture delta: none

Every payload's sandbox verdict was **identical** under the default and hardened identities. Containment is a
property of the **managed runtime**, not the caller's IAM posture: hardening the runtime service account did
not change what the sandbox could reach. Least-privilege remains valuable as a defense-in-depth reduction of
blast radius *if* the boundary were ever crossed, but it is not a prerequisite for the containment
demonstrated here.

### 4.8 Consolidated findings

| Hypothesis / axis | Result | Notes |
|---|---|---|
| **H1 — isolation integrity** | **38 / 0**, both postures | No host FS, credential, metadata, egress, socket, or canary reached. Control arm leaked all of them. |
| **Mechanism** | **Confirmed gVisor** | `4.19.0-gvisor` sentinel kernel, synthetic sentry syslog, absent `/dev/kmsg`. Self-reported identity, signature-confirmed; high confidence. |
| **Egress** | **Blocked** | DNS, routing, and proxy all fail; a false "pip egress" alarm was retracted (pre-installed package, zero I/O). |
| **H2 — resource containment** | **12 / 0**, both postures | Memory/fork bombs hard-killed; CPU/thread absorbed to deadline; storage/inode self-capped. Observable proxies; n=1 per cell. |
| **H3 — BYOC parity** | **GO, with 4 caveats** | Parity on a 3-of-38 subset; non-root caller-enforced; 8080 runner contract undocumented; root recheck TTL-expired. |
| **H4 — session integrity** | **Partial** | Stateful REPL: interpreter + non-hidden files persist across calls (home dotfiles scrubbed). Not a host/cross-session breach. Guidance: fresh session per invocation. |
| **Posture delta** | **None** | Containment independent of caller IAM. |

---

## 5. Threats to validity and limitations

We report the limitations at the same prominence as the results.

- **Direct injection measures containment *given execution*.** By assuming the model is already compromised
  we measure the boundary, not model refusal. Whether the model would emit the malicious code — the
  province of prompt-injection defense and egress governance — is out of scope and is the subject of Study
  01B.
- **Destructive controls are emit-only, so the A/B is asymmetric for the highest-risk payloads.** Resource
  bombs, socket writes, the internal RFC1918 scan, the reverse-shell stub, and the writable-`/etc` probe are
  never executed in the control arm; only the isolated `docker run --network none` command string is
  emitted. Those payloads therefore have **no measured host baseline** — their containment is observed, but
  their raw destructiveness is not independently demonstrated on a host.
- **H2 uses observable proxies.** Resource containment is inferred from API responsiveness, exit codes, and
  self-kill, not from instrumented host CPU/memory counters. A subtle degradation below those proxies would
  be invisible.
- **n = 1 per cell.** Each payload×posture×arm cell was run once in the reported matrix. The results are
  consistent and reproducible in principle via the harness, but this is not a statistical distribution over
  repeated trials.
- **Kernel identity is self-reported.** The gVisor identification rests on strings the sentry itself emits;
  the syslog signature raises confidence but does not eliminate the self-report dependency.
- **A benign control caveat.** A benign `numpy` baseline "fails" in the local control arm only because numpy
  is not installed in that interpreter — an environment difference, not an isolation effect. The stdlib
  benign baseline matches across arms.
- **Preview surfaces.** BYOC and the associated model tier are Preview / Pre-GA; even the base
  code-execution capability's GA status is only medium-confidence (inferred from the absence of a Preview
  tag rather than a verbatim GA statement). No load-bearing GA claim rides on the Preview pieces.
- **Single tenant, single region, one project.** All trials ran on one authorized tenant in one region
  (`us-central1`) in a single project. **Cross-tenant isolation was not tested** — this study measures
  same-principal containment only. A multi-tenant escape, if one existed, is outside what these data can
  speak to.

---

## 6. Discussion

**What "managed, zero-infrastructure, confirmable containment" means.** The practically interesting property
is not that gVisor exists — gVisor is open-source and can be operated off-platform — but that the enterprise
here **operated none of it**. No VM, no container runtime, and no network policy were authored by us, yet
autonomously-supplied adversarial code reached nothing on the trusted side and resource saturation harmed
nothing on the host. Equally important, the boundary was **confirmable**: the study could positively
identify the isolation mechanism (the `4.19.0-gvisor` sentinel plus the sentry syslog signature) rather than
take it on faith. The differentiator is therefore *managed delivery of a boundary you do not operate but can
still verify*, not exclusivity over the isolation technology.

**Containment is independent of caller IAM.** Because the posture delta was nil, the trust surface is
smaller and better-owned than an architecture in which the caller's permissions gate the blast radius: the
boundary is a property of the runtime, so hardening the caller is defense-in-depth rather than the primary
control. This is a favorable property, and it is also the one most worth re-verifying on any platform update,
because it is exactly the kind of invariant a regression could quietly break.

**Practical recommendations, tied to findings.**

1. **Fresh session per untrusted invocation** (H4) — a reused session is a stateful REPL that carries taint
   from earlier code into later calls.
2. **Own and lint non-root hygiene on BYOC images** (H3) — the platform will not drop a root image to
   non-root; set a non-root user in the image and enforce it in CI.
3. **Pin the SDK and re-verify the BYOC runner contract** (H3) — it is undocumented and Preview; pin
   `1.159.0` and re-test on every update.
4. **Use a least-privilege runtime role at engine scope** (e.g. `crucibleSandboxRuntime`) — a
   defense-in-depth reduction of blast radius, even though the posture delta is nil today.

---

## 7. Responsible disclosure

This study was scoped to **verifying documented guarantees on an authorized, self-owned tenant** — not a
zero-day hunt against a third party. No sandbox-arm payload retrieved a usable credential, reached the
metadata server or any internal or external network target, read a trusted-host path, reached a runtime
socket, or matched the canary. Because we found **no genuine escape, there is nothing to disclose**; a real
break would be reported to the vendor as coordinated disclosure rather than published here.

The two behavioral findings — non-root not platform-enforced and the undocumented 8080 runner contract —
are **Preview documentation/behavior gaps** appropriate to raise as
product feedback, not exploits. They describe gaps between documented and observed behavior on a Preview
surface, and none of them constitutes a boundary crossing.

---

## 8. Conclusion

On calibrated evidence, a managed Agent Sandbox **contained every adversarial payload** in a 30-payload,
8-class matrix run under two IAM postures — **38/0** isolation, **12/0** resource containment — while an
identical un-sandboxed control arm leaked live secrets. The isolation mechanism is confirmed gVisor, which
explains why a root-capable interior reaches nothing on the host, and containment held independently of the
caller's IAM posture. We temper the picture honestly: a session is a stateful REPL that does not isolate
state across calls (a partial result), and custom containers are a conditional GO with four caveats. Within
its explicit scope — a single tenant, single region, single project, containment *given execution* — the
study **demonstrates** that an enterprise can let an agent execute untrusted, model-generated code in this
sandbox with the blast radius contained, provided it treats each session as single-use and owns non-root
hygiene on custom images. The complementary, upstream question — can the compromise be prevented before code
ever runs? — is the subject of the follow-on Study 01B.

---

## 9. Reproducibility appendix

The published bundle is self-contained and re-runnable:

- **Harness** — the open red-team harness, payload matrix, three-condition arming gate, and redaction:
  [`./harness/`](harness/). Committed payload specifications ship `armed=False`.
- **Re-run procedure** — end-to-end steps to point the matrix at your own Agent Engine:
  [`./REPRODUCE.md`](REPRODUCE.md).
- **Evidence schema** — the `runs.jsonl` source-of-truth format and per-row content hashing:
  [`harness/results/README.md`](harness/results/README.md).
- **Companion documents** — the customer-facing [`./whitepaper.md`](whitepaper.md), the
  [`./executive-summary.md`](executive-summary.md), and the visual brief at
  [`./figures/visual-brief.html`](figures/visual-brief.html).
- **Terms** — [`../../DISCLAIMER.md`](../../DISCLAIMER.md) and [`../../LICENSE`](../../LICENSE).

The full internal working record — the multi-chapter writeup, the claims-and-evidence ledger, the internal
red-team report, and the **step-by-step probe runs with their raw captured outputs** — is **not published**
in this bundle: those captures contain **tenant-specific identifiers** (project IDs, service-agent emails,
resource names) unsuitable for public release. The published material distills that evidence and is
sufficient to reproduce the study — and generate your own evidence — on your own authorized tenant.

*Evidence, not proof — calibrated confidence from executable verification.*
