# V9 — Traceability of the initial 50 audit points

Baseline: merged V8 commit `7e3ef089f7f389e98dd18e436e5819832aad624a`.
This is a maintainer assessment of the Linux opt-in secure profile and selected
canonical legacy helpers. It does not classify 50 confirmed CVEs or assert
that the upstream distribution is secure. The earlier priority numbers were
review priorities, not independently measured vulnerability severity.

Status meanings:

- **M — mitigated in selected scope (6):** a concrete code control exists,
  with the stated residual assumptions; not a universal vulnerability closure.
- **P — partial (25):** a mitigation exists but important residual or
  legacy paths remain.
- **O — operational/architectural gate (10):** needs separately enforced
  deployment, credentials, human trust or provider controls.
- **L — legacy retained (9):** the optional secure profile avoids this
  mechanism but the original compatibility surface remains.

Total: 50 points. Source paths below are evidence locations, not
a claim of an exhaustive test for each row. Review against the exact V9 commit.

| ID | Original concern | Status | Mitigation | Source evidence | Residual / release gate |
|---|---|---|---|---|---|
| SEC-001 | Direct init sidecar writes | P | Unix init-session replaces sidecars; secure profile private exclusive creation. | `scripts/init-session.sh`; `secure-planning/skill/scripts/secure_plan.py` | Windows/legacy concurrent writes not fully reviewed. |
| SEC-002 | Predictable attestation temporary paths | P | Private staging under writer lock in canonical shell attester. | `scripts/attest-plan.sh` | Other adapter and PowerShell parity not certified. |
| SEC-003 | Ignored lock acquisition errors | P | Unix ledger lock must succeed; secure profile lock fails closed. | `scripts/ledger-append.sh`; `secure-planning/skill/scripts/secure_plan.py` | Other host paths and noncooperating same-UID writers remain. |
| SEC-004 | Completion gate fail-open | L | Legacy Stop gate intentionally advisory/bounded; secure controller completion requires signed transitions. | `scripts/check-complete.sh`; `secure-planning/controller.py` | Never use the upstream stop event as a release authorization. |
| SEC-005 | Line count treated as progress | L | Legacy stall heuristic retained; signed CI and reviewer evidence separate completion in secure profile. | `scripts/check-complete.sh`; `secure-planning/ci_evidence.py` | Progress text remains untrusted. |
| SEC-006 | PermissionRequest not a policy | O | Secure MCP has five fixed tools; offline command isolation. | `secure-planning/agent_mcp.py`; `secure-planning/offline_sandbox.py` | Native host tools/other MCP servers must be disabled or independently confined. |
| SEC-007 | Nontransactional initialization | P | Exclusive plan creation/readiness marker; transactional registry and witness. | `secure-planning/skill/scripts/secure_plan.py`; `secure-planning/controller.py` | Directory initialization not a single transaction; partial plans refused. |
| SEC-008 | Legacy init symlink writes | P | Canonical initializer link refusal and no-clobber; secure profile descriptor-relative creation. | `scripts/init-session.sh`; `secure-planning/skill/scripts/secure_plan.py` | Non-identical legacy adapters and same-UID races not exhausted. |
| SEC-009 | Ledger link writes | P | Unix checked descriptors, O_NOFOLLOW and hardlink rejection. | `scripts/ledger-append.sh` | Windows legacy fallback not equivalently hardened. |
| SEC-010 | Snapshot hardlinks | P | Canonical snapshot inputs reject multiple links; secure plan reads also check links; workspace preflight. | `scripts/inject-plan.py`; `scripts/inject-plan.sh`; `secure-planning/offline_sandbox.py` | Scope is canonical copies and secure profile, not all host code. |
| SEC-011 | FIFO/TOCTOU reads | P | Nonblocking checked opens; workspace special inode rejection. | `secure-planning/skill/scripts/secure_plan.py`; `secure-planning/offline_sandbox.py` | Adversarial host writers racing mount or file replacement remain outside guarantees. |
| SEC-012 | File permissions/umask | M | Private plan directories/files and separate private state; root-owned installed release. | `secure-planning/skill/scripts/secure_plan.py`; `secure-planning/install_release.py` | Actual ownership/ACLs and external services still require deployment verification. |
| SEC-013 | Duplicate ledger ticks | P | Persistent Unix lock and bounded JSONL; transactional generation in secure registry. | `scripts/ledger-append.sh`; `secure-planning/controller.py` | Windows and uncooperative writers are not covered. |
| SEC-014 | Deleting live lock inode | P | Unix ledger keeps lock inode; secure plan uses persistent lock. | `scripts/ledger-append.sh`; `secure-planning/skill/scripts/secure_plan.py` | Same-UID unlink or external tampering not prevented. |
| SEC-015 | Missing global transactions | P | SQLite lifecycle/audit transaction and independent reservation; CAS for each note. | `secure-planning/controller.py`; `secure-planning/checkpoint.py` | No distributed atomic commit; interrupted reservation can require reconciliation. |
| SEC-016 | Lost updates with unchanged counters | M | Compare-and-swap checks exact file digest; generation/head checks for registry. | `secure-planning/skill/scripts/secure_plan.py`; `secure-planning/controller.py` | Cooperative writers only; notes not authoritative. |
| SEC-017 | Policy in writable workspace | O | Controller/witness roles separated; root-owned MCP config pins workspace. | `secure-planning/agent_mcp.py`; `secure-planning/V4.md` | Operator must actually isolate UID, policy, rootfs and keys. |
| SEC-018 | Digest beside mutable plan | M | SHA-256 note digest is only CAS; signed controller receipts and independent witness head are authority. | `secure-planning/controller.py`; `secure-planning/checkpoint.py` | Not proof of independent approval if all roles are compromised. |
| SEC-019 | Agent can reattest plan | O | Separate Ed25519 roles and independent verifier; no privileged MCP tool. | `secure-planning/controller.py`; `secure-planning/agent_mcp.py` | Separate signer custody, operator UID and native tool policy are required. |
| SEC-020 | Attestation coverage incomplete | P | Immutable scope, revision and artifact binding; installed allowlist hashed. | `secure-planning/controller.py`; `secure-planning/install_release.py` | Markdown deliberately unsigned/untrusted; runtime/rootfs not inventoried by release manifest. |
| SEC-021 | Gate separate from attestation | L | Legacy gate unchanged; secure completion cryptographically gated. | `scripts/check-complete.sh`; `secure-planning/controller.py` | Upstream gate remains a continuation hint. |
| SEC-022 | Mutable ledger claimed append-only | P | Transactional hash chain, independent witness and WORM archive verifier. | `secure-planning/controller.py`; `secure-planning/audit_archive.py` | Local DB mutable; real WORM and independent retention receipts not provisioned. |
| SEC-023 | Worker identity declarative | O | Kernel UID authenticates controller/witness transport; signer roles pinned. | `secure-planning/online.py`; `secure-planning/controller.py` | No worker-level authentication in legacy ledgers; per-worker permissions and identity provisioning external. |
| SEC-024 | Legacy session isolation off | L | Secure profile explicit ID/fixed config and no automatic session recovery. | `secure-planning/skill/scripts/secure_plan.py`; `secure-planning/agent_mcp.py` | Legacy behavior retained; separate agent UID/workspace required. |
| SEC-025 | Environment controls security policy | P | Secure subprocesses use fixed argv/environment; fixed config. | `secure-planning/online.py`; `secure-planning/offline_sandbox.py` | Trusted launcher environment and legacy variables still matter. |
| SEC-026 | Persistent prompt injection | O | No hooks/replay; explicit data framing; separate authority. | `secure-planning/skill/SKILL.md`; `secure-planning/agent_mcp.py` | LLM can still follow malicious text; host enforcement mandatory. |
| SEC-027 | Indirect injection in findings | O | Explicit bounded reads, no instructions authorized by notes. | `secure-planning/skill/scripts/secure_plan.py` | No semantic injection detector or guarantee. |
| SEC-028 | Cross-agent injection | O | Fixed tool scope and explicit untrusted results; signer isolation. | `secure-planning/agent_mcp.py`; `secure-planning/controller.py` | Agents may still transmit injected text; orchestration policy external. |
| SEC-029 | Phase title in gate reason | L | Secure profile has no Stop gate; signed lifecycle independent of titles. | `scripts/check-complete.sh`; `secure-planning/skill/SKILL.md` | Legacy phase title still free text; not eliminated upstream. |
| SEC-030 | Secrets in logs and notes | P | High-confidence note write and read refusal; no credential forwarding to sandbox. | `secure-planning/skill/scripts/secure_plan.py`; `secure-planning/offline_sandbox.py` | Heuristic, not DLP; arbitrary command output/encoded secrets can still leak. |
| SEC-031 | Transcript recovery secrets | M | Secure profile has no transcript replay or automatic hooks. | `secure-planning/skill/SKILL.md` | Legacy explicit replay retained; do not activate it alongside secure profile. |
| SEC-032 | Provider transmission of context | O | Offline commands have no network; note reads explicit. | `secure-planning/offline_sandbox.py`; `secure-planning/agent_mcp.py` | Model host may send selected outputs to its provider; classify/redact data externally. |
| SEC-033 | Archived data erasure | O | Documented retention and external WORM version checks. | `secure-planning/V6.md`; `secure-planning/audit_archive.py` | WORM intentionally prevents early deletion; retention/legal review and deletion lifecycle external. |
| SEC-034 | PATH executable resolution | P | Fixed interpreter/OpenSSL/Bubblewrap; immutable action allowlist. | `secure-planning/controller.py`; `secure-planning/offline_sandbox.py`; `tests/test_fork_release_policy.py` | Trusted interpreter/loader and upstream fallback PATH still require review. |
| SEC-035 | Inherited subprocess environment | P | Minimal environment in secure subprocesses; explicit AWS home config. | `secure-planning/online.py`; `secure-planning/ci_evidence.py`; `secure-planning/audit_archive.py` | Caller bootstrap environment and trusted AWS credential configuration external. |
| SEC-036 | Missing subprocess deadlines | P | Secure subprocess deadlines and sandbox limits. | `secure-planning/offline_sandbox.py`; `secure-planning/online.py` | Legacy scripts and total HTTP collection wall-clock/resource quotas not fully bounded. |
| SEC-037 | Unbounded control files | P | Explicit file, receipt, export, JSONL and policy limits. | `secure-planning/controller.py`; `secure-planning/audit_archive.py`; `scripts/ledger-append.sh` | Legacy control-file reads and total SQLite/WORM growth not completely bounded. |
| SEC-038 | Unbounded hook payload | L | Secure profile no hooks; MCP frame bound. | `secure-planning/agent_mcp.py`; `.codex/hooks/codex_hook_adapter.py` | Legacy adapter still has its own behavior; audit separately. |
| SEC-039 | Transcript materialized before limit | L | Secure profile does not read transcript stores. | `scripts/session-catchup.py`; `secure-planning/skill/SKILL.md` | Legacy optional replay/metadata retained, not independently hardened here. |
| SEC-040 | Token and resource exhaustion | P | Bounded files, frames, output, process limits, timeouts and workspace scan. | `secure-planning/offline_sandbox.py`; `secure-planning/agent_mcp.py` | Aggregate cgroups, disk quotas and load tests required. |
| SEC-041 | Doctor always exits zero | L | New deterministic checks fail nonzero; do not trust old doctor as security gate. | `scripts/plan-doctor.sh`; `secure-planning/controller.py` | Legacy diagnostic contract retained. |
| SEC-042 | Adapters swallow exceptions | L | Secure profile fails closed on invalid authority, no host fallback. | `secure-planning/online.py`; `secure-planning/agent_mcp.py` | Legacy adapters not audited exhaustively. |
| SEC-043 | Mutable-branch installation | M | Pin exact reviewed commit and independent manifest; installer refuses overwrite. | `secure-planning/install_release.py` | Operator must obtain manifest digest through independent trusted channel. |
| SEC-044 | Distribution integrity | M | Allowlist exact SHA-256 and deterministic source inventory. | `secure-planning/install_release.py` | No external signed distribution provenance or bootstrap attestation yet. |
| SEC-045 | Writable hooks/scripts | O | Root-owned immutable release dirs; no automatic hooks in secure profile. | `secure-planning/install_release.py`; `secure-planning/agent_mcp.py` | Real host installation ownership/permissions must be verified. |
| SEC-046 | Transitive dependencies | P | Secure Python profile stdlib; lockfile integrity checks for three upstream npm trees. | `tests/test_fork_release_policy.py`; `secure-planning/V7.md` | No live CVE audit; distro/runtime and upstream dependencies remain external. |
| SEC-047 | Multiple language/runtime variants | P | Secure profile Linux Python, no legacy hooks; upstream retained. | `secure-planning/README.md` | PowerShell/TypeScript/other IDE adapters outside secure profile audit. |
| SEC-048 | Release provenance | P | Pinned source/install manifests, CI evidence and reviewed immutable actions. | `secure-planning/ci_evidence.py`; `secure-planning/install_release.py` | No signed build attestation or trusted hardware signer; independent release provenance required. |
| SEC-049 | SBOM | P | CycloneDX 1.6 inventory of exact verified release allowlist plus manifest. | `secure-planning/install_release.py` | Explicitly incomplete: installed OS, rootfs, interpreter/libs, AWS CLI and agent host not inventoried. |
| SEC-050 | Reproducible builds | P | Deterministic manifest and source SBOM for identical reviewed bytes. | `secure-planning/install_release.py` | No proof of reproducible runtime/dependency builds or whole upstream artifacts. |

See [V9 release gates](V9.md) for the remaining production blockers. No risk is closed by a green CI status alone.
