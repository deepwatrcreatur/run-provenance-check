# Long-Term Sandbox Runner Plan (Beyond the Coder Phase 1 Proxy)

*Status: architecture plan (1 January 2027). Concrete follow-up beads live on this repository's orphan `beads-queue` branch (`beads-q list`), marked `deferred` until `agent-fleet-ops` Milestone 2 primitives (`afo-7w9`, `afo-1ns`) land.*

## Why move past the Phase 1 Coder proxy for CI

The Phase 1 prototype (`provenance/recorder.py`, `provenance/disk.py`, `lab/`) proves the four-principal approval invariant on top of open-source **Coder v2.40.4** running Ubuntu Noble KVM VMs. That was the fastest way to validate the accountability contract without building a full runner first, but it leaves three structural limits for general CI:

1. **Tight version coupling:** `routes.py`'s allowlist tracks Coder `v2.40.4` HTTP endpoints directly; upstream Coder upgrades invalidate the allowlist.
2. **Ephemeral recorder state:** a recorder restart marks in-flight runs incomplete and forces them to be redone.
3. **Not a general CI scheduler:** Buildbot covers Nix packages cleanly, while general Linux toolchains (`npm`, `cargo`, `pytest`, `go`, `clang`) need disposable, zero-standing-secret VMs that do not suffer from persistent self-hosted runner compromise (`tj-actions`, Shai-Hulud).

## Target runner architecture (`agent-fleet-ops` + `pgwire` + `iroh`)

Instead of proxying Coder or adopting GitHub Actions' weaker ambient-runner model, the long-term sandbox runner pairs this repo's **out-of-guest sealing and four-principal rules** with the general execution fabric in [`agent-fleet-ops`](https://github.com/deepwatrcreatur/agent-fleet-ops) (see [ROADMAP.md](https://github.com/deepwatrcreatur/agent-fleet-ops/blob/main/ROADMAP.md) and [Rex Distributed Computing — Sandboxes](https://deepwatrcreatur.github.io/rex-distributed-computing/agent-sandboxes.html)):

| Layer | Phase 1 (today) | Long-term target (Phase 2+) |
| --- | --- | --- |
| **Sandbox execution** | Coder v2.40.4 launching Ubuntu Noble KVM VMs | **`afo-microvm-worker`** on NixOS/Proxmox/Incus hosts launching ephemeral, zero-standing-secret **Ubuntu Noble CoW** (general Linux CI) or **stripped NixOS microVMs** (read-only `/nix/store` over `virtiofs` for Nix CI) |
| **Fast pre-flight checks** | Python `check.py` on demand | Optional **`afo-wasm-worker`** (`wasmtime` + deny-by-default WASI, fuel caps) for sub-ms policy, secret, and provenance checks before booting a KVM guest |
| **Orchestration & review re-runs** | On-demand CLI | **`afo-beam-worker`** / BEAM-OTP supervisor managing event-driven re-checks when PR reviews change and supervising non-retried `:temporary` CI jobs |
| **Durability & audit log** | In-memory recorder + local disk files | **PostgreSQL (`pgwire` + `jsonb`)** (`sql/work_units.sql` + `work_unit_events`) surviving restarts transactionally with monotonic fencing tokens |
| **Host & worker identity** | Local single-user signing key in lab dir | **`iroh` Ed25519 `NodeId`** (`afo-node-auth` / `afo-iroh`) authenticating each runner host, signing out-of-guest sealed receipts, and scoping host-side egress/credential brokers |
| **Out-of-guest sealing** | `provenance/disk.py` inspecting stopped VM disk | Preserved directly: the **host** seals the stopped ephemeral disk/commit SHA, artifact hashes, and involved principals into Postgres without trusting guest execution |

## Relationship to the rest of the workspace

- **`agent-fleet-ops`** owns the reusable general-purpose runtime (`afo-exec-block`, `afo-microvm-worker`, `afo-wasm-worker`, `afo-beam-worker`, `afo-node-auth`, `iroh-shim`).
- **`run-provenance-check`** (this repo) owns the **four-principal accountability rules, out-of-guest sealing contract, and Workspace-Native Forge proof-of-concept** consuming that fabric — tracked on this repo's `beads-queue` branch (`beads-q list`).
- **`next-gen-code-forge`** preserves the long-form design monograph and field notes.
