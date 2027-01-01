# Long-Term Sandbox Runner Plan (Beyond the Coder Phase 1 Proxy)

*Status: architecture plan (updated 1 January 2027). `agent-fleet-ops` Milestone 2 primitives (`afo-7w9`, `afo-1ns`, `nixosModules`) and the live homelab control plane (`quartz` PostgreSQL `pgwire` + `jsonb`) and Incus worker pool (`quartz` + `emerald`, `afo-offline`/`afo-host` profiles) are now live; concrete integration beads live on this repository's orphan `beads-queue` branch (`beads-q list`).*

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

## Guest image strategy: stripped NixOS microVM vs. Ubuntu Noble CoW

The Forge does **not** force a single guest OS image. Because `afo`'s PostgreSQL placement ledger routes Work Units by `required_caps`, **two guest images coexist on the same `quartz` + `emerald` Incus fleet** under the same `afo-offline` (no NIC) and `afo-host` (`afo-ci-br0` NAT) profiles:

| Guest image | `required_caps` tag | Why it exists | Init / rootfs shape |
| --- | --- | --- | --- |
| **Stripped NixOS microVM (`nixos-ci-runner`)** | `nixos-microvm` | Hermetic Nix flakes (`nix flake check`), Rust/Go/C++/Python builds with zero toolchain downloads and deterministic closures | Read-only host `/nix/store` mounted over `virtiofs`, tiny (~50 MB) ephemeral rootfs, minimal zero-capability PID 1 (no full `systemd` inside a 10-second sandbox) |
| **Ephemeral Ubuntu Noble CoW** | `ubuntu-noble` | Polyglot repos (`npm`, prebuilt `glibc`/FHS wheels, vendor installers, Debian/Ubuntu packaging tests) that assume FHS `/usr/bin` without requiring a Nix flake first | CoW Incus image instantiated fresh per Work Unit with zero standing secrets and destroyed after out-of-guest sealing |

## Where minimal PID 1 (`stead`-style) and Rex blocks fit across the Forge

Treating a declarative, Erlang-tree, cgroup-enforced supervisor ("`process-compose` as PID 1, with total service isolation and cgroups") as an architectural primitive unlocks four distinct roles across the Workspace-Native Forge:

1. **CI microVM guest PID 1:** Replaces full `systemd` and Docker-in-Docker / GitHub Actions `services:` sidecar hacks inside ephemeral CI guests. A multi-service test topology (`postgres` -> `migrate` -> `app` -> `pytest`) runs as one declarative `rest_for_one` tree with per-step cgroup limits, zero ambient capabilities, and structured exit receipts.
2. **Persistent developer & agent workspace supervisor:** Inside long-lived coding workspaces (LSP, dev database, preview server, watcher, coding agent), provides a single unified TUI and service graph *with* real cgroup ceilings so a runaway build or test server cannot OOM-kill the workspace or agent.
3. **Deterministic pre-seal drain for out-of-guest provenance (`provenance/disk.py`):** Because PID 1 owns the entire process tree and cgroup hierarchy inside the sandbox, it cleanly reaps every child process and flushes filesystem state on job completion or timeout *before* the host seals the stopped disk image.
4. **Lightweight single-purpose runner / edge appliances (Stage 3):** Bare-metal workstations (`emerald`, `phoenix`) and multipurpose hosts (`quartz`) stay on NixOS + `systemd`; pure dedicated CI runner or stateless `iroh` ingress nodes can later run a lean `stead`-style init for smaller attack surface and strict `rest_for_one` startup ordering.

For **CI progress and live inspection**, **Rex blocks (OSC 7501/7577)** sit on the observation plane rather than the control plane: runners write only compact, Ed25519-signed `jsonb` receipts (`O(KB)` per job) to PostgreSQL, while raw PTY/block streams stay off-context and stream live over Rex/`iroh` **only when a human, Forge UI, or debugging agent attaches**—avoiding GitHub Actions' push-all-logs ingestion bottleneck and stdout magic-prefix (`::error::` / `::set-output::`) scraping.

## Relationship to the rest of the workspace

- **`agent-fleet-ops`** owns the reusable general-purpose runtime (`afo-exec-block`, `afo-microvm-worker`, `afo-wasm-worker`, `afo-beam-worker`, `afo-node-auth`, `iroh-shim`).
- **`run-provenance-check`** (this repo) owns the **four-principal accountability rules, out-of-guest sealing contract, and Workspace-Native Forge proof-of-concept** consuming that fabric — tracked on this repo's `beads-queue` branch (`beads-q list`).
- **`next-gen-code-forge`** preserves the long-form design monograph and field notes.
