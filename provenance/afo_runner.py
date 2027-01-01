"""Replace the Phase 1 Coder v2.40.4 proxy with agent-fleet-ops afo-microvm-worker.

Preserves the exact out-of-guest security invariant from provenance/disk.py:
- Guests run ephemeral Ubuntu Noble or stripped NixOS microVMs with zero standing
  secrets and offline networking by default.
- After execution stops, the host copies only validated Git object files and ref
  pointers from the stopped workspace (never executing guest hooks or reading
  guest .git/config), runs `git fsck --full --no-dangling`, and signs the
  four-principal record into PostgreSQL under the host's Ed25519/iroh NodeId.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from . import disk
from .pg_store import PostgresProvenanceStore

DEFAULT_IMAGES = {
    "ubuntu": "ubuntu-noble",
    "nixos": "nixos-ci-runner",
}


def seal_workspace_dir(workspace_dir: str | Path, bundle_path: str | Path) -> dict[str, str]:
    """Out-of-guest Git sealing of a stopped workspace directory without trusting guest Git config/hooks."""
    ws = Path(workspace_dir).resolve(strict=True)
    git_dir = ws / ".git"
    objects_dir = git_dir / "objects"
    if not objects_dir.is_dir():
        raise RuntimeError("no Git repository found in stopped workspace")

    bundle = Path(bundle_path).resolve()
    bundle.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(dir=bundle.parent, prefix="rpc-seal-") as work:
        bare = Path(work) / "git"
        disk.run("git", "init", "-q", "--bare", str(bare), env=disk.GIT_ENV)

        copied = 0
        for entry in objects_dir.iterdir():
            if entry.is_symlink() or not entry.is_dir():
                continue
            name = entry.name
            if not (disk.HEX2.match(name) or name == "pack"):
                continue
            rx = disk.PACK if name == "pack" else disk.HEX38
            dest_sub = bare / "objects" / name
            dest_sub.mkdir(parents=True, exist_ok=True)
            for obj in entry.iterdir():
                if obj.is_symlink() or not obj.is_file() or not rx.match(obj.name):
                    continue
                shutil.copyfile(obj, dest_sub / obj.name)
                copied += 1

        if copied == 0:
            raise RuntimeError("no valid Git objects found in stopped workspace")

        def read_text(rel: str) -> str:
            target = git_dir / rel
            if target.is_symlink() or not target.is_file():
                return ""
            return target.read_text(encoding="utf-8", errors="replace")[: 1 << 20]

        head = read_text("HEAD").strip()
        if head.startswith("ref: "):
            ref = head[5:]
            if not disk.REF.match(ref):
                raise RuntimeError("unusual branch name")
            head = read_text(ref).strip()
            if not head:
                packed = dict(
                    reversed(line.split(" ", 1))
                    for line in read_text("packed-refs").splitlines()
                    if " " in line and line[0] not in "#^"
                )
                head = packed.get(ref, "")
        if not disk.SHA.match(head):
            raise RuntimeError("HEAD does not name a commit")

        def g(*args: str) -> str:
            return disk.run("git", "--git-dir", str(bare), *args, env=disk.GIT_ENV).strip()

        g("update-ref", "refs/heads/run", head)
        g("fsck", "--full", "--no-dangling")
        tree = g("rev-parse", f"{head}^{{tree}}")
        g("bundle", "create", "-q", str(bundle), "refs/heads/run")
        return {"commit": head, "tree": tree}


def build_afo_work_unit(
    run_id: str,
    steps: Sequence[Mapping[str, Any]],
    *,
    task_ref: str = "forge-ci",
    guest_os: str = "ubuntu",
    image: str | None = None,
    network: str = "none",
    driver: str = "incus",
    required_caps: Sequence[str] | None = None,
    min_ram_mb: int = 512,
    artifacts: Sequence[str] = (),
    ephemeral_copy: bool = True,
) -> dict[str, Any]:
    """Build an agent-fleet-ops nixos-microvm Work Unit spec for ephemeral Forge execution."""
    if guest_os not in DEFAULT_IMAGES:
        raise ValueError(f"unsupported guest_os: {guest_os!r}")
    if network not in ("none", "host"):
        raise ValueError(f"unsupported network mode: {network!r}")
    caps = list(required_caps) if required_caps is not None else [
        "x86_64-linux",
        "nixos-microvm",
        "incus-kvm",
        *([DEFAULT_IMAGES[guest_os]] if guest_os == "ubuntu" else []),
    ]
    return {
        "work_unit_id": run_id,
        "task_ref": task_ref,
        "runtime": "nixos-microvm",
        "required_caps": caps,
        "min_ram_mb": min_ram_mb,
        "metadata": {
            "sandbox": {
                "driver": driver,
                "guest_os": guest_os,
                "image": image or DEFAULT_IMAGES[guest_os],
                "network": network,
                "ephemeral_copy": ephemeral_copy,
            }
        },
        "steps": [dict(s) for s in steps],
        "artifacts": list(artifacts),
    }


def _invoke_local_afo_worker(spec: Mapping[str, Any], workspace_dir: Path, log_dir: Path, driver: str) -> dict[str, Any]:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump(spec, handle)
        spec_path = Path(handle.name)
    try:
        proc = subprocess.run(
            [
                "afo-microvm-worker",
                "run",
                "--spec",
                str(spec_path),
                "--cwd",
                str(workspace_dir),
                "--log-dir",
                str(log_dir),
                "--driver",
                driver,
            ],
            capture_output=True,
            text=True,
            timeout=600,
        )
        if not proc.stdout.strip():
            raise RuntimeError(f"afo-microvm-worker produced no receipt: {proc.stderr.strip()[:300]}")
        return json.loads(proc.stdout)
    finally:
        spec_path.unlink(missing_ok=True)


def run_and_seal(
    store: PostgresProvenanceStore,
    *,
    run_id: str,
    workspace: str,
    workspace_dir: str | Path,
    bundle_out: str | Path,
    key_path: str | Path,
    people: Sequence[Mapping[str, Any]],
    steps: Sequence[Mapping[str, Any]],
    guest_os: str = "ubuntu",
    image: str | None = None,
    network: str = "none",
    driver: str = "incus",
    label: str = "afo-microvm-worker",
    runner_fn: Callable[[dict[str, Any], Path, Path], dict[str, Any]] | None = None,
    seal_fn: Callable[[Path, Path], dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Execute a Forge run via afo-microvm-worker, seal commit out-of-guest, and persist signed record in Postgres."""
    if not people:
        raise ValueError("at least one principal must be attributed to the run")
    ws_path = Path(workspace_dir).resolve(strict=True)
    bundle_path = Path(bundle_out).resolve()
    spec = build_afo_work_unit(
        run_id,
        steps,
        task_ref=workspace,
        guest_os=guest_os,
        image=image,
        network=network,
        driver=driver,
    )

    store.start_run(run_id, workspace, initiator=people[0])
    store.append_event(
        run_id,
        "afo-dispatch",
        {
            "runner": "afo-microvm-worker",
            "guest_os": guest_os,
            "image": spec["metadata"]["sandbox"]["image"],
            "network": network,
        },
    )

    problems: list[str] = []
    with tempfile.TemporaryDirectory(prefix="rpc-afo-logs-") as log_tmp:
        if runner_fn is not None:
            receipt = runner_fn(spec, ws_path, Path(log_tmp))
        else:
            receipt = _invoke_local_afo_worker(spec, ws_path, Path(log_tmp), driver)

    store.append_event(
        run_id,
        "afo-receipt",
        {
            "status": receipt.get("status"),
            "duration_ms": receipt.get("duration_ms"),
            "steps": len(receipt.get("steps") or ()),
        },
    )
    if receipt.get("status") != "succeeded":
        problems.append(f"sandbox execution did not succeed (status={receipt.get('status')})")

    sealer = seal_fn or seal_workspace_dir
    code = sealer(ws_path, bundle_path)
    events = store.read_events(run_id)

    normalized_people = [
        {
            "coder_id": p["coder_id"],
            "name": p["name"],
            "roles": sorted(set(p.get("roles") or ("started",))),
        }
        for p in sorted(people, key=lambda entry: entry["name"])
    ]
    record = {
        "format": 2,
        "runner": "afo-microvm-worker",
        "workspace": workspace,
        "run_id": run_id,
        "guest_os": guest_os,
        "image": spec["metadata"]["sandbox"]["image"],
        "network": network,
        **code,
        "people": normalized_people,
        "complete": not problems,
        "problems": problems,
        "receipt": receipt,
        "log": {"events": len(events), "head": events[-1]["hash"]},
        "sealed_at": int(time.time()),
    }
    return store.seal_run(run_id, record, key_path, label=label)
