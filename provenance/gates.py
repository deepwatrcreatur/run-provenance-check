"""Pre-flight Wasm provenance/policy gate and event-driven BEAM review re-check dispatch.

Two fast non-KVM layers around the microVM CI runner:
1. Pre-flight Wasm gate (`runtime = "wasm"`): verifies principal mappings and
   scans workspaces for leaked secrets / disallowed patterns under deny-by-default
   WASI + fuel caps *before* spending RAM/CPU to boot an Incus/KVM guest.
2. Event-driven BEAM re-checks (`runtime = "beam"`): translates PR review webhook
   events into idempotent Work Units supervised by `afo-beam-worker` so
   `provenance.check` re-evaluates automatically whenever reviews change.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from .rules import load_identities

DEFAULT_SECRET_DENY_REGEX = (
    r"(BEGIN (OPENSSH|RSA|EC|PGP) PRIVATE KEY|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})"
)


@dataclass(frozen=True)
class PreflightVerdict:
    passed: bool
    reasons: tuple[str, ...] = ()


def check_preflight_policy(
    workspace_dir: str | Path,
    *,
    people: Sequence[Mapping[str, Any]],
    identities_config: Mapping[str, Any],
    deny_regex: str = DEFAULT_SECRET_DENY_REGEX,
) -> PreflightVerdict:
    """Fast fail-closed pre-flight check before booting a microVM guest."""
    reasons: list[str] = []
    if not people:
        reasons.append("no principals attributed to run")
    try:
        identity_map = load_identities(identities_config)
    except (KeyError, ValueError, TypeError) as exc:
        return PreflightVerdict(False, (f"invalid identity map: {exc}",))

    for person in people:
        cid = person.get("coder_id")
        if cid not in identity_map:
            reasons.append(f"unmapped principal: {person.get('name') or cid}")

    ws = Path(workspace_dir).resolve(strict=True)
    pattern = re.compile(deny_regex)
    for root, dirs, files in os.walk(ws):
        dirs[:] = [d for d in dirs if d != ".git"]
        for fname in files:
            fpath = Path(root) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                content = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                reasons.append(f"unreadable file {fpath.relative_to(ws)}: {exc}")
                continue
            for lineno, line in enumerate(content.splitlines(), 1):
                if pattern.search(line):
                    reasons.append(f"secret/policy match in {fpath.relative_to(ws)}:{lineno}")
                    break
    return PreflightVerdict(not reasons, tuple(reasons))


def build_wasm_preflight_work_unit(
    work_unit_id: str,
    *,
    task_ref: str,
    module_path: str | None = None,
    wasm_args: Sequence[str] = (),
    policy_paths: Sequence[str] = (".",),
    deny_regex: str = DEFAULT_SECRET_DENY_REGEX,
    fuel: int = 5_000_000,
    required_caps: Sequence[str] = ("x86_64-linux", "wasm-component"),
) -> dict[str, Any]:
    """Build an afo-wasm-worker pre-flight Work Unit spec (deny-by-default WASI + fuel cap)."""
    steps: list[dict[str, Any]] = []
    if module_path is not None:
        steps.append(
            {
                "id": "wasm-policy-check",
                "kind": "exec",
                "cmd": [module_path, *wasm_args],
            }
        )
    steps.append(
        {
            "id": "secret-policy-gate",
            "kind": "policy",
            "paths": list(policy_paths),
            "deny_regex": deny_regex,
        }
    )
    return {
        "work_unit_id": work_unit_id,
        "task_ref": task_ref,
        "runtime": "wasm",
        "required_caps": list(required_caps),
        "min_ram_mb": 128,
        "metadata": {
            "wasm": {
                "fuel": fuel,
                "network": "none",
                "ro_dirs": ["."],
            }
        },
        "steps": steps,
    }


def review_recheck_work_unit_id(repo: str, pull_number: int, head_sha: str, event_id: str) -> str:
    """Deterministic Work Unit ID so duplicate PR review webhooks deduplicate cleanly."""
    digest = hashlib.sha256(f"{repo}#{pull_number}@{head_sha}:{event_id}".encode("utf-8")).hexdigest()[:16]
    return f"rpc-recheck-{pull_number}-{digest}"


def build_beam_recheck_work_unit(
    *,
    repo: str,
    pull_number: int,
    head_sha: str,
    event_id: str,
    identities_path: str,
    allowed_nodes: Sequence[str],
    api_url: str = "https://api.github.com",
    required_caps: Sequence[str] = ("x86_64-linux", "beam"),
) -> dict[str, Any]:
    """Build an event-driven BEAM/OTP Work Unit that re-evaluates provenance.check on PR review change."""
    if not allowed_nodes:
        raise ValueError("at least one trusted Ed25519/iroh NodeId is required for re-check")
    wu_id = review_recheck_work_unit_id(repo, pull_number, head_sha, event_id)
    cmd = [
        "python3",
        "-m",
        "provenance.check",
        "--repo",
        repo,
        "--pull",
        str(pull_number),
        "--identities",
        identities_path,
        "--api",
        api_url,
    ]
    for node_id in allowed_nodes:
        cmd.extend(["--allowed-node", node_id])
    return {
        "work_unit_id": wu_id,
        "task_ref": f"{repo}#{pull_number}",
        "runtime": "beam",
        "required_caps": list(required_caps),
        "min_ram_mb": 256,
        "recovery_class": "ephemeral-ci",
        "metadata": {
            "trigger": "pull_request_review",
            "repo": repo,
            "pull_number": pull_number,
            "head_sha": head_sha,
            "event_id": event_id,
        },
        "steps": [
            {
                "id": "recheck-independent-approval",
                "kind": "exec",
                "cmd": cmd,
            }
        ],
    }


def enqueue_work_unit(pg_dsn: str, spec: Mapping[str, Any]) -> dict[str, Any]:
    """Enqueue a Wasm or BEAM Work Unit via afo-exec-block pg-enqueue."""
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump(spec, handle)
        spec_path = Path(handle.name)
    try:
        proc = subprocess.run(
            ["afo-exec-block", "pg-enqueue", "--dsn", pg_dsn, "--spec", str(spec_path)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"afo-exec-block pg-enqueue failed: {(proc.stderr or proc.stdout).strip()[:300]}")
        return json.loads(proc.stdout)
    finally:
        spec_path.unlink(missing_ok=True)
