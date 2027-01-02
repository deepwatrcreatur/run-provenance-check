"""Durable PostgreSQL (pgwire + jsonb) provenance store with Ed25519/iroh NodeId signing.

Uses `psql` and `openssl` (3.x) so `run-provenance-check` stays zero-dependency
stdlib Python while speaking native pgwire and using the exact 64-hex Ed25519
public-key NodeId format shared with `agent-fleet-ops` (`afo-node-auth` / `iroh`).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Iterable, Mapping

from . import log as eventlog

ENVELOPE_PREFIX = b"run-provenance-record:v1\n"
_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
_NODE_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_SIG_HEX_RE = re.compile(r"^[0-9a-f]{128}$")
_SEED_HEX_RE = re.compile(rb"^[0-9a-fA-F]{64}$")


class ProvenanceStoreError(RuntimeError):
    """Raised when Postgres persistence or Ed25519 signature verification fails."""


def default_schema_path() -> Path:
    return Path(__file__).resolve().parent.parent / "sql" / "provenance.sql"


def _openssl(args: list[str], stdin: bytes = b"") -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(["openssl", *args], input=stdin, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProvenanceStoreError(f"openssl failed: {exc}") from exc


def _pem(label: str, der: bytes) -> bytes:
    body = base64.encodebytes(der).decode("ascii")
    return f"-----BEGIN {label}-----\n{body}-----END {label}-----\n".encode("ascii")


def _load_private_pem(key_path: str | Path) -> bytes:
    raw = Path(key_path).read_bytes().strip()
    if b"BEGIN PRIVATE KEY" in raw:
        return raw + b"\n"
    if _SEED_HEX_RE.match(raw):
        return _pem("PRIVATE KEY", _PKCS8_PREFIX + bytes.fromhex(raw.decode("ascii")))
    raise ProvenanceStoreError("unsupported Ed25519 key format (expected PEM or 64-hex seed)")


def generate_node_keypair(out_path: str | Path) -> str:
    """Create an Ed25519 private key (0600) and return its 64-hex iroh NodeId."""
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    proc = _openssl(["genpkey", "-algorithm", "ED25519"])
    if proc.returncode != 0:
        raise ProvenanceStoreError(f"ed25519 keygen failed: {proc.stderr.decode(errors='replace')}")
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(proc.stdout)
    return public_key_hex(target)


def public_key_hex(key_path: str | Path) -> str:
    """Return the raw 32-byte Ed25519 public key in lowercase hex (iroh NodeId)."""
    pem = _load_private_pem(key_path)
    proc = _openssl(["pkey", "-pubout", "-outform", "DER"], stdin=pem)
    if proc.returncode != 0 or not proc.stdout.startswith(_SPKI_PREFIX) or len(proc.stdout) != len(_SPKI_PREFIX) + 32:
        raise ProvenanceStoreError("failed to derive Ed25519 public key")
    return proc.stdout[len(_SPKI_PREFIX):].hex()


def canonical_record_bytes(record: Mapping[str, Any]) -> bytes:
    payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return ENVELOPE_PREFIX + payload


def sign_record(key_path: str | Path, record: Mapping[str, Any]) -> tuple[str, str]:
    """Return (signer_node_id, signature_hex) over canonical record JSON."""
    pem = _load_private_pem(key_path)
    node_id = public_key_hex(key_path)
    data = canonical_record_bytes(record)
    with tempfile.TemporaryDirectory(prefix="rpc-sign-") as tmp:
        key_file = Path(tmp) / "key.pem"
        msg_file = Path(tmp) / "msg.bin"
        sig_file = Path(tmp) / "sig.bin"
        key_file.write_bytes(pem)
        os.chmod(key_file, 0o600)
        msg_file.write_bytes(data)
        proc = _openssl(
            ["pkeyutl", "-sign", "-inkey", str(key_file), "-rawin", "-in", str(msg_file), "-out", str(sig_file)]
        )
        if proc.returncode != 0:
            raise ProvenanceStoreError(f"ed25519 sign failed: {proc.stderr.decode(errors='replace')}")
        sig_hex = sig_file.read_bytes().hex()
    if not _SIG_HEX_RE.match(sig_hex):
        raise ProvenanceStoreError("unexpected Ed25519 signature length")
    return node_id, sig_hex


def verify_record_signature(node_id: str, record: Mapping[str, Any], signature_hex: str) -> None:
    """Verify Ed25519 signature over canonical record JSON; raise ValueError on mismatch."""
    if not isinstance(node_id, str) or not _NODE_ID_RE.match(node_id):
        raise ValueError(f"invalid signer node_id: {node_id!r}")
    if not isinstance(signature_hex, str) or not _SIG_HEX_RE.match(signature_hex):
        raise ValueError("invalid signature format")
    pub_pem = _pem("PUBLIC KEY", _SPKI_PREFIX + bytes.fromhex(node_id))
    data = canonical_record_bytes(record)
    with tempfile.TemporaryDirectory(prefix="rpc-verify-") as tmp:
        pub_file = Path(tmp) / "pub.pem"
        msg_file = Path(tmp) / "msg.bin"
        sig_file = Path(tmp) / "sig.bin"
        pub_file.write_bytes(pub_pem)
        msg_file.write_bytes(data)
        sig_file.write_bytes(bytes.fromhex(signature_hex))
        proc = _openssl(
            [
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub_file),
                "-rawin",
                "-in",
                str(msg_file),
                "-sigfile",
                str(sig_file),
            ]
        )
        if proc.returncode != 0:
            raise ValueError(f"bad Ed25519 signature for signer {node_id}")


def _dollar_quote(value: str) -> str:
    while True:
        tag = f"rpc_{secrets.token_hex(6)}"
        delim = f"${tag}$"
        if delim not in value:
            return f"{delim}{value}{delim}"


def _sql_jsonb(value: Any) -> str:
    return f"{_dollar_quote(json.dumps(value, sort_keys=True, separators=(',', ':')))}::jsonb"


class PostgresProvenanceStore:
    """Durable PostgreSQL storage for active runs, hash-chained events, and signed records."""

    def __init__(self, dsn: str, *, psql_bin: str = "psql", timeout_s: int = 30) -> None:
        if not dsn:
            raise ProvenanceStoreError("PostgreSQL DSN is required")
        self.dsn = dsn
        self.psql_bin = psql_bin
        self.timeout_s = timeout_s

    def _run_sql(self, sql: str, *, tuples_only: bool = True) -> str:
        cmd = [self.psql_bin, self.dsn, "-X", "-v", "ON_ERROR_STOP=1", "-q"]
        if tuples_only:
            cmd.extend(["-t", "-A"])
        try:
            proc = subprocess.run(cmd, input=sql, capture_output=True, text=True, timeout=self.timeout_s)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ProvenanceStoreError(f"psql invocation failed: {exc}") from exc
        if proc.returncode != 0:
            raise ProvenanceStoreError((proc.stderr or proc.stdout).strip()[:400])
        return proc.stdout.strip()

    def init_schema(self, schema_path: str | Path | None = None) -> None:
        path = Path(schema_path) if schema_path else default_schema_path()
        self._run_sql(path.read_text(encoding="utf-8"), tuples_only=False)

    def register_signer(self, node_id: str, label: str) -> str:
        if not _NODE_ID_RE.match(node_id):
            raise ProvenanceStoreError(f"invalid Ed25519 NodeId: {node_id!r}")
        self._run_sql(
            f"""
            INSERT INTO provenance_signers (node_id, label)
            VALUES ({_dollar_quote(node_id)}, {_dollar_quote(label)})
            ON CONFLICT (node_id) DO UPDATE SET label = EXCLUDED.label;
            """,
            tuples_only=False,
        )
        return node_id

    def start_run(self, run_id: str, workspace: str, initiator: Mapping[str, Any] | None = None) -> dict[str, Any]:
        self._run_sql(
            f"""
            INSERT INTO provenance_runs (run_id, workspace, status)
            VALUES ({_dollar_quote(run_id)}, {_dollar_quote(workspace)}, 'active');
            """,
            tuples_only=False,
        )
        payload = {"workspace": workspace}
        if initiator is not None:
            payload["user"] = dict(initiator)
        return self.append_event(run_id, "run-start", payload)

    def append_event(self, run_id: str, event_type: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        raw = self._run_sql(
            f"""
            SELECT COALESCE(
              (SELECT json_build_object('seq', seq, 'event_hash', event_hash)::text
               FROM provenance_events
               WHERE run_id = {_dollar_quote(run_id)}
               ORDER BY seq DESC
               LIMIT 1),
              'null'
            );
            """
        )
        last = json.loads(raw)
        seq = 0 if last is None else int(last["seq"]) + 1
        prev_hash = eventlog.ZERO if last is None else str(last["event_hash"])
        event = {
            "seq": seq,
            "time": round(time.time(), 3),
            "type": event_type,
            "prev": prev_hash,
            **dict(payload),
        }
        event["hash"] = eventlog.digest(event)
        self._run_sql(
            f"""
            INSERT INTO provenance_events (run_id, seq, event_type, payload_json, prev_hash, event_hash)
            VALUES (
              {_dollar_quote(run_id)},
              {seq},
              {_dollar_quote(event_type)},
              {_sql_jsonb(event)},
              {_dollar_quote(prev_hash)},
              {_dollar_quote(event["hash"])}
            );
            UPDATE provenance_runs SET updated_at = now() WHERE run_id = {_dollar_quote(run_id)};
            """,
            tuples_only=False,
        )
        return event

    def read_events(self, run_id: str) -> list[dict[str, Any]]:
        """Read and verify the entire hash-chained event log for a run."""
        raw = self._run_sql(
            f"""
            SELECT COALESCE(
              json_agg(payload_json ORDER BY seq ASC)::text,
              '[]'
            )
            FROM provenance_events
            WHERE run_id = {_dollar_quote(run_id)};
            """
        )
        events = json.loads(raw or "[]")
        prev = eventlog.ZERO
        for idx, ev in enumerate(events):
            if ev.get("seq") != idx or ev.get("prev") != prev or ev.get("hash") != eventlog.digest(ev):
                raise ValueError(f"provenance_events hash chain broken for run {run_id} at seq {idx}")
            prev = ev["hash"]
        return events

    def seal_run(self, run_id: str, record: Mapping[str, Any], key_path: str | Path, *, label: str = "runner") -> dict[str, Any]:
        """Sign canonical record JSON with the runner's Ed25519 NodeId key and persist it."""
        node_id, sig_hex = sign_record(key_path, record)
        self.register_signer(node_id, label)
        tree_sha = str(record.get("tree") or "")
        commit_sha = str(record.get("commit") or "")
        if not tree_sha or not commit_sha:
            raise ProvenanceStoreError("record must include commit and tree SHAs before sealing")
        self._run_sql(
            f"""
            UPDATE provenance_runs
            SET status         = 'sealed',
                tree_sha       = {_dollar_quote(tree_sha)},
                commit_sha     = {_dollar_quote(commit_sha)},
                record_json    = {_sql_jsonb(record)},
                signer_node_id = {_dollar_quote(node_id)},
                signature_hex  = {_dollar_quote(sig_hex)},
                updated_at     = now()
            WHERE run_id = {_dollar_quote(run_id)}
              AND status = 'active';
            """,
            tuples_only=False,
        )
        return {"run_id": run_id, "signer_node_id": node_id, "signature_hex": sig_hex, "record": dict(record)}

    def verify_records(
        self,
        *,
        tree_sha: str | None = None,
        allowed_node_ids: Iterable[str] | None,
    ) -> list[dict[str, Any]]:
        """Fetch sealed records from Postgres and verify every Ed25519 signature (fails closed).

        A valid signature only proves that some key signed the record. Without a
        list of trusted keys, anyone who can write to the database could sign
        their own, so an empty list is an error.
        """
        allowed = set(allowed_node_ids or ())
        if not allowed:
            raise ValueError("no trusted signer node_id was given")
        where = "status = 'sealed'"
        if tree_sha is not None:
            where += f" AND tree_sha = {_dollar_quote(tree_sha)}"
        raw = self._run_sql(
            f"""
            SELECT COALESCE(
              json_agg(
                json_build_object(
                  'run_id', run_id,
                  'tree_sha', tree_sha,
                  'record', record_json,
                  'signer_node_id', signer_node_id,
                  'signature_hex', signature_hex
                ) ORDER BY created_at ASC, run_id ASC
              )::text,
              '[]'
            )
            FROM provenance_runs
            WHERE {where};
            """
        )
        rows = json.loads(raw or "[]")
        verified: list[dict[str, Any]] = []
        for row in rows:
            node_id = row.get("signer_node_id")
            sig_hex = row.get("signature_hex")
            rec = row.get("record")
            if not isinstance(rec, dict):
                raise ValueError(f"missing record payload for run {row.get('run_id')}")
            if node_id not in allowed:
                raise ValueError(f"untrusted signer node_id {node_id} for run {row.get('run_id')}")
            verify_record_signature(node_id, rec, sig_hex)
            if row.get("tree_sha") != rec.get("tree"):
                raise ValueError(f"tree_sha column mismatch for run {row.get('run_id')}")
            verified.append(rec)
        return verified
