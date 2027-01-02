import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from provenance.check import evaluate
from provenance.pg_store import (
    PostgresProvenanceStore,
    generate_node_keypair,
    public_key_hex,
    sign_record,
    verify_record_signature,
)
from provenance.rules import PullRequest, Review, decide, load_identities


SAMPLE_RECORD = {
    "format": 2,
    "workspace": "ws-alpha",
    "commit": "a" * 40,
    "tree": "b" * 40,
    "people": [{"coder_id": "u-alice", "name": "alice", "roles": ["started"]}],
    "complete": True,
    "problems": [],
}

IDENTITIES = load_identities(
    {
        "people": [
            {"coder_id": "u-alice", "github_id": 101},
            {"coder_id": "u-bob", "github_id": 202},
        ]
    }
)


class Ed25519SigningTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("openssl"), "no openssl")
    def test_sign_verify_and_tamper_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / "node.key"
            node_id = generate_node_keypair(key)
            self.assertEqual(len(node_id), 64)
            self.assertEqual(public_key_hex(key), node_id)

            signer, sig = sign_record(key, SAMPLE_RECORD)
            self.assertEqual(signer, node_id)
            verify_record_signature(node_id, SAMPLE_RECORD, sig)

            tampered = dict(SAMPLE_RECORD, people=[{"coder_id": "u-bob", "name": "bob", "roles": ["started"]}])
            with self.assertRaises(ValueError):
                verify_record_signature(node_id, tampered, sig)

            # Raw 64-hex seed file (afo-iroh format) must also work seamlessly.
            seed_file = Path(tmp) / "iroh.seed"
            seed_file.write_text("11" * 32)
            seed_node, seed_sig = sign_record(seed_file, SAMPLE_RECORD)
            self.assertEqual(len(seed_node), 64)
            verify_record_signature(seed_node, SAMPLE_RECORD, seed_sig)


@unittest.skipUnless(all(shutil.which(b) for b in ("initdb", "pg_ctl", "psql", "openssl")), "no Postgres/OpenSSL")
class PostgresProvenanceStoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="rpcpg-")
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        data = base / "data"
        sock = base / "sock"
        sock.mkdir()
        subprocess.run(["initdb", "-D", str(data), "-A", "trust", "--no-locale", "-E", "UTF8"], check=True, capture_output=True)
        subprocess.run(
            ["pg_ctl", "-w", "-D", str(data), "-l", str(base / "pg.log"), "-o", f"-k {sock} -h ''", "start"],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        self.addCleanup(subprocess.run, ["pg_ctl", "-D", str(data), "-m", "immediate", "stop"], capture_output=True)
        self.dsn = f"postgresql:///postgres?host={sock}"
        self.store = PostgresProvenanceStore(self.dsn)
        self.store.init_schema()
        self.key = base / "runner.key"
        self.node_id = generate_node_keypair(self.key)

    def test_restart_durability_seal_and_four_principal_decide(self):
        self.store.start_run("run-1", "ws-alpha", {"id": "u-alice", "name": "alice"})
        self.store.append_event("run-1", "exec-step", {"step": "build", "exit_code": 0})

        # Simulate recorder restart by instantiating a brand-new store handle.
        restarted = PostgresProvenanceStore(self.dsn)
        events = restarted.read_events("run-1")
        self.assertEqual([e["type"] for e in events], ["run-start", "exec-step"])

        restarted.seal_run("run-1", SAMPLE_RECORD, self.key, label="quartz-microvm")
        verified = restarted.verify_records(tree_sha=SAMPLE_RECORD["tree"], allowed_node_ids=[self.node_id])
        self.assertEqual(len(verified), 1)

        pr = PullRequest(
            head=SAMPLE_RECORD["commit"],
            tree=SAMPLE_RECORD["tree"],
            reviews=(Review(202, "bob", "User", "APPROVED", SAMPLE_RECORD["commit"], "write"),),
        )
        decision = decide(pr, verified, IDENTITIES)
        self.assertTrue(decision.passed, decision.reason)

    def test_post_commit_tamper_and_untrusted_signer_fail_closed(self):
        self.store.start_run("run-2", "ws-alpha")
        self.store.seal_run("run-2", SAMPLE_RECORD, self.key, label="quartz-microvm")

        # Untrusted signer NodeId fails closed.
        with self.assertRaises(ValueError):
            self.store.verify_records(tree_sha=SAMPLE_RECORD["tree"], allowed_node_ids=["0" * 64])

        # Naming no trusted signer must never mean "trust any signer".
        for nobody in (None, [], ()):
            with self.assertRaisesRegex(ValueError, "trusted"):
                self.store.verify_records(tree_sha=SAMPLE_RECORD["tree"], allowed_node_ids=nobody)

        # Direct database tampering of record_json fails Ed25519 verification.
        subprocess.run(
            [
                "psql",
                self.dsn,
                "-X",
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                "UPDATE provenance_runs SET record_json = jsonb_set(record_json, '{people}', '[]'::jsonb) WHERE run_id = 'run-2';",
            ],
            check=True,
            capture_output=True,
        )
        with self.assertRaises(ValueError):
            self.store.verify_records(tree_sha=SAMPLE_RECORD["tree"], allowed_node_ids=[self.node_id])

    def test_record_signed_with_an_attackers_own_key_is_refused(self):
        """Bob can write to the database and signs a record that leaves him out."""
        attacker_key = Path(self.tmp.name) / "attacker.key"
        generate_node_keypair(attacker_key)
        self.store.start_run("run-3", "ws-alpha")
        self.store.seal_run("run-3", SAMPLE_RECORD, attacker_key, label="attacker")
        identities = Path(self.tmp.name) / "identities.json"
        identities.write_text(json.dumps({"record_admins": [], "people": [
            {"coder_id": "u-alice", "github_id": 101}, {"coder_id": "u-bob", "github_id": 202}]}))
        pr = PullRequest(SAMPLE_RECORD["commit"], SAMPLE_RECORD["tree"],
                         (Review(202, "bob", "User", "APPROVED", SAMPLE_RECORD["commit"], "write"),))
        for trusted in (None, [], [self.node_id]):
            with self.subTest(trusted=trusted):
                self.assertFalse(evaluate(pr, None, None, identities, pg_dsn=self.dsn, allowed_nodes=trusted).passed)


class CommandLineTest(unittest.TestCase):
    def test_postgres_needs_a_trusted_node(self):
        cmd = [sys.executable, "-m", "provenance.check", "--repo", "a/b", "--pull", "1", "--identities", "missing.json"]
        env = {k: v for k, v in os.environ.items() if k != "AFO_PG_DSN"}
        for args, extra in ((["--pg-dsn", "postgresql:///x"], {}), ([], {"AFO_PG_DSN": "postgresql:///x"})):
            r = subprocess.run(cmd + args, env=env | extra, capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)
            self.assertIn("--allowed-node", r.stderr)


if __name__ == "__main__":
    unittest.main()
