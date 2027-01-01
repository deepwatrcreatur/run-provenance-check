import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from provenance import disk
from provenance.afo_runner import build_afo_work_unit, run_and_seal, seal_workspace_dir
from provenance.pg_store import PostgresProvenanceStore, generate_node_keypair
from provenance.rules import PullRequest, Review, decide, load_identities


def _make_git_repo(repo_dir: Path) -> tuple[str, str]:
    repo_dir.mkdir(parents=True, exist_ok=True)
    env = {
        **disk.GIT_ENV,
        "GIT_AUTHOR_NAME": "Alice",
        "GIT_AUTHOR_EMAIL": "alice@example.com",
        "GIT_COMMITTER_NAME": "Alice",
        "GIT_COMMITTER_EMAIL": "alice@example.com",
    }
    disk.run("git", "init", "-q", "-b", "main", str(repo_dir), env=env)
    (repo_dir / "app.py").write_text("print('hello forge')\n", encoding="utf-8")
    disk.run("git", "-C", str(repo_dir), "add", "app.py", env=env)
    disk.run("git", "-C", str(repo_dir), "commit", "-q", "-m", "initial", env=env)
    commit = disk.run("git", "-C", str(repo_dir), "rev-parse", "HEAD", env=env).strip()
    tree = disk.run("git", "-C", str(repo_dir), "rev-parse", "HEAD^{tree}", env=env).strip()
    return commit, tree


class SealWorkspaceDirTest(unittest.TestCase):
    def test_ignores_hostile_guest_git_config_and_hooks(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws = base / "ws"
            commit, tree = _make_git_repo(ws)

            # Plant hostile fsmonitor + hook in guest .git — host sealing must never run them.
            pwn = base / "pwned"
            (ws / ".git" / "config").write_text(
                f"[core]\n\tfsmonitor = touch {pwn}\n\thooksPath = {ws / '.git' / 'hooks'}\n",
                encoding="utf-8",
            )
            hook = ws / ".git" / "hooks" / "post-checkout"
            hook.write_text(f"#!/bin/sh\ntouch {pwn}\n", encoding="utf-8")
            hook.chmod(0o755)

            bundle = base / "out.bundle"
            sealed = seal_workspace_dir(ws, bundle)
            self.assertEqual(sealed, {"commit": commit, "tree": tree})
            self.assertTrue(bundle.is_file())
            self.assertFalse(pwn.exists())

    def test_build_work_unit_defaults_offline_and_dual_images(self):
        ubuntu_wu = build_afo_work_unit("r-1", [{"id": "t", "kind": "exec", "cmd": ["true"]}], guest_os="ubuntu")
        self.assertEqual(ubuntu_wu["metadata"]["sandbox"]["image"], "ubuntu-noble")
        self.assertEqual(ubuntu_wu["metadata"]["sandbox"]["network"], "none")
        self.assertIn("ubuntu-noble", ubuntu_wu["required_caps"])

        nixos_wu = build_afo_work_unit("r-2", [{"id": "t", "kind": "exec", "cmd": ["true"]}], guest_os="nixos")
        self.assertEqual(nixos_wu["metadata"]["sandbox"]["image"], "nixos-ci-runner")
        self.assertEqual(nixos_wu["metadata"]["sandbox"]["network"], "none")


@unittest.skipUnless(all(shutil.which(b) for b in ("initdb", "pg_ctl", "psql", "openssl")), "no Postgres/OpenSSL")
class AfoRunnerEndToEndTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="rpcafo-")
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        data = base / "pg"
        sock = base / "sock"
        sock.mkdir()
        subprocess.run(["initdb", "-D", str(data), "-A", "trust", "--no-locale", "-E", "UTF8"], check=True, capture_output=True)
        subprocess.run(
            ["pg_ctl", "-w", "-D", str(data), "-l", str(base / "pg.log"), "-o", f"-k {sock} -h ''", "start"],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        self.addCleanup(subprocess.run, ["pg_ctl", "-D", str(data), "-m", "immediate", "stop"], capture_output=True)
        self.store = PostgresProvenanceStore(f"postgresql:///postgres?host={sock}")
        self.store.init_schema()
        self.key = base / "host.key"
        self.node_id = generate_node_keypair(self.key)
        self.base = base

    def test_run_and_seal_enforces_four_principal_independence(self):
        ws = self.base / "repo"
        commit, tree = _make_git_repo(ws)

        def fake_runner(spec, _ws_path, _log_dir):
            self.assertEqual(spec["metadata"]["sandbox"]["image"], "nixos-ci-runner")
            return {"status": "succeeded", "duration_ms": 420, "steps": [{"id": "build", "exit_code": 0}]}

        sealed = run_and_seal(
            self.store,
            run_id="run-afo-1",
            workspace="ws-forge",
            workspace_dir=ws,
            bundle_out=self.base / "run-afo-1.bundle",
            key_path=self.key,
            people=[{"coder_id": "u-alice", "name": "alice", "roles": ["started"]}],
            steps=[{"id": "build", "kind": "exec", "cmd": ["python3", "app.py"]}],
            guest_os="nixos",
            runner_fn=fake_runner,
        )
        self.assertEqual(sealed["signer_node_id"], self.node_id)
        records = self.store.verify_records(tree_sha=tree, allowed_node_ids=[self.node_id])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["runner"], "afo-microvm-worker")

        identities = load_identities(
            {"people": [{"coder_id": "u-alice", "github_id": 101}, {"coder_id": "u-bob", "github_id": 202}]}
        )
        # Self-approval by Alice must fail.
        pr_self = PullRequest(commit, tree, (Review(101, "alice", "User", "APPROVED", commit, "write"),))
        self.assertFalse(decide(pr_self, records, identities).passed)

        # Independent approval by Bob must pass.
        pr_ok = PullRequest(commit, tree, (Review(202, "bob", "User", "APPROVED", commit, "write"),))
        self.assertTrue(decide(pr_ok, records, identities).passed)


if __name__ == "__main__":
    unittest.main()
