import tempfile
import unittest
from pathlib import Path

from provenance.gates import (
    build_beam_recheck_work_unit,
    build_wasm_preflight_work_unit,
    check_preflight_policy,
    review_recheck_work_unit_id,
)


IDENTITIES = {
    "people": [
        {"coder_id": "u-alice", "github_id": 101},
        {"coder_id": "u-bob", "github_id": 202},
    ]
}


class PreflightWasmAndBeamGateTest(unittest.TestCase):
    def test_preflight_passes_clean_workspace_and_blocks_secrets_or_unmapped(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "main.py").write_text("print('clean')\n", encoding="utf-8")

            ok = check_preflight_policy(
                ws,
                people=[{"coder_id": "u-alice", "name": "alice"}],
                identities_config=IDENTITIES,
            )
            self.assertTrue(ok.passed, ok.reasons)

            # Unmapped principal must fail fast before booting a microVM.
            unmapped = check_preflight_policy(
                ws,
                people=[{"coder_id": "u-mallory", "name": "mallory"}],
                identities_config=IDENTITIES,
            )
            self.assertFalse(unmapped.passed)
            self.assertTrue(any("unmapped principal" in r for r in unmapped.reasons))

            # Leaked private key in workspace must fail fast.
            (ws / "leak.txt").write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n", encoding="utf-8")
            leaked = check_preflight_policy(
                ws,
                people=[{"coder_id": "u-alice", "name": "alice"}],
                identities_config=IDENTITIES,
            )
            self.assertFalse(leaked.passed)
            self.assertTrue(any("leak.txt:1" in r for r in leaked.reasons))

    def test_wasm_preflight_spec_shape(self):
        spec = build_wasm_preflight_work_unit(
            "wu-wasm-1",
            task_ref="org/repo#42",
            module_path="policy.wasm",
            wasm_args=["--strict"],
        )
        self.assertEqual(spec["runtime"], "wasm")
        self.assertEqual(spec["metadata"]["wasm"]["network"], "none")
        self.assertGreater(spec["metadata"]["wasm"]["fuel"], 0)
        self.assertEqual([s["kind"] for s in spec["steps"]], ["exec", "policy"])

    def test_beam_recheck_spec_is_deterministic_and_requires_trusted_node(self):
        node = "a" * 64
        s1 = build_beam_recheck_work_unit(
            repo="org/repo",
            pull_number=7,
            head_sha="b" * 40,
            event_id="evt-99",
            identities_path="/etc/rpc/identities.json",
            allowed_nodes=[node],
        )
        s2 = build_beam_recheck_work_unit(
            repo="org/repo",
            pull_number=7,
            head_sha="b" * 40,
            event_id="evt-99",
            identities_path="/etc/rpc/identities.json",
            allowed_nodes=[node],
        )
        self.assertEqual(s1["work_unit_id"], s2["work_unit_id"])
        self.assertEqual(s1["work_unit_id"], review_recheck_work_unit_id("org/repo", 7, "b" * 40, "evt-99"))
        self.assertEqual(s1["runtime"], "beam")
        self.assertEqual(s1["recovery_class"], "ephemeral-ci")
        self.assertIn("--allowed-node", s1["steps"][0]["cmd"])
        self.assertIn(node, s1["steps"][0]["cmd"])

        with self.assertRaises(ValueError):
            build_beam_recheck_work_unit(
                repo="org/repo",
                pull_number=7,
                head_sha="b" * 40,
                event_id="evt-100",
                identities_path="/etc/rpc/identities.json",
                allowed_nodes=[],
            )


if __name__ == "__main__":
    unittest.main()
