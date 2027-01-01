"""The watcher against the fake GitHub, with a real Git repository and real signatures."""
import json, os, subprocess, tempfile, threading, unittest, urllib.error

from provenance.check import GitHub
from provenance.record import NAMESPACE
from provenance.watch import sweep
from tests.fake_github import APP, APP_ID, FakeGitHub


def sh(*a, **kw):
    return subprocess.run(a, check=True, capture_output=True, text=True, **kw).stdout.strip()


class WatchTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = d.name
        self.work = self.dir + "/work"
        sh("git", "init", "-q", "-b", "pr1", self.work)
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.dir + "/key")
        with open(self.dir + "/key.pub") as k, open(self.dir + "/signers", "w") as f:
            f.write("sealer " + " ".join(k.read().split()[:2]) + "\n")
        os.mkdir(self.dir + "/records")
        self.identities({"alice": 101, "bob": 102, "carol": 103})
        self.commit("one")
        self.hub = FakeGitHub(self.work + "/.git")
        threading.Thread(target=self.hub.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(self.hub.server_close)
        self.addCleanup(self.hub.shutdown)
        self.api = f"http://127.0.0.1:{self.hub.server_port}"
        self.app = GitHub("lab/demo", APP, self.api)
        self.app.call("POST", "/pulls", {"head": "pr1"})

    def identities(self, people):
        with open(self.dir + "/identities", "w") as f:
            json.dump({"record_admins": [], "people": [{"coder_id": n, "github_id": g} for n, g in people.items()]}, f)

    def commit(self, text):
        """Commit as the agent and seal a record naming Alice and Bob."""
        with open(self.work + "/file", "w") as f:
            f.write(text)
        sh("git", "-C", self.work, "add", ".")
        sh("git", "-C", self.work, "-c", "user.name=alice", "-c", "user.email=a@test.invalid", "commit", "-qm", text)
        path = f"{self.dir}/records/{text}.json"
        with open(path, "w") as f:
            json.dump({"tree": sh("git", "-C", self.work, "rev-parse", "HEAD^{tree}"), "complete": True, "problems": [],
                       "people": [{"coder_id": n, "name": n, "roles": ["connected"]} for n in ("alice", "bob")]}, f)
        sh("ssh-keygen", "-q", "-Y", "sign", "-f", self.dir + "/key", "-n", NAMESPACE, path)

    def review(self, who, state="APPROVED", number=1):
        GitHub("lab/demo", who, self.api).call("POST", f"/pulls/{number}/reviews", {"event": state})

    def can_merge(self):
        try:
            return GitHub("lab/demo", "alice", self.api).call("PUT", "/pulls/1/merge", {})["merged"]
        except urllib.error.HTTPError:
            return False

    def sweep(self):
        """One pass. Returns the conclusions it posted."""
        before = len(self.hub.checks)
        self.said = []
        self.failed = sweep(self.app, APP_ID, self.dir + "/records", self.dir + "/signers", self.dir + "/identities", self.said.append)
        return [c["conclusion"] for c in self.hub.checks[before:]]

    def test_follows_reviews(self):
        self.assertEqual(self.sweep(), ["failure"])     # a new pull request
        self.review("bob")
        self.assertEqual(self.sweep(), ["failure"])     # same answer, new explanation
        self.review("carol")
        self.assertEqual(self.sweep(), ["success"])
        self.assertTrue(self.can_merge())
        for withdrawn in ("DISMISSED", "CHANGES_REQUESTED"):
            self.review("carol", withdrawn)
            self.assertEqual(self.sweep(), ["failure"])
            self.assertFalse(self.can_merge())          # Bob's approval is still there
            self.review("carol")
            self.assertEqual(self.sweep(), ["success"])

    def test_quiet_when_nothing_changes(self):
        self.review("carol")
        self.assertEqual(self.sweep(), ["success"])
        self.review("carol", "COMMENTED")
        self.assertEqual((self.sweep(), self.sweep(), self.said), ([], [], []))

    def test_new_push_needs_a_new_approval(self):
        self.review("carol")
        self.sweep()
        self.commit("two")
        self.assertEqual(self.sweep(), ["failure"])
        self.review("carol")
        self.assertEqual(self.sweep(), ["success"])

    def test_record_or_identity_changes(self):
        self.review("carol")
        self.assertEqual(self.sweep(), ["success"])
        self.identities({"alice": 101, "bob": 103, "carol": 102})    # Bob's account was really 103
        self.assertEqual(self.sweep(), ["failure"])
        self.identities({"alice": 101, "bob": 102, "carol": 103})
        self.assertEqual(self.sweep(), ["success"])
        os.remove(self.dir + "/identities")
        self.assertEqual(self.sweep(), ["failure"])
        self.identities({"alice": 101, "bob": 102, "carol": 103})
        self.sweep()
        os.rename(self.dir + "/records", self.dir + "/gone")
        self.assertEqual(self.sweep(), ["failure"])

    def test_lookalike_result_does_not_hide_a_stale_pass(self):
        self.review("carol")
        self.sweep()
        self.review("carol", "DISMISSED")
        self.assertEqual(self.sweep(), ["failure"])
        fail = self.hub.checks.pop()                    # rewind to the stale pass...
        self.hub.checks.append({**fail, "id": 50, "app": {"id": 2}})    # ...hidden by another App's copy
        self.assertEqual(self.sweep(), ["failure"])
        self.assertEqual(self.hub.checks[-1]["app"]["id"], APP_ID)

    def test_one_broken_pull_request_does_not_stop_the_rest(self):
        self.app.call("POST", "/pulls", {"head": "pr1"})
        self.hub.pulls[1]["branch"] = "no-such-branch"
        self.review("carol", number=2)
        self.assertEqual(self.sweep(), ["success"])
        self.assertEqual(self.failed, 1)


if __name__ == "__main__":
    unittest.main()
