"""Check one GitHub pull request and post the result as a check run."""
import argparse, json, os, urllib.request

from .pg_store import PostgresProvenanceStore
from .record import verify_all
from .rules import Decision, PullRequest, Review, decide, load_identities

CHECK_NAME = "independent-approval"


class GitHub:
    def __init__(self, repo, token, api="https://api.github.com"):
        self.base, self.token = f"{api}/repos/{repo}", token

    def call(self, method, path, body=None):
        req = urllib.request.Request(self.base + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json",
                                              "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "run-provenance-check",
                                              "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)

    def pull(self, number):
        head = self.call("GET", f"/pulls/{number}")["head"]["sha"]
        tree = self.call("GET", f"/git/commits/{head}")["tree"]["sha"]
        raw, page = [], 1
        while batch := self.call("GET", f"/pulls/{number}/reviews?per_page=100&page={page}"):
            raw += batch
            page += 1
        permission, reviews = {}, []
        for r in raw:
            u = r["user"]
            if u is None:    # deleted account
                continue
            if u["login"] not in permission and r["state"] == "APPROVED" and u["type"] == "User":
                permission[u["login"]] = self.call("GET", f"/collaborators/{u['login']}/permission")["permission"]
            reviews.append(Review(u["id"], u["login"], u["type"], r["state"], r["commit_id"], permission.get(u["login"], "read")))
        return PullRequest(head, tree, tuple(reviews))

    def post(self, head, d):
        self.call("POST", "/check-runs", {
            "name": CHECK_NAME, "head_sha": head, "status": "completed", "conclusion": "success" if d.passed else "failure",
            "output": {"title": d.reason[:250], "summary": "\n".join([d.reason, *(f"- {n}" for n in d.notes)])}})


def check(github, number, records_dir, signers, config, *, pg_dsn=None, allowed_nodes=None):
    pr = github.pull(number)
    try:
        people = load_identities(config)
        if pg_dsn:
            records = PostgresProvenanceStore(pg_dsn).verify_records(
                tree_sha=pr.tree,
                allowed_node_ids=allowed_nodes,
            )
        else:
            records = verify_all(records_dir, signers)
        d = decide(pr, records, people, frozenset(config["record_admins"]))
    except (ValueError, KeyError, OSError, RuntimeError) as e:
        d = Decision(False, f"The check could not read its own data: {e}")
    github.post(pr.head, d)
    return d


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", required=True)
    p.add_argument("--identities", required=True)
    p.add_argument("--records", default=None)
    p.add_argument("--signers", default=None)
    p.add_argument("--pg-dsn", default=os.environ.get("AFO_PG_DSN"))
    p.add_argument("--allowed-node", action="append", default=None, help="Trusted 64-hex Ed25519/iroh NodeId (repeatable)")
    p.add_argument("--pull", type=int, required=True)
    p.add_argument("--api", default="https://api.github.com")
    a = p.parse_args()
    if not a.pg_dsn and not (a.records and a.signers):
        p.error("pass either --pg-dsn or both --records and --signers")
    with open(a.identities) as f:
        config = json.load(f)
    d = check(
        GitHub(a.repo, os.environ["CHECK_TOKEN"], a.api),
        a.pull,
        a.records,
        a.signers,
        config,
        pg_dsn=a.pg_dsn,
        allowed_nodes=a.allowed_node,
    )
    print("PASS" if d.passed else "FAIL", d.reason, *d.notes, sep="\n  ")


if __name__ == "__main__":
    main()
