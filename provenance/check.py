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

    def open_pulls(self):
        out, page = [], 1
        while batch := self.call("GET", f"/pulls?state=open&per_page=100&page={page}"):
            out += [p["number"] for p in batch]
            page += 1
        return out

    def posted(self, head, app_id):
        """The latest result this App posted on a commit. Results from anyone
        else are ignored, or a lookalike could hide an out-of-date pass."""
        runs = self.call("GET", f"/commits/{head}/check-runs?check_name={CHECK_NAME}&app_id={app_id}&filter=latest&per_page=100")["check_runs"]
        mine = [r for r in runs if r["app"]["id"] == app_id and r["name"] == CHECK_NAME]
        if not mine:
            return None
        last = max(mine, key=lambda r: r["id"])
        return last["conclusion"], last["output"]["title"], last["output"]["summary"]

    def post(self, head, d):
        conclusion, title, summary = result(d)
        self.call("POST", "/check-runs", {"name": CHECK_NAME, "head_sha": head, "status": "completed", "conclusion": conclusion,
                                          "output": {"title": title, "summary": summary}})


def result(d):
    """What a decision looks like on GitHub."""
    return "success" if d.passed else "failure", d.reason[:250], "\n".join([d.reason, *(f"- {n}" for n in d.notes)])


def evaluate(pr, records_dir, signers, identities, *, pg_dsn=None, allowed_nodes=None):
    """identities is a file name. It is read every time, so edits take effect."""
    try:
        with open(identities) as f:
            config = json.load(f)
        people = load_identities(config)
        if pg_dsn:
            records = PostgresProvenanceStore(pg_dsn).verify_records(
                tree_sha=pr.tree,
                allowed_node_ids=allowed_nodes,
            )
        else:
            records = verify_all(records_dir, signers)
        return decide(pr, records, people, frozenset(config["record_admins"]))
    except (ValueError, KeyError, TypeError, OSError, RuntimeError) as e:
        return Decision(False, f"The check could not read its own data: {e}")


def check(github, number, records_dir, signers, identities, *, pg_dsn=None, allowed_nodes=None):
    pr = github.pull(number)
    d = evaluate(pr, records_dir, signers, identities, pg_dsn=pg_dsn, allowed_nodes=allowed_nodes)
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
    if a.pg_dsn and not a.allowed_node:
        p.error("--pg-dsn (or AFO_PG_DSN) needs at least one --allowed-node, or any key could sign a record")
    d = check(
        GitHub(a.repo, os.environ["CHECK_TOKEN"], a.api),
        a.pull,
        a.records,
        a.signers,
        a.identities,
        pg_dsn=a.pg_dsn,
        allowed_nodes=a.allowed_node,
    )
    print("PASS" if d.passed else "FAIL", d.reason, *d.notes, sep="\n  ")


if __name__ == "__main__":
    main()
