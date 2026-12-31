"""The approval rules. Pure functions: no network, files, or clock.

decide() answers one question: does this pull request have an approval from a
human who had no part in producing the code? Anything unknown is a failure.
"""
from dataclasses import dataclass, field

WRITERS = {"write", "maintain", "admin"}


@dataclass(frozen=True)
class Review:
    reviewer_id: int          # GitHub's numeric account ID: logins can be renamed
    login: str
    kind: str                 # GitHub's account type: "User" or "Bot"
    state: str                # APPROVED, CHANGES_REQUESTED, DISMISSED, COMMENTED
    commit: str               # commit the reviewer was looking at
    permission: str = "read"  # the reviewer's role on the repository


@dataclass(frozen=True)
class PullRequest:
    head: str
    tree: str
    reviews: tuple = ()       # oldest first


@dataclass(frozen=True)
class Decision:
    passed: bool
    reason: str
    notes: tuple = field(default=())


def load_identities(data):
    """Validate the reviewed identity map and return {coder_user_id: github_id or None}.

    None is an explicit statement that the person has no GitHub account.
    """
    people = {}
    for entry in data["people"]:
        coder, github = entry["coder_id"], entry["github_id"]
        if coder in people:
            raise ValueError(f"{coder} is mapped twice")
        if github is not None and (not isinstance(github, int) or isinstance(github, bool)):
            raise ValueError(f"GitHub ID for {coder} must be a number or null")
        people[coder] = github
    return people


def latest_reviews(reviews):
    """GitHub keeps every review. Only each person's last verdict matters."""
    last = {}
    for r in reviews:
        if r.state != "COMMENTED":
            last[r.reviewer_id] = r
    return list(last.values())


def decide(pr, records, identities, record_admins=frozenset()):
    """records: verified run records, as plain dicts. Verify signatures first."""
    matching = [r for r in records if r["tree"] == pr.tree]
    if not matching:
        return Decision(False, "No run record matches this exact code.")

    involved = {}   # github_id -> reasons
    for record in matching:
        if not record["complete"]:
            return Decision(False, "The run record is incomplete: " + "; ".join(record["problems"]))
        if not record["people"]:
            return Decision(False, "The run record names nobody.")
        for person in record["people"]:
            if person["coder_id"] not in identities:
                return Decision(False, f"{person['name']} took part in the run but is not in the identity map.")
            github = identities[person["coder_id"]]
            if github is not None:
                involved.setdefault(github, set()).update(person["roles"])
    for github in record_admins:
        involved.setdefault(github, set()).add("can change the run record")

    known = {g for g in identities.values() if g is not None}
    notes, approved_by = [], None
    for r in latest_reviews(pr.reviews):
        if r.state != "APPROVED":
            continue
        if r.kind != "User":
            why = "is not a human account"
        elif r.commit != pr.head:
            why = "approved an earlier commit"
        elif r.permission not in WRITERS:
            why = "does not have write access"
        elif r.reviewer_id not in known:
            why = "is not in the identity map"
        elif r.reviewer_id in involved:
            why = "took part: " + ", ".join(sorted(involved[r.reviewer_id]))
        else:
            approved_by = approved_by or r.login
            continue
        notes.append(f"{r.login}'s approval does not count: {why}.")
    if approved_by:
        return Decision(True, f"Approved by {approved_by}, who had no part in the run.", tuple(notes))
    return Decision(False, "No approval from someone outside the run.", tuple(notes))
