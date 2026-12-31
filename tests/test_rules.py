import unittest
from provenance.rules import PullRequest, Review, decide, load_identities

ALICE, BOB, CAROL, DAVE = 1, 2, 3, 4
IDS = {"c-alice": ALICE, "c-bob": BOB, "c-carol": CAROL, "c-admin": None}
BOT = 99


def person(name, *roles):
    return {"coder_id": f"c-{name}", "name": name, "roles": list(roles)}


def record(*people, tree="T1", complete=True, problems=()):
    return {"tree": tree, "complete": complete, "problems": list(problems), "people": list(people)}


def ok(who, commit="H1", state="APPROVED", kind="User", permission="write"):
    return Review(who, f"gh{who}", kind, state, commit, permission)


def pr(*reviews, head="H1", tree="T1"):
    return PullRequest(head, tree, reviews)


class Base(unittest.TestCase):
    def check(self, passed, pull, *records, **kw):
        d = decide(pull, records, kw.pop("ids", IDS), **kw)
        self.assertEqual(d.passed, passed, d)
        return d


class SelfApprovalTable(Base):
    """The six rows of the self-approval table in Deep Dive 01."""

    def test_direct(self):
        r = record(person("alice", "started"))
        self.check(False, pr(ok(ALICE)), r)
        self.check(True, pr(ok(CAROL)), r)

    def test_mid_run_steering(self):
        r = record(person("bob", "started"), person("alice", "connected"))
        self.check(False, pr(ok(ALICE)), r)
        self.check(False, pr(ok(BOB)), r)
        self.check(True, pr(ok(CAROL)), r)

    def test_scheduled_run(self):
        r = record(person("alice", "set the schedule"))
        self.check(False, pr(ok(ALICE)), r)

    def test_agent_reviewer(self):
        r = record(person("alice", "started"))
        self.check(False, pr(ok(BOT, kind="Bot")), r, ids=IDS | {"c-bot": BOT})

    def test_borrowed_name(self):
        r = record(person("alice", "started"), person("bob", "connected"))
        d = self.check(False, pr(ok(BOB)), r)
        self.assertIn("connected", d.notes[0])
        self.check(True, pr(ok(BOB), ok(CAROL)), r)

    def test_late_change(self):
        r = record(person("alice", "started"), tree="T2")
        self.check(False, pr(ok(CAROL, commit="H1"), head="H2", tree="T2"), r)
        self.check(True, pr(ok(CAROL, commit="H1"), ok(CAROL, commit="H2"), head="H2", tree="T2"), r)


class FailsClosed(Base):
    A = record(person("alice", "started"))

    def test_no_record(self):
        self.check(False, pr(ok(CAROL)))

    def test_record_for_other_code(self):
        self.check(False, pr(ok(CAROL), tree="T9"), self.A)

    def test_incomplete_record(self):
        self.check(False, pr(ok(CAROL)), record(person("alice", "started"), complete=False, problems=["gap"]))

    def test_record_names_nobody(self):
        self.check(False, pr(ok(CAROL)), record())

    def test_unmapped_contributor(self):
        d = self.check(False, pr(ok(CAROL)), record(person("mallory", "connected")))
        self.assertIn("mallory", d.reason)

    def test_unknown_approver(self):
        self.check(False, pr(ok(DAVE)), self.A)

    def test_second_record_for_same_code_adds_people(self):
        self.check(False, pr(ok(CAROL)), self.A, record(person("carol", "started")))

    def test_second_coder_account_is_the_same_person(self):
        ids = IDS | {"c-carol2": CAROL}
        self.check(False, pr(ok(CAROL)), record(person("carol2", "started")), ids=ids)

    def test_record_admin(self):
        self.check(False, pr(ok(CAROL)), self.A, record_admins={CAROL})

    def test_read_only_reviewer(self):
        self.check(False, pr(ok(CAROL, permission="read")), self.A)

    def test_withdrawn_approval(self):
        for state in ("DISMISSED", "CHANGES_REQUESTED"):
            self.check(False, pr(ok(CAROL), ok(CAROL, state=state)), self.A)

    def test_comment_does_not_withdraw_approval(self):
        self.check(True, pr(ok(CAROL), ok(CAROL, state="COMMENTED")), self.A)

    def test_no_reviews(self):
        self.check(False, pr(), self.A)

    def test_identity_map_rejects_duplicates_and_names(self):
        row = {"coder_id": "c-a", "github_id": 1}
        for bad in ([row, row], [{"coder_id": "c-a", "github_id": "alice"}]):
            with self.assertRaises(ValueError):
                load_identities({"people": bad})


if __name__ == "__main__":
    unittest.main()
