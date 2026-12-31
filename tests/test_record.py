import unittest
from provenance.record import collect

ALICE, BOB, ADMIN = ({"id": "c-" + n, "name": n} for n in ("alice", "bob", "admin"))


class Collect(unittest.TestCase):
    def setUp(self):
        self.t, self.log = 0, []
        self.add("recorder-start", heartbeat=2)
        self.done(self.add("create", user=ALICE), 201, workspace="W", build="B1")
        self.builds = [self.build("B1", "start", ALICE)]

    def add(self, type, **kw):
        self.t += 1
        self.log.append({"seq": len(self.log), "time": self.t, "type": type, **kw})
        return self.log[-1]

    def done(self, e, status, **kw):
        self.add("result", of=e["seq"], status=status, **kw)

    def build(self, id, transition, user, reason="cli", status="succeeded"):
        return {"id": id, "transition": transition, "reason": reason, "status": status, "user": user}

    def change(self, id, transition, user, **kw):
        self.done(self.add("build", workspace="W", user=user), 201, build=id)
        self.builds.insert(0, self.build(id, transition, user, **kw))

    def result(self, stop=True, now=None, people=()):
        if stop:
            self.change("BZ", "stop", ALICE)
        out, problems = collect(self.log, "W", self.builds, people, now or self.t + 1)
        return {p["name"]: p["roles"] for p in out}, problems

    def test_clean_run(self):
        self.assertEqual(self.result(), ({"alice": ["started"]}, []))

    def test_connection_counts_even_from_an_earlier_session(self):
        self.done(self.add("connect", workspace="W", user=BOB), 101)
        self.change("B2", "stop", ALICE)
        self.change("B3", "start", ALICE)
        self.assertEqual(self.result(), ({"alice": ["started"], "bob": ["connected"]}, []))

    def test_refused_connection_does_not_count_but_unknown_outcome_does(self):
        self.done(self.add("connect", workspace="W", user=BOB), 404)
        self.assertNotIn("bob", self.result()[0])
        self.add("connect", workspace="W", user=BOB)
        self.assertIn("bob", self.result(stop=False)[0])

    def test_other_workspace_does_not_count(self):
        self.done(self.add("connect", workspace="X", user=BOB), 101)
        self.assertNotIn("bob", self.result()[0])

    def test_scheduled_run(self):
        self.done(self.add("schedule", workspace="W", user=BOB), 204)
        self.builds.insert(0, self.build("B2", "start", ALICE, reason="autostart"))
        self.assertEqual(self.result(), ({"alice": ["owns the scheduled run", "started"], "bob": ["set the schedule"]}, []))

    def test_schedule_nobody_recorded(self):
        self.builds.insert(0, self.build("B2", "start", ALICE, reason="autostart"))
        self.assertTrue(self.result()[1])

    def test_template_people(self):
        self.done(self.add("template", user=BOB), 201)
        people, _ = self.result(people=[(ADMIN, "wrote the template")])
        self.assertEqual((people["admin"], people["bob"]), (["wrote the template"], ["changed a template"]))

    def test_problems(self):
        def unseen_build(): self.builds.insert(0, self.build("B9", "start", BOB))
        def wrong_person(): self.change("B9", "start", BOB); self.builds[0]["user"] = ALICE
        def restart(): self.add("recorder-start", heartbeat=2)
        def gap(): self.t += 60
        def clock(): self.t -= 3
        def unreadable(): self.done(self.add("build", workspace="W", user=BOB), 201, unreadable=True)
        for f in (unseen_build, wrong_person, restart, gap, clock, unreadable):
            with self.subTest(f.__name__):
                self.setUp()
                f()
                self.assertTrue(self.result()[1])

    def test_not_stopped_or_recorder_down_now(self):
        self.assertTrue(self.result(stop=False)[1])
        self.assertTrue(self.result(now=self.t + 60)[1])

    def test_creation_not_seen(self):
        self.assertEqual(collect(self.log[:1], "W", self.builds, (), 2)[0], [])


if __name__ == "__main__":
    unittest.main()
