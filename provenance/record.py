"""Turn the event log of one stopped workspace into a signed run record.

A workspace keeps its disk across restarts, so everyone who touched it since it
was created counts, not only people in the latest session.
"""
import argparse, json, os, subprocess, time

from . import log as eventlog
from .coder import Coder

TESTED_CODER = "v2.40.4"
NAMESPACE = "run-record"
AUTOMATIC = {"autostart", "autostop", "dormancy", "autodelete"}   # every other reason means a person did it
POWERFUL = {"owner", "template-admin", "organization-admin", "organization-template-admin", "user-admin", "organization-user-admin"}


def collect(events, workspace, builds, template_people, now):
    """Pure function. Returns (people, problems).

    builds: [{id, transition, reason, user:{id,name}, status}] from Coder, newest first.
    """
    people, problems = {}, []

    def add(user, role):
        p = people.setdefault(user["id"], {"coder_id": user["id"], "name": user["name"], "roles": set()})
        p["roles"].add(role)

    results = {e["of"]: e for e in events if e["type"] == "result"}

    def refused(e):   # unknown outcome counts as success
        return 400 <= results.get(e["seq"], {}).get("status", 0) < 500

    start = next((e["seq"] for e in events if e["type"] == "create"
                  and results.get(e["seq"], {}).get("workspace") == workspace), None)
    if start is None:
        return [], ["the recorder did not see this workspace being created"]

    # Coverage: the recorder must have run without a break since then.
    launch = max((e for e in events[:start + 1] if e["type"] == "recorder-start"), key=lambda e: e["seq"], default=None)
    if launch is None:
        return [], ["the log has no recorder start"]
    limit = launch["heartbeat"] * 3
    since = events[start:]
    times = [e["time"] for e in since] + [now]
    if any(e["type"] == "recorder-start" for e in since):
        problems.append("the recorder restarted during the run")
    if any(b - a > limit for a, b in zip(times, times[1:])):
        problems.append("the recorder was down during the run")
    if any(b < a - 1 for a, b in zip(times, times[1:])):
        problems.append("the clock went backwards during the run")
    if any(r.get("unreadable") for r in results.values() if r["seq"] >= start):
        problems.append("a build result could not be read")

    seen, scheduled = {}, False
    for e in since:
        mine = e.get("workspace") == workspace or results.get(e["seq"], {}).get("workspace") == workspace
        if not mine or refused(e):
            continue
        if e["type"] in ("create", "build"):
            seen[results.get(e["seq"], {}).get("build")] = e["user"]["id"]
        elif e["type"] == "connect":
            add(e["user"], "connected")
        elif e["type"] == "schedule":
            scheduled = True
            add(e["user"], "set the schedule")

    # Coder's own list of builds must agree with the log.
    for b in builds:
        if b["reason"] not in AUTOMATIC:
            if seen.get(b["id"]) != b["user"]["id"]:
                problems.append(f"build {b['id']} is not in the log under {b['user']['name']}")
            if b["transition"] == "start":
                add(b["user"], "started")
        elif b["transition"] == "start":
            add(b["user"], "owns the scheduled run")
            if not scheduled:
                problems.append(f"build {b['id']} started automatically, but nobody is recorded as scheduling it")
    if not builds or builds[0]["transition"] != "stop" or builds[0]["status"] != "succeeded":
        problems.append("the workspace is not stopped")

    for user, role in template_people:
        add(user, role)
    for e in events:
        if e["type"] == "template" and not refused(e):
            add(e["user"], "changed a template")
    out = [{**p, "roles": sorted(p["roles"])} for p in sorted(people.values(), key=lambda p: p["name"])]
    return out, problems


def get_builds(coder, workspace):
    out, offset = [], 0
    while True:
        page = coder.must(f"/workspaces/{workspace}/builds?limit=100&offset={offset}")
        out += page
        offset += 100
        if len(page) < 100:
            return sorted(out, key=lambda b: -b["build_number"])


def get_template_people(coder, versions):
    out = []
    for v in versions:
        by = coder.must(f"/templateversions/{v}")["created_by"]
        out.append(({"id": by["id"], "name": by["username"]}, "wrote the template"))
    users, offset = [], 0
    while page := coder.must(f"/users?limit=100&offset={offset}")["users"]:
        users += page
        offset += 100
    roles = {u["id"]: {r["name"] for r in u["roles"]} for u in users}
    for org in coder.must("/organizations"):
        for m in coder.must(f"/organizations/{org['id']}/members"):
            roles.setdefault(m["user_id"], set()).update(r["name"] for r in m["roles"])
    names = {u["id"]: u["username"] for u in users}
    out += [({"id": i, "name": names.get(i, i)}, "can change templates or accounts") for i, r in roles.items() if r & POWERFUL]
    return out


def seal(coder, log_path, workspace, disk, repo, key, out, read_commit):
    summary = lambda bs: [{"id": b["id"], "transition": b["transition"], "reason": b["reason"], "status": b["job"]["status"],
                           "user": {"id": b["initiator_id"], "name": b["initiator_name"]}} for b in bs]
    os.makedirs(out, exist_ok=True)
    before = get_builds(coder, workspace)
    if not before or before[0]["transition"] != "stop":
        raise RuntimeError("stop the workspace before sealing it")
    bundle = os.path.join(out, f"{before[0]['id']}.bundle")
    code = read_commit(disk, repo, bundle)
    versions = sorted({b["template_version_id"] for b in before})
    people_with_power = get_template_people(coder, versions)
    after = get_builds(coder, workspace)
    events = eventlog.read(log_path)
    people, problems = collect(events, workspace, summary(after), people_with_power, time.time())
    if [b["id"] for b in before] != [b["id"] for b in after]:
        problems.append("the workspace changed while it was being sealed")
    version = coder.must("/buildinfo")["version"].split("+")[0]
    if version != TESTED_CODER:
        problems.append(f"the recorder's route list was checked against Coder {TESTED_CODER}, not {version}")
    record = {"format": 1, "workspace": workspace, "last_build": after[0]["id"], "template_versions": versions, **code,
              "people": people, "complete": not problems, "problems": problems,
              "log": {"events": len(events), "head": events[-1]["hash"]}, "sealed_at": int(time.time())}
    path = os.path.join(out, f"{after[0]['id']}.json")
    with open(path, "w") as f:
        json.dump(record, f, indent=2, sort_keys=True)
        f.write("\n")
    if os.path.exists(path + ".sig"):
        os.remove(path + ".sig")
    subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", key, "-n", NAMESPACE, path], check=True, capture_output=True)
    return path, record


def verify_all(folder, allowed_signers):
    """Return every record in a folder. One bad signature fails the lot."""
    records = []
    for name in sorted(os.listdir(folder)):
        if not name.endswith(".json"):
            continue
        path = os.path.join(folder, name)
        with open(path, "rb") as f:
            data = f.read()
        r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", allowed_signers, "-I", "sealer", "-n", NAMESPACE, "-s", path + ".sig"],
                           input=data, capture_output=True)
        if r.returncode:
            raise ValueError(f"{name} does not have a valid signature")
        records.append(json.loads(data))
    return records


def main():
    from .disk import read_commit
    p = argparse.ArgumentParser(description="Seal the run record of a stopped workspace")
    for name in ("sock", "token-file", "log", "workspace", "disk", "key", "out"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--repo", default="/home/dev/repo")
    a = p.parse_args()
    with open(a.token_file) as f:
        coder = Coder(a.sock, f.read().strip())
    path, record = seal(coder, a.log, a.workspace, a.disk, a.repo, a.key, a.out, read_commit)
    print(path)


if __name__ == "__main__":
    main()
