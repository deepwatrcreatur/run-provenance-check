#!/usr/bin/env bash
# The whole flow, with real Coder workspaces and a fake GitHub. See ../README.md.
. "$(cd "$(dirname "$0")" && pwd)/up.sh"
FAILED=0
expect() { if [ "$2" = "$3" ]; then echo "  ok    $1: $3"; else echo "  WRONG $1: expected $2, got $3"; FAILED=1; fi; }

git clone -q --bare base github.git
python3 "$ROOT/tests/fake_github.py" github.git 37083 & echo $! > run/github.pid; sleep 1
APP='run-provenance[bot]'; GH=http://127.0.0.1:37083
gh_() { curl -s -o gh.out -w '%{http_code}' -X"$2" -H "Authorization: Bearer $1" -d "${4:-{\}}" "$GH/repos/lab/demo$3"; }
open_pr() { git --git-dir github.git fetch -q "$LAB/$1" "refs/heads/run:refs/heads/$2"; gh_ "$APP" POST /pulls "{\"head\":\"$2\"}" >/dev/null; }
approve() { gh_ "$1" POST "/pulls/$2/reviews" '{"event":"APPROVED"}' >/dev/null; }
check() { CHECK_TOKEN="$APP" python3 -m provenance.check --repo lab/demo --api $GH --pull "$1" --records "${2:-records}" --signers allowed-signers --identities identities.json > check.out
  sed 's/^/        /' check.out >&2; head -1 check.out; }
merge() { gh_ alice PUT "/pulls/$1/merge"; }
sealed() { seal "$@" | tail -1; }
people() { python3 -c "import json,sys; print(' '.join(p['name'] for p in json.load(open(sys.argv[1]))['people']))" "$1"; }
uid() { api admin "users/$1" | j "['id']"; }
python3 - "$(uid admin)" "$(uid alice)" "$(uid bob)" "$(uid carol)" > identities.json <<'P'
import json, sys
print(json.dumps({"record_admins": [], "people": [{"coder_id": c, "github_id": g} for c, g in zip(sys.argv[1:], [None, 101, 102, 103])]}))
P
new() { c alice create "$1" --template demo --yes --no-wait >"create-$1.log" 2>&1; ready "$1"; }

echo "== Can Coder be reached around the recorder?"
expect "Coder's own port from the host" closed "$(timeout 3 bash -c '</dev/tcp/127.0.0.1/37080' 2>/dev/null && echo open || echo closed)"
new one
expect "Bob before Alice shares" failed "$(in_ws bob one true >/dev/null 2>&1 && echo connected || echo failed)"
c alice sharing add one --user bob:use >/dev/null 2>&1
P=/api/v2/workspaceagents/$(agent one)/pty
expect "Coder Desktop tunnel" 403 "$(curl -s -o /dev/null -w '%{http_code}' -H "Coder-Session-Token: $(cat bob.tok)" http://127.0.0.1:37081/api/v2/tailnet)"
expect "web app address" 403 "$(curl -s -o /dev/null -w '%{http_code}' -H "Coder-Session-Token: $(cat bob.tok)" http://127.0.0.1:37081/@alice/one/apps/x/)"

echo "== Pull request 1: Bob edits in Alice's workspace"
node "$HERE/pty.mjs" "$(cat bob.tok)" "$(agent one)" "bash -c 'cd repo; echo terminal > bob1.txt; git add .; git commit -qm one; sync; sleep 1'" >/dev/null
in_ws bob one 'cd repo; echo ssh > bob2.txt; git add .; git commit -qm two; sync'
expect "Git author of Bob's commits" "alice alice" "$(in_ws bob one 'cd repo; git log -2 --format=%an' | xargs)"
expect "how the recorder saw Bob" "bob:coordinate bob:pty" "$(python3 -c "
import json; print(*sorted({e['user']['name']+':'+e['via'] for e in map(json.loads,open('events.log')) if e['type']=='connect' and e['user']['name']=='bob'}))")"
INSIDE=$(in_ws alice one 'cd repo; git rev-parse HEAD^{tree}')
# Someone with Bob's token inside another VM still goes through the recorder.
new two; c alice sharing add two --user carol:use >/dev/null 2>&1
BEFORE=$(grep -c '"type": "connect"' events.log)
in_ws alice two "curl -s -o /dev/null -H 'Coder-Session-Token: $(cat bob.tok)' http://10.0.2.100:37080$P" || true
expect "Bob's token used from inside a VM is logged (plus the SSH)" 2 "$(( $(grep -c '"type": "connect"' events.log) - BEFORE ))"
c alice stop one --yes >/dev/null 2>&1; R1=$(sealed one)
expect "people in the record" "admin alice bob" "$(people "$R1")"
expect "code read from the disk matches the workspace" "$INSIDE" "$(j "['tree']" < "$R1")"
open_pr "${R1%.json}.bundle" pr1; approve bob 1
expect "Bob approves" FAIL "$(check 1)"; expect "merge" 405 "$(merge 1)"

echo "== Pull request 2: only Alice and Carol"
in_ws carol two 'cd repo; echo carol > carol.txt; git add .; git commit -qm carol; sync'
c alice stop two --yes >/dev/null 2>&1; R2=$(sealed two)
expect "people in the record" "admin alice carol" "$(people "$R2")"
open_pr "${R2%.json}.bundle" pr2; approve carol 2
expect "Carol approves" FAIL "$(check 2)"; expect "merge" 405 "$(merge 2)"
approve bob 2; expect "Bob approves" PASS "$(check 2)"; expect "merge" 200 "$(merge 2)"

echo "== Trying to cheat on pull request 1"
expect "Bob posts his own passing check" 403 "$(gh_ bob POST /check-runs "{\"name\":\"independent-approval\",\"head_sha\":\"$(git --git-dir github.git rev-parse pr1)\",\"conclusion\":\"success\"}")"
approve "$APP" 1; expect "the bot approves" FAIL "$(check 1)"
approve eve 1; expect "a stranger approves" FAIL "$(check 1)"
cp -r records forged; python3 - "forged/$(basename "$R1")" <<'P'
import json, sys
d = json.load(open(sys.argv[1])); d["people"] = [p for p in d["people"] if p["name"] != "bob"]; json.dump(d, open(sys.argv[1], "w"))
P
expect "Bob removed from the record" FAIL "$(check 1 forged)"
mkdir none; expect "record deleted" FAIL "$(check 1 none)"
grep -v '"via": "pty"' events.log > cut.log
expect "Bob removed from the log" refused "$(python3 -m provenance.record --sock run/coder.sock --token-file admin.tok --log cut.log --workspace "$(ws one | j "['id']")" --disk "vms/$(ws one | j "['id']")/disk.qcow2" --key seal-key --out cut >/dev/null 2>cut.err && echo sealed || (grep -q 'chain is broken' cut.err && echo refused || echo other))"
approve carol 1; expect "Carol approves" PASS "$(check 1)"
OLD=$(git --git-dir github.git rev-parse pr1)
git clone -q -b pr1 github.git late; git -C late -c user.name=alice -c user.email=a@test.invalid commit -q --allow-empty -m same; echo x > late/x; git -C late add x; git -C late -c user.name=alice -c user.email=a@test.invalid commit -qm late; git -C late push -q origin pr1
expect "late push after Carol's approval" FAIL "$(check 1)"; expect "merge" 405 "$(merge 1)"
git --git-dir github.git update-ref refs/heads/pr1 "$OLD"; expect "late push removed" PASS "$(check 1)"; expect "merge" 200 "$(merge 1)"

echo "== Recorder goes down during a run"
new three; stop_pid run/recorder.pid
expect "Coder while the recorder is down" unreachable "$(curl -s -m 3 http://127.0.0.1:37081/healthz >/dev/null && echo reachable || echo unreachable)"
start_recorder; sleep 2; c alice stop three --yes >/dev/null 2>&1; R3=$(sealed three)
expect "record marked complete" False "$(j "['complete']" < "$R3")"
open_pr "${R3%.json}.bundle" pr3; approve carol 3; expect "Carol approves" FAIL "$(check 3)"

[ $FAILED = 0 ] && echo "ALL AS EXPECTED" || { echo "SOME RESULTS WERE WRONG"; exit 1; }
