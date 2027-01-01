#!/usr/bin/env bash
# Produce two sealed runs for a real GitHub test. Needs the same variables as
# up.sh, plus OUT (an empty directory to keep) and BOB_GITHUB_ID (a number).
: "${OUT:?}" "${BOB_GITHUB_ID:?}"
. "$(cd "$(dirname "$0")" && pwd)/up.sh"
mkdir -p "$OUT"; [ -z "$(ls -A "$OUT")" ] || { echo "OUT is not empty"; exit 1; }
uid() { api admin "users/$1" | j "['id']"; }
new() { c alice create "$1" --template demo --yes --no-wait >"create-$1.log" 2>&1; ready "$1"; c alice sharing add "$1" --user "$2:use" >/dev/null 2>&1; }
new one bob; in_ws bob one 'cd repo; echo "edited by Bob in the workspace Alice owns" > notes.txt; git add .; git commit -qm "Add notes"; sync'
new two carol; in_ws carol two 'cd repo; echo "edited by Carol in the workspace Alice owns" > notes.txt; git add .; git commit -qm "Add notes"; sync'
mkdir "$OUT/records"; n=1
for w in one two; do c alice stop $w --yes >/dev/null 2>&1; r=$(seal $w "$OUT/records" | tail -1); mv "${r%.json}.bundle" "$OUT/run-$n.bundle"; n=$((n+1))
  python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print('complete' if d['complete'] else d['problems'], d['tree'], [(p['name'],p['roles']) for p in d['people']])" "$r"; done
cp base.bundle allowed-signers "$OUT/"
python3 - "$BOB_GITHUB_ID" "$(uid bob)" "$(uid admin)" "$(uid alice)" "$(uid carol)" > "$OUT/identities.json" <<'P'
import json, sys
github, bob, *others = sys.argv[1:]
print(json.dumps({"record_admins": [], "people": [{"coder_id": bob, "github_id": int(github)}] + [{"coder_id": o, "github_id": None} for o in others]}, indent=2))
P
