#!/usr/bin/env bash
# Start the lab: Coder in a private network, reachable only through the recorder.
# Source this file. Needs LAB (an empty directory), CODER_BIN and UBUNTU_IMG.
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd); ROOT=$(dirname "$HERE")
: "${LAB:?}" "${CODER_BIN:?}" "${UBUNTU_IMG:?}"
for t in terraform qemu-system-x86_64 qemu-img genisoimage nc initdb pg_ctl createdb node python3 curl git unshare ip debugfs e2fsck sfdisk ssh-keygen; do
  command -v $t >/dev/null || { echo "missing: $t"; exit 1; }; done
mkdir -p "$LAB"; LAB=$(cd "$LAB" && pwd); [ -z "$(ls -A "$LAB")" ] || { echo "LAB is not empty"; exit 1; }
umask 077; cd "$LAB"; mkdir home run records mirror tf; export PYTHONPATH="$ROOT"
cp "$CODER_BIN" coder; ln -s "$(realpath "$UBUNTU_IMG")" ubuntu.img
A=http://127.0.0.1:37081/api/v2; PW="T9!$(head -c 18 /dev/urandom | base64 | tr -d '/+=')"
stop_pid() { [ -f "$1" ] || return 0; local p; p=$(cat "$1"); kill "$p" 2>/dev/null || return 0
  for _ in $(seq 40); do kill -0 "$p" 2>/dev/null || return 0; sleep 0.5; done; kill -9 "$p" 2>/dev/null || true; }
cleanup() { stop_pid "$LAB/run/recorder.pid"; stop_pid "$LAB/run/coder.pid"; stop_pid "$LAB/run/bridge.pid"; stop_pid "$LAB/run/github.pid"
  for p in "$LAB"/vms/*/qemu.pid; do stop_pid "$p"; done; pg_ctl -D "$LAB/pg" -m fast stop >/dev/null 2>&1 || true; }
trap cleanup EXIT

# Provider downloads happen here, because Coder itself will have no internet.
cp "$HERE/template/main.tf" tf/; terraform -chdir=tf providers mirror "$LAB/mirror" >mirror.log
printf 'provider_installation {\n  filesystem_mirror { path = "%s/mirror" }\n}\n' "$LAB" > terraform.rc

# Set BASE_REPO to start from an existing repository's main branch.
if [ -n "${BASE_REPO:-}" ]; then git clone -q -b main "$BASE_REPO" base; else
  git init -q -b main base; git -C base config user.name lab; git -C base config user.email lab@test.invalid
  echo "Test repository for an approval-check prototype. Contains no real code." > base/README.md
  git -C base add .; git -C base commit -qm "Base"; fi
git -C base bundle create -q "$LAB/base.bundle" main
ssh-keygen -q -t ed25519 -N '' -C sealer -f seal-key; echo "sealer $(cut -d' ' -f1,2 seal-key.pub)" > allowed-signers

initdb -D pg -U coder -A trust >/dev/null
pg_ctl -D pg -o "-c listen_addresses='' -k $LAB/run" -l pg.log -w start >/dev/null
createdb -h "$LAB/run" -U coder coder
start_recorder() { (cd "$LAB"; exec python3 -m provenance.recorder --tcp 127.0.0.1:37081 --unix run/workspaces.sock --upstream run/coder.sock \
  --token-file admin.tok --log events.log --host 10.0.2.100:37080 --heartbeat 2 >>recorder.log 2>&1) & echo $! > run/recorder.pid; }
env -i HOME="$LAB/home" PATH="$PATH" TF_CLI_CONFIG_FILE="$LAB/terraform.rc" PYTHONPATH="$ROOT" LAB="$LAB" \
  CODER_HTTP_ADDRESS=127.0.0.1:37080 CODER_ACCESS_URL=http://10.0.2.100:37080 CODER_PG_CONNECTION_URL="postgres://coder@/coder?host=$LAB/run&sslmode=disable" \
  CODER_TELEMETRY_ENABLE=false CODER_UPDATE_CHECK=false CODER_DERP_SERVER_STUN_ADDRESSES=disable CODER_CACHE_DIRECTORY="$LAB/home/cache" \
  unshare -Un --map-current-user --keep-caps bash -c 'ip link set lo up
    # A dead-end interface: without one, Coder believes it is offline and web terminals hang.
    ip link add dead0 type veth peer name dead1; ip addr add 192.0.2.2/24 dev dead0; ip link set dead0 up; ip link set dead1 up; ip route add default via 192.0.2.1; cd "$LAB"
    python3 -m provenance.bridge run/coder.sock 37080 >bridge.log 2>&1 & echo $! > run/bridge.pid
    echo $$ > run/coder.pid; exec ./coder server >server.log 2>&1' &
for _ in $(seq 60); do [ -S run/coder.sock ] && curl -sf --unix-socket run/coder.sock http://x/healthz >/dev/null && break; sleep 1; done
start_recorder; for _ in $(seq 20); do curl -sf http://127.0.0.1:37081/healthz >/dev/null && break; sleep 0.5; done

j() { python3 -c "import json,sys; d=json.load(sys.stdin); print(d$1)"; }
api() { curl -s -H "Coder-Session-Token: $(cat "$LAB/$1.tok")" "${@:3}" "$A/$2"; }
login() { curl -s -XPOST $A/users/login -d "{\"email\":\"$1@test.invalid\",\"password\":\"$PW\"}" | j "['session_token']" > "$1.tok"; }
c() { env HOME="$LAB/home" CODER_URL=http://127.0.0.1:37081 CODER_SESSION_TOKEN="$(cat "$LAB/$1.tok")" "$LAB/coder" "${@:2}"; }
ws() { api alice "users/alice/workspace/$1"; }
agent() { ws "$1" | python3 -c "import json,sys; d=json.load(sys.stdin); print(next((a['id'] for r in (d.get('latest_build') or {}).get('resources') or [] for a in r.get('agents') or []),''))"; }
ready() { local a; for _ in $(seq 60); do a=$(agent "$1"); [ -n "$a" ] && api alice "workspaceagents/$a/logs" | grep -q 'RESULT done' && return 0; sleep 2; done; echo "$1 never became ready"; return 1; }
in_ws() { c "$1" ssh --wait=no "alice/$2" -- "$3"; }
seal() { local id; id=$(ws "$1" | j "['id']"); python3 -m provenance.record --sock run/coder.sock --token-file admin.tok --log events.log --workspace "$id" \
  --disk "vms/$id/disk.qcow2" --key seal-key --out "${2:-records}"; }

curl -s -XPOST $A/users/first -d "{\"email\":\"admin@test.invalid\",\"username\":\"admin\",\"password\":\"$PW\",\"trial\":false}" >/dev/null
login admin; ORG=$(api admin users/me | j "['organization_ids'][0]")
for u in alice bob carol; do api admin users -XPOST -d "{\"email\":\"$u@test.invalid\",\"username\":\"$u\",\"password\":\"$PW\",\"login_type\":\"password\",\"organization_ids\":[\"$ORG\"]}" >/dev/null; login $u; done
c admin templates push demo -d "$HERE/template" --variable "lab=$LAB" --yes >push.log 2>&1 || { tail -15 push.log; exit 1; }
echo "lab is up"
