#!/bin/bash
# Stands in for a coding agent: clone the project and commit a change.
set -eu
[ -d ~/repo/.git ] && { echo "RESULT done=again"; exit 0; }
git clone -q /opt/base.bundle ~/repo -b main; cd ~/repo; git switch -qc agent-work
echo "agent change in $(hostname) at $(date +%s%N)" > agent.txt; git add agent.txt; git commit -qm "Agent work"
sync; echo "RESULT done=1"
