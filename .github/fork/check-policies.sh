#!/bin/bash
# Checks that the policies that allow everything name every request of the agent.
# The agent refuses a request that its policy does not name.
set -euo pipefail
cd "$(dirname "$0")/../.."

requests=$(sed -n '/^service AgentService/,/^}/s/^[[:space:]]*rpc [A-Za-z]*(\([A-Za-z]*\)).*/\1/p' \
  src/libs/protocols/protos/agent.proto | sort -u)
[ "$(wc -l <<<"$requests")" -gt 40 ] || { echo "cannot read the requests of agent.proto"; exit 1; }

failed=0
for policy in src/kata-opa/allow-all.rego src/kata-opa/allow-all-except-exec-process.rego; do
  for request in $requests; do
    grep -qE "^default $request := (true|false)$" "$policy" || { echo "$policy does not name $request"; failed=1; }
  done
done
exit $failed
