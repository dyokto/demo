#!/usr/bin/env bash
# The agent's requests through visado, run by `make agent` (and first by
# scripts/demo.sh): docker compose run --rm --entrypoint /demo/agent.sh runner
#
# alice asks the planner for three paths. For each, the planner calls the
# coder through visado, and visado asks omega's AuthZEN PDP. This prints, per
# request, what the PDP answered (AuthZEN 1.0: a boolean `decision` and an
# optional `context`; omega puts the ids of the deciding policies in
# `context.reasons`) and what visado did with it (the status and reason code
# the planner got back). It exits non-zero if anything differs from the
# expected row.
#
# The PDP's answer is read from omega's audit log, which records the request
# and the response of every evaluation. visado does not pass the PDP's
# response on to the agent: a deny is `pdp.deny` whatever the context says.
set -euo pipefail

EDGE=${EDGE:-http://envoy:8000}
OMEGA=${OMEGA:-https://omega.omega.local}
MATERIAL=${MATERIAL:-/material}
failures=0

omega() {
  local name=$1
  shift
  curl -fsS --cacert "$MATERIAL/omega-ca.pem" \
    --cert "$MATERIAL/$name.pem" --key "$MATERIAL/$name-key.pem" "$@"
}

# alice's JWT-SVID for the planner, asked for with her certificate from the
# pki job (a demo shortcut: in a deployment she signs in through omega's OIDC
# federation).
ALICE=$(omega alice -X POST "$OMEGA/v1/svid/jwt" -H 'Content-Type: application/json' \
  -d '{"spiffe_id":"spiffe://omega.local/humans/alice","audience":["http://planner.omega.local"],"ttl_seconds":600}' |
  jq -r .token)

# Wait until the whole path answers (omega, portero, visado, laissez).
for _ in $(seq 1 90); do
  code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $ALICE" "$EDGE/github/dyokto/laissez" || true)
  [[ $code == 200 ]] && break
  sleep 1
done

# The last evaluation visado asked omega for (visado's resources are
# http_resource; portero's are route). Requests here go one at a time.
last_visado_evaluation() {
  omega runner "$OMEGA/v1/audit?limit=10000" | jq -c '
    [.items[] | select(.kind == "access.evaluate")
              | select(.payload.request.resource.type == "http_resource")] | last'
}

printf '\033[1malice -> planner -> visado -> coder; visado asks omega'"'"'s AuthZEN PDP\033[0m\n\n'
# Two sources, kept apart: what the planner received from visado, and what
# the PDP answered visado, read from omega's audit log. The planner never
# sees the PDP's context.
printf '%-28s %-30s %s\n' '' 'THE AGENT GOT' "THE PDP ANSWERED (omega's audit log)"
printf '%-28s %-30s %-9s %s\n' REQUEST 'STATUS AND CODE' DECISION CONTEXT.REASONS

# ask PATH WANT_DECISION WANT_REASONS WANT_VISADO
ask() {
  local path=$1 want_decision=$2 want_reasons=$3 want_visado=$4 body status answer decision reasons visado ok
  body=$(curl -sS -w '\n%{http_code}' -H "Authorization: Bearer $ALICE" "$EDGE$path")
  status=${body##*$'\n'}
  body=${body%$'\n'*}
  answer=$(last_visado_evaluation)
  decision=$(jq -r '.payload.response.decision' <<<"$answer")
  reasons=$(jq -r '.payload.response.context.reasons // [] | if length == 0 then "-" else join(",") end' <<<"$answer")
  if jq -e '.denied_by == "visado"' <<<"$body" >/dev/null; then
    visado="$(jq -r .coder_status <<<"$body") $(jq -r .coder.error <<<"$body")"
  else
    visado="$(jq -r .coder_status <<<"$body"), Txn-Token for $(jq -r '.coder.txn_token.sub | sub("spiffe://omega.local/humans/"; "")' <<<"$body")"
  fi
  ok=ok
  if [[ $decision != "$want_decision" || $reasons != "$want_reasons" || $visado != "$want_visado" ]]; then
    ok=FAIL
    failures=$((failures + 1))
  fi
  if [[ $ok == ok ]]; then color='\033[32m'; else color='\033[31m'; fi
  printf "%-28s %-30s ${color}%-9s\033[0m %s\n" "GET $path" "$visado" "$decision" "$reasons"
  if [[ $ok != ok ]]; then
    printf '   \033[31mFAIL\033[0m want %s / %s / %s (edge answered %s)\n' \
      "$want_decision" "$want_reasons" "$want_visado" "$status"
  fi
}

ask /github/dyokto/laissez true planner-may-ask-coder-for-the-laissez-repo "200, Txn-Token for alice"
ask /github/dyokto/omega false - "403 pdp.deny"
ask /admin false no-agent-may-ask-the-coder-for-admin "403 pdp.deny"

if ((failures > 0)); then
  printf '\n%s row(s) did not come out as expected\n' "$failures"
  exit 1
fi
