#!/usr/bin/env bash
# The demo, run by the `runner` service: docker compose run --rm runner
#
# The runner plays alice (allowed) and bob (not allowed), sends their requests
# to Envoy's edge listener, and checks the status each hop returns. Then it
# points mustbreak at omega's PDP and at the edge. It exits non-zero if any
# check does not come out as expected.
set -euo pipefail

EDGE=${EDGE:-http://envoy:8000}
OMEGA=${OMEGA:-http://omega:8080}
AUD=http://planner.omega.local
failures=0

bold() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
note() { printf '   %s\n' "$*"; }

# expect STATUS DESCRIPTION CURL_ARGS... : run curl, compare the status, print
# the body (pretty if JSON) to stdout.
expect() {
  local want=$1 desc=$2 body status
  shift 2
  body=$(mktemp)
  status=$(curl -sS -o "$body" -w '%{http_code}' "$@")
  if [[ $status == "$want" ]]; then
    printf '   \033[32mok\033[0m   %s -> %s\n' "$desc" "$status"
  else
    printf '   \033[31mFAIL\033[0m %s -> %s (want %s)\n' "$desc" "$status" "$want"
    failures=$((failures + 1))
  fi
  LAST_BODY=$(cat "$body")
  rm -f "$body"
}

# check DESCRIPTION JQ_FILTER : the last body must satisfy the filter.
check() {
  if jq -e "$2" <<<"$LAST_BODY" >/dev/null 2>&1; then
    printf '   \033[32mok\033[0m   %s\n' "$1"
  else
    printf '   \033[31mFAIL\033[0m %s\n' "$1"
    failures=$((failures + 1))
  fi
}

show() { jq "$@" <<<"$LAST_BODY" 2>/dev/null | sed 's/^/      /' || printf '      %s\n' "$LAST_BODY"; }

# jwt_svid ID AUDIENCE: a JWT-SVID for a person.
#
# Shortcut, for this demo only: the runner asks omega's control plane
# directly, which omega allows because it runs without --require-auth. In a
# deployment people sign in through omega's OIDC federation.
jwt_svid() {
  curl -fsS -X POST "$OMEGA/v1/svid/jwt" -H 'Content-Type: application/json' \
    -d "{\"spiffe_id\":\"$1\",\"audience\":[\"$2\"],\"ttl_seconds\":600}" | jq -r .token
}

ALICE=$(jwt_svid spiffe://omega.local/humans/alice "$AUD")
BOB=$(jwt_svid spiffe://omega.local/humans/bob "$AUD")

bold "waiting for the whole path to answer"
for _ in $(seq 1 90); do
  code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $ALICE" "$EDGE/github/dyokto/laissez" || true)
  [[ $code == 200 ]] && break
  sleep 1
done
note "alice and bob hold JWT-SVIDs from omega (aud $AUD); the path answers $code"

bold "1. portero at the edge: who is asking?"
expect 401 "no token" "$EDGE/github/dyokto/laissez"
show -c .
expect 403 "bob (omega's PDP has no policy for him)" -H "Authorization: Bearer $BOB" "$EDGE/github/dyokto/laissez"
show -c .

bold "2. the whole path: alice -> portero -> planner -> visado -> coder -> laissez -> GitHub"
expect 200 "alice asks the planner about dyokto/laissez" -H "Authorization: Bearer $ALICE" "$EDGE/github/dyokto/laissez"
show '{
  "portero let in": .planner.asked_by,
  "planner acts as": .planner.spiffe_id,
  "visado vouched for (Txn-Token)": {agent: .coder.txn_token.tctx.agent, sub: .coder.txn_token.sub, chain: .coder.txn_token.tctx.chain.profile, scope: .coder.txn_token.scope, txn: .coder.txn_token.txn},
  "credential GitHub saw": .coder.github.authorization_seen_by_gh
}'
check "visado verified the planner acting for alice (RFC 8693 act, DPoP-bound)" \
  '.coder.txn_token.sub == "spiffe://omega.local/humans/alice" and .coder.txn_token.tctx.agent == "spiffe://omega.local/agents/planner" and .coder.txn_token.tctx.chain.profile == "rfc8693-act" and .coder.txn_token.tctx.auth_method == "oauth-dpop"'
note "the coder holds no GitHub credential; laissez minted that token for the coder's SVID"

bold "3. visado between agents: may the planner ask for this?"
expect 403 "alice asks for /admin: portero allows alice, omega denies the planner at visado" \
  -H "Authorization: Bearer $ALICE" "$EDGE/admin"
show -c '{denied_by, coder}'
expect 403 "alice asks about dyokto/omega: no policy lets the planner ask the coder for it" \
  -H "Authorization: Bearer $ALICE" "$EDGE/github/dyokto/omega"
show -c '{denied_by, coder}'

bold "4. laissez at the egress: may the coder go there?"
expect 403 "alice asks for example.com: visado allows it, laissez refuses the CONNECT" \
  -H "Authorization: Bearer $ALICE" "$EDGE/web/example.com"
show -c '{denied_by: .coder.denied_by, error: .coder.error}'

bold "5. omega's audit log: both PEPs' questions, one hash chain"
# portero asks about route::..., visado about http_resource::..., so the
# resource type says which PEP asked.
curl -fsS "$OMEGA/v1/audit?limit=10000" | jq -r '
  [.items[] | select(.kind == "access.evaluate")] | .[-6:][] |
  .payload.request as $r |
  [(if $r.resource.type == "route" then "portero" else "visado " end),
   (if .decision == "allow" then "allow" else "deny " end),
   "\($r.subject.type)::\($r.subject.id)",
   $r.action.name,
   "\($r.resource.type)::\($r.resource.id)"] | join("  ")' | sed 's/^/      /'
verify=$(curl -fsS "$OMEGA/v1/audit/verify")
if [[ $(jq -r .valid <<<"$verify") == true ]]; then
  note "chain verified: $(jq -r .count <<<"$verify") entries, head $(jq -r '.head_hash[0:16]' <<<"$verify")"
else
  note "audit chain did not verify: $verify"
  failures=$((failures + 1))
fi

bold "6. mustbreak: send what the specs forbid"
work=$(mktemp -d)
cat >"$work/pdp.yaml" <<EOF
pdp:
  url: $OMEGA
  subject: { type: Spiffe, id: "spiffe://omega.local/humans/alice" }
  resource: { type: route, id: "/github/{owner}/{repo}" }
  action: { name: GET }
EOF
OTHER=$(jwt_svid spiffe://omega.local/humans/alice https://mustbreak.invalid/other)
cat >"$work/rs.yaml" <<EOF
resource: $EDGE/github/dyokto/laissez
rs:
  request: get
  tokens: { valid: "$ALICE", other_resource: "$OTHER" }
EOF
note "omega's PDP (AuthZEN 1.0):"
if mustbreak pdp --profile "$work/pdp.yaml" --fail-on must; then :; else failures=$((failures + 1)); fi
note "the edge, Envoy + portero (bearer tokens):"
if mustbreak rs --resource "$EDGE/github/dyokto/laissez" --profile "$work/rs.yaml" \
  --case MB-03,MB-18 --fail-on must; then :; else failures=$((failures + 1)); fi

bold "result"
if ((failures > 0)); then
  note "$failures check(s) did not come out as expected"
  exit 1
fi
note "every check came out as expected"
