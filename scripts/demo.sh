#!/usr/bin/env bash
# The demo, run by the `runner` service: docker compose run --rm runner
#
# The runner plays alice (allowed) and bob (not allowed), sends their requests
# to Envoy's edge listener, and checks the status each hop returns and what
# omega recorded. Then it checks omega's bundle endpoint and points mustbreak
# at omega's PDP and at the edge. It exits non-zero if any
# check does not come out as expected.
set -euo pipefail

EDGE=${EDGE:-http://envoy:8000}
OMEGA=${OMEGA:-https://omega.omega.local}
MATERIAL=${MATERIAL:-/material}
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

# omega NAME CURL_ARGS... : call omega over mTLS with NAME's certificate from
# the pki job. omega runs with --require-auth.
omega() {
  local name=$1
  shift
  curl -fsS --cacert "$MATERIAL/omega-ca.pem" \
    --cert "$MATERIAL/$name.pem" --key "$MATERIAL/$name-key.pem" "$@"
}

# jwt_svid PERSON AUDIENCE: a JWT-SVID for a person, asked for with the
# person's own certificate (omega issues one only for the caller's SPIFFE ID).
#
# Shortcut, for this demo only: the pki job issued that certificate. In a
# deployment people sign in through omega's OIDC federation.
jwt_svid() {
  omega "$1" -X POST "$OMEGA/v1/svid/jwt" -H 'Content-Type: application/json' \
    -d "{\"spiffe_id\":\"spiffe://omega.local/humans/$1\",\"audience\":[\"$2\"],\"ttl_seconds\":600}" | jq -r .token
}

ALICE=$(jwt_svid alice "$AUD")
BOB=$(jwt_svid bob "$AUD")

bold "0. the agent's requests through visado (make agent)"
# Waits for the whole path to answer, then prints the PDP's decision and
# visado's answer for three requests.
if /demo/agent.sh; then :; else failures=$((failures + 1)); fi
note "alice and bob hold JWT-SVIDs from omega (aud $AUD)"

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
  "GitHub answered": (if .coder.github.full_name then {repo: .coder.github.full_name, id: .coder.github.id} else {"fake GitHub saw": .coder.github.authorization_seen_by_gh} end)
}'
check "visado verified the planner acting for alice (RFC 8693 act, DPoP-bound)" \
  '.coder.txn_token.sub == "spiffe://omega.local/humans/alice" and .coder.txn_token.tctx.agent == "spiffe://omega.local/agents/planner" and .coder.txn_token.tctx.chain.profile == "rfc8693-act" and .coder.txn_token.tctx.auth_method == "oauth-dpop"'
# Real GitHub answers 401 to a token it did not issue, even for a public
# repository, so a 200 with the repository means the minted token worked.
check "GitHub answered with laissez's token (real: the repository; fake: the token echoed)" \
  '.coder.github.full_name == "dyokto/laissez" or .coder.github.authorization_seen_by_gh == "Bearer ghs_minted_by_laissez_for_coder"'
note "the coder holds no GitHub credential; laissez minted that token for the coder's SVID"

bold "3. visado between agents: may the planner ask for this?"
expect 403 "alice asks for /admin: portero allows alice, omega denies the planner at visado" \
  -H "Authorization: Bearer $ALICE" "$EDGE/admin"
show -c '{denied_by, coder}'
expect 403 "alice asks about dyokto/omega: no policy lets the planner ask the coder for it" \
  -H "Authorization: Bearer $ALICE" "$EDGE/github/dyokto/omega"
show -c '{denied_by, coder}'

bold "4. laissez at the egress: may the coder go there?"
expect 403 "alice asks for example.com: visado allows it, omega denies the coder's CONNECT at laissez" \
  -H "Authorization: Bearer $ALICE" "$EDGE/web/example.com"
show -c '{denied_by: .coder.denied_by, error: .coder.error}'
LAST_BODY=$(omega runner "$OMEGA/v1/audit?limit=10000")
check "omega's audit log has laissez's question and its deny" '
  [.items[] | select(.kind == "access.evaluate" and .payload.request.resource.type == "destination")] | last |
  .payload.request == {subject: {type: "Spiffe", id: "spiffe://omega.local/agents/coder"},
    action: {name: "CONNECT"}, resource: {type: "destination", id: "example.com:443"}} and
  .payload.response.decision == false'

bold "5. omega's token exchange: the planner's actor token works only for the planner"
# The planner's actor token is a JWT-SVID with no cnf. omega refuses it as
# an actor_token unless the mTLS caller is its sub, so a copy is no use to
# anyone without the planner's key. The runner holds every certificate in
# the material volume, so it plays both the planner and a thief.
ACTOR=$(omega planner -X POST "$OMEGA/v1/svid/jwt" -H 'Content-Type: application/json' \
  -d '{"spiffe_id":"spiffe://omega.local/agents/planner","audience":["omega-internal"],"ttl_seconds":60}' | jq -r .token)
exchange_as() {
  local name=$1 want=$2 desc=$3
  expect "$want" "$desc" --cacert "$MATERIAL/omega-ca.pem" \
    --cert "$MATERIAL/$name.pem" --key "$MATERIAL/$name-key.pem" \
    -X POST "$OMEGA/v1/token/exchange" -H 'Content-Type: application/json' \
    -d "$(jq -n --arg s "$ALICE" --arg a "$ACTOR" '{
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      subject_token: $s, subject_token_type: "urn:ietf:params:oauth:token-type:jwt",
      actor_token: $a, actor_token_type: "urn:ietf:params:oauth:token-type:jwt",
      requested_spiffe_id: "spiffe://omega.local/agents/planner",
      audience: ["http://coder.omega.local"]}')"
}
exchange_as planner 200 "the planner exchanges alice's token with its own actor token"
exchange_as runner 403 "another workload presents the planner's actor token"
show -c .

bold "6. omega's audit log: the three PEPs' questions, one hash chain"
# portero asks about route::..., visado about http_resource::..., laissez
# about destination::..., so the resource type says which PEP asked.
omega runner "$OMEGA/v1/audit?limit=10000" | jq -r '
  [.items[] | select(.kind == "access.evaluate")] | .[-6:][] |
  .payload.request as $r |
  [({route: "portero", http_resource: "visado ", destination: "laissez"}[$r.resource.type]),
   (if .decision == "allow" then "allow" else "deny " end),
   "\($r.subject.type)::\($r.subject.id)",
   $r.action.name,
   "\($r.resource.type)::\($r.resource.id)"] | join("  ")' | sed 's/^/      /'
verify=$(omega runner "$OMEGA/v1/audit/verify")
if [[ $(jq -r .valid <<<"$verify") == true ]]; then
  note "chain verified: $(jq -r .count <<<"$verify") entries, head $(jq -r '.head_hash[0:16]' <<<"$verify")"
else
  note "audit chain did not verify: $verify"
  failures=$((failures + 1))
fi

bold "7. omega's SPIFFE bundle endpoint: no client certificate, and nothing more"
# A bundle endpoint must not ask for a client certificate (SPIFFE Federation
# §5.2.2.3). omega serves it without one, but its PDP still refuses a caller
# without one.
expect 200 "GET /v1/spiffe-bundle without a client certificate" --cacert "$MATERIAL/omega-ca.pem" \
  "$OMEGA/v1/spiffe-bundle"
check "it is a SPIFFE bundle with a spiffe_sequence and a spiffe_refresh_hint" \
  '(.spiffe_sequence | type) == "number" and .spiffe_refresh_hint == 10 and
   ([.keys[].use] | index("x509-svid") and index("jwt-svid"))'
expect 401 "an AuthZEN evaluation without a client certificate" --cacert "$MATERIAL/omega-ca.pem" \
  -X POST "$OMEGA/access/v1/evaluation" -H 'Content-Type: application/json' \
  -d '{"subject":{"type":"Spiffe","id":"spiffe://omega.local/humans/alice"},"action":{"name":"GET"},"resource":{"type":"route","id":"/github/{owner}/{repo}"}}'

bold "8. mustbreak: send what the specs forbid"
work=$(mktemp -d)
cat >"$work/pdp.yaml" <<EOF
pdp:
  url: $OMEGA
  subject: { type: Spiffe, id: "spiffe://omega.local/humans/alice" }
  resource: { type: route, id: "/github/{owner}/{repo}" }
  action: { name: GET }
EOF
OTHER=$(jwt_svid alice https://mustbreak.invalid/other)
cat >"$work/rs.yaml" <<EOF
resource: $EDGE/github/dyokto/laissez
rs:
  request: get
  tokens: { valid: "$ALICE", other_resource: "$OTHER" }
EOF
note "omega's PDP (AuthZEN 1.0):"
if mustbreak pdp --profile "$work/pdp.yaml" --fail-on must --cacert "$MATERIAL/omega-ca.pem" \
  --cert "$MATERIAL/mustbreak.pem" --key "$MATERIAL/mustbreak-key.pem"; then :; else failures=$((failures + 1)); fi
note "the edge, Envoy + portero (bearer tokens):"
if mustbreak rs --resource "$EDGE/github/dyokto/laissez" --profile "$work/rs.yaml" \
  --case MB-03,MB-18 --fail-on must; then :; else failures=$((failures + 1)); fi

bold "result"
if ((failures > 0)); then
  note "$failures check(s) did not come out as expected"
  exit 1
fi
note "every check came out as expected"
