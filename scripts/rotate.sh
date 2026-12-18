#!/usr/bin/env bash
# Rotates omega's CA with the stack running and checks that laissez trusts the
# new CA without a restart (omega ADR 0019):
#
#   1. `omega ca prepare`, SIGHUP: omega's bundle carries the next CA and a
#      higher spiffe_sequence. The bundles service fetches it from omega's
#      bundle endpoint and rewrites the files laissez reads; laissez re-reads
#      them.
#   2. `omega ca activate`, SIGHUP: omega signs with the new CA.
#   3. The coder renews its X.509-SVID, now signed by the new CA, and calls
#      GitHub through laissez with it (`demoapp rotation-check`).
#   4. alice's request, with a token from the new CA, goes from the planner
#      through visado, which fetched omega's JWKS with the new key in step 1.
#
# Runs on the host after `make up`. Needs docker compose.
set -euo pipefail

dc() { docker compose --progress quiet "$@"; }
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
note() { printf '   %s\n' "$*"; }
fail() {
  printf '   \033[31mFAIL\033[0m %s\n' "$*"
  exit 1
}

sequence() {
  dc run --rm --no-deps -T --entrypoint jq runner .spiffe_sequence /material/spiffe-bundle.json
}
reloads() {
  dc logs --no-color laissez 2>&1 | grep -c 'trust bundle reloaded' || true
}
visado_changes() {
  dc logs --no-color visado 2>&1 | grep -c 'trusted keys changed' || true
}
omega_ca() {
  local out
  out=$(dc exec -T omega /usr/local/bin/omega ca "$1" --data-dir=/var/lib/omega 2>&1) ||
    fail "omega ca $1: $out"
  dc kill -s HUP omega >/dev/null
}

laissez=$(dc ps -q laissez)
started=$(docker inspect -f '{{.State.StartedAt}}' "$laissez")
visado=$(dc ps -q visado)
visado_started=$(docker inspect -f '{{.State.StartedAt}}' "$visado")
before=$(sequence)
seen=$(reloads)
visado_seen=$(visado_changes)
note "laissez started at $started; the bundle in the material volume has spiffe_sequence $before"

step "1. omega prepares the next CA"
omega_ca prepare
# The bundles service polls every spiffe_refresh_hint (10s), and laissez
# re-reads at the same interval, so this takes up to about 20 seconds.
# visado fetches omega's JWKS every 10s too.
for _ in $(seq 60); do
  now=$(sequence)
  if ((now > before)) && (($(reloads) > seen)) && (($(visado_changes) > visado_seen)); then
    break
  fi
  sleep 1
done
((now > before)) || fail "the bundle in the material volume still has spiffe_sequence $now"
(($(reloads) > seen)) || fail "laissez did not re-read its trust bundle"
(($(visado_changes) > visado_seen)) || fail "visado did not pick up omega's new JWKS"
note "the bundles service wrote spiffe_sequence $now; laissez re-read it:"
dc logs --no-color laissez 2>&1 | grep 'trust bundle reloaded' | tail -n +"$((seen + 1))" | sed 's/^/      /'
note "visado fetched omega's JWKS with the next CA's key:"
dc logs --no-color visado 2>&1 | grep 'trusted keys changed' | tail -n +"$((visado_seen + 1))" |
  sed -E 's/.*"timestamp":"([^"]*)".*"keys":"([^"]*)".*/      visado  \1 trusted keys changed (\2)/' || true

step "2. omega activates it"
omega_ca activate
note "omega now signs with the new CA"

step "3. the coder goes out with an SVID from the new CA"
dc run --rm --no-deps -T coder rotation-check 2>&1 | sed 's/^/   /' ||
  fail "laissez refused the coder's SVID from the new CA"

[[ $(docker inspect -f '{{.State.StartedAt}}' "$laissez") == "$started" ]] ||
  fail "laissez was restarted"
note "laissez was not restarted (started at $started)"

step "4. alice's request goes through visado with a token from the new CA"
# Straight to the planner, not through portero, so that only visado's copy of
# omega's JWKS decides.
token=$(dc exec -T planner demoapp token alice)
kid=$(jq -Rr 'split(".")[0] | gsub("-"; "+") | gsub("_"; "/") | @base64d | fromjson | .kid' <<<"$token")
# shellcheck disable=SC2016 # $kid is a jq variable
if dc run --rm --no-deps -T --entrypoint jq runner -e --arg kid "$kid" \
  'any(.keys[]; .kid == $kid)' /material/omega-jwks.json >/dev/null; then
  fail "alice's token is signed with kid $kid, a key omega had at startup"
fi
note "alice's token is signed with kid $kid, which was not in omega's JWKS at startup"
out=$(dc run --rm --no-deps -T --entrypoint curl runner -sS \
  -H "Authorization: Bearer $token" http://planner:8080/github/dyokto/laissez)
status=$(jq -r '.coder_status' <<<"$out")
if [[ $status != 200 ]] || jq -e 'has("denied_by")' <<<"$out" >/dev/null; then
  fail "visado refused the planner's delegated token: $(jq -c '{coder_status, denied_by, coder}' <<<"$out")"
fi
note "visado vouched for $(jq -r '.coder.txn_token.tctx.agent' <<<"$out") acting for $(jq -r '.coder.txn_token.sub' <<<"$out"); the coder answered $status"
[[ $(docker inspect -f '{{.State.StartedAt}}' "$visado") == "$visado_started" ]] ||
  fail "visado was restarted"
note "visado was not restarted (started at $visado_started)"
