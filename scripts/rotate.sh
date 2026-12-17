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
omega_ca() {
  local out
  out=$(dc exec -T omega /usr/local/bin/omega ca "$1" --data-dir=/var/lib/omega 2>&1) ||
    fail "omega ca $1: $out"
  dc kill -s HUP omega >/dev/null
}

laissez=$(dc ps -q laissez)
started=$(docker inspect -f '{{.State.StartedAt}}' "$laissez")
before=$(sequence)
seen=$(reloads)
note "laissez started at $started; the bundle in the material volume has spiffe_sequence $before"

step "1. omega prepares the next CA"
omega_ca prepare
# The bundles service polls every spiffe_refresh_hint (10s), and laissez
# re-reads at the same interval, so this takes up to about 20 seconds.
for _ in $(seq 60); do
  now=$(sequence)
  if ((now > before)) && (($(reloads) > seen)); then
    break
  fi
  sleep 1
done
((now > before)) || fail "the bundle in the material volume still has spiffe_sequence $now"
(($(reloads) > seen)) || fail "laissez did not re-read its trust bundle"
note "the bundles service wrote spiffe_sequence $now; laissez re-read it:"
dc logs --no-color laissez 2>&1 | grep 'trust bundle reloaded' | tail -n +"$((seen + 1))" | sed 's/^/      /'

step "2. omega activates it"
omega_ca activate
note "omega now signs with the new CA"

step "3. the coder goes out with an SVID from the new CA"
dc run --rm --no-deps -T coder rotation-check 2>&1 | sed 's/^/   /' ||
  fail "laissez refused the coder's SVID from the new CA"

[[ $(docker inspect -f '{{.State.StartedAt}}' "$laissez") == "$started" ]] ||
  fail "laissez was restarted"
note "laissez was not restarted (started at $started)"
