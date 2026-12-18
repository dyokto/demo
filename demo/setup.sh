# shellcheck shell=bash
# Sourced while hidden by demo/demo.tape (dyokto/.github demo-kit). Starts the
# stack and puts scripts/ on PATH so the tape can type `ask`.
#
# Unlike most dyokto demos this one needs Docker: what it shows is five
# services talking to each other. The images must be built already
# (`make up` once) or the first render spends minutes building.

demo_cleanup() {
  docker compose down -v --remove-orphans >/dev/null 2>&1
}

# What `make agent` runs, on the stack that is already up.
agent() {
  docker compose run --rm --entrypoint /demo/agent.sh runner 2>/dev/null
}

export PATH="$PWD/scripts:$PATH"
export PS1=$'\[\e[38;5;202m\]$\[\e[0m\] '
log=$(mktemp)
if docker compose up -d --build --wait >"$log" 2>&1 &&
  ask alice /github/dyokto/laissez >/dev/null 2>&1; then
  clear
  echo "SETUP""_OK"
else
  tail -20 "$log"
  demo_cleanup
fi
rm -f "$log"
