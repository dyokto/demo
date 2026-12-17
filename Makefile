.PHONY: agent demo up run rotate down lint test demo-gif

# Start, send the agent's three requests through visado, tear down.
agent:
	@status=0; $(MAKE) up && docker compose run --rm --build --entrypoint /demo/agent.sh runner || status=$$?; $(MAKE) down; exit $$status

# Start, run every check, rotate omega's CA, tear down. Exits non-zero if a
# check fails.
demo:
	@status=0; $(MAKE) up && $(MAKE) run && $(MAKE) rotate || status=$$?; $(MAKE) down; exit $$status

# A real GitHub App when its ID, installation ID and private key file are
# set (compose.github.yaml), the fake GitHub otherwise.
ifneq ($(and $(DEMO_GITHUB_APP_ID),$(DEMO_GITHUB_APP_INSTALLATION_ID),$(DEMO_GITHUB_APP_PRIVATE_KEY_FILE)),)
export COMPOSE_FILE := compose.yaml:compose.github.yaml
GITHUB_MODE := real GitHub, App $(DEMO_GITHUB_APP_ID)
else
GITHUB_MODE := fake GitHub (set DEMO_GITHUB_APP_ID, DEMO_GITHUB_APP_INSTALLATION_ID and DEMO_GITHUB_APP_PRIVATE_KEY_FILE for a real App)
endif

up:
	@echo "GitHub: $(GITHUB_MODE)"
	docker compose up -d --build --wait

run:
	docker compose run --rm --build runner

# Rotate omega's CA on the running stack; laissez must follow without a restart.
rotate:
	scripts/rotate.sh

down:
	docker compose down -v

lint:
	cd apps && test -z "$$(gofmt -l .)" && go vet ./...
	shellcheck scripts/ask scripts/omega scripts/*.sh demo/*.sh
	docker compose config -q
	COMPOSE_FILE=compose.yaml:compose.github.yaml DEMO_GITHUB_APP_ID=1 DEMO_GITHUB_APP_INSTALLATION_ID=1 \
	  DEMO_GITHUB_APP_PRIVATE_KEY_FILE=/dev/null docker compose config -q

test:
	cd apps && go test -race ./...

demo-gif:
	demo/render.sh
