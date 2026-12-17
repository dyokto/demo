.PHONY: agent demo up run down lint test demo-gif

# Start, send the agent's three requests through visado, tear down.
agent:
	@status=0; $(MAKE) up && docker compose run --rm --build --entrypoint /demo/agent.sh runner || status=$$?; $(MAKE) down; exit $$status

# Start, run every check, tear down. Exits non-zero if a check fails.
demo:
	@status=0; $(MAKE) up && $(MAKE) run || status=$$?; $(MAKE) down; exit $$status

up:
	docker compose up -d --build --wait

run:
	docker compose run --rm --build runner

down:
	docker compose down -v

lint:
	cd apps && test -z "$$(gofmt -l .)" && go vet ./...
	shellcheck scripts/ask scripts/omega scripts/*.sh demo/*.sh
	docker compose config -q

test:
	cd apps && go test -race ./...

demo-gif:
	demo/render.sh
