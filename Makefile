.PHONY: up demo down lint test

up:
	docker compose up -d --build --wait

demo: up
	docker compose run --rm --build runner

down:
	docker compose down -v

lint:
	cd apps && test -z "$$(gofmt -l .)" && go vet ./...
	shellcheck scripts/*.sh
	docker compose config -q

test:
	cd apps && go test -race ./...
