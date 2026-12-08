.PHONY: fmt vet test build build-api build-scheduler build-agent dev-up dev-down clean

fmt:
	gofmt -w .

vet:
	go vet ./...
	cd pkg/contracts && go vet ./...
	cd services/agent && go vet ./...

test:
	go test -race ./...
	cd pkg/contracts && go test -race ./...
	cd services/agent && go test -race ./...

build: build-api build-scheduler build-agent

build-api:
	go build -o bin/godeploy-api ./services/api

build-scheduler:
	go build -o bin/godeploy-scheduler ./services/scheduler

build-agent:
	cd services/agent && GOOS=linux GOARCH=amd64 go build -o ../../bin/godeploy-agent-linux-amd64 .

dev-up:
	docker compose -f deploy/compose.dev.yaml up -d

dev-down:
	docker compose -f deploy/compose.dev.yaml down

clean:
	rm -rf bin/
