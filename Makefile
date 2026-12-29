BINARY  ?= bin/flowsentry
VERSION ?= 5.2.0
IMAGE   ?= flowsentry:$(VERSION)

.PHONY: build test vet cover docker docker-run clean

build:
	CGO_ENABLED=0 go build -trimpath \
		-ldflags="-s -w -X main.version=$(VERSION)" \
		-o $(BINARY) ./cmd/flowsentry

test:
	go test ./...

vet:
	go vet ./...

cover:
	go test ./... -coverprofile=coverage.out
	go tool cover -func=coverage.out

docker:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE) .

docker-run: docker
	docker run --rm $(IMAGE)

clean:
	rm -rf bin coverage.out
