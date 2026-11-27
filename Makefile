.PHONY: all build test vet bench docker clean

BINARY := bin/capgate

all: vet test build

build:
	@mkdir -p bin
	go build -trimpath -o $(BINARY) ./cmd/capgate

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

bench: build
	./$(BINARY) bench

docker:
	docker build -t capgate:local .

clean:
	rm -rf bin coverage.out .capgate
