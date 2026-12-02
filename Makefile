.PHONY: all build test vet bench bench-datadog calibrate-large docker clean

BINARY := bin/douse

all: vet test build

build:
	@mkdir -p bin
	go build -trimpath -ldflags="-s -w" -o $(BINARY) ./cmd/douse

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

bench: build
	./$(BINARY) bench

bench-datadog:
	bash bench/datadog/run.sh

calibrate-large: build
	./$(BINARY) calibrate --packages-file bench/calibration/packages.txt --pairs 5 --concurrency 8 --profile balanced

docker:
	docker build -t douse:local .

clean:
	rm -rf bin coverage.out .douse
