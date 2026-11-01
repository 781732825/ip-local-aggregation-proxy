# Convenience targets mirroring build.ps1. On Windows, prefer build.ps1: it
# locates gcc for you.

SHELL := /bin/sh
CC_PATH ?= C:/TDM-GCC-64/bin/gcc.exe
export CGO_ENABLED := 1
export CC := $(CC_PATH)
export PATH := $(dir $(CC_PATH));$(PATH)

.PHONY: all web build build-test test vet race clean run

all: web build build-test

web:
	cd web && npm install --no-audit --no-fund && npm run build

build:
	go build -trimpath -ldflags "-s -w" -o ipproxy.exe ./cmd/ipproxy

# hijacktest.exe ships next to the main binary: it is the safe target for
# verifying process-name hijacking without touching the shell that runs it.
build-test:
	go build -trimpath -ldflags "-s -w" -o hijacktest.exe ./cmd/hijacktest

test:
	go test ./...

vet:
	go vet ./...

race:
	go test -race ./...

# No config file any more: the first run opens the setup wizard.
run: build build-test
	./ipproxy.exe --dev

clean:
	rm -f ipproxy.exe hijacktest.exe
