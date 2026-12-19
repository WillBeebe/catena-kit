GOWORK := off
GO ?= go
GOFMT ?= gofmt

MODULES := speculum portus vestigium legatus
ALL_MODULES := $(MODULES) speculum/examples/handoff

.PHONY: all check test vet deps-check fmt-check demo

all: check

check: fmt-check vet deps-check test

test:
	@set -eu; \
	for mod in $(ALL_MODULES); do \
		echo "==> go test -race -count=1 ./... ($$mod)"; \
		(cd "$$mod" && GOWORK=$(GOWORK) $(GO) test -race -count=1 ./...); \
	done

vet:
	@set -eu; \
	for mod in $(ALL_MODULES); do \
		echo "==> go vet ./... ($$mod)"; \
		(cd "$$mod" && GOWORK=$(GOWORK) $(GO) vet ./...); \
	done

# deps-check fails closed. `go list` runs on its own (no pipe) so a non-zero
# exit is never masked by a downstream filter under POSIX sh, which lacks
# pipefail. Its output must also contain at least one of the module's own
# packages (matching allow_re); empty or foreign output from a broken toolchain
# or a partial listing is rejected before any "OK" is printed.
deps-check:
	@set -eu; \
	check_stdlib() { \
		dir="$$1"; \
		pkg="$$2"; \
		allow_re="$$3"; \
		if ! deps="$$(cd "$$dir" && GOWORK=$(GOWORK) $(GO) list -deps -f '{{if not .Standard}}{{.ImportPath}}{{end}}' "$$pkg")"; then \
			echo "ERROR: go list -deps failed in $$dir ($$pkg)" >&2; \
			exit 1; \
		fi; \
		if [ -z "$$deps" ]; then \
			echo "ERROR: go list returned no packages in $$dir ($$pkg)" >&2; \
			exit 1; \
		fi; \
		own="$$(printf '%s\n' "$$deps" | grep -E "$$allow_re" || true)"; \
		if [ -z "$$own" ]; then \
			echo "ERROR: go list output for $$dir ($$pkg) contains none of the module's own packages:" >&2; \
			printf '%s\n' "$$deps" >&2; \
			exit 1; \
		fi; \
		non_std="$$(printf '%s\n' "$$deps" | grep -v -E "$$allow_re" || true)"; \
		if [ -n "$$non_std" ]; then \
			echo "ERROR: non-stdlib dependencies found in $$dir ($$pkg):" >&2; \
			printf '%s\n' "$$non_std" >&2; \
			exit 1; \
		fi; \
		echo "OK: $$dir ($$pkg) has 0 non-stdlib dependencies"; \
	}; \
	check_stdlib portus . '^github\.com/WillBeebe/catena-kit/portus$$'; \
	check_stdlib portus ./cmd/portus '^github\.com/WillBeebe/catena-kit/portus(/cmd/portus)?$$'; \
	check_stdlib vestigium ./... '^github\.com/WillBeebe/catena-kit/vestigium(/.*)?$$'; \
	check_stdlib legatus ./... '^github\.com/WillBeebe/catena-kit/legatus(/.*)?$$'

fmt-check:
	@set -eu; \
	if ! unformatted="$$($(GOFMT) -l $(MODULES))"; then \
		echo "ERROR: $(GOFMT) -l failed (parse error or missing toolchain)" >&2; \
		exit 1; \
	fi; \
	if [ -n "$$unformatted" ]; then \
		echo "Files not formatted with gofmt:" >&2; \
		echo "$$unformatted" >&2; \
		exit 1; \
	fi; \
	echo "OK: gofmt clean across $(MODULES)"

demo:
	@set -eu; \
	for cmd in speculum testis tessera forma; do \
		echo "==> speculum/cmd/$$cmd demo"; \
		(cd speculum && GOWORK=$(GOWORK) $(GO) run "./cmd/$$cmd" demo >/dev/null); \
	done; \
	echo "==> speculum/examples/handoff/cmd/handoff demo"; \
	(cd speculum/examples/handoff && GOWORK=$(GOWORK) $(GO) run ./cmd/handoff demo >/dev/null); \
	for mod in portus vestigium legatus; do \
		echo "==> $$mod/cmd/$$mod demo"; \
		(cd "$$mod" && GOWORK=$(GOWORK) $(GO) run "./cmd/$$mod" demo >/dev/null); \
	done; \
	echo "OK: all offline demos passed"
