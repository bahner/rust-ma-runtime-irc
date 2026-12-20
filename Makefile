BINARY   := ma-irc
CARGO    := cargo
DEBUG    := target/debug/$(BINARY)
RELEASE  := target/release/$(BINARY)
SRCS     := Cargo.toml Cargo.lock $(shell find src -name '*.rs')
PREFIX   ?= /usr/local/bin
RUN_ARGS ?=
IPFS     ?= ipfs

DEB_CHANGED_BY	:= $(shell if [ -n "$$DEBFULLNAME" ] && [ -n "$$DEBEMAIL" ]; then printf '%s <%s>' "$$DEBFULLNAME" "$$DEBEMAIL"; else printf '%s' 'ma-irc maintainers <maintainers@ma.invalid>'; fi)
DEBSIGN_KEYID	?=
DEB_SIGN_ARGS	:= $(if $(DEBSIGN_KEYID),-k$(DEBSIGN_KEYID))

.PHONY: all audit build clean deb distclean fmt install lint release run test z-cid

all: build

build: $(DEBUG)

release: $(RELEASE)

$(DEBUG): $(SRCS)
	$(CARGO) build

$(RELEASE): $(SRCS)
	$(CARGO) build --release

run: $(DEBUG)
	$(DEBUG) $(RUN_ARGS)

fmt:
	$(CARGO) fmt

lint:
	$(CARGO) clippy -- -D warnings
	$(CARGO) fmt --check

audit:
	$(CARGO) audit --deny warnings

test: lint
	$(CARGO) test

deb:
	dpkg-buildpackage -b -nc -d $(DEB_SIGN_ARGS) --changed-by="$(DEB_CHANGED_BY)"

clean:
	$(CARGO) clean

install: $(RELEASE)
	sudo mkdir -p $(PREFIX)
	sudo install -m 0755 $(RELEASE) $(PREFIX)/$(BINARY)

# Publish irc.zscheme to IPFS and print the Operator fetch command.
z-cid:
	@cid=$$($(IPFS) add -q --cid-version 1 irc.zscheme); \
	printf '.z.irc!fetch /ipfs/%s\n' "$$cid"

distclean: clean
	rm -rf target
	rm -rf debian/.debhelper debian/ma-irc debian/files debian/*.substvars debian/*.debhelper debian/debhelper-build-stamp
