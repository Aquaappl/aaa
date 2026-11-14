# Henge core + a Darwin user-mode syscall harness
#
# This is the P1 bring-up harness from the JIT-runtime handoff. It is not
# linked into KAGURA and does not change the Sileo/APT paths.
#
# Henge is GPL-2.0-or-later; `fetch-henge.sh` clones it into third_party/ and
# the resulting binary is a combined GPL work. See ../../LICENSE and
# docs/darwin-jit-p0.md.

HENGE ?= third_party/Henge
BUILD := build
CC    := clang
CFLAGS := -std=c11 -Wall -Wextra -O2 -g \
          -I$(HENGE)/core -I$(HENGE)/host -I$(HENGE)/devices

CORE := $(BUILD)/classify.o $(BUILD)/operands.o $(BUILD)/translate.o \
        $(BUILD)/dispatch.o $(BUILD)/mmu.o $(BUILD)/memop.o \
        $(BUILD)/exception.o $(BUILD)/sysreg.o $(BUILD)/machine.o \
        $(BUILD)/jit_region.o $(BUILD)/enter.o $(BUILD)/disk.o

.PHONY: all clean fetch test macho test-wait test-scandir test-argv test-inherited-fd test-apt-key test-apt-key-custom test-raw-open test-write-boundary device patch-henge

all: $(BUILD)/harness

macho: $(BUILD)/macho_harness $(BUILD)/hello.macho $(BUILD)/hello_dyn.macho \
       $(BUILD)/hello_classic.macho $(BUILD)/hello_libc.macho
	./$(BUILD)/macho_harness ./$(BUILD)/hello.macho
	./$(BUILD)/macho_harness ./$(BUILD)/hello_dyn.macho
	./$(BUILD)/macho_harness ./$(BUILD)/hello_classic.macho
	./$(BUILD)/macho_harness ./$(BUILD)/hello_libc.macho

patch-henge:
	@if ! grep -q hv_user_svc_hook "$(HENGE)/core/exception.c" 2>/dev/null; then \
		git -C "$(HENGE)" apply "$(CURDIR)/patches/henge-user-svc.patch"; \
	fi
	@if ! grep -q hv_machine_release_ram "$(HENGE)/core/machine.h" 2>/dev/null; then \
		git -C "$(HENGE)" apply "$(CURDIR)/patches/henge-ios-jit-protect.patch"; \
		git -C "$(HENGE)" apply "$(CURDIR)/patches/henge-ram-recycle.patch"; \
	fi

$(BUILD)/hello.macho: hello_macho.S | $(BUILD)
	SDK=$$(xcrun --sdk iphoneos --show-sdk-path); \
	clang -target arm64-apple-ios17.0 -isysroot "$$SDK" -nostdlib \
		-Wl,-e,_start -Wl,-no_fixup_chains hello_macho.S -lSystem -o $@

# Dynamic variant: libSystem-linked, so every libc call is a chained bind that
# the loader must turn into a guest trampoline.
$(BUILD)/hello_dyn.macho: hello_imports.c | $(BUILD)
	SDK=$$(xcrun --sdk iphoneos --show-sdk-path); \
	clang -target arm64-apple-ios17.0 -isysroot "$$SDK" -nostdlib \
		-fno-stack-protector -Wl,-e,_main hello_imports.c -lSystem -o $@

# Same program with classic LC_DYLD_INFO_ONLY bind/lazy-bind streams instead of
# chained fixups (older ld64 emits this).
$(BUILD)/hello_classic.macho: hello_imports.c | $(BUILD)
	SDK=$$(xcrun --sdk iphoneos --show-sdk-path); \
	clang -target arm64-apple-ios17.0 -isysroot "$$SDK" -nostdlib \
		-fno-stack-protector -Wl,-e,_main -Wl,-no_fixup_chains hello_imports.c -lSystem -o $@

# Device smoke test: writes its output to Documents so the host can copy it back.
device: $(BUILD)/hello_device.macho

$(BUILD)/hello_device.macho: hello_device.c | $(BUILD)
	SDK=$$(xcrun --sdk iphoneos --show-sdk-path); \
	clang -target arm64-apple-ios17.0 -isysroot "$$SDK" -nostdlib \
		-fno-stack-protector -Wl,-e,_main hello_device.c -lSystem -o $@

# Wider libc surface: guest heap, stdio, errno, argv and stack varargs.
$(BUILD)/hello_libc.macho: hello_libc.c | $(BUILD)
	SDK=$$(xcrun --sdk iphoneos --show-sdk-path); \
	clang -target arm64-apple-ios17.0 -isysroot "$$SDK" -nostdlib \
		-fno-stack-protector -Wl,-e,_main hello_libc.c -lSystem -o $@

$(BUILD)/test_wait.macho: test_wait.c | $(BUILD)
	SDK=$$(xcrun --sdk iphoneos --show-sdk-path); \
	clang -target arm64-apple-ios17.0 -isysroot "$$SDK" -nostdlib \
		-fno-stack-protector -Wl,-e,_main test_wait.c -lSystem -o $@

test-wait: $(BUILD)/macho_harness $(BUILD)/test_wait.macho
	@output=$$(KAGURA_GUEST_FORK=inprocess $(BUILD)/macho_harness $(BUILD)/test_wait.macho 2>&1); \
	printf '%s\n' "$$output"; \
	printf '%s\n' "$$output" | grep -q 'run status=0 halted=1' && \
	printf '%s\n' "$$output" | grep -q 'wait ABI ok'

$(BUILD)/test_raw_open.macho: test_raw_open.c | $(BUILD)
	SDK=$$(xcrun --sdk iphoneos --show-sdk-path); \
	clang -target arm64-apple-ios17.0 -isysroot "$$SDK" -nostdlib \
		-fno-stack-protector -Wl,-e,_main test_raw_open.c -lSystem -o $@

test-raw-open: $(BUILD)/macho_harness $(BUILD)/test_raw_open.macho
	@root=$$(mktemp -d "$${TMPDIR:-/tmp}/kagura-raw-open.XXXXXXXX") || exit 1; \
	trap 'rm -rf "$$root"' EXIT; \
	printf x > "$$root/raw-open-input"; \
	output=$$(KAGURA_GUEST_ROOT="$$root" KAGURA_GUEST_FORK=inprocess \
		$(BUILD)/macho_harness $(BUILD)/test_raw_open.macho 2>&1); \
	printf '%s\n' "$$output"; \
	test ! -e "$$root/raw-open-output" && \
	printf '%s\n' "$$output" | grep -q 'run status=0 halted=1' && \
	printf '%s\n' "$$output" | grep -q 'raw open write denied ok'

$(BUILD)/test_write_boundary.macho: test_write_boundary.c | $(BUILD)
	SDK=$$(xcrun --sdk iphoneos --show-sdk-path); \
	clang -target arm64-apple-ios17.0 -isysroot "$$SDK" -nostdlib \
		-fno-stack-protector -Wl,-e,_main test_write_boundary.c -lSystem -o $@

test-write-boundary: $(BUILD)/macho_harness $(BUILD)/test_write_boundary.macho
	@base=$$(mktemp -d "$${TMPDIR:-/tmp}/kagura-boundary.XXXXXXXX") || exit 1; \
	trap 'rm -rf "$$base"' EXIT; \
	mkdir -p "$$base/root/Library" "$$base/root/var/lib/dpkg" "$$base/outside/rmdir-victim" && \
	ln -s ../var/lib/dpkg "$$base/root/Library/dpkg" && \
	printf safe > "$$base/outside/existing" && \
	printf safe > "$$base/outside/unlink-victim" && printf safe > "$$base/outside/rename-victim" && \
	ln -s "$$base/outside" "$$base/root/escape" && \
	ln -s "$$base/outside/existing" "$$base/root/final-link" || exit 1; \
	output=$$(KAGURA_GUEST_ROOT="$$base/root" KAGURA_GUEST_FORK=inprocess \
		$(BUILD)/macho_harness $(BUILD)/test_write_boundary.macho "$$base/outside/direct" 2>&1); \
	printf '%s\n' "$$output"; \
	test -e "$$base/root/inside" && test -e "$$base/root/var/lib/dpkg/status" && \
	test -e "$$base/root/var/lib/dpkg/fopen-status" && \
	test ! -e "$$base/root/var/lib/dpkg/openat-status" && test ! -e "$$base/root/var/lib/dpkg/renamed-status" && \
	test -e "$$base/root/var/lib/dpkg/dirfd-status" && test ! -e "$$base/root/dirfd-status" && \
	test ! -e "$$base/outside/escaped" && \
	test ! -e "$$base/outside/fopen-escaped" && test ! -e "$$base/outside/openat-escaped" && \
	test ! -e "$$base/outside/direct" && \
	test -e "$$base/outside/unlink-victim" && test -e "$$base/outside/rename-victim" && \
	test -d "$$base/outside/rmdir-victim" && test ! -e "$$base/outside/mkdir-escaped" && \
	test ! -e "$$base/root/var/lib/dpkg/inside-dir" && \
	test ! -e "$$base/outside/renamed" && \
	test "$$(cat "$$base/outside/existing")" = safe && \
	printf '%s\n' "$$output" | grep -q 'run status=0 halted=1' && \
	printf '%s\n' "$$output" | grep -q 'symlink writes denied and guest write allowed'

$(BUILD)/test_scandir.macho: test_scandir.c | $(BUILD)
	SDK=$$(xcrun --sdk iphoneos --show-sdk-path); \
	clang -target arm64-apple-ios17.0 -isysroot "$$SDK" -nostdlib \
		-fno-stack-protector -Wl,-e,_main test_scandir.c -lSystem -o $@

test-scandir: $(BUILD)/macho_harness $(BUILD)/test_scandir.macho
	@root=$$(mktemp -d "$${TMPDIR:-/tmp}/kagura-scandir.XXXXXXXX") || exit 1; \
	trap 'rm -rf "$$root"' EXIT; \
	mkdir "$$root/scan-test" && touch "$$root/scan-test/alpha" "$$root/scan-test/beta" || exit 1; \
	output=$$(KAGURA_GUEST_ROOT="$$root" KAGURA_GUEST_FORK=inprocess $(BUILD)/macho_harness $(BUILD)/test_scandir.macho 2>&1); \
	printf '%s\n' "$$output"; \
	printf '%s\n' "$$output" | grep -q 'run status=0 halted=1' && \
	printf '%s\n' "$$output" | grep -q 'scandir and FILE reuse ok'

$(BUILD)/test_argv.macho: test_argv.c | $(BUILD)
	SDK=$$(xcrun --sdk iphoneos --show-sdk-path); \
	clang -target arm64-apple-ios17.0 -isysroot "$$SDK" -nostdlib \
		-fno-stack-protector -Wl,-e,_main test_argv.c -lSystem -o $@

test-argv: $(BUILD)/macho_harness $(BUILD)/test_argv.macho
	@output=$$(KAGURA_GUEST_FORK=inprocess $(BUILD)/macho_harness $(BUILD)/test_argv.macho \
		'' 'two words' '日本語' 4 5 6 7 8 9 10 2>&1); \
	printf '%s\n' "$$output"; \
	printf '%s\n' "$$output" | grep -q 'run status=0 halted=1' && \
	printf '%s\n' "$$output" | grep -q 'guest argv ok'

$(BUILD)/test_inherited_fd.macho: test_inherited_fd.c | $(BUILD)
	SDK=$$(xcrun --sdk iphoneos --show-sdk-path); \
	clang -target arm64-apple-ios17.0 -isysroot "$$SDK" -nostdlib \
		-fno-stack-protector -Wl,-e,_main test_inherited_fd.c -lSystem -o $@

test-inherited-fd: $(BUILD)/macho_harness $(BUILD)/test_inherited_fd.macho
	@file=$$(mktemp "$${TMPDIR:-/tmp}/kagura-inherited-fd.XXXXXXXX") || exit 1; \
	trap 'rm -f "$$file"' EXIT; \
	exec 9>"$$file"; \
	output=$$(KAGURA_GUEST_FORK=inprocess KAGURA_HARNESS_INHERIT_FD=9 \
		$(BUILD)/macho_harness $(BUILD)/test_inherited_fd.macho 2>&1); \
	exec 9>&-; printf '%s\n' "$$output"; \
	printf '%s\n' "$$output" | grep -q 'run status=0 halted=1' && \
	printf '%s\n' "$$output" | grep -q 'inherited fd isolation ok' && \
	[ "$$(cat "$$file")" = "$$(printf 'before\nafter')" ]

$(BUILD)/test_apt_key.macho: test_apt_key.c | $(BUILD)
	SDK=$$(xcrun --sdk iphoneos --show-sdk-path); \
	clang -target arm64-apple-ios17.0 -isysroot "$$SDK" -nostdlib \
		-fno-stack-protector -Wl,-e,_main test_apt_key.c -lSystem -o $@

$(BUILD)/test_fake_gpgv.macho: test_fake_gpgv.c | $(BUILD)
	SDK=$$(xcrun --sdk iphoneos --show-sdk-path); \
	clang -target arm64-apple-ios17.0 -isysroot "$$SDK" -nostdlib \
		-fno-stack-protector -Wl,-e,_main test_fake_gpgv.c -lSystem -o $@

test-apt-key: $(BUILD)/macho_harness $(BUILD)/test_apt_key.macho $(BUILD)/test_fake_gpgv.macho
	@root=$$(mktemp -d "$${TMPDIR:-/tmp}/kagura-apt-key.XXXXXXXX") || exit 1; \
	trap 'rm -rf "$$root"' EXIT; \
	mkdir -p "$$root/usr/bin" "$$root/etc/apt/trusted.gpg.d" && \
	cp $(BUILD)/test_fake_gpgv.macho "$$root/usr/bin/gpgv" && \
	touch "$$root/etc/apt/trusted.gpg.d/selected.gpg" "$$root/etc/apt/trusted.gpg.d/other.gpg" || exit 1; \
	output=$$(KAGURA_GUEST_ROOT="$$root" KAGURA_GUEST_FORK=inprocess KAGURA_JIT_APT_KEY_SHIM=1 \
		$(BUILD)/macho_harness $(BUILD)/test_apt_key.macho 2>&1); \
	printf '%s\n' "$$output"; \
	printf '%s\n' "$$output" | grep -q 'run status=0 halted=1' && \
	printf '%s\n' "$$output" | grep -q 'apt-key trust selection ok'

test-apt-key-custom: $(BUILD)/macho_harness $(BUILD)/test_apt_key.macho $(BUILD)/test_fake_gpgv.macho
	@root=$$(mktemp -d "$${TMPDIR:-/tmp}/kagura-apt-custom.XXXXXXXX") || exit 1; \
	trap 'rm -rf "$$root"' EXIT; \
	mkdir -p "$$root/usr/bin" "$$root/etc/apt/trusted.gpg.d" "$$root/etc/apt/custom.gpg.d" && \
	cp $(BUILD)/test_fake_gpgv.macho "$$root/usr/bin/gpgv" && \
	touch "$$root/etc/apt/trusted.gpg.d/other.gpg" "$$root/etc/apt/custom.gpg.d/custom.gpg" && \
	printf 'Dir::Etc::trusted "-";\nDir::Etc::trustedparts "/var/jb/etc/apt/custom.gpg.d";\n' > "$$root/custom.conf" || exit 1; \
	output=$$(APT_CONFIG="$$root/custom.conf" KAGURA_GUEST_ROOT="$$root" KAGURA_GUEST_FORK=inprocess \
		KAGURA_JIT_APT_KEY_SHIM=1 $(BUILD)/macho_harness $(BUILD)/test_apt_key.macho custom 2>&1); \
	printf '%s\n' "$$output"; \
	printf '%s\n' "$$output" | grep -q 'run status=0 halted=1' && \
	printf '%s\n' "$$output" | grep -q 'apt-key custom trust respected' || exit 1; \
	cp "$$root/custom.conf" "$$root/etc/apt/apt.conf" || exit 1; \
	output=$$(env -u APT_CONFIG KAGURA_GUEST_ROOT="$$root" KAGURA_GUEST_FORK=inprocess \
		KAGURA_JIT_APT_KEY_SHIM=1 $(BUILD)/macho_harness $(BUILD)/test_apt_key.macho custom 2>&1); \
	printf '%s\n' "$$output"; \
	printf '%s\n' "$$output" | grep -q 'run status=0 halted=1' && \
	printf '%s\n' "$$output" | grep -q 'apt-key custom trust respected' || exit 1; \
	rm "$$root/etc/apt/apt.conf" && mkdir "$$root/etc/apt/apt.conf.d" && \
	cp "$$root/custom.conf" "$$root/etc/apt/apt.conf.d/99-custom" || exit 1; \
	output=$$(env -u APT_CONFIG KAGURA_GUEST_ROOT="$$root" KAGURA_GUEST_FORK=inprocess \
		KAGURA_JIT_APT_KEY_SHIM=1 $(BUILD)/macho_harness $(BUILD)/test_apt_key.macho custom 2>&1); \
	printf '%s\n' "$$output"; \
	printf '%s\n' "$$output" | grep -q 'run status=0 halted=1' && \
	printf '%s\n' "$$output" | grep -q 'apt-key custom trust respected' || exit 1; \
	printf '#include "/var/jb/etc/apt/apt.conf"\n' > "$$root/etc/apt/apt.conf.d/99-include" && \
	output=$$(env -u APT_CONFIG KAGURA_GUEST_ROOT="$$root" KAGURA_GUEST_FORK=inprocess \
		KAGURA_JIT_APT_KEY_SHIM=1 $(BUILD)/macho_harness $(BUILD)/test_apt_key.macho i 2>&1); \
	printf '%s\n' "$$output"; \
	printf '%s\n' "$$output" | grep -q 'run status=0 halted=1' && \
	printf '%s\n' "$$output" | grep -q 'apt-key unreadable trust rejected'

$(BUILD)/macho_harness: macho_harness.c KGMachO.c KGThunk.S $(CORE) | $(BUILD)
	$(CC) $(CFLAGS) -I$(CURDIR) macho_harness.c KGMachO.c KGThunk.S $(CORE) -lobjc -o $@

$(BUILD)/exception.o: patch-henge

# HvMachine embeds ram[HV_MAX_RAM]; a header change alters the struct layout,
# so every object that includes it must be rebuilt.
$(CORE) $(BUILD)/macho_harness $(BUILD)/harness: $(HENGE)/core/machine.h

fetch:
	./fetch-henge.sh

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/harness: harness.c guest.S $(CORE) | $(BUILD)
	$(CC) $(CFLAGS) harness.c guest.S $(CORE) -o $@

# mmu.c: no SIMD (the TLB refill runs with guest SIMD registers live).
$(BUILD)/mmu.o: $(HENGE)/core/mmu.c | $(BUILD)
	$(CC) $(CFLAGS) -mgeneral-regs-only -c $< -o $@

$(BUILD)/%.o: $(HENGE)/core/%.c | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/%.o: $(HENGE)/host/%.c | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/%.o: $(HENGE)/host/%.S | $(BUILD)
	$(CC) -c $< -o $@

test: $(BUILD)/harness
	./$(BUILD)/harness

clean:
	rm -rf $(BUILD)
