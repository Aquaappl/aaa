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

.PHONY: all clean fetch test macho device patch-henge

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
