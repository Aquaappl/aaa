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

.PHONY: all clean fetch test

all: $(BUILD)/harness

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
