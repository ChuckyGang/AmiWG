# AmiWG - WireGuard VPN for AmigaOS 3.x (68020+, built for 040/060)
#
#   make              out/AmiWG with wg.device built in; out/wg.device alone too
#   make linux        host/ test programs
#   make test         crypto tests + interop test against the Linux kernel's
#                     WireGuard (unprivileged network namespace, no root)
#   make BARTMAN=/path/to/bartmanabyss.amiga-debug-x.y.z/bin/linux

BARTMAN ?= $(lastword $(sort $(wildcard $(HOME)/.vscode/extensions/bartmanabyss.amiga-debug-*/bin/linux)))

CC       := $(BARTMAN)/opt/bin/m68k-amiga-elf-gcc
AS       := $(BARTMAN)/opt/bin/m68k-amiga-elf-as
OBJDUMP  := $(BARTMAN)/opt/bin/m68k-amiga-elf-objdump
ELF2HUNK := $(BARTMAN)/elf2hunk
SDKDIR   := $(BARTMAN)/opt/m68k-amiga-elf/sys-include

device  = out/wg.device
program = out/AmiWG

# 68020 code without the 64-bit mul/div the 68060 lacks in hardware.
CCFLAGS = -g -MP -MMD -m68020-60 -O2 -nostdlib \
          -Wall -Wextra -Wno-unused-function -Wno-volatile-register-var \
          -Wno-pointer-sign -Wno-array-bounds \
          -DNO_INLINE_STDARG -DWG_AMIGA \
          -fomit-frame-pointer -fno-tree-loop-distribute-patterns -fno-builtin \
          -fno-exceptions -ffunction-sections -fdata-sections \
          -Isrc/core -Isrc/amiga -I$(SDKDIR)

ASFLAGS = -mcpu=68020 -g --register-prefix-optional -I$(SDKDIR)

DEVICE_LDFLAGS = -Wl,--emit-relocs,--gc-sections,--undefined=RomTag,-Ttext=0,-Map=$(device).map
PROGRAM_LDFLAGS = -Wl,--emit-relocs,--gc-sections,-Ttext=0,-Map=$(program).map


$(shell mkdir -p obj/core obj/amiga obj/tool out)

core_c   := $(wildcard src/core/*.c)
core_obj := $(patsubst src/%.c,obj/%.o,$(core_c))
dev_c    := src/amiga/wgdev.c src/amiga/amiga_libc.c src/amiga/amiga_memcmp.c src/amiga/wg_amissl.c
dev_obj  := $(patsubst src/%.c,obj/%.o,$(dev_c))
# dev_a_support.o first: the Resident tag must be in the first hunk.
device_objects := obj/dev_a_support.o $(dev_obj) $(core_obj)

tool_c   := $(wildcard src/tool/*.c)
tool_obj := $(patsubst src/%.c,obj/%.o,$(tool_c))
program_objects := obj/gcc8_c_support.o obj/gcc8_a_support.o $(tool_obj) $(core_obj) \
                   obj/amiga/amiga_memcmp.o obj/amiga/wg_amissl.o obj/devblob.o

.PHONY: all clean linux test FORCE catalog-template catalog-update catalog-check catalog

all: $(device) $(program) $(program).info

$(program).info: support/icon.png support/icon_sel.png support/icon_old.png support/make_icon.py
	@python3 support/make_icon.py $@ --stack 16384 --tooltypes "(TUNNELS=ENVARC:AmiWG/Tunnels)" \
	    "(CONFIG=ENVARC:AmiWG/Tunnels/home.conf)" "(NOWINDOW)" "(DONOTWAIT)" "(DEBUG)" "(NOAMISSL)"

# --- Localization: catalogs/AmiWG.cd is the single source of truth ------
CD_FILE   := catalogs/AmiWG.cd
STRINGS_H := src/tool/amiwg_strings.h
GENCAT    := support/gencat.py
LANG ?= deutsch

$(STRINGS_H): $(CD_FILE) $(GENCAT)
	$(info Generating $@ from $<)
	@python3 $(GENCAT) header $< $@

$(tool_obj): $(STRINGS_H) src/tool/wgctl.h src/tool/locale_support.h src/amiga/wg_dev.h

# make catalog-template LANG=deutsch   -> catalogs/deutsch.ct to translate
catalog-template: $(CD_FILE)
	@python3 $(GENCAT) ct $(CD_FILE) catalogs/$(LANG).ct $(LANG)
# make catalog-update LANG=deutsch     -> add new strings to an existing .ct
catalog-update: $(CD_FILE)
	@python3 $(GENCAT) update $(CD_FILE) catalogs/$(LANG).ct catalogs/$(LANG).ct.new
	@mv catalogs/$(LANG).ct.new catalogs/$(LANG).ct
# make catalog-check LANG=deutsch      -> untranslated strings, placeholder mistakes
catalog-check: $(CD_FILE)
	@python3 $(GENCAT) check $(CD_FILE) catalogs/$(LANG).ct
# make catalog LANG=deutsch            -> catalogs/deutsch/AmiWG.catalog
#   (install as LOCALE:Catalogs/deutsch/AmiWG.catalog)
catalog: $(CD_FILE)
	@mkdir -p catalogs/$(LANG)
	@python3 $(GENCAT) catalog $(CD_FILE) catalogs/$(LANG).ct catalogs/$(LANG)/AmiWG.catalog

obj/tool/%.o: src/tool/%.c
	$(info Compiling $<)
	@$(CC) $(CCFLAGS) -Isrc/tool -c -o $@ $<

# build.o carries __DATE__: rebuild every time.
obj/tool/build.o: FORCE
FORCE:

obj/devblob.c: $(device) support/bin2c.py
	@python3 support/bin2c.py $(device) $@ wg_device_bin
obj/devblob.o: obj/devblob.c
	$(info Embedding $(device))
	@$(CC) $(CCFLAGS) -c -o $@ $<

obj/gcc8_c_support.o: support/gcc8_c_support.c
	$(info Compiling $<)
	@$(CC) $(CCFLAGS) -Isupport -c -o $@ $<
obj/gcc8_a_support.o: support/gcc8_a_support.s
	$(info Assembling $<)
	@$(AS) $(ASFLAGS) -o $@ $<
obj/dev_a_support.o: support/dev_a_support.s
	$(info Assembling $<)
	@$(AS) $(ASFLAGS) -o $@ $<

obj/%.o: src/%.c
	$(info Compiling $<)
	@$(CC) $(CCFLAGS) -c -o $@ $<

$(device): $(device).elf
	$(info Elf2Hunk $@)
	@$(ELF2HUNK) $(device).elf $(device)
$(device).elf: $(device_objects)
	$(info Linking $@)
	@$(CC) $(CCFLAGS) $(DEVICE_LDFLAGS) $(device_objects) -o $@
	@$(OBJDUMP) --disassemble --no-show-raw-ins -S $@ >$(device).s

$(program): $(program).elf
	$(info Elf2Hunk $@)
	@$(ELF2HUNK) $(program).elf $(program)
$(program).elf: $(program_objects)
	$(info Linking $@)
	@$(CC) $(CCFLAGS) $(PROGRAM_LDFLAGS) $(program_objects) -o $@
	@$(OBJDUMP) --disassemble --no-show-raw-ins -S $@ >$(program).s

linux:
	$(MAKE) -C host

test: linux
	host/selftest
	python3 test/crypto_tests.py
	unshare -rn bash test/kernel_test.sh

clean:
	$(info Cleaning...)
	@rm -rf obj out
	@$(MAKE) -C host clean

-include $(core_obj:.o=.d) $(dev_obj:.o=.d) $(tool_obj:.o=.d)
