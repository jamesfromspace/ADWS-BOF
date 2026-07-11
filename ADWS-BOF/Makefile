# GNU Makefile for ADWS-BOF (BOF-safe C, x64)
# Run from an MSVC "x64 Native Tools Command Prompt" so cl.exe is on PATH.
#
#   make            build the release BOF -> ..\x64\Release\adwsldap.x64.o
#   make clean      remove build outputs
#   make lint       run boflint over the built .obj

CC      := cl.exe
PYTHON  := python
OUTDIR  := ../x64/Release
IMDIR   := x64/Release
TARGET  := $(OUTDIR)/adwsldap.x64.o

# BOF-safe C flags:
#   /c           compile only, no link
#   /TC          force C compilation regardless of extension
#   /GS-         disable stack cookies (no CRT __security_cookie)
#   /Gs9999999   disable __chkstk probes
#   /std:c17     C17 language mode (use /std:c11 on older toolchains)
#   /Zl          omit default library name from the .obj
#   /Os          favor size over speed
#   /W3          reasonable warnings
CFLAGS  := /nologo /c /TC /GS- /Gs9999999 /std:c17 /Zl /Os /W3

SRCS := adwsldap.c
OBJS := $(patsubst %.c,$(IMDIR)/%.obj,$(SRCS))

# cmd.exe needs backslashes for mkdir / rmdir / copy
BSLASH = $(subst /,\,$(1))

.PHONY: all clean lint

all: $(TARGET)

$(IMDIR):
	@if not exist "$(call BSLASH,$(IMDIR))" mkdir "$(call BSLASH,$(IMDIR))"

$(OUTDIR):
	@if not exist "$(call BSLASH,$(OUTDIR))" mkdir "$(call BSLASH,$(OUTDIR))"

$(IMDIR)/%.obj: %.c | $(IMDIR)
	$(CC) $(CFLAGS) /Fo"$@" $<
	@$(PYTHON) utils/boflint.py --logformat vs --loader cs "$@" || echo [!] boflint reported issues

$(TARGET): $(OBJS) | $(OUTDIR)
	@copy /Y "$(call BSLASH,$(IMDIR))\adwsldap.obj" "$(call BSLASH,$(TARGET))" >nul
	@echo Built $(TARGET)

lint: $(OBJS)
	$(PYTHON) utils/boflint.py --logformat vs --loader cs $(OBJS)

clean:
	@if exist "$(call BSLASH,$(IMDIR))" rmdir /S /Q "$(call BSLASH,$(IMDIR))"
	@if exist "$(call BSLASH,$(OUTDIR))" rmdir /S /Q "$(call BSLASH,$(OUTDIR))"
