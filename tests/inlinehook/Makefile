CXX ?= g++
SRC ?= ../../source/skyline/inlinehook/And64InlineHook.cpp
PREFIX ?= head
OUTDIR ?= out/$(PREFIX)
CXXFLAGS = -std=gnu++17 -g -Wall -I stubs -DRELOC_TEST_SOURCE=\"$(SRC)\"

O0 = $(OUTDIR)/reloc_test-O0
O2 = $(OUTDIR)/reloc_test-O2
UBSAN = $(OUTDIR)/reloc_test-ubsan

.PHONY: all build test ubsan run-O0 run-O2

all: test

build: $(O0) $(O2)

$(OUTDIR):
	mkdir -p $(OUTDIR)

$(O0): reloc_test.cpp $(SRC) stubs/nn/os.h stubs/skyline/inlinehook/And64InlineHook.hpp stubs/skyline/utils/cpputils.hpp | $(OUTDIR)
	$(CXX) $(CXXFLAGS) -O0 reloc_test.cpp -o $(O0)

$(O2): reloc_test.cpp $(SRC) stubs/nn/os.h stubs/skyline/inlinehook/And64InlineHook.hpp stubs/skyline/utils/cpputils.hpp | $(OUTDIR)
	$(CXX) $(CXXFLAGS) -O2 reloc_test.cpp -o $(O2)

$(UBSAN): Makefile reloc_test.cpp $(SRC) stubs/nn/os.h stubs/skyline/inlinehook/And64InlineHook.hpp stubs/skyline/utils/cpputils.hpp | $(OUTDIR)
	$(CXX) $(CXXFLAGS) -O1 -fsanitize=shift -fno-sanitize-recover=shift reloc_test.cpp -o $(UBSAN)

ubsan: $(UBSAN)
	@status=0; ./$(UBSAN) > $(OUTDIR)/ubsan.txt 2>&1 || status=$$?; tail -n 1 $(OUTDIR)/ubsan.txt; exit $$status

run-O0: $(O0)
	@status=0; ./$(O0) > $(OUTDIR)/O0.txt 2>&1 || status=$$?; tail -n 1 $(OUTDIR)/O0.txt; exit $$status

run-O2: $(O2)
	@status=0; ./$(O2) > $(OUTDIR)/O2.txt 2>&1 || status=$$?; tail -n 1 $(OUTDIR)/O2.txt; exit $$status

test: build
	@status=0; ./$(O0) > $(OUTDIR)/O0.txt 2>&1 || status=$$?; tail -n 1 $(OUTDIR)/O0.txt; ./$(O2) > $(OUTDIR)/O2.txt 2>&1 || status=$$?; tail -n 1 $(OUTDIR)/O2.txt; $(MAKE) ubsan || status=$$?; exit $$status
