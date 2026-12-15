CC = gcc
CFLAGS = -std=c11 -O2 -g -Wall -Wextra
LDLIBS = -lcrypto -lm
OUT ?= ../../build/keyword
TESTS = ../../tests/keyword
DPF = dpf/dpf.c dpf/bitmap.c
DOCS ?= 128
BITS ?= 2048
ROUNDS ?= 3
.PHONY: all test test-c bitmap sanitize bloom bench
all: test
test: test-c bitmap

# Tests compile from source and do not depend on the application build.
test-c: bloom
	$(CC) $(CFLAGS) -Idpf $(TESTS)/dpf/dpf_test.c $(DPF) $(LDLIBS) -o "$(OUT)/test_dpf"
	$(CC) $(CFLAGS) -Idmpf $(TESTS)/cuckoo/test_cuckoo.c dmpf/cuckoo_hash.c $(LDLIBS) -o "$(OUT)/test_cuckoo_hash"
	$(CC) $(CFLAGS) -Idmpf $(TESTS)/dmpf/dmpf_example.c $(DPF) dmpf/*.c $(LDLIBS) -o "$(OUT)/dmpf_test"
	@set -e; for name in test_dpf test_cuckoo_hash dmpf_test bloom; do "$(OUT)/$$name"; done

sanitize:
	ASAN_OPTIONS="$${ASAN_OPTIONS:-detect_leaks=0}" $(MAKE) OUT=../../build/san/keyword CFLAGS="-std=c11 -g -O1 -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -no-pie" test-c

bitmap:
	@cd bitmap && env -u GOROOT GOPATH="/tmp/dswsse-go-$$$$" GO111MODULE=off \
	    GOCACHE="$${TMPDIR:-/tmp}/dswsse-go-cache-$$(id -u)" go test -v -count=1

bloom:
	@mkdir -p "$(OUT)"
	$(CC) $(CFLAGS) -Ibloom $(TESTS)/bloom/*.c bloom/*.c $(LDLIBS) -o "$(OUT)/bloom"

bench: bloom
	"$(OUT)/bloom" --bench $(DOCS) $(BITS) $(ROUNDS)
