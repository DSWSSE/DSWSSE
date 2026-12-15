OUT ?= build
OPTS ?= -O2 -g
CONFIG = config/DSWSSE_search.conf
CLI = $(OUT)/output_executable
K = src/keyword
INC = -Isrc/common -Isrc/document -Isrc/server -Isrc/boolean -I$(K) -I$(K)/bloom
FLAGS = $(OPTS) -Wall -Wextra $(INC) -MMD -MP
BLOOM = $(addprefix $(OUT)/$(K)/bloom/,bloom_filter.o dpf.o matrix.o)
MULTI = $(addprefix $(OUT)/$(K)/,dmpf/dmpf.o dmpf/batch.o dmpf/cuckoo_hash.o dpf/dpf.o dpf/bitmap.o)
CORE = $(addprefix $(OUT)/src/,common/Client.o common/Crypto.o common/Document.o common/Record.o \
       setup/Setup.o single/SingleSearch.o single/Bucketing.o boolean/MultiSearch.o \
       boolean/BooleanSearch.o boolean/VolDP.o keyword/Corrections.o document/Retrieval.o \
       document/WriteBack.o document/Store.o update/Insert.o) $(BLOOM) $(MULTI)
APP = $(CORE) $(OUT)/src/common/Parser.o
FLOW = $(addprefix $(OUT)/tests/,flow.o single/SingleTests.o boolean/BooleanTests.o update/UpdateTests.o)

.PHONY: all demo test test-redis test-wire test-large sanitize test-keyword
all: $(CLI) $(OUT)/server

$(OUT)/%.o: %.cpp
	@mkdir -p "$(@D)"
	$(CXX) -std=c++17 -pthread $(FLAGS) -c "$<" -o "$@"

$(OUT)/%.o: %.c
	@mkdir -p "$(@D)"
	$(CC) -std=c11 $(FLAGS) -c "$<" -o "$@"

$(CLI): $(APP) $(OUT)/src/Controller.o
$(OUT)/flow: $(CORE) $(FLOW)
$(OUT)/bench_update: $(APP) $(OUT)/benchmarks/update/update.o
$(OUT)/bench_dmpf: $(APP) $(OUT)/benchmarks/dmpf/dmpf.o
$(OUT)/bench_boolean: $(APP) $(OUT)/benchmarks/boolean/boolean.o
$(OUT)/server: $(OUT)/src/server/Server.o $(OUT)/src/server/RedisSession.o
$(OUT)/wire_test: $(CORE) $(OUT)/tests/redis/wire.o $(OUT)/src/server/RedisSession.o
$(OUT)/server $(OUT)/wire_test: EXTRA_LIBS = -lhiredis
$(CLI) $(OUT)/flow $(OUT)/server $(OUT)/wire_test $(OUT)/bench_update $(OUT)/bench_dmpf $(OUT)/bench_boolean:
	$(CXX) $(OPTS) $^ -pthread $(EXTRA_LIBS) -lcrypto -o "$@"

$(OUT)/check_merge: $(OUT)/tests/keyword/check_merge.o $(BLOOM)
	$(CC) $(OPTS) $^ -lcrypto -o "$@"

demo: $(CLI)
	$(CLI) $(CONFIG) --memory --verify

test-keyword:
	$(MAKE) -C $(K) OUT="$(abspath $(OUT))/keyword" test

.PHONY: test-flow
test: test-keyword test-flow
test-flow: $(OUT)/flow $(CLI) $(OUT)/check_merge
	$(OUT)/check_merge
	$(OUT)/flow
	@if test -d data/emails_parsed; then \
	    $(CLI) $(CONFIG) --memory --verify enron enron oil oil desk desk missing_dswsse enron; \
	else \
	    echo "Skipping the corpus query. Supply documents in data/emails_parsed/ to enable it."; \
	fi

test-wire: $(OUT)/wire_test
	python3 -B tests/redis/wire.py "$(OUT)/wire_test"

test-redis: all
	python3 -B tests/redis/redis_flow.py "$(OUT)" "$(CONFIG)"

test-large: $(CLI)
	python3 -B tests/single/large.py "$(OUT)" "$(CONFIG)"

sanitize:
	ASAN_OPTIONS=detect_leaks=0 $(MAKE) OUT=build/san OPTS="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -no-pie" test-flow

.PHONY: benchmark benchmark-lex10 benchmark-lex10-redis benchmark-dmpf benchmark-update benchmark-boolean benchmark-boolean-redis
benchmark: $(CLI)
	python3 -B benchmarks/single/run.py "$(CLI)" "$(CONFIG)"

benchmark-lex10: $(CLI)
	python3 -B benchmarks/single/run.py "$(CLI)" "$(CONFIG)" --lex10

benchmark-lex10-redis: all
	python3 -B benchmarks/single/run.py "$(CLI)" "$(CONFIG)" --lex10 --redis

benchmark-dmpf: $(OUT)/bench_dmpf
	$<

benchmark-update: $(OUT)/bench_update
	$<

benchmark-boolean: $(OUT)/bench_boolean
	python3 -B benchmarks/boolean/boolean.py "$(OUT)" memory

benchmark-boolean-redis: $(OUT)/bench_boolean $(OUT)/server
	python3 -B benchmarks/boolean/boolean.py "$(OUT)" redis

-include $(wildcard $(OUT)/*/*.d $(OUT)/*/*/*.d $(OUT)/*/*/*/*.d)
