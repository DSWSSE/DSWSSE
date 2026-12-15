# DSWSSE

DSWSSE searches encrypted documents by keyword or Boolean expression. The client builds an encrypted Bloom filter index, combines responses from two query parties, and retrieves fixed-size document blocks from memory or Redis. Both keyword parties run in one process. The client keeps keys, document metadata, and cached blocks in memory for the duration of a session.

## Build

Run commands from the project root. The build requires GNU Make, C11 and C++17 compilers, POSIX threads, and OpenSSL development headers. The Redis server adapter also requires hiredis.

```sh
make build/output_executable
```

Run `make` to build both the client and the Redis adapter. Build products go to `build/`.

## Document input

The project includes 10,000 preprocessed emails in `data/emails_parsed/`. The preprocessing vocabulary is available in `data/emails_parser/include_keywords.txt`. The client reads keywords directly from each email.

For a custom corpus, use one file per document with unpadded numeric filenames starting at 0. The first line contains comma-separated, case-sensitive keywords. The remaining bytes form the document body. An empty first line represents a document without keywords.

```text
energy,market,oil
The energy market report covers oil prices.
```

[DSWSSE_search.conf](config/DSWSSE_search.conf) controls the client. Relative paths resolve from the working directory. Set `folder_emails` to the input directory and `N_emails` to the document limit, or use `-1` to load every file. Use `Bloom_bits = 0` to select a filter length by corpus size. The default `Keywords_per_filter` is 128.

## Queries

Use the memory backend for a single keyword or a sequence of keywords. Each keyword triggers a separate search within the same session.

```sh
build/output_executable config/DSWSSE_search.conf --memory oil market
```

Quote the entire Boolean expression. Parentheses override the default precedence of `NOT`, `AND`, then `OR`. The complement covers all document IDs in the current session.

```sh
build/output_executable config/DSWSSE_search.conf --boolean '(oil OR market) AND NOT gas'
```

Boolean search returns document IDs. Add `--fetch --memory` to retrieve the bodies from memory. The document store must contain enough uncached blocks for the requested documents and randomized padding. Use `--verify` to compare results with the input documents.

### Redis

Start Redis locally. In one terminal, launch the adapter with its listening port and the Redis port. In another terminal, run the client with the same adapter port in the configuration file.

```sh
build/server 59090 6379
```

```sh
build/output_executable config/DSWSSE_search.conf oil
```

The adapter handles one client session. It stores encrypted blocks in a session-specific Redis hash and removes the hash when the session ends. Restart the adapter for each new session.

## Source layout

| Directory | Responsibility |
| --- | --- |
| [src/common](src/common) | Client interface, document parsing, record encoding, encryption, and timing |
| [src/setup](src/setup) | Filter construction, matrix initialization, document mapping, and bucket assignment |
| [src/keyword](src/keyword/README.md) | Bloom filters, distributed point functions, bitmap operations, and false-positive correction |
| [src/single](src/single) | Single-keyword queries and bucket targets |
| [src/boolean](src/boolean) | Multi-keyword queries, Boolean expressions, and volume padding |
| [src/document](src/document) | Block retrieval, authentication, caching, and randomized write-back |
| [src/update](src/update) | Document insertion and incremental index updates |
| [src/server](src/server) | TCP framing and Redis session management |

[Client.h](src/common/Client.h) exposes the application interface. [Controller.cpp](src/Controller.cpp) implements the command line.

## Document lifecycle

The client encodes each document into 1,024-byte plaintext blocks, including a 16-byte header. Each block has a stable ID and a version counter. The client derives storage addresses from the ID and version and authenticates encrypted blocks with AES-GCM.

Single-keyword retrieval pads requests to the keyword bucket target. Boolean retrieval applies volume padding after subtracting cached blocks. The client authenticates a batch before retiring its storage addresses. Write-back selects cached blocks, encrypts them with fresh nonces, and advances their versions after the store acknowledges the write.

`Client::insert` appends filter columns, assigns block IDs, initializes versions, updates bucket and correction metadata, and places the document blocks in the client cache. `Client::flush` writes all remaining cached blocks to the store. The API supports insertion within a session. Deletion and cross-session recovery are outside its scope.

## Build targets

The benchmark drivers use Python 3 and read files from `data/emails_parsed/`. Redis targets require `redis-server`, `redis-cli`, hiredis, and permission to open local TCP sockets. They manage their own temporary Redis instance.

| Command | Operation | Minimum corpus |
| --- | --- | ---: |
| `make benchmark` | Frequency-based single-keyword workload | 8,192 |
| `make benchmark-lex10` | Lexicographic single-keyword workload | 8,192 |
| `make benchmark-lex10-redis` | Lexicographic workload with Redis | 8,192 |
| `make benchmark-dmpf` | Multi-keyword search and correction | 8,192 |
| `make benchmark-boolean` | Boolean document retrieval and write-back | 8,192 |
| `make benchmark-boolean-redis` | Boolean document retrieval and write-back with Redis | 8,192 |
| `make benchmark-update` | Insertion into the client cache | 8,292 |

The drivers create output directories under `results/`. The `fetched` field counts encrypted blocks read from storage, including padding and excluding cache hits. Single-keyword total latency includes keyword search, document retrieval, and write-back. Boolean document latency excludes keyword search. Its total combines document retrieval and write-back.

Run `make test-flow` for the client module or `make test` for the complete suite. The Go bitmap package requires Linux amd64 and Go. The client suite can run without a corpus. The corpus query runs when the default input directory is present.
