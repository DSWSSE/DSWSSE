# Keyword index

The keyword index maps each document to one or more encrypted Bloom filter columns. The client tracks the document ID for each column so that a search returns a document only once.

## Index construction

[Setup.cpp](../setup/Setup.cpp) sorts and deduplicates each document's keywords. It splits them into groups of up to 128 by default. A document with no keywords receives one empty filter. Each keyword sets seven positions derived from SHA-256.

[bloom_filter.c](bloom/bloom_filter.c) masks each filter using its physical column ID. [matrix.c](bloom/matrix.c) transposes the encrypted columns into packed rows. A row contains one bit per filter column. Appending columns preserves existing ciphertext and keeps the logical response length independent of allocated capacity.

## Single-keyword search

[SingleSearch.cpp](../single/SingleSearch.cpp) generates a pair of distributed point function (DPF) keys for each selected row. Each party expands its selectors and aggregates the encrypted rows. The client combines both responses, removes the masks, intersects the seven bitmaps within each column, and merges columns by document ID. The document layer verifies candidates against the exact keyword list after decryption.

## Multi-keyword search

[MultiSearch.cpp](../boolean/MultiSearch.cpp) uses a distributed multi-point function (DMPF) to request positions for several keywords in one operation. The two parties evaluate in parallel. The client reconstructs one candidate list per input keyword and corrects false positives before evaluating Boolean expressions.

[Corrections.cpp](Corrections.cpp) groups the initial vocabulary by sets of 128 hash buckets. It encodes false positives as positions in sorted candidate lists. The initial hash table retains its layout throughout the session. New terms and additional false positives are stored separately.

## Insertion

[Insert.cpp](../update/Insert.cpp) checks existing terms against the new document's filters. For filters up to 65,536 bits, the client caches the first hash position in a 16-bit integer. If that bit is clear in every new column, the term cannot match. Otherwise the client checks all seven positions. Larger filters use the full check directly.

The client appends masked columns and updates block counts once per matching document. For a newly introduced term, its first document ID excludes all earlier false positives.

## Components

| Path | Purpose |
| --- | --- |
| [bloom/](bloom) | Filter construction, masking, matrix operations, and single-keyword DPF queries |
| [dpf_core.h](dpf_core.h) | Shared DPF tree and key representation |
| [dpf/](dpf) | DPF evaluation and bitmap support for multi-point queries |
| [dmpf/](dmpf) | Cuckoo hashing, DMPF keys, and batched evaluation |
| [bitmap/](bitmap) | Go and amd64 assembly bitmap operations |

See the [project guide](../../README.md) for build commands, input format, and client usage.
