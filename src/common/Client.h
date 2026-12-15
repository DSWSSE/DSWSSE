#pragma once
#include "Document.h"
#include "Store.h"
#include <memory>
#include <unordered_map>

extern "C" {
#include "bloom_filter.h"
}

namespace ds {
struct Settings {
    size_t large = 400, small = 200, largeGroups = 6;
    uint32_t bits = 0; // zero selects Table IV by original document count
    size_t keywordsPerFilter = 128; // zero keeps a single column per document
};

struct Bucket { size_t id, target; };

// Logical data lengths. No allocator, hash table, or temporary buffer overhead.
struct StorageStats {
    size_t matrix, documents, offsetsAndVersions, buckets, columnMap, keys, correctionBytes;
};

struct Stats {
    size_t bucket{}, target{}, candidates{}, hits{}, fetched{}, padding{}, rejected{};
    size_t before{}, written{}, after{}, recoveryWrites{}, extraWrites{};
    size_t cacheBeforeBytes{}, cacheAfterBytes{};
    double keygenMs{}, partyMs[2]{}, mergeMs{};
    double keywordMs{}, documentMs{}, writeMs{};
};

struct Match { uint32_t id; std::string body; };
struct Result { std::vector<Match> documents; Stats stats; };

void verifyBoolean(const std::vector<Document>&, const std::string& expression,
                   const std::vector<uint32_t>& result);

class Client {
public:
    Client(Store&, const std::vector<Document>&, Settings settings = {});
    uint32_t insert(const Document&, double* insertMs = nullptr);
    // One list of exact document IDs per input keyword, in input order.
    std::vector<std::vector<uint32_t>> multiLookup(const std::vector<std::string>& words) const;
    // Boolean operations run locally over exact document IDs, without fetching bodies.
    std::vector<uint32_t> booleanLookup(const std::string& expression) const;
    // Document stage only. Input is the sorted, unique result of booleanLookup.
    Result retrieveBoolean(const std::vector<uint32_t>& ids);
    Result search(const std::string& keyword);
    // Explicit drain for a final checkpoint or retry. Normal queries keep the stash.
    size_t flush();
    size_t cached() const { return cache.size(); }
    size_t chunks() const { return versions.size(); }
    size_t documentCount() const { return first.size()-1; }
    size_t columnCount() const { return columnDoc.size(); }
    uint32_t bits() const { return mask.bloomFilterSz; }
    StorageStats storageStats() const;
    Bucket bucket(const std::string&) const;
    std::vector<std::string> vocabulary() const;
    uint64_t version(size_t id) const { return versions.at(id); }

private:
    Store& storage;
    Blob key, addressKey;
    BloomClient mask{};
    std::unique_ptr<BloomMatrix, decltype(&freeBloomMatrix)> matrix{nullptr, freeBloomMatrix};
    // Client-only map from shuffled Bloom columns to original document IDs.
    std::vector<uint32_t> columnDoc;
    // Aidx: blocks of document d are [first[d], first[d+1]).
    std::vector<size_t> first;
    std::vector<uint64_t> versions;
    // Never rehash the original vocabulary: corrections use its bucket order.
    struct Member { size_t group, volume; };
    struct Added { Member member; uint32_t firstDoc; uint16_t firstBit; };
    std::unordered_map<std::string, Member> bown;
    std::unordered_map<std::string, Added> added;
    std::vector<size_t> targets;
    size_t limit, newGroupSize;
    std::vector<uint16_t> firstBits; // frozen bown iteration order
    Blob corrections;
    using Errors = std::unordered_map<std::string, std::vector<uint32_t>>;
    Errors appendedErrors;
    void correctBase(const std::string&, std::vector<uint32_t>&) const;
    void buildCorrections(const Errors&);
    void correct(const std::string&, std::vector<uint32_t>& ids) const;
    std::unordered_map<uint32_t, std::string> cache;
    size_t cacheBytes = 0;
    size_t largest = 1;

    Blob address(uint32_t id, uint64_t version) const;
    Blob seal(uint32_t id, uint64_t version, const std::string& data) const;
    std::vector<uint32_t> lookup(const std::string&, Stats&) const;
    std::vector<uint32_t> candidateIds(const uint8_t *packed) const;
    Result retrieve(const std::vector<uint32_t>& ids, const std::string* keyword, Stats stats);
    void fetch(const std::vector<uint32_t>&);
    void writeBack(size_t count);
};
}
