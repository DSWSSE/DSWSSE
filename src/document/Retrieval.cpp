#include "Client.h"
#include "Crypto.h"
#include "Record.h"
#include "Timing.h"
#include "VolDP.h"
#include <algorithm>
#include <random>
#include <stdexcept>
#include <unordered_set>

namespace ds {
using namespace std;

void Client::fetch(const vector<uint32_t>& ids) {
    for (size_t base=0; base<ids.size(); base+=BatchLimit) {
        size_t end = min(base+BatchLimit,ids.size());
        Addresses keys;
        for (size_t i=base; i<end; ++i) keys.push_back(address(ids[i],versions[ids[i]]));
        auto blocks = storage.read(keys);
        if (blocks.size()!=keys.size()) throw runtime_error("Incomplete read");
        vector<string> decoded;
        for (size_t j=0; j<blocks.size(); ++j) {
            uint32_t id = ids[base+j];
            if (blocks[j].size()!=CipherBytes) throw runtime_error("Missing or truncated block");
            string plain = Crypto::GCM_decryption(key,blocks[j]);
            size_t pos = 0;
            if (readInt(plain,pos)!=id || readInt(plain,pos,8)!=versions[id])
                throw runtime_error("Block ID or version mismatch");
            size_t n = readInt(plain,pos);
            if (n>Payload) throw runtime_error("Bad payload length");
            decoded.push_back(plain.substr(pos,n));
        }
        for (size_t j=0; j<decoded.size(); ++j) {
            auto [it,added] = cache.emplace(ids[base+j],move(decoded[j]));
            if (added) cacheBytes += sizeof(it->first)+it->second.size();
        }
        // Only retire old addresses after a complete authenticated batch is local.
        storage.retire(keys);
    }
}

Result Client::retrieveBoolean(const vector<uint32_t>& ids) {
    return retrieve(ids,nullptr,{});
}

Result Client::retrieve(const vector<uint32_t>& candidates, const string* word, Stats stats) {
    Result result{{},stats};
    auto& s = result.stats;
    auto start = Clock::now();
    vector<uint32_t> request;
    bool unknown=false;
    if (word) {
        unknown = !bown.count(*word) && !added.count(*word);
        auto group = bucket(*word);
        s.bucket = group.id;
        s.target = group.target;
        if (s.target > chunks()-cached()) {
            s.recoveryWrites = s.target - (chunks()-cached());
            writeBack(s.recoveryWrites);
        }
        request.reserve(s.target);
        if (unknown) s.rejected=candidates.size();
    }
    const vector<uint32_t> empty;
    const auto& matches = unknown ? empty : candidates;
    uint32_t previous=0;
    bool havePrevious=false;
    for (auto d: matches) {
        if (!word && (d>=documentCount() || (havePrevious && d<=previous)))
            throw invalid_argument("Expected increasing Boolean result IDs in range");
        previous=d;
        havePrevious=true;
        for (size_t id=first[d]; id<first[d+1]; ++id) {
            ++s.candidates;
            if (cache.count(id)) ++s.hits;
            else request.push_back(id);
        }
    }
    Random rng;
    const size_t real = request.size();
    if (!word) {
        // Apply VolDP once per query, after subtracting cached blocks.
        s.target = real + volDPPadding(rng);
        if (s.target > chunks()-cached())
            throw length_error("VolDP target exceeds available blocks");
        request.reserve(s.target);
    } else if (s.candidates>s.target) throw logic_error("Bloom candidates exceed setup capacity");
    const size_t target = s.target;
    unordered_set<uint32_t> selected(request.begin(),request.end());
    uniform_int_distribution<uint32_t> pick(0, chunks()-1);
    size_t tries = 4*(target-real);
    while (request.size()<target && tries>0) {
        --tries;
        uint32_t id = pick(rng);
        if (!cache.count(id) && selected.insert(id).second) request.push_back(id);
    }
    if (request.size()<target) {
        // Dense result/cache: sample the complement without an unbounded retry loop.
        vector<uint32_t> pool;
        for (size_t id=0; id<chunks(); ++id)
            if (!cache.count(id) && !selected.count(id)) pool.push_back(id);
        if (pool.size()<target-request.size()) throw logic_error("Insufficient padding pool");
        shuffle(pool.begin(),pool.end(),rng);
        request.insert(request.end(),pool.begin(),pool.begin()+(target-request.size()));
    }
    shuffle(request.begin(),request.end(),rng);
    s.padding = request.size()-real;
    s.fetched = request.size();
    fetch(request);
    // Only candidates get reassembled. Reject BF false positives even on cache hits.
    for (auto d: matches) {
        string record,body;
        for (size_t id=first[d]; id<first[d+1]; ++id) record += cache.at(id);
        if (extract(record,word,body)) result.documents.push_back({d,move(body)});
        else ++s.rejected;
    }
    s.documentMs = elapsed(start);

    start = Clock::now();
    s.before = cached();
    s.cacheBeforeBytes = cacheBytes;
    // Normally floor(50%). Keep enough valid remote blocks to pad even the
    // largest bucket on the next query, without a pool of dummy documents.
    size_t normal = cached()/2;
    size_t reserve = word && chunks()-cached() < largest ? largest-(chunks()-cached()) : 0;
    s.written = max(normal,reserve);
    s.extraWrites += s.written-normal;
    writeBack(s.written);
    s.after = cached();
    s.cacheAfterBytes = cacheBytes;
    s.writeMs = elapsed(start);
    return result;
}
} // namespace ds
