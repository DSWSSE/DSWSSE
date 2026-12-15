#include "Client.h"
#include "Record.h"
#include "Timing.h"
#include <algorithm>
#include <stdexcept>

namespace ds {
using namespace std;

uint32_t Client::insert(const Document& doc, double* insertMs) {
    auto words = doc.get_keywords();
    sort(words.begin(),words.end());
    words.erase(unique(words.begin(),words.end()),words.end());
    words.erase(remove(words.begin(),words.end(),string{}),words.end());
    for (const auto& word: words)
        if (word.find('\0')!=string::npos) throw invalid_argument("Invalid keyword");
    if (words.size()>UINT32_MAX) throw length_error("Too many keywords");
    auto record = encode(words,doc.get_data());
    vector<string> parts;
    for (size_t pos=0; pos<record.size(); pos+=Payload)
        parts.push_back(record.substr(pos,Payload));
    if (parts.size()>UINT32_MAX-chunks()) throw length_error("Too many blocks");

    auto start = Clock::now();
    const size_t count = words.empty() ? 1 : 1+(words.size()-1)/limit;
    if (count>UINT32_MAX-columnCount()) throw length_error("Too many Bloom columns");
    const uint32_t id = documentCount();
    const size_t bytes = (size_t(bits())+7)/8;
    if (count>SIZE_MAX/bytes) throw length_error("Index too large");
    Blob filters(bytes*count);
    vector<ServerStorage> rows(count);
    vector<const char*> raw;
    size_t begin=0;
    for (size_t i=0; i<count; ++i) {
        size_t end=begin+min(limit,words.size()-begin);
        raw.clear();
        while (begin<end) raw.push_back(words[begin++].c_str());
        if (generateBloomFilter(filters.data()+i*bytes,raw.data(),raw.size(),bits()))
            throw runtime_error("Cannot build Bloom filter");
    }

    // Compute new term positions before committing any index changes.
    vector<pair<const string*,uint16_t>> newTerms;
    for (const auto& word: words) {
        if (bown.count(word) || added.count(word)) continue;
        uint32_t idx[BLOOM_FILTER_K]={};
        if (bits()<=FirstBitCapacity && bloomIndexes(idx,word.c_str(),bits()))
            throw runtime_error("Cannot hash new keyword");
        newTerms.emplace_back(&word,uint16_t(idx[0]));
    }

    // Check only the new filters. A word hitting multiple columns contributes once.
    vector<pair<Member*,const string*>> hits;
    auto check = [&](const string& word, Member& member, uint16_t bit0) {
        if (bits()<=FirstBitCapacity) {
            // A match needs this bit in at least one column of the new document.
            size_t j=0;
            while (j<count && !(filters[j*bytes+bit0/8] & (0x80u >> (bit0%8)))) ++j;
            if (j==count) return;
        }
        uint32_t idx[BLOOM_FILTER_K];
        if (bloomIndexes(idx,word.c_str(),bits())) throw runtime_error("Cannot hash keyword");
        for (size_t i=0; i<count; ++i) {
            auto bf=filters.data()+i*bytes;
            bool hit=true;
            for (auto bit: idx)
                if (!(bf[bit/8] & (0x80u >> (bit%8)))) { hit=false; break; }
            if (hit) {
                bool exact=binary_search(words.begin(),words.end(),word);
                hits.emplace_back(&member,exact ? nullptr : &word);
                break;
            }
        }
    };
    if (!words.empty()) {
        size_t pos=0;
        for (auto& entry: bown) check(entry.first,entry.second,firstBits.empty()?0:firstBits[pos++]);
        for (auto& entry: added) check(entry.first,entry.second.member,entry.second.firstBit);
    }
    for (size_t i=0; i<count; ++i) {
        auto client=mask;
        client.docId=columnCount()+i;
        auto bf=filters.data()+i*bytes;
        if (maskBloomFilter(&client,bf,bytes)) throw runtime_error("Cannot mask index");
        rows[i]={bf,bytes,bits()};
    }
    auto ptr=matrix.release();
    int rc=appendBloomColumns(&ptr,rows.data(),count);
    matrix.reset(ptr);
    if (rc) throw runtime_error("Cannot append index columns");
    columnDoc.insert(columnDoc.end(),count,id);

    const size_t base=chunks();
    versions.insert(versions.end(),parts.size(),0);
    first.push_back(chunks());
    for (auto [member,error]: hits) {
        member->volume+=parts.size();
        auto& target=targets[member->group];
        target=max(target,member->volume);
        largest=max(largest,target);
        if (error) appendedErrors[*error].push_back(id);
    }
    for (auto [word,bit0]: newTerms) {
        if (added.size()%newGroupSize==0) targets.push_back(0);
        added.emplace(*word,Added{{targets.size()-1,parts.size()},id,bit0});
        targets.back()=max(targets.back(),parts.size());
        largest=max(largest,targets.back());
    }
    for (size_t i=0; i<parts.size(); ++i) {
        cacheBytes+=sizeof(uint32_t)+parts[i].size();
        cache.emplace(base+i,move(parts[i]));
    }
    if (insertMs) *insertMs=elapsed(start);
    return id;
}
} // namespace ds
