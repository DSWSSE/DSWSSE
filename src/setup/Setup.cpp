#include "Client.h"
#include "Crypto.h"
#include "Record.h"
#include "Random.h"
#include <algorithm>
#include <array>
#include <numeric>
#include <stdexcept>

namespace ds {
using namespace std;

namespace {
// Setup-only plaintext bitmaps. The same seven positions drive the DPF query.
// Weight every candidate by its chunk count, including Bloom false positives.
class BucketBuilder {
    using Positions = array<uint32_t,BLOOM_FILTER_K>;
    size_t stride;
    uint32_t bits;
    vector<uint64_t> rows;
    struct Entry {
        Positions indexes;
        vector<uint32_t> docs; // sorted, distinct, setup only
    };
    unordered_map<string,Entry> positions;
public:
    BucketBuilder(size_t columns,uint32_t width)
        : stride((columns+63)/64), bits(width), rows(stride*bits) {}

    uint32_t firstBit(const string& word) const { return positions.at(word).indexes[0]; }

    void add(const string& word,size_t column,uint32_t doc) {
        auto [it,fresh] = positions.try_emplace(word);
        if (fresh && bloomIndexes(it->second.indexes.data(),word.c_str(),bits))
            throw runtime_error("Cannot compute Bloom positions");
        it->second.docs.push_back(doc);
        for (auto bit: it->second.indexes)
            rows[bit*stride+column/64] |= uint64_t(1) << (column%64);
    }

    vector<pair<string,size_t>> volumes(const vector<size_t>& first,
                                        const vector<uint32_t>& columnDoc,
                                        unordered_map<string,vector<uint32_t>>& errors) const {
        // An epoch per keyword avoids clearing the whole document map each time.
        vector<size_t> seen(first.size()-1,0);
        vector<pair<string,size_t>> ranked;
        ranked.reserve(positions.size());
        vector<uint32_t> candidates;
        for (const auto& [word,entry]: positions) {
            const auto& index = entry.indexes;
            candidates.clear();
            const size_t epoch = ranked.size()+1;
            size_t count=0;
            for (size_t j=0; j<stride; ++j) {
                uint64_t hits = rows[index[0]*stride+j];
                for (size_t k=1; k<index.size() && hits; ++k)
                    hits &= rows[index[k]*stride+j];
                while (hits) {
                    auto doc = columnDoc[j*64+__builtin_ctzll(hits)];
                    if (seen[doc]!=epoch) {
                        seen[doc] = epoch;
                        candidates.push_back(doc);
                        count += first[doc+1]-first[doc];
                    }
                    hits &= hits-1;
                }
            }
            // The BF candidate set contains all exact matches. Only words with
            // extra hits need sorting into the same order as candidateIds().
            if (candidates.size() > entry.docs.size()) {
                sort(candidates.begin(),candidates.end());
                auto& ranks = errors[word];
                auto hit = entry.docs.begin();
                for (size_t i=0; i<candidates.size(); ++i) {
                    if (hit!=entry.docs.end() && *hit==candidates[i]) ++hit;
                    else ranks.push_back(i);
                }
            }
            ranked.emplace_back(word,count);
        }
        return ranked;
    }
};
}

Client::Client(Store& store, const vector<Document>& docs, Settings settings)
    : storage(store), key(Crypto::key_gen()), addressKey(Crypto::key_gen()) {
    if (docs.empty() || docs.size() > UINT32_MAX || !settings.large || !settings.small)
        throw invalid_argument("Invalid corpus or bucket sizes");
    mask.bloomFilterSz = settings.bits ? settings.bits : getOptimalBloomFilterSize(docs.size());
    if (generateBloomKeys(&mask)) throw runtime_error("Cannot generate index mask");
    // Split after deduplication. Empty documents retain one all-zero plaintext column.
    newGroupSize = settings.small;
    limit = settings.keywordsPerFilter ? settings.keywordsPerFilter : SIZE_MAX;
    vector<vector<string>> keywords;
    keywords.reserve(docs.size());
    size_t columns = 0;
    for (const auto& doc: docs) {
        auto words = doc.get_keywords();
        sort(words.begin(),words.end());
        words.erase(unique(words.begin(),words.end()),words.end());
        words.erase(remove(words.begin(),words.end(),string{}),words.end());
        const size_t n = words.empty() ? 1 : 1+(words.size()-1)/limit;
        if (n>UINT32_MAX-columns) throw length_error("Too many Bloom columns");
        columns += n;
        keywords.push_back(move(words));
    }

    const size_t bytes = (size_t(bits())+7)/8;
    if (bytes > SIZE_MAX/columns) throw length_error("Index too large");
    Blob ciphertext(bytes*columns);
    vector<ServerStorage> rows(columns);
    BucketBuilder builder(columns,bits());
    columnDoc.resize(columns);
    vector<uint32_t> order(columns);
    iota(order.begin(),order.end(),0u);
    Random rng;
    shuffle(order.begin(),order.end(),rng);
    size_t next = 0;
    Addresses addresses;
    Blocks blocks;
    first.push_back(0);
    for (size_t i=0; i<docs.size(); ++i) {
        auto words = move(keywords[i]);
        string record = encode(words,docs[i].get_data());
        for (size_t pos=0; pos<record.size(); pos+=Payload) {
            if (chunks() == UINT32_MAX) throw length_error("Too many blocks");
            uint32_t id = chunks();
            versions.push_back(0);
            addresses.push_back(address(id,0));
            blocks.push_back(seal(id,0,record.substr(pos,Payload)));
            if (blocks.size() == BatchLimit) {
                storage.put(addresses,blocks);
                addresses.clear();
                blocks.clear();
            }
        }
        first.push_back(chunks());
        size_t begin = 0;
        do {
            const uint32_t column = order[next++];
            columnDoc[column] = i;
            const size_t end = begin + min(limit,words.size()-begin);
            vector<const char*> raw;
            raw.reserve(end-begin);
            for (size_t j=begin; j<end; ++j) {
                builder.add(words[j],column,i);
                raw.push_back(words[j].c_str());
            }
            auto client = mask;
            // The physical column ID is unique even for siblings of the same email.
            client.docId = column;
            uint8_t *row = ciphertext.data()+bytes*column;
            if (encryptBloomFilter(&client,raw.data(),raw.size(),row,bytes))
                throw runtime_error("Cannot encrypt index");
            rows[column] = {row,bytes,bits()};
            begin = end;
        } while (begin<words.size());
    }
    if (!blocks.empty()) storage.put(addresses,blocks);
    matrix.reset(buildBloomMatrix(rows.data(),rows.size()));
    if (!matrix) throw runtime_error("Cannot transpose index");

    Errors errors;
    auto ranked = builder.volumes(first,columnDoc,errors);
    sort(ranked.begin(),ranked.end(),[](const auto& a, const auto& b){
        return a.second != b.second ? a.second > b.second : a.first < b.first;
    });
    size_t group = 0;
    for (size_t begin=0; begin<ranked.size(); ++group) {
        size_t width = group < settings.largeGroups ? settings.large : settings.small;
        size_t end = begin + min(width,ranked.size()-begin);
        size_t target = ranked[begin].second;
        if (!group) largest = target;
        targets.push_back(target);
        for (; begin<end; ++begin) bown.emplace(ranked[begin].first,Member{group,ranked[begin].second});
    }
    if (bits()<=FirstBitCapacity) {
        firstBits.reserve(bown.size());
        for (const auto& entry: bown) firstBits.push_back(builder.firstBit(entry.first));
    }
    buildCorrections(errors);
}
} // namespace ds
