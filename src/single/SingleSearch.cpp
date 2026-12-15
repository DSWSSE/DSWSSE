#include "Client.h"
#include "Timing.h"
#include <algorithm>
#include <stdexcept>

namespace ds {
using namespace std;

namespace {
struct Query {
    QueryContext q{};
    ~Query() { freeDPFContext(&q); }
};
}

// The two parties are simulated locally, each sees only its own selector keys.
// First AND the hash positions within each column, then OR by original document.
vector<uint32_t> Client::lookup(const string& word, Stats& stats) const {
    auto start = Clock::now();
    Query query;
    if (generateDPFKeys(&query.q,bits(),word.c_str())) throw runtime_error("DPF key generation failed");
    stats.keygenMs = elapsed(start);
    size_t stride = (columnCount()+7)/8;
    Blob replies[2] = {Blob(stride*BLOOM_FILTER_K),Blob(stride*BLOOM_FILTER_K)};
    for (int p=0; p<2; ++p) {
        start = Clock::now();
        if (serverProcessBatch(matrix.get(),query.q.dpf_keys[p],replies[p].data(),replies[p].size()))
            throw runtime_error("DPF server evaluation failed");
        stats.partyMs[p] = elapsed(start);
    }
    start = Clock::now();
    Blob packed(stride);
    if (mergeSharedColumns(&mask,columnCount(),&query.q,replies[0].data(),replies[1].data(),
                           replies[0].size(),packed.data(),packed.size()))
        throw runtime_error("DPF response merge failed");
    auto ids = candidateIds(packed.data());
    stats.mergeMs = elapsed(start);
    return ids;
}

Result Client::search(const string& word) {
    if (word.empty() || word.find('\0')!=string::npos) throw invalid_argument("Invalid keyword");
    auto start = Clock::now();
    Stats s;
    auto candidates = lookup(word,s);
    if (auto term=added.find(word); term!=added.end()) {
        auto startId=lower_bound(candidates.begin(),candidates.end(),term->second.firstDoc);
        s.rejected=startId-candidates.begin();
        candidates.erase(candidates.begin(),startId);
    }
    s.keywordMs = elapsed(start);
    return retrieve(candidates,&word,s);
}
} // namespace ds
