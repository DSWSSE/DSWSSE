#include "Client.h"
#include <openssl/evp.h>
#include <algorithm>
#include <climits>
#include <condition_variable>
#include <exception>
#include <mutex>
#include <thread>
#include <stdexcept>

extern "C" {
#include "dmpf/dmpf.h"
}

namespace ds {
using namespace std;

namespace {
struct Keys {
    DMPFKey *party[2]{};
    ~Keys() { for (auto key : party) freeDMPFKey(key); }
};

// A server sees only one key and the encrypted matrix. Never combine selectors.
void evaluate(const BloomMatrix *matrix, const DMPFKey *key, uint32_t bytes, Blob& reply) {
    const size_t slots = key->outputBits / 8;
    thread_local unique_ptr<DMPFWorkspace,decltype(&freeDMPFWorkspace)>
        work(createDMPFWorkspace(),freeDMPFWorkspace);
    thread_local Blob selectors;
    selectors.resize(bytes * slots);
    if (!evalDMPFWithWorkspace(work.get(),key, bytes, selectors.data(), selectors.size()) ||
        aggregateSelectors(matrix,selectors.data(),slots,reply.data(),reply.size()))
        throw runtime_error("DMPF server evaluation failed");
}

// One synchronous caller owns this worker. It can have exactly one task in
// flight. The caller evaluates the other share while the worker runs.
class PartyWorker {
    struct Job {
        const BloomMatrix *matrix;
        const DMPFKey *key;
        uint32_t bytes;
        Blob& reply;
        exception_ptr failure{};
    };

    mutex lock;
    condition_variable changed;
    Job *pending = nullptr;
    bool stopping = false;
    thread worker;

    void run() {
        unique_lock<mutex> guard(lock);
        for (;;) {
            changed.wait(guard, [this]{ return pending || stopping; });
            if (stopping) return;
            auto& job = *pending;
            guard.unlock();
            try {
                evaluate(job.matrix,job.key,job.bytes,job.reply);
            } catch (...) {
                job.failure = current_exception();
            }
            guard.lock();
            pending = nullptr;
            changed.notify_one();
        }
    }

public:
    PartyWorker() : worker(&PartyWorker::run,this) {}
    ~PartyWorker() {
        {
            lock_guard<mutex> guard(lock);
            stopping = true;
        }
        changed.notify_one();
        worker.join();
    }

    void evaluatePair(const BloomMatrix *matrix, const Keys& keys, uint32_t bytes,
                      Blob (&replies)[2]) {
        Job job{matrix,keys.party[1],bytes,replies[1]};
        {
            lock_guard<mutex> guard(lock);
            pending = &job;
        }
        changed.notify_one();

        exception_ptr failure;
        try {
            evaluate(matrix,keys.party[0],bytes,replies[0]);
        } catch (...) {
            failure = current_exception();
        }
        // Even on failure, keep both keys and reply buffers alive until completion.
        unique_lock<mutex> guard(lock);
        changed.wait(guard, [this]{ return !pending; });
        if (failure) rethrow_exception(failure);
        if (job.failure) rethrow_exception(job.failure);
    }
};
}

vector<vector<uint32_t>> Client::multiLookup(const vector<string>& words) const {
    if (words.empty()) return {};
    if (words.size() > INT_MAX / 8 / BLOOM_FILTER_K) throw length_error("Too many keywords");
    const size_t slots = words.size() * BLOOM_FILTER_K;
    const uint32_t bytes = (size_t(bits())+7)/8;
    const size_t stride = (columnCount()+7)/8;
    if (SIZE_MAX/slots < max(size_t(bytes),stride)) throw length_error("Query too large");
    int depth = 1;
    while ((1u << depth) < bytes) ++depth;

    // One DMPF point per distinct BF byte. Each hash has a separate output
    // byte, even when two hashes select the same bit or a word repeats.
    thread_local vector<QueryContext> queries;
    thread_local vector<uint32_t> points, positions;
    thread_local Blob payload;
    queries.resize(words.size());
    positions.assign(bytes,UINT32_MAX);
    points.clear();
    payload.clear();
    for (size_t i=0; i<words.size(); ++i) {
        auto& q = queries[i];
        q.bits = bits();
        if (words[i].empty() || words[i].find('\0')!=string::npos)
            throw invalid_argument("Invalid keyword");
        if (bloomIndexes(q.indexes,words[i].c_str(),q.bits)) throw runtime_error("Hash failed");
        for (size_t k=0; k<BLOOM_FILTER_K; ++k) {
            uint32_t pos = q.indexes[k];
            auto& index = positions[pos/8];
            if (index == UINT32_MAX) {
                index = points.size();
                points.push_back(pos/8);
                payload.resize(points.size()*slots,0);
            }
            payload[index*slots+i*BLOOM_FILTER_K+k] = 0x80u >> (pos%8);
        }
    }
    thread_local vector<Bitmap> maps;
    thread_local vector<Bitmap*> values;
    maps.resize(points.size());
    values.resize(points.size());
    for (size_t i=0; i<points.size(); ++i) {
        maps[i] = {payload.data()+i*slots,uint32_t(slots*8)};
        values[i] = &maps[i];
    }
    // Keep the public bucket count independent of collisions.
    Keys keys;
    if (!genDMPFKeys(points.data(),values.data(),points.size(),depth,3,2*slots,
                     &keys.party[0],&keys.party[1]))
        throw runtime_error("DMPF key generation failed");
    thread_local Blob replies[2];
    for (auto& reply : replies) reply.resize(slots*stride);
    // Lazy initialization avoids creating threads for single-keyword DPF clients.
    thread_local PartyWorker worker;
    worker.evaluatePair(matrix.get(),keys,bytes,replies);

    vector<vector<uint32_t>> result;
    result.reserve(words.size());
    thread_local unique_ptr<BloomMerge,decltype(&freeBloomMerge)> merge(createBloomMerge(),freeBloomMerge);
    thread_local Blob packed;
    packed.resize(words.size()*stride);
    if (mergeSharedQueries(merge.get(),&mask,columnCount(),queries.data(),queries.size(),
                            replies[0].data(),replies[1].data(),replies[0].size(),
                            packed.data(),packed.size()))
        throw runtime_error("DMPF response merge failed");
    for (size_t i=0; i<words.size(); ++i) {
        result.push_back(candidateIds(packed.data()+i*stride));
        correct(words[i],result.back());
    }
    return result;
}
}
