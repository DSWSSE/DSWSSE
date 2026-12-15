#include "Client.h"
#include <algorithm>
#include <stdexcept>

namespace ds {
using namespace std;
namespace {
constexpr size_t Group = 128;

// Within a group, encode skipped vocabulary entries with Golomb-Rice.
// Each affected word has a list of positive Elias gamma rank deltas,
// each followed by a continuation bit. Bits are packed LSB first.
struct Writer {
    Blob data;
    size_t pos = 0;

    void bit(unsigned value) {
        if (!(pos%8)) data.push_back(0);
        data[pos/8] |= (value & 1u) << (pos%8);
        ++pos;
    }
    void value(size_t x, unsigned n) {
        while (n) bit(x >> --n);
    }
    void rice(size_t gap, unsigned k) {
        for (size_t i=gap>>k; i; --i) bit(0);
        bit(1);
        value(gap,k);
    }
    void gamma(size_t delta) {
        unsigned n=1;
        for (size_t x=delta; x>1; x>>=1) { bit(0); ++n; }
        value(delta,n);
    }
};

// The table is generated locally, never deserialized from the server.
struct Reader {
    const uint8_t *data;
    size_t pos;
    unsigned bit() {
        size_t i=pos++;
        return (data[i/8] >> (i%8)) & 1u;
    }
    size_t zeros() {
        size_t n=0;
        while (!bit()) ++n;
        return n;
    }
    size_t extend(size_t x, size_t n) {
        while (n--) x=(x<<1)|bit();
        return x;
    }
    size_t rice(unsigned k) { return extend(zeros(),k); }
    size_t gamma() { return extend(1,zeros()); }
};
}

void Client::buildCorrections(const Errors& errors) {
    if (errors.empty()) return;
    const size_t groups = (bown.bucket_count()+Group-1)/Group;
    // Temporary sparse list, in the local bucket order of the finished bown.
    struct Record { size_t group, gap; const vector<uint32_t>* ranks; };
    vector<Record> records;
    records.reserve(errors.size());
    size_t gap=0;
    for (size_t b=0; b<bown.bucket_count(); ++b) {
        if (b%Group==0) gap=0;
        for (auto it=bown.begin(b); it!=bown.end(b); ++it) {
            auto fp=errors.find(it->first);
            if (fp==errors.end()) { ++gap; continue; }
            records.push_back({b/Group,gap,&fp->second});
            gap=0;
        }
    }

    // Pick the shortest Rice encoding using the actual gap distribution.
    unsigned k=0;
    size_t best=SIZE_MAX;
    for (unsigned r=0; r<=7; ++r) {
        size_t cost=0;
        for (const auto& rec: records) cost+=(rec.gap>>r)+1+r;
        if (cost<best) { best=cost; k=r; }
    }
    Writer bits;
    vector<size_t> offsets;
    offsets.reserve(groups+1);
    for (const auto& rec: records) {
        while (offsets.size()<=rec.group) offsets.push_back(bits.pos);
        bits.rice(rec.gap,k);
        size_t next=0;
        for (auto rank: *rec.ranks) {
            bits.gamma(rank-next+1);
            next=size_t(rank)+1;
            bits.bit(rank!=rec.ranks->back());
        }
    }
    offsets.resize(groups+1,bits.pos);

    // Two header bytes, little-endian bit offsets (including a sentinel), payload.
    // Widen offsets automatically if a large or dense corpus needs more bits.
    unsigned width=bits.pos<=UINT16_MAX ? 2 : bits.pos<=UINT32_MAX ? 4 : 8;
    corrections.reserve(2+offsets.size()*width+bits.data.size());
    corrections.push_back(k);
    corrections.push_back(width);
    for (size_t off: offsets)
        for (unsigned j=0; j<width; ++j) corrections.push_back(off>>(8*j));
    corrections.insert(corrections.end(),bits.data.begin(),bits.data.end());
}

void Client::correct(const string& word, vector<uint32_t>& ids) const {
    if (ids.empty()) return;
    if (bown.count(word)) {
        correctBase(word,ids);
    } else {
        auto term=added.find(word);
        if (term==added.end()) { ids.clear(); return; }
        ids.erase(ids.begin(),lower_bound(ids.begin(),ids.end(),term->second.firstDoc));
    }
    auto errors=appendedErrors.find(word);
    if (errors==appendedErrors.end()) return;
    auto it=errors->second.begin();
    size_t out=0;
    for (auto id: ids) {
        if (it!=errors->second.end() && *it==id) ++it;
        else ids[out++]=id;
    }
    ids.resize(out);
}

// Appends only add higher IDs, so the original candidate ranks remain valid.
void Client::correctBase(const string& word, vector<uint32_t>& ids) const {
    if (corrections.empty()) return;
    const size_t bucket=bown.bucket(word), group=bucket/Group;
    const size_t groups=(bown.bucket_count()+Group-1)/Group;
    const unsigned k=corrections[0], width=corrections[1];
    auto offset=[&](size_t i) {
        size_t v=0;
        for (unsigned j=width; j; --j) v=(v<<8)|corrections[2+i*width+j-1];
        return v;
    };
    Reader reader{corrections.data()+2+(groups+1)*width,offset(group)};
    const size_t end=offset(group+1);
    if (reader.pos==end) return;

    size_t wanted=0;
    for (size_t b=group*Group; b<bucket; ++b) wanted+=bown.bucket_size(b);
    for (auto it=bown.begin(bucket); it->first!=word; ++it) ++wanted;
    size_t index=0;
    while (reader.pos<end) {
        index+=reader.rice(k);
        if (index>wanted) return;
        size_t next=0, write=0;
        do {
            size_t rank=next+reader.gamma()-1;
            if (index==wanted) {
                if (rank>=ids.size()) throw logic_error("Invalid Bloom correction rank");
                // Remove ranks in one pass over the original sorted candidates.
                if (!next) write=rank;
                else while (next<rank) ids[write++]=ids[next++];
            }
            next=rank+1;
        } while (reader.bit());
        if (index==wanted) {
            while (next<ids.size()) ids[write++]=ids[next++];
            ids.resize(write);
            return;
        }
        ++index;
    }
}
}
