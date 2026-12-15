#include "Client.h"
#include "Random.h"
#include <algorithm>
#include <stdexcept>

namespace ds {
using namespace std;

void Client::writeBack(size_t count) {
    if (!count) return;
    vector<uint32_t> ids;
    ids.reserve(cache.size());
    for (const auto& item: cache) ids.push_back(item.first);
    Random rng;
    shuffle(ids.begin(),ids.end(),rng);
    for (size_t base=0; base<count; base+=BatchLimit) {
        size_t end = min(base+BatchLimit,count);
        Addresses keys;
        Blocks blocks;
        for (size_t i=base; i<end; ++i) {
            uint32_t id = ids[i];
            if (versions[id]==UINT64_MAX) throw overflow_error("Block version exhausted");
            uint64_t next = versions[id]+1;
            keys.push_back(address(id,next));
            blocks.push_back(seal(id,next,cache.at(id)));
        }
        storage.put(keys,blocks);
        // A failed batch leaves all its versions and cached plaintext intact.
        for (size_t i=base; i<end; ++i) {
            ++versions[ids[i]];
            auto it = cache.find(ids[i]);
            cacheBytes -= sizeof(it->first)+it->second.size();
            cache.erase(it);
        }
    }
}

size_t Client::flush() {
    size_t n = cached();
    writeBack(n);
    return n;
}
} // namespace ds
