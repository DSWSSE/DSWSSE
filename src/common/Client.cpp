#include "Client.h"
#include <algorithm>

namespace ds {
using namespace std;

StorageStats Client::storageStats() const {
    size_t bucketBytes = targets.size()*sizeof(size_t)
                       + (firstBits.size()+added.size())*sizeof(uint16_t);
    for (const auto& entry: bown) bucketBytes += entry.first.size()+sizeof(Member);
    for (const auto& entry: added) bucketBytes += entry.first.size()+sizeof(Member)+sizeof(uint32_t);
    size_t errorBytes=corrections.size();
    for (const auto& entry: appendedErrors)
        errorBytes += entry.first.size()+entry.second.size()*sizeof(uint32_t);
    return {
        ((size_t(bits())+7)/8)*8*((columnCount()+7)/8),
        chunks()*(AddressBytes+CipherBytes),
        first.size()*sizeof(first[0])+versions.size()*sizeof(versions[0]),
        bucketBytes, columnCount()*sizeof(columnDoc[0]),
        key.size()+addressKey.size()+sizeof(mask.maskKey), errorBytes
    };
}

vector<string> Client::vocabulary() const {
    vector<string> words;
    for (const auto& item: bown) words.push_back(item.first);
    for (const auto& item: added) words.push_back(item.first);
    sort(words.begin(),words.end());
    return words;
}

vector<uint32_t> Client::candidateIds(const uint8_t *packed) const {
    Blob matched(documentCount(),0);
    for (size_t col=0; col<columnCount(); ++col)
        matched[columnDoc[col]] |= (packed[col/8] >> (col%8)) & 1;
    vector<uint32_t> ids;
    for (size_t d=0; d<matched.size(); ++d)
        if (matched[d]) ids.push_back(d);
    return ids;
}
} // namespace ds
