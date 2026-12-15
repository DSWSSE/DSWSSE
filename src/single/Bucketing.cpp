#include "Client.h"

namespace ds {
using namespace std;

Bucket Client::bucket(const string& word) const {
    auto it = bown.find(word);
    if (targets.empty()) return {0,1};
    size_t group = targets.size()-1;
    if (it!=bown.end()) group=it->second.group;
    else if (auto term=added.find(word); term!=added.end()) group=term->second.member.group;
    return {group,targets[group]};
}
} // namespace ds
