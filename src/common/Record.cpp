#include "Client.h"
#include "Record.h"
#include "Crypto.h"
#include <stdexcept>

namespace ds {
using namespace std;

void appendInt(string& out, uint64_t value, int bytes) {
    for (int i=bytes-1; i>=0; --i) out.push_back(char(value >> (8*i)));
}

uint64_t readInt(const string& in, size_t& offset, size_t bytes) {
    if (offset > in.size() || bytes > in.size()-offset) throw runtime_error("Truncated record");
    uint64_t value = 0;
    while (bytes--) value = (value << 8) | static_cast<unsigned char>(in[offset++]);
    return value;
}

// Store exact keyword boundaries and the unmodified body, including embedded newlines.
// Each encrypted chunk binds a stable global ID, its version and the payload length.
string encode(const vector<string>& words, const string& body) {
    string record;
    appendInt(record, words.size());
    for (const auto& w: words) {
        if (w.size() > UINT32_MAX) throw length_error("Oversized keyword");
        appendInt(record, w.size());
        record += w;
    }
    record += body;
    return record;
}

bool extract(const string& record, const string* word, string& body) {
    size_t pos = 0;
    auto remaining = readInt(record, pos);
    bool match = !word; // Boolean IDs have already passed exact correction.
    while (remaining--) {
        size_t n = readInt(record, pos);
        if (n > record.size()-pos) throw runtime_error("Invalid keyword length");
        if (word && record.compare(pos,n,*word) == 0) match = true;
        pos += n;
    }
    if (match) body = record.substr(pos);
    return match;
}

Blob Client::address(uint32_t id, uint64_t v) const {
    string input;
    appendInt(input,id);
    appendInt(input,v,8);
    return Crypto::SHA256(addressKey,input);
}

Blob Client::seal(uint32_t id, uint64_t v, const string& data) const {
    if (data.size() > Payload) throw length_error("Oversized block");
    string plain;
    appendInt(plain,id);
    appendInt(plain,v,8);
    appendInt(plain,data.size());
    plain += data;
    plain.resize(PlainBytes,0);
    return Crypto::GCM_encrypt(key,plain);
}
} // namespace ds
