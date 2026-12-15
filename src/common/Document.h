#pragma once
#include <string>
#include <vector>

// Input record. The client encodes and splits it into fixed-size storage blocks.
class Document {
    std::vector<std::string> keywords;
    bool real = false;
    std::string data;

public:
    Document() = default;
    Document(const std::vector<std::string>& keywords, bool real, const std::string& data);
    std::vector<std::string> get_keywords() const;
    std::string get_data() const;
    bool isReal() const { return real; }
};
