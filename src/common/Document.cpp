#include "Document.h"

Document::Document(const std::vector<std::string>& keywords, bool real, const std::string& data)
    : keywords(keywords), real(real), data(data) {}

std::vector<std::string> Document::get_keywords() const {
    return keywords;
}

std::string Document::get_data() const {
    return data;
}
