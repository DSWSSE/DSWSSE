#pragma once
#include "Store.h"
#include <string>
#include <vector>

namespace ds {
constexpr uint32_t FirstBitCapacity = uint32_t(UINT16_MAX)+1;
constexpr size_t Payload = PlainBytes - 4 - 8 - 4;
void appendInt(std::string&, uint64_t, int bytes = 4);
uint64_t readInt(const std::string&, size_t& offset, size_t bytes = 4);
std::string encode(const std::vector<std::string>& words, const std::string& body);
bool extract(const std::string& record, const std::string* word, std::string& body);
}
