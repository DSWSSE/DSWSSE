#include "Parser.h"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <sstream>

namespace fs = std::filesystem;

void Parser::parse_documents(std::vector<Document>& documents,
                             const std::unordered_map<std::string,std::string>& config) {
    const int limit = std::stoi(config.at("N_emails"));
    std::vector<fs::path> files;
    for (const auto& entry : fs::directory_iterator(config.at("folder_emails")))
        if (entry.is_regular_file()) files.push_back(entry.path());
    // Numeric names in emails_parsed are unpadded. Keep IDs stable across runs.
    std::sort(files.begin(),files.end(),[](const auto& a,const auto& b) {
        auto x=a.filename().native(), y=b.filename().native();
        return x.size()==y.size() ? x<y : x.size()<y.size();
    });
    for (const auto& path : files) {
        if (limit>=0 && documents.size()>=static_cast<size_t>(limit)) break;
        std::ifstream file(path,std::ios::binary);
        std::string line;
        if (!std::getline(file,line)) throw std::runtime_error("Cannot read "+path.string());
        if (!line.empty() && line.back()=='\r') line.pop_back();
        std::istringstream input(line);
        std::vector<std::string> words;
        for (std::string word; std::getline(input,word,',');)
            if (!word.empty()) words.push_back(word);
        std::string body((std::istreambuf_iterator<char>(file)),std::istreambuf_iterator<char>());
        documents.emplace_back(words,true,body);
    }
}
