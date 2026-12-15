#include "Client.h"
#include "Parser.h"
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>

using namespace std;
using namespace ds;

// Compare against the original keywords, independent of the Bloom filters.
static vector<vector<uint32_t>> reference(const vector<Document>& docs,
                                          const vector<string>& words) {
    vector<vector<uint32_t>> result(words.size());
    for (size_t id=0; id<docs.size(); ++id) {
        auto terms = docs[id].get_keywords();
        for (size_t i=0; i<words.size(); ++i)
            if (find(terms.begin(),terms.end(),words[i])!=terms.end()) result[i].push_back(id);
    }
    return result;
}

int main() try {
    using Clock = chrono::steady_clock;
    constexpr int rounds = 5;
    auto stamp = chrono::system_clock::now().time_since_epoch();
    string dir = "results/dmpf/dmpf_" + to_string(chrono::duration_cast<chrono::microseconds>(stamp).count());
    filesystem::create_directories(dir);
    ofstream csv;
    csv.exceptions(ios::badbit | ios::failbit);
    csv.open(dir+"/summary.csv");
    csv << "emails,bf_bits,columns,keywords,rounds,mean_query_ms\n" << fixed << setprecision(4);
    cout << fixed << setprecision(2);
    for (size_t n : {1024,2048,4096,8192}) {
        vector<Document> docs;
        Parser::parse_documents(docs,{{"N_emails",to_string(n)},{"folder_emails","./data/emails_parsed/"}});
        if (docs.size()!=n) throw runtime_error("Incomplete dataset");
        MemoryStore store;
        Settings settings;
        Client client(store,docs,settings);
        auto vocab = client.vocabulary();
        if (vocab.size()<8) throw runtime_error("Too few keywords");
        vocab.resize(8);
        cout << n << " emails, correction_bytes=" << client.storageStats().correctionBytes;
        for (const auto& word : vocab) cout << " " << word;
        cout << endl;
        auto expected = reference(docs,vocab);
        for (size_t g : {2,4,6,8}) {
            vector<string> query(vocab.begin(),vocab.begin()+g);
            double total = 0;
            for (int r=0; r<=rounds; ++r) {
                auto start = Clock::now();
                auto result = client.multiLookup(query);
                auto elapsed = chrono::duration<double,milli>(Clock::now()-start).count();
                if (result.size()!=g || !equal(result.begin(),result.end(),expected.begin()))
                    throw runtime_error("DMPF and exact plaintext matches differ");
                if (r) total += elapsed;
            }
            cout << "  " << g << " keywords  " << total/rounds << " ms/query" << endl;
            csv << n << ',' << client.bits() << ',' << client.columnCount() << ',' << g
                << ',' << rounds << ',' << total/rounds << '\n';
        }
    }
    csv.close();
    cout << "All exact matches verified. " << dir << "/summary.csv\n";
} catch (const exception& e) {
    cerr << e.what() << '\n';
    return 1;
}
