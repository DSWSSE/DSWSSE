#include "Client.h"
#include "Parser.h"
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>

using namespace ds;
using namespace std;

int main() try {
    constexpr size_t offset=8192, batch=100, rounds=5;
    vector<Document> corpus;
    Parser::parse_documents(corpus,{{"N_emails",to_string(offset+batch)},{"folder_emails","./data/emails_parsed/"}});
    if (corpus.size()!=offset+batch) throw runtime_error("Incomplete dataset");
    vector<string> sample;
    for (size_t i=offset; i<corpus.size() && sample.size()<8; ++i) {
        auto terms=corpus[i].get_keywords();
        for (const auto& word: terms)
            if (find(sample.begin(),sample.end(),word)==sample.end()) {
                sample.push_back(word);
                break;
            }
    }
    if (sample.empty()) throw runtime_error("Empty verification sample");
    auto stamp=chrono::system_clock::now().time_since_epoch();
    string dir="results/update/update_"+to_string(chrono::duration_cast<chrono::microseconds>(stamp).count());
    filesystem::create_directories(dir);
    ofstream csv;
    csv.exceptions(ios::badbit | ios::failbit);
    csv.open(dir+"/summary.csv");
    csv<<"initial_emails,inserts_per_round,rounds,mean_insert_ms\n"<<fixed<<setprecision(4);
    cout<<fixed<<setprecision(4);
    for (size_t n: {1024,2048,4096,8192}) {
        vector<Document> initial(corpus.begin(),corpus.begin()+n);
        vector<vector<uint32_t>> expected(sample.size());
        for (size_t i=0; i<n+batch; ++i) {
            auto terms=corpus[i<n ? i : offset+i-n].get_keywords();
            for (size_t k=0; k<sample.size(); ++k)
                if (find(terms.begin(),terms.end(),sample[k])!=terms.end()) expected[k].push_back(i);
        }
        double total=0;
        for (size_t r=0; r<rounds; ++r) {
            MemoryStore store;
            Settings settings;
            settings.keywordsPerFilter=128;
            Client client(store,initial,settings);
            auto base=client.chunks();
            for (size_t i=0; i<batch; ++i) {
                double ms;
                auto id=client.insert(corpus[offset+i],&ms);
                if (id!=n+i) throw runtime_error("Unexpected document ID");
                total+=ms;
            }
            if (store.size()!=base || client.cached()!=client.chunks()-base ||
                client.multiLookup(sample)!=expected)
                throw runtime_error("Insertion verification failed");
        }
        double mean=total/(batch*rounds);
        cout<<n<<" initial emails, "<<mean<<" ms/insert"<<endl;
        csv<<n<<','<<batch<<','<<rounds<<','<<mean<<'\n';
    }
    csv.close();
    cout<<"Cache and sampled matches verified. "<<dir<<"/summary.csv\n";
} catch (const exception& e) {
    cerr<<e.what()<<'\n';
    return 1;
}
