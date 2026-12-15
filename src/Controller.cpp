#include <csignal>
#include "Client.h"
#include "Parser.h"
extern "C" {
#include "dpf.h"
}
#include <iomanip>
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>

namespace fs = std::filesystem;
using namespace std;
using namespace ds;

namespace {
// SocketStore exchanges a three-word request header and one-word ack per batch.
size_t framing(size_t blocks) {
    return 4*sizeof(uint32_t)*((blocks+BatchLimit-1)/BatchLimit);
}

size_t putBytes(size_t blocks) {
    return framing(blocks)+blocks*(AddressBytes+CipherBytes);
}

string trim(const string& s) {
    auto a = s.find_first_not_of(" \r\t");
    return a==string::npos ? "" : s.substr(a,s.find_last_not_of(" \r\t")-a+1);
}

unordered_map<string,string> configuration(const char *path) {
    ifstream file(path);
    if (!file) throw runtime_error(string("Cannot open ")+path);
    unordered_map<string,string> config;
    for (string line; getline(file,line);) {
        line = trim(line);
        if (line.empty() || line[0]=='#') continue;
        auto sep = line.find('=');
        if (sep==string::npos) throw invalid_argument("Invalid configuration");
        config[trim(line.substr(0,sep))] = trim(line.substr(sep+1));
    }
    if (config.at("mode")!="search") throw invalid_argument("Only search mode is supported");
    return config;
}

// Independent plaintext reference, used only when explicitly requested.
void verify(const vector<Document>& docs, const string& word, const Result& result) {
    size_t j = 0;
    for (size_t i=0; i<docs.size(); ++i) {
        auto words = docs[i].get_keywords();
        if (find(words.begin(),words.end(),word)==words.end()) continue;
        if (j>=result.documents.size() || result.documents[j].id!=i ||
            result.documents[j].body!=docs[i].get_data())
            throw runtime_error("Wrong or missing result for document "+to_string(i));
        ++j;
    }
    if (j!=result.documents.size()) throw runtime_error("Unexpected extra result");
}

vector<string> sample(const Client& client, int n) {
    if (n<=0) throw invalid_argument("N_queries must be positive");
    auto words = client.vocabulary();
    if (words.empty()) words.push_back("absent");
    // Issue consecutive pairs, sampling distinct ranks across the bucket range.
    stable_sort(words.begin(),words.end(),[&](const string& a,const string& b) {
        return client.bucket(a).id<client.bucket(b).id;
    });
    vector<string> result;
    for (size_t i=0; i<size_t(n); ++i)
        result.push_back(words[(i/2)*words.size()/((size_t(n)+1)/2)]);
    return result;
}
}

int main(int argc,char **argv) try {
    std::signal(SIGPIPE,SIG_IGN);
    if (argc<2) throw invalid_argument("Usage: build/output_executable CONFIG [--memory] [--verify] [words... | --boolean EXPRESSION [--fetch]]");
    auto config = configuration(argv[1]);
    bool memory=false, check=false, boolean=false, fetch=false;
    vector<string> queries;
    for (int i=2; i<argc; ++i) {
        string arg(argv[i]);
        if (arg=="--memory") memory=true;
        else if (arg=="--verify") check=true;
        else if (arg=="--fetch") fetch=true;
        else if (arg=="--boolean") {
            if (boolean || ++i==argc) throw invalid_argument("Expected one quoted Boolean expression");
            boolean=true;
            queries.push_back(argv[i]);
        } else queries.push_back(arg);
    }
    if (fetch && !boolean) throw invalid_argument("--fetch requires --boolean");
    if (boolean && !fetch) memory=true;
    if (boolean && queries.size()!=1) throw invalid_argument("Quote the entire Boolean expression");
    vector<Document> docs;
    Parser::parse_documents(docs,config);
    unique_ptr<Store> store;
    if (memory) store = make_unique<MemoryStore>();
    else store = make_unique<SocketStore>(stoi(config.at("port")));
    Settings settings;
    settings.large = stoul(config.at("Group_size_large"));
    settings.small = stoul(config.at("Group_size_small"));
    if (config.count("Large_groups")) settings.largeGroups = stoul(config.at("Large_groups"));
    if (config.count("Bloom_bits")) settings.bits = stoul(config.at("Bloom_bits"));
    if (config.count("Keywords_per_filter"))
        settings.keywordsPerFilter = stoul(config.at("Keywords_per_filter"));
    auto start = chrono::steady_clock::now();
    Client client(*store,docs,settings);
    double setup = chrono::duration<double,milli>(chrono::steady_clock::now()-start).count();
    if (!check) vector<Document>().swap(docs);
    if (queries.empty()) queries=sample(client,stoi(config.at("N_queries")));
    cout<<"docs="<<client.documentCount()<<" blocks="<<client.chunks()
        <<" BF_columns="<<client.columnCount()<<" BF_bits="<<client.bits()<<" setup_ms="<<setup<<'\n';

    if (boolean) {
        auto ids=client.booleanLookup(queries.front());
        if (check) {
            verifyBoolean(docs,queries.front(),ids);
            cout<<"Verified Boolean results. ";
        }
        if (fetch) {
            auto r=client.retrieveBoolean(ids);
            if (r.documents.size()!=ids.size()) throw runtime_error("Missing Boolean documents");
            if (check) {
                for (size_t i=0; i<ids.size(); ++i)
                    if (r.documents[i].id!=ids[i] || r.documents[i].body!=docs.at(ids[i]).get_data())
                        throw runtime_error("Wrong Boolean document");
            }
            cout<<"real_blocks="<<r.stats.candidates<<" hits="<<r.stats.hits
                <<" padding="<<r.stats.padding<<" fetched="<<r.stats.fetched
                <<" document_ms="<<r.stats.documentMs<<" write_ms="<<r.stats.writeMs
                <<" total_ms="<<(r.stats.documentMs+r.stats.writeMs)<<' ';
        }
        cout<<"matches="<<ids.size()<<" ids=";
        for (size_t i=0; i<ids.size(); ++i) cout<<(i?",":"")<<ids[i];
        cout<<'\n';
        return 0;
    }

    fs::path folder(config.at("folder_output"));
    fs::create_directories(folder);
    auto path = folder/("dswsse_"+to_string(client.documentCount())+(memory?"_memory.csv":"_redis.csv"));
    const auto sizes = client.storageStats();
    const size_t queryBytes = 2*BLOOM_FILTER_K*selectorKeyBytes(client.bits());
    const size_t responseBytes = 2*BLOOM_FILTER_K*((client.columnCount()+7)/8);
    ofstream meta;
    meta.exceptions(ios::badbit|ios::failbit);
    meta.open(folder/(path.stem().string()+"_setup.csv"));
    meta<<"docs,blocks,bf_columns,bf_bits,keywords_per_filter,setup_ms,matrix_bytes_per_party,"
          "initial_document_bytes,aidx_bytes,bown_bytes,column_map_bytes,client_key_bytes,correction_bytes\n"
        <<setprecision(12)<<client.documentCount()<<','<<client.chunks()<<','<<client.columnCount()
        <<','<<client.bits()<<','<<settings.keywordsPerFilter<<','<<setup<<','<<sizes.matrix
        <<','<<sizes.documents<<','<<sizes.offsetsAndVersions<<','<<sizes.buckets<<','
        <<sizes.columnMap<<','<<sizes.keys<<','<<sizes.correctionBytes<<'\n';
    meta.close();
    ofstream csv;
    csv.exceptions(ios::badbit|ios::failbit);
    csv.open(path);
    csv<<fixed<<setprecision(6);
    csv<<"query,bucket,target_blocks,candidate_blocks,hits,misses,padding,fetched,rejected_docs,"
         "matched_docs,cache_before_write,written,cache_after,recovery_writes,extra_writes,"
         "keyword_ms,document_ms,write_ms,keygen_ms,party1_ms,party2_ms,merge_ms,total_ms,"
         "key_bytes,reply_bytes,write_bytes,cache_before_bytes,cache_after_bytes\n";
    double total = 0;
    size_t round = 0;
    for (const auto& word: queries) {
        start = chrono::steady_clock::now();
        auto result = client.search(word);
        double wall = chrono::duration<double,milli>(chrono::steady_clock::now()-start).count();
        if (check) verify(docs,word,result);
        const auto& s = result.stats;
        total += wall;
        const size_t writes = putBytes(s.written)+putBytes(s.recoveryWrites);
        csv<<++round<<','<<s.bucket<<','<<s.target<<','<<s.candidates<<','<<s.hits<<','
           <<s.candidates-s.hits<<','<<s.padding<<','<<s.fetched<<','<<s.rejected<<','
           <<result.documents.size()<<','<<s.before<<','<<s.written<<','<<s.after<<','
           <<s.recoveryWrites<<','<<s.extraWrites<<','<<s.keywordMs<<','<<s.documentMs<<','<<s.writeMs<<','
           <<s.keygenMs<<','<<s.partyMs[0]<<','<<s.partyMs[1]<<','<<s.mergeMs<<','<<wall<<','
           <<queryBytes<<','<<responseBytes<<','<<writes<<','
           <<s.cacheBeforeBytes<<','<<s.cacheAfterBytes<<'\n';
        cout<<round<<" "<<word<<" matches="<<result.documents.size()<<" bucket="<<s.bucket
            <<" target="<<s.target<<" hits="<<s.hits<<" pad="<<s.padding
            <<" read_blocks="<<s.fetched<<" write_blocks="<<s.written<<" cached="<<s.after<<'\n';
    }
    csv.close();
    cout<<(check?"Verified all results. ":"")<<"Mean search_ms="<<total/queries.size()
        <<" CSV="<<path<<'\n';
} catch (const exception& error) {
    cerr<<"DSWSSE: "<<error.what()<<'\n';
    return 1;
}
