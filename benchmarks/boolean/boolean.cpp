#include "Client.h"
#include "Parser.h"
#include <algorithm>
#include <array>
#include <csignal>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <numeric>
#include <random>
#include <stdexcept>

using namespace ds;
using namespace std;

namespace {
constexpr size_t N=8192, Step=100, Sizes=10, Rounds=5;
using IDs=vector<uint32_t>;
using Cases=array<array<IDs,3>,Sizes>;
const array<string,3> names={"AND","OR","A-O-N"};

// A separate, temporary keyword index produces controlled results. Its doc IDs
// point to the original Enron emails. No synthetic tags enter encrypted records.
Cases prepare() {
    IDs permutation(N);
    iota(permutation.begin(),permutation.end(),0u);
    mt19937 rng(2026);
    shuffle(permutation.begin(),permutation.end(),rng);
    vector<Document> tags(N);
    for (size_t i=0; i<=Sizes*Step+1; ++i) {
        vector<string> terms;
        for (size_t s=0; s<Sizes; ++s) {
            auto suffix=to_string(s);
            size_t limit=(s+1)*Step;
            if (i<=limit) terms.push_back("a"+suffix);
            if (i<limit || i==limit+1) terms.push_back("b"+suffix);
            if (i<limit) terms.push_back((i%2 ? "x" : "y")+suffix);
            if (i==limit || i==limit+1) terms.push_back("z"+suffix);
        }
        tags[permutation[i]]=Document(terms,true,"");
    }
    MemoryStore scratch;
    Client index(scratch,tags);
    Cases cases;
    for (size_t s=0; s<Sizes; ++s) {
        auto t=to_string(s);
        array<string,3> expressions={"a"+t+" AND b"+t, "x"+t+" OR y"+t,
                                     "(a"+t+" OR b"+t+") AND NOT z"+t};
        IDs expected(permutation.begin(),permutation.begin()+(s+1)*Step);
        sort(expected.begin(),expected.end());
        for (size_t j=0; j<3; ++j) {
            cases[s][j]=index.booleanLookup(expressions[j]);
            if (cases[s][j]!=expected) throw runtime_error("Wrong controlled Boolean result");
        }
    }
    return cases;
}
}

int main(int argc,char** argv) try {
    signal(SIGPIPE,SIG_IGN);
    if (argc!=3) throw invalid_argument("Expected backend port or --memory and CSV path");
    auto cases=prepare();
    vector<Document> docs;
    Parser::parse_documents(docs,{{"N_emails",to_string(N)},{"folder_emails","./data/emails_parsed/"}});
    if (docs.size()!=N) throw runtime_error("Expected 8192 emails");
    unique_ptr<Store> store;
    if (string(argv[1])=="--memory") store=make_unique<MemoryStore>();
    else store=make_unique<SocketStore>(stoi(argv[1]));
    Client client(*store,docs);
    ofstream csv;
    csv.exceptions(ios::badbit|ios::failbit);
    csv.open(argv[2]);
    csv<<"round,query_type,result_docs,real_blocks,padding,fetched,document_ms,written,write_ms,total_ms\n"
       <<fixed<<setprecision(6);
    for (size_t r=0; r<=Rounds; ++r) {
        for (size_t i=0; i<Sizes; ++i) {
            size_t s=(r%2 ? i : Sizes-1-i);
            for (size_t j=0; j<3; ++j) {
                size_t type=(j+r+s)%3;
                const auto& ids=cases[s][type];
                auto result=client.retrieveBoolean(ids);
                const auto& st=result.stats;
                if (result.documents.size()!=ids.size() || st.hits || st.fetched!=st.candidates+st.padding ||
                    st.written!=st.fetched/2 || st.keywordMs!=0)
                    throw runtime_error("Document accounting mismatch");
                for (size_t k=0; k<ids.size(); ++k)
                    if (result.documents[k].id!=ids[k] || result.documents[k].body!=docs[ids[k]].get_data())
                        throw runtime_error("Incorrect retrieved document");
                if (r) csv<<r<<','<<names[type]<<','<<ids.size()<<','<<st.candidates<<','<<st.padding
                          <<','<<st.fetched<<','<<st.documentMs<<','<<st.written<<','<<st.writeMs
                          <<','<<(st.documentMs+st.writeMs)<<'\n';
                // Reset between independent samples. Neither validation nor this
                // drain is included in the normal half-cache write-back time.
                client.flush();
            }
        }
        cout<<(r ? "Round "+to_string(r) : "Warmup")<<" verified"<<endl;
    }
    csv.close();
} catch (const exception& e) {
    cerr<<"Boolean benchmark failed: "<<e.what()<<'\n';
    return 1;
}
