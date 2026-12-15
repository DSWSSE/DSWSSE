#include "Client.h"
#include <algorithm>
#include <cassert>
#include <iostream>
#include <thread>
#include <stdexcept>

using namespace std;
using namespace ds;

namespace {
void insertions() {
    // One-bit filters force false positives before and after a new term appears.
    MemoryStore store;
    Client c(store,{{{"old"},true,"0"},{{"other"},true,"1"}},Settings{1,2,1,1,128});
    vector<string> words{"old","old",""};
    for (int i=0; i<128; ++i) words.push_back("term"+to_string(i));
    string body(3500,'x');
    double ms=-1;
    assert(c.insert(Document(words,true,body),&ms)==2 && ms>=0);
    assert(c.columnCount()==4 && c.chunks()>5);
    size_t newBlocks=c.chunks()-2;
    assert(c.bucket("old").target==2+newBlocks);
    assert(c.bucket("term0").target==newBlocks);
    assert(c.insert(Document({"later"},true,"3"))==3);
    assert(c.insert(Document({},true,"4"))==4);
    assert(c.insert(Document({"term0"},true,"5"))==5);
    assert(c.cached()==newBlocks+3 && store.size()==2);
    for (size_t i=2; i<c.chunks(); ++i) assert(c.version(i)==0);
    vector<vector<uint32_t>> expected={{0,2},{1},{2,5},{3},{}};
    assert(c.multiLookup({"old","other","term0","later","missing"})==expected);
    assert(c.booleanLookup("term0 AND NOT old")==vector<uint32_t>{5});
    assert(c.flush()==newBlocks+3 && store.size()==c.chunks());
    for (size_t i=2; i<c.chunks(); ++i) assert(c.version(i)==1);
    auto result=c.search("term0");
    assert(result.documents.size()==2 && result.documents[0].body==body);
    assert(result.documents[1].body=="5" && result.stats.target==newBlocks+2);
    assert(c.search("old").documents.size()==2);

    MemoryStore wide;
    Client d(wide,vector<Document>(1024,Document({"base"},true,"original")));
    words.clear();
    for (int i=0; i<128; ++i) words.push_back("w"+to_string(i));
    words.push_back("w0");
    d.insert(Document(words,true,"128"));
    assert(d.columnCount()==1025);
    words.push_back("z");
    d.insert(Document(words,true,"129"));
    assert(d.columnCount()==1027);
    assert(d.booleanLookup("w0 AND NOT z")==vector<uint32_t>{1024});
    assert(d.search("z").documents.at(0).body=="129");
    assert(d.search("base").documents.size()==1024);
}

void firstBitFiltering() {
    // Existing and newly introduced terms occur only in later columns.
    for (uint32_t width: {1808u,65536u,65537u}) {
        MemoryStore store;
        Client c(store,{{{"z"},true,"0"}},Settings{1,1,1,width,1});
        c.insert(Document({"a","y"},true,"1"));
        c.insert(Document({"a","y","z"},true,"2"));
        assert(c.bucket("z").target==2 && c.bucket("y").target==2);
        assert(c.bucket("a").target==2);
        assert(c.booleanLookup("y AND NOT z")==vector<uint32_t>{1});
        assert(c.search("z").documents.size()==2);
    }
}
}

void testUpdate() {
    insertions();
    firstBitFiltering();
}
