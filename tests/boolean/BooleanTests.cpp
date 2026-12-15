#include "Client.h"
#include <algorithm>
#include <cassert>
#include <iostream>
#include <thread>
#include <stdexcept>

using namespace std;
using namespace ds;

namespace {
void multiKeyword() {
    vector<Document> docs = {Document({"a","b","c","d"},true,"1"),
                             Document({"a"},true,"2"), Document({},true,"3")};
    MemoryStore store;
    Settings settings;
    settings.keywordsPerFilter = 1;
    settings.bits = 257;
    Client c(store,docs,settings);
    assert(c.multiLookup({}).empty());
    vector<vector<uint32_t>> expected = {{0,1},{0},{},{0,1}};
    assert(c.multiLookup({"a","d","missing","a"})==expected);
    // Exercise consecutive jobs of different widths and simultaneous callers.
    auto repeat = [&] {
        const vector<vector<uint32_t>> small = {{0}};
        for (int i=0; i<12; ++i) {
            assert(c.multiLookup({"b"})==small);
            assert(c.multiLookup({"a","d","missing","a"})==expected);
        }
    };
    thread otherCaller(repeat);
    repeat();
    otherCaller.join();
    // All hashes collide, including across keywords. Keep each output slot.
    settings.bits = 1;
    MemoryStore other;
    Client tiny(other,docs,settings);
    expected = {{0,1},{0},{},{0}};
    assert(tiny.multiLookup({"a","b","missing","b"})==expected);
    // With no known false positives the table can be omitted entirely.
    MemoryStore single;
    Client clean(single,vector<Document>{{{"all"},true,"x"}},settings);
    assert(clean.storageStats().correctionBytes==0);
    expected = {{0},{}};
    assert(clean.multiLookup({"all","absent"})==expected);
}

void correctionGroups() {
    // Force more than 65535 payload bits, multiple groups of 128 hash
    // buckets, repeated keywords, and gaps between true document IDs.
    vector<Document> docs;
    for (size_t i=0; i<300; ++i) {
        if (i%7==0) docs.emplace_back(vector<string>{},true,"empty");
        string word="word"+to_string(i);
        docs.emplace_back(vector<string>{word,word,"all","mod"+to_string(i%13)},true,"x");
    }
    MemoryStore store;
    Client c(store,docs,Settings{400,200,6,1,1});
    assert(c.storageStats().correctionBytes>8192);
    auto words=c.vocabulary();
    words.push_back("missing");
    for (size_t base=0; base<words.size(); base+=8) {
        vector<string> query(words.begin()+base,words.begin()+min(words.size(),base+8));
        vector<vector<uint32_t>> expected(query.size());
        for (size_t id=0; id<docs.size(); ++id) {
            auto terms=docs[id].get_keywords();
            for (size_t j=0; j<query.size(); ++j)
                if (find(terms.begin(),terms.end(),query[j])!=terms.end()) expected[j].push_back(id);
        }
        assert(c.multiLookup(query)==expected);
    }
}

void booleanQueries() {
    // Force all nonempty columns to collide. The terms of doc 0 live in
    // separate columns, and doc 3 has no keywords at all.
    vector<Document> docs={Document({"a","b"},true,"0"),Document({"b","c"},true,"1"),
                           Document({"c"},true,"2"),Document({},true,"3"),
                           Document({"a"},true,"4")};
    MemoryStore store;
    Client c(store,docs,Settings{400,200,6,1,1});
    auto check=[&](const string& q, vector<uint32_t> expected) {
        auto ids=c.booleanLookup(q);
        assert(ids==expected);
        verifyBoolean(docs,q,ids);
    };
    check("a AND b",{0});
    check("a OR b",{0,1,4});
    check("a AND NOT b",{4});
    check("NOT a",{1,2,3});
    check("a OR b AND c",{0,1,4});
    check("(a OR b) AND c",{1});
    check("NOT(a OR (b AND NOT c))",{1,2,3});
    check("NOT NOT a",{0,4});
    check("(a OR c) AND NOT b",{2,4});
    check("a AND NOT a",{});
    check("NOT missing",{0,1,2,3,4});
    check("missing OR a",{0,4});
    for (auto bad: {"","()","AND a","a b","a AND","a NOT b","a(b)","(a","a)","NOT","a OR OR b"}) {
        try { c.booleanLookup(bad); assert(false); }
        catch (const invalid_argument&) {}
    }
    assert(c.cached()==0 && store.size()==c.chunks());
    for (size_t n: {64,65,129}) {
        MemoryStore other;
        vector<Document> many(n,Document({},true,""));
        many[0]=Document({"term"},true,"");
        Client client(other,many);
        auto ids=client.booleanLookup("NOT term");
        assert(ids.size()==n-1 && ids.front()==1 && ids.back()==n-1);
        verifyBoolean(many,"NOT term",ids);
    }
}

void volumePadding() {
    vector<Document> docs(4096,Document({"background"},true,"other"));
    for (int i=0; i<100; ++i) docs[i]=Document({"a"},true,string(2100,'a'));
    docs[100]=Document({"b"},true,"small");
    MemoryStore store;
    Client c(store,docs);
    auto ids=c.booleanLookup("(a OR b) AND NOT missing");
    assert(ids.size()==101);
    for (int i=0; i<3; ++i) {
        auto before=c.cached();
        auto result=c.retrieveBoolean(ids);
        const auto& s=result.stats;
        assert(s.keywordMs==0 && s.candidates==301 && s.rejected==0);
        assert(s.target==s.fetched && s.fetched==301-s.hits+s.padding);
        assert(s.before==before+s.fetched && s.written==s.before/2);
        assert(c.cached()+store.size()==c.chunks());
        assert(result.documents.size()==ids.size());
        for (size_t j=0; j<ids.size(); ++j)
            assert(result.documents[j].id==ids[j] && result.documents[j].body==docs[ids[j]].get_data());
    }
    auto empty=c.retrieveBoolean({});
    assert(empty.documents.empty() && empty.stats.candidates==0);
    assert(empty.stats.padding==empty.stats.fetched && empty.stats.fetched>0);
    c.flush();
    assert(store.size()==c.chunks());
    try { c.retrieveBoolean({1,1}); assert(false); } catch(const invalid_argument&) {}
    try { c.retrieveBoolean({4096}); assert(false); } catch(const invalid_argument&) {}
}

}

void testBoolean() {
    multiKeyword();
    correctionGroups();
    booleanQueries();
    volumePadding();
}
