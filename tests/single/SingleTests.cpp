#include "Client.h"
#include <algorithm>
#include <cassert>
#include <iostream>
#include <thread>
#include <stdexcept>

using namespace std;
using namespace ds;

namespace {
struct FaultStore : MemoryStore {
    bool fail=false, corrupt=false;
    void put(const Addresses& keys,const Blocks& blocks) override {
        if (fail) throw runtime_error("Injected put failure");
        MemoryStore::put(keys,blocks);
    }
    Blocks read(const Addresses& keys) override {
        auto blocks=MemoryStore::read(keys);
        if (corrupt) blocks.back().back() ^= 1;
        return blocks;
    }
};

vector<Document> corpus() {
    vector<Document> docs;
    for (int i=0; i<12; ++i) {
        vector<string> words;
        if (i<4) words.push_back("common");
        if (i==0) words.insert(words.end(),{"rare","rare"});
        docs.emplace_back(words,true,to_string(i));
    }
    return docs;
}

void repeated() {
    auto docs=corpus();
    MemoryStore store;
    Client c(store,docs);
    assert(c.bits()==1808 && c.chunks()==12 && c.bucket("rare").target==4);
    auto size=c.storageStats();
    assert(size.matrix==1808*2 && size.documents==12*(AddressBytes+CipherBytes));
    assert(size.columnMap==12*sizeof(uint32_t) && size.keys==48);
    assert(size.buckets==10+2*sizeof(Bucket)+sizeof(size_t)+2*sizeof(uint16_t));
    auto first=c.search("common").stats;
    // Four 1-byte bodies, keyword list headers and lengths, plus cache keys.
    assert(first.cacheBeforeBytes==4*(4+4+4+6+1)+4+4);
    assert(first.cacheAfterBytes==38 || first.cacheAfterBytes==46);
    assert(first.hits==0 && first.padding==0 && first.written==2 && first.after==2);
    assert(first.fetched==4);
    auto second=c.search("common").stats;
    assert(second.hits==2 && second.padding==2 && second.written==3 && second.after==3);
    assert(second.fetched==4);
    size_t writes=first.written+second.written;
    for (size_t i=0; i<100; ++i) {
        string w=i%3==0 ? "rare" : i%3==1 ? "common" : "unknown";
        auto r=c.search(w);
        assert(r.documents.size()==(i%3==0 ? 1 : i%3==1 ? 4 : 0));
        for (size_t j=0; j<r.documents.size(); ++j)
            assert(r.documents[j].id==j && r.documents[j].body==to_string(j));
        auto s=r.stats;
        assert(s.fetched==4 && s.fetched==s.candidates-s.hits+s.padding);
        assert(s.before/2==s.written && s.written+s.after==s.before);
        assert(store.size()+c.cached()==c.chunks());
        writes+=s.written;
    }
    writes+=c.flush();
    size_t sum=0;
    for (size_t i=0; i<c.chunks(); ++i) sum+=c.version(i);
    assert(sum==writes && store.size()==12 && !c.cached());
}

void groupsAndBodies() {
    string body=string(3024,'x')+string("\0\r\n",3);
    vector<Document> docs{
        {{"a","a"},true,body}, {{"b","c","d","e","f"},true,""},
        {{"b","c"},true,"2"}, {{"b"},true,"3"}, {{},true,"4"},
        {{},true,"5"}, {{},true,"6"}, {{},true,"7"}};
    MemoryStore store;
    Client c(store,docs,Settings{2,3,1});
    assert(c.chunks()==11 && c.documentCount()==8);
    assert(c.bucket("a").target==4 && c.bucket("b").target==4);
    assert(c.bucket("c").target==2 && c.bucket("e").id==1);
    assert(c.bucket("f").target==1 && c.bucket("f").id==2);
    assert(c.bucket("unknown").id==2);
    for (int i=0; i<8; ++i) {
        auto r=c.search("a");
        assert(r.documents.size()==1 && r.documents[0].body==body);
        assert(c.search("b").documents.size()==3);
        assert(c.search("f").documents[0].body.empty());
        assert(c.search("absent").documents.empty());
    }
    MemoryStore empty;
    Client none(empty,vector<Document>{{{},true,"data"}});
    assert(none.search("unused").documents.empty());
}

void blockCounts() {
    // Each four-block request includes all padding, even for repeated queries.
    const string body(3200,'x');
    MemoryStore store;
    Client c(store,vector<Document>{{{"multi"},true,body},{{},true,body}});
    auto first=c.search("multi");
    assert(first.stats.fetched==4 && !first.stats.padding);
    auto second=c.search("multi");
    assert(second.stats.hits==2 && second.stats.padding==2);
    assert(second.stats.fetched==4);
    assert(second.documents.size()==1 && second.documents[0].body==body);
    auto missing=c.search("absent");
    assert(missing.documents.empty() && missing.stats.fetched==4 && missing.stats.padding==4);

    // The entire cached result stays local, but the request still has padding.
    MemoryStore small;
    Client one(small,vector<Document>{{{"single"},true,"A"},{{},true,"B"}});
    one.search("single");
    auto cached=one.search("single");
    assert(cached.documents.size()==1 && cached.stats.hits==1);
    assert(cached.stats.fetched==1 && cached.stats.padding==1);
}

void falsePositives() {
    // A single Bloom bit forces all nonempty documents to be candidates.
    MemoryStore store;
    Client c(store,corpus(),Settings{1,1,1,1});
    auto r=c.search("rare");
    assert(r.stats.target==4 && r.stats.fetched==4);
    assert(r.stats.padding==0);
    assert(r.documents.size()==1 && r.documents[0].id==0 && r.stats.rejected==3);
    r=c.search("rare");
    assert(r.stats.fetched==4 && r.stats.padding==2 && r.stats.rejected==3);
    r=c.search("missing");
    assert(r.documents.empty() && r.stats.rejected==4);
    assert(c.search("common").documents.size()==4);
}

void splitKeywords() {
    // Exactly 128 distinct terms, one over the limit, and a third partial column.
    vector<string> words;
    vector<Document> docs;
    for (int i=0; i<257; ++i) {
        words.push_back("term"+to_string(1000+i));
        if (i==127 || i==128 || i==256) {
            auto list=words;
            list.insert(list.end(),{"",words[0],words.back()});
            reverse(list.begin(),list.end());
            docs.emplace_back(list,true,string(2200,char('a'+docs.size())));
        }
    }
    docs.emplace_back(vector<string>{},true,"empty");
    MemoryStore splitStore,baseStore;
    Client split(splitStore,docs);
    Settings settings;
    settings.keywordsPerFilter=0;
    Client base(baseStore,docs,settings);
    assert(split.documentCount()==4 && split.columnCount()==7 && base.columnCount()==4);
    assert(split.bits()==base.bits() && split.chunks()==base.chunks());
    for (size_t i: {0,127,128,255,256,128}) {
        auto r=split.search(words[i]);
        auto original=base.search(words[i]);
        size_t first=i<128 ? 0 : i==128 ? 1 : 2;
        assert(r.documents.size()==3-first && original.documents.size()==r.documents.size());
        for (size_t j=0; j<r.documents.size(); ++j) {
            assert(r.documents[j].id==first+j && r.documents[j].body==docs[first+j].get_data());
            assert(original.documents[j].id==r.documents[j].id);
        }
        assert(r.stats.fetched==r.stats.target && splitStore.size()+split.cached()==split.chunks());
    }

    // Multiple subfilters of the same email all hit, even across 64-bit words.
    // Both the setup bucket and the query must count every original block once.
    MemoryStore collisions;
    settings.keywordsPerFilter=1;
    settings.bits=1;
    Client dense(collisions,docs,settings);
    assert(dense.columnCount()==128+129+257+1);
    auto r=dense.search(words.back());
    assert(r.documents.size()==1 && r.documents[0].id==2 && r.stats.rejected==2);
    assert(r.stats.candidates==dense.chunks()-1 && r.stats.target==r.stats.candidates);
    assert(dense.search("missing").stats.rejected==3);
    vector<vector<uint32_t>> exact={{2},{0,1,2},{1,2},{}};
    assert(dense.multiLookup({words[256],words[0],words[128],"missing"})==exact);
}

void failures() {
    FaultStore store;
    Client c(store,corpus());
    store.corrupt=true;
    try { c.search("common"); assert(false); } catch (const runtime_error&) {}
    assert(c.cached()==0 && store.size()==12);
    store.corrupt=false;
    store.fail=true;
    try { c.search("common"); assert(false); } catch (const runtime_error&) {}
    assert(c.cached()==4 && store.size()==8);
    for (size_t i=0; i<c.chunks(); ++i) assert(!c.version(i));
    store.fail=false;
    assert(c.flush()==4 && store.size()==12);
    assert(c.search("common").documents.size()==4);
}

void denseBatches() {
    vector<Document> docs(BatchLimit+1,Document({"all"},true,"body"));
    MemoryStore store;
    Client c(store,docs);
    for (int i=0; i<2; ++i) {
        auto r=c.search("all");
        assert(r.documents.size()==docs.size() && r.stats.fetched==docs.size());
        assert(r.stats.extraWrites==257 && r.stats.after==0 && store.size()==docs.size());
    }
}
}

void testSingle() {
    repeated();
    groupsAndBodies();
    blockCounts();
    falsePositives();
    splitKeywords();
    failures();
    denseBatches();
}
