#include "Client.h"
#include <algorithm>
#include <cctype>
#include <stdexcept>

namespace ds {
using namespace std;

namespace {
// Higher values have higher precedence. Prefix NOT is right-associative.
enum class Op { Left, Or, And, Not, Term };
struct Token { Op op; size_t index=0; };
struct Plan {
    vector<string> words;
    vector<Token> postfix;
};

Plan parse(const string& text) {
    Plan plan;
    vector<Op> ops;
    bool operand=true;
    auto pop=[&] {
        plan.postfix.push_back({ops.back()});
        ops.pop_back();
    };
    auto space=[](unsigned char c) { return isspace(c)!=0; };
    for (size_t i=0; i<text.size();) {
        if (space(text[i])) { ++i; continue; }
        if (text[i]=='(') {
            if (!operand) throw invalid_argument("Expected AND or OR before '('");
            ops.push_back(Op::Left);
            ++i;
            continue;
        }
        if (text[i]==')') {
            if (operand) throw invalid_argument("Missing operand before ')'");
            while (!ops.empty() && ops.back()!=Op::Left) pop();
            if (ops.empty()) throw invalid_argument("Unmatched ')'");
            ops.pop_back();
            ++i;
            continue;
        }
        size_t begin=i;
        while (i<text.size() && !space(text[i]) && text[i]!='(' && text[i]!=')') ++i;
        string word=text.substr(begin,i-begin);
        if (word=="AND" || word=="OR") {
            if (operand) throw invalid_argument("Missing operand before "+word);
            Op op=word=="AND" ? Op::And : Op::Or;
            while (!ops.empty() && ops.back()>=op) pop();
            ops.push_back(op);
            operand=true;
        } else {
            if (!operand) throw invalid_argument("Expected AND or OR");
            if (word=="NOT") ops.push_back(Op::Not);
            else {
                plan.postfix.push_back({Op::Term,plan.words.size()});
                plan.words.push_back(move(word));
                operand=false;
            }
        }
    }
    if (operand) throw invalid_argument("Missing Boolean operand");
    while (!ops.empty()) {
        if (ops.back()==Op::Left) throw invalid_argument("Unmatched '('");
        pop();
    }
    return plan;
}
}

vector<uint32_t> Client::booleanLookup(const string& expression) const {
    auto plan=parse(expression);
    // Preserve the number of term occurrences, including repeated terms.
    // DMPF returns exact IDs after split columns are merged and errors removed.
    auto ids=multiLookup(plan.words);
    const size_t n=documentCount(), width=(n+63)/64;
    vector<vector<uint64_t>> stack;
    for (auto token: plan.postfix) {
        if (token.op==Op::Term) {
            stack.emplace_back(width,0);
            for (auto id: ids[token.index]) stack.back()[id/64] |= uint64_t(1)<<(id%64);
        } else if (token.op==Op::Not) {
            for (auto& bits: stack.back()) bits=~bits;
            if (n%64) stack.back().back() &= (uint64_t(1)<<(n%64))-1;
        } else {
            auto& lhs=stack[stack.size()-2];
            const auto& rhs=stack.back();
            if (token.op==Op::And)
                for (size_t j=0; j<width; ++j) lhs[j] &= rhs[j];
            else
                for (size_t j=0; j<width; ++j) lhs[j] |= rhs[j];
            stack.pop_back();
        }
    }
    vector<uint32_t> result;
    for (size_t j=0; j<width; ++j)
        for (auto bits=stack.back()[j]; bits; bits &= bits-1)
            result.push_back(j*64+__builtin_ctzll(bits));
    return result;
}

// Only used by --verify. Evaluate each original document with scalar logic.
void verifyBoolean(const vector<Document>& docs, const string& expression,
                   const vector<uint32_t>& result) {
    auto plan=parse(expression);
    vector<unsigned char> stack;
    size_t matches=0;
    for (size_t i=0; i<docs.size(); ++i) {
        auto words=docs[i].get_keywords();
        stack.clear();
        for (auto token: plan.postfix) {
            if (token.op==Op::Term)
                stack.push_back(find(words.begin(),words.end(),plan.words[token.index])!=words.end());
            else if (token.op==Op::Not) stack.back()=!stack.back();
            else {
                bool rhs=stack.back();
                stack.pop_back();
                stack.back()=token.op==Op::And ? stack.back() && rhs : stack.back() || rhs;
            }
        }
        if (stack.back() && (matches>=result.size() || result[matches++]!=i))
            throw runtime_error("Boolean mismatch at document "+to_string(i));
    }
    if (matches!=result.size()) throw runtime_error("Unexpected extra Boolean result");
}
}
