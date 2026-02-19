#pragma once

/*
 * json.h — Header-only JSON construction and formatting utilities for the hook DLL.
 *
 * JsonBuilder accumulates key-value pairs into a single JSON object string.
 * PrettyJson reformats a compact JSON string with indentation. Both are used
 * exclusively by the hook DLL logging layer; the shared utils.h JsonEscape
 * covers the minimal escaping needs of the monitor.
 */

#include <string>
#include <vector>
#include <sstream>
#include <cstdio>

static inline std::string JsonEscapeDll(const std::string& in) {
    std::string out; out.reserve(in.size() + 8);
    for (unsigned char ch : in) {
        switch (ch) {
        case '\\': out += "\\\\"; break; case '"':  out += "\\\""; break;
        case '\b': out += "\\b";  break; case '\f': out += "\\f";  break;
        case '\n': out += "\\n";  break; case '\r': out += "\\r";  break;
        case '\t': out += "\\t";  break;
        default:
            if (ch < 0x20) { char buf[7]; sprintf_s(buf,"\\u%04X",ch); out+=buf; }
            else out += (char)ch;
        }
    }
    return out;
}

class JsonBuilder {
public:
    void addString(const char* k, const std::string& v)
        { prefix(); oss_ << '"' << esc(k) << "\": \"" << JsonEscapeDll(v) << '"'; }
    void addNumber(const char* k, uint64_t v)
        { prefix(); oss_ << '"' << esc(k) << "\": " << v; }
    void addBool(const char* k, bool v)
        { prefix(); oss_ << '"' << esc(k) << "\": " << (v?"true":"false"); }
    void addRaw(const char* k, const std::string& raw) {
        prefix(); oss_ << '"' << esc(k) << "\": ";
        if (!raw.empty() && isValidJson(raw)) oss_ << raw;
        else oss_ << '"' << JsonEscapeDll(raw) << '"';
    }
    void addStringArray(const char* k, const std::vector<std::string>& vals) {
        prefix(); oss_ << '"' << esc(k) << "\": [";
        for (size_t i=0;i<vals.size();++i) {
            oss_ << '"' << JsonEscapeDll(vals[i]) << '"';
            if (i+1<vals.size()) oss_ << ", ";
        }
        oss_ << ']';
    }
    std::string str() const { return std::string("{") + oss_.str() + "}"; }

private:
    void prefix() { if (!first_) oss_ << ", "; first_=false; }
    static std::string esc(const char* k) { return JsonEscapeDll(k?k:""); }
    static bool isValidJson(const std::string& s) {
        if (s.empty()) return false;
        char c=s.front();
        return c=='{'||c=='['||c=='"'||(c>='0'&&c<='9')||c=='t'||c=='f'||c=='n';
    }
    std::ostringstream oss_;
    bool first_ = true;
};

static inline std::string PrettyJson(const std::string& input) {
    std::string out; out.reserve(input.size() + input.size()/2);
    int indent=0; bool inStr=false, esc=false;
    auto doIndent=[&](int lv){ if (lv>0) out.append((size_t)(lv*2),' '); };
    for (char ch : input) {
        if (inStr) {
            out.push_back(ch);
            if (esc) { esc=false; continue; }
            if (ch=='\\') { esc=true; continue; }
            if (ch=='"') inStr=false;
            continue;
        }
        if (ch=='"') { inStr=true; esc=false; out.push_back(ch); continue; }
        switch (ch) {
        case '{': case '[':
            out.push_back(ch); out.push_back('\n'); ++indent; doIndent(indent); break;
        case '}': case ']':
            out.push_back('\n'); if (indent>0) --indent; doIndent(indent); out.push_back(ch); break;
        case ',':
            out.push_back(ch); out.push_back('\n'); doIndent(indent); break;
        case ':':
            out.push_back(ch); out.push_back(' '); break;
        default:
            if (ch==' '&&!out.empty()&&out.back()=='\n') break;
            out.push_back(ch);
        }
    }
    return out;
}

static inline std::string IndentLines(const std::string& text, int spaces) {
    if (spaces<=0||text.empty()) return text;
    std::string ind((size_t)spaces,' '), res; res.reserve(text.size()+spaces*4);
    bool atStart=true;
    for (char ch : text) {
        if (atStart) { res+=ind; atStart=false; }
        res.push_back(ch);
        if (ch=='\n') atStart=true;
    }
    return res;
}
