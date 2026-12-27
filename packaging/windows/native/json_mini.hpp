#pragma once

#include <windows.h>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace wt {

inline std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
    int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) return L"";
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), len);
    return out;
}

inline std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return "";
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), len, nullptr, nullptr);
    return out;
}

inline std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

struct JVal {
    enum Type { Null, Bool, Number, String, Array, Object } type = Null;
    bool b = false;
    double num = 0.0;
    std::string s;
    std::vector<JVal> arr;
    std::map<std::string, JVal> obj;

    bool isNull() const { return type == Null; }
    bool isObj() const { return type == Object; }
    bool isArr() const { return type == Array; }

    const JVal& at(const std::string& key) const {
        static const JVal kEmpty;
        if (type != Object) return kEmpty;
        auto it = obj.find(key);
        return it == obj.end() ? kEmpty : it->second;
    }

    std::string str(const std::string& key, const std::string& def = "") const {
        const JVal& v = at(key);
        return v.type == String ? v.s : def;
    }

    std::wstring wstr(const std::string& key, const std::wstring& def = L"") const {
        const JVal& v = at(key);
        return v.type == String ? Utf8ToWide(v.s) : def;
    }

    bool boolean(const std::string& key, bool def = false) const {
        const JVal& v = at(key);
        return v.type == Bool ? v.b : def;
    }

    int64_t i64(const std::string& key, int64_t def = 0) const {
        const JVal& v = at(key);
        return v.type == Number ? static_cast<int64_t>(v.num) : def;
    }

    double f64(const std::string& key, double def = 0.0) const {
        const JVal& v = at(key);
        return v.type == Number ? v.num : def;
    }

    const std::vector<JVal>& list(const std::string& key) const {
        static const std::vector<JVal> kEmptyArr;
        const JVal& v = at(key);
        return v.type == Array ? v.arr : kEmptyArr;
    }
};

class JsonParser {
public:
    explicit JsonParser(const std::string& src) : s_(src), p_(0) {}

    JVal parse() {
        skipWS();
        return parseValue();
    }

private:
    const std::string& s_;
    size_t p_;

    void skipWS() {
        while (p_ < s_.size() && (s_[p_] == ' ' || s_[p_] == '\t' || s_[p_] == '\r' || s_[p_] == '\n')) {
            ++p_;
        }
    }

    JVal parseValue() {
        skipWS();
        if (p_ >= s_.size()) return JVal{};
        char c = s_[p_];
        if (c == '{') return parseObject();
        if (c == '[') return parseArray();
        if (c == '"') {
            JVal v;
            v.type = JVal::String;
            v.s = parseString();
            return v;
        }
        if (c == 't' && s_.compare(p_, 4, "true") == 0) {
            p_ += 4;
            JVal v;
            v.type = JVal::Bool;
            v.b = true;
            return v;
        }
        if (c == 'f' && s_.compare(p_, 5, "false") == 0) {
            p_ += 5;
            JVal v;
            v.type = JVal::Bool;
            v.b = false;
            return v;
        }
        if (c == 'n' && s_.compare(p_, 4, "null") == 0) {
            p_ += 4;
            return JVal{};
        }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            return parseNumber();
        }
        return JVal{};
    }

    static void appendUtf8Codepoint(std::string& out, uint32_t cp) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    uint16_t parseHex4() {
        uint16_t val = 0;
        for (int i = 0; i < 4 && p_ < s_.size(); ++i, ++p_) {
            char c = s_[p_];
            val <<= 4;
            if (c >= '0' && c <= '9') val |= static_cast<uint16_t>(c - '0');
            else if (c >= 'a' && c <= 'f') val |= static_cast<uint16_t>(10 + c - 'a');
            else if (c >= 'A' && c <= 'F') val |= static_cast<uint16_t>(10 + c - 'A');
        }
        return val;
    }

    std::string parseString() {
        std::string out;
        if (p_ >= s_.size() || s_[p_] != '"') return out;
        ++p_;
        while (p_ < s_.size()) {
            char c = s_[p_++];
            if (c == '"') break;
            if (c == '\\' && p_ < s_.size()) {
                char e = s_[p_++];
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint16_t u1 = parseHex4();
                        uint32_t cp = u1;
                        if (u1 >= 0xD800 && u1 <= 0xDBFF && p_ + 1 < s_.size() && s_[p_] == '\\' && s_[p_ + 1] == 'u') {
                            p_ += 2;
                            uint16_t u2 = parseHex4();
                            if (u2 >= 0xDC00 && u2 <= 0xDFFF) {
                                cp = 0x10000 + (((static_cast<uint32_t>(u1) - 0xD800) << 10) | (static_cast<uint32_t>(u2) - 0xDC00));
                            }
                        }
                        appendUtf8Codepoint(out, cp);
                        break;
                    }
                    default: out.push_back(e); break;
                }
            } else {
                out.push_back(c);
            }
        }
        return out;
    }

    JVal parseNumber() {
        size_t start = p_;
        if (s_[p_] == '-') ++p_;
        while (p_ < s_.size() && (std::isdigit(static_cast<unsigned char>(s_[p_])) || s_[p_] == '.' || s_[p_] == 'e' || s_[p_] == 'E' || s_[p_] == '+' || s_[p_] == '-')) {
            if ((s_[p_] == '+' || s_[p_] == '-') && p_ > start && s_[p_ - 1] != 'e' && s_[p_ - 1] != 'E') break;
            ++p_;
        }
        JVal v;
        v.type = JVal::Number;
        v.num = std::strtod(s_.substr(start, p_ - start).c_str(), nullptr);
        return v;
    }

    JVal parseArray() {
        JVal v;
        v.type = JVal::Array;
        ++p_; // '['
        skipWS();
        if (p_ < s_.size() && s_[p_] == ']') {
            ++p_;
            return v;
        }
        while (p_ < s_.size()) {
            v.arr.push_back(parseValue());
            skipWS();
            if (p_ < s_.size() && s_[p_] == ',') {
                ++p_;
                continue;
            }
            if (p_ < s_.size() && s_[p_] == ']') {
                ++p_;
            }
            break;
        }
        return v;
    }

    JVal parseObject() {
        JVal v;
        v.type = JVal::Object;
        ++p_; // '{'
        skipWS();
        if (p_ < s_.size() && s_[p_] == '}') {
            ++p_;
            return v;
        }
        while (p_ < s_.size()) {
            skipWS();
            if (p_ >= s_.size() || s_[p_] != '"') break;
            std::string k = parseString();
            skipWS();
            if (p_ < s_.size() && s_[p_] == ':') ++p_;
            v.obj[k] = parseValue();
            skipWS();
            if (p_ < s_.size() && s_[p_] == ',') {
                ++p_;
                continue;
            }
            if (p_ < s_.size() && s_[p_] == '}') {
                ++p_;
            }
            break;
        }
        return v;
    }
};

inline JVal ParseJson(const std::string& raw) {
    return JsonParser(raw).parse();
}

} // namespace wt
