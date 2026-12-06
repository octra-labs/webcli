// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

#pragma once

#include "httplib.h"
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <array>
#include <stdexcept>
#include <chrono>
#include <mutex>
#include <vector>
#include <functional>

namespace octra {

struct SessionUnlockInfo {
    bool active = false;
    unsigned remaining_seconds = 0;
    unsigned ttl_seconds = 0;
};

class ApiAccess {
    static constexpr const char* SESSION_COOKIE = "octra_webcli_session";
    std::string token_;
    std::string setup_code_;
    struct Entry {
        std::string key;
        std::string api;
        std::string address;
        uint64_t generation;
        std::chrono::steady_clock::time_point expires;
        std::chrono::steady_clock::time_point unlocked_until{};
        unsigned unlock_ttl_seconds = 0;
    };
    mutable std::mutex mutex_;
    std::vector<Entry> entries_;
    std::function<std::chrono::steady_clock::time_point()> now_;

    static bool is_hex_token(const std::string& value, size_t expected_len) {
        if (value.size() != expected_len) return false;
        for (unsigned char c : value) {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    static bool matches_bearer(const httplib::Request& request, const std::string& key) {
        if (request.get_header_value_count("Authorization") != 1) return false;
        const auto value = request.get_header_value("Authorization");
        return value.size() == key.size() + 7 && value.compare(0, 7, "Bearer ") == 0
            && CRYPTO_memcmp(value.data() + 7, key.data(), key.size()) == 0;
    }

    static std::string extract_cookie(const httplib::Request& request) {
        std::string found;
        size_t matches = 0;
        const auto range = request.headers.equal_range("Cookie");
        const std::string prefix = std::string(SESSION_COOKIE) + "=";
        for (auto it = range.first; it != range.second; ++it) {
            const std::string& header = it->second;
            size_t pos = 0;
            while (pos < header.size()) {
                size_t semi = header.find(';', pos);
                if (semi == std::string::npos) semi = header.size();
                size_t start = pos;
                while (start < semi && (header[start] == ' ' || header[start] == '\t')) ++start;
                size_t end = semi;
                while (end > start && (header[end - 1] == ' ' || header[end - 1] == '\t')) --end;
                if (end - start >= prefix.size()
                    && header.compare(start, prefix.size(), prefix) == 0) {
                    ++matches;
                    found = header.substr(start + prefix.size(), end - start - prefix.size());
                }
                pos = semi + 1;
            }
        }
        if (matches != 1 || !is_hex_token(found, 64)) return "";
        return found;
    }

    static bool matches_cookie_key(const std::string& cookie, const std::string& key) {
        return !cookie.empty() && cookie.size() == key.size()
            && CRYPTO_memcmp(cookie.data(), key.data(), key.size()) == 0;
    }

    static bool refuse(httplib::Response& response) {
        response.status = 401;
        response.set_header("WWW-Authenticate", "Bearer realm=\"webcli-launch\"");
        response.set_header("Cache-Control", "no-store");
        response.set_content("{\"error\":\"wallet sign-in required\"}", "application/json");
        return false;
    }

    static std::string random_hex(size_t num_bytes) {
        std::vector<unsigned char> bytes(num_bytes);
        if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1)
            throw std::runtime_error("API access entropy unavailable");
        const char* hex = "0123456789abcdef";
        std::string key;
        key.reserve(num_bytes * 2);
        for (const auto byte : bytes) {
            key += hex[byte >> 4];
            key += hex[byte & 15];
        }
        OPENSSL_cleanse(bytes.data(), bytes.size());
        return key;
    }

    static std::string normalize_setup_code(const std::string& raw) {
        std::string out;
        out.reserve(raw.size());
        for (unsigned char c : raw) {
            if (c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
            if (c >= 'A' && c <= 'F') out.push_back(static_cast<char>(c - 'A' + 'a'));
            else out.push_back(static_cast<char>(c));
        }
        return out;
    }

    static void cleanse_entry(Entry& value) {
        OPENSSL_cleanse(value.key.data(), value.key.size());
        OPENSSL_cleanse(value.api.data(), value.api.size());
    }

    static void set_cookie_header(httplib::Response& response, const std::string& key) {
        response.set_header("Set-Cookie",
            std::string(SESSION_COOKIE) + "=" + key
            + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800");
    }

    static void clear_cookie_header(httplib::Response& response) {
        response.set_header("Set-Cookie",
            std::string(SESSION_COOKIE)
            + "=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0");
    }

    std::string issue(const std::string& address, uint64_t generation, unsigned unlock_minutes) {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto now = now_();
        for (auto it = entries_.begin(); it != entries_.end();) {
            if (it->address != address || it->generation != generation || it->expires <= now) {
                cleanse_entry(*it);
                it = entries_.erase(it);
            } else ++it;
        }
        if (entries_.size() >= 64) throw std::runtime_error("too many wallet sessions; lock and sign in again");
        Entry entry;
        entry.key = random_hex(32);
        entry.api = random_hex(32);
        entry.address = address;
        entry.generation = generation;
        entry.expires = now + std::chrono::hours(8);
        if (unlock_minutes == 5 || unlock_minutes == 15) {
            entry.unlock_ttl_seconds = unlock_minutes * 60;
            entry.unlocked_until = now + std::chrono::minutes(unlock_minutes);
        }
        const std::string key = entry.key;
        entries_.push_back(std::move(entry));
        return key;
    }

public:
    explicit ApiAccess(std::function<std::chrono::steady_clock::time_point()> now =
        [] { return std::chrono::steady_clock::now(); })
        : token_(random_hex(32)), setup_code_(random_hex(8)), now_(std::move(now)) {}
    ~ApiAccess() {
        OPENSSL_cleanse(token_.data(), token_.size());
        OPENSSL_cleanse(setup_code_.data(), setup_code_.size());
        for (auto& value : entries_) cleanse_entry(value);
    }
    ApiAccess(const ApiAccess&) = delete;
    ApiAccess& operator=(const ApiAccess&) = delete;

    const std::string& token() const { return token_; }

    std::string setup_code_display() const {
        std::lock_guard<std::mutex> lock(mutex_);
        std::string formatted;
        for (size_t i = 0; i < setup_code_.size(); ++i) {
            if (i > 0 && i % 4 == 0) formatted.push_back('-');
            formatted.push_back(setup_code_[i]);
        }
        return formatted;
    }

    bool verify_setup_code(const std::string& candidate) const {
        std::string norm = normalize_setup_code(candidate);
        std::lock_guard<std::mutex> lock(mutex_);
        const bool ok = is_hex_token(norm, setup_code_.size())
            && CRYPTO_memcmp(norm.data(), setup_code_.data(), setup_code_.size()) == 0;
        OPENSSL_cleanse(norm.data(), norm.size());
        return ok;
    }

    static std::string browser_url(int port) {
        return "http://127.0.0.1:" + std::to_string(port);
    }

    static bool valid_unlock_minutes(int minutes) {
        return minutes == 0 || minutes == 5 || minutes == 15;
    }

    static bool entry(const httplib::Request& request) {
        if (request.method == "GET") {
            return request.path == "/api/wallet/status"
                || request.path == "/api/browser/status";
        }
        if (request.method == "POST") {
            return request.path == "/api/wallet/unlock"
                || request.path == "/api/browser/login"
                || request.path == "/api/wallet/create"
                || request.path == "/api/wallet/import";
        }
        return false;
    }

    bool privileged(const httplib::Request& request) const {
        return matches_bearer(request, token_);
    }

    bool cookie_authenticated(const httplib::Request& request) const {
        std::string cookie = extract_cookie(request);
        if (cookie.empty()) return false;
        std::lock_guard<std::mutex> lock(mutex_);
        const auto now = now_();
        bool ok = false;
        for (const auto& value : entries_) {
            if (value.expires > now && matches_cookie_key(cookie, value.key)) {
                ok = true;
                break;
            }
        }
        OPENSSL_cleanse(cookie.data(), cookie.size());
        return ok;
    }

    bool scoped(const httplib::Request& request) const {
        return request.path.rfind("/api/", 0) == 0 && !entry(request) && !privileged(request);
    }

    bool allowed(const httplib::Request& request) const {
        if (privileged(request)) return true;
        std::string cookie = extract_cookie(request);
        std::lock_guard<std::mutex> lock(mutex_);
        const auto now = now_();
        bool ok = false;
        for (const auto& value : entries_) {
            if (value.expires <= now) continue;
            if ((!cookie.empty() && matches_cookie_key(cookie, value.key))
                || matches_bearer(request, value.api)) {
                ok = true;
                break;
            }
        }
        OPENSSL_cleanse(cookie.data(), cookie.size());
        return ok;
    }

    bool scope(const httplib::Request& request, httplib::Response& response,
        bool loaded, const std::string& address, uint64_t generation) const {
        if (!scoped(request)) return true;
        std::string cookie = extract_cookie(request);
        std::lock_guard<std::mutex> lock(mutex_);
        const auto now = now_();
        bool ok = false;
        for (const auto& value : entries_) {
            if (loaded && value.address == address && value.generation == generation
                && value.expires > now
                && ((!cookie.empty() && matches_cookie_key(cookie, value.key))
                    || matches_bearer(request, value.api))) {
                ok = true;
                break;
            }
        }
        OPENSSL_cleanse(cookie.data(), cookie.size());
        return ok ? true : refuse(response);
    }

    bool scope_loaded(const httplib::Request& request, httplib::Response& response,
        bool loaded, const std::string& address, uint64_t generation) const {
        if (privileged(request)) return true;
        std::string cookie = extract_cookie(request);
        std::lock_guard<std::mutex> lock(mutex_);
        const auto now = now_();
        bool ok = false;
        for (const auto& value : entries_) {
            if (loaded && value.address == address && value.generation == generation
                && value.expires > now
                && ((!cookie.empty() && matches_cookie_key(cookie, value.key))
                    || matches_bearer(request, value.api))) {
                ok = true;
                break;
            }
        }
        OPENSSL_cleanse(cookie.data(), cookie.size());
        return ok ? true : refuse(response);
    }

    std::string api_key(const httplib::Request& request) const {
        if (privileged(request)) return token_;
        std::string cookie = extract_cookie(request);
        std::lock_guard<std::mutex> lock(mutex_);
        const auto now = now_();
        std::string result;
        for (const auto& value : entries_) {
            if (value.expires <= now) continue;
            if ((!cookie.empty() && matches_cookie_key(cookie, value.key))
                || matches_bearer(request, value.api)) {
                result = value.api;
                break;
            }
        }
        OPENSSL_cleanse(cookie.data(), cookie.size());
        if (result.empty()) throw std::runtime_error("wallet sign-in required");
        return result;
    }

    SessionUnlockInfo session_unlock_info(const httplib::Request& request,
        bool loaded, const std::string& address, uint64_t generation) const {
        SessionUnlockInfo info;
        if (!loaded) return info;
        std::string cookie = extract_cookie(request);
        if (cookie.empty()) return info;
        std::lock_guard<std::mutex> lock(mutex_);
        const auto now = now_();
        for (const auto& value : entries_) {
            if (value.address == address && value.generation == generation
                && value.expires > now && matches_cookie_key(cookie, value.key)) {
                if (value.unlocked_until > now) {
                    info.active = true;
                    info.remaining_seconds = static_cast<unsigned>(
                        std::chrono::ceil<std::chrono::seconds>(value.unlocked_until - now).count());
                    info.ttl_seconds = value.unlock_ttl_seconds;
                }
                break;
            }
        }
        OPENSSL_cleanse(cookie.data(), cookie.size());
        return info;
    }

    bool session_unlocked(const httplib::Request& request,
        bool loaded, const std::string& address, uint64_t generation) const {
        return session_unlock_info(request, loaded, address, generation).active;
    }

    SessionUnlockInfo set_session_unlock(const httplib::Request& request,
        bool loaded, const std::string& address, uint64_t generation, unsigned minutes) {
        if (!loaded) throw std::runtime_error("no wallet loaded");
        std::string cookie = extract_cookie(request);
        if (cookie.empty()) throw std::runtime_error("browser session cookie required");
        std::lock_guard<std::mutex> lock(mutex_);
        const auto now = now_();
        SessionUnlockInfo info;
        bool matched = false;
        for (auto& value : entries_) {
            if (value.address == address && value.generation == generation
                && value.expires > now && matches_cookie_key(cookie, value.key)) {
                matched = true;
                if (minutes == 5 || minutes == 15) {
                    value.unlock_ttl_seconds = minutes * 60;
                    value.unlocked_until = now + std::chrono::minutes(minutes);
                    info.active = true;
                    info.remaining_seconds = minutes * 60;
                    info.ttl_seconds = minutes * 60;
                } else {
                    value.unlock_ttl_seconds = 0;
                    value.unlocked_until = {};
                }
                break;
            }
        }
        OPENSSL_cleanse(cookie.data(), cookie.size());
        if (!matched) throw std::runtime_error("wallet sign-in required");
        return info;
    }

    void issue_cookie(httplib::Response& response, const std::string& address,
        uint64_t generation, unsigned unlock_minutes = 0) {
        std::string key = issue(address, generation, unlock_minutes);
        set_cookie_header(response, key);
        OPENSSL_cleanse(key.data(), key.size());
    }

    void renew(const httplib::Request& request, httplib::Response& response,
        const std::string& address, uint64_t generation, unsigned unlock_minutes = 0) {
        if (!privileged(request)) issue_cookie(response, address, generation, unlock_minutes);
    }

    void revoke_all(httplib::Response& response) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto& value : entries_) cleanse_entry(value);
            entries_.clear();
        }
        clear_cookie_header(response);
    }

    bool check(const httplib::Request& request, httplib::Response& response) const {
        if (request.path.rfind("/api/", 0) != 0) return true;
        if (entry(request) || allowed(request)) return true;
        return refuse(response);
    }
};

}
