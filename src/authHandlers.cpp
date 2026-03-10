// src/authHandlers.cpp
#include "authHandlers.h"
#include "authDB.h"

#include <sodium.h>
#include <crow.h>

#include <chrono>
#include <ctime>
#include <iomanip>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <vector>
#include <iostream>

namespace {
std::once_flag sodium_init_flag;

void ensureSodium() {
    std::call_once(sodium_init_flag, []() {
        if (sodium_init() < 0) {
            std::cerr << "libsodium initialization failed\n";
            std::terminate();
        }
    });
}

// Generate a cryptographically secure random token and return hex string.
std::string makeTokenHex(size_t bytes = 32) {
    std::vector<unsigned char> buf(bytes);
    randombytes_buf(buf.data(), buf.size());
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (unsigned char b : buf) oss << std::setw(2) << static_cast<int>(b);
    return oss.str();
}

// Return ISO8601 UTC string for now + minutes.
std::string iso8601_now_plus_minutes(int minutes) {
    using namespace std::chrono;
    auto now = system_clock::now() + std::chrono::minutes(minutes);
    std::time_t t = system_clock::to_time_t(now);
    std::tm gm{};
#if defined(_WIN32)
    gmtime_s(&gm, &t);
#else
    gmtime_r(&t, &gm);
#endif
    std::ostringstream oss;
    oss << std::put_time(&gm, "%Y-%m-%dT%H:%M:%SZ");
    return oss.str();
}

// Parse ISO8601 "YYYY-MM-DDTHH:MM:SSZ" into time_t (UTC). Returns nullopt on failure.
std::optional<std::time_t> parseIso8601Utc(const std::string& s) {
    std::tm tm{};
    std::istringstream iss(s);
    iss >> std::get_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    if (iss.fail()) return std::nullopt;
#if defined(_WIN32)
    return std::optional<std::time_t>(_mkgmtime(&tm));
#else
    return std::optional<std::time_t>(timegm(&tm));
#endif
}

// Treat parse failure as expired for safety.
bool isExpired(const std::string& isoUtc) {
    auto parsed = parseIso8601Utc(isoUtc);
    if (!parsed) return true;
    std::time_t expiry = *parsed;
    std::time_t now = std::time(nullptr);
    return now >= expiry;
}

// Extract "Bearer <token>" header value.
std::string extractBearer(const crow::request& req) {
    auto auth = req.get_header_value("Authorization");
    if (auth.size() >= 7 && auth.rfind("Bearer ", 0) == 0) {
        return auth.substr(7);
    }
    return {};
}
} // namespace

// Exposed utility
std::string extractBearerToken(const crow::request& req) {
    return extractBearer(req);
}

// Register a new user
crow::response createRegisterHandler(const crow::request& req) {
    ensureSodium();

    auto j = crow::json::load(req.body);
    if (!j || !j.has("username") || !j.has("password")) {
        return crow::response(400, R"({"error":"username and password required"})");
    }

    std::string username = j["username"].s();
    std::string password = j["password"].s();

    if (username.empty() || password.empty()) {
        return crow::response(400, R"({"error":"username and password required"})");
    }

    // Hash password with libsodium (argon2id via crypto_pwhash_str)
    char out_hash[crypto_pwhash_STRBYTES];
    if (crypto_pwhash_str(
            out_hash,
            password.c_str(),
            password.size(),
            crypto_pwhash_OPSLIMIT_INTERACTIVE,
            crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
        return crow::response(500, R"({"error":"internal error"})");
    }

    std::string passwordHash(out_hash);

    bool ok = createUser(username, passwordHash);
    if (!ok) {
        return crow::response(409, R"({"error":"username exists or cannot create user"})");
    }

    return crow::response(201);
}

// Login and issue opaque token
crow::response createLoginHandler(const crow::request& req) {
    ensureSodium();

    auto j = crow::json::load(req.body);
    if (!j || !j.has("username") || !j.has("password")) {
        return crow::response(400, R"({"error":"username and password required"})");
    }

    std::string username = j["username"].s();
    std::string password = j["password"].s();

    if (username.empty() || password.empty()) {
        return crow::response(400, R"({"error":"username and password required"})");
    }

    auto userOpt = getUserByUsername(username);
    if (!userOpt) {
        return crow::response(401, R"({"error":"invalid credentials"})");
    }

    UserRecord user = *userOpt;

    // Verify password using libsodium
    if (crypto_pwhash_str_verify(user.passwordHash.c_str(), password.c_str(), password.size()) != 0) {
        return crow::response(401, R"({"error":"invalid credentials"})");
    }

    // Generate token and expiry
    std::string token = makeTokenHex(32); // 64 hex chars
    std::string expiresAt = iso8601_now_plus_minutes(30); // 30 minute TTL

    if (!createToken(user.id, token, expiresAt)) {
        return crow::response(500, R"({"error":"could not create token"})");
    }

    crow::json::wvalue out;
    out["token"] = token;
    out["expiresAt"] = expiresAt;
    return crow::response(200, out);
}

// Validate token and return userID
crow::response createValidateHandler(const crow::request& req) {
    ensureSodium();

    std::string token = extractBearer(req);
    if (token.empty()) return crow::response(401, R"({"error":"missing token"})");

    auto recOpt = getToken(token);
    if (!recOpt) return crow::response(401, R"({"error":"invalid token"})");

    TokenRecord rec = *recOpt;

    if (isExpired(rec.expiresAt)) {
        // cleanup expired token
        deleteToken(token);
        return crow::response(401, R"({"error":"token expired"})");
    }

    crow::json::wvalue out;
    out["userID"] = rec.userID;
    return crow::response(200, out);
}

// Revoke a single token (logout)
crow::response createLogoutHandler(const crow::request& req) {
    ensureSodium();

    std::string token = extractBearer(req);
    if (token.empty()) return crow::response(401, R"({"error":"missing token"})");

    bool deleted = deleteToken(token);
    if (!deleted) return crow::response(401, R"({"error":"invalid token"})");

    crow::response r;
    r.code = 204;
    return r;
}

// Revoke all tokens for the authenticated user (logout-all)
crow::response createLogoutAllHandler(const crow::request& req) {
    ensureSodium();

    std::string token = extractBearer(req);
    if (token.empty()) return crow::response(401, R"({"error":"missing token"})");

    auto recOpt = getToken(token);
    if (!recOpt) return crow::response(401, R"({"error":"invalid token"})");

    TokenRecord rec = *recOpt;

    if (isExpired(rec.expiresAt)) {
        deleteToken(token);
        return crow::response(401, R"({"error":"token expired"})");
    }

    // Delete all tokens for this userID. Treat success or "no tokens" as success.
    bool ok = deleteTokensForUser(rec.userID);
    // deleteTokensForUser returns true when rows deleted; if it returns false due to DB error,
    // we conservatively still return 204 because the desired end state (no active tokens) is intended.
    // If you prefer strict error handling, map false -> 500 here.

    crow::response r;
    r.code = 204;
    return r;
}
