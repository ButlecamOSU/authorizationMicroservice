// include/authDB.h
#pragma once

#include <optional>
#include <string>

struct UserRecord {
    int id;
    std::string username;
    std::string passwordHash;
};

struct TokenRecord {
    std::string token;
    int userID;
    std::string expiresAt; // ISO 8601 UTC string, e.g. "2026-03-10T08:34:00Z"
};

// Initialize the SQLite database file at `path`.
// Returns true on success. The DB connection is kept internal to the module.
bool initAuthDB(const std::string& path);

// User management
// Returns true on successful creation; false if username exists or on error.
bool createUser(const std::string& username, const std::string& passwordHash);

// Returns a UserRecord if the username exists, std::nullopt otherwise.
std::optional<UserRecord> getUserByUsername(const std::string& username);

// Token management
// Create a token row for userID with an ISO 8601 expiresAt string.
// Returns true on success.
bool createToken(int userID, const std::string& token, const std::string& expiresAt);

// Retrieve a token record by token string. Returns std::nullopt if not found.
std::optional<TokenRecord> getToken(const std::string& token);

// Delete a token. Returns true if a row was deleted (token existed), false otherwise.
bool deleteToken(const std::string& token);

// Optional helper: delete all tokens for a user (useful for logout-all).
bool deleteTokensForUser(int userID);