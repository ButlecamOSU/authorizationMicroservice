// src/authDB.cpp
#include "authDB.h"
#include <sqlite3.h>
#include <mutex>
#include <iostream>
#include <optional>
#include <string>

static sqlite3* g_db = nullptr;
static std::mutex g_db_mutex;

static bool exec_sql(const char* sql) {
    char* err = nullptr;
    int rc = sqlite3_exec(g_db, sql, nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        std::cerr << "sqlite exec error: " << (err ? err : "unknown") << "\n";
        if (err) sqlite3_free(err);
        return false;
    }
    return true;
}

bool initAuthDB(const std::string& path) {
    std::lock_guard<std::mutex> lock(g_db_mutex);
    if (g_db) return true; // already initialized

    int rc = sqlite3_open(path.c_str(), &g_db);
    if (rc != SQLITE_OK) {
        std::cerr << "sqlite open error: " << sqlite3_errmsg(g_db) << "\n";
        if (g_db) { sqlite3_close(g_db); g_db = nullptr; }
        return false;
    }

    const char* users_sql =
        "CREATE TABLE IF NOT EXISTS users ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "username TEXT UNIQUE NOT NULL, "
        "passwordHash TEXT NOT NULL);";

    const char* tokens_sql =
        "CREATE TABLE IF NOT EXISTS tokens ("
        "token TEXT PRIMARY KEY, "
        "userID INTEGER NOT NULL, "
        "expiresAt TEXT NOT NULL, "
        "FOREIGN KEY(userID) REFERENCES users(id) ON DELETE CASCADE);";

    if (!exec_sql(users_sql)) return false;
    if (!exec_sql(tokens_sql)) return false;

    // Enable foreign keys (required for ON DELETE CASCADE)
    if (!exec_sql("PRAGMA foreign_keys = ON;")) return false;

    return true;
}

bool createUser(const std::string& username, const std::string& passwordHash) {
    std::lock_guard<std::mutex> lock(g_db_mutex);
    if (!g_db) return false;

    sqlite3_stmt* stmt = nullptr;
    const char* sql = "INSERT INTO users(username, passwordHash) VALUES(?,?);";
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        std::cerr << "sqlite prepare error (createUser): " << sqlite3_errmsg(g_db) << "\n";
        return false;
    }

    sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, passwordHash.c_str(), -1, SQLITE_TRANSIENT);

    int rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        // likely UNIQUE constraint violation or other error
        // do not expose DB error to callers; log for debugging
        std::cerr << "sqlite step error (createUser): " << sqlite3_errmsg(g_db) << "\n";
        sqlite3_finalize(stmt);
        return false;
    }

    sqlite3_finalize(stmt);
    return true;
}

std::optional<UserRecord> getUserByUsername(const std::string& username) {
    std::lock_guard<std::mutex> lock(g_db_mutex);
    if (!g_db) return std::nullopt;

    sqlite3_stmt* stmt = nullptr;
    const char* sql = "SELECT id, username, passwordHash FROM users WHERE username = ?;";
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        std::cerr << "sqlite prepare error (getUserByUsername): " << sqlite3_errmsg(g_db) << "\n";
        return std::nullopt;
    }

    sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);

    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        UserRecord u;
        u.id = sqlite3_column_int(stmt, 0);
        const unsigned char* uname = sqlite3_column_text(stmt, 1);
        const unsigned char* phash = sqlite3_column_text(stmt, 2);
        u.username = uname ? reinterpret_cast<const char*>(uname) : "";
        u.passwordHash = phash ? reinterpret_cast<const char*>(phash) : "";
        sqlite3_finalize(stmt);
        return u;
    }

    sqlite3_finalize(stmt);
    return std::nullopt;
}

bool createToken(int userID, const std::string& token, const std::string& expiresAt) {
    std::lock_guard<std::mutex> lock(g_db_mutex);
    if (!g_db) return false;

    sqlite3_stmt* stmt = nullptr;
    const char* sql = "INSERT INTO tokens(token, userID, expiresAt) VALUES(?,?,?);";
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        std::cerr << "sqlite prepare error (createToken): " << sqlite3_errmsg(g_db) << "\n";
        return false;
    }

    sqlite3_bind_text(stmt, 1, token.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 2, userID);
    sqlite3_bind_text(stmt, 3, expiresAt.c_str(), -1, SQLITE_TRANSIENT);

    int rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        std::cerr << "sqlite step error (createToken): " << sqlite3_errmsg(g_db) << "\n";
        sqlite3_finalize(stmt);
        return false;
    }

    sqlite3_finalize(stmt);
    return true;
}

std::optional<TokenRecord> getToken(const std::string& token) {
    std::lock_guard<std::mutex> lock(g_db_mutex);
    if (!g_db) return std::nullopt;

    sqlite3_stmt* stmt = nullptr;
    const char* sql = "SELECT token, userID, expiresAt FROM tokens WHERE token = ?;";
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        std::cerr << "sqlite prepare error (getToken): " << sqlite3_errmsg(g_db) << "\n";
        return std::nullopt;
    }

    sqlite3_bind_text(stmt, 1, token.c_str(), -1, SQLITE_TRANSIENT);

    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        TokenRecord t;
        const unsigned char* tok = sqlite3_column_text(stmt, 0);
        t.token = tok ? reinterpret_cast<const char*>(tok) : "";
        t.userID = sqlite3_column_int(stmt, 1);
        const unsigned char* exp = sqlite3_column_text(stmt, 2);
        t.expiresAt = exp ? reinterpret_cast<const char*>(exp) : "";
        sqlite3_finalize(stmt);
        return t;
    }

    sqlite3_finalize(stmt);
    return std::nullopt;
}

bool deleteToken(const std::string& token) {
    std::lock_guard<std::mutex> lock(g_db_mutex);
    if (!g_db) return false;

    sqlite3_stmt* stmt = nullptr;
    const char* sql = "DELETE FROM tokens WHERE token = ?;";
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        std::cerr << "sqlite prepare error (deleteToken): " << sqlite3_errmsg(g_db) << "\n";
        return false;
    }

    sqlite3_bind_text(stmt, 1, token.c_str(), -1, SQLITE_TRANSIENT);

    int rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        std::cerr << "sqlite step error (deleteToken): " << sqlite3_errmsg(g_db) << "\n";
        sqlite3_finalize(stmt);
        return false;
    }

    int changes = sqlite3_changes(g_db);
    sqlite3_finalize(stmt);
    return changes > 0;
}

bool deleteTokensForUser(int userID) {
    std::lock_guard<std::mutex> lock(g_db_mutex);
    if (!g_db) return false;

    sqlite3_stmt* stmt = nullptr;
    const char* sql = "DELETE FROM tokens WHERE userID = ?;";
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        std::cerr << "sqlite prepare error (deleteTokensForUser): " << sqlite3_errmsg(g_db) << "\n";
        return false;
    }

    sqlite3_bind_int(stmt, 1, userID);

    int rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        std::cerr << "sqlite step error (deleteTokensForUser): " << sqlite3_errmsg(g_db) << "\n";
        sqlite3_finalize(stmt);
        return false;
    }

    int changes = sqlite3_changes(g_db);
    sqlite3_finalize(stmt);
    return changes > 0;
}