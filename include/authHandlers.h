// include/authHandlers.h
#pragma once

#include <crow.h>
#include <string>

/// Handler: Register a new user
/// Request JSON: { "username": "<string>", "password": "<string>" }
/// Responses:
///  - 201 Created on success
///  - 400 Bad Request if input missing/invalid
///  - 409 Conflict if username already exists
crow::response createRegisterHandler(const crow::request& req);

/// Handler: Login and receive an opaque token
/// Request JSON: { "username": "<string>", "password": "<string>" }
/// Responses:
///  - 200 OK with JSON { "token": "<opaque>", "expiresAt": "<ISO8601 UTC>" } on success
///  - 400 Bad Request if input missing/invalid
///  - 401 Unauthorized if credentials invalid
crow::response createLoginHandler(const crow::request& req);

/// Handler: Validate an opaque token
/// Header: Authorization: Bearer <token>
/// Responses:
///  - 200 OK with JSON { "userID": <int> } if token valid
///  - 401 Unauthorized if token missing/invalid/expired
crow::response createValidateHandler(const crow::request& req);

/// Handler: Revoke a single token (logout)
/// Header: Authorization: Bearer <token>
/// Responses:
///  - 204 No Content on success
///  - 401 Unauthorized if token missing/invalid
crow::response createLogoutHandler(const crow::request& req);

/// Handler: Revoke all tokens for the authenticated user (logout-all)
/// Header: Authorization: Bearer <token>
/// Responses:
///  - 204 No Content on success (all tokens removed)
///  - 401 Unauthorized if token missing/invalid/expired
crow::response createLogoutAllHandler(const crow::request& req);

/// Utility: extract bearer token from Authorization header
/// Returns empty string if header missing or not a Bearer token.
std::string extractBearerToken(const crow::request& req);
