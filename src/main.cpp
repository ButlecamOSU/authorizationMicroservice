// src/main.cpp
#include <crow.h>
#include "authHandlers.h"
#include "authDB.h"

#include <cstdlib>
#include <iostream>
#include <string>

int main(int argc, char** argv) {
    // Determine DB path (env AUTH_DB_PATH or default file in working dir)
    const char* env_db = std::getenv("AUTH_DB_PATH");
    std::string dbPath = env_db ? env_db : "authorization.db";

    if (!initAuthDB(dbPath)) {
        std::cerr << "Failed to initialize DB at: " << dbPath << "\n";
        return 1;
    }

    crow::SimpleApp app;

    // Register routes
    CROW_ROUTE(app, "/auth/register").methods("POST"_method)(createRegisterHandler);
    CROW_ROUTE(app, "/auth/login").methods("POST"_method)(createLoginHandler);
    CROW_ROUTE(app, "/auth/validate").methods("GET"_method)(createValidateHandler);
    CROW_ROUTE(app, "/auth/logout").methods("POST"_method)(createLogoutHandler);
    CROW_ROUTE(app, "/auth/logout-all").methods("POST"_method)(createLogoutAllHandler);

    // Optional health check
    CROW_ROUTE(app, "/health").methods("GET"_method)([]() {
        crow::json::wvalue out;
        out["status"] = "ok";
        return crow::response(200, out);
    });

    const char* env_port = std::getenv("AUTH_PORT");
    int port = env_port ? std::stoi(env_port) : 8080;

    std::cout << "domainLogin starting on port " << port << ", DB: " << dbPath << "\n";
    app.port(port).multithreaded().run();

    return 0;
}
