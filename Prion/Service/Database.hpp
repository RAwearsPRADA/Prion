#pragma once
#include <iostream>
#include <sqlite3.h>
#include <string>
#include <sodium.h>

struct DatabaseResponse {
    bool success;
    std::string error;

};

class Database {
	private:
		sqlite3* db = nullptr;
		Database() {
			int rc = sqlite3_open("TLPDatabase.db", &db);
			if (rc != SQLITE_OK) {
				std::cerr << "Failed to open DB" << sqlite3_errmsg(db) << "\n";
				sqlite3_close(db);
                db = nullptr;
				return;
			}

			char* errMsg = nullptr;
			sqlite3_exec(db, "PRAGMA journal_mode=WAL;", nullptr, nullptr, &errMsg);
			if (errMsg) {
				std::cerr << "PRAGMA error: " << errMsg << "\n";
				sqlite3_free(errMsg);
			}

			const char* initSQL = R"(
				    PRAGMA foreign_keys = ON;

                    CREATE TABLE IF NOT EXISTS "User" (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT UNIQUE NOT NULL COLLATE NOCASE,
                        passwordHash TEXT NOT NULL,
                        createdAt INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
                    );

                    CREATE TABLE IF NOT EXISTS "Friendship" (
                        userId INTEGER NOT NULL,
                        friendId INTEGER NOT NULL,
                        status TEXT NOT NULL DEFAULT 'pending', 
                        createdAt INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
                        PRIMARY KEY (userId, friendId),
                        FOREIGN KEY (userId) REFERENCES "User"(id) ON DELETE CASCADE,
                        FOREIGN KEY (friendId) REFERENCES "User"(id) ON DELETE CASCADE
                    );

                    CREATE TABLE IF NOT EXISTS "Room" (
                        id TEXT PRIMARY KEY NOT NULL,           
                        inviteCode TEXT UNIQUE NOT NULL,        
                        name TEXT NOT NULL,
                        ownerId INTEGER NOT NULL,
                        maxUsers INTEGER NOT NULL DEFAULT 10,
                        passwordHash TEXT,                      
                        createdAt INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
                        FOREIGN KEY (ownerId) REFERENCES "User"(id) ON DELETE CASCADE
                    );)";

            if (sqlite3_exec(db, initSQL, nullptr, nullptr, &errMsg) != SQLITE_OK) {
                std::cerr << "Error during creating tables: " << errMsg << "\n";
                sqlite3_free(errMsg);
            }
		}
    public:

        Database(const Database&) = delete;
        Database& operator=(const Database&) = delete;

        DatabaseResponse searchUser(std::string& login, std::string& password) {
            const char* sql = R"(SELECT * FROM "User" WHERE username = ?)";
            sqlite3_stmt* stmt = nullptr;

            if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
                std::cerr << sqlite3_errmsg(db) << "\n\n";
                return { false, sqlite3_errmsg(db) };
            }
            sqlite3_bind_text(stmt, 1, login.c_str(), -1, SQLITE_TRANSIENT);

            int rc = sqlite3_step(stmt);
            sqlite3_finalize(stmt);

            if (rc == SQLITE_DONE) {
                return { true, "" };
            }
            if (rc == SQLITE_CONSTRAINT) {
                return { false, "Что-то пошло не так" };
            }


        }

        DatabaseResponse createUser(std::string login, std::string password) {
            char hashedPassword[crypto_pwhash_STRBYTES];
            if (crypto_pwhash_str(
                hashedPassword,
                password.c_str(),
                password.length(),
                crypto_pwhash_OPSLIMIT_INTERACTIVE,
                crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
                return { false, "Ошибка сервера" };
            }
            const char* sql = R"(INSERT INTO "User" (username, passwordHash) VALUES (?, ?);)";
            sqlite3_stmt* stmt = nullptr;

            if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
                std::cerr << sqlite3_errmsg(db) << "\n\n";
                return { false, sqlite3_errmsg(db) };
            }

            sqlite3_bind_text(stmt, 1, login.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, hashedPassword, -1, SQLITE_TRANSIENT);

            int rc = sqlite3_step(stmt);

            sqlite3_finalize(stmt);

            if (rc == SQLITE_DONE) {
                return { true, "" };
            }
            if (rc == SQLITE_CONSTRAINT) {
                return { false, "Этот логин занят" };
            }

            return { false, "Что-то пошло не так!" };
        }

        static Database& get() {
            static Database instance;
            return instance;
        }

        ~Database() {
            if (db) {
                sqlite3_close(db);
            }
        }
};