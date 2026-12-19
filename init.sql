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
);
