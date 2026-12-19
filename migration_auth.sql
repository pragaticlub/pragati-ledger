ALTER TABLE members ADD COLUMN is_approved INTEGER DEFAULT 1;
ALTER TABLE members ADD COLUMN google_sub TEXT;
ALTER TABLE members ADD COLUMN avatar_url TEXT;

ALTER TABLE settings ADD COLUMN google_client_id TEXT DEFAULT '';
ALTER TABLE settings ADD COLUMN admin_email TEXT DEFAULT '';

CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_type TEXT NOT NULL,
    member_id INTEGER,
    email TEXT NOT NULL,
    name TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
