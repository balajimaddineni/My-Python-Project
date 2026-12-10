BEGIN EXCLUSIVE;

CREATE TABLE IF NOT EXISTS audit_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    head_hash TEXT NOT NULL
);

INSERT OR IGNORE INTO audit_state(singleton, head_hash)
VALUES (
    1,
    COALESCE(
        (SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1),
        '0000000000000000000000000000000000000000000000000000000000000000'
    )
);

CREATE TRIGGER IF NOT EXISTS audit_state_update_guard
BEFORE UPDATE ON audit_state
WHEN NOT EXISTS (SELECT 1 FROM audit_log WHERE entry_hash = NEW.head_hash)
BEGIN
    SELECT RAISE(ABORT, 'audit head must reference an audit entry');
END;

CREATE TRIGGER IF NOT EXISTS audit_state_no_delete
BEFORE DELETE ON audit_state BEGIN
    SELECT RAISE(ABORT, 'audit head is append-only');
END;

PRAGMA user_version = 2;
COMMIT;
