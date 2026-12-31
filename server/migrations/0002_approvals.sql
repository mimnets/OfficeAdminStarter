-- device_id NULL means the approval counts for every PC.
CREATE TABLE approvals (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    check_id    TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    device_id   INTEGER REFERENCES devices(id) ON DELETE CASCADE,
    item_text   TEXT NOT NULL,
    reason      TEXT NOT NULL,
    created_at  INTEGER NOT NULL
);
CREATE UNIQUE INDEX approvals_once ON approvals (check_id, fingerprint, ifnull(device_id, 0));
