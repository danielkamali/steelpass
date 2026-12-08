-- SteelPass schema v1. Times are Unix seconds (UTC). IDs are 32 hex chars.
-- See docs/protocol.md §12. Ciphertext columns are opaque to the server.

CREATE TABLE org (
  id               INTEGER PRIMARY KEY CHECK (id = 1),
  name             TEXT    NOT NULL,
  created_at       INTEGER NOT NULL,
  ready            INTEGER NOT NULL DEFAULT 0,  -- 1 once the genesis root has every founding owner's signature
  lockdown_active  INTEGER NOT NULL DEFAULT 0,
  lockdown_by      TEXT,
  lockdown_at      INTEGER,
  lockdown_reason  TEXT,
  lockdown_blocked INTEGER NOT NULL DEFAULT 0,
  decommission_at  INTEGER
) STRICT;

CREATE TABLE policy (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
) STRICT;

CREATE TABLE users (
  id              TEXT PRIMARY KEY,
  email           TEXT NOT NULL UNIQUE,
  name            TEXT NOT NULL DEFAULT '',
  title           TEXT NOT NULL DEFAULT '',
  role            TEXT NOT NULL CHECK (role IN ('member','admin','owner')),
  status          TEXT NOT NULL CHECK (status IN ('setup_incomplete','active','suspended','removed')),
  webauthn_handle BLOB NOT NULL UNIQUE,
  created_at      INTEGER NOT NULL,
  last_seen_at    INTEGER,
  last_network    TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE user_keys (
  user_id    TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  box_pk     BLOB NOT NULL CHECK (length(box_pk) = 32),
  sign_pk    BLOB NOT NULL CHECK (length(sign_pk) = 32),
  wrapped_mp BLOB NOT NULL,
  salt_mp    BLOB NOT NULL CHECK (length(salt_mp) = 16),
  kdf_ops    INTEGER NOT NULL,
  kdf_mem    INTEGER NOT NULL,
  wrapped_rc BLOB NOT NULL,
  salt_rc    BLOB NOT NULL CHECK (length(salt_rc) = 16),
  rc_ops     INTEGER NOT NULL,
  rc_mem     INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE roots (
  seq        INTEGER PRIMARY KEY,
  statement  BLOB NOT NULL,
  signatures TEXT NOT NULL,           -- JSON {userId: base64 signature}
  hash       BLOB NOT NULL UNIQUE,
  complete   INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE directory (
  user_id    TEXT PRIMARY KEY REFERENCES users(id),
  statement  BLOB,
  signer_id  TEXT REFERENCES users(id),
  signature  BLOB,
  root_hash  BLOB,
  invite_mac BLOB,                    -- crypto_auth tag from setup, checked by an owner's client
  invite_id  TEXT,
  signed_at  INTEGER
) STRICT;

CREATE TABLE passkeys (
  id              TEXT PRIMARY KEY,
  user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id   BLOB NOT NULL UNIQUE,
  credential_json BLOB NOT NULL,
  name            TEXT NOT NULL,
  kind            TEXT NOT NULL CHECK (kind IN ('platform','security-key','phone')),
  created_at      INTEGER NOT NULL,
  last_used_at    INTEGER
) STRICT;

CREATE TABLE sessions (
  id              TEXT PRIMARY KEY,
  token_hash      BLOB NOT NULL UNIQUE,
  user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  listener        TEXT NOT NULL CHECK (listener IN ('public','mgmt')),
  created_at      INTEGER NOT NULL,
  last_seen_at    INTEGER NOT NULL,
  absolute_expiry INTEGER NOT NULL,
  stepup_at       INTEGER,
  device_id       TEXT,
  client_label    TEXT NOT NULL DEFAULT '',
  network_label   TEXT NOT NULL DEFAULT '',
  revoked_at      INTEGER
) STRICT;
CREATE INDEX sessions_user ON sessions(user_id);

CREATE TABLE ceremonies (
  id          TEXT PRIMARY KEY,
  kind        TEXT NOT NULL CHECK (kind IN ('register','login','stepup','action')),
  user_id     TEXT,
  session_id  TEXT,
  invite_id   TEXT,
  action_hash BLOB,
  data        BLOB NOT NULL,           -- go-webauthn SessionData as JSON
  expires_at  INTEGER NOT NULL,
  used_at     INTEGER
) STRICT;

CREATE TABLE invites (
  id           TEXT PRIMARY KEY,
  token_hash   BLOB NOT NULL UNIQUE,
  email        TEXT NOT NULL,
  role         TEXT NOT NULL CHECK (role IN ('member','owner')),
  created_by   TEXT REFERENCES users(id),
  created_at   INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL,
  used_at      INTEGER,
  revoked_at   INTEGER,
  sealed_bk    TEXT NOT NULL DEFAULT '{}',  -- JSON {ownerId: base64 crypto_box_seal(bk)}
  is_bootstrap INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE devices (
  id          TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL REFERENCES users(id),
  name        TEXT NOT NULL,
  platform    TEXT NOT NULL,
  cert_sha256 TEXT NOT NULL UNIQUE,
  enrolled_at INTEGER NOT NULL,
  last_seen_at INTEGER,
  revoked_at  INTEGER
) STRICT;

CREATE TABLE folders (
  id               TEXT PRIMARY KEY,
  name             TEXT NOT NULL,
  owner_id         TEXT NOT NULL REFERENCES users(id),
  creator_id       TEXT NOT NULL REFERENCES users(id),  -- signed the genesis; never changes
  created_at       INTEGER NOT NULL,
  last_activity_at INTEGER NOT NULL,
  key_version      INTEGER NOT NULL DEFAULT 1,
  revision         INTEGER NOT NULL DEFAULT 0,
  rotation_pending INTEGER NOT NULL DEFAULT 0,
  genesis_sig      BLOB NOT NULL
) STRICT;

CREATE TABLE folder_members (
  folder_id TEXT NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
  user_id   TEXT NOT NULL REFERENCES users(id),
  role      TEXT NOT NULL CHECK (role IN ('owner','editor','viewer')),
  added_at  INTEGER NOT NULL,
  PRIMARY KEY (folder_id, user_id)
) STRICT;

CREATE TABLE wrapped_keys (
  folder_id   TEXT NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
  user_id     TEXT NOT NULL REFERENCES users(id),
  key_version INTEGER NOT NULL,
  sealed      BLOB NOT NULL,
  wrapped_by  TEXT NOT NULL REFERENCES users(id),
  wrap_sig    BLOB NOT NULL,
  PRIMARY KEY (folder_id, user_id, key_version)
) STRICT;

CREATE TABLE entries (
  id          TEXT PRIMARY KEY,
  folder_id   TEXT NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
  key_version INTEGER NOT NULL,
  revision    INTEGER NOT NULL DEFAULT 1,
  summary_ct  BLOB NOT NULL,
  secret_ct   BLOB NOT NULL,
  updated_at  INTEGER NOT NULL,
  updated_by  TEXT NOT NULL REFERENCES users(id)
) STRICT;
CREATE INDEX entries_folder ON entries(folder_id);

CREATE TABLE approvals (
  id           TEXT PRIMARY KEY,
  kind         TEXT NOT NULL CHECK (kind IN ('appoint-admin','remove-admin','revoke-all-devices','restore-backup',
                 'change-policy','transfer-ownership','recovery-setup','rotate-directory-key','decommission')),
  params       TEXT NOT NULL,
  new_root     BLOB,
  requested_by TEXT NOT NULL REFERENCES users(id),
  requested_at INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL,
  status       TEXT NOT NULL CHECK (status IN ('pending','approved','rejected','expired')),
  decided_by   TEXT REFERENCES users(id),
  decided_at   INTEGER,
  reason       TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE recovery (
  id                 INTEGER PRIMARY KEY CHECK (id = 1),
  share_fingerprints TEXT NOT NULL DEFAULT '[]',
  created_at         INTEGER,
  last_drill_at      INTEGER,
  last_drill_result  TEXT,
  active_request_id  TEXT
) STRICT;

CREATE TABLE custodians (
  user_id      TEXT NOT NULL REFERENCES users(id),
  share_no     INTEGER NOT NULL,
  sealed_share BLOB,
  confirmed_at INTEGER,
  PRIMARY KEY (share_no)
) STRICT;

CREATE TABLE recovery_requests (
  id           TEXT PRIMARY KEY,
  reason       TEXT NOT NULL,
  started_at   INTEGER NOT NULL,
  notice_until INTEGER NOT NULL,
  invite_id    TEXT,
  cancelled_at INTEGER,
  completed_at INTEGER
) STRICT;

CREATE TABLE transfers (
  id          TEXT PRIMARY KEY,
  approval_id TEXT NOT NULL REFERENCES approvals(id),
  from_user   TEXT NOT NULL REFERENCES users(id),
  to_user     TEXT NOT NULL REFERENCES users(id),
  root_seq    INTEGER NOT NULL,
  sent_at     INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  status      TEXT NOT NULL CHECK (status IN ('pending','accepted','cancelled','expired'))
) STRICT;

CREATE TABLE audit_events (
  seq           INTEGER PRIMARY KEY,
  at            INTEGER NOT NULL,
  actor_id      TEXT NOT NULL,
  actor_label   TEXT NOT NULL,
  action        TEXT NOT NULL,
  target_type   TEXT NOT NULL,
  target_id     TEXT NOT NULL,
  device_label  TEXT NOT NULL,
  network_label TEXT NOT NULL,
  detail        TEXT NOT NULL,
  prev_hash     BLOB NOT NULL,
  hash          BLOB NOT NULL
) STRICT;
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;

CREATE TABLE backups (
  id         TEXT PRIMARY KEY,
  started_at INTEGER NOT NULL,
  kind       TEXT NOT NULL CHECK (kind IN ('scheduled','manual','restore-test')),
  file       TEXT NOT NULL DEFAULT '',
  bytes      INTEGER,
  sha256     TEXT NOT NULL DEFAULT '',   -- of the unencrypted snapshot
  result     TEXT NOT NULL CHECK (result IN ('ok','failed')),
  note       TEXT NOT NULL DEFAULT ''
) STRICT;

-- One-time tokens from approved restore requests (decision B6). Only the hash is kept.
CREATE TABLE restore_tokens (
  token_hash  BLOB PRIMARY KEY,
  approval_id TEXT NOT NULL REFERENCES approvals(id),
  file        TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  used_at     INTEGER
) STRICT;

CREATE TABLE auth_lockouts (
  key          TEXT PRIMARY KEY,
  failures     INTEGER NOT NULL,
  window_start INTEGER NOT NULL,
  locked_until INTEGER NOT NULL DEFAULT 0,
  level        INTEGER NOT NULL DEFAULT 0
) STRICT;
