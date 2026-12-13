CREATE UNIQUE INDEX IF NOT EXISTS idx_account_email_nocase
  ON account(email COLLATE NOCASE);

CREATE TABLE gateway_resource_schema (
  version INTEGER PRIMARY KEY CHECK (version = 1)
);

CREATE TABLE gateway_mailbox_allocation (
  allocation_id TEXT PRIMARY KEY NOT NULL,
  mailbox_ref TEXT UNIQUE NOT NULL,
  natural_key TEXT UNIQUE NOT NULL,
  email TEXT COLLATE NOCASE UNIQUE NOT NULL,
  account_id INTEGER UNIQUE NOT NULL,
  owner_id INTEGER NOT NULL,
  grant_id TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  project_id TEXT NOT NULL,
  grant_revision INTEGER NOT NULL CHECK (grant_revision > 0),
  lease_mode TEXT NOT NULL CHECK (lease_mode IN ('temporary', 'continuous')),
  expires_at INTEGER,
  state TEXT NOT NULL CHECK (state IN ('active', 'revoked', 'released')),
  created_at INTEGER NOT NULL,
  closed_at INTEGER,
  CHECK (
    (lease_mode = 'temporary' AND expires_at > created_at)
    OR (lease_mode = 'continuous' AND expires_at IS NULL)
  )
);

CREATE TABLE gateway_mailbox_operation (
  operation_id TEXT PRIMARY KEY NOT NULL,
  request_digest TEXT NOT NULL CHECK (length(request_digest) = 64),
  action TEXT NOT NULL CHECK (action IN ('create', 'revoke', 'release')),
  allocation_id TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX gateway_mailbox_operation_allocation
  ON gateway_mailbox_operation(allocation_id);

CREATE TRIGGER gateway_mailbox_receive_insert
BEFORE INSERT ON email
WHEN NEW.type = 0 AND NEW.status IN (0, 6, 7)
  AND EXISTS (
    SELECT 1 FROM gateway_mailbox_allocation g
    WHERE (g.account_id = NEW.account_id OR g.email = NEW.to_email COLLATE NOCASE)
      AND (
        g.state <> 'active'
        OR (g.expires_at IS NOT NULL AND g.expires_at <= unixepoch())
        OR g.account_id <> NEW.account_id
        OR g.owner_id <> NEW.user_id
        OR g.email <> NEW.to_email COLLATE NOCASE
        OR NOT EXISTS (
          SELECT 1 FROM account a
          JOIN user u ON u.user_id = a.user_id
          JOIN role r ON r.role_id = u.type
          WHERE a.account_id = g.account_id
            AND a.email = g.email COLLATE NOCASE
            AND a.user_id = g.owner_id
            AND a.is_del = 0
            AND u.is_del = 0
            AND u.status = 0
        )
      )
  )
BEGIN
  SELECT RAISE(ABORT, 'gateway_mailbox_inactive');
END;

CREATE TRIGGER gateway_mailbox_receive_update
BEFORE UPDATE ON email
WHEN NEW.type = 0 AND NEW.status IN (0, 6, 7)
  AND (
    NEW.type IS NOT OLD.type
    OR NEW.status IS NOT OLD.status
    OR NEW.account_id IS NOT OLD.account_id
    OR NEW.user_id IS NOT OLD.user_id
    OR NEW.to_email IS NOT OLD.to_email
    OR (OLD.is_del <> 0 AND NEW.is_del = 0)
  )
  AND EXISTS (
    SELECT 1 FROM gateway_mailbox_allocation g
    WHERE (g.account_id = NEW.account_id OR g.email = NEW.to_email COLLATE NOCASE)
      AND (
        g.state <> 'active'
        OR (g.expires_at IS NOT NULL AND g.expires_at <= unixepoch())
        OR g.account_id <> NEW.account_id
        OR g.owner_id <> NEW.user_id
        OR g.email <> NEW.to_email COLLATE NOCASE
        OR NOT EXISTS (
          SELECT 1 FROM account a
          JOIN user u ON u.user_id = a.user_id
          JOIN role r ON r.role_id = u.type
          WHERE a.account_id = g.account_id
            AND a.email = g.email COLLATE NOCASE
            AND a.user_id = g.owner_id
            AND a.is_del = 0
            AND u.is_del = 0
            AND u.status = 0
        )
      )
  )
BEGIN
  SELECT RAISE(ABORT, 'gateway_mailbox_inactive');
END;

INSERT INTO gateway_resource_schema (version) VALUES (1);
