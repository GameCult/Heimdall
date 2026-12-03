export const CREATE_SCHEMA_SQL = `
-- Runtime app registration (POST /v1/apps) minted a client_secret_hash that
-- nothing ever verified, and the registered_apps table it fed was
-- unreachable dead code even after that writer was deleted: every HTTP route
-- already enumerates the four built-in app slugs in its own JSON schema, so a
-- registered row could never be resolved from a request (R21.3). Drop the
-- table on any store built before this schema too.
DROP TABLE IF EXISTS registered_apps;

CREATE TABLE IF NOT EXISTS accounts (
  id TEXT PRIMARY KEY,
  created_at TIMESTAMPTZ NOT NULL,
  last_seen_at TIMESTAMPTZ NOT NULL,
  display_name TEXT,
  primary_email TEXT
);

CREATE TABLE IF NOT EXISTS linked_identities (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  provider_user_id TEXT NOT NULL,
  username TEXT,
  display_name TEXT,
  primary_email TEXT,
  access_token_encrypted TEXT,
  refresh_token_encrypted TEXT,
  token_expires_at TIMESTAMPTZ,
  scopes TEXT NOT NULL DEFAULT '',
  profile_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  UNIQUE(provider, provider_user_id)
);

CREATE INDEX IF NOT EXISTS linked_identities_account_id_idx
  ON linked_identities(account_id);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  app_slug TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  last_seen_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  claims_json JSONB NOT NULL,
  access_revision INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS sessions_account_id_idx
  ON sessions(account_id);

CREATE TABLE IF NOT EXISTS auth_attempts (
  handle TEXT PRIMARY KEY,
  app_slug TEXT NOT NULL,
  provider TEXT NOT NULL,
  mode TEXT NOT NULL,
  return_to TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  completed_at TIMESTAMPTZ,
  consumed_at TIMESTAMPTZ,
  denial_code TEXT
);

CREATE INDEX IF NOT EXISTS auth_attempts_lookup_idx
  ON auth_attempts(app_slug, expires_at, status);

CREATE TABLE IF NOT EXISTS private_command_receipts (
  app_slug TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  request_fingerprint TEXT NOT NULL,
  status TEXT NOT NULL,
  content_schema TEXT NOT NULL,
  envelope_base64 TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (app_slug, idempotency_key)
);

CREATE INDEX IF NOT EXISTS private_command_receipts_expiry_idx
  ON private_command_receipts(expires_at);

CREATE TABLE IF NOT EXISTS pending_links (
  id TEXT PRIMARY KEY,
  app_slug TEXT NOT NULL,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  provider_user_id TEXT NOT NULL,
  identity_json JSONB NOT NULL,
  return_to TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS auth_completions (
  code TEXT PRIMARY KEY,
  app_slug TEXT NOT NULL,
  provider TEXT NOT NULL,
  mode TEXT NOT NULL,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  return_to TEXT NOT NULL,
  payload_json JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS auth_completions_lookup_idx
  ON auth_completions(app_slug, expires_at, consumed_at);

-- Correlation handle for the browser_completion handoff. Before the
-- caller-identity cut, the completion code itself was the caller-chosen
-- attemptId (an unauthenticated account-takeover primitive); the code is now
-- always minted by the store, and attempt_id lets the private command plane
-- redeem the completion it created without ever needing the code.
ALTER TABLE auth_completions ADD COLUMN IF NOT EXISTS attempt_id TEXT;

-- The connection target the signed state named (connection.targetId). Redeem
-- compares it against the target the redeeming app states.
ALTER TABLE auth_completions ADD COLUMN IF NOT EXISTS target_id TEXT;

-- When a refresh attempt on this row last failed or timed out, read under the row
-- lock so a second Heimdall process does not present the same refresh token
-- right behind it. Cleared by rotation, revocation and re-link.
ALTER TABLE linked_identities ADD COLUMN IF NOT EXISTS refresh_failed_at TIMESTAMPTZ;

-- One attempt handle may bind at most one unconsumed completion (R21.1): a
-- second completion for the same handle would let the by-attempt UPDATE in
-- consumeAuthCompletionByAttempt match more than one row, silently consuming
-- and discarding all but the one it returns. The predicate is partial rather
-- than a plain UNIQUE(app_slug, attempt_id) because a NULL attempt_id (no
-- correlation handle) and a *consumed*, already-settled completion must not
-- collide with a later one.
DROP INDEX IF EXISTS auth_completions_attempt_idx;

CREATE UNIQUE INDEX IF NOT EXISTS auth_completions_attempt_unconsumed_unique_idx
  ON auth_completions(app_slug, attempt_id)
  WHERE attempt_id IS NOT NULL AND consumed_at IS NULL;

-- One use per (state jti, phase): a signed OAuth state launches once and
-- completes once. The first INSERT for a pair wins; ON CONFLICT DO NOTHING
-- reports every later claim as no row. A state is accepted until expires_at + 30 s
-- of skew, so a row may be pruned only after that and is never consulted again;
-- each successful claim deletes a bounded batch of rows past expires_at + skew
-- + margin (OAUTH_STATE_* in types.ts), found through the expires_at index.
CREATE TABLE IF NOT EXISTS oauth_state_uses (
  jti TEXT NOT NULL,
  phase TEXT NOT NULL,
  app_slug TEXT NOT NULL,
  used_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (jti, phase)
);

CREATE INDEX IF NOT EXISTS oauth_state_uses_expires_at_idx ON oauth_state_uses(expires_at);

CREATE TABLE IF NOT EXISTS capability_grants (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  scope_type TEXT NOT NULL,
  scope_id TEXT,
  capability TEXT NOT NULL,
  source TEXT NOT NULL,
  status TEXT NOT NULL,
  expires_at TIMESTAMPTZ,
  note TEXT,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS capability_grants_lookup_idx
  ON capability_grants(account_id, scope_type, scope_id, status);

CREATE TABLE IF NOT EXISTS entitlement_snapshots (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  scope TEXT NOT NULL,
  evaluated_at TIMESTAMPTZ NOT NULL,
  is_allowed BOOLEAN NOT NULL,
  reason_code TEXT NOT NULL,
  reason_detail TEXT,
  raw_summary_json JSONB NOT NULL,
  UNIQUE(account_id, provider, scope)
);

-- Consent receipts are append-only (the store role has INSERT and SELECT
-- only): a revocation is a row that names the grant it takes back.
CREATE TABLE IF NOT EXISTS consent_receipts (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  app_slug TEXT NOT NULL,
  provider TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  scopes_asked TEXT,
  scopes_granted TEXT,
  consent_page_digest TEXT,
  consent_text TEXT,
  revokes_receipt_id TEXT,
  UNIQUE(id, account_id),
  FOREIGN KEY (revokes_receipt_id, account_id) REFERENCES consent_receipts(id, account_id)
);

-- A revocation names a receipt of its own account (the composite foreign key;
-- NULL skips it for grants). A grant is taken back once: the second
-- revocation naming it conflicts.
CREATE UNIQUE INDEX IF NOT EXISTS consent_receipts_revokes_unique_idx
  ON consent_receipts(revokes_receipt_id)
  WHERE revokes_receipt_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS consent_receipts_account_idx
  ON consent_receipts(account_id, created_at);

-- One row per identity move, append-only: no UPDATE and no DELETE, and no
-- ON DELETE CASCADE, so the record outlives nothing it names. moved_json is
-- [{id, provider, providerUserId, credentialStripped}]; proof_json is
-- {from: [{tier, method, identityId}], to: {...} | null}. Never a token, sid,
-- email or name. A move is reversed once: the second row naming it conflicts.
CREATE TABLE IF NOT EXISTS identity_moves (
  id TEXT PRIMARY KEY,
  app_slug TEXT NOT NULL,
  from_account_id TEXT NOT NULL REFERENCES accounts(id),
  to_account_id TEXT NOT NULL REFERENCES accounts(id),
  reverses_move_id TEXT REFERENCES identity_moves(id),
  moved_json JSONB NOT NULL,
  proof_json JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS identity_moves_reverses_unique_idx
  ON identity_moves(reverses_move_id)
  WHERE reverses_move_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS identity_moves_from_idx
  ON identity_moves(from_account_id);

CREATE TABLE IF NOT EXISTS audit_events (
  id TEXT PRIMARY KEY,
  account_id TEXT,
  session_id TEXT,
  app_slug TEXT,
  event_type TEXT NOT NULL,
  event_payload_json JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS audit_events_lookup_idx
  ON audit_events(account_id, session_id, app_slug, created_at);
`;

export const CORE_TABLES = [
  "accounts",
  "linked_identities",
  "sessions",
  "auth_attempts",
  "private_command_receipts",
  "pending_links",
  "auth_completions",
  "oauth_state_uses",
  "capability_grants",
  "entitlement_snapshots",
  "consent_receipts",
  "identity_moves",
  "audit_events",
] as const;
