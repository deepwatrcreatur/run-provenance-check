-- Durable four-principal provenance ledger (PostgreSQL pgwire + jsonb).
-- Additive schema: safe to apply alongside agent-fleet-ops sql/work_units.sql
-- and sql/node_auth.sql in the same database, or in a standalone database.

CREATE TABLE IF NOT EXISTS provenance_signers (
  node_id       TEXT        PRIMARY KEY CHECK (node_id ~ '^[0-9a-f]{64}$'),
  label         TEXT        NOT NULL,
  registered_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS provenance_runs (
  run_id         TEXT        PRIMARY KEY,
  workspace      TEXT        NOT NULL,
  tree_sha       TEXT,
  commit_sha     TEXT,
  status         TEXT        NOT NULL CHECK (status IN ('active', 'sealed', 'aborted')),
  record_json    JSONB,
  signer_node_id TEXT        REFERENCES provenance_signers(node_id),
  signature_hex  TEXT        CHECK (signature_hex IS NULL OR signature_hex ~ '^[0-9a-f]{128}$'),
  fencing_token  BIGINT      NOT NULL DEFAULT 1,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS provenance_events (
  event_id     BIGSERIAL   PRIMARY KEY,
  run_id       TEXT        NOT NULL REFERENCES provenance_runs(run_id) ON DELETE CASCADE,
  seq          INTEGER     NOT NULL,
  event_type   TEXT        NOT NULL,
  payload_json JSONB       NOT NULL,
  prev_hash    TEXT        NOT NULL,
  event_hash   TEXT        NOT NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (run_id, seq)
);

CREATE INDEX IF NOT EXISTS provenance_runs_tree_idx
  ON provenance_runs (tree_sha)
  WHERE status = 'sealed';
