import dotenv from 'dotenv';
import pg from 'pg';

dotenv.config();
const { Pool } = pg;

if (!process.env.DATABASE_URL) {
  console.error('DATABASE_URL is required');
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSLMODE === 'disable' ? false : { rejectUnauthorized: false }
});

const sql = `
CREATE TABLE IF NOT EXISTS qr_objects (
  id SERIAL PRIMARY KEY,
  qrvid VARCHAR(120) UNIQUE NOT NULL,
  record_type VARCHAR(80) NOT NULL,
  issuer VARCHAR(255) NOT NULL,
  owner VARCHAR(255),
  hash TEXT NOT NULL,
  status VARCHAR(40) DEFAULT 'verified',
  signature TEXT,
  revoked_at TIMESTAMPTZ,
  revocation_reason TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);
ALTER TABLE qr_objects ADD COLUMN IF NOT EXISTS signature TEXT;
ALTER TABLE qr_objects ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;
ALTER TABLE qr_objects ADD COLUMN IF NOT EXISTS revocation_reason TEXT;

CREATE TABLE IF NOT EXISTS qr_audit_log (
  id SERIAL PRIMARY KEY,
  qrvid VARCHAR(120) NOT NULL,
  event_type VARCHAR(80) NOT NULL,
  metadata JSONB,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS qr_issuers (
  id SERIAL PRIMARY KEY,
  issuer_id VARCHAR(120) UNIQUE NOT NULL,
  issuer_name VARCHAR(255) NOT NULL,
  status VARCHAR(40) DEFAULT 'active',
  public_key TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);
ALTER TABLE qr_issuers ADD COLUMN IF NOT EXISTS public_key TEXT;

CREATE TABLE IF NOT EXISTS qr_hash_registry (
  id SERIAL PRIMARY KEY,
  qrvid VARCHAR(120) NOT NULL,
  hash TEXT NOT NULL,
  algorithm VARCHAR(40) DEFAULT 'sha256',
  signature TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW()
);
ALTER TABLE qr_hash_registry ADD COLUMN IF NOT EXISTS signature TEXT;

CREATE TABLE IF NOT EXISTS qr_certificates (
  id SERIAL PRIMARY KEY,
  qrvid VARCHAR(120) UNIQUE NOT NULL,
  recipient_name VARCHAR(255),
  certificate_title VARCHAR(255),
  issuer_name VARCHAR(255),
  issue_date DATE,
  expiration_date DATE,
  status VARCHAR(40) DEFAULT 'verified',
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);
ALTER TABLE qr_certificates ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb;


CREATE TABLE IF NOT EXISTS qr_billing_events (
  event_id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL,
  provider_created BIGINT NOT NULL,
  received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS qr_billing_checkouts (
  session_id TEXT PRIMARY KEY,
  customer_id TEXT NOT NULL,
  payment_link_id TEXT NOT NULL,
  plan TEXT NOT NULL,
  mode TEXT NOT NULL CHECK (mode IN ('payment','subscription')),
  subscription_id TEXT,
  payment_intent_id TEXT,
  amount_cents BIGINT NOT NULL CHECK (amount_cents>0),
  received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS qr_billing_entitlements (
  issuer_id VARCHAR(120) PRIMARY KEY REFERENCES qr_issuers(issuer_id),
  session_id TEXT UNIQUE NOT NULL REFERENCES qr_billing_checkouts(session_id),
  state TEXT NOT NULL CHECK (state IN ('approved','suspended')),
  record_limit INTEGER NOT NULL CHECK (record_limit>0),
  used INTEGER NOT NULL DEFAULT 0 CHECK (used>=0 AND used<=record_limit),
  expires_at TIMESTAMPTZ NOT NULL,
  approved_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS qr_billing_operator_log (
  id BIGSERIAL PRIMARY KEY,
  issuer_id VARCHAR(120) NOT NULL,
  action TEXT NOT NULL,
  request_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE qr_billing_entitlements ADD COLUMN IF NOT EXISTS period_start BIGINT;
ALTER TABLE qr_billing_entitlements ADD COLUMN IF NOT EXISTS period_end BIGINT;
ALTER TABLE qr_billing_entitlements ADD COLUMN IF NOT EXISTS period_invoice_id TEXT;
CREATE TABLE IF NOT EXISTS qr_billing_periods (
  invoice_id TEXT PRIMARY KEY,
  issuer_id VARCHAR(120) NOT NULL REFERENCES qr_billing_entitlements(issuer_id),
  period_start BIGINT NOT NULL,
  period_end BIGINT NOT NULL CHECK(period_end>period_start),
  paid_cents BIGINT NOT NULL CHECK(paid_cents>0),
  action TEXT NOT NULL CHECK(action IN ('baseline','renew')),
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(issuer_id,period_start)
);

-- Existing records remain unassigned until an operator reviews their provenance.
ALTER TABLE qr_objects ADD COLUMN IF NOT EXISTS issuer_id VARCHAR(120) REFERENCES qr_issuers(issuer_id);
CREATE INDEX IF NOT EXISTS idx_qr_objects_issuer_created ON qr_objects(issuer_id,created_at DESC);
CREATE TABLE IF NOT EXISTS qr_issuer_credentials (
  key_id TEXT PRIMARY KEY,
  issuer_id VARCHAR(120) NOT NULL REFERENCES qr_issuers(issuer_id),
  secret_digest TEXT NOT NULL CHECK(secret_digest ~ '^[0-9a-f]{64} ON qr_objects(qrvid);
CREATE INDEX IF NOT EXISTS idx_qr_objects_status ON qr_objects(status);
CREATE INDEX IF NOT EXISTS idx_qr_objects_hash ON qr_objects(hash);
CREATE INDEX IF NOT EXISTS idx_qr_audit_qrvid ON qr_audit_log(qrvid);
CREATE INDEX IF NOT EXISTS idx_qr_issuers_issuer_id ON qr_issuers(issuer_id);
CREATE INDEX IF NOT EXISTS idx_qr_hash_registry_qrvid ON qr_hash_registry(qrvid);
CREATE INDEX IF NOT EXISTS idx_qr_certificates_qrvid ON qr_certificates(qrvid);
`;

try {
  await pool.query(sql);
  console.log('QR-V API migration complete');
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  await pool.end();
}
),
  role TEXT NOT NULL CHECK(role IN ('reader','issuer','revoker','manager')),
  label VARCHAR(120) NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_qr_issuer_credentials_issuer ON qr_issuer_credentials(issuer_id);
CREATE TABLE IF NOT EXISTS qr_issuer_authorization_log (
  id BIGSERIAL PRIMARY KEY,
  issuer_id VARCHAR(120) NOT NULL REFERENCES qr_issuers(issuer_id),
  key_id TEXT,
  action TEXT NOT NULL,
  target TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS qr_issuer_pilot_quotas (
  issuer_id VARCHAR(120) PRIMARY KEY REFERENCES qr_issuers(issuer_id),
  record_limit INTEGER NOT NULL CHECK(record_limit>0),
  used INTEGER NOT NULL DEFAULT 0 CHECK(used>=0 AND used<=record_limit),
  expires_at TIMESTAMPTZ NOT NULL,
  suspended_at TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_qr_objects_qrvid ON qr_objects(qrvid);
CREATE INDEX IF NOT EXISTS idx_qr_objects_status ON qr_objects(status);
CREATE INDEX IF NOT EXISTS idx_qr_objects_hash ON qr_objects(hash);
CREATE INDEX IF NOT EXISTS idx_qr_audit_qrvid ON qr_audit_log(qrvid);
CREATE INDEX IF NOT EXISTS idx_qr_issuers_issuer_id ON qr_issuers(issuer_id);
CREATE INDEX IF NOT EXISTS idx_qr_hash_registry_qrvid ON qr_hash_registry(qrvid);
CREATE INDEX IF NOT EXISTS idx_qr_certificates_qrvid ON qr_certificates(qrvid);
`;

try {
  await pool.query(sql);
  console.log('QR-V API migration complete');
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  await pool.end();
}
