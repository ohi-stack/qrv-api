// Canonical PostgreSQL schema; applied exclusively by the migration command.
export const registrySchemaSql = `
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
-- The restored March registry already has qr_objects but lacks updated_at.
ALTER TABLE qr_objects ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW();
ALTER TABLE qr_objects ADD COLUMN IF NOT EXISTS privacy_level TEXT NOT NULL DEFAULT 'private'
  CHECK(privacy_level IN ('public','restricted','private'));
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
  secret_digest TEXT NOT NULL CHECK(secret_digest ~ '^[0-9a-f]{64}$'),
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
-- API-only registry. Supabase browser roles and PUBLIC receive no direct privileges.
DO $registry_access$
DECLARE target_table text; role_name text; seq_name text;
BEGIN
  FOREACH target_table IN ARRAY ARRAY['qr_objects','qr_certificates','qr_issuers','qr_hash_registry','qr_audit_log',
    'qr_billing_events','qr_billing_checkouts','qr_billing_entitlements','qr_billing_operator_log','qr_billing_periods',
    'qr_issuer_credentials','qr_issuer_authorization_log','qr_issuer_pilot_quotas'] LOOP
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',target_table);
    EXECUTE format('REVOKE ALL PRIVILEGES ON TABLE public.%I FROM PUBLIC',target_table);
    seq_name := NULL;
    IF EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema='public'
        AND c.table_name=target_table AND c.column_name='id') THEN
      seq_name := pg_get_serial_sequence(format('public.%I',target_table),'id');
    END IF;
    IF seq_name IS NOT NULL THEN
      EXECUTE format('REVOKE ALL PRIVILEGES ON SEQUENCE %s FROM PUBLIC',seq_name);
    END IF;
    FOREACH role_name IN ARRAY ARRAY['anon','authenticated'] LOOP
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname=role_name) THEN
        EXECUTE format('REVOKE ALL PRIVILEGES ON TABLE public.%I FROM %I',target_table,role_name);
        IF seq_name IS NOT NULL THEN
          EXECUTE format('REVOKE ALL PRIVILEGES ON SEQUENCE %s FROM %I',seq_name,role_name);
        END IF;
      END IF;
    END LOOP;
  END LOOP;
END $registry_access$;
`;
export async function assertRegistryReady(db) {
  // LIMIT 0 validates table existence and read authorization without reading records.
  await db.query(`SELECT 1 FROM qr_objects WHERE false AND privacy_level IS NOT NULL AND updated_at IS NULL UNION ALL
    SELECT 1 FROM qr_certificates WHERE false UNION ALL
    SELECT 1 FROM qr_issuers WHERE false UNION ALL
    SELECT 1 FROM qr_hash_registry WHERE false UNION ALL
    SELECT 1 FROM qr_audit_log WHERE false UNION ALL
    SELECT 1 FROM qr_billing_events WHERE false UNION ALL
    SELECT 1 FROM qr_billing_checkouts WHERE false UNION ALL
    SELECT 1 FROM qr_billing_entitlements WHERE false UNION ALL
    SELECT 1 FROM qr_billing_operator_log WHERE false UNION ALL
    SELECT 1 FROM qr_billing_periods WHERE false UNION ALL
    SELECT 1 FROM qr_issuer_credentials WHERE false UNION ALL
    SELECT 1 FROM qr_issuer_authorization_log WHERE false UNION ALL
    SELECT 1 FROM qr_issuer_pilot_quotas WHERE false
    LIMIT 0`);
  const security=await db.query(`SELECT count(*)::int AS enabled FROM pg_class c
    JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='public' AND c.relkind='r' AND c.relrowsecurity
    AND c.relname IN ('qr_objects','qr_certificates','qr_issuers','qr_hash_registry','qr_audit_log',
      'qr_billing_events','qr_billing_checkouts','qr_billing_entitlements','qr_billing_operator_log','qr_billing_periods',
      'qr_issuer_credentials','qr_issuer_authorization_log','qr_issuer_pilot_quotas')`);
  if(security.rows[0]?.enabled!==13)throw new Error('QR-V registry security migration required');
  const direct=await db.query(`SELECT count(*)::int AS granted FROM pg_class c
    JOIN pg_namespace n ON n.oid=c.relnamespace
    CROSS JOIN pg_roles r WHERE n.nspname='public' AND c.relkind='r'
      AND r.rolname IN ('anon','authenticated')
      AND c.relname IN ('qr_objects','qr_certificates','qr_issuers','qr_hash_registry','qr_audit_log',
        'qr_billing_events','qr_billing_checkouts','qr_billing_entitlements','qr_billing_operator_log','qr_billing_periods',
        'qr_issuer_credentials','qr_issuer_authorization_log','qr_issuer_pilot_quotas')
      AND (has_table_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
        OR has_any_column_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))`);
  if(direct.rows[0]?.granted!==0)throw new Error('QR-V direct browser database grants must be removed');
}
