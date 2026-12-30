import assert from 'node:assert/strict';
import {PGlite} from '@electric-sql/pglite';
import {registrySchemaSql, assertRegistryReady} from '../src/registry-schema.js';

// An isolated in-memory PostgreSQL engine. Never reads DATABASE_URL or touches live data.
const db=new PGlite();
try {
  await assert.rejects(assertRegistryReady(db));
  await db.exec(registrySchemaSql);
  await db.exec(registrySchemaSql); // idempotency
  await assertRegistryReady(db);
  const rows=(await db.query("SELECT tablename FROM pg_tables WHERE schemaname='public'")).rows;
  const required=['qr_objects','qr_certificates','qr_issuers','qr_hash_registry','qr_audit_log',
    'qr_billing_events','qr_billing_checkouts','qr_billing_entitlements','qr_billing_operator_log','qr_billing_periods',
    'qr_issuer_credentials','qr_issuer_authorization_log','qr_issuer_pilot_quotas'];
  for(const table of required) assert.ok(rows.some(r=>r.tablename===table),table);
  await db.query("INSERT INTO qr_issuers(issuer_id,issuer_name) VALUES('synthetic-issuer','Synthetic')");
  const insert="INSERT INTO qr_issuer_credentials(key_id,issuer_id,secret_digest,role,label,expires_at) VALUES($1,$2,$3,$4,'Test',NOW()+interval '1 day')";
  const values=['synthetic-issuer','a'.repeat(64),'manager'];
  await db.query(insert,['good',...values]);
  for(const digest of ['a'.repeat(63),'a'.repeat(65),'Z'.repeat(64)])
    await assert.rejects(db.query(insert,['bad','synthetic-issuer',digest,'manager']),err=>err.code==='23514');
  await assert.rejects(db.query(insert,['bad-role','synthetic-issuer','b'.repeat(64),'admin']),err=>err.code==='23514');
  await assert.rejects(db.query(insert,['bad-owner','absent-issuer','c'.repeat(64),'manager']),err=>err.code==='23503');
  const count=(await db.query('SELECT count(*)::int AS n FROM qr_issuer_credentials')).rows[0].n;
  assert.equal(count,1);
  await db.exec('DROP TABLE qr_issuer_authorization_log');
  await assert.rejects(assertRegistryReady(db));
  console.log('Isolated PostgreSQL migration applied twice; 13 required tables, digest/role/tenant constraints and missing-table readiness checks passed.');
} finally { await db.close(); }
