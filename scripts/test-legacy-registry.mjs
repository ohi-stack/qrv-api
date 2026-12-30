import assert from 'node:assert/strict';
import {PGlite} from '@electric-sql/pglite';
import {registrySchemaSql, assertRegistryReady} from '../src/registry-schema.js';
const db=new PGlite();
try {
  // Shape observed on the restored project, with fictional data in this isolated engine only.
  await db.exec(`CREATE ROLE anon; CREATE ROLE authenticated;
    CREATE TABLE qr_objects(id serial PRIMARY KEY,qrvid text UNIQUE NOT NULL,record_type text NOT NULL,issuer text NOT NULL,owner text,hash text NOT NULL,status text DEFAULT 'active',created_at timestamp DEFAULT now());
    CREATE TABLE qr_audit_log(id serial PRIMARY KEY,qrvid text,event_type text,metadata jsonb,created_at timestamp DEFAULT now());
    GRANT ALL ON qr_objects,qr_audit_log TO anon,authenticated;
    INSERT INTO qr_objects(qrvid,record_type,issuer,owner,hash,status) VALUES('QRV-SYNTHETIC-001','certificate','Synthetic','Synthetic subject','synthetic','active');
    INSERT INTO qr_audit_log(qrvid,event_type) VALUES('QRV-SYNTHETIC-001','CREATE');`);
  await assert.rejects(assertRegistryReady(db));
  await db.exec(registrySchemaSql);
  await db.exec(registrySchemaSql);
  await assertRegistryReady(db);
  const record=(await db.query("SELECT qrvid,owner,status,updated_at,privacy_level FROM qr_objects WHERE qrvid='QRV-SYNTHETIC-001'")).rows[0];
  assert.equal(record.owner,'Synthetic subject');
  assert.equal(record.status,'active');
  assert.ok(record.updated_at);
  assert.equal(record.privacy_level,'private');
  const audit=(await db.query('SELECT count(*)::int n FROM qr_audit_log')).rows[0];assert.equal(audit.n,1);
  const tables=(await db.query("SELECT relname,relrowsecurity,has_table_privilege('anon',oid,'SELECT') AS anon_read,has_table_privilege('authenticated',oid,'INSERT') AS authenticated_write FROM pg_class WHERE relnamespace='public'::regnamespace AND relkind='r' AND relname LIKE 'qr_%'")).rows;
  assert.equal(tables.length,13);
  for(const t of tables){assert.equal(t.relrowsecurity,true,t.relname);assert.equal(t.anon_read,false,t.relname);assert.equal(t.authenticated_write,false,t.relname)}
  await assert.rejects(db.query("UPDATE qr_objects SET privacy_level='unsafe' WHERE qrvid='QRV-SYNTHETIC-001'"),e=>e.code==='23514');
  await db.exec('SET ROLE anon');
  await assert.rejects(db.query('SELECT qrvid FROM qr_objects'),e=>e.code==='42501');
  await db.exec('RESET ROLE');
  await db.exec('SET ROLE authenticated');
  await assert.rejects(db.query("INSERT INTO qr_objects(qrvid,record_type,issuer,hash) VALUES('QRV-SYNTHETIC-DENIAL','certificate','Synthetic','digest')"),e=>e.code==='42501');
  await db.exec('RESET ROLE');
  await db.exec('GRANT SELECT ON qr_objects TO anon');
  await assert.rejects(assertRegistryReady(db));
  await db.exec('REVOKE SELECT ON qr_objects FROM anon');
  await assertRegistryReady(db);
  await db.exec('ALTER TABLE qr_objects DISABLE ROW LEVEL SECURITY');
  await assert.rejects(assertRegistryReady(db));
  console.log('Legacy-schema upgrade: original records preserved, updated_at/privacy added, 13 RLS tables, grants revoked, unsafe privacy rejected and RLS drift not ready.');
}finally{await db.close()}
