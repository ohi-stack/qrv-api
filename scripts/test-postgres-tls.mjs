import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import pg from 'pg';
import { postgresConnectionConfig } from '../src/postgres-tls.js';
const supabase = { QRV_DATA_BACKEND: 'supabase-postgres', PGSSLMODE: 'verify-full', NODE_ENV: 'production' };
const sample = 'postgresql://synthetic-user:sample@aws-1-us-east-1.pooler.supabase.com:5432/postgres';
const config = postgresConnectionConfig(sample+'?sslmode=verify-full',supabase);
const client = new pg.Client(config);
assert.equal(client.connectionParameters.ssl.rejectUnauthorized, true);
assert.equal(new X509Certificate(client.connectionParameters.ssl.ca).fingerprint256,'80:70:25:AD:50:D4:ED:21:9D:2C:9C:7D:29:9C:00:4F:82:4E:B0:0C:F7:F6:5A:FE:F6:07:D0:7B:72:E6:CA:FA');
assert.equal(new URL(config.connectionString).searchParams.has('sslmode'),false);
assert.equal(postgresConnectionConfig(sample,{...supabase,PGSSLMODE:'require'}).ssl.rejectUnauthorized,true);
assert.throws(()=>postgresConnectionConfig(sample+'?sslmode=disable',supabase),/Plaintext/);
assert.throws(()=>postgresConnectionConfig(sample+'?sslmode=prefer',supabase),/Verified/);
assert.throws(()=>postgresConnectionConfig(sample+'?sslmode=verify-full&sslmode=disable',supabase),/Ambiguous/);
for (const key of ['ssl','sslkey','sslcert','sslrootcert','uselibpqcompat','host','port','user','password','dbname','sslnegotiation','options']) {
  assert.throws(()=>postgresConnectionConfig(sample+'?'+key+'=override',supabase),/Unsupported/);
}
assert.throws(()=>postgresConnectionConfig('postgresql://user:sample@untrusted.example:5432/postgres',supabase),/Supabase/);
assert.throws(()=>postgresConnectionConfig('postgresql://user:sample@external.example:5432/postgres',{PGSSLMODE:'disable'}),/Plaintext/);
assert.deepEqual(postgresConnectionConfig('postgresql://qrv:qrv@127.0.0.1:5432/qrv',{PGSSLMODE:'disable',NODE_ENV:'production'}).ssl,false);
assert.deepEqual(postgresConnectionConfig('postgresql://user:sample@external.example:5432/postgres',{}).ssl,{rejectUnauthorized:true});
assert.throws(()=>postgresConnectionConfig('postgresql://u:p@localhost/db?host=external.example&sslmode=disable',{}),/Unsupported/);
assert.throws(()=>postgresConnectionConfig('postgresql://u:synthetic-secret@[invalid/db',{}),error=>error.message==='Invalid PostgreSQL connection URL'&&!('input' in error));
assert.equal(new pg.Client(postgresConnectionConfig(sample+'?sslmode=verify-full&application_name=qrv-api',supabase)).connectionParameters.host,'aws-1-us-east-1.pooler.supabase.com');
console.log('Verified PostgreSQL TLS, routing override, and safe validation checks passed');
