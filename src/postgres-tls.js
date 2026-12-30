import { readFileSync } from 'node:fs';

const supabaseCa = readFileSync(new URL('../certificates/supabase-root-2021.pem', import.meta.url), 'utf8');
const loopback = new Set(['localhost', '127.0.0.1', '[::1]']);
const allowedParams = new Set(['sslmode', 'application_name']);

export function postgresConnectionConfig(connectionString, env = process.env) {
  let url;
  try { url = new URL(connectionString); } catch { throw new Error('Invalid PostgreSQL connection URL'); }
  if (!['postgres:', 'postgresql:'].includes(url.protocol)) throw new Error('PostgreSQL connection URL required');
  const supabase = env.QRV_DATA_BACKEND === 'supabase-postgres';
  // Do not let pg-connection-string silently replace our verified TLS options.
  for (const key of url.searchParams.keys()) {
    if (!allowedParams.has(key)) throw new Error('Unsupported PostgreSQL connection URL override');
  }
  const modes = url.searchParams.getAll('sslmode');
  if (modes.length > 1) throw new Error('Ambiguous PostgreSQL TLS mode');
  const mode = modes[0] || env.PGSSLMODE || 'verify-full';
  url.searchParams.delete('sslmode');
  if (mode === 'disable') {
    if (supabase || !loopback.has(url.hostname)) throw new Error('Plaintext PostgreSQL is limited to local test databases');
    return { connectionString: url.toString(), ssl: false };
  }
  // Upgrade legacy "require" to verified TLS; never accept weaker modes.
  if (!['require', 'verify-full'].includes(mode)) throw new Error('Verified PostgreSQL TLS is required');
  if (supabase && !/\.(?:pooler\.supabase\.com|supabase\.co)$/.test(url.hostname)) {
    throw new Error('Supabase PostgreSQL connection host required');
  }
  return {
    connectionString: url.toString(),
    ssl: { rejectUnauthorized: true, ...(supabase ? { ca: supabaseCa } : {}) }
  };
}
