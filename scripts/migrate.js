import dotenv from 'dotenv';
import pg from 'pg';
import { registrySchemaSql } from '../src/registry-schema.js';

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



try {
  await pool.query(registrySchemaSql);
  console.log('QR-V API migration complete');
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  await pool.end();
}
