// Shared server helpers for the TableCall API.
// Environment variables used:
//   DATABASE_URL (or POSTGRES_URL)  - Postgres connection string (set by the Neon / Vercel integration)
//   OWNER_PASSWORD                  - password for the owner login
//   ADMIN_PASSWORD                  - password for the admin login
//   SESSION_SECRET                  - optional long random string for signing login tokens (derived from DATABASE_URL if unset)
const crypto = require('crypto');
const { Pool } = require('pg');

let pool = null;
let schemaReady = null;

function getPool() {
  if (!pool) {
    const connectionString = process.env.DATABASE_URL || process.env.POSTGRES_URL;
    if (!connectionString) throw new Error('DATABASE_URL is not configured');
    // Remote databases (Neon) require TLS; a local test database on this machine does not.
    const local = /(localhost|127\.0\.0\.1)/.test(connectionString);
    pool = new Pool({ connectionString, max: 5, ssl: local ? false : { rejectUnauthorized: true } });
  }
  return pool;
}

async function ensureSchema() {
  if (!schemaReady) {
    const db = getPool();
    schemaReady = (async () => {
      await db.query(`CREATE TABLE IF NOT EXISTS app_state (
        id text PRIMARY KEY,
        data jsonb NOT NULL,
        version integer NOT NULL DEFAULT 1,
        updated_at timestamptz NOT NULL DEFAULT now()
      )`);
      // Orders and calls: one row per record. seq increases on every insert or update, so clients can ask for changes only.
      await db.query(`CREATE SEQUENCE IF NOT EXISTS ops_seq`);
      await db.query(`CREATE TABLE IF NOT EXISTS ops (
        id text PRIMARY KEY,
        kind text NOT NULL,
        data jsonb NOT NULL,
        seq bigint NOT NULL
      )`);
      await db.query(`CREATE INDEX IF NOT EXISTS ops_seq_idx ON ops (seq)`);
      await db.query(`CREATE TABLE IF NOT EXISTS app_images (
        key text PRIMARY KEY,
        mime text NOT NULL,
        bytes bytea NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now()
      )`);
    })().catch((e) => {
      schemaReady = null;
      throw e;
    });
  }
  return schemaReady;
}

// Stable JSON: keys sorted so that two equal documents always serialize the same way.
function canon(v) {
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  if (v && typeof v === 'object') {
    return '{' + Object.keys(v).sort().filter((k) => v[k] !== undefined)
      .map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
  }
  return JSON.stringify(v === undefined ? null : v);
}

const b64url = (buf) => Buffer.from(buf).toString('base64url');

// Signing key: SESSION_SECRET if set, otherwise derived from the database connection string (already a secret).
function secret() {
  if (process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16) return process.env.SESSION_SECRET;
  const cs = process.env.DATABASE_URL || process.env.POSTGRES_URL || '';
  if (!cs) throw new Error('No signing secret available');
  return crypto.createHash('sha256').update('tablecall-session|' + cs).digest('hex');
}

function signToken(role) {
  const payload = b64url(JSON.stringify({ role, exp: Date.now() + 12 * 60 * 60 * 1000 }));
  const sig = crypto.createHmac('sha256', secret()).update(payload).digest('base64url');
  return payload + '.' + sig;
}

// Returns the role ('owner' or 'admin') for a valid, unexpired token, otherwise null.
function roleFromRequest(req) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : '';
  const [payload, sig] = token.split('.');
  if (!payload || !sig) return null;
  const expected = crypto.createHmac('sha256', secret()).update(payload).digest('base64url');
  const a = Buffer.from(sig), b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (data.exp < Date.now()) return null;
    return data.role === 'owner' || data.role === 'admin' ? data.role : null;
  } catch (e) {
    return null;
  }
}

function passwordOk(given, expected) {
  if (!expected || typeof given !== 'string') return false;
  const a = Buffer.from(given), b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function sendJSON(res, status, body) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
}

module.exports = { getPool, ensureSchema, canon, signToken, roleFromRequest, passwordOk, sendJSON };
