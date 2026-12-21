// Menu images stored in Postgres. POST uploads (signed-in owner or admin), GET serves the image bytes.
const crypto = require('crypto');
const { getPool, ensureSchema, roleFromRequest, sendJSON } = require('../lib/server');

const MAX_BYTES = 4 * 1024 * 1024;
const ALLOWED = new Set(['image/jpeg', 'image/png', 'image/webp', 'image/gif']);

async function readBody(req) {
  if (Buffer.isBuffer(req.body)) return req.body;
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BYTES) throw Object.assign(new Error('Image too large'), { status: 413 });
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

module.exports = async (req, res) => {
  try {
    await ensureSchema();
    const db = getPool();

    if (req.method === 'GET') {
      const key = new URL(req.url, 'http://localhost').searchParams.get('k') || '';
      if (!/^[a-f0-9]{32}$/.test(key)) return sendJSON(res, 400, { error: 'Invalid key' });
      const r = await db.query('SELECT mime, bytes FROM app_images WHERE key = $1', [key]);
      if (!r.rows[0]) return sendJSON(res, 404, { error: 'Not found' });
      res.statusCode = 200;
      res.setHeader('Content-Type', r.rows[0].mime);
      res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
      return res.end(r.rows[0].bytes);
    }

    if (req.method === 'POST') {
      if (!roleFromRequest(req)) return sendJSON(res, 401, { error: 'Owner sign-in required' });
      const mime = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
      if (!ALLOWED.has(mime)) return sendJSON(res, 415, { error: 'Unsupported image type' });
      const bytes = await readBody(req);
      if (!bytes.length) return sendJSON(res, 400, { error: 'Empty upload' });
      const key = crypto.randomBytes(16).toString('hex');
      await db.query('INSERT INTO app_images (key, mime, bytes) VALUES ($1, $2, $3)', [key, mime, bytes]);
      return sendJSON(res, 200, { url: '/api/images?k=' + key });
    }

    res.setHeader('Allow', 'GET, POST');
    return sendJSON(res, 405, { error: 'Method not allowed' });
  } catch (e) {
    if (e.status === 413) return sendJSON(res, 413, { error: 'Image too large' });
    console.error('images error', e);
    return sendJSON(res, 500, { error: 'Server error' });
  }
};

module.exports.config = { api: { bodyParser: false } };
