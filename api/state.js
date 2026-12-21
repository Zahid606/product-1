// Shared restaurant state: GET (read / poll) and PUT (save with version check).
// Customers may change only the operational keys (calls, orders). Anything else needs an owner or admin token.
const { getPool, ensureSchema, canon, roleFromRequest, sendJSON } = require('../lib/server');
const SEED = require('../lib/seed.json');

const OPERATIONAL_KEYS = new Set(['calls', 'orders']);

async function readState(db) {
  let r = await db.query("SELECT data, version FROM app_state WHERE id = 'main'");
  if (!r.rows[0]) {
    await db.query("INSERT INTO app_state (id, data, version) VALUES ('main', $1, 1) ON CONFLICT (id) DO NOTHING", [SEED]);
    r = await db.query("SELECT data, version FROM app_state WHERE id = 'main'");
  }
  return r.rows[0];
}

module.exports = async (req, res) => {
  try {
    await ensureSchema();
    const db = getPool();

    if (req.method === 'GET') {
      const url = new URL(req.url, 'http://localhost');
      const since = Number(url.searchParams.get('since'));
      const row = await readState(db);
      if (since === row.version) {
        res.statusCode = 304;
        res.setHeader('Cache-Control', 'no-store');
        return res.end();
      }
      return sendJSON(res, 200, { version: row.version, data: row.data });
    }

    if (req.method === 'PUT') {
      const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
      const base = Number(body.base);
      const data = body.data;
      if (!Number.isInteger(base) || !data || typeof data !== 'object' || Array.isArray(data)) {
        return sendJSON(res, 400, { error: 'Invalid payload' });
      }

      const current = await readState(db);
      if (base !== current.version) {
        return sendJSON(res, 409, { version: current.version, data: current.data });
      }

      // Anything outside calls/orders is menu or settings data and needs a signed-in owner or admin.
      const role = roleFromRequest(req);
      const keys = new Set([...Object.keys(current.data), ...Object.keys(data)]);
      let protectedChanged = false;
      for (const k of keys) {
        if (OPERATIONAL_KEYS.has(k)) continue;
        if (canon(current.data[k]) !== canon(data[k])) { protectedChanged = true; break; }
      }
      if (protectedChanged && !role) {
        return sendJSON(res, 401, { error: 'Owner sign-in required for menu changes' });
      }

      const upd = await db.query(
        "UPDATE app_state SET data = $1, version = version + 1, updated_at = now() WHERE id = 'main' AND version = $2 RETURNING version",
        [data, base]
      );
      if (upd.rowCount === 0) {
        const latest = await readState(db);
        return sendJSON(res, 409, { version: latest.version, data: latest.data });
      }
      return sendJSON(res, 200, { version: upd.rows[0].version });
    }

    res.setHeader('Allow', 'GET, PUT');
    return sendJSON(res, 405, { error: 'Method not allowed' });
  } catch (e) {
    console.error('state error', e);
    return sendJSON(res, 500, { error: 'Server error' });
  }
};
