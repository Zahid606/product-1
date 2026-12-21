// Orders and waiter calls. Customers and staff write here; clients poll for rows that changed since their last sequence number.
const { getPool, ensureSchema, sendJSON } = require('../lib/server');

const KINDS = new Set(['call', 'order']);
const MAX_CHANGES = 200;
const MAX_RECORD_BYTES = 20000;
const RECENT_MS = 3 * 24 * 60 * 60 * 1000;

module.exports = async (req, res) => {
  try {
    await ensureSchema();
    const db = getPool();

    if (req.method === 'GET') {
      const url = new URL(req.url, 'http://localhost');
      const after = Math.max(0, parseInt(url.searchParams.get('after') || '0', 10) || 0);
      const tableParam = url.searchParams.get('table');
      const table = tableParam !== null && /^[\w-]{1,20}$/.test(tableParam) ? tableParam : null;
      const recentSince = Date.now() - RECENT_MS;
      // First load (after=0): recent records only. Later loads: every record changed after that sequence number.
      const r = await db.query(
        `SELECT id, kind, data, seq FROM ops
         WHERE seq > $1::bigint
           AND ($1::bigint > 0 OR (data->>'created')::bigint > $2::bigint)
           AND ($3::text IS NULL OR data->>'table' = $3::text)
         ORDER BY seq LIMIT 500`,
        [after, recentSince, table]
      );
      const head = await db.query('SELECT COALESCE(MAX(seq), 0)::bigint AS head FROM ops');
      const rows = r.rows.map((x) => ({ id: x.id, kind: x.kind, data: x.data, seq: Number(x.seq) }));
      const seq = rows.length && rows.length === 500 ? rows[rows.length - 1].seq : Number(head.rows[0].head);
      return sendJSON(res, 200, { seq, rows, more: rows.length === 500 });
    }

    if (req.method === 'POST') {
      const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
      const changes = Array.isArray(body.changes) ? body.changes : [];
      if (!changes.length || changes.length > MAX_CHANGES) return sendJSON(res, 400, { error: 'Invalid change set' });
      for (const c of changes) {
        if (!c || !KINDS.has(c.kind) || typeof c.id !== 'string' || c.id.length > 64) {
          return sendJSON(res, 400, { error: 'Invalid record' });
        }
        if (!c.data || typeof c.data !== 'object' || Array.isArray(c.data)) return sendJSON(res, 400, { error: 'Invalid record' });
        if (JSON.stringify(c.data).length > MAX_RECORD_BYTES) return sendJSON(res, 413, { error: 'Record too large' });
      }
      const client = await db.connect();
      try {
        await client.query('BEGIN');
        for (const c of changes) {
          // Insert, or merge the new fields into the existing row. Each write gets a new sequence number.
          await client.query(
            `INSERT INTO ops (id, kind, data, seq) VALUES ($1, $2, $3, nextval('ops_seq'))
             ON CONFLICT (id) DO UPDATE SET data = ops.data || EXCLUDED.data, seq = nextval('ops_seq')`,
            [c.id, c.kind, c.data]
          );
        }
        const head = await client.query('SELECT COALESCE(MAX(seq), 0)::bigint AS head FROM ops');
        await client.query('COMMIT');
        return sendJSON(res, 200, { ok: true, seq: Number(head.rows[0].head) });
      } catch (e) {
        await client.query('ROLLBACK');
        throw e;
      } finally {
        client.release();
      }
    }

    res.setHeader('Allow', 'GET, POST');
    return sendJSON(res, 405, { error: 'Method not allowed' });
  } catch (e) {
    console.error('ops error', e);
    return sendJSON(res, 500, { error: 'Server error' });
  }
};
