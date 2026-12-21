// Owner / admin sign-in. Returns a signed token that is required for menu and settings changes.
const { signToken, passwordOk, sendJSON } = require('../lib/server');

module.exports = async (req, res) => {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return sendJSON(res, 405, { error: 'Method not allowed' });
  }
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const role = body.role;
    if (role !== 'owner' && role !== 'admin') return sendJSON(res, 400, { error: 'Invalid role' });
    // OWNER_PASSWORD / ADMIN_PASSWORD should be set in Vercel. The fallbacks keep the existing sign-in working until they are.
    const expected = role === 'owner'
      ? (process.env.OWNER_PASSWORD || 'owner123')
      : (process.env.ADMIN_PASSWORD || 'admin123');
    if (!passwordOk(body.password, expected)) {
      return sendJSON(res, 401, { error: 'Invalid login' });
    }
    return sendJSON(res, 200, { role, token: signToken(role) });
  } catch (e) {
    console.error('login error', e);
    return sendJSON(res, 500, { error: 'Server error' });
  }
};
