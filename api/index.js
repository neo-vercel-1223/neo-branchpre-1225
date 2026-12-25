const crypto = require('crypto');
const SECRET = 'prebranch2826secret';
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
function token(email) {
  const p = b64({ email, iat: Date.now() });
  const s = crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
  return p + '.' + s;
}
function verify(t) {
  if (!t || !t.includes('.')) return null;
  const [p, s] = t.split('.');
  const want = crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
  if (s !== want) return null;
  try { return JSON.parse(Buffer.from(p, 'base64url').toString()); } catch (e) { return null; }
}
function cookie(req, name) {
  const c = req.headers.cookie || '';
  for (const kv of c.split(';')) { const [k, ...v] = kv.trim().split('='); if (k === name) return v.join('='); }
  return null;
}
module.exports = (req, res) => {
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  const u = new URL(req.url, 'https://x');
  const op = u.searchParams.get('op') || 'env';
  const host = req.headers.host;
  if (op === 'env') {
    return res.end(JSON.stringify({
      host,
      served_by: process.env.MARK || 'victim',
      VERCEL_ENV: process.env.VERCEL_ENV,
      VERCEL_TARGET_ENV: process.env.VERCEL_TARGET_ENV,
      VERCEL_URL: process.env.VERCEL_URL,
      VERCEL_BRANCH_URL: process.env.VERCEL_BRANCH_URL,
      VERCEL_PROJECT_PRODUCTION_URL: process.env.VERCEL_PROJECT_PRODUCTION_URL,
      VERCEL_GIT_COMMIT_REF: process.env.VERCEL_GIT_COMMIT_REF,
      request_url: req.url
    }));
  }
  if (op === 'magic-create') {
    const email = u.searchParams.get('email') || 'alice@example.test';
    const base = 'https://' + process.env.VERCEL_BRANCH_URL;
    const t = token(email);
    return res.end(JSON.stringify({ base_from_VERCEL_BRANCH_URL: base, token: t, link: base + '/api/index?op=magic-verify&token=' + t, email }));
  }
  if (op === 'magic-verify') {
    const t = u.searchParams.get('token');
    const p = verify(t);
    if (!p) { res.statusCode = 400; return res.end(JSON.stringify({ ok: false, error: 'invalid_token' })); }
    const sid = token('sid:' + p.email);
    res.setHeader('Set-Cookie', 'sid=' + sid + '; Path=/; HttpOnly');
    return res.end(JSON.stringify({ ok: true, signed_in: true, account: p.email, how: 'magic-link' }));
  }
  if (op === 'account') {
    const s = cookie(req, 'sid');
    const p = verify(s);
    if (!p) { res.statusCode = 401; return res.end(JSON.stringify({ error: 'no_session' })); }
    return res.end(JSON.stringify({ account: p.email.replace(/^sid:/, ''), signed_in: true }));
  }
  return res.end(JSON.stringify({ host, op, url: req.url }));
};
