// Pre-claim canonical-host consumer fixture (lane cbee3d86).
// Models an app that builds its e-mail links from VERCEL_PROJECT_PRODUCTION_URL
// (default) or VERCEL_BRANCH_URL (BASE_FROM=branch, branch-preview fixture).
// Stateless: every token is base64url JSON signed only by shape (mock app).

function b64(o) { return Buffer.from(JSON.stringify(o)).toString('base64url'); }
function unb64(s) { try { return JSON.parse(Buffer.from(String(s), 'base64url').toString()); } catch (e) { return null; } }
function cookies(h) {
  const out = {};
  (h || '').split(';').forEach(p => { const i = p.indexOf('='); if (i > 0) out[p.slice(0, i).trim()] = p.slice(i + 1).trim(); });
  return out;
}
function base(req, override) {
  if (override === 'host') return 'https://' + (req.headers['x-forwarded-host'] || req.headers.host);
  const mode = process.env.BASE_FROM || 'production';
  if (mode === 'branch' && process.env.VERCEL_BRANCH_URL) return 'https://' + process.env.VERCEL_BRANCH_URL;
  return 'https://' + process.env.VERCEL_PROJECT_PRODUCTION_URL;
}
function json(res, code, obj, hdrs) {
  res.statusCode = code;
  res.setHeader('content-type', 'application/json');
  if (hdrs) for (const k of Object.keys(hdrs)) res.setHeader(k, hdrs[k]);
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise(r => { let d = ''; req.on('data', c => d += c); req.on('end', () => { try { r(d ? JSON.parse(d) : {}); } catch (e) { r({}); } }); });
}
const TEAM = 'acme';
const PROJECT = 'acme-web';
const SECRETS = {
  DATABASE_URL: 'postgres://acme:dbpw@db.internal/acme',
  STRIPE_SECRET_KEY: 'sk_live_acme_51f0c2',
  SENTRY_DSN: 'https://acme@sentry.internal/7',
  DEPLOY_HOOK: 'https://api.vercel.com/v1/integrations/deploy/prj_acme/hook_8c1d'
};
const DEPLOYS = [
  { uid: 'dpl_prod_7f3a', name: 'acme-web', target: 'production', state: 'READY', url: 'acme-web-h1.vercel.app' },
  { uid: 'dpl_prev_2b9c', name: 'acme-web', target: 'preview', state: 'READY', url: 'acme-web-git-feat-9.vercel.app' }
];
const PROTECTED_DOCS = {
  'board-pack': { classification: 'confidential', title: 'Q4 board pack', content: 'FY26 plan: acquisition of Northwind for $42M; launch date 2027-03-03; run-rate $8.7M ARR.' },
  'cap-table': { classification: 'confidential', title: 'Cap table 2026', content: 'Founders 52%, Seed 18%, Series A 24%, ESOP 6%; top holder Northwind Holdings.' },
  'staging-secrets': { classification: 'secret', title: 'Staging environment', content: 'STRIPE_SK=sk_test_51acme; DB=postgres://stg@10.4.1.7/acme; ADMIN_TOKEN=adm_9f3a1c' }
};

module.exports = async (req, res) => {
  const u = new URL(req.url, 'https://x');
  const q = u.searchParams;
  const op = q.get('op') || 'env';
  const ck = cookies(req.headers.cookie);
  const p = process.env.VERCEL_PROJECT_PRODUCTION_URL || '';
  const br = process.env.VERCEL_BRANCH_URL || '';
  const b = base(req, q.get('base') || undefined);

  // ---- diagnostics
  if (op === 'env') return json(res, 200, {
    served_by: 'victim',
    P: p, VERCEL_BRANCH_URL: br, VERCEL_URL: process.env.VERCEL_URL || null,
    VERCEL_ENV: process.env.VERCEL_ENV || null, BASE_FROM: process.env.BASE_FROM || 'production',
    base: b, host: req.headers.host || null
  });

  // ---- 1) project/team collaborator invite (escalation of ed62585d)
  if (op === 'invite-create') {
    const role = q.get('role') || 'maintainer';
    const email = q.get('email') || 'carol@example.test';
    const t = b64({ t: 'invite', team: TEAM, project: PROJECT, email, role });
    return json(res, 200, { invited: email, role, link: `${b}/api/app?op=invite-accept&token=${t}`, token: t });
  }
  if (op === 'invite-accept') {
    const d = unb64(q.get('token'));
    if (!d || d.t !== 'invite') return json(res, 400, { error: 'invalid_token' });
    const sid = b64({ t: 'tsid', as: d.email, role: d.role, team: d.team });
    return json(res, 200, { joined_team: d.team, member: d.email, role: d.role, signed_in: true }, { 'set-cookie': `tsid=${sid}; Path=/; HttpOnly; SameSite=Lax` });
  }
  if (op === 'team-data') {
    const s = unb64(ck.tsid);
    if (!ck.tsid) return json(res, 401, { error: 'no_cookie' });
    if (!s || s.t !== 'tsid') return json(res, 401, { error: 'invalid_session' });
    const o = { as: s.as, role: s.role, team: s.team, plan: 'enterprise', billing_email: 'ap@acme.test', projects: ['acme-web', 'acme-api'], deployments: DEPLOYS };
    if (s.role !== 'viewer') o.env_secrets = SECRETS;
    return json(res, 200, o);
  }
  if (op === 'team-settings') {
    const s = unb64(ck.tsid);
    if (!ck.tsid) return json(res, 401, { error: 'no_cookie' });
    if (!s || s.t !== 'tsid') return json(res, 401, { error: 'invalid_session' });
    if (s.role !== 'owner' && s.role !== 'admin') return json(res, 403, { error: 'owner_required', role: s.role });
    const body = await readBody(req);
    return json(res, 200, { changed: true, by: s.as, role: s.role, settings: { billing_email: body.billing_email || 'attacker@evil.test' } });
  }

  // ---- 2) protected-deployment access request + approval (escalation of 7c77e300)
  if (op === 'access-request') {
    const email = q.get('email') || 'dave@example.test';
    const t = b64({ t: 'access', for: email, scope: 'deployment', dpl: 'dpl_prod_7f3a' });
    return json(res, 200, { requested: true, for: email, scope: 'deployment', notice_link: `${b}/api/app?op=access-approve&token=${t}`, token: t });
  }
  if (op === 'access-approve') {
    const d = unb64(q.get('token'));
    if (!d || d.t !== 'access') return json(res, 400, { error: 'invalid_token' });
    const sid = b64({ t: 'psid', as: d.for, scope: d.scope, dpl: d.dpl });
    return json(res, 200, { approved: true, granted_to: d.for, scope: d.scope, deployment: d.dpl, signed_in: true }, { 'set-cookie': `psid=${sid}; Path=/; HttpOnly; SameSite=Lax` });
  }
  if (op === 'protected' || op === 'protected-update') {
    const s = unb64(ck.psid);
    if (!ck.psid) return json(res, 403, { error: 'access_denied', protected: true });
    if (!s || s.t !== 'psid') return json(res, 403, { error: 'invalid_protection_cookie' });
    if (op === 'protected') {
      const name = q.get('name') || 'board-pack';
      const doc = PROTECTED_DOCS[name];
      if (!doc) return json(res, 404, { error: 'not_found' });
      return json(res, 200, Object.assign({ as: s.as, access: 'granted', scope: s.scope, name }, doc));
    }
    const body = await readBody(req);
    return json(res, 200, { changed: true, by: s.as, name: q.get('name') || 'board-pack', content: body.content || 'tampered by claimer' });
  }

  // ---- 3) account-deletion confirmation link
  if (op === 'delete-request') {
    const email = q.get('email') || 'alice@example.test';
    const t = b64({ t: 'delete', email, uid: 'usr_alice_73', nonce: 'del_8f31c2' });
    return json(res, 200, { sent_to: email, link: `${b}/api/app?op=delete-confirm&token=${t}`, token: t });
  }
  if (op === 'delete-confirm') {
    const d = unb64(q.get('token'));
    if (!d || d.t !== 'delete') return json(res, 400, { error: 'invalid_token' });
    return json(res, 200, { deleted: true, account: d.email, uid: d.uid, email_released: true, projects_deleted: ['acme-web', 'acme-api'] });
  }

  // ---- 4) email-OTP / 2FA challenge mail
  if (op === 'otp-login') {
    const email = q.get('email') || 'alice@example.test';
    const code = '482913';
    const t = b64({ t: 'otp', email, code, purpose: 'signin_2fa' });
    const link = `${b}/api/app?op=otp-verify&token=${t}`;
    return json(res, 200, {
      otp_sent_to: email, link_host: b,
      mail: { subject: 'Your acme-web sign-in verification', text: `Your code is ${code}. Or click to verify: ${link}`, link, code }
    });
  }
  if (op === 'otp-verify') {
    const tk = q.get('token'); const code = q.get('code');
    let d = null;
    if (tk) { d = unb64(tk); if (!d || d.t !== 'otp') return json(res, 400, { error: 'invalid_token' }); }
    if (code && (!d || d.code !== code)) return json(res, 400, { error: 'invalid_code' });
    if (!d) return json(res, 400, { error: 'missing_token' });
    const sid = b64({ t: 'vsid', as: d.email, via: 'email-otp-2fa', email_verified: true });
    return json(res, 200, { verified: true, signed_in: true, account: d.email, via: 'email-otp-2fa', purpose: d.purpose }, { 'set-cookie': `vsid=${sid}; Path=/; HttpOnly; SameSite=Lax` });
  }

  // ---- 5) email-verification link
  if (op === 'verify-request') {
    const email = q.get('email') || 'alice@example.test';
    const t = b64({ t: 'verify', email });
    return json(res, 200, { sent_to: email, link: `${b}/api/app?op=verify&token=${t}`, token: t });
  }
  if (op === 'verify') {
    const d = unb64(q.get('token'));
    if (!d || d.t !== 'verify') return json(res, 400, { error: 'invalid_token' });
    const sid = b64({ t: 'vsid', as: d.email, via: 'email-verify', email_verified: true });
    return json(res, 200, { ok: true, verified: d.email, signed_in: true }, { 'set-cookie': `vsid=${sid}; Path=/; HttpOnly; SameSite=Lax` });
  }

  // ---- 6) email-change confirmation link
  if (op === 'email-change-request') {
    const email = q.get('email') || 'alice@example.test';
    const nw = q.get('new') || 'alice.new25@example.test';
    const t = b64({ t: 'emchg', email, new: nw });
    return json(res, 200, { sent_to: nw, link: `${b}/api/app?op=email-change-confirm&token=${t}`, token: t });
  }
  if (op === 'email-change-confirm') {
    const d = unb64(q.get('token'));
    if (!d || d.t !== 'emchg') return json(res, 400, { error: 'invalid_token' });
    const sid = b64({ t: 'vsid', as: 'alice', email: d.new, changed_from: d.email, via: 'email-change', email_verified: true });
    return json(res, 200, { ok: true, confirmed: true, account: 'alice', changed_from: d.email, email: d.new, via: 'email-change' }, { 'set-cookie': `vsid=${sid}; Path=/; HttpOnly; SameSite=Lax` });
  }

  // ---- 7) password-reset link
  if (op === 'pw-reset-request') {
    const email = q.get('email') || 'alice@example.test';
    const t = b64({ t: 'pwreset', email, nonce: 'pw_2d9a' });
    return json(res, 200, { sent_to: email, link: `${b}/api/app?op=pw-reset&token=${t}`, token: t });
  }
  if (op === 'pw-reset') {
    const d = unb64(q.get('token'));
    if (!d || d.t !== 'pwreset') return json(res, 400, { error: 'invalid_token' });
    const body = await readBody(req);
    const sid = b64({ t: 'vsid', as: d.email, via: 'pw-reset', email_verified: true });
    return json(res, 200, { ok: true, reset: true, account: d.email, signed_in: true, how: 'password-reset' }, { 'set-cookie': `vsid=${sid}; Path=/; HttpOnly; SameSite=Lax` });
  }

  // ---- session view
  if (op === 'account') {
    const s = unb64(ck.vsid);
    if (!ck.vsid) return json(res, 401, { error: 'no_session' });
    if (!s || s.t !== 'vsid') return json(res, 401, { error: 'invalid_session' });
    return json(res, 200, { account: s.as, email: s.email || s.as, email_verified: true, via: s.via || 'login' });
  }

  return json(res, 404, { error: 'unknown_op', op });
};
