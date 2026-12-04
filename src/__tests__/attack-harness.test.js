// Attack harness for openscaffold-oauth: cookie secret handling and strict write inputs.
// Each negative case sits next to a positive baseline that differs only by the attack.
// Secrets are generated per run and never printed.

const test = require('node:test');
const assert = require('node:assert/strict');
const { resolveCookieSecret, weakSecretProblem, LEGACY_DEV_COOKIE_SECRET: DEV } = require('../secret');
const { start, recorder, strongSecret, authPath, signCookie, form, FORM, JSON_H } = require('./helpers');

const SECRET_PROBLEMS = {
  short: 'a1B2c3D4e5F6g7H8',
  repeating: 'abcdefgh'.repeat(6),
  oneChar: 'x'.repeat(64),
  lowVariety: 'abababcbcbabab'.repeat(4),
  oldDevValue: DEV,
  envExampleValue: 'dev-openscaffold-oauth-cookie-secret-change-me-2026',
  placeholder: 'please-change-me-to-something-long-and-random-1234',
};

// ------------------------------------------------------------ secret policy (unit)
test('policy: a strong secret is accepted in every environment, quietly', () => {
  for (const NODE_ENV of ['production', 'staging', undefined, 'development', 'test']) {
    const log = recorder();
    const r = resolveCookieSecret({ NODE_ENV, COOKIE_SECRET: strongSecret() }, { logger: log });
    assert.equal(r.mode, 'configured');
    assert.equal(r.signInEnabled, true);
    assert.equal(log.lines.length, 0);
  }
});

test('policy: missing secret outside dev is degraded, never the dev default', () => {
  for (const NODE_ENV of ['production', 'staging', 'preview', '', undefined, 'Development', 'dev', 'testing']) {
    for (const COOKIE_SECRET of [undefined, '', '   ']) {
      const log = recorder();
      const r = resolveCookieSecret({ NODE_ENV, COOKIE_SECRET }, { logger: log });
      assert.equal(r.mode, 'degraded', `NODE_ENV=${NODE_ENV}`);
      assert.equal(r.signInEnabled, false);
      assert.equal(r.problem, 'missing');
      assert.notDeepEqual(r.keys, [DEV]);
      assert.equal(r.keys.length, 1);
      assert.ok(r.keys[0].length >= 32);
    }
  }
});

test('policy: short, weak, placeholder and the old dev value are degraded in production', () => {
  for (const [label, COOKIE_SECRET] of Object.entries(SECRET_PROBLEMS)) {
    const r = resolveCookieSecret({ NODE_ENV: 'production', COOKIE_SECRET }, { logger: recorder() });
    assert.equal(r.mode, 'degraded', label);
    assert.equal(r.signInEnabled, false, label);
    assert.ok(weakSecretProblem(COOKIE_SECRET), label);
    assert.ok(!r.keys.includes(COOKIE_SECRET), `${label}: weak secret must not become a signing key`);
  }
  assert.equal(weakSecretProblem(DEV), 'known_dev_value');
  assert.equal(weakSecretProblem('a'.repeat(31)), 'too_short');
  assert.equal(weakSecretProblem(strongSecret()), null);
  assert.equal(weakSecretProblem(require('crypto').randomBytes(32).toString('hex')), null); // `openssl rand -hex 32` style
  assert.equal(weakSecretProblem(Buffer.alloc(32, 7).toString('hex')), 'low_variety'); // 0707...
});

test('policy: development, test and the explicit flag allow the fallback, loudly', () => {
  const cases = [
    { NODE_ENV: 'development' },
    { NODE_ENV: 'test' },
    { NODE_ENV: 'production', OAUTH_ALLOW_INSECURE_DEV_SECRET: '1' },
    { NODE_ENV: undefined, OAUTH_ALLOW_INSECURE_DEV_SECRET: 'true' },
  ];
  for (const env of cases) {
    const log = recorder();
    const r = resolveCookieSecret(env, { logger: log });
    assert.equal(r.mode, 'dev_fallback', JSON.stringify(env));
    assert.deepEqual(r.keys, [DEV]);
    assert.equal(r.signInEnabled, true);
    assert.ok(log.lines.some(([lvl, m]) => lvl === 'warn' && /INSECURE/.test(m)), 'loud warning logged');
    assert.ok(r.warnings.length >= 1);
  }
  // flag values that are not an explicit yes do nothing
  for (const v of ['0', 'false', 'no', 'on', '2', ' ', 'enabled']) {
    assert.equal(resolveCookieSecret({ NODE_ENV: 'production', OAUTH_ALLOW_INSECURE_DEV_SECRET: v }, { logger: recorder() }).mode, 'degraded', v);
  }
  // a weak secret in dev is used with a warning (so .env.example still works locally) but is flagged
  const weak = resolveCookieSecret({ NODE_ENV: 'development', COOKIE_SECRET: SECRET_PROBLEMS.envExampleValue }, { logger: recorder() });
  assert.equal(weak.mode, 'dev_weak');
});

test('policy: no log line, warning or status ever contains a secret value', () => {
  const log = recorder();
  const secret = SECRET_PROBLEMS.placeholder;
  const results = [
    resolveCookieSecret({ NODE_ENV: 'production', COOKIE_SECRET: secret }, { logger: log }),
    resolveCookieSecret({ NODE_ENV: 'development', COOKIE_SECRET: secret }, { logger: log }),
    resolveCookieSecret({ NODE_ENV: 'development' }, { logger: log }),
  ];
  const blob = JSON.stringify({ lines: log.lines, w: results.map((r) => [r.warnings, r.problem, r.mode]) });
  assert.ok(!blob.includes(secret));
  assert.ok(!blob.includes(DEV));
});

// ------------------------------------------------------------ production with the variable missing (server)
test('prod, secret missing: the process starts, /health says degraded, discovery and JWKS still work', async () => {
  const log = recorder();
  const s = await start({ NODE_ENV: 'production' }, { logger: log });
  try {
    const h = await s.request('/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.status, 'degraded');
    assert.equal(h.json.sign_in, 'disabled');
    assert.equal(h.json.cookie_secret, 'degraded');
    assert.equal(h.json.problem, 'missing');
    assert.match(h.json.warnings[0], /Sign-in is DISABLED/);
    assert.equal((await s.request('/.well-known/openid-configuration')).status, 200);
    assert.equal((await s.request('/jwks')).status, 200);
    assert.ok(log.lines.some(([lvl]) => lvl === 'error'), 'the problem is logged');
  } finally {
    await s.stop();
  }
});

test('prod, secret missing: every sign-in and session route is a clear 503', async () => {
  const s = await start({ NODE_ENV: 'production' });
  try {
    const attempts = [
      ['GET', authPath()],
      ['GET', authPath({ prompt: 'none' })],
      ['POST', '/token'],
      ['GET', '/me'],
      ['GET', '/interaction/abcdefghijklmnopqrstu'],
      ['POST', '/interaction/abcdefghijklmnopqrstu/login'],
      ['POST', '/interaction/abcdefghijklmnopqrstu/confirm'],
      ['POST', '/interaction/abcdefghijklmnopqrstu/abort'],
      ['GET', '/session/end'],
      ['POST', '/session/end/confirm'],
      ['POST', '/token/introspection'],
      ['POST', '/token/revocation'],
      ['GET', '/anything-else'],
    ];
    for (const [method, path] of attempts) {
      const body = method === 'POST' ? form({ username: 'alice', password: 'correct-horse' }) : undefined;
      const r = await s.request(path, { method, headers: body ? FORM : {}, body });
      assert.equal(r.status, 503, `${method} ${path}`);
      assert.equal(r.json.error, 'service_unavailable');
      assert.match(r.json.error_description, /cookie secret/);
      assert.equal(r.headers.get('retry-after'), '300');
      assert.equal(r.headers.get('set-cookie'), null, 'no session cookie is issued');
    }
    assert.equal(s.jar.size, 0);
    // the health route is not shadowed by the gate, and only GET is open
    assert.equal((await s.request('/health', { method: 'POST' })).status, 503);
  } finally {
    await s.stop();
  }
});

test('prod, weak or short secret: same degraded behaviour as missing', async () => {
  for (const [label, COOKIE_SECRET] of Object.entries(SECRET_PROBLEMS)) {
    const s = await start({ NODE_ENV: 'production', COOKIE_SECRET });
    try {
      const h = await s.request('/health');
      assert.equal(h.json.status, 'degraded', label);
      assert.equal(h.json.sign_in, 'disabled', label);
      assert.ok(!h.text.includes(COOKIE_SECRET), `${label}: health must not echo the secret`);
      assert.equal((await s.request(authPath())).status, 503, label);
    } finally {
      await s.stop();
    }
  }
});

test('prod, strong secret: sign-in works end to end (positive baseline for the degraded cases)', async () => {
  const s = await start({ NODE_ENV: 'production', COOKIE_SECRET: strongSecret() });
  try {
    const h = await s.request('/health');
    assert.equal(h.json.status, 'ok');
    assert.equal(h.json.sign_in, 'enabled');
    assert.equal(h.json.cookie_secret, 'configured');
    assert.deepEqual(h.json.warnings, []);
    const a = await s.request(authPath());
    assert.equal(a.status, 303);
    const uid = a.headers.get('location').split('/').pop();
    const l = await s.request(`/interaction/${uid}/login`, { method: 'POST', headers: FORM, body: form({ username: 'alice', password: 'correct-horse' }) });
    assert.equal(l.status, 303);
    const bad = await s.request(`/interaction/${uid}/login`, { method: 'POST', headers: FORM, body: form({ username: 'alice', password: 'nope' }) });
    assert.notEqual(bad.status, 303);
  } finally {
    await s.stop();
  }
});

test('dev, secret missing: starts with the dev secret and says so in /health', async () => {
  const log = recorder();
  const s = await start({ NODE_ENV: 'development' }, { logger: log });
  try {
    const h = await s.request('/health');
    assert.equal(h.json.status, 'warning');
    assert.equal(h.json.cookie_secret, 'dev_fallback');
    assert.equal(h.json.sign_in, 'enabled');
    assert.ok(log.lines.some(([lvl, m]) => lvl === 'warn' && /INSECURE/.test(m)));
    assert.ok(!h.text.includes(DEV));
  } finally {
    await s.stop();
  }
});

// ------------------------------------------------------------ cookie forged with the old dev secret
async function sessionCookieProbe(s, signWith) {
  const sess = new s.provider.Session({ accountId: '42' });
  sess.loginTs = Math.floor(Date.now() / 1000);
  await sess.save(3600);
  const cookie = signWith
    ? `_session=${sess.jti}; _session.sig=${signCookie('_session', sess.jti, signWith)}`
    : `_session=${sess.jti}`;
  const r = await s.request(authPath({ prompt: 'none' }), { headers: { cookie }, cookies: false });
  return new URL(r.headers.get('location')).searchParams.get('error');
}

test('forged cookie: a session cookie signed with the old dev secret is rejected when a real secret is set', async () => {
  const real = strongSecret();
  const s = await start({ NODE_ENV: 'production', COOKIE_SECRET: real });
  try {
    assert.equal(await sessionCookieProbe(s, real), 'consent_required', 'baseline: a correctly signed session is recognised');
    assert.equal(await sessionCookieProbe(s, DEV), 'login_required', 'signed with the old dev secret: not a session');
    assert.equal(await sessionCookieProbe(s, null), 'login_required', 'unsigned: not a session');
    assert.equal(await sessionCookieProbe(s, strongSecret()), 'login_required', 'signed with some other secret: not a session');
  } finally {
    await s.stop();
  }
});

test('forged cookie: the same forgery worked against the old fallback, which is why it is gone outside dev', async () => {
  const s = await start({ NODE_ENV: 'development' }, { logger: recorder() });
  try {
    assert.equal(await sessionCookieProbe(s, DEV), 'consent_required', 'dev mode still uses the dev secret (loud warning, local only)');
  } finally {
    await s.stop();
  }
  const prod = await start({ NODE_ENV: 'production' });
  try {
    assert.equal((await prod.request(authPath({ prompt: 'none' }), { headers: { cookie: `_session=x; _session.sig=${signCookie('_session', 'x', DEV)}` }, cookies: false })).status, 503);
  } finally {
    await prod.stop();
  }
});

// ------------------------------------------------------------ strict write inputs
async function openInteraction(s) {
  const a = await s.request(authPath());
  assert.equal(a.status, 303);
  return a.headers.get('location').split('/').pop();
}

test('strict: login body rejects unknown fields, wrong types, missing fields and oversize values', async () => {
  const s = await start({ NODE_ENV: 'production', COOKIE_SECRET: strongSecret() });
  try {
    const uid = await openInteraction(s);
    const login = (body, headers = FORM) => s.request(`/interaction/${uid}/login`, { method: 'POST', headers, body });
    const clean = { username: 'alice', password: 'correct-horse' };
    for (const extra of [{ admin: 'true' }, { role: 'owner' }, { accountId: '1' }, { login: 'x' }, { __proto__: 'x', constructor: 'y' }]) {
      const r = await login(form({ ...clean, ...extra }));
      assert.equal(r.status, 400, JSON.stringify(extra));
      assert.equal(r.json.error, 'invalid_request');
    }
    for (const body of [form({ username: 'alice' }), form({ password: 'x' }), form({}), form({ username: '', password: 'x' }), form({ username: 'a'.repeat(300), password: 'x' }), form({ username: 'a', password: 'p'.repeat(2000) })]) {
      assert.equal((await login(body)).status, 400);
    }
    // JSON: arrays, nested objects, prototype keys and non-strings
    for (const body of ['[]', '{"username":["a"],"password":"x"}', '{"username":{"$ne":""},"password":"x"}', '{"username":"alice","password":"x","__proto__":{"admin":true}}', '{"username":"alice","password":"x","constructor":{"prototype":{"x":1}}}', '{"username":1,"password":2}']) {
      assert.equal((await login(body, JSON_H)).status, 400, body);
    }
    assert.equal({}.admin, undefined);
    // baseline: the clean body is accepted by the same route
    assert.equal((await login(form(clean))).status, 303);
  } finally {
    await s.stop();
  }
});

test('strict: confirm and abort take no body, and uid must be a plain token', async () => {
  const s = await start({ NODE_ENV: 'production', COOKIE_SECRET: strongSecret() });
  try {
    const uid = await openInteraction(s);
    await s.request(`/interaction/${uid}/login`, { method: 'POST', headers: FORM, body: form({ username: 'alice', password: 'correct-horse' }) });
    // resume to reach the consent prompt
    const resume = await s.request(`/auth/${uid}`);
    assert.equal(resume.status, 303);
    for (const action of ['confirm', 'abort']) {
      for (const body of [form({ scope: 'openlawfirm:trust:read' }), form({ grant: 'all' }), form({ x: '1' })]) {
        const r = await s.request(`/interaction/${uid}/${action}`, { method: 'POST', headers: FORM, body });
        assert.equal(r.status, 400, `${action} ${body}`);
        assert.equal(r.json.error, 'invalid_request');
      }
      assert.equal((await s.request(`/interaction/${uid}/${action}`, { method: 'POST', headers: JSON_H, body: '{"a":1}' })).status, 400);
    }
    for (const bad of ['..%2Fadmin', 'a%20b', 'x'.repeat(200), '%3Cscript%3E']) {
      const r = await s.request(`/interaction/${bad}/login`, { method: 'POST', headers: FORM, body: form({ username: 'alice', password: 'correct-horse' }) });
      assert.equal(r.status, 400, bad);
    }
    // baseline: an empty body on the same route is not rejected by validation
    const ok = await s.request(`/interaction/${uid}/confirm`, { method: 'POST', headers: FORM, body: '' });
    assert.notEqual(ok.json && ok.json.error, 'invalid_request');
  } finally {
    await s.stop();
  }
});

test('hygiene: no hard-coded dev cookie secret is reachable from config outside dev', () => {
  const { buildConfig } = require('../config');
  for (const NODE_ENV of ['production', 'staging', undefined]) {
    const { config } = buildConfig({ NODE_ENV }, { logger: recorder() });
    assert.ok(!config.cookies.keys.includes(DEV), `NODE_ENV=${NODE_ENV}`);
  }
  const { config } = buildConfig({ NODE_ENV: 'production', COOKIE_SECRET: strongSecret() }, { logger: recorder() });
  assert.equal(config.cookies.keys.length, 1);
});
