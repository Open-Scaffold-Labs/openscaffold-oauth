// Test helpers: a real server on an ephemeral port, a tiny cookie jar, and PKCE values. No network beyond loopback;
// the user store is stubbed so no database is needed. Secrets are generated per run and never printed.

const http = require('http');
const crypto = require('crypto');
const { createServer } = require('../index');

const silent = { warn() {}, error() {}, log() {} };
const recorder = () => {
  const lines = [];
  return { lines, warn: (m) => lines.push(['warn', String(m)]), error: (m) => lines.push(['error', String(m)]), log() {} };
};

const strongSecret = () => crypto.randomBytes(48).toString('base64');

async function freePort() {
  const s = http.createServer();
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  const { port } = s.address();
  await new Promise((r) => s.close(r));
  return port;
}

async function start(env, { logger = silent, authenticate = async (u, p) => (u === 'alice' && p === 'correct-horse' ? '42' : null) } = {}) {
  const port = await freePort();
  const full = { PORT: String(port), ISSUER: `http://127.0.0.1:${port}`, ...env };
  const server = createServer({ env: full, logger, authenticate, findAccount: async (_c, id) => ({ accountId: id, claims: async () => ({ sub: id }) }) });
  const listener = server.app.listen(port, '127.0.0.1');
  await new Promise((r) => listener.once('listening', r));
  const base = `http://127.0.0.1:${port}`;
  const jar = new Map();
  const request = async (path, { method = 'GET', headers = {}, body, cookies = true } = {}) => {
    const h = { ...headers };
    if (cookies && jar.size) h.cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ');
    const res = await fetch(base + path, { method, headers: h, body, redirect: 'manual' });
    for (const c of res.headers.getSetCookie?.() || []) {
      const [pair] = c.split(';');
      const i = pair.indexOf('=');
      jar.set(pair.slice(0, i), pair.slice(i + 1));
    }
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch (_) { /* not json */ }
    return { status: res.status, headers: res.headers, text, json };
  };
  const stop = () => new Promise((r) => listener.close(r));
  return { ...server, base, request, jar, stop };
}

const pkce = () => {
  const verifier = crypto.randomBytes(32).toString('base64url');
  return { verifier, challenge: crypto.createHash('sha256').update(verifier).digest('base64url') };
};

const authPath = ({ prompt, challenge = pkce().challenge, extra = '' } = {}) =>
  `/auth?client_id=openlawfirm-mcp-claude-connector&response_type=code&scope=${encodeURIComponent('openid')}` +
  `&redirect_uri=${encodeURIComponent('http://localhost:8765/callback')}&state=st&code_challenge=${challenge}` +
  `&code_challenge_method=S256${prompt ? `&prompt=${prompt}` : ''}${extra}`;

// oidc-provider signs cookies with HMAC-SHA1 over "name=value", base64url without padding (the `keygrip` scheme).
const signCookie = (name, value, key) =>
  crypto.createHmac('sha1', key).update(`${name}=${value}`).digest('base64').replace(/\/|\+|=/g, (c) => ({ '/': '_', '+': '-', '=': '' })[c]);

const form = (o) => new URLSearchParams(o).toString();
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const JSON_H = { 'content-type': 'application/json' };

module.exports = { silent, recorder, strongSecret, start, pkce, authPath, signCookie, form, FORM, JSON_H };
