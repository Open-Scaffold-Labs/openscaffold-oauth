// openscaffold-oauth — entry point.
// Boots an Express app, mounts oidc-provider, and serves a minimal login +
// consent UI for the OAuth authorization code flow.

const express = require('express');
const bodyParser = require('body-parser');
const Provider = require('oidc-provider').default || require('oidc-provider');
const { buildConfig } = require('./config');
const account = require('./account');
const { uidParam, loginBody, emptyBody, parseOrNull } = require('./schemas');

const VERSION = '0.1.0';

// The only routes that stay up when sign-in is disabled (cookie secret missing or weak). Everything else, including the
// authorization, token, session, interaction and userinfo endpoints, answers 503. An allow-list, so a route added later
// is closed by default.
const DEGRADED_ALLOWED = [
  (req) => req.method === 'GET' && req.path === '/health',
  (req) => req.method === 'GET' && req.path === '/jwks',
  (req) => req.method === 'GET' && req.path.startsWith('/.well-known/'),
];

function createServer({ env = process.env, authenticate = account.authenticate, findAccount = account.findAccount, logger = console } = {}) {
  const port = Number(env.PORT) || 4000;
  const issuer = env.ISSUER || `http://localhost:${port}`;
  const { config, secret } = buildConfig(env, { findAccount, logger });
  const provider = new Provider(issuer, config);
  provider.proxy = true; // we'll sit behind a reverse proxy in production

  const app = express();
  app.disable('x-powered-by');

  // Degraded mode: the process stays up (no crash loop, /health reports it) but nothing can sign in or get a session.
  if (!secret.signInEnabled) {
    app.use((req, res, next) => {
      if (DEGRADED_ALLOWED.some((ok) => ok(req))) return next();
      res.set('Cache-Control', 'no-store');
      res.set('Retry-After', '300');
      return res.status(503).json({
        error: 'service_unavailable',
        error_description: 'Sign-in is temporarily disabled: the server is not configured with a usable cookie secret.',
      });
    });
  }

  app.set('view engine', 'ejs');
  app.set('views', require('path').join(__dirname, 'views'));
  app.use(bodyParser.urlencoded({ extended: false }));
  app.use(bodyParser.json());

  /* ── Custom login + consent ────────────────────────────────────────── */
  const badRequest = (res) => res.status(400).json({ error: 'invalid_request', error_description: 'Invalid request' });

  app.get('/interaction/:uid', async (req, res, next) => {
    try {
      const details = await provider.interactionDetails(req, res);
      const { prompt, params, uid } = details;

      if (prompt.name === 'login') {
        return res.render('login', { uid, params, error: null });
      }
      if (prompt.name === 'consent') {
        return res.render('consent', {
          uid,
          params,
          scopes: (params.scope || '').split(/\s+/).filter(Boolean),
          clientName: details.client?.clientName || params.client_id,
        });
      }
      res.status(400).send(`Unknown prompt: ${prompt.name}`);
    } catch (err) {
      next(err);
    }
  });

  app.post('/interaction/:uid/login', async (req, res, next) => {
    try {
      if (!parseOrNull(uidParam, req.params)) return badRequest(res);
      const body = parseOrNull(loginBody, req.body);
      if (!body) return badRequest(res);
      const details = await provider.interactionDetails(req, res);
      const { username, password } = body;
      const accountId = await authenticate(username, password);
      if (!accountId) {
        return res.render('login', {
          uid: req.params.uid,
          params: details.params,
          error: 'Invalid credentials',
        });
      }
      const result = { login: { accountId } };
      await provider.interactionFinished(req, res, result, { mergeWithLastSubmission: false });
    } catch (err) {
      next(err);
    }
  });

  app.post('/interaction/:uid/confirm', async (req, res, next) => {
    try {
      if (!parseOrNull(uidParam, req.params) || !parseOrNull(emptyBody, req.body)) return badRequest(res);
      const details = await provider.interactionDetails(req, res);
      const { session, params, prompt } = details;
      const grant = details.grantId
        ? await provider.Grant.find(details.grantId)
        : new provider.Grant({ accountId: session.accountId, clientId: params.client_id });

      // Without resource indicators (deferred in v0.1), all requested scopes
      // — both OIDC-standard and Open Scaffold vertical scopes — are added
      // via addOIDCScope. They land on the access token unchanged.
      const requestedScopes = (params.scope || '').split(/\s+/).filter(Boolean);
      if (requestedScopes.length) {
        grant.addOIDCScope(requestedScopes.join(' '));
      }
      // Honor any missingOIDCClaims that the consent prompt is asking us to acknowledge.
      if (prompt.details?.missingOIDCClaims?.length) {
        grant.addOIDCClaims(prompt.details.missingOIDCClaims);
      }
      const grantId = await grant.save();
      const result = { consent: { grantId } };
      await provider.interactionFinished(req, res, result, { mergeWithLastSubmission: true });
    } catch (err) {
      next(err);
    }
  });

  app.post('/interaction/:uid/abort', async (req, res, next) => {
    try {
      if (!parseOrNull(uidParam, req.params) || !parseOrNull(emptyBody, req.body)) return badRequest(res);
      const result = { error: 'access_denied', error_description: 'End-user aborted interaction' };
      await provider.interactionFinished(req, res, result, { mergeWithLastSubmission: false });
    } catch (err) {
      next(err);
    }
  });

  /* ── Healthcheck ──────────────────────────────────────────────────── */
  // Always 200 so a platform health check does not restart a degraded instance; read `status` and `sign_in`.
  // Reports the state of the cookie secret, never its value.
  app.get('/health', (_req, res) => {
    res.set('Cache-Control', 'no-store');
    res.json({
      status: secret.signInEnabled ? (secret.mode === 'configured' ? 'ok' : 'warning') : 'degraded',
      service: 'openscaffold-oauth',
      version: VERSION,
      issuer,
      sign_in: secret.signInEnabled ? 'enabled' : 'disabled',
      cookie_secret: secret.mode,
      problem: secret.problem,
      warnings: secret.warnings,
    });
  });

  /* ── Mount oidc-provider as the catch-all ─────────────────────────── */
  app.use(provider.callback());

  return { app, provider, secret, issuer, port };
}

async function main() {
  const { app, secret, issuer, port } = createServer();
  app.listen(port, () => {
    console.log(`\n🔐 openscaffold-oauth listening on ${issuer}${secret.signInEnabled ? '' : '  (DEGRADED: sign-in disabled)'}`);
    console.log(`   Discovery:   ${issuer}/.well-known/openid-configuration`);
    console.log(`   JWKS:        ${issuer}/jwks`);
    console.log(`   Authorize:   ${issuer}/auth`);
    console.log(`   Token:       ${issuer}/token`);
    console.log(`   Health:      ${issuer}/health\n`);
  });
}

if (require.main === module) {
  main().catch((err) => {
    console.error('openscaffold-oauth startup failed:', err);
    process.exit(1);
  });
}

module.exports = { createServer };
