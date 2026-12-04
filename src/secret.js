// Cookie-secret policy for the OIDC session cookie.
//
// The secret signs the provider's session cookies. A secret that is missing, short, or a published dev value lets anyone who
// has read this repository forge a session cookie, so outside development it must never be silently replaced by a default.
//
// resolveCookieSecret() never throws and never returns a secret in a message. In "degraded" mode the caller keeps the process
// up (no crash loop) but refuses sign-in and session issuance (see src/index.js).

const crypto = require('crypto');

// The literal that used to be the fallback in config.js. Kept only so it can be refused and so tests can forge with it.
const LEGACY_DEV_COOKIE_SECRET = 'dev-cookie-secret-do-not-use-in-prod';
const MIN_SECRET_LENGTH = 32;
const MIN_DISTINCT_CHARS = 12;
const PLACEHOLDER_MARKERS = ['change-me', 'changeme', 'do-not-use', 'dev-cookie', 'dev-openscaffold', 'placeholder', 'example', 'password'];

const DEV_NODE_ENVS = new Set(['development', 'test']);

function isDevFlagSet(env) {
  return /^(1|true|yes)$/i.test(String(env.OAUTH_ALLOW_INSECURE_DEV_SECRET || '').trim());
}

/** Returns null when the secret is acceptable, else a short reason code (never the value). */
function weakSecretProblem(value) {
  if (typeof value !== 'string' || value.trim().length === 0) return 'missing';
  if (value === LEGACY_DEV_COOKIE_SECRET) return 'known_dev_value';
  if (value.length < MIN_SECRET_LENGTH) return 'too_short';
  const lower = value.toLowerCase();
  if (PLACEHOLDER_MARKERS.some((m) => lower.includes(m))) return 'placeholder';
  if (new Set(value).size < MIN_DISTINCT_CHARS) return 'low_variety';
  if (/^(.{1,8})\1+$/s.test(value)) return 'repeating';
  return null;
}

const BANNER = '!'.repeat(78);

/**
 * @returns {{ keys: string[], mode: 'configured'|'dev_fallback'|'dev_weak'|'degraded', problem: string|null,
 *             signInEnabled: boolean, devAllowed: boolean, warnings: string[] }}
 */
function resolveCookieSecret(env = process.env, { logger = console } = {}) {
  const nodeEnv = env.NODE_ENV;
  const devAllowed = DEV_NODE_ENVS.has(nodeEnv) || isDevFlagSet(env);
  const raw = env.COOKIE_SECRET;
  const problem = weakSecretProblem(raw);

  if (!problem) {
    return { keys: [raw], mode: 'configured', problem: null, signInEnabled: true, devAllowed, warnings: [] };
  }

  if (devAllowed) {
    const usingFallback = problem === 'missing';
    const why = usingFallback
      ? 'COOKIE_SECRET is not set; using the published development secret'
      : `COOKIE_SECRET is weak (${problem}); using it anyway`;
    const via = DEV_NODE_ENVS.has(nodeEnv) ? `NODE_ENV=${nodeEnv}` : 'OAUTH_ALLOW_INSECURE_DEV_SECRET is set';
    const warnings = [
      `INSECURE: ${why} because ${via}. Anyone can forge a session cookie. Never run this way in production.`,
    ];
    for (const line of [BANNER, ...warnings, BANNER]) logger.warn(line);
    return {
      keys: [usingFallback ? LEGACY_DEV_COOKIE_SECRET : raw],
      mode: usingFallback ? 'dev_fallback' : 'dev_weak',
      problem,
      signInEnabled: true,
      devAllowed,
      warnings,
    };
  }

  // Non-dev with a missing or weak secret: stay up, refuse sign-in. The keys below are random per process, so nothing
  // signed with them can be forged or reused after a restart, and no one needs to know them.
  const warnings = [
    `Sign-in is DISABLED: COOKIE_SECRET is ${problem === 'missing' ? 'not set' : `not acceptable (${problem})`}. ` +
      'Set a random secret of at least 32 characters and restart.',
  ];
  logger.error(warnings[0]);
  return {
    keys: [crypto.randomBytes(48).toString('base64')],
    mode: 'degraded',
    problem,
    signInEnabled: false,
    devAllowed,
    warnings,
  };
}

module.exports = { resolveCookieSecret, weakSecretProblem, LEGACY_DEV_COOKIE_SECRET, MIN_SECRET_LENGTH };
