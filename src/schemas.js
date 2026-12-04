// Strict zod schemas for every write input (POST bodies and the route params that go with them).
// Unknown keys are rejected, never ignored. Error text never echoes the input.

const { z } = require('zod');

const uidParam = z.object({ uid: z.string().regex(/^[A-Za-z0-9_-]{1,128}$/) }).strict();

const loginBody = z
  .object({
    username: z.string().min(1).max(254),
    password: z.string().min(1).max(1024),
  })
  .strict();

// Consent and abort are body-less forms: any field at all is rejected.
const emptyBody = z.object({}).strict();

/** Returns the parsed value, or null when the input is not valid (the caller answers 400). */
function parseOrNull(schema, value) {
  const r = schema.safeParse(value);
  return r.success ? r.data : null;
}

module.exports = { uidParam, loginBody, emptyBody, parseOrNull };
