// RiskGuard for Magpie — conservative account cooldown middleware.
// This middleware does not bypass provider controls, alter identity, or retry requests.
// It only remembers observed HTTP-like response statuses and skips cooled-down
// subscription accounts on later routing attempts.

const health = new Map();

function seconds(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) ? Math.max(1, Math.min(n, 86400)) : fallback;
}

function keyFor(account) {
  if (!account || typeof account !== "object") return null;
  // Magpie intentionally provides an opaque per-account ref, not credentials.
  return account.ref ? `${account.provider || "unknown"}:${account.ref}` : null;
}

function prune(maxEntries) {
  while (health.size > maxEntries) {
    const first = health.keys().next().value;
    if (first === undefined) break;
    health.delete(first);
  }
}

export function onAccount(account, ctx) {
  const key = keyFor(account);
  if (!key) return;

  const record = health.get(key);
  if (!record) return;

  if (record.until <= Date.now()) {
    health.delete(key);
    return;
  }

  // Only skip this account for this request; Magpie can try another eligible account.
  console.log(`[riskguard] temporarily skipping account after HTTP ${record.status}; remaining ${Math.ceil((record.until - Date.now()) / 1000)}s`);
  return { skip: true };
}

export function onResponse(_body, ctx) {
  const status = Number(ctx?.status);
  const account = ctx?.account;
  const key = keyFor(account);
  if (!key || !Number.isFinite(status)) return;

  const options = ctx.options || {};
  let duration = 0;

  if (status === 429) duration = seconds(options.cooldown429Seconds, 300);
  else if (status === 403) duration = seconds(options.cooldown403Seconds, 1800);
  else if (status === 401) duration = seconds(options.cooldown401Seconds, 600);
  else if (status >= 500 && status <= 599) return; // Do not quarantine an account for provider-wide server errors.
  else if (status >= 200 && status < 400) {
    health.delete(key); // A successful response clears a previous temporary record.
    return;
  } else {
    return;
  }

  health.set(key, {
    status,
    until: Date.now() + duration * 1000,
    updatedAt: Date.now()
  });

  prune(Math.max(10, Math.min(Number(options.maxTrackedAccounts) || 200, 2000)));
  console.log(`[riskguard] account temporarily paused after HTTP ${status} for ${duration}s`);
}

// Exported only to make the pure state helpers easy to test in a local harness.
export const _riskguard = {
  clear() { health.clear(); },
  size() { return health.size; }
};
