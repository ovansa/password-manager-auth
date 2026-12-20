import { createHmac } from 'node:crypto';
import { isIP } from 'node:net';
import type { Firestore } from 'firebase-admin/firestore';
import type { RequestHandler } from 'express';
import rateLimit, { ipKeyGenerator } from 'express-rate-limit';
import proxyaddr from 'proxy-addr';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
export const REPORT_POLICIES = {
  client: [{ max: 2, window: MINUTE }, { max: 5, window: HOUR }, { max: 15, window: DAY }],
  global: [{ max: 100, window: HOUR }, { max: 500, window: DAY }],
};
export interface RateDecision { allowed: boolean; retryAfter: number }
export interface ReportQuotaStore { consume(identity: string): Promise<RateDecision> }

function timestamps(value: unknown, now: number): number[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > 500 || value.some(t => !Number.isSafeInteger(t))) {
    throw new Error('Invalid quota state'); // Corrupt state must not disable limits.
  }
  return value.filter(t => t > now - DAY).sort((a, b) => a - b);
}

function retryAfter(events: number[], policies: { max: number; window: number }[], now: number): number {
  return Math.max(0, ...policies.map(policy => {
    const recent = events.filter(t => t > now - policy.window);
    return recent.length >= policy.max
      ? Math.max(1, Math.ceil((recent[recent.length - policy.max] + policy.window - now) / 1000))
      : 0;
  }));
}

/** Atomic shared quotas survive process restarts and coordinate all replicas. */
export class FirestoreReportQuotaStore implements ReportQuotaStore {
  constructor(private readonly db: Pick<Firestore, 'collection' | 'runTransaction'>, private readonly now = Date.now) {}

  async consume(identity: string): Promise<RateDecision> {
    // Only HMAC digests can become document IDs; never raw client addresses.
    if (!/^[a-f0-9]{64}$/.test(identity)) throw new Error('Invalid quota identity');
    const collection = this.db.collection('siteReportLimits');
    const globalRef = collection.doc('global');
    const clientRef = collection.doc(identity);
    return this.db.runTransaction(async transaction => {
      const now = this.now();
      const global = timestamps((await transaction.get(globalRef)).data()?.events, now);
      const globalRetry = retryAfter(global, REPORT_POLICIES.global, now);
      if (globalRetry) return { allowed: false, retryAfter: globalRetry };
      const client = timestamps((await transaction.get(clientRef)).data()?.events, now);
      const clientRetry = retryAfter(client, REPORT_POLICIES.client, now);
      if (clientRetry) return { allowed: false, retryAfter: clientRetry };
      // All reads precede writes. Malformed requests also consume a slot because
      // this runs before JSON parsing, image decoding, and report persistence.
      const expiresAt = new Date(now + 2 * DAY);
      transaction.set(globalRef, { events: [...global, now], expiresAt });
      transaction.set(clientRef, { events: [...client, now], expiresAt });
      return { allowed: true, retryAfter: 0 };
    }, { maxAttempts: 3 });
  }
}

export function reportIdentity(address: string, secret: string): string {
  if (!isIP(address)) throw new Error('Invalid client address');
  // Normalize IPv4-mapped addresses before grouping IPv6 by /56.
  // express-rate-limit 8.x's helper does not normalize mapped IPv4 itself.
  let canonical = address;
  if (isIP(address) === 6) {
    canonical = new URL(`http://[${address}]/`).hostname.slice(1, -1);
    const mapped = canonical.match(/^::ffff:([a-f0-9]{1,4}):([a-f0-9]{1,4})$/);
    if (mapped) {
      const high = parseInt(mapped[1], 16), low = parseInt(mapped[2], 16);
      canonical = [high >> 8, high & 255, low >> 8, low & 255].join('.');
    }
  }
  const normalized = ipKeyGenerator(canonical, 56);
  return createHmac('sha256', secret).update(`site-report:${normalized}`).digest('hex');
}

/** Independent of the app's general trust-proxy setting. Trust only listed peers. */
export function createReportClientAddress(trustedProxies = '') {
  const entries = trustedProxies.split(',').map(value => value.trim()).filter(Boolean);
  if (entries.some(entry => /\/0$/.test(entry))) throw new Error('Do not trust all proxy addresses');
  const trust = entries.length ? proxyaddr.compile(entries) : () => false;
  return (req: Parameters<RequestHandler>[0]): string => proxyaddr(req, trust);
}

export function createSiteReportProtection(options: {
  store: ReportQuotaStore;
  secret?: string;
  trustedProxies?: string;
  quotaTimeoutMs?: number;
}): RequestHandler[] {
  let address: ReturnType<typeof createReportClientAddress> | undefined;
  try { address = createReportClientAddress(options.trustedProxies); } catch { /* fail closed below */ }
  const secret = options.secret;
  const configured = !!secret && /^[a-f0-9]{64}$/i.test(secret) && !!address;
  let pendingQuotas = 0;
  let activeRequests = 0;

  const availability: RequestHandler = (_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    if (!configured) {
      res.setHeader('Retry-After', '60');
      res.status(503).json({ error: 'Reporting is temporarily unavailable' }); return;
    }
    next();
  };
  // A cheap first layer protects the shared store from repeat traffic on one
  // process. It is deliberately additional to, not a substitute for, shared quotas.
  const globalIngress = rateLimit({
    windowMs: MINUTE, limit: 300, standardHeaders: 'draft-7', legacyHeaders: false,
    keyGenerator: () => 'site-report-ingress',
    handler: (_req, res) => res.status(429).json({ error: 'Reporting is busy', retryAfter: Number(res.getHeader('Retry-After')) || 60 }),
  });
  const ingress = rateLimit({
    windowMs: MINUTE, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false,
    keyGenerator: req => reportIdentity(address!(req), secret!),
    handler: (_req, res) => res.status(429).json({ error: 'Too many reporting requests', retryAfter: Number(res.getHeader('Retry-After')) || 60 }),
  });
  const quota: RequestHandler = async (req, res, next) => {
    if (req.method !== 'POST') { next(); return; }
    if (pendingQuotas >= 8 || activeRequests >= 8) {
      res.setHeader('Retry-After', '10');
      res.status(503).json({ error: 'Reporting is busy. Please try again.' }); return;
    }
    let identity: string;
    try { identity = reportIdentity(address!(req), secret!); }
    catch { res.status(400).json({ error: 'Invalid client address' }); return; }
    activeRequests++;
    let released = false;
    const release = () => { if (!released) { released = true; activeRequests--; } };
    res.once('finish', release);
    res.once('close', release);
    pendingQuotas++;
    // Hold the quota slot until the actual DB operation settles, even after a
    // response timeout. A stalled database cannot spawn unbounded background work.
    const operation = Promise.resolve().then(() => options.store.consume(identity)).finally(() => { pendingQuotas--; });
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const decision = await Promise.race([
        operation,
        new Promise<never>((_resolve, reject) => { timer = setTimeout(() => reject(new Error('Quota timeout')), options.quotaTimeoutMs ?? 5000); }),
      ]);
      if (res.destroyed) return;
      if (!decision.allowed) {
        res.setHeader('Retry-After', String(decision.retryAfter));
        res.status(429).json({ error: 'Too many reports. Please try again later.', retryAfter: decision.retryAfter }); return;
      }
      next();
    } catch {
      // Never fall back to allowing a request if the shared store is unavailable.
      if (!res.destroyed) {
        res.setHeader('Retry-After', '60');
        res.status(503).json({ error: 'Reporting is temporarily unavailable' });
      }
    } finally { if (timer) clearTimeout(timer); }
  };
  return [availability, globalIngress, ingress, quota];
}
