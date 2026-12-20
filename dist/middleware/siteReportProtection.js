"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.FirestoreReportQuotaStore = exports.REPORT_POLICIES = void 0;
exports.reportIdentity = reportIdentity;
exports.createReportClientAddress = createReportClientAddress;
exports.createSiteReportProtection = createSiteReportProtection;
const node_crypto_1 = require("node:crypto");
const node_net_1 = require("node:net");
const express_rate_limit_1 = __importStar(require("express-rate-limit"));
const proxy_addr_1 = __importDefault(require("proxy-addr"));
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
exports.REPORT_POLICIES = {
    client: [{ max: 2, window: MINUTE }, { max: 5, window: HOUR }, { max: 15, window: DAY }],
    global: [{ max: 100, window: HOUR }, { max: 500, window: DAY }],
};
function timestamps(value, now) {
    if (value === undefined)
        return [];
    if (!Array.isArray(value) || value.length > 500 || value.some(t => !Number.isSafeInteger(t))) {
        throw new Error('Invalid quota state'); // Corrupt state must not disable limits.
    }
    return value.filter(t => t > now - DAY).sort((a, b) => a - b);
}
function retryAfter(events, policies, now) {
    return Math.max(0, ...policies.map(policy => {
        const recent = events.filter(t => t > now - policy.window);
        return recent.length >= policy.max
            ? Math.max(1, Math.ceil((recent[recent.length - policy.max] + policy.window - now) / 1000))
            : 0;
    }));
}
/** Atomic shared quotas survive process restarts and coordinate all replicas. */
class FirestoreReportQuotaStore {
    db;
    now;
    constructor(db, now = Date.now) {
        this.db = db;
        this.now = now;
    }
    async consume(identity) {
        // Only HMAC digests can become document IDs; never raw client addresses.
        if (!/^[a-f0-9]{64}$/.test(identity))
            throw new Error('Invalid quota identity');
        const collection = this.db.collection('siteReportLimits');
        const globalRef = collection.doc('global');
        const clientRef = collection.doc(identity);
        return this.db.runTransaction(async (transaction) => {
            const now = this.now();
            const global = timestamps((await transaction.get(globalRef)).data()?.events, now);
            const globalRetry = retryAfter(global, exports.REPORT_POLICIES.global, now);
            if (globalRetry)
                return { allowed: false, retryAfter: globalRetry };
            const client = timestamps((await transaction.get(clientRef)).data()?.events, now);
            const clientRetry = retryAfter(client, exports.REPORT_POLICIES.client, now);
            if (clientRetry)
                return { allowed: false, retryAfter: clientRetry };
            // All reads precede writes. Malformed requests also consume a slot because
            // this runs before JSON parsing, image decoding, and report persistence.
            const expiresAt = new Date(now + 2 * DAY);
            transaction.set(globalRef, { events: [...global, now], expiresAt });
            transaction.set(clientRef, { events: [...client, now], expiresAt });
            return { allowed: true, retryAfter: 0 };
        }, { maxAttempts: 3 });
    }
}
exports.FirestoreReportQuotaStore = FirestoreReportQuotaStore;
function reportIdentity(address, secret) {
    if (!(0, node_net_1.isIP)(address))
        throw new Error('Invalid client address');
    // Normalize IPv4-mapped addresses before grouping IPv6 by /56.
    // express-rate-limit 8.x's helper does not normalize mapped IPv4 itself.
    let canonical = address;
    if ((0, node_net_1.isIP)(address) === 6) {
        canonical = new URL(`http://[${address}]/`).hostname.slice(1, -1);
        const mapped = canonical.match(/^::ffff:([a-f0-9]{1,4}):([a-f0-9]{1,4})$/);
        if (mapped) {
            const high = parseInt(mapped[1], 16), low = parseInt(mapped[2], 16);
            canonical = [high >> 8, high & 255, low >> 8, low & 255].join('.');
        }
    }
    const normalized = (0, express_rate_limit_1.ipKeyGenerator)(canonical, 56);
    return (0, node_crypto_1.createHmac)('sha256', secret).update(`site-report:${normalized}`).digest('hex');
}
/** Independent of the app's general trust-proxy setting. Trust only listed peers. */
function createReportClientAddress(trustedProxies = '') {
    const entries = trustedProxies.split(',').map(value => value.trim()).filter(Boolean);
    if (entries.some(entry => /\/0$/.test(entry)))
        throw new Error('Do not trust all proxy addresses');
    const trust = entries.length ? proxy_addr_1.default.compile(entries) : () => false;
    return (req) => (0, proxy_addr_1.default)(req, trust);
}
function createSiteReportProtection(options) {
    let address;
    try {
        address = createReportClientAddress(options.trustedProxies);
    }
    catch { /* fail closed below */ }
    const secret = options.secret;
    const configured = !!secret && /^[a-f0-9]{64}$/i.test(secret) && !!address;
    let pendingQuotas = 0;
    let activeRequests = 0;
    const availability = (_req, res, next) => {
        res.setHeader('Cache-Control', 'no-store');
        if (!configured) {
            res.setHeader('Retry-After', '60');
            res.status(503).json({ error: 'Reporting is temporarily unavailable' });
            return;
        }
        next();
    };
    // A cheap first layer protects the shared store from repeat traffic on one
    // process. It is deliberately additional to, not a substitute for, shared quotas.
    const globalIngress = (0, express_rate_limit_1.default)({
        windowMs: MINUTE, limit: 300, standardHeaders: 'draft-7', legacyHeaders: false,
        keyGenerator: () => 'site-report-ingress',
        handler: (_req, res) => res.status(429).json({ error: 'Reporting is busy', retryAfter: Number(res.getHeader('Retry-After')) || 60 }),
    });
    const ingress = (0, express_rate_limit_1.default)({
        windowMs: MINUTE, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false,
        keyGenerator: req => reportIdentity(address(req), secret),
        handler: (_req, res) => res.status(429).json({ error: 'Too many reporting requests', retryAfter: Number(res.getHeader('Retry-After')) || 60 }),
    });
    const quota = async (req, res, next) => {
        if (req.method !== 'POST') {
            next();
            return;
        }
        if (pendingQuotas >= 8 || activeRequests >= 8) {
            res.setHeader('Retry-After', '10');
            res.status(503).json({ error: 'Reporting is busy. Please try again.' });
            return;
        }
        let identity;
        try {
            identity = reportIdentity(address(req), secret);
        }
        catch {
            res.status(400).json({ error: 'Invalid client address' });
            return;
        }
        activeRequests++;
        let released = false;
        const release = () => { if (!released) {
            released = true;
            activeRequests--;
        } };
        res.once('finish', release);
        res.once('close', release);
        pendingQuotas++;
        // Hold the quota slot until the actual DB operation settles, even after a
        // response timeout. A stalled database cannot spawn unbounded background work.
        const operation = Promise.resolve().then(() => options.store.consume(identity)).finally(() => { pendingQuotas--; });
        let timer;
        try {
            const decision = await Promise.race([
                operation,
                new Promise((_resolve, reject) => { timer = setTimeout(() => reject(new Error('Quota timeout')), options.quotaTimeoutMs ?? 5000); }),
            ]);
            if (res.destroyed)
                return;
            if (!decision.allowed) {
                res.setHeader('Retry-After', String(decision.retryAfter));
                res.status(429).json({ error: 'Too many reports. Please try again later.', retryAfter: decision.retryAfter });
                return;
            }
            next();
        }
        catch {
            // Never fall back to allowing a request if the shared store is unavailable.
            if (!res.destroyed) {
                res.setHeader('Retry-After', '60');
                res.status(503).json({ error: 'Reporting is temporarily unavailable' });
            }
        }
        finally {
            if (timer)
                clearTimeout(timer);
        }
    };
    return [availability, globalIngress, ingress, quota];
}
