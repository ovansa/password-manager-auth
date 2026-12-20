"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = require("express");
const node_crypto_1 = require("node:crypto");
const sharp_1 = __importDefault(require("sharp"));
const firebase_1 = require("../config/firebase");
const siteReportProtection_1 = require("../middleware/siteReportProtection");
const logger_1 = require("../helpers/logger");
const router = (0, express_1.Router)();
router.use(...(0, siteReportProtection_1.createSiteReportProtection)({
    store: new siteReportProtection_1.FirestoreReportQuotaStore(firebase_1.db),
    secret: process.env.SITE_REPORT_RATE_LIMIT_SECRET,
    trustedProxies: process.env.SITE_REPORT_TRUSTED_PROXIES,
}));
let activeImages = 0;
class ImageBusyError extends Error {
}
// These guards must run before the application's general 10 MB JSON parser.
router.use((req, res, next) => {
    if (req.method !== 'POST') {
        next();
        return;
    }
    if (!req.is('application/json') || (req.headers['content-encoding'] && req.headers['content-encoding'] !== 'identity')) {
        res.status(415).json({ error: 'Send uncompressed application/json' });
        return;
    }
    const timer = setTimeout(() => {
        if (!res.headersSent)
            res.status(408).json({ error: 'Report upload timed out' });
        if (!req.complete)
            req.destroy();
    }, 15_000);
    req.once('end', () => clearTimeout(timer));
    res.once('close', () => clearTimeout(timer));
    res.once('finish', () => clearTimeout(timer));
    next();
});
router.use((0, express_1.json)({ limit: '512kb', inflate: false, strict: true }));
const parserError = (error, _req, res, _next) => {
    // Parser errors can contain the raw body. Never pass them to the global logger.
    const status = error.type === 'entity.too.large' ? 413 : error.type === 'encoding.unsupported' ? 415 : 400;
    res.status(status).json({ error: status === 413 ? 'Report is too large' : 'Invalid report body' });
};
router.use(parserError);
class ReportConflictError extends Error {
}
const MAX_SCREENSHOT_BYTES = 350 * 1024;
const FAILURE_TYPES = new Set(['no_button', 'wrong_field', 'save_prompt_missing', 'fill_did_not_stick', 'other']);
const FLOWS = new Set(['login', 'signup', 'password_change', 'multi_step', 'other']);
const HOSTNAME_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$/;
const VERSION_RE = /^\d{1,3}(\.\d{1,5}){0,3}$/;
const UUID_RE = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const OS_NAMES = new Set(['Windows', 'macOS', 'Linux', 'ChromeOS', 'Android', 'iOS', 'Other']);
const BROWSER_RE = /^(?:(?:Chrome|Firefox|Edge|Opera|Safari) \d{1,4}(?:\.\d{1,6}){0,3}|Other)$/;
// New clients check this before submitting so an older server never silently
// discards their notes or attachment during a rolling deployment.
router.get('/', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({ schemaVersion: 2, maxScreenshotBytes: MAX_SCREENSHOT_BYTES });
});
async function readScreenshot(value) {
    if (typeof value !== 'string' || value.length > Math.ceil(MAX_SCREENSHOT_BYTES / 3) * 4 + 23 || !value.startsWith('data:image/jpeg;base64,'))
        throw new Error('Invalid screenshot');
    const base64 = value.slice(23);
    const data = Buffer.from(base64, 'base64');
    if (!data.length || data.length > MAX_SCREENSHOT_BYTES || data.toString('base64') !== base64)
        throw new Error('Invalid screenshot');
    // Reject other file formats before invoking any decoder, including SVGs
    // disguised as JPEGs. No remote URL or filesystem input is ever accepted.
    if (data.length < 4 || data[0] !== 0xff || data[1] !== 0xd8 || data[2] !== 0xff || data[data.length - 2] !== 0xff || data[data.length - 1] !== 0xd9)
        throw new Error('Invalid JPEG');
    if (activeImages >= 2)
        throw new ImageBusyError();
    activeImages++;
    try {
        const input = (0, sharp_1.default)(data, { limitInputPixels: 1600 * 1600, failOn: 'warning' }).timeout({ seconds: 3 });
        const meta = await input.metadata();
        if (meta.format !== 'jpeg' || !meta.width || !meta.height || meta.width > 1600 || meta.height > 1600)
            throw new Error('Invalid screenshot');
        // Decode fully and re-encode: reject damaged/spoofed files and strip metadata
        // even if a caller bypasses the extension's own processing.
        const clean = await input.jpeg({ quality: 85 }).toBuffer();
        if (clean.length > MAX_SCREENSHOT_BYTES)
            throw new Error('Screenshot too large');
        return { contentType: 'image/jpeg', data: clean, width: meta.width, height: meta.height };
    }
    finally {
        activeImages--;
    }
}
router.post('/', async (req, res) => {
    const body = req.body;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
        res.status(400).json({ error: 'Invalid report' });
        return;
    }
    const { hostname, version, failureType } = body;
    const normalizedHost = typeof hostname === 'string' ? hostname.trim().toLowerCase() : '';
    if (!HOSTNAME_RE.test(normalizedHost)) {
        res.status(400).json({ error: 'Invalid hostname' });
        return;
    }
    if (typeof version !== 'string' || !VERSION_RE.test(version.trim())) {
        res.status(400).json({ error: 'Invalid version' });
        return;
    }
    if (typeof failureType !== 'string' || !FAILURE_TYPES.has(failureType)) {
        res.status(400).json({ error: 'Invalid failureType' });
        return;
    }
    if (body.schemaVersion !== undefined && body.schemaVersion !== 2) {
        res.status(400).json({ error: 'Unsupported schemaVersion' });
        return;
    }
    const record = { hostname: normalizedHost, version: version.trim(), failureType, receivedAt: new Date() };
    const enhanced = body.schemaVersion === 2;
    if (enhanced) {
        const allowed = new Set(['schemaVersion', 'requestId', 'hostname', 'version', 'failureType', 'flow', 'description', 'environment', 'screenshot', 'screenshotReviewed']);
        if (Object.keys(body).some(key => !allowed.has(key))) {
            res.status(400).json({ error: 'Unexpected report field' });
            return;
        }
        const { requestId, flow, description, environment } = body;
        if (typeof requestId !== 'string' || !UUID_RE.test(requestId)) {
            res.status(400).json({ error: 'Invalid requestId' });
            return;
        }
        if (typeof flow !== 'string' || !FLOWS.has(flow)) {
            res.status(400).json({ error: 'Invalid flow' });
            return;
        }
        if (typeof description !== 'string' || description.length > 2000 || (failureType === 'other' && description.trim().length < 10)) {
            res.status(400).json({ error: 'Invalid description' });
            return;
        }
        if (!environment || Array.isArray(environment) || Object.keys(environment).some(key => !['browser', 'os'].includes(key)) || typeof environment.browser !== 'string' || !BROWSER_RE.test(environment.browser) || !OS_NAMES.has(environment.os)) {
            res.status(400).json({ error: 'Invalid environment' });
            return;
        }
        Object.assign(record, { schemaVersion: 2, flow, description: description.trim(), environment: { browser: environment.browser, os: environment.os }, status: 'new', hasScreenshot: false });
        if (body.screenshot !== undefined) {
            if (body.screenshotReviewed !== true) {
                res.status(400).json({ error: 'Screenshot review required' });
                return;
            }
            try {
                record.screenshot = await readScreenshot(body.screenshot);
                record.hasScreenshot = true;
            }
            catch (error) {
                if (error instanceof ImageBusyError) {
                    res.setHeader('Retry-After', '10');
                    res.status(503).json({ error: 'Image processing is busy. Please try again.' });
                    return;
                }
                res.status(400).json({ error: 'Invalid screenshot. Use a JPEG up to 350 KB and 1600 pixels per side.' });
                return;
            }
        }
    }
    try {
        if (enhanced) {
            // Bind retries to their original content. Knowing a reference cannot
            // replace a report or silently acknowledge unrelated content.
            const payloadHash = (0, node_crypto_1.createHash)('sha256').update(JSON.stringify({
                ...record, receivedAt: undefined,
            })).digest('hex');
            record.payloadHash = payloadHash;
            const ref = firebase_1.db.collection('siteReports').doc(body.requestId);
            // An interrupted response can be retried without adding a duplicate or
            // overwriting a report that has already been reviewed.
            await firebase_1.db.runTransaction(async (transaction) => {
                const existing = await transaction.get(ref);
                if (existing.exists && existing.data()?.payloadHash !== payloadHash)
                    throw new ReportConflictError();
                if (!existing.exists)
                    transaction.set(ref, record);
            });
            res.json({ ok: true, reportId: body.requestId });
        }
        else {
            // Preserve compatibility with already-released extensions. Unknown
            // fields are ignored, never stored or logged.
            await firebase_1.db.collection('siteReports').add(record);
            res.json({ ok: true });
        }
    }
    catch (error) {
        if (error instanceof ReportConflictError) {
            res.status(409).json({ error: 'Report reference already used' });
            return;
        }
        logger_1.logger.error('siteReport.error', error);
        res.status(500).json({ error: 'Could not record report' });
    }
});
exports.default = router;
