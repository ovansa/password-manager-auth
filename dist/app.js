"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.app = void 0;
require("dotenv/config");
const express_1 = __importDefault(require("express"));
const cors_1 = __importDefault(require("cors"));
const helmet_1 = __importDefault(require("helmet"));
const env_1 = require("./config/env");
const rateLimiters_1 = require("./middleware/rateLimiters");
const email_1 = require("./helpers/email");
const logger_1 = require("./helpers/logger");
(0, env_1.validateStartupEnv)();
// Firebase must be initialized before any route module imports db.
require("./config/firebase");
const auth_1 = __importDefault(require("./routes/auth"));
const oauth_1 = __importDefault(require("./routes/oauth"));
const dropbox_1 = __importDefault(require("./routes/dropbox"));
const license_1 = __importDefault(require("./routes/license"));
const analytics_1 = __importDefault(require("./routes/analytics"));
const config_1 = __importDefault(require("./routes/config"));
const webhooks_1 = __importDefault(require("./routes/webhooks"));
const waitlist_1 = __importDefault(require("./routes/waitlist"));
const siteReport_1 = __importDefault(require("./routes/siteReport"));
const app = (0, express_1.default)();
exports.app = app;
// Trust Railway/Render's reverse proxy so req.ip and rate limiters see the
// real client IP from X-Forwarded-For rather than the proxy's internal address.
app.set('trust proxy', 1);
// Security middleware
app.use((0, helmet_1.default)());
// Webhooks need the exact raw body for provider signature verification.
app.use('/api/webhooks', express_1.default.raw({ type: 'application/json' }), webhooks_1.default);
// CORS must run before rate limiters so that 429 responses still include
// Access-Control-Allow-Origin and are not blocked by the browser.
const allowedOrigins = [
    ...(process.env.FRONTEND_URL ? [process.env.FRONTEND_URL] : []),
    'http://localhost:3000',
    'http://127.0.0.1:3000',
];
app.use((0, cors_1.default)({
    origin: (origin, callback) => {
        if (!origin ||
            origin.startsWith('chrome-extension://') ||
            origin.startsWith('moz-extension://') ||
            allowedOrigins.includes(origin)) {
            callback(null, true);
        }
        else {
            callback(new Error(`CORS: origin ${origin} not allowed`));
        }
    },
    credentials: true,
    exposedHeaders: ['Retry-After'],
}));
// The report router owns its pre-parser quotas and small body limit. Mount it
// before the general parser so large uploads cannot consume 10 MB per request.
app.use('/api/site-report', siteReport_1.default);
app.use(express_1.default.json({ limit: '10mb' }));
// Apply general limiter globally, excluding the OAuth relay poll route.
app.use((req, res, next) => {
    if (req.path === '/api/auth/google/code')
        return next();
    (0, rateLimiters_1.generalLimiter)(req, res, next);
});
// ── Routes ─────────────────────────────────────────────────────────────────
// Order matters: more specific paths must be mounted before broader ones.
// /api/auth/google/* must come before /api/auth/* so the google sub-router
// matches before Express strips the prefix.
app.use('/api/auth/google', oauth_1.default); // /callback, /code, /redirect-uri, POST /
app.use('/api/auth/dropbox', dropbox_1.default); // POST /, /refresh
app.use('/api/auth', auth_1.default); // /register, /login, /kdf-params, /refresh
app.use('/api/subscription', license_1.default);
app.use('/api/license', license_1.default);
app.use('/api/analytics', analytics_1.default);
app.use('/api/config', config_1.default);
app.use('/api/waitlist', waitlist_1.default);
// ── API docs (dev/staging only) ────────────────────────────────────────────
// Swagger UI is mounted at /docs unless NODE_ENV is production. This keeps
// the API surface fully documented locally without exposing internals in prod.
if (process.env.NODE_ENV !== 'production') {
    // Lazy-load so swagger-ui-express isn't pulled into the prod bundle path.
    const swaggerUi = require('swagger-ui-express');
    const { openApiSpec } = require('./docs/openapi');
    app.use('/docs', swaggerUi.serve, swaggerUi.setup(openApiSpec, { customSiteTitle: 'Passa API Docs' }));
    logger_1.logger.info('docs.mounted', { path: '/docs' });
}
// ── Error handlers ─────────────────────────────────────────────────────────
// Global error handler (4 params required for Express to treat as error handler)
app.use((error, req, res, _next) => {
    logger_1.logger.error('app.unhandled_error', error, { method: req.method, url: req.url });
    res.status(500).json({ error: 'Internal server error', timestamp: (0, email_1.getCurrentTimestamp)() });
});
// 404 handler
app.use((_req, res) => {
    res.status(404).json({ error: 'Endpoint not found', timestamp: (0, email_1.getCurrentTimestamp)() });
});
