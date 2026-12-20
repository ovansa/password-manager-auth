import 'dotenv/config';
import express, { Request, Response, NextFunction } from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { validateStartupEnv } from './config/env';

import { generalLimiter } from './middleware/rateLimiters';
import { getCurrentTimestamp } from './helpers/email';
import { logger } from './helpers/logger';

validateStartupEnv();

// Firebase must be initialized before any route module imports db.
import './config/firebase';

import authRouter from './routes/auth';
import oauthRouter from './routes/oauth';
import dropboxRouter from './routes/dropbox';
import licenseRouter from './routes/license';
import analyticsRouter from './routes/analytics';
import configRouter from './routes/config';
import webhooksRouter from './routes/webhooks';
import waitlistRouter from './routes/waitlist';
import siteReportRouter from './routes/siteReport';

const app = express();

// Trust Railway/Render's reverse proxy so req.ip and rate limiters see the
// real client IP from X-Forwarded-For rather than the proxy's internal address.
app.set('trust proxy', 1);

// Security middleware
app.use(helmet());

// Webhooks need the exact raw body for provider signature verification.
app.use('/api/webhooks', express.raw({ type: 'application/json' }), webhooksRouter);


// CORS must run before rate limiters so that 429 responses still include
// Access-Control-Allow-Origin and are not blocked by the browser.
const allowedOrigins = [
  ...(process.env.FRONTEND_URL ? [process.env.FRONTEND_URL] : []),
  'http://localhost:3000',
  'http://127.0.0.1:3000',
];

app.use(
  cors({
    origin: (origin, callback) => {
      if (
        !origin ||
        origin.startsWith('chrome-extension://') ||
        origin.startsWith('moz-extension://') ||
        allowedOrigins.includes(origin)
      ) {
        callback(null, true);
      } else {
        callback(new Error(`CORS: origin ${origin} not allowed`));
      }
    },
    credentials: true,
    exposedHeaders: ['Retry-After'],
  }),
);

// The report router owns its pre-parser quotas and small body limit. Mount it
// before the general parser so large uploads cannot consume 10 MB per request.
app.use('/api/site-report', siteReportRouter);
app.use(express.json({ limit: '10mb' }));

// Apply general limiter globally, excluding the OAuth relay poll route.
app.use((req: Request, res: Response, next: NextFunction) => {
  if (req.path === '/api/auth/google/code') return next();
  generalLimiter(req, res, next);
});

// ── Routes ─────────────────────────────────────────────────────────────────
// Order matters: more specific paths must be mounted before broader ones.
// /api/auth/google/* must come before /api/auth/* so the google sub-router
// matches before Express strips the prefix.
app.use('/api/auth/google', oauthRouter);   // /callback, /code, /redirect-uri, POST /
app.use('/api/auth/dropbox', dropboxRouter); // POST /, /refresh
app.use('/api/auth', authRouter);           // /register, /login, /kdf-params, /refresh
app.use('/api/subscription', licenseRouter);
app.use('/api/license', licenseRouter);
app.use('/api/analytics', analyticsRouter);
app.use('/api/config', configRouter);
app.use('/api/waitlist', waitlistRouter);

// ── API docs (dev/staging only) ────────────────────────────────────────────
// Swagger UI is mounted at /docs unless NODE_ENV is production. This keeps
// the API surface fully documented locally without exposing internals in prod.
if (process.env.NODE_ENV !== 'production') {
  // Lazy-load so swagger-ui-express isn't pulled into the prod bundle path.
  const swaggerUi = require('swagger-ui-express');
  const { openApiSpec } = require('./docs/openapi');
  app.use('/docs', swaggerUi.serve, swaggerUi.setup(openApiSpec, { customSiteTitle: 'Passa API Docs' }));
  logger.info('docs.mounted', { path: '/docs' });
}

// ── Error handlers ─────────────────────────────────────────────────────────

// Global error handler (4 params required for Express to treat as error handler)
app.use((error: Error, req: Request, res: Response, _next: NextFunction) => {
  logger.error('app.unhandled_error', error, { method: req.method, url: req.url });
  res.status(500).json({ error: 'Internal server error', timestamp: getCurrentTimestamp() });
});

// 404 handler
app.use((_req: Request, res: Response) => {
  res.status(404).json({ error: 'Endpoint not found', timestamp: getCurrentTimestamp() });
});

export { app };
