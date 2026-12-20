import express from 'express';
import request from 'supertest';
import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import sharp from 'sharp';
import { createSiteReportProtection, createReportClientAddress, FirestoreReportQuotaStore, reportIdentity } from '../src/middleware/siteReportProtection';
import { getMocks } from './getMocks';

const SECRET = 'a1'.repeat(32);
const { mockDb, mockTransaction, mockCollectionRef, makeDoc } = getMocks();
const hash = (value: string) => createHash('sha256').update(value).digest('hex');
const valid = { schemaVersion: 2, requestId: '3277d847-547f-457d-bfc3-867094242a01', hostname: 'example.com', version: '1.1.0', failureType: 'no_button', flow: 'login', description: '', environment: { browser: 'Firefox 143.0', os: 'macOS' } };

/** Serialized transactional test store: two instances share the same committed state. */
function transactionalDb() {
  const documents = new Map<string, any>();
  let previous: Promise<unknown> = Promise.resolve();
  const db = {
    collection: (name: string) => ({ doc: (id: string) => ({ path: `${name}/${id}` }) }),
    runTransaction: (fn: any) => {
      const operation = previous.then(async () => {
        const writes = new Map<string, any>();
        const result = await fn({
          get: async (ref: any) => ({ data: () => documents.get(ref.path) }),
          set: (ref: any, value: any) => writes.set(ref.path, value),
        });
        for (const [key, value] of writes) documents.set(key, value);
        return result;
      });
      previous = operation.catch(() => {});
      return operation;
    },
  };
  return { db: db as any, documents };
}
function protectedApp(store: any, options: { secret?: string; timeout?: number } = {}) {
  const app = express();
  app.set('trust proxy', true); // Report protection must not inherit this unsafe setting.
  app.use(...createSiteReportProtection({ store, secret: options.secret ?? SECRET, quotaTimeoutMs: options.timeout }));
  app.use(express.json());
  app.post('/', (_req, res) => res.json({ ok: true }));
  app.get('/', (_req, res) => res.json({ ok: true }));
  return app;
}

describe('shared rolling report quotas', () => {
  test('enforces burst limits atomically across instances and after restart', async () => {
    const { db } = transactionalDb();
    const a = new FirestoreReportQuotaStore(db, () => 1000);
    const b = new FirestoreReportQuotaStore(db, () => 1000);
    const results = await Promise.all(Array.from({ length: 12 }, (_, i) => (i % 2 ? a : b).consume(hash('client'))));
    expect(results.filter(result => result.allowed)).toHaveLength(2);
    expect(results.filter(result => !result.allowed).every(result => result.retryAfter === 60)).toBe(true);
    expect((await new FirestoreReportQuotaStore(db, () => 1000).consume(hash('client'))).allowed).toBe(false);
  });
  test('enforces the hourly limit and releases at the rolling boundary', async () => {
    const { db } = transactionalDb(); let now = 0;
    const store = new FirestoreReportQuotaStore(db, () => now);
    for (let i = 0; i < 5; i++) { now = i * 61_000; expect((await store.consume(hash('client'))).allowed).toBe(true); }
    expect(await store.consume(hash('client'))).toEqual({ allowed: false, retryAfter: 3356 });
    now = 3_600_000;
    expect((await store.consume(hash('client'))).allowed).toBe(true);
  });
  test('enforces the daily limit even when hourly limits have reset', async () => {
    const { db } = transactionalDb(); let now = 0;
    const store = new FirestoreReportQuotaStore(db, () => now);
    for (let i = 0; i < 15; i++) { now = i * 3_601_000; expect((await store.consume(hash('client'))).allowed).toBe(true); }
    now += 3_601_000;
    expect((await store.consume(hash('client'))).allowed).toBe(false);
    now = 86_400_000;
    expect((await store.consume(hash('client'))).allowed).toBe(true);
  });
  test('caps global hourly and daily attempts across distinct clients', async () => {
    const { db } = transactionalDb(); let now = 0;
    const store = new FirestoreReportQuotaStore(db, () => now);
    for (let hour = 0; hour < 5; hour++) {
      now = hour * 3_601_000;
      for (let i = 0; i < 100; i++) expect((await store.consume(hash(`${hour}-${i}`))).allowed).toBe(true);
      expect((await store.consume(hash(`extra-${hour}`))).allowed).toBe(false);
    }
    now = 5 * 3_601_000;
    expect((await store.consume(hash('daily-extra'))).allowed).toBe(false);
  });
  test('stores only opaque identifiers, timestamps and expiry metadata', async () => {
    const { db, documents } = transactionalDb();
    const identity = reportIdentity('192.0.2.11', SECRET);
    await new FirestoreReportQuotaStore(db, () => 1000).consume(identity);
    expect([...documents.keys()]).toContain(`siteReportLimits/${identity}`);
    expect(JSON.stringify([...documents])).not.toContain('192.0.2.11');
    for (const value of documents.values()) expect(Object.keys(value).sort()).toEqual(['events', 'expiresAt']);
  });
});

describe('identity and ingress protection', () => {
  test('groups equivalent IPv6 and mapped IPv4 representations', () => {
    expect(reportIdentity('2001:db8:1234:5600::1', SECRET)).toBe(reportIdentity('2001:0db8:1234:56ff::9999', SECRET));
    expect(reportIdentity('192.0.2.1', SECRET)).toBe(reportIdentity('::ffff:192.0.2.1', SECRET));
    expect(reportIdentity('192.0.2.1', SECRET)).toBe(reportIdentity('0:0:0:0:0:ffff:c000:201', SECRET));
    expect(reportIdentity('192.0.2.1', SECRET)).not.toBe(reportIdentity('192.0.2.2', SECRET));
  });
  test('ignores forged forwarding headers from an untrusted peer', async () => {
    const consume = jest.fn(async () => ({ allowed: true, retryAfter: 0 }));
    const app = protectedApp({ consume });
    await request(app).post('/').set('X-Forwarded-For', '192.0.2.1').send({});
    await request(app).post('/').set('X-Forwarded-For', '192.0.2.2').send({});
    expect(consume.mock.calls[0]).toEqual(consume.mock.calls[1]);
  });
  test('walks a trusted proxy chain from the nearest untrusted address', () => {
    const address = createReportClientAddress('10.1.0.0/16');
    const fake = { socket: { remoteAddress: '10.1.0.2' }, headers: { 'x-forwarded-for': '203.0.113.99, 192.0.2.1' } };
    expect(address(fake as any)).toBe('192.0.2.1');
    fake.headers['x-forwarded-for'] = '203.0.113.88, 192.0.2.1';
    expect(address(fake as any)).toBe('192.0.2.1');
  });
  test('rejects an unrestricted trusted-proxy configuration', () => {
    expect(() => createReportClientAddress('0.0.0.0/0')).toThrow();
    expect(() => createReportClientAddress('::/0')).toThrow();
  });
  test('returns 429 and Retry-After before parsing an invalid body', async () => {
    const consume = jest.fn(async () => ({ allowed: false, retryAfter: 42 }));
    const res = await request(protectedApp({ consume })).post('/').set('Content-Type', 'application/json').send('{broken');
    expect(res.status).toBe(429); expect(res.headers['retry-after']).toBe('42');
  });
  test('fails closed if the shared store fails or configuration is missing', async () => {
    const consume = jest.fn(async () => { throw new Error('database failed'); });
    expect((await request(protectedApp({ consume })).post('/').send({})).status).toBe(503);
    consume.mockClear();
    expect((await request(protectedApp({ consume }, { secret: '' })).post('/').send({})).status).toBe(503);
    expect(consume).not.toHaveBeenCalled();
  });
  test('bounds stalled quota operations even after responses time out', async () => {
    let settle: (value: any) => void = () => {};
    const stalled = new Promise(resolve => { settle = resolve; });
    const consume = jest.fn(() => stalled);
    const app = protectedApp({ consume }, { timeout: 5 });
    for (let i = 0; i < 10; i++) expect((await request(app).post('/').send({})).status).toBe(503);
    expect(consume).toHaveBeenCalledTimes(8);
    settle({ allowed: true, retryAfter: 0 });
  });
  test('applies a real ingress limit without a NODE_ENV test bypass', async () => {
    const consume = jest.fn(async () => ({ allowed: true, retryAfter: 0 }));
    const app = protectedApp({ consume });
    for (let i = 0; i < 30; i++) expect((await request(app).get('/')).status).toBe(200);
    const res = await request(app).get('/');
    expect(res.status).toBe(429); expect(Number(res.headers['retry-after'])).toBeGreaterThan(0);
    expect(consume).not.toHaveBeenCalled();
  });
});

// Keep the real pre-parser mount and limiter for these app-level checks.
describe('report transport and persistence security', () => {
  let app: any;
  beforeAll(async () => {
    process.env.SITE_REPORT_RATE_LIMIT_SECRET = SECRET;
    app = (await import('../src/app')).app;
  });
  beforeEach(() => {
    jest.clearAllMocks();
    // Transport tests retain the guards; shared-store behavior is covered above.
    jest.spyOn(FirestoreReportQuotaStore.prototype, 'consume').mockResolvedValue({ allowed: true, retryAfter: 0 });
    mockDb.runTransaction.mockImplementation(async (fn: any) => fn(mockTransaction));
    mockTransaction.get.mockResolvedValue(makeDoc(false));
  });
  afterAll(() => jest.restoreAllMocks());
  test('rejects oversized JSON before report or image processing', async () => {
    const res = await request(app).post('/api/site-report').send({ ...valid, description: 'x'.repeat(530000) });
    expect(res.status).toBe(413); expect(mockTransaction.set).not.toHaveBeenCalled();
  });
  test('rejects compressed and non-JSON payloads', async () => {
    const compressed = await request(app).post('/api/site-report').set('Content-Type', 'application/json').set('Content-Encoding', 'gzip').send(gzipSync(Buffer.from(JSON.stringify(valid))));
    expect(compressed.status).toBe(415);
    expect((await request(app).post('/api/site-report').type('form').send(valid)).status).toBe(415);
  });
  test('rejects malformed JSON with a safe error', async () => {
    const res = await request(app).post('/api/site-report').set('Content-Type', 'application/json').send('{"secret":"do-not-log"');
    expect(res.status).toBe(400); expect(JSON.stringify(res.body)).not.toContain('do-not-log');
  });
  test('rejects SVG bytes labelled as a JPEG and truncated JPEGs', async () => {
    const svg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><image href="file:///etc/passwd"/></svg>');
    const jpeg = await sharp({ create: { width: 16, height: 16, channels: 3, background: '#fff' } }).jpeg().toBuffer();
    for (const bytes of [svg, jpeg.subarray(0, jpeg.length - 2)]) {
      const res = await request(app).post('/api/site-report').send({ ...valid, screenshotReviewed: true, screenshot: `data:image/jpeg;base64,${bytes.toString('base64')}` });
      expect(res.status).toBe(400);
    }
    expect(mockTransaction.set).not.toHaveBeenCalled();
  });
  test('strips EXIF metadata from accepted JPEGs', async () => {
    const jpeg = await sharp({ create: { width: 16, height: 16, channels: 3, background: '#fff' } }).withExif({ IFD0: { Artist: 'private identity' } }).jpeg().toBuffer();
    const res = await request(app).post('/api/site-report').send({ ...valid, screenshotReviewed: true, screenshot: `data:image/jpeg;base64,${jpeg.toString('base64')}` });
    expect(res.status).toBe(200);
    const image = mockTransaction.set.mock.calls[0][1].screenshot.data;
    expect((await sharp(image).metadata()).exif).toBeUndefined();
    expect(image.toString()).not.toContain('private identity');
  });
  test('rejects reusing a reference for different content without overwriting', async () => {
    await request(app).post('/api/site-report').send(valid);
    const saved = mockTransaction.set.mock.calls[0][1];
    mockTransaction.set.mockClear();
    mockTransaction.get.mockResolvedValue(makeDoc(true, saved));
    const res = await request(app).post('/api/site-report').send({ ...valid, hostname: 'other.example' });
    expect(res.status).toBe(409); expect(mockTransaction.set).not.toHaveBeenCalled();
  });
  test('has no public report or attachment read route', async () => {
    expect((await request(app).get(`/api/site-report/${valid.requestId}`)).status).toBe(404);
    expect((await request(app).get(`/api/site-report/${valid.requestId}/screenshot`)).status).toBe(404);
  });
});
