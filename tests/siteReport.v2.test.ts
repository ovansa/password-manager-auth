// Route behavior is tested separately from the real limiter in siteReportSecurity.test.ts.
jest.mock('../src/middleware/siteReportProtection', () => ({
  createSiteReportProtection: () => [(_req: unknown, _res: unknown, next: () => void) => next()],
  FirestoreReportQuotaStore: jest.fn(),
}));
import request from 'supertest';
import sharp from 'sharp';
import { app } from '../src/app';
import { getMocks } from './getMocks';
const { mockTransaction, mockDb, mockCollectionRef, makeDoc } = getMocks();
const valid = { schemaVersion: 2, requestId: '3277d847-547f-457d-bfc3-867094242a01', hostname: 'example.com', version: '1.1.0', failureType: 'no_button', flow: 'multi_step', description: 'Email first, then the password field never fills.', environment: { browser: 'Firefox 143.0', os: 'macOS' } };
beforeEach(() => { jest.clearAllMocks(); mockTransaction.get.mockResolvedValue(makeDoc(false)); });

async function jpeg(): Promise<string> {
  const buffer = await sharp({ create: { width: 24, height: 16, channels: 3, background: '#f0f4ff' } }).jpeg().toBuffer();
  return `data:image/jpeg;base64,${buffer.toString('base64')}`;
}

describe('enhanced site reports', () => {
  test('advertises enhanced support', async () => {
    const res = await request(app).get('/api/site-report');
    expect(res.body).toEqual({ schemaVersion: 2, maxScreenshotBytes: 358400 });
  });
  test('records context, notes and a review status, and returns a reference', async () => {
    const res = await request(app).post('/api/site-report').send(valid);
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ ok: true, reportId: valid.requestId });
    expect(mockDb.collection).toHaveBeenCalledWith('siteReports');
    expect(mockCollectionRef.doc).toHaveBeenCalledWith(valid.requestId);
    const saved = mockTransaction.set.mock.calls[0][1];
    expect(saved).toMatchObject({ status: 'new', hasScreenshot: false, description: valid.description, environment: valid.environment, flow: 'multi_step' });
    expect(saved.requestId).toBeUndefined();
  });
  test('validates and stores a real screenshot as binary', async () => {
    const res = await request(app).post('/api/site-report').send({ ...valid, screenshot: await jpeg(), screenshotReviewed: true });
    expect(res.status).toBe(200);
    const saved = mockTransaction.set.mock.calls[0][1];
    expect(saved.hasScreenshot).toBe(true);
    expect(Buffer.isBuffer(saved.screenshot.data)).toBe(true);
    expect(await sharp(saved.screenshot.data).metadata()).toMatchObject({ format: 'jpeg', width: 24, height: 16 });
  });
  test('retries do not overwrite an existing report', async () => {
    await request(app).post('/api/site-report').send(valid);
    const saved = mockTransaction.set.mock.calls[0][1];
    mockTransaction.set.mockClear();
    mockTransaction.get.mockResolvedValue(makeDoc(true, { ...saved, status: 'fixed' }));
    const res = await request(app).post('/api/site-report').send(valid);
    expect(res.status).toBe(200);
    expect(mockTransaction.set).not.toHaveBeenCalled();
  });
  test.each([
    { failureType: 'other', description: '' }, { requestId: '../../other' }, { schemaVersion: 3 }, { flow: 'unknown' },
    { description: 'a'.repeat(2001) }, { description: {} },
    { environment: { browser: 'raw UA / personal data', os: 'macOS' } },
    { environment: { browser: 'Chrome 141.0', os: 'unknown' } },
    { screenshot: 'data:image/jpeg;base64,aGVsbG8=', screenshotReviewed: true },
    { screenshot: 'data:image/svg+xml;base64,PHN2Zy8+', screenshotReviewed: true },
    { screenshot: 'data:image/jpeg;base64,' + 'A'.repeat(480000), screenshotReviewed: true },
  ])('rejects invalid enhanced fields: %j', async patch => {
    const res = await request(app).post('/api/site-report').send({ ...valid, ...patch });
    expect(res.status).toBe(400);
    expect(mockTransaction.set).not.toHaveBeenCalled();
  });
  test('requires screenshot review', async () => {
    const res = await request(app).post('/api/site-report').send({ ...valid, screenshot: await jpeg() });
    expect(res.status).toBe(400);
    expect(mockTransaction.set).not.toHaveBeenCalled();
  });
  test('rejects images beyond the dimension limit', async () => {
    const large = await sharp({ create: { width: 1601, height: 1, channels: 3, background: '#fff' } }).jpeg().toBuffer();
    const res = await request(app).post('/api/site-report').send({ ...valid, screenshot: `data:image/jpeg;base64,${large.toString('base64')}`, screenshotReviewed: true });
    expect(res.status).toBe(400);
  });
  test('rejects unknown fields, including nested environment properties', async () => {
    const res = await request(app).post('/api/site-report').send({ ...valid, password: 'do-not-save', environment: { ...valid.environment, userAgent: 'do-not-save' } });
    expect(res.status).toBe(400);
    expect(mockTransaction.set).not.toHaveBeenCalled();
  });
  test('database failures do not acknowledge receipt', async () => {
    mockDb.runTransaction.mockRejectedValueOnce(new Error('database unavailable'));
    const res = await request(app).post('/api/site-report').send(valid);
    expect(res.status).toBe(500);
    expect(res.body.ok).toBeUndefined();
  });
});
