import { renderSiteReport } from '../src/helpers/siteReportReview';

test('review exports escape untrusted report text and cannot run scripts', () => {
  const html = renderSiteReport('report', {
    hostname: '<img src=x onerror=alert(1)>',
    description: '</pre><script>alert(1)</script>',
    status: '<iframe src=https://evil.invalid>',
    payloadHash: 'internal-hash',
  });
  expect(html).not.toContain('<script>');
  expect(html).not.toContain('<iframe');
  expect(html).not.toContain('<img src=x');
  expect(html).toContain('&lt;script&gt;');
  expect(html).toContain("default-src 'none'; img-src data:");
  expect(html).not.toContain('internal-hash');
});

test('review exports do not accept external attachment URLs', () => {
  const html = renderSiteReport('report', {
    hostname: 'example.com', screenshot: { contentType: 'image/jpeg', data: 'https://evil.invalid/tracker' },
  });
  expect(html).not.toContain('evil.invalid');
  expect(html).not.toContain('<img');
});
