"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.renderSiteReport = renderSiteReport;
const escape = (value) => String(value ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
function renderSiteReport(id, report) {
    const { screenshot, payloadHash: _hash, ...details } = report;
    const image = screenshot?.contentType === 'image/jpeg' && Buffer.isBuffer(screenshot.data)
        ? `<h2>Screenshot</h2><img alt="User-submitted screenshot" src="data:image/jpeg;base64,${screenshot.data.toString('base64')}">` : '';
    // Only escaped text and an internally generated image data URL are rendered.
    // Restrictive CSP and file mode keep this a local, private review artifact.
    return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'"><title>Passa report ${escape(id)}</title><style>body{max-width:1000px;margin:40px auto;padding:0 24px;font:15px/1.6 system-ui;color:#202939}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f7fa;padding:24px;border-radius:12px}img{max-width:100%;border:1px solid #ddd;border-radius:12px}</style></head><body><h1>${escape(report.hostname)}</h1><p>Report ${escape(id)} · ${escape(report.status ?? 'new')}</p><pre>${escape(JSON.stringify(details, (_key, value) => value?.toDate ? value.toDate().toISOString() : value, 2))}</pre>${image}</body></html>`;
}
