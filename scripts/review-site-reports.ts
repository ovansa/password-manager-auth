/** Operator-only CLI. Uses existing service-account credentials; no public read API. */
import 'dotenv/config';
import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { db } from '../src/config/firebase';

import { renderSiteReport } from '../src/helpers/siteReportReview';
const [command = 'list', id, argument] = process.argv.slice(2);
const statuses = ['new', 'reproduced', 'fixed', 'closed'];

async function main(): Promise<void> {
  const collection = db.collection('siteReports');
  if (command === 'list') {
    const snapshot = await collection.orderBy('receivedAt', 'desc').limit(50).select('hostname', 'failureType', 'flow', 'status', 'hasScreenshot', 'receivedAt').get();
    console.table(snapshot.docs.map(doc => ({ id: doc.id, ...doc.data(), receivedAt: doc.data().receivedAt?.toDate?.().toISOString() })));
    return;
  }
  if (!id || !/^[a-zA-Z0-9_-]{1,128}$/.test(id)) throw new Error('Provide a valid report ID.');
  const ref = collection.doc(id);
  if (command === 'status') {
    if (!argument || !statuses.includes(argument)) throw new Error(`Choose a status: ${statuses.join(', ')}`);
    await ref.update({ status: argument, reviewedAt: new Date() });
    console.log(`Report ${id}: ${argument}`);
    return;
  }
  if (command !== 'show') throw new Error('Usage: reports list | reports show <id> [output.html] | reports status <id> <status>');
  const snapshot = await ref.get();
  if (!snapshot.exists) throw new Error('Report not found.');
  const report = snapshot.data()!;
  const filename = resolve(argument ?? `site-report-${id}.html`);
  const html = renderSiteReport(id, report);
  await writeFile(filename, html, { mode: 0o600, flag: 'wx' });
  console.log(filename);
}

main().catch(error => { console.error(error.message); process.exitCode = 1; });
