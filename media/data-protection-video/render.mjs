// Usage: node render.mjs <outDir> [fps] [from] [to] [step]
// Serves this folder, opens the page in headless Chromium and saves one JPEG per frame.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
const { chromium } = createRequire(import.meta.url)('playwright');

const root = path.dirname(fileURLToPath(import.meta.url));
const [outDir = 'frames', fpsArg = '30', fromArg, toArg, stepArg = '1'] = process.argv.slice(2);
const fps = +fpsArg;
const types = { '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.woff2': 'font/woff2', '.json': 'application/json' };
const server = http.createServer((req, res) => {
  const p = path.join(root, decodeURIComponent(req.url.split('?')[0]));
  if (!p.startsWith(root) || !fs.existsSync(p) || fs.statSync(p).isDirectory()) { res.writeHead(404); return res.end(); }
  res.writeHead(200, { 'content-type': types[path.extname(p)] || 'application/octet-stream' });
  fs.createReadStream(p).pipe(res);
});
await new Promise(r => server.listen(0, r));
const port = server.address().port;
const browser = await chromium.launch({ args: ['--use-angle=swiftshader', '--enable-unsafe-swiftshader', '--ignore-gpu-blocklist'] });
const page = await browser.newPage({ viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 1 });
page.on('console', m => { if (m.type() === 'error' || m.type() === 'warning') console.error('[page]', m.text()); });
page.on('pageerror', e => console.error('[pageerror]', e.message));
await page.goto(`http://127.0.0.1:${port}/index.html`);
await page.waitForFunction(() => window.READY === true, null, { timeout: 120000 });
const dur = await page.evaluate(() => window.DURATION);
const total = Math.round(dur * fps);
const from = fromArg ? +fromArg : 0, to = toArg ? +toArg : total;
fs.mkdirSync(outDir, { recursive: true });
const t0 = Date.now();
for (let f = from; f < to; f += +stepArg) {
  const file = path.join(outDir, `f${String(f).padStart(5, '0')}.jpg`);
  if (fs.existsSync(file)) continue;
  await page.evaluate(t => window.renderAt(t), f / fps);
  await page.screenshot({ path: file, type: 'jpeg', quality: 93 });
  if (f % 60 === 0) console.log(`frame ${f}/${to}  ${((Date.now() - t0) / 1000).toFixed(0)}s`);
}
await browser.close(); server.close();
