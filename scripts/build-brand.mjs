// Builds the VSG brand assets from the geometry below. Run it from the repository root:
//
//   node scripts/build-brand.mjs
//
// Needs Node 22+ and an installed Edge or Chrome (set BROWSER to its path if it is not found).
// Nothing is downloaded. assets/brand/README.md is written by hand.

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const brand = path.join(root, 'assets', 'brand');

const VIOLET = '#7448F6';
const YELLOW = '#FEC312'; // dark backgrounds
const AMBER = '#B87E00'; // light backgrounds, where the yellow is too faint
const WHITE = '#F8F9FB';
const NIGHT = '#0A0E15';

const DARK = { left: VIOLET, right: YELLOW, ink: WHITE };
const LIGHT = { left: VIOLET, right: AMBER, ink: NIGHT };

// ---- mark, on a 430 x 294 grid ---------------------------------------------
// The slanted edges of both chevrons share one slope (6 up for 5 across).
// The yellow chevron runs a few units under the violet one, so no seam shows where they meet.

const MARK_W = 430;
const MARK_H = 294;
const mark = ({ left, right, ink }) =>
  `<path fill="${right}" d="M265 0H355L430 90L260 294H248L209 247.2L340 90Z"/>` +
  `<path fill="${left}" d="M75 0H165L90 90L260 294H170L0 90Z"/>` +
  `<path fill="${ink}" d="M147 98H196L212 112L299 46L212 174Z"/>`;

// ---- small mark for 16 to 32 px, on a 32 x 32 grid -------------------------
// Thinner chevrons set wider apart, so the check can be large enough to see.

const small = ({ left, right, ink }) =>
  `<path fill="${left}" d="M6 2H12L6 16L12 30H6L0 16Z"/>` +
  `<path fill="${right}" d="M20 2H26L32 16L26 30H20L26 16Z"/>` +
  `<path fill="${ink}" d="M8 16H13L14.8 19L19 10H24L16 26H12.6Z"/>`;

// ---- "VSG" as shapes, on a 708 x 215 grid, so no font is needed ------------
// Slanted cuts use the same slope as the chevrons.

const WORD_W = 708;
const WORD_H = 215;
const word = (fill) =>
  `<g fill="${fill}">` +
  '<path d="M0 0H56L125.5 146L195 0H251L145.5 215H105.5Z"/>' +
  '<path d="M317 0H458L424.7 40H329C314 40 306 49 306 60.5C306 72 314 81 329 81H390C430 81 456 110 456 148C456 188 430 215 390 215H234L270.7 171H384C399 171 408 161 408 147.5C408 134 399 124 384 124H317C282 124 257 99 257 62C257 25 282 0 317 0Z"/>' +
  '<path d="M574 0H708L674.7 40H586C547 40 522.5 69 522.5 105.5C522.5 142 547 171 586 171H660V125H572L607 83H708V174L667 215H574C513 215 471 170 471 107.5C471 45 513 0 574 0Z"/>' +
  '</g>';

// ---- layouts ----------------------------------------------------------------

const svg = (viewBox, w, h, body) =>
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${viewBox}" width="${w}" height="${h}" role="img" aria-label="VSG">${body}</svg>\n`;

// The wordmark sits where it does in the approved logo, relative to the mark.
const LOCKUP_W = 451 + WORD_W;
const lockup = (colors) => `${mark(colors)}<g transform="translate(451 31)">${word(colors.ink)}</g>`;

const markSvg = (colors) => svg(`0 0 ${MARK_W} ${MARK_H}`, MARK_W, MARK_H, mark(colors));
const lockupSvg = (colors) => svg(`0 0 ${LOCKUP_W} ${MARK_H}`, LOCKUP_W, MARK_H, lockup(colors));
const smallSvg = svg('0 0 32 32', 32, 32, small(LIGHT));

// The browser tab icon follows the light or dark setting.
const faviconSvg = svg(
  '0 0 32 32',
  32,
  32,
  `<style>.r{fill:${LIGHT.right}}.i{fill:${LIGHT.ink}}@media (prefers-color-scheme:dark){.r{fill:${DARK.right}}.i{fill:${DARK.ink}}}</style>` +
    small({ left: VIOLET, right: 'R', ink: 'I' }).replace('fill="R"', 'class="r"').replace('fill="I"', 'class="i"'),
);

// A PNG cannot follow the setting, so it carries its own dark tile.
const faviconPng = svg(
  '0 0 32 32',
  32,
  32,
  `<rect width="32" height="32" rx="6" fill="${NIGHT}"/><g transform="translate(2 2) scale(0.875)">${small(DARK)}</g>`,
);

// Mark about two thirds of the width: inside both the round and the rounded-square crop.
const avatar = svg(
  '0 0 500 500',
  500,
  500,
  `<rect width="500" height="500" fill="${NIGHT}"/><g transform="translate(250 250) scale(0.78) translate(${-MARK_W / 2} ${-MARK_H / 2})">${mark(DARK)}</g>`,
);

// The composition of the approved logo (1774 x 887), scaled to 1280 x 640.
// The sentence uses the system sans font of the machine that renders it.
const social = svg(
  '0 0 1774 887',
  1280,
  640,
  `<g transform="translate(315 192)">${lockup(DARK)}</g>` +
    `<path fill="${YELLOW}" d="M833 571H957L940 591H816Z"/>` +
    `<text text-rendering="geometricPrecision" x="191" y="688" textLength="1392" lengthAdjust="spacingAndGlyphs" fill="${WHITE}" font-family="'Segoe UI',system-ui,-apple-system,Helvetica,Arial,sans-serif" font-size="56" font-weight="600">Security checks for apps built with AI coding tools.</text>`,
);

// ---- headless browser over the DevTools protocol ---------------------------

const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-brand-'));

function findBrowser() {
  const found = [
    process.env.BROWSER,
    'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    'C:/Program Files/Google/Chrome/Application/chrome.exe',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
  ].find((p) => p && fs.existsSync(p));
  if (!found) throw new Error('No Edge or Chrome found. Set BROWSER to its path.');
  return found;
}

async function startBrowser() {
  const profile = path.join(scratch, 'profile');
  const child = spawn(
    findBrowser(),
    ['--headless=new', '--disable-gpu', '--disable-lcd-antialiasing', '--font-render-hinting=none', '--force-color-profile=srgb', '--no-first-run', '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank'],
    { stdio: 'ignore' },
  );
  const portFile = path.join(profile, 'DevToolsActivePort');
  for (let i = 0; i < 200 && !fs.existsSync(portFile); i++) await new Promise((r) => setTimeout(r, 100));
  const [port] = fs.readFileSync(portFile, 'utf8').split('\n');
  const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const ws = new WebSocket(targets.find((t) => t.type === 'page').webSocketDebuggerUrl);
  await new Promise((r, j) => ((ws.onopen = r), (ws.onerror = j)));
  let id = 0;
  const waiting = new Map();
  ws.onmessage = ({ data }) => {
    const msg = JSON.parse(data);
    waiting.get(msg.id)?.(msg);
    waiting.delete(msg.id);
  };
  const send = (method, params = {}) =>
    new Promise((resolve, reject) => {
      waiting.set(++id, (m) => (m.error ? reject(new Error(m.error.message)) : resolve(m.result)));
      ws.send(JSON.stringify({ id, method, params }));
    });
  return {
    async shot(html, width, height, out, transparent = false) {
      const page = path.join(scratch, 'page.html');
      fs.writeFileSync(page, `<!doctype html><meta charset="utf-8"><style>html,body{margin:0;padding:0}svg,img{display:block}</style>${html}`);
      await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false });
      await send('Emulation.setDefaultBackgroundColorOverride', transparent ? { color: { r: 0, g: 0, b: 0, a: 0 } } : {});
      await send('Page.navigate', { url: `${pathToFileURL(page).href}?${++id}` });
      await send('Runtime.evaluate', {
        expression: `new Promise(r=>{const go=()=>Promise.all([...document.images].map(i=>i.decode())).then(()=>requestAnimationFrame(()=>requestAnimationFrame(r)));document.readyState==='complete'?go():addEventListener('load',go)})`,
        awaitPromise: true,
      });
      const { data } = await send('Page.captureScreenshot', { format: 'png', clip: { x: 0, y: 0, width, height, scale: 1 } });
      fs.writeFileSync(out, Buffer.from(data, 'base64'));
    },
    close() {
      // The browser may drop the connection without answering, so do not wait for a reply alone.
      const gone = new Promise((r) => ((ws.onclose = r), setTimeout(r, 3000)));
      return Promise.race([send('Browser.close').catch(() => {}), gone]).then(() => (ws.close(), child.kill()));
    },
  };
}

// ---- build -----------------------------------------------------------------

fs.mkdirSync(brand, { recursive: true });
const write = (name, content) => fs.writeFileSync(path.join(brand, name), content);
write('vsg-mark.svg', markSvg(LIGHT));
write('vsg-mark-dark.svg', markSvg(DARK));
write('vsg-mark-small.svg', smallSvg);
write('vsg-lockup.svg', lockupSvg(LIGHT));
write('vsg-lockup-dark.svg', lockupSvg(DARK));
write('favicon.svg', faviconSvg);

const browser = await startBrowser();
try {
  await browser.shot(faviconPng, 32, 32, path.join(brand, 'favicon-32.png'), true);
  await browser.shot(avatar, 500, 500, path.join(brand, 'avatar-500.png'));
  // The sentence sits on its own see-through layer, so the browser smooths it in grey and not
  // with screen-dependent colour fringes, which would differ from run to run.
  await browser.shot(`<div style="background:${NIGHT}"><div style="will-change:transform">${social}</div></div>`, 1280, 640, path.join(brand, 'social-preview.png'));
} finally {
  await browser.close();
  await new Promise((r) => setTimeout(r, 500));
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // The browser may still hold its profile folder; it is in the temp directory.
  }
}
console.log('Built the VSG brand assets in assets/brand.');
