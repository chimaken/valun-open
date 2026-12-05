#!/usr/bin/env node
// Builds public/gitbills-og.png and public/gitbills-gate-og.png (1200x630 Open Graph / X cards)
// in the dark observatory style using self-hosted Jost + JetBrains Mono fonts from public/fonts
// and asynchronous headless Chrome CDP over WebSocket (no HTTP server, zero external network).
//
//   node scripts/build-gitbills-og.mjs [--browser <chrome-or-edge-path>]
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const arg = name => { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : null; };

const BROWSERS = [
  process.env.CHROME,
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
].filter(Boolean);
const browser = arg('--browser') ?? BROWSERS.find(b => fs.existsSync(b));
if (!browser) {
  console.error('no Chrome or Edge binary found; pass --browser <path>');
  process.exit(2);
}

const fontDataUrl = file => `data:font/woff2;base64,${fs.readFileSync(path.join(root, 'public', 'fonts', file)).toString('base64')}`;
const jostUrl = fontDataUrl('jost-latin.woff2');
const monoUrl = fontDataUrl('jetbrains-mono-latin-400.woff2');

const baseCss = `
  @font-face {
    font-family: "Jost";
    font-style: normal;
    font-weight: 100 900;
    src: url("${jostUrl}") format("woff2");
  }
  @font-face {
    font-family: "JetBrains Mono";
    font-style: normal;
    font-weight: 400;
    src: url("${monoUrl}") format("woff2");
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body {
    width: 1200px;
    height: 630px;
    overflow: hidden;
    background: #050608;
    color: #eef0f4;
    font-family: "Jost", system-ui, sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  .canvas {
    position: relative;
    width: 1200px;
    height: 630px;
    padding: 52px 64px 42px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    background:
      radial-gradient(circle at 80% 42%, rgba(61, 220, 151, 0.085) 0%, rgba(242, 180, 90, 0.045) 30%, rgba(5, 6, 8, 0) 64%),
      linear-gradient(to right, rgba(31, 35, 44, 0.42) 1px, transparent 1px),
      linear-gradient(to bottom, rgba(31, 35, 44, 0.42) 1px, transparent 1px),
      #050608;
    background-size: 100% 100%, 40px 40px, 40px 40px, 100% 100%;
    background-position: 0 0, 20px 15px, 20px 15px, 0 0;
  }
  .vignette {
    position: absolute;
    inset: 0;
    pointer-events: none;
    background: radial-gradient(112% 96% at 50% 50%, rgba(5, 6, 8, 0) 54%, rgba(5, 6, 8, 0.8) 100%);
  }
  .main {
    position: relative;
    z-index: 2;
    display: grid;
    grid-template-columns: 604px 436px;
    gap: 32px;
    align-items: center;
    flex: 1;
  }
  .left { display: flex; flex-direction: column; justify-content: center; }
  .kicker-row { display: inline-flex; align-items: center; gap: 12px; margin-bottom: 24px; }
  .kicker-row svg { width: 24px; height: 24px; display: block; flex: none; }
  .eyebrow {
    font-family: "JetBrains Mono", monospace;
    font-size: 12.5px;
    letter-spacing: 0.13em;
    text-transform: uppercase;
    color: #9aa0ab;
  }
  h1 {
    font-weight: 300;
    font-size: 54px;
    line-height: 1.09;
    letter-spacing: -0.015em;
    margin-bottom: 22px;
  }
  h1 .h1a { display: block; color: #eef0f4; }
  h1 .h1b { display: block; color: #3ddc97; margin-top: 4px; }
  .sub {
    font-weight: 340;
    font-size: 19.5px;
    line-height: 1.48;
    color: #a6adb9;
    max-width: 560px;
  }
  .sub strong { color: #eef0f4; font-weight: 450; }
  .panel {
    background: rgba(10, 12, 16, 0.92);
    border: 1px solid #242a36;
    border-radius: 10px;
    padding: 22px 24px;
    box-shadow: 0 18px 48px rgba(0, 0, 0, 0.58);
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  .panel-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding-bottom: 12px;
    border-bottom: 1px solid #1f232c;
    font-family: "JetBrains Mono", monospace;
    font-size: 11.5px;
    color: #9aa0ab;
    letter-spacing: 0.05em;
  }
  .panel-bar .live { color: #3ddc97; }
  .row {
    background: #0d1118;
    border: 1px solid #1f2532;
    border-radius: 8px;
    padding: 13px 15px;
    display: flex;
    flex-direction: column;
    gap: 5px;
  }
  .row.red { border-left: 3px solid #f87171; }
  .row.amber { border-left: 3px solid #f2b45a; }
  .row.green { border-left: 3px solid #3ddc97; }
  .row-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-family: "JetBrains Mono", monospace;
    font-size: 12px;
  }
  .tag {
    padding: 2px 8px;
    border-radius: 4px;
    font-size: 10.5px;
    letter-spacing: 0.06em;
    font-weight: 600;
  }
  .tag.red { background: rgba(248, 113, 113, 0.16); color: #fca5a5; }
  .tag.amber { background: rgba(242, 180, 90, 0.16); color: #f2b45a; }
  .tag.green { background: rgba(61, 220, 151, 0.16); color: #3ddc97; }
  .row-title { font-size: 15px; color: #eef0f4; font-weight: 450; }
  .row-meta { font-family: "JetBrains Mono", monospace; font-size: 11.5px; color: #8c94a3; }
  .footer {
    position: relative;
    z-index: 2;
    padding-top: 16px;
    border-top: 1px solid #1f232c;
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .domain {
    font-family: "JetBrains Mono", monospace;
    font-size: 15.5px;
    letter-spacing: 0.04em;
    color: #eef0f4;
  }
  .pill {
    display: inline-flex;
    align-items: center;
    gap: 10px;
    padding: 7px 14px;
    background: #0a0c10;
    border: 1px solid #3b4252;
    border-radius: 999px;
    font-family: "JetBrains Mono", monospace;
    font-size: 12.5px;
    letter-spacing: 0.02em;
    color: #dce2ec;
  }
  .pill-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #3ddc97;
    box-shadow: 0 0 8px rgba(61, 220, 151, 0.65);
  }
`;

const markSvg = `<svg viewBox="0 0 100 100" aria-hidden="true">
  <path d="M14 22 L86 22 L50 84 Z" fill="none" stroke="#eef0f4" stroke-width="3" stroke-linejoin="round"/>
  <circle cx="14" cy="22" r="5" fill="#050608" stroke="#eef0f4" stroke-width="2.4"/>
  <circle cx="86" cy="22" r="5" fill="#050608" stroke="#eef0f4" stroke-width="2.4"/>
  <circle cx="50" cy="84" r="5" fill="#050608" stroke="#3ddc97" stroke-width="2.4"/>
</svg>`;

const CARDS = [
  {
    file: path.join('public', 'gitbills-og.png'),
    html: `<!doctype html><html lang="en"><head><meta charset="utf-8"><style>${baseCss}</style></head><body>
      <div class="canvas"><div class="vignette"></div>
        <div class="main">
          <div class="left">
            <div class="kicker-row">${markSvg}<p class="eyebrow">GITBILLS · PR GATE &amp; BEARER BILLS FOR GITHUB</p></div>
            <h1><span class="h1a">Block AI PR slop.</span><span class="h1b">Pay verified reviews.</span></h1>
            <p class="sub">Gate unbonded spam in <strong>&lt;1 ms</strong> with zero checkout, fast-track vouched newcomers at <strong>$0 cash</strong>, and redeem signed bearer bills for 24h multi-model code audits.</p>
          </div>
          <div class="panel">
            <div class="panel-bar"><span>THREE-STEP WORKFLOW</span><span class="live">ZERO CHECKOUT</span></div>
            <div class="row red">
              <div class="row-head"><span>1 · LAYER 1 DIFF GATE</span><span class="tag red">BLOCKED · 0.41ms</span></div>
              <div class="row-title">Deterministic static filter · 0 of 30 merged flagged</div>
              <div class="row-meta">60 real PRs, 20 OSS repos · no LLM calls</div>
            </div>
            <div class="row amber">
              <div class="row-head"><span>2 · LAYER 2 STANDING</span><span class="tag amber">/valun vouch</span></div>
              <div class="row-title">Commit-pinned peer vouch &amp; scorecards</div>
              <div class="row-meta">Automatic circuit breaker cuts rubber-stampers</div>
            </div>
            <div class="row green">
              <div class="row-head"><span>3 · BEARER BILLS</span><span class="tag green">24h REDEMPTION</span></div>
              <div class="row-title">Signed secp256k1 bills · 2 commands</div>
              <div class="row-meta">Redeem at Standing Counters or HTTP 402 audits</div>
            </div>
          </div>
        </div>
        <div class="footer">
          <span class="domain">gitbills.com</span>
          <span class="pill"><span class="pill-dot"></span>Fork-safe GitHub Action · Pilot compute credits ($0 cash)</span>
        </div>
      </div>
    </body></html>`,
  },
  {
    file: path.join('public', 'gitbills-gate-og.png'),
    html: `<!doctype html><html lang="en"><head><meta charset="utf-8"><style>${baseCss}</style></head><body>
      <div class="canvas"><div class="vignette"></div>
        <div class="main">
          <div class="left">
            <div class="kicker-row">${markSvg}<p class="eyebrow">GITBILLS PR GATE · 60-PR / 20-REPO OSS BENCHMARK</p></div>
            <h1><span class="h1a">Block AI PR slop</span><span class="h1b">in 0.41 ms median.</span></h1>
            <p class="sub"><strong>0 of 30 merged PRs flagged</strong> across 60 real PRs in 20 OSS repos. Scan any public repo queue in one click, or comment <strong>/valun vouch</strong> to fast-track clean newcomers at $0 cash.</p>
          </div>
          <div class="panel">
            <div class="panel-bar"><span>LIVE TWO-LAYER PRE-FLIGHT</span><span class="live">160/160 PARITY</span></div>
            <div class="row red">
              <div class="row-head"><span>crewAI #5951 · CLAUDE.md</span><span class="tag red">REJECT_SLOP · 75/100</span></div>
              <div class="row-title">ai_tool_artifact_only · +13/-0, 0 tests</div>
              <div class="row-meta">Blocked cold · slop can never be vouched past</div>
            </div>
            <div class="row amber">
              <div class="row-head"><span>astral-sh/uv #23505</span><span class="tag amber">CLEAN · NEEDS VOUCH</span></div>
              <div class="row-title">Clean diff (0/100) · outside contributor</div>
              <div class="row-meta">Paused advisory · 1-click Vouch This PR ($0)</div>
            </div>
            <div class="row green">
              <div class="row-head"><span>ACCEPTANCE SCORECARD</span><span class="tag green">CLOSED-LOOP</span></div>
              <div class="row-title">Live merge rate &amp; verified default rate</div>
              <div class="row-meta">Auto circuit breaker halts >22% fault houses</div>
            </div>
          </div>
        </div>
        <div class="footer">
          <span class="domain">gitbills.com/gate</span>
          <span class="pill"><span class="pill-dot"></span>Zero untrusted code execution · Server, JS &amp; Python parity</span>
        </div>
      </div>
    </body></html>`,
  },
];

function cdp(url) {
  const ws = new WebSocket(url);
  const waiting = new Map();
  let seq = 0;
  ws.onmessage = ev => {
    const m = JSON.parse(ev.data);
    if (m.id && waiting.has(m.id)) {
      const {ok, no} = waiting.get(m.id);
      waiting.delete(m.id);
      m.error ? no(new Error(`${m.error.message} (${m.error.code})`)) : ok(m.result);
    }
  };
  return new Promise((ok, no) => {
    ws.onerror = () => no(new Error(`could not connect to CDP WebSocket ${url}`));
    ws.onopen = () => ok({
      send: (method, params = {}) => new Promise((res, rej) => {
        const i = ++seq;
        waiting.set(i, {ok: res, no: rej});
        ws.send(JSON.stringify({id: i, method, params}));
      }),
      close: () => ws.close(),
    });
  });
}

const sleep = ms => new Promise(r => setTimeout(r, ms));
async function until(fn, what, ms = 15000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(80)) {
    if (await fn()) return;
  }
  throw new Error(`timed out waiting for ${what}`);
}

const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-build-og-'));
const chrome = spawn(browser, [
  '--headless=new',
  '--disable-gpu',
  '--no-first-run',
  '--no-default-browser-check',
  '--hide-scrollbars',
  '--force-color-profile=srgb',
  '--remote-debugging-address=127.0.0.1',
  '--remote-debugging-port=0',
  '--remote-allow-origins=*',
  `--user-data-dir=${profile}`,
  'about:blank',
], {stdio: 'ignore'});

try {
  const portFile = path.join(profile, 'DevToolsActivePort');
  await until(() => fs.existsSync(portFile) && fs.readFileSync(portFile, 'utf8').includes('\n'), 'DevToolsActivePort');
  const port = Number(fs.readFileSync(portFile, 'utf8').split('\n')[0]);
  const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const pageTarget = targets.find(t => t.type === 'page');
  if (!pageTarget) throw new Error('no page target exposed by headless browser');
  const client = await cdp(pageTarget.webSocketDebuggerUrl);
  await client.send('Page.enable');
  await client.send('Runtime.enable');
  await client.send('Emulation.setDeviceMetricsOverride', {
    width: 1200,
    height: 630,
    deviceScaleFactor: 1,
    mobile: false,
  });
  const frameTree = await client.send('Page.getFrameTree');
  for (const card of CARDS) {
    await client.send('Page.setDocumentContent', {
      frameId: frameTree.frameTree.frame.id,
      html: card.html,
    });
    await client.send('Runtime.evaluate', {
      expression: 'document.fonts.ready.then(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))))',
      awaitPromise: true,
      returnByValue: true,
    });
    await sleep(120);
    const shot = await client.send('Page.captureScreenshot', {
      format: 'png',
      clip: {x: 0, y: 0, width: 1200, height: 630, scale: 1},
    });
    const buf = Buffer.from(shot.data, 'base64');
    if (buf.readUInt32BE(16) !== 1200 || buf.readUInt32BE(20) !== 630) {
      throw new Error(`unexpected PNG dimensions ${buf.readUInt32BE(16)}x${buf.readUInt32BE(20)}`);
    }
    const outPath = path.resolve(root, card.file);
    fs.mkdirSync(path.dirname(outPath), {recursive: true});
    fs.writeFileSync(outPath, buf);
    console.log(`wrote ${outPath} (${buf.length} bytes, 1200x630)`);
  }
  client.close();
} finally {
  try { chrome.kill(); } catch {}
  await new Promise(r => {
    const t = setTimeout(r, 1500);
    chrome.once('exit', () => { clearTimeout(t); r(); });
  });
  try { fs.rmSync(profile, {recursive: true, force: true, maxRetries: 5, retryDelay: 100}); } catch {}
}
