import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createGateResponse, GATE_CSP} from '../lib/pilot/gitbills-gate.mjs';
import {PRODUCT_NAV} from '../lib/pilot/product-nav.mjs';
import {BOUNDED_MAINNET_PROOFS} from '../lib/pilot/mainnet-proofs.mjs';
import {createCirculateResponse} from '../lib/pilot/endorse.mjs';
import {createMicrotasksResponse, CURATED_VALUN_MICROTASKS} from '../lib/pilot/microtasks.mjs';
import {createBondResponse} from '../lib/pilot/bonds.mjs';
import {createTabResponse} from '../lib/pilot/tab-clearing.mjs';
import {createCoopResponse} from '../lib/pilot/coop.mjs';
import {createZcashResponse} from '../lib/pilot/zcash.mjs';
import {keepCodeWhole} from '../lib/code-words.mjs';
import {LOCAL_EDITS, applyEdits} from '../lib/local-pages.mjs';
import {pageProblems} from './fixtures/local-copyable.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pub = f => fs.readFileSync(path.join(root, 'public', f), 'utf8');
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;
const nav = h => /<nav\b[^>]*>([\s\S]*?)<\/nav>/.exec(h)?.[1] ?? '';
const links = h => [...nav(h).matchAll(/<a\b[^>]*href="([^"]+)"[^>]*>([^<]+)<\/a>/g)].map(m => [m[1], m[2]]);
const current = h => [...nav(h).matchAll(/<a href="([^"]+)" aria-current="page">/g)].map(m => m[1]);
const words = h => (/<body>([\s\S]*)<\/body>/.exec(h)?.[1] ?? h).replace(/<!--[\s\S]*?-->/g, ' ')
  .replace(/<\/?(?:code|a|b|strong|em|span|wbr)\b[^>]*>/g, '').replace(/<[^>]+>/g, ' ')
  .replace(/&amp;/g, '&').replace(/&#39;/g, "'").replace(/\s+/g, ' ');

test('Wave 69 /gate: Valun chrome on valun.tech, GitBills elsewhere, <1.2ms, 160/160, vouch, zero chain words', () => {
  const v = createGateResponse('', {format: 'html', client: 'valun==0.9.13', valunShell: true});
  assert.equal(v.status, 200); assert.equal(v.headers['Content-Security-Policy'], GATE_CSP);
  assert.match(v.body, /<a class="brand" href="\/">Valun<\/a>/);
  assert.deepEqual(links(v.body), PRODUCT_NAV.map(([h, l]) => [h, l])); assert.deepEqual(current(v.body), ['/gate']);
  assert.doesNotMatch(v.body, /href="\/gitbills\//);
  assert.match(v.body, /<form id="pr-url-form" method="GET" action="\/gate">/); assert.match(v.body, /<script src="\/gate\.js" defer>/);
  for (const [shell, opts] of [['Valun', {valunShell: true}], ['GitBills', {}], ['GitBills', {isGitBillsHost: true, valunShell: true}]]) {
    const r = createGateResponse('repo=acme/sdk&payee=alice-dev', {format: 'html', client: 'valun==0.9.13', ...opts});
    assert.doesNotMatch(r.body, FORBIDDEN_RE, shell);
    assert.match(r.body, new RegExp(`<title>Block AI PR Slop in &lt;1\\.2ms · ${shell} PR Gate</title>`));
    assert.match(r.body, /<h1>Block AI PR Slop in &lt;1\.2ms\./); assert.doesNotMatch(r.body, /50ms/);
    for (const s of ['160/160', '/valun vouch', 'Vouch This PR ($0)', '60 real PRs across 20 OSS repos']) assert.ok(r.body.includes(s), s);
  }
  assert.match(createGateResponse('', {format: 'html'}).body, /<a class="brand" href="\/gitbills">GitBills<\/a>/);
  assert.match(createGateResponse('', {format: 'html', isGitBillsHost: true, valunShell: true}).body, /<a href="\/gate" aria-current="page">PR Gate<\/a>/);
  assert.doesNotMatch(createGateResponse('', {format: 'json'}).body, FORBIDDEN_RE);
});

test('Wave 69 one product nav on /circulate, /tasks, /bond, /tab, /coop, /zcash', () => {
  const pages = {'/circulate': createCirculateResponse(null, '', {tasks: [...CURATED_VALUN_MICROTASKS]}).body,
    '/tasks': createMicrotasksResponse('').body,
    '/bond': createBondResponse(null, 'repo=fitzss/valun-open&maintainer=bob-maint&bond_credits=2', {client: 'valun==0.9.13'}).body,
    '/tab': createTabResponse(null, null).body, '/coop': createCoopResponse(null, null).body, '/zcash': createZcashResponse('').body};
  for (const [route, html] of Object.entries(pages)) {
    assert.deepEqual(links(html), PRODUCT_NAV.map(([h, l]) => [h, l]), route); assert.deepEqual(current(html), [route], route);
  }
});

test('Wave 69 home: /gate in nav and hero; Dec 4 rows say exactly what the proof registry holds', () => {
  const home = pub('home.html'), text = words(home), P = BOUNDED_MAINNET_PROOFS;
  assert.match(home, /<nav aria-label="Main"><ul><li><a href="\/gate">PR Gate<\/a><\/li><li><a href="\/circulate">/);
  const eng = /<ul class="engines" aria-label="Four production engines on Valun">([\s\S]*?)<\/ul>/.exec(home)?.[1] ?? '';
  assert.deepEqual([...eng.matchAll(/<li><a href="([^"]+)">/g)].map(m => m[1]), ['/gate', '/circulate', '/tab', '/bond']);
  assert.match(home, /<caption>Instrument status · December 4, 2026<\/caption>/); assert.doesNotMatch(home, /November 29, 2026/);
  const [e1, e2] = P.ergo_mainnet.proofs, [l1, l2] = P.bitcoin_lightning_mainnet;
  assert.equal(P.evidence_honesty.operator_test_wallets_only, true); assert.equal(P.evidence_honesty.custodial_deposits_accepted, false);
  assert.equal(P.evidence_honesty.independent_external_verification_pending, true);
  assert.equal(e1.independent_explorer_verdict, undefined); assert.equal(e2.independent_explorer_verdict, 'MATCH');
  assert.deepEqual([e1.cumulative_note_nanoerg, e2.cumulative_note_nanoerg], [5_000_000, 6_000_000]);
  assert.deepEqual([[l1.settled_sat, l1.face_sat], [l2.settled_sat, l2.face_sat]], [[1000, 2000], [200, 200]]);
  for (const s of ['two anchors committing 0.005, then 0.006 ERG of notes', "proof #2's digest checked as MATCH on the public explorer",
    '1,000 of 2,000 sat, then 200 of 200 sat paid', 'operator test wallets only', 'no third-party deposits; independent verification pending',
    '0 of 30 merged PRs flagged (0.00% false positives), 0.41 ms median', '160/160 identical gate digests across server, JS & Python',
    '16/16 Phase Z3 golden vectors pass on server, browser JS & Python', 'no Zcash payment recorded yet', '0 observed (E-CIRC-1)'])
    assert.ok(text.includes(s), s);
  assert.doesNotMatch(text, /proof #1[^·]*MATCH/i); assert.doesNotMatch(text, /settle net residuals privately in Zcash Orchard/);
  assert.equal(keepCodeWhole(home), home);
  assert.equal((home.match(/<section\b/g) || []).length, 10); assert.equal((home.match(/<pre>/g) || []).length, 1);
  const O = 'http://127.0.0.1:8080';
  assert.deepEqual(pageProblems(applyEdits('home.html', home, LOCAL_EDITS['home.html'](O)), O), []);
});

test('Wave 69 product copy: released coop commands, shipped tab API, Z3 on /zcash, honest exits, Dec 1 proof, unified gate pointer', () => {
  const coop = createCoopResponse(null, null);
  assert.match(coop.body, /@fitzdoud\/valun@0\.9\.13 coop match --offer codex-blind-audit --want claude-blind-audit/);
  assert.doesNotMatch(coop.body, /Proposed client contract|not been verified in a released client/);
  assert.equal(createCoopResponse(null, null, {format: 'json'}).payload.quickstart.status, 'released_read_only');
  const tab = createTabResponse(null, null).body;
  assert.match(tab, /withValunTab\(handler, \{ payee_handle: &#39;your-handle&#39;/); assert.match(tab, /with_valun_tab\(handler, payer_public_key=/);
  assert.doesNotMatch(tab, /tab\.fetch\(|tab\.get\(url\)|contract preview/);
  const z = createZcashResponse('').body;
  for (const s of ['valun-zcash-verify/3', 'valun-zcash-chain-witness/1', 'trusted_witness_pubkeys', 'reorged_out', 'V01–V16', 'No Zcash payment is recorded'])
    assert.ok(z.includes(s), s);
  const c = createCirculateResponse(null, '', {tasks: [...CURATED_VALUN_MICROTASKS]}).body;
  assert.doesNotMatch(c, /Redeem at Par|settle net residuals via Lightning/); assert.match(c, /operator test wallets only, no third-party deposits/);
  const t = createMicrotasksResponse('').body;
  assert.match(t, /Proof #1 \(Dec 1, 2026\)/); assert.match(t, /15c6a7cd/); assert.match(t, /Independent third-party verification is still pending/);
  assert.match(createBondResponse(null, 'repo=fitzss/valun-open&maintainer=bob-maint&bond_credits=2', {client: 'valun==0.9.13'}).body, /unified <a href="\/gate">PR Gate<\/a>/);
});
