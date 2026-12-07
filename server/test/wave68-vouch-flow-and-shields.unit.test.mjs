// Wave 68: 1-click Vouch This PR ($0) links, embeddable README Gate Shield markdown,
// native /valun vouch workflow generation, and pre-filled /circulate?purpose=vouch_pr callout.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {GATE_CSP, createGateResponse, renderGateClientScript} from '../lib/pilot/gitbills-gate.mjs';
import {ENDORSE_CSP, createCirculateResponse} from '../lib/pilot/endorse.mjs';

const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;

test('Wave 68 /gate renders /valun vouch workflow, README shield snippet, and 1-click Vouch links with zero chain jargon', () => {
  const res = createGateResponse('repo=acme/sdk&payee=alice-dev', {format: 'html', client: 'valun==0.9.24'});
  assert.equal(res.status, 200);
  assert.equal(res.headers['Content-Security-Policy'], GATE_CSP);
  assert.match(res.json.workflow_yaml, /issue_comment:/);
  assert.match(res.json.workflow_yaml, /\/valun vouch/);
  assert.match(res.json.readme_badge_markdown, /badge\/gate\.svg\?decision=pass_clean_pr_passport&score=0&repo=acme%2Fsdk/);
  assert.match(res.json.readme_badge_markdown, /valun\.tech\/gate\?scan=acme%2Fsdk/);
  assert.match(res.body, /README\.md/);
  assert.match(res.body, /\/valun vouch/);
  assert.doesNotMatch(res.body, FORBIDDEN_RE);

  const script = renderGateClientScript();
  assert.match(script, /Vouch This PR \(\$0\)/);
  assert.match(script, /Vouch \(\$0\)/);
  assert.match(script, /Embeddable README\.md \/ CONTRIBUTING\.md Gate Shield/);
  assert.match(script, /Embeddable PR Gate Badge Markdown/);
  assert.ok(!script.includes('innerHTML'), 'gate.js must never use innerHTML');
  assert.doesNotMatch(script, FORBIDDEN_RE);
});

test('Wave 68 /circulate?purpose=vouch_pr pre-fills PR target & lowercased handle with strict CSP and XSS defense', () => {
  const res = createCirculateResponse(null, new URLSearchParams('purpose=vouch_pr&target=huggingface/tokenizers#12&to=ZYPX'), {
    origin: 'https://valun.tech',
  });
  assert.equal(res.status, 200);
  assert.equal(res.headers['Content-Security-Policy'], ENDORSE_CSP);
  assert.match(res.body, /Fast-Track Clean PR/);
  assert.match(res.body, /huggingface\/tokenizers#12/);
  assert.match(res.body, /--to zypx --purpose vouch_pr --target huggingface\/tokenizers#12/);
  assert.match(res.body, /\/valun vouch/);

  // XSS / hostile params are ignored and fall back cleanly
  const bad = createCirculateResponse(null, new URLSearchParams('purpose=vouch_pr&target=<script>alert(1)</script>&to=BAD!'), {
    origin: 'https://valun.tech',
  });
  assert.equal(bad.status, 200);
  assert.ok(!bad.body.includes('<script>'));
  assert.match(bad.body, /--to bob-agent --purpose vouch_pr --target owner\/your-repo#12/);
});
