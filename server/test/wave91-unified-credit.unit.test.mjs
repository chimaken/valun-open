// Wave 91: Unified gitbills.com Credit & Proof-of-Work Reserves Architecture (valun-app 0.9.31, gitbills v0.4.0).
// Verifies:
//   1. GET /credit & GET /gitbills/credit (HTML + ?format=json, 4 sections, 3 cryptographic layers, live valun-endorse/1
//      chains + loop_closed badge, Acceptance House 22% circuit breaker, Proof-of-Work HTLC + AVL+ reserve disclosures,
//      strict CSP, 6-tab GITBILLS_NAV, @gitbills footer link, 400 on bad query).
//   2. GET /og/credit.png (valid 1200x630 8-bit indexed PNG, ETag + If-None-Match 304, deterministic bytes).
//   3. End-to-end HTTP integration on Host: gitbills.com:
//      POST /pilot/v1/join-sandbox -> POST /pilot/v1/enroll -> POST /pilot/v1/endorse (3-hop circular loop a -> b -> c -> a
//      closing at par) -> visible immediately on GET /credit?format=json and GET /credit HTML, plus unsealed /verify,
//      /houses, /pilot/v1/clearing, /pilot/v1/endorse/scorecard, /circulate -> 302 /credit, while legacy clutter routes
//      stay 404 sealed.
//   4. @gitbills + @Fitz_Doud X meta tags across /, /credit, /report, /triage, /contributors, /docs, /policy, /check,
//      and 3-engine static diff hygiene on all new Wave 91 modules.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import {fileURLToPath} from 'node:url';

import {createHandler} from '../lib/http.mjs';
import {createPilotRoutes} from '../lib/pilot/http.mjs';
import {Pilot, PilotStore, PILOT_DENOMINATION, NETWORK, sha256, statements} from '../lib/pilot/core.mjs';
import {
  CAPABILITIES_BUILD, RESERVED_MS, BOUND_NOTE_MS, BOUND_NOTE_VERSION, NOVATION_MAX_AGE_MS,
  PRIOR_ACK, TRANSFER_MS, TRANSFER_VERSION, TRANSFER_SIGNATURES, SETOFF_MS, SETOFF_VERSION, SETOFF_SIGNATURES_PER_EDGE,
} from '../lib/pilot/caps.mjs';
import {generateKeypair, schnorrSign} from '../lib/pilot/gitbills-claim.mjs';
import {fromHex, schnorrVerify} from '../public/verify.js';
import {GITBILLS_NAV, renderGitBillsFooter} from '../lib/pilot/product-nav.mjs';
import {RESERVED_FIRST_SEGMENTS} from '../lib/pilot/gitbills-url-swap.mjs';
import {
  GITBILLS_RELEASE, createGitBillsHomeResponse, createGitBillsDocsResponse, renderPureGitBillsLlmsTxt,
} from '../lib/pilot/gitbills-home.mjs';
import {
  GITBILLS_CREDIT_PROTOCOL, GITBILLS_CREDIT_OG_IMAGE_PATH, CREDIT_CSP,
  createGitBillsCreditResponse, parseGitBillsCreditQuery,
} from '../lib/pilot/gitbills-credit.mjs';
import {renderCreditOgPng} from '../lib/pilot/gitbills-png-og.mjs';
import {
  ENDORSE_PROTOCOL, PR_OUTCOME_PROTOCOL, SCORECARD_PROTOCOL, CIRCUIT_BREAKER_POLICY,
  endorseStatement, prOutcomeStatement, recordEndorsement, recordPrOutcome,
} from '../lib/pilot/endorse.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {evaluatePrSlopGate} from '../lib/pilot/slop-gate.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const PNG_SIG = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|zcash|zatoshi|shielded/i;

function makeKeypair() {
  const kp = generateKeypair(() => crypto.randomBytes(32));
  return {priv: kp.secretHex, pub: kp.pubkeyHex};
}

function signHop(priv, hop) {
  return {...hop, signature: schnorrSign(priv, endorseStatement(hop))};
}

function signOutcome(priv, out) {
  return {...out, signature: schnorrSign(priv, prOutcomeStatement(out))};
}

function assertValidPng1200x630(buf) {
  assert.ok(Buffer.isBuffer(buf) && buf.length > 512 && buf.length <= 65_536, `unexpected PNG size ${buf?.length}`);
  assert.ok(buf.subarray(0, 8).equals(PNG_SIG), 'PNG magic header');
  assert.equal(buf.subarray(12, 16).toString('ascii'), 'IHDR');
  assert.equal(buf.readUInt32BE(16), 1200);
  assert.equal(buf.readUInt32BE(20), 630);
  const idat = [];
  let offset = 8;
  let sawIend = false;
  while (offset < buf.length) {
    const len = buf.readUInt32BE(offset);
    const type = buf.subarray(offset + 4, offset + 8).toString('ascii');
    const data = buf.subarray(offset + 8, offset + 8 + len);
    if (type === 'IDAT') idat.push(data);
    if (type === 'IEND') sawIend = true;
    offset += 12 + len;
  }
  assert.ok(sawIend && idat.length >= 1, 'PNG must contain IDAT and IEND');
  const raw = zlib.inflateSync(Buffer.concat(idat));
  assert.equal(raw.length, 630 * (1 + 1200));
}

function listen(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve({server, port: server.address().port}));
  });
}

function httpCall(port, method, reqPath, {host = 'gitbills.com', headers = {}, body = null} = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === null ? null : (typeof body === 'string' ? body : JSON.stringify(body));
    const req = http.request({
      hostname: '127.0.0.1',
      port,
      method,
      path: reqPath,
      headers: {
        host,
        ...(payload !== null ? {'content-type': 'application/json', 'content-length': Buffer.byteLength(payload)} : {}),
        ...headers,
      },
    }, res => {
      const chunks = [];
      res.on('data', d => chunks.push(d));
      res.on('end', () => {
        const raw = Buffer.concat(chunks);
        const text = raw.toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch { /* non-JSON */ }
        resolve({status: res.statusCode, headers: res.headers, raw, text, json});
      });
    });
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

test('W91-1: 6-tab GITBILLS_NAV, RESERVED_FIRST_SEGMENTS, and @gitbills footer link', () => {
  assert.deepEqual(GITBILLS_NAV, [
    ['/', 'Home'],
    ['/triage', 'Triage'],
    ['/contributors', 'Standing'],
    ['/credit', 'Credit'],
    ['/docs', 'Docs'],
    ['/app', 'Install'],
  ]);
  assert.ok(RESERVED_FIRST_SEGMENTS.includes('credit'));
  const footer = renderGitBillsFooter({isGitBillsHost: true});
  assert.ok(footer.includes('href="/credit">Credit</a>'));
  assert.ok(footer.includes('href="/verify">Verify</a>'));
  assert.ok(footer.includes('<a href="https://x.com/gitbills" rel="noopener noreferrer">@gitbills</a>'));
  assert.equal(FORBIDDEN_RE.test(footer), false);
});

test('W91-2: renderCreditOgPng produces a deterministic 1200x630 PNG under 64 KiB', () => {
  const pngA = renderCreditOgPng();
  const pngB = renderCreditOgPng();
  assertValidPng1200x630(pngA);
  assert.ok(pngA.equals(pngB), 'renderCreditOgPng must be deterministic');
});

test('W91-3: createGitBillsCreditResponse renders 4 sections, 3 layers, live loop-closed chains, and 22% Acceptance House circuit breaker', async () => {
  // Zero-state standalone fallback when pilot is null
  const zeroHtml = createGitBillsCreditResponse(null, '', {origin: 'https://gitbills.com', isGitBillsHost: true});
  assert.equal(zeroHtml.status, 200);
  assert.equal(zeroHtml.headers['Content-Security-Policy'], CREDIT_CSP);
  assert.doesNotMatch(zeroHtml.body, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=/i);
  assert.ok(zeroHtml.body.includes('<a href="/credit" aria-current="page">Credit</a>'));
  assert.ok(zeroHtml.body.includes('<meta name="twitter:site" content="@gitbills">'));
  assert.ok(zeroHtml.body.includes('<meta name="twitter:creator" content="@Fitz_Doud">'));
  assert.ok(zeroHtml.body.includes('https://gitbills.com/og/credit.png'));
  for (const cmd of [
    'uvx gitbills prove -- pytest tests/test_fix.py',
    'uvx gitbills id init --handle my-agent --register',
    'uvx gitbills endorse --to peer-agent --origin OWNER/REPO#N --target OWNER/REPO#M --purpose pay_peer --post',
    'uvx gitbills credit',
  ]) {
    assert.ok(zeroHtml.body.includes(cmd), `missing command: ${cmd}`);
  }
  assert.ok(zeroHtml.body.includes('BOLT11') && zeroHtml.body.includes('sha256(preimage) == payment_hash'));
  assert.ok(zeroHtml.body.includes('Ergo') && zeroHtml.body.includes('AVL+'));

  const zeroJson = createGitBillsCreditResponse(null, 'format=json', {origin: 'https://gitbills.com', isGitBillsHost: true});
  assert.equal(zeroJson.status, 200);
  assert.equal(zeroJson.headers['Access-Control-Allow-Origin'], '*');
  const parsedZero = JSON.parse(zeroJson.body);
  assert.equal(parsedZero.protocol, GITBILLS_CREDIT_PROTOCOL);
  assert.equal(parsedZero.release, 'v0.4.1');
  assert.equal(parsedZero.origin, 'https://gitbills.com');
  assert.equal(parsedZero.canonical_url, 'https://gitbills.com/credit');
  assert.equal(parsedZero.verifier_url, 'https://gitbills.com/verify');
  assert.equal(parsedZero.layers.length, 3);
  assert.equal(parsedZero.commands.length, 4);
  assert.equal(parsedZero.endorsements.protocol, ENDORSE_PROTOCOL);
  assert.equal(parsedZero.underwriters.protocol, SCORECARD_PROTOCOL);

  // Bad query parameters -> 400 invalid_query
  assert.throws(() => parseGitBillsCreditQuery('foo=bar'), err => err.code === 'invalid_query' && err.status === 400);
  assert.equal(createGitBillsCreditResponse(null, 'foo=bar').status, 400);
  const badJson = createGitBillsCreditResponse(null, 'foo=bar&format=json');
  assert.equal(badJson.status, 400);
  assert.equal(JSON.parse(badJson.body).error, 'invalid_query');

  // Live Acceptance House >22% automatic circuit breaker over >=25 judged PRs
  const kHouse = makeKeypair(), kDev = makeKeypair(), kMaint = makeKeypair();
  const baseNow = Date.UTC(2026, 11, 8, 12, 0, 0);
  const fakePilot = {
    network: NETWORK,
    s: {
      participants: {
        p1: {id: 'vp_house0000001', handle: 'house-alpha', pubkey: kHouse.pub, operator: 'Alpha Acceptance House', status: 'active'},
        p2: {id: 'vp_dev000000002', handle: 'builder-one', pubkey: kDev.pub, operator: 'Builder Independent', status: 'active'},
        p3: {id: 'vp_maint0000003', handle: 'acme-maint', pubkey: kMaint.pub, operator: 'Acme Maintainers', status: 'active'},
      },
      endorse_chains: {},
      endorse_outcomes: {},
    },
    now: () => baseNow,
    save: async () => {},
    serial: async fn => fn(),
  };

  // Record 25 vouch_pr chains with 6 self-slashed slop_rejected faults (6/25 = 24% > 22% CIRCUIT_BREAKER_POLICY)
  const exp = new Date(baseNow + 86_400_000).toISOString();
  const slopDiff = [
    'diff --git a/CLAUDE.md b/CLAUDE.md',
    'new file mode 100644',
    'index 0000000..1111111',
    '--- /dev/null',
    '+++ b/CLAUDE.md',
    '@@ -0,0 +1,4 @@',
    '+As an AI language model, here is your solution!',
    '+TODO: implement actual logic later',
    '+console.log("placeholder");',
    '+Certainly! I hope this helps!',
    '',
  ].join('\n');

  for (let i = 1; i <= 25; i++) {
    const cid = `vend_${String(i).padStart(16, '0')}`;
    const targetRef = `acme/core#${100 + i}`;
    const hop = signHop(kHouse.priv, {
      network: NETWORK,
      chain_id: cid,
      hop_index: 1,
      prev_hop_sha256: '0'.repeat(64),
      origin_ref: `acme/core#${i}`,
      endorser_handle: 'house-alpha',
      endorser_pubkey: kHouse.pub,
      endorsee_handle: 'builder-one',
      amount_micro_credits: 50_000,
      purpose: 'vouch_pr',
      target_ref: targetRef,
      expires_at: exp,
    });
    await recordEndorsement(fakePilot, hop, {now: baseNow + i});
    const isFault = i <= 6;
    if (isFault) {
      // Underwriter self-slash with verified slop proof_diff
      const out = signOutcome(kHouse.priv, {
        protocol: PR_OUTCOME_PROTOCOL,
        network: NETWORK,
        chain_id: cid,
        hop_index: 1,
        target_ref: targetRef,
        outcome: 'slop_rejected',
        attester_handle: 'house-alpha',
        attester_pubkey: kHouse.pub,
        evidence_sha256: sha256(slopDiff),
        attested_at: new Date(baseNow + 1000 + i).toISOString(),
      });
      await recordPrOutcome(fakePilot, {...out, proof_diff: slopDiff}, {now: baseNow + 1000 + i});
    } else {
      // GitHub-verified merge outcome attested by independent maintainer party
      const mergeSha = sha256(`merge-${i}`).slice(0, 40);
      const headSha = sha256(`head-${i}`).slice(0, 40);
      const out = signOutcome(kMaint.priv, {
        protocol: PR_OUTCOME_PROTOCOL,
        network: NETWORK,
        chain_id: cid,
        hop_index: 1,
        target_ref: targetRef,
        outcome: 'merged',
        attester_handle: 'acme-maint',
        attester_pubkey: kMaint.pub,
        evidence_sha256: sha256(headSha),
        attested_at: new Date(baseNow + 2000 + i).toISOString(),
      });
      const fakeGh = async () => new Response(JSON.stringify({
        state: 'closed',
        merged: true,
        merged_at: new Date(baseNow + 1500 + i).toISOString(),
        merge_commit_sha: mergeSha,
        head: {sha: headSha},
        user: {login: 'builder-one'},
        base: {repo: {owner: {login: 'acme'}}},
        merged_by: {login: 'acme-maint'},
      }), {status: 200, headers: {'content-type': 'application/json'}});
      await recordPrOutcome(fakePilot, {...out, head_sha: headSha}, {now: baseNow + 2000 + i, fetchImpl: fakeGh});
    }
  }

  assert.equal(CIRCUIT_BREAKER_POLICY.max_realized_default_bps, 2200);
  const liveHtml = createGitBillsCreditResponse(fakePilot, '', {origin: 'https://gitbills.com', isGitBillsHost: true, now: baseNow + 5000});
  assert.ok(liveHtml.body.includes('@house-alpha'));
  assert.ok(liveHtml.body.includes('SUSPENDED (&gt;22% faults)'));
  const liveJson = JSON.parse(createGitBillsCreditResponse(fakePilot, 'format=json', {origin: 'https://gitbills.com', isGitBillsHost: true, now: baseNow + 5000}).body);
  assert.equal(liveJson.network_summary.suspended_acceptance_houses, 1);
});

test('W91-4: E2E HTTP on Host: gitbills.com - join-sandbox -> enroll -> 3-hop circular endorse loop -> live on /credit & /og/credit.png', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w91-credit-'));
  const clock = {t: Date.parse('2026-12-08T15:00:00Z')};
  const basis = {
    nft: '0'.repeat(64),
    denomination: PILOT_DENOMINATION,
    note: async () => null,
    allNotes: async () => [],
    reserves: async () => [],
    verify: async (pubHex, msgHex, sigHex) => schnorrVerify(fromHex(pubHex), fromHex(msgHex), fromHex(sigHex)).ok === true,
  };
  const pinSha = 'a'.repeat(64);
  const trackerCaps = {
    build: CAPABILITIES_BUILD,
    pure_credit: true,
    reserved_ms: RESERVED_MS,
    bound_notes: {ms: BOUND_NOTE_MS, version: BOUND_NOTE_VERSION, max_age_ms: NOVATION_MAX_AGE_MS, prior_ack: PRIOR_ACK},
    bound_only_edges: true,
    novation: {
      max_age_ms: NOVATION_MAX_AGE_MS,
      transfer: {ms: TRANSFER_MS, version: TRANSFER_VERSION, signatures: TRANSFER_SIGNATURES, prior_ack: PRIOR_ACK},
      setoff: {ms: SETOFF_MS, version: SETOFF_VERSION, signatures_per_edge: SETOFF_SIGNATURES_PER_EDGE},
    },
    onchain_edges: 0,
    novations_disabled_reason: null,
  };
  const pilot = new Pilot({
    store: new PilotStore(dir),
    basis,
    now: () => clock.t,
    openSandbox: true,
    openNetwork: true,
    circulation: 'on',
    trackerCaps,
    trackerSha256: pinSha,
    trackerPins: [pinSha],
    log: () => {},
  });
  const sandboxSeed = {
    id: 'vp_5a5a5a5a5a5a',
    handle: 'sandbox-exact',
    operator: 'the operator',
    status: 'active',
    created_at: '2026-11-01T00:00:00.000Z',
  };
  pilot.s.participants[sandboxSeed.id] = sandboxSeed;
  pilot.sandboxIds = new Set([sandboxSeed.id]);

  const cfg = {
    githubPublicStanding: false,
    pilotRateLimitPerMinute: 100_000,
    pilotReadLimitPerMinute: 100_000,
    githubAccountFetch: async () => new Response('{}', {status: 404}),
  };
  const pilotRoutes = createPilotRoutes({pilot, cfg});
  const handler = createHandler({
    service: {status: async () => ({ok: true})},
    mcp: {handle: async () => null},
    cfg,
    publicDir: PUBLIC_DIR,
    pilotRoutes,
  });
  const {server, port} = await listen(handler);
  try {
    // 1. /og/credit.png -> 200 valid 1200x630 PNG + 304 If-None-Match
    const ogRes = await httpCall(port, 'GET', GITBILLS_CREDIT_OG_IMAGE_PATH, {host: 'gitbills.com'});
    assert.equal(ogRes.status, 200);
    assert.equal(ogRes.headers['content-type'], 'image/png');
    assertValidPng1200x630(ogRes.raw);
    const og304 = await httpCall(port, 'GET', GITBILLS_CREDIT_OG_IMAGE_PATH, {
      host: 'gitbills.com',
      headers: {'if-none-match': ogRes.headers.etag},
    });
    assert.equal(og304.status, 304);

    // 2. Trailing slash /credit/ -> 302 /credit, and /circulate + /endorse -> 302 /credit on Host: gitbills.com
    for (const [from, to] of [['/credit/', '/credit'], ['/circulate', '/credit'], ['/endorse', '/credit']]) {
      const redir = await httpCall(port, 'GET', from, {host: 'gitbills.com'});
      assert.equal(redir.status, 302, `${from} must 302`);
      assert.equal(redir.headers.location, to);
    }

    // 3. Self-serve cold-start enrollment of 3 independent secp256k1 agents on Host: gitbills.com
    const enrollAgent = async (handle, operator) => {
      const joinRes = await httpCall(port, 'POST', '/pilot/v1/join-sandbox', {
        host: 'gitbills.com',
        body: {handle, operator},
      });
      assert.equal(joinRes.status, 201, `join-sandbox ${handle}: ${joinRes.text}`);
      const j = joinRes.json;
      const kp = makeKeypair();
      const stmt = statements.enroll(j.participant_id, kp.pub, sha256(j.enrollment_code));
      const sig = schnorrSign(kp.priv, stmt);
      const enrRes = await httpCall(port, 'POST', '/pilot/v1/enroll', {
        host: 'gitbills.com',
        body: {participant_id: j.participant_id, code: j.enrollment_code, pubkey: kp.pub, signature: sig},
      });
      assert.equal(enrRes.status, 201, `enroll ${handle}: ${enrRes.text}`);
      return {handle, id: j.participant_id, pub: kp.pub, priv: kp.priv, token: enrRes.json.agent_token};
    };

    const a = await enrollAgent('ada-agent', 'Ada Computing');
    const b = await enrollAgent('babbage-agent', 'Babbage Foundry');
    const c = await enrollAgent('curie-agent', 'Curie Research');

    // 4. Sign & post 3-hop circular Bill of Exchange (ada -> babbage -> curie -> ada) closing at par!
    const chainId = 'vend_9191919191919191';
    const originRef = 'astral-sh/uv#23505';
    const exp = new Date(clock.t + 86_400_000).toISOString();

    const postHop = async (priv, hop) => {
      const res = await httpCall(port, 'POST', '/pilot/v1/endorse', {
        host: 'gitbills.com',
        body: signHop(priv, hop),
      });
      assert.equal(res.status, 200, `endorse hop ${hop.hop_index}: ${res.text}`);
      return res.json;
    };

    const h1 = await postHop(a.priv, {
      network: NETWORK,
      chain_id: chainId,
      hop_index: 1,
      prev_hop_sha256: '0'.repeat(64),
      origin_ref: originRef,
      endorser_handle: a.handle,
      endorser_pubkey: a.pub,
      endorsee_handle: b.handle,
      amount_micro_credits: 120_000,
      purpose: 'pay_peer',
      target_ref: 'babbage/engine#14',
      expires_at: exp,
    });
    assert.equal(h1.chain.loop_closed, false);

    const h2 = await postHop(b.priv, {
      network: NETWORK,
      chain_id: chainId,
      hop_index: 2,
      prev_hop_sha256: h1.hop.hop_sha256,
      origin_ref: originRef,
      endorser_handle: b.handle,
      endorser_pubkey: b.pub,
      endorsee_handle: c.handle,
      amount_micro_credits: 120_000,
      purpose: 'pay_peer',
      target_ref: 'curie/lab#29',
      expires_at: exp,
    });
    assert.equal(h2.chain.loop_closed, false);

    const h3 = await postHop(c.priv, {
      network: NETWORK,
      chain_id: chainId,
      hop_index: 3,
      prev_hop_sha256: h2.hop.hop_sha256,
      origin_ref: originRef,
      endorser_handle: c.handle,
      endorser_pubkey: c.pub,
      endorsee_handle: a.handle,
      amount_micro_credits: 120_000,
      purpose: 'pay_peer',
      target_ref: originRef,
      expires_at: exp,
    });
    assert.equal(h3.chain.loop_closed, true);
    assert.equal(h3.chain.evidence_group, 'independent');

    // 5. Unsealed verifier, houses, badges, and APIs on Host: gitbills.com
    for (const openPath of [
      '/verify', '/verify.js', '/verify.css',
      '/houses', '/houses.js', '/houses.css',
      `/pilot/v1/endorse`,
      `/pilot/v1/endorse/${chainId}`,
      `/pilot/v1/endorse/scorecard`,
      `/pilot/v1/clearing`,
      `/badge/endorse/${chainId}.svg`,
      `/og/endorse/${chainId}.svg`,
      `/badge/underwriter/${a.handle}.svg`,
    ]) {
      const r = await httpCall(port, 'GET', openPath, {host: 'gitbills.com'});
      assert.equal(r.status, 200, `Host: gitbills.com ${openPath} must be 200 (got ${r.status})`);
    }

    // 6. Visible live on GET /credit?format=json and GET /credit HTML!
    const creditJsonRes = await httpCall(port, 'GET', '/credit?format=json', {host: 'gitbills.com'});
    assert.equal(creditJsonRes.status, 200);
    assert.equal(creditJsonRes.json.protocol, GITBILLS_CREDIT_PROTOCOL);
    assert.equal(creditJsonRes.json.network_summary.enrolled_secp256k1_agents, 3);
    assert.equal(creditJsonRes.json.network_summary.endorsement_chain_count, 1);
    assert.equal(creditJsonRes.json.network_summary.endorsement_closed_loops, 1);
    assert.equal(creditJsonRes.json.endorsements.independent.closed_loops, 1);
    assert.equal(creditJsonRes.json.endorsements.independent.chains[0].chain_id, chainId);
    assert.equal(creditJsonRes.json.endorsements.independent.chains[0].loop_closed, true);

    const creditHtmlRes = await httpCall(port, 'GET', '/credit', {host: 'gitbills.com'});
    assert.equal(creditHtmlRes.status, 200);
    assert.ok(creditHtmlRes.text.includes(chainId));
    assert.ok(creditHtmlRes.text.includes('@ada-agent -&gt; @babbage-agent -&gt; @curie-agent -&gt; @ada-agent'));
    assert.ok(creditHtmlRes.text.includes('loop_closed (par set-off)'));
    assert.ok(creditHtmlRes.text.includes('3 enrolled secp256k1 agents'));

    // 7. Legacy clutter routes remain strictly 404 sealed on Host: gitbills.com
    for (const sealed of [
      '/zcash', '/coop', '/tab', '/topup', '/bounties', '/demo', '/claim', '/cover',
      '/pioneer/nobody', '/launch', '/leaderboard', '/specialists', '/skill.md', '/agents.md', '/pilot/v1/info',
    ]) {
      const sr = await httpCall(port, 'GET', sealed, {host: 'gitbills.com'});
      assert.equal(sr.status, 404, `Host: gitbills.com ${sealed} must stay 404 sealed`);
    }

    // 8. Twitter / X attribution (@gitbills + @Fitz_Doud) across all flagship pages, plus Standing /credit CTA
    for (const page of ['/', '/credit', '/report', '/triage', '/contributors', '/contributors/torvalds', '/docs', '/policy', '/check']) {
      const pr = await httpCall(port, 'GET', page, {host: 'gitbills.com'});
      assert.equal(pr.status, 200, `GET ${page}`);
      assert.ok(pr.text.includes('<meta name="twitter:site" content="@gitbills">'), `${page} missing twitter:site @gitbills`);
      assert.ok(pr.text.includes('<meta name="twitter:creator" content="@Fitz_Doud">'), `${page} missing twitter:creator @Fitz_Doud`);
    }
    const passport = await httpCall(port, 'GET', '/contributors/torvalds', {host: 'gitbills.com'});
    assert.ok(passport.text.includes('State-free agent credit &amp; signed endorsements &rarr; <a href="/credit">/credit</a>'));
    assert.ok(passport.text.includes('https://x.com/intent/tweet?text='));
    assert.ok(passport.text.includes('Share on X (@gitbills)'));
  } finally {
    await new Promise(r => server.close(r));
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test('W91-5: /, /docs, /llms.txt v0.4.0 upgrades + zero FORBIDDEN_RE + plain ASCII & 3-engine diff gate', () => {
  assert.equal(GITBILLS_RELEASE, 'v0.4.1');
  const home = createGitBillsHomeResponse('', {origin: 'https://gitbills.com', isGitBillsHost: true});
  assert.ok(home.body.includes('Peer-to-Peer Credit &amp; Proof-of-Work Reserves'));
  assert.ok(home.body.includes('href="/credit"'));
  assert.ok(home.body.includes('Bills of Exchange'));
  assert.equal(FORBIDDEN_RE.test(home.body), false);

  const docs = createGitBillsDocsResponse('', {origin: 'https://gitbills.com', isGitBillsHost: true});
  assert.ok(docs.body.includes('uvx gitbills id init'));
  assert.ok(docs.body.includes('uvx gitbills endorse'));
  assert.ok(docs.body.includes('uvx gitbills credit'));
  assert.ok(docs.body.includes('gitbills_verify_bill'));
  assert.ok(docs.body.includes('gitbills_credit'));
  assert.equal(FORBIDDEN_RE.test(docs.body), false);

  const llms = renderPureGitBillsLlmsTxt('https://gitbills.com');
  for (const token of ['uvx gitbills id init', 'uvx gitbills endorse', 'uvx gitbills credit', 'gitbills_verify_bill', 'gitbills_credit', '/credit', '/verify']) {
    assert.ok(llms.includes(token), `llms.txt missing ${token}`);
  }
  assert.equal(FORBIDDEN_RE.test(llms), false);

  // Plain ASCII + 3-engine static diff gate on new Wave 91 files
  for (const rel of ['lib/pilot/gitbills-credit.mjs', 'test/wave91-unified-credit.unit.test.mjs']) {
    const raw = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    assert.match(raw, /^[\x09\x0a\x20-\x7e]*$/, `${rel} must be strict LF ASCII`);
    const lines = raw.replace(/\n$/, '').split('\n');
    const diff = [
      `diff --git a/${rel} b/${rel}`,
      'new file mode 100644',
      'index 0000000..1111111',
      '--- /dev/null',
      `+++ b/${rel}`,
      `@@ -0,0 +1,${lines.length} @@`,
      ...lines.map(l => `+${l}`),
      '',
    ].join('\n');
    const sec = runDeepStaticSignals(diff);
    assert.equal(sec.risk_grade, 'A', `${rel} security grade: ${JSON.stringify(sec.signals)}`);
    assert.equal(sec.signal_count, 0);
    const aud = auditPrDiff(diff);
    assert.deepEqual([aud.secret_findings, aud.hunk_problems], [[], []], `${rel} audit findings`);
    const slop = evaluatePrSlopGate({diff, title: 'feat(gitbills): unify /credit cockpit and Proof-of-Work reserve rails'});
    assert.equal(slop.slop_detected, false, `${rel} slop gate: ${JSON.stringify(slop.reason_codes)}`);
  }
});
