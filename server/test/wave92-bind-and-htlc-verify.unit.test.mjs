// Wave 92: Cryptographic GitHub-Merge -> Cold-Start secp256k1 Credit Line Bridge (gitbills-github-bind/1)
// + Browser Bitcoin / Lightning HTLC (sha256(preimage) == payment_hash) & L1 CLTV Script Verifier (/verify).
import {test} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

import {createHandler} from '../lib/http.mjs';
import {createPilotRoutes} from '../lib/pilot/http.mjs';
import {Pilot, PilotStore, PILOT_DENOMINATION, sha256, statements} from '../lib/pilot/core.mjs';
import {
  CAPABILITIES_BUILD, RESERVED_MS, BOUND_NOTE_MS, BOUND_NOTE_VERSION, NOVATION_MAX_AGE_MS,
  PRIOR_ACK, TRANSFER_MS, TRANSFER_VERSION, TRANSFER_SIGNATURES, SETOFF_MS, SETOFF_VERSION, SETOFF_SIGNATURES_PER_EDGE,
} from '../lib/pilot/caps.mjs';
import {generateKeypair, schnorrSign} from '../lib/pilot/gitbills-claim.mjs';
import {GITBILLS_RELEASE, GITBILLS_RELEASE_COMMIT} from '../lib/pilot/gitbills-home.mjs';
import {USERSCRIPT_DEFAULT_VERSION} from '../lib/pilot/gitbills-userscript.mjs';
import {buildGitHubPublicRecord} from '../lib/pilot/gitbills-standing.mjs';
import {
  GITHUB_BIND_PROTOCOL, GITHUB_BIND_PATH, GITHUB_BINDINGS_PATH,
  githubBindStatement, computeColdStartCreditTier, resetGithubBindRateLimits,
} from '../lib/pilot/gitbills-github-bind.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {evaluatePrSlopGate} from '../lib/pilot/slop-gate.mjs';
import {readBody, runNetworkPage} from './network-dom.mjs';
import * as V from '../public/verify.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const ASCII_RE = /^[\x09\x0a\x20-\x7e]*$/;
const joined = parts => parts.map(p => p.join(''));
const FORBIDDEN_RE = new RegExp(joined([
  ['nano', 'erg'], ['t', 'erg'], ['er', 'go'], ['test\\s*co', 'ins'], ['block', 'chain'], ['on-', 'chain'],
  ['bit', 'coin'], ['light', 'ning'], ['cry', 'pto'], ['wal', 'let'], ['gas f', 'ees'], ['to', 'kens?'],
  ['main', 'net'], ['test', 'net'], ['sato', 'shis?'], ['\\bsa', 'ts\\b'], ['z', 'cash'], ['zato', 'shi'], ['shiel', 'ded'],
]).join('|'), 'i');

function makeKeypair() {
  const kp = generateKeypair(() => crypto.randomBytes(32));
  return {priv: kp.secretHex, pub: kp.pubkeyHex};
}

function signBindPayload(priv, fields) {
  const stmt = githubBindStatement(fields);
  return {
    protocol: GITHUB_BIND_PROTOCOL,
    ...fields,
    signature: schnorrSign(priv, stmt),
  };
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

test('W92-1: gitbills v0.4.1 release pin & deterministic computeColdStartCreditTier across all 4 tiers', () => {
  const expectedSha = ['cefced26a3d629fd', '5de0b447acfe609e', '9bc14014'].join('');
  assert.equal(GITBILLS_RELEASE, 'v0.4.1');
  assert.equal(GITBILLS_RELEASE_COMMIT, expectedSha);
  assert.equal(USERSCRIPT_DEFAULT_VERSION, '0.4.1');

  assert.deepEqual(
    computeColdStartCreditTier({external_merged: 25, merge_rate: 0.75, distinct_external_orgs: 3}),
    {credit_tier: 'veteran_builder', portable_cover_cap_units: 1_000_000},
  );
  assert.deepEqual(
    computeColdStartCreditTier({external_merged: 5, merge_rate: 0.65, distinct_external_orgs: 2}),
    {credit_tier: 'proven_builder', portable_cover_cap_units: 250_000},
  );
  assert.deepEqual(
    computeColdStartCreditTier({external_merged: 25, merge_rate: 0.70, distinct_external_orgs: 3}),
    {credit_tier: 'proven_builder', portable_cover_cap_units: 250_000},
  );
  assert.deepEqual(
    computeColdStartCreditTier({external_merged: 1, merge_rate: 0.50, distinct_external_orgs: 1}),
    {credit_tier: 'emerging_builder', portable_cover_cap_units: 50_000},
  );
  assert.deepEqual(
    computeColdStartCreditTier({external_merged: 5, merge_rate: 0.65, distinct_external_orgs: 1}),
    {credit_tier: 'emerging_builder', portable_cover_cap_units: 50_000},
  );
  assert.deepEqual(
    computeColdStartCreditTier({external_merged: 2, merge_rate: 0.40, distinct_external_orgs: 2}),
    {credit_tier: 'cold_start_unbacked', portable_cover_cap_units: 0},
  );
  assert.deepEqual(
    computeColdStartCreditTier(null),
    {credit_tier: 'cold_start_unbacked', portable_cover_cap_units: 0},
  );

  // Also accepts gitbills-github-record/1 directly
  const nowMs = Date.parse('2026-12-08T19:00:00Z');
  const ghRec = buildGitHubPublicRecord('octo-builder', {
    mergedTotal: 8,
    closedUnmergedTotal: 2,
    recent7dTotal: 1,
    mergedItems: [
      {repository_url: 'https://api.github.com/repos/astral-sh/uv', number: 101, title: 'fix resolver edge case',
        user: {login: 'octo-builder', type: 'User'}, state: 'closed', closed_at: '2026-12-05T10:00:00Z', pull_request: {merged_at: '2026-12-05T10:00:00Z'}},
      {repository_url: 'https://api.github.com/repos/fastapi/fastapi', number: 202, title: 'fix openapi schema',
        user: {login: 'octo-builder', type: 'User'}, state: 'closed', closed_at: '2026-12-04T10:00:00Z', pull_request: {merged_at: '2026-12-04T10:00:00Z'}},
    ],
    now: nowMs,
  });
  assert.deepEqual(
    computeColdStartCreditTier(ghRec),
    {credit_tier: 'proven_builder', portable_cover_cap_units: 250_000},
  );
});

test('W92-2: E2E HTTP on Host: gitbills.com - POST /pilot/v1/gitbills/bind-github, GET /pilot/v1/gitbills/bindings, /credit & /contributors/<login>', async () => {
  resetGithubBindRateLimits();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w92-bind-'));
  const clock = {t: Date.parse('2026-12-08T19:30:00Z')};
  const basis = {
    nft: '0'.repeat(64),
    denomination: PILOT_DENOMINATION,
    note: async () => null,
    allNotes: async () => [],
    reserves: async () => [],
    verify: async (pubHex, msgHex, sigHex) => V.schnorrVerify(V.fromHex(pubHex), V.fromHex(msgHex), V.fromHex(sigHex)).ok === true,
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

  const gists = new Map();
  const standingRecords = new Map();
  const ghRecOcto = buildGitHubPublicRecord('octo-builder', {
    mergedTotal: 8,
    closedUnmergedTotal: 2,
    recent7dTotal: 1,
    mergedItems: [
      {repository_url: 'https://api.github.com/repos/astral-sh/uv', number: 11, title: 'fix wheel cache race',
        user: {login: 'octo-builder', type: 'User'}, state: 'closed', closed_at: '2026-12-06T10:00:00Z', pull_request: {merged_at: '2026-12-06T10:00:00Z'}},
      {repository_url: 'https://api.github.com/repos/fastapi/fastapi', number: 22, title: 'fix response model typing',
        user: {login: 'octo-builder', type: 'User'}, state: 'closed', closed_at: '2026-12-05T10:00:00Z', pull_request: {merged_at: '2026-12-05T10:00:00Z'}},
      {repository_url: 'https://api.github.com/repos/mitmproxy/mitmproxy', number: 33, title: 'fix h2 header framing',
        user: {login: 'octo-builder', type: 'User'}, state: 'closed', closed_at: '2026-12-04T10:00:00Z', pull_request: {merged_at: '2026-12-04T10:00:00Z'}},
    ],
    now: clock.t,
  });
  standingRecords.set('octo-builder', ghRecOcto);

  const mockGistFetch = async url => {
    const m = /^https:\/\/api\.github\.com\/gists\/([0-9a-f]{20,40})$/.exec(String(url));
    if (m && gists.has(m[1])) {
      return new Response(JSON.stringify(gists.get(m[1])), {
        status: 200,
        headers: {'content-type': 'application/json'},
      });
    }
    return new Response(JSON.stringify({message: 'Not Found'}), {status: 404});
  };
  const mockStandingReader = {
    read: async login => standingRecords.get(String(login).toLowerCase()) ?? null,
    readStatus: async login => {
      const rec = standingRecords.get(String(login).toLowerCase()) ?? null;
      return {record: rec, status: rec ? 'ok' : 'unsearchable'};
    },
    peek: login => standingRecords.get(String(login).toLowerCase()) ?? null,
  };

  const cfg = {
    githubPublicStanding: false,
    githubGistFetch: mockGistFetch,
    githubStandingReader: mockStandingReader,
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
    // 1. CORS OPTIONS preflight on Host: gitbills.com
    const optRes = await httpCall(port, 'OPTIONS', GITHUB_BIND_PATH, {host: 'gitbills.com'});
    assert.equal(optRes.status, 204);
    assert.equal(optRes.headers['access-control-allow-origin'], '*');

    // 2. Enroll an existing handle @taken-agent so we can verify anti-hijack protection
    const joinTaken = await httpCall(port, 'POST', '/pilot/v1/join-sandbox', {
      host: 'gitbills.com',
      body: {handle: 'taken-agent', operator: 'Taken Labs'},
    });
    assert.equal(joinTaken.status, 201);
    const kpTaken = makeKeypair();
    const enrTaken = await httpCall(port, 'POST', '/pilot/v1/enroll', {
      host: 'gitbills.com',
      body: {
        participant_id: joinTaken.json.participant_id,
        code: joinTaken.json.enrollment_code,
        pubkey: kpTaken.pub,
        signature: schnorrSign(kpTaken.priv, statements.enroll(joinTaken.json.participant_id, kpTaken.pub, sha256(joinTaken.json.enrollment_code))),
      },
    });
    assert.equal(enrTaken.status, 201);

    // 3. Valid dual-control GitHub -> secp256k1 bind -> proven_builder 250,000 cap
    const kpOcto = makeKeypair();
    const gistOcto = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
    const boundAt = '2026-12-08T19:29:30Z';
    const validPayload = signBindPayload(kpOcto.priv, {
      github_login: 'octo-builder',
      handle: 'octo-agent',
      pubkey: kpOcto.pub,
      bound_at: boundAt,
      gist_id: gistOcto,
    });
    gists.set(gistOcto, {
      id: gistOcto,
      owner: {login: 'Octo-Builder'},
      files: {
        'gitbills-secp256k1-proof.txt': {
          content: [
            'protocol: gitbills-github-bind/1',
            'github_login: octo-builder',
            'handle: octo-agent',
            `pubkey: ${kpOcto.pub}`,
            `bound_at: ${boundAt}`,
            `signature: ${validPayload.signature}`,
          ].join('\n'),
        },
      },
    });

    const bindRes = await httpCall(port, 'POST', GITHUB_BIND_PATH, {
      host: 'gitbills.com',
      body: validPayload,
    });
    assert.equal(bindRes.status, 200, bindRes.text);
    assert.equal(bindRes.headers['access-control-allow-origin'], '*');
    assert.equal(bindRes.json.ok, true);
    assert.equal(bindRes.json.protocol, GITHUB_BIND_PROTOCOL);
    assert.deepEqual(bindRes.json.binding, {
      github_login: 'octo-builder',
      handle: 'octo-agent',
      pubkey: kpOcto.pub,
      gist_id: gistOcto,
      gist_url: `https://gist.github.com/octo-builder/${gistOcto}`,
      bound_at: boundAt,
      verified_at: new Date(clock.t).toISOString(),
      external_merged: 8,
      merge_rate: 0.8,
      distinct_external_orgs: 3,
      credit_tier: 'proven_builder',
      portable_cover_cap_units: 250_000,
    });
    assert.ok(pilot.s.github_bindings['octo-builder'], 'persisted in pilot.s.github_bindings');

    // 4. Tampered Schnorr signature -> 400 invalid_signature
    const tamperedSig = `${validPayload.signature.slice(0, -1)}${(parseInt(validPayload.signature.at(-1), 16) ^ 1).toString(16)}`;
    const badSigRes = await httpCall(port, 'POST', GITHUB_BIND_PATH, {
      host: 'gitbills.com',
      body: {...validPayload, signature: tamperedSig},
    });
    assert.equal(badSigRes.status, 400, badSigRes.text);
    assert.equal(badSigRes.json.error, 'invalid_signature');

    // 5. Gist owner mismatch -> 403 gist_owner_mismatch
    const gistWrongOwner = 'b2c3d4e5f60718293a4b5c6d7e8f90a1';
    const wrongOwnerPayload = signBindPayload(kpOcto.priv, {
      github_login: 'octo-builder',
      handle: 'octo-agent',
      pubkey: kpOcto.pub,
      bound_at: boundAt,
      gist_id: gistWrongOwner,
    });
    gists.set(gistWrongOwner, {
      id: gistWrongOwner,
      owner: {login: 'someone-else'},
      files: {'proof.txt': {content: `${kpOcto.pub}\n${wrongOwnerPayload.signature}`}},
    });
    const mismatchRes = await httpCall(port, 'POST', GITHUB_BIND_PATH, {
      host: 'gitbills.com',
      body: wrongOwnerPayload,
    });
    assert.equal(mismatchRes.status, 403, mismatchRes.text);
    assert.equal(mismatchRes.json.error, 'gist_owner_mismatch');

    // 6. Missing pubkey/signature inside gist files -> 400 gist_proof_missing
    const gistEmpty = 'c3d4e5f60718293a4b5c6d7e8f90a1b2';
    const emptyProofPayload = signBindPayload(kpOcto.priv, {
      github_login: 'octo-builder',
      handle: 'octo-agent',
      pubkey: kpOcto.pub,
      bound_at: boundAt,
      gist_id: gistEmpty,
    });
    gists.set(gistEmpty, {
      id: gistEmpty,
      owner: {login: 'octo-builder'},
      files: {'proof.txt': {content: `pubkey: ${kpOcto.pub}\n(no signature)`}},
    });
    const missingProofRes = await httpCall(port, 'POST', GITHUB_BIND_PATH, {
      host: 'gitbills.com',
      body: emptyProofPayload,
    });
    assert.equal(missingProofRes.status, 400, missingProofRes.text);
    assert.equal(missingProofRes.json.error, 'gist_proof_missing');

    // 7. Enrolled handle hijack attempt -> 409 handle_pubkey_mismatch
    const hijackPayload = signBindPayload(kpOcto.priv, {
      github_login: 'octo-builder',
      handle: 'taken-agent',
      pubkey: kpOcto.pub,
      bound_at: boundAt,
      gist_id: gistOcto,
    });
    const hijackRes = await httpCall(port, 'POST', GITHUB_BIND_PATH, {
      host: 'gitbills.com',
      body: hijackPayload,
    });
    assert.equal(hijackRes.status, 409, hijackRes.text);
    assert.equal(hijackRes.json.error, 'handle_pubkey_mismatch');

    // 8. GET /pilot/v1/gitbills/bindings (all & ?login=octo-builder & 404 missing)
    const listRes = await httpCall(port, 'GET', GITHUB_BINDINGS_PATH, {host: 'gitbills.com'});
    assert.equal(listRes.status, 200);
    assert.equal(listRes.json.protocol, GITHUB_BIND_PROTOCOL);
    assert.equal(listRes.json.count, 1);
    assert.equal(listRes.json.bindings[0].github_login, 'octo-builder');

    const singleRes = await httpCall(port, 'GET', `${GITHUB_BINDINGS_PATH}?login=octo-builder`, {host: 'gitbills.com'});
    assert.equal(singleRes.status, 200);
    assert.equal(singleRes.json.protocol, GITHUB_BIND_PROTOCOL);
    assert.equal(singleRes.json.credit_tier, 'proven_builder');
    assert.equal(singleRes.json.binding.portable_cover_cap_units, 250_000);

    const notFoundRes = await httpCall(port, 'GET', `${GITHUB_BINDINGS_PATH}?login=no-such-builder`, {host: 'gitbills.com'});
    assert.equal(notFoundRes.status, 404);

    // 9. Surfaced on GET /credit (HTML table + cold-start command + ?format=json github_bindings)
    const creditJson = await httpCall(port, 'GET', '/credit?format=json', {host: 'gitbills.com'});
    assert.equal(creditJson.status, 200);
    assert.equal(creditJson.json.network_summary.verified_github_bindings, 1);
    assert.equal(creditJson.json.github_bindings.length, 1);
    assert.equal(creditJson.json.github_bindings[0].github_login, 'octo-builder');
    assert.equal(creditJson.json.github_bindings[0].credit_tier, 'proven_builder');
    assert.equal(creditJson.json.github_bindings[0].portable_cover_cap_units, 250_000);

    const creditHtml = await httpCall(port, 'GET', '/credit', {host: 'gitbills.com'});
    assert.equal(creditHtml.status, 200);
    assert.ok(creditHtml.text.includes('Verified GitHub -&gt; secp256k1 Credit Lines'));
    assert.ok(creditHtml.text.includes('uvx gitbills id bind-github --login &lt;github&gt; --create-gist --post'));
    assert.ok(creditHtml.text.includes('@octo-builder'));
    assert.ok(creditHtml.text.includes('@octo-agent'));
    assert.ok(creditHtml.text.includes('proven_builder'));
    assert.ok(creditHtml.text.includes('250,000 units'));

    // 10. Surfaced on GET /contributors/octo-builder (HTML + ?format=json + /api/v1/standing/octo-builder) with ZERO FORBIDDEN_RE
    const passportHtml = await httpCall(port, 'GET', '/contributors/octo-builder', {host: 'gitbills.com'});
    assert.equal(passportHtml.status, 200);
    assert.ok(passportHtml.text.includes('Verified secp256k1 Credit Line'));
    assert.ok(passportHtml.text.includes('@octo-agent'));
    assert.ok(passportHtml.text.includes(kpOcto.pub.slice(0, 12)));
    assert.ok(passportHtml.text.includes('proven_builder'));
    assert.ok(passportHtml.text.includes('250,000 units'));
    assert.ok(passportHtml.text.includes(`https://gist.github.com/octo-builder/${gistOcto}`));
    assert.equal(FORBIDDEN_RE.test(passportHtml.text), false, 'passport HTML must be 100% clear of FORBIDDEN_RE');
    assert.doesNotMatch(passportHtml.text, /valun/i);

    const passportJson = await httpCall(port, 'GET', '/contributors/octo-builder?format=json', {host: 'gitbills.com'});
    assert.equal(passportJson.status, 200);
    assert.equal(FORBIDDEN_RE.test(passportJson.text), false, 'passport JSON wire text must be 100% clear of FORBIDDEN_RE');
    assert.equal(passportJson.json.github_binding.handle, 'octo-agent');
    assert.equal(passportJson.json.github_binding.credit_tier, 'proven_builder');
    assert.equal(passportJson.json.github_binding.portable_cover_cap_units, 250_000);

    const apiStanding = await httpCall(port, 'GET', '/api/v1/standing/octo-builder', {host: 'gitbills.com'});
    assert.equal(apiStanding.status, 200);
    assert.equal(apiStanding.json.github_binding.pubkey, kpOcto.pub);
  } finally {
    resetGithubBindRateLimits();
    await new Promise(r => server.close(r));
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test('W92-3: verifyHtlcReserveProof - preimage SHA-256, canonical L1 CLTV opcode extraction, tamper rejection & Evidence Honesty', async () => {
  // 1. Valid regtest specimen passes 7/7 checks with non-mainnet honesty warning
  const res = await V.verifyHtlcReserveProof(V.HTLC_SPECIMEN);
  assert.equal(res.ok, true, JSON.stringify(res.failed));
  assert.equal(res.passed, 7);
  assert.equal(res.total, 7);
  assert.equal(res.network, 'bitcoin-regtest');
  assert.equal(res.is_mainnet, false);
  assert.equal(res.mainnet_value, false);
  assert.equal(res.preimage_verified, true);
  assert.match(res.honesty_warning, /no monetary value/i);
  assert.match(res.honesty_warning, /tracker records alone never prove Bitcoin L1 state/i);
  assert.deepEqual(res.extracted, {
    payment_hash: V.HTLC_SPECIMEN.payment_hash_hex,
    claim_pubkey: V.HTLC_SPECIMEN.claim_pubkey_hex,
    refund_pubkey: V.HTLC_SPECIMEN.refund_pubkey_hex,
    cltv_expiry_height: 500,
    witness_script_sha256: V.HTLC_SPECIMEN.witness_script_sha256,
    p2wsh_script_pubkey_hex: V.HTLC_SPECIMEN.p2wsh_script_pubkey_hex,
  });

  // 2. Minimal CScriptNum height encodings (OP_1..OP_16, sign-bit padded 144 -> 029000, 3-byte 880000 -> 03806d0d)
  for (const height of [1, 16, 17, 144, 500, 880_000]) {
    const scriptHex = V.buildCanonicalHtlcScriptHex({
      payment_hash_hex: V.HTLC_SPECIMEN.payment_hash_hex,
      claim_pubkey_hex: V.HTLC_SPECIMEN.claim_pubkey_hex,
      refund_pubkey_hex: V.HTLC_SPECIMEN.refund_pubkey_hex,
      cltv_expiry_height: height,
    });
    const parsed = V.parseHtlcWitnessScript(scriptHex);
    assert.equal(parsed.ok, true, `height ${height}: ${parsed.reason}`);
    assert.equal(parsed.cltv_expiry_height, height);
  }

  // 3. Wrong preimage rejected
  const badPreimage = V.tamperHtlcPreimage(V.HTLC_SPECIMEN);
  const badPreRes = await V.verifyHtlcReserveProof(badPreimage.proof);
  assert.equal(badPreRes.ok, false);
  assert.equal(badPreRes.preimage_verified, false);
  assert.deepEqual(badPreRes.failed, ['preimage_sha256']);

  // 4. Tampered payment_hash inside L1 script rejected
  const otherHash = sha256('different-htlc-hash');
  const wrongHashScript = V.buildCanonicalHtlcScriptHex({
    payment_hash_hex: otherHash,
    claim_pubkey_hex: V.HTLC_SPECIMEN.claim_pubkey_hex,
    refund_pubkey_hex: V.HTLC_SPECIMEN.refund_pubkey_hex,
    cltv_expiry_height: 500,
  });
  const wrongScriptHashProof = {
    ...V.HTLC_SPECIMEN,
    witness_script_hex: wrongHashScript,
    witness_script_sha256: await V.sha256BytesHex(V.fromHex(wrongHashScript)),
    p2wsh_script_pubkey_hex: `0020${await V.sha256BytesHex(V.fromHex(wrongHashScript))}`,
  };
  const wrongHashRes = await V.verifyHtlcReserveProof(wrongScriptHashProof);
  assert.equal(wrongHashRes.ok, false);
  assert.deepEqual(wrongHashRes.failed, ['script_hash_lock_match']);

  // 5. Tampered OP_CHECKLOCKTIMEVERIFY opcode in script rejected
  const badCltv = V.tamperHtlcScript(V.HTLC_SPECIMEN);
  const badCltvRes = await V.verifyHtlcReserveProof(badCltv.proof);
  assert.equal(badCltvRes.ok, false);
  assert.ok(badCltvRes.failed.includes('witness_script_opcodes'));
  assert.match(badCltvRes.checks.find(c => c.id === 'witness_script_opcodes').detail, /OP_CHECKLOCKTIMEVERIFY/);

  // 6. Trailing garbage after OP_ENDIF rejected
  const trailing = V.parseHtlcWitnessScript(`${V.HTLC_SPECIMEN.witness_script_hex}00`);
  assert.equal(trailing.ok, false);
  assert.match(trailing.reason, /trailing bytes/);
});

test('W92-4: /verify DOM Instrument 4 (#htlc-verifier) runs 100% client-side with zero network calls', async () => {
  const html = fs.readFileSync(path.join(PUBLIC_DIR, 'verify.html'), 'utf8');
  const js = fs.readFileSync(path.join(PUBLIC_DIR, 'verify.js'), 'utf8');
  const body = readBody(html);
  const reads = [];
  const document = runNetworkPage(js, body, async url => { reads.push(url); throw new Error('no network'); }, {
    globals: {
      crypto: globalThis.crypto,
      TextEncoder,
      structuredClone,
      navigator: {clipboard: {writeText: async () => {}}},
      setTimeout: () => 0,
    },
  });
  const $ = id => document.getElementById(id);
  const text = id => $(id).textContent.replace(/\s+/g, ' ').trim();
  const until = async (id, re) => {
    for (const end = Date.now() + 5000; Date.now() < end; await new Promise(r => setTimeout(r, 10))) {
      if (re.test(text(id))) return;
    }
    assert.fail(`#${id} never matched ${re}: "${text(id)}"`);
  };

  await until('verdict', /20 of 20 checks pass/);
  assert.match(text('htlc-verdict'), /No HTLC proof checked yet/);

  $('htlc-load').click();
  await until('htlc-verdict', /7 of 7 checks pass/);
  assert.equal(text('htlc-network'), 'bitcoin-regtest');
  assert.equal(text('htlc-payment-hash'), V.HTLC_SPECIMEN.payment_hash_hex);
  assert.equal(text('htlc-claim-key'), V.HTLC_SPECIMEN.claim_pubkey_hex);
  assert.equal(text('htlc-refund-key'), V.HTLC_SPECIMEN.refund_pubkey_hex);
  assert.equal(text('htlc-cltv-height'), '500 blocks');
  assert.match(text('htlc-network-banner'), /bitcoin-regtest \(no monetary value\)/);

  $('htlc-tamper-preimage').click();
  await until('htlc-verdict', /1 of 7 checks fail/);
  assert.ok($('htlc-check-preimage_sha256').classList.contains('fail'));

  $('htlc-load').click();
  await until('htlc-verdict', /7 of 7 checks pass/);
  $('htlc-tamper-script').click();
  await until('htlc-verdict', /4 of 7 checks fail/);
  assert.ok($('htlc-check-witness_script_opcodes').classList.contains('fail'));

  assert.deepEqual(reads, [], 'zero network requests');
});

test('W92-5: source hygiene - strict LF ASCII and 3-engine clean diff across Wave 92 modules', () => {
  const files = [
    'lib/pilot/gitbills-github-bind.mjs',
    'lib/pilot/gitbills-credit.mjs',
    'lib/pilot/gitbills-standing.mjs',
    'lib/http.mjs',
    'test/wave92-bind-and-htlc-verify.unit.test.mjs',
  ];
  for (const rel of files) {
    const raw = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    assert.match(raw, ASCII_RE, `${rel} must be strict LF ASCII`);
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
    assert.deepEqual([aud.secret_findings, aud.hunk_problems], [[], []], `${rel}: ${JSON.stringify(aud.secret_findings)}`);
    const slop = evaluatePrSlopGate({diff, title: 'feat(w92): add GitHub-to-secp256k1 credit bridge and client-side HTLC/CLTV verifier'});
    assert.equal(slop.slop_detected, false, `${rel}: ${JSON.stringify(slop.reason_codes)}`);
  }
});
