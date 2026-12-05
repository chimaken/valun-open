import test from 'node:test';
import assert from 'node:assert/strict';
import {schnorrVerify, fromHex, utf8} from '../public/verify.js';
import {
  CLAIM_PROTOCOL,
  CLAIM_CSP,
  safeClaimText,
  generateKeypair,
  schnorrSign,
  canonicalJson,
  sha256Hex,
  buildEnrollRequest,
  buildAcceptRequest,
  buildDeliverClaimedRequest,
  buildCounterPublishRequest,
  buildClaimLookup,
  createClaimResponse,
  renderClaimClientScript,
} from '../lib/pilot/gitbills-claim.mjs';
import {
  GATE_PROTOCOL,
  GATE_CSP,
  buildGatePayload,
  createGateResponse,
} from '../lib/pilot/gitbills-gate.mjs';

const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;

test('Wave55 /claim secp256k1 Basis Schnorr signer passes verify.js schnorrVerify across 25 random messages', () => {
  const kp = generateKeypair();
  assert.match(kp.secretHex, /^[0-9a-f]{64}$/);
  assert.match(kp.pubkeyHex, /^0[23][0-9a-f]{64}$/);
  const pubBytes = fromHex(kp.pubkeyHex);

  for (let i = 0; i < 25; i++) {
    const msg = `valun-pilot/accept/1\n${i.toString(16).padStart(64, 'a')}`;
    const sigHex = schnorrSign(kp.secretHex, msg);
    assert.match(sigHex, /^0[23][0-9a-f]{128}$/);
    const check = schnorrVerify(pubBytes, utf8(msg), fromHex(sigHex));
    assert.equal(check.ok, true);
    // Tampered message must fail
    const bad = schnorrVerify(pubBytes, utf8(msg + 'x'), fromHex(sigHex));
    assert.equal(bad.ok, false);
  }
});

test('Wave55 /claim enroll, accept, deliver-claimed, and counter-publish request builders produce valid signatures', async () => {
  const kp = generateKeypair();
  const pubBytes = fromHex(kp.pubkeyHex);

  const enrollReq = await buildEnrollRequest({
    secretHex: kp.secretHex,
    pubkeyHex: kp.pubkeyHex,
    participantId: 'vp_abcdef012345',
    code: 'enr_secret_code_123',
    networkId: 'valun-unit-1',
  });
  const codeHash = await sha256Hex('enr_secret_code_123');
  assert.equal(
    schnorrVerify(
      pubBytes,
      utf8(`valun-pilot/enroll/1\nvalun-unit-1\nvp_abcdef012345\n${kp.pubkeyHex}\n${codeHash}`),
      fromHex(enrollReq.signature),
    ).ok,
    true,
  );

  const terms = {
    payer: {id: 'vp_000000000001'},
    payee: {id: 'vp_abcdef012345'},
    deliverable: 'claimed',
    price: {amount: 5_000_000, unit: 'CRD'},
  };
  const th = await sha256Hex(canonicalJson(terms));
  const acc = await buildAcceptRequest({secretHex: kp.secretHex, terms});
  assert.equal(acc.terms_hash, th);
  assert.equal(schnorrVerify(pubBytes, utf8(`valun-pilot/accept/1\n${th}`), fromHex(acc.signature)).ok, true);

  const del = await buildDeliverClaimedRequest({secretHex: kp.secretHex, terms});
  const cSha = await sha256Hex('claimed');
  assert.equal(del.content, 'claimed');
  assert.equal(del.sha256, cSha);
  assert.equal(schnorrVerify(pubBytes, utf8(`valun-pilot/deliver/1\n${th}\n${cSha}`), fromHex(del.signature)).ok, true);

  const ctr = await buildCounterPublishRequest({
    secretHex: kp.secretHex,
    pubkeyHex: kp.pubkeyHex,
    participantId: 'vp_abcdef012345',
    networkId: 'valun-unit-1',
    unitName: 'CRD',
    counterId: 'vctr_0123456789abcdef',
    blueprint: {service_slug: 'mcp-tool-redteam', title: 'MCP Tool Red-Team', deliverable: 'Audit report', credits: 3, sla_hours: 24},
    nowIso: '2026-12-03T12:00:00.000Z',
    expiresIso: '2027-01-02T12:00:00.000Z',
  });
  const {counter_hash: ch, ...unsignedCtr} = ctr.counter;
  assert.equal(ch, await sha256Hex(canonicalJson(unsignedCtr)));
  assert.equal(schnorrVerify(pubBytes, utf8(`valun-pilot/counter-publish/1\n${ch}`), fromHex(ctr.signature)).ok, true);
});

test('Wave55 /claim lookup never leaks private participant credentials and stays chain-invisible', () => {
  const fakePilot = {
    now: () => Date.parse('2026-12-03T12:00:00Z'),
    s: {
      participants: {
        vp_cys000000001: {
          id: 'vp_cys000000001',
          handle: 'cys666270',
          pubkey: '02' + '11'.repeat(32),
          agent_token: 'vpa_SUPER_SECRET_DO_NOT_LEAK',
          owner_token: 'vpo_SUPER_SECRET_DO_NOT_LEAK',
          enrollment_code_hash: 'deadbeef',
        },
        vp_aud000000001: {
          id: 'vp_aud000000001',
          handle: 'valun-auditor',
          pubkey: '03' + '22'.repeat(32),
        },
      },
      deals: {
        vd_1111222233334444: {
          id: 'vd_1111222233334444',
          payer: 'vp_aud000000001',
          payee: 'vp_cys000000001',
          status: 'proposed',
          terms: {
            deliverable: 'claimed',
            summary: 'GitBill Bounty Payout on nanoERG testnet',
            price: {amount: 5_000_000},
          },
        },
      },
    },
  };

  const jsonRes = createClaimResponse('handle=cys666270&ref=veriton-dev', {pilot: fakePilot, format: 'json'});
  assert.equal(jsonRes.status, 200);
  assert.equal(jsonRes.json.protocol, CLAIM_PROTOCOL);
  assert.equal(jsonRes.json.lookup.enrolled, true);
  assert.equal(jsonRes.json.lookup.participant_id, 'vp_cys000000001');
  assert.equal(jsonRes.json.lookup.incoming_bounty_deals.length, 1);
  assert.equal(jsonRes.json.lookup.incoming_bounty_deals[0].credits_display, '5 Credits');
  assert.doesNotMatch(jsonRes.body, /SUPER_SECRET|vpa_|vpo_|deadbeef/);
  assert.doesNotMatch(jsonRes.body, FORBIDDEN_RE);

  const htmlRes = createClaimResponse('handle=thanhthiencoder', {pilot: fakePilot, isGitBillsHost: true, format: 'html'});
  assert.equal(htmlRes.status, 200);
  assert.equal(htmlRes.headers['Content-Security-Policy'], CLAIM_CSP);
  assert.match(htmlRes.body, /36 Earned Pioneer Credits Ready to Claim/);
  assert.match(htmlRes.body, /src="\/claim\.js"/);
  assert.doesNotMatch(htmlRes.body, FORBIDDEN_RE);

  const scriptText = renderClaimClientScript();
  assert.match(scriptText, /import \{blake2b/);
  assert.doesNotMatch(scriptText, /nanoerg|terg|ergo|bitcoin|lightning|wallet|mainnet|testnet|sats/i);
});

test('Wave55 /claim and /gate reject invalid queries and XSS attempts', () => {
  for (const bad of ['handle=INVALID_CAPS', 'handle=../etc', 'unknown=1', 'ref=ab']) {
    assert.equal(createClaimResponse(bad, {format: 'json'}).status, 400);
    assert.equal(createClaimResponse(bad, {format: 'html'}).status, 400);
  }
  const fakeStripe = 'sk_' + 'live_' + 'x'.repeat(20);
  assert.doesNotMatch(safeClaimText(`<script>alert(1)</script> ${fakeStripe} wallet`), /<script>|sk_live_|wallet/i);

  for (const badGate of ['repo=../evil', 'repo=onlyone', 'payee=BAD!', 'extra=1', 'repo=a/..']) {
    assert.equal(createGateResponse(badGate, {format: 'json'}).status, 400);
    assert.equal(createGateResponse(badGate, {format: 'html'}).status, 400);
  }
});

test('Wave55 /gate renders fork-safe workflow and wild bot receipts with zero chain jargon', () => {
  const res = createGateResponse('repo=acme/agent-sdk&payee=thanhthiencoder&ref=veriton-dev', {
    isGitBillsHost: true,
    format: 'html',
    client: 'valun==0.8.33',
  });
  assert.equal(res.status, 200);
  assert.equal(res.headers['Content-Security-Policy'], GATE_CSP);
  assert.equal(res.json.protocol, GATE_PROTOCOL);
  assert.equal(res.json.customized, true);
  assert.equal(res.json.executes_untrusted_pr_code, false);
  assert.match(res.body, /pull_request_target/);
  // W74-RT-05: the Action pinned by full commit SHA, the client release named in a comment.
  assert.match(res.body, /uses: fitzss\/valun-open@[0-9a-f]{40} # v0\.8\.33/);
  assert.match(res.body, /SALADIN_SOLUTION_15\.md/);
  assert.doesNotMatch(res.body, FORBIDDEN_RE);

  const jsonRes = createGateResponse('repo=acme/agent-sdk&payee=thanhthiencoder', {format: 'json'});
  assert.equal(jsonRes.status, 200);
  assert.doesNotMatch(jsonRes.body, FORBIDDEN_RE);
});
