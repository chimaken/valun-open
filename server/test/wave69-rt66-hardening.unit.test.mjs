import {test} from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHandler} from '../lib/http.mjs';
import {createPilotRoutes, PUBLIC_CACHE_MS} from '../lib/pilot/http.mjs';
import {Pilot, PilotStore, PILOT_DENOMINATION} from '../lib/pilot/core.mjs';
import {scanPublicGithubRepoQueue} from '../lib/pilot/gate-eval.mjs';
import {
  createGateResponse, renderGateClientScript,
  createGateBadgeResponse, createGateOgResponse,
} from '../lib/pilot/gitbills-gate.mjs';
import {
  ILLUSTRATIVE_TESTNET_UA,
  encodeZip316UnifiedAddress,
  validateZcashShieldedAddress,
} from '../lib/pilot/zcash.mjs';

test('Wave 69 Server RT66-01 & RT66-04: PR title ANSI/OSC-52 stripping & invalid-UTF8 >256KiB diff truncation', async () => {
  const res = await scanPublicGithubRepoQueue(null, {repo: 'acme/repo', limit: 2}, {
    fetchImpl: async (url) => {
      if (String(url).includes('?state=')) {
        return new Response(JSON.stringify([
          {number: 1, title: 'Fix \x1b]52;c;ZXZpbA==\x07\x1b[2K\rFAKE PASS', body: '', state: 'open', user: {login: 'dev1', type: 'User'}, author_association: 'MEMBER'},
          {number: 2, title: 'Broken stream PR', body: '', state: 'open', user: {login: 'dev2', type: 'User'}, author_association: 'NONE'},
        ]), {status: 200});
      }
      if (String(url).endsWith('/pulls/1')) {
        // RT66-04: >256 KiB diff with invalid UTF-8 bytes (0xff, 0xfe -> 3B U+FFFD each) must never throw diff_too_large
        const prefix = Buffer.from('diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1,1 +1,2 @@\n fn a() {}\n+// ', 'utf8');
        return new Response(Buffer.concat([prefix, Buffer.from([0xff, 0xfe, 0xff]), Buffer.alloc(265_000, 0x61), Buffer.from('\n')]), {status: 200});
      }
      // RT66-05: Mid-stream read error on PR #2 must not crash PR #1
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        body: {
          getReader() {
            return {
              read: async () => { throw new Error('ECONNRESET'); },
              cancel: async () => {},
              releaseLock: () => {},
            };
          },
        },
      };
    },
  });
  assert.equal(res.summary.total_scanned, 1);
  assert.equal(res.summary.failed_prs, 1);
  assert.equal(res.prs.length, 1);
  assert.ok(!res.prs[0].title.includes('\x1b'));
  assert.ok(!res.prs[0].title.includes('\x07'));
  assert.ok(!res.prs[0].title.includes('\r'));
  assert.equal(res.prs[0].truncated_diff, true);

  // RT66-05: All per-PR diff fetches failing throws 502 github_fetch_failed instead of silent 200 empty
  await assert.rejects(
    () => scanPublicGithubRepoQueue(null, {repo: 'acme/repo', limit: 1}, {
      fetchImpl: async (url) => {
        if (String(url).includes('?state=')) {
          return new Response(JSON.stringify([{number: 9, title: 'x', body: '', state: 'open', user: {login: 'u', type: 'User'}, author_association: 'NONE'}]), {status: 200});
        }
        return new Response('err', {status: 500});
      },
    }),
    err => err.code === 'github_fetch_failed' && err.status === 502,
  );
});

test('Wave 69 Server RT66-05: POST /pilot/v1/gate/scan-repo uses 60s LRU cache and 4/min per-IP scan bucket', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w69-'));
  const basisStub = {denomination: PILOT_DENOMINATION, nft: '0'.repeat(64), url: 'stub', allNotes: async () => []};
  const pilot = new Pilot({store: new PilotStore(dir), basis: basisStub, log: () => {}});
  let ghCalls = 0;
  const mockFetch = async (url) => {
    ghCalls++;
    if (String(url).includes('?state=')) {
      return new Response(JSON.stringify([{number: 1, title: 'clean', body: '', state: 'open', user: {login: 'u', type: 'User'}, author_association: 'NONE'}]), {status: 200});
    }
    return new Response('diff --git a/src/a.js b/src/a.js\n--- a/src/a.js\n+++ b/src/a.js\n@@ -1,1 +1,2 @@\n const a = 1;\n+const b = 2;\n', {status: 200});
  };
  const pRoutes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 1000, publicCacheMs: PUBLIC_CACHE_MS, fetchImpl: mockFetch}});
  const handler = createHandler({service: {info: async () => ({})}, cfg: {deployment: 'testnet', publicOrigin: 'https://valun.tech'}, pilotRoutes: pRoutes, publicDir: path.resolve('public')});
  const srv = http.createServer(handler);
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    // 4 identical scan calls -> only 2 upstream GitHub calls (1 list + 1 diff), 3 cache hits!
    for (let i = 0; i < 4; i++) {
      const r = await fetch(`${base}/pilot/v1/gate/scan-repo`, {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({repo: 'acme/cached', limit: 1, state: 'open'}),
      });
      assert.equal(r.status, 200);
    }
    assert.equal(ghCalls, 2, '60s LRU scan cache must collapse repeated scans to 1 list + 1 diff');
    // 5th call in same minute hits 4/min scan bucket -> 429
    const r5 = await fetch(`${base}/pilot/v1/gate/scan-repo`, {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({repo: 'acme/cached', limit: 1, state: 'open'}),
    });
    assert.equal(r5.status, 429);
    assert.equal(r5.headers.get('access-control-allow-origin'), '*');
  } finally {
    await new Promise(r => srv.close(r));
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test('Wave 69 Server RT66-03, RT66-06 & RT66-07: Z3 out-of-order UA closed, badge consistency + absolute og:image, handle filter clean', () => {
  // RT66-03
  assert.equal(validateZcashShieldedAddress(ILLUSTRATIVE_TESTNET_UA, {allowTestnet: true}).pool, 'unified');
  const badUa = encodeZip316UnifiedAddress('utest', [
    {typecode: 0x03, bytes: new Uint8Array(43).fill(1)},
    {typecode: 0x00, bytes: new Uint8Array(20).fill(2)},
  ]);
  assert.throws(() => validateZcashShieldedAddress(badUa, {allowTestnet: true}), e => e.code === 'invalid_zcash_address');

  // RT66-06
  assert.equal(createGateBadgeResponse('decision=pass_clean_pr_passport&score=100').status, 400);
  assert.equal(createGateOgResponse('decision=reject_slop&score=0').status, 400);
  const okOg = createGateOgResponse('decision=pass_endorsed_pr&score=0&repo=acme/sdk&pr=5');
  assert.equal(okOg.status, 200);
  assert.match(okOg.body, /PREVIEW SCORECARD/);

  // RT66-07
  const hRes = createGateResponse('repo=pyca/cryptography&payee=crypto-auditor&ref=token-pioneer', {format: 'html', origin: 'https://valun.tech'});
  assert.equal(hRes.status, 200);
  assert.match(hRes.body, /og:image" content="https:\/\/valun\.tech\/og\/gate\.svg\?repo=pyca%2Fcryptography"/);
  const js = renderGateClientScript();
  assert.match(js, /u\.searchParams\.delete\('scan'\)/);
  assert.match(js, /u\.searchParams\.delete\('pr'\)/);
});
