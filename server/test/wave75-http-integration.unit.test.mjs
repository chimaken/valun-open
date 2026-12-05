import {test} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import vm from 'node:vm';
import {fileURLToPath} from 'node:url';
import {createHandler} from '../lib/http.mjs';
import {createPilotRoutes} from '../lib/pilot/http.mjs';

const PUBLIC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');

function startServer(handler) {
  return new Promise(resolve => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const {port} = server.address();
      resolve({server, port});
    });
  });
}

function stopServer(server) {
  return new Promise(resolve => server.close(resolve));
}

function req(port, method, reqPath, {host, headers = {}, body = null} = {}) {
  return new Promise((resolve, reject) => {
    const payload = body == null ? null : (Buffer.isBuffer(body) ? body : (typeof body === 'string' ? Buffer.from(body, 'utf8') : Buffer.from(JSON.stringify(body), 'utf8')));
    const h = {...headers};
    if (host) h.Host = host;
    if (payload) {
      if (!h['Content-Type']) h['Content-Type'] = 'application/json';
      h['Content-Length'] = String(payload.length);
    }
    const r = http.request({hostname: '127.0.0.1', port, method, path: reqPath, headers: h}, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch {}
        resolve({status: res.statusCode, headers: res.headers, text, json});
      });
    });
    r.on('error', reject);
    if (payload) r.write(payload);
    r.end();
  });
}

function stubPilot() {
  return {
    s: {participants: {}, deals: {}, bills: {}, counters: {}, bonds: {}, endorsements: {}, tab_vouchers: {}, deep_audit_jobs: {}},
    generation: 1,
    mode: 'off',
    now: () => Date.now(),
    save: () => {},
    byHandle: () => null,
    byPubkey: () => null,
  };
}

function mockGithubFetch() {
  return async (url, init = {}) => {
    const u = String(url);
    const accept = String((init.headers && (init.headers.Accept || init.headers.accept)) || '');
    if (u.includes('/repos/acme/demo/pulls?state=open')) {
      return new Response(JSON.stringify([
        {
          number: 11,
          title: 'fix: guard empty slice',
          user: {login: 'alice-dev', type: 'User'},
          author_association: 'CONTRIBUTOR',
          created_at: '2026-12-05T12:00:00Z',
          updated_at: '2026-12-05T12:05:00Z',
          head: {sha: 'a'.repeat(40)},
          base: {repo: {private: false, default_branch: 'main'}},
        },
      ]), {status: 200, headers: {'content-type': 'application/json'}});
    }
    if (u.includes('/repos/acme/demo/pulls?state=closed')) {
      return new Response(JSON.stringify([]), {status: 200, headers: {'content-type': 'application/json'}});
    }
    if (u.includes('/repos/acme/demo/contents/.github/VOUCHED.td')) {
      return new Response('alice-dev\n', {status: 200, headers: {'content-type': 'text/plain'}});
    }
    if (u.includes('/repos/acme/demo/contents/')) {
      return new Response('not found', {status: 404});
    }
    if (u.includes('/repos/acme/demo/pulls/11') && accept.includes('diff')) {
      const diff = [
        'diff --git a/src/slice.js b/src/slice.js',
        'index 1111111..2222222 100644',
        '--- a/src/slice.js',
        '+++ b/src/slice.js',
        '@@ -1,3 +1,4 @@',
        ' export function head(xs) {',
        '+  if (!xs.length) return null;',
        '   return xs[0];',
        ' }',
        'diff --git a/test/slice.test.js b/test/slice.test.js',
        'index 3333333..4444444 100644',
        '--- a/test/slice.test.js',
        '+++ b/test/slice.test.js',
        '@@ -1,2 +1,3 @@',
        '+assert.equal(head([]), null);',
        ' assert.equal(head([1]), 1);',
        '',
      ].join('\n');
      return new Response(diff, {status: 200, headers: {'content-type': 'text/plain'}});
    }
    if (u.includes('/repos/acme/demo/pulls/11')) {
      return new Response(JSON.stringify({
        number: 11,
        state: 'open',
        title: 'fix: guard empty slice',
        body: 'Adds empty slice guard and unit test.',
        user: {login: 'alice-dev', type: 'User'},
        author_association: 'CONTRIBUTOR',
        created_at: '2026-12-05T12:00:00Z',
        head: {sha: 'a'.repeat(40), ref: 'fix', repo: {full_name: 'alice-dev/demo'}},
        base: {sha: 'b'.repeat(40), ref: 'main', repo: {id: 101, private: false, visibility: 'public', full_name: 'acme/demo', default_branch: 'main'}},
      }), {status: 200, headers: {'content-type': 'application/json'}});
    }
    return new Response('not found', {status: 404});
  };
}

test('Wave 75 HTTP integration: /triage, /triage.js, POST /pilot/v1/gate/triage-repo, /study 349-PR edition, and POST /pilot/v1/gitbills/github-webhook', async () => {
  const webhookSecret = 'whsec_wave75_integration_secret';
  const routes = createPilotRoutes({
    pilot: stubPilot(),
    cfg: {
      pilotRateLimitPerMinute: 10_000,
      pilotTriageRepoLimitPerMinute: 2,
      fetchImpl: mockGithubFetch(),
      githubWebhookOptions: {secret: webhookSecret},
    },
  });
  const {server, port} = await startServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
  try {
    // 1. GET /triage on gitbills.com and valun.tech + ?format=json + /triage.js syntax
    const triageGb = await req(port, 'GET', '/triage?utm_source=hn', {host: 'gitbills.com'});
    assert.equal(triageGb.status, 200);
    assert.match(triageGb.text, /Triage/);
    assert.doesNotMatch(triageGb.text, /Zcash/);

    const triageVt = await req(port, 'GET', '/triage', {host: 'valun.tech'});
    assert.equal(triageVt.status, 200);
    assert.match(triageVt.text, /Zcash/);

    const triageJson = await req(port, 'GET', '/triage?format=json', {host: 'gitbills.com'});
    assert.equal(triageJson.status, 200);
    assert.equal(triageJson.json?.protocol, 'gitbills-triage/1');
    assert.equal(triageJson.headers['access-control-allow-origin'], '*');

    const triageJs = await req(port, 'GET', '/triage.js', {host: 'gitbills.com'});
    assert.equal(triageJs.status, 200);
    assert.doesNotThrow(() => new vm.Script(triageJs.text));

    // 2. OPTIONS & POST /pilot/v1/gate/triage-repo + per-IP rate limit
    const preflight = await req(port, 'OPTIONS', '/pilot/v1/gate/triage-repo', {host: 'gitbills.com'});
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers['access-control-allow-origin'], '*');

    const t1 = await req(port, 'POST', '/pilot/v1/gate/triage-repo', {host: 'gitbills.com', body: {repo: 'acme/demo', limit: 5}});
    assert.equal(t1.status, 200);
    assert.equal(t1.json?.protocol, 'gitbills-triage/1');
    assert.equal(t1.json?.summary?.bucket_counts?.ready_for_review, 1);
    assert.match(t1.json?.markdown_report || '', /acme\/demo/);

    const t2 = await req(port, 'POST', '/pilot/v1/gate/triage-repo', {host: 'gitbills.com', body: {repo: 'acme/demo', limit: 5}});
    assert.equal(t2.status, 200);

    const t3 = await req(port, 'POST', '/pilot/v1/gate/triage-repo', {host: 'gitbills.com', body: {repo: 'acme/demo', limit: 5}});
    assert.equal(t3.status, 429);
    assert.equal(t3.json?.error, 'rate_limited');
    assert.equal(t3.headers['access-control-allow-origin'], '*');

    // 3. GET /study third edition (452 evaluations / 449 distinct PRs / 88 repos; Cohorts 1 and 2: 352 / 349 / 63)
    const studyJson = await req(port, 'GET', '/study?format=json', {host: 'gitbills.com'});
    assert.equal(studyJson.status, 200);
    assert.equal(studyJson.json?.study?.scope?.pr_evaluations, 452);
    assert.equal(studyJson.json?.study?.scope?.distinct_prs, 449);
    assert.equal(studyJson.json?.study?.scope?.distinct_oss_repos, 88);
    assert.deepEqual(studyJson.json?.study?.scope?.tuned_cohorts?.distinct_prs, 349);
    assert.equal(studyJson.json?.study?.cohort3_blind_holdout?.total_prs, 100);

    // 4. POST /pilot/v1/gitbills/github-webhook method check, bad sig, signed ping + replay dedup, signed PR eval
    const whGet = await req(port, 'GET', '/pilot/v1/gitbills/github-webhook', {host: 'gitbills.com'});
    assert.equal(whGet.status, 405);
    assert.equal(whGet.headers['access-control-allow-origin'], undefined);

    const badSig = await req(port, 'POST', '/pilot/v1/gitbills/github-webhook', {
      host: 'gitbills.com',
      headers: {
        'X-GitHub-Event': 'ping',
        'X-GitHub-Delivery': 'deliv-bad-1',
        'X-Hub-Signature-256': 'sha256=' + '0'.repeat(64),
      },
      body: '{"zen":"clean"}',
    });
    assert.equal(badSig.status, 401);
    assert.equal(badSig.json?.error, 'invalid_signature');
    assert.equal(badSig.headers['access-control-allow-origin'], undefined);

    const pingRaw = Buffer.from('{"zen":"deterministic"}', 'utf8');
    const pingSig = 'sha256=' + crypto.createHmac('sha256', webhookSecret).update(pingRaw).digest('hex');
    const ping1 = await req(port, 'POST', '/pilot/v1/gitbills/github-webhook', {
      host: 'gitbills.com',
      headers: {'X-GitHub-Event': 'ping', 'X-GitHub-Delivery': 'deliv-ping-1', 'X-Hub-Signature-256': pingSig},
      body: pingRaw,
    });
    assert.equal(ping1.status, 200);
    assert.equal(ping1.json?.event, 'ping');

    const pingDup = await req(port, 'POST', '/pilot/v1/gitbills/github-webhook', {
      host: 'gitbills.com',
      headers: {'X-GitHub-Event': 'ping', 'X-GitHub-Delivery': 'deliv-ping-1', 'X-Hub-Signature-256': pingSig},
      body: pingRaw,
    });
    assert.equal(pingDup.status, 200);
    assert.equal(pingDup.json?.duplicate_delivery, true);

    const prRaw = Buffer.from(JSON.stringify({
      action: 'opened',
      number: 11,
      repository: {id: 101, full_name: 'acme/demo', private: false, visibility: 'public', default_branch: 'main'},
      pull_request: {
        number: 11,
        state: 'open',
        title: 'fix: guard empty slice',
        body: 'Adds empty slice guard and unit test.',
        user: {login: 'alice-dev', type: 'User'},
        author_association: 'CONTRIBUTOR',
        created_at: '2026-12-05T12:00:00Z',
        head: {sha: 'a'.repeat(40), ref: 'fix', repo: {full_name: 'alice-dev/demo'}},
        base: {sha: 'b'.repeat(40), ref: 'main', repo: {id: 101, private: false, visibility: 'public', full_name: 'acme/demo', default_branch: 'main'}},
      },
      sender: {login: 'alice-dev', type: 'User'},
    }), 'utf8');
    const prSig = 'sha256=' + crypto.createHmac('sha256', webhookSecret).update(prRaw).digest('hex');
    const prRes = await req(port, 'POST', '/pilot/v1/gitbills/github-webhook', {
      host: 'gitbills.com',
      headers: {'X-GitHub-Event': 'pull_request', 'X-GitHub-Delivery': 'deliv-pr-11', 'X-Hub-Signature-256': prSig},
      body: prRaw,
    });
    assert.equal(prRes.status, 200);
    assert.equal(prRes.json?.ok, true);
    assert.equal(prRes.json?.evaluation?.decision ?? prRes.json?.decision, 'pass_vouched_td');
  } finally {
    await stopServer(server);
  }
});

test('Wave 75 HTTP integration: unconfigured github-webhook returns 503 webhook_unconfigured', async () => {
  const routes = createPilotRoutes({pilot: stubPilot(), cfg: {githubWebhookOptions: {secret: undefined}}});
  const {server, port} = await startServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
  try {
    const r = await req(port, 'POST', '/pilot/v1/gitbills/github-webhook', {
      host: 'gitbills.com',
      headers: {'X-GitHub-Event': 'ping', 'X-GitHub-Delivery': 'deliv-unconf-1', 'X-Hub-Signature-256': 'sha256=' + '1'.repeat(64)},
      body: '{}',
    });
    assert.equal(r.status, 503);
    assert.equal(r.json?.error, 'webhook_unconfigured');
  } finally {
    await stopServer(server);
  }
});
