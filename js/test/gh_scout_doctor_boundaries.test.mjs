import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { buildRepoInitFiles } from '../src/gh.js';
import {
  MAX_BYTES,
  MAX_ROWS,
  doctorRepository,
  reportJson,
} from '../src/gh_doctor.js';
import {
  MAX_FILES,
  scoutRepository,
} from '../src/gh_scout.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const VECTOR = JSON.parse(fs.readFileSync(path.join(ROOT, 'spec/vectors/wave35-bill-bundle.json'), 'utf8'));
const REPO = 'fitzss/valun-open';
const SERVER = 'https://valun.tech';
const clone = (v) => JSON.parse(JSON.stringify(v));

function checkMap(report) {
  return Object.fromEntries(report.checks.map((c) => [c.id, c]));
}

function baseline(repo = REPO, readme = null) {
  const files = {
    ...buildRepoInitFiles(repo, 'vector-issuer').files,
    'README.md': readme ?? `[![GitBills](https://gitbills.com/badge/repo/${repo}.svg)](https://gitbills.com/scan)\n`,
  };
  const bill = clone(VECTOR.builds[0].bill_view);
  bill.state = 'open';
  const counter = clone(VECTOR.builds[0].counter_view);
  counter.stats.dishonored_presentments = 0;
  return {
    repo,
    server: SERVER,
    files,
    bills: [bill],
    counters: [counter],
    presentments: [],
    now_ms: VECTOR.now_ms,
    requestJson: (url) => { throw new Error(`unexpected network call: ${url}`); },
  };
}

test('Unicode Turkish İ/ı, Kelvin K, and long ſ do not match ASCII badge URLs', async () => {
  const upper = await doctorRepository(baseline(REPO, `![Valun](https://valun.tech/badge/repo/${REPO.toUpperCase()}.svg)\n`));
  assert.equal(checkMap(upper).badge.status, 'pass');
  assert.equal(upper.grade, 'ready');

  const sRepo = 'Acme/Skip-Site';
  const decoys = [
    '![Valun](https://valun.tech/badge/repo/Acme/Sk\u0130p-Site.svg)\n',
    '![Valun](https://valun.tech/badge/repo/Acme/Sk\u0131p-Site.svg)\n',
    '![Valun](https://valun.tech/badge/repo/Acme/S\u212aip-Site.svg)\n',
    '![Valun](https://valun.tech/badge/repo/Acme/\u017fkip-Site.svg)\n',
    '![Valun](https://valun.tech/badge/repo/Acme/Skip-\u017fite.svg)\n',
    '<img src="https://valun.tech/badge/repo/Acme/S\u212aip-Site.svg" />\n',
    '<img src="https://valun.tech/badge/repo/Acme/Sk\u0130p-Site.svg" />\n',
  ];
  for (const readme of decoys) {
    const o = baseline(sRepo, readme);
    o.bills = [];
    const rep = await doctorRepository(o);
    assert.equal(checkMap(rep).badge.status, 'fail');
  }
});

test('Fenced code blocks (``` and ~~~) and unclosed <!-- comments hide decoy badges', async () => {
  const md = `![Valun](https://valun.tech/badge/repo/${REPO}.svg)`;
  const img = `<img src="https://valun.tech/badge/repo/${REPO}.svg">`;
  const hidden = [
    `\`\`\`md\n${md}\n\`\`\`\n`,
    `~~~\n${md}\n~~~\n`,
    `   \`\`\`\`\n${img}\n   \`\`\`\`\n`,
    `<!-- ${md} -->\n`,
    `<!-- unclosed comment ${md}\nstill inside\n`,
    `<!-- unclosed\n${img}\n`,
    `\`\`\`\nunclosed fence\n${md}\n`,
    `~~~\nunclosed tilde\n${img}\n`,
  ];
  for (const readme of hidden) {
    const rep = await doctorRepository(baseline(REPO, readme));
    assert.equal(checkMap(rep).badge.status, 'fail');
  }
  assert.equal(checkMap(await doctorRepository(baseline(REPO, `\`\`\`\ndecoy\n\`\`\`\n${md}\n`))).badge.status, 'pass');
  assert.equal(checkMap(await doctorRepository(baseline(REPO, `<!-- c -->\n${img}\n`))).badge.status, 'pass');
});

test('MAX_BYTES, MAX_ROWS, pagination truncation, and duplicate bill_id/counter_id fail closed', async () => {
  // MAX_BYTES exceeded
  const big = baseline();
  big.files['README.md'] = 'x'.repeat(MAX_BYTES + 1);
  const bigRep = await doctorRepository(big);
  assert.equal(bigRep.grade, 'misconfigured');
  assert.equal(checkMap(bigRep).repository.status, 'fail');

  // MAX_ROWS exceeded
  const many = baseline();
  many.bills = new Array(MAX_ROWS + 1).fill({});
  const manyRep = await doctorRepository(many);
  assert.equal(checkMap(manyRep).bills.status, 'fail');
  assert.equal(manyRep.grade, 'misconfigured');

  // Pagination truncation
  for (const env of [
    { bills: [], has_more: true },
    { bills: [], next_cursor: 'cur_2' },
    { bills: [], next: 'https://valun.tech/next' },
    { bills: [], total: 1 },
  ]) {
    const o = baseline();
    o.bills = env;
    const r = await doctorRepository(o);
    assert.equal(checkMap(r).bills.status, 'fail');
    assert.equal(r.grade, 'misconfigured');
  }

  for (const extra of [{ has_more: true }, { next_cursor: 'c2' }, { total: 2 }]) {
    const o = baseline();
    o.counters = { counters: o.counters, ...extra };
    const r = await doctorRepository(o);
    assert.equal(checkMap(r)['counter.signature'].status, 'fail');
    assert.equal(r.grade, 'misconfigured');
  }

  for (const extra of [{ has_more: true }, { next_cursor: 'p2' }, { total: 5 }]) {
    const o = baseline();
    o.presentments = { presentments: [], ...extra };
    const r = await doctorRepository(o);
    assert.equal(checkMap(r)['counter.sla'].status, 'fail');
    assert.equal(r.grade, 'misconfigured');
  }

  // Duplicate bill_id & counter_id
  const dupB = baseline();
  dupB.bills = [dupB.bills[0], clone(dupB.bills[0])];
  const repB = await doctorRepository(dupB);
  assert.equal(checkMap(repB).bills.status, 'fail');
  assert.equal(repB.grade, 'misconfigured');

  const dupC = baseline();
  dupC.counters = [dupC.counters[0], clone(dupC.counters[0])];
  const repC = await doctorRepository(dupC);
  assert.equal(checkMap(repC)['counter.signature'].status, 'fail');
  assert.equal(repC.grade, 'misconfigured');
});

test('Symlink and oversized-tree boundaries in scoutRepository and doctorRepository', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-js-bound-'));
  try {
    const real = path.join(tmp, 'real.py');
    fs.writeFileSync(real, 'x = 1\n');
    const link = path.join(tmp, 'link.py');
    fs.symlinkSync(real, link);
    await assert.rejects(() => scoutRepository({ dir: tmp }), (err) => err.code === 'unsafe_path');
    fs.unlinkSync(link);

    const docDir = path.join(tmp, 'doc');
    fs.mkdirSync(docDir);
    fs.writeFileSync(path.join(docDir, 'actual.md'), 'hi\n');
    fs.symlinkSync(path.join(docDir, 'actual.md'), path.join(docDir, 'README.md'));
    const rep = await doctorRepository({
      repo: REPO, dir: docDir, bills: [], counters: [], presentments: [], now_ms: VECTOR.now_ms,
    });
    assert.equal(rep.grade, 'misconfigured');
    assert.equal(checkMap(rep).repository.status, 'fail');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  const mockFetch = (payload) => async (url) => {
    const res = new Response(JSON.stringify(payload), { status: 200 });
    Object.defineProperty(res, 'url', { value: url });
    return res;
  };
  await assert.rejects(
    () => scoutRepository({
      repo: REPO,
      fetchImpl: mockFetch({ tree: [{ path: 'a', type: 'blob', mode: '120000' }], truncated: false }),
    }),
    (err) => err.code === 'unsafe_path',
  );
  await assert.rejects(
    () => scoutRepository({ repo: REPO, fetchImpl: mockFetch({ tree: [], truncated: true }) }),
    (err) => err.code === 'incomplete',
  );
  const tooMany = Array.from({ length: MAX_FILES + 1 }, (_, i) => ({
    path: `f${i}.py`,
    type: 'blob',
    mode: '100644',
  }));
  await assert.rejects(
    () => scoutRepository({ repo: REPO, fetchImpl: mockFetch({ tree: tooMany, truncated: false }) }),
    (err) => err.code === 'too_many_files',
  );
});

test('Python and JS doctorRepository agree byte-for-byte on Unicode/fence/comment edge cases', async () => {
  const stripFn = (o) => { const { requestJson, ...rest } = o; return rest; };
  const cases = [
    stripFn(baseline(REPO, `![Valun](https://valun.tech/badge/repo/${REPO.toUpperCase()}.svg)\n`)),
    { ...stripFn(baseline('Acme/Skip-Site', '![Valun](https://valun.tech/badge/repo/Acme/Sk\u0130p-Site.svg)\n')), bills: [] },
    { ...stripFn(baseline('Acme/Skip-Site', '![Valun](https://valun.tech/badge/repo/Acme/S\u212aip-Site.svg)\n')), bills: [] },
    { ...stripFn(baseline('Acme/Skip-Site', '![Valun](https://valun.tech/badge/repo/Acme/\u017fkip-Site.svg)\n')), bills: [] },
    stripFn(baseline(REPO, `<!-- unclosed\n![Valun](https://valun.tech/badge/repo/${REPO}.svg)\n`)),
  ];
  const pyCode = [
    'import json, sys',
    `sys.path.insert(0, ${JSON.stringify(path.join(ROOT, 'python', 'src'))})`,
    'from valun.gh_doctor import doctor_repository, report_json',
    'def _no_net(*_a, **_k):',
    '    raise AssertionError("unexpected network call in offline parity test")',
    'cases = json.loads(sys.stdin.buffer.read().decode("utf-8"))',
    'out = [report_json(doctor_repository(**c, request_json=_no_net)) for c in cases]',
    'sys.stdout.buffer.write(json.dumps(out, ensure_ascii=False).encode("utf-8"))',
  ].join('\n');
  const pyBin = process.platform === 'win32' ? 'python' : 'python3';
  const pyEnv = { ...process.env, PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8' };
  let pyOut;
  try {
    pyOut = JSON.parse(execFileSync(pyBin, ['-B', '-c', pyCode], {
      input: JSON.stringify(cases),
      encoding: 'utf8',
      env: pyEnv,
      timeout: 30_000,
    }));
  } catch (err) {
    if (err && err.code === 'ENOENT') return;
    throw err;
  }
  for (let i = 0; i < cases.length; i += 1) {
    const jsJson = reportJson(await doctorRepository(cases[i]));
    assert.equal(jsJson, pyOut[i]);
  }
});
