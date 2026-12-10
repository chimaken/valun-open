"""Deterministic boundary & property tests for gh_scout and gh_doctor (#40).

Covers:
- Unicode ASCII-only case-folding boundaries (Turkish İ/ı, Kelvin K, long ſ)
  in README.md badge URLs with 100% Python/JS parity.
- Decoy /badge/repo/...svg strings inside ``` / ~~~ fenced code blocks and
  closed or unclosed <!-- HTML comments.
- MAX_BYTES, MAX_ROWS, pagination truncation (has_more, next_cursor, next,
  total mismatch), and duplicate bill_id / counter_id rejection.
- Symlink & oversized-tree (MAX_FILES, truncated) rejection in gh_scout and
  gh_doctor.
Zero network calls, deterministic execution in < 5s.
"""
from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'python' / 'src'))

from valun import gh
from valun import gh_doctor as doctor
from valun import gh_scout as scout

REPO = 'fitzss/valun-open'
SERVER = 'https://valun.tech'
with (ROOT / 'spec' / 'vectors' / 'wave35-bill-bundle.json').open(encoding='utf-8') as _stream:
    VECTOR = json.load(_stream)


def _check_map(report: dict) -> dict[str, dict]:
    return {c['id']: c for c in report['checks']}


def _baseline(repo: str = REPO, readme: str | None = None) -> dict:
    files = gh.build_repo_init_files(repo, 'vector-issuer')['files']
    files['README.md'] = (
        f'[![GitBills](https://gitbills.com/badge/repo/{repo}.svg)](https://gitbills.com/scan)\n'
        if readme is None else readme
    )
    bill = copy.deepcopy(VECTOR['builds'][0]['bill_view'])
    bill['state'] = 'open'
    counter = copy.deepcopy(VECTOR['builds'][0]['counter_view'])
    counter['stats']['dishonored_presentments'] = 0
    return {
        'repo': repo,
        'server': SERVER,
        'files': files,
        'bills': [bill],
        'counters': [counter],
        'presentments': [],
        'now_ms': VECTOR['now_ms'],
    }


def _no_net(url: str):
    raise AssertionError(f'unexpected network call: {url}')


class GhScoutDoctorBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.gettempdir()) / f'valun-bound-{uuid4().hex}'
        self.tmp_dir.mkdir(mode=0o755)
        self.addCleanup(lambda: shutil.rmtree(self.tmp_dir, ignore_errors=True))

    def test_unicode_case_folding_ascii_only_in_readme_badges(self):
        """Turkish İ/ı, Kelvin K, and long ſ must NOT match ASCII letters in badge URLs."""
        # Uppercase ASCII matches
        opts = _baseline(REPO, f'![Valun](https://valun.tech/badge/repo/{REPO.upper()}.svg)\n')
        rep = doctor.doctor_repository(**opts, request_json=_no_net)
        self.assertEqual(_check_map(rep)['badge']['status'], 'pass')
        self.assertEqual(rep['grade'], 'ready')

        # Non-ASCII case-folding decoys for 'i', 's', 'k'
        s_repo = 'Acme/Skip-Site'
        decoys = [
            f'![Valun](https://valun.tech/badge/repo/Acme/Sk\u0130p-Site.svg)\n',   # Turkish İ
            f'![Valun](https://valun.tech/badge/repo/Acme/Sk\u0131p-Site.svg)\n',   # Turkish ı
            f'![Valun](https://valun.tech/badge/repo/Acme/S\u212aip-Site.svg)\n',   # Kelvin K
            f'![Valun](https://valun.tech/badge/repo/Acme/\u017fkip-Site.svg)\n',   # long ſ
            f'![Valun](https://valun.tech/badge/repo/Acme/Skip-\u017fite.svg)\n',   # long ſ
            f'<img src="https://valun.tech/badge/repo/Acme/S\u212aip-Site.svg" />\n',
            f'<img src="https://valun.tech/badge/repo/Acme/Sk\u0130p-Site.svg" />\n',
        ]
        for readme in decoys:
            with self.subTest(readme=readme):
                o = _baseline(s_repo, readme)
                o['bills'] = []
                rep = doctor.doctor_repository(**o, request_json=_no_net)
                self.assertEqual(_check_map(rep)['badge']['status'], 'fail')

    def test_fenced_code_blocks_and_html_comments_hide_decoy_badges(self):
        """Decoy badges inside ``` / ~~~ fences or closed/unclosed <!-- comments must be ignored."""
        md = f'![Valun](https://valun.tech/badge/repo/{REPO}.svg)'
        img = f'<img src="https://valun.tech/badge/repo/{REPO}.svg">'
        hidden_cases = [
            f'```md\n{md}\n```\n',
            f'~~~\n{md}\n~~~\n',
            f'   ````markdown\n{img}\n   ````\n',
            f'<!-- {md} -->\n',
            f'<!-- unclosed comment hiding {md}\nstill hidden\n',
            f'<!-- unclosed\n{img}\n',
            f'```\nunclosed fence\n{md}\n',
            f'~~~\nunclosed tilde fence\n{img}\n',
        ]
        for readme in hidden_cases:
            with self.subTest(readme=readme[:40]):
                rep = doctor.doctor_repository(**_baseline(REPO, readme), request_json=_no_net)
                self.assertEqual(_check_map(rep)['badge']['status'], 'fail')

        for readme in (
            f'```\ndecoy\n```\n\n{md}\n',
            f'~~~\ndecoy\n~~~\n{img}\n',
            f'<!-- comment -->\n{md}\n',
        ):
            with self.subTest(visible=readme[:40]):
                rep = doctor.doctor_repository(**_baseline(REPO, readme), request_json=_no_net)
                self.assertEqual(_check_map(rep)['badge']['status'], 'pass')

    def test_max_bytes_and_max_rows_and_pagination_truncation(self):
        """MAX_BYTES, MAX_ROWS, has_more, next_cursor, next, and total mismatch fail closed."""
        # 1. File exceeding MAX_BYTES
        o = _baseline()
        o['files']['README.md'] = 'x' * (doctor.MAX_BYTES + 1)
        rep = doctor.doctor_repository(**o, request_json=_no_net)
        self.assertEqual(rep['grade'], 'misconfigured')
        self.assertEqual(_check_map(rep)['repository']['status'], 'fail')

        # 2. Bills exceeding MAX_ROWS
        o = _baseline()
        o['bills'] = [{}] * (doctor.MAX_ROWS + 1)
        rep = doctor.doctor_repository(**o, request_json=_no_net)
        self.assertEqual(_check_map(rep)['bills']['status'], 'fail')
        self.assertEqual(rep['grade'], 'misconfigured')

        # 3. Pagination truncation envelopes across bills, counters, presentments
        for env in (
            {'bills': [], 'has_more': True},
            {'bills': [], 'next_cursor': 'cur_2'},
            {'bills': [], 'next': 'https://valun.tech/next'},
            {'bills': [], 'total': 1},
            {'bills': [], 'total': -1},
        ):
            with self.subTest(bills_env=env):
                o = _baseline()
                o['bills'] = env
                rep = doctor.doctor_repository(**o, request_json=_no_net)
                self.assertEqual(_check_map(rep)['bills']['status'], 'fail')
                self.assertEqual(rep['grade'], 'misconfigured')

        for env_extra in ({'has_more': True}, {'next_cursor': 'c2'}, {'total': 2}):
            with self.subTest(counters_env=env_extra):
                o = _baseline()
                o['counters'] = {'counters': o['counters'], **env_extra}
                rep = doctor.doctor_repository(**o, request_json=_no_net)
                self.assertEqual(_check_map(rep)['counter.signature']['status'], 'fail')
                self.assertEqual(rep['grade'], 'misconfigured')

        for env_extra in ({'has_more': True}, {'next_cursor': 'p2'}, {'total': 5}):
            with self.subTest(presentments_env=env_extra):
                o = _baseline()
                o['presentments'] = {'presentments': [], **env_extra}
                rep = doctor.doctor_repository(**o, request_json=_no_net)
                self.assertEqual(_check_map(rep)['counter.sla']['status'], 'fail')
                self.assertEqual(rep['grade'], 'misconfigured')

    def test_duplicate_bill_id_and_duplicate_counter_id_rejection(self):
        """Duplicate bill_id and duplicate (issuer, counter_id) must be rejected."""
        o = _baseline()
        self.assertEqual(doctor.doctor_repository(**o, request_json=_no_net)['grade'], 'ready')

        dup_bill = _baseline()
        dup_bill['bills'] = [dup_bill['bills'][0], copy.deepcopy(dup_bill['bills'][0])]
        rep_b = doctor.doctor_repository(**dup_bill, request_json=_no_net)
        self.assertEqual(_check_map(rep_b)['bills']['status'], 'fail')
        self.assertEqual(rep_b['grade'], 'misconfigured')

        dup_cnt = _baseline()
        dup_cnt['counters'] = [dup_cnt['counters'][0], copy.deepcopy(dup_cnt['counters'][0])]
        rep_c = doctor.doctor_repository(**dup_cnt, request_json=_no_net)
        self.assertEqual(_check_map(rep_c)['counter.signature']['status'], 'fail')
        self.assertEqual(rep_c['grade'], 'misconfigured')

    def test_symlink_and_oversized_tree_boundaries_in_scout_and_doctor(self):
        """Symlinks (local & mode 120000) and oversized/truncated trees fail closed."""
        real = self.tmp_dir / 'real.py'
        real.write_text('x = 1\n', encoding='utf-8')
        link = self.tmp_dir / 'link.py'
        os.symlink(real, link)
        with self.assertRaises(ValueError) as ctx:
            scout.scout_repository(dir=str(self.tmp_dir))
        self.assertEqual(ctx.exception.code, 'unsafe_path')
        link.unlink()

        doc_dir = self.tmp_dir / 'doc_repo'
        doc_dir.mkdir()
        (doc_dir / 'actual.md').write_text('hi\n', encoding='utf-8')
        os.symlink(doc_dir / 'actual.md', doc_dir / 'README.md')
        rep = doctor.doctor_repository(
            repo=REPO, dir=str(doc_dir), bills=[], counters=[], presentments=[],
            now_ms=VECTOR['now_ms'], request_json=_no_net,
        )
        self.assertEqual(rep['grade'], 'misconfigured')
        self.assertEqual(_check_map(rep)['repository']['status'], 'fail')

        with self.assertRaises(ValueError) as ctx:
            scout.scout_repository(
                repo=REPO,
                fetch_json=lambda _u: {'tree': [{'path': 'a', 'type': 'blob', 'mode': '120000'}], 'truncated': False},
            )
        self.assertEqual(ctx.exception.code, 'unsafe_path')

        with self.assertRaises(ValueError) as ctx:
            scout.scout_repository(repo=REPO, fetch_json=lambda _u: {'tree': [], 'truncated': True})
        self.assertEqual(ctx.exception.code, 'incomplete')

        too_many = [{'path': f'f{i}.py', 'type': 'blob', 'mode': '100644'} for i in range(scout.MAX_FILES + 1)]
        with self.assertRaises(ValueError) as ctx:
            scout.scout_repository(repo=REPO, fetch_json=lambda _u: {'tree': too_many, 'truncated': False})
        self.assertEqual(ctx.exception.code, 'too_many_files')

    def test_cross_runtime_python_js_parity_on_boundary_cases(self):
        """Python doctor_repository and JS doctorRepository emit identical canonical JSON bytes."""
        node = shutil.which('node')
        if not node:
            self.skipTest('node not available')

        cases = [
            _baseline(REPO, f'![Valun](https://valun.tech/badge/repo/{REPO.upper()}.svg)\n'),
            {**_baseline('Acme/Skip-Site', '![Valun](https://valun.tech/badge/repo/Acme/Sk\u0130p-Site.svg)\n'), 'bills': []},
            {**_baseline('Acme/Skip-Site', '![Valun](https://valun.tech/badge/repo/Acme/S\u212aip-Site.svg)\n'), 'bills': []},
            {**_baseline('Acme/Skip-Site', '![Valun](https://valun.tech/badge/repo/Acme/\u017fkip-Site.svg)\n'), 'bills': []},
            _baseline(REPO, f'```\n![Valun](https://valun.tech/badge/repo/{REPO}.svg)\n```\n'),
            _baseline(REPO, f'~~~\n![Valun](https://valun.tech/badge/repo/{REPO}.svg)\n~~~\n'),
            _baseline(REPO, f'<!-- unclosed\n![Valun](https://valun.tech/badge/repo/{REPO}.svg)\n'),
            {**_baseline(), 'bills': {'bills': [], 'has_more': True}},
            {**_baseline(), 'bills': [_baseline()['bills'][0], _baseline()['bills'][0]]},
        ]
        script = (
            "import { readFileSync } from 'node:fs';\n"
            "import { doctorRepository, reportJson } from './js/src/gh_doctor.js';\n"
            "const cases = JSON.parse(readFileSync(0, 'utf8'));\n"
            "const out = [];\n"
            "for (const c of cases) out.push(reportJson(await doctorRepository(c)));\n"
            "process.stdout.write(JSON.stringify(out));\n"
        )
        proc = subprocess.run(
            [node, '--input-type=module', '-e', script],
            input=json.dumps(cases, ensure_ascii=False),
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding='utf-8',
            check=True,
        )
        js_outputs = json.loads(proc.stdout)
        for idx, (c, js_json) in enumerate(zip(cases, js_outputs)):
            py_json = doctor.report_json(doctor.doctor_repository(**c, request_json=_no_net))
            self.assertEqual(py_json, js_json, f'parity mismatch on case {idx}')


if __name__ == '__main__':
    unittest.main()
