import io
import json
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest import mock

from valun import cli as vcli
from valun import gate as vgate
from valun import zcash as vz


class _FakeResponse:
    def __init__(self, body: bytes):
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, n=-1):
        return self._body if n < 0 else self._body[:n]


class Wave69Rt66HardeningTests(unittest.TestCase):
    def test_rt66_01_and_02_gate_scan_strips_ansi_osc52_caps_1mib_and_fail_on_slop(self):
        payload = json.dumps({
            'repo': 'acme/sdk',
            'summary': {'total_scanned': 1, 'slop_flagged': 1, 'clean_diffs': 0, 'external_prs': 1},
            'prs': [{
                'pr_number': 42,
                'slop_detected': True,
                'pass': False,
                'slop_score': 90,
                'author': 'bot\x1b[31m',
                'title': 'Fix \x1b]52;c;ZXZpbA==\x07\x1b[2K\rFAKE PASS',
                'slop_reasons': ['ai_scratch\x1b[32m'],
            }],
            'shareable_url': 'https://valun.tech/gate?scan=acme%2Fsdk',
        }).encode('utf-8')

        class _FakeOpener:
            def open(self, req, timeout=None):
                return _FakeResponse(payload)

        buf = io.StringIO()
        with mock.patch('urllib.request.build_opener', return_value=_FakeOpener()):
            with redirect_stdout(buf):
                rc = vcli.main(['gate', 'scan', '--repo', 'acme/sdk', '--fail-on-slop'])
        self.assertEqual(rc, 1)
        out = buf.getvalue()
        self.assertNotIn('\x1b', out)
        self.assertNotIn('\x07', out)
        self.assertNotIn('\r', out)

        # >1 MiB response refused
        class _HugeOpener:
            def open(self, req, timeout=None):
                return _FakeResponse(b'x' * 1_048_600)

        err = io.StringIO()
        with mock.patch('urllib.request.build_opener', return_value=_HugeOpener()):
            with redirect_stderr(err):
                rc_big = vcli.main(['gate', 'scan', '--repo', 'acme/sdk'])
        self.assertEqual(rc_big, 1)
        self.assertIn('1 MiB', err.getvalue())

    def test_rt66_03_zip316_out_of_order_tlv_fails_closed(self):
        self.assertEqual(vz.validate_zcash_shielded_address(vz.ILLUSTRATIVE_TESTNET_UA, allow_testnet=True)['pool'], 'unified')
        out_of_order = vz.encode_zip316_unified_address('utest', [(0x03, b'\x01' * 43), (0x00, b'\x02' * 20)])
        with self.assertRaises(vz.ZcashError) as ctx:
            vz.validate_zcash_shielded_address(out_of_order, allow_testnet=True)
        self.assertEqual(ctx.exception.code, 'invalid_zcash_address')

        repro = 'utest195wr2nwuw2c4fkph5zg2wefwa29fmlu3f348qglmxkshnu2yunf7tyn3ljpu07es7xs0unjqp436vwk87meef0wkgvtz70qfmr9kczww3sgnq6ptxkte75fegtp08q4ykncrw7c5xyk'
        with self.assertRaises(vz.ZcashError) as ctx2:
            vz.validate_zcash_shielded_address(repro, allow_testnet=True)
        self.assertEqual(ctx2.exception.code, 'invalid_zcash_address')

    def test_rt66_08_workflow_clean_version_and_utf8_byte_slice(self):
        yaml = vgate.render_unified_gate_workflow(repo='acme/sdk', maintainer='alice-dev', version='0.9.12\n')
        self.assertEqual(yaml.count("'User-Agent': 'valun-gate/0.9.12'"), 2)
        self.assertNotIn("valun-gate/0.9.12\n'", yaml)
        self.assertIn('Buffer.from(await diffRes.arrayBuffer())', yaml)


if __name__ == '__main__':
    unittest.main()
