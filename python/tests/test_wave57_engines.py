import datetime
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from valun import basis, bond, coop, flagship_mcp, mcp_server, tab
from valun.agent import ValunAgent
from valun.client import FileStore
from valun.cli import main as cli_main

ROOT = Path(__file__).resolve().parents[2]
FUTURE = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=7)).strftime('%Y-%m-%dT%H:%M:%S.000Z')


class Wave57EnginesTest(unittest.TestCase):
    def test_tab_middleware_client_replay_and_cap(self):
        secret = basis.generate_secret()
        pk = basis.public_key(secret).hex()
        challenge = tab.create_tab_challenge(payee_handle='py-mcp', unit_price=50_000, mandate_cap=150_000, expires_at=FUTURE)
        self.assertRegex(challenge['tab_id'], r'^vtab_[0-9a-f]{16}$')

        wrapped = tab.with_valun_tab(lambda inp, _ctx: {'tripled': inp['x'] * 3}, payer_public_key=pk, **challenge)
        self.assertEqual(wrapped({'x': 1}, {})['status'], 402)

        client = tab.TabClient(secret=secret, challenge=challenge, payer_handle='py-agent', mandate_cap=150_000)
        r1 = client.call(wrapped, {'x': 5})
        self.assertEqual(r1['status'], 200)
        self.assertEqual(r1['result'], {'tripled': 15})
        self.assertEqual(wrapped({'x': 5}, {'voucher': client.last_voucher})['error'], 'replay_or_rollback')

        client.call(wrapped, {'x': 6})
        client.call(wrapped, {'x': 7})
        with self.assertRaises(ValueError):
            client.call(wrapped, {'x': 8})
        self.assertTrue(tab.verify_tab_voucher(client.last_voucher, public_key=pk))
        self.assertEqual(tab.decode_tab_header(tab.encode_tab_header(client.last_voucher)), client.last_voucher)

    def test_bond_and_coop_and_flagship_mcp_toolset(self):
        c_sec, b_sec = basis.generate_secret(), basis.generate_secret()
        diff = 'f' * 64
        signed_bond = bond.sign_pr_bond({
            'network': 'valun-testnet-1', 'repo': 'fitzss/valun-open', 'pr_number': 57, 'diff_sha256': diff,
            'contributor_handle': 'alice-py', 'maintainer_handle': 'bob-py',
            'amount': 500_000, 'backer_handle': 'carol-py', 'agent_harness': 'codex', 'expires_at': FUTURE,
        }, c_sec)
        self.assertTrue(bond.verify_pr_bond(signed_bond))

        from valun._engine_common import sha256
        vouch = bond.sign_bond_vouch({
            'network': 'valun-testnet-1', 'bond_digest': sha256(bond.bond_create_statement(signed_bond)),
            'backer_handle': 'carol-py', 'cap_amount': 2_000_000, 'expires_at': FUTURE,
        }, b_sec)
        self.assertTrue(bond.verify_bond_vouch(vouch))

        gate = bond.evaluate_bond_gate(diff_audit={'clean': True, 'diff_sha256': diff}, bond=dict(signed_bond, vouch=vouch), min_bond_units=1_000_000)
        self.assertTrue(gate['pass'])
        self.assertEqual(gate['reason'], 'backer_vouch')

        reg = coop.sign_coop_registration({
            'network': 'valun-testnet-1', 'handle': 'alice-coop',
            'offers': ['claude-blind-audit'], 'wants': ['codex-blind-audit'],
            'credit_limit': 20_000_000, 'off_peak_utc': '00-08', 'sla_hours': 12,
        }, c_sec)
        self.assertTrue(coop.verify_coop_registration(reg))
        matched = coop.match_coop_cycles([
            {'handle': 'alice', 'offers': ['claude-blind-audit'], 'wants': ['codex-blind-audit']},
            {'handle': 'bob', 'offers': ['codex-blind-audit'], 'wants': ['diff-fuzz-50k']},
            {'handle': 'carol', 'offers': ['diff-fuzz-50k'], 'wants': ['claude-blind-audit']},
        ])
        self.assertEqual(len(matched['cycles']), 1)
        self.assertEqual(matched['cycles'][0]['type'], 'three_way')

        # McpServer --toolset flagship exposes exactly 5 crisp tools and dispatches offline tools
        with tempfile.TemporaryDirectory() as td:
            srv = mcp_server.McpServer(ValunAgent(FileStore(str(Path(td) / 'p.json'))), approvals='none', toolset='flagship')
            listed = srv.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'})['result']['tools']
            self.assertEqual([t['name'] for t in listed], list(flagship_mcp.FLAGSHIP_TOOL_NAMES))
            call_res = srv.handle({
                'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call',
                'params': {'name': 'valun_coop_match', 'arguments': {'offer': 'claude-blind-audit'}},
            })['result']
            self.assertFalse(call_res['isError'])
            self.assertGreaterEqual(len(call_res['structuredContent']['cycles']), 1)

    def test_cross_runtime_python_signs_javascript_verifies_all_three_engines(self):
        secret = basis.generate_secret()
        voucher = tab.sign_tab_voucher({
            'network': 'valun-testnet-1', 'tab_id': 'vtab_0123456789abcdef',
            'payer_handle': 'alice-x', 'payee_handle': 'bob-x', 'call_seq': 1,
            'cumulative_amount': 50_000, 'unit_price': 50_000, 'mandate_cap': 500_000,
            'deliverable_sha256': '0' * 64, 'backer_handle': 'none', 'expires_at': FUTURE,
        }, secret)
        pr_bond = bond.sign_pr_bond({
            'network': 'valun-testnet-1', 'repo': 'fitzss/valun-open', 'pr_number': 57,
            'diff_sha256': 'a' * 64, 'contributor_handle': 'alice-x', 'maintainer_handle': 'bob-x',
            'amount': 1_000_000, 'backer_handle': 'self', 'agent_harness': 'claude-code', 'expires_at': FUTURE,
        }, secret)
        coop_reg = coop.sign_coop_registration({
            'network': 'valun-testnet-1', 'handle': 'alice-x',
            'offers': ['claude-blind-audit'], 'wants': ['codex-blind-audit'],
            'credit_limit': 10_000_000, 'off_peak_utc': '00-08', 'sla_hours': 24,
        }, secret)
        payload = json.dumps({'voucher': voucher, 'bond': pr_bond, 'coop': coop_reg, 'tools': flagship_mcp.flagship_mcp_tools()})
        script = (
            "import {verifyTabVoucher} from './js/src/tab.js';"
            "import {verifyPrBond} from './js/src/bond.js';"
            "import {verifyCoopRegistration} from './js/src/coop.js';"
            "import {flagshipMcpTools} from './js/src/flagship_mcp.js';"
            "import fs from 'node:fs';"
            "const d = JSON.parse(fs.readFileSync(0, 'utf8'));"
            "const ok = verifyTabVoucher(d.voucher) && verifyPrBond(d.bond) && verifyCoopRegistration(d.coop);"
            "const schemaEq = JSON.stringify(flagshipMcpTools()) === JSON.stringify(d.tools);"
            "console.log(JSON.stringify({ok, schemaEq}));"
        )
        proc = subprocess.run(['node', '--input-type=module', '-e', script], input=payload, text=True, capture_output=True, cwd=ROOT, check=True)
        res = json.loads(proc.stdout)
        self.assertTrue(res['ok'], proc.stdout + proc.stderr)
        self.assertTrue(res['schemaEq'], 'Python & JS flagship_mcp_tools schemas must match byte-for-byte')

    def test_cli_offline_commands(self):
        buf = io.StringIO()
        import contextlib
        with contextlib.redirect_stdout(buf):
            rc = cli_main(['tab', 'demo', '--json'])
        self.assertEqual(rc, 0)
        demo = json.loads(buf.getvalue())
        self.assertEqual(demo['unpaid_status'], 402)
        self.assertEqual(demo['calls_settled'], 3)
        self.assertTrue(demo['fourth_call_blocked_by_cap'])

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(['bond', 'init', '--repo', 'fitzss/valun-open', '--json'])
        self.assertEqual(rc, 0)
        self.assertIn('pull_request_target:', json.loads(buf.getvalue())['workflow_yaml'])

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(['coop', 'capabilities', '--json'])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())['capabilities'], list(coop.COOP_CAPABILITIES))


    def test_vmt_bond_expiry_edge(self):
        c_sec, b_sec = basis.generate_secret(), basis.generate_secret()
        diff = 'c' * 64
        exp_iso = '2027-06-01T00:00:00.000Z'
        exp_ms = int(datetime.datetime(2027, 6, 1, tzinfo=datetime.timezone.utc).timestamp() * 1000)

        pr_bond = bond.sign_pr_bond({
            'network': 'valun-testnet-1', 'repo': 'fitzss/valun-open', 'pr_number': 46, 'diff_sha256': diff,
            'contributor_handle': 'alice-edge', 'maintainer_handle': 'bob-maint',
            'amount': 1_000_000, 'backer_handle': 'carol-backer', 'agent_harness': 'custom', 'expires_at': exp_iso,
        }, c_sec)

        # 1. Exact expires_at == now_ms must be refused
        self.assertTrue(bond.verify_pr_bond(pr_bond, now_ms=exp_ms - 1))
        self.assertFalse(bond.verify_pr_bond(pr_bond, now_ms=exp_ms))
        at_boundary = bond.evaluate_bond_gate(
            diff_audit={'clean': True, 'diff_sha256': diff}, bond=pr_bond, min_bond_units=1_000_000, now_ms=exp_ms,
        )
        self.assertFalse(at_boundary['pass'])
        self.assertEqual(at_boundary['reason'], 'bond_or_vouch_required')

        # 2. Backer cap < min_bond_units refused
        from valun._engine_common import sha256
        small_bond = bond.sign_pr_bond({
            'network': 'valun-testnet-1', 'repo': 'fitzss/valun-open', 'pr_number': 46, 'diff_sha256': diff,
            'contributor_handle': 'alice-edge', 'maintainer_handle': 'bob-maint',
            'amount': 400_000, 'backer_handle': 'carol-backer', 'agent_harness': 'custom', 'expires_at': exp_iso,
        }, c_sec)
        under_cap_vouch = bond.sign_bond_vouch({
            'network': 'valun-testnet-1', 'bond_digest': sha256(bond.bond_create_statement(small_bond)),
            'backer_handle': 'carol-backer', 'cap_amount': 999_999, 'expires_at': exp_iso,
        }, b_sec)
        under_cap_gate = bond.evaluate_bond_gate(
            diff_audit={'clean': True, 'diff_sha256': diff},
            bond=dict(small_bond, vouch=under_cap_vouch), min_bond_units=1_000_000, now_ms=exp_ms - 1000,
        )
        self.assertFalse(under_cap_gate['pass'])
        self.assertEqual(under_cap_gate['reason'], 'bond_or_vouch_required')

        # 3. diff_sha256 mismatch rejected
        mismatch_gate = bond.evaluate_bond_gate(
            diff_audit={'clean': True, 'diff_sha256': 'd' * 64}, bond=pr_bond, min_bond_units=1_000_000, now_ms=exp_ms - 1000,
        )
        self.assertFalse(mismatch_gate['pass'])
        self.assertEqual(mismatch_gate['reason'], 'bond_or_vouch_required')

        # 4. Clean 0-bond Passport passes
        passport_gate = bond.evaluate_bond_gate(
            passport={'verified': True, 'zero_bond_eligible': True},
            diff_audit={'clean': True, 'diff_sha256': diff}, bond=None, min_bond_units=1_000_000, now_ms=exp_ms,
        )
        self.assertTrue(passport_gate['pass'])
        self.assertEqual(passport_gate['reason'], 'clean_pr_passport')
        self.assertEqual(passport_gate['required_bond_units'], 0)

    def test_vmt_tab_header_b64(self):
        import base64
        valid = tab.encode_tab_header({'a': 1})
        self.assertEqual(tab.decode_tab_header(valid), {'a': 1})

        # 1. Padded base64url rejected
        padded = valid + ('=' * ((-len(valid) % 4) or 4))
        with self.assertRaisesRegex(ValueError, 'invalid tab header'):
            tab.decode_tab_header(padded)

        # 2. Trailing non-zero padding bits rejected
        alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
        last_idx = alphabet.index(valid[-1])
        non_zero_pad = valid[:-1] + alphabet[last_idx ^ 1]
        self.assertNotEqual(non_zero_pad, valid)
        with self.assertRaisesRegex(ValueError, 'invalid tab header'):
            tab.decode_tab_header(non_zero_pad)

        # 3. Oversized (>16KiB) header rejected
        oversized = tab.encode_tab_header({'pad': 'x' * 13000})
        self.assertGreater(len(oversized), 16384)
        with self.assertRaisesRegex(ValueError, 'invalid tab header'):
            tab.decode_tab_header(oversized)

        # 4. Invalid UTF-8 bytes and raw lone-surrogate UTF-8 (U+D800) rejected
        invalid_utf8 = base64.urlsafe_b64encode(b'{"a":"\xff\xfe"}').decode().rstrip('=')
        with self.assertRaisesRegex(ValueError, 'invalid tab header'):
            tab.decode_tab_header(invalid_utf8)
        raw_lone_surrogate = base64.urlsafe_b64encode(b'{"a":"\xed\xa0\x80"}').decode().rstrip('=')
        with self.assertRaisesRegex(ValueError, 'invalid tab header'):
            tab.decode_tab_header(raw_lone_surrogate)
        non_canonical_escape = base64.urlsafe_b64encode(b'{"a":"\\uD800"}').decode().rstrip('=')
        with self.assertRaisesRegex(ValueError, 'invalid tab header'):
            tab.decode_tab_header(non_canonical_escape)

    def test_vmt_tab_402_replay(self):
        import concurrent.futures
        import time
        secret = basis.generate_secret()
        pk = basis.public_key(secret).hex()
        challenge = tab.create_tab_challenge(payee_handle='replay-py', unit_price=50_000, mandate_cap=100_000, expires_at=FUTURE)
        store = {}
        runs = {'n': 0}

        def handler(inp, _ctx):
            time.sleep(0.02)
            runs['n'] += 1
            return {'ok': inp['n'], 'run': runs['n']}

        wrapped = tab.with_valun_tab(handler, payer_public_key=pk, store=store, **challenge)

        # 1. Concurrent calls with identical call_seq=1 settle at most once
        v1 = tab.sign_tab_voucher(dict(challenge, payer_handle='agent-race', call_seq=1, cumulative_amount=50_000), secret)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            f1 = ex.submit(wrapped, {'n': 1}, {'voucher': v1})
            f2 = ex.submit(wrapped, {'n': 1}, {'voucher': v1})
            res = [f1.result(), f2.result()]
        self.assertEqual([r['status'] for r in res].count(200), 1)
        self.assertEqual([r['status'] for r in res].count(402), 1)
        self.assertEqual(runs['n'], 1)
        state_after_1 = dict(store[challenge['tab_id']])

        # 2. Out-of-order call_seq rejected without mutating tab state
        ooo = wrapped({'n': 2}, {'voucher': v1})
        self.assertEqual(ooo['status'], 402)
        self.assertEqual(ooo['error'], 'replay_or_rollback')
        self.assertEqual(store[challenge['tab_id']], state_after_1)

        # 3. Valid call_seq=2 hits mandate_cap; cumulative_amount > mandate_cap refused
        v2 = tab.sign_tab_voucher(dict(
            challenge, payer_handle='agent-race', call_seq=2, cumulative_amount=100_000,
            deliverable_sha256=state_after_1['deliverable_sha256'],
        ), secret)
        r2 = wrapped({'n': 2}, {'voucher': v2})
        self.assertEqual(r2['status'], 200)
        self.assertEqual(r2['receipt']['cumulative_amount'], 100_000)
        with self.assertRaisesRegex(ValueError, 'mandate cap exceeded'):
            tab.sign_tab_voucher(dict(
                challenge, payer_handle='agent-race', call_seq=3, cumulative_amount=150_000,
                deliverable_sha256=r2['receipt']['deliverable_sha256'],
            ), secret)

if __name__ == '__main__':
    unittest.main()
