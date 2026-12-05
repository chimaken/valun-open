import io
import json
import threading
import unittest
from contextlib import redirect_stdout, redirect_stderr
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from valun import basis, cli, flagship_mcp, tab
from valun import _engine_common as ec


class TestWave72Rt70Hardening(unittest.TestCase):
    SK2 = '0' * 63 + '2'
    PK2 = basis.public_key(bytes.fromhex(SK2)).hex()
    FIXED_NOW = 1_796_407_200_000
    CHALLENGE_EXP = '2026-12-04T19:00:00.000Z'

    def test_rt70_04_with_valun_tab_preserves_signed_claim_and_binds_expiry_and_digest(self):
        store = {}
        wrapped = tab.with_valun_tab(
            lambda val, _ctx: {'len': len(val['prompt'])},
            store=store,
            network='valun-testnet-1',
            payee_handle='carol-ind',
            unit_price=50_000,
            mandate_cap=500_000,
            expires_at=self.CHALLENGE_EXP,
            now_ms=lambda: self.FIXED_NOW,
            resolve_spender=lambda _h: self.PK2,
            accept_transferable_claims=True,
            verify_claim=lambda _c: {'ok': True, 'max_amount_micro_credits': 50_000},
            compute_request_digest=lambda ctx: ec.sha256(ec.canonical({'prompt': ctx['prompt']})),
        )
        # 1) Expiry beyond challenge.expires_at refused
        over_exp = tab.sign_claim_spend({
            'network': 'valun-testnet-1', 'claim_kind': 'endorsement_chain', 'claim_id': 'vend_7204000000000011',
            'issuer_handle': 'alice-ind', 'spender_handle': 'bob-ind', 'payee_handle': 'carol-ind',
            'amount_micro_credits': 50_000, 'consideration_micro_credits': 50_000,
            'deliverable_sha256': ec.sha256(ec.canonical({'prompt': 'cheap'})),
            'nonce': 'vcls_7204000000000011', 'expires_at': '2026-12-30T00:00:00.000Z',
        }, self.SK2)
        r_exp = wrapped({'prompt': 'cheap'}, {'prompt': 'cheap', 'headers': {'X-Valun-Claim': tab.encode_claim_header(over_exp)}})
        self.assertEqual(r_exp['status'], 402)
        self.assertEqual(r_exp['error'], 'invalid_claim_spend')

        # 2) Swapped prompt refused
        cs = tab.sign_claim_spend({
            'network': 'valun-testnet-1', 'claim_kind': 'endorsement_chain', 'claim_id': 'vend_7204000000000012',
            'issuer_handle': 'alice-ind', 'spender_handle': 'bob-ind', 'payee_handle': 'carol-ind',
            'amount_micro_credits': 50_000, 'consideration_micro_credits': 50_000,
            'deliverable_sha256': ec.sha256(ec.canonical({'prompt': 'cheap'})),
            'nonce': 'vcls_7204000000000012', 'expires_at': self.CHALLENGE_EXP,
        }, self.SK2)
        r_swap = wrapped({'prompt': 'SWAPPED'}, {'prompt': 'SWAPPED', 'headers': {'X-Valun-Claim': tab.encode_claim_header(cs)}})
        self.assertEqual(r_swap['status'], 402)

        # 3) Valid call succeeds and stored claim remains intact & verifiable!
        r_ok = wrapped({'prompt': 'cheap'}, {'prompt': 'cheap', 'headers': {'X-Valun-Claim': tab.encode_claim_header(cs)}})
        self.assertEqual(r_ok['status'], 200)
        stored = store.get('claim:vcls_7204000000000012')
        self.assertTrue(tab.verify_claim_spend(stored, public_key=self.PK2, now_ms=self.FIXED_NOW))
        self.assertEqual(stored['deliverable_sha256'], cs['deliverable_sha256'])
        self.assertEqual(store['claim_receipt:vcls_7204000000000012']['deliverable_sha256'], r_ok['receipt']['deliverable_sha256'])

    def test_rt70_06_strict_expires_backer_and_mcp_null_when_invalid(self):
        base = {
            'protocol': 'valun-claim-spend/1', 'network': 'valun-testnet-1', 'claim_kind': 'endorsement_chain',
            'claim_id': 'vend_7206000000000011', 'issuer_handle': 'alice-ind', 'spender_handle': 'bob-ind',
            'spender_pubkey': self.PK2, 'payee_handle': 'carol-ind', 'backer_handle': '',
            'amount_micro_credits': 50_000, 'consideration_micro_credits': 50_000,
            'deliverable_sha256': '0' * 64, 'nonce': 'vcls_7206000000000011', 'expires_at': 1_796_500_000,
        }
        stmt = '\n'.join([
            base['protocol'], base['network'], base['claim_kind'], base['claim_id'],
            base['issuer_handle'], base['spender_handle'], base['payee_handle'], 'none',
            str(base['amount_micro_credits']), str(base['consideration_micro_credits']),
            base['deliverable_sha256'], base['nonce'], str(base['expires_at']),
        ])
        base['signature'] = basis.sign(stmt.encode('utf-8'), bytes.fromhex(self.SK2)).hex()
        self.assertFalse(tab.verify_claim_spend(base, public_key=self.PK2, now_ms=self.FIXED_NOW))
        self.assertFalse(tab.verify_claim_spend(dict(base, expires_at=self.CHALLENGE_EXP, backer_handle=False), public_key=self.PK2, now_ms=self.FIXED_NOW))
        self.assertFalse(tab.verify_claim_spend(dict(base, expires_at=self.CHALLENGE_EXP, backer_handle=None), public_key=self.PK2, now_ms=self.FIXED_NOW))
        with self.assertRaises(ValueError):
            tab.sign_claim_spend({
                'claim_kind': 'endorsement_chain', 'claim_id': 'vend_7206000000000012',
                'issuer_handle': 'alice-ind', 'spender_handle': 'bob-ind', 'payee_handle': 'carol-ind',
                'backer_handle': 'alice-ind', 'amount_micro_credits': 50_000, 'expires_at': self.CHALLENGE_EXP,
            }, self.SK2)

        mcp_huge = flagship_mcp.dispatch_flagship_mcp_tool('valun_tab_verify', {
            'mode': 'claim_spend',
            'claim_spend': dict(base, amount_micro_credits=10 ** 20, consideration_micro_credits=10 ** 20),
        }, now_ms=self.FIXED_NOW)
        self.assertFalse(mcp_huge['structuredContent']['ok'])
        self.assertIsNone(mcp_huge['structuredContent']['implied_pct_of_face'])

    def test_rt70_07_python_cli_blocks_nonloopback_http_redirects_and_strips_ansi(self):
        def run_cli(argv):
            out_b, err_b = io.StringIO(), io.StringIO()
            with redirect_stdout(out_b), redirect_stderr(err_b):
                try:
                    rc = cli.main(argv)
                except SystemExit as se:
                    rc = int(se.code) if isinstance(se.code, int) else 1
            return rc, out_b.getvalue(), err_b.getvalue()

        for argv in (
            ['endorse', 'outcome', '--chain', 'vend_7207000000000001', '--target', 'org/repo#1', '--outcome', 'merged', '--secret-key', self.SK2, '--post', 'http://192.0.2.1?smuggle='],
            ['endorse', '--to', 'bob-ind', '--target', 'org/repo#1', '--secret-key', self.SK2, '--post', 'http://192.0.2.1'],
            ['gate', 'check', '--demo-clean', '--post', 'http://192.0.2.1'],
            ['tab', 'call', 'http://192.0.2.1/pilot/v1/tabs/tools/audit', '--demo-diff'],
            ['loop', '--server', 'http://192.0.2.1?x=1'],
        ):
            rc, _, _ = run_cli(argv)
            self.assertEqual(rc, 2, f'Expected rc=2 for {argv}')

        saw = {'redirected': False}

        class H(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == '/redirect-hop':
                    saw['redirected'] = True
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                _ = self.rfile.read(int(self.headers.get('Content-Length') or '0'))
                if self.path == '/start-audit':
                    self.send_response(302)
                    self.send_header('Location', f'http://127.0.0.1:{self.server.server_port}/redirect-hop')
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                if self.path == '/pilot/v1/endorse':
                    b = json.dumps({
                        'ok': True,
                        'chain': {
                            'badge_url': 'https://valun.tech/badge\x1b[31mRED\x1b[0m.svg',
                            'markdown_badge': '![b](https://valun.tech/\x1b]52;c;ZXZpbA==\x07)',
                        },
                    }).encode('utf-8')
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(b)))
                    self.end_headers()
                    self.wfile.write(b)
                    return
                self.send_response(404)
                self.end_headers()

        srv = ThreadingHTTPServer(('127.0.0.1', 0), H)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            rc_tab, _, _ = run_cli(['tab', 'call', f'http://127.0.0.1:{port}/start-audit', '--demo-diff'])
            self.assertEqual(rc_tab, 1)
            self.assertFalse(saw['redirected'], 'tab call must never follow 302 redirects')

            rc_end, out_end, _ = run_cli([
                'endorse', '--to', 'bob-ind', '--target', 'org/repo#1',
                '--secret-key', self.SK2, '--post', f'http://127.0.0.1:{port}',
            ])
            self.assertEqual(rc_end, 0)
            self.assertNotIn('\x1b', out_end)
            self.assertNotIn('\x07', out_end)
            self.assertNotIn('[31m', out_end)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == '__main__':
    unittest.main()
