"""Wave 70 Python tests: Closed-loop PR outcome attestations, C-side X-Valun-Claim, MCP & JS/Py parity."""
import io
import json
import subprocess
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from valun import basis, cli, endorse, flagship_mcp, tab

ROOT = Path(__file__).resolve().parents[2]
NOW_MS = 1796414400000  # 2026-12-04T20:00:00.000Z
NOW_ISO = '2026-12-04T20:00:00.000Z'
FUTURE_ISO = '2026-12-04T21:00:00.000Z'


class Wave70ScorecardAndClaimsTest(unittest.TestCase):
    def test_pr_outcome_and_claim_spend_cross_runtime_parity(self):
        sec_m = basis.generate_secret()
        pk_m = basis.public_key(sec_m).hex()
        outcome = endorse.sign_pr_outcome({
            'chain_id': 'vend_0123456789abcdef',
            'hop_index': 1,
            'target_ref': 'acme/repo#42',
            'outcome': 'merged',
            'attester_handle': 'maint-m',
            'evidence_sha256': 'a' * 64,
            'attested_at': NOW_ISO,
        }, sec_m)
        self.assertTrue(endorse.verify_pr_outcome(outcome, public_key=pk_m, now_ms=NOW_MS))
        out_digest = endorse.pr_outcome_digest(outcome)

        sec_b = basis.generate_secret()
        pk_b = basis.public_key(sec_b).hex()
        claim = tab.sign_claim_spend({
            'claim_kind': 'endorsement_chain',
            'claim_id': 'vend_0123456789abcdef',
            'issuer_handle': 'issuer-a',
            'spender_handle': 'spender-b',
            'payee_handle': 'tool-c',
            'backer_handle': 'backer-g',
            'amount_micro_credits': 100_000,
            'consideration_micro_credits': 80_000,
            'deliverable_sha256': 'b' * 64,
            'expires_at': FUTURE_ISO,
        }, sec_b)
        self.assertTrue(tab.verify_claim_spend(claim, public_key=pk_b, now_ms=NOW_MS))
        claim_hdr = tab.encode_claim_header(claim)
        self.assertEqual(tab.decode_claim_header(claim_hdr), claim)

        # Verify Python MCP dispatch results
        py_mcp_out = flagship_mcp.dispatch_flagship_mcp_tool(
            'valun_endorse_verify',
            {'outcome': outcome, 'public_key': pk_m, 'target_ref': 'acme/repo#42'},
            now_ms=NOW_MS,
        )['structuredContent']
        py_mcp_claim = flagship_mcp.dispatch_flagship_mcp_tool(
            'valun_tab_verify',
            {'mode': 'claim_spend', 'claim_spend': claim, 'public_key': pk_b},
            now_ms=NOW_MS,
        )['structuredContent']
        self.assertTrue(py_mcp_out['ok'])
        self.assertEqual(py_mcp_out['outcome_sha256'], out_digest)
        self.assertTrue(py_mcp_claim['ok'])
        self.assertEqual(py_mcp_claim['implied_pct_of_face'], 80)

        # Cross-runtime JS <-> Python verification & schema parity
        payload = json.dumps({
            'outcome': outcome,
            'pk_m': pk_m,
            'out_stmt': endorse.pr_outcome_statement(outcome),
            'out_digest': out_digest,
            'claim': claim,
            'pk_b': pk_b,
            'claim_stmt': tab.claim_spend_statement(claim),
            'claim_hdr': claim_hdr,
            'py_mcp_out': py_mcp_out,
            'py_mcp_claim': py_mcp_claim,
            'gate_tools': flagship_mcp.gate_mcp_tools(),
            'flagship_tools': flagship_mcp.flagship_mcp_tools(),
            'now_ms': NOW_MS,
        })
        script = (
            "import * as v from './js/src/index.js';"
            "const d = JSON.parse(process.argv[1]);"
            "const outOk = v.verifyPrOutcome(d.outcome, {publicKey: d.pk_m, nowMs: d.now_ms});"
            "const outStmtEq = v.prOutcomeStatement(d.outcome) === d.out_stmt;"
            "const outDigEq = v.prOutcomeDigest(d.outcome) === d.out_digest;"
            "const claimOk = v.verifyClaimSpend(d.claim, {publicKey: d.pk_b, nowMs: d.now_ms});"
            "const claimStmtEq = v.claimSpendStatement(d.claim) === d.claim_stmt;"
            "const claimHdrEq = v.encodeClaimHeader(d.claim) === d.claim_hdr;"
            "const jsMcpOut = (await v.dispatchFlagshipMcpTool('valun_endorse_verify', {outcome: d.outcome, public_key: d.pk_m, target_ref: 'acme/repo#42'}, {nowMs: d.now_ms})).structuredContent;"
            "const jsMcpClaim = (await v.dispatchFlagshipMcpTool('valun_tab_verify', {mode: 'claim_spend', claim_spend: d.claim, public_key: d.pk_b}, {nowMs: d.now_ms})).structuredContent;"
            "const gateSchemaEq = JSON.stringify(v.gateMcpTools()) === JSON.stringify(d.gate_tools);"
            "const flagSchemaEq = JSON.stringify(v.flagshipMcpTools()) === JSON.stringify(d.flagship_tools);"
            "console.log(JSON.stringify({outOk, outStmtEq, outDigEq, claimOk, claimStmtEq, claimHdrEq,"
            " mcpOutEq: JSON.stringify(jsMcpOut) === JSON.stringify(d.py_mcp_out),"
            " mcpClaimEq: JSON.stringify(jsMcpClaim) === JSON.stringify(d.py_mcp_claim),"
            " gateSchemaEq, flagSchemaEq}));"
        )
        proc = subprocess.run(
            ['node', '--input-type=module', '-e', script, payload],
            cwd=str(ROOT), capture_output=True, text=True, check=True,
        )
        res = json.loads(proc.stdout)
        for k, val in res.items():
            self.assertTrue(val, f'Cross-runtime parity check failed: {k} -> {res}')

    def test_with_valun_tab_accepts_transferable_claim_and_blocks_replay(self):
        sec_b = basis.generate_secret()
        pk_b = basis.public_key(sec_b).hex()
        claim = tab.sign_claim_spend({
            'claim_kind': 'endorsement_chain',
            'claim_id': 'vend_0123456789abcdef',
            'issuer_handle': 'issuer-a',
            'spender_handle': 'spender-b',
            'payee_handle': 'tool-c',
            'backer_handle': 'backer-g',
            'amount_micro_credits': 100_000,
            'consideration_micro_credits': 80_000,
            'deliverable_sha256': 'c' * 64,
            'expires_at': FUTURE_ISO,
        }, sec_b)
        hdr = tab.encode_claim_header(claim)

        boom = {'fail': True}

        def handler(val, _ctx):
            if boom['fail']:
                raise RuntimeError('boom')
            return {'ok': val}

        # H3: default with_valun_tab refuses transferable claims unless opted in with mandatory verify_claim
        default_wrapped = tab.with_valun_tab(
            handler, payee_handle='tool-c', unit_price=50_000, mandate_cap=5_000_000,
            expires_at=FUTURE_ISO, resolve_payer=lambda h: pk_b if h == 'spender-b' else None, now_ms=lambda: NOW_MS,
        )
        self.assertEqual(default_wrapped('diff1', {'headers': {'X-Valun-Claim': hdr}})['status'], 402)
        with self.assertRaises(ValueError):
            tab.with_valun_tab(handler, payee_handle='tool-c', payer_public_key=pk_b, accept_transferable_claims=True)

        # M4: async verify_claim in sync wrapper MUST fail closed (never treat coroutine as truthy!)
        async def async_refuse(_c):
            return False

        sync_async_guard = tab.with_valun_tab(
            handler, payee_handle='tool-c', unit_price=50_000, mandate_cap=5_000_000,
            expires_at=FUTURE_ISO, resolve_spender=lambda h: pk_b if h == 'spender-b' else None,
            accept_transferable_claims=True, verify_claim=async_refuse, now_ms=lambda: NOW_MS,
        )
        guarded = sync_async_guard('diff1', {'headers': {'X-Valun-Claim': hdr}})
        self.assertEqual(guarded['status'], 402)
        self.assertEqual(guarded['error'], 'invalid_claim_spend')

        wrapped = tab.with_valun_tab(
            handler,
            payee_handle='tool-c',
            unit_price=50_000,
            mandate_cap=5_000_000,
            expires_at=FUTURE_ISO,
            resolve_spender=lambda h: pk_b if h == 'spender-b' else None,
            accepted_issuers=['issuer-a'],
            accepted_backers=['backer-g'],
            accept_transferable_claims=True,
            verify_claim=lambda c: {'ok': True, 'max_amount_micro_credits': 100_000} if c['claim_id'] == 'vend_0123456789abcdef' else False,
            now_ms=lambda: NOW_MS,
        )
        # Dual header rejected
        dual = wrapped('x', {'headers': {'X-Valun-Tab': 'abc', 'X-Valun-Claim': hdr}})
        self.assertEqual(dual['status'], 402)
        self.assertEqual(dual['error'], 'ambiguous_payment_header')

        # Handler failure rolls back nonce and per-claim spent cap
        with self.assertRaises(RuntimeError):
            wrapped('diff1', {'headers': {'X-Valun-Claim': hdr}})
        boom['fail'] = False
        ok = wrapped('diff1', {'headers': {'X-Valun-Claim': hdr}})
        self.assertEqual(ok['status'], 200)
        self.assertEqual(ok['payment_mode'], 'transferable_claim')
        self.assertEqual(ok['receipt']['tab_id'], claim['nonce'])
        self.assertEqual(ok['receipt']['cumulative_amount'], 80_000)

        # Replay blocked
        rep = wrapped('diff1', {'headers': {'X-Valun-Claim': hdr}})
        self.assertEqual(rep['status'], 402)
        self.assertEqual(rep['error'], 'replay_nonce')

        # H3: Fresh nonce on same claim_id exceeding per-claim cap -> insufficient_claim_balance
        claim2 = tab.sign_claim_spend({
            'claim_kind': 'endorsement_chain', 'claim_id': 'vend_0123456789abcdef',
            'issuer_handle': 'issuer-a', 'spender_handle': 'spender-b', 'payee_handle': 'tool-c',
            'backer_handle': 'backer-g', 'amount_micro_credits': 50_000, 'consideration_micro_credits': 50_000,
            'deliverable_sha256': 'c' * 64, 'expires_at': FUTURE_ISO,
        }, sec_b)
        over = wrapped('diff2', {'headers': {'X-Valun-Claim': tab.encode_claim_header(claim2)}})
        self.assertEqual(over['status'], 402)
        self.assertEqual(over['error'], 'insufficient_claim_balance')

    def test_python_cli_endorse_outcome(self):
        sec_hex = basis.generate_secret().hex()
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main([
                'endorse', 'outcome', '--chain', 'vend_0123456789abcdef',
                '--target', 'acme/repo#7', '--outcome', 'merged',
                '--from', 'maint-m', '--secret-key', sec_hex, '--json',
            ])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed['protocol'], endorse.PR_OUTCOME_PROTOCOL)
        self.assertTrue(endorse.verify_pr_outcome(parsed['outcome']))


if __name__ == '__main__':
    unittest.main()
