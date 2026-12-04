import json
import os
import subprocess
import unittest
from valun import zcash as vz
from valun import _engine_common as ec

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))


class Wave58ZcashParityTests(unittest.TestCase):
    def test_shielded_address_validation_and_transparent_refusal(self):
        ua = vz.encode_zip316_unified_address('u', [(0x03, bytes([7]) * 43)])
        sap = vz.encode_bech32_address('zs', [3] * 69, 'bech32')
        self.assertEqual(vz.validate_zcash_shielded_address(ua)['pool'], 'unified')
        self.assertEqual(vz.validate_zcash_shielded_address(sap)['pool'], 'sapling')
        self.assertEqual(vz.validate_zcash_shielded_address(vz.ILLUSTRATIVE_TESTNET_UA)['network_kind'], 'testnet')
        with self.assertRaises(vz.ZcashError) as ctx:
            vz.validate_zcash_shielded_address('t1Rv4exT7bqhZqi2j7xz8bUHDMxwosrjADU')
        self.assertEqual(ctx.exception.code, 'transparent_address_refused')
        corrupted = ua[:-1] + ('p' if ua[-1] == 'q' else 'q')
        with self.assertRaises(vz.ZcashError) as ctx2:
            vz.validate_zcash_shielded_address(corrupted)
        self.assertEqual(ctx2.exception.code, 'invalid_zcash_address')

    def test_zip321_and_evidence_honest_receipt(self):
        ua = vz.encode_zip316_unified_address('u', [(0x03, bytes([7]) * 43)])
        commit = ec.sha256('wave58-py-commit')
        req = vz.build_zcash_zip321_uri(
            address=ua,
            amount_zatoshi=5_000_000,
            kind='tab_settlement',
            ref_id='vtab_aabbccdd11223344',
            commitment_sha256=commit,
            label='Valun shielded residual',
        )
        self.assertEqual(req['rail'], 'zcash-shielded')
        self.assertEqual(req['settlement_verified'], False)
        self.assertEqual(req['amount_zec'], '0.05')
        parsed = vz.parse_zcash_zip321_uri(req['zip321_uri'])
        self.assertEqual(parsed['amount_zatoshi'], 5_000_000)
        self.assertEqual(parsed['memo']['commitment_sha256'], commit)
        self.assertEqual(parsed['label'], 'Valun shielded residual')

        txid = ec.sha256('shielded-tx-py')
        unverified = vz.evaluate_zcash_settlement_receipt({
            'address': ua,
            'required_zatoshi': 5_000_000,
            'expected_memo_sha256': req['memo']['memo_sha256'],
            'txid': txid,
        })
        self.assertEqual(unverified['status'], 'txid_declared_unverified')
        self.assertFalse(unverified['settlement_verified'])

        verified = vz.evaluate_zcash_settlement_receipt({
            'address': ua,
            'required_zatoshi': 5_000_000,
            'expected_memo_sha256': req['memo']['memo_sha256'],
            'txid': txid,
            'viewing_key_attestation': {
                'verifier_mode': 'viewing_key_or_zip311',
                'txid': txid,
                'address': ua,
                'observed_zatoshi': 5_000_000,
                'observed_memo_sha256': req['memo']['memo_sha256'],
                'confirmations': 1,
            },
        })
        self.assertEqual(verified['status'], 'verified_by_viewing_key')
        self.assertTrue(verified['settlement_verified'])

    def test_cross_runtime_python_and_js_byte_identical_zip321(self):
        ua = vz.encode_zip316_unified_address('u', [(0x03, bytes([7]) * 43)])
        commit = ec.sha256('cross-runtime-zcash-vector')
        py_req = vz.build_zcash_zip321_uri(
            address=ua,
            amount_zatoshi=12_345_678,
            kind='loop_residual',
            ref_id='vtab_0123456789abcdef',
            commitment_sha256=commit,
            label='Loop net residual',
        )
        script = (
            "import * as z from './js/src/zcash.js';\n"
            f"const pyReq = {json.dumps(py_req)};\n"
            "const jsReq = z.buildZcashZip321Uri({\n"
            "  address: pyReq.address, amount_zatoshi: pyReq.amount_zatoshi,\n"
            "  kind: pyReq.memo.kind || 'loop_residual', ref_id: 'vtab_0123456789abcdef',\n"
            f"  commitment_sha256: {json.dumps(commit)}, label: 'Loop net residual',\n"
            "});\n"
            "const parsed = z.parseZcashZip321Uri(pyReq.zip321_uri);\n"
            "console.log(JSON.stringify({same_uri: jsReq.zip321_uri === pyReq.zip321_uri, same_memo_sha: jsReq.memo.memo_sha256 === pyReq.memo.memo_sha256, parsed_commit: parsed.memo.commitment_sha256, illustrative_same: z.ILLUSTRATIVE_TESTNET_UA === " + json.dumps(vz.ILLUSTRATIVE_TESTNET_UA) + "}));\n"
        )
        out = subprocess.check_output(['node', '--input-type=module', '-e', script], cwd=ROOT, text=True).strip()
        res = json.loads(out)
        self.assertTrue(res['same_uri'])
        self.assertTrue(res['same_memo_sha'])
        self.assertEqual(res['parsed_commit'], commit)
        self.assertTrue(res['illustrative_same'])


    def test_vmt_zcash_bech32_fuzz_20_vectors(self):
        ua = vz.encode_zip316_unified_address('u', [(0x03, bytes([7]) * 43)])
        sap = vz.encode_bech32_address('zs', [3] * 69, 'bech32')
        valid_vectors = [
            vz.encode_zip316_unified_address('u', [(0x03, bytes([1]) * 43)]),
            vz.encode_zip316_unified_address('u', [(0x02, bytes([2]) * 43), (0x03, bytes([3]) * 43)]),
            vz.encode_zip316_unified_address('utest', [(0x03, bytes([3]) * 43)]),
            vz.encode_bech32_address('zs', [4] * 69, 'bech32'),
            vz.encode_bech32_address('ztestsapling', [5] * 69, 'bech32'),
            ua.upper(),
            sap.upper(),
        ]
        for addr in valid_vectors:
            self.assertEqual(vz.validate_zcash_shielded_address(addr)['address'], addr.lower())
        invalid_vectors = [
            ('transparent_address_refused', 't1Rv4exT7bqhZqi2j7xz8bUHDMxwosrjADU'),
            ('transparent_address_refused', 't3Vz22vK5z2LcKEdg16Yv4FFneEL1zg9ojd'),
            ('transparent_address_refused', 'tm9iMLAuYSiJ6gL5A8V8w1g2t8s5V5v3H8F'),
            ('transparent_address_refused', 't2HifwjUj9uyxr9bknR8LFuQbc98c3vkXtu'),
            ('invalid_zcash_address', vz.encode_bech32_address('u', [1] * 76, 'bech32m')),
            ('invalid_zcash_address', vz.encode_bech32_address('u', [1] * 421, 'bech32m')),
            ('invalid_zcash_address', vz.encode_bech32_address('u', [1] * 80, 'bech32')),
            ('invalid_zcash_address', vz.encode_bech32_address('zs', [1] * 69, 'bech32m')),
            ('invalid_zcash_address', vz.encode_bech32_address('zs', [1] * 68, 'bech32')),
            ('invalid_zcash_address', vz.encode_bech32_address('zs', [1] * 70, 'bech32')),
            ('invalid_zcash_address', ua[0].upper() + ua[1:]),
            ('invalid_zcash_address', ' ' + ua),
            ('invalid_zcash_address', vz.encode_bech32_address('zregtestsapling', [1] * 69, 'bech32')),
        ]
        self.assertEqual(len(valid_vectors) + len(invalid_vectors), 20)
        for code, addr in invalid_vectors:
            with self.assertRaises(vz.ZcashError) as ctx:
                vz.validate_zcash_shielded_address(addr)
            self.assertEqual(ctx.exception.code, code)
        with self.assertRaises(vz.ZcashError) as ctx_t1:
            vz.validate_zcash_shielded_address(vz.ILLUSTRATIVE_TESTNET_UA, allow_testnet=False)
        self.assertEqual(ctx_t1.exception.code, 'testnet_address_refused')
        with self.assertRaises(vz.ZcashError) as ctx_t2:
            vz.validate_zcash_shielded_address(vz.encode_bech32_address('ztestsapling', [1] * 69, 'bech32'), allow_testnet=False)
        self.assertEqual(ctx_t2.exception.code, 'testnet_address_refused')


if __name__ == '__main__':
    unittest.main()
