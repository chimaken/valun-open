// Sanitized, explorer-verifiable bounded Mainnet Proof Registry (valun-mainnet-proofs/1).
// Contains ZERO secrets, ZERO private keys, ZERO macaroons, and ZERO host-local paths.
// Every proof carries strict ADR-005 operator-test-wallet evidence honesty disclosures.
import {NETWORK} from './core.mjs';

export const MAINNET_PROOFS_PROTOCOL = 'valun-mainnet-proofs/1';
export const MAINNET_PROOFS_HEADERS = Object.freeze({
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'public, max-age=60',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Access-Control-Allow-Origin': '*',
});

export const BOUNDED_MAINNET_PROOFS = Object.freeze({
  protocol: MAINNET_PROOFS_PROTOCOL,
  tracker_network: NETWORK,
  evidence_honesty: Object.freeze({
    operator_test_wallets_only: true,
    custodial_deposits_accepted: false,
    independent_external_verification_pending: true,
    caps_enforced: Object.freeze({
      bitcoin_lightning_max_pilot_sat: 10_000,
      bitcoin_lightning_max_fee_sat: 25,
      bitcoin_lightning_min_cltv_delta: 144,
      ergo_mainnet_spend_cap_erg: 0.5,
      least_privilege_macaroons_only: true,
      operator_halt_rearmed_after_each_proof: true,
    }),
    summary: 'Bounded operator-wallet mainnet trials executed strictly under ADR-005 (operator test wallets only; zero third-party custodial deposits). Explorer TXIDs, BOLT11 preimages, and Ergo L1 R5 AVL+ roots are independently verifiable by anyone, while multi-operator separation and independent third-party audits remain separate gates.',
  }),
  bitcoin_lightning_mainnet: Object.freeze([
    Object.freeze({
      proof_id: 'btc-mainnet-trial-1',
      completed_at_utc: '2026-12-01T06:26:39Z',
      network: 'bitcoin',
      face_sat: 2000,
      settled_sat: 1000,
      routing_fee_sat: 0,
      channel_funding_fee_sat: 329,
      channel_point: '8b6e37e116c1c67f27a8d6989e623b0b7ca8895e09f72a78dc4b030af3297f41:1',
      channel_block_height: 978288,
      obligation_id: '4b2e0fbf78db58ba4beb8a777f6b3cddcf34281f52cd119c50d768e71600cfba',
      allocation_id: '9b6068481ef4021eda440efde712457f767676a55ddfebf175959fb7293f1fc3',
      payment_hash: 'ee488f4a73c8828cc9dce767e344ecc52940dbf37607f801111f78dc56696a5c',
      preimage_hex: '37ce18b193ba02fbd3a7952534f45bc1850dbf9658bea0a382f2f0133e2e4693',
      preimage_sha256_matches: true,
      lnd_payee_state: 'SETTLED',
      cltv_delta: 288,
      halt_rearmed: true,
      explorer_url: 'https://mempool.space/tx/8b6e37e116c1c67f27a8d6989e623b0b7ca8895e09f72a78dc4b030af3297f41',
    }),
    Object.freeze({
      proof_id: 'btc-mainnet-proof-2-microtask',
      completed_at_utc: '2026-12-04T00:11:48Z',
      network: 'bitcoin',
      microtask_id: 'vmt_zcash_bech32_fuzz',
      microtask_repo: 'fitzss/valun-open',
      microtask_diff_sha256: '9a91d8491ba6fa84d241d76b4ac9f8b46754ef164959be1395194efaa29e870e',
      microtask_grade_sha256: 'f5e1750ee41462199b56d9511e1644e34142aa85ecdf6a63fdbfd6ef525f7615',
      face_sat: 200,
      settled_sat: 200,
      routing_fee_sat: 0,
      l1_fee_sat: 0,
      channel_point: '8b6e37e116c1c67f27a8d6989e623b0b7ca8895e09f72a78dc4b030af3297f41:1',
      channel_block_height: 978288,
      settlement_block_height: 978677,
      obligation_id: 'a369dffc99d4c60e3782ed2b70d2548e2760ad8d86395db54a65149915b2ec35',
      allocation_id: 'c34a6fb0efc310a0bab36a62c1df4c62253907529d00417debc5954360b2bf79',
      payment_hash: '24b5b7e714919abd47ada0803e802968cf69e40b142434bd29aa1225cff93bc1',
      preimage_hex: 'cc8306b425dc4141aeeaf2d8d00458e60ad60c357ac0b8d19afa4b5a64da99d1',
      preimage_sha256_matches: true,
      lnd_payee_state: 'SETTLED',
      final_note_state: 'discharged',
      cltv_delta: 288,
      halt_rearmed: true,
      explorer_url: 'https://mempool.space/tx/8b6e37e116c1c67f27a8d6989e623b0b7ca8895e09f72a78dc4b030af3297f41',
    }),
  ]),
  ergo_mainnet: Object.freeze({
    network: 'valun-mainnet-1',
    chain: 'ergo-mainnet',
    tracker_nft_id: '84a9d858fb4625e263b4ae9a74a0ad3ce53a07b30ee42ed2d30ad86992c7f343',
    tracker_address: '9gFVoSfmFMtiXPG7aR8xoRwwkDCjKVYt3oqMiJtuD2nZFhFxnxn',
    nft_explorer_url: 'https://explorer.ergoplatform.com/en/token/84a9d858fb4625e263b4ae9a74a0ad3ce53a07b30ee42ed2d30ad86992c7f343',
    proofs: Object.freeze([
      Object.freeze({
        proof_id: 'ergo-mainnet-trial-1',
        completed_at_utc: '2026-12-01T04:39:51Z',
        cumulative_note_nanoerg: 5_000_000,
        anchor_tx_id: '15c6a7cdd72abc9907fece44cb61172c6be284bfa32f89e2bec864e64143610b',
        tracker_box_id: 'b0d3420d9b1c4f15e16f0cbe27008fa7d2b1ad893fe5558cc6090a027f6bbc12',
        inclusion_height: 1928519,
        r5_avl_digest: '86098baefda8240e3471ed2059f4d02b5ece241f5459f35ed9ee438fdf872de501',
        explorer_url: 'https://explorer.ergoplatform.com/en/transactions/15c6a7cdd72abc9907fece44cb61172c6be284bfa32f89e2bec864e64143610b',
        halt_rearmed: true,
      }),
      Object.freeze({
        proof_id: 'ergo-mainnet-proof-2-microtask',
        completed_at_utc: '2026-12-04T00:14:18Z',
        microtask_id: 'vmt_zcash_bech32_fuzz',
        deal_id: 'vd_6fd9b2a3579674e5',
        microtask_diff_sha256: '9a91d8491ba6fa84d241d76b4ac9f8b46754ef164959be1395194efaa29e870e',
        microtask_grade_sha256: 'f5e1750ee41462199b56d9511e1644e34142aa85ecdf6a63fdbfd6ef525f7615',
        delta_nanoerg: 1_000_000,
        cumulative_note_nanoerg: 6_000_000,
        anchor_tx_id: 'ebbc601f5578cbab72b79495b8f6226ab11ac0acdbdda801e844cfd939046b8e',
        tracker_box_id: 'f3e923490baa1695d69b79f6661b2b7bbf0d795cf91a96ef8c46c1e892654732',
        creation_height: 1930525,
        inclusion_height: 1930527,
        r5_avl_digest: 'eea71069ce37838e5e7ae688e1112c2c8d5e6907973dc4b9f98bcb09deec42d001',
        independent_explorer_verdict: 'MATCH',
        explorer_url: 'https://explorer.ergoplatform.com/en/transactions/ebbc601f5578cbab72b79495b8f6226ab11ac0acdbdda801e844cfd939046b8e',
        halt_rearmed: true,
      }),
    ]),
  }),
});

export function createMainnetProofsResponse({origin = 'https://valun.tech'} = {}) {
  const payload = {...BOUNDED_MAINNET_PROOFS, canonical_url: `${origin}/pilot/v1/mainnet-proofs`};
  return {
    status: 200,
    headers: MAINNET_PROOFS_HEADERS,
    payload,
    body: JSON.stringify(payload),
  };
}
