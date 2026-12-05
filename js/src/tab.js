/** Zero-card offline vouchers (`valun-tab-voucher/1`). Browser-safe; zero Node built-ins. */
import {randomBytes} from './random.js';
import {bytesToHex, concatBytes, utf8} from './bytes.js';
import {text, integer, hex, expiry, statement, signed, verified, canonical, sha256} from './engine_common.js';
const locks = new WeakMap();
const defaultStores = new Map();
const EMPTY_HASH = '0'.repeat(64);
const TAB_ID_RE = /^vtab_[0-9a-f]{16}$/;
export const CLAIM_SPEND_PROTOCOL = 'valun-claim-spend/1';
export const CLAIM_KINDS = Object.freeze(['endorsement_chain', 'backed_deal_transfer']);
export const CLAIM_NONCE_RE = /^vcls_[0-9a-f]{16}$/;
const ENDORSE_CHAIN_ID_RE = /^vend_[0-9a-f]{16}$/;
const BASIS_TRANSFER_ID_RE = /^[A-Za-z0-9_-]{4,64}$/;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const MAX_CLAIM_LIFETIME_MS = 30 * 86400_000;
const CLAIM_SPEND_FIELDS = new Set([
  'protocol', 'network', 'claim_kind', 'claim_id', 'issuer_handle', 'spender_handle',
  'spender_pubkey', 'payee_handle', 'backer_handle', 'amount_micro_credits',
  'consideration_micro_credits', 'deliverable_sha256', 'nonce', 'expires_at', 'signature',
]);
const VOUCHER_FIELDS = new Set([
  'network', 'tab_id', 'payer_handle', 'payee_handle', 'payer_pubkey',
  'call_seq', 'cumulative_amount', 'unit_price', 'mandate_cap',
  'deliverable_sha256', 'backer_handle', 'expires_at', 'signature',
]);
const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const B64_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < B64_ALPHABET.length; i++) B64_LOOKUP[B64_ALPHABET.charCodeAt(i)] = i;

function toBase64Url(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i], b = i + 1 < bytes.length ? bytes[i + 1] : 0, c = i + 2 < bytes.length ? bytes[i + 2] : 0;
    const n = (a << 16) | (b << 8) | c;
    out += B64_ALPHABET[(n >> 18) & 63] + B64_ALPHABET[(n >> 12) & 63];
    if (i + 1 < bytes.length) out += B64_ALPHABET[(n >> 6) & 63];
    if (i + 2 < bytes.length) out += B64_ALPHABET[n & 63];
  }
  return out;
}
function fromBase64Url(str) {
  const rem = str.length % 4;
  if (rem === 1) throw new Error('invalid tab header');
  const out = new Uint8Array(Math.floor((str.length * 3) / 4));
  let o = 0;
  for (let i = 0; i < str.length; i += 4) {
    const v0 = B64_LOOKUP[str.charCodeAt(i)];
    const v1 = B64_LOOKUP[str.charCodeAt(i + 1)];
    const v2 = i + 2 < str.length ? B64_LOOKUP[str.charCodeAt(i + 2)] : 0;
    const v3 = i + 3 < str.length ? B64_LOOKUP[str.charCodeAt(i + 3)] : 0;
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) throw new Error('invalid tab header');
    const n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[o++] = (n >> 16) & 0xff;
    if (i + 2 < str.length) out[o++] = (n >> 8) & 0xff;
    if (i + 3 < str.length) out[o++] = n & 0xff;
  }
  return out;
}

export function createTabChallenge(options = {}) {
  const c = {
    protocol: 'valun-tab-challenge/1',
    network: options.network ?? 'valun-testnet-1',
    tab_id: options.tab_id ?? `vtab_${bytesToHex(randomBytes(8))}`,
    payee_handle: options.payee_handle,
    unit_price: options.unit_price ?? 1,
    mandate_cap: options.mandate_cap ?? 3,
    expires_at: options.expires_at ?? new Date(Date.now() + 3600_000).toISOString(),
  };
  text(c.network);
  if (typeof c.tab_id !== 'string' || !TAB_ID_RE.test(c.tab_id)) throw new Error('invalid tab_id');
  text(c.payee_handle);
  integer(c.unit_price, 'unit_price', 1);
  integer(c.mandate_cap, 'mandate_cap', c.unit_price);
  expiry(c.expires_at);
  return c;
}
export function tabVoucherStatement(v) {
  expiry(v.expires_at);
  if (typeof v.tab_id !== 'string' || !TAB_ID_RE.test(v.tab_id)) throw new Error('invalid tab_id');
  integer(v.call_seq, 'call_seq', 1);
  integer(v.unit_price, 'unit_price', 1);
  integer(v.mandate_cap, 'mandate_cap', v.unit_price);
  integer(v.cumulative_amount, 'cumulative_amount', v.unit_price);
  if (v.cumulative_amount > v.mandate_cap) throw new Error('mandate cap exceeded');
  return statement('valun-tab-voucher/1', [
    text(v.network), v.tab_id, text(v.payer_handle), text(v.payee_handle),
    v.call_seq, v.cumulative_amount, v.unit_price, v.mandate_cap,
    hex(v.deliverable_sha256), text(v.backer_handle || 'none'), v.expires_at,
  ]);
}
export const signTabVoucher = (v, secret) => {
  const clean = {
    network: v.network ?? 'valun-testnet-1',
    tab_id: v.tab_id,
    payer_handle: v.payer_handle,
    payee_handle: v.payee_handle,
    call_seq: v.call_seq,
    cumulative_amount: v.cumulative_amount,
    unit_price: v.unit_price,
    mandate_cap: v.mandate_cap,
    deliverable_sha256: v.deliverable_sha256 ?? EMPTY_HASH,
    backer_handle: v.backer_handle || 'none',
    expires_at: v.expires_at,
  };
  return signed(clean, secret, tabVoucherStatement, {keyField: 'payer_pubkey', sigField: 'signature'});
};
export function verifyTabVoucher(v, options = {}) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
  if (![Object.prototype, null].includes(Object.getPrototypeOf(v))) return false;
  for (const k of Reflect.ownKeys(v)) {
    if (typeof k !== 'string' || !VOUCHER_FIELDS.has(k)) return false;
    const desc = Object.getOwnPropertyDescriptor(v, k);
    if (!desc || !Object.hasOwn(desc, 'value')) return false;
  }
  if (v.payer_handle === v.payee_handle) return false;
  return verified(v, tabVoucherStatement, {...options, keyField: 'payer_pubkey', sigField: 'signature'});
}
export const encodeTabHeader = v => toBase64Url(utf8(canonical(v)));
export function decodeTabHeader(header) {
  if (typeof header !== 'string' || header.length > 16384 || !/^[A-Za-z0-9_-]+$/.test(header)) throw new Error('invalid tab header');
  const bytes = fromBase64Url(header);
  if (toBase64Url(bytes) !== header) throw new Error('invalid tab header');
  const value = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes));
  if (!value || Array.isArray(value) || typeof value !== 'object') throw new Error('invalid tab header');
  if (encodeTabHeader(value) !== header) throw new Error('noncanonical tab header');
  return value;
}

export const createClaimNonce = () => `vcls_${bytesToHex(randomBytes(8))}`;

export function claimSpendStatement(c) {
  if (!c || typeof c !== 'object') throw new Error('invalid claim spend');
  if (c.protocol !== CLAIM_SPEND_PROTOCOL) throw new Error('invalid protocol');
  text(c.network, 'network');
  if (!CLAIM_KINDS.includes(c.claim_kind)) throw new Error('invalid claim_kind');
  const idRe = c.claim_kind === 'endorsement_chain' ? ENDORSE_CHAIN_ID_RE : BASIS_TRANSFER_ID_RE;
  if (typeof c.claim_id !== 'string' || !idRe.test(c.claim_id)) throw new Error('invalid claim_id');
  if (typeof c.issuer_handle !== 'string' || !HANDLE_RE.test(c.issuer_handle)) throw new Error('invalid issuer_handle');
  if (typeof c.spender_handle !== 'string' || !HANDLE_RE.test(c.spender_handle)) throw new Error('invalid spender_handle');
  if (typeof c.payee_handle !== 'string' || !HANDLE_RE.test(c.payee_handle)) throw new Error('invalid payee_handle');
  if (c.issuer_handle === c.spender_handle || c.spender_handle === c.payee_handle || c.issuer_handle === c.payee_handle) {
    throw new Error('circular claim parties');
  }
  // RT70-06: Strict backer_handle & ISO-8601 UTC expires_at parity with valun-app (reject "", null, bool, int, issuer==backer).
  let backer = 'none';
  if (Object.hasOwn(c, 'backer_handle') && c.backer_handle !== undefined) {
    if (typeof c.backer_handle !== 'string' || !c.backer_handle) throw new Error('invalid backer_handle');
    backer = c.backer_handle;
  }
  if (backer !== 'none' && (!HANDLE_RE.test(backer) || backer === c.spender_handle || backer === c.issuer_handle)) {
    throw new Error('invalid backer_handle');
  }
  integer(c.amount_micro_credits, 'amount_micro_credits', 1);
  if (c.amount_micro_credits > 1_000_000_000_000) throw new Error('amount_micro_credits out of range');
  integer(c.consideration_micro_credits, 'consideration_micro_credits', 1);
  if (c.consideration_micro_credits > c.amount_micro_credits) throw new Error('consideration exceeds amount');
  hex(c.deliverable_sha256, 32);
  if (typeof c.nonce !== 'string' || !CLAIM_NONCE_RE.test(c.nonce)) throw new Error('invalid nonce');
  if (typeof c.expires_at !== 'string' || !ISO_UTC_RE.test(c.expires_at)) throw new Error('invalid expires_at');
  expiry(c.expires_at);
  return statement(CLAIM_SPEND_PROTOCOL, [
    c.network,
    c.claim_kind,
    c.claim_id,
    c.issuer_handle,
    c.spender_handle,
    c.payee_handle,
    backer,
    c.amount_micro_credits,
    c.consideration_micro_credits,
    c.deliverable_sha256.toLowerCase(),
    c.nonce,
    c.expires_at,
  ]);
}

export const signClaimSpend = (c, secret) => {
  const amount = c.amount_micro_credits;
  const clean = {
    protocol: CLAIM_SPEND_PROTOCOL,
    network: c.network ?? 'valun-testnet-1',
    claim_kind: c.claim_kind ?? 'endorsement_chain',
    claim_id: c.claim_id,
    issuer_handle: c.issuer_handle,
    spender_handle: c.spender_handle,
    payee_handle: c.payee_handle,
    backer_handle: c.backer_handle || 'none',
    amount_micro_credits: amount,
    consideration_micro_credits: c.consideration_micro_credits ?? amount,
    deliverable_sha256: String(c.deliverable_sha256 ?? EMPTY_HASH).toLowerCase(),
    nonce: c.nonce ?? createClaimNonce(),
    expires_at: c.expires_at ?? new Date(Date.now() + 3600_000).toISOString(),
  };
  return signed(clean, secret, claimSpendStatement, {keyField: 'spender_pubkey', sigField: 'signature'});
};

export function verifyClaimSpend(c, options = {}) {
  if (!c || typeof c !== 'object' || Array.isArray(c)) return false;
  if (![Object.prototype, null].includes(Object.getPrototypeOf(c))) return false;
  for (const k of Reflect.ownKeys(c)) {
    if (typeof k !== 'string' || !CLAIM_SPEND_FIELDS.has(k)) return false;
    const desc = Object.getOwnPropertyDescriptor(c, k);
    if (!desc || !Object.hasOwn(desc, 'value')) return false;
  }
  for (const k of CLAIM_SPEND_FIELDS) {
    if (k !== 'backer_handle' && !Object.hasOwn(c, k)) return false;
  }
  if (typeof c.expires_at !== 'string' || !ISO_UTC_RE.test(c.expires_at)) return false;
  let expMs;
  try { expMs = expiry(c.expires_at); } catch { return false; }
  const nowMs = options.nowMs ?? Date.now();
  if (!Number.isFinite(nowMs) || expMs <= nowMs || expMs > nowMs + MAX_CLAIM_LIFETIME_MS) return false;
  return verified(c, claimSpendStatement, {...options, nowMs, keyField: 'spender_pubkey', sigField: 'signature'});
}

export const encodeClaimHeader = encodeTabHeader;
export const decodeClaimHeader = decodeTabHeader;

// Wave 73: request commitments for the metered audit tool (POST /pilot/v1/tabs/tools/audit). A voucher's or claim's
// deliverable_sha256 binds the payment to exactly one request, as the server recomputes it:
//   diff mode:   sha256(canonical_ascii({diff_sha256, focus, tier}))
//   pr_ref mode: sha256(canonical_ascii({focus, pr_ref, tier}))
// Python twin: python/src/valun/tab.py (normalize_pr_ref, clean_tab_audit_focus, tab_audit_request_sha256).
export const TAB_AUDIT_TIERS = Object.freeze(['fast', 'deep']);
export const TAB_AUDIT_FOCUS_MAX = 200;
const PR_REF_MAX = 200;
const PR_NUMBER_MAX = 10_000_000;
const PR_URL_RE = /^https:\/\/github\.com\/([A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100})\/pull\/([1-9][0-9]{0,7})\/?$/;
const PR_SHORT_RE = /^([A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100})#([1-9][0-9]{0,7})$/;
// JavaScript's \s and String.prototype.trim set, spelled out so Python matches it exactly.
const FOCUS_SPACE = '\\t\\n\\v\\f\\r \\xa0\\u{1680}\\u{2000}-\\u{200a}\\u{2028}\\u{2029}\\u{202f}\\u{205f}\\u{3000}\\u{feff}';
const FOCUS_SPACE_RUN_RE = new RegExp(`[${FOCUS_SPACE}]+`, 'gu');
const FOCUS_TRIM_RE = new RegExp(`^[${FOCUS_SPACE}]+|[${FOCUS_SPACE}]+$`, 'gu');
const FOCUS_LONE_SURROGATE_RE = /[\u{d800}-\u{dfff}]/gu;
const FOCUS_BIDI_RE = /[\u{202a}-\u{202e}\u{2066}-\u{2069}\u{061c}]/gu;
const FOCUS_HEX64_RE = /(?<![A-Za-z0-9_])[0-9A-Fa-f]{64}(?![A-Za-z0-9_])/g;

/** `owner/repo#N` (repo lowercased) from `owner/repo#N` or `https://github.com/owner/repo/pull/N`; the server's
 * parsePrRef rules: at most 200 characters, no `.`/`..` segment, 1 <= N <= 10000000. Throws on anything else. */
export function normalizePrRef(ref) {
  const bad = () => { throw new Error('invalid pr_ref: use owner/repo#N or https://github.com/owner/repo/pull/N'); };
  if (typeof ref !== 'string' || ref.length > PR_REF_MAX) bad();
  const m = PR_URL_RE.exec(ref) ?? PR_SHORT_RE.exec(ref);
  if (!m || m[1].split('/').some(s => s === '.' || s === '..')) bad();
  const n = Number(m[2]);
  if (!Number.isSafeInteger(n) || n < 1 || n > PR_NUMBER_MAX) bad();
  return `${m[1].toLowerCase()}#${n}`;
}

/** The audit focus exactly as the CLIs send (and commit to) it: lone surrogates as U+FFFD, bidi controls removed,
 * control characters and whitespace runs as one space, trimmed, 64-hex runs redacted, cut to 200 UTF-16 units without
 * splitting a character, trimmed again. Idempotent; '' for anything that is not a non-empty string. */
export function cleanTabAuditFocus(focus) {
  if (typeof focus !== 'string' || !focus) return '';
  const s = focus
    .replace(FOCUS_LONE_SURROGATE_RE, '\u{fffd}')
    .replace(FOCUS_BIDI_RE, '')
    .replace(/[\x00-\x1f\x7f]+/g, ' ')
    .replace(FOCUS_SPACE_RUN_RE, ' ')
    .replace(FOCUS_TRIM_RE, '')
    .replace(FOCUS_HEX64_RE, '[REDACTED]');
  let out = '', units = 0;
  for (const ch of s) {
    if (units + ch.length > TAB_AUDIT_FOCUS_MAX) break;
    out += ch;
    units += ch.length;
  }
  return out.replace(FOCUS_TRIM_RE, '');
}

/** The deliverable_sha256 a voucher or claim spend must carry for one audit request: {tier ('fast' default),
 * focus ('' default: the exact string sent), and one of diff (text), diff_sha256 (64 lowercase hex) or pr_ref}. */
export function tabAuditRequestSha256(request = {}) {
  if (!request || typeof request !== 'object' || Array.isArray(request)) throw new Error('invalid tab audit request');
  const has = key => request[key] !== undefined && request[key] !== null;
  const tier = has('tier') ? request.tier : 'fast';
  if (!TAB_AUDIT_TIERS.includes(tier)) throw new Error('invalid tier');
  const focus = has('focus') ? request.focus : '';
  if (typeof focus !== 'string') throw new Error('invalid focus');
  if (has('pr_ref')) {
    if (has('diff') || has('diff_sha256')) throw new Error('pr_ref cannot be combined with diff or diff_sha256');
    return sha256(canonical({focus, pr_ref: normalizePrRef(request.pr_ref), tier}));
  }
  if (has('diff') && has('diff_sha256')) throw new Error('pass diff or diff_sha256, not both');
  let diffSha;
  if (has('diff')) {
    if (typeof request.diff !== 'string') throw new Error('invalid diff');
    diffSha = sha256(request.diff);
  } else if (has('diff_sha256')) {
    diffSha = hex(request.diff_sha256, 32);
  } else {
    throw new Error('tab audit request needs diff, diff_sha256, or pr_ref');
  }
  return sha256(canonical({diff_sha256: diffSha, focus, tier}));
}

function receipt(v, digest) {
  return {
    protocol: 'valun-deliverable/1', network: v.network, tab_id: v.tab_id,
    call_seq: v.call_seq, cumulative_amount: v.cumulative_amount, deliverable_sha256: digest,
  };
}
async function serialized(store, action) {
  const prior = locks.get(store) ?? Promise.resolve();
  let release;
  const next = new Promise(resolve => { release = resolve; });
  locks.set(store, next);
  await prior;
  try { return await action(); } finally { release(); if (locks.get(store) === next) locks.delete(store); }
}

/** Drop-in middleware for MCP tool handlers and Node HTTP `(req, res)` servers.
 * Vouchers are verified offline in <1ms via secp256k1 Basis Schnorr and consumed before execution.
 */
function getDefaultStore(network, payeeHandle) {
  const key = `${network}:${payeeHandle}`;
  if (!defaultStores.has(key)) defaultStores.set(key, new Map());
  return defaultStores.get(key);
}

export function withValunTab(handler, options = {}) {
  const challenge = createTabChallenge(options);
  const store = options.store ?? getDefaultStore(challenge.network, challenge.payee_handle);
  if (typeof options.payerPublicKey !== 'string' && typeof options.resolvePayer !== 'function' && typeof options.resolveSpender !== 'function')
    throw new Error('payerPublicKey, resolvePayer, or resolveSpender is required');
  if (options.acceptTransferableClaims === true && typeof options.verifyClaim !== 'function')
    throw new Error('verifyClaim is required when acceptTransferableClaims is true');
  if (!['tool', 'http', undefined].includes(options.mode)) throw new Error('invalid mode');
  async function authorize(ctx, execute) {
    const headers = ctx && typeof ctx === 'object' && ctx.headers && typeof ctx.headers === 'object' ? ctx.headers : {};
    const tabRaw = headers['x-valun-tab'] ?? headers['X-Valun-Tab'];
    const claimRaw = headers['x-valun-claim'] ?? headers['X-Valun-Claim'];
    const hasTab = (typeof tabRaw === 'string' && tabRaw.length > 0) || Boolean(ctx?.voucher);
    const hasClaim = (typeof claimRaw === 'string' && claimRaw.length > 0) || Boolean(ctx?.claim);
    if (hasTab && hasClaim) return {status: 402, challenge, error: 'ambiguous_payment_header'};
    // H3: Transferable claims are strictly opt-in (acceptTransferableClaims: true) with mandatory verifyClaim + per-claim cap.
    if (hasClaim && options.acceptTransferableClaims === true) {
      let claim, claimCap;
      try {
        claim = typeof claimRaw === 'string' && claimRaw ? decodeClaimHeader(claimRaw) : ctx?.claim;
        if (!claim) return {status: 402, challenge};
        const resolver = options.resolveSpender ?? options.resolvePayer;
        const key = resolver ? await resolver(claim.spender_handle) : options.payerPublicKey;
        const nowMs = options.nowMs?.() ?? Date.now();
        if (!key || !verifyClaimSpend(claim, {publicKey: key, nowMs})) throw new Error('invalid claim');
        if (claim.network !== challenge.network || claim.payee_handle !== challenge.payee_handle) throw new Error('challenge mismatch');
        if (challenge.expires_at && expiry(claim.expires_at) > expiry(challenge.expires_at)) throw new Error('claim expires after challenge');
        if (claim.consideration_micro_credits < challenge.unit_price) throw new Error('underpriced claim');
        if (typeof options.computeRequestDigest === 'function') {
          const expectedDigest = await options.computeRequestDigest(ctx);
          if (typeof expectedDigest !== 'string' || claim.deliverable_sha256 !== expectedDigest.toLowerCase()) {
            throw new Error('request digest mismatch');
          }
        } else if (typeof options.expectedDeliverableSha === 'string' && claim.deliverable_sha256 !== options.expectedDeliverableSha.toLowerCase()) {
          throw new Error('request digest mismatch');
        }
        if (options.acceptedBackers && !options.acceptedBackers.includes(claim.backer_handle || 'none')) throw new Error('backer refused');
        if (options.acceptedIssuers && !options.acceptedIssuers.includes(claim.issuer_handle)) throw new Error('issuer refused');
        const decision = await options.verifyClaim(claim);
        if (decision === true) {
          claimCap = claim.amount_micro_credits;
        } else if (decision && typeof decision === 'object' && decision.ok === true
          && Number.isSafeInteger(decision.max_amount_micro_credits) && decision.max_amount_micro_credits >= claim.amount_micro_credits) {
          claimCap = decision.max_amount_micro_credits;
        } else {
          throw new Error('claim policy refused');
        }
      } catch { return {status: 402, challenge, error: 'invalid_claim_spend'}; }
      const storeKey = `claim:${claim.nonce}`;
      const spentKey = `claim_spent:${claim.claim_kind}:${claim.claim_id}`;
      const action = async () => {
        const prev = await store.get(storeKey);
        if (prev) return {status: 402, challenge, error: 'replay_nonce'};
        const priorSpent = Number(await store.get(spentKey) ?? 0);
        if (!Number.isSafeInteger(priorSpent) || priorSpent < 0 || priorSpent + claim.amount_micro_credits > claimCap) {
          return {status: 402, challenge, error: 'insufficient_claim_balance'};
        }
        await store.set(storeKey, {...claim, _pending: true});
        await store.set(spentKey, priorSpent + claim.amount_micro_credits);
        try {
          const {result, digest} = await execute();
          const r = {
            protocol: 'valun-deliverable/1', network: claim.network, tab_id: claim.nonce,
            call_seq: 1, cumulative_amount: claim.consideration_micro_credits, deliverable_sha256: digest,
          };
          // RT70-04: Preserve the signed claim untouched so offline verifyClaimSpend(stored) stays true; store receipt separately.
          await store.set(storeKey, {...claim});
          await store.set(`claim_receipt:${claim.nonce}`, r);
          return {status: 200, payment_mode: 'transferable_claim', result, receipt: r};
        } catch (err) {
          if (typeof store.delete === 'function') await store.delete(storeKey);
          else await store.set(storeKey, undefined);
          if (priorSpent === 0 && typeof store.delete === 'function') await store.delete(spentKey);
          else await store.set(spentKey, priorSpent);
          throw err;
        }
      };
      return typeof store.withLock === 'function' ? store.withLock(spentKey, action) : serialized(store, action);
    }
    let voucher;
    try {
      voucher = typeof tabRaw === 'string' && tabRaw ? decodeTabHeader(tabRaw) : ctx?.voucher;
      if (!voucher) return {status: 402, challenge};
      const key = options.resolvePayer ? await options.resolvePayer(voucher.payer_handle) : options.payerPublicKey;
      if (!key || !verifyTabVoucher(voucher, {publicKey: key, nowMs: options.nowMs?.() ?? Date.now()})) throw new Error('invalid voucher');
      for (const k of ['network', 'payee_handle', 'unit_price', 'mandate_cap', 'expires_at'])
        if (voucher[k] !== challenge[k]) throw new Error('challenge mismatch');
      if (options.acceptedBackers && !options.acceptedBackers.includes(voucher.backer_handle || 'none')) throw new Error('backer refused');
    } catch { return {status: 402, challenge, error: 'invalid_voucher'}; }
    const pkOf = v => v.payer_pubkey ?? v.pubkey;
    const action = async () => {
      const previous = await store.get(voucher.tab_id);
      if (previous && (previous._pending || pkOf(voucher) !== pkOf(previous) || voucher.payer_handle !== previous.payer_handle
          || voucher.call_seq <= previous.call_seq || voucher.cumulative_amount < previous.cumulative_amount + voucher.unit_price
          || voucher.deliverable_sha256 !== previous.deliverable_sha256)) return {status: 402, challenge, error: 'replay_or_rollback'};
      if (!previous && (voucher.call_seq !== 1 || voucher.cumulative_amount !== voucher.unit_price || voucher.deliverable_sha256 !== EMPTY_HASH))
        return {status: 402, challenge, error: 'replay_or_rollback'};
      await store.set(voucher.tab_id, {...voucher, _pending: true});
      try {
        const {result, digest} = await execute();
        const r = receipt(voucher, digest);
        await store.set(voucher.tab_id, {...voucher, deliverable_sha256: digest});
        return {status: 200, result, receipt: r};
      } catch (err) {
        if (previous === undefined) {
          if (typeof store.delete === 'function') await store.delete(voucher.tab_id);
          else await store.set(voucher.tab_id, undefined);
        } else {
          await store.set(voucher.tab_id, previous);
        }
        throw err;
      }
    };
    return typeof store.withLock === 'function' ? store.withLock(voucher.tab_id, action) : serialized(store, action);
  }
  return async function wrapped(input, ctx = {}) {
    const http = options.mode === 'http' || (options.mode !== 'tool' && typeof ctx.setHeader === 'function' && typeof ctx.end === 'function');
    if (!http) return authorize(ctx, async () => { const result = await handler(input, ctx); return {result, digest: sha256(canonical(result))}; });
    const res = ctx;
    let body, saved;
    const answer = await authorize(input, async () => {
      const chunks = [];
      saved = {write: res.write, end: res.end, writeHead: res.writeHead, flushHeaders: res.flushHeaders};
      let finish;
      const ended = new Promise(resolve => { finish = resolve; });
      const append = (chunk) => {
        if (chunk == null) return;
        chunks.push(chunk instanceof Uint8Array ? chunk : utf8(String(chunk)));
      };
      res.write = (chunk, encoding, callback) => { append(chunk); (typeof encoding === 'function' ? encoding : callback)?.(); return true; };
      res.end = (chunk, encoding, callback) => { append(chunk); finish(); (typeof encoding === 'function' ? encoding : callback)?.(); return res; };
      res.writeHead = (status, message, headers) => {
        res.statusCode = status;
        if (typeof message === 'string') res.statusMessage = message;
        for (const [k, v] of Object.entries(headers ?? (typeof message === 'object' ? message : {}))) res.setHeader(k, v);
        return res;
      };
      res.flushHeaders = () => {};
      try { await handler(input, res); await ended; body = concatBytes(...chunks); return {result: null, digest: sha256(body)}; }
      finally { Object.assign(res, saved); }
    });
    if (answer.status !== 200) {
      res.statusCode = 402; res.setHeader('WWW-Authenticate', 'ValunTab realm="valun-tab-challenge/1"');
      res.setHeader('Content-Type', 'application/json'); res.end(canonical(answer));
    } else {
      res.setHeader('X-Valun-Deliverable', encodeTabHeader(answer.receipt));
      res.end(body);
    }
  };
}

/** Client-side tab accumulator enforcing an owner mandate cap and optional output schema check. */
export class TabClient {
  constructor({secret, challenge, payer_handle, mandate_cap = challenge?.mandate_cap, backer_handle = 'none', schemaCheck}) {
    this.secret = secret; this.challenge = createTabChallenge(challenge); this.payer_handle = text(payer_handle);
    this.mandate_cap = integer(mandate_cap, 'mandate_cap', 1); this.backer_handle = backer_handle; this.schemaCheck = schemaCheck;
    this.tab_id = this.challenge.tab_id; this.call_seq = 0; this.cumulative_amount = 0; this.deliverable_sha256 = EMPTY_HASH; this.busy = false;
    this.lastVoucher = null;
  }
  async call(transport, input, ctx = {}) {
    if (this.busy) throw new Error('tab call already in progress');
    this.busy = true;
    try {
      const amount = this.cumulative_amount + this.challenge.unit_price;
      if (amount > this.mandate_cap || amount > this.challenge.mandate_cap) throw new Error('mandate cap exceeded');
      const voucher = signTabVoucher({
        ...this.challenge, payer_handle: this.payer_handle, backer_handle: this.backer_handle,
        call_seq: this.call_seq + 1, cumulative_amount: amount, deliverable_sha256: this.deliverable_sha256,
      }, this.secret);
      const response = await transport(input, {...ctx, voucher, headers: {...ctx.headers, 'X-Valun-Tab': encodeTabHeader(voucher)}});
      if (response.status !== 200) throw new Error(response.error ?? 'tab payment refused');
      if (this.schemaCheck && !(await this.schemaCheck(response.result))) throw new Error('schema check failed');
      const r = response.receipt;
      if (!r || r.protocol !== 'valun-deliverable/1' || r.network !== voucher.network || r.tab_id !== this.tab_id
          || r.call_seq !== voucher.call_seq || r.cumulative_amount !== amount || r.deliverable_sha256 !== sha256(canonical(response.result)))
        throw new Error('invalid deliverable receipt');
      this.call_seq = voucher.call_seq; this.cumulative_amount = amount; this.deliverable_sha256 = r.deliverable_sha256;
      this.lastVoucher = voucher;
      return response;
    } finally { this.busy = false; }
  }
}
