/** Zero-card offline vouchers (`valun-tab-voucher/1`). Browser-safe; zero Node built-ins. */
import {randomBytes} from './random.js';
import {bytesToHex, concatBytes, utf8} from './bytes.js';
import {text, integer, hex, expiry, statement, signed, verified, canonical, sha256} from './engine_common.js';
const locks = new WeakMap();
const defaultStores = new Map();
const EMPTY_HASH = '0'.repeat(64);
const TAB_ID_RE = /^vtab_[0-9a-f]{16}$/;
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
  if (typeof options.payerPublicKey !== 'string' && typeof options.resolvePayer !== 'function')
    throw new Error('payerPublicKey or resolvePayer is required');
  if (!['tool', 'http', undefined].includes(options.mode)) throw new Error('invalid mode');
  async function authorize(ctx, execute) {
    let voucher;
    try {
      const headers = ctx && typeof ctx === 'object' && ctx.headers && typeof ctx.headers === 'object' ? ctx.headers : {};
      const header = headers['x-valun-tab'] ?? headers['X-Valun-Tab'];
      voucher = typeof header === 'string' && header ? decodeTabHeader(header) : ctx?.voucher;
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
