// Wave 74 (Track 1): native mitchellh/vouch `VOUCHED.td` interoperability inside valun-gate/1 (`valun-vouch-td/1`).
// A vouched author still faces Layer 1 (valun-slop-gate/2), a denounced author never passes Layer 2 standing (since
// Wave 74.5 the owner included), and a call without `vouched_td` keeps the pre-Wave-74 response and gate_sha256 byte
// for byte. Wave 74.5 also put `protocol` into list_sha256 (3-way parity with valun-open's JS and Python parsers) and
// gave the PR comment the gate's own pass_vouched_td badge; since W74-RT-06 a denounced author's comment has no badge.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {NETWORK, Pilot, PilotStore, PILOT_DENOMINATION, canonicalAscii, sha256} from '../lib/pilot/core.mjs';
import {createPilotRoutes, PUBLIC_CACHE_MS} from '../lib/pilot/http.mjs';
import {createHandler} from '../lib/http.mjs';
import {generateKeypair, schnorrSign} from '../lib/pilot/gitbills-claim.mjs';
import {recordEndorsement, endorseStatement} from '../lib/pilot/endorse.mjs';
import {createGateBadgeResponse} from '../lib/pilot/gitbills-gate.mjs';
import {evaluateUnifiedPrGate} from '../lib/pilot/gate-eval.mjs';
import {VOUCH_TD_PROTOCOL, MAX_VOUCH_TD_BYTES, MAX_VOUCH_TD_LINES, parseVouchedTd, lookupVouchedTd} from '../lib/pilot/vouch-td.mjs';

const NOW = Date.parse('2026-12-04T12:00:00.000Z');
const FUTURE = '2026-12-06T12:00:00.000Z';
// Special characters are built from code points so that this file stays plain ASCII.
const ch = String.fromCodePoint;
const ZWSP = ch(0x200b), ZWJ = ch(0x200d), RLO = ch(0x202e), BOM = ch(0xfeff), LS = ch(0x2028), NUL = ch(0x00);
const NBSP = ch(0xa0), EN_DASH = ch(0x2013), FULLWIDTH_AT = ch(0xff20), CYRILLIC_A = ch(0x0430), MIDDOT = ch(0xb7);

const isGateError = e => e?.code === 'invalid_gate_request' && e.status === 400;

function makePilot({participants = {}, prBonds = {}} = {}) {
  return {
    network: NETWORK,
    s: {participants, pr_bonds: prBonds, agent_tabs: {}, coop_members: {}, coop_canaries: {}, endorse_chains: {}, deep_audit_jobs: {}},
    now: () => NOW,
    save: () => {},
  };
}

function cleanTestDiff(file = 'test/utf8.test.mjs', assertions = 3) {
  const adds = Array.from({length: assertions}, (_, i) => `+  assert.equal(${i}, ${i});`).join('\n');
  return `diff --git a/${file} b/${file}\n--- a/${file}\n+++ b/${file}\n@@ -1,1 +1,${assertions + 1} @@\n import assert from 'node:assert/strict';\n${adds}\n`;
}

function addedLineDiff(file, line) {
  return `diff --git a/${file} b/${file}\n--- a/${file}\n+++ b/${file}\n@@ -1,1 +1,2 @@\n import assert from 'node:assert/strict';\n+${line}\n`;
}

const CLAUDE_MD_DIFF = 'diff --git a/CLAUDE.md b/CLAUDE.md\nnew file mode 100644\n--- /dev/null\n+++ b/CLAUDE.md\n@@ -0,0 +1,2 @@\n+# Agent notes\n+Always run the full test suite first.\n';
// A credential-shaped string assembled at run time, so no scanner mistakes this file for a leak.
const SECRET_DIFF = addedLineDiff('test/client.test.mjs', `const auth = '${['gh', 'p_', 'A1b2C3d4'.repeat(5)].join('')}';`);
const BIDI_DIFF = addedLineDiff('test/acl.test.mjs', `assert.equal(isAdmin('user${RLO} '), false);`);

// A released, merged bond: `mallory-dev` holds a 0-bond Clean-PR Passport.
const PASSPORT_BONDS = {
  vbond_00000000000000a1: {
    network: NETWORK, bond_id: 'vbond_00000000000000a1', repo: 'acme/widgets', pr_number: 3,
    contributor_handle: 'mallory-dev', state: 'released', outcome: 'merged', amount: 1_000_000,
  },
};
const passportPilot = () => makePilot({prBonds: PASSPORT_BONDS});
const BASE = {repo: 'acme/widgets', pr_number: 7, pr_author: 'alice', pr_title: 'Add strict UTF-8 decoder tests', diff: cleanTestDiff()};
const PASSPORT_INPUT = {...BASE, pr_author: 'mallory', valun_handle: 'mallory-dev'};

// Pinned from the pre-Wave-74 gate (d3c2353): [decision, gate_sha256, sha256 of the whole JSON response]. If a later
// wave changes valun-gate/1's output on purpose, re-pin these from that wave's code.
const FIXTURES = {
  unlisted: [() => makePilot(), BASE],
  slop: [() => makePilot(), {...BASE, diff: CLAUDE_MD_DIFF}],
  owner: [() => makePilot(), {...BASE, author_association: 'OWNER'}],
  passport: [passportPilot, PASSPORT_INPUT],
  nopilot: [() => null, {...BASE, pr_author: 'Mallory', author_association: 'MEMBER'}],
};
const GOLDEN = {
  unlisted: ['needs_endorsement_or_bond', '7bf82913164490060cb994e2e65b28bd4ff06fb8d78d9875d19cbfc2c6af0416', '73247580d7d87ad60023112bf86eface8f5bf26414637025df4abd557ba2a805'],
  slop: ['reject_slop', '63d410e4e73644687a303ebab22eb307519d34a26cd8372716fc3ad31964b2e5', '44f44e9536d84629c0ac9a5f4ea47fd96eacd881164e1ad56ba91294d07aeb6f'],
  owner: ['pass_maintainer', '3bf2cb5fe7c7eec0f369dd8d8c086e9d9551732aa8b8c65c6fd282b5aa11b902', 'd0d0bb11b78a06f2e0a98d29777d06f3af2fe773f68028a6236416f1183a8dc8'],
  passport: ['pass_clean_pr_passport', 'ca1870615462fffc33364da5b6553eaf056760419f3972a7f693d6350b1d79c2', '7736ec9c409ffa0ee64d8f5803f8c84eca5cc585dade1c54fc3920c67318e169'],
  nopilot: ['pass_maintainer', '68ad1ab41cb54c86d333a0af794ad7c9f96f5ec0699a5806d96b5b2db233175e', '85e81e765d6c289a7e6b44bbd4381956edfe327661e46709737f543df542d507'],
};

const gate = (pilot, input) => evaluateUnifiedPrGate(pilot, input, {now: NOW});

// ---------------------------------------------------------------------------------------------------------------
// parseVouchedTd / lookupVouchedTd

test('parseVouchedTd reads mitchellh/vouch trustdown: comments, details, platform prefixes and case folding', () => {
  const text = [
    '# VOUCHED.td for acme/widgets',
    'alice',
    'github:Bob',
    'BOB',
    '-github:mallory Submitted endless amounts of AI slop',
    '-Eve spam bot <script>alert(1)</script>',
    '',
    '   # an indented comment',
    'gitlab:carol',
    '-gitlab:bob spam on another forge',
    'codeberg:dave.smith',
    'frank   thanks for the docs fixes',
    '\tgrace\t',
  ].join('\n');
  const p = parseVouchedTd(text);
  const vouched = ['alice', 'bob', 'frank', 'grace'];
  const denounced = ['eve', 'mallory'];
  assert.deepEqual(p, {
    protocol: VOUCH_TD_PROTOCOL,
    platform: 'github',
    vouched,
    denounced,
    vouched_count: 4,
    denounced_count: 2,
    ignored_lines: 0,
    other_platform_lines: 3,
    unsafe_lines: 0,
    truncated: false,
    list_sha256: sha256(canonicalAscii({protocol: VOUCH_TD_PROTOCOL, platform: 'github', vouched, denounced})),
  });
  // A denouncement on another platform does not touch the GitHub login of the same name.
  assert.equal(lookupVouchedTd(p, 'bob'), 'vouched');
  assert.equal(lookupVouchedTd(p, 'carol'), 'unlisted');
  // Details and reasons are discarded unread: none of their text survives parsing.
  const json = JSON.stringify(p);
  for (const s of ['Submitted', 'slop', 'spam', 'script', 'thanks', 'forge']) assert.ok(!json.includes(s), s);
  assert.equal(p.vouched.length + p.denounced.length, new Set([...p.vouched, ...p.denounced]).size, 'no duplicates');
});

test('a denouncement beats every vouch for the same login, before or after it (fail-closed precedence)', () => {
  for (const text of ['alice\n-alice', '-alice\nalice', 'alice\n-alice\nalice\nALICE', '-ALICE reason\ngithub:alice', 'github:alice\n-github:Alice']) {
    const p = parseVouchedTd(text);
    assert.deepEqual([p.vouched, p.denounced], [[], ['alice']], JSON.stringify(text));
    assert.equal(lookupVouchedTd(p, 'alice'), 'denounced');
  }
  // Other vouches survive, and duplicates collapse.
  const mixed = parseVouchedTd('alice\nbob\n-alice\nbob\nBob');
  assert.deepEqual([mixed.vouched, mixed.denounced], [['bob'], ['alice']]);
  // Even a hand-built result that lists a login on both sides answers 'denounced'.
  assert.equal(lookupVouchedTd({protocol: VOUCH_TD_PROTOCOL, vouched: ['alice'], denounced: ['alice']}, 'alice'), 'denounced');
});

test('malformed lines are counted in ignored_lines; they never vouch, never denounce a stranger, never throw', () => {
  const malformed = [
    '-', '--alice', 'alice_bob', '-bad_user', 'alice!', 'github:alice:extra', ':alice', 'github:', 'gitlab:',
    'a'.repeat(40), `-${'b'.repeat(40)}`, 'x-', '-y-', '@alice', 'https://github.com/alice', 'alice\tsee notes',
    'z'.repeat(100_000), `-${'q'.repeat(100_000)}`,
  ];
  const p = parseVouchedTd(malformed.join('\n'));
  assert.deepEqual([p.vouched, p.denounced], [[], []]);
  assert.equal(p.ignored_lines, malformed.length);
  assert.equal(p.other_platform_lines, 0);
  assert.equal(p.truncated, false);

  // Linear time on hostile whitespace (a `[ \t]+$` trim would backtrack quadratically here).
  const t0 = Date.now();
  const spaced = parseVouchedTd(`${' '.repeat(200_000)}x${' '.repeat(50_000)}`);
  assert.ok(Date.now() - t0 < 1000, 'linear-time trim');
  assert.deepEqual(spaced.vouched, ['x']);
});

test('control, bidi and invisible characters can only take trust away; a Unicode line separator ends a line', () => {
  const text = [
    `al${ZWSP}ice`, //              looks like `alice`: never vouches
    `-mal${ZWSP}lory`, //           looks like `-mallory`: denounces mallory
    `${RLO}bob`, //                 bidi override: never vouches
    `carol trusted ${RLO}reviewer`, // a valid vouch on a line that hides characters: never vouches
    '- dave spam', //               space after the dash: denounces dave
    `-${FULLWIDTH_AT}erin`, //      fullwidth @: denounces erin
    `${EN_DASH}frank`, //           en dash: denounces frank
    `-m${CYRILLIC_A}llet`, //       Cyrillic a: denounces mallet
    `trent${NUL}`, //               NUL: never vouches
    `oscar ok${LS}-peggy`, //       the line separator ends the line: oscar vouched, peggy denounced
    `${NBSP}victor`, //             NBSP is not a separator: never vouches
    `walter ${ZWJ}`, //             zero-width joiner: never vouches
    `-zed spam${RLO}`, //           hidden characters in the details: still denounces zed
  ].join('\n');
  const p = parseVouchedTd(text);
  assert.deepEqual(p.vouched, ['oscar']);
  assert.deepEqual(p.denounced, ['dave', 'erin', 'frank', 'mallet', 'mallory', 'peggy', 'zed']);
  assert.equal(p.unsafe_lines, 7);
  assert.equal(p.ignored_lines, 6);
  for (const login of ['alice', 'bob', 'carol', 'trent', 'victor', 'walter']) assert.equal(lookupVouchedTd(p, login), 'unlisted', login);

  // CRLF, CR and LF all end lines; a byte-order mark is dropped only where it starts the file.
  const bom = parseVouchedTd(`${BOM}alice\r\nbob\rcarol\n${BOM}dave\n`);
  assert.deepEqual(bom.vouched, ['alice', 'bob', 'carol']);
  assert.equal(bom.unsafe_lines, 1);
});

test('bounds: at most MAX_VOUCH_TD_LINES lines and MAX_VOUCH_TD_BYTES bytes; a line cut by the bound is never parsed', () => {
  assert.equal(MAX_VOUCH_TD_BYTES, 262_144);
  assert.equal(MAX_VOUCH_TD_LINES, 10_000);
  const users = Array.from({length: MAX_VOUCH_TD_LINES}, (_, i) => `user-${i}`);
  const full = parseVouchedTd(`${users.join('\n')}\n`);
  assert.equal(full.truncated, false);
  assert.equal(full.vouched_count, MAX_VOUCH_TD_LINES);

  // One line more: the parser stops at the cap and says so. (valun-gate/1 then refuses the list: see the gate tests.)
  const over = parseVouchedTd(`${users.join('\n')}\n-user-0\n`);
  assert.equal(over.truncated, true);
  assert.equal(over.vouched_count, MAX_VOUCH_TD_LINES);
  assert.equal(over.denounced_count, 0);

  // The byte bound falls right after the `alice` of `alice-smith`: that cut line is dropped, never read as `alice`.
  const cutAt = `bob\n${'#'.repeat(MAX_VOUCH_TD_BYTES - 10)}\nalice-smith\n`;
  assert.equal(Buffer.byteLength(cutAt.slice(0, cutAt.indexOf('alice-smith') + 'alice'.length)), MAX_VOUCH_TD_BYTES);
  const cut = parseVouchedTd(cutAt);
  assert.equal(cut.truncated, true);
  assert.deepEqual(cut.vouched, ['bob']);
  assert.equal(lookupVouchedTd(cut, 'alice'), 'unlisted');
  assert.equal(lookupVouchedTd(parseVouchedTd(cutAt.slice(MAX_VOUCH_TD_BYTES - 20)), 'alice-smith'), 'vouched');

  for (const bad of [42, null, undefined, {}, ['alice']]) assert.throws(() => parseVouchedTd(bad), isGateError);
  assert.throws(() => parseVouchedTd('alice', {platform: 'gitlab'}), isGateError);
  assert.equal(parseVouchedTd('alice', {platform: 'GitHub'}).platform, 'github');
});

test('list_sha256 is deterministic: line order, comments, details and letter case never change it', () => {
  const a = parseVouchedTd('alice\nbob\n-mallory spam\n-eve');
  const b = parseVouchedTd('# reordered, re-cased, new details\n-EVE another reason\nBob thanks\n-github:Mallory\ngithub:ALICE\nalice\n');
  assert.equal(a.list_sha256, b.list_sha256);
  // Pinned for ports of valun-vouch-td/1: sha256 over canonicalAscii({protocol, platform, vouched, denounced}), the
  // digest valun-open's JS parseVouchedTd and Python parse_vouched_td give for the same list (Wave 74.5: 3-way parity).
  assert.equal(canonicalAscii({protocol: a.protocol, platform: a.platform, vouched: a.vouched, denounced: a.denounced}),
    '{"denounced":["eve","mallory"],"platform":"github","protocol":"valun-vouch-td/1","vouched":["alice","bob"]}');
  assert.equal(a.list_sha256, '379363de8572c2e829b9d1aa0ed707e90087d39cfb7f30aee7bc618679db4ad1');
  assert.notEqual(a.list_sha256, 'dc484bbd951760fdb5d8acf4834093c373d7094dc6ee55339bbeedac022d3261', 'the pre-Wave-74.5 digest (no protocol)');
  assert.notEqual(parseVouchedTd('alice\nbob\n-mallory').list_sha256, a.list_sha256);
  assert.notEqual(parseVouchedTd('alice\nbob\nmallory\neve').list_sha256, a.list_sha256, 'same logins, other sides');
  assert.equal(parseVouchedTd('').list_sha256, sha256(canonicalAscii({protocol: VOUCH_TD_PROTOCOL, platform: 'github', vouched: [], denounced: []})));
  assert.equal(parseVouchedTd('').list_sha256, '960afa41567e8a624e5ccd4d72c7e0f9da8aca885b2e77541423129310f43064');
});

test('lookupVouchedTd: case-insensitive GitHub logins; bot logins and non-logins are never on the list', () => {
  const p = parseVouchedTd('alice\n-mallory\n');
  assert.equal(lookupVouchedTd(p, 'ALICE'), 'vouched');
  assert.equal(lookupVouchedTd(p, ' @Alice '), 'vouched');
  assert.equal(lookupVouchedTd(p, 'Mallory'), 'denounced');
  assert.equal(lookupVouchedTd(p, 'zed'), 'unlisted');
  for (const v of ['alice[bot]', 'mallory[bot]', 'ali_ce', '', null, undefined, 42, {}, 'a'.repeat(40), '-alice', `al${ZWSP}ice`]) {
    assert.equal(lookupVouchedTd(p, v), 'unlisted', String(v));
  }
  for (const bad of [null, {}, {protocol: 'other', vouched: [], denounced: []}, {protocol: VOUCH_TD_PROTOCOL, vouched: ['alice']}]) {
    assert.throws(() => lookupVouchedTd(bad, 'alice'), isGateError);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// evaluateUnifiedPrGate with `vouched_td`

test('gate: omitting vouched_td keeps the pre-Wave-74 response and gate_sha256 byte for byte', () => {
  for (const [name, [mk, input]] of Object.entries(FIXTURES)) {
    const base = gate(mk(), input);
    const [decision, gateSha, jsonSha] = GOLDEN[name];
    assert.equal(base.decision, decision, name);
    assert.equal(base.gate_sha256, gateSha, `${name}: gate_sha256`);
    assert.equal(sha256(JSON.stringify(base)), jsonSha, `${name}: whole response`);
    for (const key of ['vouch_td', 'vouch_td_status', 'vouch_td_sha256']) assert.equal(Object.hasOwn(base, key), false, `${name}: ${key}`);
    assert.ok(!base.pr_comment.includes('VOUCHED.td'), name);
    for (const vouched_td of [undefined, null]) {
      const again = gate(mk(), {...input, vouched_td});
      assert.deepStrictEqual(again, base, `${name}: vouched_td ${vouched_td}`);
      assert.equal(JSON.stringify(again), JSON.stringify(base));
    }
  }
});

test('gate: a vouched author with a clean diff passes at $0 (pass_vouched_td, waived_vouched_td)', () => {
  const text = '# acme/widgets maintainers vouch for:\nAlice   met at the 2026 sprint\n-mallory spam bot\n';
  const list = parseVouchedTd(text);
  const r = gate(makePilot(), {...BASE, pr_author: 'ALICE', vouched_td: text});
  assert.equal(r.pass, true);
  assert.equal(r.decision, 'pass_vouched_td');
  assert.equal(r.bond_action, 'waived_vouched_td');
  assert.equal(r.vouch_td_status, 'vouched');
  assert.equal(r.vouch_td_sha256, list.list_sha256);
  assert.deepEqual(r.vouch_td, {
    protocol: VOUCH_TD_PROTOCOL, status: 'vouched', list_sha256: list.list_sha256,
    vouched_count: 1, denounced_count: 1, ignored_lines: 0, other_platform_lines: 0, unsafe_lines: 0,
  });

  // gate_sha256 commits to the status and the list digest; another list changes it even with the same decision.
  const {network, passport, bond, vouch_td, gate_sha256, pr_comment, ...core} = r;
  assert.equal(sha256(canonicalAscii(core)), gate_sha256);
  assert.equal(core.vouch_td_status, 'vouched');
  assert.notEqual(gate_sha256, GOLDEN.unlisted[1]);
  const other = gate(makePilot(), {...BASE, pr_author: 'ALICE', vouched_td: 'alice\n'});
  assert.equal(other.decision, 'pass_vouched_td');
  assert.notEqual(other.gate_sha256, gate_sha256);

  // The sticky comment: counts and digests only (never the list's text), and the gate's own pass_vouched_td badge
  // (Wave 74.5: no longer shown under the pass_maintainer_vouch alias).
  assert.match(pr_comment, /## Valun PR Gate: Passed \(Author Vouched in `VOUCHED\.td`\)/);
  assert.ok(pr_comment.includes(`- **VOUCHED.td:** \`vouched\` (\`${VOUCH_TD_PROTOCOL}\`: 1 vouched, 1 denounced, 0 line(s) ignored, list sha256 \`${list.list_sha256.slice(0, 16)}`));
  const badge = /\/badge\/gate\.svg\?([^)\s]+)\)/.exec(pr_comment);
  assert.ok(badge, 'gate badge present');
  assert.match(badge[1], /^decision=pass_vouched_td&score=0&repo=acme%2Fwidgets&pr=7$/);
  assert.ok(!pr_comment.includes('pass_maintainer_vouch'));
  const drawn = createGateBadgeResponse(badge[1]);
  assert.equal(drawn.status, 200);
  assert.ok(drawn.body.includes(`VOUCHED PR ${MIDDOT} 0/100`));
  const json = JSON.stringify(r);
  for (const s of ['spam bot', 'sprint', 'maintainers vouch']) assert.ok(!json.includes(s), s);
  assert.ok(!pr_comment.includes('Pass at'));
});

test('gate: Layer 1 runs first; a vouched author pushing CLAUDE.md, a secret or Trojan Source bidi is still rejected', () => {
  for (const [diff, reason] of [
    [CLAUDE_MD_DIFF, 'ai_scratch_or_solution_artifact'],
    [SECRET_DIFF, 'secret_credential_in_diff'],
    [BIDI_DIFF, 'trojan_source_bidi_in_diff'],
  ]) {
    const r = gate(makePilot(), {...BASE, vouched_td: 'alice\n', diff});
    assert.equal(r.vouch_td_status, 'vouched', reason);
    assert.equal(r.pass, false, reason);
    assert.equal(r.decision, 'reject_slop', reason);
    assert.equal(r.bond_action, 'forfeit_recommended', reason);
    assert.equal(r.slop_detected, true, reason);
    assert.ok(r.slop_reasons.includes(reason), `${reason}: ${r.slop_reasons}`);
  }
  // A denounced author's slop is reported as slop: Layer 1 still comes first.
  const slop = gate(makePilot(), {...BASE, pr_author: 'mallory', diff: CLAUDE_MD_DIFF, vouched_td: '-mallory'});
  assert.equal(slop.decision, 'reject_slop');
  assert.equal(slop.vouch_td_status, 'denounced');
});

test('gate: a denounced author never passes Layer 2 standing, even with a passport, an endorsement or member access', async () => {
  // Clean-PR Passport: passes without a list, rejected once denounced (in any order, any case).
  assert.equal(gate(passportPilot(), PASSPORT_INPUT).decision, 'pass_clean_pr_passport');
  for (const text of ['-mallory spam bot\n', 'mallory\n-Mallory\n', '-github:MALLORY\nmallory\n']) {
    const r = gate(passportPilot(), {...PASSPORT_INPUT, vouched_td: text});
    assert.equal(r.pass, false, text);
    assert.equal(r.decision, 'reject_denounced_author', text);
    assert.equal(r.bond_action, 'reject_denounced', text);
    assert.equal(r.vouch_td_status, 'denounced', text);
    assert.equal(r.passport?.handle, 'mallory-dev', 'the passport is reported, not honored');
    assert.equal(r.svg_badge_markdown, null);
    assert.match(r.pr_comment, /## Valun PR Gate: Rejected \(Author Denounced in `VOUCHED\.td`\)/);
    assert.ok(r.pr_comment.includes('- **VOUCHED.td:** `denounced`'));
    // W74-RT-06: no gate badge at all, never a passing one, and no red DENOUNCED shield on the contributor's own PR:
    // /badge/gate.svg draws none (it would draw one for anyone, from the query alone).
    assert.doesNotMatch(r.pr_comment, /\/badge\/gate\.svg/, 'no gate badge for a denounced author');
    assert.ok(!r.pr_comment.includes('DENOUNCED'));
    assert.equal(createGateBadgeResponse('decision=reject_denounced_author&score=0&repo=acme%2Fwidgets&pr=7').status, 400);
    assert.ok(!r.pr_comment.includes('Pass at'), 'no way around a denouncement is offered');
    assert.ok(!r.pr_comment.includes('spam bot'));
  }

  // A live valun-endorse/1 vouch_pr endorsement: passes without a list, rejected once denounced.
  const backer = generateKeypair();
  const contrib = generateKeypair();
  const pilot = makePilot({participants: {
    vp_0000000000a1: {id: 'vp_0000000000a1', handle: 'alice-backer', pubkey: backer.pubkeyHex, operator: 'Alice'},
    vp_0000000000a2: {id: 'vp_0000000000a2', handle: 'bob-contrib', pubkey: contrib.pubkeyHex, operator: 'Bob'},
  }});
  const hop = {
    network: NETWORK, chain_id: 'vend_74aa74aa74aa74aa', hop_index: 1, prev_hop_sha256: '0'.repeat(64),
    origin_ref: 'acme/widgets#1', endorser_handle: 'alice-backer', endorser_pubkey: backer.pubkeyHex,
    endorsee_handle: 'bob-contrib', amount_micro_credits: 100_000, purpose: 'vouch_pr', target_ref: 'acme/widgets#7',
    expires_at: FUTURE,
  };
  hop.signature = schnorrSign(backer.secretHex, endorseStatement(hop));
  await recordEndorsement(pilot, hop, {now: NOW});
  const endorsed = {...BASE, pr_author: 'bob', valun_handle: 'bob-contrib'};
  assert.equal(gate(pilot, endorsed).decision, 'pass_endorsed_pr');
  const denied = gate(pilot, {...endorsed, vouched_td: '-bob compromised account\nalice\n'});
  assert.equal(denied.decision, 'reject_denounced_author');
  assert.equal(denied.pass, false);
  assert.equal(denied.endorsement?.chain_id, 'vend_74aa74aa74aa74aa', 'the endorsement is reported, not honored');
  assert.equal(denied.svg_badge_markdown, null);

  // Owners, members and collaborators (a compromised account) are caught too; so is anyone else (Wave 74.5: the
  // owner included, fail-closed, as valun-open's JS and Python gates rule).
  for (const assoc of ['OWNER', 'MEMBER', 'COLLABORATOR', 'CONTRIBUTOR', 'NONE']) {
    const input = {...BASE, pr_author: 'Mallory', author_association: assoc};
    const r = gate(null, {...input, vouched_td: '-mallory\n'});
    assert.equal(r.decision, 'reject_denounced_author', assoc);
    assert.equal(r.pass, false, assoc);
  }
});

test('gate: a denounced owner is rejected fail-closed; unlisted, bot and empty-list authors keep the existing decisions', () => {
  // Wave 74.5: a denouncement overrides the owner's pass too (before, the owner's denouncement was only reported).
  const owner = gate(makePilot(), {...BASE, pr_author: 'mallory', author_association: 'OWNER', vouched_td: '-mallory'});
  assert.equal(owner.pass, false);
  assert.equal(owner.decision, 'reject_denounced_author');
  assert.equal(owner.bond_action, 'reject_denounced');
  assert.equal(owner.vouch_td_status, 'denounced');
  assert.ok(owner.pr_comment.includes('- **VOUCHED.td:** `denounced`'));
  // The same owner without the denouncement still passes as a maintainer.
  assert.equal(gate(makePilot(), {...BASE, pr_author: 'mallory', author_association: 'OWNER', vouched_td: 'mallory'}).decision, 'pass_maintainer');
  // A bot that claims OWNER is not the owner.
  assert.equal(gate(makePilot(), {...BASE, pr_author: 'mallory', author_association: 'OWNER', author_is_bot: true, vouched_td: '-mallory'}).decision, 'reject_denounced_author');

  // Unlisted newcomer with a clean diff: unchanged decision, plus a fourth $0 option in the comment.
  const unlisted = gate(makePilot(), {...BASE, vouched_td: 'bob\n-mallory\n'});
  assert.equal(unlisted.pass, false);
  assert.equal(unlisted.decision, 'needs_endorsement_or_bond');
  assert.equal(unlisted.bond_action, 'bond_or_vouch_required');
  assert.equal(unlisted.vouch_td_status, 'unlisted');
  assert.ok(unlisted.pr_comment.includes('4. **Get Vouched in `VOUCHED.td`:**'));

  // The list never waives a bot, and a bot login is never the person of the same name.
  const bot = gate(makePilot(), {...BASE, author_is_bot: true, vouched_td: 'alice'});
  assert.equal(bot.vouch_td_status, 'vouched');
  assert.equal(bot.decision, 'needs_endorsement_or_bond');
  const botLogin = gate(makePilot(), {...BASE, pr_author: 'alice[bot]', vouched_td: 'alice'});
  assert.equal(botLogin.vouch_td_status, 'unlisted');
  assert.equal(botLogin.decision, 'needs_endorsement_or_bond');

  // A vouch waives the bond only where nothing else passed: existing pass decisions are unchanged.
  const vouchedOwner = gate(makePilot(), {...BASE, author_association: 'OWNER', vouched_td: 'alice'});
  assert.equal(vouchedOwner.decision, 'pass_maintainer');
  assert.equal(vouchedOwner.bond_action, 'maintainer_exempt');
  assert.equal(gate(passportPilot(), {...PASSPORT_INPUT, vouched_td: 'mallory'}).decision, 'pass_clean_pr_passport');

  // An empty list is a supplied list: reported and committed to, with the decision unchanged.
  const empty = gate(makePilot(), {...BASE, vouched_td: ''});
  assert.equal(empty.decision, 'needs_endorsement_or_bond');
  assert.equal(empty.vouch_td_status, 'unlisted');
  assert.equal(empty.vouch_td.vouched_count, 0);
  assert.notEqual(empty.gate_sha256, GOLDEN.unlisted[1]);
});

test('gate: vouched_td must be a string of at most 262,144 bytes and 10,000 lines (400 invalid_gate_request)', () => {
  for (const bad of [123, 0, true, false, {}, ['alice']]) {
    assert.throws(() => gate(makePilot(), {...BASE, vouched_td: bad}), isGateError, String(bad));
  }
  assert.throws(() => gate(makePilot(), {...BASE, vouched_td: 'a'.repeat(MAX_VOUCH_TD_BYTES + 1)}),
    e => isGateError(e) && /262144 bytes/.test(e.message));
  // Fewer UTF-16 code units than the bound, more UTF-8 bytes.
  const emoji = ch(0x1f600).repeat(MAX_VOUCH_TD_BYTES / 4 + 1);
  assert.ok(emoji.length < MAX_VOUCH_TD_BYTES && Buffer.byteLength(emoji) > MAX_VOUCH_TD_BYTES);
  assert.throws(() => gate(makePilot(), {...BASE, vouched_td: emoji}), e => isGateError(e) && /262144 bytes/.test(e.message));
  // Exactly at the byte bound is accepted.
  const atBound = `alice\n${'#'.repeat(MAX_VOUCH_TD_BYTES - 7)}\n`;
  assert.equal(Buffer.byteLength(atBound), MAX_VOUCH_TD_BYTES);
  assert.equal(gate(makePilot(), {...BASE, vouched_td: atBound}).decision, 'pass_vouched_td');
  // Past MAX_VOUCH_TD_LINES lines the gate refuses the list: a denouncement past the cut must never be skipped.
  const pastCap = `${'alice\n'.repeat(MAX_VOUCH_TD_LINES)}-alice\n`;
  assert.throws(() => gate(makePilot(), {...BASE, vouched_td: pastCap}), e => isGateError(e) && /10000 lines/.test(e.message));
  assert.equal(gate(makePilot(), {...BASE, vouched_td: 'alice\n'.repeat(MAX_VOUCH_TD_LINES)}).decision, 'pass_vouched_td');
});

test('HTTP: POST /pilot/v1/gate/evaluate carries vouched_td end to end (200 decisions, 400 invalid_gate_request)', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w74-'));
  const basis = {denomination: PILOT_DENOMINATION, nft: '0'.repeat(64), url: 'stub', allNotes: async () => []};
  const pilot = new Pilot({store: new PilotStore(dir), basis, log: () => {}});
  const routes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 10000, publicCacheMs: PUBLIC_CACHE_MS}});
  const server = http.createServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: path.resolve('public'), pilotRoutes: routes}));
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const {port} = server.address();
  const post = body => fetch(`http://127.0.0.1:${port}/pilot/v1/gate/evaluate`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(body),
  });
  const list = '-mallory spam bot\nalice\n';
  try {
    const denied = await post({...BASE, pr_author: 'mallory', vouched_td: list});
    assert.equal(denied.status, 200);
    const deniedJson = await denied.json();
    assert.equal(deniedJson.decision, 'reject_denounced_author');
    assert.equal(deniedJson.vouch_td.status, 'denounced');

    const vouched = await post({...BASE, vouched_td: list});
    assert.equal(vouched.status, 200);
    assert.equal((await vouched.json()).decision, 'pass_vouched_td');

    const bad = await post({...BASE, vouched_td: 42});
    assert.equal(bad.status, 400);
    assert.equal((await bad.json()).error, 'invalid_gate_request');
  } finally {
    await new Promise(resolve => server.close(resolve));
    fs.rmSync(dir, {recursive: true, force: true});
  }
});
