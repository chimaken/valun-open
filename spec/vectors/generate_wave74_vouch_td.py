"""Wave 74 red-team vectors (W74-RT-01, W74-RT-19): spec/vectors/wave74-vouch-td-parity.json, which every
valun-vouch-td/1 reader must answer alike, list for list: the server (valun-app lib/pilot/vouch-td.mjs), JavaScript's
parseVouchedTd / lookupVouchedTd (js/src/gate.js) and Python's parse_vouched_td / lookup_vouched_td
(python/src/valun/gate.py). js/test/wave74-rt-hardening.test.js and python/tests/test_wave74_rt_hardening.py replay it.

  report    the 19 parity vectors of the W74-RT-01 audit: 16 on which the pre-fix clients read the list otherwise than
            the server (a denouncement lost, or a vouch the server refuses) and 3 on which all agreed. Each records the
            server's own answer from the audit (`server`); this generator refuses to write a file whose Python answer
            differs from it.
  fold      W74-RT-19 (a whitespace run of any length between the dash and the login) and the other shapes of the
            denouncement fold: hidden, bidi and tag characters, dashes, confusables, other platforms, lone surrogates.
  bounds    the 262,144-byte and 10,000-line bounds: a list cut by either is `truncated` (parse_vouched_td reports it;
            the gates refuse it, W74-RT-02).

A vector holds `text`, or `parts` ([fragment, repeat] pairs, joined in order) for the long ones. `expect` is the whole
parse result; `lookups` are [login, status] pairs. Run from the repository root:
python spec/vectors/generate_wave74_vouch_td.py (--check: exit 1 when the file is not what it writes). Standard library
and this repository's python/src only; the file is the same on every run.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(ROOT, 'python', 'src'))
from valun import gate as vg  # noqa: E402

OUT = os.path.join(HERE, 'wave74-vouch-td-parity.json')
PROTOCOL = 'valun-spec-vectors/wave74-vouch-td-parity'
C = chr
MAX = vg.VOUCH_TD_MAX_BYTES

# (name, text or parts, server answer from the audit {vouched, denounced}, lookups)
REPORT = [
    ('tab before reason', '-mallory\tspam bot\nalice\n', (['alice'], ['mallory']), [('mallory', 'denounced'), ('alice', 'vouched')]),
    ('space after dash', '- mallory\n', ([], ['mallory']), [('mallory', 'denounced')]),
    ('at sign', '-@mallory\n', ([], ['mallory']), [('@mallory', 'denounced')]),
    ('en dash', C(0x2013) + 'mallory\n', ([], ['mallory']), [('mallory', 'denounced')]),
    ('minus sign', C(0x2212) + 'mallory\n', ([], ['mallory']), [('mallory', 'denounced')]),
    ('fullwidth hyphen-minus', C(0xFF0D) + 'mallory\n', ([], ['mallory']), [('mallory', 'denounced')]),
    ('zero-width space in handle', '-mal' + C(0x200B) + 'lory\n', ([], ['mallory']), [('mallory', 'denounced')]),
    ('cyrillic a', '-m' + C(0x430) + 'llory\n', ([], ['mallory']), [('mallory', 'denounced')]),
    ('fullwidth m', '-' + C(0xFF4D) + 'allory\n', ([], ['mallory']), [('mallory', 'denounced')]),
    ('CR-only file', 'alice\r-mallory\r', (['alice'], ['mallory']), [('alice', 'vouched'), ('mallory', 'denounced')]),
    ('LS hides an entry', 'alice trusted' + C(0x2028) + '-mallory\n', (['alice'], ['mallory']), [('mallory', 'denounced')]),
    ('NEL hides an entry', 'alice trusted' + C(0x85) + '-mallory\n', (['alice'], ['mallory']), [('mallory', 'denounced')]),
    ('VT hides an entry', 'alice trusted' + C(0x0B) + '-mallory\n', (['alice'], ['mallory']), [('mallory', 'denounced')]),
    ('no-break space before reason', '-mallory' + C(0xA0) + 'spam\n', ([], ['mallory']), [('mallory', 'denounced')]),
    ('trailing BOM never vouches', 'alice' + C(0xFEFF) + '\n', ([], []), [('alice', 'unlisted')]),
    ('ideographic space never vouches', C(0x3000) + 'alice\n', ([], []), [('alice', 'unlisted')]),
    ('plain list', 'alice\n-mallory\n# comment\n', (['alice'], ['mallory']), [('Alice', 'vouched'), ('MALLORY', 'denounced')]),
    ('CRLF list', 'alice\r\n-mallory spam\r\n', (['alice'], ['mallory']), [('alice', 'vouched'), ('mallory', 'denounced')]),
    ('leading BOM is dropped', C(0xFEFF) + 'alice\n-mallory\n', (['alice'], ['mallory']), [('alice', 'vouched')]),
]
assert len(REPORT) == 19

FOLD = [
    ('W74-RT-19 70,000 no-break spaces', [['-', 1], [C(0xA0), 70_000], ['mallory\n', 1]], [('mallory', 'denounced')]),
    ('W74-RT-19 70,000 spaces', [['-', 1], [' ', 70_000], ['mallory\n', 1]], [('mallory', 'denounced')]),
    ('W74-RT-19 70,000 tabs', [['-', 1], ['\t', 70_000], ['mallory\n', 1]], [('mallory', 'denounced')]),
    ('W74-RT-19 70,000 ideographic spaces', [['-', 1], [C(0x3000), 70_000], ['mallory\n', 1]], [('mallory', 'denounced')]),
    ('W74-RT-19 70,000 soft hyphens', [['-', 1], [C(0xAD), 70_000], ['mallory\n', 1]], [('mallory', 'denounced')]),
    ('W74-RT-19 mixed run', [['-', 1], [' ' + C(0xA0) + '\t' + C(0x2003) + C(0x200B), 20_000], ['@mallory spam\n', 1]],
     [('mallory', 'denounced')]),
    ('long reason after a denouncement', [['-mallory ', 1], ['x', 200_000], ['\n', 1]], [('mallory', 'denounced')]),
    ('denouncement beats an earlier vouch', 'carl\n-carl\n', [('carl', 'denounced')]),
    ('denouncement beats a later vouch', '-carl\ncarl details\n', [('carl', 'denounced')]),
    ('hidden character never vouches', 'ali' + C(0x200B) + 'ce\n', [('alice', 'unlisted')]),
    ('bidi override denounces', '-' + C(0x202E) + 'mallory\n', [('mallory', 'denounced')]),
    ('tag character denounces', '-mal' + C(0xE0041) + 'lory\n', [('mallory', 'denounced')]),
    ('mid-file BOM denounces', 'alice\r\n' + C(0xFEFF) + '-mallory\r\n', [('alice', 'vouched'), ('mallory', 'denounced')]),
    ('NUL in a vouch', 'mal' + C(0) + 'lory\n', [('mallory', 'unlisted')]),
    ('Kelvin sign folds into a denouncement', '-' + C(0x212A) + 'elvin\n', [('kelvin', 'denounced')]),
    ('Kelvin sign never vouches', C(0x212A) + 'elvin\n', [('kelvin', 'unlisted')]),
    ('small em dash and non-breaking hyphen', C(0xFE58) + 'eve\n' + C(0x2011) + 'zed\n', [('eve', 'denounced'), ('zed', 'denounced')]),
    ('two denouncements on one line', '-mallory, -eve\n', [('mallory', 'unlisted'), ('eve', 'unlisted')]),
    ('other platform', 'gitlab:bob\ncodeberg:dave.x\ngithub:Alice\n', [('alice', 'vouched'), ('bob', 'unlisted')]),
    ('other platform behind a hidden character', '-gitlab:bob' + C(0x200B) + '\n', [('bob', 'unlisted')]),
    ('github prefix behind a hidden character', '-GitHub:mal' + C(0x200B) + 'lory\n', [('mallory', 'denounced')]),
    ('lone surrogate in a handle', '-mal' + C(0xD800) + 'lory\nok-user\n', [('ok-user', 'vouched'), ('mallory', 'unlisted')]),
    ('astral character in a vouch', C(0x1F600) + 'alice\n', [('alice', 'unlisted')]),
    ('NFKC expansion', '-' + C(0xFDFA) + '\n' + C(0x2474) + '\n', []),
    ('malformed handles', 'a' * 40 + '\n' + 'b' * 39 + '\n-x\n-\n--y\nz-\nTAB\tuser\n@not-a-handle\ngithub:\n:user\n',
     [('b' * 39, 'vouched'), ('x', 'denounced'), ('@x', 'denounced'), ('dependabot[bot]', 'unlisted')]),
    ('empty', '', [('alice', 'unlisted')]),
    ('comments and blanks', '# trusted\n\n   \n\t# indented comment\n', []),
]

BOUNDS = [
    ('exactly 262,144 bytes', [['alice\n', 1], ['#', MAX - 7], ['\n', 1]], [('alice', 'vouched')]),
    ('one byte over: the cut line is dropped', [['alice\n', 1], ['#', MAX - 7], ['\n-mallory\n', 1]],
     [('alice', 'vouched'), ('mallory', 'unlisted')]),
    ('a cut never shortens a handle', [['#', MAX - 4], ['\nalice-bob\n', 1]], [('ali', 'unlisted'), ('alice-bob', 'unlisted')]),
    ('multi-byte characters count as UTF-8 bytes', [[C(0xE9), MAX // 2 - 4], ['\nkept\nlost\n', 1]],
     [('kept', 'vouched'), ('lost', 'unlisted')]),
    ('a cut through a multi-byte character', [['#', MAX - 2], [C(0x20AC) + '\n-mallory\n', 1]], [('mallory', 'unlisted')]),
    ('10,000 lines are read', [['alice\n', 9_999], ['-mallory\n', 1]], [('mallory', 'denounced')]),
    ('the 10,001st line is not', [['alice\n', 10_000], ['-mallory\n', 1]], [('alice', 'vouched'), ('mallory', 'unlisted')]),
]


def text_of(source):
    return source if isinstance(source, str) else ''.join(frag * n for frag, n in source)


def vector(name, source, lookups, finding):
    text = text_of(source)
    parsed = vg.parse_vouched_td(text)
    out = {'name': name, 'finding': finding}
    out['text' if isinstance(source, str) else 'parts'] = source
    out['expect'] = parsed
    out['lookups'] = [[who, vg.lookup_vouched_td(parsed, who)] for who, _ in lookups]
    for (who, want), (_, got) in zip(lookups, out['lookups']):
        assert got == want, f'{name}: lookup {who!r} is {got}, not {want}'
    return out


def build():
    report = []
    for name, text, (sv, sd), lookups in REPORT:
        v = vector(name, text, lookups, 'W74-RT-01')
        got = (v['expect']['vouched'], v['expect']['denounced'])
        assert got == (sv, sd), f'{name}: the Python reader says {got}, the server {(sv, sd)}'
        v['server'] = {'vouched': sv, 'denounced': sd}
        report.append(v)
    fold = [vector(name, source, lookups, 'W74-RT-19' if name.startswith('W74-RT-19') else 'W74-RT-01')
            for name, source, lookups in FOLD]
    bounds = [vector(name, source, lookups, 'W74-RT-02') for name, source, lookups in BOUNDS]
    assert [b['expect']['truncated'] for b in bounds] == [False, True, True, True, True, False, True]
    names = [v['name'] for v in report + fold + bounds]
    assert len(names) == len(set(names)), 'vector names are unique'
    doc = {'protocol': PROTOCOL, 'vouch_td_protocol': vg.VOUCH_TD_PROTOCOL, 'generated_by': 'spec/vectors/generate_wave74_vouch_td.py',
           'note': ('The server (valun-app lib/pilot/vouch-td.mjs with W74-RT-19), js/src/gate.js and python/src/valun/gate.py '
                    'must give every expect and lookup exactly. `server` is the server\'s answer recorded by the W74-RT-01 audit.'),
           'report': report, 'fold': fold, 'bounds': bounds}
    return json.dumps(doc, indent=1, ensure_ascii=True, sort_keys=False) + '\n'


def main(argv=None):
    check = '--check' in (sys.argv[1:] if argv is None else argv)
    text = build()
    if check:
        try:
            with open(OUT, encoding='utf-8', newline='') as f:
                same = f.read() == text
        except OSError:
            same = False
        print('wave74-vouch-td-parity.json is what generate_wave74_vouch_td.py writes' if same else
              'not what generate_wave74_vouch_td.py writes: wave74-vouch-td-parity.json')
        return 0 if same else 1
    with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)
    print('wrote wave74-vouch-td-parity.json')
    return 0


if __name__ == '__main__':
    sys.exit(main())
