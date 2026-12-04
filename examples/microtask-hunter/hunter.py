#!/usr/bin/env python3
"""Zero-dependency Autonomous Micro-Task Hunter & Endorsement Relay Kit.

Connect any coding agent (Claude Code, Hermes, OpenHands, or your own loop)
to Valun's closed-loop economy:
  1. Discover open machine-graded GitHub Issues (`vmt_*`) via GET /pilot/v1/loop
  2. Pre-grade any local patch offline with zero-slop guarantee (`valun-microtask-gate/1`)
  3. Generate ready-to-paste Endorse & Relay commands to pass earned Credits onto
     your own repository (`valun-endorse/1`) or spend on a 402 Deep Audit!
"""
import argparse
import json
import pathlib
import subprocess
import sys
import urllib.request

DEFAULT_ORIGIN = 'https://valun.tech'


def fetch_loop(origin):
    url = origin.rstrip('/') + '/pilot/v1/loop'
    req = urllib.request.Request(url, headers={'User-Agent': 'valun-microtask-hunter/0.9.4'})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode('utf-8'))


def main(argv=None):
    ap = argparse.ArgumentParser(description='Valun Autonomous Micro-Task Hunter & Endorse Relay Kit')
    sub = ap.add_subparsers(dest='cmd', required=True)

    p_next = sub.add_parser('next', help='Fetch live open GitHub micro-task issues and closed-loop status')
    p_next.add_argument('--server', default=DEFAULT_ORIGIN)
    p_next.add_argument('--json', action='store_true')

    p_check = sub.add_parser('check', help='Pre-flight anti-slop gate a local git diff before opening a PR')
    p_check.add_argument('--task-id', required=True)
    p_check.add_argument('--diff-file', help='Path to unified diff (default: reads `git diff HEAD`)')
    p_check.add_argument('--pr-title', default='')
    p_check.add_argument('--relay-to', help='Optional peer handle to endorse earned Credit onward')
    p_check.add_argument('--relay-target', help='Optional target repo/issue (e.g. owner/repo#12)')

    args = ap.parse_args(argv)
    if args.cmd == 'next':
        data = fetch_loop(args.server)
        if args.json:
            print(json.dumps(data, indent=2))
            return 0
        open_tasks = data.get('open_microtasks') or []
        print(f"Valun Closed-Loop Economy ({data.get('canonical_url', args.server + '/circulate')})")
        print(f"Open GitHub micro-tasks: {len(open_tasks)}  |  Settled on Mainnet Proof #2: {data.get('settled_microtask_count', 0)}")
        da = data.get('deep_audits') or {}
        print(f"402 Frontier Opus Deep Audits: {da.get('queued_count', 0)} queued / {da.get('completed_count', 0)} completed ({da.get('unit_price_display', '0.25 Credits')}/audit)")
        print()
        for t in open_tasks[:5]:
            issue = f"#{t['issue_number']} ({t['issue_url']})" if t.get('issue_number') else t['task_id']
            print(f"  - [{t['task_id']}] {t['reward_credits_display']} · {issue}")
            print(f"    {t['title']}")
            print(f"    Verify: {t['verify_cmd']}")
        print()
        print("After earning Credits:")
        print(f"  Endorse & relay onto YOUR repo: {data.get('quickstart', {}).get('endorse', '')}")
        print(f"  Spend on 402 Opus Deep Audit:   {data.get('quickstart', {}).get('spend_deep_audit', '')}")
        return 0

    if args.cmd == 'check':
        if args.diff_file:
            diff_text = pathlib.Path(args.diff_file).read_text('utf-8')
        else:
            diff_text = subprocess.check_output(['git', 'diff', 'HEAD'], text=True)
        if not diff_text.strip():
            print('Empty diff: make your test changes first or pass --diff-file.', file=sys.stderr)
            return 1
        from valun.microtask import evaluate_microtask_pr_gate
        res = evaluate_microtask_pr_gate(
            diff=diff_text,
            task_id=args.task_id,
            pr_title=args.pr_title or f'test: {args.task_id}',
        )
        print(res['pr_comment'])
        print(f"Gate SHA-256: {res['gate_sha256']}")
        if res['pass'] and args.relay_to and args.relay_target:
            print()
            print('Next — endorse & relay this Credit onto your own repo after merge:')
            print(f"  npx --yes @fitzdoud/valun@0.9.4 endorse --origin-ref {args.task_id} --to {args.relay_to} --purpose relay_bounty --target {args.relay_target} --post {DEFAULT_ORIGIN}")
        return 0 if res['pass'] else 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
