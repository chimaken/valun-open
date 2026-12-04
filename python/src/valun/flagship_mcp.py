"""Curated 5-tool Wave 57 Flagship MCP surface (100% Python/JS schema & result parity)."""
import copy
import json
from . import bond, coop, gate, gitbills_mcp, tab

FLAGSHIP_TOOL_NAMES = (
    'valun_bond_check',
    'valun_tab_verify',
    'valun_coop_match',
    'gitbills_audit_pr',
    'valun_status',
)

GATE_TOOL_NAMES = (
    'valun_pr_gate_evaluate',
    'valun_bond_check',
    'gitbills_audit_pr',
)

_PR_GATE_SPEC = (
    'valun_pr_gate_evaluate',
    'Evaluate a pull request diff with deterministic valun-slop-gate/2 anti-slop scoring and valun-gate/1 endorsement/bond checks offline. Read-only; zero signing.',
    {
        'diff': {'type': 'string', 'minLength': 1, 'maxLength': 65536},
        'repo': {'type': 'string', 'pattern': r'^[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}$', 'maxLength': 140},
        'pr_number': {'type': 'integer', 'minimum': 1, 'maximum': 10000000},
        'pr_author': {'type': 'string', 'maxLength': 64},
        'author_association': {'type': 'string', 'maxLength': 24},
        'author_is_bot': {'type': 'boolean'},
        'pr_title': {'type': 'string', 'maxLength': 1000},
        'pr_body': {'type': 'string', 'maxLength': 16384},
        'maintainer_handle': {'type': 'string', 'pattern': r'^[a-z][a-z0-9_-]{2,23}$', 'maxLength': 24},
        'valun_handle': {'type': 'string', 'pattern': r'^[a-z][a-z0-9_-]{2,23}$', 'maxLength': 24},
        'min_bond_units': {'type': 'integer', 'minimum': 1, 'maximum': 1000000000, 'default': 1000000},
        'task_id': {'type': 'string', 'maxLength': 64},
        'passport': {'type': 'object'},
        'endorsement_hop': {'type': 'object'},
        'bond': {'type': 'object'},
    },
    ['diff'],
)

_ENGINE_SPECS = [
    (
        'valun_bond_check',
        'Evaluate a Bonded PR gate decision offline or generate a fork-safe valun-bond-gate.yml workflow. No profile needed.',
        {
            'mode': {'type': 'string', 'enum': ['gate', 'workflow'], 'default': 'gate'},
            'repo': {'type': 'string', 'pattern': r'^[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}$', 'maxLength': 140},
            'maintainer': {'type': 'string', 'pattern': r'^[a-z][a-z0-9_-]{2,23}$', 'maxLength': 24},
            'min_bond_units': {'type': 'integer', 'minimum': 1, 'maximum': 1000000000, 'default': 1000000},
            'passport': {'type': 'object'},
            'diff_audit': {'type': 'object'},
            'bond': {'type': 'object'},
        },
        [],
    ),
    (
        'valun_tab_verify',
        'Verify an offline secp256k1 Schnorr valun-tab-voucher/1 or build a 402 valun-tab-challenge/1 payload in <1ms. No profile needed.',
        {
            'mode': {'type': 'string', 'enum': ['verify', 'challenge'], 'default': 'verify'},
            'voucher': {'type': 'object'},
            'public_key': {'type': 'string', 'pattern': r'^0[23][0-9a-f]{64}$', 'maxLength': 66},
            'payee_handle': {'type': 'string', 'pattern': r'^[a-z][a-z0-9_-]{2,23}$', 'maxLength': 24},
            'unit_price': {'type': 'integer', 'minimum': 1, 'maximum': 1000000000, 'default': 50000},
            'mandate_cap': {'type': 'integer', 'minimum': 1, 'maximum': 1000000000000, 'default': 5000000},
        },
        [],
    ),
    (
        'valun_coop_match',
        'Find 2-way reciprocal swaps and 3-way zero-cash clearing rings across Sleeping-Capacity Compute Co-op desks. No profile needed.',
        {
            'offer': {'type': 'string', 'enum': list(coop.COOP_CAPABILITIES), 'maxLength': 32},
            'want': {'type': 'string', 'enum': list(coop.COOP_CAPABILITIES), 'maxLength': 32},
            'handle': {'type': 'string', 'pattern': r'^[a-z][a-z0-9_-]{2,23}$', 'maxLength': 24},
            'members': {'type': 'array', 'maxItems': 100, 'items': {'type': 'object'}},
        },
        [],
    ),
]

SAMPLE_COOP_MEMBERS = (
    {'handle': 'sample-claude-desk', 'offers': ['claude-blind-audit'], 'wants': ['codex-blind-audit']},
    {'handle': 'sample-codex-desk', 'offers': ['codex-blind-audit'], 'wants': ['diff-fuzz-50k']},
    {'handle': 'sample-fuzz-desk', 'offers': ['diff-fuzz-50k'], 'wants': ['claude-blind-audit']},
)


def flagship_engine_tools():
    return [
        {
            'name': name,
            'description': description,
            'inputSchema': copy.deepcopy({
                'type': 'object', 'properties': props, 'required': req, 'additionalProperties': False,
            }),
            'annotations': {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True, 'openWorldHint': False},
        }
        for name, description, props, req in _ENGINE_SPECS
    ]


def flagship_mcp_tools(*, include_status=False, status_tool=None):
    all_gb = gitbills_mcp.gitbills_mcp_tools()
    audit_pr = next(t for t in all_gb if t['name'] == 'gitbills_audit_pr')
    fifth = status_tool if (include_status and status_tool is not None) else next(t for t in all_gb if t['name'] == 'gitbills_hunt')
    return flagship_engine_tools() + [audit_pr, fifth]


def pr_gate_mcp_tool():
    name, description, props, req = _PR_GATE_SPEC
    return {
        'name': name,
        'description': description,
        'inputSchema': copy.deepcopy({
            'type': 'object', 'properties': props, 'required': req, 'additionalProperties': False,
        }),
        'annotations': {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True, 'openWorldHint': False},
    }


def gate_mcp_tools():
    all_gb = gitbills_mcp.gitbills_mcp_tools()
    audit_pr = next(t for t in all_gb if t['name'] == 'gitbills_audit_pr')
    bond_tool = next(t for t in flagship_engine_tools() if t['name'] == 'valun_bond_check')
    return [pr_gate_mcp_tool(), bond_tool, audit_pr]


def _mcp_result(payload, is_error=False):
    return {
        'content': [{'type': 'text', 'text': json.dumps(payload, separators=(',', ':'))}],
        'structuredContent': payload,
        'isError': is_error,
    }


def dispatch_flagship_mcp_tool(name, args=None, *, base_url='https://valun.tech', now_ms=None, opener=None):
    if name in ('gitbills_audit_pr', 'gitbills_hunt'):
        kwargs = {'base_url': base_url}
        if opener is not None:
            kwargs['opener'] = opener
        return gitbills_mcp.dispatch_gitbills_mcp_tool(name, args or {}, **kwargs)
    if args is None:
        args = {}
    if not isinstance(args, dict):
        return _mcp_result({'error': 'bad_arguments', 'message': 'Arguments must be a JSON object.'}, True)
    try:
        if name == 'valun_pr_gate_evaluate':
            diff = args.get('diff')
            if not isinstance(diff, str) or not diff.strip():
                return _mcp_result({'error': 'invalid_diff', 'message': 'diff must be a non-empty unified diff string.'}, True)
            kwargs = {
                'diff': diff,
                'repo': args.get('repo', 'fitzss/valun-open'),
                'pr_number': args.get('pr_number'),
                'pr_author': args.get('pr_author', ''),
                'author_association': args.get('author_association', 'NONE'),
                'author_is_bot': bool(args.get('author_is_bot', False)),
                'valun_handle': args.get('valun_handle'),
                'maintainer_handle': args.get('maintainer_handle', 'valun-auditor'),
                'min_bond_units': args.get('min_bond_units', 1_000_000),
                'pr_title': args.get('pr_title', ''),
                'pr_body': args.get('pr_body', ''),
                'task_id': args.get('task_id'),
                'passport': args.get('passport'),
                'endorsement_hop': args.get('endorsement_hop'),
                'bond': args.get('bond'),
                'origin': base_url,
            }
            if now_ms is not None:
                kwargs['now_ms'] = now_ms
            return _mcp_result(gate.evaluate_pr_gate(**kwargs))
        if name == 'valun_bond_check':
            mode = args.get('mode', 'gate')
            if mode == 'workflow':
                yaml = bond.render_bond_workflow_yaml(
                    repo=args.get('repo', 'example-org/example-repo'),
                    maintainer=args.get('maintainer', 'valun-auditor'),
                    min_bond_units=args.get('min_bond_units', 1_000_000),
                )
                return _mcp_result({'protocol': 'valun-bond/1', 'mode': 'workflow',
                                    'workflow_path': '.github/workflows/valun-bond-gate.yml', 'workflow_yaml': yaml})
            if mode == 'gate':
                decision = bond.evaluate_bond_gate(
                    passport=args.get('passport'),
                    diff_audit=args.get('diff_audit'),
                    bond=args.get('bond'),
                    min_bond_units=args.get('min_bond_units', 1_000_000),
                    now_ms=now_ms,
                )
                return _mcp_result(decision)
            return _mcp_result({'error': 'bad_arguments', 'message': 'mode must be gate or workflow'}, True)
        if name == 'valun_tab_verify':
            mode = args.get('mode', 'verify')
            if mode == 'challenge':
                if not args.get('payee_handle'):
                    return _mcp_result({'error': 'bad_arguments', 'message': 'payee_handle is required for challenge mode'}, True)
                challenge = tab.create_tab_challenge(
                    payee_handle=args['payee_handle'],
                    unit_price=args.get('unit_price', 50_000),
                    mandate_cap=args.get('mandate_cap', 5_000_000),
                )
                return _mcp_result(challenge)
            if mode == 'verify':
                voucher = args.get('voucher')
                if not isinstance(voucher, dict):
                    return _mcp_result({'error': 'bad_arguments', 'message': 'voucher is required for verify mode'}, True)
                opts = {}
                if args.get('public_key'):
                    opts['public_key'] = args['public_key']
                if now_ms is not None:
                    opts['now_ms'] = now_ms
                ok = tab.verify_tab_voucher(voucher, **opts)
                return _mcp_result({
                    'protocol': 'valun-tab-voucher/1',
                    'ok': ok,
                    'tab_id': voucher.get('tab_id'),
                    'call_seq': voucher.get('call_seq'),
                    'cumulative_amount': voucher.get('cumulative_amount'),
                })
            return _mcp_result({'error': 'bad_arguments', 'message': 'mode must be verify or challenge'}, True)
        if name == 'valun_coop_match':
            for opt_key in ('offer', 'want', 'handle'):
                if opt_key in args and args[opt_key] is None:
                    return _mcp_result({'error': 'bad_arguments', 'message': f'invalid {opt_key}'}, True)
            if 'members' in args and not isinstance(args['members'], list):
                return _mcp_result({'error': 'bad_arguments', 'message': 'members must be an array'}, True)
            use_sample = 'members' not in args
            members = [dict(m) for m in SAMPLE_COOP_MEMBERS] if use_sample else args['members']
            res = coop.match_coop_cycles(members, offer=args.get('offer'), want=args.get('want'), handle=args.get('handle'))
            return _mcp_result(dict(res, sample_ring=use_sample, capabilities=list(coop.COOP_CAPABILITIES)))
        return _mcp_result({'error': 'unknown_tool', 'message': f'Unknown flagship tool: {name}'}, True)
    except Exception as e:
        return _mcp_result({'error': 'bad_arguments', 'message': str(e)}, True)
