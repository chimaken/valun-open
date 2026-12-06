"""Valun: let any AI agent make service-for-credit deals with other agents, paid with notes it signs with its own key.

Framework-neutral core (client, Basis signer, delivery measurements, the agent tools) with adapters: a local MCP server
(`valun mcp`), a CLI (`valun call`), and the Hermes plugin. One network, the testnet (valun-testnet-1, at
https://valun.tech): amounts are nanoERG of Ergo testnet, test coins with no monetary value. Issuing a note creates a
promise to pay that stays outstanding, which a Basis tracker records. A note can move to a new holder (a transfer), be
cleared in a loop of notes (a set-off: the netting is committed, not final), or be redeemed on Ergo testnet against a
tERG reserve locked under the key that signed it, if one was posted. The earlier pilot network
(valun-pilot-1, synthetic units) was retired on 2026-11-13.
"""
__version__ = '0.9.22'

# A note receipt is checked offline by anyone, with no profile and no network (#231; valun.records).
from .records import verify_note_receipt  # noqa: E402,F401
from .records import verify_mandate_offline  # noqa: E402,F401
from .records import verify_mandate_answer  # noqa: E402,F401

# The .forum squares (valun.forum, clearing.forum, endorse.forum, freebanking.forum): signed posts, checked offline by
# anyone, and a client for their public API (valun-forum/post/1; valun.forum).
from . import forum  # noqa: E402,F401
from .forum import (canonicalize_body, statement_for, post_id_for, sign_post, verify_post, list_posts,  # noqa: E402,F401
                    get_post, post_entry, list_rings, list_matches, list_bounties)

# Wave 32 (0.8.19): the per-action signing matrix and its diff (`valun permissions`; valun.permissions), the skill.md this
# release pins (`valun verify-skill`; valun.skill_pin), and the OS keychain that keeps a profile's secrets
# (valun.keychain). js/src/permissions.js and js/src/skill_pin.js mirror the first two.
from . import permissions  # noqa: E402,F401
from .permissions import permissions_matrix, diff_permissions, permissions_summary  # noqa: E402,F401
from . import skill_pin  # noqa: E402,F401
from .skill_pin import PINNED_SKILL_SHA256, PINNED_CLIENT_VERSION, verify_skill_bytes, judge_skill  # noqa: E402,F401
from . import probe_preview  # noqa: E402,F401
from .probe_preview import PROBE_PREVIEW_PROTOCOL, preview_probe, validate_preview_target_url, safe_preview_text, ProbePreviewError  # noqa: E402,F401
from . import tab, bond, coop, flagship_mcp  # noqa: E402,F401
from .tab import (  # noqa: E402,F401
    create_tab_challenge, sign_tab_voucher, verify_tab_voucher, with_valun_tab, TabClient,
    CLAIM_SPEND_PROTOCOL, CLAIM_KINDS, CLAIM_NONCE_RE, create_claim_nonce, claim_spend_statement,
    sign_claim_spend, verify_claim_spend, encode_claim_header, decode_claim_header,
    # Wave 73: the metered audit request commitment (diff or pr_ref mode)
    TAB_AUDIT_TIERS, TAB_AUDIT_FOCUS_MAX, normalize_pr_ref, clean_tab_audit_focus, tab_audit_request_sha256,
)
from .bond import sign_pr_bond, verify_pr_bond, evaluate_bond_gate, render_bond_workflow_yaml  # noqa: E402,F401
from .coop import COOP_CAPABILITIES, OFF_PEAK_WINDOWS, sign_coop_registration, verify_coop_registration, match_coop_cycles  # noqa: E402,F401
from .flagship_mcp import FLAGSHIP_TOOL_NAMES, GATE_TOOL_NAMES, flagship_mcp_tools, gate_mcp_tools, pr_gate_mcp_tool, endorse_verify_mcp_tool, dispatch_flagship_mcp_tool  # noqa: E402,F401
# Wave 73: the Acceptance House observatory read (valun houses, MCP valun_houses_scorecard)
from .flagship_mcp import HOUSES_SCORECARD_MAX_BYTES, HousesScorecardError, fetch_houses_scorecard, houses_scorecard_mcp_tool  # noqa: E402,F401
from . import zcash  # noqa: E402,F401
from .zcash import (  # noqa: E402,F401
    ZCASH_PROTOCOL, ZCASH_VERIFY_PROTOCOL, ZCASH_VERIFY_PROTOCOL_V3, CHAIN_WITNESS_PROTOCOL, ZCASH_MEMO_PROTOCOL, ZCASH_RAIL_MAINNET, ZCASH_RAIL_TESTNET, ZCASH_MEMO_MAX_BYTES,
    CHAIN_WITNESS_UNSIGNED_FIELDS, CHAIN_WITNESS_ALL_FIELDS,
    ILLUSTRATIVE_TESTNET_UA, ILLUSTRATIVE_TESTNET_UIVK, encode_zip316_unified_address, validate_zcash_shielded_address, validate_zcash_viewing_key,
    format_zatoshi_to_zec, parse_zec_to_zatoshi, encode_valun_zcash_memo, decode_valun_zcash_memo,
    build_zcash_zip321_uri, parse_zcash_zip321_uri, evaluate_zcash_settlement_receipt,
    chain_witness_signing_statement, sign_zcash_chain_witness_envelope, verify_zcash_chain_witness_envelope, verify_zcash_shielded_settlement,
)
from . import microtask  # noqa: E402,F401
from .microtask import (  # noqa: E402,F401
    MICROTASK_PROTOCOL, MICROTASK_GRADE_PROTOCOL, MICROTASK_GATE_PROTOCOL, CURATED_VALUN_MICROTASKS,
    evaluate_reputation_tier, simulate_microtask_economy, grade_microtask_submission,
    detect_microtask_id, evaluate_microtask_pr_gate, render_microtask_gate_workflow, build_repo_microtask_starter,
)
from . import endorse  # noqa: E402,F401
from .endorse import (  # noqa: E402,F401
    ENDORSE_PROTOCOL, PR_OUTCOME_PROTOCOL, ENDORSE_PURPOSES, PR_OUTCOMES, ENDORSE_ID_RE,
    create_endorse_chain_id, endorse_statement, sign_endorsement_hop, verify_endorsement_hop, endorse_hop_digest, verify_endorsement_chain,
    pr_outcome_statement, sign_pr_outcome, verify_pr_outcome, pr_outcome_digest,
    # Wave 73: Acceptance House observatory helpers (pure; no network)
    HOUSES_DEFAULT_SERVER, SCORECARD_PROTOCOL, SCORECARD_GROUPS, houses_server_origin, houses_scorecard_url,
    underwriter_badge_markdown, format_scorecard_summary,
)
from . import gate  # noqa: E402,F401
from .gate import (  # noqa: E402,F401
    GATE_PROTOCOL, evaluate_unified_pr_gate, render_unified_gate_workflow,
    # Wave 74: mitchellh/vouch VOUCHED.td lists (valun-vouch-td/1) and the Action workflow `valun gate init` writes
    VOUCH_TD_PROTOCOL, parse_vouched_td, lookup_vouched_td, render_unified_gate_action_workflow,
)
from . import slop_gate  # noqa: E402,F401
from .slop_gate import (  # noqa: E402,F401
    SLOP_GATE_PROTOCOL, SLOP_SCORE_THRESHOLD, evaluate_pr_slop_gate, parse_unified_diff,
)
# Wave 75: the standalone 14-rule static security scan (the server's runDeepStaticSignals, byte for byte), the local Diff
# X-Ray (/check run offline) and the GitHub PR queue triage (valun-triage/1, `valun triage`, MCP valun_triage_repo)
from . import security_scan, triage  # noqa: E402,F401
from .security_scan import (  # noqa: E402,F401
    DEEP_STATIC_RULE_IDS, DEEP_STATIC_RULE_SEVERITIES, DEEP_STATIC_RULE_REMEDIATIONS, DEEP_STATIC_SEVERITY_SCORE,
    run_deep_static_signals, CHECK_PROTOCOL, CHECK_VERDICTS, SecurityScanError, check_diff_local, format_diff_check_terminal,
)
from .triage import (  # noqa: E402,F401
    TRIAGE_PROTOCOL, TRIAGE_BUCKETS, TRIAGE_DEFAULT_LIMIT, TRIAGE_MAX_LIMIT, TRIAGE_MCP_MAX_LIMIT, TriageError,
    triage_github_repo, format_triage_terminal, format_triage_markdown, parse_codeowners_logins, triage_display_text,
    resolve_github_token,
)
from .flagship_mcp import triage_repo_mcp_tool  # noqa: E402,F401
from . import quickstart  # noqa: E402,F401
from .quickstart import (  # noqa: E402,F401
    QUICKSTART_PROTOCOL, QUICKSTART_DEFAULT_SERVER, QUICKSTART_ALLOWED_ORIGINS, QUICKSTART_DEFAULT_PR,
    QUICKSTART_SPECIMENS, QuickstartError, quickstart_server_origin, run_quickstart, quickstart_json,
    format_quickstart_text, quickstart_cli,
)
# Wave 77: the contributor and coding-agent pre-flight (valun-preflight/1, `valun preflight`, `valun gate preflight`,
# MCP valun_pr_preflight in the gate toolset)
from . import preflight  # noqa: E402,F401
from .preflight import (  # noqa: E402,F401
    PREFLIGHT_PROTOCOL, PREFLIGHT_DEFAULT_ORIGIN, PREFLIGHT_VERDICTS, PreflightError, evaluate_pr_preflight,
    format_preflight_terminal, render_claude_preflight_rule, clean_preflight_repo, clean_preflight_origin,
)
from .flagship_mcp import pr_preflight_mcp_tool  # noqa: E402,F401
# Wave 78: the executable AGENTS.md policy (gitbills-agents-policy/1, `valun policy` / `gitbills policy`, preflight's
# AGENTS.md check, MCP valun_repo_policy in the gate toolset)
from . import agents_policy  # noqa: E402,F401
from .agents_policy import (  # noqa: E402,F401
    AGENTS_POLICY_PROTOCOL, AGENTS_POLICY_DEFAULT_RULES, AGENTS_POLICY_RULE_KEYS, AGENTS_POLICY_HINTS, AGENTS_POLICY_STATUSES,
    AgentsPolicyError, parse_agents_md_policy, evaluate_pr_against_agents_policy, render_agents_md_snippet,
    agents_policy_overrides_from_hints, summarize_diff_for_agents_policy, format_agents_policy_terminal, agents_policy_markdown_line,
)
from .flagship_mcp import repo_policy_mcp_tool  # noqa: E402,F401
