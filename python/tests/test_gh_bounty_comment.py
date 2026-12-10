"""parse_bounty_comment round-trips + adversarial cases (#17)."""
import pytest

from valun.gh import parse_bounty_comment

BILL = "vb_0123456789abcdef"


def test_non_string_refuses_not_text():
    assert parse_bounty_comment(None)["code"] == "not_text"
    assert parse_bounty_comment(42)["code"] == "not_text"
    assert parse_bounty_comment(b"## Bounty bill")["code"] == "not_text"


def test_too_long_refuses():
    text = "## Bounty bill for `o/r#1`\n" + "x" * 65536
    assert parse_bounty_comment(text)["code"] == "too_long"


def test_plain_comment_is_not_valun():
    r = parse_bounty_comment(f"nice work, see vb_0123456789abcdef")
    assert r["code"] == "not_valun_comment" and r["kind"] is None


def test_minimal_bill_round_trip_shape():
    r = parse_bounty_comment(f"## Bounty bill for `own-er/re.po#42`\n\nbill `{BILL}`\n")
    assert r == {"ok": True, "code": None, "kind": "bounty_bill", "bill_id": BILL,
                 "deal_id": None, "counter_id": None, "repo": "own-er/re.po", "issue": 42}


def test_two_different_bill_ids_are_ambiguous():
    r = parse_bounty_comment(
        f"## Bounty bill for `o/r#1`\n\n`{BILL}` and `vb_fedcba9876543210`\n")
    assert r["code"] == "ambiguous" and r["ok"] is False


def test_uppercase_and_short_hex_are_malformed():
    assert parse_bounty_comment(
        "## Bounty bill for `o/r#1`\n\n`vb_0123456789ABCDEF`\n")["code"] == "malformed"
    assert parse_bounty_comment(
        "## Bounty bill for `o/r#1`\n\n`vb_0123`\n")["code"] == "malformed"
    assert parse_bounty_comment(
        "## Bounty bill for `o/r#1`\n\n`vb_0123456789abcdef99`\n")["code"] == "malformed"


def test_template_placeholders_are_not_malformed():
    r = parse_bounty_comment(
        "## Valun PR gate: bond requested\n\n```\nValun-Bond: vd_<16 hex digits>\n```\n")
    assert r["ok"] is True and r["kind"] == "pr_gate" and r["deal_id"] is None


def test_claim_payout_takes_first_deal_id():
    text = ("## Valun bounty payout for `o/r#9`: offered\n\n"
            "**Funded by:** deal `vd_aaaaaaaaaaaaaaaa`\n**Payout deal:** `vd_bbbbbbbbbbbbbbbb`\n")
    r = parse_bounty_comment(text)
    assert r["ok"] is True and r["deal_id"] == "vd_aaaaaaaaaaaaaaaa"
    assert r["repo"] == "o/r" and r["issue"] == 9
