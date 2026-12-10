from datetime import datetime, timedelta

import pytest

from app.rule_compiler import compile_ruleset
from app.rule_facts import REPORTABLE, RuleFacts
from app.rules import Evaluation, Group, Leaf, compare
from test_api import event
from test_rule_compiler import spoken

NOW = datetime.fromisoformat("2026-12-11T00:05:30+06:00")


def timed(kind, seq, minutes=0, *, seconds=0, **fields):
    ts = (NOW - timedelta(minutes=minutes, seconds=seconds)).isoformat()
    # Arrival times are deliberately out of sequence and outside the feature windows.
    received_at = (NOW + timedelta(hours=10, minutes=-seq)).isoformat()
    return dict(event(kind), seq=seq, ts=ts, received_at=received_at) | fields


@pytest.mark.parametrize(
    "fact, operator, value, expected",
    [
        (None, "is_missing", "ignored", True),
        ("", "is_missing", None, False),
        (None, "eq", None, False),
        (None, "neq", "x", False),
        (None, "not_in", [], False),
        (True, "eq", 1, False),
        (False, "neq", 1, False),
        (True, "gt", 0, False),
        (2, "gte", True, False),
        (2, "lt", "3", False),
        (2, "lte", 2, True),
        (2**70 + 1, "gt", 2**70, True),
        (2**70 + 1, "gte", 2**70 + 1, True),
        (1, "lt", 2, True),
        (" cash ", "eq", "cash", False),
        ("Cash", "neq", "cash", True),
        ("CAFE\u0301", "eq", "CAFÉ", False),
        ("", "in", [], False),
        ("", "not_in", [], True),
        (1, "in", [True, "1", 1], True),
        (1, "in", [True, "1"], False),
        (1, "not_in", [True, "1"], True),
        ("Cash", "in", ["cash"], False),
        ("Grab CAFE\u0301 now", "contains_any", ["café"], True),
        ("বড় বোনাস", "contains_any", ["বোনাস"], True),
        ("Cash", "contains_any", [], False),
        ("", "contains_any", [""], True),
        (None, "contains_any", [""], False),
        (6, "contains_any", ["6"], False),
        ("Cash", "contains_any", ["ash", 4], False),
        ("Cash", "not_in", "Cash", False),
    ],
)
def test_operators_respect_json_types_and_missing(fact, operator, value, expected):
    assert compare(fact, operator, value) is expected


def test_boolean_groups_are_two_valued():
    absent = Leaf("event.memo", "neq", "bonus")
    read = lambda _: None
    assert Group("all", ()).matches(read)
    assert not Group("any", ()).matches(read)
    assert not absent.matches(read)
    assert Group("not", (absent,)).matches(read)
    assert Group("all", (Group("not", (absent,)), Group("all", ()))).matches(read)
    assert not Group("any", (Group("any", ()), absent)).matches(read)


def rule(rule_id, priority, text, *, enabled=True):
    return {"id": rule_id, "priority": priority, "enabled": enabled, "text": text}


def ruleset(*rules, default_decision="APPROVE", default_reason="NONE", version="r1"):
    return {
        "version": version,
        "default": {"decision": default_decision, "reason": default_reason},
        "rules": list(rules),
    }


def test_rules_use_priority_codepoint_order_and_report_facts_after_stop():
    rules = compile_ruleset(ruleset(
        rule("z", 8, spoken("the Dhaka hour is 0")),
        rule("A", 8, "If the amount is 1, decline it as card testing and freeze the account, and don't check any further rules."),
        rule("0", 2, "If the amount is 7, approve it with no fraud reason, and don't check any further rules."),
        rule("disabled", 0, "Uncompilable", enabled=False),
        rule("é", 8, spoken("the minutes since the latest SIM swap is at least 5")),
    ))
    facts = RuleFacts(timed("TRANSFER", 2), (), balance=50)
    assert [item.id for item in rules.rules] == ["0", "A", "z", "é"]
    assert rules.evaluate(facts, REPORTABLE) == Evaluation(
        "DECLINE", ("CARD_TESTING",), ("A",), True,
        {"txn.hour": 0, "f.mins_since_sim_swap": None},
    )


def test_default_and_unknown_or_disabled_facts_are_omitted():
    rules = compile_ruleset(ruleset(
        rule("u", 1, spoken("the risk score equals 55")),
        rule("disabled", 2, spoken("the balance is more than 0"), enabled=False),
        default_decision="HOLD", default_reason="MULE_ACTIVITY",
    ))
    facts = RuleFacts(timed("TRANSFER", 2), (), balance=50)
    assert rules.evaluate(facts, REPORTABLE) == Evaluation("HOLD", ("MULE_ACTIVITY",), (), False, {})


def test_provisional_conflicts_keep_first_decision_and_ordered_distinct_reasons():
    rules = compile_ruleset(ruleset(
        rule("a", 1, "If the amount is 1, hold it with no fraud reason and keep checking the rest."),
        rule("b", 2, "If the amount is 1, decline it as mule activity and freeze the account, and keep checking the rest."),
        rule("c", 3, spoken("the amount is 1")),
        rule("d", 4, "If the amount is 1, approve it as mule activity and keep checking the rest."),
    ))
    facts = RuleFacts(timed("TRANSFER", 2), (), balance=50)
    assert rules.evaluate(facts, REPORTABLE) == Evaluation(
        "HOLD", ("MULE_ACTIVITY", "CARD_TESTING"), ("a", "b", "c", "d"), False, {},
    )


def test_provisional_later_decline_match_can_request_freeze_for_final_decline():
    rules = compile_ruleset(ruleset(
        rule("a", 1, "If the amount is 1, decline it with no fraud reason and keep checking the rest."),
        rule("b", 2, "If the amount is 1, decline it with no fraud reason and freeze the account and keep checking the rest."),
    ))
    facts = RuleFacts(timed("TRANSFER", 2), (), balance=50)
    assert rules.evaluate(facts, REPORTABLE) == Evaluation("DECLINE", ("NONE",), ("a", "b"), True, {})


def test_builtin_facts_use_available_balance_and_dhaka_calendar_with_integer_arithmetic():
    amount = 2**70 + 1
    current = timed("TRANSFER", 4, amount=amount, memo="")
    current["counterparty"]["first_seen"] = "2026-12-10"
    current["customer"]["avg_monthly_out"] = 3
    current["geo"] = "dhaka"
    facts = RuleFacts(current, (), balance=amount + 10)
    assert {keyword: facts(keyword) for keyword in (
        "account.balance", "txn.hour", "txn.geo_is_home", "txn.amount_pct_of_monthly_avg",
        "counterparty.is_new", "counterparty.first_seen_days", "event.memo", "event.customer.segment",
    )} == {
        "account.balance": amount + 10, "txn.hour": 0, "txn.geo_is_home": False,
        "txn.amount_pct_of_monthly_avg": amount * 100 // 3, "counterparty.is_new": False,
        "counterparty.first_seen_days": 1, "event.memo": "", "event.customer.segment": "GENERAL",
    }
    card = RuleFacts(timed("CARD_TXN", 4, amount=amount), (), balance=amount)
    assert card("txn.amount_pct_of_monthly_avg") == amount * 100
    assert card("txn.geo_is_home") is None
    assert card("counterparty.is_new") is None
    credit = RuleFacts(timed("SALARY_CREDIT", 4), (), balance=1)
    assert credit("account.balance") is credit("txn.hour") is None


def test_provisional_event_lookup_uses_published_scalar_fields_only():
    facts = RuleFacts(timed("TRANSFER", 4, memo=None, extra="value"), (), balance=1)
    assert facts("event.rail") == "NPSB"
    for path in ("ts", "received_at", "seq", "extra", "customer", "customer.0", "merchant.category", "memo"):
        assert facts(f"event.{path}") is None


def test_beneficiary_and_confirmed_fraud_use_prior_events_and_the_correct_payee():
    current = timed("TRANSFER", 10)
    wrong_beneficiary = timed("BENEFICIARY_ADD", 6, 8)
    wrong_beneficiary["beneficiary"]["account_id"] = "X-2"
    wrong_customer = timed("BENEFICIARY_ADD", 7, 7)
    wrong_customer["customer"]["id"] = "C-2"
    elsewhere = timed("TRANSFER", 3, 12)
    elsewhere["counterparty"]["account_id"] = "X-2"
    earlier = [
        timed("BENEFICIARY_ADD", 1, 40), timed("BENEFICIARY_ADD", 2, 29, seconds=59), elsewhere,
        timed("ANALYST_VERDICT", 4, 11, ref_seq=3, verdict="FRAUD"),
        timed("ANALYST_VERDICT", 5, 9, ref_seq=8, verdict="FRAUD"), wrong_beneficiary, wrong_customer,
        timed("TRANSFER", 8, 6),
    ]
    facts = RuleFacts(current, reversed(earlier), balance=500)
    assert facts("counterparty.mins_since_beneficiary_add") == 29
    assert facts("counterparty.confirmed_fraud") is False
    verdict = timed("ANALYST_VERDICT", 9, 2, ref_seq=8, verdict="FRAUD")
    assert RuleFacts(current, [*earlier, verdict], balance=500)("counterparty.confirmed_fraud") is True


def test_outgoing_windows_are_inclusive_account_scoped_and_differ_on_current_event():
    cutoff = 2**67 + 1
    prior = [
        timed("TRANSFER", 1, 90, seconds=1, amount=100),
        timed("TRANSFER", 2, 90, amount=cutoff),
        timed("TRANSFER", 3, 60, amount=50, counterparty={"account_id": "X-2", "first_seen": "2026-12-01"}),
        timed("TRANSFER", 4, 30, amount=20, account_id="A-2"),
        timed("MFS_CASHOUT", 5, 29, seconds=59, amount=10),
        timed("TRANSFER", 6, 25, amount=8, account_id="A-3"),
        timed("CARD_TXN", 7, 20, amount=7),
        timed("BILL_PAY", 8, 15, amount=6),
        timed("TRANSFER", 9, 10, amount=5),
        timed("SALARY_CREDIT", 10, 4, amount=1000),
        timed("TRANSFER", 12, 0, seconds=-1, amount=200),  # A higher seq can never contribute to history.
    ]
    facts = RuleFacts(timed("TRANSFER", 11, amount=25), reversed(prior), balance=cutoff)
    expected = {
        "f.out_count_10m": 1, "f.out_count_15m": 2, "f.out_count_20m": 3,
        "f.out_count_25m": 3, "f.out_count_30m": 4, "f.out_cnt_60m": 5,
        "f.out_sum_15m": 11, "f.out_sum_30m": 28, "f.out_sum_30m_inc": 53,
        "f.out_sum_60m": 78, "f.out_sum_90m": cutoff + 78, "f.out_new_sum_90m": cutoff + 5,
        "f.cp_senders_30m": 3, "f.senders_15m": 1, "f.payers_60m": 3,
        "f.senders_to_cp_60m": 3, "f.tr_max_60m": 50, "f.mins_since_out": 10,
    }
    assert {keyword: facts(keyword) for keyword in expected} == expected


def test_card_filters_maxima_and_missing_keys():
    prior = [
        timed("CARD_TXN", 1, 120, amount=501), timed("CARD_TXN", 2, 30, amount=301),
        timed("CARD_TXN", 3, 15, amount=201), timed("CARD_TXN", 4, 10, amount=100),
        timed("CARD_TXN", 5, 5, amount=101), timed("CARD_TXN", 6, 4, amount=900, card_id="CARD-2"),
    ]
    facts = RuleFacts(timed("CARD_TXN", 7, amount=650), prior, balance=1000)
    expected = {
        "f.card_cnt_5m": 1, "f.card_count_10m": 2, "f.card_txn_15m": 3, "f.card_30m": 4,
        "f.card_max_120m": 650, "f.card_max_30m": 301, "f.small_card_10m": 1,
    }
    assert {keyword: facts(keyword) for keyword in expected} == expected
    no_history = RuleFacts(timed("CARD_TXN", 7, amount=650), (), balance=1000)
    assert no_history("f.card_30m") == 0
    assert no_history("f.card_max_30m") is None
    assert no_history("f.card_max_120m") == 650
    transfer = RuleFacts(timed("TRANSFER", 7), prior, balance=1000)
    assert all(transfer(keyword) is None for keyword in expected)


def test_cash_and_bill_features_cross_event_types_and_count_current_only_where_defined():
    prior = [
        timed("MFS_CASHOUT", 1, 90, amount=100, agent_id="AG-2"),
        timed("MFS_CASHOUT", 2, 60, amount=99, agent_id="AG-2"),
        timed("MFS_CASHOUT", 3, 45, amount=80),
        timed("BILL_PAY", 4, 20, amount=600),
        timed("MFS_CASHOUT", 5, 10, amount=50),
        timed("MFS_CASHOUT", 6, 7, amount=999, account_id="OTHER"),
    ]
    prior[-1]["customer"]["id"] = "C-2"
    current = timed("MFS_CASHOUT", 7, amount=500, agent_id="AG-3")
    facts = RuleFacts(current, prior, balance=1000)
    assert {keyword: facts(keyword) for keyword in (
        "f.agents_90m", "f.bills_20m", "f.cash_count_60m", "f.cash_max_45m", "f.cashouts_10m",
    )} == {"f.agents_90m": 3, "f.bills_20m": 1, "f.cash_count_60m": 3, "f.cash_max_45m": 80, "f.cashouts_10m": 1}
    assert RuleFacts(timed("BILL_PAY", 7), (), balance=1)("f.agents_90m") == 0
    assert RuleFacts(timed("LOGIN", 7), prior, balance=1)("f.cash_count_60m") == 3


def test_customer_and_device_history_uses_latest_event_even_if_its_memo_is_missing():
    current = timed("TRANSFER", 14, memo="current")
    other_login = timed("LOGIN", 8, 29, success=False)
    other_login["customer"]["id"] = "C-2"
    prior = [
        timed("SIM_SWAP", 1, 100), timed("LOGIN", 2, 60, device_id="D-2"),
        timed("TRANSFER", 3, 59, amount=10000, memo="old"), timed("TRANSFER", 4, 50, amount=9999),
        timed("LOGIN", 5, 45, device_id="D-1"), timed("PASSWORD_RESET", 6, 44, method="CALL_CENTER"),
        timed("LOGIN", 7, 30, success=True), other_login, timed("LOGIN", 9, 25, device_id="D-3"),
        timed("DEVICE_CHANGE", 10, 23, seconds=59, new_device_id="D-5"),
        timed("LOGIN", 11, 20), timed("MFS_CASHOUT", 12, 4, memo="cash-out text"),
        timed("SIM_SWAP", 13, 1, seconds=59),
    ]
    facts = RuleFacts(current, reversed(prior), balance=1000)
    expected = {
        "f.cust_amt_60m": 19999, "f.dev_big_60m": 1, "f.dev_fail_30m": 2,
        "f.dev_people_60m": 2, "f.devices_60m": 3, "f.failed_25m": 2,
        "f.failed_logins_20m": 1, "f.failed_logins_30m": 2, "f.failed_logins_45m": 3,
        "f.failed_logins_60m": 4, "f.last_memo": None, "f.last_out_memo": "cash-out text",
        "f.last_reset_method": "CALL_CENTER", "f.mins_since_device_change": 23, "f.mins_since_fail": 20,
        "f.mins_since_login": 30, "f.mins_since_reset": 44, "f.mins_since_sim_swap": 1, "f.new_device": "D-5",
    }
    assert {keyword: facts(keyword) for keyword in expected} == expected
