import json
from pathlib import Path

import pytest

from app.rule_compiler import CompilationError, UNDEFINED_FACT, compile_ruleset, compile_text
from app.rules import Group, Leaf, Outcome


def spoken(condition):
    return f"If {condition}, then hold it for the analysts as card testing, and keep checking the rest."


@pytest.mark.parametrize(
    "condition, expected",
    [
        ("the amount is equal to 9007199254740993", Leaf("event.amount", "eq", 9007199254740993)),
        ("the memo is something other than \" Cash \"", Leaf("event.memo", "neq", " Cash ")),
        ("the amount is more than -5 Taka", Leaf("event.amount", "gt", -5)),
        ("the balance is at least 5000 Taka", Leaf("account.balance", "gte", 5000)),
        ("the Dhaka hour is less than 4", Leaf("txn.hour", "lt", 4)),
        ("the amount is no more than 50000 Taka", Leaf("event.amount", "lte", 50000)),
        ("the amount is 50000 Taka or more", Leaf("event.amount", "gte", 50000)),
        ("the amount is 50000 Taka or less", Leaf("event.amount", "lte", 50000)),
        ("the rail is one of these: RTGS, NPSB or INTERNAL", Leaf("event.rail", "in", ("RTGS", "NPSB", "INTERNAL"))),
        ("the merchant's country is none of these: \"BD\"", Leaf("event.merchant.country", "not_in", ("BD",))),
        ("the memo is none of an empty list of values, which is always true", Leaf("event.memo", "not_in", ())),
        ("the amount is one of an empty list of values, which is never true", Leaf("event.amount", "in", ())),
        ("the memo contains any of these, ignoring case: \"Cash, AND Hold it\", \" বোনাস  \" and \"\"",
         Leaf("event.memo", "contains_any", ("Cash, AND Hold it", " বোনাস  ", ""))),
        ("the memo contains any of these, ignoring case: an empty list of values, which is never true",
         Leaf("event.memo", "contains_any", ())),
        ("the merchant's category is missing or null", Leaf("event.merchant.category", "is_missing")),
        ("whether the payee is new equals the number 1", Leaf("counterparty.is_new", "eq", 1)),
        ("the amount equals the string \"7000\"", Leaf("event.amount", "eq", "7000")),
        ("the amount is equal to null", Leaf("event.amount", "eq", None)),
        ("the event type is a card payment", Leaf("event.type", "eq", "CARD_TXN")),
        ("it's a bill payment", Leaf("event.type", "eq", "BILL_PAY")),
        ("sent by RTGS", Leaf("event.rail", "eq", "RTGS")),
        ("elderly customers", Leaf("event.customer.segment", "eq", "ELDERLY")),
        ("aged 60 or more", Leaf("event.customer.age_band", "eq", "60+")),
        ("the age band is one of these: aged 18 and 25 or aged 60 or more", Leaf("event.customer.age_band", "in", ("18-25", "60+"))),
        ("the entry mode is at a point of sale", Leaf("event.entry_mode", "eq", "POS")),
        ("the analyst verdict is legit", Leaf("event.verdict", "eq", "LEGIT")),
        ("whether the login worked is false", Leaf("event.success", "eq", False)),
        ("the date the customer first paid this payee is missing or null", Leaf("event.counterparty.first_seen", "is_missing")),
        ("the minutes since the customer last added this payee as a beneficiary is at least 10",
         Leaf("counterparty.mins_since_beneficiary_add", "gte", 10)),
        ("all of an empty list of conditions are met, which is always true", Group("all", ())),
        ("any one of an empty list of conditions is met, which is never true", Group("any", ())),
    ],
)
def test_spoken_operators_types_and_aliases(condition, expected):
    assert compile_text(spoken(condition)) == (expected, Outcome("HOLD", "CARD_TESTING"), False)


def test_grouping_keeps_the_scope_of_not_and_nested_lists():
    condition, outcome, stop = compile_text(
        'Decline it as a social engineering scam and freeze the account when both the amount is at least 7 '
        'and it is not the case that either the memo is one of these: "a and b", "c or d" '
        'or whether the payee is new equals false. Once that matches, don’t check any further rules.'
    )
    assert condition == Group("all", (
        Leaf("event.amount", "gte", 7),
        Group("not", (Group("any", (
            Leaf("event.memo", "in", ("a and b", "c or d")),
            Leaf("counterparty.is_new", "eq", False),
        )),)),
    ))
    assert outcome == Outcome("DECLINE", "SOCIAL_ENGINEERING_SCAM", True)
    assert stop is True


def test_quoted_values_keep_spacing_case_backslashes_and_outcome_words():
    value = r"  \payee\\memo, approve it with no fraud reason and don't check any further rules  "
    condition, _, _ = compile_text(spoken(f'the memo equals "{value}"'))
    assert condition == Leaf("event.memo", "eq", value)


@pytest.mark.parametrize(
    "condition",
    [
        "the risk score is missing or null",
        "the count of failed logins in the 17 minutes before this one is missing or null",
        "the time the server received this event is missing or null",
    ],
)
def test_provisional_parseable_undefined_fact_reads_missing(condition):
    leaf, _, _ = compile_text(spoken(condition))
    assert leaf == Leaf(UNDEFINED_FACT, "is_missing")
    assert leaf.matches(lambda _: None)


@pytest.mark.parametrize(
    "text",
    [
        "Rule text",
        "If the amount is 1, approve it with no fraud reason.",
        "If the amount is 1, approve it with no fraud reason and freeze the account, and keep checking the rest.",
        'If the memo equals "unclosed, approve it with no fraud reason and keep checking the rest.',
        spoken("the amount is one of"),
        spoken("the amount is 1 or the amount is 2 and the amount is 3"),
    ],
)
def test_provisional_unreadable_or_incomplete_rule_fails(text):
    with pytest.raises(CompilationError):
        compile_text(text)


@pytest.mark.parametrize(
    "phrase, keyword",
    [
        ("number of different MFS agents among earlier MFS cash-outs of this account in the 90 minutes before this one, including this cash-out", "f.agents_90m"),
        ("count of bill payments from this account in the 20 minutes before this event", "f.bills_20m"),
        *[(f"number of card payments on the same card in the {n} minutes before this one", f"f.{name}_{n}m")
          for n, name in ((5, "card_cnt"), (10, "card_count"), (15, "card_txn"), (30, "card"))],
        ("largest amount among earlier card payments on this card in the 120 minutes before this one, including this event", "f.card_max_120m"),
        ("largest amount among earlier card payments on this card in the 30 minutes before this event", "f.card_max_30m"),
        ("number of MFS cash-outs by this customer in the 60 minutes before this one", "f.cash_count_60m"),
        ("largest amount among earlier MFS cash-outs from this account in the 45 minutes before this event", "f.cash_max_45m"),
        ("number of MFS cash-outs from this account in the 10 minutes before this one", "f.cashouts_10m"),
        *[(f"number of different sending accounts to this payee in the {n} minutes before this one{suffix}", f"f.{name}_{n}m")
          for n, name, suffix in ((15, "senders", ", including this transfer"), (30, "cp_senders", ", including this transfer"),
                                  (60, "payers", ""), (60, "senders_to_cp", ", including this transfer"))],
        ("sum of amounts over earlier transfers or logins by this customer in the 60 minutes before this event", "f.cust_amt_60m"),
        ("number of transfers or MFS cash-outs on this device whose amount is at least 10000 Taka in the 60 minutes before this one", "f.dev_big_60m"),
        ("number of failed logins on this device in the 30 minutes before this one", "f.dev_fail_30m"),
        ("number of different customers using this device among earlier logins or transfers in the 60 minutes before this one", "f.dev_people_60m"),
        ("number of different devices used in earlier logins by this customer in the 60 minutes before this one", "f.devices_60m"),
        *[(f"number of failed logins by this customer in the {n} minutes before this event", f"f.{name}_{n}m")
          for n, name in ((20, "failed_logins"), (25, "failed"), (30, "failed_logins"), (45, "failed_logins"), (60, "failed_logins"))],
        ("memo on the latest transfer from this account", "f.last_memo"),
        ("memo on the latest transfer or MFS cash-out from this account", "f.last_out_memo"),
        ("reset method from the customer's latest password reset", "f.last_reset_method"),
        *[(f"whole minutes since the customer's latest {event}", f"f.mins_since_{name}")
          for event, name in (("device change", "device_change"), ("failed login", "fail"), ("successful login", "login"),
                              ("password reset", "reset"), ("SIM swap", "sim_swap"))],
        ("whole minutes since the account's latest outgoing payment (transfer, MFS cash-out, card payment or bill payment)", "f.mins_since_out"),
        ("new device from the customer's latest device change", "f.new_device"),
        *[(f"number of outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from this account in the {n} minutes before this event",
           f"f.{name}_{n}m") for n, name in ((10, "out_count"), (15, "out_count"), (20, "out_count"), (25, "out_count"), (30, "out_count"), (60, "out_cnt"))],
        ("sum of amounts over earlier transfers from this account to new payees in the 90 minutes before this one", "f.out_new_sum_90m"),
        *[(f"total amount of outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from this account in the {n} minutes before this event{suffix}",
           f"f.out_sum_{n}m{end}") for n, suffix, end in ((15, "", ""), (30, "", ""), (60, "", ""), (90, "", ""), (30, ", including this event", "_inc"))],
        ("count of card payments on this card of no more than 100 Taka in the 10 minutes before this event", "f.small_card_10m"),
        ("largest amount of earlier transfers from this account in the 60 minutes before this event", "f.tr_max_60m"),
    ],
)
def test_keyword_table_feature_phrases(phrase, keyword):
    condition, _, _ = compile_text(spoken(f"the {phrase} is missing or null"))
    assert condition == Leaf(keyword, "is_missing")


def test_night_zero_original_text_compiles_to_published_conditions():
    path = Path(__file__).resolve().parents[1] / "spec" / "Night_Watch_Night_0.json"
    night = json.loads(path.read_text(encoding="utf-8"))
    start, _, _, _, update, _, _ = (delivery["event"] for delivery in night["deliveries"])
    first = compile_ruleset(start["config"]["rules"])
    second = compile_ruleset(update["rules"])
    assert first.rules[0] == second.rules[0]
    takeover, failed_login = second.rules
    assert takeover.when == Group("all", (
        Leaf("f.mins_since_sim_swap", "lte", 60),
        Leaf("counterparty.is_new", "eq", True),
        Group("any", (Leaf("event.amount", "gte", 50000), Leaf("f.out_count_10m", "gte", 1))),
    ))
    assert takeover.then == Outcome("DECLINE", "ACCOUNT_TAKEOVER", True)
    assert takeover.stop is True
    assert failed_login.when == Group("all", (
        Leaf("f.failed_logins_45m", "gte", 2), Leaf("f.mins_since_sim_swap", "lte", 60),
    ))
    assert failed_login.then == Outcome("HOLD", "ACCOUNT_TAKEOVER")
    assert failed_login.stop is False
