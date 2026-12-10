from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Any

from .rules import Value, compare, same_value

Event = dict[str, Any]
DHAKA = timezone(timedelta(hours=6))
OUTGOING = frozenset({"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"})
EVENT_FIELDS = frozenset(
    """
    type amount account_id customer.id customer.segment customer.age_band
    customer.account_age_days customer.last_active_days customer.avg_monthly_out
    customer.home_geo geo device_id rail memo counterparty.account_id counterparty.bank
    counterparty.name counterparty.first_seen agent_id card_id merchant.id merchant.category
    merchant.country entry_mode biller_category source source_country success old_device_id
    new_device_id method beneficiary.account_id beneficiary.bank beneficiary.name ref_seq verdict
    """.split()
)
BUILT_INS = frozenset(
    {
        "account.balance", "txn.hour", "txn.geo_is_home", "txn.amount_pct_of_monthly_avg",
        "counterparty.is_new", "counterparty.first_seen_days", "counterparty.confirmed_fraud",
        "counterparty.mins_since_beneficiary_add",
    }
)


def field(event: Event, path: str) -> Value:
    value = event
    for part in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


@dataclass(frozen=True)
class Window:
    minutes: int
    key: str
    types: frozenset[str]
    total: str = "count"
    value: str = "amount"
    include_current: bool = False
    condition: tuple[str, str, Value] | None = None

    def qualifies(self, event: Event) -> bool:
        if event["type"] not in self.types:
            return False
        if self.condition is None:
            return True
        path, op, target = self.condition
        actual = field(event, path)
        return compare(actual, op, target)


@dataclass(frozen=True)
class Latest:
    key: str
    types: frozenset[str]
    value: str | None = None
    success: bool | None = None


ACCOUNT = "account_id"
CUSTOMER = "customer.id"
PAYEE = "counterparty.account_id"
DEVICE = "device_id"
CARD = "card_id"
CARDS = frozenset({"CARD_TXN"})
CASHOUTS = frozenset({"MFS_CASHOUT"})
LOGINS = frozenset({"LOGIN"})
TRANSFERS = frozenset({"TRANSFER"})
RESETS = frozenset({"PASSWORD_RESET"})
CHANGES = frozenset({"DEVICE_CHANGE"})
FAILED = ("success", "eq", False)

WINDOWS = {
    "f.agents_90m": Window(90, ACCOUNT, CASHOUTS, "distinct", "agent_id", True),
    "f.bills_20m": Window(20, ACCOUNT, frozenset({"BILL_PAY"})),
    "f.card_30m": Window(30, CARD, CARDS),
    "f.card_cnt_5m": Window(5, CARD, CARDS),
    "f.card_count_10m": Window(10, CARD, CARDS),
    "f.card_max_120m": Window(120, CARD, CARDS, "max", include_current=True),
    "f.card_max_30m": Window(30, CARD, CARDS, "max"),
    "f.card_txn_15m": Window(15, CARD, CARDS),
    "f.cash_count_60m": Window(60, CUSTOMER, CASHOUTS),
    "f.cash_max_45m": Window(45, ACCOUNT, CASHOUTS, "max"),
    "f.cashouts_10m": Window(10, ACCOUNT, CASHOUTS),
    "f.cp_senders_30m": Window(30, PAYEE, TRANSFERS, "distinct", ACCOUNT, True),
    "f.cust_amt_60m": Window(60, CUSTOMER, TRANSFERS | LOGINS, "sum"),
    "f.dev_big_60m": Window(60, DEVICE, TRANSFERS | CASHOUTS, condition=("amount", "gte", 10000)),
    "f.dev_fail_30m": Window(30, DEVICE, LOGINS, condition=FAILED),
    "f.dev_people_60m": Window(60, DEVICE, LOGINS | TRANSFERS, "distinct", CUSTOMER),
    "f.devices_60m": Window(60, CUSTOMER, LOGINS, "distinct", DEVICE),
    "f.failed_25m": Window(25, CUSTOMER, LOGINS, condition=FAILED),
    **{f"f.failed_logins_{n}m": Window(n, CUSTOMER, LOGINS, condition=FAILED) for n in (20, 30, 45, 60)},
    "f.out_cnt_60m": Window(60, ACCOUNT, OUTGOING),
    **{f"f.out_count_{n}m": Window(n, ACCOUNT, OUTGOING) for n in (10, 15, 20, 25, 30)},
    "f.out_new_sum_90m": Window(90, ACCOUNT, TRANSFERS, "sum", condition=("counterparty.first_seen", "is_missing", None)),
    "f.out_sum_30m_inc": Window(30, ACCOUNT, OUTGOING, "sum", include_current=True),
    **{f"f.out_sum_{n}m": Window(n, ACCOUNT, OUTGOING, "sum") for n in (15, 30, 60, 90)},
    "f.payers_60m": Window(60, PAYEE, TRANSFERS, "distinct", ACCOUNT),
    "f.senders_15m": Window(15, PAYEE, TRANSFERS, "distinct", ACCOUNT, True),
    "f.senders_to_cp_60m": Window(60, PAYEE, TRANSFERS, "distinct", ACCOUNT, True),
    "f.small_card_10m": Window(10, CARD, CARDS, condition=("amount", "lte", 100)),
    "f.tr_max_60m": Window(60, ACCOUNT, TRANSFERS, "max"),
}

LATEST = {
    "f.last_memo": Latest(ACCOUNT, TRANSFERS, "memo"),
    "f.last_out_memo": Latest(ACCOUNT, TRANSFERS | CASHOUTS, "memo"),
    "f.last_reset_method": Latest(CUSTOMER, RESETS, "method"),
    "f.mins_since_device_change": Latest(CUSTOMER, CHANGES),
    "f.mins_since_fail": Latest(CUSTOMER, LOGINS, success=False),
    "f.mins_since_login": Latest(CUSTOMER, LOGINS, success=True),
    "f.mins_since_out": Latest(ACCOUNT, OUTGOING),
    "f.mins_since_reset": Latest(CUSTOMER, RESETS),
    "f.mins_since_sim_swap": Latest(CUSTOMER, frozenset({"SIM_SWAP"})),
    "f.new_device": Latest(CUSTOMER, CHANGES, "new_device_id"),
}
REPORTABLE = BUILT_INS.union(WINDOWS, LATEST)


class RuleFacts:
    def __init__(self, event: Event, history: Iterable[Event], *, balance: int) -> None:
        self.event = event
        self.timestamp = datetime.fromisoformat(event["ts"]).astimezone(DHAKA)
        self.history = tuple(sorted(
            (item for item in history if item["seq"] < event["seq"]), key=lambda item: item["seq"]
        ))
        self.balance = balance
        self._by_key: dict[str, tuple[Event, ...]] = {}
        self._times: dict[int, datetime] = {}

    def __call__(self, keyword: str) -> Value:
        if keyword.startswith("event."):
            path = keyword.removeprefix("event.")
            return field(self.event, path) if path in EVENT_FIELDS else None
        if keyword in WINDOWS:
            return self._window(WINDOWS[keyword])
        if keyword in LATEST:
            return self._latest(LATEST[keyword])
        return self._built_in(keyword)

    def _same_key(self, key: str) -> tuple[Event, ...] | None:
        current = field(self.event, key)
        if current is None:
            return None
        if key not in self._by_key:
            self._by_key[key] = tuple(event for event in self.history if same_value(field(event, key), current))
        return self._by_key[key]

    def _elapsed(self, earlier: Event) -> timedelta:
        seq = earlier["seq"]
        if seq not in self._times:
            self._times[seq] = datetime.fromisoformat(earlier["ts"])
        return self.timestamp - self._times[seq]

    def _window(self, feature: Window) -> Value:
        earlier = self._same_key(feature.key)
        if earlier is None:
            return None
        limit = timedelta(minutes=feature.minutes)
        events = [
            event for event in earlier
            if feature.qualifies(event) and timedelta(0) <= self._elapsed(event) <= limit
        ]
        if feature.include_current and feature.qualifies(self.event):
            events.append(self.event)
        if feature.total == "count":
            return len(events)
        values = [field(event, feature.value) for event in events]
        if feature.total == "distinct":
            return len({(type(value), value) for value in values if value is not None})
        amounts = (value for value in values if type(value) is int)
        return max(amounts, default=None) if feature.total == "max" else sum(amounts)

    def _latest(self, feature: Latest) -> Value:
        for event in reversed(self._same_key(feature.key) or ()):
            if event["type"] in feature.types and (
                feature.success is None or field(event, "success") is feature.success
            ):
                return self._minutes_since(event) if feature.value is None else field(event, feature.value)
        return None

    def _minutes_since(self, event: Event) -> int:
        return self._elapsed(event) // timedelta(minutes=1)

    def _built_in(self, keyword: str) -> Value:
        event = self.event
        if event["type"] in OUTGOING:
            match keyword:
                case "account.balance":
                    return self.balance
                case "txn.hour":
                    return self.timestamp.hour
                case "txn.geo_is_home":
                    return event["geo"] == event["customer"]["home_geo"] if "geo" in event else None
                case "txn.amount_pct_of_monthly_avg":
                    return event["amount"] * 100 // max(1, event["customer"]["avg_monthly_out"])
        if event["type"] != "TRANSFER":
            return None
        payee = event["counterparty"]
        match keyword:
            case "counterparty.is_new":
                return payee["first_seen"] is None
            case "counterparty.first_seen_days":
                return (self.timestamp.date() - date.fromisoformat(payee["first_seen"])).days if payee["first_seen"] else None
            case "counterparty.confirmed_fraud":
                return self._confirmed_fraud(payee["account_id"])
            case "counterparty.mins_since_beneficiary_add":
                for earlier in reversed(self._same_key(CUSTOMER) or ()):
                    if earlier["type"] == "BENEFICIARY_ADD" and field(earlier, "beneficiary.account_id") == payee["account_id"]:
                        return self._minutes_since(earlier)
        return None

    def _confirmed_fraud(self, payee: str) -> bool:
        transfers = set()
        for event in self.history:
            if event["type"] == "TRANSFER" and field(event, PAYEE) == payee:
                transfers.add(event["seq"])
            if event["type"] == "ANALYST_VERDICT" and event["verdict"] == "FRAUD" and event["ref_seq"] in transfers:
                return True
        return False
