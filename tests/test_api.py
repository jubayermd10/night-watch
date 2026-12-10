import asyncio
import json
from copy import deepcopy
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app import main
from app.main import create_app

TS = "2026-12-10T23:20:00+06:00"
CUSTOMER = {
    "id": "C-1",
    "segment": "GENERAL",
    "age_band": "60+",
    "account_age_days": 14,
    "last_active_days": 0,
    "avg_monthly_out": 0,
    "home_geo": "Dhaka",
}
PAYEE = {"account_id": "X-1", "bank": "Bank", "name": "Payee"}
RULES = {
    "version": "R-1",
    "default": {"decision": "APPROVE", "reason": "NONE"},
    "rules": [{"id": "rule-1", "priority": 0, "enabled": False, "text": "Rule text"}],
}
MONEY = {"customer": CUSTOMER, "account_id": "A-1", "amount": 1}
EVENTS = {
    "ANALYST_VERDICT": {"ref_seq": 1, "verdict": "LEGIT"},
    "BENEFICIARY_ADD": {"customer": CUSTOMER, "beneficiary": PAYEE},
    "BILL_PAY": {**MONEY, "biller_category": "ELECTRICITY"},
    "CARD_TXN": {
        **MONEY,
        "card_id": "CARD-1",
        "merchant": {"id": "M-1", "category": "GROCERY", "country": "BD"},
        "entry_mode": "ONLINE",
    },
    "DEVICE_CHANGE": {"customer": CUSTOMER, "old_device_id": "D-1", "new_device_id": "D-2"},
    "LOGIN": {"customer": CUSTOMER, "device_id": "D-1", "geo": "Dhaka", "success": False},
    "MFS_CASHOUT": {**MONEY, "agent_id": "AG-1", "geo": "Dhaka", "memo": None},
    "PASSWORD_RESET": {"customer": CUSTOMER, "device_id": "D-1", "method": "SMS_OTP"},
    "REMITTANCE_IN": {**MONEY, "source_country": "MY"},
    "RULES_UPDATE": {"rules": RULES},
    "SALARY_CREDIT": {**MONEY, "source": "Employer"},
    "SESSION_END": {},
    "SESSION_START": {
        "config": {
            "night_start": TS,
            "night_end": "2026-12-11T04:00:00+06:00",
            "hold_capacity_per_hour": 5,
            "gap_timeout_ms": 1500,
            "accounts": [{"account_id": "A-1", "customer_id": "C-1", "balance": 0}],
            "rules": RULES,
        }
    },
    "SIM_SWAP": {"customer": CUSTOMER},
    "TRANSFER": {
        **MONEY,
        "rail": "NPSB",
        "device_id": "D-1",
        "geo": "Dhaka",
        "counterparty": {**PAYEE, "first_seen": None},
    },
}
ABSENT = object()


def event(kind):
    return {
        "session_id": "S-1",
        "seq": 2,
        "type": kind,
        "ts": TS,
        "received_at": TS,
        **deepcopy(EVENTS[kind]),
    }


def request(client, method, path, **kwargs):
    return asyncio.run(client.request(method, path, **kwargs))


def post(client, payload):
    return request(client, "POST", "/decide", json=payload)


def assert_error(response, code):
    assert response.status_code == 400
    assert response.content == f'{{"error":"{code}"}}'.encode()


def test_health(client):
    response = request(client, "GET", "/health")
    assert response.status_code == 200
    assert response.content == b'{"status":"ok"}'


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"])
def test_no_generated_routes(client, path):
    assert request(client, "GET", path).status_code == 404


@pytest.mark.parametrize("kind", EVENTS)
def test_valid_event_dispatch(client, dispatched, kind):
    payload = event(kind)
    response = post(client, payload)
    assert response.status_code == 200
    assert response.json() == {"processed": kind}
    assert dispatched == [payload]


@pytest.mark.parametrize("body", [b"{", b"", b"[]", b"null", b"true", b"42", b'"text"', b"{} {}", b'{"extra":NaN}', b"\xff"])
def test_malformed_json(client, dispatched, body):
    assert_error(request(client, "POST", "/decide", content=body), "MALFORMED_JSON")
    assert not dispatched


@pytest.mark.parametrize(
    ("kind", "path"),
    [
        ("SESSION_END", ("session_id",)),
        ("SESSION_END", ("seq",)),
        ("SESSION_END", ("type",)),
        ("SESSION_END", ("ts",)),
        ("SESSION_END", ("received_at",)),
        ("LOGIN", ("customer",)),
        ("LOGIN", ("customer", "home_geo")),
        ("TRANSFER", ("counterparty", "bank")),
        ("CARD_TXN", ("merchant", "country")),
        ("BENEFICIARY_ADD", ("beneficiary", "name")),
        ("SESSION_START", ("config", "night_end")),
        ("SESSION_START", ("config", "accounts", 0, "balance")),
        ("RULES_UPDATE", ("rules", "default", "reason")),
        ("RULES_UPDATE", ("rules", "rules", 0, "enabled")),
    ],
)
@pytest.mark.parametrize("value", [ABSENT, None], ids=["absent", "null"])
def test_required_fields(client, dispatched, kind, path, value):
    payload = event(kind)
    parent = payload
    for part in path[:-1]:
        parent = parent[part]
    if value is ABSENT:
        del parent[path[-1]]
    else:
        parent[path[-1]] = value
    assert_error(post(client, payload), "MISSING_FIELD")
    assert not dispatched


def test_first_seen_key_is_required(client):
    payload = event("TRANSFER")
    del payload["counterparty"]["first_seen"]
    assert_error(post(client, payload), "MISSING_FIELD")


def test_unknown_type(client, dispatched):
    assert_error(post(client, {**event("SESSION_END"), "type": "OTHER"}), "UNKNOWN_TYPE")
    assert not dispatched


@pytest.mark.parametrize(
    ("kind", "path", "value"),
    [
        ("SESSION_END", ("type",), 1),
        ("SESSION_END", ("session_id",), 1),
        ("SESSION_END", ("seq",), True),
        ("SESSION_END", ("seq",), 1.0),
        ("SESSION_END", ("seq",), 0),
        ("SESSION_END", ("ts",), "2026-02-30T23:20:00+06:00"),
        ("SESSION_END", ("ts",), "2026-12-10T23:20:00Z"),
        ("SESSION_END", ("ts",), "2026-12-10T23:20:00.000+06:00"),
        ("SESSION_END", ("received_at",), "2026-12-10 23:20:00+06:00"),
        ("LOGIN", ("success",), 0),
        ("LOGIN", ("customer",), []),
        ("LOGIN", ("customer", "age_band"), "61+"),
        ("LOGIN", ("customer", "segment"), "general"),
        ("TRANSFER", ("rail",), "ACH"),
        ("TRANSFER", ("memo",), 0),
        ("TRANSFER", ("counterparty", "first_seen"), "2026-02-29"),
        ("TRANSFER", ("counterparty", "first_seen"), "20261210"),
        ("CARD_TXN", ("entry_mode",), "ATM"),
        ("ANALYST_VERDICT", ("verdict",), "APPROVE"),
        ("SESSION_START", ("config", "accounts"), {}),
        ("SESSION_START", ("config", "accounts", 0), None),
        ("SESSION_START", ("config", "accounts", 0, "balance"), 0.0),
        ("RULES_UPDATE", ("rules", "default", "decision"), "ACK"),
        ("RULES_UPDATE", ("rules", "default", "reason"), "ACCOUNT_FROZEN"),
        ("RULES_UPDATE", ("rules", "rules", 0, "priority"), False),
        ("RULES_UPDATE", ("rules", "rules", 0, "enabled"), 1),
        ("RULES_UPDATE", ("rules", "rules", 0, "text"), {}),
    ],
)
def test_invalid_fields(client, dispatched, kind, path, value):
    payload = event(kind)
    parent = payload
    for part in path[:-1]:
        parent = parent[part]
    parent[path[-1]] = value
    assert_error(post(client, payload), "INVALID_FIELD")
    assert not dispatched


def test_duplicate_rule_ids(client):
    payload = event("RULES_UPDATE")
    payload["rules"]["rules"].append({"id": "rule-1", "priority": 3, "enabled": True, "text": "Text"})
    assert_error(post(client, payload), "INVALID_FIELD")


def test_unlisted_ruleset_field(client):
    payload = event("RULES_UPDATE")
    payload["rules"]["rules"][0]["stop"] = True
    assert_error(post(client, payload), "INVALID_FIELD")


@pytest.mark.parametrize("amount", [0, -1, 0.5, 1.0, "1", True])
def test_invalid_amount(client, amount):
    assert_error(post(client, {**event("TRANSFER"), "amount": amount}), "INVALID_FIELD")


@pytest.mark.parametrize("amount", [1, 2**64 + 1])
def test_positive_amount_precision(client, dispatched, amount):
    assert post(client, {**event("TRANSFER"), "amount": amount}).status_code == 200
    assert dispatched[0]["amount"] == amount


@pytest.mark.parametrize("memo", [ABSENT, None, ""])
@pytest.mark.parametrize("first_seen", [None, "2024-02-29"])
def test_memo_and_first_seen(client, dispatched, memo, first_seen):
    payload = event("TRANSFER")
    if memo is not ABSENT:
        payload["memo"] = memo
    payload["counterparty"]["first_seen"] = first_seen
    assert post(client, payload).status_code == 200
    assert dispatched == [payload]


def test_extra_event_fields_are_ignored(client, dispatched):
    expected = event("TRANSFER")
    payload = deepcopy(expected)
    payload.update({"extra": {"ignored": True}, "merchant": None})
    payload["customer"]["extra"] = []
    payload["counterparty"]["extra"] = 42
    assert post(client, payload).status_code == 200
    assert dispatched == [expected]


def test_unconfigured_processor():
    async def send():
        async with AsyncClient(
            transport=ASGITransport(app=create_app()), base_url="http://test"
        ) as client:
            return await client.post("/decide", json=event("SESSION_END"))

    response = asyncio.run(send())
    assert response.status_code == 501
    assert response.content == b""


def test_provisional_deadline_response(monkeypatch):
    monkeypatch.setattr(main, "DECIDE_TIMEOUT_SECONDS", 0)

    async def processor(payload):
        await asyncio.sleep(0)
        pytest.fail(f"Processor completed past the deadline for {payload['type']}")

    async def send():
        async with AsyncClient(
            transport=ASGITransport(app=create_app(processor)), base_url="http://test"
        ) as client:
            return await client.post("/decide", json=event("SESSION_END"))

    response = asyncio.run(send())
    assert response.status_code == 504
    assert response.content == b""


def test_original_night_zero_requests(client, dispatched):
    fixture = Path(__file__).resolve().parents[1] / "spec" / "Night_Watch_Night_0.json"
    night = json.loads(fixture.read_text(encoding="utf-8"))
    wave = night["waves"][0]["order"]
    deliveries = {delivery["event"]["seq"]: delivery["event"] for delivery in night["deliveries"]}

    async def send():
        async with client:
            responses = [await client.post("/decide", json=deliveries[seq]) for seq in (1, 2)]
            responses.extend(await asyncio.gather(
                *(client.post("/decide", json=deliveries[seq]) for seq in wave)
            ))
            responses.extend(
                [await client.post("/decide", json=deliveries[seq]) for seq in (5, 6, 7)]
            )
        return responses

    responses = asyncio.run(send())
    assert [response.status_code for response in responses] == [200] * len(deliveries)
    assert sorted(dispatched, key=lambda payload: payload["seq"]) == list(deliveries.values())
