import asyncio
import json
from pathlib import Path

import pytest
from fastapi.responses import JSONResponse
from httpx import ASGITransport, AsyncClient

from app import main
from app.main import create_app
from app.sequencing import SessionProcessor, acknowledge
from test_api import assert_error, event

ACK = {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}


def opening(session_id="S-1", *, gap_ms=1500):
    start = dict(event("SESSION_START"), seq=1, session_id=session_id)
    start["config"]["gap_timeout_ms"] = gap_ms
    return start


def assert_ack(response):
    assert response.status_code == 200
    assert response.json() == ACK


@pytest.fixture
def run():
    def scenario(check, *, processor=acknowledge):
        async def send():
            app = create_app(SessionProcessor(processor))
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
                async def post(payload):
                    return await client.post("/decide", json=payload)

                await check(post)

        asyncio.run(send())

    return scenario


def test_application_wires_session_processor():
    async def check():
        start = opening("S-application-entry")
        async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client:
            assert_ack(await client.post("/decide", json=start))
            login = dict(event("LOGIN"), session_id=start["session_id"])
            assert_ack(await client.post("/decide", json=login))

    asyncio.run(check())


def test_session_isolation_and_sequential_processing(run):
    processed = []

    async def processor(payload):
        processed.append((payload["session_id"], payload["seq"]))
        return await acknowledge(payload)

    async def check(post):
        assert_ack(await post(opening()))
        other = opening("S-2")
        other["config"]["accounts"][0]["account_id"] = "A-2"
        assert_ack(await post(other))
        assert_error(await post(dict(event("TRANSFER"), session_id="S-2")), "UNKNOWN_ACCOUNT")
        assert (await post(dict(event("TRANSFER"), session_id="S-2", account_id="A-2"))).status_code == 501
        assert_ack(await post(event("LOGIN")))
        assert_ack(await post(dict(event("SESSION_END"), seq=3)))
        assert processed == [("S-1", 1), ("S-2", 1), ("S-2", 2), ("S-1", 2), ("S-1", 3)]

    run(check, processor=processor)


def test_missing_session_and_account_do_not_take_a_turn(run):
    async def check(post):
        assert_error(await post(event("TRANSFER")), "UNKNOWN_SESSION")
        missing_session = event("TRANSFER")
        del missing_session["session_id"]
        assert_error(await post(missing_session), "MISSING_FIELD")
        assert_ack(await post(opening()))
        missing_account = event("TRANSFER")
        del missing_account["account_id"]
        assert_error(await post(missing_account), "MISSING_FIELD")
        assert_error(await post(dict(event("TRANSFER"), account_id="A-unknown")), "UNKNOWN_ACCOUNT")
        assert (await post(event("TRANSFER"))).status_code == 501
        assert_ack(await post(dict(event("LOGIN"), seq=3)))

    run(check)


@pytest.mark.parametrize("kind", ["BILL_PAY", "CARD_TXN", "MFS_CASHOUT", "REMITTANCE_IN", "SALARY_CREDIT", "TRANSFER"])
def test_provisional_ownership_error_does_not_take_a_turn(run, kind):
    async def check(post):
        assert_ack(await post(opening()))
        wrong_owner = event(kind)
        wrong_owner["customer"]["id"] = "C-2"
        assert_error(await post(wrong_owner), "INVALID_FIELD")
        assert (await post(event(kind))).status_code == 501

    run(check)


def test_internal_payee_must_belong_to_current_session(run):
    async def check(post):
        start = opening()
        start["config"]["accounts"].append({"account_id": "A-2", "customer_id": "C-2", "balance": 11})
        assert_ack(await post(start))
        other = opening("S-2")
        other["config"]["accounts"][0]["account_id"] = "A-3"
        assert_ack(await post(other))

        transfer = dict(event("TRANSFER"), rail="INTERNAL")
        transfer["counterparty"]["account_id"] = "A-3"
        assert_error(await post(transfer), "UNKNOWN_ACCOUNT")
        transfer["counterparty"]["account_id"] = "A-2"
        assert (await post(transfer)).status_code == 501
        assert (await post(dict(event("TRANSFER"), seq=3))).status_code == 501

    run(check)


def test_provisional_self_internal_transfer_error(run):
    async def check(post):
        assert_ack(await post(opening()))
        transfer = dict(event("TRANSFER"), rail="INTERNAL")
        transfer["counterparty"]["account_id"] = transfer["account_id"]
        assert_error(await post(transfer), "INVALID_FIELD")
        assert_ack(await post(event("LOGIN")))

    run(check)


def test_duplicate_replays_original_status_and_bytes_after_update(run):
    processed = []

    async def processor(payload):
        processed.append(payload["seq"])
        return JSONResponse({"calls": len(processed)})

    async def check(post):
        await post(opening())
        login = event("LOGIN")
        first = await post(login)
        await post(dict(event("RULES_UPDATE"), seq=3))

        duplicate = await post(dict(reversed(list(login.items())), ignored_extra=True))
        assert duplicate.status_code == first.status_code
        assert duplicate.content == first.content == b'{"calls":2}'
        assert duplicate.headers["content-type"] == first.headers["content-type"]

        mismatch = await post(dict(login, success=True))
        assert mismatch.status_code == 409
        assert mismatch.json() == {"error": "PAYLOAD_MISMATCH"}
        assert processed == [1, 2, 3]

    run(check, processor=processor)


def test_provisional_duplicate_distinguishes_missing_memo_from_null(run):
    async def check(post):
        assert_ack(await post(opening()))
        transfer = event("TRANSFER")
        assert "memo" not in transfer
        assert (await post(transfer)).status_code == 501
        mismatch = await post(dict(transfer, memo=None))
        assert mismatch.status_code == 409
        assert mismatch.json() == {"error": "PAYLOAD_MISMATCH"}

    run(check)


def test_provisional_pending_duplicate_conflict_and_replay(run):
    processed = []

    async def processor(payload):
        processed.append(payload["seq"])
        return await acknowledge(payload)

    async def check(post):
        assert_ack(await post(opening()))
        payload = dict(event("LOGIN"), seq=3)
        first = asyncio.create_task(post(payload))
        copy = asyncio.create_task(post(payload))
        await asyncio.sleep(0)
        assert not first.done() and not copy.done()
        assert processed == [1]

        mismatch = await post(dict(payload, success=True))
        assert mismatch.status_code == 409
        assert mismatch.json() == {"error": "PAYLOAD_MISMATCH"}
        assert_ack(await post(event("SIM_SWAP")))
        for response in await asyncio.gather(first, copy):
            assert_ack(response)
        assert processed == [1, 2, 3]

    run(check, processor=processor)


def test_provisional_gap_skips_only_to_lowest_pending_and_rejects_stale(run):
    processed = []

    async def processor(payload):
        processed.append(payload["seq"])
        return await acknowledge(payload)

    async def check(post):
        assert_ack(await post(opening(gap_ms=120)))
        high = asyncio.create_task(post(dict(event("SIM_SWAP"), seq=6)))
        low = asyncio.create_task(post(dict(event("LOGIN"), seq=4)))
        await asyncio.sleep(0)
        assert not high.done() and not low.done()
        assert processed == [1]

        assert_ack(await low)
        assert not high.done()
        assert_ack(await high)
        for seq in (2, 3, 5):
            stale = await post(dict(event("LOGIN"), seq=seq))
            assert stale.status_code == 409
            assert stale.content == b'{"error":"STALE_SEQ"}'
        assert_ack(await post(dict(event("SESSION_END"), seq=7)))
        assert processed == [1, 4, 6, 7]

    run(check, processor=processor)


def test_provisional_request_deadline_cancels_gap_wait_without_losing_slot(run, monkeypatch):
    async def check(post):
        assert_ack(await post(opening()))
        monkeypatch.setattr(main, "DECIDE_TIMEOUT_SECONDS", 0.02)
        late = dict(event("LOGIN"), seq=3)
        timed_out = await post(late)
        assert timed_out.status_code == 504
        assert timed_out.content == b""
        monkeypatch.setattr(main, "DECIDE_TIMEOUT_SECONDS", 8)
        assert_ack(await post(event("SIM_SWAP")))
        assert_ack(await post(late))

    run(check)


def test_waiting_request_observes_its_deadline_during_prior_processing(run, monkeypatch):
    entered = asyncio.Event()
    release = asyncio.Event()

    async def processor(payload):
        if payload["seq"] == 2:
            entered.set()
            await release.wait()
        return await acknowledge(payload)

    async def check(post):
        assert_ack(await post(opening()))
        current = asyncio.create_task(post(event("LOGIN")))
        try:
            await asyncio.wait_for(entered.wait(), timeout=1)
            monkeypatch.setattr(main, "DECIDE_TIMEOUT_SECONDS", 0.02)
            future = dict(event("SIM_SWAP"), seq=3)
            timed_out = await asyncio.wait_for(post(future), timeout=1)
            assert timed_out.status_code == 504
        finally:
            release.set()
            assert_ack(await current)
        monkeypatch.setattr(main, "DECIDE_TIMEOUT_SECONDS", 8)
        assert_ack(await post(future))

    run(check, processor=processor)


@pytest.mark.parametrize("gap_ms", [0, -1])
def test_provisional_nonpositive_gap_skips_only_for_valid_events(run, gap_ms):
    async def check(post):
        assert_ack(await post(opening(gap_ms=gap_ms)))
        invalid = dict(event("TRANSFER"), seq=4, account_id="A-unknown")
        assert_error(await post(invalid), "UNKNOWN_ACCOUNT")
        assert_ack(await post(event("LOGIN")))
        assert_ack(await post(dict(event("SIM_SWAP"), seq=4)))
        stale = await post(dict(event("LOGIN"), seq=3))
        assert stale.status_code == 409
        assert stale.json() == {"error": "STALE_SEQ"}

    run(check)


def test_compilation_failure_replays_and_takes_its_turn(run):
    calls = []

    async def processor(payload):
        calls.append(payload["seq"])
        if payload["type"] in ("SESSION_START", "RULES_UPDATE"):
            return JSONResponse({"error": "COMPILATION_FAILED"}, status_code=422)
        return await acknowledge(payload)

    async def check(post):
        for payload in (opening(), event("RULES_UPDATE")):
            first = await post(payload)
            duplicate = await post(payload)
            assert first.status_code == duplicate.status_code == 422
            assert first.content == duplicate.content == b'{"error":"COMPILATION_FAILED"}'
        assert (await post(dict(event("TRANSFER"), seq=3))).status_code == 501
        assert calls == [1, 2, 3]

    run(check, processor=processor)


def test_provisional_session_boundaries(run):
    async def check(post):
        assert_error(await post(dict(opening(), seq=2)), "INVALID_FIELD")
        assert_error(await post(event("LOGIN")), "UNKNOWN_SESSION")
        assert_ack(await post(opening()))
        ending = event("SESSION_END")
        assert_ack(await post(ending))
        assert_ack(await post(ending))
        assert_ack(await post(opening()))
        assert_error(await post(dict(event("LOGIN"), seq=3)), "INVALID_FIELD")

    run(check)


@pytest.mark.parametrize("duplicate_key", ["account_id", "customer_id"])
def test_provisional_duplicate_opening_identity_is_invalid(run, duplicate_key):
    async def check(post):
        start = opening()
        other = {"account_id": "A-2", "customer_id": "C-2", "balance": 0}
        other[duplicate_key] = start["config"]["accounts"][0][duplicate_key]
        start["config"]["accounts"].append(other)
        assert_error(await post(start), "INVALID_FIELD")
        assert_ack(await post(opening()))

    run(check)


def test_original_night_zero_wave_uses_seq_and_official_acks(run):
    path = Path(__file__).resolve().parents[1] / "spec" / "Night_Watch_Night_0.json"
    night = json.loads(path.read_text(encoding="utf-8"))
    deliveries = {delivery["event"]["seq"]: delivery for delivery in night["deliveries"]}
    processed = []

    async def processor(payload):
        processed.append(payload)
        return await acknowledge(payload)

    async def check(post):
        responses = {}
        for seq in (1, 2):
            responses[seq] = await post(deliveries[seq]["event"])
        high_seq, low_seq = night["waves"][0]["order"]
        high = asyncio.create_task(post(deliveries[high_seq]["event"]))
        await asyncio.sleep(0)
        assert not high.done()
        assert [payload["seq"] for payload in processed] == [1, 2]
        responses[low_seq] = await post(deliveries[low_seq]["event"])
        responses[high_seq] = await high
        for seq in (5, 6, 7):
            responses[seq] = await post(deliveries[seq]["event"])

        assert processed == [delivery["event"] for delivery in deliveries.values()]
        for seq, delivery in deliveries.items():
            if delivery["body"]["decision"] == "ACK":
                assert responses[seq].status_code == delivery["status"]
                assert responses[seq].json() == delivery["body"]
        assert responses[6].status_code == 501

    run(check, processor=processor)
