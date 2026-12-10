import asyncio
import json
from pathlib import Path
from threading import Event

from httpx import ASGITransport, AsyncClient

from app import main, sequencing
from app.sequencing import SessionProcessor, acknowledge
from test_api import assert_error, event
from test_rule_compiler import spoken
from test_rule_evaluator import rule, ruleset, timed
from test_sequencing import assert_ack, opening


def run_session(scenario, processor):
    async def run():
        app = main.create_app(processor)
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            async def post(payload):
                return await client.post("/decide", json=payload)

            await scenario(post)

    asyncio.run(run())


def assert_compile_error(response):
    assert response.status_code == 422
    assert response.content == b'{"error":"COMPILATION_FAILED"}'


def test_compilation_failure_preserves_start_config_and_previous_ruleset_on_update():
    processor = SessionProcessor()

    async def check(post):
        start = opening()
        start["config"]["rules"] = ruleset(
            rule("bad", 1, "Unreadable rule"), default_decision="DECLINE", default_reason="MULE_ACTIVITY",
        )
        assert_compile_error(await post(start))
        assert_compile_error(await post(start))
        assert_error(await post(timed("TRANSFER", 2, account_id="UNKNOWN")), "UNKNOWN_ACCOUNT")
        pending_money = timed("TRANSFER", 2)
        initial = processor.evaluate_rules(pending_money, balance=100)
        assert (initial.decision, initial.reason_codes, initial.matched_rules) == ("DECLINE", ("MULE_ACTIVITY",), ())

        live = ruleset(rule("live", 1, spoken("the amount equals 1")), version="live-version")
        assert_ack(await post(timed("RULES_UPDATE", 2, rules=live)))
        failed = timed("RULES_UPDATE", 3, rules=ruleset(
            rule("good", 1, spoken("the amount equals 1")), rule("bad", 2, "Unreadable rule"), version="bad-version",
        ))
        assert_compile_error(await post(failed))
        assert_compile_error(await post(failed))
        assert_compile_error(await post(start))
        assert processor.sessions[start["session_id"]].ruleset.version == "live-version"
        evaluated = processor.evaluate_rules(timed("TRANSFER", 4), balance=100)
        assert (evaluated.decision, evaluated.matched_rules) == ("HOLD", ("live",))

        replacement = timed("RULES_UPDATE", 4, rules=ruleset(version="empty"))
        assert_ack(await post(replacement))
        evaluated = processor.evaluate_rules(timed("TRANSFER", 5), balance=100)
        assert (evaluated.decision, evaluated.matched_rules) == ("APPROVE", ())
        assert_compile_error(await post(failed))
        assert_ack(await post(timed("SESSION_END", 5)))

    run_session(check, processor)


def test_history_and_live_rules_are_isolated_and_duplicate_or_invalid_deliveries_do_not_count():
    processor = SessionProcessor()

    async def check(post):
        for session_id in ("S-1", "S-2"):
            assert_ack(await post(opening(session_id)))
        login = timed("LOGIN", 2, 5)
        assert_ack(await post(login))
        assert_ack(await post(login))
        invalid = timed("LOGIN", 3, 4, success=0)
        assert_error(await post(invalid), "INVALID_FIELD")
        live = ruleset(rule("login-history", 1, spoken(
            "the number of failed logins by this customer in the 45 minutes before this event is at least 1"
        )))
        assert_ack(await post(timed("RULES_UPDATE", 3, 3, rules=live)))
        assert_ack(await post(timed("RULES_UPDATE", 2, 2, session_id="S-2", rules=live)))
        event_one = processor.evaluate_rules(timed("TRANSFER", 4), balance=100)
        event_two = processor.evaluate_rules(timed("TRANSFER", 3, session_id="S-2"), balance=100)
        assert (event_one.decision, event_one.facts) == ("HOLD", {"f.failed_logins_45m": 1})
        assert (event_two.decision, event_two.facts) == ("APPROVE", {"f.failed_logins_45m": 0})

    run_session(check, processor)


def test_provisional_deadline_includes_compile_and_does_not_activate_timed_out_rules(monkeypatch):
    processor = SessionProcessor()
    entered = Event()
    release = Event()
    actual_compile = sequencing.compile_ruleset

    def slow_compile(rules):
        if rules["version"] == "slow":
            entered.set()
            release.wait(timeout=3)
        return actual_compile(rules)

    async def check(post):
        assert_ack(await post(opening()))
        monkeypatch.setattr(sequencing, "compile_ruleset", slow_compile)
        monkeypatch.setattr(main, "DECIDE_TIMEOUT_SECONDS", 0.2)
        update = timed("RULES_UPDATE", 3, rules=ruleset(
            rule("new", 1, spoken("the amount equals 1")), version="slow",
        ))
        pending = asyncio.create_task(post(update))
        try:
            await asyncio.sleep(0)
            assert not pending.done() and not entered.is_set()
            assert_ack(await post(event("LOGIN")))
            result = await pending
            assert entered.is_set()
            assert (result.status_code, result.content) == (504, b"")
            assert processor.sessions["S-1"].ruleset.version == "R-1"
            monkeypatch.setattr(main, "DECIDE_TIMEOUT_SECONDS", 8)
            monkeypatch.setattr(sequencing, "compile_ruleset", actual_compile)
            assert_ack(await post(update))
            assert processor.sessions["S-1"].ruleset.version == "slow"
        finally:
            release.set()

    run_session(check, processor)


def test_original_night_zero_rule_evaluation_with_overlapping_delivery_wave():
    path = Path(__file__).resolve().parents[1] / "spec" / "Night_Watch_Night_0.json"
    night = json.loads(path.read_text(encoding="utf-8"))
    deliveries = {delivery["event"]["seq"]: delivery for delivery in night["deliveries"]}
    balance = deliveries[1]["event"]["config"]["accounts"][0]["balance"]
    evaluations = []

    async def observe(payload):
        if payload["type"] == "TRANSFER":
            evaluations.append(processor.evaluate_rules(payload, balance=balance))
        return await acknowledge(payload)

    processor = SessionProcessor(observe)

    async def check(post):
        async def deliver(seq):
            official = deliveries[seq]
            response = await post(official["event"])
            if official["body"]["decision"] == "ACK":
                assert response.status_code == official["status"]
                assert response.json() == official["body"]
            return response

        await deliver(1)
        await deliver(2)
        high, low = night["waves"][0]["order"]
        pending = asyncio.create_task(deliver(high))
        await asyncio.sleep(0)
        assert not pending.done()
        await deliver(low)
        await pending
        await deliver(5)
        response = await deliver(6)
        assert response.status_code == 501  # Existing money pipeline boundary.
        await deliver(7)

        (result,) = evaluations
        official = deliveries[6]["body"]
        assert result.decision == official["decision"]
        assert list(result.reason_codes) == official["reason_codes"]
        assert list(result.matched_rules) == official["matched_rules"]
        assert result.freeze == bool(official["actions"])
        assert result.facts == official["facts"]

    run_session(check, processor)
