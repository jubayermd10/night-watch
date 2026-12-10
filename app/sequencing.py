import asyncio
import json
import sqlite3
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from fastapi.responses import JSONResponse, Response

from .rule_compiler import CompilationError, compile_ruleset, default_ruleset
from .rule_facts import REPORTABLE, RuleFacts
from .rules import Evaluation, Ruleset

Event = dict[str, Any]
EventProcessor = Callable[[Event], Awaitable[Response]]


def error(status: int, code: str) -> Response:
    return JSONResponse({"error": code}, status_code=status)


async def acknowledge(event: Event) -> Response:
    if "amount" in event:
        # Keep the Milestone 1 placeholder until the money pipeline is implemented.
        return Response(status_code=501)
    return JSONResponse(
        {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}
    )


@dataclass
class PendingEvent:
    payload: str
    waiters: int = 0


@dataclass
class Session:
    changed: asyncio.Event = field(default_factory=asyncio.Event)
    pending: dict[int, PendingEvent] = field(default_factory=dict)
    accounts: dict[str, Event] = field(default_factory=dict)
    ruleset: Ruleset | None = None
    next_seq: int = 1
    gap_timeout_ms: int = 0
    gap_deadline: float | None = None
    ended: bool = False
    processing: bool = False

    def wake_waiters(self) -> None:
        self.changed.set()
        self.changed = asyncio.Event()


def account_error(session: Session, event: Event) -> str | None:
    if "account_id" not in event:
        return None
    source = session.accounts.get(event["account_id"])
    if source is None:
        return "UNKNOWN_ACCOUNT"
    if event.get("rail") == "INTERNAL":
        payee = event["counterparty"]["account_id"]
        if payee not in session.accounts:
            return "UNKNOWN_ACCOUNT"
        if payee == event["account_id"]:
            return "INVALID_FIELD"
    if source["customer_id"] != event["customer"]["id"]:
        return "INVALID_FIELD"
    return None


def valid_opening_accounts(accounts: list[Event]) -> bool:
    account_ids = {account["account_id"] for account in accounts}
    owners = {account["customer_id"] for account in accounts}
    return len(account_ids) == len(owners) == len(accounts)


class SessionProcessor:
    def __init__(self, process: EventProcessor = acknowledge) -> None:
        self.process = process
        self.sessions: dict[str, Session] = {}
        # All database operations are synchronous on the app's event-loop thread.
        self.history = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
        self.history.execute("""
            CREATE TABLE responses (
                session_id TEXT NOT NULL,
                seq TEXT NOT NULL,
                payload TEXT NOT NULL,
                status INTEGER NOT NULL,
                body BLOB NOT NULL,
                content_type TEXT,
                PRIMARY KEY (session_id, seq)
            )
        """)

    def evaluate_rules(self, event: Event, *, balance: int) -> Evaluation:
        """Evaluate the current event when the money pipeline reaches its rule step."""
        session_id = event["session_id"]
        ruleset = self.sessions[session_id].ruleset
        if ruleset is None:
            raise RuntimeError("session has no active ruleset")
        rows = self.history.execute(
            "SELECT payload FROM responses WHERE session_id = ?", (json.dumps(session_id),)
        )
        facts = RuleFacts(event, (json.loads(payload) for (payload,) in rows), balance=balance)
        return ruleset.evaluate(facts, REPORTABLE)

    async def __call__(self, event: Event) -> Response:
        # Each state transition is synchronous on the app's event loop. The
        # processing flag keeps a turn reserved while its handler is awaiting.
        session_id, seq = event["session_id"], event["seq"]
        starting = event["type"] == "SESSION_START"
        if starting:
            if seq != 1 or not valid_opening_accounts(event["config"]["accounts"]):
                return error(400, "INVALID_FIELD")
        session = self.sessions.get(session_id)
        if session is None:
            if not starting:
                return error(400, "UNKNOWN_SESSION")
            session = self.sessions[session_id] = Session()

        key = (json.dumps(session_id), str(seq))
        payload = json.dumps(event, sort_keys=True)
        if session.next_seq == 1 and not starting:
            return error(400, "UNKNOWN_SESSION")
        if code := account_error(session, event):
            return error(400, code)

        previous = self._previous_response(session, seq, key, payload)
        if previous is not None:
            return previous

        pending = session.pending.setdefault(seq, PendingEvent(payload))
        if pending.payload != payload:
            return error(409, "PAYLOAD_MISMATCH")
        pending.waiters += 1
        try:
            while True:
                previous = self._previous_response(session, seq, key, payload)
                if previous is not None:
                    return previous
                if seq == session.next_seq and not session.processing:
                    session.processing = True
                    try:
                        return await self._process_event(session, event, key, payload)
                    finally:
                        session.processing = False
                await self._wait_for_turn(session)
        finally:
            pending.waiters -= 1
            if not pending.waiters:
                del session.pending[seq]
            if not session.pending:
                session.gap_deadline = None
                if session.next_seq == 1:
                    del self.sessions[session_id]
            session.wake_waiters()

    def _previous_response(
        self, session: Session, seq: int, key: tuple[str, str], payload: str
    ) -> Response | None:
        if seq < session.next_seq:
            stored = self.history.execute(
                "SELECT payload, status, body, content_type FROM responses WHERE session_id = ? AND seq = ?",
                key,
            ).fetchone()
            if stored is None:
                return error(409, "STALE_SEQ")
            original, status, body, content_type = stored
            if original != payload:
                return error(409, "PAYLOAD_MISMATCH")
            headers = None if content_type is None else {"content-type": content_type}
            return Response(body, status_code=status, headers=headers)
        if session.ended:
            return error(400, "INVALID_FIELD")
        return None

    async def _process_event(
        self, session: Session, event: Event, key: tuple[str, str], payload: str
    ) -> Response:
        kind = event["type"]
        response = await self.process(event)
        compiled = None
        if kind in ("SESSION_START", "RULES_UPDATE") and response.status_code in (200, 422):
            rules = event["config"]["rules"] if kind == "SESSION_START" else event["rules"]
            if response.status_code == 200:
                try:
                    # Keep the event loop responsive so the HTTP deadline includes compilation.
                    compiled = await asyncio.to_thread(compile_ruleset, rules)
                except CompilationError:
                    response = error(422, "COMPILATION_FAILED")
            if kind == "SESSION_START" and compiled is None:
                compiled = default_ruleset(rules)
        if response.status_code not in (200, 422, 501):
            return response
        self.history.execute(
            "INSERT INTO responses (session_id, seq, payload, status, body, content_type) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (*key, payload, response.status_code, response.body, response.headers.get("content-type")),
        )
        if kind == "SESSION_START":
            config = event["config"]
            session.accounts = {account["account_id"]: account for account in config["accounts"]}
            session.gap_timeout_ms = config["gap_timeout_ms"]
        if compiled is not None:
            session.ruleset = compiled
        session.ended = kind == "SESSION_END"
        session.next_seq += 1
        session.gap_deadline = None
        return response

    async def _wait_for_turn(self, session: Session) -> None:
        # Only future pending events are eligible to end a gap. A processed
        # event can still have waiters that are waking up to replay its result.
        if session.next_seq in session.pending:
            await session.changed.wait()
            return

        now = asyncio.get_running_loop().time()
        if session.gap_deadline is None:
            try:
                session.gap_deadline = now + max(0, session.gap_timeout_ms) / 1000
            except OverflowError:
                session.gap_deadline = float("inf")
        if now >= session.gap_deadline:
            session.next_seq = min(seq for seq in session.pending if seq > session.next_seq)
            session.gap_deadline = None
            session.wake_waiters()
            return
        try:
            async with asyncio.timeout_at(session.gap_deadline):
                await session.changed.wait()
        except TimeoutError:
            # Recheck pending events before skipping.
            pass
