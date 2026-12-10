import json
import re
from collections.abc import Callable
from datetime import date, datetime
from typing import Any


class ValidationError(ValueError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


Validator = Callable[[Any], Any]


def invalid() -> None:
    raise ValidationError("INVALID_FIELD")


def strict(expected: type) -> Validator:
    def validate(value: Any) -> Any:
        if type(value) is not expected:
            invalid()
        return value

    return validate


string = strict(str)
integer = strict(int)
boolean = strict(bool)
object_value = strict(dict)
array_value = strict(list)


def positive_integer(value: Any) -> int:
    if integer(value) <= 0:
        invalid()
    return value


def enum(*choices: str) -> Validator:
    def validate(value: Any) -> str:
        if string(value) not in choices:
            invalid()
        return value

    return validate


def iso_value(pattern: str, parse: Callable[[str], date]) -> Validator:
    def validate(value: Any) -> str:
        if not re.fullmatch(pattern, string(value)):
            invalid()
        try:
            parse(value)
        except ValueError:
            invalid()
        return value

    return validate


calendar_date = iso_value(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", date.fromisoformat)
timestamp = iso_value(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\+06:00",
    datetime.fromisoformat,
)


def fields(
    data: dict[str, Any],
    required: dict[str, Validator],
    *,
    nullable: tuple[str, ...] = (),
    optional: tuple[str, ...] = (),
) -> dict[str, Any]:
    result = {}
    for name, validate in required.items():
        if name not in data:
            if name in optional:
                continue
            raise ValidationError("MISSING_FIELD")
        value = data[name]
        if value is None:
            if name not in nullable:
                raise ValidationError("MISSING_FIELD")
            result[name] = None
        else:
            result[name] = validate(value)
    return result


def block(
    schema: dict[str, Validator], *, nullable: tuple[str, ...] = (), exact: bool = False
) -> Validator:
    def validate(value: Any) -> dict[str, Any]:
        data = object_value(value)
        result = fields(data, schema, nullable=nullable)
        if exact and data.keys() != result.keys():
            invalid()
        return result

    return validate


def array_of(item: Validator) -> Validator:
    def validate(value: Any) -> list[Any]:
        return [item(entry) for entry in array_value(value)]

    return validate


RULE = block({"id": string, "priority": integer, "enabled": boolean, "text": string}, exact=True)
RULE_DEFAULT = block(
    {
        "decision": enum("APPROVE", "HOLD", "DECLINE"),
        "reason": enum(
            "ACCOUNT_TAKEOVER", "MULE_ACTIVITY", "SOCIAL_ENGINEERING_SCAM",
            "CARD_TESTING", "DORMANT_REACTIVATION", "NONE",
        ),
    },
    exact=True,
)
RULESET = block(
    {"version": string, "default": RULE_DEFAULT, "rules": array_of(RULE)}, exact=True
)


def ruleset(value: Any) -> dict[str, Any]:
    result = RULESET(value)
    rules = result["rules"]
    if len({rule["id"] for rule in rules}) != len(rules):
        invalid()
    return result


ACCOUNT = block({"account_id": string, "customer_id": string, "balance": integer})
CONFIG = block(
    {
        "night_start": timestamp,
        "night_end": timestamp,
        "hold_capacity_per_hour": integer,
        "gap_timeout_ms": integer,
        "accounts": array_of(ACCOUNT),
        "rules": ruleset,
    }
)
CUSTOMER = block(
    {
        "id": string,
        "segment": enum("STUDENT", "SALARIED", "BUSINESS", "ELDERLY", "EXPAT_FAMILY", "GENERAL"),
        "age_band": enum("18-25", "26-35", "36-45", "46-59", "60+"),
        "account_age_days": integer,
        "last_active_days": integer,
        "avg_monthly_out": integer,
        "home_geo": string,
    }
)
PAYEE_FIELDS = {"account_id": string, "bank": string, "name": string}
COUNTERPARTY = block({**PAYEE_FIELDS, "first_seen": calendar_date}, nullable=("first_seen",))
BENEFICIARY = block(PAYEE_FIELDS)
MERCHANT = block({"id": string, "category": string, "country": string})

ENVELOPE = {
    "session_id": string,
    "seq": positive_integer,
    "type": string,
    "ts": timestamp,
    "received_at": timestamp,
}
MONEY_FIELDS = {"customer": CUSTOMER, "account_id": string, "amount": positive_integer}
EVENT_FIELDS = {
    "ANALYST_VERDICT": {"ref_seq": positive_integer, "verdict": enum("FRAUD", "LEGIT")},
    "BENEFICIARY_ADD": {"customer": CUSTOMER, "beneficiary": BENEFICIARY},
    "BILL_PAY": {**MONEY_FIELDS, "biller_category": string},
    "CARD_TXN": {
        **MONEY_FIELDS, "card_id": string, "merchant": MERCHANT, "entry_mode": enum("ONLINE", "POS"),
    },
    "DEVICE_CHANGE": {"customer": CUSTOMER, "old_device_id": string, "new_device_id": string},
    "LOGIN": {"customer": CUSTOMER, "device_id": string, "geo": string, "success": boolean},
    "MFS_CASHOUT": {**MONEY_FIELDS, "agent_id": string, "geo": string, "memo": string},
    "PASSWORD_RESET": {"customer": CUSTOMER, "device_id": string, "method": string},
    "REMITTANCE_IN": {**MONEY_FIELDS, "source_country": string},
    "RULES_UPDATE": {"rules": ruleset},
    "SALARY_CREDIT": {**MONEY_FIELDS, "source": string},
    "SESSION_END": {},
    "SESSION_START": {"config": CONFIG},
    "SIM_SWAP": {"customer": CUSTOMER},
    "TRANSFER": {
        **MONEY_FIELDS,
        "rail": enum("NPSB", "BEFTN", "RTGS", "INTERNAL"),
        "device_id": string,
        "geo": string,
        "counterparty": COUNTERPARTY,
        "memo": string,
    },
}


def reject_json_constant(token: str) -> None:
    raise ValueError(token)


def parse_event(body: bytes) -> dict[str, Any]:
    try:
        data = json.loads(body.decode("utf-8"), parse_constant=reject_json_constant)
    except (ValueError, RecursionError) as error:
        raise ValidationError("MALFORMED_JSON") from error
    if type(data) is not dict:
        raise ValidationError("MALFORMED_JSON")
    event = fields(data, ENVELOPE)
    schema = EVENT_FIELDS.get(event["type"])
    if schema is None:
        raise ValidationError("UNKNOWN_TYPE")
    event.update(fields(data, schema, nullable=("memo",), optional=("memo",)))
    return event
