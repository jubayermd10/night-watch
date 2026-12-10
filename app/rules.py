from collections.abc import Callable, Iterator
from dataclasses import dataclass
from operator import ge, gt, le, lt
from unicodedata import normalize

Value = str | int | bool | None
FactReader = Callable[[str], Value]
NUMERIC_OPERATORS = {"gt": gt, "gte": ge, "lt": lt, "lte": le}


def same_value(left: Value, right: object) -> bool:
    return type(left) is type(right) and left == right


def compare(fact: Value, operator: str, value: object) -> bool:
    if operator == "is_missing":
        return fact is None
    if fact is None:
        return False
    if operator in ("eq", "neq"):
        return type(fact) is type(value) and ((fact == value) == (operator == "eq"))
    if operator in NUMERIC_OPERATORS:
        return type(fact) is int and type(value) is int and NUMERIC_OPERATORS[operator](fact, value)
    if operator in ("in", "not_in") and isinstance(value, (list, tuple)):
        return any(same_value(fact, item) for item in value) == (operator == "in")
    if operator == "contains_any" and isinstance(value, (list, tuple)):
        if type(fact) is not str or not all(type(item) is str for item in value):
            return False
        subject = normalize("NFC", fact).lower()
        return any(normalize("NFC", item).lower() in subject for item in value)
    return False


@dataclass(frozen=True)
class Leaf:
    fact: str
    operator: str
    value: Value | tuple[Value, ...] = None

    def matches(self, read: FactReader) -> bool:
        return compare(read(self.fact), self.operator, self.value)

    def keywords(self) -> Iterator[str]:
        yield self.fact


@dataclass(frozen=True)
class Group:
    operator: str
    children: tuple["Condition", ...]

    def matches(self, read: FactReader) -> bool:
        if self.operator == "not":
            return not self.children[0].matches(read)
        check = all if self.operator == "all" else any
        return check(child.matches(read) for child in self.children)

    def keywords(self) -> Iterator[str]:
        for child in self.children:
            yield from child.keywords()


Condition = Leaf | Group


@dataclass(frozen=True)
class Outcome:
    decision: str
    reason: str
    freeze: bool = False


@dataclass(frozen=True)
class Rule:
    id: str
    priority: int
    when: Condition
    then: Outcome
    stop: bool


@dataclass(frozen=True)
class Evaluation:
    decision: str
    reason_codes: tuple[str, ...]
    matched_rules: tuple[str, ...]
    freeze: bool
    facts: dict[str, Value]


@dataclass(frozen=True)
class Ruleset:
    version: str
    default: Outcome
    rules: tuple[Rule, ...] = ()

    def evaluate(self, facts: FactReader, reportable: frozenset[str]) -> Evaluation:
        values: dict[str, Value] = {}

        def read(keyword: str) -> Value:
            if keyword not in values:
                values[keyword] = facts(keyword)
            return values[keyword]

        reported = {
            keyword: read(keyword)
            for rule in self.rules
            for keyword in rule.when.keywords()
            if keyword in reportable
        }
        matched = []
        for rule in self.rules:
            if rule.when.matches(read):
                matched.append(rule)
                if rule.stop:
                    break
        return resolve_matches(matched, self.default, reported)


def resolve_matches(rules: list[Rule], default: Outcome, facts: dict[str, Value]) -> Evaluation:
    if not rules:
        return Evaluation(default.decision, (default.reason,), (), False, facts)

    # Provisional decision and reason policy, documented in docs/spec-assumptions.md.
    decision = rules[0].then.decision
    reasons = tuple(dict.fromkeys(rule.then.reason for rule in rules if rule.then.reason != "NONE"))
    freeze = decision == "DECLINE" and any(
        rule.then.decision == "DECLINE" and rule.then.freeze for rule in rules
    )
    return Evaluation(decision, reasons or ("NONE",), tuple(rule.id for rule in rules), freeze, facts)
