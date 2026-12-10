import re
from typing import Any

from .rule_words import LATEST_TIMES, WINDOW_END, fact_keyword, match_words, window_keyword
from .rules import Condition, Group, Leaf, Outcome, Rule, Ruleset, Value


class CompilationError(ValueError):
    pass


UNDEFINED_FACT = ""

REASONS = {
    "account takeover": "ACCOUNT_TAKEOVER",
    "mule activity": "MULE_ACTIVITY",
    "social engineering scam": "SOCIAL_ENGINEERING_SCAM",
    "card testing": "CARD_TESTING",
    "dormant reactivation": "DORMANT_REACTIVATION",
    "no fraud reason": "NONE",
}
OUTCOME = re.compile(
    r"\b(?P<decision>approve|hold|decline) it(?: for (?:the )?analysts)? "
    r"(?:with (?P<none>no fraud reason)|as (?:a |an )?(?P<reason>"
    + "|".join(reason for reason in REASONS if reason != "no fraud reason") + r"))\b"
    r"(?P<freeze>,? (?:and )?freeze the account\b)?"
)
CONTINUATION = re.compile(
    r"(?:[,.] ?|\s+)(?:and |then )?(?:once (?:that|it|this) matches,? )?"
    r"(?P<stop>don't check any further rules|do not check any further rules|keep checking the rest)\b"
)
QUOTED = re.compile(r'"([^"]*)"')
QUOTE_REFERENCE = re.compile(r"\x00([0-9]+)\x00")

EVENT_ENUM = {
    "LOGIN": r"(?:customer )?log(?:-| )?in(?: attempts?)?s?",
    "DEVICE_CHANGE": r"device changes?",
    "SIM_SWAP": r"sim swaps?",
    "PASSWORD_RESET": r"password resets?",
    "BENEFICIARY_ADD": r"beneficiary add(?:s|itions?)?|saving a (?:new )?payee",
    "TRANSFER": r"(?:money )?transfers?",
    "MFS_CASHOUT": r"(?:mfs )?cash[- ]outs?",
    "CARD_TXN": r"card payments?|card transactions?",
    "BILL_PAY": r"bill payments?",
    "SALARY_CREDIT": r"salary credits?",
    "REMITTANCE_IN": r"incoming remittances?",
    "ANALYST_VERDICT": r"analyst verdicts?",
}
SEGMENTS = {
    "STUDENT": r"students?(?: customers?)?",
    "SALARIED": r"salaried(?: customers?)?",
    "BUSINESS": r"business(?: customers?)?",
    "ELDERLY": r"elderly(?: customers?)?",
    "EXPAT_FAMILY": r"expat famil(?:y|ies)(?: customers?)?",
    "GENERAL": r"general(?: customers?)?",
}
AGE_BANDS = {
    **{f"{low}-{high}": rf"{low}(?:-| to | through | and ){high}(?: years? old)?"
       for low, high in ((18, 25), (26, 35), (36, 45), (46, 59))},
    "60+": r"60(?:\+| or (?:more|older))(?: years? old)?",
}
ENUM_WORDS = {
    "event.type": EVENT_ENUM,
    "event.customer.segment": SEGMENTS,
    "event.customer.age_band": AGE_BANDS,
    "event.rail": {rail: rail.lower() for rail in ("NPSB", "BEFTN", "RTGS", "INTERNAL")},
    "event.entry_mode": {"ONLINE": r"online", "POS": r"pos|point of sale"},
    "event.verdict": {"FRAUD": r"fraud|fraudulent", "LEGIT": r"legit|legitimate"},
}

COMPARISON = re.compile(
    r"\b(?:is |are |was |were )?(?:"
    r"(?P<is_missing>missing or null)|(?P<neq>not equal to|something other than)|"
    r"(?P<not_in>none of)|(?P<in>one of)|(?P<contains_any>contains any of(?: these)?,? ignoring case)|"
    r"(?P<gte>at least)|(?P<lte>no more than)|(?P<gt>more than)|(?P<lt>less than)|"
    r"(?P<eq>equal(?:s| to)|is|are|was|were))\b"
)
NUMBER = re.compile(
    r"(?:(?P<prefix>at least|no more than|more than|less than) )?(?P<number>-?[0-9]+)"
    r"(?: (?:taka|minutes?|days?|times?|payments?|percent|%))?(?: (?P<suffix>or more|or less))?"
)
BOUNDARIES = {
    "at least": "gte", "or more": "gte", "no more than": "lte", "or less": "lte",
    "more than": "gt", "less than": "lt",
}
EMPTY_VALUES = re.compile(r"(?:an )?empty list(?: of values)?(?:,? which is (?:never|always) true)?")
EMPTY_GROUP = re.compile(
    r"(?P<kind>all|any)(?: one)? of (?:an )?empty list of conditions(?: (?:are|is) met)?"
    r"(?:,? which is (?:always|never) true)?"
)
GROUP_PREFIX = re.compile(
    r"(?P<and_pair>both) |(?P<or_pair>either) |(?P<all>all of (?:these|the following)(?: conditions)?):? |"
    r"(?P<any>any(?: one)? of (?:these|the following)(?: conditions)?):? |"
    r"(?P<count>[2-9]|two|three|four|five|six|seven|eight|nine) (?:things|conditions)(?: come together)?: ?"
)
COUNT_WORDS = dict(zip("two three four five six seven eight nine".split(), range(2, 10)))
SEPARATOR = re.compile(r"[(),;]|\b(?:and|or)\b")
NOT = re.compile(r"it is not the case that:? ")


def trim(text: str) -> str:
    return text.strip(" ,.;:")


def connectors(text: str, accepted: set[str]) -> list[tuple[int, int]]:
    depth = 0
    found = []
    for match in SEPARATOR.finditer(text):
        word = match[0]
        if word == "(":
            depth += 1
        elif word == ")":
            depth -= 1
            if depth < 0:
                raise CompilationError("unbalanced parentheses")
        elif depth == 0 and word in accepted:
            found.append(match.span())
    if depth:
        raise CompilationError("unbalanced parentheses")
    return found


def number(text: str) -> tuple[str, int] | None:
    match = NUMBER.fullmatch(text)
    if match is None or (match["prefix"] and match["suffix"]):
        return None
    return BOUNDARIES.get(match["prefix"] or match["suffix"], "eq"), int(match["number"])


def verbal_leaf(text: str) -> Leaf | None:
    if re.fullmatch(
        r"(?:it(?:'s| is)|this is|(?:it|this) be(?:ing)?) (?:a )?transfer to "
        r"(?:a new payee|(?:a|the) payee (?:they|(?:this|the) customer) (?:has |have )?never paid before)", text
    ):
        return Leaf("counterparty.is_new", "eq", True)

    if match := re.fullmatch(r"(?:it(?:'s| is)|this is) (?:an? )?(.+)", text):
        if event := match_words(match[1], EVENT_ENUM):
            return Leaf("event.type", "eq", event)
    if match := re.fullmatch(r"(?:(?:it )?(?:is |was )?)sent (?:by|via|over) (.+)", text):
        if rail := match_words(match[1], ENUM_WORDS["event.rail"]):
            return Leaf("event.rail", "eq", rail)
    if match := re.fullmatch(r"(?:(?:the |this )?customer (?:is )?)aged (.+)", text):
        if band := match_words(match[1], AGE_BANDS):
            return Leaf("event.customer.age_band", "eq", band)
    if match := re.fullmatch(r"(?:for )?(?:(?:the |this )?customer is (?:an? )?)?(.+)", text):
        if segment := match_words(match[1], SEGMENTS):
            return Leaf("event.customer.segment", "eq", segment)

    elapsed = re.fullmatch(
        r"(.+?) ((?:(?:at least|no more than|more than|less than) )?-?[0-9]+) minutes? ago(?: (or more|or less))?", text
    )
    if elapsed:
        subject = re.sub(r" (?:was|happened|occurred|took place)$", "", elapsed[1])
        if re.fullmatch(r"(?:the |this )?customer's sim was swapped|(?:their|the) sim was swapped", subject):
            keyword = "f.mins_since_sim_swap"
        else:
            keyword = match_words(subject, LATEST_TIMES)
        threshold = number(" ".join(part for part in elapsed.groups()[1:] if part))
        if keyword and threshold:
            return Leaf(keyword, *threshold)

    failed = re.fullmatch(
        r"(?:(?:the|this) customer|they) (?:has |have )?(?:already )?failed to log in (.+?) times ((?:in|during) .+)", text
    )
    if failed and (threshold := number(failed[1])):
        keyword = window_keyword("failed logins " + failed[2])
        if keyword or (WINDOW_END.fullmatch(failed[2]) and not connectors(failed[2], {"and", "or"})):
            return Leaf(keyword or UNDEFINED_FACT, *threshold)

    outgoing = re.fullmatch(
        r"(?:the |this )?account (?:has )?(?:already )?(?:sent|made) (.+?) (outgoing payments? .+)", text
    )
    if outgoing and (threshold := number(outgoing[1])):
        metric = outgoing[2].replace("outgoing payment ", "outgoing payments ", 1)
        keyword = window_keyword(metric)
        if keyword or (WINDOW_END.search(metric) and not connectors(metric, {"and", "or"})):
            return Leaf(keyword or UNDEFINED_FACT, *threshold)
    return None


class ConditionParser:
    def __init__(self, quoted: list[str]) -> None:
        self.quoted = quoted
        self._conditions: dict[tuple[str, bool], Condition | None] = {}

    def value(self, text: str, keyword: str) -> Value:
        type_word = re.match(r"(?:the )?(number|integer|string|boolean) ", text)
        text = text[type_word.end():] if type_word else text
        if quoted := QUOTE_REFERENCE.fullmatch(text):
            result = self.quoted[int(quoted[1])]
        elif text in ("true", "false", "null"):
            result = {"true": True, "false": False, "null": None}[text]
        elif (threshold := number(text)) and threshold[0] == "eq":
            result = threshold[1]
        else:
            enum_text = re.sub(r"^(?:a |an |by |via |aged |at (?:a |the )?)", "", text)
            result = match_words(enum_text, ENUM_WORDS.get(keyword, {}))
            if result is None:
                raise CompilationError("unrecognized literal")
        if type_word:
            expected = {"number": int, "integer": int, "string": str, "boolean": bool}[type_word[1]]
            if type(result) is not expected:
                raise CompilationError("literal does not match its stated type")
        return result

    def values(self, text: str, keyword: str) -> tuple[Value, ...]:
        text = re.sub(r"^(?:these|the following)(?: values)?\s*:? *", "", text)
        if EMPTY_VALUES.fullmatch(text):
            return ()
        separators = [match.span() for match in re.finditer(r",\s*(?:(?:and|or) )?| (?:and|or) ", text)]
        separators.append((len(text), len(text)))
        values = []
        start = 0
        while start < len(text):
            # A spoken enum can itself contain a conjunction, such as an age band.
            for end, after in separators:
                if end <= start:
                    continue
                try:
                    value = self.value(text[start:end], keyword)
                except CompilationError:
                    continue
                values.append(value)
                start = after
                break
            else:
                raise CompilationError("unrecognized list item")
        if not values:
            raise CompilationError("expected a list or an explicit empty list")
        return tuple(values)

    def leaf(self, text: str) -> tuple[Leaf | None, Leaf | None]:
        unknown = None
        for match in COMPARISON.finditer(text):
            subject = trim(text[:match.start()])
            operand = trim(text[match.end():])
            if not subject:
                continue
            keyword = fact_keyword(subject)
            operator = match.lastgroup
            try:
                if operator == "is_missing":
                    if operand:
                        continue
                    value = None
                elif operator in ("in", "not_in", "contains_any"):
                    value = self.values(operand, keyword or UNDEFINED_FACT)
                    if operator == "contains_any" and any(type(item) is not str for item in value):
                        continue
                elif keyword == "event.customer.age_band" and (band := match_words(operand, AGE_BANDS)):
                    value = band
                elif operator == "eq" and (threshold := number(operand)):
                    operator, value = threshold
                else:
                    value = self.value(operand, keyword or UNDEFINED_FACT)
            except CompilationError:
                continue
            if keyword:
                return Leaf(keyword, operator, value), None
            if not connectors(subject, {"and", "or", ";", ","}) and not COMPARISON.search(subject):
                unknown = Leaf(UNDEFINED_FACT, operator, value)
        return None, unknown

    def parse(self, text: str, *, bare_group: bool = True) -> Condition | None:
        text = trim(re.sub(r"^(?:and |or )?on top of (?:both|all) of (?:those|these) ", "", trim(text)))
        key = (text, bare_group)
        if key not in self._conditions:
            self._conditions[key] = self._parse(text, bare_group)
        return self._conditions[key]

    def _parse(self, text: str, bare_group: bool) -> Condition | None:
        if not text:
            return None
        if text.startswith("(") and text.endswith(")"):
            try:
                connectors(text[1:-1], set())
            except CompilationError:
                pass
            else:
                return self.parse(text[1:-1])
        if match := EMPTY_GROUP.fullmatch(text):
            return Group(match["kind"], ())
        if match := NOT.match(text):
            child = self.parse(text[match.end():])
            return None if child is None else Group("not", (child,))
        if match := GROUP_PREFIX.match(text):
            operator = "any" if match.lastgroup in ("any", "or_pair") else "all"
            size = 2 if match.lastgroup in ("and_pair", "or_pair") else None
            if match["count"]:
                size = COUNT_WORDS[match["count"]] if match["count"] in COUNT_WORDS else int(match["count"])
            return self.group(text[match.end():], operator, size=size, minimum=1)
        if spoken := verbal_leaf(text):
            return spoken
        known, unknown = self.leaf(text)
        if known:
            return known
        if bare_group:
            for operator in ("all", "any"):
                if group := self.group(text, operator, minimum=2):
                    return group
        return unknown

    def group(self, text: str, operator: str, *, minimum: int, size: int | None = None) -> Group | None:
        join = "and" if operator == "all" else "or"
        cuts = connectors(text, {join, ",", ";"} if operator == "all" or minimum == 1 else {join})
        # Coalesce Oxford commas and the conjunction into a single separator.
        spans: list[tuple[int, int]] = []
        for start, end in cuts:
            if spans and not text[spans[-1][1]:start].strip():
                spans[-1] = spans[-1][0], end
            else:
                spans.append((start, end))
        spans.append((len(text), len(text)))

        # Split only between complete conditions. This also protects list values,
        # boundary phrases and explicit nested groups that contain the same join.
        paths: dict[int, dict[int, tuple[Condition, ...]]] = {0: {0: ()}}
        for start in dict.fromkeys((0, *(end for _, end in spans[:-1]))):
            previous = paths.get(start)
            if previous is None:
                continue
            for cut, after in spans:
                if cut <= start:
                    continue
                child = self.parse(text[start:cut], bare_group=False)
                if child is None:
                    continue
                next_path = paths.setdefault(after, {})
                for count, prefix in previous.items():
                    if size is None or count < size:
                        next_path.setdefault(count + 1, (*prefix, child))
        complete = paths.get(len(text), {})
        if size is not None:
            children = complete.get(size)
        else:
            children = complete.get(max(complete, default=0))
        return Group(operator, children) if children and len(children) >= minimum else None


def compile_text(text: str) -> tuple[Condition, Outcome, bool]:
    quoted: list[str] = []

    def preserve(match: re.Match[str]) -> str:
        quoted.append(match[1])
        return f"\x00{len(quoted) - 1}\x00"

    text = QUOTED.sub(preserve, text)
    if '"' in text:
        raise CompilationError("unbalanced quotation marks")
    text = re.sub(r"\s+", " ", text.lower().replace("’", "'").replace("–", "-")).strip()
    stops = list(CONTINUATION.finditer(text))
    if len(stops) != 1:
        raise CompilationError("expected one stop or continue clause")
    stop = stops[0]["stop"] != "keep checking the rest"
    clean = CONTINUATION.sub(" ", text)
    outcomes = list(OUTCOME.finditer(clean))
    if len(outcomes) != 1:
        raise CompilationError("expected one complete outcome")
    result = outcomes[0]
    before = trim(clean[:result.start()])
    after = trim(clean[result.end():])
    if bool(before) == bool(after):
        raise CompilationError("expected a condition before or after the outcome")
    spoken_condition = re.sub(r"^(?:(?:do (?:this|that) )?(?:if|when)|whenever) ", "", before or after)
    spoken_condition = re.sub(r"(?:[,;.] | )then$", "", spoken_condition)
    try:
        condition = ConditionParser(quoted).parse(spoken_condition)
    except (ValueError, RecursionError, IndexError) as error:
        raise CompilationError("unreadable condition") from error
    if condition is None:
        raise CompilationError("expected a complete condition")
    reason = result["reason"] or result["none"]
    outcome = Outcome(result["decision"].upper(), REASONS[reason], bool(result["freeze"]))
    if outcome.freeze and outcome.decision != "DECLINE":
        raise CompilationError("freeze requires decline")
    return condition, outcome, stop


def default_ruleset(payload: dict[str, Any]) -> Ruleset:
    return Ruleset(payload["version"], Outcome(**payload["default"]))


def compile_ruleset(payload: dict[str, Any]) -> Ruleset:
    default = default_ruleset(payload)
    rules = []
    for rule in sorted(payload["rules"], key=lambda item: (item["priority"], item["id"])):
        if rule["enabled"]:
            condition, outcome, stop = compile_text(rule["text"])
            rules.append(Rule(rule["id"], rule["priority"], condition, outcome, stop))
    return Ruleset(default.version, default.default, tuple(rules))
