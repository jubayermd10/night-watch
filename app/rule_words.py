import re

from .rule_facts import WINDOWS

# Language sections 1.5 and 2 distinguish similarly worded event and derived facts.
EVENT_WORDS = {
    "type": r"(?:type|kind) of (?:this |the )?event|event type",
    "amount": r"(?:(?:current |transaction |payment |transfer )?amount|(?:amount|sum) (?:of (?:this|the) (?:event|payment|transfer)|being (?:sent|paid|withdrawn)))(?: in (?:whole )?taka)?",
    "account_id": r"(?:customer's (?:own )?|source )account(?: (?:id|identifier|number))?",
    "customer.id": r"customer(?: (?:id|identifier))?",
    "customer.segment": r"customer(?:'s)? segment|segment of the customer",
    "customer.age_band": r"customer(?:'s)? age(?: band| group)?|age band",
    "customer.account_age_days": r"(?:customer's )?account age(?: in days)?|days since (?:the |this )?(?:customer's )?account was opened",
    "customer.last_active_days": r"(?:customer's )?last active days|(?:days since|number of days since) (?:the |this )?customer was last active(?: before tonight)?",
    "customer.avg_monthly_out": r"(?:customer's )?average monthly (?:outgoing (?:amount|payments|spend)|outflow|spending)(?: in taka)?",
    "customer.home_geo": r"(?:customer's )?(?:usual|home) (?:city|district|location)(?: or district)?",
    "geo": r"(?:event|transaction|transfer|login) (?:location|city|district)|(?:place|city|district) where (?:this|the) event (?:was made|happened)",
    "device_id": r"device(?: (?:used|id|identifier))?|device used (?:for|in|on) (?:this|the) event",
    "rail": r"(?:transfer |payment )?rail",
    "memo": r"(?:customer's |transfer |payment |cash-out )?memo|(?:free )?text (?:the |this )?customer wrote(?: (?:on|for) (?:this|the) (?:transfer|cash-out))?",
    "counterparty.account_id": r"payee(?:'s)? account(?: (?:id|identifier|number))?|recipient(?:'s)? account(?: (?:id|identifier|number))?",
    "counterparty.bank": r"(?:payee|recipient)(?:'s)? bank",
    "counterparty.name": r"(?:payee|recipient)(?:'s)? name|name of the payee",
    "counterparty.first_seen": r"(?:date|day) (?:when )?(?:the |this )?customer first paid (?:the|this) payee|(?:payee's )?first[- ]seen date",
    "agent_id": r"(?:mfs )?agent(?: (?:id|identifier|who paid (?:out )?the cash(?: out)?))?",
    "card_id": r"card(?: (?:used|id|identifier))?",
    "merchant.id": r"merchant(?: (?:id|identifier))?",
    "merchant.category": r"merchant(?:'s)? category|what the merchant sells",
    "merchant.country": r"merchant(?:'s)? country|(?:country|nation) of the merchant",
    "entry_mode": r"(?:card )?entry mode|how the card was used",
    "biller_category": r"biller(?:'s)? category|(?:kind|type|category) of bill(?: paid)?",
    "source": r"(?:salary )?(?:payer|source of salary)|salary source|who paid the salary",
    "source_country": r"(?:remittance|remittance's|incoming remittance) (?:source )?country|(?:country|place) (?:that |where )?(?:the )?remittance came from",
    "success": r"(?:login|log-in) success|whether the login (?:worked|succeeded|was successful)",
    "old_device_id": r"(?:old|previous) device(?: (?:id|identifier))?|device before (?:the )?(?:device )?change",
    "new_device_id": r"new device(?: (?:id|identifier))?|device after (?:the )?(?:device )?change",
    "method": r"(?:password )?reset method|how (?:the |this )?password was reset",
    "beneficiary.account_id": r"(?:beneficiary|saved payee)(?:'s)? account(?: (?:id|identifier|number))?|account saved as a payee",
    "beneficiary.bank": r"(?:beneficiary|saved payee)(?:'s)? bank",
    "beneficiary.name": r"(?:beneficiary|saved payee)(?:'s)? name",
    "ref_seq": r"(?:seq|sequence number) of the earlier event (?:that )?the verdict (?:refers to|is about)|(?:analyst )?verdict's referenced sequence number",
    "verdict": r"(?:analyst(?:'s)? )?verdict",
}

BUILT_IN_WORDS = {
    "account.balance": r"(?:(?:customer's|account's) )?(?:(?:available|spendable) )?(?:account )?balance(?: (?:available |left )?(?:just )?before (?:this (?:event|payment)|it))?|what the customer could still spend(?: from (?:the |this )?account)?",
    "txn.hour": r"(?:transaction |event |local |dhaka )?hour(?: (?:of day|in dhaka|on the dhaka clock))?|hour (?:the dhaka clock showed|when this event happened)",
    "txn.geo_is_home": r"whether (?:this |the )?(?:(?:event|payment|transaction) (?:location|city)|location) (?:is|matches|equals) (?:the |this )?customer's (?:home|usual) (?:city|district|location)|whether (?:this|it) (?:was|is) (?:made )?at home",
    "txn.amount_pct_of_monthly_avg": r"(?:this )?amount as a (?:whole |rounded-down )?(?:percent(?:age)?|%) of (?:the |this )?(?:customer's )?average monthly (?:outgoing (?:amount|payments|spend)|outflow|spending)",
    "counterparty.is_new": r"whether (?:the |this )?(?:payee|recipient) is new|whether (?:this|it) is a transfer to a new payee|payee newness",
    "counterparty.first_seen_days": r"(?:number of )?days (?:since (?:the |this )?customer first paid (?:this|the) payee|ago (?:the |this )?customer first paid (?:this|the) payee)",
    "counterparty.confirmed_fraud": r"whether (?:the |this )?payee (?:is|was|has been) (?:analyst-)?confirmed (?:as )?(?:a )?(?:fraudster|fraud)(?: by (?:the )?analysts)?|whether (?:the )?analysts have confirmed (?:the |this )?payee as a fraudster",
    "counterparty.mins_since_beneficiary_add": r"(?:full |whole )?minutes since (?:the |this )?customer (?:last )?(?:added|saved) (?:this|the) payee as a beneficiary|(?:full |whole )?minutes since (?:the |this )?payee was (?:last )?added as a beneficiary",
}

LATEST_WORDS = {
    "f.last_memo": r"(?:memo|text) (?:of|from|on) (?:the )?(?:last|latest|most recent) (?:earlier )?transfer(?: (?:from|of) (?:this|the same) account)?|(?:last|latest|most recent) transfer(?:'s)? memo",
    "f.last_out_memo": r"(?:memo|text) (?:of|from|on) (?:the )?(?:last|latest|most recent) (?:earlier )?transfer or (?:mfs )?cash-out(?: (?:from|of) (?:this|the same) account)?",
    "f.last_reset_method": r"(?:password )?reset method (?:of|from|on) (?:the )?(?:customer's )?(?:last|latest|most recent) (?:password )?reset|(?:last|latest|most recent) password reset method",
    "f.new_device": r"new device(?: (?:id|identifier))? (?:of|from|in|after) (?:the )?(?:customer's )?(?:last|latest|most recent) (?:earlier )?device change",
}

LATEST_TIMES = {
    "f.mins_since_device_change": r"(?:the )?(?:customer's )?(?:last |latest |most recent )?device change",
    "f.mins_since_fail": r"(?:the )?(?:customer's )?(?:last |latest |most recent )?failed (?:login|log-in|login attempt)",
    "f.mins_since_login": r"(?:the )?(?:customer's )?(?:last |latest |most recent )?successful (?:login|log-in|login attempt)",
    "f.mins_since_out": r"(?:the )?(?:account's )?(?:last |latest |most recent )?outgoing payment(?: \(.*\))?",
    "f.mins_since_reset": r"(?:the )?(?:customer's )?(?:last |latest |most recent )?password reset",
    "f.mins_since_sim_swap": r"(?:the )?(?:customer's )?(?:last |latest |most recent )?sim swap",
}


def match_words(subject: str, words: dict[str, str]) -> str | None:
    for keyword, pattern in words.items():
        if re.fullmatch(pattern, subject):
            return keyword
    return None


WINDOW_END = re.compile(
    r"\b(?:in|during|over) (?:the )?(?:last |previous |past |preceding )?(-?[0-9]+) minutes"
    r"(?: (?:before|preceding) (?:this (?:one|event|payment|transaction)|it))?"
    r"(?: \(both ends (?:of the window )?included\))?$"
)
CURRENT_INCLUDED = re.compile(
    r"\b(?:(?:including|counting|with) (?:this|the current) (?:event|one|payment|transaction|transfer|cash-out|card payment)"
    r"(?: included)?|(?:this|the current) (?:event|one|payment|transaction|transfer|cash-out|card payment) also counts)"
    r"(?: if (?:it (?:qualifies|applies)|applicable))?\b"
)
CURRENT_EXCLUDED = re.compile(
    r"\b(?:excluding|without counting|not counting) (?:this|the current) (?:event|one|payment|transaction|transfer|cash-out|card payment)\b"
)

WINDOW_WORDS = {
    "agents": r"(?:number of )?(?:distinct|different|unique) (?:mfs )?agents(?: (?:used|seen|involved|among(?: the)?) (?:in |by )?(?:earlier )?(?:mfs )?cash-outs)?(?: (?:from|for|of|on|by) (?:the same|this) account)?",
    "bills": r"(?:earlier |prior )?bill payments(?: (?:from|for|of|on|by) (?:the same|this) account)?",
    "card": r"(?:earlier |prior )?card payments(?: (?:from|for|of|on|with|using|made with) (?:the same|this) card)?",
    "card_max": r"(?:largest|highest|maximum) (?:amount (?:of|among) (?:any |the )?|(?:card )?payment amount (?:among|of) (?:the )?)?(?:earlier |prior )?card payments?(?: (?:from|for|of|on|with|made with) (?:the same|this) card)?",
    "small_card": r"(?:earlier |prior )?card payments(?: (?:on|with|of|for|from) (?:the same|this) card)? (?:of|whose amount (?:is|was)) (?:at most|no more than) 100(?: taka)?",
    "cash": r"(?:earlier |prior )?(?:mfs )?cash-outs(?: (?:from|for|of|by|on) (?:the same|this) customer)?",
    "cashouts": r"(?:earlier |prior )?(?:mfs )?cash-outs (?:from|for|of|by|on) (?:the same|this) account",
    "cash_max": r"(?:largest|highest|maximum) (?:amount (?:of|among) (?:any |the )?)?(?:earlier |prior )?(?:mfs )?cash-outs?(?: (?:from|for|of|by|on) (?:the same|this) account)?",
    "senders": r"(?:number of )?(?:distinct|different|unique) (?:sending accounts|sender accounts|payers|accounts)(?: (?:that |which )?(?:sent|paid|transferred|sending)(?: a transfer| money)?)?(?: (?:that transferred to|to|for|paying) (?:the same|this) (?:payee|recipient)(?: account)?)?",
    "cust_amt": r"(?:sum|total) (?:of )?(?:the )?amounts? (?:of|on|across|over) (?:the )?(?:earlier )?(?:transfers or logins|logins or transfers)(?: (?:from|for|of|by) (?:the same|this) customer)?(?: \(.*\))?",
    "dev_big": r"(?:earlier )?(?:transfers or (?:mfs )?cash-outs|(?:mfs )?cash-outs or transfers)(?: (?:from|on|using|with|of) (?:the same|this) device)? (?:of|whose amount (?:is|was)) at least 10000(?: taka)?",
    "dev_fail": r"(?:earlier )?failed (?:logins|log-ins|login attempts) (?:from|on|using|with|of) (?:the same|this) device",
    "dev_people": r"(?:number of )?(?:distinct|different|unique) customers (?:from|on|using|with|of) (?:the same|this) device (?:in|among|across) (?:earlier )?(?:logins or transfers|transfers or logins)",
    "devices": r"(?:number of )?(?:distinct|different|unique) devices (?:used (?:by|in)|in|among|across) (?:the )?(?:earlier )?(?:login attempts|logins) (?:from|of|for|by) (?:the same|this) customer",
    "failed": r"(?:earlier |prior )?failed (?:logins|log-ins|login attempts)(?: (?:from|on|of|for|by) (?:the same|this) customer)?|(?:customer's )?failed (?:logins|log-ins|login attempts)",
    "out_count": r"(?:earlier |prior )?outgoing payments(?: \(.*\))?(?: (?:from|on|of|for|by) (?:the same|this) account)?(?: \(.*\))?",
    "out_sum": r"(?:sum|total) (?:of )?(?:the )?amounts? (?:of|on|across|over) (?:the )?(?:earlier )?outgoing payments(?: \(.*\))?(?: (?:from|on|of|for|by) (?:the same|this) account)?(?: \(.*\))?",
    "out_new_sum": r"(?:sum|total) (?:of )?(?:the )?amounts? (?:of|on|across|over) (?:the )?(?:earlier )?transfers (?:from (?:the same|this) account )?to new payees(?: from (?:the same|this) account)?",
    "tr_max": r"(?:largest|highest|maximum) (?:amount (?:of|among) (?:any |the )?)?(?:earlier |prior )?transfers?(?: (?:from|on|of|for|by) (?:the same|this) account)?",
}

WINDOW_NAMES = {
    ("card", 5, False): "card_cnt",
    ("card", 10, False): "card_count",
    ("card", 15, False): "card_txn",
    ("cash", 60, False): "cash_count",
    ("failed", 20, False): "failed_logins",
    ("failed", 30, False): "failed_logins",
    ("failed", 45, False): "failed_logins",
    ("failed", 60, False): "failed_logins",
    ("out_count", 60, False): "out_cnt",
    ("senders", 30, True): "cp_senders",
    ("senders", 60, False): "payers",
    ("senders", 60, True): "senders_to_cp",
}


def window_keyword(subject: str) -> str | None:
    included = CURRENT_INCLUDED.search(subject) is not None
    clean = CURRENT_INCLUDED.sub("", CURRENT_EXCLUDED.sub("", subject))
    clean = re.sub(r"\s+", " ", clean.replace(" ,", ",")).strip(" ,")
    ending = WINDOW_END.search(clean)
    if ending is None:
        return None
    words = clean[:ending.start()].strip(" ,")
    words = re.sub(r"^(?:(?:count|number) of |how many )", "", words)
    name = match_words(words, WINDOW_WORDS)
    if name is None:
        return None
    minutes = int(ending[1])
    base = WINDOW_NAMES.get((name, minutes, included), name)
    suffix = "_inc" if (base, minutes, included) == ("out_sum", 30, True) else ""
    keyword = f"f.{base}_{minutes}m{suffix}"
    if keyword in WINDOWS and WINDOWS[keyword].include_current == included:
        return keyword
    return None


def fact_keyword(subject: str) -> str | None:
    subject = re.sub(r"^(?:the|this|its) ", "", subject.strip(" ,"))
    if event := match_words(subject, EVENT_WORDS):
        return "event." + event
    if match := re.fullmatch(r"(?:full |whole )?minutes since (.+)", subject):
        if latest := match_words(match[1], LATEST_TIMES):
            return latest
    for table in (BUILT_IN_WORDS, LATEST_WORDS):
        if keyword := match_words(subject, table):
            return keyword
    return window_keyword(subject)
