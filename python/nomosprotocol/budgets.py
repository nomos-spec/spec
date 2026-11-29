"""NOMOS-SPEC-016 Budgets: the reference implementation.

Declaration validity (§3.3), budget identity (§3.4), periods (§4), what an act counts (§5), the facts
a ledger supplies (§6), state digests (§2.3), and a ledger with the operations of §7 to §9. The
vectors in budget-vectors/ are generated and checked with this module.

Instants are integers: milliseconds since 1970-01-01T00:00:00Z. `instant()` and `iso()` convert.
"""
from __future__ import annotations

import re
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

from .jcs import jcs, sha256_hex

MAX_AMOUNT = 2 ** 53 - 1
PERIOD_KINDS = ("year", "quarter", "month", "day", "none")
FACT_KEYS = ("consumed_before", "remaining", "limit")

_ID = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_CURRENCY = re.compile(r"^[A-Z]{3}$")
_SEGMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_DAY_MS = 86_400_000


# ── Instants ────────────────────────────────────────────────────────────────────────────────────
def instant(s: str) -> int:
    """RFC 3339 UTC (…Z) → milliseconds."""
    if not isinstance(s, str) or not s.endswith("Z"):
        raise ValueError(f"not a UTC instant: {s!r}")
    dt = datetime.fromisoformat(s[:-1] + "+00:00")
    return (dt - _EPOCH) // timedelta(milliseconds=1)


def iso(ms: int) -> str:
    dt = _EPOCH + timedelta(milliseconds=ms)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms % 1000:03d}Z"


def is_amount(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= MAX_AMOUNT


# ── §3.3 Validity ───────────────────────────────────────────────────────────────────────────────
def _is_path(p: Any) -> bool:
    if not isinstance(p, str):
        return False
    if p == "action.subject":
        return True
    if not p.startswith("action.params."):
        return False
    segs = p[len("action.params."):].split(".")
    return len(segs) >= 1 and all(_SEGMENT.match(s) for s in segs)


_ZONES: Optional[frozenset] = None


def _known_zone(z: Any) -> bool:
    """An IANA time zone name exactly as the tz database spells it (case included)."""
    global _ZONES
    if _ZONES is None:
        _ZONES = frozenset(available_timezones())
    if not isinstance(z, str) or z not in _ZONES:
        return False
    try:
        ZoneInfo(z)
        return True
    except (ZoneInfoNotFoundError, ValueError):
        return False


def validate_declaration(d: Any, relying_party: bool = False) -> Optional[str]:
    """§3.1 and §3.3 rules 1 and 5 for one declaration. None when valid, else a reason."""
    if not isinstance(d, dict):
        return "not_an_object"
    allowed = {"id", "applies_to", "unit", "limit", "period", "scope", "amount", "enforcement", "facts", "source"}
    if relying_party:
        allowed.add("authorities")
    if set(d) - allowed:
        return "unknown_member"
    if not isinstance(d.get("id"), str) or not _ID.match(d["id"]):
        return "invalid_id"
    at = d.get("applies_to")
    if not isinstance(at, list) or not at or not all(isinstance(x, str) and x for x in at) or len(set(at)) != len(at):
        return "invalid_applies_to"
    unit = d.get("unit")
    if not isinstance(unit, dict):
        return "invalid_unit"
    if unit.get("kind") == "money":
        if set(unit) != {"kind", "currency", "minor_units"}:
            return "invalid_unit"
        if not isinstance(unit["currency"], str) or not _CURRENCY.match(unit["currency"]):
            return "invalid_unit"
        mu = unit["minor_units"]
        if not isinstance(mu, int) or isinstance(mu, bool) or not 0 <= mu <= 4:
            return "invalid_unit"
    elif unit.get("kind") == "count":
        if set(unit) != {"kind"}:
            return "invalid_unit"
    else:
        return "invalid_unit"
    if not is_amount(d.get("limit")):
        return "invalid_limit"
    per = d.get("period")
    if not isinstance(per, dict) or per.get("kind") not in PERIOD_KINDS:
        return "invalid_period"
    if per["kind"] == "none":
        if set(per) != {"kind"}:
            return "invalid_period"
    else:
        if set(per) != {"kind", "time_zone"}:
            return "invalid_period"
        if not _known_zone(per["time_zone"]):
            return "invalid_time_zone"
    sc = d.get("scope")
    if not isinstance(sc, dict) or len(sc) != 1:
        return "invalid_scope"
    if "from" in sc:
        if not _is_path(sc["from"]):
            return "invalid_scope"
    elif "fixed" in sc:
        if not isinstance(sc["fixed"], str) or not sc["fixed"]:
            return "invalid_scope"
    else:
        return "invalid_scope"
    am = d.get("amount")
    if unit["kind"] == "money":
        if not isinstance(am, dict) or "from" not in am or set(am) - {"from", "currency_from"}:
            return "invalid_amount"
        if not _is_path(am["from"]) or ("currency_from" in am and not _is_path(am["currency_from"])):
            return "invalid_amount"
    elif am is not None:
        if not isinstance(am, dict) or len(am) != 1:
            return "invalid_amount"
        if "from" in am:
            if not _is_path(am["from"]):
                return "invalid_amount"
        elif "each" in am:
            if not is_amount(am["each"]):
                return "invalid_amount"
        else:
            return "invalid_amount"
    if "enforcement" in d and d["enforcement"] not in ("hard", "advisory"):
        return "invalid_enforcement"
    if "facts" in d:
        f = d["facts"]
        if not isinstance(f, dict) or not f or set(f) - set(FACT_KEYS):
            return "invalid_facts"
        names = list(f.values())
        if not all(isinstance(n, str) and n for n in names) or len(set(names)) != len(names):
            return "invalid_facts"
    if "source" in d:
        s = d["source"]
        if not isinstance(s, dict) or set(s) - {"document", "section", "text"} or not all(isinstance(v, str) for v in s.values()):
            return "invalid_source"
    if relying_party and "authorities" in d:
        a = d["authorities"]
        if not isinstance(a, list) or not a or not all(isinstance(x, str) and x for x in a) or len(set(a)) != len(a):
            return "invalid_authorities"
    return None


def _could_overlap(a: dict, b: dict) -> bool:
    """§3.3 rule 3: can one act fall under both budgets? Same action type, and authorities that can meet."""
    if not set(a["applies_to"]) & set(b["applies_to"]):
        return False
    aa, ba = a.get("authorities"), b.get("authorities")
    return aa is None or ba is None or bool(set(aa) & set(ba))


def validate_budgets(budgets: Any, inputs: Optional[dict] = None, authority_budgets: Optional[list] = None,
                     relying_party: bool = False) -> Optional[str]:
    """§3.3 for a declarer's whole set. `inputs` is the artifact's data_contract.inputs (authority sets);
    `authority_budgets` the authority's own set, against which a relying party's set is checked."""
    if not isinstance(budgets, list):
        return "not_a_list"
    for d in budgets:
        r = validate_declaration(d, relying_party)
        if r:
            return r
    ids = [d["id"] for d in budgets]
    if len(set(ids)) != len(ids):
        return "duplicate_id"
    for i, a in enumerate(budgets):
        for b in budgets[i + 1:]:
            if _could_overlap(a, b) and set((a.get("facts") or {}).values()) & set((b.get("facts") or {}).values()):
                return "fact_name_collision"
    if authority_budgets:
        taken = {n for ab in authority_budgets for n in (ab.get("facts") or {}).values()}
        for d in budgets:
            if set((d.get("facts") or {}).values()) & taken:
                return "fact_name_collision"
    if inputs is not None:
        for d in budgets:
            for name in (d.get("facts") or {}).values():
                spec = inputs.get(name) if isinstance(inputs, dict) else None
                if not isinstance(spec, dict) or spec.get("source") != "relying_party" or spec.get("type") != "number":
                    return "fact_not_declared"
    return None


# ── §3.4 Keys and identity ──────────────────────────────────────────────────────────────────────
def budget_key(declaration: dict, artifact_id: Optional[str] = None) -> str:
    return f"{artifact_id}#{declaration['id']}" if artifact_id is not None else f"rp:{declaration['id']}"


def amount_spec(d: dict) -> dict:
    """The declaration's amount with defaults applied (§3.1)."""
    am = d.get("amount")
    if d["unit"]["kind"] == "money":
        return {"from": am["from"], "currency_from": am.get("currency_from", "action.params.currency")}
    return dict(am) if am is not None else {"each": 1}


def identity(d: dict) -> str:
    return "sha256:" + sha256_hex(jcs({"unit": d["unit"], "period": d["period"], "scope": d["scope"], "amount": amount_spec(d)}))


# ── §4 Periods ──────────────────────────────────────────────────────────────────────────────────
def _offset_ms(ms: int, zone: ZoneInfo) -> int:
    dt = (_EPOCH + timedelta(milliseconds=ms)).astimezone(zone)
    return dt.utcoffset() // timedelta(milliseconds=1)


def _wall_ms(ms: int, zone: ZoneInfo) -> int:
    """The local wall-clock time at `ms`, as milliseconds of the same reading taken as UTC."""
    return ms + _offset_ms(ms, zone)


def local_date(ms: int, zone: ZoneInfo) -> date:
    return (_EPOCH + timedelta(milliseconds=_wall_ms(ms, zone))).date()


def start_of_date(d: date, zone: ZoneInfo) -> int:
    """§4: the instant local 00:00 of `d` occurs; the earlier if twice; the transition if never."""
    w = (datetime(d.year, d.month, d.day, tzinfo=timezone.utc) - _EPOCH) // timedelta(milliseconds=1)
    offsets = {_offset_ms(w + k * 3_600_000, zone) for k in range(-36, 37)}
    valid = [w - o for o in offsets if _wall_ms(w - o, zone) == w]
    if valid:
        return min(valid)
    lo, hi = w - max(offsets), w - min(offsets)     # wall(lo) < w ≤ wall(hi) across one forward transition
    while lo < hi:
        mid = (lo + hi) // 2
        if _wall_ms(mid, zone) >= w:
            hi = mid
        else:
            lo = mid + 1
    return lo


def _first_date(kind: str, d: date) -> date:
    if kind == "year":
        return date(d.year, 1, 1)
    if kind == "quarter":
        return date(d.year, 3 * ((d.month - 1) // 3) + 1, 1)
    if kind == "month":
        return date(d.year, d.month, 1)
    return d


def _next_first(kind: str, first: date) -> date:
    if kind == "year":
        return date(first.year + 1, 1, 1)
    if kind in ("quarter", "month"):
        m = first.month + (3 if kind == "quarter" else 1)
        return date(first.year + (m - 1) // 12, (m - 1) % 12 + 1, 1)
    return first + timedelta(days=1)


def period_key(ms: int, period: dict) -> str:
    kind = period["kind"]
    if kind == "none":
        return "all"
    d = local_date(ms, ZoneInfo(period["time_zone"]))
    if not 1900 <= d.year <= 9999:
        raise ValueError("instant out of range")
    if kind == "year":
        return f"{d.year:04d}"
    if kind == "quarter":
        return f"{d.year:04d}-Q{(d.month - 1) // 3 + 1}"
    if kind == "month":
        return f"{d.year:04d}-{d.month:02d}"
    return f"{d.year:04d}-{d.month:02d}-{d.day:02d}"


def period_of(ms: int, period: dict) -> dict:
    """{key, starts_at, ends_at} for the period containing `ms` (§4)."""
    key = period_key(ms, period)
    if period["kind"] == "none":
        return {"key": key}
    zone = ZoneInfo(period["time_zone"])
    first = _first_date(period["kind"], local_date(ms, zone))
    return {"key": key, "starts_at": iso(start_of_date(first, zone)),
            "ends_at": iso(start_of_date(_next_first(period["kind"], first), zone))}


# ── §5 What an act counts ───────────────────────────────────────────────────────────────────────
class Refusal(Exception):
    def __init__(self, decision: str, reason_code: Optional[str] = None, **detail: Any):
        super().__init__(reason_code or decision)
        self.decision, self.reason_code, self.detail = decision, reason_code, detail

    def as_dict(self) -> dict:
        out = {"decision": self.decision}
        if self.reason_code:
            out["reason_code"] = self.reason_code
        out.update(self.detail)
        return out


def read_path(action: dict, path: str) -> Tuple[bool, Any]:
    if path == "action.subject":
        return ("subject" in action, action.get("subject"))
    cur: Any = action.get("params")
    for seg in path[len("action.params."):].split("."):
        if not isinstance(cur, dict) or seg not in cur:
            return (False, None)
        cur = cur[seg]
    return (True, cur)


def derive(declaration: dict, action: dict) -> Tuple[str, int]:
    """(scope, amount) for an act under this budget, or Refusal (§5.1, §5.2)."""
    sc = declaration["scope"]
    if "fixed" in sc:
        scope = sc["fixed"]
    else:
        present, v = read_path(action, sc["from"])
        if present and isinstance(v, str) and v:
            scope = v
        elif present and is_amount(v):
            scope = str(v)
        else:
            raise Refusal("NOT_ACCEPTED", "budget_scope_invalid")
    am = amount_spec(declaration)
    if "each" in am:
        amount = am["each"]
    else:
        present, v = read_path(action, am["from"])
        if not (present and is_amount(v)):
            raise Refusal("NOT_ACCEPTED", "budget_amount_invalid")
        amount = v
    if declaration["unit"]["kind"] == "money":
        present, cur = read_path(action, am["currency_from"])
        if not present or cur != declaration["unit"]["currency"]:
            raise Refusal("NOT_ACCEPTED", "budget_currency_mismatch")
    return scope, amount


# ── §2 Ledger state ─────────────────────────────────────────────────────────────────────────────
def state_digest(budget: str, scope: str, period: str, limit: int, consumed: int, held: int, version: int) -> str:
    return "sha256:" + sha256_hex(jcs({"budget": budget, "scope": scope, "period": period, "limit": limit,
                                       "consumed": consumed, "held": held, "version": version}))


def available(limit: int, consumed: int, held: int) -> int:
    return max(0, limit - consumed - held)


def facts_for(declaration: dict, limit: int, consumed: int, held: int, inputs: dict) -> Dict[str, int]:
    """§6: the facts this ledger supplies, only under names the authority declares from relying_party."""
    out: Dict[str, int] = {}
    values = {"consumed_before": consumed + held, "remaining": available(limit, consumed, held), "limit": limit}
    for key, name in (declaration.get("facts") or {}).items():
        spec = inputs.get(name) if isinstance(inputs, dict) else None
        if isinstance(spec, dict) and spec.get("source") == "relying_party":
            out[name] = values[key]
    return out


class Budget:
    def __init__(self, key: str, declaration: dict, authority: Optional[str] = None):
        self.key, self.declaration, self.authority = key, declaration, authority
        self.limit = declaration["limit"]
        self.hard = declaration.get("enforcement", "hard") == "hard"

    def applies(self, action_type: str, authorities: List[str]) -> bool:
        if action_type not in self.declaration["applies_to"]:
            return False
        if self.authority is not None:
            return self.authority in authorities
        allowed = self.declaration.get("authorities")
        return allowed is None or bool(set(allowed) & set(authorities))


class Ledger:
    def __init__(self, budget: str, scope: str, period: str, limit: int):
        self.budget, self.scope, self.period = budget, scope, period
        self.limit, self.consumed, self.held, self.version = limit, 0, 0, 0

    @property
    def available(self) -> int:
        return available(self.limit, self.consumed, self.held)

    def digest(self) -> str:
        return state_digest(self.budget, self.scope, self.period, self.limit, self.consumed, self.held, self.version)

    def state(self) -> dict:
        return {"budget": self.budget, "scope": self.scope, "period": self.period, "limit": self.limit,
                "consumed": self.consumed, "held": self.held, "version": self.version, "state_digest": self.digest()}


class Book:
    """Every ledger and entry of one relying party, with §7 to §9 applied exactly. Single-threaded:
    each method is one atomic operation."""

    def __init__(self, budgets: List[Budget]):
        self.budgets = sorted(budgets, key=lambda b: b.key.encode())
        self.ledgers: Dict[Tuple[str, str, str], Ledger] = {}
        self.identities: Dict[str, str] = {}
        self.entries: List[dict] = []
        self.nonces: set = set()

    def budget(self, key: str) -> Budget:
        return next(b for b in self.budgets if b.key == key)

    def _entry(self, **e: Any) -> dict:
        e = {"entry_id": f"e{len(self.entries) + 1}", **e}
        self.entries.append(e)
        return e

    def _ledger(self, b: Budget, scope: str, period: str) -> Ledger:
        k = (b.key, scope, period)
        if k not in self.ledgers:
            self.ledgers[k] = Ledger(b.key, scope, period, b.limit)
        return self.ledgers[k]

    def _expire(self, led: Ledger, now: int) -> None:
        for e in self.entries:
            if e["kind"] == "hold" and e["status"] == "held" and (e["budget"], e["scope"], e["period"]) == (led.budget, led.scope, led.period) and now >= e["expires_at"]:
                e["status"] = "expired"
                led.held -= e["amount"]
                led.version += 1
                self._entry(kind="expire", amount=e["amount"], at=now, budget=led.budget, scope=led.scope, period=led.period, resolves=e["entry_id"])

    def _plan(self, act: dict, now: int) -> List[Tuple[Budget, Ledger, int]]:
        """§7.1 steps 2 and 3, shared by commit and reserve. Raises Refusal."""
        action, authorities = act["action"], act["authorities"]
        derived: List[Tuple[Budget, str, int, str]] = []
        for b in self.budgets:                                       # ascending budget key
            if not b.applies(action["type"], authorities):
                continue
            ident = identity(b.declaration)
            if self.identities.get(b.key, ident) != ident:
                raise Refusal("NOT_ACCEPTED", "budget_redeclared", budget=b.key)
            try:
                scope, amount = derive(b.declaration, action)
            except Refusal as r:
                raise Refusal(r.decision, r.reason_code, budget=b.key)
            derived.append((b, scope, amount, period_key(now, b.declaration["period"])))
        derived.sort(key=lambda x: (x[0].key.encode(), x[1].encode(), x[3].encode()))
        plan = []
        for b, scope, amount, period in derived:
            self.identities.setdefault(b.key, identity(b.declaration))
            led = self._ledger(b, scope, period)
            self._expire(led, now)
            if led.limit != b.limit:                                 # §13: record the limit in force
                led.limit = b.limit
                led.version += 1
            if led.consumed + led.held + amount > MAX_AMOUNT:
                raise Refusal("NOT_ACCEPTED", "budget_amount_invalid", budget=b.key)
            plan.append((b, led, amount))
        return plan

    def _check(self, act: dict, plan: List[Tuple[Budget, Ledger, int]], now: int) -> None:
        for b, led, amount in plan:                                  # §7.1 step 5
            if b.hard and amount > led.available:
                p = period_of(now, b.declaration["period"])
                raise Refusal("BUDGET_EXHAUSTED", None, act_id=act["act_id"], act_digest=act["act_digest"], budget=b.key, scope=led.scope,
                              period=p, requested=amount, available=led.available)

    def commit(self, act: dict, now: int) -> dict:
        """§7.1. Returns {outcome: committed, budgets: [...]} or raises Refusal. Nothing changes on refusal."""
        snapshot = self._snapshot()
        try:
            if act["nonce"] in self.nonces:
                raise Refusal("REPLAYED")
            plan = self._plan(act, now)
            self._check(act, plan, now)
        except Refusal:
            self._restore(snapshot)
            raise
        self.nonces.add(act["nonce"])
        charged = []
        for b, led, amount in plan:
            before, digest_before = led.consumed + led.held, led.digest()
            led.consumed += amount
            led.version += 1
            e = self._entry(kind="consume", amount=amount, at=now, budget=b.key, scope=led.scope, period=led.period,
                            act_id=act["act_id"], act_digest=act["act_digest"], reversed=False)
            charged.append({"budget": b.key, "scope": led.scope, "period": led.period,
                            "enforcement": "hard" if b.hard else "advisory", "amount": amount, "limit": led.limit,
                            "consumed_before": before, "state_digest_before": digest_before, "entry_id": e["entry_id"]})
        return {"outcome": "committed", "budgets": charged}

    def reserve(self, act: dict, now: int, ttl_ms: int, expected_state_digest: Optional[Dict[str, str]] = None) -> dict:
        """§8.1: one hold per applicable ledger. `expected_state_digest` maps budget key → digest."""
        snapshot = self._snapshot()
        try:
            if act["nonce"] in self.nonces:
                raise Refusal("REPLAYED")
            plan = self._plan(act, now)
            for b, led, _ in plan:
                want = (expected_state_digest or {}).get(b.key)
                if want is not None and want != led.digest():
                    raise Refusal("CONFLICT", None, budget=b.key, expected_state_digest=want)
            self._check(act, plan, now)
        except Refusal:
            self._restore(snapshot)
            raise
        self.nonces.add(act["nonce"])
        holds = []
        for b, led, amount in plan:
            digest_before = led.digest()
            led.held += amount
            led.version += 1
            e = self._entry(kind="hold", amount=amount, at=now, budget=b.key, scope=led.scope, period=led.period,
                            act_id=act["act_id"], act_digest=act["act_digest"], status="held", expires_at=now + ttl_ms)
            holds.append({"entry_id": e["entry_id"], "budget": b.key, "scope": led.scope, "period": led.period,
                          "amount": amount, "expires_at": iso(now + ttl_ms), "state_digest_before": digest_before})
        return {"outcome": "held", "holds": holds}

    def _hold(self, entry_id: str) -> dict:
        e = next((x for x in self.entries if x["entry_id"] == entry_id), None)
        if not e or e["kind"] != "hold":
            raise Refusal("NOT_FOUND")
        return e

    def settle(self, entry_id: str, now: int, reference: Optional[str] = None, revoked: bool = False) -> dict:
        """§8.2: in the ledger the hold was placed in, whatever period `now` is in. A refusal changes nothing."""
        snapshot = self._snapshot()
        try:
            return self._settle(entry_id, now, reference, revoked)
        except Refusal:
            self._restore(snapshot)
            raise

    def _settle(self, entry_id: str, now: int, reference: Optional[str], revoked: bool) -> dict:
        h = self._hold(entry_id)
        led = self.ledgers[(h["budget"], h["scope"], h["period"])]
        self._expire(led, now)
        if h["status"] == "settled":
            if reference is not None and h.get("settle_reference") == reference:
                return {"outcome": "settled", "entry_id": h["settled_by"], "period": h["period"], "amount": h["amount"]}
            raise Refusal("ALREADY_RESOLVED", None, status="settled")
        if h["status"] != "held":
            raise Refusal("ALREADY_RESOLVED", None, status=h["status"])
        if revoked:
            raise Refusal("AUTHORITY_REVOKED")
        h["status"] = "settled"
        led.held -= h["amount"]
        led.consumed += h["amount"]
        led.version += 1
        e = self._entry(kind="settle", amount=h["amount"], at=now, budget=led.budget, scope=led.scope, period=led.period,
                        resolves=entry_id, reversed=False)
        h["settled_by"], h["settle_reference"] = e["entry_id"], reference
        return {"outcome": "settled", "entry_id": e["entry_id"], "period": led.period, "amount": h["amount"]}

    def release(self, entry_id: str, now: int) -> dict:
        snapshot = self._snapshot()
        try:
            return self._release(entry_id, now)
        except Refusal:
            self._restore(snapshot)
            raise

    def _release(self, entry_id: str, now: int) -> dict:
        h = self._hold(entry_id)
        led = self.ledgers[(h["budget"], h["scope"], h["period"])]
        self._expire(led, now)
        if h["status"] != "held":
            raise Refusal("ALREADY_RESOLVED", None, status=h["status"])
        h["status"] = "released"
        led.held -= h["amount"]
        led.version += 1
        e = self._entry(kind="release", amount=h["amount"], at=now, budget=led.budget, scope=led.scope, period=led.period, resolves=entry_id)
        return {"outcome": "released", "entry_id": e["entry_id"], "amount": h["amount"]}

    def reverse(self, entry_id: str, now: int) -> dict:
        """§9: in the ledger the entry charged, at most once."""
        e = next((x for x in self.entries if x["entry_id"] == entry_id), None)
        if not e or e["kind"] not in ("consume", "settle"):
            raise Refusal("NOT_FOUND")
        if e["reversed"]:
            return {"outcome": "reversed", "entry_id": e["reversed_by"], "period": e["period"], "amount": e["amount"]}
        led = self.ledgers[(e["budget"], e["scope"], e["period"])]
        led.consumed -= e["amount"]
        led.version += 1
        r = self._entry(kind="reverse", amount=e["amount"], at=now, budget=led.budget, scope=led.scope, period=led.period, resolves=entry_id)
        e["reversed"], e["reversed_by"] = True, r["entry_id"]
        return {"outcome": "reversed", "entry_id": r["entry_id"], "period": led.period, "amount": e["amount"]}

    def set_limit(self, budget: str, limit: int, now: int) -> dict:
        """§13: the limit in force changes; recorded at once on existing ledgers of the current period."""
        b = self.budget(budget)
        b.limit = limit
        current = period_key(now, b.declaration["period"])
        touched = 0
        for (bk, _, period), led in sorted(self.ledgers.items(), key=lambda kv: (kv[0][0].encode(), kv[0][1].encode(), kv[0][2].encode())):
            if bk == budget and period == current and led.limit != limit:
                led.limit = limit
                led.version += 1
                touched += 1
        return {"outcome": "limit_set", "ledgers": touched}

    def facts(self, act: dict, now: int, inputs: dict) -> Dict[str, int]:
        """§6 without taking any ledger: what a verification at `now` would be given."""
        out: Dict[str, int] = {}
        for b in self.budgets:
            if not b.applies(act["action"]["type"], act["authorities"]):
                continue
            try:
                scope, _ = derive(b.declaration, act["action"])
            except Refusal:
                continue          # an act this budget cannot count is refused at commit; nothing to supply
            led = self.ledgers.get((b.key, scope, period_key(now, b.declaration["period"])))
            consumed, held = (led.consumed, led.held) if led else (0, 0)
            if led:   # holds that have expired by `now` no longer count, even before any ledger is taken
                held -= sum(e["amount"] for e in self.entries if e["kind"] == "hold" and e["status"] == "held"
                            and (e["budget"], e["scope"], e["period"]) == (led.budget, led.scope, led.period) and now >= e["expires_at"])
            out.update(facts_for(b.declaration, b.limit, consumed, held, inputs))   # §13: the limit in force
        return out

    def _snapshot(self):
        import copy
        return copy.deepcopy((self.ledgers, self.identities, self.entries, self.nonces))

    def _restore(self, snap) -> None:
        self.ledgers, self.identities, self.entries, self.nonces = snap
