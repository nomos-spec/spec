#!/usr/bin/env node
// NOMOS-SPEC-016 (Budgets) — an independent implementation, run against the published vectors.
//
// Written from the text of spec/NOMOS-SPEC-016.md and budget-vectors/README.md alone, without
// reading the Python reference or the vector generator. Where the text left a choice open, the
// choice made here is marked "Reading:" in a comment.
//
// Usage: node budget-vectors/check.mjs budget-vectors/vectors.json
// Node >= 18, no dependencies. Exits non-zero if any case fails.
//
// Layout: the engine (JCS, periods, declarations, derivation, facts, ledger) never sees an
// `expected` value. Only the harness at the bottom reads expectations and compares them.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

// ---------------------------------------------------------------------------------------------
// §1  Amounts, instants, digests
// ---------------------------------------------------------------------------------------------

const MAX = Number.MAX_SAFE_INTEGER; // 2^53 - 1

/** An amount (§1): a JSON integer from 0 to 2^53 - 1. */
const isAmount = (v) => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;

const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

const parseInstant = (s) => {
  const ms = Date.parse(s);
  if (!Number.isFinite(ms)) throw new Error(`bad instant ${s}`);
  return ms;
};
/** RFC 3339 UTC, exactly three fractional digits and Z. */
const formatInstant = (ms) => new Date(ms).toISOString();

/** RFC 8785 JCS for the values this spec hashes: strings, safe integers, booleans, null, arrays, objects. */
function jcs(v) {
  if (v === null || typeof v === 'boolean') return JSON.stringify(v);
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Error('JCS: non-finite number');
    return JSON.stringify(v); // ES number serialization is the JCS one
  }
  if (typeof v === 'string') return JSON.stringify(v); // ES string escaping is the JCS one
  if (Array.isArray(v)) return `[${v.map(jcs).join(',')}]`;
  if (typeof v === 'object') {
    // JCS sorts member names by their UTF-16 code units, which is JS's default string order.
    const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(',')}}`;
  }
  throw new Error(`JCS: unsupported ${typeof v}`);
}

const sha256 = (s) => `sha256:${createHash('sha256').update(Buffer.from(s, 'utf8')).digest('hex')}`;

/** UTF-8 byte order (§7.1 step 3). JS `<` compares UTF-16 code units, which differs above U+FFFF. */
const cmpBytes = (a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
const cmpTuple = (a, b) => {
  for (let i = 0; i < a.length; i++) {
    const c = cmpBytes(a[i], b[i]);
    if (c !== 0) return c;
  }
  return 0;
};

// ---------------------------------------------------------------------------------------------
// §2.3  State digest
// ---------------------------------------------------------------------------------------------

function stateDigest(l) {
  return sha256(jcs({
    budget: l.budget, scope: l.scope, period: l.period,
    limit: l.limit, consumed: l.consumed, held: l.held, version: l.version,
  }));
}

// ---------------------------------------------------------------------------------------------
// §4  Periods
// ---------------------------------------------------------------------------------------------

const PERIOD_KINDS = new Set(['year', 'quarter', 'month', 'day', 'none']);

const formatters = new Map();
function formatter(tz) {
  let f = formatters.get(tz);
  if (!f) {
    f = new Intl.DateTimeFormat('en-US', {
      timeZone: tz, hourCycle: 'h23', calendar: 'gregory', numberingSystem: 'latn',
      year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit', fractionalSecondDigits: 3,
    });
    formatters.set(tz, f);
  }
  return f;
}

/** Local wall-clock time at instant `ms` in `tz`, as milliseconds on a UTC-labelled time line. */
function wallClock(tz, ms) {
  const p = {};
  for (const { type, value } of formatter(tz).formatToParts(new Date(ms))) p[type] = value;
  const hour = Number(p.hour) % 24; // defensive: some engines print "24" for midnight
  // Years 1000..9999 only (the vectors' range); Date.UTC maps years 0..99 to 1900+.
  return Date.UTC(Number(p.year), Number(p.month) - 1, Number(p.day), hour,
    Number(p.minute), Number(p.second), Number(p.fractionalSecond ?? 0));
}

/** The calendar date of local time at `ms` in `tz`: { y, m, d }. */
function localDate(tz, ms) {
  const w = new Date(wallClock(tz, ms));
  return { y: w.getUTCFullYear(), m: w.getUTCMonth() + 1, d: w.getUTCDate() };
}

/**
 * starts_at for a first date (§4): the instant at which local 00:00 of that date occurs; the
 * earlier one if it occurs twice; the transition instant if it never occurs.
 *
 * All three are "the first instant whose local wall-clock time is at or after 00:00 of that date":
 * before it, local time is still on the previous day; at it, local time is 00:00 (it occurs) or
 * later (a forward transition skipped it). A later repeat of 00:00 after a backward transition
 * is never the first. Found by scanning in 15-minute steps, then bisecting to the millisecond;
 * every answer is a real instant whose wall time Intl computed, never offset arithmetic alone.
 */
function localMidnight(tz, y, m, d) {
  const L = Date.UTC(y, m - 1, d);
  const STEP = 15 * 60 * 1000;
  let prev = L - 50 * 3600 * 1000; // local time here is < L for every UTC offset in the tz database
  if (wallClock(tz, prev) >= L) throw new Error('unexpected offset');
  for (let u = prev + STEP; u <= L + 50 * 3600 * 1000; u += STEP) {
    if (wallClock(tz, u) >= L) {
      let lo = prev, hi = u; // wall(lo) < L <= wall(hi)
      while (hi - lo > 1) {
        const mid = Math.floor((lo + hi) / 2);
        if (wallClock(tz, mid) >= L) hi = mid; else lo = mid;
      }
      return hi;
    }
    prev = u;
  }
  throw new Error('local midnight not found');
}

const pad = (n, w = 2) => String(n).padStart(w, '0');

/** §4: the period of instant `ms` under `period` → { key, starts_at?, ends_at? }. */
function periodOf(period, ms) {
  if (period.kind === 'none') return { key: 'all' };
  const tz = period.time_zone;
  const { y, m, d } = localDate(tz, ms);
  if (y < 1 || y > 9999) throw new Error('instant out of range');
  let key, first, next; // first/next: { y, m, d } of this period's and the following period's first date
  switch (period.kind) {
    case 'year':
      key = pad(y, 4); first = { y, m: 1, d: 1 }; next = { y: y + 1, m: 1, d: 1 }; break;
    case 'quarter': {
      const q = Math.floor((m - 1) / 3) + 1;
      key = `${pad(y, 4)}-Q${q}`; first = { y, m: 3 * q - 2, d: 1 }; next = addMonths(first, 3); break;
    }
    case 'month':
      key = `${pad(y, 4)}-${pad(m)}`; first = { y, m, d: 1 }; next = addMonths(first, 1); break;
    case 'day':
      // Reading: "the period that follows" a day is taken as the next calendar date. Where that
      // date never occurs locally (Pacific/Apia, 2011-12-30), its 00:00 falls in the forward
      // transition, whose instant is also the start of the next date that does occur.
      key = `${pad(y, 4)}-${pad(m)}-${pad(d)}`; first = { y, m, d }; next = addDays(first, 1); break;
    default:
      throw new Error(`unknown period kind ${period.kind}`);
  }
  return {
    key,
    starts_at: formatInstant(localMidnight(tz, first.y, first.m, first.d)),
    ends_at: formatInstant(localMidnight(tz, next.y, next.m, next.d)),
  };
}

function addMonths({ y, m }, n) {
  const t = new Date(Date.UTC(y, m - 1 + n, 1));
  return { y: t.getUTCFullYear(), m: t.getUTCMonth() + 1, d: 1 };
}
function addDays({ y, m, d }, n) {
  const t = new Date(Date.UTC(y, m - 1, d + n));
  return { y: t.getUTCFullYear(), m: t.getUTCMonth() + 1, d: t.getUTCDate() };
}

/**
 * An IANA time zone name, spelled exactly as the tz database spells it, case included (§3.1).
 * Numeric offsets ("+04:00"), which newer engines also accept, are not IANA names.
 *
 * Intl looks names up case-insensitively and reports the name it resolved. When that differs from
 * the input only in case ("asia/dubai" → "Asia/Dubai") the input is misspelled. When the engine
 * rewrote a link to another zone ("Etc/UTC" → "UTC", "US/Eastern" → "America/New_York"), Intl
 * gives no way to check the input's case. Reading: links are tz database names and are accepted;
 * the spec does not say whether they are allowed.
 */
function isTimeZone(z) {
  if (typeof z !== 'string' || !/^[A-Za-z][A-Za-z0-9_+-]*(\/[A-Za-z0-9_+-]+)*$/.test(z)) return false;
  let resolved;
  try { resolved = new Intl.DateTimeFormat('en-US', { timeZone: z }).resolvedOptions().timeZone; }
  catch { return false; }
  return resolved === z || resolved.toLowerCase() !== z.toLowerCase();
}

// ---------------------------------------------------------------------------------------------
// §3  Declarations: validity (§3.3) and identity (§3.4)
// ---------------------------------------------------------------------------------------------

const ID_RE = /^[a-z0-9][a-z0-9_.-]{0,63}$/;
const SEGMENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const FACT_MEMBERS = ['consumed_before', 'remaining', 'limit'];

/**
 * §5.1 path. Reading: "`action.subject` or `action.params.` followed by one or more segments"
 * means exactly `action.subject`, or `action.params.<seg>(.<seg>)*`.
 */
function isPath(p) {
  if (typeof p !== 'string') return false;
  if (p === 'action.subject') return true;
  if (!p.startsWith('action.params.')) return false;
  return p.slice('action.params.'.length).split('.').every((s) => SEGMENT_RE.test(s));
}

const onlyMembers = (o, allowed) => Object.keys(o).every((k) => allowed.includes(k));

/**
 * One declaration against §3.1 and §3.3 rules 1 and 5. Rules 2-4 concern a set (validateSet).
 * Returns null when valid, else a short reason (informative only).
 */
function declarationProblem(decl, relyingParty) {
  if (!isPlainObject(decl)) return 'not_an_object';
  const top = ['id', 'applies_to', 'unit', 'limit', 'period', 'scope', 'amount', 'enforcement', 'facts', 'source'];
  if (relyingParty) top.push('authorities');
  if (!onlyMembers(decl, top)) return 'unknown_member'; // rule 5

  if (typeof decl.id !== 'string' || !ID_RE.test(decl.id)) return 'invalid_id';

  const at = decl.applies_to;
  if (!Array.isArray(at) || at.length === 0 || at.some((t) => typeof t !== 'string' || t === '')
      || new Set(at).size !== at.length) return 'invalid_applies_to';

  const u = decl.unit;
  if (!isPlainObject(u)) return 'invalid_unit';
  if (u.kind === 'money') {
    if (!onlyMembers(u, ['kind', 'currency', 'minor_units'])) return 'invalid_unit';
    if (typeof u.currency !== 'string' || !/^[A-Z]{3}$/.test(u.currency)) return 'invalid_unit';
    if (!Number.isInteger(u.minor_units) || u.minor_units < 0 || u.minor_units > 4) return 'invalid_unit';
  } else if (u.kind === 'count') {
    if (!onlyMembers(u, ['kind'])) return 'invalid_unit';
  } else return 'invalid_unit';

  if (!isAmount(decl.limit)) return 'invalid_limit';

  const p = decl.period;
  if (!isPlainObject(p) || !onlyMembers(p, ['kind', 'time_zone']) || !PERIOD_KINDS.has(p.kind)) return 'invalid_period';
  if (p.kind === 'none') { if ('time_zone' in p) return 'invalid_period'; }
  else {
    if (!('time_zone' in p)) return 'invalid_period';
    if (!isTimeZone(p.time_zone)) return 'invalid_time_zone';
  }

  const s = decl.scope;
  if (!isPlainObject(s)) return 'invalid_scope';
  const sk = Object.keys(s);
  if (sk.length !== 1) return 'invalid_scope';
  if (sk[0] === 'from') { if (!isPath(s.from)) return 'invalid_scope'; }
  else if (sk[0] === 'fixed') { if (typeof s.fixed !== 'string' || s.fixed === '') return 'invalid_scope'; }
  else return 'invalid_scope';

  const a = decl.amount;
  if (u.kind === 'money') {
    // Rule 1: money reads `from` (currency_from defaulting), never `each`.
    if (!isPlainObject(a) || !onlyMembers(a, ['from', 'currency_from']) || !isPath(a.from)) return 'invalid_amount';
    if ('currency_from' in a && !isPath(a.currency_from)) return 'invalid_amount';
  } else if (a !== undefined) {
    if (!isPlainObject(a)) return 'invalid_amount';
    const ak = Object.keys(a);
    if (ak.length !== 1) return 'invalid_amount';
    if (ak[0] === 'from') { if (!isPath(a.from)) return 'invalid_amount'; }
    else if (ak[0] === 'each') { if (!isAmount(a.each)) return 'invalid_amount'; }
    else return 'invalid_amount';
  }

  if ('enforcement' in decl && decl.enforcement !== 'hard' && decl.enforcement !== 'advisory') return 'invalid_enforcement';

  if ('facts' in decl) {
    const f = decl.facts;
    // §3.1: a non-empty object; each name a non-empty string; no two members map the same name.
    if (!isPlainObject(f) || Object.keys(f).length === 0 || !onlyMembers(f, FACT_MEMBERS)) return 'invalid_facts';
    if (Object.values(f).some((n) => typeof n !== 'string' || n === '')) return 'invalid_facts';
    if (new Set(Object.values(f)).size !== Object.values(f).length) return 'invalid_facts';
  }

  if ('source' in decl) {
    // Reading: each of document, section and text is optional; any present is a string.
    const src = decl.source;
    if (!isPlainObject(src) || !onlyMembers(src, ['document', 'section', 'text'])) return 'invalid_source';
    if (Object.values(src).some((v) => typeof v !== 'string')) return 'invalid_source';
  }

  if ('authorities' in decl) {
    const au = decl.authorities;
    if (!Array.isArray(au) || au.length === 0 || au.some((x) => typeof x !== 'string' || x === '')) return 'invalid_authorities';
  }
  return null;
}

/** §3.3 rule 3, "can apply to the same act", for two budgets of one declarer. */
function canShareAnAct(a, b) {
  if (!a.applies_to.some((t) => b.applies_to.includes(t))) return false;
  if (a.authorities && b.authorities && !a.authorities.some((x) => b.authorities.includes(x))) return false;
  return true;
}

/**
 * A declarer's set of budgets (§3.3 rules 2-4, plus each declaration).
 * Reading (README gap): rule 4 is checked only for an authority's set that comes with `inputs`;
 * a set given `inputs: null`, and a single declaration, are not checked against a data contract.
 */
function setProblem(budgets, { relyingParty, inputs, authorityBudgets }) {
  for (const b of budgets) {
    const p = declarationProblem(b, relyingParty);
    if (p) return p;
  }
  const ids = budgets.map((b) => b.id);
  if (new Set(ids).size !== ids.length) return 'duplicate_id'; // rule 2
  for (let i = 0; i < budgets.length; i++) {               // rule 3, within the set
    for (let j = i + 1; j < budgets.length; j++) {
      if (!canShareAnAct(budgets[i], budgets[j])) continue;
      const ni = Object.values(budgets[i].facts ?? {});
      if (Object.values(budgets[j].facts ?? {}).some((n) => ni.includes(n))) return 'fact_name_collision';
    }
  }
  if (relyingParty && authorityBudgets) {                    // rule 3, RP against the authority
    // Reading: unconditional ("no relying-party budget maps a fact name that a budget of the
    // authority maps"), whether or not the two can apply to the same act.
    const taken = new Set(authorityBudgets.flatMap((b) => Object.values(b.facts ?? {})));
    if (budgets.some((b) => Object.values(b.facts ?? {}).some((n) => taken.has(n)))) return 'fact_name_collision';
  }
  if (!relyingParty && inputs) {                             // rule 4
    for (const b of budgets) {
      for (const n of Object.values(b.facts ?? {})) {
        const inp = Object.hasOwn(inputs, n) ? inputs[n] : undefined;
        if (!inp || inp.source !== 'relying_party' || inp.type !== 'number') return 'fact_not_declared';
      }
    }
  }
  return null;
}

/** §3.4: `amount` written in full, defaults applied. */
function fullAmount(decl) {
  if (decl.unit.kind === 'money') {
    return { from: decl.amount.from, currency_from: decl.amount.currency_from ?? 'action.params.currency' };
  }
  return decl.amount ?? { each: 1 };
}

/** §3.4 identity. */
function identity(decl) {
  return sha256(jcs({ unit: decl.unit, period: decl.period, scope: decl.scope, amount: fullAmount(decl) }));
}

// ---------------------------------------------------------------------------------------------
// §5  What an act counts
// ---------------------------------------------------------------------------------------------

/** The value at a path in the verified action, or undefined. One object level per segment, own members only, no arrays. */
function valueAt(action, path) {
  const segs = path.split('.').slice(1); // drop "action"
  let v = action;
  for (const s of segs) {
    if (!isPlainObject(v) || !Object.hasOwn(v, s)) return undefined;
    v = v[s];
  }
  return v;
}

class Refusal {
  constructor(body) { this.body = body; }
}
const notAccepted = (reason_code, budget) => new Refusal({ decision: 'NOT_ACCEPTED', reason_code, budget });

/**
 * §5.1 then §5.2: { scope, amount } or a NOT_ACCEPTED refusal.
 * Reading: a scope integer must be non-negative ("written in decimal without sign"); a negative
 * integer would otherwise collide with its absolute value.
 * Reading: order is scope, amount, currency (§7.1 step 2, §5.2's order of refusals).
 */
function derive(decl, action, budgetKey) {
  let scope;
  if ('fixed' in decl.scope) scope = decl.scope.fixed;
  else {
    const v = valueAt(action, decl.scope.from);
    if (typeof v === 'string' && v !== '') scope = v;
    else if (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0) scope = String(v);
    else return notAccepted('budget_scope_invalid', budgetKey);
  }
  const a = fullAmount(decl);
  const amount = 'each' in a ? a.each : valueAt(action, a.from);
  if (!isAmount(amount)) return notAccepted('budget_amount_invalid', budgetKey);
  if (decl.unit.kind === 'money') {
    const c = valueAt(action, a.currency_from);
    if (typeof c !== 'string' || c !== decl.unit.currency) return notAccepted('budget_currency_mismatch', budgetKey);
  }
  return { scope, amount };
}

// ---------------------------------------------------------------------------------------------
// §6  Facts
// ---------------------------------------------------------------------------------------------

/** The facts one budget supplies from a ledger reading, only under names `inputs` declares from the relying party. */
function factsFrom(factsMap, { limit, consumed, held }, inputs) {
  const values = { consumed_before: consumed + held, remaining: Math.max(0, limit - consumed - held), limit };
  const out = {};
  for (const m of FACT_MEMBERS) {
    if (!factsMap || !(m in factsMap)) continue;
    const name = factsMap[m];
    const inp = inputs && Object.hasOwn(inputs, name) ? inputs[name] : undefined;
    if (inp && inp.source === 'relying_party') out[name] = values[m];
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// §2, §7-§9, §13  The ledger of one relying party
// ---------------------------------------------------------------------------------------------

class RelyingParty {
  /** @param budgets [{ budget, authority, declaration }] as in a sequence */
  constructor(budgets) {
    this.s = {
      budgets: Object.fromEntries(budgets.map((b) => [b.budget,
        { key: b.budget, authority: b.authority, decl: b.declaration, rpLimit: null }])),
      identities: {},   // budget key -> identity recorded with its ledgers (§3.4)
      ledgers: {},      // jcs([budget, scope, period]) -> ledger
      entries: [],      // e1, e2, ... (§2.2)
      nonces: [],       // committed or held (§8.1, NOMOS-SPEC-008)
    };
  }

  // Every op runs on a copy of the state, kept only if the op does not refuse: a refusal changes
  // nothing, including expiries, ledger creation and entry numbers.
  run(fn) {
    const saved = structuredClone(this.s);
    try { return fn(); }
    catch (e) {
      this.s = saved;
      if (e instanceof Refusal) return { outcome: 'refused', ...e.body };
      throw e;
    }
  }

  /**
   * §13 limit in force. Authority budget: the declared limit of the version in force.
   * Reading (not in §13): a relying party may set a lower limit on an authority's budget (§3.2
   * forbids only a higher one); the limit in force is then the lower of the two.
   */
  limitInForce(b) {
    if (b.rpLimit === null) return b.decl.limit;
    return b.authority === null ? b.rpLimit : Math.min(b.rpLimit, b.decl.limit);
  }

  /** §5: the budgets that apply to an act, in ascending budget-key order. */
  applicable(act) {
    return Object.values(this.s.budgets).filter((b) => {
      if (!b.decl.applies_to.includes(act.action.type)) return false;
      if (b.authority !== null) return act.authorities.includes(b.authority);
      return !b.decl.authorities || b.decl.authorities.some((a) => act.authorities.includes(a));
    }).sort((x, y) => cmpBytes(x.key, y.key));
  }

  ledgerId(budget, scope, period) { return jcs([budget, scope, period]); }

  getLedger(budget, scope, period, limit, create) {
    const id = this.ledgerId(budget, scope, period);
    if (!this.s.ledgers[id] && create) {
      this.s.ledgers[id] = { budget, scope, period, limit, consumed: 0, held: 0, version: 0 };
    }
    return this.s.ledgers[id];
  }

  addEntry(e) {
    const id = `e${this.s.entries.length + 1}`;
    this.s.entries.push({ id, ...e });
    return id;
  }
  entry(id) { return this.s.entries.find((e) => e.id === id); }
  ledgerOf(e) { return this.s.ledgers[e.ledger]; }

  /** §8.4: record an `expire` entry for every hold on this ledger whose expiry is at or before `t`. */
  expireStale(ledger, t) {
    const lid = this.ledgerId(ledger.budget, ledger.scope, ledger.period);
    for (const h of this.s.entries) {
      if (h.kind === 'hold' && h.status === 'held' && h.ledger === lid && t >= h.expires) {
        h.status = 'expired';
        this.addEntry({ kind: 'expire', amount: h.amount, ledger: lid, ref: h.id, at: t });
        ledger.held -= h.amount;
        ledger.version += 1;
      }
    }
  }

  /**
   * §7.1 steps 1-5, shared by commit and reserve (§8.1). Returns the ledgers, each with what the
   * receipt needs, in step-3 order. Throws a Refusal.
   */
  prepare(t, act, expectedDigests) {
    // Step 2.
    const items = [];
    for (const b of this.applicable(act)) {
      const known = this.s.identities[b.key];
      if (known !== undefined && known !== identity(b.decl)) throw notAccepted('budget_redeclared', b.key);
      const d = derive(b.decl, act.action, b.key);
      if (d instanceof Refusal) throw d;
      items.push({ b, scope: d.scope, amount: d.amount, period: periodOf(b.decl.period, t) });
    }
    // Step 3. Reading: per ledger, expire, then record the limit in force, then compare any
    // expected state digest (§2.3: "after expiring stale holds and before applying the caller's
    // change"), then the overflow check. The spec does not fix the order of the last three.
    items.sort((x, y) => cmpTuple([x.b.key, x.scope, x.period.key], [y.b.key, y.scope, y.period.key]));
    for (const it of items) {
      const limit = this.limitInForce(it.b);
      const l = this.getLedger(it.b.key, it.scope, it.period.key, limit, true);
      this.expireStale(l, t);
      if (l.limit !== limit) { l.limit = limit; l.version += 1; }
      if (expectedDigests && Object.hasOwn(expectedDigests, it.b.key)) {
        const want = expectedDigests[it.b.key];
        if (want !== stateDigest(l)) {
          throw new Refusal({ decision: 'CONFLICT', budget: it.b.key, expected_state_digest: want });
        }
      }
      // Reading: §7.1 step 3 ("consumed + held above 2^53 - 1"), which is stricter than §5.2
      // ("consumed or held above").
      // Written so no intermediate value leaves the safe range (§14).
      if (it.amount > MAX - l.consumed - l.held) throw notAccepted('budget_amount_invalid', it.b.key);
      it.ledger = l;
      it.consumedBefore = l.consumed + l.held;
      it.digestBefore = stateDigest(l);
      it.enforcement = it.b.decl.enforcement ?? 'hard';
    }
    // Step 4 (re-verification) is outside these vectors: every act is AUTHORIZED.
    // Step 5.
    for (const it of items) {
      if (it.enforcement !== 'hard') continue;
      const l = it.ledger;
      const available = Math.max(0, l.limit - l.consumed - l.held);
      if (it.amount > available) {
        throw new Refusal({
          decision: 'BUDGET_EXHAUSTED', act_id: act.act_id, act_digest: act.act_digest,
          budget: it.b.key, scope: it.scope, period: it.period,
          requested: it.amount, available,
        });
      }
    }
    return items;
  }

  /** §7.1 at `at`. */
  commit(at, act) {
    return this.run(() => {
      if (this.s.nonces.includes(act.nonce)) throw new Refusal({ decision: 'REPLAYED' });
      const t = parseInstant(at);
      const items = this.prepare(t, act, null);
      // Step 6.
      this.s.nonces.push(act.nonce);
      const budgets = items.map((it) => {
        const l = it.ledger;
        const lid = this.ledgerId(l.budget, l.scope, l.period);
        const entry_id = this.addEntry({
          kind: 'consume', amount: it.amount, ledger: lid, at: t, act_id: act.act_id, act_digest: act.act_digest,
        });
        l.consumed += it.amount;
        l.version += 1;
        this.s.identities[it.b.key] ??= identity(it.b.decl);
        return {
          budget: it.b.key, scope: it.scope, period: it.period.key, enforcement: it.enforcement,
          amount: it.amount, limit: l.limit, consumed_before: it.consumedBefore,
          state_digest_before: it.digestBefore, entry_id,
        };
      });
      return { outcome: 'committed', budgets };
    });
  }

  /** §8.1 at `at`, holding for `ttl` seconds. */
  reserve(at, act, ttl, expectedDigests) {
    return this.run(() => {
      if (this.s.nonces.includes(act.nonce)) throw new Refusal({ decision: 'REPLAYED' });
      const t = parseInstant(at);
      const items = this.prepare(t, act, expectedDigests ?? null);
      this.s.nonces.push(act.nonce);
      const expires = t + ttl * 1000;
      const holds = items.map((it) => {
        const l = it.ledger;
        const lid = this.ledgerId(l.budget, l.scope, l.period);
        const entry_id = this.addEntry({
          kind: 'hold', amount: it.amount, ledger: lid, at: t, act_id: act.act_id, act_digest: act.act_digest,
          status: 'held', expires,
        });
        l.held += it.amount;
        l.version += 1;
        this.s.identities[it.b.key] ??= identity(it.b.decl);
        return {
          entry_id, budget: it.b.key, scope: it.scope, period: it.period.key, amount: it.amount,
          expires_at: formatInstant(expires), state_digest_before: it.digestBefore,
        };
      });
      return { outcome: 'held', holds };
    });
  }

  /**
   * The hold `id`, its ledger's stale holds expired as of `t` (§8.4). Reading: settle and release
   * are decisions on a ledger, so they expire first; on a refusal that expiry is rolled back
   * with everything else, so the refusal still changes nothing.
   */
  liveHold(id, t) {
    const h = this.entry(id);
    if (!h || h.kind !== 'hold') throw new Error(`${id} is not a hold`);
    if (h.status === 'held') this.expireStale(this.ledgerOf(h), t);
    return h;
  }

  /** §8.2. */
  settle(at, holdId, reference, revoked) {
    return this.run(() => {
      const t = parseInstant(at);
      const h = this.liveHold(holdId, t);
      if (h.status === 'settled') {
        // Reading: only a repeat carrying the same, present reference returns the original.
        if (reference != null && reference === h.settle_reference) return h.settle_result;
        throw new Refusal({ decision: 'ALREADY_RESOLVED', status: 'settled' });
      }
      if (h.status !== 'held') throw new Refusal({ decision: 'ALREADY_RESOLVED', status: h.status });
      // Reading: a resolved hold is reported as resolved before its authority is considered.
      if (revoked) throw new Refusal({ decision: 'AUTHORITY_REVOKED' });
      const l = this.ledgerOf(h);
      const entry_id = this.addEntry({ kind: 'settle', amount: h.amount, ledger: h.ledger, ref: h.id, at: t, reference });
      l.held -= h.amount;
      l.consumed += h.amount;
      l.version += 1;
      h.status = 'settled';
      h.settle_reference = reference ?? null;
      h.settle_result = { outcome: 'settled', entry_id, period: l.period, amount: h.amount };
      return h.settle_result;
    });
  }

  /** §8.3. */
  release(at, holdId) {
    return this.run(() => {
      const t = parseInstant(at);
      const h = this.liveHold(holdId, t);
      if (h.status !== 'held') throw new Refusal({ decision: 'ALREADY_RESOLVED', status: h.status });
      const l = this.ledgerOf(h);
      const entry_id = this.addEntry({ kind: 'release', amount: h.amount, ledger: h.ledger, ref: h.id, at: t });
      l.held -= h.amount;
      l.version += 1;
      h.status = 'released';
      return { outcome: 'released', entry_id, amount: h.amount };
    });
  }

  /**
   * §9. Reading: reversal is not a decision on the ledger (it is never refused for capacity), so
   * it does not expire holds.
   */
  reverse(at, entryId) {
    return this.run(() => {
      const t = parseInstant(at);
      const e = this.entry(entryId);
      if (!e || (e.kind !== 'consume' && e.kind !== 'settle')) throw new Error(`${entryId} cannot be reversed`);
      if (e.reversal) return e.reversal;
      const l = this.ledgerOf(e);
      const entry_id = this.addEntry({ kind: 'reverse', amount: e.amount, ledger: e.ledger, ref: e.id, at: t });
      l.consumed -= e.amount;
      l.version += 1;
      e.reversal = { outcome: 'reversed', entry_id, period: l.period, amount: e.amount };
      return e.reversal;
    });
  }

  /**
   * §13: the relying party sets a budget's limit at `at`, and records it at once on every existing
   * ledger of the current period. Reading: "recorded it" counts ledgers whose limit changed
   * (recording an unchanged limit is not a change and leaves `version` alone).
   */
  setLimit(at, budgetKey, limit) {
    return this.run(() => {
      const t = parseInstant(at);
      const b = this.s.budgets[budgetKey];
      b.rpLimit = limit;
      const current = periodOf(b.decl.period, t).key;
      const inForce = this.limitInForce(b);
      let n = 0;
      for (const l of Object.values(this.s.ledgers)) {
        if (l.budget !== budgetKey || l.period !== current || l.limit === inForce) continue;
        l.limit = inForce;
        l.version += 1;
        n += 1;
      }
      return { outcome: 'limit_set', ledgers: n };
    });
  }

  /** The declaration in force becomes `decl` (a new version of its authority). */
  redeclare(budgetKey, decl) {
    this.s.budgets[budgetKey].decl = decl;
    return { outcome: 'redeclared' };
  }

  /**
   * §6 for `act` at `at`, taking no ledger and writing nothing: holds expired by `at` do not
   * count, and the limit is the one in force.
   */
  facts(at, act, inputs) {
    return this.run(() => {
      const t = parseInstant(at);
      const out = {};
      for (const b of this.applicable(act)) {
        if (!b.decl.facts) continue;
        const d = derive(b.decl, act.action, b.key);
        if (d instanceof Refusal) throw d;
        const period = periodOf(b.decl.period, t).key;
        const l = this.getLedger(b.key, d.scope, period, 0, false);
        let consumed = 0, held = 0;
        if (l) {
          consumed = l.consumed;
          const lid = this.ledgerId(b.key, d.scope, period);
          held = this.s.entries
            .filter((h) => h.kind === 'hold' && h.status === 'held' && h.ledger === lid && t < h.expires)
            .reduce((s, h) => s + h.amount, 0);
        }
        Object.assign(out, factsFrom(b.decl.facts, { limit: this.limitInForce(b), consumed, held }, inputs));
      }
      return { outcome: 'facts', facts: out };
    });
  }

  /** Every ledger, ordered by (budget key, scope, period key) in UTF-8 byte order. */
  final() {
    return Object.values(this.s.ledgers)
      .sort((x, y) => cmpTuple([x.budget, x.scope, x.period], [y.budget, y.scope, y.period]))
      .map((l) => ({
        budget: l.budget, scope: l.scope, period: l.period, limit: l.limit,
        consumed: l.consumed, held: l.held, version: l.version, state_digest: stateDigest(l),
      }));
  }

  step(st) {
    switch (st.op) {
      case 'commit': return this.commit(st.at, st.act);
      case 'reserve': return this.reserve(st.at, st.act, st.ttl_seconds, st.expected_state_digest);
      case 'settle': return this.settle(st.at, st.hold, st.reference, st.revoked === true);
      case 'release': return this.release(st.at, st.hold);
      case 'reverse': return this.reverse(st.at, st.entry);
      case 'set_limit': return this.setLimit(st.at, st.budget, st.limit);
      case 'redeclare': return this.redeclare(st.budget, st.declaration);
      case 'facts': return this.facts(st.at, st.act, st.inputs);
      default: throw new Error(`unknown op ${st.op}`);
    }
  }
}

// ---------------------------------------------------------------------------------------------
// Harness: the only code that reads `expected`
// ---------------------------------------------------------------------------------------------

const file = process.argv[2];
if (!file) { console.error('usage: node check.mjs <vectors.json>'); process.exit(2); }
const V = JSON.parse(readFileSync(file, 'utf8'));

let pass = 0, fail = 0;
function report(name, expected, actual, note = '') {
  if (jcs(expected) === jcs(actual)) { pass += 1; console.log(`PASS ${name}`); return; }
  fail += 1;
  console.log(`FAIL ${name}${note ? ` (${note})` : ''}`);
  console.log(`  expected: ${jcs(expected)}`);
  console.log(`  actual:   ${jcs(actual)}`);
}
function attempt(fn) {
  try { return fn(); } catch (e) { return { error: String(e && e.message || e) }; }
}

for (const c of V.periods) {
  report(`periods/${c.name}`, c.expected, attempt(() => periodOf(c.period, parseInstant(c.at))));
}

for (const c of V.validity) {
  const problem = attempt(() => ('declaration' in c
    ? declarationProblem(c.declaration, c.relying_party === true)
    : setProblem(c.budgets, { relyingParty: c.relying_party === true, inputs: c.inputs, authorityBudgets: c.authority_budgets })));
  const actual = { valid: problem === null };
  report(`validity/${c.name}`, { valid: c.expected.valid }, actual,
    problem && typeof problem === 'object' ? problem.error : (problem ?? ''));
}

for (const c of V.identity) {
  report(`identity/${c.name}`, c.expected, attempt(() => identity(c.declaration)));
}

for (const c of V.derive) {
  const r = attempt(() => derive(c.declaration, c.action, `rp:${c.declaration.id}`));
  // The derive group's refusals carry decision and reason_code only.
  const actual = r instanceof Refusal ? { decision: r.body.decision, reason_code: r.body.reason_code } : r;
  report(`derive/${c.name}`, c.expected, actual);
}

for (const c of V.digests) {
  report(`digests/${c.name}`, c.expected, attempt(() => stateDigest(c.state)));
}

for (const c of V.facts) {
  report(`facts/${c.name}`, c.expected, attempt(() => factsFrom(c.facts, c.ledger, c.inputs)));
}

for (const c of V.sequences) {
  const rp = new RelyingParty(c.budgets);
  c.steps.forEach((st, i) => {
    report(`sequences/${c.name}/step${i + 1}:${st.op}`, st.expected, attempt(() => rp.step(st)));
  });
  report(`sequences/${c.name}/final`, c.final, attempt(() => rp.final()));
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
