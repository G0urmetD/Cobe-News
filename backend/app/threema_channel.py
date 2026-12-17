"""The Threema channels of the notification rules (0.1.61): "threema" – a list of Threema IDs through the Gateway in
end-to-end mode (app/threema.py) – and "threema_bc" – a distribution list or group of Threema Broadcast
(app/threema_broadcast.py). Both fit into the channels' machinery (app/notify.py): rendering (notify.render_threema),
backoff and retry, the delivery log, the dry run, the resend, the test message, at-least-once.

Why a "threema" recipient is verified first: a typo in a Threema ID would send the stories to a stranger, end-to-end
encrypted and out of reach. So an ID gets nothing until it is proven to be the right person:
1. An admin adds the ID (and a label) to the channel.
2. "Code senden": the ID's public key is looked up and a 6-digit one-time code goes to it (valid CODE_TTL, only its hash
   is kept; at most one code per CODE_GAP per recipient and CODES_PER_HOUR per channel – codes cost credits).
3. The person reads the code out (phone, in person) and the admin types it in. Wrong CODE_TRIES times: the code is gone.
   On success the key the code went to is pinned (with the Gateway ID) – every later message goes only to that key.
A changed key (new phone without a backup, or somebody else behind the ID) pauses the recipient ("key_changed"), an ID
Threema no longer knows as well ("unknown_id"), and another Gateway ID pauses them all ("gateway_changed"): each gets
messages again only after a new verification.

Sending: one send_e2e_bulk per message to the verified recipients that do not have it yet. Each recipient keeps hashes
of the last SENT_KEEP messages it got (`sent`): a failure that certainly reached nobody of the rest (rate limit, HTTP,
no credits, no connection) fails the channel – the usual backoff – and its retry sends only to those still missing it.
An answer that is missing or unreadable after the request went out (a read timeout, a broken connection, a 200 without
a message id) may mean the message arrived: those recipients count as reached (logged) – never a second copy. What the
attempt did to each recipient (reached, paused, its error) is written after it (settle) – the sending itself does no
database work.
"""

import asyncio
import hashlib
import hmac
import logging
import secrets
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app import threema
from app import threema_broadcast as bc
from app.crypto import token_hash
from app.models import NotifyChannel, NotifyThreemaRecipient, Setting

log = logging.getLogger("cobe_news.threema_channel")

MAX_RECIPIENTS = 50
LABEL_MAX = 80
CODE_TTL = timedelta(minutes=10)
CODE_TRIES = 5
CODE_GAP = timedelta(seconds=60)
CODES_PER_HOUR = 20  # per channel
SENT_KEEP = 50
HOUR = 3600.0
clock = time.monotonic  # tests move it on
_codes: dict[uuid.UUID, deque[float]] = {}  # channel → the times of its codes within the last hour

CODE_TEXT = {
    "de": "Cobe News: Dein Bestätigungscode für den Kanal „{name}“ ist {code}. Er gilt 10 Minuten. Nenne ihn nur der Person, "
    "die dich in Cobe News einträgt. Wenn du das nicht erwartest, ignoriere diese Nachricht.",
    "en": "Cobe News: your confirmation code for the channel “{name}” is {code}. It is valid for 10 minutes. Tell it only to "
    "the person adding you in Cobe News. If you do not expect this, ignore this message.",
}

# a Gateway error → the channel's error category (notify.NotifyError): what the channels' backoff and the UI know
CATEGORY = {
    "rate_limited": "rate_limited",
    "auth": "auth",
    "no_credits": "no_credits",
    "http": "http",
    "bad_response": "http",
    "timeout": "timeout",
    "connection": "connection",
    "forbidden_target": "forbidden_target",
    "not_configured": "not_configured",
    "too_long": "rejected",
    "refused": "http",
    "key_changed": "key_changed",
    "unknown_id": "unknown_id",
    "invalid_id": "unknown_id",
}
PAUSING = {"key_changed": "key_changed", "unknown_id": "unknown_id", "invalid_id": "unknown_id"}  # the recipient pauses


def reset() -> None:
    _codes.clear()


class ChannelError(Exception):
    """code: limit | exists | invalid_id | code_wait | code_limit | no_code | code_expired | code_wrong | code_exhausted |
    not_configured | key_changed | no_text | <ThreemaError code>"""

    def __init__(self, code: str, status: int = 422) -> None:
        super().__init__(code)
        self.code, self.status = code, status


def mark(key: str) -> str | None:
    """What a recipient keeps of a message it got: a short hash of the message's key (none for a test)."""
    return hashlib.sha256(key.encode()).hexdigest()[:24] if key else None


# ---------------------------------------------------------------- the recipient list (admin)


def status(r: NotifyThreemaRecipient, now: datetime | None = None) -> str:
    """verified | paused | code_sent (a code is waiting) | new"""
    now = now or datetime.now(UTC)
    if r.state in ("verified", "paused"):
        return r.state
    return "code_sent" if r.code_hash and r.code_expires_at and r.code_expires_at > now else "new"


def out(r: NotifyThreemaRecipient) -> dict:
    now = datetime.now(UTC)
    st = status(r, now)
    iso = lambda d: d.isoformat() if d else None  # noqa: E731
    return {
        "id": str(r.id),
        "threema_id": r.threema_id,
        "label": r.label or "",
        "status": st,
        "pause_reason": r.pause_reason if st == "paused" else None,
        # a new code may already be out for a verified or paused recipient (re-verifying)
        "code_expires_at": iso(r.code_expires_at) if r.code_hash and r.code_expires_at and r.code_expires_at > now else None,
        "verified_at": iso(r.verified_at),
        "last_ok_at": iso(r.last_ok_at),
        "last_error": r.last_error,
        "last_error_at": iso(r.last_error_at),
    }


async def recipients(db: AsyncSession, channel_id: uuid.UUID) -> list[NotifyThreemaRecipient]:
    q = select(NotifyThreemaRecipient).where(NotifyThreemaRecipient.channel_id == channel_id).order_by(NotifyThreemaRecipient.created_at, NotifyThreemaRecipient.id)
    return list(await db.scalars(q))


async def counts(db: AsyncSession, channel_ids: list[uuid.UUID] | None = None) -> dict[uuid.UUID, dict[str, int]]:
    """Per channel: how many recipients and how many of them verified / paused (the list view)."""
    q = select(NotifyThreemaRecipient.channel_id, NotifyThreemaRecipient.state, func.count()).group_by(NotifyThreemaRecipient.channel_id, NotifyThreemaRecipient.state)
    if channel_ids is not None:
        q = q.where(NotifyThreemaRecipient.channel_id.in_(channel_ids))
    res: dict[uuid.UUID, dict[str, int]] = {}
    for cid, state, n in await db.execute(q):
        c = res.setdefault(cid, {"total": 0, "verified": 0, "paused": 0})
        c["total"] += n
        if state in ("verified", "paused"):
            c[state] += n
    return res


async def add(db: AsyncSession, ch: NotifyChannel, raw_id: str, label: str) -> NotifyThreemaRecipient:
    """A new, unverified recipient – the caller commits (a parallel add of the same ID: IntegrityError, 409)."""
    tid = threema.person_id(raw_id)
    if tid is None:
        raise ChannelError("invalid_id")  # also a Gateway ID (*…): no person's app
    have = await recipients(db, ch.id)
    if any(r.threema_id == tid for r in have):
        raise ChannelError("exists", 409)
    if len(have) >= MAX_RECIPIENTS:
        raise ChannelError("limit")
    r = NotifyThreemaRecipient(id=uuid.uuid4(), channel_id=ch.id, threema_id=tid, label=" ".join(label.split())[:LABEL_MAX], state="new", code_tries=0, sent=[])
    db.add(r)
    await db.flush()
    return r


def _hash(rid: uuid.UUID, code: str) -> str:
    return token_hash(f"threema-recipient:{rid}:{code}")


def _clear_code(r: NotifyThreemaRecipient) -> None:
    r.code_hash = r.code_key = r.code_expires_at = None
    r.code_tries = 0


def _budget(channel_id: uuid.UUID) -> bool:
    """One code of the channel's hour – False when CODES_PER_HOUR went out already."""
    now = clock()
    q = _codes.setdefault(channel_id, deque())
    while q and now - q[0] >= HOUR:
        q.popleft()
    if len(q) >= CODES_PER_HOUR:
        return False
    q.append(now)
    if len(_codes) > 1000:
        _codes.clear()
    return True


def _unbudget(channel_id: uuid.UUID) -> None:
    """The last code of _budget given back – it certainly did not go out."""
    q = _codes.get(channel_id)
    if q:
        q.pop()


async def send_code(db: AsyncSession, ch: NotifyChannel, r: NotifyThreemaRecipient, lang: str) -> None:
    """A new one-time code to the recipient (a code before ends). Re-verifying a verified or paused recipient leaves it
    as it is until the new code is confirmed. The caller commits."""
    now = datetime.now(UTC)
    if r.code_sent_at is not None and now - r.code_sent_at < CODE_GAP:
        raise ChannelError("code_wait", 429)
    cfg = await threema.config(db)
    try:
        gw = threema.gateway_of(cfg)  # off, incomplete, a key not confirmed yet or an unreadable secret: 409
    except threema.ThreemaError:
        raise ChannelError("not_configured", 409) from None
    try:
        pk = await threema.public_key(gw, r.threema_id, fresh=True)  # the key the code goes to is pinned – not a cached one
    except threema.ThreemaError as exc:
        raise ChannelError(exc.code, 502 if exc.code not in ("unknown_id", "invalid_id") else 422) from None
    if not _budget(ch.id):
        raise ChannelError("code_limit", 429)  # counted only when a code is about to go out
    code = f"{secrets.randbelow(10**6):06d}"
    name = threema.plain(ch.name)[:80]
    res = await threema.send_text(gw, r.threema_id, CODE_TEXT[lang if lang in CODE_TEXT else "de"].format(name=name, code=code), expected_key=pk)
    if gw.credits_zero:
        await remember_zero(db)
    if not res.ok and not res.maybe:
        _unbudget(ch.id)  # certainly not sent (also a failed key lookup): it does not count against the channel's hour
        raise ChannelError(res.error or "http", 422 if res.error in ("unknown_id", "invalid_id") else 502)
    # (a code that may have gone out counts – sending it again would only cost another credit)
    r.code_hash, r.code_key = _hash(r.id, code), pk.hex()
    r.code_expires_at, r.code_sent_at, r.code_tries = now + CODE_TTL, now, 0


async def verify(db: AsyncSession, r: NotifyThreemaRecipient, code: str, user_id: uuid.UUID | None) -> None:
    """The code the person read out. Raises ChannelError – the caller commits in either case (a wrong try counts)."""
    now = datetime.now(UTC)
    if not r.code_hash or not r.code_expires_at:
        raise ChannelError("no_code", 409)
    if r.code_expires_at <= now:
        _clear_code(r)
        raise ChannelError("code_expired")
    digits = "".join(c for c in code if c.isascii() and c.isdigit())[:12]
    if not hmac.compare_digest(_hash(r.id, digits), r.code_hash):
        r.code_tries = (r.code_tries or 0) + 1
        if r.code_tries >= CODE_TRIES:
            _clear_code(r)
            raise ChannelError("code_exhausted")
        raise ChannelError("code_wrong")
    cfg = await threema.config(db)
    try:
        gw = threema.gateway_of(cfg)
        # the key the code went to is still the ID's key – else the code proved nothing about who reads the messages now
        pk = await threema.public_key(gw, r.threema_id, fresh=True)
    except threema.ThreemaError as exc:
        raise ChannelError(exc.code, 409 if exc.code == "not_configured" else 502) from None
    if not hmac.compare_digest(pk.hex(), r.code_key or ""):
        _clear_code(r)
        raise ChannelError("key_changed", 409)
    r.public_key, r.gateway_id, r.state, r.pause_reason = r.code_key, gw.gateway_id, "verified", None
    r.verified_at, r.verified_by, r.last_error, r.last_error_at = now, user_id, None, None
    r.sent = []
    _clear_code(r)


async def gateway_changed(db: AsyncSession) -> int:
    """Another Gateway ID (or none): the people confirmed codes from the old sender, so every verified recipient is
    paused until it is verified again. Codes still waiting came from the old sender too: they end. How many recipients
    paused – the caller records it with the settings change. Not committed."""
    res = await db.execute(
        update(NotifyThreemaRecipient)
        .where(NotifyThreemaRecipient.state.in_(("verified", "paused")), NotifyThreemaRecipient.pause_reason.is_distinct_from("gateway_changed"))
        .values(state="paused", pause_reason="gateway_changed")
        .execution_options(synchronize_session=False)
    )
    await db.execute(
        update(NotifyThreemaRecipient)
        .where(NotifyThreemaRecipient.code_hash.is_not(None))
        .values(code_hash=None, code_key=None, code_expires_at=None, code_tries=0)
        .execution_options(synchronize_session=False)
    )
    return res.rowcount or 0


async def remember_zero(db: AsyncSession) -> None:
    """A send was refused with 402: no credits left – the Gateway's card says so (committed by the caller)."""
    try:
        await threema.remember_credits(db, 0)
    except Exception as exc:  # noqa: BLE001 - the note must not break the sending
        log.warning("threema credits not noted: %s", type(exc).__name__)


def zero_statement():  # noqa: ANN201
    """The same as a statement (the round writes it with the channel's state): credits 0, now."""
    value = {"credits": 0, "credits_at": datetime.now(UTC).isoformat()}
    stmt = pg_insert(Setting).values(key=threema.STATE, value=value)
    return stmt.on_conflict_do_update(index_elements=["key"], set_={"value": Setting.value.op("||")(stmt.excluded.value)})


# ---------------------------------------------------------------- sending (no database work)


@dataclass
class Recipient:
    id: uuid.UUID
    threema_id: str
    key: bytes
    sent: list[str] = field(default_factory=list)


@dataclass
class Outcome:
    recipient: Recipient
    ok: bool
    error: str | None = None  # a ThreemaError code
    mark: str | None = None


async def load(db: AsyncSession, t) -> None:  # noqa: ANN001 - a notify.Target
    """A "threema" channel's Gateway (decrypted, in memory) and its verified recipients – those pinned for the Gateway ID
    set now. The Gateway off or incomplete: NotifyError("not_configured")."""
    from app.notify import NotifyError

    try:
        gw = await threema.gateway(db)
    except threema.ThreemaError as exc:
        raise NotifyError("not_configured", exc.detail or "gateway") from None
    t.gateway = gw
    rows = await recipients(db, t.id)
    t.threema = [
        Recipient(r.id, r.threema_id, bytes.fromhex(r.public_key), [str(x) for x in r.sent or []][-SENT_KEEP:])
        for r in rows
        if r.state == "verified" and r.public_key and threema.HEX_KEY.match(r.public_key) and r.gateway_id == gw.gateway_id
    ]


def _error(code: str, detail: str = "", status: int | None = None, retry_after: float | None = None):  # noqa: ANN202
    from app.notify import NotifyError

    category = CATEGORY.get(code, "http")
    if code == "connection" and detail in ("dns", "tls"):
        category = detail
    return NotifyError(category, detail if detail not in ("dns", "tls") else "", retry_after=retry_after, code=status)


def _record(t, targets: list[Recipient], results: list[threema.SendResult], m: str | None) -> tuple[list[threema.SendResult], int, int]:  # noqa: ANN001
    """Each recipient's outcome on the target (for settle): (the failures worth a retry, reached, of those maybe)."""
    retry: list[threema.SendResult] = []
    reached = maybe = 0
    for r, res in zip(targets, results, strict=True):
        ok = res.ok or res.maybe  # maybe sent: counted as reached – a retry would send a second copy
        t.outcomes.append(Outcome(r, ok, res.error, m))
        if ok:
            reached += 1
            maybe += 0 if res.ok else 1
            if m:  # a later message of the same round must keep this mark (settle writes r.sent as it is now)
                r.sent = [*r.sent, m][-SENT_KEEP:]
        elif res.error not in PAUSING:
            retry.append(res)
    return retry, reached, maybe


async def send(t, text: str, key: str) -> None:  # noqa: ANN001 - a notify.Target
    """One message to the channel's verified recipients that do not have it yet – or NotifyError. Each recipient's
    outcome is kept on the target (t.outcomes) for settle()."""
    from app.notify import NotifyError

    gw = t.gateway
    if gw is None:
        raise NotifyError("not_configured", "gateway")
    if not t.threema:
        raise NotifyError("no_recipients")
    m = mark(key)
    targets = [r for r in t.threema if not (m and m in r.sent)]
    if not targets:
        return  # every recipient got it on an earlier try
    progress: dict[int, threema.SendResult | None] = {}
    try:
        results = await threema.send_bulk(
            gw, [(r.threema_id, text) for r in targets], expected_keys={r.threema_id: r.key for r in targets}, progress=progress, deadline=getattr(t, "deadline", None)
        )
    except asyncio.CancelledError:
        # cut off by the round's deadline: what is certain counts as it is (reached, refused, a changed key pauses); a
        # request that was out may have arrived – its recipients count as reached (as a lost answer does), the retry
        # must not send them a second copy; an item never sent is tried again. settle() writes it.
        cut = [
            progress[i] if progress.get(i) is not None else threema.SendResult(False, None, "timeout", "deadline", maybe=i in progress) for i in range(len(targets))
        ]
        _record(t, targets, cut, m)
        if n := sum(1 for i in progress if progress[i] is None):
            log.warning("threema channel %s: cut off while sending to %d recipient(s) – counted as sent, not sent again", t.id, n)
        raise
    retry, reached, maybe = _record(t, targets, results, m)
    if maybe:
        log.warning("threema channel %s: %d recipient(s) without a confirmed answer (%s) – counted as sent, not sent again", t.id, maybe, next(x.error for x in results if x.maybe))
    if retry:
        first = retry[0]
        wait = 60.0 if all(x.error == "rate_limited" for x in retry) else None
        detail = f"{len(retry)}/{len(targets)}" + (f" {first.detail}" if first.detail else "")
        err = _error(first.error or "http", first.detail, first.status, wait)
        err.detail = detail if err.category not in ("dns", "tls") else f"{len(retry)}/{len(targets)}"
        raise err
    already = len(t.threema) - len(targets)
    if not reached and not already:
        # reached nobody, and no try would change that (every recipient paused now): the channel says so
        raise NotifyError(CATEGORY.get(results[0].error or "", "rejected") if results else "rejected", f"0/{len(targets)}")


async def send_broadcast(t, text: str, lang: str) -> None:  # noqa: ANN001 - a notify.Target
    """One message into the channel's Threema Broadcast list or group – or NotifyError."""
    from app.notify import NotifyError

    if not bc.key_ok(t.token) or t.bc_kind not in bc.KINDS or not bc.uid_ok(t.bc_identity) or not bc.uid_ok(t.bc_target):
        raise NotifyError("not_configured")
    try:
        await bc.send(t.token, t.bc_identity, t.bc_kind, t.bc_target, threema.cut_text(text, bc.TEXT_MAX), lang, use_proxy=t.use_proxy)
    except bc.BroadcastError as exc:
        if exc.maybe:  # written, no readable answer: the list or group may have it – never a second copy to all of them
            log.warning("threema broadcast channel %s: no confirmed answer (%s %s) – counted as sent, not sent again", t.id, exc.code, exc.detail)
            return
        category = {"forbidden": "auth", "not_found": "rejected", "bad_response": "http", "invalid": "not_configured"}.get(exc.code, exc.code)
        if exc.code == "connection" and exc.detail in ("dns", "tls"):
            category = exc.detail
        if category not in ("rate_limited", "auth", "rejected", "http", "timeout", "connection", "dns", "tls", "forbidden_target", "not_configured"):
            category = "connection"
        raise NotifyError(category, exc.detail if exc.detail not in ("dns", "tls") else "", retry_after=exc.retry_after, code=exc.status) from None


def settle(t, now: datetime | None = None) -> list:  # noqa: ANN001 - a notify.Target
    """What an attempt did to each recipient, as statements (written by the caller, in its own short transaction):
    reached – the message's mark kept, the error gone; a changed key or an unknown ID – paused; another error – shown.
    Only the recipient as it was read (verified with that key): an admin's new verification meanwhile wins."""
    now = now or datetime.now(UTC)
    out = []
    for o in getattr(t, "outcomes", None) or []:
        r = o.recipient
        same = (NotifyThreemaRecipient.id == r.id, NotifyThreemaRecipient.state == "verified", NotifyThreemaRecipient.public_key == r.key.hex())
        if o.ok:
            # r.sent already holds this message's mark (send) and those of earlier messages of the same round
            values = {"last_ok_at": now, "last_error": None, "last_error_at": None, "sent": list(r.sent)[-SENT_KEEP:]}
        elif o.error in PAUSING:
            values = {"state": "paused", "pause_reason": PAUSING[o.error], "last_error": o.error, "last_error_at": now}
        else:
            values = {"last_error": (o.error or "http")[:60], "last_error_at": now}
        out.append(update(NotifyThreemaRecipient).where(*same).values(**values).execution_options(synchronize_session=False))
    gw = getattr(t, "gateway", None)
    if gw is not None and gw.credits_zero:
        out.append(zero_statement())
    return out
