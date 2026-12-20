"""The personal way "threema" (0.1.61): a person links their own Threema ID and gets the Vendor News of their products,
their watched CVEs (app/personal.py) and their own security stories (app/personal_news.py) there – through the
organisation's Threema Gateway (app/threema.py), end-to-end encrypted.

Linking needs no inbound connection to Cobe News – the code goes out:
1. The person enters their Threema ID. Cobe News checks it exists (/pubkeys) and can receive text (/capabilities), and
   sends it a one-time code (8 digits, valid CODE_TTL, only its keyed hash stored) – encrypted to the key just looked up.
   Budgets: LINKS_PER_USER codes per person and hour (counted before anything is looked up: no flood, no probing of
   which IDs exist) and LINKS_PER_ID codes to one Threema ID and hour, whoever asks (counted right before the code goes
   out – else anybody could block a colleague's ID). Nobody can flood a stranger's Threema through Cobe News.
2. The person types the code in: whoever holds the private key of that ID read it – the link is active and that public
   key is pinned. A wrong code counts; after CODE_TRIES the code is used up. One active link per Threema ID (a unique
   index – two people confirming the same ID at once: the second gets 409).
3. A later key change (new phone without a backup, a re-created ID) stops the sending ("key_changed": nothing is
   encrypted to a key nobody confirmed) and ends the link; an ID Threema no longer knows ends it too; another Gateway ID
   ends every link (the people confirmed a code from the old sender). The person sees why and links again.
In the Gateway's basic mode (0.1.62) Threema encrypts: the code confirms the ID the same way, but no key is looked up or
pinned (`public_key` ""); switching the Gateway to end-to-end mode ends such a link ("mode_changed").
"Trennen" removes the link and switches the Threema way off. A deleted account takes its link along (foreign key).
"""

import hmac
import logging
import secrets
import time
import uuid
from collections import deque
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, true, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app import threema
from app.crypto import token_hash
from app.models import PersonNews, PersonNotify, PersonThreema

log = logging.getLogger("cobe_news.threema_link")

CODE_TTL = timedelta(minutes=10)
CODE_TRIES = 5
LINKS_PER_USER = (5, 3600.0)  # codes per person and hour
LINKS_PER_ID = (3, 3600.0)  # codes to one Threema ID and hour – whoever asks
clock = time.monotonic  # tests move it on
_asked: dict[str, deque[float]] = {}

CODE_TEXT = {
    "de": "Dein Bestätigungscode für Cobe News: {code}\nGültig 10 Minuten. Nicht angefordert? Einfach ignorieren.",
    "en": "Your confirmation code for Cobe News: {code}\nValid for 10 minutes. Did not ask for it? Just ignore it.",
}
TEST_TEXT = {
    "de": "*Testnachricht von Cobe News*\nDein Threema ist richtig verbunden – hier kommen die Benachrichtigungen, die du für Threema einschaltest.",
    "en": "*Test message from Cobe News*\nYour Threema is connected – the notifications you switch on for Threema arrive here.",
}


def reset() -> None:
    _asked.clear()


class LinkError(Exception):
    """A link refused: `code` is the API's error code, `status` its HTTP status."""

    def __init__(self, code: str, status: int = 422):
        super().__init__(code)
        self.code, self.status = code, status


def _under(name: str, limit: tuple[int, float]) -> bool:
    now = clock()
    q = _asked.setdefault(name, deque())
    while q and now - q[0] >= limit[1]:
        q.popleft()
    if len(q) >= limit[0]:
        return False
    q.append(now)
    if len(_asked) > 10_000:
        _asked.clear()
    return True


def _give_back(name: str) -> None:
    """The last request counted by _under given back – it certainly did not go out."""
    q = _asked.get(name)
    if q:
        q.pop()


def _hash(user_id: uuid.UUID, code: str) -> str:
    return token_hash(f"threema-link:{user_id}:{code}")


def _digits(code: str) -> str:
    return "".join(c for c in code if c.isascii() and c.isdigit())[:16]


def _gateway_error(code: str) -> LinkError:
    if code == "unknown_id":
        return LinkError("threema_id_unknown")
    if code == "invalid_id":
        return LinkError("threema_id_invalid")
    if code == "not_configured":
        return LinkError("way_off", 409)
    if code == "refused":  # the Gateway refused to send (e.g. its ID not in end-to-end mode) – not the person's ID
        return LinkError("threema_refused", 502)
    if code == "no_credits":  # the caller notes it (the Gateway's card shows 0) – trying again would not help
        return LinkError("threema_no_credits", 502)
    return LinkError("threema_unreachable", 502)


async def link_of(db: AsyncSession, user_id: uuid.UUID, *, lock: bool = False) -> PersonThreema | None:
    q = select(PersonThreema).where(PersonThreema.user_id == user_id).execution_options(populate_existing=True)
    return await db.scalar(q.with_for_update() if lock else q)


def state(p: PersonThreema | None, now: datetime | None = None) -> str:
    """none | waiting (a code is out) | expired | active | ended"""
    now = now or datetime.now(UTC)
    if p is None:
        return "none"
    if p.status == "waiting":
        return "waiting" if p.code_expires_at and p.code_expires_at > now else "expired"
    return p.status


def out(p: PersonThreema | None) -> dict:
    st = state(p)
    return {
        "state": st,
        "threema_id": p.threema_id if p is not None and st != "none" else None,
        "code_expires_at": p.code_expires_at.isoformat() if p is not None and st == "waiting" and p.code_expires_at else None,
        "linked_at": p.linked_at.isoformat() if p is not None and st == "active" and p.linked_at else None,
        "ended_reason": p.ended_reason if p is not None and st == "ended" else None,
    }


def active(p: PersonThreema | None, cfg: dict) -> bool:
    """The link a message may go to: active, linked through the Gateway ID set now (`cfg`: the Gateway's settings) and, in
    end-to-end mode, its key pinned."""
    return p is not None and p.status == "active" and _fits(p, cfg)


def _fits(p: PersonThreema, cfg: dict) -> bool:
    gw = threema.gateway_id_ok(cfg.get("gateway_id") or "")
    return gw is not None and p.gateway_id == gw and p.public_key is not None and (threema.basic(cfg) or bool(threema.HEX_KEY.match(p.public_key)))


async def start(db: AsyncSession, user_id: uuid.UUID, lang: str, raw_id: str) -> PersonThreema:
    """Check the ID, pin its key, send it a one-time code (only the hash is kept). The caller commits – nothing is kept
    when the code could not be sent (LinkError: the caller rolls back)."""
    tid = threema.person_id(raw_id)
    if tid is None:  # also a Gateway ID (*…): no person's app
        raise LinkError("threema_id_invalid")
    if not _under(f"u:{user_id}", LINKS_PER_USER):
        raise LinkError("too_many_requests", 429)
    taken = await db.scalar(select(PersonThreema.user_id).where(PersonThreema.threema_id == tid, PersonThreema.status == "active", PersonThreema.user_id != user_id))
    if taken:
        raise LinkError("threema_id_taken", 409)
    try:
        gw = await threema.gateway(db)
        # basic mode: Threema holds the keys – nothing to look up, the code shows whether the ID is right
        pub = b"" if gw.basic else await threema.public_key(gw, tid, fresh=True)
        caps = {"text"} if gw.basic else await threema.capabilities(gw, tid)
    except threema.ThreemaError as exc:
        raise _gateway_error(exc.code) from None
    if "text" not in caps:
        raise LinkError("threema_no_text")
    if not _under(f"id:{tid}", LINKS_PER_ID):
        raise LinkError("too_many_requests", 429)
    code = f"{secrets.randbelow(10**8):08d}"
    now = datetime.now(UTC)
    # the row exists before it is locked: two first starts at once wait for each other instead of failing on the key
    await db.execute(pg_insert(PersonThreema).values(user_id=user_id, threema_id=tid, status="waiting").on_conflict_do_nothing(index_elements=["user_id"]))
    p = await link_of(db, user_id, lock=True)
    if p is None:  # deleted by "Trennen" in between
        raise LinkError("stale", 409)
    p.threema_id, p.status, p.ended_reason, p.public_key, p.gateway_id = tid, "waiting", None, pub.hex(), gw.gateway_id
    p.code_hash, p.code_expires_at, p.code_sent_at, p.code_tries = _hash(user_id, code), now + CODE_TTL, now, 0
    p.linked_at, p.updated_at = None, now
    await db.flush()
    res = await threema.send_text(gw, tid, CODE_TEXT[lang if lang in CODE_TEXT else "de"].format(code=f"{code[:4]} {code[4:]}"), expected_key=pub)
    if not res.ok and not res.maybe:  # a code that may have arrived counts – the person can still ask for a new one
        _give_back(f"id:{tid}")  # certainly not sent (also a failed key lookup): not one of the ID's codes of the hour
        raise _gateway_error(res.error or "http")
    return p


async def confirm(db: AsyncSession, user_id: uuid.UUID, code: str) -> PersonThreema:
    """The code from the Threema message: the link is active, the key pinned at the start stays pinned. A wrong code
    counts (the caller commits also when this raises code_wrong / code_expired); the IntegrityError of a second active
    link of the same ID comes with the caller's commit."""
    p = await link_of(db, user_id, lock=True)
    if p is None or state(p) != "waiting" or not p.code_hash:
        raise LinkError("nothing_to_confirm", 409)
    cfg = await threema.config(db)
    if not threema.ready(cfg) or not _fits(p, cfg):
        raise LinkError("nothing_to_confirm", 409)  # the Gateway was switched off, its ID or mode changed meanwhile
    if not hmac.compare_digest(_hash(user_id, _digits(code)), p.code_hash):
        p.code_tries = (p.code_tries or 0) + 1
        if p.code_tries >= CODE_TRIES:
            p.code_hash, p.code_expires_at = None, datetime.now(UTC)
            raise LinkError("threema_code_expired")
        raise LinkError("threema_code_wrong")
    taken = await db.scalar(select(PersonThreema.user_id).where(PersonThreema.threema_id == p.threema_id, PersonThreema.status == "active", PersonThreema.user_id != user_id))
    if taken:
        raise LinkError("threema_id_taken", 409)
    now = datetime.now(UTC)
    p.status, p.linked_at, p.updated_at, p.ended_reason = "active", now, now, None
    p.code_hash = p.code_expires_at = None
    p.code_tries = 0
    # a new link: an old error and pause of the way do not count
    await db.execute(update(PersonNotify).where(PersonNotify.user_id == user_id).values(state_threema={}).execution_options(synchronize_session=False))
    await db.execute(update(PersonNews).where(PersonNews.user_id == user_id).values(state_threema={}, threema_next_at=None).execution_options(synchronize_session=False))
    return p


async def unlink(db: AsyncSession, user_id: uuid.UUID) -> None:
    """"Trennen": the link goes, the Threema way is off (Vendor News and security stories). Not committed."""
    p = await link_of(db, user_id, lock=True)
    if p is not None:
        await db.delete(p)
    await db.execute(update(PersonNotify).where(PersonNotify.user_id == user_id).values(threema_on=False, state_threema={}).execution_options(synchronize_session=False))
    await db.execute(update(PersonNews).where(PersonNews.user_id == user_id).values(threema_on=False, state_threema={}).execution_options(synchronize_session=False))


async def end_all(db: AsyncSession, reason: str, *, unpinned_only: bool = False) -> int:
    """Another Gateway ID (or none): every link and waiting code ends – the people confirmed messages from the old
    sender. `unpinned_only` (the Gateway now sends end-to-end): only those confirmed in basic mode, without a key. How
    many. Not committed."""
    res = await db.execute(
        update(PersonThreema)
        .where(PersonThreema.status.in_(("waiting", "active")), PersonThreema.public_key == "" if unpinned_only else true())
        .values(status="ended", ended_reason=reason, code_hash=None, code_expires_at=None, updated_at=datetime.now(UTC))
        .execution_options(synchronize_session=False)
    )
    return res.rowcount or 0


def ended(rows: list[tuple[uuid.UUID, str, str]]) -> list:
    """Statements ending these links after a send: (person, the key the message was for, why – key_changed |
    unknown_id). Only the link as it was used: one linked anew meanwhile stays."""
    now = datetime.now(UTC)
    return [
        update(PersonThreema)
        .where(PersonThreema.user_id == uid, PersonThreema.status == "active", PersonThreema.public_key == key)
        .values(status="ended", ended_reason=why, updated_at=now)
        .execution_options(synchronize_session=False)
        for uid, key, why in rows
    ]


ENDING = {"key_changed": "key_changed", "unknown_id": "unknown_id", "invalid_id": "unknown_id"}


async def send(gw: threema.Gateway, threema_id: str, key_hex: str, text: str):  # noqa: ANN201 - notify.NotifyError | None
    """One message to a person's linked ID, in end-to-end mode encrypted only to the pinned key – None when it went out, else the
    notify.NotifyError (its category decides about a retry: personal.RETRY)."""
    from app import notify, threema_channel

    res = await threema.send_text(gw, threema_id, text, expected_key=bytes.fromhex(key_hex))
    if res.ok:
        return None
    code = res.error or "http"
    if res.maybe:
        # written, no readable answer (200 without an id, a read timeout …): it may have arrived – counted as sent, as
        # the channels do. Never again, and never a failure that holds back the person's next messages.
        log.warning("threema personal: no confirmed answer (%s %s) – counted as sent, not sent again", code, res.detail)
        return None
    if code in ("timeout", "connection", "proxy") and res.detail not in ("dns", "tls"):
        # no connection made, the request not written: certainly not sent – "refused" is tried again (personal.RETRY)
        return notify.NotifyError("refused", f"{code} {res.detail}".strip())
    return threema_channel._error(code, res.detail, res.status, 60.0 if code == "rate_limited" else None)


async def send_test(db: AsyncSession, user_id: uuid.UUID, lang: str):  # noqa: ANN201 - notify.NotifyError | None
    """A test message to the own linked ID – marks nothing. A changed key or an unknown ID ends the link."""
    from app import notify

    cfg = await threema.config(db)
    p = await link_of(db, user_id)
    if not threema.ready(cfg) or not active(p, cfg):
        return notify.NotifyError("no_threema")
    try:
        gw = threema.gateway_of(cfg)
    except threema.ThreemaError:  # an unreadable secret (another master key): the admin enters it again
        return notify.NotifyError("not_configured")
    tid, key = p.threema_id, p.public_key  # type: ignore[union-attr]
    from app import db as dbm

    await dbm.release(db)
    err = await send(gw, tid, key or "", TEST_TEXT[lang if lang in TEST_TEXT else "de"])
    if err is not None and err.category in ENDING:
        for st in ended([(user_id, key or "", ENDING[err.category])]):
            await db.execute(st)
    if gw.credits_zero:
        from app import threema_channel

        await threema_channel.remember_zero(db)
    await db.commit()
    return err
