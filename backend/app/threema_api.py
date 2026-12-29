"""Threema (0.1.61): the Gateway (admin only – Einstellungen › Kanäle & Regeln › Threema Gateway), the recipients of a
"threema" channel and the picker of a "threema_bc" channel (admin only), and a person's own link (/api/me/threema).

The Gateway's secret and private key (and a Broadcast API key typed into the picker) are taken, checked and stored
encrypted; they are never sent back – the browser sees whether one is stored and the public key (which is no secret:
it is registered with the Gateway ID at Threema). The audit log records each change as "changed", never a value.
Another Gateway ID pauses every channel recipient and ends every personal link: the people confirmed a code from the
old sender.

The private key: Threema keeps the public key of an end-to-end Gateway ID for good – a lost or replaced private key
silences the ID (a new key needs a new Gateway ID). So a key pair generated here is returned exactly once (the admin
keeps a copy; never logged or audited in clear), and replacing a stored key needs `replace` (the UI asks first), is
refused while the Gateway is on with a key "Prüfen" confirmed (threema_key_in_use – switch it off first), and holds
every send (key_replaced) until "Prüfen" ran. "Prüfen" tells three cases apart: the key matches the one registered at
Threema (key_confirmed), it does not (key_mismatch: nothing is sent, nobody could read it) – or Threema does not name the
key of a Gateway ID (key_match null): said so, but it holds nothing – a test message shows whether it fits."""

import time
import uuid
from typing import Literal

from fastapi import APIRouter
from pydantic import ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app import audit, notify, teams, threema, threema_channel, threema_link
from app import settings as settings_store
from app import threema_broadcast as bc
from app.config import get_config
from app.crypto import decrypt_str, encrypt_str
from app.deps import Admin, Db, NoNul, Reader, api_error
from app.models import NotifyChannel, NotifyThreemaRecipient, PersonThreema, Setting

router = APIRouter(prefix="/api/admin/notify", tags=["threema"])
me = APIRouter(prefix="/api/me/threema", tags=["threema"])
TEST_EVERY = 5.0
_last: dict[str, float] = {}


class _M(NoNul):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


def reset() -> None:
    _last.clear()


def _throttle(key: str, every: float = TEST_EVERY) -> None:
    now = time.monotonic()
    if now - _last.get(key, -1e9) < every:
        raise api_error(429, "rate_limited")
    _last[key] = now
    if len(_last) > 1000:
        _last.clear()


# ---------------------------------------------------------------- the Gateway (admin)


async def _gateway_out(db: Db, cfg: dict) -> dict:
    st = await threema.state(db)
    unreadable = threema.unreadable(cfg)
    links = await db.scalar(select(func.count()).select_from(PersonThreema).where(PersonThreema.status == "active")) or 0
    return {
        "enabled": bool(cfg.get("enabled")),
        "ready": threema.ready(cfg) and not unreadable,
        "mode": "basic" if threema.basic(cfg) else "e2e",
        "unreadable": unreadable,  # stored with another SECRET_KEY: secret and private key are entered again
        "complete": threema.complete(cfg),
        "gateway_id": str(cfg.get("gateway_id") or ""),
        "secret_set": bool(cfg.get("secret_enc")),
        "private_key_set": bool(cfg.get("private_key_enc")),
        # not secret: what the admin registers for the Gateway ID at gateway.threema.ch
        "public_key": str(cfg.get("public_key") or ""),
        "key_confirmed": threema.key_confirmed(cfg),  # "Prüfen" saw it match the key registered at Threema
        "key_replaced": bool(cfg.get("key_replaced")),  # replaced, not checked yet: nothing is sent
        "key_mismatch": threema.key_mismatch(cfg),  # "Prüfen" saw another key at Threema: nothing is sent
        "use_proxy": bool(cfg.get("use_proxy", True)),
        "proxy_available": bool(get_config().proxy),
        "credit_warn": threema.credit_warn(cfg),
        "credits": st.get("credits") if isinstance(st.get("credits"), int) else None,
        "credits_at": st.get("credits_at"),
        "credits_low": threema.low(cfg, st),
        "personal_links": int(links),
        "rev": int(cfg.get("rev") or 0),
    }


@router.get("/threema")
async def get_gateway(admin: Admin, db: Db) -> dict:
    return await _gateway_out(db, await threema.config(db))


class GatewayIn(_M):
    enabled: bool = False
    # how the Gateway ID was set up at Threema: "e2e" (Cobe News encrypts) or "basic" (Threema encrypts) – None: as stored
    mode: Literal["e2e", "basic"] | None = None
    gateway_id: str = Field(default="", max_length=16)
    secret: str = Field(default="", max_length=64)  # empty: keep the stored one
    private_key: str = Field(default="", max_length=80)  # empty: keep; 64 hex characters or "private:<hex>"
    replace_key: bool = False  # a typed private key replaces a stored one only with this (the UI asks first)
    use_proxy: bool = True
    credit_warn: int = Field(default=threema.CREDIT_WARN_DEFAULT, ge=0, le=10_000_000)
    rev: int | None = None


async def _after_change(db: Db, before: dict, after: dict) -> dict:
    """Another Gateway ID: the channel recipients pause, the personal links end (both confirmed the old sender). The same
    ID, now end-to-end instead of basic: so do those confirmed without a key – back in basic mode, these recipients are
    confirmed again (a person links an ended ID anew)."""
    old, new = str(before.get("gateway_id") or ""), after["gateway_id"]
    if old and old != new:
        return {"recipients_paused": await threema_channel.gateway_changed(db), "links_ended": await threema_link.end_all(db, "gateway_changed")}
    if threema.basic(before) and not threema.basic(after):
        return {"recipients_paused": await threema_channel.mode_changed(db), "links_ended": await threema_link.end_all(db, "mode_changed", unpinned_only=True)}
    if threema.basic(after) and not threema.basic(before) and (n := await threema_channel.mode_restored(db, new)):
        return {"recipients_resumed": n}
    return {}


@router.put("/threema")
async def put_gateway(body: GatewayIn, admin: Admin, db: Db) -> dict:
    current = await threema.config(db)
    gw = ""
    if body.gateway_id:
        gw = threema.gateway_id_ok(body.gateway_id) or ""
        if not gw:
            raise api_error(422, "threema_gateway_id_invalid")
    old = str(current.get("gateway_id") or "")
    data = {k: current.get(k) for k in ("secret_enc", "private_key_enc", "public_key", "key_confirmed", "key_replaced", "key_mismatch")}
    data["mode"] = body.mode or ("basic" if threema.basic(current) else "e2e")
    data |= {"gateway_id": gw, "use_proxy": body.use_proxy, "credit_warn": body.credit_warn}
    if body.secret:
        if not threema.SECRET.match(body.secret):
            raise api_error(422, "threema_secret_invalid")
        data["secret_enc"] = encrypt_str(body.secret)
    elif current.get("secret_enc") and old and gw != old:
        if gw:
            raise api_error(422, "secret_required")  # the stored secret belongs to the old Gateway ID
        data["secret_enc"] = None  # no ID any more: its secret goes with it
    if body.private_key:
        try:
            priv = threema.parse_private_key(body.private_key)
        except ValueError:
            raise api_error(422, "threema_key_invalid") from None
        pub = threema.public_of(priv).hex()
        if pub == current.get("public_key"):  # the same key typed again changes nothing – but repairs an unreadable one
            if not threema.readable(current.get("private_key_enc")):
                data["private_key_enc"] = encrypt_str(priv.hex())
        else:
            _may_replace(current, body.replace_key)
            data["private_key_enc"], data["public_key"] = encrypt_str(priv.hex()), pub
            data["key_replaced"], data["key_confirmed"] = bool(current.get("private_key_enc")), ""
    data["enabled"] = body.enabled
    if body.enabled and not threema.complete(data):
        raise api_error(422, "threema_incomplete_basic" if threema.basic(data) else "threema_incomplete")
    if changes := audit.diff(current, data, [k for k in data if k not in ("rev", "key_confirmed", "key_replaced", "key_mismatch")]):
        if "mode" in changes:  # its own name in the log ("mode" is already how a backup ran)
            changes["threema_mode"] = changes.pop("mode")
        details: dict = {"changes": changes}
        if extra := await _after_change(db, current, data):
            details |= extra
        audit.record(db, admin, "settings.changed", audit.target("settings", threema.SECTION, threema.SECTION), details)
    out = await settings_store.put_rev(db, threema.SECTION, data, body.rev)
    notify.changed()  # the Threema channels: looked at again with the Gateway as it is now
    return await _gateway_out(db, out)


def _may_replace(current: dict, replace: bool) -> None:
    """A stored private key is replaced only on purpose (`replace`, the UI asks) and never while it is the confirmed
    key of the switched-on Gateway: Threema cannot take a new key for an existing ID – that needs a new Gateway ID."""
    if not current.get("private_key_enc"):
        return
    if threema.key_in_use(current):
        raise api_error(409, "threema_key_in_use")
    if not replace:
        raise api_error(409, "threema_key_exists")


class KeypairIn(_M):
    replace: bool = False
    rev: int | None = None


@router.post("/threema/keypair")
async def gateway_keypair(body: KeypairIn, admin: Admin, db: Db) -> dict:
    """A new key pair made here: the private key is stored encrypted and returned exactly once, in this answer
    (`private_key`, "private:<hex>") – the admin keeps a copy: without it the Gateway ID is lost with this database. The
    public key is shown – the admin registers it for the Gateway ID at Threema. Replacing a stored one: _may_replace."""
    current = await threema.config(db)
    _may_replace(current, body.replace)
    priv, pub = threema.generate_keypair()
    data = {
        **{k: v for k, v in current.items() if k != "rev"},
        "private_key_enc": encrypt_str(priv.hex()),
        "public_key": pub.hex(),
        "key_replaced": bool(current.get("private_key_enc")),
        "key_confirmed": "",
    }
    audit.record(db, admin, "settings.changed", audit.target("settings", threema.SECTION, threema.SECTION), {"changes": audit.diff(current, data, ["private_key_enc", "public_key"]), "generated": True})
    out = await settings_store.put_rev(db, threema.SECTION, data, body.rev)
    notify.changed()
    # the only time the private key leaves the server – not logged, not in the audit log (only "changed")
    return {**(await _gateway_out(db, out)), "private_key": f"private:{priv.hex()}"}


class GatewayTestIn(_M):
    to: str = Field(default="", max_length=16)  # a Threema ID for a test message – empty: only the credentials
    lang: Literal["de", "en"] = "de"


TEST_TEXT = {
    "de": "*Testnachricht von Cobe News*\nDas Threema Gateway {gw} ist richtig eingerichtet.",
    "en": "*Test message from Cobe News*\nThe Threema Gateway {gw} is set up correctly.",
}


@router.post("/threema/test")
async def gateway_test(body: GatewayTestIn, admin: Admin, db: Db) -> dict:
    """The stored Gateway (also while switched off): the credentials and credits, whether the private key belongs to the
    key registered for the Gateway ID – and, with `to`, a test message to that Threema ID (not pinned)."""
    _throttle(f"gateway:{admin.id}")
    to = ""
    if body.to:
        to = threema.valid_id(body.to) or ""
        if not to:
            raise api_error(422, "threema_id_invalid")
    cfg = await threema.config(db)
    try:
        gw = threema.gateway_of(cfg, enabled_only=False)
        result = await threema.check(gw)
    except threema.ThreemaError as exc:
        return {"ok": False, "error": exc.code, "detail": exc.detail}
    await threema.remember_credits(db, result["credits"])
    # the key's state: confirmed (and a replaced key released for sending) only by a match at Threema – noted on the
    # section as it is now, locked (the check took seconds: an admin's save meanwhile stays, with its rev), and only
    # while it still holds the Gateway ID and key that were checked
    await db.get(Setting, threema.SECTION, with_for_update=True, populate_existing=True)
    cur = await threema.config(db)
    same = threema.key_tag(cur) == threema.key_tag(cfg)
    match = result["key_match"]
    new = dict(cur)
    same = same and not gw.basic  # basic mode looked at no key: what is noted about it stays
    if same and match is not None:
        new |= {"key_confirmed": threema.key_tag(cur) if match else "", "key_mismatch": "" if match else threema.key_tag(cur)}
    if same and match is not False:  # only a proven mismatch holds a replaced key – not that Threema does not name the key
        new["key_replaced"] = False
    if any((new.get(k) or "") != (cur.get(k) or "") for k in ("key_confirmed", "key_mismatch", "key_replaced")):
        # no rev counted up: the admin's open form stays valid (nothing of it changed)
        await settings_store.put(db, threema.SECTION, new)
    await db.commit()
    if threema.ready(new) != threema.ready(cur):
        notify.changed()  # the Threema channels: sending again (or held)
    out = {"ok": match is not False, "mode": "basic" if gw.basic else "e2e", "credits": result["credits"], "key_match": match, "sent": None, "key_replaced": bool(new.get("key_replaced"))}
    if match is False:
        return {**out, "error": "key_mismatch", "detail": ""}  # no test message: nobody could read it
    if to:
        res = await threema.send_text(gw, to, TEST_TEXT[body.lang].format(gw=gw.gateway_id))
        out["sent"] = res.ok
        if not res.ok:
            out |= {"ok": False, "error": res.error, "detail": res.detail}
    return out


# ---------------------------------------------------------------- the picker of a Threema Broadcast channel (admin)


class BroadcastLookupIn(_M):
    api_key: str = Field(default="", max_length=256)  # typed – or empty: the stored one of `channel_id`
    channel_id: uuid.UUID | None = None
    identity: str = Field(default="", max_length=32)  # empty: the Broadcast IDs; set: its lists and groups
    use_proxy: bool = True


@router.post("/threema-broadcast/lookup")
async def broadcast_lookup(body: BroadcastLookupIn, admin: Admin, db: Db) -> dict:
    """The Broadcast IDs the key may use – or one ID's distribution lists and groups – for the channel's dropdowns (only
    GET requests at Threema, nothing is sent)."""
    _throttle(f"broadcast:{admin.id}", 1.0)
    key = body.api_key
    if not key and body.channel_id is not None:
        ch = await db.get(NotifyChannel, body.channel_id)
        if ch is None or ch.type != "threema_bc" or not (ch.secrets or {}).get("api_key"):
            raise api_error(422, "api_key_missing")
        try:
            key = decrypt_str(ch.secrets["api_key"])
        except Exception:  # noqa: BLE001 - another master key: typed again
            raise api_error(422, "api_key_missing") from None
    if not bc.key_ok(key):
        raise api_error(422, "api_key_invalid" if key else "api_key_missing")
    try:
        if body.identity:
            if not bc.uid_ok(body.identity):
                raise api_error(422, "bc_identity_invalid")
            return {"ok": True, **(await bc.targets(key, body.identity, use_proxy=body.use_proxy))}
        return {"ok": True, "identities": await bc.identities(key, use_proxy=body.use_proxy)}
    except bc.BroadcastError as exc:
        return {"ok": False, "error": exc.code, "detail": exc.detail}


# ---------------------------------------------------------------- the recipients of a "threema" channel (admin)


async def _threema_channel(db: Db, cid: uuid.UUID) -> NotifyChannel:
    ch = await db.get(NotifyChannel, cid)
    if ch is None or ch.type != "threema":
        raise api_error(404, "not_found")
    return ch


async def _recipient(db: Db, ch: NotifyChannel, rid: uuid.UUID) -> NotifyThreemaRecipient:
    r = await db.get(NotifyThreemaRecipient, rid, with_for_update=True, populate_existing=True)
    if r is None or r.channel_id != ch.id:
        raise api_error(404, "not_found")
    return r


async def _list(db: Db, ch: NotifyChannel) -> dict:
    cfg = await threema.config(db)
    return {
        "gateway_ready": threema.ready(cfg),
        "max": threema_channel.MAX_RECIPIENTS,
        "items": [threema_channel.out(r) for r in await threema_channel.recipients(db, ch.id)],
    }


@router.get("/channels/{cid}/threema")
async def recipients(cid: uuid.UUID, admin: Admin, db: Db) -> dict:
    return await _list(db, await _threema_channel(db, cid))


class RecipientIn(_M):
    threema_id: str = Field(min_length=1, max_length=16)
    label: str = Field(default="", max_length=threema_channel.LABEL_MAX, pattern=r"^[^\x00-\x1f\x7f  ]*$")


def _target(ch: NotifyChannel) -> audit.Target:
    return audit.target("channel", ch.id, ch.name)


@router.post("/channels/{cid}/threema")
async def add_recipient(cid: uuid.UUID, body: RecipientIn, admin: Admin, db: Db) -> dict:
    ch = await _threema_channel(db, cid)
    try:
        r = await threema_channel.add(db, ch, body.threema_id, body.label)
        audit.record(db, admin, "channel.changed", _target(ch), {"type": ch.type, "recipient_added": r.threema_id})
        await db.commit()
    except threema_channel.ChannelError as exc:
        await db.rollback()
        raise api_error(exc.status, f"threema_{exc.code}") from None
    except IntegrityError:
        await db.rollback()
        raise api_error(409, "threema_exists") from None
    notify.changed()
    return await _list(db, ch)


class RecipientsIn(_M):
    items: list[RecipientIn] = Field(min_length=1, max_length=200)


@router.post("/channels/{cid}/threema/bulk")
async def add_recipients(cid: uuid.UUID, body: RecipientsIn, admin: Admin, db: Db) -> dict:
    """Several recipients at once (a pasted list): the channel's list, how many are new and which were there already.
    All unverified – each still confirms its own code."""
    ch = await _threema_channel(db, cid)
    try:
        new, skipped = await threema_channel.add_many(db, ch, [(x.threema_id, x.label) for x in body.items])
        if new:
            audit.record(db, admin, "channel.changed", _target(ch), {"type": ch.type, "recipients_added": [r.threema_id for r in new]})
        n = len(new)
        await db.commit()
    except threema_channel.ChannelError as exc:
        await db.rollback()
        raise api_error(exc.status, f"threema_{exc.code}") from None
    except IntegrityError:  # another admin added one of them a moment ago
        await db.rollback()
        raise api_error(409, "stale") from None
    notify.changed()
    return {**(await _list(db, ch)), "added": n, "skipped": skipped}


@router.delete("/channels/{cid}/threema/{rid}")
async def remove_recipient(cid: uuid.UUID, rid: uuid.UUID, admin: Admin, db: Db) -> dict:
    ch = await _threema_channel(db, cid)
    r = await _recipient(db, ch, rid)
    audit.record(db, admin, "channel.changed", _target(ch), {"type": ch.type, "recipient_removed": r.threema_id})
    await db.delete(r)
    await db.commit()
    notify.changed()
    return await _list(db, ch)


class CodeIn(_M):
    lang: Literal["de", "en"] = "de"


@router.post("/channels/{cid}/threema/{rid}/code")
async def recipient_code(cid: uuid.UUID, rid: uuid.UUID, admin: Admin, db: Db, body: CodeIn | None = None) -> dict:
    """A one-time code to the recipient's Threema ID (rate-limited: one a minute per recipient, a few an hour per channel)."""
    ch = await _threema_channel(db, cid)
    r = await _recipient(db, ch, rid)
    try:
        await threema_channel.send_code(db, ch, r, (body or CodeIn()).lang)
    except threema_channel.ChannelError as exc:
        await db.commit()  # a 402 noted (credits 0) stays; the recipient is unchanged
        raise api_error(exc.status, f"threema_{exc.code}") from None
    await db.commit()
    return await _list(db, ch)


@router.post("/channels/{cid}/threema/{rid}/resume")
async def recipient_resume(cid: uuid.UUID, rid: uuid.UUID, admin: Admin, db: Db) -> dict:
    """A recipient paused because the sending to it kept failing: messages again, without a new code."""
    ch = await _threema_channel(db, cid)
    r = await _recipient(db, ch, rid)
    try:
        await threema_channel.resume(db, r)
    except threema_channel.ChannelError as exc:
        await db.rollback()
        raise api_error(exc.status, f"threema_{exc.code}") from None
    audit.record(db, admin, "channel.changed", _target(ch), {"type": ch.type, "recipient_resumed": r.threema_id})
    await db.commit()
    notify.changed()
    return await _list(db, ch)


class VerifyIn(_M):
    code: str = Field(min_length=1, max_length=20)


@router.post("/channels/{cid}/threema/{rid}/verify")
async def recipient_verify(cid: uuid.UUID, rid: uuid.UUID, body: VerifyIn, admin: Admin, db: Db) -> dict:
    ch = await _threema_channel(db, cid)
    r = await _recipient(db, ch, rid)
    try:
        await threema_channel.verify(db, r, body.code, admin.id)
    except threema_channel.ChannelError as exc:
        await db.commit()  # a wrong try counts
        raise api_error(exc.status, f"threema_{exc.code}") from None
    audit.record(db, admin, "channel.changed", _target(ch), {"type": ch.type, "recipient_verified": r.threema_id})
    await db.commit()
    notify.changed()
    return await _list(db, ch)


# ---------------------------------------------------------------- a person's own link (/api/me/threema)


async def _usable(db: Db) -> str | None:
    """None – or why the way is not there: Teams off, the admin does not allow it, or the Gateway is not set up / off."""
    conf = await teams.config(db)
    if not conf.get("enabled"):
        return "teams_off"
    if not conf.get("personal_threema"):
        return "way_off"
    if not threema.ready(await threema.config(db)):
        return "not_set_up"
    return None


async def _me_out(db: Db, user) -> dict:  # noqa: ANN001
    why = await _usable(db)
    # `sender`: the Gateway ID the messages come from (no secret – the app shows it): an app that blocks unknown senders
    # drops them silently (Threema still answers "sent") – the person saves this ID as a contact
    cfg = await threema.config(db)
    sender = threema.gateway_id_ok(cfg.get("gateway_id") or "") if why is None else None
    # `e2e`: whether Cobe News encrypts itself – in basic mode Threema does and can read the text: the page says so
    return {"available": why is None, "reason": why, "sender": sender, "e2e": not threema.basic(cfg), **threema_link.out(await threema_link.link_of(db, user.id))}


@me.get("")
async def my_link(user: Reader, db: Db) -> dict:
    return await _me_out(db, user)


class LinkIn(_M):
    threema_id: str = Field(min_length=1, max_length=16)
    lang: Literal["de", "en"] = "de"


@me.post("/link")
async def link_start(body: LinkIn, user: Reader, db: Db) -> dict:
    """Send a one-time code to the Threema ID the person names (rate-limited per person and per ID)."""
    why = await _usable(db)
    if why is not None:
        raise api_error(409, why)
    try:
        await threema_link.start(db, user.id, body.lang, body.threema_id)
    except threema_link.LinkError as exc:
        await db.rollback()  # nothing is kept when the code could not be sent
        if exc.code == "threema_no_credits":
            await threema_channel.remember_zero(db)  # the Gateway's card says it, and the credits are asked again soon
            await db.commit()
        raise api_error(exc.status, exc.code) from None
    except IntegrityError:  # a parallel start or link of the same person – the other one wins
        await db.rollback()
        raise api_error(409, "stale") from None
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise api_error(409, "stale") from None
    return await _me_out(db, user)


class ConfirmIn(_M):
    code: str = Field(min_length=1, max_length=20)


@me.post("/confirm")
async def link_confirm(body: ConfirmIn, user: Reader, db: Db) -> dict:
    why = await _usable(db)
    if why is not None:
        raise api_error(409, why)
    try:
        await threema_link.confirm(db, user.id, body.code)
    except threema_link.LinkError as exc:
        await db.commit()  # a wrong try counts
        raise api_error(exc.status, exc.code) from None
    try:
        await db.commit()
    except IntegrityError:  # the same ID confirmed by somebody else a moment ago
        await db.rollback()
        raise api_error(409, "threema_id_taken") from None
    return await _me_out(db, user)


@me.delete("")
async def link_remove(user: Reader, db: Db) -> dict:
    """Trennen: the link goes and the Threema way is off (Vendor News and security stories)."""
    await threema_link.unlink(db, user.id)
    await db.commit()
    return await _me_out(db, user)


class MeTestIn(_M):
    lang: Literal["de", "en"] = "de"


@me.post("/test")
async def link_test(user: Reader, db: Db, body: MeTestIn | None = None) -> dict:
    why = await _usable(db)
    if why is not None:
        raise api_error(409, why)
    _throttle(f"me:{user.id}", 10.0)
    err = await threema_link.send_test(db, user.id, (body or MeTestIn()).lang)
    if err is not None and err.category == "not_configured":
        raise api_error(409, "not_configured")
    if err is not None:
        # status 400: the ID or the Gateway's mode – "refused" as a category means no connection
        return {"ok": False, "error": err.category, "detail": err.detail, "status": err.code}
    return {"ok": True}

