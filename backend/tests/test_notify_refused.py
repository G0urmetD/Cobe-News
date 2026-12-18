"""A message that does not reach everybody, or that the service refuses: recipients the mail server turns down (named on
the channel and in the delivery log, the others never get it twice), one refused message next to a channel that works
(goes on, tried on its own, a summary halved, given up in the end – and sent by hand after that), an answer that only
means the channel itself, Retry-After as a date and with a 503, a 200 whose body breaks off, and what can be saved but
not sent to; a proxy that does not let the request through. Mail through a local fake SMTP server, HTTP against a
MockTransport or a local proxy."""

import asyncio
import json
import socket
import uuid
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from types import SimpleNamespace

import httpx
import pytest
from aiosmtpd.controller import Controller
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import select, update
from test_threema_egress import _proxy, only_proxy  # noqa: F401 - fixture
from test_notify import HOOK, SLACK, Hooks, _channel, _channels, _code, _dispatch, _rule, _source, _stories, _unpause
from test_push import FCM, Browser

from app import db, netaddr, notify, webpush
from app.config import get_config
from app.models import DeliveryLog, NewsItem, NotifyChannel, NotifyDelivery


@pytest.fixture
def hooks(monkeypatch):
    h = Hooks()
    monkeypatch.setattr(notify, "transport", httpx.MockTransport(h.handler))
    return h


class Picky:
    """A mail server that takes everyone but left@corp.example (550) and no mail with "evil-domain" in it (554)."""

    def __init__(self):
        self.got: list[list[str]] = []

    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):  # noqa: ANN001, ANN201, N802
        if address.startswith("left"):
            return f"550 5.1.1 <{address}>: no such user here"
        envelope.rcpt_tos.append(address)
        return "250 OK"

    async def handle_DATA(self, server, session, envelope):  # noqa: ANN001, ANN201, N802
        if b"evil-domain" in envelope.content:
            return "554 5.7.1 message content rejected"
        self.got.append(list(envelope.rcpt_tos))
        return "250 OK"


@pytest.fixture
def mailbox(monkeypatch):
    real = netaddr.never
    monkeypatch.setattr(netaddr, "never", lambda a: str(a) != "127.0.0.1" and real(a))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    h = Picky()
    c = Controller(h, hostname="127.0.0.1", port=port)
    c.start()
    h.port = port
    yield h
    c.stop()


async def _smtp(c, port: int, **kw) -> dict:  # noqa: ANN001, ANN003
    cfg = {"host": "127.0.0.1", "port": port, "encryption": "none", "from_addr": "news@corp.example", "from_name": "Cobe News", "password": "", "username": ""} | kw
    r = await c.put("/api/admin/notify/smtp", json=cfg)
    assert r.status_code == 200, r.text
    return r.json()


async def _log(**where) -> list[DeliveryLog]:  # noqa: ANN003
    async with db.session() as s:
        return list(await s.scalars(select(DeliveryLog).filter_by(**where).order_by(DeliveryLog.at, DeliveryLog.id)))


async def _older(item: NewsItem, minutes: int = 30) -> None:
    async with db.session() as s:
        await s.execute(update(NewsItem).where(NewsItem.id == item.id).values(published_at=datetime.now(UTC) - timedelta(minutes=minutes)))
        await s.commit()


# ---------------------------------------------------------------- recipients the mail server refuses


async def test_a_refused_recipient_is_named_and_the_others_get_it_once(admin_client, mailbox):
    await _smtp(admin_client, mailbox.port)
    src = await _source()
    ch = await _channel(admin_client, name="Mail", type="email", recipients=["soc@corp.example", "left@corp.example"])
    assert ch["refused"] == [] and ch["partly"] is False
    await _rule(admin_client, "Kritisch", [ch["id"]], severities=["critical"])
    await _stories(src, "critical")
    assert await _dispatch() == {"Mail": 1}
    c = (await _channels(admin_client))["Mail"]
    (who,) = c["refused"]
    assert who["address"] == "left@corp.example" and who["code"] == 550 and "no such user here" in who["answer"]
    assert (c["last_error"], c["failures"], c["next_try_at"]) == (None, 0, None)  # sent: no pause, no second attempt
    (row,) = (await admin_client.get("/api/admin/notify/log")).json()["deliveries"]
    assert (row["ok"], row["outcome"], row["can_resend"]) == (True, "partial", False) and row["refused"] == [who]
    assert [x["id"] for x in (await admin_client.get("/api/admin/notify/log", params={"outcome": "partial"})).json()["deliveries"]] == [row["id"]]
    await _unpause()
    assert await _dispatch() == {} and mailbox.got == [["soc@corp.example"]]
    # the test message says so as well; the address taken out: nothing left to say
    notify_test = f"/api/admin/notify/channels/{ch['id']}/test"
    r = (await admin_client.post(notify_test, json={"lang": "de"})).json()
    assert r["ok"] is True and [x["address"] for x in r["refused"]] == ["left@corp.example"]
    r = await admin_client.put(f"/api/admin/notify/channels/{ch['id']}", json={"name": "Mail", "type": "email", "recipients": ["soc@corp.example"]})
    assert r.json()["refused"] == []


async def test_all_recipients_refused_is_a_failure_that_names_them(admin_client, mailbox):
    await _smtp(admin_client, mailbox.port)
    src = await _source()
    ch = await _channel(admin_client, name="Mail", type="email", recipients=["left@corp.example", "left2@corp.example"])
    await _rule(admin_client, "Kritisch", [ch["id"]], severities=["critical"])
    await _stories(src, "critical")
    assert await _dispatch() == {}
    c = (await _channels(admin_client))["Mail"]
    assert c["last_error"] == "rejected" and c["failures"] == 1 and [x["address"] for x in c["refused"]] == ["left@corp.example", "left2@corp.example"]
    (row,) = await _log(kind="rule")
    assert (row.ok, row.outcome, row.code) == (False, "smtp", 550) and len(row.refused) == 2


async def test_a_mail_the_server_refuses_is_not_called_a_lost_connection(admin_client, mailbox):
    await _smtp(admin_client, mailbox.port)
    src = await _source()
    ch = await _channel(admin_client, name="Mail", type="email", recipients=["soc@corp.example"])
    await _rule(admin_client, "Kritisch", [ch["id"]], severities=["critical"])
    await _stories(src, "critical", title="Campaign uses evil-domain")
    await _dispatch()
    (row,) = await _log(kind="rule")
    assert (row.error, row.code, row.scope) == ("rejected", 554, "maybe")


async def test_an_address_that_cannot_be_sent_to_is_refused_when_saved(admin_client):
    for bad in ("isb(team)@corp.example", 'a"b@corp.example', f"{'x' * 65}@corp.example"):
        r = await admin_client.post("/api/admin/notify/channels", json={"name": "Mail", "type": "email", "recipients": ["soc@corp.example", bad]})
        assert r.status_code == 422, bad
        assert not notify.mail_ok(bad)


async def test_a_header_value_no_header_can_carry_is_refused_when_saved(admin_client, hooks):
    body = {"name": "n8n", "type": "webhook", "url": HOOK, "header_name": "X-Key", "header_value": "schlüssel"}
    r = await admin_client.post("/api/admin/notify/channels", json=body)
    assert r.status_code == 422 and _code(r) == "header_value_invalid"
    # one stored before that check: says what is wrong instead of "no connection"
    ch = await _channel(admin_client, **body | {"header_value": "key"})
    from app.crypto import encrypt_str

    async with db.session() as s:
        c = await s.get(NotifyChannel, uuid.UUID(ch["id"]))
        c.secrets = {**c.secrets, "header_value": encrypt_str("schlüssel")}
        await s.commit()
    r = (await admin_client.post(f"/api/admin/notify/channels/{ch['id']}/test", json={"lang": "de"})).json()
    assert r == {"ok": False, "error": "not_configured", "detail": "header_value"} and not hooks.calls


async def test_a_mail_server_saved_while_the_old_one_fails_starts_afresh(admin_client, monkeypatch):
    await _smtp(admin_client, 2525)
    src = await _source()
    ch = await _channel(admin_client, name="Mail", type="email", recipients=["soc@corp.example"])
    await _rule(admin_client, "Kritisch", [ch["id"]], severities=["critical"])
    await _stories(src, "critical")

    async def failing(cfg, *_a, **_k):  # noqa: ANN001, ANN002, ANN003
        rev = (await admin_client.get("/api/admin/notify/smtp")).json()["rev"]
        await _smtp(admin_client, 2526, rev=rev)  # the admin saves the right one while the old one hangs
        raise notify.NotifyError("timeout")

    monkeypatch.setattr(notify, "send_mail", failing)
    await _dispatch()
    c = (await _channels(admin_client))["Mail"]
    assert (c["last_error"], c["next_try_at"], c["failures"]) == (None, None, 0)


# ---------------------------------------------------------------- one message the service refuses


class Filter:
    """A Slack that refuses (400) every message with one of `bad` in it."""

    def __init__(self, *bad: str):
        self.bad, self.got, self.asked = set(bad), [], []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        text = req.content.decode()
        self.asked.append(text)
        if any(x in text for x in self.bad):
            return httpx.Response(400, text="invalid_blocks")
        self.got.append(text)
        return httpx.Response(200, text="ok")


async def _slack(c, monkeypatch, service) -> dict:  # noqa: ANN001
    monkeypatch.setattr(notify, "transport", httpx.MockTransport(service))
    ch = await _channel(c, name="Slack", type="slack", url=SLACK)
    await _rule(c, "Alles", [ch["id"]], severities=[])
    return ch


async def test_one_refused_story_does_not_hold_back_the_next(admin_client, monkeypatch):
    service = Filter("Poison")
    src = await _source()
    ch = await _slack(admin_client, monkeypatch, service)
    (bad,) = await _stories(src, "high", title="Poison")
    await _older(bad)
    await _stories(src, "critical", title="Patch now")
    assert await _dispatch() == {"Slack": 1}
    c = (await _channels(admin_client))["Slack"]
    assert c["partly"] is True and c["last_error"] == "http: HTTP 400" and c["failures"] == 1 and c["next_try_at"]
    # the channel is not paused: what arrives now goes out, the refused one waits for its own next try
    await _stories(src, "high", title="Another one")
    assert await _dispatch() == {"Slack": 1}
    c = (await _channels(admin_client))["Slack"]
    assert len(service.asked) == 3 and c["partly"] is True and c["failures"] == 1 and c["last_error"]
    # tried alone, five times in all, then given up: said in the log, and the channel is fine again with the next story
    for n in range(2, 6):
        await _unpause()
        assert await _dispatch() == {}
        assert len(service.asked) == 2 + n and "Poison" in service.asked[-1]
    await _unpause()
    assert await _dispatch() == {} and len(service.asked) == 7
    tries = [x for x in await _log(ok=False)]
    assert [x.gave_up for x in tries] == [False] * 4 + [True] and tries[-1].scope == "message" and {x.ref for x in tries} == {tries[0].ref}
    await _stories(src, "high", title="The next day")
    assert await _dispatch() == {"Slack": 1}
    c = (await _channels(admin_client))["Slack"]
    assert (c["partly"], c["last_error"], c["next_try_at"], c["failures"]) == (False, None, None, 0)
    # the service takes it now: sent by hand from the log – once
    service.bad.clear()
    row = next(x for x in (await admin_client.get("/api/admin/notify/log")).json()["deliveries"] if x["gave_up"])
    assert row["can_resend"] is True
    assert (await admin_client.post(f"/api/admin/notify/log/{row['id']}/resend")).json() == {"ok": True}
    assert "Poison" in service.got[-1]
    async with db.session() as s:
        assert (await s.get(NotifyDelivery, (uuid.UUID(ch["id"]), bad.id))).gave_up is False


async def test_a_refused_summary_is_halved_until_the_story_stands_alone(admin_client, monkeypatch):
    service = Filter("Poison")
    src = await _source()
    ch = await _slack(admin_client, monkeypatch, service)
    (bad,) = await _stories(src, "low", title="Poison")
    good = await _stories(src, *["high"] * 7, title="Good {n}")
    assert await _dispatch() == {}  # one summary of eight, refused – nothing shows yet that the channel works
    c = (await _channels(admin_client))["Slack"]
    assert c["partly"] is False and c["failures"] == 1 and (await _log())[0].scope == "maybe"
    await _stories(src, "critical", title="Arrived later")
    await _unpause()
    assert await _dispatch() == {"Slack": 1}  # the new one alone: it works – and the refused eight are known to be the reason
    for _ in range(4):
        await _unpause()
        await _dispatch()
    async with db.session() as s:
        sent = set(await s.scalars(select(NotifyDelivery.item_id).where(NotifyDelivery.channel_id == uuid.UUID(ch["id"]), NotifyDelivery.gave_up.is_(False))))
    assert {x.id for x in good} <= sent and bad.id not in sent
    assert len(service.got) <= 4  # the new one and three halves – no flood of single messages


async def test_a_channel_that_refuses_everything_gives_nothing_up(admin_client, monkeypatch):
    """A chat that does not exist answers 400 to everything: the channel fails as a whole, pauses, and sends all of it
    once it is set right."""
    service = Filter("Cobe")
    src = await _source()
    ch = await _slack(admin_client, monkeypatch, service)
    items = await _stories(src, "critical", "high")
    for n in range(1, 9):
        assert await _dispatch() == {}
        c = (await _channels(admin_client))["Slack"]
        assert c["failures"] == n and c["partly"] is False
        assert datetime.fromisoformat(c["next_try_at"]) - datetime.now(UTC) <= notify.ALONE_PAUSE_MAX
        await _unpause()
    assert not any(x.gave_up for x in await _log())
    items += await _stories(src, "medium")
    service.bad.clear()
    assert await _dispatch() == {"Slack": 3}
    async with db.session() as s:
        assert set(await s.scalars(select(NotifyDelivery.item_id).where(NotifyDelivery.channel_id == uuid.UUID(ch["id"])))) == {x.id for x in items}


async def test_a_mail_the_content_filter_refuses_does_not_hold_back_the_next(admin_client, mailbox):
    await _smtp(admin_client, mailbox.port)
    src = await _source()
    ch = await _channel(admin_client, name="Mail", type="email", recipients=["soc@corp.example"])
    await _rule(admin_client, "Alles", [ch["id"]], severities=[])
    (bad,) = await _stories(src, "high", title="Campaign uses evil-domain")
    await _older(bad)
    await _stories(src, "critical", title="Patch now")
    assert await _dispatch() == {"Mail": 1} and len(mailbox.got) == 1
    assert (await _channels(admin_client))["Mail"]["partly"] is True


async def test_other_errors_still_pause_the_channel(admin_client, hooks):
    src = await _source()
    ch = await _channel(admin_client, name="Slack", type="slack", url=SLACK)
    await _rule(admin_client, "Alles", [ch["id"]], severities=[])
    await _stories(src, "critical", "high")
    for n, status in enumerate((401, 403, 404, 410, 500), 1):
        hooks.queue["hooks.slack.com"] = [httpx.Response(status)]
        assert await _dispatch() == {} and len(hooks.calls) == n  # the first message says it: the second is not tried
        assert (await _channels(admin_client))["Slack"]["partly"] is False
        await _unpause()
    assert {x.scope for x in await _log()} == {None}


# ---------------------------------------------------------------- the answer: Retry-After, a 200 that breaks off


@pytest.mark.parametrize(("status", "kind"), [(429, "date"), (503, "seconds"), (503, "date"), (429, "past")])
async def test_retry_after_is_respected(admin_client, hooks, status, kind):
    src = await _source()
    ch = await _channel(admin_client, name="n8n", type="webhook", url=HOOK)
    await _rule(admin_client, "Kritisch", [ch["id"]], severities=["critical"])
    await _stories(src, "critical")
    when = datetime.now(UTC) + timedelta(hours=-1 if kind == "past" else 1)
    value = "3600" if kind == "seconds" else format_datetime(when, usegmt=True)
    hooks.queue["n8n.corp.example"] = [httpx.Response(status, headers={"Retry-After": value})]
    await _dispatch()
    async with db.session() as s:
        c = await s.get(NotifyChannel, uuid.UUID(ch["id"]))
    wait = (c.next_try_at - datetime.now(UTC)).total_seconds()
    assert wait < 125 if kind == "past" else 3500 < wait <= 3600


class Broken(httpx.AsyncByteStream):
    async def __aiter__(self):  # noqa: ANN204
        yield b"o"
        raise httpx.ReadError("connection reset while the body was read")


async def test_a_message_answered_with_200_is_not_sent_again(admin_client, hooks):
    src = await _source()
    ch = await _channel(admin_client, name="n8n", type="webhook", url=HOOK)
    await _rule(admin_client, "Kritisch", [ch["id"]], severities=["critical"])
    await _stories(src, "critical")
    hooks.queue["n8n.corp.example"] = [httpx.Response(200, stream=Broken())]
    assert await _dispatch() == {"n8n": 1}
    await _unpause()
    assert await _dispatch() == {} and len(hooks.calls) == 1
    # an error answer that breaks off is still an error
    hooks.queue["n8n.corp.example"] = [httpx.Response(500, stream=Broken())]
    await _stories(src, "critical")
    assert await _dispatch() == {}


async def test_the_webhook_body_names_what_the_key_does(admin_client, hooks):
    """Message.marks: one "kind:id" per story, sorted – the key (and so the webhook's delivery id) is made of them."""
    src = await _source()
    ch = await _channel(admin_client, name="n8n", type="webhook", url=HOOK)
    await _rule(admin_client, "Alles", [ch["id"]], severities=[])
    items = await _stories(src, *["high"] * 5)
    await _dispatch()
    marks = sorted(f"news:{x.id}" for x in items)
    assert json.loads(hooks.calls[0].content)["id"] == notify.delivery_id(uuid.UUID(ch["id"]), ",".join(marks))


# ---------------------------------------------------------------- the proxy; certainly not sent or maybe sent


def _via(monkeypatch, url: str | None) -> None:  # noqa: ANN001
    real = get_config()

    class Cfg:
        proxy = url

        def __getattr__(self, name: str):  # noqa: ANN204
            return getattr(real, name)

    monkeypatch.setattr(notify, "transport", None)
    monkeypatch.setattr(notify, "get_config", Cfg)


@pytest.mark.parametrize("answer", [b"403 Forbidden", b"407 Proxy Authentication Required", b"502 Bad Gateway"])
async def test_a_proxy_that_refuses_is_named(admin_client, monkeypatch, only_proxy, answer):  # noqa: F811
    src = await _source()
    ch = await _channel(admin_client, name="Slack", type="slack", url=SLACK)
    await _rule(admin_client, "Alles", [ch["id"]], severities=[])
    await _stories(src, "critical")
    async with _proxy(answer) as (url, seen):
        _via(monkeypatch, url)
        assert await _dispatch() == {}
    assert seen == [b"CONNECT hooks.slack.com:443 HTTP/1.1"]
    (row,) = await _log()
    assert (row.error, row.detail, row.scope) == ("proxy", f"HTTP {answer[:3].decode()}", None)
    c = (await _channels(admin_client))["Slack"]
    assert c["last_error"] == f"proxy: HTTP {answer[:3].decode()}" and c["partly"] is False


async def test_an_error_says_whether_the_request_was_written(monkeypatch, only_proxy):  # noqa: F811
    async def failing(url: str, **kw) -> notify.NotifyError:  # noqa: ANN003
        with pytest.raises(notify.NotifyError) as e:
            await notify.post(url, b"{}", {}, **kw)
        return e.value

    monkeypatch.setattr(notify, "REQUEST_DEADLINE", 0.3)
    for answer, want in ((b"403 Forbidden", ("proxy", False)), (b"", ("connection", False)), (None, ("timeout", False))):
        async with _proxy(answer) as (url, _seen):
            _via(monkeypatch, url)
            err = await failing(SLACK)
            assert (err.category, err.maybe) == want, answer

    async def silent(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        await r.readuntil(b"\r\n\r\n")
        await r.read()
        w.close()

    srv = await asyncio.start_server(silent, "127.0.0.1", 0)
    _via(monkeypatch, None)
    monkeypatch.setattr(netaddr, "forbidden_literal", lambda *_a, **_k: False)
    monkeypatch.setattr(netaddr, "pinned_transport", lambda verify, **_k: httpx.AsyncHTTPTransport())
    err = await failing(f"http://127.0.0.1:{srv.sockets[0].getsockname()[1]}/")
    srv.close()
    assert (err.category, err.maybe) == ("timeout", True)
    monkeypatch.setattr(notify, "transport", httpx.MockTransport(lambda _r: httpx.Response(500)))
    assert (await failing(SLACK)).maybe is None  # answered: the category says it


async def test_a_push_the_proxy_never_let_through_is_named_as_unsent(monkeypatch, only_proxy):  # noqa: F811
    """"proxy" and "refused": nothing reached the push service – what a caller may try again (app/personal.py); "timeout"
    only when the request was written."""
    sub = SimpleNamespace(endpoint=FCM, **Browser().keys(), lang="de")
    private = ec.generate_private_key(ec.SECP256R1())
    key = webpush.Vapid(private, webpush.b64u(private.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)))
    payloads = [webpush.test_payload("de")]
    for where in ("REQUEST_DEADLINE", "SUB_DEADLINE"):  # the request's own deadline, or the browser's
        monkeypatch.setattr(notify, "REQUEST_DEADLINE", 5)
        monkeypatch.setattr(webpush, "SUB_DEADLINE", 5)
        monkeypatch.setattr(notify if where == "REQUEST_DEADLINE" else webpush, where, 0.3)
        for answer, want in ((b"403 Forbidden", "proxy"), (b"", "refused"), (None, "refused")):
            async with _proxy(answer) as (url, seen):
                _via(monkeypatch, url)
                done: list = []
                out = await webpush.send_all(sub, payloads, key, done)
            assert (out.category, out.maybe, done, len(seen)) == (want, False, [], 1), (where, answer)
    assert len(payloads) == 1

    async def written(url, body, headers, *, use_proxy=True, describe=None, policy=None, wire=None):  # noqa: ANN001, ANN003
        wire.written = True
        await asyncio.sleep(5)

    monkeypatch.setattr(notify, "post", written)
    done = []
    out = await webpush.send_all(sub, payloads, key, done)
    assert (out.category, out.maybe, done) == ("timeout", True, payloads)
