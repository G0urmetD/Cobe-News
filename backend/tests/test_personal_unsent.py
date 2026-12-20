# ruff: noqa: F811 - the fixtures of test_personal (mails, web) are imported and used by name
"""The personal ways (app/personal.py unsent): a message that was certainly never written to its target – a proxy that
refuses, hangs or closes, a connection that was never made – is tried again within the usual limits; one written without
a readable answer may have arrived and never comes twice. Local servers only, no name is really looked up."""

import asyncio
import dataclasses
import socket

import aiosmtplib
import httpx
import pytest
from sqlalchemy import select
from test_notify import _source
from test_personal import FCM, TEAMS_URL, Browser, _dispatch, _event, _person, _rows, _subscribe, _switch, _team, _ways, mails, web  # noqa: F401
from test_personal_news import _allow, _body, _signed
from test_personal_news import _dispatch as _news_dispatch
from test_rule_filters import _news
from test_threema_egress import _proxy

from app import config, db, netaddr, notify, personal
from app.models import PersonNewsSent, PushSubscription


@pytest.fixture
def through(monkeypatch):
    """Every request through this proxy – and no name server asked."""
    real = socket.getaddrinfo

    def local_only(host, *a, **kw):  # noqa: ANN001, ANN002, ANN003, ANN202
        if host in ("127.0.0.1", b"127.0.0.1"):
            return real(host, *a, **kw)
        raise socket.gaierror(socket.EAI_NONAME, "no outside DNS")

    def use(url: str) -> None:
        c = dataclasses.replace(config.get_config(), proxy=url)
        for m in (personal, notify, netaddr):
            monkeypatch.setattr(m, "get_config", lambda: c)
        monkeypatch.setattr(notify, "transport", None)
        monkeypatch.setattr(socket, "getaddrinfo", local_only)

    return use


async def _teams_person():  # noqa: ANN202
    await _switch()
    a = await _person("anja")
    await _team([a])
    await _ways(a, teams_=True)
    return a


@pytest.mark.parametrize(("answer", "error"), [(b"403 Forbidden", "proxy"), (b"407 Proxy Authentication Required", "proxy"), (b"", "refused"), (None, "refused")])
async def test_a_teams_card_the_proxy_does_not_let_through_comes_again(monkeypatch, through, answer, error):
    await _teams_person()
    ev = await _event("panos")
    if answer is None:
        monkeypatch.setattr(notify, "REQUEST_DEADLINE", 0.3)
    async with _proxy(answer) as (url, seen):
        through(url)
        await _dispatch()
    assert seen and seen[0].startswith(b"CONNECT prod-")
    assert [(r.status, r.error) for r in await _rows(event_id=ev)] == [("pending", error)]


@pytest.mark.parametrize("exc", [httpx.ConnectError("no route"), httpx.ConnectTimeout("slow"), httpx.ProxyError("403 Forbidden")])
async def test_a_push_that_never_left_comes_again(monkeypatch, exc):
    await _switch()
    a = await _person("anja")
    await _team([a])
    await _ways(a, desktop=True)
    await _subscribe(a)

    def broken(req):  # noqa: ANN001, ANN202
        raise exc

    monkeypatch.setattr(notify, "transport", httpx.MockTransport(broken))
    ev = await _event("panos")
    await _dispatch()
    assert [r.status for r in await _rows(event_id=ev)] == ["pending"]


@pytest.mark.parametrize("exc", [httpx.ReadTimeout("silence"), httpx.ReadError("closed"), httpx.RemoteProtocolError("closed")])
async def test_a_card_that_was_written_without_an_answer_never_comes_twice(monkeypatch, exc):
    await _teams_person()
    cards = []

    async def silent(req):  # noqa: ANN001, ANN202
        cards.append(await req.aread())
        raise exc

    monkeypatch.setattr(notify, "transport", httpx.MockTransport(silent))
    ev = await _event("panos")
    await _dispatch()
    assert [r.status for r in await _rows(event_id=ev)] == ["failed"]
    personal.reset()
    await _dispatch()
    assert len(cards) == 1


async def test_a_real_connection_that_took_the_card_and_fell_silent(monkeypatch):
    """Not a mock: the request is written with its length, then nothing comes back."""
    got = []

    async def serve(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        head = await r.readuntil(b"\r\n\r\n")
        got.append((head, await r.readexactly(7)))
        w.close()

    srv = await asyncio.start_server(serve, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]

    class Local(httpx.AsyncHTTPTransport):
        async def handle_async_request(self, req):  # noqa: ANN001, ANN202
            req.url = httpx.URL(f"http://127.0.0.1:{port}/")
            return await super().handle_async_request(req)

    monkeypatch.setattr(notify, "transport", Local())
    with pytest.raises(notify.NotifyError) as e:
        await personal.post_teams(TEAMS_URL, b'{"a":1}')
    srv.close()
    head, body = got[0]
    assert e.value.category not in personal.RETRY and body == b'{"a":1}'
    assert b"content-length: 7" in head.lower() and b"transfer-encoding" not in head.lower()


async def test_a_mail_server_that_cannot_be_reached_is_tried_again_one_that_took_the_mail_is_not(monkeypatch):
    for cause, again in ((TimeoutError(), True), (OSError(65, "no route"), True), (ConnectionResetError(), False), (aiosmtplib.SMTPConnectTimeoutError("x"), True), (aiosmtplib.SMTPReadTimeoutError("x"), False), (aiosmtplib.SMTPServerDisconnected("x"), False)):
        exc = notify.NotifyError(notify._classify_mail(cause))
        exc.__cause__ = cause
        assert (personal.unsent(exc, mail=True).category in personal.RETRY) is again, cause


async def test_security_stories_the_proxy_does_not_let_through_come_again(through):
    await _allow()
    src = await _source()
    _u, c = await _signed()
    async with c:
        r = await c.put("/api/me/news-notify", json=_body(email_on=False, teams_on=True, teams_url=TEAMS_URL))
        assert r.status_code == 200, r.text
    await _news(src, "Kritische Meldung")
    async with _proxy(b"403 Forbidden") as (url, seen):
        through(url)
        await _news_dispatch()
    assert len(seen) == 1
    async with db.session() as s:
        assert list(await s.scalars(select(PersonNewsSent))) == []  # taken back: still to be sent


async def test_every_browser_gets_the_push_whatever_the_first_one_did_with_the_list(monkeypatch):
    await _switch()
    a = await _person("anja")
    await _team([a])
    await _ways(a, desktop=True)
    await _subscribe(a)
    async with db.session() as s:
        k = Browser().keys()
        s.add(PushSubscription(user_id=a.id, endpoint=f"{FCM}-second", p256dh=k["p256dh"], auth=k["auth"], lang="de", cursor=0))
        await s.commit()
    got = []

    async def takes_off(sub, payloads, key):  # noqa: ANN001, ANN202
        got.append(len(payloads))
        payloads.clear()

    monkeypatch.setattr(personal.webpush, "send_all", takes_off)
    await _event("panos")
    await _dispatch()
    assert got == [1, 1]
