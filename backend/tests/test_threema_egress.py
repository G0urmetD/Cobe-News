"""Threema: what counts as "maybe sent" (netaddr.Wire). A proxy that refuses, hangs or closes at the CONNECT, a name
server that does not answer: nothing reached Threema – not sent, tried again later. A request that went out and got no
answer: it may have arrived – counted as sent. Local servers only; every other way out is closed."""

import asyncio
import contextlib
import socket
import time
from types import SimpleNamespace

import httpcore
import pytest
from sqlalchemy import func, select
from test_notify import _dispatch, _rule, _source, _stories
from test_threema import ANNA, BC_KEY, _set_up, _threema_channel, _verified, gw  # noqa: F401

from app import db, netaddr, personal, threema, threema_broadcast, threema_link
from app.models import DeliveryLog, NotifyDelivery

# ruff: noqa: F811

BROADCAST = {"name": "Liste", "type": "threema_bc", "api_key": BC_KEY, "bc_identity": "ident01", "bc_kind": "list", "bc_target": "list01", "use_proxy": True}


@contextlib.asynccontextmanager
async def _proxy(answer: bytes | None):
    """A local proxy: answers every CONNECT with this status line, closes the connection (b"") or says nothing (None)."""
    seen: list[bytes] = []

    async def serve(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        seen.append((await r.readuntil(b"\r\n\r\n")).split(b"\r\n")[0])
        if answer is None:
            await r.read()  # until the client gives up
        elif answer:
            w.write(b"HTTP/1.1 " + answer + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await w.drain()
        w.close()

    srv = await asyncio.start_server(serve, "127.0.0.1", 0)
    try:
        yield f"http://127.0.0.1:{srv.sockets[0].getsockname()[1]}", seen
    finally:
        srv.close()


@pytest.fixture
def only_proxy(monkeypatch):
    def no(*a, **kw):
        raise AssertionError("a direct connection")

    monkeypatch.setattr(netaddr, "pinned_transport", no)


def _through(monkeypatch, module, url: str) -> None:
    monkeypatch.setattr(module, "transport", None)
    monkeypatch.setattr(module, "get_config", lambda: SimpleNamespace(proxy=url))


@pytest.mark.parametrize("answer", [b"403 Forbidden", b"407 Proxy Authentication Required", b"502 Bad Gateway", b"503 Service Unavailable", b"", None])
async def test_a_broadcast_the_proxy_does_not_let_through_is_not_sent(admin_client, monkeypatch, only_proxy, answer):
    cid = (await admin_client.post("/api/admin/notify/channels", json=BROADCAST)).json()["id"]
    await _rule(admin_client, "Alles", [cid], severities=[])
    await _stories(await _source(), "critical")
    if answer is None:
        monkeypatch.setattr(threema_broadcast, "DEADLINE_S", 0.3)
    async with _proxy(answer) as (url, seen):
        _through(monkeypatch, threema_broadcast, url)
        test = (await admin_client.post(f"/api/admin/notify/channels/{cid}/test", json={"lang": "de"})).json()
        assert await _dispatch() == {}
    assert len(seen) == 2 and all(x.startswith(b"CONNECT broadcast.threema.ch:443") for x in seen)
    assert test["ok"] is False and test["error"] == ("proxy" if answer else "timeout" if answer is None else "connection")
    if answer:
        assert test["detail"] == f"HTTP {answer[:3].decode()}"  # what the proxy said, nothing more of its text
    async with db.session() as s:
        assert await s.scalar(select(func.count()).select_from(NotifyDelivery)) == 0  # still to be sent
        assert [x.ok for x in await s.scalars(select(DeliveryLog))] == [False, False]


async def test_gateway_messages_the_proxy_refuses_are_tried_again(admin_client, gw, monkeypatch, only_proxy):
    """Also with the recipient's key cached – no lookup would have failed first."""
    await _set_up(admin_client, gw)
    cid = await _threema_channel(admin_client)
    await _verified(admin_client, gw, cid, ANNA)
    await _rule(admin_client, "Alles", [cid], severities=[])
    await _stories(await _source(), "critical")
    async with db.session() as s:
        gate = await threema.gateway(s)
    key = await threema.public_key(gate, ANNA)
    async with _proxy(b"403 Forbidden") as (url, seen):
        _through(monkeypatch, threema, url)
        assert await _dispatch() == {}
        err = await threema_link.send(gate, ANNA, key.hex(), "Hallo")  # the personal way
    assert seen == [b"CONNECT msgapi.threema.ch:443 HTTP/1.1"] * 2 and len(gw.texts(ANNA)) == 1  # only the code
    ch = next(x for x in (await admin_client.get("/api/admin/notify/channels")).json() if x["id"] == cid)
    assert ch["last_error"].startswith("proxy") and "HTTP 403" in ch["last_error"]
    assert err.category in personal.RETRY


async def test_a_request_that_went_out_without_an_answer_counts_as_sent(monkeypatch):
    """The other side of it, on a real connection: the request was written, then silence – or the connection closed."""
    from app import bounded

    async def serve(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        await r.readuntil(b"\r\n\r\n")
        if hang:
            await r.read()
        w.close()

    import httpx

    srv = await asyncio.start_server(serve, "127.0.0.1", 0)
    url = f"http://127.0.0.1:{srv.sockets[0].getsockname()[1]}/"
    for hang in (False, True):
        wire = netaddr.Wire()
        with pytest.raises((httpx.TransportError, TimeoutError)):
            async with asyncio.timeout(0.3), httpx.AsyncClient(trust_env=False) as c, c.stream("POST", url, content=b"x", extensions={"trace": wire.trace}) as resp:
                await bounded.read_limited(resp, 10)
        assert wire.written is True
    srv.close()


async def test_a_name_server_that_does_not_answer_ends_within_the_connect_timeout(monkeypatch):
    def slow(host, *a, **kw):
        time.sleep(0.8)
        raise socket.gaierror(socket.EAI_AGAIN, "no answer")

    monkeypatch.setattr(socket, "getaddrinfo", slow)
    backend = netaddr._PinnedBackend(httpcore.AnyIOBackend())
    started = time.monotonic()
    with pytest.raises(httpcore.ConnectTimeout):
        await backend.connect_tcp("news.example.org", 443, timeout=0.2)
    assert time.monotonic() - started < 0.6
    with pytest.raises(httpcore.ConnectError, match="cannot resolve"):  # an answer in time: the error as before
        await backend.connect_tcp("news.example.org", 443, timeout=5)
    # and for the senders: no connection was made – certainly not sent, also when their own deadline is the shorter one
    monkeypatch.setattr(threema_broadcast, "DEADLINE_S", 0.2)
    with pytest.raises(threema_broadcast.BroadcastError) as e:
        await threema_broadcast.send(BC_KEY, "ident01", "list", "list01", "Hallo", "de")
    assert (e.value.code, e.value.maybe) == ("timeout", False)


async def test_a_round_cut_off_while_still_connecting_is_not_counted_as_sent(admin_client, gw, monkeypatch):
    await _set_up(admin_client, gw)
    gw.person(ANNA)
    async with db.session() as s:
        gate = await threema.gateway(s)
    await threema.public_key(gate, ANNA)
    async with _proxy(None) as (url, seen):
        _through(monkeypatch, threema, url)
        progress: dict = {}
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.3):
                await threema.send_bulk(gate, [(ANNA, "Hallo")], progress=progress)
    assert len(seen) == 1 and progress[0].error == "timeout" and progress[0].maybe is False


def test_the_proxys_status_is_kept_without_its_text():
    assert netaddr.proxy_status(Exception("407 Authentication for user x at proxy.corp.example")) == "HTTP 407"
    assert netaddr.proxy_status(Exception("no way")) == ""
