"""The Threema Gateway in basic mode (0.1.62): an ID that Threema set up without a key of ours – Gateway ID and secret are
enough, one send_simple per recipient, Threema encrypts – and a pasted list of recipients. Everything goes to the fake
Gateway of test_threema – never to Threema."""

import asyncio
import re
import uuid
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs

import httpx
import pytest
from conftest import add_user, make_client, sign_in
from sqlalchemy import select, update
from test_notify import _dispatch, _rule, _source, _stories
from test_threema import ANNA, BERT, GW_ID, SECRET, _code, _recipient, _set_up, _threema_channel, _unpause, _verified, gw  # noqa: F401 - gw: the fixture

from app import db, threema, threema_api, threema_channel
from app import settings as settings_store
from app.models import AuditEntry, DeliveryLog, NotifyChannel, NotifyThreemaRecipient, PersonThreema

GATEWAY = "/api/admin/notify/threema"
CARL = "CARL0007"


async def _basic(c, g, **extra) -> dict:
    g.basic = True
    r = await c.put(GATEWAY, json={"enabled": True, "mode": "basic", "gateway_id": GW_ID, "secret": SECRET, **extra})
    assert r.status_code == 200, r.text
    return r.json()


def _paths(g) -> list[str]:
    return [r.url.path for r in g.requests]


async def _list(c, cid: str) -> dict[str, dict]:
    return {x["threema_id"]: x for x in (await c.get(f"/api/admin/notify/channels/{cid}/threema")).json()["items"]}


async def test_gateway_id_and_secret_are_enough_in_basic_mode(admin_client, gw):
    assert (await admin_client.get(GATEWAY)).json()["mode"] == "e2e"  # as before, also without a stored mode
    r = await admin_client.put(GATEWAY, json={"enabled": True, "gateway_id": GW_ID, "secret": SECRET})
    assert r.status_code == 422 and _code(r) == "threema_incomplete"
    r = await admin_client.put(GATEWAY, json={"enabled": True, "mode": "basic", "gateway_id": GW_ID})
    assert r.status_code == 422 and _code(r) == "threema_incomplete_basic"
    out = await _basic(admin_client, gw)
    assert out["mode"] == "basic" and out["ready"] and out["complete"] and not out["private_key_set"]
    # a form that does not send the mode keeps it
    r = await admin_client.put(GATEWAY, json={"enabled": True, "gateway_id": GW_ID, "credit_warn": 5})
    assert r.json()["mode"] == "basic" and r.json()["ready"]
    assert (await admin_client.put(GATEWAY, json={"mode": "simple"})).status_code == 422


async def test_send_simple_uses_the_documented_parameters(admin_client, gw):
    """https://gateway.threema.ch/en/developer/api, "Basic mode": a form with from, to, text (3500 bytes), secret."""
    await _basic(admin_client, gw)
    gw.person(ANNA)
    async with db.session() as s:
        g = await threema.gateway(s)
    assert g.secrets() == (SECRET,)  # no empty "secret": it would be cut out of every error text
    res = await threema.send_text(g, ANNA.lower(), "ü" * 3000)
    assert res.ok and len(res.message_id) == 16
    (req,) = gw.requests
    assert req.method == "POST" and req.url.path == "/send_simple" and not req.url.query  # the secret in the body only
    assert req.headers["content-type"] == "application/x-www-form-urlencoded"
    form = parse_qs(req.content.decode())
    assert set(form) == {"from", "to", "text", "secret"} and form["from"] == [GW_ID] and form["to"] == [ANNA]
    assert len(form["text"][0].encode()) <= 3500 and form["text"][0].endswith("…")
    for status, code in {400: "refused", 401: "auth", 402: "no_credits", 413: "too_long", 429: "rate_limited", 500: "http"}.items():
        gw.status = status
        res = await threema.send_text(g, ANNA, "x")
        assert not res.ok and res.error == code and not res.maybe, status


async def test_check_asks_the_credentials_and_a_test_message_shows_the_mode(admin_client, gw):
    await _basic(admin_client, gw)
    gw.person(ANNA)
    r = await admin_client.post(GATEWAY + "/test", json={})
    assert r.json() == {"ok": True, "mode": "basic", "credits": 1000, "key_match": None, "sent": None, "key_replaced": False}
    assert _paths(gw) == ["/credits"]  # no key is asked for
    threema_api.reset()
    r = await admin_client.post(GATEWAY + "/test", json={"to": ANNA})
    assert r.json()["sent"] is True and len(gw.texts(ANNA)) == 1
    # the ID is an end-to-end one: Threema refuses send_simple – said so
    gw.basic = False
    threema_api.reset()
    r = await admin_client.post(GATEWAY + "/test", json={"to": ANNA})
    assert r.json()["ok"] is False and r.json()["error"] == "refused"


async def test_a_channel_reaches_several_recipients_without_any_key(admin_client, gw):
    await _basic(admin_client, gw)
    cid = await _threema_channel(admin_client)
    for p in (ANNA, BERT):
        await _verified(admin_client, gw, cid, p)
    src = await _source()
    await _rule(admin_client, "Alles", [cid], severities=[])
    await _stories(src, "high", title="Lücke im Basis-Modus")
    await _dispatch()
    for p in (ANNA, BERT):
        assert len(gw.texts(p)) == 2 and "Lücke im Basis-Modus" in gw.texts(p)[-1]  # the code and the story
    assert set(_paths(gw)) == {"/send_simple"}


async def test_a_retry_goes_only_to_those_still_missing_it(admin_client, gw):
    await _basic(admin_client, gw)
    cid = await _threema_channel(admin_client)
    for p in (ANNA, BERT):
        await _verified(admin_client, gw, cid, p)
    src = await _source()
    await _rule(admin_client, "Alles", [cid], severities=[])
    gw.bulk_errors[BERT] = 500
    await _stories(src, "high", title="Nur halb")
    await _dispatch()
    assert len(gw.texts(ANNA)) == 2 and len(gw.texts(BERT)) == 1
    assert (await _list(admin_client, cid))[BERT]["last_error"] == "http"
    gw.bulk_errors.clear()
    await _unpause()
    await _dispatch()
    assert len(gw.texts(ANNA)) == 2 and len(gw.texts(BERT)) == 2
    # a lost answer after the message was taken: never a second copy
    gw.answer = "timeout"
    await _stories(src, "high", title="Antwort verloren")
    await _dispatch()
    gw.answer = None
    await _unpause()
    await _dispatch()
    assert len(gw.texts(ANNA)) == 3 and len(gw.texts(BERT)) == 3


async def _send(gw, n: int, **kw):
    ids = [f"PERS{i:04d}" for i in range(n)]
    for x in ids:
        gw.person(x)
    async with db.session() as s:
        g = await threema.gateway(s)
    return g, ids, await threema.send_bulk(g, [(x, f"Text {x}") for x in ids], **kw)


async def test_many_recipients_go_out_a_few_at_a_time_in_order(admin_client, gw, monkeypatch):
    await _basic(admin_client, gw)
    now = most = 0

    async def handler(req):
        nonlocal now, most
        now += 1
        most = max(most, now)
        await asyncio.sleep(0.005)
        now -= 1
        return gw.handler(req)

    monkeypatch.setattr(threema, "transport", httpx.MockTransport(handler))
    progress: dict = {}
    _, ids, out = await _send(gw, 23, progress=progress)
    assert all(r.ok for r in out) and most == threema.SIMPLE_AT_ONCE
    assert {to: t for to, t in gw.received} == {x: f"Text {x}" for x in ids}
    assert [progress[i] for i in range(23)] == out


@pytest.mark.parametrize(("status", "code"), [(401, "auth"), (402, "no_credits"), (429, "rate_limited")])
async def test_a_refusal_that_concerns_all_stops_the_rest(admin_client, gw, status, code):
    await _basic(admin_client, gw)
    gw.status = status
    g, _, out = await _send(gw, 40)
    assert {r.error for r in out} == {code} and not any(r.maybe or r.own for r in out)
    assert len(gw.requests) <= 2 * threema.SIMPLE_AT_ONCE  # not forty refused requests
    assert bool(g.credits_zero) is (status == 402)


async def test_one_refused_id_is_that_recipients_own_error(admin_client, gw):
    await _basic(admin_client, gw)
    gw.bulk_errors["PERS0001"] = 400
    _, _, out = await _send(gw, 4)
    assert [r.ok for r in out] == [True, False, True, True] and out[1].error == "refused" and out[1].own


async def test_nothing_is_started_too_close_to_the_deadline_and_a_cut_is_not_sent_twice(admin_client, gw, monkeypatch):
    await _basic(admin_client, gw)
    progress: dict = {}
    _, _, out = await _send(gw, 3, deadline=asyncio.get_running_loop().time() + 1, progress=progress)
    assert {(r.error, r.maybe) for r in out} == {("timeout", False)} and not gw.requests

    async def hanging(req):
        await asyncio.sleep(30)

    monkeypatch.setattr(threema, "transport", httpx.MockTransport(hanging))
    progress = {}
    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0.2):
            await _send(gw, 8, progress=progress)
    # the five on their way may have arrived, the other three were never started
    assert len(progress) == threema.SIMPLE_AT_ONCE and set(progress.values()) == {None}


async def test_switching_to_end_to_end_asks_for_new_codes_and_back_keeps_everybody(admin_client, gw):
    out = await _basic(admin_client, gw)
    cid = await _threema_channel(admin_client)
    rid = await _verified(admin_client, gw, cid, ANNA)
    assert (await _recipient(rid)).public_key == ""
    # Bert's code is still waiting
    gw.person(BERT)
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema", json={"threema_id": BERT})
    bert = next(x["id"] for x in r.json()["items"] if x["threema_id"] == BERT)
    assert (await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{bert}/code", json={"lang": "de"})).status_code == 200
    gw.basic = False
    out = await _set_up(admin_client, gw, mode="e2e", rev=out["rev"])
    assert out["mode"] == "e2e" and out["ready"]
    rows = await _list(admin_client, cid)
    assert rows[ANNA]["status"] == "paused" and rows[ANNA]["pause_reason"] == "mode_changed"
    assert rows[BERT]["status"] == "new" and rows[BERT]["code_expires_at"] is None
    async with db.session() as s:
        changed = [a.details for a in await s.scalars(select(AuditEntry).where(AuditEntry.action == "settings.changed"))]
    assert any(d.get("recipients_paused") == 1 and d["changes"].get("threema_mode") == {"from": "basic", "to": "e2e"} for d in changed)
    # nothing goes to somebody whose key nobody confirmed
    src = await _source()
    await _rule(admin_client, "Alles", [cid], severities=[])
    await _stories(src, "high")
    n = len(gw.received)
    await _dispatch()
    assert len(gw.received) == n
    # a new code pins the key
    async with db.session() as s:
        row = await s.get(type(await _recipient(rid)), (await _recipient(rid)).id)
        row.code_sent_at = None
        await s.commit()
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/code", json={"lang": "de"})
    code = re.search(r"ist (\d{6})\.", gw.texts(ANNA)[-1]).group(1)
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/verify", json={"code": code})
    assert r.status_code == 200 and threema.HEX_KEY.match((await _recipient(rid)).public_key)
    # and back to basic mode: Anna stays confirmed, the private key is kept for later
    rev = (await admin_client.get(GATEWAY)).json()["rev"]
    out = await _basic(admin_client, gw, rev=rev)
    assert out["private_key_set"] and (await _list(admin_client, cid))[ANNA]["status"] == "verified"
    await _unpause()
    await _dispatch()
    assert len(gw.received) > n + 1 and _paths(gw)[-1] == "/send_simple"


async def test_a_mode_changed_by_mistake_is_taken_back_without_new_codes(admin_client, gw):
    out = await _basic(admin_client, gw)
    cid = await _threema_channel(admin_client)
    await _verified(admin_client, gw, cid, ANNA)
    out = await _set_up(admin_client, gw, mode="e2e", rev=out["rev"])
    assert (await _list(admin_client, cid))[ANNA]["status"] == "paused"
    await _basic(admin_client, gw, rev=out["rev"])
    r = (await _list(admin_client, cid))[ANNA]
    assert (r["status"], r["pause_reason"]) == ("verified", None)


async def test_a_held_key_does_not_hold_basic_mode_and_check_leaves_its_note(admin_client, gw):
    out = await _set_up(admin_client, gw)
    r = await admin_client.post(GATEWAY + "/keypair", json={"replace": True, "rev": out["rev"]})
    assert r.json()["key_replaced"] is True and r.json()["ready"] is False
    out = await _basic(admin_client, gw, rev=r.json()["rev"])
    assert out["ready"] is True
    r = await admin_client.post(GATEWAY + "/test", json={})
    assert r.json()["ok"] is True
    async with db.session() as s:
        cfg = await settings_store.get(s, threema.SECTION)
    assert cfg["key_replaced"] is True  # end-to-end again: the key still has to be checked
    assert threema.ready(cfg) and not threema.ready({**cfg, "mode": "e2e"})


async def test_a_person_links_an_id_in_basic_mode_and_is_told_who_encrypts(admin_client, gw):
    await _basic(admin_client, gw)
    r = await admin_client.get("/api/admin/teams/settings")
    body = {k: v for k, v in r.json().items() if k in ("enabled", "welcome_mail", "personal_email", "personal_desktop", "personal_teams", "personal_threema", "personal_news", "rev")}
    r = await admin_client.put("/api/admin/teams/settings", json={**body, "enabled": True, "personal_threema": True})
    assert r.status_code == 200, r.text
    carla = await add_user("carla")
    async with make_client() as c:
        await sign_in(c, carla)
        assert (await c.get("/api/me/threema")).json()["e2e"] is False
        # an ID Threema does not know: send_simple refuses it
        r = await c.post("/api/me/threema/link", json={"threema_id": CARL, "lang": "de"})
        assert r.status_code == 502 and _code(r) == "threema_refused"
        gw.person(CARL)
        r = await c.post("/api/me/threema/link", json={"threema_id": CARL, "lang": "de"})
        assert r.status_code == 200, r.text
        code = re.search(r"(\d{4} \d{4})", gw.texts(CARL)[-1]).group(1)
        r = await c.post("/api/me/threema/confirm", json={"code": code})
        assert r.status_code == 200 and r.json()["state"] == "active"
        r = await c.post("/api/me/threema/test", json={"lang": "de"})
        assert r.json() == {"ok": True} and "richtig verbunden" in gw.texts(CARL)[-1]
        assert set(_paths(gw)) == {"/send_simple"}
        # the Gateway encrypts end to end from now on: the link had no key – it ends, with the reason
        gw.basic = False
        await _set_up(admin_client, gw, mode="e2e")
        me = (await c.get("/api/me/threema")).json()
        assert me["state"] == "ended" and me["ended_reason"] == "mode_changed" and me["e2e"] is True
    async with db.session() as s:
        assert (await s.scalar(select(PersonThreema))).status == "ended"



# ---------------------------------------------------------------- an outage in the middle of a list


async def _served_then(c, g, monkeypatch, status: int) -> tuple[str, object, dict]:
    """A channel of three, the first is served – then every send_simple is answered with `status` while state["on"]."""
    await _basic(c, g)
    cid = await _threema_channel(c)
    for tid in (ANNA, BERT, CARL):
        await _verified(c, g, cid, tid)
    src = await _source()
    await _rule(c, "Alles", [cid], severities=[])
    state = {"on": True, "left": 1}

    def answer(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/send_simple" and state["on"]:
            if not state["left"]:
                return httpx.Response(status)
            state["left"] -= 1
        return g.handler(req)

    monkeypatch.setattr(threema, "transport", httpx.MockTransport(answer))
    return cid, src, state


@pytest.mark.parametrize("status", [500, 402, 401, 429])
async def test_an_outage_in_the_middle_costs_nobody_the_story(admin_client, gw, monkeypatch, status):
    cid, src, state = await _served_then(admin_client, gw, monkeypatch, status)
    await _stories(src, "high", title="Ausfall")
    await _dispatch()
    for _ in range(10):  # more tries than a partial delivery has, over more than an hour
        async with db.session() as s:
            await s.execute(update(NotifyThreemaRecipient).where(NotifyThreemaRecipient.failing_since.is_not(None)).values(failing_since=datetime.now(UTC) - timedelta(hours=2)))
            await s.commit()
        await _unpause()
        await _dispatch()
    assert {x["status"] for x in (await _list(admin_client, cid)).values()} == {"verified"}
    async with db.session() as s:
        assert not [d for d in await s.scalars(select(DeliveryLog)) if d.gave_up]
    state["on"] = False
    await _unpause()
    await _dispatch()
    assert {p: sum("Ausfall" in t for t in gw.texts(p)) for p in (ANNA, BERT, CARL)} == {ANNA: 1, BERT: 1, CARL: 1}


async def test_one_recipient_failing_at_threema_holds_back_the_others_half_an_hour_at_most(admin_client, gw, monkeypatch):
    cid, src, state = await _served_then(admin_client, gw, monkeypatch, 500)
    state["on"] = False

    def answer(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/send_simple" and parse_qs(req.content.decode())["to"] == [BERT]:
            return httpx.Response(500)
        return gw.handler(req)

    monkeypatch.setattr(threema, "transport", httpx.MockTransport(answer))
    await _stories(src, "high", title="Eins")
    await _dispatch()
    for _ in range(9):
        await _unpause()
        await _dispatch()
    async with db.session() as s:
        ch = await s.get(NotifyChannel, uuid.UUID(cid))
        assert ch.failures > 5 and ch.next_try_at - datetime.now(UTC) <= timedelta(minutes=30)


async def test_a_refusal_of_all_the_rest_pauses_nobody(admin_client, gw, monkeypatch):
    """HTTP 400 may be the mode as well as the ID: it counts only in an attempt that reached somebody."""
    cid, src, _ = await _served_then(admin_client, gw, monkeypatch, 400)
    await _stories(src, "high", title="Modus")
    await _dispatch()
    for _ in range(6):
        async with db.session() as s:
            await s.execute(update(NotifyThreemaRecipient).where(NotifyThreemaRecipient.failing_since.is_not(None)).values(failing_since=datetime.now(UTC) - timedelta(hours=2)))
            await s.commit()
        await _unpause()
        await _dispatch()
    assert {x["status"] for x in (await _list(admin_client, cid)).values()} == {"verified"}


async def test_a_hanging_gateway_stops_the_list_and_the_rest_is_tried_again(admin_client, gw, monkeypatch):
    await _basic(admin_client, gw)
    asked = []

    def hang(req: httpx.Request) -> httpx.Response:
        asked.append(req)
        raise httpx.ReadTimeout("read timed out")

    monkeypatch.setattr(threema, "transport", httpx.MockTransport(hang))
    _, _, out = await _send(gw, 40)
    assert len(asked) == sum(r.maybe for r in out) <= threema.SIMPLE_AT_ONCE
    assert {(r.ok, r.error) for r in out} == {(False, "timeout")}


async def test_a_confirmation_beside_the_change_to_end_to_end_is_paused_too(admin_client, gw):
    out = await _basic(admin_client, gw)
    cid = await _threema_channel(admin_client)
    gw.person(ANNA)
    rid = (await admin_client.post(f"/api/admin/notify/channels/{cid}/threema", json={"threema_id": ANNA})).json()["items"][0]["id"]
    await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/code", json={"lang": "de"})
    code = re.search(r"(\d{6})", gw.texts(ANNA)[-1]).group(1)
    async with db.session() as s:
        row = await s.get(NotifyThreemaRecipient, uuid.UUID(rid), with_for_update=True, populate_existing=True)
        await threema_channel.verify(s, row, code, None)
        await s.flush()
        change = asyncio.create_task(_set_up(admin_client, gw, mode="e2e", rev=out["rev"]))
        await asyncio.wait({change}, timeout=0.5)
        await s.commit()
    await change
    r = (await _list(admin_client, cid))[ANNA]
    assert (r["status"], r["pause_reason"]) == ("paused", "mode_changed")


# ---------------------------------------------------------------- a pasted list


async def test_several_recipients_are_added_at_once_all_unconfirmed(admin_client, gw):
    await _basic(admin_client, gw)
    cid = await _threema_channel(admin_client)
    await _verified(admin_client, gw, cid, ANNA)
    url = f"/api/admin/notify/channels/{cid}/threema/bulk"
    items = [{"threema_id": "klmn2345", "label": "Mia"}, {"threema_id": ANNA, "label": "neu"}, {"threema_id": "PQRS6789", "label": " Ben  B "}, {"threema_id": "KLMN2345"}]
    r = await admin_client.post(url, json={"items": items})
    assert r.status_code == 200, r.text
    assert r.json()["added"] == 2 and r.json()["skipped"] == [ANNA, "KLMN2345"]
    assert [(x["threema_id"], x["label"], x["status"]) for x in r.json()["items"]] == [
        (ANNA, "Bereitschaft", "verified"),  # as it was
        ("KLMN2345", "Mia", "new"),
        ("PQRS6789", "Ben B", "new"),
    ]
    async with db.session() as s:
        details = [a.details for a in await s.scalars(select(AuditEntry).where(AuditEntry.action == "channel.changed"))]
    assert [d["recipients_added"] for d in details if "recipients_added" in d] == [["KLMN2345", "PQRS6789"]]
    # none of them gets a story before its code is confirmed
    src = await _source()
    await _rule(admin_client, "Alles", [cid], severities=[])
    await _stories(src, "high")
    await _dispatch()
    assert {to for to, _ in gw.received} == {ANNA}


async def test_a_list_with_a_wrong_id_or_too_many_adds_nothing(admin_client, gw):
    cid = await _threema_channel(admin_client)
    url = f"/api/admin/notify/channels/{cid}/threema/bulk"
    for bad in ("ABC", GW_ID):  # a Gateway ID is nobody's app
        r = await admin_client.post(url, json={"items": [{"threema_id": ANNA}, {"threema_id": bad}]})
        assert r.status_code == 422 and _code(r) == "threema_invalid_id"
    many = [{"threema_id": f"PERS{i:04d}"} for i in range(threema_channel.MAX_RECIPIENTS + 1)]
    r = await admin_client.post(url, json={"items": many})
    assert r.status_code == 422 and _code(r) == "threema_limit"
    assert await _list(admin_client, cid) == {}
    r = await admin_client.post(url, json={"items": many[:-1]})
    assert r.status_code == 200 and r.json()["added"] == threema_channel.MAX_RECIPIENTS
    assert (await admin_client.post(url, json={"items": []})).status_code == 422
    # only a Threema channel, only an admin
    r = await admin_client.post("/api/admin/notify/channels", json={"name": "x", "type": "ntfy", "url": "https://ntfy.example.org", "topic": "thema"})
    async with db.session() as s:
        other = await s.scalar(select(NotifyChannel.id).where(NotifyChannel.type != "threema"))
    if other:
        assert (await admin_client.post(f"/api/admin/notify/channels/{other}/threema/bulk", json={"items": many[:1]})).status_code == 404
