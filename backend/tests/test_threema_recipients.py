"""Threema: who gets what after a partial failure (marks per story, a recipient that keeps failing, forwards), and the
states of the Gateway's key, ID, secret and credits that decide whether anything is sent at all."""

import asyncio
import re
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest
from nacl.public import PrivateKey
from sqlalchemy import delete, select, update
from test_notify import _dispatch, _rule, _source, _stories
from test_threema import ANNA, BC_KEY, BERT, GW_ID, SECRET, _check, _code, _personal_on, _recipient, _set_up, _threema_channel, _unpause, _verified, gw  # noqa: F401

from app import db, forward, main, notify, threema, threema_broadcast, threema_channel
from app import settings as settings_store
from app.models import AuditEntry, DeliveryLog, NotifyChannel, NotifyThreemaRecipient, Team, TeamMember

# ruff: noqa: F811


async def _two(c, g) -> tuple[str, str, str, object]:
    await _set_up(c, g)
    cid = await _threema_channel(c)
    a, b = await _verified(c, g, cid, ANNA), await _verified(c, g, cid, BERT)
    src = await _source()
    await _rule(c, "Alles", [cid], severities=[])
    return cid, a, b, src


async def _target(cid: str) -> notify.Target:
    async with db.session() as s:
        return await notify.prepare(s, await s.get(NotifyChannel, uuid.UUID(cid)))


async def _settle(t: notify.Target, now: datetime | None = None) -> None:
    async with db.session() as s:
        for st in threema_channel.settle(t, now):
            await s.execute(st)
        await s.commit()
    t.outcomes.clear()


async def _section(**values) -> None:
    async with db.session() as s:
        cfg = await settings_store.get(s, threema.SECTION)
        await settings_store.put(s, threema.SECTION, {**cfg, **values})
        await s.commit()


def _n(g, tid: str, text: str) -> int:
    return sum(text in t for t in g.texts(tid))


# ---------------------------------------------------------------- marks per story


async def test_a_story_a_recipient_got_in_a_summary_never_comes_again_alone(admin_client, gw):
    cid, rid, _, src = await _two(admin_client, gw)
    gw.bulk_errors[BERT] = 429
    stories = await _stories(src, "high", "high", "high", "high", title="NEU {n}")
    await _dispatch()  # one summary of four – Anna has it
    assert len(gw.texts(ANNA)) == 2
    # two of them are gone until the retry: what is left of the message comes again – only to Bert
    async with db.session() as s:
        for st in stories[:2]:
            await s.delete(await s.merge(st))
        await s.commit()
    gw.bulk_errors.clear()
    await _unpause()
    await _dispatch()
    assert len(gw.texts(ANNA)) == 2 and len(gw.texts(BERT)) == 2
    assert [f"NEU {n}" in gw.texts(BERT)[1] for n in range(4)] == [False, False, True, True]
    assert len((await _recipient(rid)).sent) == 4


async def test_a_summary_after_a_partial_failure_marks_every_story_and_can_leave_out_the_known_ones(admin_client, gw):
    cid, rid, _, _ = await _two(admin_client, gw)
    t = await _target(cid)
    await threema_channel.send(t, "EINS", "news:1")
    await _settle(t)
    # more arrived since: Bert (who misses nothing here) and Anna both know story 1 – `rest` renders what is new to them
    t = await _target(cid)
    await threema_channel.send(t, "ganze Sammlung", "news:1,news:2,vendor:3", rest=lambda have: f"ohne {sorted(have)}")
    await _settle(t)
    assert gw.texts(ANNA)[-1] == "ohne ['news:1']"
    t = await _target(cid)
    n = len(gw.requests)
    for key in ("news:2", "vendor:3", "news:1,news:2", "news:1,news:2,vendor:3"):
        await threema_channel.send(t, "nochmal", key)
    assert len(gw.requests) == n  # nobody misses anything


@pytest.mark.parametrize("logged", [True, False])
async def test_after_a_partial_failure_each_recipient_gets_exactly_what_is_missing(admin_client, gw, logged):
    """Anna has the first story, Bert has none of the twelve: the round brings Anna eleven, Bert all – also when the log
    no longer knows of the first try (then as one summary, with Anna's text counting only what is new to her)."""
    _, _, _, src = await _two(admin_client, gw)
    gw.bulk_errors[BERT] = 429
    (first,) = await _stories(src, "critical", title="Zuerst")
    await _dispatch()
    gw.bulk_errors.clear()
    rest = await _stories(src, *["high"] * 11, title="Story {n}.")
    if not logged:
        async with db.session() as s:
            await s.execute(delete(DeliveryLog))
            await s.commit()
    await _unpause()
    await _dispatch()
    anna, bert = gw.texts(ANNA)[1:], gw.texts(BERT)[1:]  # [0] is the code
    assert _n(gw, ANNA, "Zuerst") == 1 and _n(gw, BERT, "Zuerst") == 1
    assert len(anna) == 2 and "11 neue" in anna[1] and anna[1].count("• ") == 10 and "1 weitere" in anna[1]
    assert str(first.id) not in anna[1] and all(str(x.id) in anna[1] for x in rest)  # the link opens exactly the eleven
    if logged:
        assert len(bert) == 2 and {"11 neue" in x for x in bert} == {True, False}
    else:
        assert len(bert) == 1 and "12 neue" in bert[0] and "2 weitere" in bert[0] and str(first.id) in bert[0]
    n = len(gw.requests)
    await _dispatch()
    assert len(gw.requests) == n


async def test_what_a_summary_did_not_list_still_reaches_who_misses_only_that(admin_client, gw):
    """Twelve stories, ten listed: a recipient that has exactly those gets the other two by name."""
    stories = [notify.replace(notify.EXAMPLE, id=str(uuid.uuid4()), title=f"Story {n}.") for n in range(12)]
    m = notify.summary([(x, "news", uuid.uuid4()) for x in stories], "de", [])
    assert len(m.stories) == 10 and len(m.more) == 2 and m.total == 12
    text = notify._threema_rest({f"news:{x.id}" for x in m.stories}, m.label, [*m.stories, *m.more], m.total, "de", m.refs)
    assert "2 neue" in text and all(x.title in text for x in m.more) and "weitere" not in text
    left = m.without({f"news:{x.id}" for x in m.stories})
    assert left.total == 2 and left.stories == m.more and m.without(set(m.marks)) is None


async def test_marks_of_the_first_prerelease_still_count(admin_client, gw):
    """Until 0.1.62-rc.1 a recipient kept one hash per message: that of the whole key."""
    import hashlib

    cid, rid, _, _ = await _two(admin_client, gw)
    old = [hashlib.sha256(k.encode()).hexdigest()[:24] for k in ("news:1", "news:2,news:3")]
    async with db.session() as s:
        await s.execute(update(NotifyThreemaRecipient).values(sent=old))
        await s.commit()
    t = await _target(cid)
    n = len(gw.requests)
    await threema_channel.send(t, "x", "news:1")
    await threema_channel.send(t, "x", "news:2,news:3")
    assert len(gw.requests) == n
    await threema_channel.send(t, "neu", "news:4")
    await _settle(t)
    assert gw.texts(ANNA)[-1] == "neu" and (await _recipient(rid)).sent == [*old, threema_channel.mark("news:4")]


async def test_a_test_message_beside_the_round_does_not_take_its_marks_back(admin_client, gw):
    cid, rid, _, _ = await _two(admin_client, gw)
    test, round_ = await _target(cid), await _target(cid)  # both read the recipients before anything went out
    gw.bulk_errors[BERT] = 429
    with pytest.raises(notify.NotifyError) as e:
        await threema_channel.send(round_, "Meldung", "news:1")
    assert e.value.partial is True
    await _settle(round_)
    gw.bulk_errors.clear()
    await threema_channel.send(test, "Test", "")
    await _settle(test)
    await threema_channel.send(await _target(cid), "Meldung", "news:1")
    assert gw.texts(ANNA).count("Meldung") == 1 and gw.texts(BERT).count("Meldung") == 1


async def test_only_the_last_marks_are_kept_but_all_of_one_message(admin_client, gw, monkeypatch):
    monkeypatch.setattr(threema_channel, "SENT_KEEP", 3)
    cid, rid, _, _ = await _two(admin_client, gw)
    m = threema_channel.mark
    for key, want in (("news:1", [1]), ("news:2,news:3", [1, 2, 3]), ("news:4", [2, 3, 4]), ("news:5,news:6,news:7,news:8,news:9", [5, 6, 7, 8, 9])):
        t = await _target(cid)
        await threema_channel.send(t, "x", key)
        await _settle(t)
        assert (await _recipient(rid)).sent == [m(f"news:{i}") for i in want], key


# ---------------------------------------------------------------- a recipient that keeps failing


async def test_a_recipient_threema_keeps_refusing_is_paused_and_resumed(admin_client, gw):
    cid, rid_a, rid, _ = await _two(admin_client, gw)
    start = datetime.now(UTC)
    gw.bulk_errors[BERT] = 400

    async def attempt(minutes: int, key: str = "news:1") -> None:
        t = await _target(cid)
        with pytest.raises(notify.NotifyError):
            await threema_channel.send(t, "Meldung", key)
        await _settle(t, start + timedelta(minutes=minutes))

    for minutes in (0, 2, 6, 14, 30):  # often, but not long enough
        await attempt(minutes)
    r = await _recipient(rid)
    assert (r.state, r.failures, r.last_error) == ("verified", 5, "refused")
    await attempt(62)
    r = await _recipient(rid)
    assert (r.state, r.pause_reason) == ("paused", "failing")
    assert (await _recipient(rid_a)).state == "verified" and gw.texts(ANNA).count("Meldung") == 1
    # paused: he costs nothing and holds up nobody
    t = await _target(cid)
    assert [x.threema_id for x in t.threema] == [ANNA]
    await threema_channel.send(t, "Meldung", "news:1")
    item = next(x for x in (await admin_client.get(f"/api/admin/notify/channels/{cid}/threema")).json()["items"] if x["id"] == rid)
    assert item["status"] == "paused" and item["pause_reason"] == "failing" and item["last_error"] == "refused"
    # resumed by an admin, without a new code – on the record
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/resume")
    assert r.status_code == 200 and next(x for x in r.json()["items"] if x["id"] == rid)["status"] == "verified"
    r = await _recipient(rid)
    assert (r.failures, r.failing_since, r.last_error) == (0, None, None)
    async with db.session() as s:
        assert any((a.details or {}).get("recipient_resumed") == BERT for a in await s.scalars(select(AuditEntry)))
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/resume")
    assert r.status_code == 409 and _code(r) == "threema_not_failing"
    # a message that arrives starts the count anew
    await attempt(100, "news:2")
    gw.bulk_errors.clear()
    t = await _target(cid)
    await threema_channel.send(t, "Meldung", "news:2")
    await _settle(t)
    assert (await _recipient(rid)).failures == 0


@pytest.mark.parametrize("what", ["throttled", "credits", "everybody", "request"])
async def test_a_failure_that_is_not_the_recipients_own_never_counts(admin_client, gw, what):
    cid, rid_a, rid, _ = await _two(admin_client, gw)
    if what == "throttled":
        gw.bulk_errors[BERT] = 429
    elif what == "credits":
        gw.bulk_errors[BERT] = 402
    elif what == "everybody":  # the Gateway ID is not set up for end-to-end: every item says 400
        gw.bulk_errors |= {ANNA: 400, BERT: 400}
    else:
        gw.status = 500
    t = await _target(cid)
    with pytest.raises(notify.NotifyError):
        await threema_channel.send(t, "Meldung", "news:1")
    await _settle(t)
    assert (await _recipient(rid)).failures == 0 and (await _recipient(rid_a)).failures == 0


async def test_a_resume_is_only_for_the_gateway_the_recipient_confirmed(admin_client, reader_client, gw):
    cid, _, rid, _ = await _two(admin_client, gw)
    async with db.session() as s:
        await s.execute(update(NotifyThreemaRecipient).values(state="paused", pause_reason="failing"))
        await s.commit()
    assert (await reader_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/resume")).status_code == 403
    await admin_client.put("/api/admin/notify/threema", json={"enabled": True, "gateway_id": "*OTHERID", "secret": SECRET})
    assert (await _recipient(rid)).pause_reason == "gateway_changed"
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/resume")
    assert r.status_code == 409 and _code(r) == "threema_not_failing"


# ---------------------------------------------------------------- forwards


async def test_a_forward_that_reached_only_some_goes_only_to_the_others(admin_client, reader_client, gw):
    cid, rid, _, src = await _two(admin_client, gw)
    async with db.session() as s:
        for r in await s.scalars(select(NotifyThreemaRecipient)):
            r.label = "Anna Bereitschaft" if str(r.id) == rid else ""
        await settings_store.put(s, "teams", {"enabled": True, "welcome_mail": False})
        t = Team(name="SOC", forward_channel_id=uuid.UUID(cid))
        s.add(t)
        await s.flush()
        s.add(TeamMember(team_id=t.id, user_id=reader_client.user.id, origin="manual"))
        await s.commit()
        tid = str(t.id)
    story = (await _stories(src, "high", title="WEITER"))[0]
    body = {"team_id": tid, "story_id": str(story.id), "comment": "", "lang": "de"}
    gw.bulk_errors[BERT] = 429
    r = await reader_client.post("/api/forward", json=body)
    d = r.json()["detail"]
    assert r.status_code == 502 and (d["code"], d["detail"]) == ("forward_partial", "rate_limited")
    assert (d["reached"], d["missing"]) == (["Anna Bereitschaft"], ["BE••••78"])  # no full Threema ID for a reader
    gw.bulk_errors.clear()
    r = await reader_client.post("/api/forward", json=body)
    assert r.status_code == 200 and r.json()["missing"] == [], r.text
    assert (_n(gw, ANNA, "WEITER"), _n(gw, BERT, "WEITER")) == (1, 1)
    # later on purpose once more: a new forward, to everybody
    forward._recent.clear()
    assert (await reader_client.post("/api/forward", json=body)).status_code == 200
    assert (_n(gw, ANNA, "WEITER"), _n(gw, BERT, "WEITER")) == (2, 2)
    # nobody reached: the plain failure
    forward._recent.clear()
    gw.status = 500
    r = await reader_client.post("/api/forward", json=body)
    assert r.status_code == 502 and _code(r) == "forward_failed"


def _forward(**kw) -> forward.Forward:
    base = dict(sender="Anna", team="SOC", comment="", title="Titel", summary="", url="https://news.example.org/a", link="https://news.corp.example/?story=1", severity="high", source="Feed", published_at=None)
    return forward.Forward(**(base | kw))


def test_a_long_forward_keeps_the_link_to_cobe_news():
    long_url = "https://news.example.org/" + "a" * 1400
    out = forward.render_threema(_forward(comment="ü" * 1000, url=long_url, summary="Beschreibung " * 30), "de")
    assert out.endswith("https://news.corp.example/?story=1") and "ü" * 1000 in out and long_url not in out
    assert len(out.encode()) <= threema.TEXT_MAX
    # a comment that fills the message alone is cut – still with the link
    out = forward.render_threema(_forward(comment="語" * 1000, title="題" * 300), "de")
    assert out.endswith("https://news.corp.example/?story=1") and "…" in out and len(out.encode()) <= threema.TEXT_MAX
    # nothing to cut: everything is in it
    out = forward.render_threema(_forward(comment="Bitte prüfen", summary="Kurz."), "de")
    assert "Bitte prüfen" in out and "Kurz." in out and "https://news.example.org/a" in out


# ---------------------------------------------------------------- the Gateway's key, ID and secret


async def test_the_same_key_typed_again_repairs_an_unreadable_one(admin_client, gw):
    """Another SECRET_KEY (a restore): the stored values cannot be read – the key is the only one the ID can have."""
    await _set_up(admin_client, gw)
    await _check(admin_client)  # confirmed, so it counts as in use
    await _section(secret_enc="not-a-ciphertext", private_key_enc="not-a-ciphertext")
    g = (await admin_client.get("/api/admin/notify/threema")).json()
    assert g["unreadable"] is True and g["ready"] is False and g["key_confirmed"] is True
    r = await admin_client.put("/api/admin/notify/threema", json={"enabled": True, "gateway_id": GW_ID, "secret": SECRET, "private_key": bytes(gw.gw_key).hex()})
    assert r.status_code == 200 and r.json()["unreadable"] is False and r.json()["ready"] is True and r.json()["key_confirmed"] is True
    assert (await _check(admin_client))["ok"] is True


async def test_a_key_proven_wrong_holds_the_sending_one_that_cannot_be_checked_does_not(admin_client, gw):
    await admin_client.put("/api/admin/notify/threema", json={"enabled": True, "gateway_id": GW_ID, "secret": SECRET, "private_key": bytes(PrivateKey.generate()).hex()})
    gw.person(ANNA)
    from app import threema_api

    r = (await admin_client.post("/api/admin/notify/threema/test", json={"to": ANNA})).json()
    assert r["ok"] is False and r["error"] == "key_mismatch" and r["key_match"] is False and r["credits"] == 1000
    assert not gw.texts(ANNA)  # no test message nobody could read
    g = (await admin_client.get("/api/admin/notify/threema")).json()
    assert g["ready"] is False and g["key_mismatch"] is True
    async with db.session() as s:
        with pytest.raises(threema.ThreemaError) as e:
            await threema.gateway(s)
    assert (e.value.code, e.value.detail) == ("not_configured", "key_mismatch")
    # the right key: the note no longer counts; Threema does not name the key of a Gateway ID (not known whether it does)
    await admin_client.put("/api/admin/notify/threema", json={"enabled": True, "gateway_id": GW_ID, "private_key": bytes(gw.gw_key).hex(), "replace_key": True})
    for status in (404, 401, 403, 400):
        real = gw.handler

        def handler(req: httpx.Request, status=status, real=real) -> httpx.Response:
            return httpx.Response(status) if req.url.path == f"/pubkeys/{GW_ID}" else real(req)

        threema.transport = httpx.MockTransport(handler)
        threema_api.reset()
        r = (await admin_client.post("/api/admin/notify/threema/test", json={"to": ANNA})).json()
        assert r["ok"] is True and r["key_match"] is None and r["sent"] is True, status
        g = (await admin_client.get("/api/admin/notify/threema")).json()
        assert g["ready"] is True and g["key_mismatch"] is False and g["key_confirmed"] is False and g["key_replaced"] is False
    # no proper answer at all is an error of the check, not "cannot be checked"
    threema.transport = httpx.MockTransport(lambda req: httpx.Response(503) if req.url.path == f"/pubkeys/{GW_ID}" else real(req))
    r = await _check(admin_client)
    assert r["ok"] is False and r["error"] == "http"


async def test_a_code_of_the_old_sender_is_void_when_the_id_changed_while_it_was_on_its_way(admin_client, gw, monkeypatch):
    out = await _set_up(admin_client, gw)
    cid = await _threema_channel(admin_client)
    gw.person(ANNA)
    rid = (await admin_client.post(f"/api/admin/notify/channels/{cid}/threema", json={"threema_id": ANNA})).json()["items"][0]["id"]
    real = threema.send_text

    async def send_text(*a, **kw):
        res = await real(*a, **kw)
        r = await admin_client.put("/api/admin/notify/threema", json={"enabled": True, "gateway_id": "*OTHERID", "secret": SECRET, "rev": out["rev"]})
        assert r.status_code == 200
        return res

    monkeypatch.setattr(threema_channel.threema, "send_text", send_text)
    assert (await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/code", json={})).status_code == 200
    monkeypatch.setattr(threema_channel.threema, "send_text", real)
    monkeypatch.setattr(threema, "public_key", lambda *a, **kw: asyncio.sleep(0, bytes(gw.people[ANNA].public_key)))  # the fake answers the old ID only
    code = re.search(r"ist (\d{6})\.", gw.texts(ANNA)[-1]).group(1)
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/verify", json={"code": code})
    assert r.status_code == 422 and _code(r) == "threema_code_expired"
    rec = await _recipient(rid)
    assert rec.state == "new" and rec.code_hash is None


async def test_an_emptied_gateway_id_takes_its_secret_along(admin_client, gw):
    out = await _set_up(admin_client, gw)
    r = await admin_client.put("/api/admin/notify/threema", json={"enabled": False, "gateway_id": "", "rev": out["rev"]})
    assert r.status_code == 200 and r.json()["secret_set"] is False and r.json()["private_key_set"] is True
    r = await admin_client.put("/api/admin/notify/threema", json={"enabled": True, "gateway_id": "*OTHERID", "rev": r.json()["rev"]})
    assert r.status_code == 422 and _code(r) == "threema_incomplete"


# ---------------------------------------------------------------- credits


async def test_no_credits_for_a_link_code_says_so_and_is_noted(admin_client, reader_client, gw):
    await _personal_on()
    await _set_up(admin_client, gw)
    gw.person(ANNA)
    gw.status = 402
    r = await reader_client.post("/api/me/threema/link", json={"threema_id": ANNA})
    assert r.status_code == 502 and _code(r) == "threema_no_credits"
    assert (await admin_client.get("/api/admin/notify/threema")).json()["credits"] == 0
    assert (await reader_client.get("/api/me/threema")).json()["state"] == "none"  # nothing else kept


async def test_the_credits_step_runs_every_round_and_asks_only_when_due(admin_client, gw, monkeypatch):
    ran, clock = [], [100_000.0]

    async def step(name, fn):  # noqa: ANN001
        ran.append(name)

    monkeypatch.setattr(main, "_step", step)
    monkeypatch.setattr(main, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    loop = main.FetchLoop()
    for _ in range(2):
        await loop.round()
        clock[0] += 60
    assert ran.count("threema credits") == 2 and ran.count("prune") == 1
    # a try that got no answer is not repeated every round
    await _set_up(admin_client, gw)
    asked = lambda: sum(q.url.path == "/credits" for q in gw.requests)  # noqa: E731
    monkeypatch.setattr(threema, "credits", _failing(threema.credits))
    now = datetime.now(UTC)
    async with db.session() as s:
        for minutes, n in ((0, 1), (1, 1), (14, 1), (16, 2)):
            assert await threema.check_credits(s, now=now + timedelta(minutes=minutes)) is None
            assert asked() == n, minutes


def _failing(real):  # noqa: ANN001, ANN202
    async def credits(gate):  # noqa: ANN001, ANN202
        await real(gate)
        raise threema.ThreemaError("timeout")

    return credits


# ---------------------------------------------------------------- the Broadcast picker


async def test_the_picker_shows_nicknames_and_leaves_out_what_is_deleted(monkeypatch):
    def h(req: httpx.Request) -> httpx.Response:
        rows = [{"id": "aaaaaaaaaa", "name": "Alt", "state": "deleted"}, {"id": "bbbbbbbbbb", "name": "Neu", "state": "active"}]
        if req.url.path.endswith("/identities"):
            return httpx.Response(200, json={"identities": [{"id": "xxyyzz0099", "threemaId": "*BCAST01", "nickname": "SOC"}, {"id": "xxyyzz0100", "threemaId": "*BCAST02"}]})
        return httpx.Response(200, json={"groups" if req.url.path.endswith("/groups") else "distributionLists": rows})

    monkeypatch.setattr(threema_broadcast, "transport", httpx.MockTransport(h))
    got = await threema_broadcast.targets(BC_KEY, "xxyyzz0099")
    assert [x["name"] for x in got["lists"]] == ["Neu"] and [x["name"] for x in got["groups"]] == ["Neu"]
    assert [(x["name"], x["threema_id"]) for x in await threema_broadcast.identities(BC_KEY)] == [("SOC", "*BCAST01"), ("", "*BCAST02")]


# ---------------------------------------------------------------- the migration


async def test_migration_0053_down_and_up(admin_client, gw):
    from alembic import command

    cid, rid, _, _ = await _two(admin_client, gw)
    async with db.session() as s:
        await s.execute(update(NotifyThreemaRecipient).where(NotifyThreemaRecipient.id == uuid.UUID(rid)).values(state="paused", pause_reason="failing", failures=7))
        await s.commit()
    async with db.engine().begin() as conn:
        await conn.run_sync(lambda c: command.downgrade(db.alembic_config(c), "0050"))
    async with db.engine().begin() as conn:
        await conn.run_sync(lambda c: command.upgrade(db.alembic_config(c), "head"))
    r = await _recipient(rid)
    assert (r.state, r.pause_reason, r.failures, r.failing_since) == ("verified", None, 0, None)
