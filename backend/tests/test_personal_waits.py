# ruff: noqa: F811 - the fixtures of test_personal and test_threema are imported and used by name
"""What waits for a person stays theirs (app/personal.py, app/personal_news.py; 0.1.62): the Gateway not ready is a pause
for Threema (what waited is sent afterwards, what came meanwhile is not), a person moved to another team keeps what is
queued, the collecting time goes by the event's own time, and an account switched on again starts from then on."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from test_notify import _source
from test_personal import HOUR, _dispatch, _event, _person, _rows, _switch, _team, _ways, mails  # noqa: F401
from test_quiet_absence import NIGHT, _away, _next_local, _schedule, freeze
from test_rule_filters import _news
from test_threema import ANNA, _link, _personal_on, _set_up, gw  # noqa: F401

from app import db, personal, personal_news, quiet, threema
from app import settings as settings_store
from app.models import PersonNotify, TeamMember, User


async def _threema_person(admin, reader, gw):  # noqa: ANN001, ANN202
    await _personal_on()
    await _set_up(admin, gw)
    await _team([reader.user])
    await _link(reader, gw, ANNA)
    r = await reader.put("/api/me/vendor-notify", json={"threema_on": True, "kinds": ["vendor_vuln"], "min_severity": "info", "lang": "de"})
    assert r.status_code == 200, r.text


async def _gateway(admin, on: bool) -> None:  # noqa: ANN001
    cur = (await admin.get("/api/admin/notify/threema")).json()
    r = await admin.put("/api/admin/notify/threema", json={"enabled": on, "gateway_id": cur["gateway_id"], **({"rev": cur["rev"]} if "rev" in cur else {})})
    assert r.status_code == 200, r.text
    assert r.json()["enabled"] is on


async def test_a_short_gateway_switch_off_does_not_lose_what_waits(admin_client, reader_client, gw, monkeypatch):
    await _threema_person(admin_client, reader_client, gw)
    before = len(gw.texts(ANNA))
    await _schedule(reader_client.user, **NIGHT)
    monkeypatch.setattr(quiet, "hold", lambda schedule, way, at: (True, None))
    ev = await _event("panos", title="In der Nacht")
    await _dispatch()
    assert [r.status for r in await _rows(event_id=ev)] == ["pending"]
    await _gateway(admin_client, False)
    await _dispatch()
    await _gateway(admin_client, True)
    monkeypatch.setattr(quiet, "hold", lambda schedule, way, at: (False, None))  # morning, whatever the clock says
    personal.reset()
    await _dispatch()
    assert len(gw.texts(ANNA)) == before + 1, [(r.status, r.error) for r in await _rows(event_id=ev)]


async def test_gateway_off_period_is_not_sent_afterwards(admin_client, reader_client, gw):
    await _threema_person(admin_client, reader_client, gw)
    before = len(gw.texts(ANNA))
    await _gateway(admin_client, False)
    await _dispatch()
    for n in range(3):
        await _event("panos", title=f"Waehrend es aus war {n}")
    await _dispatch()
    await _gateway(admin_client, True)
    personal.reset()
    await _dispatch()
    assert len(gw.texts(ANNA)) == before, gw.texts(ANNA)[-1]
    await _event("panos", title="Wieder an")
    await _dispatch()
    assert len(gw.texts(ANNA)) == before + 1 and "Wieder an" in gw.texts(ANNA)[-1] and "Waehrend" not in gw.texts(ANNA)[-1]


async def test_an_event_between_the_switch_on_and_the_next_round_is_sent(admin_client, reader_client, gw):
    await _threema_person(admin_client, reader_client, gw)
    before = len(gw.texts(ANNA))
    await _gateway(admin_client, False)
    await _dispatch()
    await _gateway(admin_client, True)
    await _event("panos", title="Gleich nach dem Einschalten")
    await _dispatch()
    assert len(gw.texts(ANNA)) == before + 1


async def test_not_allowed_any_more_is_no_pause(admin_client, reader_client, gw, monkeypatch):
    """The admin takes the way away: what waits is dropped, as before."""
    await _threema_person(admin_client, reader_client, gw)
    await _schedule(reader_client.user, **NIGHT)
    monkeypatch.setattr(quiet, "hold", lambda schedule, way, at: (True, None))
    ev = await _event("panos")
    await _dispatch()
    async with db.session() as s:
        cur = await settings_store.get(s, "teams")
        await settings_store.put(s, "teams", {**cur, "personal_threema": False})
        await s.commit()
    await _dispatch()
    assert [(r.status, r.error) for r in await _rows(event_id=ev)] == [("skipped", "way_off")]


async def test_a_deputy_whose_only_way_pauses_does_not_take_it(admin_client, reader_client, gw, mails):
    await _threema_person(admin_client, reader_client, gw)
    async with db.session() as s:
        cur = await settings_store.get(s, "teams")
        await settings_store.put(s, "teams", {**cur, "personal_email": True})
        await s.commit()
    a = await _person("anja")
    async with db.session() as s:
        tid = await s.scalar(select(TeamMember.team_id).limit(1))
        s.add(TeamMember(team_id=tid, user_id=a.id, origin="manual", added_at=datetime.now(UTC) - HOUR))
        await s.commit()
    await _ways(a, email=True)
    await _away(a, reader_client.user)
    await _gateway(admin_client, False)
    await _event("panos")
    await _dispatch()
    assert [m["to"][0] for m in mails.sent] == ["anja@corp.example"]


async def test_security_stories_wait_out_the_pause_and_nothing_from_it_comes(admin_client, reader_client, gw, monkeypatch):
    await _personal_on()
    async with db.session() as s:
        cur = await settings_store.get(s, "teams")
        await settings_store.put(s, "teams", {**cur, "personal_news": True})
        await s.commit()
    await _set_up(admin_client, gw)
    await _link(reader_client, gw, ANNA)
    body = {"email_on": False, "teams_on": False, "threema_on": True, "severities": [], "sources": [], "topics": [], "systems": [], "keywords": [], "exclude": [], "lang": "de"}
    assert (await reader_client.put("/api/me/news-notify", json=body)).status_code == 200
    src = await _source()

    async def go() -> None:
        async with db.session() as s:
            await personal_news.dispatch(s)

    before = len(gw.texts(ANNA))
    with monkeypatch.context() as m:
        m.setattr(quiet, "hold", lambda schedule, way, at: (True, None))  # quiet hours: it waits
        await _news(src, "Vor der Pause")
        await go()
        await _gateway(admin_client, False)
        await go()
        await _news(src, "In der Pause")
        await go()
        await _gateway(admin_client, True)
        await _news(src, "Nach der Pause")
        await go()
    await go()
    got = "\n".join(gw.texts(ANNA)[before:])
    assert "Vor der Pause" in got and "Nach der Pause" in got and "In der Pause" not in got, got


async def test_leaving_one_of_two_teams_keeps_what_waits(admin_client, mails, monkeypatch):
    await _switch()
    a = await _person("anja")
    t1, _ = await _team([a], name="Netz")
    t2, _ = await _team([], name="Firewall")
    await _ways(a, email=True)
    await _schedule(a, **NIGHT)
    monkeypatch.setattr(quiet, "hold", lambda schedule, way, at: (True, None))
    ev = await _event("panos", title="Nachts")
    await _dispatch()
    assert mails.sent == [] and [r.status for r in await _rows(event_id=ev)] == ["pending"]
    # the morning before the quiet hours end: the admin moves anja to the other team that has the same product
    assert (await admin_client.put(f"/api/admin/teams/{t2}/members/{a.id}")).status_code == 200
    assert (await admin_client.delete(f"/api/admin/teams/{t1}/members/{a.id}")).status_code == 200
    monkeypatch.setattr(quiet, "hold", lambda schedule, way, at: (False, None))  # morning, whatever the clock says
    personal.reset()
    await _dispatch()
    assert len(mails.sent) == 1, [(r.status, r.error) for r in await _rows(event_id=ev)]


async def test_collected_time_takes_what_came_before_it(mails, monkeypatch):
    await _switch()
    a = await _person("anja")
    await _team([a])
    await _ways(a, email=True)
    await _schedule(a, daily={"email": "08:00"}, tz="Europe/Berlin")
    eight = _next_local(8)
    ev = await _event("panos", title="Kurz vor acht", at=eight - timedelta(seconds=10))
    freeze(monkeypatch, personal, eight + timedelta(seconds=20))
    await _dispatch()
    freeze(monkeypatch, personal, eight + timedelta(hours=12))
    personal.reset()
    await _dispatch()
    assert len(mails.sent) == 1, [(r.status, r.created_at - eight) for r in await _rows(event_id=ev)]


async def test_an_account_switched_on_again_starts_from_then_on(mails):
    await _switch()
    a = await _person("anja")
    await _team([a])
    await _ways(a, email=True)

    async def active(on: bool) -> None:
        async with db.session() as s:
            await s.execute(update(User).where(User.id == a.id).values(is_active=on))
            await s.commit()

    await active(False)
    for n in range(3):
        await _event("panos", title=f"Waehrend das Konto aus war {n}")
        await _dispatch()
    await active(True)
    personal.reset()
    await _dispatch()
    assert mails.sent == []
    await _event("panos", title="Wieder da")
    await _dispatch()
    assert len(mails.sent) == 1
    async with db.session() as s:
        assert (await s.get(PersonNotify, a.id)).email_on is True


async def test_a_key_that_does_not_fit_is_a_pause_too(admin_client, reader_client, gw, monkeypatch):
    """"Prüfen" saw another key at Threema (threema.ready false): what waited goes out once it fits, what came
    meanwhile does not."""
    await _threema_person(admin_client, reader_client, gw)
    before = len(gw.texts(ANNA))
    await _schedule(reader_client.user, **NIGHT)
    monkeypatch.setattr(quiet, "hold", lambda schedule, way, at: (True, None))
    waits = await _event("panos", title="Wartet schon")
    await _dispatch()

    async def mismatch(on: bool) -> None:
        async with db.session() as s:
            cfg = await threema.config(s)
            await settings_store.put(s, "threema", {**cfg, "key_mismatch": threema.key_tag(cfg) if on else ""})
            await s.commit()
            assert threema.ready(await threema.config(s)) is not on

    await mismatch(True)
    monkeypatch.setattr(quiet, "hold", lambda schedule, way, at: (False, None))  # morning, whatever the clock says
    await _dispatch()
    meanwhile = await _event("panos", title="Waehrenddessen")
    personal.reset()
    await _dispatch()
    assert len(gw.texts(ANNA)) == before
    assert [r.status for r in await _rows(event_id=waits)] == ["pending"]
    await mismatch(False)
    personal.reset()
    await _dispatch()
    texts = gw.texts(ANNA)[before:]
    assert len(texts) == 1 and "Wartet schon" in texts[0], [(r.status, r.error) for r in await _rows(event_id=meanwhile)]
