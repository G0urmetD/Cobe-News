# ruff: noqa: F811 - the fixtures of test_personal (mails, web) are imported and used by name
"""What an absent person's deputy gets and what stays with the person (app/personal.py, app/absence.py; 0.1.62): whose
filter decides (the absence's choice), each event decided once – never again for the person when the deputy changes
something later, always for the person when it does not reach the deputy after all –, mutes, and the hints."""

from datetime import UTC, datetime, timedelta

import pytest
from conftest import make_client, sign_in
from sqlalchemy import delete, select, update
from test_personal import _dispatch, _event, _person, _rows, _subscribe, _switch, _team, _ways, mails, web  # noqa: F401
from test_quiet_absence import BERLIN, NIGHT, _away, _next_local, _schedule, freeze

from app import absence, db, personal
from app.models import AuditEntry, PersonAbsence, PersonMute, PersonNotify, TeamMember, TeamProduct, TeamProductMember, User


def _to(mails) -> list[str]:  # noqa: ANN001
    return [m["to"][0].split("@")[0] for m in mails.sent]


async def _states(ev) -> dict:  # noqa: ANN001
    async with db.session() as s:
        names = {u.id: u.username for u in await s.scalars(select(User))}
    return {(names[r.user_id], r.way): (r.status, r.error) for r in await _rows(event_id=ev)}


async def _pair(**ways):  # noqa: ANN003, ANN202
    """anja (e-mail) and dora (e-mail, or `ways`) in one team; its product goes to anja only – dora gets it as deputy."""
    await _switch()
    a, d = await _person("anja"), await _person("dora")
    tid, tps = await _team([a, d])
    await _ways(a, email=True)
    await _ways(d, **(ways or {"email": True}))
    async with db.session() as s:
        await s.execute(update(TeamProduct).where(TeamProduct.id == tps["panos"]).values(all_members=False))
        s.add(TeamProductMember(team_product_id=tps["panos"], user_id=a.id))
        await s.commit()
    return a, d, tid


def _mute(s, u) -> None:  # noqa: ANN001
    s.add(PersonMute(user_id=u.id, kind="product", key="panos", until=datetime.now(UTC) + timedelta(days=7)))


async def _own_filter(u) -> None:  # noqa: ANN001
    """The absence of `u`: the deputy's own filter applies."""
    async with db.session() as s:
        await s.execute(update(PersonAbsence).where(PersonAbsence.user_id == u.id).values(ignore_deputy_filter=False))
        await s.commit()


async def _change(what: str, d, tid) -> None:  # noqa: ANN001
    async with db.session() as s:
        if what == "way_off_on":
            await s.execute(update(PersonNotify).where(PersonNotify.user_id == d.id).values(email_since=datetime.now(UTC)))
        elif what == "way_off":
            await s.execute(update(PersonNotify).where(PersonNotify.user_id == d.id).values(email_on=False))
        elif what == "deactivated":
            await s.execute(update(User).where(User.id == d.id).values(is_active=False))
        elif what == "deleted":
            await s.delete(await s.get(User, d.id))
        elif what == "left_team":
            await s.execute(delete(TeamMember).where(TeamMember.team_id == tid, TeamMember.user_id == d.id))
        await s.commit()


# ---------------------------------------------------------------- decided once


@pytest.mark.parametrize("what", ["way_off_on", "way_off", "deactivated", "left_team"])
async def test_what_the_deputy_got_never_comes_to_the_absent_person_later(mails, what):
    a, d, tid = await _pair()
    await _away(a, d)
    for n in range(3):
        ev = await _event(title=f"Luecke {n}")
    await _dispatch()
    assert _to(mails) == ["dora"]
    assert await _states(ev) == {("dora", "email"): ("sent", None), ("anja", "email"): ("skipped", "deputy")}
    await _change(what, d, tid)
    personal.reset()  # the ten-minute full look
    await _dispatch()
    assert _to(mails) == ["dora"], f"{what}: told twice – {_to(mails)}, {mails.sent[-1]['subject']!r}"


async def test_back_again_and_then_the_deputy_unsubscribes_her_way(admin_client, mails):
    a, d, _ = await _pair()
    await _away(a, d)
    for n in range(3):
        await _event(title=f"Luecke {n}")
    await _dispatch()
    async with db.session() as s:
        assert await absence.end(s, a.id)
        await s.commit()
    personal.reset()
    await _dispatch()
    assert _to(mails) == ["dora"]  # the documented behaviour: nothing again when the absence ends
    await _change("way_off", d, None)
    personal.reset()
    await _dispatch()
    assert _to(mails) == ["dora"], f"told twice after the return: {_to(mails)}, {mails.sent[-1]['subject']!r}"


async def test_the_deputys_account_deleted(mails):
    a, d, _ = await _pair()
    await _away(a, d)
    await _event()
    await _dispatch()
    async with db.session() as s:
        await s.delete(await s.get(User, d.id))
        await s.commit()
    personal.reset()
    await _dispatch()
    assert _to(mails) == ["dora"]


async def test_deputy_gets_a_browser_while_the_members_row_waits(mails, web):
    a, d, _ = await _pair(desktop=True)  # dora: desktop on, no browser subscribed yet
    await _away(a, d)
    ev = await _event(severity="high")
    mails.fail.append("refused")  # anja's mail fails for now: the row waits for its next try
    await _dispatch()
    assert (await _states(ev))[("anja", "email")][0] == "pending"
    mails.fail.clear()
    await _subscribe(d)
    async with db.session() as s:
        for p in await s.scalars(select(PersonNotify)):
            p.state_email = {}
        await s.commit()
    personal.reset()
    await _dispatch()
    assert _to(mails) == ["anja"], await _states(ev)


async def test_members_row_waits_for_the_morning_deputy_gets_a_browser_meanwhile(mails, web, monkeypatch):
    a, d, _ = await _pair(desktop=True)
    await _schedule(a, **NIGHT)
    await _away(a, d)
    night = _next_local(23)
    freeze(monkeypatch, personal, night)
    ev = await _event(severity="high")
    await _dispatch()
    assert {(r.user_id, r.status) for r in await _rows(event_id=ev)} == {(a.id, "pending"), (d.id, "skipped")}
    await _subscribe(d)
    freeze(monkeypatch, personal, _next_local(9, after=night))
    personal.reset()
    await _dispatch()
    assert _to(mails) == ["anja"], await _states(ev)


@pytest.mark.parametrize("what", ["deactivated", "left_team", "way_off", "deleted"])
async def test_what_waits_for_the_deputy_and_never_arrives_comes_to_the_person(mails, monkeypatch, what):
    """dora's quiet hours hold it; before the morning she is out."""
    a, d, tid = await _pair()
    await _schedule(d, **NIGHT)
    await _away(a, d)
    with monkeypatch.context() as m:
        m.setattr(personal.quiet, "hold", lambda schedule, way, at: (True, None))
        ev = await _event()
        await _dispatch()
        assert await _states(ev) == {("dora", "email"): ("pending", None), ("anja", "email"): ("deputy", None)}
    await _change(what, d, tid)
    monkeypatch.setattr(personal.quiet, "hold", lambda schedule, way, at: (False, None))  # morning, whatever the clock says
    personal.reset()
    await _dispatch()
    await _dispatch()
    assert _to(mails) == ["anja"], await _states(ev)


@pytest.mark.parametrize(("error", "to"), [("refused", ["anja"]), ("timeout", [])])
async def test_a_failure_that_delivered_nothing_comes_to_the_person_an_uncertain_one_does_not(mails, monkeypatch, error, to):
    monkeypatch.setattr(personal, "MAX_TRIES", 1)
    a, d, _ = await _pair()
    await _away(a, d)
    mails.fail.append(error)  # to dora – after a timeout it may have arrived
    ev = await _event()
    await _dispatch()
    mails.fail.clear()
    assert (await _states(ev))[("dora", "email")] == ("failed", error)
    await _dispatch()
    assert _to(mails) == to, await _states(ev)


async def test_also_to_me_makes_two_independent_messages(mails):
    a, d, tid = await _pair()
    await _away(a, d, also_me=True)
    ev = await _event()
    await _dispatch()
    assert sorted(_to(mails)) == ["anja", "dora"] and {s for s, _ in (await _states(ev)).values()} == {"sent"}
    await _change("left_team", d, tid)
    personal.reset()
    await _dispatch()
    assert len(mails.sent) == 2


async def test_one_deputy_for_two_absent_people_gets_it_once(mails):
    a, d, tid = await _pair()
    b = await _person("bert")
    async with db.session() as s:
        s.add(TeamMember(team_id=tid, user_id=b.id, origin="manual", added_at=datetime.now(UTC) - timedelta(days=1)))
        s.add(TeamProductMember(team_product_id=await s.scalar(select(TeamProduct.id)), user_id=b.id))
        await s.commit()
    await _ways(b, email=True)
    await _away(a, d)
    await _away(b, d)
    ev = await _event()
    await _dispatch()
    assert _to(mails) == ["dora"]
    assert await _states(ev) == {("dora", "email"): ("sent", None), ("anja", "email"): ("skipped", "deputy"), ("bert", "email"): ("skipped", "deputy")}


# ---------------------------------------------------------------- whose filter decides


REFUSES = [{"systems": [{"product": "cisco-asa"}]}, {"min_severity": "critical"}, {"kinds": ["vendor_eol"]}]


@pytest.mark.parametrize("flt", REFUSES)
async def test_on_the_absent_persons_filter_decides_not_the_deputys(mails, flt):
    a, d, _ = await _pair()
    await _ways(d, email=True, **flt)
    await _away(a, d)
    async with db.session() as s:
        assert await s.scalar(select(PersonAbsence.ignore_deputy_filter)) is True  # the default
    await _event(severity="high")
    await _dispatch()
    assert _to(mails) == ["dora"]


@pytest.mark.parametrize("flt", REFUSES)
async def test_off_what_the_deputys_filter_refuses_stays_with_the_person(mails, flt):
    a, d, _ = await _pair()
    await _ways(d, email=True, **flt)
    await _away(a, d)
    await _own_filter(a)
    ev = await _event(severity="high")
    await _dispatch()
    assert _to(mails) == ["anja"], await _states(ev)


async def test_the_absent_persons_filter_keeps_out_what_she_does_not_want(mails):
    """On: nobody gets what anja would not have got. Off: dora's filter lets it through."""
    a, d, _ = await _pair()
    await _ways(a, email=True, min_severity="critical")
    await _away(a, d)
    await _event(severity="high")
    await _dispatch()
    assert _to(mails) == []
    await _own_filter(a)
    await _event(severity="high", title="Zweite")
    await _dispatch()
    assert _to(mails) == ["dora"]


async def _both(flt_a: dict, flt_d: dict) -> tuple:
    """dora is responsible for the product herself and stands in for anja."""
    await _switch()
    a, d = await _person("anja"), await _person("dora")
    await _team([a, d])
    await _ways(a, email=True, **flt_a)
    await _ways(d, email=True, **flt_d)
    await _away(a, d)
    return a, d


@pytest.mark.parametrize(
    ("flt_a", "flt_d", "ignore", "to"),
    [
        ({}, {}, True, ["dora"]),  # both reasons: once
        ({}, {}, False, ["dora"]),
        ({}, {"min_severity": "critical"}, True, ["dora"]),  # not for herself, but for anja
        ({}, {"min_severity": "critical"}, False, ["anja"]),  # for neither: anja keeps it
        ({"min_severity": "critical"}, {}, True, ["dora"]),  # not for anja, but for herself
        ({"min_severity": "critical"}, {}, False, ["dora"]),
        ({"min_severity": "critical"}, {"min_severity": "critical"}, True, []),
    ],
)
async def test_a_deputy_who_is_responsible_herself_gets_it_at_most_once(mails, flt_a, flt_d, ignore, to):
    a, _d = await _both(flt_a, flt_d)
    if not ignore:
        await _own_filter(a)
    ev = await _event(severity="high")
    await _dispatch()
    assert _to(mails) == to, await _states(ev)
    personal.reset()
    await _dispatch()
    assert _to(mails) == to


async def test_a_mute_of_the_deputy_is_her_decision(mails):
    """Documented: what the deputy muted goes to nobody – not back to the absent person; everybody else is untouched."""
    a, d, _ = await _pair()
    async with db.session() as s:
        _mute(s, d)
        await s.commit()
    await _away(a, d)
    ev = await _event()
    await _dispatch()
    assert _to(mails) == [] and await _states(ev) == {("dora", "email"): ("skipped", "muted"), ("anja", "email"): ("skipped", "deputy")}


async def test_a_mute_of_a_deputy_nothing_reaches_leaves_it_with_the_absent_person(mails):
    """She muted it and has no way that leads anywhere (desktop without a browser): nobody would hear of it."""
    a, d, _ = await _pair(desktop=True)
    async with db.session() as s:
        _mute(s, d)
        await s.commit()
    await _away(a, d)
    await _event()
    await _dispatch()
    assert _to(mails) == ["anja"]


async def test_a_mute_of_the_absent_person_does_not_count_for_the_deputy(mails):
    a, d, _ = await _pair()
    async with db.session() as s:
        _mute(s, a)
        await s.commit()
    await _away(a, d)
    ev = await _event()
    await _dispatch()
    assert _to(mails) == ["dora"] and (await _states(ev))[("anja", "email")] == ("skipped", "muted")


# ---------------------------------------------------------------- the choice over the API, the hints


async def test_the_choice_over_the_api_shown_to_both_and_split_when_changed(admin_client):
    a, d, tid = await _pair()
    today = datetime.now(BERLIN).date()
    body = {"start": today.isoformat(), "end": (today + timedelta(days=5)).isoformat(), "deputy_id": str(d.id)}
    async with make_client() as ca, make_client() as cd:
        await sign_in(ca, a)
        await sign_in(cd, d)
        me = (await ca.put("/api/me/vendor-notify/absence", json=body)).json()["absence"]
        assert me["ignore_deputy_filter"] is True and me["deputy_no_way"] is False  # left out: on
        assert (await cd.get("/api/me/vendor-notify")).json()["covering"][0]["ignore_deputy_filter"] is True
        r = await ca.put("/api/me/vendor-notify/absence", json={**body, "ignore_deputy_filter": False})
        assert r.status_code == 200 and r.json()["absence"]["ignore_deputy_filter"] is False
        assert (await cd.get("/api/me/vendor-notify")).json()["covering"][0]["ignore_deputy_filter"] is False
    async with db.session() as s:
        rows = list(await s.scalars(select(PersonAbsence).order_by(PersonAbsence.starts_at)))
    # the time that has passed stays as it was
    assert [r.ignore_deputy_filter for r in rows] == [True, False] and rows[0].ends_at <= rows[1].starts_at
    r = await admin_client.put(f"/api/admin/teams/{tid}/members/{a.id}/absence", json={**body, "ignore_deputy_filter": True})
    assert r.status_code == 200 and r.json()["absence"]["ignore_deputy_filter"] is True
    async with db.session() as s:
        e = await s.scalar(select(AuditEntry).where(AuditEntry.action == "team.absence_set"))
    assert e.details["ignore_deputy_filter"] is True and e.details["also_me"] is False


async def test_a_running_absence_is_not_replaced_by_a_later_one():
    a, d, _ = await _pair()
    await _away(a, d)
    today = datetime.now(BERLIN).date()
    async with make_client() as c:
        await sign_in(c, a)
        later = {"start": (today + timedelta(days=20)).isoformat(), "end": (today + timedelta(days=30)).isoformat(), "deputy_id": str(d.id)}
        r = await c.put("/api/me/vendor-notify/absence", json=later)
        assert r.status_code == 409 and r.json()["detail"]["code"] == "absence_running"
        assert (await c.get("/api/me/vendor-notify")).json()["absence"]["running"] is True  # as it was
        assert (await c.delete("/api/me/vendor-notify/absence")).status_code == 200
        r = await c.put("/api/me/vendor-notify/absence", json=later)
        assert r.status_code == 200 and r.json()["absence"]["running"] is False


async def test_the_hint_when_the_deputy_has_no_way():
    a, d, _ = await _pair()
    await _away(a, d)

    async def hint() -> bool:
        async with db.session() as s:
            return (await absence.views(s, [a.id]))[a.id]["deputy_no_way"]

    assert await hint() is False
    await _ways(d, email=False)
    assert await hint() is True
    await _ways(d, desktop=True)  # on, but no browser subscribed
    assert await hint() is True
    await _subscribe(d)
    assert await hint() is False
    await _switch(desktop=False)  # the admin does not allow it any more
    assert await hint() is True
    async with db.session() as s:
        await s.execute(delete(PersonNotify).where(PersonNotify.user_id == d.id))
        await s.commit()
    assert await hint() is True


# ---------------------------------------------------------------- the migration


async def test_migration_0051_down_and_up(mails):
    """The update tells nobody again what a deputy got before it; the downgrade leaves no status 0.1.62 does not know."""
    from alembic import command
    from sqlalchemy import inspect, text

    a, d, _ = await _pair()
    await _schedule(d, **NIGHT)
    await _away(a, d)
    ev = await _event()
    async with db.session() as s:
        await personal.enqueue(s, await personal.allowed(s))
    assert (await _states(ev))[("anja", "email")] == ("deputy", None)

    def columns(conn) -> tuple[set, set]:  # noqa: ANN001
        i = inspect(conn)
        return tuple({c["name"] for c in i.get_columns(t)} for t in ("person_absences", "person_news"))

    def down(conn):  # noqa: ANN001, ANN202
        command.downgrade(db.alembic_config(conn), "0050")
        return columns(conn)

    def up(conn):  # noqa: ANN001, ANN202
        command.upgrade(db.alembic_config(conn), "head")
        return columns(conn)

    async with db.engine().begin() as conn:
        pa, pn = await conn.run_sync(down)
    assert "ignore_deputy_filter" not in pa and "earlier" not in pn
    assert (await _states(ev))[("anja", "email")] == ("skipped", "deputy")
    async with db.engine().begin() as conn:  # as 0.1.62 left it: only the deputy's row
        await conn.execute(text("DELETE FROM person_deliveries WHERE user_id = :u"), {"u": a.id})
        await conn.execute(text("UPDATE person_deliveries SET status = 'sent'"))
        pa, pn = await conn.run_sync(up)
    assert "ignore_deputy_filter" in pa and "earlier" in pn
    async with db.session() as s:
        assert await s.scalar(select(PersonAbsence.ignore_deputy_filter)) is True
    assert (await _states(ev))[("anja", "email")] == ("skipped", "deputy")
    await _change("way_off", d, None)
    personal.reset()
    await _dispatch()
    assert mails.sent == []
