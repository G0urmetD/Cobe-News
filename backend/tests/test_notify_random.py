"""A channel driven at random: stories arrive, some of them are refused by the service for good (HTTP 400), the service
fails for a while (500, 429, no connection, 400 to everything) and recovers. Whatever the order: no story goes out twice,
none is left behind once the channel works, only refused ones are given up – and while the channel works, a new story does
not wait for a refused one. The clock is moved by making what is stored older."""

import random
import uuid
from collections import Counter
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import Interval, literal, select, update
from test_notify import SLACK, _channel, _rule, _source, _stories

from app import db, notify
from app.models import DeliveryLog, NotifyChannel, NotifyDelivery


class Service:
    """A Slack in one of several moods; `got` counts what it took, message by message."""

    def __init__(self):
        self.mood, self.got, self.asked = "ok", 0, 0

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.asked += 1
        if self.mood == "connection":
            raise httpx.ConnectError("no route", request=req)
        if self.mood in ("500", "429", "400", "404"):
            return httpx.Response(int(self.mood), headers={"Retry-After": "60"} if self.mood == "429" else {})
        if "Poison" in req.content.decode():
            return httpx.Response(400, text="invalid_blocks")
        self.got += 1
        return httpx.Response(200, text="ok")


async def _pass(minutes: float) -> None:
    d = literal(timedelta(minutes=minutes), Interval)
    async with db.session() as s:
        await s.execute(update(NotifyChannel).values(next_try_at=NotifyChannel.next_try_at - d))
        await s.execute(update(DeliveryLog).values(at=DeliveryLog.at - d))
        await s.commit()


async def _round() -> None:
    async with db.session() as s:
        await notify.dispatch(s)


async def _state(ch: dict) -> tuple[Counter, dict[uuid.UUID, bool]]:
    """How often each story went out (by the log of what was sent), and the marks: story → given up."""
    async with db.session() as s:
        out = Counter(ref.split(":")[1] for refs in await s.scalars(select(DeliveryLog.refs).where(DeliveryLog.ok.is_(True))) for ref in refs)
        marks = {x.item_id: x.gave_up for x in await s.scalars(select(NotifyDelivery).where(NotifyDelivery.channel_id == uuid.UUID(ch["id"])))}
    return out, marks


async def _setup(admin_client, monkeypatch) -> tuple[Service, object, dict]:
    service = Service()
    monkeypatch.setattr(notify, "transport", httpx.MockTransport(service))
    src = await _source()
    ch = await _channel(admin_client, name="Slack", type="slack", url=SLACK)
    await _rule(admin_client, "Alles", [ch["id"]], severities=[])
    return service, src, ch


def _titles(rnd: random.Random, n: int) -> list[str]:
    return ["Poison" if rnd.random() < 0.15 else "Good" for _ in range(n)]


@pytest.mark.parametrize("seed", range(6))
async def test_nothing_twice_and_nothing_left_behind(admin_client, monkeypatch, seed):
    rnd = random.Random(seed)
    service, src, ch = await _setup(admin_client, monkeypatch)
    good, poison = set(), set()
    for _ in range(30):
        if rnd.random() < 0.35:
            service.mood = rnd.choice(["ok", "ok", "ok", "500", "429", "400", "404", "connection"])
        for title in _titles(rnd, rnd.choice([0, 0, 1, 1, 2, 5])):
            (item,) = await _stories(src, rnd.choice(["critical", "high", "low"]), title=title)
            (poison if title == "Poison" else good).add(item.id)
        await _round()
        await _pass(rnd.choice([1, 1, 3, 10, 45]))
    service.mood = "ok"
    await _pass(60 * 7)  # the longest pause
    # each refused story is found by halving, then tried five times
    for _ in range(60):
        await _round()
        await _pass(31)
    # what is refused is given up only once something else got through since
    good.add((await _stories(src, "low", title="Good"))[0].id)
    for _ in range(8):
        await _round()
        await _pass(31)
    sent, marks = await _state(ch)
    assert set(sent.values()) <= {1}, "twice"
    unlisted = {uuid.UUID(x) for x in sent} - good  # refused alone, but only counted in a summary of more than LIST
    assert good <= {uuid.UUID(x) for x in sent} and unlisted <= poison, "left behind"
    assert marks == {x: False for x in good | unlisted} | {x: True for x in poison - unlisted}
    async with db.session() as s:
        c = await s.get(NotifyChannel, uuid.UUID(ch["id"]))
        assert (c.partly, c.failures, c.last_error, c.next_try_at) == (False, 0, None, None)
        assert service.got == len(list(await s.scalars(select(DeliveryLog.id).where(DeliveryLog.ok.is_(True)))))


@pytest.mark.parametrize("seed", range(6))
async def test_a_new_story_never_waits_for_a_refused_one(admin_client, monkeypatch, seed):
    """The service works all along and refuses some messages: a story that arrives is through within three minutes."""
    rnd = random.Random(100 + seed)
    service, src, ch = await _setup(admin_client, monkeypatch)
    await _stories(src, *["low"] * rnd.choice([1, 2, 6]), title="Poison")
    for _ in range(25):
        await _round()
        fresh = [(await _stories(src, "critical", title="Good"))[0].id for _ in range(rnd.choice([0, 1, 2]))]
        if rnd.random() < 0.3:
            await _stories(src, "high", title="Poison")
        for _ in range(4):
            await _round()
            await _pass(1)
        _, marks = await _state(ch)
        assert all(marks.get(x) is False for x in fresh)
        await _pass(rnd.choice([0, 5, 20]))
