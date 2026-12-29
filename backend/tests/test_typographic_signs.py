"""Typographic hyphens and apostrophes in a story's text: "PAN‑OS" and "Let’s" are found by what a person types – in the
list's search, the API's, a rule's words and the marked hits; also in stories folded before that (nothing re-folded)."""

import pytest
from sqlalchemy import select, update
from test_news_store import _e, _src, _store, builtins_off  # noqa: F401 - fixture
from test_notify import SLACK, _channel, _dispatch, _rule, hooks  # noqa: F401 - fixture

from app import db, keywords
from app.models import NewsItem

HYPHENS = ["\u2010", "\u2011", "\u2012", "\u2013", "\u2212"]


@pytest.mark.parametrize("sign", HYPHENS)
async def test_a_rules_word_finds_every_hyphen(admin_client, hooks, sign):  # noqa: F811
    ch = await _channel(admin_client, name="Slack", type="slack", url=SLACK)
    await _rule(admin_client, "PAN", [ch["id"]], severities=[], keywords=["PAN-OS"])
    sid = await _src("feed")
    await _store(sid, [_e("https://feed.example.org/1", f"Palo Alto warnt: Lücke in PAN{sign}OS ausgenutzt"), _e("https://feed.example.org/2", "PANOS ist etwas anderes")])
    assert await _dispatch() == {"Slack": 1} and "Treffer" in hooks.calls[0].content.decode()


async def test_a_rules_word_finds_the_typographic_apostrophe(admin_client, hooks):  # noqa: F811
    ch = await _channel(admin_client, name="Slack", type="slack", url=SLACK)
    await _rule(admin_client, "Kw", [ch["id"]], severities=[], keywords=["Let\u2019s Encrypt"])  # typed either way
    sid = await _src("feed")
    await _store(sid, [_e("https://feed.example.org/1", "Let\u2019s Encrypt widerruft Zertifikate"), _e("https://feed.example.org/2", "Let's Encrypt stellt um")])
    assert await _dispatch() == {"Slack": 2}


@pytest.mark.parametrize("stored", ["plain", "before"])
async def test_the_search_finds_new_and_old_stories(admin_client, stored):
    sid = await _src("feed")
    await _store(sid, [_e("https://feed.example.org/1", "Lücke in PAN\u2011OS und Let\u2019s Encrypt")])
    async with db.session() as s:
        i = (await s.scalars(select(NewsItem))).one()
        assert "pan-os" in i.search and "let's" in i.search
        if stored == "before":  # as a story of an older version still lies in the database
            await s.execute(update(NewsItem).values(search=i.search.replace("pan-os", "pan\u2011os").replace("let's", "let\u2019s")))
            await s.commit()
    for q in ("PAN-OS", "pan\u2011os", "let's encrypt", "Let\u2019s"):
        r = await admin_client.get("/api/news", params={"q": q})
        assert r.status_code == 200 and len(r.json()["items"]) == 1, q
    for q in ("PAN_OS", "PAN%OS", "PANOS"):
        assert (await admin_client.get("/api/news", params={"q": q})).json()["items"] == [], q


async def test_an_exclusion_also_keeps_old_stories_away(admin_client):
    """A word that keeps a story away matches however it was stored – better one message less than one nobody wanted."""
    sid = await _src("feed")
    await _store(sid, [_e("https://feed.example.org/1", "Lücke in PAN\u2011OS")])
    async with db.session() as s:
        await s.execute(update(NewsItem).values(search="lücke in pan\u2011os"))
        await s.commit()
        assert list(await s.scalars(select(NewsItem.id).where(keywords.clause(["pan-os"], older=True)))) != []
    assert keywords.hits("lücke in pan\u2011os", ["PAN-OS"]) == ["PAN-OS"]
