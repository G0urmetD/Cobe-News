"""Versions no source names (app/known_versions.py): what is called unknown and what is not, the release lines made of
the records, and the product's own lines in the catalogue."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app import db, vendor, vendor_catalog
from app import known_versions as kv
from app.models import VendorEvent, VendorFollow, VendorVersion
from app.vendor_versions import parse

TV = ["4.1.8107", "5.0.8703", "6.0.9895", "7.0.12541", "8.0.17292", "9.0.24322", "13.2.36222", "14.7.48644", "15.8.3", "15.51.5", "15.74.3", "15.85.5"]


def _product(**kw) -> dict:  # noqa: ANN003
    return {"key": "some-product", "label": "Some", "vendor": "Some", "scheme": "generic"} | kw


def _judge(product: dict, version: str, names: list[str]) -> kv.Judged:
    return kv.judge(product, parse(product["scheme"], version), kv.read(product, names))


def test_a_number_its_line_never_reached_is_unknown_and_says_what_is_known():
    j = _judge(_product(), "4.35", TV)
    assert j.unknown and j.line == "4" and j.near == ("4.1.8107",) and j.newest == "15.85.5"


@pytest.mark.parametrize("version", ["4.1", "4.1.8107", "4.2", "15", "15.74", "15.74.9", "15.60", "15.90", "16.0", "22.1"])
def test_known_close_and_newer_versions_pass(version):
    assert not _judge(_product(), version, TV).unknown


def test_far_beyond_everything_known_is_unknown():
    assert _judge(_product(), "99.1", TV).unknown


def test_too_little_is_known_to_say_anything():
    assert not _judge(_product(), "4.35", TV[:3]).unknown


def _lines(*names: str, dated: bool = True) -> dict:
    rows = [{"name": n} | ({"released": "2020-01-31"} if dated else {}) for n in names]
    return {"source": "https://example.com/lifecycle", "checked": "2026-12-19", "rows": rows}


def test_a_line_the_release_data_would_list_is_unknown():
    p = _product(lines=_lines("7.6", "7.4", "7.2", "7.0", "6.4"))
    assert _judge(p, "7.5", []).unknown
    assert not _judge(p, "7.4.99", []).unknown  # on a listed line
    assert not _judge(p, "6.2.1", []).unknown  # older than the data go back
    assert not _judge(p, "8.0", []).unknown  # newer than the data


def test_lines_gathered_from_single_pages_have_gaps():
    """Without dates the lines are no lifecycle table: one missing between them may well exist."""
    assert not _judge(_product(lines=_lines("2026", "2025", "2022", "2021", dated=False)), "2024.1", []).unknown


def test_products_without_common_versions_are_not_judged():
    for kw in ({"no_lines": "models"}, {"cloud": True, "scheme": "cloud"}, {"models": {"a": "b"}}):
        assert not kv.judge(_product(**kw), parse("generic", "4.35"), kv.read(_product(), TV)).unknown


def test_ranges_and_previews_are_no_versions():
    got = [v.text for v in kv.read(_product(), ["1.2.3", "1.0 to 1.2", "<1.4", "2.0-rc1", "15", "1.2, 1.3"]).versions]
    assert got == ["1.2.3"]


def test_lines_made_of_the_records():
    few = kv.lines(_product(), kv.read(_product(), ["1.2.3", "1.2.9", "1.4.0"]))
    assert [(r["name"], r["latest"]) for r in few] == [("1.4", "1.4.0"), ("1.2", "1.2.9")]
    wide = kv.lines(_product(), kv.read(_product(), [f"15.{n}.1" for n in range(20)] + ["14.7.1"]))
    assert [(r["name"], r["latest"]) for r in wide] == [("15", "15.19.1"), ("14", "14.7.1")]
    assert kv.lines(_product(no_lines="rolling"), kv.read(_product(), TV)) == []


def test_lines_the_source_does_not_list_stay(monkeypatch):
    """A page names the newest line only: the older ones of the catalogue stay, with their support dates."""
    page = [{"name": "10.9", "latest": "10.9.1", "isLts": False}]
    monkeypatch.setattr(vendor_catalog, "product_releases", lambda _p: page)
    rows = [{"name": "10.9", "latest": "10.9.1 RU2", "eol": "2099-01-31"}, {"name": "9.4", "latest": "9.4.7", "eol": "2020-01-31"}, {"name": "10.6"}]
    got = vendor_catalog.release_lines(_product(lines=_lines() | {"rows": rows}))
    assert [r["name"] for r in got] == ["10.9", "10.6", "9.4"]
    assert got[0]["latest"] == "10.9.1 RU2" and got[0]["isEol"] is False and "listed" not in got[0]
    assert got[2]["isEol"] is True and got[2]["listed"]
    assert page == [{"name": "10.9", "latest": "10.9.1", "isLts": False}]  # the cached lines are not changed


# ---------------------------------------------------------------- the form, "Versionen prüfen" and the page


def _tv(n: int, end: str) -> dict:
    at = datetime.now(UTC) - timedelta(days=200 + n)
    cpe = "cpe:2.3:a:teamviewer:teamviewer:*:*:*:*:*:*:*:*"
    return {
        "id": f"nvd:CVE-2025-{7000 + n}", "source": "nvd", "ident": f"CVE-2025-{7000 + n}", "title": "TeamViewer vulnerability", "summary": "TeamViewer before the fix.",
        "url": f"https://nvd.nist.gov/vuln/detail/CVE-2025-{7000 + n}", "cves": [f"CVE-2025-{7000 + n}"], "cvss": 7.5, "severity": "high",
        "published_at": at, "updated_at": at, "names": [],
        "data": {"configs": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": cpe, "versionEndExcluding": end}]}]}], "cna": []},
    }  # fmt: skip


@pytest.fixture
async def teamviewer(admin_client):
    assert (await admin_client.put("/api/vendor/follows/teamviewer", json={"enabled": True})).status_code == 200
    async with db.session() as s:
        await vendor.store(s, [_tv(i, v) for i, v in enumerate(TV)], vendor.build_index())
    vendor.bump(["teamviewer"])
    return admin_client


async def test_the_form_asks_and_takes_the_version_all_the_same(teamviewer):
    c, url = teamviewer, "/api/vendor/follows/teamviewer/versions"
    r = (await c.get("/api/vendor/validate", params={"product": "teamviewer", "version": "4.35"})).json()
    assert r["ok"] and r["unlisted"]["line"] == "4" and r["unlisted"]["near"] == ["4.1.8107"]
    assert (await c.get("/api/vendor/validate", params={"product": "teamviewer", "version": "15.74.3"})).json()["unlisted"] is None
    r = await c.post(url, json={"version": "4.35"})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "version_unlisted" and r.json()["detail"]["near"] == ["4.1.8107"]
    r = await c.post(url, json={"version": "4.35", "unlisted_ok": True})
    assert r.status_code == 200 and r.json()["review"]["unlisted"]["confirmed"] and not r.json()["review"]["due"]
    vid = r.json()["id"]
    # the label alone changes nothing about it; another unknown version is asked for again
    assert (await c.put(f"/api/vendor/versions/{vid}", json={"version": "4.35", "label": "Lager"})).status_code == 200
    assert (await c.put(f"/api/vendor/versions/{vid}", json={"version": "4.36", "label": "Lager"})).status_code == 409
    r = await c.put(f"/api/vendor/versions/{vid}", json={"version": "15.74.3", "label": "Lager"})
    assert r.status_code == 200 and "unlisted" not in r.json()["review"]
    async with db.session() as s:
        assert (await s.get(VendorVersion, uuid.UUID(vid))).unlisted_ok is False  # the word was about 4.35


async def test_a_version_entered_before_is_to_be_checked_one_by_one(teamviewer):
    """As after the update: nobody was asked. It keeps its findings, is due at once, "Alle bestätigen" leaves it."""
    c = teamviewer
    async with db.session() as s:
        f = await s.scalar(select(VendorFollow).where(VendorFollow.product == "teamviewer"))
        s.add(VendorVersion(follow_id=f.id, version="4.35", label="", confirmed_at=datetime.now(UTC)))
        await s.commit()
    vendor.bump(["teamviewer"])
    d = (await c.get("/api/vendor/products/teamviewer")).json()
    v = d["versions"][0]
    assert v["review"]["due"] and v["review"]["unlisted"]["confirmed"] is False
    assert d["summary"]["per_version"][v["id"]]["affected"] > 0  # no finding is lost
    async with db.session() as s:
        await vendor.evaluate_events(s)
        before = len(list(await s.scalars(select(VendorEvent))))
    items = (await c.get("/api/vendor/review?scope=all")).json()["items"]
    assert [x["version"] for i in items for x in i["versions"]] == ["4.35"]
    await c.post("/api/vendor/review/confirm", json={"product": "teamviewer", "due_only": True})
    vendor.bump(["teamviewer"])
    assert (await c.get("/api/vendor/review?scope=all")).json()["count"] == 1
    r = (await c.post(f"/api/vendor/versions/{v['id']}/confirm")).json()
    assert not r["due"] and r["unlisted"]["confirmed"]
    assert (await c.get("/api/vendor/review?scope=all")).json()["count"] == 0
    async with db.session() as s:
        await vendor.evaluate_events(s)
        assert len(list(await s.scalars(select(VendorEvent)))) == before  # confirming is no news
