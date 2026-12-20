# ruff: noqa: F811 - the fixtures of test_vendor_service and test_personal are imported and used by name
"""An update that makes the matching better is no news (app/catch_up.py, migration 0054): an installation of 0.1.61 (or
of a pre-release of 0.1.62) that follows products is updated; what a follower finds on the page, what the channels and
the people get over the next rounds – and that a really new advisory after it comes exactly once."""

import json
import re
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from alembic import command
from sqlalchemy import delete, select, update
from test_personal import _dispatch as _send_personal
from test_personal import _person, _switch, _team, _ways, mails  # noqa: F401 - fixture
from test_vendor_service import _dispatch, _follow, _webhook_rule, hooks, vendor_reset  # noqa: F401 - fixtures

from app import catalog_data, catch_up, db, vendor
from app import settings as settings_store
from app.models import VendorAdvisory, VendorAdvisoryProduct, VendorAdvisoryState, VendorEvent, VendorFetch, VendorKev

ASA_O, ASA_A = "o:cisco:adaptive_security_appliance_software", "a:cisco:adaptive_security_appliance_software"


class Nvd:
    """The NVD: its records per CPE and for the keyword search; a CPE in `down` answers 500. Every other site: 404."""

    def __init__(self):
        self.by_cpe: dict[str, list[dict]] = {}
        self.by_word: list[dict] = []
        self.down: set[str] = set()

    def handler(self, req: httpx.Request) -> httpx.Response:
        if req.url.host == "security.paloaltonetworks.com":
            return httpx.Response(200, json=[])
        if req.url.host != "services.nvd.nist.gov":
            return httpx.Response(404)
        cpe = (req.url.params.get("virtualMatchString") or "").removeprefix("cpe:2.3:")
        if cpe in self.down:
            return httpx.Response(500)
        recs = self.by_cpe.get(cpe, []) if cpe else self.by_word
        start = int(req.url.params.get("startIndex") or 0)
        return httpx.Response(200, json={"totalResults": len(recs), "startIndex": start, "vulnerabilities": recs[start : start + 500]})


@pytest.fixture
def nvd(monkeypatch):
    n = Nvd()
    monkeypatch.setattr(vendor, "transport", httpx.MockTransport(n.handler))
    return n


def _rec(cve: str, cpe: str, below: str, days: float = 10, *, changed: float | None = None, names: tuple = (), versions: list | None = None) -> dict:
    """An NVD record: `cpe` affected below a version, published `days` ago."""
    at = lambda d: (datetime.now(UTC) - timedelta(days=d)).strftime("%Y-%m-%dT%H:%M:%S.000")  # noqa: E731
    out = {
        "id": cve, "vulnStatus": "Analyzed", "published": at(days), "lastModified": at(days if changed is None else changed),
        "descriptions": [{"lang": "en", "value": f"{cve} in the example"}],
        "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "3.1", "baseScore": 8.6, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:H"}}]},
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": f"cpe:2.3:{cpe}:*:*:*:*:*:*:*:*", "versionEndExcluding": below}]}]}],
    }  # fmt: skip
    if names:
        out["affected"] = [{"source": "psirt@cisco.com", "affectedData": [{"vendor": names[0], "product": names[1], "versions": versions or []}]}]
    return {"cve": out}


async def _settings(**kw) -> None:
    async with db.session() as s:
        await settings_store.put(s, "vendor", {"enabled": True, "csaf": False, "cvelist": False, "osv": False, "epss": False, **kw})
        await s.commit()


async def _rounds(n: int = 1) -> None:
    """Rounds of the loop: fetched, evaluated, sent – to the channels and to the people."""
    for _ in range(n):
        await vendor.run_round(force=True)
        async with db.session() as s:
            await vendor.evaluate_events(s, full=True)
        await _dispatch()
        await _send_personal()


async def _update(before: str = "0050") -> None:
    """The update: the database as the version before left it, then the migrations of this one; a new process."""
    async with db.engine().begin() as conn:
        await conn.run_sync(lambda c: command.downgrade(db.alembic_config(c), before))
    async with db.engine().begin() as conn:
        await conn.run_sync(lambda c: command.upgrade(db.alembic_config(c), "head"))
    async with db.session() as s:  # … with a catalogue of its own
        await settings_store.put(s, vendor.RELINK_STATE, {"version": "2026.11.01-1", "done": [], "complete": True})
        await s.commit()
    vendor.reset()


async def _followed(client, product: str, version: str) -> None:
    """Followed by the installation, with a channel for everything and a person who gets mails; the baseline is made."""
    await _settings()
    await _follow(client, product, version)
    await _webhook_rule(client, ["vendor_vuln"])
    await _switch()
    anja = await _person("anja")
    await _team([anja], products=(product,))
    await _ways(anja, email=True)
    await _rounds()


async def _marks() -> set[str]:
    async with db.session() as s:
        return set(await catch_up.marks(s))


async def _status(client, product: str) -> dict[str, str]:
    found: list[dict] = []
    while True:  # page by page, at most 500 each
        d = (await client.get(f"/api/vendor/products/{product}?offset={len(found)}")).json()
        found += d["findings"]
        if not d["findings"] or len(found) >= d["shown"]:
            return {c: f["versions"][0]["status"] for f in found for c in f["cves"]}


def _sent(hooks: list, mails) -> tuple[list[str], list[str]]:
    """The CVEs the channel got and those the mails name – one entry per message and CVE."""
    told = [m for h in hooks for st in json.loads(h.content)["stories"] for m in sorted(set(re.findall(r"CVE-\d{4}-\d+", json.dumps(st))))]
    mailed = [c for m in mails.sent for c in sorted(set(re.findall(r"CVE-\d{4}-\d+", m["subject"] + m["text"])))]
    hooks.clear()
    mails.sent.clear()
    return told, mailed


async def _before_asa(client, nvd) -> None:
    """0.1.61 followed the ASA under names the NVD hardly uses: one old CVE, nothing else."""
    nvd.by_cpe[ASA_A] = [_rec("CVE-2020-3259", ASA_A, "9.18.4.30", 2000)]
    await _followed(client, "cisco-asa", "9.18(4)22")
    async with db.session() as s:
        await s.execute(delete(VendorFetch).where(VendorFetch.key == f"nvd:{ASA_O}"))  # a name it did not have
        await s.commit()


async def _kev(cve: str, days: int) -> None:
    async with db.session() as s:
        s.add(VendorKev(cve=cve, vendor="Cisco", product="ASA", name=cve, date_added=(datetime.now(UTC) - timedelta(days=days)).date().isoformat()))
        await s.commit()
    vendor.kev_changed()  # as the round that stores the catalogue does


async def test_a_follower_of_asa_sees_the_missing_cves_and_gets_no_flood(admin_client, nvd, hooks, mails):
    await _before_asa(admin_client, nvd)
    assert _sent(hooks, mails) == ([], [])
    old = [_rec(f"CVE-2024-2{n:04}", ASA_O, "9.18.4.40", 400 + n) for n in range(40)]
    recent = [_rec(f"CVE-2026-3{n:04}", ASA_O, "9.18.4.40", 3 + n) for n in range(12)]
    exploited = [_rec("CVE-2025-20333", ASA_O, "9.18.4.40", 90), _rec("CVE-2026-20999", ASA_O, "9.18.4.40", 20), _rec("CVE-2026-20998", ASA_O, "9.16.1", 20)]
    nvd.by_cpe[ASA_O] = old + recent + exploited
    await _kev("CVE-2025-20333", 80)  # exploited for months
    await _kev("CVE-2026-20999", 4)  # exploited since four days, and this installation never knew
    await _kev("CVE-2026-20998", 4)  # … this one does not affect the version
    await _update()
    assert await _marks() == {"cisco-asa"}
    await _rounds()
    got = await _status(admin_client, "cisco-asa")
    assert sum(v == "affected" for v in got.values()) == 1 + 40 + 12 + 2  # all of them on the page at once
    assert got.get("CVE-2026-20998", "not_affected") == "not_affected"
    assert _sent(hooks, mails) == (["CVE-2026-20999"], ["CVE-2026-20999"])
    assert await _marks() == set()  # everything asked: caught up
    await _rounds(3)
    assert _sent(hooks, mails) == ([], [])
    # from now on everything as always
    nvd.by_cpe[ASA_O] = [*nvd.by_cpe[ASA_O], _rec("CVE-2026-40001", ASA_O, "9.18.4.50", 0)]
    await _rounds(3)
    assert _sent(hooks, mails) == (["CVE-2026-40001"], ["CVE-2026-40001"])


async def test_what_is_published_after_the_update_is_sent_while_catching_up(admin_client, nvd, hooks, mails):
    await _before_asa(admin_client, nvd)
    await _update()
    nvd.by_cpe[ASA_O] = [_rec("CVE-2026-30001", ASA_O, "9.18.4.40", 5), _rec("CVE-2026-40001", ASA_O, "9.18.4.50", 0)]
    await _rounds(2)
    assert _sent(hooks, mails) == (["CVE-2026-40001"], ["CVE-2026-40001"])


async def test_the_first_fetch_of_the_new_name_fails_and_the_server_restarts(admin_client, nvd, hooks, mails):
    await _before_asa(admin_client, nvd)
    nvd.by_cpe[ASA_O] = [_rec(f"CVE-2026-3{n:04}", ASA_O, "9.18.4.40", 5) for n in range(5)]
    nvd.down.add(ASA_O)
    await _update()
    await _rounds()
    vendor.reset()
    await _rounds(vendor.READY_AFTER_FAILURES)  # the product is evaluated without that name by now
    assert await _marks() == {"cisco-asa"}  # … but still catching up
    nvd.by_cpe[ASA_A] = [*nvd.by_cpe[ASA_A], _rec("CVE-2026-40001", ASA_A, "9.18.4.50", 0)]
    await _rounds()
    assert _sent(hooks, mails) == (["CVE-2026-40001"], ["CVE-2026-40001"])  # a new one is told meanwhile
    nvd.down.clear()
    await _rounds(2)
    assert len([c for c in await _status(admin_client, "cisco-asa") if c.startswith("CVE-2026-3")]) == 5
    assert _sent(hooks, mails) == ([], [])
    assert await _marks() == set()


async def _age(product: str = "cisco-asa", days: float = 7.01) -> None:
    """The update was this long ago."""
    async with db.session() as s:
        if product in (have := await catch_up.marks(s)):
            ago = (datetime.now(UTC) - timedelta(days=days)).isoformat()
            await settings_store.put(s, catch_up.NAME, {**have, product: {"at": ago, "seen": ago}})
            await s.commit()


async def test_a_query_that_answers_after_more_than_a_week_is_no_flood(admin_client, nvd, hooks, mails):
    """The new name is asked for eight days without an answer – its first one brings the CVEs of the last weeks."""
    await _before_asa(admin_client, nvd)
    nvd.by_cpe[ASA_O] = [_rec(f"CVE-2026-2{n:04}", ASA_O, "9.18.4.40", 8 + n % 20) for n in range(25)]
    nvd.down.add(ASA_O)
    await _update()
    await _rounds(vendor.READY_AFTER_FAILURES)
    await _age()
    await _rounds()
    assert await _marks() == {"cisco-asa"}  # as long as it takes
    # … but everything else is as always by then: a CVE the NVD analysed now is told
    nvd.by_cpe[ASA_A] = [*nvd.by_cpe[ASA_A], _rec("CVE-2026-31111", ASA_A, "9.18.4.40", 9, changed=0)]
    await _rounds()
    assert _sent(hooks, mails) == (["CVE-2026-31111"], ["CVE-2026-31111"])
    nvd.down.clear()
    await _rounds(3)
    assert len([c for c in await _status(admin_client, "cisco-asa") if c.startswith("CVE-2026-2")]) == 25
    assert _sent(hooks, mails) == ([], [])
    assert await _marks() == set()


async def test_a_cve_the_nvd_analyses_while_catching_up_is_told(admin_client, nvd, hooks, mails):
    """Published four days ago, analysed right after the update: it came to a name that was asked before – news, as
    without the update. The same age under the new name is what the old version did not see."""
    await _before_asa(admin_client, nvd)
    await _update()
    nvd.by_cpe[ASA_A] = [*nvd.by_cpe[ASA_A], _rec("CVE-2026-31111", ASA_A, "9.18.4.40", 4, changed=0), _rec("CVE-2026-31112", ASA_A, "9.18.4.40", 40, changed=0)]
    nvd.by_cpe[ASA_O] = [_rec("CVE-2026-31113", ASA_O, "9.18.4.40", 4, changed=0)]
    await _rounds(3)
    assert set(await _status(admin_client, "cisco-asa")) >= {"CVE-2026-31111", "CVE-2026-31112", "CVE-2026-31113"}
    assert _sent(hooks, mails) == (["CVE-2026-31111"], ["CVE-2026-31111"])


async def test_a_name_that_answered_once_is_like_any_other(admin_client, nvd, hooks, mails):
    """The new name has answered, another one has not: what comes to the first from then on is news."""
    await _before_asa(admin_client, nvd)
    nvd.down.add("a:cisco:asa_software")
    other = next(c for c in vendor.catalog.product("cisco-asa")["cpes"] if c not in (ASA_O, ASA_A))
    nvd.down.add(other)
    await _update()
    await _rounds(2)
    nvd.by_cpe[ASA_O] = [_rec("CVE-2026-31114", ASA_O, "9.18.4.40", 4, changed=0)]
    await _rounds(2)
    assert await _marks() == {"cisco-asa"}
    assert _sent(hooks, mails) == (["CVE-2026-31114"], ["CVE-2026-31114"])


def _named(cve: str, days: float) -> dict:
    """Not analysed yet, and Cisco's own words say nothing a version could be compared with."""
    r = _rec(cve, ASA_A, "9.18.4.40", days, changed=0)
    r["cve"] |= {"configurations": [], "vulnStatus": "Awaiting Analysis"}
    r["cve"]["affected"] = [{"source": "psirt@cisco.com", "affectedData": [{"vendor": "Cisco", "product": "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software", "versions": [{"version": "see advisory", "status": "affected"}]}]}]
    return r


async def test_possibly_and_exploited_is_told_when_it_is_affected(admin_client, nvd, hooks, mails):
    await _before_asa(admin_client, nvd)
    await _update()
    nvd.by_word = [_named("CVE-2026-31112", 4)]
    nvd.by_cpe[ASA_A] = [*nvd.by_cpe[ASA_A], _named("CVE-2026-31112", 4)]
    await _kev("CVE-2026-31112", 0)
    await _rounds(3)
    assert (await _status(admin_client, "cisco-asa"))["CVE-2026-31112"] == "possible"
    assert _sent(hooks, mails) == ([], []) and await _marks() == set()
    await _rounds(2)
    assert _sent(hooks, mails) == ([], [])  # shown only – also after the end
    nvd.by_word = []
    nvd.by_cpe[ASA_A] = [nvd.by_cpe[ASA_A][0], _rec("CVE-2026-31112", ASA_A, "9.18.4.40", 4, changed=0)]
    await _rounds(2)
    assert (await _status(admin_client, "cisco-asa"))["CVE-2026-31112"] == "affected"
    assert _sent(hooks, mails) == (["CVE-2026-31112"], ["CVE-2026-31112"])
    await _rounds(2)
    assert _sent(hooks, mails) == ([], [])


def _pan(ident: str, cves: list[str], days: float = 5) -> dict:
    at = datetime.now(UTC) - timedelta(days=days)
    return {
        "id": f"paloalto:{ident}", "source": "paloalto", "ident": ident, "title": f"PAN-OS: Example ({ident})", "summary": "Example.",
        "url": f"https://security.paloaltonetworks.com/{ident}", "cves": cves, "cvss": 8.3, "severity": "high", "published_at": at, "updated_at": at,
        "names": ["PAN-OS", "PAN-OS 11.2"],
        "data": {"lines": [{"name": "PAN-OS 11.2", "affected": "< 11.2.9", "fixed": ">= 11.2.9"}], "affected_list": [], "products": ["PAN-OS"]},
    }  # fmt: skip


async def _store(*advs: dict) -> None:
    async with db.session() as s:
        await vendor.store(s, list(advs), vendor.build_index())


@pytest.mark.parametrize("before", ["0050", "0053"])
async def test_advisories_the_old_rule_held_back_stay_silent(admin_client, nvd, hooks, mails, before):
    """Up to 0.1.61 an advisory sharing one CVE with a known one never told its others. The new rule tells them – but
    not the ones of the last 30 days all at once after the update."""
    await _followed(admin_client, "panos", "11.2.4-h23")
    await _store(_pan("PAN-SA-2026-0001", ["CVE-2026-0100"]))
    await _rounds()
    assert _sent(hooks, mails) == (["CVE-2026-0100"], ["CVE-2026-0100"])
    held = [_pan(f"PAN-SA-2026-00{n}", ["CVE-2026-0100", f"CVE-2026-01{n}"]) for n in range(10, 16)]
    await _store(*held)
    await _update(before)
    await _rounds(3)
    got = await _status(admin_client, "panos")
    assert all(got[f"CVE-2026-01{n}"] == "affected" for n in range(10, 16))
    assert _sent(hooks, mails) == ([], [])
    assert await _marks() == set()
    await _store(_pan("PAN-SA-2026-0020", ["CVE-2026-0100", "CVE-2026-0120"], 0))
    await _rounds(3)
    told, mailed = _sent(hooks, mails)
    assert told.count("CVE-2026-0120") == 1
    assert mailed.count("CVE-2026-0120") == 1


async def test_a_vendor_that_extends_an_advisory_after_the_update_is_heard(admin_client, nvd, hooks, mails):
    """A record known before whose content changes after the update – not only read better – is news also while the
    product catches up."""
    await _before_asa(admin_client, nvd)
    quiet_one = _rec("CVE-2026-30001", ASA_A, "9.16.1", 6)  # does not affect the version …
    nvd.by_cpe[ASA_A] = [*nvd.by_cpe[ASA_A], quiet_one]
    await _rounds()
    nvd.down.add(ASA_O)
    await _update()
    await _rounds(vendor.READY_AFTER_FAILURES)
    assert _sent(hooks, mails) == ([], [])
    nvd.by_cpe[ASA_A] = [nvd.by_cpe[ASA_A][0], _rec("CVE-2026-30001", ASA_A, "9.18.4.50", 6, changed=0)]  # … now it does
    await _rounds(2)
    assert await _marks() == {"cisco-asa"}
    async with db.session() as s:
        assert (await s.get(VendorAdvisoryState, "nvd:CVE-2026-30001")).changed_at is not None
    assert _sent(hooks, mails) == (["CVE-2026-30001"], ["CVE-2026-30001"])


async def test_records_cut_before_the_update(admin_client, nvd, hooks, mails):
    """IOS XE: Cisco lists each affected release, the stored record ended after 200 of them – "not affected: newer than
    every version listed". The update reads the record again; meanwhile nothing is claimed, afterwards nothing is sent."""
    names = ("Cisco", "Cisco IOS XE Software")
    listed = [{"version": f"17.{a}.{b}", "status": "affected"} for a in range(1, 13) for b in range(1, 30)]
    whole = _rec("CVE-2026-20100", "o:cisco:ios", "12.2", 8, names=names, versions=listed)
    nvd.by_cpe["o:cisco:ios_xe"] = [whole]
    await _followed(admin_client, "cisco-ios-xe", "17.12.4")
    async with db.session() as s:
        a = await s.get(VendorAdvisory, "nvd:CVE-2026-20100")
        cut = json.loads(json.dumps(a.data))
        cut["cna"][0]["affectedData"][0]["versions"] = cut["cna"][0]["affectedData"][0]["versions"][:200]
        await s.execute(update(VendorAdvisory).where(VendorAdvisory.id == a.id).values(data=cut))
        await s.execute(delete(VendorEvent))
        await s.commit()
    hooks.clear()
    mails.sent.clear()
    nvd.down |= {"o:cisco:ios_xe", "a:cisco:ios_xe"}
    await _update()
    await _rounds(vendor.READY_AFTER_FAILURES)
    assert (await _status(admin_client, "cisco-ios-xe"))["CVE-2026-20100"] == "possible"  # the list is known to be cut
    async with db.session() as s:
        assert not list(await s.scalars(select(VendorEvent)))  # an interim verdict makes no event
    nvd.down.clear()
    await _rounds(3)
    assert (await _status(admin_client, "cisco-ios-xe"))["CVE-2026-20100"] == "affected"
    assert _sent(hooks, mails) == ([], [])
    assert await _marks() == set()


async def _cut(record: str) -> None:
    """The stored record as 0.1.61 kept it: 200 versions; no event of it."""
    async with db.session() as s:
        a = await s.get(VendorAdvisory, record)
        cut = json.loads(json.dumps(a.data))
        cut["cna"][0]["affectedData"][0]["versions"] = cut["cna"][0]["affectedData"][0]["versions"][:200]
        await s.execute(update(VendorAdvisory).where(VendorAdvisory.id == a.id).values(data=cut))
        await s.execute(delete(VendorEvent))
        await s.commit()


@pytest.mark.parametrize("when", ["meanwhile", "afterwards"])
async def test_a_cut_record_nobody_delivers_again_becomes_exploited(admin_client, nvd, hooks, mails, when):
    """Beyond the newest 2000 records of its CPE, so it is never read again: it stays "possibly", without a message – but
    the KEV listing it is one, during the catching up and after it."""
    listed = [{"version": f"17.{a}.{b}", "status": "affected"} for a in range(1, 13) for b in range(1, 30)]
    nvd.by_cpe["o:cisco:ios_xe"] = [_rec("CVE-2026-20100", "o:cisco:ios", "12.2", 8, names=("Cisco", "Cisco IOS XE Software"), versions=listed)]
    await _followed(admin_client, "cisco-ios-xe", "17.12.4")
    await _cut("nvd:CVE-2026-20100")
    nvd.by_cpe["o:cisco:ios_xe"] = []
    hooks.clear()
    mails.sent.clear()
    await _update()
    await _rounds(3)
    if when == "afterwards":
        await _age("cisco-ios-xe")
        await _rounds(3)
        assert await _marks() == set()
    assert (await _status(admin_client, "cisco-ios-xe"))["CVE-2026-20100"] == "possible"
    assert _sent(hooks, mails) == ([], [])
    await _kev("CVE-2026-20100", 0)
    await _rounds(3)
    if when == "afterwards":
        assert _sent(hooks, mails) == (["CVE-2026-20100"], ["CVE-2026-20100"])
    else:  # possibly and exploited, found by the better matching: shown – told when it is affected
        assert _sent(hooks, mails) == ([], [])
        async with db.session() as s:
            assert [e.data.get("exploited_untold") for e in await s.scalars(select(VendorEvent))] == [True]


async def test_a_cut_record_of_a_source_switched_off_is_not_waited_for(admin_client, nvd, hooks, mails):
    """cvelistV5 switched off: its cut record is never read again."""
    await _before_asa(admin_client, nvd)
    now = datetime.now(UTC)
    rows = [{"version": f"9.8.{i}", "status": "affected"} for i in range(200)]
    async with db.session() as s:
        s.add(VendorAdvisory(id="cvelist:CVE-2024-11111", source="cvelist", ident="CVE-2024-11111", title="t", summary="", url="", cves=["CVE-2024-11111"], severity="high", published_at=now - timedelta(days=400), fetched_at=now,
                             data={"cna": [{"affectedData": [{"vendor": "Cisco", "product": "Cisco Adaptive Security Appliance (ASA) Software", "defaultStatus": "unknown", "versions": rows}]}]}))  # fmt: skip
        await s.flush()
        s.add(VendorAdvisoryProduct(product="cisco-asa", advisory_id="cvelist:CVE-2024-11111"))
        await s.commit()
    await _update()
    await _rounds(4)
    assert await _marks() == set()
    assert _sent(hooks, mails) == ([], [])


async def test_a_new_catalogue_version_starts_it_too(admin_client, nvd, hooks, mails, monkeypatch):
    """Later releases need no migration for new names: the catalogue version does it."""
    await _before_asa(admin_client, nvd)
    nvd.by_cpe[ASA_O] = [_rec(f"CVE-2026-3{n:04}", ASA_O, "9.18.4.40", 5) for n in range(5)]
    async with db.session() as s:
        await settings_store.put(s, vendor.RELINK_STATE, {"version": "2026.11.01-1", "done": ["cisco-asa"], "complete": True})
        await s.commit()
    await _rounds(2)
    assert len(await _status(admin_client, "cisco-asa")) == 6
    assert _sent(hooks, mails) == ([], [])


async def test_nothing_to_catch_up_for_products_followed_later(admin_client, nvd, hooks, mails):
    await _settings()
    await _update()
    assert await _marks() == set()
    await _follow(admin_client, "cisco-asa", "9.18(4)22")
    await _rounds()
    assert await _marks() == set()


def test_the_migration_and_the_module_use_the_same_name():
    text = (catalog_data.DIR.parent / "migrations" / "versions" / "0054_whole_records.py").read_text()
    assert text.count(f"'{catch_up.NAME}'") == 2


async def test_the_history_of_a_suite_comes_from_a_search_without_dates(admin_client, nvd, monkeypatch):
    """Oracle E-Business Suite: the NVD gives every module a CPE of its own, Oracle names the module as the product."""
    old = _rec("CVE-2025-61882", "a:oracle:concurrent_processing", "12.2.15", days=400, names=("Oracle Corporation", "Oracle Concurrent Processing"), versions=[{"version": "12.2.3", "lessThanOrEqual": "12.2.14", "status": "affected"}])
    old["cve"]["descriptions"][0]["value"] = "Vulnerability in the Oracle Concurrent Processing product of Oracle E-Business Suite (component: BI Publisher Integration)."
    other = _rec("CVE-2025-99999", "a:other:thing", "2.0", days=300)
    asked = []
    handler = nvd.handler

    def seen(req):
        if req.url.params.get("keywordSearch"):
            asked.append("pubStartDate" in req.url.params)
        return handler(req)

    monkeypatch.setattr(vendor, "transport", httpx.MockTransport(seen))
    nvd.by_word = [other] * 500 + [old]  # on the second page
    await _settings()
    await _follow(admin_client, "oracle-ebs", "12.2.9")
    await _rounds(2)
    async with db.session() as s:
        assert (await s.scalars(select(VendorAdvisoryProduct.product))).all() == ["oracle-ebs"]
    assert asked[:2] == [False, False] and all(asked[2:])  # then the last days only, weekly again everything


# ---------------------------------------------------------------- a suite followed before the update: its first search without dates


def _module(n: int, days: float, below: str = "12.2.15") -> dict:
    """A CVE of one of the suite's modules, as Oracle and the NVD write it."""
    name = ("Concurrent Processing", "Marketing", "iStore", "Payables", "Web Applications Desktop Integrator")[n % 5]
    last = f"12.2.{int(below.rsplit('.', 1)[1]) - 1}"
    r = _rec(f"CVE-2024-{20000 + n}", f"a:oracle:{name.lower().replace(' ', '_')}", below, days, names=("Oracle Corporation", f"Oracle {name}"), versions=[{"version": "12.2.3", "lessThanOrEqual": last, "status": "affected"}])
    r["cve"]["descriptions"][0]["value"] = f"Vulnerability in the Oracle {name} product of Oracle E-Business Suite (component: Core)."
    return r


@pytest.fixture
def suite(nvd, monkeypatch):
    """The keyword search as the NVD answers it: with a window only what was published in it."""
    asked: list[bool] = []
    handler = nvd.handler

    def search(req):
        if not req.url.params.get("keywordSearch"):
            return handler(req)
        since = req.url.params.get("pubStartDate")
        asked.append(since is not None)
        if "word" in nvd.down:
            return httpx.Response(500)
        recs = [r for r in nvd.by_word if since is None or r["cve"]["published"] >= since[:23]]
        start = int(req.url.params.get("startIndex") or 0)
        return httpx.Response(200, json={"totalResults": len(recs), "startIndex": start, "vulnerabilities": recs[start : start + 500]})

    monkeypatch.setattr(vendor, "transport", httpx.MockTransport(search))
    nvd.asked = asked
    return nvd


async def _before_ebs(client, nvd) -> None:
    """0.1.61 followed the suite by its one CPE; its search had only ever asked for the last days."""
    nvd.by_cpe["a:oracle:e-business_suite"] = [_rec("CVE-2020-14750", "a:oracle:e-business_suite", "12.2.10", 1500)]
    await _followed(client, "oracle-ebs", "12.2.9")
    async with db.session() as s:
        await s.execute(update(VendorFetch).where(VendorFetch.key == "nvdkw:oracle-ebs").values(full_at=None))
        await s.commit()
    nvd.asked.clear()


@pytest.mark.parametrize("stuck", [False, True])
async def test_a_suite_followed_before_the_update_brings_years_at_once(admin_client, suite, hooks, mails, stuck):
    """600 CVEs of its modules – also some of the last days – and one long exploited: all on the page, none is sent, also
    after the catch-up and after the weekly search. What Oracle publishes then comes once."""
    old = [_module(n, 60 + 5 * n) for n in range(590)] + [_module(590 + n, 3 + n) for n in range(10)]
    await _before_ebs(admin_client, suite)
    suite.by_word = old
    await _kev("CVE-2024-20100", 400)
    hooks.clear()
    mails.sent.clear()
    await _update()
    if stuck:  # the first search fails for two rounds
        suite.down.add("word")
        await _rounds(2)
        assert await _marks() >= {"oracle-ebs"}
        suite.by_word = [*old, _module(700, 0)]  # … and Oracle publishes one meanwhile
        suite.down.clear()
    await _rounds(3)
    assert False in suite.asked
    status = await _status(admin_client, "oracle-ebs")
    assert len([c for c in status if c.startswith("CVE-2024-2")]) == 600 + stuck
    assert {status[f"CVE-2024-{20000 + n}"] for n in (0, 300, 599)} == {"affected"}
    assert "oracle-ebs" not in await _marks()
    assert _sent(hooks, mails) == ((["CVE-2024-20700"],) * 2 if stuck else ([], []))

    suite.by_word = [*suite.by_word, _module(800, 0)]  # a really new one, found by the search of the last days
    await _rounds(2)
    assert _sent(hooks, mails) == (["CVE-2024-20800"], ["CVE-2024-20800"])

    async with db.session() as s:  # a week later: the whole search again, with an old one Oracle's record was late for
        await s.execute(update(VendorFetch).where(VendorFetch.key == "nvdkw:oracle-ebs").values(full_at=datetime.now(UTC) - timedelta(days=8)))
        await s.commit()
    suite.asked.clear()
    suite.by_word = [*suite.by_word, _module(900, 200)]
    await _rounds(2)
    assert False in suite.asked
    assert (await _status(admin_client, "oracle-ebs"))["CVE-2024-20900"] == "affected"
    assert _sent(hooks, mails) == ([], [])
