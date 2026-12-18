# ruff: noqa: F811 - the fixtures of test_vendor_service are imported and used by name
"""Whole CVE records (0.1.62): Cisco lists every affected release of IOS XE or the ASA, up to 8 200 rows – a record kept
200 of them, and the release behind the 200th was "not affected: newer than every version listed". Now the limits are far
above the real records and a list they cut says so; records cut before are marked by migration 0054 and read again,
without a change reported or a confirmation ended. And an answer of the NVD with fewer records than it announces does
not count as read."""

import json
import re
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from alembic import command
from sqlalchemy import select
from test_finding_confirm import _confirm
from test_vendor_fixes import _nvd
from test_vendor_service import _follow, _round, sites, vendor_reset  # noqa: F401 - fixtures

from app import advisory_changes, cvelist, db, vendor
from app import settings as settings_store
from app import vendor_catalog as catalog
from app import vendor_sources as src
from app.models import VendorAdvisoryChange, VendorAdvisory, VendorFetch
from app.vendor_match import evaluate, name_matches

IOS_XE = [f"17.{a}.{b}" for a in range(1, 13) for b in range(1, 30)]  # 348 releases, the last one 17.12.29


def _rows(versions: list[str]) -> list[dict]:
    return [{"version": v, "status": "affected"} for v in versions]


def _cna(versions: list[str]) -> list[dict]:
    return [{"vendor": "Cisco", "product": "Cisco IOS XE Software", "defaultStatus": "unknown", "versions": _rows(versions)}]


# ---------------------------------------------------------------- the limits


def test_a_long_list_is_kept_whole_by_both_parsers():
    rows, _, cut = src.affected_rows(_cna(IOS_XE), src.MAX_VERSION_ROWS, cpes=False)
    assert len(rows[0]["versions"]) == len(IOS_XE) and not cut and "cut" not in rows[0]
    data = {"configs": [], "cna": [{"affectedData": rows}], "desc": ""}
    ios = catalog.product("cisco-ios-xe")
    assert evaluate(ios, "cvelist", data, "17.12.4").status == "affected"  # the 330th row
    assert evaluate(ios, "cvelist", data, "17.13.1").status != "affected"


def test_a_list_above_the_limit_says_so_and_clears_nothing():
    many = [f"17.{a}.{b}" for a in range(1, 400) for b in range(1, 30)]  # 11 571 rows
    rows, left, _ = src.affected_rows(_cna(many), src.MAX_VERSION_ROWS, cpes=False)
    assert rows[0]["cut"] and len(rows[0]["versions"]) == src.MAX_VERSION_ROWS and left == 0
    data = {"configs": [], "cna": [{"affectedData": rows}], "desc": ""}
    got = evaluate(catalog.product("cisco-ios-xe"), "cvelist", data, "17.399.5")
    assert (got.status, got.reason) == ("possible", "list_cut")
    assert evaluate(catalog.product("cisco-ios-xe"), "cvelist", data, "17.1.5").status == "affected"  # what it names counts


def test_the_names_of_a_cna():
    """Microsoft names each release of Windows, Dell each support line, Go each package."""
    for name in ("Windows 11 Version 24H2", "Windows 11 version 26H1", "Microsoft Windows 11 Version 24H2"):
        assert name_matches(name, "Windows 11", "Microsoft")
    assert not name_matches("Windows 11 Version 24H2", "Windows 1", "Microsoft")  # whole words: the catalogue names 10 and 11
    assert name_matches("Data Domain Operating System LTS2023", "Data Domain Operating System", "Dell")
    assert not name_matches("Data Domain Operating System Manager", "Data Domain Operating System", "Dell")
    go = catalog.product("go")
    entry = {"vendor": "Go standard library", "product": "net/http", "defaultStatus": "unaffected", "versions": [{"version": "0", "lessThan": "1.25.4", "status": "affected", "versionType": "semver"}]}
    assert evaluate(go, "cvelist", {"cna": [{"affectedData": [entry]}]}, "1.25.3").status == "affected"
    other = entry | {"vendor": "Gogs", "product": "gogs"}
    assert evaluate(go, "cvelist", {"cna": [{"affectedData": [other]}]}, "1.25.3") is None
    assert not name_matches("RUGGEDCOM APE1808", "*", "Siemens")  # no name: a CSAF document of any vendor is not about Go
    csaf = {"products": [{"vendor": "Siemens", "name": "RUGGEDCOM APE1808", "cpe": "", "affected": [{"all": True}]}]}
    assert evaluate(go, "csaf", csaf, "1.25.3") is None


@pytest.mark.parametrize(
    ("version", "end", "installed", "status"),
    [
        ("13.0-RELEASE", "p11", "13.0-RELEASE-p10", "affected"),
        ("13.0-RELEASE", "p11", "13.0-RELEASE-p11", "not_affected"),
        ("1912 LTSR", "CU9", "1912 CU8", "affected"),
        ("1912 LTSR", "CU9", "1912 CU9", "not_affected"),
        ("1912 LTSR", "CU9", "1912.0.9000", "possible"),  # the same CU by its build: nobody says which is which
        ("9.0.x.x", "9.0.2.0100", "9.0.2.0", "affected"),
    ],
)
def test_an_end_that_only_names_the_patch(version, end, installed, status):
    p = {"key": "x", "scheme": "generic", "cna": [["Acme", "Widget"]]}
    row = {"version": version, "lessThan": end, "status": "affected", "versionType": "custom"}
    got = evaluate(p, "cvelist", {"cna": [{"affectedData": [{"vendor": "Acme", "product": "Widget", "defaultStatus": "unaffected", "versions": [row]}]}]}, installed)
    assert got.status == status, got


def test_a_commit_as_the_installed_version_is_never_cleared():
    """Erlang names its fixes as releases and as commits; a hash has no order, so it decides nothing."""
    commit = "f04c6bba38de1cf1b1836a7d9a9fbe239bd939e8"
    rows = [{"version": "9d1dda7bad5a64b58c10a1554751689e94131a73", "lessThan": "*", "status": "affected", "versionType": "git", "changes": [{"at": commit, "status": "unaffected"}]},
            {"version": "26.2", "lessThan": "27.3.4.15", "status": "affected", "versionType": "otp"}]  # fmt: skip
    data = {"cna": [{"affectedData": [{"vendor": "Erlang", "product": "OTP", "defaultStatus": "unaffected", "versions": rows}]}]}
    got = evaluate(catalog.product("erlang"), "cvelist", data, commit)
    assert (got.status, got.reason) == ("possible", "unparsed_version")
    assert evaluate(catalog.product("erlang"), "cvelist", data, "27.3.4.15").status == "not_affected"


# ---------------------------------------------------------------- records stored cut: read again after the update


async def _down_and_up() -> None:
    async with db.engine().begin() as conn:
        await conn.run_sync(lambda c: command.downgrade(db.alembic_config(c), "0053"))
    async with db.engine().begin() as conn:
        await conn.run_sync(lambda c: command.upgrade(db.alembic_config(c), "head"))


def _record(source: str, versions: list[str]) -> dict:
    rec = _nvd("CVE-2026-20100")
    return rec | {"id": f"{source}:CVE-2026-20100", "source": source, "data": {**rec["data"], "configs": [], "cna": [{"affectedData": _cna(versions)}]}}


async def test_the_migration_marks_what_was_cut_and_has_it_fetched_again():
    async with db.session() as s:
        short = _record("cvelist", IOS_XE[:199]) | {"id": "cvelist:CVE-2026-20101", "ident": "CVE-2026-20101", "cves": ["CVE-2026-20101"]}
        await vendor.store(s, [_record("nvd", IOS_XE[:200]), _record("cvelist", IOS_XE[:200]), short], vendor.build_index())
        now = datetime.now(UTC)
        s.add(VendorFetch(key="nvd:o:cisco:ios_xe", full_at=now, last_ok_at=now, next_fetch_at=now + timedelta(hours=5), cursor=now.isoformat()))
        s.add(VendorFetch(key="cvelistcve:CVE-2026-20100", last_ok_at=now, last_fetch_at=now))
        await s.commit()
    await _down_and_up()
    async with db.session() as s:
        marked = {a.id for a in await s.scalars(select(VendorAdvisory)) if a.data.get("old_limit")}
        assert marked == {"nvd:CVE-2026-20100", "cvelist:CVE-2026-20100"}
        st = await s.scalar(select(VendorFetch).where(VendorFetch.key == "nvd:o:cisco:ios_xe"))
        assert st.full_at is None and st.next_fetch_at is None  # everything once more, now
        assert await s.scalar(select(VendorFetch).where(VendorFetch.key == "cvelistcve:CVE-2026-20100")) is None
        a = await s.get(VendorAdvisory, "nvd:CVE-2026-20100")
    got = evaluate(catalog.product("cisco-ios-xe"), "nvd", a.data, "17.12.4")
    assert (got.status, got.reason) == ("possible", "list_cut")  # used to be "not affected"
    async with db.engine().begin() as conn:
        await conn.run_sync(lambda c: command.downgrade(db.alembic_config(c), "0053"))
        left = (await conn.exec_driver_sql("SELECT count(*) FROM vendor_advisories WHERE data ? 'old_limit'")).scalar()
        await conn.run_sync(lambda c: command.upgrade(db.alembic_config(c), "head"))
    assert left == 0


async def test_the_migration_marks_version_texts_cut_at_64_characters():
    """Palo Alto CVE-2026-0257 names six fixes as the end of a line; the last one was stored as "11.1.4-", and 11.1.4-h32
    was "not affected"."""
    whole = "11.1.15, 11.1.13-h5, 11.1.10-h25, 11.1.7-h6, 11.1.6-h32, 11.1.4-h33"
    row = {"version": "11.1.0", "lessThan": whole[:64].strip(), "status": "affected"}
    pan = _record("cvelist", []) | {"id": "cvelist:CVE-2026-0257", "ident": "CVE-2026-0257", "cves": ["CVE-2026-0257"]}
    pan["data"]["cna"] = [{"affectedData": [{"vendor": "Palo Alto Networks", "product": "PAN-OS", "versions": [row], "defaultStatus": "unaffected"}]}]
    async with db.session() as s:
        await vendor.store(s, [pan], vendor.build_index())
        await s.commit()
    await _down_and_up()
    async with db.session() as s:
        a = await s.get(VendorAdvisory, "cvelist:CVE-2026-0257")
        assert a.data["old_limit"] is True
    got = evaluate(catalog.product("panos"), "cvelist", a.data, "11.1.4-h32")
    assert (got.status, got.reason) == ("possible", "list_cut")
    whole_row = {**a.data, "cna": [{"affectedData": [{"vendor": "Palo Alto Networks", "product": "PAN-OS", "versions": [{**row, "lessThan": whole}], "defaultStatus": "unaffected"}]}]}
    whole_row.pop("old_limit")
    assert evaluate(catalog.product("panos"), "cvelist", whole_row, "11.1.4-h32").status == "affected"


async def test_the_round_reads_a_cut_record_of_the_cve_list_again(admin_client, monkeypatch):
    asked: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        asked.append(req.url.path)
        meta = {"cveId": "CVE-2026-20100", "state": "PUBLISHED", "assignerShortName": "cisco", "datePublished": "2026-12-10T10:00:00.000Z", "dateUpdated": "2026-12-11T10:00:00.000Z"}
        cna = {"providerMetadata": {"orgId": "x", "shortName": "cisco"}, "affected": _cna(IOS_XE), "descriptions": [{"lang": "en", "value": "x"}]}
        return httpx.Response(200, json={"dataType": "CVE_RECORD", "dataVersion": "5.1", "cveMetadata": meta, "containers": {"cna": cna}})

    monkeypatch.setattr(vendor, "transport", httpx.MockTransport(handler))
    async with db.session() as s:
        await settings_store.put(s, "vendor", {"enabled": True, "cvelist": True, "csaf": False, "osv": False, "epss": False})
        await s.commit()
    await _follow(admin_client, "cisco-ios-xe", "17.12.4")
    async with db.session() as s:
        rec = _record("cvelist", IOS_XE[:200])
        await vendor.store(s, [rec | {"data": {**rec["data"], "old_limit": True}}], vendor.build_index())
        await vendor.evaluate_events(s)
        assert await cvelist.backfill(s, [catalog.product("cisco-ios-xe")], vendor.build_index(), True) == 1
        a = await s.get(VendorAdvisory, "cvelist:CVE-2026-20100", populate_existing=True)
        assert "old_limit" not in a.data and len(a.data["cna"][0]["affectedData"][0]["versions"]) == len(IOS_XE)
        assert not list(await s.scalars(select(VendorAdvisoryChange)))  # read better, not changed
        assert await cvelist.backfill(s, [catalog.product("cisco-ios-xe")], vendor.build_index(), True) is None
    assert len(asked) == 1
    d = (await admin_client.get("/api/vendor/products/cisco-ios-xe")).json()
    assert [f["versions"][0]["status"] for f in d["findings"]] == ["affected"]


def test_a_record_read_whole_is_no_revision():
    assert advisory_changes.reparsed("nvd", {"p": 1}, {"old_limit": True, "rating": 2}, {"rating": 2})
    assert not advisory_changes.reparsed("nvd", {"p": advisory_changes.PARSER_V.get("nvd", 1)}, {"rating": 2}, {"rating": 2})


async def test_a_confirmation_outlives_a_record_read_better(admin_client, sites):
    """Confirmed at "possibly" (the cut list), "affected" once the record is whole: the vendor said nothing new. A real
    reason – actively exploited – still ends it."""
    fid = "nvd:CVE-2026-20100"
    await _follow(admin_client, "cisco-ios-xe", "17.12.4")
    await _round()
    cut = _record("nvd", IOS_XE[:200])
    cut["data"]["old_limit"] = True
    async with db.session() as s:
        await vendor.store(s, [cut], vendor.build_index())
        await vendor.evaluate_events(s)
    assert (await _confirm(admin_client, "mitigated", "ACL", finding=fid, product="cisco-ios-xe")).status_code == 200
    async with db.session() as s:
        whole = _record("nvd", IOS_XE)
        await vendor.unprime(s, {"cisco-ios-xe"})  # as the fetch after the update does (sync_nvd_cpe, full fetch)
        await vendor.store(s, [whole | {"updated_at": cut["updated_at"] + timedelta(minutes=1)}], vendor.build_index())
        await vendor.evaluate_events(s, full=True)
    d = (await admin_client.get("/api/vendor/products/cisco-ios-xe")).json()
    [f] = [f for f in d["findings"] if f["id"] == fid]
    assert f["versions"][0]["status"] == "affected" and f["confirmed"]["note"] == "ACL"
    async with db.session() as s:
        kev = {"date_added": datetime.now(UTC).date().isoformat(), "due": None, "ransomware": False}
        later = {"updated_at": cut["updated_at"] + timedelta(minutes=2), "exploited": True, "data": {**whole["data"], "kev": kev}}
        await vendor.store(s, [whole | later], vendor.build_index())
        await vendor.evaluate_events(s, full=True)
    d = (await admin_client.get("/api/vendor/products/cisco-ios-xe")).json()
    [f] = [f for f in d["findings"] if f["id"] == fid]
    assert f["exploited"] and not f.get("confirmed")


# ---------------------------------------------------------------- an answer with fewer records than announced


async def test_an_nvd_answer_that_falls_short_does_not_move_the_cursor(monkeypatch):
    old = datetime.now(UTC) - timedelta(hours=8)
    short = True

    def rec(n: int) -> dict:
        match = {"vulnerable": True, "criteria": "cpe:2.3:a:zabbix:zabbix:*:*:*:*:*:*:*:*", "versionEndExcluding": "7.0.9"}
        at = "2026-12-01T10:00:00.000"
        return {"cve": {"id": f"CVE-2026-{n}", "vulnStatus": "Analyzed", "published": at, "lastModified": at, "descriptions": [{"lang": "en", "value": "x"}], "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [match]}]}]}}

    def handler(req: httpx.Request) -> httpx.Response:
        start = int(re.search(r"startIndex=(\d+)", str(req.url)).group(1))
        there = [rec(5001), rec(5002)] if short else [rec(n) for n in range(5001, 5006)]
        return httpx.Response(200, content=json.dumps({"totalResults": 5, "startIndex": start, "resultsPerPage": 2000, "vulnerabilities": there[start:]}))

    monkeypatch.setattr(vendor, "transport", httpx.MockTransport(handler))
    async with db.session() as s:
        s.add(VendorFetch(key="nvd:a:zabbix:zabbix", cursor=old.isoformat(), full_at=old))
        await s.commit()
        for _ in range(2):
            await vendor.sync_nvd_cpe(s, "a:zabbix:zabbix", timedelta(hours=4), vendor.build_index(), "", True)
            st = await s.scalar(select(VendorFetch).where(VendorFetch.key == "nvd:a:zabbix:zabbix").execution_options(populate_existing=True))
            have = set(await s.scalars(select(VendorAdvisory.ident)))
            if short:
                assert st.error and st.cursor == old.isoformat() and have == {"CVE-2026-5001", "CVE-2026-5002"}  # what came is kept
            short = False
        assert not st.error and st.cursor > old.isoformat() and len(have) == 5
