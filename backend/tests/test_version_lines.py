"""What people paste as a version and the release line it is shown on – the causes behind the wrong lines a check of the
whole catalogue found: the product's name in front, several lines of one number, lines named by something else than the
version (Exchange, SharePoint, SAP), their order, and the lines that are the product's own (Firefox ESR, Jenkins)."""

from __future__ import annotations

import re

import pytest

from app import known_versions, release_sources, vendor, version_input
from app import vendor_catalog as catalog


def typed(key: str, text: str):
    return version_input.check(catalog.product(key), text)


def line(key: str, text: str) -> dict:
    p = catalog.product(key)
    r = version_input.check(p, text)
    assert r.ok, (key, text, r.reason)
    return (vendor.release_info(p, r.value) or {}).get("line") or {}


@pytest.mark.parametrize(
    ("key", "text", "value"),
    [
        ("splunk", "Splunk Enterprise 10.4.0", "10.4.0"),
        ("splunk", "v10.4.0", "10.4.0"),
        ("teamviewer", "Version: 15.85.3", "15.85.3"),
        ("teamviewer", "TeamViewer 15.85.3", "15.85.3"),
        ("esxi", "VMware ESXi 8.0 U3e", "8.0 U3e"),
        ("vcenter", "VMware vCenter Server 8.0 U3d", "8.0 U3d"),
        ("fortios", "FortiOS 7.4.8", "7.4.8"),
        ("fortios", "v7.4.8 build2795 (GA.F)", "7.4.8"),
        ("panos", "PAN-OS 12.2.4-h1", "12.2.4-h1"),
        ("windows", "Version 24H2 (OS Build 26100.2605)", "10.0.26100.2605"),
        ("windows", "Version 10.0.26100.2605", "10.0.26100.2605"),
        ("siemens-tia-portal", "TIA Portal V19 Update 3", "V19 Update 3"),  # here the V is part of the version
        ("huawei-usg", "Huawei USG / HiSecEngine V500R005C20SPC600", "V500R005C20SPC600"),
        ("ivanti-connect-secure", "25.1.4.1", "25.1.4.1"),
        ("coldfusion", "2025,0,14,331234", "2025.0.14.331234"),
        ("crushftp", "27", "27"),
        ("argo-cd", "Argo Project Argo CD 3.5.6", "3.5.6"),
        ("cisco-meraki", "Cisco Meraki MX 18.211.5", "18.211.5"),
        ("openssl", "3.0.15-1~deb12u1", "3.0.15-1~deb12u1"),  # Debian's package version
        ("proxmox-ve", "pve-manager/8.2.2/9355359cd7afbae4", None),  # what pveversion prints
        ("samsung-galaxy-tab", "Galaxy Tab A11", "A11"),
        ("teams", "1416/1.0.0.2025102802", "1416/1.0.0.2025102802"),  # Teams on Android
    ],
)
def test_a_version_as_the_product_shows_it_is_taken(key, text, value):
    r = typed(key, text)
    assert r.ok and value in (None, r.value), (r.reason, r.value)


def test_every_example_of_the_catalogue_is_taken_with_the_products_name_in_front():
    bad = []
    for p in catalog.load()["products"]:
        if p.get("cloud") or p.get("scheme") == "cloud" or not p.get("example"):
            continue
        ex = re.split(r"\s+·\s+", p["example"])[0]
        want = version_input.check(p, ex)
        name = re.sub(r"\s*\([^)]*\)", "", p["label"])
        for text in (f"{name} {ex}", f"{p['vendor']} {name} {ex}", *([f"Version: {ex}"] if ex[0].isdigit() else [])):
            r = version_input.check(p, text)
            if not r.ok or r.value != want.value:
                bad.append((p["key"], text, r.reason or r.value))
    assert not bad, bad[:20]


@pytest.mark.parametrize("text", ["<1.2", ">= 4.0", "1.0 - 2.0", "12/2024", "8,11,14", "~1.2", "9.0.0 / 9.1.0"])
def test_a_range_or_a_list_is_no_version(text):
    assert typed("teamviewer", text).reason == "format"
    assert typed("cisco-asa", text).reason == "format"


def test_what_is_stored_is_compared_as_the_same():
    """`check` and `effective` agree: a version the form takes is never left out of the comparison (CrushFTP 27 is a
    line of the catalogue only)."""
    for p in catalog.load()["products"]:
        for r in catalog.release_lines(p)[:3]:
            c = version_input.check(p, str(r.get("latest") or r["name"]))
            if c.ok:
                assert version_input.effective(p, c.value) == c.value, (p["key"], r["name"], c.value)


def test_the_same_version_written_otherwise_is_the_same():
    p = catalog.product("teamviewer")
    assert version_input.effective(p, "v15.85.3") == version_input.effective(p, "TeamViewer 15.85.3") == "15.85.3"


def test_a_name_in_front_does_not_get_around_the_other_product():
    r = typed("jenkins", "Jenkins LTS 2.588")
    assert (r.ok, r.reason, r.to) == (False, "other_product", "jenkins-weekly")


# ---------------------------------------------------------------- the line of a version


@pytest.mark.parametrize(
    ("key", "text", "name"),
    [
        ("msexchange", "15.2.1748.24", "2019"),  # its lines are named by the year, the builds by the table
        ("msexchange", "2019 CU13", "2019"),
        ("msexchange", "15.2.2562.17", "subscription"),
        ("sharepoint", "16.0.5500.1000", "2016"),
        ("sharepoint", "16.0.10417.20100", "2019"),
        ("sharepoint", "16.0.17928.20238", "subscription"),
        ("mssqlserver", "13.0.6441.1", "13.0-sp3"),  # SQL Server 2016: told apart by the builds
        ("mssqlserver", "13.0.1601.5", "13.0"),
        ("sap-netweaver-abap", "7.58", "7.58"),
        ("sap-netweaver-abap", "758", "7.58"),
        ("apple-watch", "ultra-3", "ultra-3"),
        ("claude", "claude-haiku-5-5", "claude-haiku-5-5"),  # a model: its name is the version
        ("kindle", "Kindle Scribe 3", "kindle-scribe-3"),
        ("samsung-galaxy-tab", "Galaxy Tab A11", "galaxy-tab-a11"),
        ("mssqlserver", "10.0.6000.29", "10.0-sp4"),  # its service packs are "10.00-sp3" and "10.0-sp4"
        ("cortex-xdr", "8.3", "8.3"),
        ("firefox-esr", "140.6.0", "140"),
    ],
)
def test_the_line_a_version_is_on(key, text, name):
    assert line(key, text).get("name") == name


def test_an_old_windows_build_has_its_line_and_its_support_end():
    ln = line("windows-server", "6.3.9600.23181")
    assert "2012 R2" in ln["label"] and ln["eol_from"] == "2023-10-10"


def test_editions_of_one_build_are_all_named_with_their_support_ends():
    ln = line("windows", "10.0.26100.2605")
    ends = [ln["eol_from"], *(a["eol_from"] for a in ln["also"])]
    assert len(ends) >= 3 and len(set(ends)) >= 2  # Home/Pro, Enterprise and LTSC end on different days
    assert ln["eol_from"] >= "2026-12-19" or all(e < "2026-12-19" for e in ends if e)
    assert "also" not in line("teamviewer", "15.85.3")  # … and nothing is said where the number is enough


def test_current_is_said_only_where_the_newest_build_is_known():
    def current(key: str, text: str) -> bool:
        p = catalog.product(key)
        return vendor.release_info(p, version_input.check(p, text).value)["current"]

    assert not current("windows", "10.0.26100.2605")  # the source names the line's build, not the month's
    assert not current("msexchange", "2019 CU15")  # any build of CU15
    newest = catalog.release_lines(catalog.product("nginx"))[0]["latest"]
    assert current("nginx", newest) and not current("nginx", "1.27.2")


def test_every_example_is_on_a_line_where_the_product_has_lines():
    missing = []
    for p in catalog.load()["products"]:
        if p.get("cloud") or p.get("no_lines") or not catalog.catalog_lines(p) or not p.get("example"):
            continue
        if p.get("releases"):
            continue  # its newer lines come from the vendor's page, not read here
        for ex in re.split(r"\s+·\s+", p["example"]):
            r = version_input.check(p, ex)
            if r.ok and not (vendor.release_info(p, r.value) or {}).get("line"):
                missing.append((p["key"], ex, [x["name"] for x in catalog.release_lines(p)][:6]))
    assert not missing, missing


def test_firmware_of_many_devices_is_not_the_line_of_a_model_number():
    ln = line("kindle", "5.19.6")  # not "paperwhite-5", which ended in 2015
    assert ln["name"] != "paperwhite-5" and ln["eol_from"] > "2026"


def test_windows_server_2012_is_not_judged_by_the_ranges_of_2012_r2():
    from app.vendor_match import eval_configs

    p = catalog.product("windows-server")

    def cfg(*ends: str) -> list[dict]:
        cpe = "cpe:2.3:o:microsoft:windows_server_2012:*:*:*:*:*:*:*:*"
        return [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": cpe, "versionEndExcluding": e} for e in ends]}]}]

    both = cfg("6.2.9200.25000", "6.3.9600.22000")

    def says(text: str, configs: list[dict]) -> str:
        return eval_configs(p, configs, vendor.stored_v(p, text)).status

    assert says("6.2.9200.24000", both) == "affected" and says("6.2.9200.25000", both) == "not_affected"
    assert says("6.3.9600.21000", both) == "affected" and says("6.3.9600.22000", both) == "not_affected"
    assert says("6.2.9200.24000", cfg("6.3.9600.22000")) == "possible"  # nothing said about 2012 itself


# ---------------------------------------------------------------- the lines shown


def test_catalogue_lines_are_shown_newest_first():
    for p in catalog.load()["products"]:
        if catalog.releases(p.get("eol")):
            continue  # endoflife.date's own order
        ks = [[int(x) for x in re.findall(r"\d+", r["name"])] for r in catalog.release_lines(p)]
        ks = [k for k in ks if k]
        assert ks == sorted(ks, reverse=True), p["key"]


def test_only_the_products_own_lines_are_shown():
    esr = catalog.release_lines(catalog.product("firefox-esr"))
    assert esr and all(r.get("isLts") for r in esr)
    weekly = catalog.release_lines(catalog.product("jenkins-weekly"))
    assert weekly and not any(r.get("isLts") for r in weekly)
    assert all(r.get("isLts") for r in catalog.release_lines(catalog.product("jenkins")))


def test_a_placeholder_is_no_newest_version():
    for p in catalog.load()["products"]:
        for r in catalog.release_lines(p):
            assert not r.get("latest") or re.search(r"\d", str(r["latest"])), (p["key"], r["name"], r["latest"])


def test_a_page_that_names_only_the_newest_patch_says_nothing_about_when_the_line_came_out():
    rows = [{"v": "14.7.48831", "date": "2026-05-04"}, {"v": "15.2.0", "date": "2026-03-01"}, {"v": "15.2.3", "date": "2026-06-01"}]
    by = {ln["name"]: ln for ln in release_sources.lines_of(rows, 2)}
    assert not by["14.7"].get("releaseDate")
    assert by["14.7"]["latest"] == "14.7.48831"


def test_a_compact_table_of_a_page_is_read_whole():
    rows = "".join(f"<tr><td>9.{n}.0</td><td>2026-0{n % 9 + 1}-11</td></tr>" for n in range(60))
    assert "9.59.0" in release_sources.page_text(f"<table>{rows}</table>".encode())


def test_a_version_on_a_listed_line_is_never_called_unknown():
    asked = []
    for p in catalog.load()["products"]:
        if not known_versions.checked(p):
            continue
        known = known_versions.read(p, set())
        for r in catalog.release_lines(p):
            c = version_input.check(p, r["name"]) if re.fullmatch(r"\d+(\.\d+)+", r["name"]) else None
            if c is not None and c.ok and known_versions.judge(p, vendor.stored_v(p, c.value), known).unknown:
                asked.append((p["key"], r["name"]))
    assert not asked, asked[:20]
