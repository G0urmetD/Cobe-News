"""What the oracle over the NVD's feeds found (app/catalog_oracle.py, 0.1.62): versions a record names itself as affected
that were judged "not affected". One test a cause; the sample of real records the oracle runs on is below."""

import gzip
import json
from collections import Counter
from pathlib import Path

import pytest

from app import catalog_nvd, catalog_oracle
from app import vendor as news
from app import vendor_catalog as catalog
from app import vendor_sources as src
from app import version_input
from app.vendor_match import Verdict, evaluate
from app.vendor_versions import from_cpe, parse


def _row(version: str, **kw) -> dict:
    return {"version": version, "status": "affected", **kw}


def _cna(vendor: str, product: str, rows: list[dict], default: str | None = None) -> list:
    return [{"source": "cna", "affectedData": [{"vendor": vendor, "product": product, "versions": rows, **({"defaultStatus": default} if default else {})}]}]


def _cpe(cpe: str, *rows: dict | tuple) -> list:
    """(version, update[, sw_edition]) – or a range as the NVD's keys without "version"."""
    out = []
    for r in rows:
        v, up, ed = ("*", "*", "*") if isinstance(r, dict) else (*r, "*")[:3]
        out.append({"vulnerable": True, "criteria": f"cpe:2.3:{cpe}:{v}:{up}:*:*:{ed}:*:*:*", **({f"version{k}": x for k, x in r.items()} if isinstance(r, dict) else {})})
    return [{"nodes": [{"cpeMatch": out}]}]


def _status(key: str, cna: list, configs: list, *versions: str) -> list:
    got = [evaluate(catalog.product(key), "nvd" if configs else "cvelist", {"cna": cna, "configs": configs, "desc": ""}, v) for v in versions]
    return [g and g.status for g in got]


def test_a_long_version_field_is_kept_whole():
    """Palo Alto CVE-2026-0257 ends a line in six hotfix branches – cut at 64 characters the last one was "11.1.4-"."""
    end = "11.1.15, 11.1.13-h5, 11.1.10-h25, 11.1.7-h6, 11.1.6-h32, 11.1.4-h33"
    affected = [{"vendor": "Palo Alto Networks", "product": "PAN-OS", "versions": [{"version": "11.1.0", "lessThan": end, "status": "affected", "changes": [{"at": "11.1.4-h33 " + "x" * 80, "status": "unaffected"}]}]}]
    (entry,), _, cut = src.affected_rows(affected, 100, cpes=False)
    assert entry["versions"][0]["lessThan"] == end and len(entry["versions"][0]["changes"][0]["at"]) > 80
    assert not cut and "cut" not in entry
    (entry,), _, _ = src.affected_rows([{"vendor": "n/a", "product": "x", "versions": [{"version": "1.0, " * 2000, "status": "affected"}]}], 100, cpes=False)
    assert entry["cut"] is True and len(entry["versions"][0]["version"]) <= src.MAX_VERSION_TEXT
    assert _status("panos", _cna("Palo Alto Networks", "PAN-OS", [_row("11.1.0", lessThan=end)], "unaffected"), [], "11.1.4-h32", "11.1.4-h33", "11.1.5") == ["affected", "not_affected", "affected"]


@pytest.mark.parametrize("update", ["milestone23", "m23", "milestone_23"])
def test_a_milestone_lies_before_its_release(update):
    """The NVD's tomcat "9.0.0:milestone23" (9.0.0-M23) was a release 9.0.0.23."""
    assert from_cpe("generic", "9.0.0", update)[0] == parse("generic", "9.0.0-M23") < parse("generic", "9.0.0")


def test_milestones_listed_by_the_nvd():
    configs = _cpe("a:apache:tomcat", ("9.0.0", "milestone1"), ("9.0.0", "milestone23"), {"StartIncluding": "9.0.1", "EndExcluding": "9.0.9"})
    assert _status("tomcat", [], configs, "9.0.0-M23", "9.0.0.M1", "9.0.8", "9.0.9") == ["affected", "affected", "affected", "not_affected"]


def test_a_start_in_words_next_to_an_end():
    """SolarWinds "2020.2.6 and previous versions < 2020.2.6 HF1" (NVD: ≤ 2020.2.5), and "2023.1 and prior versions ≤ 2023.2"
    where 2023.2 is the fix; Apache "Apache Tomcat 10 < 10.0.2"; QNAP "h5.1.x"."""
    rows = [_row("2020.2.6 and previous versions", lessThan="2020.2.6 HF1")]
    configs = _cpe("a:solarwinds:orion_platform", {"EndIncluding": "2020.2.5"})
    assert _status("solarwinds-orion", _cna("SolarWinds", "Orion Platform", rows), configs, "2020.2.4", "2020.2.6") == ["affected"] * 2
    rows = [_row("2023.1 and prior versions", lessThanOrEqual="2023.2")]
    configs = _cpe("a:solarwinds:orion_platform", {"EndExcluding": "2023.2"})
    assert _status("solarwinds-orion", _cna("SolarWinds", "SolarWinds Platform", rows, "unaffected"), configs, "2023.1", "2023.2", "2023.3") == ["affected", "not_affected", "not_affected"]
    rows = [_row("Apache Tomcat 10", lessThan="10.0.2"), _row("Apache Tomcat 9", lessThan="9.0.42")]
    assert _status("tomcat", _cna("Apache Software Foundation", "Apache Tomcat", rows), [], "10.0.1", "9.0.41", "10.0.2") == ["affected", "affected", "not_affected"]
    rows = [_row("h5.1.x", lessThan="h5.1.6.2734 build 20240414")]
    configs = _cpe("o:qnap:quts_hero", ("h5.1.5.2680", "build_20240220"))
    assert _status("qnap-quts-hero", _cna("QNAP Systems Inc.", "QuTS hero", rows, "unaffected"), configs, "h5.1.5.2700 build 20240301", "h5.1.6.2734 build 20240414") == ["affected", "not_affected"]


def test_a_pair_of_half_rows_is_one_range():
    """Old records of Atlassian and Apache: "5.5.0 < unspecified" and "unspecified < 5.5.8" are 5.5.0 – 5.5.8; the NVD
    began the range behind 5.5.0."""
    rows = [_row("4.13.0", lessThan="unspecified"), _row("unspecified", lessThan="5.4.8"), _row("5.5.0", lessThan="unspecified"), _row("unspecified", lessThan="5.5.8")]
    configs = _cpe("a:atlassian:bitbucket", {"StartIncluding": "4.13.0", "EndExcluding": "5.4.8"}, {"StartExcluding": "5.5.0", "EndExcluding": "5.5.8"})
    assert _status("bitbucket", _cna("Atlassian", "Bitbucket Server", rows), configs, "5.4.7", "5.4.8", "5.5.0", "5.5.7", "5.5.8") == ["affected", "not_affected", "affected", "affected", "not_affected"]


def test_a_fix_of_an_older_line_inside_the_range():
    """HashiCorp Vault "1.12.0 < 1.15.4, fixed from 1.14.8 and 1.13.2 on" – 1.15.3 is affected, its line's fix is the end."""
    changes = [{"at": "1.14.8", "status": "unaffected"}, {"at": "1.13.12", "status": "unaffected"}]
    cna = _cna("HashiCorp", "Vault", [_row("1.12.0", lessThan="1.15.4", changes=changes)], "unaffected")
    assert _status("hashicorp-vault", cna, [], "1.15.3", "1.15.4", "1.14.7", "1.14.8", "1.13.11", "1.13.12") == ["affected", "not_affected"] * 3


def test_a_security_build_as_a_change():
    """Grafana CVE-2024-9264 (9.9): "11.0.0 < 11.0.5, fixed from +security-01 on" means 11.0.5+security-01 – read as
    version 1 it made every release "not affected". 11.0.6 and 11.1.6 without the suffix are affected as well (CISA's rows:
    "11.0.6 < 11.0.6+security-01"), so 11.0.5 is not sent to 11.0.6."""
    rows = [_row(a, lessThan=b, changes=[{"at": "+security-01", "status": "unaffected"}]) for a, b in (("11.0.0", "11.0.5"), ("11.0.0", "11.0.6"), ("11.1.0", "11.1.6"))]
    cna = _cna("Grafana", "Grafana", rows, "unaffected")
    grafana = catalog.product("grafana")
    got = {v: evaluate(grafana, "cvelist", {"cna": cna, "configs": [], "desc": ""}, v) for v in ("11.0.0", "11.0.4", "11.0.5", "11.0.6", "11.1.5", "11.1.6")}
    assert {v: (g.status, g.fixed) for v, g in got.items()} == {
        **dict.fromkeys(("11.0.0", "11.0.4", "11.0.5"), ("affected", "11.0.5+security-01")),
        "11.0.6": ("affected", "11.0.6+security-01"),
        **dict.fromkeys(("11.1.5", "11.1.6"), ("affected", "11.1.6+security-01")),
    }
    assert _status("grafana", cna, [], "11.0.5+security-01", "11.0.6+security-01", "11.0.7", "11.1.6+security-01", "11.1.7", "10.4.10") == ["not_affected"] * 6


def test_a_security_build_as_the_end():
    """Grafana CVE-2026-33381: "≤ 11.6.14" and "11.6.14 < 11.6.14+security-04" – the NVD calls 11.6.14 fixed."""
    rows = [_row("9.2.0", lessThanOrEqual="11.6.14"), _row("11.6.14", lessThan="11.6.14+security-04")]
    configs = _cpe("a:grafana:grafana", {"StartIncluding": "11.6.0", "EndExcluding": "11.6.14"})
    assert _status("grafana", _cna("Grafana", "Grafana OSS", rows, "unaffected"), configs, "11.6.13", "11.6.14+security-03")[0] == "affected"
    assert _status("grafana", _cna("Grafana", "Grafana OSS", rows, "unaffected"), configs, "11.6.14+security-03")[0] != "not_affected"


def test_a_row_of_another_edition_that_ends_in_the_installed_one():
    """Dynamics 365 CVE-2026-33103: "version 9.0", 9.0.0 < 9.1.0044.0015 – the fix is one of 9.1."""
    cna = _cna("Microsoft", "Microsoft Dynamics 365 (on-premises) version 9.0", [_row("9.0.0", lessThan="9.1.0044.0015")])
    assert _status("dynamics-365", cna, [], "9.1.44.14", "9.1.44.15") == ["affected", "not_affected"]
    cna = _cna("Microsoft", "Microsoft SharePoint Server 2019", [_row("16.0.0", lessThan="16.0.10417.20003")])
    assert _status("sharepoint", cna, [], "16.0.10417.20002", "16.0.5500.1000") == ["affected", "not_affected"]


def test_an_edition_the_nvd_took_for_another():
    """CVE-2025-27746: the NVD ends the Subscription Edition in a build of 2019."""
    configs = _cpe("a:microsoft:sharepoint_server", {"EndExcluding": "16.0.10417.20003"})
    configs[0]["nodes"][0]["cpeMatch"][0]["criteria"] = "cpe:2.3:a:microsoft:sharepoint_server:*:*:*:*:subscription:*:*:*"
    assert _status("sharepoint", [], configs, "16.0.10417.20002", "16.0.10417.20003", "16.0.5500.1000") == ["affected", "not_affected", None]


def test_a_whole_line_begins_with_its_first_release():
    """Fortinet "1.0.0 < 1.0.*", Node.js "4.0 < 4.*": the first release is in it."""
    rows = [_row("1.0.0", lessThan="1.0.*"), _row("1.2.0", lessThan="1.2.*")]
    assert _status("fortiproxy", _cna("Fortinet", "FortiProxy", rows, "unaffected"), [], "1.0.0", "1.0.9", "1.1.0", "1.2.0") == ["affected", "affected", "not_affected", "affected"]


def test_lists_of_lines_and_of_short_versions():
    cna = _cna("Dell", "PowerScale OneFS", [_row("8.2.0, 8.2.1, 9.0.0.x, 9.2.0.x, 9.1.1.x, 8.2.2, 9.1.0.x , 9.2.1.x")])
    assert _status("dell-powerscale", cna, [], "8.2.1", "9.2.1.5", "9.1.0.0", "9.5.0.0") == ["affected", "affected", "affected", "not_affected"]
    assert _status("android", _cna("Google", "Android", [_row("13, 12L, 12, 11")], "unaffected"), [], "12L", "11", "13", "14") == ["affected", "affected", "affected", "not_affected"]
    assert "not_affected" not in _status("postgresql", _cna("n/a", "PostgreSQL", [_row("9.5, 9.6, 10, 11, 12")]), [], "11.7", "9.5.21", "12.2")


def test_two_upper_bounds_in_one_field():
    """Kirby CVE-2021-32735: "<= 3.5.5, <= 3.5.6"."""
    assert _status("kirby", _cna("getkirby", "kirby", [_row("<= 3.5.5, <= 3.5.6")]), [], "3.5.6", "3.5.7") == ["affected", "not_affected"]


@pytest.mark.parametrize(("low", "high"), [("9.2.1c", "9.2.1c2"), ("9.2.1c2", "9.2.1d"), ("9.2.1", "9.2.1a1"), ("v10.0.0", "10.0.0a1"), ("10.0.0a1", "10.0.1"), ("9.1.1d7", "9.2.0")])
def test_the_letters_of_fabric_os(low, high):
    """Brocade: 9.2.1c2 comes after 9.2.1c, 10.0.0a1 after 10.0.0 – no pre-release."""
    assert parse("fos", low) < parse("fos", high)


def test_netscalers_builds_in_a_field_of_their_own():
    """CVE-2026-19489 "14.1 ≤ 73.32", "13.1 ≤ 63.21": builds of the line, whatever the versionType says."""
    cna = _cna("NetScaler", "ADC", [_row("14.1", lessThanOrEqual="73.32"), _row("13.1", lessThanOrEqual="63.21")], "unaffected")
    assert _status("netscaler-adc", cna, [], "14.1-73.32", "14.1-73.33", "13.1-63.21", "13.1-63.22") == ["affected", "not_affected"] * 2


def test_a_version_type_called_patch_is_no_build_of_the_line():
    """Concrete CMS writes versionType "patch" for plain versions: 9.0.0 < 9.4.3 was "< 9.0.0-9.4.3"."""
    cna = _cna("Concrete CMS", "Concrete CMS", [_row("9.0.0", lessThan="9.4.3", versionType="patch"), _row("5.6", lessThan="8.5.21", versionType="patch")], "unaffected")
    assert _status("concrete-cms", cna, [], "9.4.2", "9.4.3", "8.5.20", "8.5.21") == ["affected", "not_affected"] * 2


def test_the_bracket_of_a_version_is_read_alike_on_both_sides():
    """PaperCut CVE-2023-27350 (exploited) "22.0.5 (Build 63914)", Parallels "20.1.1 (55740)", WAGO "version 03.00.39(12)",
    NX-OS "10.3(2)", Zyxel "V2.70(AAHH.3)": exactly the installed version."""
    assert _status("papercut", _cna("PaperCut", "NG", [_row("22.0.5 (Build 63914)")]), [], "22.0.5 (Build 63914)", "22.0.5") == ["affected"] * 2
    assert _status("parallels-desktop", _cna("Parallels", "Parallels Desktop", [_row("version 20.1.1 (55740)")]), [], "20.1.1 (55740)") == ["affected"]
    assert _status("wago-pfc", _cna("Wago", "WAGO PFC200 Firmware", [_row("version 03.00.39(12)")]), [], "03.00.39(12)") == ["affected"]
    assert _status("cisco-nx-os", _cna("Cisco", "Cisco NX-OS Software", [_row("10.3(1)"), _row("10.3(2)")]), [], "10.3(2)", "10.3(1)") == ["affected"] * 2
    assert _status("zyxel-switch", _cna("Zyxel", "GS1900-8 firmware", [_row("V2.70(AAHH.3)")], "unaffected"), [], "V2.70(AAHH.3)", "V2.70(AAHH.4)") == ["affected", "not_affected"]
    assert _status("cisco-ise", _cna("Cisco", "Cisco Identity Services Engine Software", [_row("2.4(0.357)")]), [], "2.4.0.357") == ["affected"]


def test_ises_build_in_the_nvds_cpe():
    """CVE-2020-3467: "2.4.0.357:patch1" is 2.4 Patch 1."""
    configs = _cpe("a:cisco:identity_services_engine", ("2.4.0.357", "patch1"), ("2.4.0.357", "-"))
    assert _status("cisco-ise", [], configs, "2.4.0.357 Patch 1", "2.4 Patch 1", "2.4.0.357", "2.4 Patch 2") == ["affected"] * 3 + ["not_affected"]


def test_the_first_fixed_release_as_a_range_of_its_own():
    """Google names the fix as beginning and end ("150.0.7871.47 < 150.0.7871.47"), the NVD another one; Ivanti Avalanche
    CVE-2024-37399 "6.4.4 < 6.4.4" where the NVD lists up to 6.4.2: the release right below it is not cleared."""
    cna = _cna("Google", "Chrome", [_row("150.0.7871.47", lessThan="150.0.7871.47")])
    assert _status("chrome", cna, _cpe("a:google:chrome", {"EndExcluding": "150.0.7871.46"}), "150.0.7871.45", "150.0.7871.46", "150.0.7871.47", "151.0.7900.1") == ["affected", "possible", "not_affected", "not_affected"]
    cna = _cna("Ivanti", "Avalanche", [_row("6.4.4", lessThan="6.4.4")], "unaffected")
    assert _status("ivanti-avalanche", cna, _cpe("a:ivanti:avalanche", ("6.4.1", "*"), ("6.4.2", "*")), "6.4.3", "6.4.4") == ["possible", "not_affected"]


def test_the_nvds_range_that_ends_where_it_begins():
    """Git CVE-2024-50349: the NVD's "2.45.3 ≤ v < 2.45.3"."""
    configs = _cpe("a:git-scm:git", {"EndExcluding": "2.40.4"}, {"StartIncluding": "2.45.3", "EndExcluding": "2.45.3"})
    assert _status("git", [], configs, "2.40.3", "2.45.2", "2.45.3") == ["affected", "possible", "not_affected"]


def test_a_range_whose_end_nobody_can_read():
    """Microsoft's "15.9.0 < publication" (Visual Studio CVE-2021-1680): the installed line begins in it – the NVD's "≤ 15.8" does not settle it."""
    cna = _cna("Microsoft", "Microsoft Visual Studio 2017 version 15.9 (includes 15.0 - 15.8)", [_row("15.9.0", lessThan="publication")])
    cna[0]["affectedData"].insert(0, {"vendor": "Microsoft", "product": "Microsoft Visual Studio 2019 version 16.0", "versions": [_row("16.0", lessThan="publication")]})
    assert _status("visual-studio", cna, _cpe("a:microsoft:visual_studio_2017", {"StartIncluding": "15.0", "EndIncluding": "15.8"}), "15.9.0") == ["possible"]


def test_a_fix_with_a_condition():
    """Commvault CVE-2026-136543: "≤ 11.46.50", fixed at "11.46.50 (with latest quick fixes)"."""
    rows = [_row("11.46.0", lessThanOrEqual="11.46.50", changes=[{"at": "11.46.50 (with latest quick fixes)", "status": "unaffected"}])]
    assert _status("commvault", _cna("Commvault", "Commvault Cloud", rows, "unknown"), [], "11.46.49", "11.46.50") == ["affected", "possible"]


def test_an_open_start_in_capitals():
    """Dell CVE-2025-43938 "N/A < 19.21 build 11"."""
    cna = _cna("Dell", "PowerProtect Data Manager", [_row("N/A", lessThan="19.21 build 11")], "unaffected")
    assert _status("dell-powerprotect-dm", cna, [], "19.20", "19.21 build 10", "19.21 build 11") == ["affected", "affected", "not_affected"]


def test_an_escaped_bracket_in_the_nvds_range():
    """The NVD escapes the brackets of NX-OS in its ranges as well ("< 9.2\\(2\\)") – unread, Cisco's "< 8.3(1)" of the same
    record cleared every 9.2 (CVE-2019-1811)."""
    cna = _cna("Cisco", "Cisco NX-OS Software", [_row("unspecified", lessThan="8.3(1)")])
    configs = _cpe("o:cisco:nx-os", {"StartIncluding": "9.2", "EndExcluding": "9.2\\(2\\)"}, {"StartIncluding": "7.0\\(3\\)", "EndExcluding": "7.0\\(3\\)i7\\(5\\)"})
    assert _status("cisco-nx-os", cna, configs, "9.2(1)", "9.2(2)") == ["affected", "not_affected"]
    assert evaluate(catalog.product("cisco-nx-os"), "nvd", {"cna": [], "configs": configs}, "9.2(1)").fixed == "9.2(2)"


def test_an_unknown_start_next_to_a_readable_end():
    """QNAP CVE-2025-66273: "?" to "< h6.0.0.3397 build 20260206"; the NVD's end leaves out the build."""
    cna = _cna("QNAP Systems Inc.", "QuTS hero", [_row("?", lessThan="h6.0.0.3397 build 20260206")], "unaffected")
    configs = _cpe("o:qnap:quts_hero", {"StartIncluding": "h6.0.0.3324", "EndExcluding": "h6.0.0.3397"})
    assert _status("qnap-quts-hero", cna, configs, "h6.0.0.3397 build 20260205", "h6.0.0.3397 build 20260206") == ["possible", "not_affected"]


def test_ranges_with_an_arrow_and_in_a_list():
    """ISC "BIND 9 9.10.5-S1 -> 9.11.5-S5", "9.10.0->9.10.8"; F5 "15.1.0-15.1.0.4, 15.0.0-15.0.1.3"."""
    cna = _cna("ISC", "BIND 9", [_row("BIND 9 9.10.5-S1 -> 9.11.5-S5"), _row("9.12.0->9.12.3")])
    assert _status("bind-9", cna, [], "9.10.8", "9.11.5-S5", "9.12.2", "9.12.4") == ["affected", "affected", "affected", "not_affected"]
    cna = _cna("n/a", "BIG-IP", [_row("15.1.0-15.1.0.4, 15.0.0-15.0.1.3, 14.1.2.5-14.1.2.7, 13.1.3")])
    assert _status("big-ip", cna, [], "15.1.0.2", "15.0.1.3", "14.1.2.6", "13.1.3", "15.1.0.5") == ["affected"] * 4 + ["not_affected"]


def test_a_fix_that_lies_before_the_range():
    """HashiCorp CVE-2024-2048: "1.15.5 < 1.16.0, fixed from 1.14.10 on" – 1.15.5 is the fix (the NVD's "1.15.0 < 1.15.5"),
    the record's beginning is wrong, and 1.15.4 is not cleared by it."""
    cna = _cna("HashiCorp", "Vault", [_row("1.15.5", lessThan="1.16.0", changes=[{"at": "1.14.10", "status": "unaffected"}])], "unaffected")
    configs = _cpe("a:hashicorp:vault", {"EndExcluding": "1.14.10"}, {"StartIncluding": "1.15.0", "EndExcluding": "1.15.5"})
    assert _status("hashicorp-vault", cna, [], "1.15.4", "1.14.9", "1.14.10") == ["possible", "possible", "possible"]
    assert _status("hashicorp-vault", cna, configs, "1.15.4", "1.15.5", "1.14.9", "1.14.10") == ["affected", "not_affected", "affected", "not_affected"]


@pytest.mark.parametrize("typed", ["v2.4(0.357) patch1", "002.004(000.357)-patch1", "2.4.0.357 Patch 1", "v2.4.0.357 patch1", "2.4.0.357-patch1", "2.4 p1"])
def test_ises_patch_however_it_is_typed(typed):
    from app import version_input

    assert version_input.check(catalog.product("cisco-ise"), typed).value == "2.4 Patch 1"


def test_a_beta_with_its_own_patch():
    """FreeBSD's "13.1:b1-p1" is 13.1-BETA1-p1."""
    assert from_cpe("generic", "13.1", "b1-p1")[0] == parse("generic", "13.1-BETA1-p1")


# ---------------------------------------------------------------- links the last release had


@pytest.mark.parametrize(
    ("key", "vendor", "product"),
    [
        ("nutanix-prism", "Nutanix", "Prism Central"),  # CVE-2024-12223, deferred by the NVD
        ("defender-endpoint", "Microsoft", "Microsoft Defender for Endpoint EDR sensor"),  # CVE-2026-127994
        ("rabbitmq", "Pivotal", "RabbitMQ"),  # CVE-2019-11291
        ("rabbitmq", "VMware Tanzu", "RabbitMQ"),  # CVE-2020-5419
        ("go", "Golang", "Go"),  # CVE-2020-29509
        ("magento", "Magento", "Magento Open Source"),  # CVE-2019-7139
    ],
)
def test_a_name_the_last_release_knew(key, vendor, product):
    data = {"cna": _cna(vendor, product, [_row("1.0", lessThan="1.1")]), "adp": [], "configs": [], "desc": ""}
    assert key in news.link({"source": "cvelist", "data": data, "names": []}, news.build_index())


@pytest.mark.parametrize("source", ["nvd", "cvelist"])
def test_nsx_by_cisas_cpe(source):
    """CVE-2024-38815, -38817, -38818: "VMware NSX, VMware Cloud Foundation" without a vendor, deferred by the NVD –
    only CISA's row names a:vmware:nsx."""
    rows = [{"vendor": "vmware", "product": "nsx", "cpes": ["cpe:2.3:a:vmware:nsx:*:*:*:*:*:*:*:*"], "versions": [_row("4.0", lessThan="4.2.1")]}]
    data = {"cna": _cna("n/a", "VMware NSX, VMware Cloud Foundation", [_row("NSX 4.x, 3.x")]), "adp": [{"source": "cisa", "affectedData": rows}], "configs": [], "desc": ""}
    assert "vmware-nsx" in news.link({"source": source, "data": data, "names": []}, news.build_index())
    assert evaluate(catalog.product("vmware-nsx"), source, data, "4.1.2").status in ("affected", "possible")


def test_a_range_without_a_comma():
    """Next.js CVE-2026-64649 ">= 16.0.0 < 16.2.11" (next to one with a comma), Nuxt CVE-2024-34344."""
    cna = _cna("vercel", "next.js", [_row(">= 14.1.1, < 15.5.21"), _row(">= 16.0.0 < 16.2.11")])
    assert _status("nextjs", cna, [], "15.5.20", "15.5.21", "16.2.10", "16.2.11") == ["affected", "not_affected", "affected", "not_affected"]


def test_a_range_of_a_release_channel():
    """Discourse writes "stable <= 3.1.1", "beta <= 3.2.0.beta2" (CVE-2023-44391): the end of each channel."""
    cna = _cna("discourse", "discourse", [_row("stable < 3.1.2"), _row("beta < 3.2.0.beta2"), _row("tests-passed < 3.2.0.beta2")])
    assert _status("discourse", cna, [], "3.1.1", "3.2.0.beta1", "3.1.2", "3.2.0.beta2") == ["affected", "possible", "not_affected", "not_affected"]
    cna = _cna("discourse", "discourse", [_row("stable <= 3.1.1"), _row("beta <= 3.2.0.beta2")])
    assert _status("discourse", cna, [], "3.1.1", "3.2.0.beta2", "3.2.0.beta3") == ["affected", "affected", "not_affected"]
    assert _status("discourse", cna, [], "3.1.2")[0] != "affected"


def test_a_span_of_one_release_and_one_with_a_shorter_end():
    """Joomla CVE-2026-129384 "6.2.0-6.2.0"; F5 CVE-2021-23051 "15.1.0.4-15.1.3"."""
    assert _status("joomla", _cna("Joomla! Project", "Joomla! CMS", [_row("6.2.0-6.2.0")], "unaffected"), [], "6.2.0", "6.2.1") == ["affected", "not_affected"]
    assert _status("big-ip", _cna("n/a", "BIG-IP", [_row("15.1.0.4-15.1.3")]), [], "15.1.0.4", "15.1.2", "15.1.3") == ["affected"] * 3


def test_words_that_include_the_release_the_end_leaves_out():
    """SolarWinds "2022.2.3 and previous versions" with "< 2022.2.3": whether 2022.2.3 itself, the record does not tell."""
    cna = _cna("SolarWinds", "Orion Platform", [_row("2022.2.3 and previous versions", lessThan="2022.2.3")], "unaffected")
    assert _status("solarwinds-orion", cna, [], "2022.2.2", "2022.2.3", "2022.3") == ["affected", "possible", "not_affected"]
    assert _status("solarwinds-orion", cna, _cpe("a:solarwinds:orion_platform", {"EndIncluding": "2022.2.0"}), "2022.2.3") == ["possible"]


def test_a_glued_bracket_belongs_to_the_version():
    """Cisco's 11.5(1) was read as 11.5 – below a range that begins at 11.5(1) (Unified CM CVE-2021-1226); a build in
    brackets behind the version counts where the record names builds of that release (Parallels CVE-2023-50226)."""
    configs = _cpe("a:cisco:unified_communications_manager", {"StartIncluding": "11.5\\(1\\)", "EndExcluding": "11.5\\(1\\)su9"}, ("10.5(2)", "*"))
    assert _status("cisco-ucm", [], configs, "11.5(1)", "11.5(1)SU8", "11.5(1)SU9") == ["affected", "affected", "not_affected"]
    configs = _cpe("a:parallels:parallels_desktop", {"EndExcluding": "17.1.7_\\(51588\\)"}, {"StartIncluding": "18.0.0_\\(53049\\)", "EndExcluding": "18.3.2_\\(53621\\)"})
    assert _status("parallels-desktop", [], configs, "18.0.0 (53049)", "18.3.1 (53614)", "18.3.2 (53621)") == ["affected", "affected", "not_affected"]


def test_ises_releases_with_leading_zeros():
    """Log4Shell (CVE-2021-44228, exploited): the NVD writes ISE 3.0 as "003.000\\(000.458\\)" next to "< 2.4.0"."""
    configs = _cpe("a:cisco:identity_services_engine", {"EndExcluding": "2.4.0"}, ("2.4.0", "-"), ("003.000\\(000.458\\)", "-"))
    assert _status("cisco-ise", [], configs, "3.0", "3.0.0.458", "2.4", "2.3") == ["affected"] * 4
    assert _status("cisco-ise", [], configs, "3.0 Patch 4", "3.1") == ["possible", "not_affected"]  # which patch fixed it, nobody says
    configs = _cpe("a:cisco:identity_services_engine", ("3.0\\(0.458\\)", "-"), ("3.0.0", "patch1"), ("3.0.0", "patch2"))  # CVE-2021-1594
    assert _status("cisco-ise", [], configs, "3.0", "3.0 Patch 2", "3.0 Patch 3") == ["affected", "affected", "not_affected"]


def test_a_bare_line_before_a_milestone():
    """Tomcat CVE-2021-24122 "Apache Tomcat 10 < 10.0.0-M10"."""
    rows = [_row("Apache Tomcat 10", lessThan="10.0.0-M10"), _row("Apache Tomcat 9", lessThan="9.0.40")]
    assert _status("tomcat", _cna("Apache Software Foundation", "Apache Tomcat", rows), [], "10.0.0-M9", "10.0.0-M10", "9.0.39", "9.0.40") == ["affected", "not_affected"] * 2


def test_a_range_of_the_installed_line_with_one_unreadable_end():
    """Cisco's record names the fix of one train ("< 8.3(1)") for all of them; the NVD ends the line of 9.2(1) at 9.2(2) and
    begins that range at the train 7.0(3)I7(5a) (NX-OS CVE-2019-1810) – or begins at 7.2 and ends in a train (CVE-2019-1734)."""
    cna = _cna("Cisco", "Cisco NX-OS Software", [_row("unspecified", lessThan="8.3(1)")])
    configs = _cpe("o:cisco:nx-os", {"StartIncluding": "7.0\\(3\\)i7\\(5a\\)", "EndExcluding": "9.2\\(2\\)"})
    assert _status("cisco-nx-os", cna, configs, "9.2(1)", "9.3(1)") == ["possible", "not_affected"]
    cna = _cna("Cisco", "Cisco NX-OS Software", [_row("unspecified", lessThan="6.2(7)")])
    configs = _cpe("o:cisco:nx-os", {"EndExcluding": "6.2\\(7\\)"}, {"StartIncluding": "7.2", "EndExcluding": "7.3\\(0\\)n1\\(1\\)"})
    assert _status("cisco-nx-os", cna, configs, "7.2", "6.2(8)") == ["possible", "not_affected"]


def test_siemens_writes_all_versions_below():
    """"All versions < V4.4.0" (Siemens, some 5,000 rows) was words nobody read: an S7-1200 4.1 – the NVD names one CPU and
    an older end (CVE-2019-10929) – was "not affected"."""
    cna = _cna("Siemens", "SIMATIC S7-1200 CPU family (incl. SIPLUS variants)", [_row("All versions < V4.4.0")])
    assert _status("siemens-s7-1200", cna, [], "4.1", "4.3.9", "4.4.0") == ["affected", "affected", "not_affected"]
    cna = _cna("Siemens", "SIMATIC S7-1200 CPU family (incl. SIPLUS variants)", [_row("All versions >= V4.0 < V4.4.0")])
    assert _status("siemens-s7-1200", cna, [], "4.1", "4.4.0") == ["affected", "not_affected"]
    configs = _cpe("o:siemens:simatic_s7-1200_cpu_1214c_firmware", {"EndIncluding": "4.0"})
    assert _status("siemens-s7-1200", _cna("Siemens", "SIMATIC S7-1200 CPU family (incl. SIPLUS variants)", [_row("All versions < V4.4.0")]), configs, "4.1")[0] != "not_affected"


def test_a_cumulative_update_of_a_release_with_two_numbers():
    """StoreFront CVE-2022-27503 "3.12 < CU9": CU9 is 3.12.9000 – 3.12.8000 was above "3.12.9"."""
    cna = _cna("Citrix", "StoreFront", [_row("3.12", lessThan="CU9")])
    assert _status("citrix-storefront", cna, [], "3.12.8000") == ["possible"]
    configs = _cpe("a:citrix:storefront_server", {"StartIncluding": "3.12", "EndExcluding": "3.12.9000"})
    assert _status("citrix-storefront", cna, configs, "3.12.8000", "3.12.9000") == ["affected", "not_affected"]


def test_amd_marks_the_rows_below_a_fix_unaffected():
    """CVE-2023-31315: the same fix stands in rows "affected" and in rows "unaffected", every other version "affected"."""
    row = {"version": "various", "lessThan": "DragonRangeFL1 1.0.0.3e", "status": "unaffected"}
    cna = _cna("AMD", "AMD Ryzen™ 7045 Series Mobile Processors", [row], "affected")
    assert _status("amd-ryzen", cna, [], "DragonRangeFL1 1.0.0.2e", "DragonRangeFL1 1.0.0.3e") == ["affected", "not_affected"]


def test_a_line_out_of_support_before_the_oldest_named_one_came_out():
    """Broadcom and Spring list the supported lines only; what was out of support then they add later, if at all (Spring
    CVE-2025-41249: 6.0 and 5.2 on 30 November 2026). A line still supported that is not named is not affected."""
    esxi = _cna("VMware", "VMware ESX", [_row("9.1.x.x", lessThan="ESXi-9.1.2.0-25946735"), _row("8.0", lessThan="ESXi80U3m-25926933")], "unaffected")
    assert _status("esxi", esxi, [], "7.0 Update 3w", "8.0 Update 3m") == ["possible", "not_affected"]
    vcenter = _cna("VMware", "VMware vCenter Server", [_row("8.0", lessThan="8.0 U3b"), _row("7.0", lessThan="7.0 U3s")], "unaffected")
    assert _status("vcenter", vcenter, [], "6.7 U3w", "6.5", "9.0.0.0") == ["possible", "possible", "not_affected"]
    aria = _cna("VMware", "VMware Aria Operations", [_row("8.18.x", lessThan="8.18.6")], "unaffected")
    assert _status("vmware-aria-operations", aria, [], "8.14.1", "8.18.6") == ["possible", "not_affected"]  # (no release data)
    spring = _cna("Spring", "Spring Framework", [_row("6.2.x", lessThan="6.2.99"), _row("6.1.x", lessThan="6.1.99"), _row("5.3.x", lessThan="5.3.99")], "unaffected")
    assert _status("spring-framework", spring, [], "6.0.23", "5.2.24", "6.2.99", "7.0.1") == ["possible", "possible", "not_affected", "not_affected"]
    security = _cna("Spring", "Spring Security", [_row("7.0.0", lessThanOrEqual="7.0.4")], "unaffected")
    assert _status("spring-security", security, [], "6.5.9", "5.6.12") == ["not_affected", "possible"]


def test_an_end_and_everything_from_a_later_line_on():
    """Spring CVE-2024-38808 "5.3.0 < 5.3.39, 6.0+" with every other version affected: 6.2 and 7.0 were affected for good."""
    cna = _cna("Spring", "Spring Framework", [_row("5.3.0", lessThan="5.3.39, 6.0+")], "affected")
    assert _status("spring-framework", cna, [], "5.3.38", "5.3.39", "5.2.25", "6.0.23", "6.2.19", "7.0.1") == [
        "affected", "not_affected", "affected", "not_affected", "not_affected", "not_affected"]  # fmt: skip


def test_every_other_version_affected_against_the_nvds_end():
    """EdgeConnect CVE-2025-37181: "9.5.0 ≤ 9.6.0" with every other version "affected" made the later 9.6.1 affected for
    good, while the NVD ends its list at 9.6.0. One says so by default only, the other by what it lists: possibly – and
    HPE sets that default in nearly every record: above the last affected release of a line it is no statement about it."""
    name = "EdgeConnect SD-WAN Orchestrator"
    cna = _cna("Hewlett Packard Enterprise (HPE)", name, [_row("9.5.0", lessThanOrEqual="9.6.0"), _row("9.4.0", lessThanOrEqual="9.4.4")], "affected")
    cpe = "a:arubanetworks:edgeconnect_sd-wan_orchestrator"
    configs = _cpe(cpe, {"StartIncluding": "9.4.0", "EndIncluding": "9.4.4"}, {"StartIncluding": "9.5.0", "EndExcluding": "9.5.6"}, ("9.6.0", "*"))
    assert _status("aruba-edgeconnect", cna, configs, "9.6.0", "9.6.1", "9.3.0") == ["affected", "possible", "affected"]
    assert _status("aruba-edgeconnect", cna, [], "9.6.0", "9.6.1", "9.4.5", "9.3.0") == ["affected", "possible", "possible", "affected"]
    words = _cna("Hewlett Packard Enterprise (HPE)", name, [_row("Orchestrator 9.3.x", lessThanOrEqual="<=9.3.0"), _row("Orchestrator 9.2.x", lessThanOrEqual="<=9.2.5")], "affected")
    assert _status("aruba-edgeconnect", words, [], "9.2.5", "9.2.6", "9.3.1", "9.1.7") == ["affected", "possible", "possible", "affected"]  # CVE-2023-37421
    assert _status("ffmpeg", _cna("FFmpeg", "FFmpeg", [_row("8.0", lessThanOrEqual="8.1.2")], "affected"), [], "8.1.3") == ["affected"]  # another CNA's word stays


def test_hpe_leaves_a_later_line_out():
    """ClearPass CVE-2026-73786: "6.11.0 ≤ 6.11.14", every other version "affected" – of 6.12 the record says nothing,
    where others name "6.12.0 ≤ 6.12.8" next to it. 30 such records made the patched 6.12.9 affected for good."""
    name = "ClearPass Policy Manager (CPPM)"
    cna = _cna("Hewlett Packard Enterprise (HPE)", name, [_row("6.11.0", lessThanOrEqual="6.11.14")], "affected")
    assert _status("aruba-clearpass", cna, [], "6.11.14", "6.11.15", "6.12.8", "6.12.9", "6.10.8") == ["affected", "possible", "possible", "possible", "affected"]


def test_the_release_after_the_last_affected_one_is_the_fix():
    """ColdFusion CVE-2026-130526: "ColdFusion 2025" 0 ≤ 14, 15 unaffected – "no fix" although the vendor names it."""
    rows = [_row("0", lessThanOrEqual="14"), _row("15", status="unaffected")]
    cna = _cna("Adobe", "ColdFusion 2025", rows, "unaffected")
    assert _judge("coldfusion", cna, [], "2025.0.14", "2025.0.15") == [("affected", "2025.0.15"), ("not_affected", None)]
    # of another line, below the end or a pre-release it is none
    for other in ("11.0.0", "10.1.20", "10.1.22-rc1"):
        cna = _cna("Zimbra", "Zimbra Collaboration Suite (ZCS)", [_row("10.1.16", lessThanOrEqual="10.1.21"), _row(other, status="unaffected")], "unaffected")
        assert _judge("zimbra", cna, [], "10.1.21") == [("affected", None)], other


def test_a_whole_line_listed_as_affected():
    """PAN-OS CVE-2020-2035 "10.1.*", BIG-IP CVE-2022-41800 "17.0.x", where the NVD lists 17.0.0 alone: 10.1.1 and 17.0.1
    were newer than all listed. The NVD's fix of the line still counts, as do the record's other rows about it."""
    pan = _cna("Palo Alto Networks", "PAN-OS", [_row("10.0.*"), _row("10.1.*")])
    assert _status("panos", pan, [], "10.1.1", "10.2.3") == ["possible", "not_affected"]
    f5 = _cna("F5", "BIG-IP", [_row("17.0.x"), _row("16.1.x")], "unknown")
    listed = _cpe("a:f5:big-ip_local_traffic_manager", {"StartIncluding": "16.1.0", "EndExcluding": "16.1.4"}, ("17.0.0", "*"))
    assert _status("big-ip", f5, listed, "17.0.0", "17.0.1", "16.1.3", "16.1.4", "17.1.0") == ["affected", "possible", "affected", "not_affected", "not_affected"]
    own = _cna("Palo Alto Networks", "PAN-OS", [_row("10.1.*"), _row("10.1.6", status="unaffected")])
    assert _status("panos", own, [], "10.1.5", "10.1.7") == ["possible", "not_affected"]


def test_amd_names_two_fixes_of_one_series():
    """CVE-2026-0004, Strix Point: 1.1.0.0h and 1.1.0.2g – 1.1.0.2f was above the first one and so "fixed"."""
    rows = [_row("StrixKrackanPI-FP8_1.1.0.0h", status="unaffected"), _row("StrixKrackanPI-FP8_1.1.0.2g", status="unaffected")]
    cna = _cna("AMD", "AMD Ryzen™ AI 300 Series Processors", rows, "affected")
    versions = ["1.1.0.0g", "1.1.0.0i", "1.1.0.1a", "1.1.0.2f", "1.1.0.2g", "1.1.0.3a"]
    assert _status("amd-ryzen", cna, [], *(f"StrixKrackanPI-FP8 {v}" for v in versions)) == [
        "affected", "not_affected", "possible", "affected", "not_affected", "not_affected"]  # fmt: skip


def _judge(key: str, cna: list, configs: list, *versions: str) -> list:
    got = [evaluate(catalog.product(key), "nvd" if configs else "cvelist", {"cna": cna, "configs": configs, "desc": ""}, v) for v in versions]
    return [g and (g.status, g.fixed) for g in got]


def test_a_fix_with_its_build_and_a_version_without_it():
    """QNAP CVE-2024-13086 "5.x < QTS 5.2.0.2851 build 20240808": the form's own example is a version without the build.
    Where the NVD calls that version fixed, it is – else nobody can tell. Dell's 19.21 (CVE-2025-43725 "< 19.21 build 11")
    and 19.22 (CVE-2026-22266 "< 19.22.0-24 or later") leave open which build is installed."""
    qts = _cna("QNAP Systems Inc.", "QTS", [_row("5.x", lessThan="QTS 5.2.0.2851 build 20240808")], "unaffected")
    configs = _cpe("o:qnap:qts", {"StartIncluding": "5.0.0", "EndExcluding": "5.2.0.2851"})
    assert _status("qnap-qts", qts, configs, "5.2.0.2850", "5.2.0.2851", "5.2.0.2851 build 20240808", "5.2.1.2930") == ["affected", "not_affected", "not_affected", "not_affected"]
    assert _status("qnap-qts", qts, [], "5.2.0.2850", "5.2.0.2851", "5.2.0.2851 build 20240807", "5.2.0.2860") == ["affected", "possible", "affected", "not_affected"]
    for end, nvd, version in (("19.21 build 11", "19.21", "19.21"), ("19.22.0-24 or later", "19.22", "19.22")):
        dell = _cna("Dell", "PowerProtect Data Manager", [_row("N/A", lessThan=end)], "unaffected")
        configs = _cpe("a:dell:powerprotect_data_manager", {"EndExcluding": nvd})
        assert _status("dell-powerprotect-dm", dell, configs, "19.20", version) == ["affected", "possible"]
        assert _status("dell-powerprotect-dm", dell, [], "19.20", version, "19.23") == ["affected", "possible", "not_affected"]


def test_the_nvds_end_with_a_build_and_a_version_without_it():
    """SonicOS "< 7.3.2-7010": a 7.3.2 may be that build."""
    configs = _cpe("o:sonicwall:sonicos", {"StartIncluding": "7.0.0", "EndExcluding": "7.3.2-7010"})
    assert _status("sonicwall-sonicos", [], configs, "7.3.1", "7.3.2", "7.3.2-7009", "7.3.2-7010") == ["affected", "possible", "affected", "not_affected"]
    # Cisco's record lists older builds only (CVE-2022-20772): 14.3 is newer than they are, and not cleared by that
    esa = _cna("Cisco", "Cisco Secure Email", [_row("13.5.1-277"), _row("14.2.0-620")])
    configs = _cpe("o:cisco:email_security_appliance_firmware", {"StartIncluding": "14.3", "EndExcluding": "14.3.0-023"})
    assert _status("cisco-esa", esa, configs, "14.3", "14.3.0-022", "14.3.0-023") == ["possible", "affected", "not_affected"]


def test_the_row_of_a_security_build_next_to_a_wider_one():
    """Grafana CVE-2026-28374 "12.4.0 ≤ 12.4.3" and "12.4.3 < 12.4.3+security-02": the fix itself was affected."""
    rows = [_row("12.4.0", lessThanOrEqual="12.4.3"), _row("12.4.3", lessThan="12.4.3+security-02"), _row("8.5.0", lessThanOrEqual="11.6.14"), _row("11.6.14", lessThan="11.6.14+security-04")]
    cna = _cna("Grafana", "Grafana OSS", rows, "unaffected")
    assert _judge("grafana", cna, [], "12.4.3", "12.4.3+security-01") == [("affected", "12.4.3+security-02")] * 2
    assert _status("grafana", cna, [], "12.4.3+security-02", "11.6.14+security-04", "12.4.4", "11.6.14+security-03", "12.4.2") == ["not_affected"] * 3 + ["affected"] * 2
    configs = _cpe("a:grafana:grafana", {"StartIncluding": "12.4.0", "EndExcluding": "12.4.3"}, ("11.6.14", "-"), ("11.6.14", "security01"), ("12.4.3", "-"))
    assert _status("grafana", cna, configs, "12.4.3", "12.4.3+security-02", "11.6.14+security-04") == ["affected", "not_affected", "not_affected"]


def test_one_end_for_each_line_in_one_field():
    """Mautic CVE-2025-13827 "<4.4.18, <5.2.9, <6.0.7", Nextcloud CVE-2018-3761 "<13.0.3, <12.0.8": the highest of them
    made every fixed older line affected. Different operators are one range and its slip (Traefik "<= 3.0.0, < 3.4.5")."""
    mautic = _cna("Mautic", "Mautic", [_row("<4.4.18, <5.2.9, <6.0.7")], "unaffected")
    assert _judge("mautic", mautic, [], "4.4.17", "5.2.8", "6.0.6") == [("affected", "4.4.18"), ("affected", "5.2.9"), ("affected", "6.0.7")]
    assert _status("mautic", mautic, [], "4.4.18", "4.4.19", "5.2.9", "5.2.10", "6.0.7", "7.0.0") == ["not_affected"] * 6
    nextcloud = _cna("Nextcloud", "Nextcloud Server", [_row("<14.0.0, <13.0.3, <12.0.8")])
    assert _status("nextcloud", nextcloud, [], "12.0.7", "12.0.8", "13.0.2", "13.0.3", "14.0.0") == ["affected", "not_affected", "affected", "not_affected", "not_affected"]
    traefik = _cna("traefik", "traefik", [_row("<= 2.11.27, < 2.11.28"), _row("<= 3.0.0, < 3.4.5")])
    assert _status("traefik", traefik, [], "3.2.0", "3.4.5") == ["affected", "not_affected"]


def test_the_special_builds_of_fabric_os():
    """Brocade CVE-2020-15372: "8.2.0 ≤ v < 8.2.0_cbn3" – without the suffix an empty range, and 8.2.0 "not affected"."""
    configs = _cpe("o:broadcom:fabric_operating_system", {"StartIncluding": "8.2.0", "EndExcluding": "8.2.0_cbn3"}, {"StartIncluding": "8.2.1", "EndExcluding": "8.2.1e"})
    assert _judge("brocade-fos", [], configs, "8.2.0", "8.2.0_cbn1", "8.2.0_CBN2", "8.2.0a") == [("affected", "8.2.0_cbn3")] * 4
    assert _status("brocade-fos", [], configs, "8.2.0_cbn3", "v8.2.0_cbn4", "8.2.1e") == ["not_affected"] * 3


def test_zyxels_switch_firmware_without_its_bracket():
    """CVE-2022-45853 lists "V2.70(AAHH.3)" alone: which 2.70 a "V2.70" is, nobody can tell."""
    cna = _cna("Zyxel", "GS1900-8 firmware", [_row("V2.70(AAHH.3)")], "unaffected")
    assert _status("zyxel-switch", cna, [], "V2.70", "2.70", "2.70(AAHH.3)", "2.70(AAHH.4)", "2.80") == ["possible", "possible", "affected", "not_affected", "not_affected"]


def test_the_row_of_the_own_line_next_to_one_of_the_major_version():
    """Apache Camel CVE-2024-22371 "4.0.x ≤ 4.0.3" and "4.x ≤ 4.3.0": the long-term line 4.0 is fixed in 4.0.4."""
    cna = _cna("Apache Software Foundation", "Apache Camel", [_row("4.0.x", lessThanOrEqual="4.0.3"), _row("4.x", lessThanOrEqual="4.3.0")], "unaffected")
    assert _status("apache-camel", cna, [], "4.0.3", "4.0.4", "4.0.5", "4.1.0", "4.3.0", "4.4.0") == ["affected", "not_affected", "not_affected", "affected", "affected", "not_affected"]
    configs = _cpe("a:apache:camel", {"StartIncluding": "4.0.0", "EndExcluding": "4.0.4"}, {"StartIncluding": "4.1.0", "EndExcluding": "4.4.0"})
    assert _judge("apache-camel", cna, configs, "4.0.3", "4.0.4") == [("affected", "4.0.4"), ("not_affected", None)]


def test_the_last_affected_release_of_the_installed_line_lies_below():
    """React CVE-2025-67779 names the last affected release of three lines: 19.0.3 and 19.1.4 are the fixes. MongoDB
    CVE-2025-7259 "8.1 ≤ 8.1.0" is a range that begins with the line. Ivanti's rows say no more than before."""
    react = _cna("Meta", "react-server-dom-webpack", [_row(v, lessThanOrEqual=v) for v in ("19.0.2", "19.1.3", "19.2.2")], "unaffected")
    assert _status("react", react, [], "19.0.1", "19.0.2", "19.0.3", "19.1.4", "19.2.3") == ["possible", "affected", "not_affected", "not_affected", "not_affected"]
    mongo = _cna("MongoDB Inc", "MongoDB Server", [_row("8.1", lessThanOrEqual="8.1.0")], "unaffected")
    assert _status("mongodb", mongo, [], "7.0.20", "8.0.10", "8.0.11", "8.1.0", "8.1.1") == ["not_affected"] * 3 + ["affected", "not_affected"]
    ivanti = _cna("Ivanti", "ICS", [_row(v, lessThanOrEqual=v) for v in ("9.1R18", "22.6R2")], "unaffected")
    assert _status("ivanti-connect-secure", ivanti, [], "9.1R14.3", "9.1R18.1", "22.4R2.2", "22.6R2.1") == ["possible"] * 4
    epmm = _cna("Ivanti", "EPMM", [_row(v, lessThanOrEqual=v) for v in ("11.10.0.0", "11.9.0.0", "11.8.0.0")], "unaffected")  # CVE-2023-39335
    assert _status("ivanti-epmm", epmm, [], "11.9.0.1", "11.9.1.1", "11.8.1.2") == ["possible"] * 3


@pytest.mark.parametrize(("key", "beta", "release"), [("checkmk", "2.5.0-b1", "2.5.0"), ("checkmk", "1.6.0-b1", "1.6.0"), ("bind-9", "9.19.1-b1", "9.19.1"), ("django", "5.0-b1", "5.0"), ("magento", "2.4.7-b1", "2.4.7")])
def test_a_beta_with_a_dash(key, beta, release):
    """"2.5.0-b1" is a beta as "2.5.0b1" – it was patch 1 of 2.5.0. Only for the products whose vendor calls its betas so."""
    product = catalog.product(key)
    cna = _cna(*product["cna"][0], [_row(release, lessThan="99")]) if product.get("cna") else None
    if cna:
        assert evaluate(product, "cvelist", {"cna": cna, "configs": [], "desc": ""}, release).status == "affected"
        assert evaluate(product, "cvelist", {"cna": cna, "configs": [], "desc": ""}, beta).status != "affected"
    assert parse("generic", version_input.effective(product, beta)) < parse("generic", release)


def test_elsewhere_a_b_with_a_dash_is_a_build():
    """Palo Alto's SD-WAN, WatchGuard's Fireware (CVE-2026-13375: "2025.1-B719894"), the builds of a JDK: read as written."""
    assert parse("generic", version_input.effective(catalog.product("prisma-sdwan-ion"), "6.5.3-b15")) > parse("generic", "6.5.3")
    fireware = catalog.product("watchguard-fireware")
    for text in ("2025.1-B719894", "12.4-B592447", "12.11.6-B728352"):
        assert parse("generic", version_input.effective(fireware, text)) >= parse("generic", text.split("-")[0]), text
    assert [p["key"] for p in sorted(catalog.load()["products"], key=lambda p: p["key"]) if "dash_beta" in (p.get("normalize") or ())] == ["bind-9", "checkmk", "django", "magento"]
    assert "beta" not in version_input.effective({"key": "x", "label": "x", "scheme": "generic"}, "21.0.5-b11")


def test_the_rows_of_edgeconnect_name_their_line_before_a_colon():
    """HPE CVE-2024-41136: "ECOS 9.3.x.x: 9.3.3.0 and below", end "<=9.3.3.0" – unread, the NVD's "9.3.0" cleared 9.3.3.0."""
    said = [("ECOS 9.3.x.x: 9.3.3.0 and below", "<=9.3.3.0"), ("ECOS 9.0.x.x: all builds are affected and are out of maintenance.", "<=9.0.x.x")]
    cna = _cna("Hewlett Packard Enterprise (HPE)", "HPE Aruba Networking EdgeConnect SD-WAN", [_row(t, lessThanOrEqual=e) for t, e in said], "unaffected")
    assert _status("aruba-edgeconnect", cna, _cpe("a:arubanetworks:edgeconnect_sd-wan_orchestrator", ("9.3.0", "*")), "9.3.3.0", "9.3.3.1", "9.0.5.0", "9.4.1.0") == ["affected", "not_affected", "affected", "not_affected"]


CISA = [
    ("arubaos", "arubanetworks", "arubaos", [_row("10.3.0.0", lessThan="10.4.0.0")], "o:arubanetworks:arubaos", ({"StartIncluding": "8.11.0.0", "EndExcluding": "8.11.2.1"}, {"StartIncluding": "10.4.0.0", "EndExcluding": "10.4.1.0"}), "10.3.0.0"),  # CVE-2024-25611
    ("concrete-cms", "concretecms", "concrete_cms", [_row("9.2.0", lessThanOrEqual="9.2.2")], "a:concretecms:concrete_cms", (("9.2.1", "*"),), "9.2.2"),  # CVE-2023-44762
    ("big-ip", "f5", "big-ip_access_policy_manager", [_row("15.1.0", lessThan="15.1.10.3")], "a:f5:big-ip_access_policy_manager", ({"StartIncluding": "15.1.0", "EndExcluding": "15.1.10"},), "15.1.10"),  # CVE-2023-5450
]


@pytest.mark.parametrize(("key", "vendor", "name", "rows", "cpe", "bounds", "version"), CISA)
def test_the_nvd_does_not_clear_what_cisa_calls_affected(key, vendor, name, rows, cpe, bounds, version):
    """No row of the CNA is about the product, CISA's calls the version affected, the NVD's analysis is narrower: possibly.
    And the oracle asks: cleared, it is a miss."""
    product = catalog.product(key)
    data = {"cna": _cna("n/a", "n/a", [_row("n/a")]), "adp": _cna(vendor, name, rows, "unknown"), "configs": _cpe(cpe, *bounds), "desc": ""}
    got = evaluate(product, "nvd", data, version)
    assert (got.status, got.reason, got.fixed, got.detail) == ("possible", "cisa_affected", None, {"by": "adp"})
    assert evaluate(product, "nvd", {**data, "adp": []}, version).status == "not_affected"
    assert not [m for m in catalog_oracle.check(product, "CVE-2099-0001", data)[1] if m.part == "both"]


def test_the_oracle_asks_for_cisas_rows_where_no_row_of_the_cna_applies(monkeypatch):
    """The NVD's word alone, as it was: CVE-2024-25611 with ArubaOS 10.3.0.0 "not affected"."""
    key, vendor, name, rows, cpe, bounds, version = CISA[0]
    data = {"cna": [], "adp": _cna(vendor, name, rows, "unknown"), "configs": _cpe(cpe, *bounds), "desc": ""}
    real = catalog_oracle.evaluate
    monkeypatch.setattr(catalog_oracle, "evaluate", lambda p, s, d, v: real(p, s, {**d, "adp": []} if s == "nvd" else d, v))
    misses = catalog_oracle.check(catalog.product(key), "CVE-2099-0001", data)[1]
    assert (version, "not_affected/fixed") in {(m.version, m.got) for m in misses if m.part == "both"}


def test_the_nvds_fix_of_the_installed_line_counts_against_a_wider_row_of_cisas():
    """Fluent Bit CVE-2024-4323: fixed in 2.2.3 and 3.0.4 (its own page), CISA has one range "2.0.7 ≤ 3.0.3"; Linux
    CVE-2024-1086: the kernel's long-term lines, CISA "3.15 < 6.8"."""
    for key, vendor, name, row, cpe, bounds, ok, bad in (
        ("fluent-bit", "treasuredata", "fluent_bit", _row("2.0.7", lessThanOrEqual="3.0.3"), "a:treasuredata:fluent_bit", ("2.0.7", "2.2.3"), "2.2.3", "2.2.2"),
        ("linux", "linux", "linux_kernel", _row("3.15", lessThan="6.8"), "o:linux:linux_kernel", ("5.11", "5.15.149"), "5.15.149", "5.15.148"),
    ):
        data = {"cna": [], "adp": _cna(vendor, name, [row], "unknown"), "configs": _cpe(cpe, {"StartIncluding": bounds[0], "EndExcluding": bounds[1]}), "desc": ""}
        assert [evaluate(catalog.product(key), "nvd", data, v).status for v in (ok, bad)] == ["not_affected", "affected"]
        assert not [m for m in catalog_oracle.check(catalog.product(key), "CVE-2099-0001", data)[1] if m.part == "both"]


def test_a_hotfix_next_to_the_next_release_of_its_line():
    """PAN-OS 10.1 (CVE-2024-0008): "< 10.1.10-h1" and "< 10.1.11" – 10.1.10 is fixed from its hotfix on, 10.1.9 is not."""
    data = _cna(
        "Palo Alto Networks",
        "PAN-OS",
        [_row("10.1", lessThan=e, changes=[{"at": e, "status": "unaffected"}]) for e in ("10.1.10-h1", "10.1.11")],
        "unaffected",
    )
    assert _status("panos", data, [], "10.1.9", "10.1.9-h3", "10.1.10") == ["affected"] * 3
    assert _status("panos", data, [], "10.1.10-h1", "10.1.10-h4", "10.1.11") == ["not_affected"] * 3


def test_adobes_isolated_patches_with_a_date():
    """Commerce CVE-2026-47997: "≤ 2.4.9" affected, "2.4.9-2026-jul" listed as unaffected."""
    data = _cna(
        "Adobe",
        "Adobe Commerce",
        [_row("0", lessThanOrEqual="2.4.9, 2.4.8-p5, 2.4.7-p10"), _row("2.4.9-2026-jul, 2.4.8-2026-jul, 2.4.7-2026-jul", status="unaffected")],
        "unaffected",
    )
    assert _status("magento", data, [], "2.4.9", "2.4.8-p5", "2.4.7-p10") == ["affected"] * 3
    assert _status("magento", data, [], "2.4.9-2026-jul", "2.4.8-2026-jul", "2.4.7-2026-jul") == ["not_affected"] * 3


def test_the_fix_is_a_build_of_the_last_affected_release():
    """"≤ 26H1" next to "26H1u1", unaffected (VMware CVE-2026-59347); "≤ 2026.3" next to 2026.3.1.7 (N-central CVE-2026-18577)."""
    vmware = _cna("VMware", "VMware Workstation", [_row("25H2", lessThanOrEqual="26H1"), _row("26H1u1", status="unaffected")], "unaffected")
    assert _status("vmware-workstation", vmware, [], "25H2", "26H1", "26H1u1") == ["affected", "affected", "not_affected"]
    able = _cna("N-able", "N-central", [_row("0", lessThanOrEqual="2026.3"), _row("2026.3.1.7", status="unaffected")], "unaffected")
    assert _status("n-able-n-central", able, [], "2026.3", "2026.3.1.6", "2026.3.1.7", "2026.3.1.9") == ["affected", "affected", "not_affected", "not_affected"]


def test_the_patch_of_the_nvds_last_affected_release():
    """NGINX Plus CVE-2026-42946: the NVD's "≤ r36" takes in R36 P4, which F5 names as the fix."""
    rows = [_row("R37", lessThan="*", status="unaffected"), _row("R36", lessThan="R36 P4"), _row("R32", lessThan="R32 P6")]
    data = _cna("F5", "NGINX Plus", rows, "unknown")
    configs = _cpe("a:f5:nginx_plus", {"StartIncluding": "r32", "EndIncluding": "r36"})
    assert _status("nginx-plus", data, configs, "R36", "R36 P3", "R36 P4", "R36 P5") == ["affected", "affected", "not_affected", "not_affected"]


def test_a_change_behind_the_end_of_its_range():
    """Zabbix CVE-2023-29452: "6.0.0 ≤ 6.0.17", unaffected from 6.0.18rc1 on, everything else "affected"."""
    data = _cna("Zabbix", "Zabbix", [_row("6.0.0", lessThanOrEqual="6.0.17", changes=[{"at": "6.0.18rc1", "status": "unaffected"}])], "affected")
    assert _status("zabbix", data, [], "6.0.17", "6.0.18rc1", "6.0.18", "6.0.40") == ["affected", *["not_affected"] * 3]


def test_the_last_affected_release_with_its_build():
    """SonicWall SMA 1000 CVE-2026-83549: "12.4.3-03453 and older versions" – 12.4.3 alone does not say which build; and
    Zyxel CVE-2026-7273 the same with its bracket."""
    data = _cna("SonicWall", "SMA1000", [_row("12.4.3-03453 (platform-hotfix) and older versions")], "unknown")
    configs = _cpe("o:sonicwall:sma6210_firmware", {"EndExcluding": "12.4.3-03526"})
    assert _status("sonicwall-sma", data, configs, "12.4.2", "12.4.3", "12.4.3-03453", "12.4.3-03526") == ["affected", "possible", "affected", "not_affected"]
    configs = _cpe("o:zyxel:gs1900-8_firmware", {"EndExcluding": "2.90\\(aahh.2\\)c0"})
    assert _status("zyxel-switch", [], configs, "2.80", "2.90", "2.90(AAHH.1)C0", "2.90(AAHH.2)C0") == ["affected", "possible", "affected", "not_affected"]


def test_angulars_next_is_before_the_release():
    """CVE-2026-27970: the NVD lists 21.2.0 with the updates next0 … rc0 – 21.2.0 itself is the fix."""
    configs = _cpe("a:angular:angular", ("21.2.0", "next0"), ("21.2.0", "next3"), {"StartIncluding": "21.0.0", "EndExcluding": "21.1.6"})
    assert _status("angular", [], configs, "21.2.0-next.3", "21.1.5") == ["affected"] * 2
    assert _status("angular", [], configs, "21.2.0", "21.2.1") == ["not_affected"] * 2


def test_a_listed_release_with_its_build():
    """SonicOS CVE-2024-53704 (exploited): 7.1.2-7019 is listed – a 7.1.2 may be that one."""
    data = _cna("SonicWall", "SonicOS", [_row("7.1.1-7058 and older versions"), _row("7.1.2-7019"), _row("8.0.0-8035")], "unknown")
    configs = _cpe("o:sonicwall:sonicos", {"StartIncluding": "7.1.1-7040", "EndIncluding": "7.1.1-7058"}, ("7.1.2-7019", "*"), ("8.0.0-8035", "*"))
    assert _status("sonicwall-sonicos", data, configs, "7.1.1-7058", "7.1.2", "7.1.2-7019") == ["affected", "possible", "affected"]


def test_a_hotfix_for_each_of_the_versions():
    """Avamar CVE-2020-29495: "< HF 19.1, 19.2, 19.3" – the hotfix of these, not the releases."""
    data = _cna("Dell", "Avamar", [_row("unspecified", lessThan="HF 19.1, 19.2, 19.3")])
    assert _status("dell-avamar", data, [], "19.1", "19.2", "19.3") == ["possible"] * 3


def test_cisas_rows_with_the_backslashes_of_the_cpe():
    """NX-OS CVE-2024-20291: "9.3\\(10\\)" read as 9.3."""
    adp = _cna("cisco", "nx-os", [_row("9.3\\(10\\)")], "unknown")
    got = [evaluate(catalog.product("cisco-nx-os"), "nvd", {"cna": [], "adp": adp, "configs": [], "desc": ""}, v).status for v in ("9.3(10)", "9.3(9)")]
    assert got == ["affected", "possible"]


def test_discourses_latest_is_before_the_release():
    """CVE-2026-27166: "< 2026.3.0-latest.1" next to ">= 2026.2.0-latest, < 2026.2.1"."""
    rows = [_row("< 2026.3.0-latest.1"), _row(">= 2026.2.0-latest, < 2026.2.1"), _row(">= 2026.1.0-latest, < 2026.1.2")]
    data = _cna("discourse", "discourse", rows)
    assert _status("discourse", data, [], "2026.2.0", "2026.1.1") == ["affected"] * 2
    assert _status("discourse", data, [], "2026.3.0")[0] == "not_affected" and "affected" not in _status("discourse", data, [], "2026.2.1", "2026.1.2")


def test_a_patch_the_record_names_next_to_a_row_nobody_can_read():
    """ISC DHCP CVE-2021-25217: the NVD's "≤ 4.4.2", ISC's "4.4 < 4.4.2-P1" and "4.1 ESV < …"."""
    data = _cna("ISC", "ISC DHCP", [_row("4.1 ESV", lessThan="4.1-ESV-R16-P1"), _row("4.4", lessThan="4.4.2-P1")])
    configs = _cpe("a:isc:dhcp", {"StartIncluding": "4.4.0", "EndIncluding": "4.4.2"})
    assert _status("isc-dhcp", data, configs, "4.4.1", "4.4.2", "4.4.2-P1") == ["affected", "affected", "possible"]


def test_a_support_date_nobody_can_read(monkeypatch):
    """endoflife.date's answer is data of others: a date that is none decides nothing."""
    for bad in ("soon", "2022-13-40", "true"):
        lines = [{"name": "7.0", "releaseDate": "2020-04-02", "eolFrom": bad}, {"name": "8.0", "releaseDate": "2022-10-11", "eolFrom": "2027-10-11"}]
        monkeypatch.setattr(catalog, "product_releases", lambda p, lines=lines: lines)
        esxi = _cna("VMware", "VMware ESX", [_row("8.0", lessThan="ESXi80U3m-25926933")], "unaffected")
        assert _status("esxi", esxi, [], "7.0 Update 3w") in (["possible"], ["not_affected"])


# ---------------------------------------------------------------- the oracle itself, and a sample of real records

RECORDS = sorted((Path(__file__).parent / "reference" / "records").glob("nvd_CVE-*.json"))


@pytest.fixture(scope="module")
def index():
    return news.build_index()


@pytest.mark.parametrize("file", RECORDS, ids=lambda f: f.stem.removeprefix("nvd_"))
def test_what_a_record_calls_affected_is_never_cleared(file, index):
    """The records of the reference set (the whole feeds: python -m app.catalog_nvd): every version they name as affected,
    however it is typed."""
    for a in src.parse_nvd(file.read_bytes())[1]:
        for key in news.link(a, index):
            _, misses = catalog_oracle.check(catalog.product(key), a["ident"], a["data"])
            left, _ = catalog_nvd.split([catalog_nvd.verdict(m) for m in misses], catalog_nvd.reviewed())
            assert not left, "\n".join(f"{f.product} {f.value}: {f.text}" for f in left)


def test_the_oracle_sees_the_wrong_verdicts_it_was_built_for(monkeypatch):
    """A matching that clears everything: the last release named, the one right below a fix, a patch level in every
    spelling, the NVD's own ranges."""
    monkeypatch.setattr(catalog_oracle, "evaluate", lambda *a: Verdict("not_affected", "out_of_range"))
    cna = _cna("Ivanti", "ICS", [_row("9.1R18", lessThanOrEqual="9.1R18")], "unaffected")
    _, misses = catalog_oracle.check(catalog.product("ivanti-connect-secure"), "CVE-1", {"cna": cna, "configs": []})
    assert {m.version for m in misses} >= {"9.1R18", "9.1R17"}
    _, misses = catalog_oracle.check(catalog.product("openssh"), "CVE-1", {"cna": [], "configs": _cpe("a:openbsd:openssh", ("9.3", "p1"), {"EndExcluding": "9.3"})})
    assert {m.version for m in misses} >= {"9.3p1", "9.3 p1", "9.3-p1", "v9.3p1"}
    _, misses = catalog_oracle.check(catalog.product("cisco-nx-os"), "CVE-1", {"cna": [], "configs": _cpe("o:cisco:nx-os", {"StartIncluding": "9.2", "EndExcluding": "9.2\\(2\\)"})})
    assert "9.2(1)" in {m.version for m in misses}


def _models(*ends: str, name: str = "SIMATIC S7-1500 CPU 15{}-1 PN", **kw) -> list:
    """A row of its own for each model: "0 – < V2.9.7", "0 – < V3.0.3"."""
    rows = [{"vendor": "Siemens", "product": name.format(n), "defaultStatus": "unknown", "versions": [_row("0", lessThan=end)]} for n, end in enumerate(ends, 11)]
    return [{"source": "cna", "affectedData": rows}]


def test_the_oracle_asks_every_model_for_itself(monkeypatch):
    """S7-1500 CVE-2023-28831: 2.9.7 is the fix of 60 CPUs, 27 others end at 3.0.3. The check took the fix in one row for
    an answer about all of them, and asked as "affected" only for each row's own beginning and end (2.9.6, 3.0.2)."""
    monkeypatch.setattr(catalog_oracle, "evaluate", lambda p, s, d, v: Verdict(*(("possible", "unparsed_data") if v.lstrip("vV") in ("2.9.6", "3.0.2") else ("not_affected", "fixed"))))
    data = {"cna": _models("V2.9.7", "V3.0.3"), "configs": []}
    _, misses = catalog_oracle.check(catalog.product("siemens-s7-1500"), "CVE-1", data)
    assert {(m.kind, m.version.lstrip("vV")) for m in misses} == {("model", "2.9.7")}
    configs = _cpe("o:siemens:simatic_s7-1500_cpu_1511-1_pn_firmware", {"EndExcluding": "2.9.7"}) + _cpe("o:siemens:simatic_s7-1500_cpu_1513-1_pn_firmware", {"EndExcluding": "3.0.3"})
    _, misses = catalog_oracle.check(catalog.product("siemens-s7-1500"), "CVE-1", {"cna": [], "configs": configs})
    assert ("nvd", "model", "2.9.7") in {(m.part, m.kind, m.version) for m in misses}
    _, misses = catalog_oracle.check(catalog.product("siemens-s7-1500"), "CVE-1", {"cna": _models("V2.9.7", "V2.9.7"), "configs": []})
    assert not misses


def test_the_oracle_asks_for_cisas_ranges_next_to_first_releases(monkeypatch):
    """ControlLogix CVE-2024-6207: the CNA's rows name the product, so CISA's "34.0 – < 34.014" was not asked for. (Its row
    may be called like another product, its CPEs name ours: CVE-2024-6077.)"""
    cisa = _cna("rockwellautomation", "controllogix_5580_firmware", [_row("28.011", lessThan="33.017"), _row("34.0", lessThan="34.014")], "unknown")
    data = {"cna": _cna("Rockwell Automation", "ControlLogix® 5580", [_row("V28.011")], "unaffected"), "adp": cisa}
    data["configs"] = _cpe("o:rockwellautomation:controllogix_5580_firmware", {"StartIncluding": "28.011", "EndExcluding": "33.017"}, {"StartIncluding": "34.011", "EndExcluding": "34.014"})
    product = catalog.product("rockwell-controllogix")
    assert not [m for m in catalog_oracle.check(product, "CVE-1", data)[1] if m.part == "both"]
    monkeypatch.setattr(catalog_oracle, "evaluate", lambda *a: Verdict("not_affected", "out_of_range"))
    assert "34.0" in {m.version for m in catalog_oracle.check(product, "CVE-1", data)[1] if m.part == "both" and m.kind == "start"}


def test_the_oracle_asks_the_other_way_round(monkeypatch):
    """What a record names as the fix may not be "affected" – also without its build, and every version recommended."""
    monkeypatch.setattr(catalog_oracle, "evaluate", lambda *a: Verdict("affected", "in_range", "5.2.1"))
    qts = _cna("QNAP Systems Inc.", "QTS", [_row("5.2.x", lessThan="5.2.0.2851 build 20240808")], "unaffected")
    _, misses = catalog_oracle.check(catalog.product("qnap-qts"), "CVE-1", {"cna": qts, "configs": []})
    assert {("fix-end", "5.2.0.2851 build 20240808"), ("fix-end", "5.2.0.2851"), ("fix-shown", "5.2.1")} <= {(m.kind, m.version) for m in misses}
    grafana = _cna("Grafana", "Grafana", [_row("12.4.0", lessThanOrEqual="12.4.3"), _row("12.4.3", lessThan="12.4.3+security-02")], "unaffected")
    _, misses = catalog_oracle.check(catalog.product("grafana"), "CVE-1", {"cna": grafana, "configs": []})
    assert "12.4.3+security-02" in {m.version for m in misses if m.kind == "fix-end"}
    sql = _cna("Grafana", "Grafana", [_row("11.0.0", lessThan="11.0.6", changes=[{"at": "+security-01", "status": "unaffected"}])], "unaffected")
    said = {(c.kind, c.version) for c in catalog_oracle.claims(catalog.product("grafana"), {"cna": sql})}
    assert {("last", "11.0.6"), ("fix-change", "11.0.6+security-01")} <= said and ("fix-end", "11.0.6") not in said  # CVE-2024-9264
    mautic = _cna("mautic", "mautic", [_row("<4.4.18, <5.2.9, <6.0.7")])
    _, misses = catalog_oracle.check(catalog.product("mautic"), "CVE-1", {"cna": mautic, "configs": []})
    assert {"4.4.18", "5.2.9", "6.0.7"} <= {m.version for m in misses if m.kind == "fix-end"}


def test_the_oracle_excuses_what_another_row_calls_affected():
    camel = _cna("Apache Software Foundation", "Apache Camel", [_row("4.0.x", lessThanOrEqual="4.0.3"), _row("4.x", lessThanOrEqual="4.3.0")], "unaffected")
    p, v = catalog.product("apache-camel"), lambda t: parse("generic", t)
    assert [catalog_oracle.affirmed(p, camel, v(t)) for t in ("4.0.3", "4.0.4", "4.2.0", "4.4.0")] == [True, False, True, False]
    two = _cna("Apache Software Foundation", "Apache Camel", [_row("3.0.0", lessThan="3.2.1"), _row("3.1.0", lessThan="3.2.4")], "unaffected")
    assert catalog_oracle.affirmed(p, two, v("3.2.1"))
    rest = _cna("Apache Software Foundation", "Apache Camel", [_row("3.2.1", status="unaffected")], "affected")
    assert [catalog_oracle.affirmed(p, rest, v(t)) for t in ("3.2.0", "3.2.1")] == [True, False]


def test_the_oracle_counts_what_it_does_not_ask():
    left = Counter()
    fos = _cpe("o:broadcom:fabric_operating_system", {"StartIncluding": "8.2.0", "EndExcluding": "8.2.0_xyz"})
    configs = [*fos, *_cpe("o:broadcom:fabric_operating_system", {"StartIncluding": "8.2.1", "EndExcluding": "8.2.1"}, {"StartIncluding": "9.0.0", "EndExcluding": "8.2.2"})]
    _, misses = catalog_oracle.check(catalog.product("brocade-fos"), "CVE-1", {"cna": [], "configs": configs}, left)
    assert left["empty range: the same version twice"] == 1 and left["empty range: it ends before it begins"] == 1
    assert [m.version for m in misses if m.kind == "empty"] == ["8.2.0 – 8.2.0_xyz"]
    left = Counter()
    catalog_oracle.check(catalog.product("grafana"), "CVE-1", {"cna": _cna("Grafana", "Grafana", [_row("the newest one of all")]), "configs": []}, left)
    assert any(cause.startswith("refused by the version form") for cause in left)


@pytest.mark.parametrize(
    ("version", "start", "alone", "low"),
    [("17.4", "17.0", False, "17.3"), ("120.0", "", True, "119.0"), ("120", "", True, "119"), ("120", "", False, None), ("14", "14", False, None), ("1.0", "", False, None)],
)
def test_the_version_below_an_end_of_one_or_two_parts(version, start, alone, low):
    assert catalog_oracle.short_below("generic", version, start, alone) == low


def test_the_oracle_believes_a_record_that_says_unaffected():
    rows = [_row("9.1", lessThan="9.1.5", changes=[{"at": "9.1.3", "status": "unaffected"}])]
    p = catalog.product("tomcat")
    assert catalog_oracle.denied(p, _cna("Apache Software Foundation", "Apache Tomcat", rows), parse("generic", "9.1.4"))
    assert not catalog_oracle.denied(p, _cna("Apache Software Foundation", "Apache Tomcat", rows), parse("generic", "9.1.2"))


@pytest.mark.parametrize(("version", "low"), [("2.4.50", "2.4.49"), ("2.4.0", None), ("10.0.04", "10.0.03"), ("8.0", None), ("2022 SU5", "2022 SU4"), ("2022.4", None)])
def test_the_version_right_below(version, low):
    assert catalog_oracle.below("generic", version) == low


def test_what_the_old_oracle_did_not_ask_for():
    """AMD's letters (CVE-2025-0033), a row that only names its end (EPMM CVE-2023-46806), a line in words (Cortex XDR
    CVE-2021-3042): each was a wrong "not affected" the first version of this check did not see."""
    assert catalog_oracle.below("agesa", "MilanPI 1.0.0.H") == "MilanPI 1.0.0.G"
    epmm = catalog_oracle.claims(catalog.product("ivanti-epmm"), {"cna": _cna("Ivanti", "EPMM", [_row("12.1.0.0", lessThan="12.1.0.0")])})
    assert "12.0.0.0" in {c.version for c in epmm}
    milan = [{"source": "cna", "affectedData": [{"vendor": "AMD", "product": f"AMD EPYC™ {n} Series Processors", "versions": [_row(v, status="unaffected")], "defaultStatus": "affected"} for n, v in (("7003", "MilanPI 1.0.0.H"), ("9005", "TurinPI 1.0.0.6"))]}]
    assert {"1.0.0.6", "MilanPI 1.0.0.G"} <= {c.version for c in catalog_oracle.claims(catalog.product("amd-epyc"), {"cna": milan})}
    generic = {**catalog.product("amd-epyc"), "scheme": "generic"}  # as it was: one scale for every series
    assert "1.0.0.6" in {m.version for m in catalog_oracle.check(generic, "CVE-2025-0033", {"cna": milan, "configs": []})[1]}
    assert not catalog_oracle.check(catalog.product("amd-epyc"), "CVE-2025-0033", {"cna": milan, "configs": []})[1]
    words = _cna("Palo Alto Networks", "Cortex XDR Agent", [_row("6.1.* without content update 181 or later")])
    assert "6.1.1" in {c.version for c in catalog_oracle.claims(catalog.product("cortex-xdr"), {"cna": words})}


def test_the_line_before_of_a_record_with_one_open_range():
    """"All versions < V4.4.0" says 4.3.0 is affected – next to a second range nobody knows."""
    p = catalog.product("siemens-s7-1200")
    name = "SIMATIC S7-1200 CPU family (incl. SIPLUS variants)"
    alone = catalog_oracle.claims(p, {"cna": _cna("Siemens", name, [_row("All versions < V4.4.0")]), "configs": []})
    assert "V4.3.0" in {c.version for c in alone}
    two = catalog_oracle.claims(p, {"cna": _cna("Siemens", name, [_row("All versions < V4.4.0"), _row("All versions < V3.2.0")]), "configs": []})
    assert "V4.3.0" not in {c.version for c in two}


def test_links_that_are_gone():
    old = {"A": (("x", "y"), ("x",)), "B": (("x",), ("x",)), "C": ((), ("x",))}
    new = {"A": (("x",), ("x",)), "B": (("x",), ()), "C": ((), ("x",))}
    assert sorted(catalog_oracle.lost(old, new)) == [("A", "y", False), ("B", "x", True)]


def test_an_older_revision_answers_with_its_own_code(tmp_path):
    """links_of() runs the code it is given – here a stand-in that links every CVE to "old"."""
    app = tmp_path / "backend" / "app"
    app.mkdir(parents=True)
    (app / "__init__.py").write_text("")
    (app / "vendor.py").write_text("def build_index(): return 1\ndef link(a, ix): return {'old'} if a['source'] == 'nvd' else set()\n")
    (app / "vendor_sources.py").write_text("def _nvd_one(item, _): return {'ident': item['cve']['id'], 'source': 'nvd', 'data': {}}\n")
    feed = tmp_path / "nvdcve-2.0-2026.json.gz"
    feed.write_bytes(gzip.compress(json.dumps({"vulnerabilities": [{"cve": {"id": "CVE-2026-1"}}, {"cve": {"id": "CVE-2026-2"}}]}).encode()))
    assert catalog_oracle.links_of(tmp_path / "backend", [feed]) == {f"CVE-2026-{n}": (("old",), ()) for n in (1, 2)}
    (app / "vendor.py").write_text("raise RuntimeError('broken')")
    with pytest.raises(ValueError, match="did not answer"):
        catalog_oracle.links_of(tmp_path / "backend", [feed])


def test_the_oracle_reads_a_range_in_one_field():
    """PHP CVE-2019-11038 "7.3.x < 7.3.6", FreeBSD "p11" – but Azure DevOps' "1.0.0.0" – "Patch 8" is a patch of 2025."""
    assert catalog_oracle._plain({"version": "7.3.x < 7.3.6"}) == [("7.3", "7.3.6", "lt")]
    assert catalog_oracle._plain({"version": "13.0-RELEASE", "lessThan": "p11"}) == [("13.0-RELEASE", "13.0-RELEASE-p11", "lt")]
    assert catalog_oracle._plain({"version": "1.0.0.0", "lessThan": "Patch 8"}) == [("1.0.0.0", "Patch 8", "lt")]
