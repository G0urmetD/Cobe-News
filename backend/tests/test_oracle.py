"""What the oracle over the NVD's feeds found (app/catalog_oracle.py, 0.1.62): versions a record names itself as affected
that were judged "not affected". One test a cause; the sample of real records the oracle runs on is below."""

import pytest

from app import vendor as news
from app import vendor_catalog as catalog
from app import vendor_sources as src
from app.vendor_match import evaluate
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
    version 1 it made every release "not affected"."""
    rows = [_row(a, lessThan=b, changes=[{"at": "+security-01", "status": "unaffected"}]) for a, b in (("11.0.0", "11.0.5"), ("11.0.0", "11.0.6"), ("11.1.0", "11.1.6"))]
    cna = _cna("Grafana", "Grafana", rows, "unaffected")
    assert _status("grafana", cna, [], "11.0.0", "11.0.4", "11.0.5+security-01", "11.0.6", "11.1.5", "11.1.6") == ["affected", "affected", "not_affected", "not_affected", "affected", "not_affected"]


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


@pytest.mark.parametrize("typed", ["2.4.0.357 Patch 1", "v2.4.0.357 patch1", "2.4.0.357-patch1", "2.4 p1"])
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
