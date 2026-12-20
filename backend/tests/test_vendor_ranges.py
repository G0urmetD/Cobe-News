"""What a CVE record's rows say (0.1.62): ranges written in words into the version field, several fixes in one end, what a
CNA calls "unknown", records that only name the fix, the fix of the installed release line or kind of build – and how
much work a long list makes. The real records of each are in the reference set (tests/reference)."""

import itertools

import pytest

from app import vendor_catalog as catalog
from app import vendor_match as vm
from app.vendor_match import evaluate, holding_fix
from app.vendor_versions import parse


def _data(vendor: str, product: str, rows: list[dict], default: str | None = None, **kw) -> dict:
    entry = {"vendor": vendor, "product": product, "versions": rows, **({"defaultStatus": default} if default else {})}
    return {"configs": [], "desc": "", "cna": [{"source": "cna", "affectedData": [entry]}], **kw}


def _judge(key: str, data: dict, *versions: str) -> list[tuple]:
    got = [evaluate(catalog.product(key), "nvd" if data["configs"] else "cvelist", data, v) for v in versions]
    return [(g.status, g.fixed) if g is not None else (None, None) for g in got]


def _status(key: str, data: dict, *versions: str) -> list[str]:
    return [s for s, _ in _judge(key, data, *versions)]


def _k8s(text: str, default: str | None = None) -> dict:
    return _data("Kubernetes", "Kubernetes", [{"version": text, "status": "affected"}], default)


# ---------------------------------------------------------------- ranges in the version field


@pytest.mark.parametrize("default", [None, "unknown", "unaffected"])
@pytest.mark.parametrize(
    "text",
    [
        "1.32.0 - 1.32.5", "v1.32.0 - v1.32.5", "1.32.0-1.32.5", "1.32.0 to 1.32.5", "1.32.0 through 1.32.5", "1.32.0 – 1.32.5", "1.32.0—1.32.5",
        "from 1.32.0 to 1.32.5", "versions from 1.32.0 through 1.32.5", "Kubernetes versions 1.32.0 through 1.32.5", "before 1.32.6", "prior to 1.32.6",
        "All versions prior to 1.32.6", "up to 1.32.5", "1.32.5 and below", "1.32.5 and earlier versions", "1.32.5 and all previous versions",
        "before 1.31.9 and 1.32.0 through 1.32.5", "1.30.4, 1.32.0 to 1.32.5",
    ],
)  # fmt: skip
def test_a_range_in_words_is_a_range(text, default):
    data = _k8s(text, default)
    assert _status("kubernetes", data, "1.32.0", "1.32.3", "1.32.5") == ["affected"] * 3
    assert _status("kubernetes", data, "1.32.6")[0] != "affected"
    if default == "unaffected":
        assert _status("kubernetes", data, "1.32.6", "1.33.0") == ["not_affected"] * 2


@pytest.mark.parametrize("text", ["1.32.5 to 1.32.0", "1.32.0 and some later builds", "all supported versions up to the June update", "1.32.0 - see advisory", "All versions", "Q2 - 2025 driver"])
@pytest.mark.parametrize("default", [None, "unknown", "unaffected"])
def test_words_nobody_can_read_leave_it_open(text, default):
    assert _status("kubernetes", _k8s(text, default), "1.32.3", "1.40.0") == ["possible"] * 2


def test_before_several_versions_is_the_end_of_each_line():
    """Elastic "before 6.8.9 and 7.7.0", Brocade "prior to version 8.2.1, 8.1.2f, …" – or an end and a single version: the
    version itself stays open."""
    data = _data("Elastic", "Kibana", [{"version": "before 6.8.9 and 7.7.0", "status": "affected"}])
    assert _status("kibana", data, "6.8.8", "6.8.9", "7.6.2", "7.7.0") == ["affected", "not_affected", "affected", "possible"]
    data["configs"] = _configs("a:elastic:kibana", (None, "6.8.9", "*"), ("7.0.0", "7.7.0", "*"))
    assert _status("kibana", data, "6.8.8", "6.8.9", "7.6.2", "7.7.0") == ["affected", "not_affected", "affected", "not_affected"]


def test_fixed_in_called_affected():
    data = _data("Nextcloud", "Nextcloud Server", [{"version": "Fixed in 18.0.1, 17.0.4, and 16.0.9", "status": "affected"}])
    assert _status("nextcloud", data, "16.0.8", "16.0.9", "17.0.3", "17.0.4", "18.0.0", "18.0.1") == ["affected", "not_affected"] * 3


def test_words_against_the_nvds_analysis_of_the_line():
    """Words that name release lines only leave the fix of a line to the NVD, also "and newer" without an end; a range
    in words that takes in the fix the NVD names for the line: possibly."""
    data = {**_data("PostgreSQL", "PostgreSQL", [{"version": "Affects v9.6 to v14", "status": "affected"}]), "configs": _configs("a:postgresql:postgresql", ("12.0", "12.9", "*"), ("13.0", "13.5", "*"))}
    assert _status("postgresql", data, "12.8", "12.9", "13.4", "13.5") == ["affected", "not_affected", "affected", "not_affected"]
    data = {**_data("Samba", "samba", [{"version": "samba 4.1 and newer", "status": "affected"}]), "configs": _configs("a:samba:samba", ("4.1.0", "4.17.0", "*"))}
    assert _status("samba", data, "4.16.9", "4.17.0", "4.22.11") == ["affected", "not_affected", "not_affected"]
    data = {**_data("Apache", "Apache HTTP Server", [{"version": "2.4.32 to 2.4.44", "status": "affected"}]), "configs": _configs("a:apache:http_server", ("2.4.32", "2.4.44", "*"))}
    assert _status("apache-http-server", data, "2.4.43", "2.4.44", "2.4.45") == ["affected", "possible", "not_affected"]


def test_above_what_a_third_party_knows_the_nvds_fix_counts():
    data = {**_data("Moodle", "Moodle", [{"version": "4.2.0", "lessThanOrEqual": "4.3.3", "status": "affected"}], "unknown"), "configs": _configs("a:moodle:moodle", ("4.3.0", "4.3.4", "*"))}
    data["cna"][0]["source"] = "patrick@puiterwijk.org"
    assert _status("moodle", data, "4.3.3", "4.3.4", "5.2.4") == ["affected", "not_affected", "not_affected"]


def test_a_range_over_several_major_versions():
    """Joomla CVE-2026-92232: "1.5.0-5.4.8" – every 3.x and 4.x was "not affected"."""
    rows = [{"version": "1.5.0-5.4.8", "status": "affected"}, {"version": "6.0.0-6.1.3", "status": "affected"}]
    data = _data("Joomla! Project", "Joomla! CMS", rows, "unaffected")
    assert _status("joomla", data, "1.5.0", "3.10.12", "4.4.14", "5.4.8", "6.1.3") == ["affected"] * 5
    assert _status("joomla", data, "5.4.9", "6.1.4") == ["not_affected"] * 2


def test_all_other_versions_unaffected_is_the_default():
    rows = [{"version": "9.6.0 to 9.6.20", "status": "affected"}, {"version": "All other versions", "status": "unaffected"}]
    assert _status("bamboo", _data("Atlassian", "Bamboo Data Center", rows, "unaffected"), "9.6.5", "9.6.21") == ["affected", "not_affected"]


def test_a_version_with_a_dash_is_one_version():
    assert vm._rows([{"version": "4.18.0-348.7.1", "status": "affected"}]) == [{"version": "4.18.0-348.7.1", "status": "affected"}]
    for v in ("11.2.4-h2", "6.4.0-rc1", "14.1-73.57", "1.2.3-1.4", "5.10.0-60.18.0.50.h602", "7.2.0-7015", "2.4.1-1", "8.0.3-24022510"):
        assert vm._rows([{"version": v, "status": "affected"}]) == [{"version": v, "status": "affected"}], v


def test_the_rows_words_stand_for():
    rows = lambda text, **kw: [{k: v for k, v in x.items() if k not in ("status", "worded")} for x in vm._rows([{"version": text, "status": "affected", **kw}])]  # noqa: E731
    assert rows("before 9.2.1c2, 9.2.2 through 9.2.2a and 10.0.0") == [{"version": "0", "lessThan": "9.2.1c2"}, {"version": "9.2.2", "lessThanOrEqual": "9.2.2a"}, {"version": "10.0.0"}]
    assert rows("R81.10, R81 and R77.30") == [{"version": "R81.10"}, {"version": "R81"}, {"version": "R77.30"}]  # a list, no range
    assert rows("10.2.24 and later") == [{"version": "10.2.24", "lessThan": "*"}]
    assert rows("12.4.3-02804 (platform-hotfix) and earlier versions.") == [{"version": "0", "lessThanOrEqual": "12.4.3-02804"}]
    # the end in its own field: the words only say where it begins
    assert rows("19.8 through 19.10", lessThan="19.10.1") == [{"version": "19.8", "lessThan": "19.10.1"}]
    assert rows("Versions prior to 9.10.1.6", lessThan="9.10.1.6") == [{"version": "0", "lessThan": "9.10.1.6"}]
    assert rows("13.1 FIPS and NDcPP", lessThan="37.236") == [{"version": "13.1 FIPS and NDcPP", "lessThan": "37.236"}]


# ---------------------------------------------------------------- PAN-OS: one end, several fixes


FIXES = ["11.2.10-h2", "11.2.7-h8", "11.2.4-h15"]
PAN = {"11.2.0": "11.2.4-h15", "11.2.4-h14": "11.2.4-h15", "11.2.5": "11.2.7-h8", "11.2.7-h1": "11.2.7-h8", "11.2.8": "11.2.10-h2", "11.2.10": "11.2.10-h2"}


@pytest.mark.parametrize("default", [None, "unknown", "unaffected", "affected"])
@pytest.mark.parametrize("order", list(itertools.permutations(FIXES)))
def test_each_fix_counts_up_to_its_own_maintenance_release(order, default):
    """Palo Alto's table of CVE-2026-0227 (and all later versions), however the record writes it: in the end, in the
    changes, or some here and some there."""
    changes = [{"at": f, "status": "unaffected"} for f in order]
    for row in ({"lessThan": ", ".join(order)}, {"lessThan": ", ".join(order), "changes": changes}, {"changes": changes}, {"lessThan": order[0], "changes": changes[1:]}):
        data = _data("Palo Alto Networks", "PAN-OS", [{"version": "11.2.0", "status": "affected", "versionType": "custom", **row}], default)
        assert _judge("panos", data, *PAN) == [("affected", f) for f in PAN.values()], row
        assert _status("panos", data, "11.2.4-h15", "11.2.7-h8", "11.2.10-h2", "11.2.10-h4", "11.2.11") == ["not_affected"] * 5, row


# ---------------------------------------------------------------- "unknown" and records that only name the fix


ASA = ("Cisco", "Cisco Adaptive Security Appliance (ASA) Software")


def test_above_the_list_unknown_is_unknown():
    rows = [{"version": v, "status": "affected"} for v in ("9.20.2", "9.20.2.21", "9.22.1", "9.22.1.2")]
    assert _status("cisco-asa", _data(*ASA, rows), "9.20.2.22", "9.22.2.14", "9.23.1") == ["possible", "not_affected", "not_affected"]  # a complete list (9.20: below 9.22)
    assert _status("cisco-asa", _data(*ASA, rows, "unknown"), "9.22.2.14", "9.23.1") == ["possible", "not_affected"]
    # somebody else's list says nothing about a later line either
    assert _status("cisco-asa", _data(*ASA, rows, "unknown", assigner="cna@vuldb.com"), "9.22.2.14", "9.23.1") == ["possible", "possible"]
    # the end of a range that is a fix stays one
    ranged = [{"version": "9.22.1", "lessThan": "9.22.2.4", "status": "affected"}]
    assert _status("cisco-asa", _data(*ASA, ranged, "unknown"), "9.22.2.4", "9.22.2.14", "9.23.1") == ["not_affected"] * 3


FIREFOX = [{"version": "140.6", "lessThanOrEqual": "140.*", "status": "unaffected"}, {"version": "146", "lessThanOrEqual": "*", "status": "unaffected"}]


def test_a_record_that_only_names_the_fix():
    data = _data("Mozilla", "Firefox", FIREFOX)
    assert _judge("firefox", data, "145.0", "146.0", "150.0.1") == [("affected", "146"), ("not_affected", None), ("not_affected", None)]
    assert _judge("firefox-esr", data, "140.5.0", "140.6.0", "128.14.0") == [("affected", "140.6"), ("not_affected", None), ("affected", "140.6")]
    # the ESR lines only: nothing is said about the release channel – but nothing cleared either
    assert _status("firefox", _data("Mozilla", "Firefox", FIREFOX[:1]), "139.0", "145.0") == ["possible", "possible"]
    # single versions, the rest "unknown" (JetBrains)
    yt = _data("JetBrains", "YouTrack", [{"version": "2026.3.21046", "status": "unaffected"}], "unknown")
    assert _judge("youtrack", yt, "2026.3.21000", "2026.3.21046", "2026.3.21100", "2026.4.1") == [("possible", "2026.3.21046"), ("not_affected", None), ("not_affected", None), ("possible", None)]


def test_unaffected_by_mistake():
    """Ivanti CVE-2025-6771 names three fixes and calls everything else "unaffected" – nothing in the record is affected."""
    rows = [{"version": v, "status": "unaffected"} for v in ("12.5.0.2", "12.4.0.3", "12.3.0.3")]
    data = _data("Ivanti", "Endpoint Manager Mobile", rows, "unaffected")
    assert _judge("ivanti-epmm", data, "12.4.0.2", "12.4.0.3") == [("possible", "12.4.0.3"), ("not_affected", None)]
    # next to a product that is affected it means what it says (GlobalProtect in a PAN-OS record)
    data["cna"][0]["affectedData"].append({"vendor": "Ivanti", "product": "Connect Secure", "versions": [{"version": "22.7R1", "status": "affected"}]})
    assert evaluate(catalog.product("ivanti-epmm"), "cvelist", data, "12.4.0.2") is None


def test_unknown_with_a_pointer_to_the_advisory():
    xen = _data("Xen", "Xen", [{"version": "consult Xen advisory XSA-467", "status": "unknown"}], "unknown")
    assert _status("xen", xen, "4.19.1", "4.20.0") == ["possible"] * 2


def test_the_portable_release_without_its_p1():
    rows = [{"version": "9.5p1", "lessThanOrEqual": "9.9p1", "status": "affected"}]
    assert _status("openssh", _data("OpenBSD", "OpenSSH", rows, "unaffected"), "9.4", "9.5", "9.5p1", "9.6", "9.9p2") == ["not_affected", "possible", "affected", "affected", "not_affected"]


# ---------------------------------------------------------------- the fix of the installed line, the installed kind of build


def _configs(cpe: str, *ranges: tuple) -> list:
    """(start, end, edition) – or ("=9.3", None, "p1"): the single CPE 9.3:p1."""
    ones = [{"vulnerable": True, "criteria": f"cpe:2.3:{cpe}:{lo[1:]}:{up}:*:*:*:*:*:*"} for lo, _hi, up in ranges if (lo or "")[:1] == "="]
    ranges = tuple(r for r in ranges if (r[0] or "")[:1] != "=")
    ms = [{"vulnerable": True, "criteria": f"cpe:2.3:{cpe}:*:*:*:*:{ed}:*:*:*", **({"versionStartIncluding": lo} if lo else {}), "versionEndExcluding": hi} for lo, hi, ed in ranges]
    return [{"nodes": [{"cpeMatch": ms + ones}]}]


def test_a_fips_build_gets_the_fix_of_its_kind():
    cpe = "a:citrix:netscaler_application_delivery_controller"
    data = {"configs": _configs(cpe, ("13.1", "13.1-37.236", "fips"), ("13.1", "13.1-59.19", "-"), ("14.1", "14.1-47.46", "-")), "cna": [], "desc": ""}
    assert _judge("netscaler-adc", data, "13.1-37.235 FIPS", "13.1-37.236 FIPS", "13.1-59.18", "13.1-59.19") == [("affected", "13.1-37.236"), ("not_affected", None), ("affected", "13.1-59.19"), ("not_affected", None)]
    asked = []
    holding_fix(vm.Verdict("affected", "in_range", "13.1-37.236"), lambda v: asked.append(v), "13.1-37.235 FIPS")
    holding_fix(vm.Verdict("affected", "in_range", "13.1-59.19"), lambda v: asked.append(v), "13.1-59.18")
    assert asked == ["13.1-37.236 FIPS", "13.1-59.19"]


def test_the_fix_of_the_own_line_inside_a_later_lines_range():
    """WatchGuard: 12.5.15 for the T15/T35, 12.11.6 for the other models – the record does not know the model."""
    rows = [{"version": "12.0", "lessThan": e, "status": "affected"} for e in ("12.11.6", "12.5.15")]
    two = _data("WatchGuard", "Fireware OS", rows[:1], "unaffected")
    two["cna"][0]["affectedData"].append({**two["cna"][0]["affectedData"][0], "versions": rows[1:]})
    for data in (two, _data("WatchGuard", "Fireware OS", rows, "unaffected"), {"configs": _configs("o:watchguard:fireware", ("12.0", "12.11.6", "*"), ("12.0", "12.5.15", "*")), "cna": [], "desc": ""}):
        assert _judge("watchguard-fireware", data, "12.5.14", "12.5.15", "12.11.5", "12.11.6") == [("affected", "12.5.15"), ("possible", "12.11.6"), ("affected", "12.11.6"), ("not_affected", None)]


def test_a_default_never_outweighs_the_nvds_fix_of_this_release():
    """Ivanti EPMM CVE-2025-4428: "unaffected: 12.5.0.1", the rest affected – the NVD ends 12.4.0.x at 12.4.0.2."""
    rows = [{"version": "12.5.0.1", "status": "unaffected"}]
    cpe = "a:ivanti:endpoint_manager_mobile"
    data = {**_data("Ivanti", "Endpoint Manager Mobile", rows, "affected"), "configs": _configs(cpe, ("12.4.0.0", "12.4.0.2", "*"), ("12.3.0.0", "12.3.0.2", "*"))}
    assert _judge("ivanti-epmm", data, "12.4.0.1", "12.4.0.2", "12.4.0.3") == [("affected", "12.4.0.2"), ("not_affected", None), ("not_affected", None)]
    assert _status("ivanti-epmm", data, "12.4.1.0", "12.2.0.5") == ["possible", "affected"]  # another release of the line; a line only the default speaks of
    # next to ranges of other lines the CNA is no mere list of fixes: nobody says what holds for 12.4
    data["cna"][0]["affectedData"][0]["versions"] = [{"version": "12.5.0.0", "lessThan": "12.5.0.1", "status": "affected"}]
    assert _status("ivanti-epmm", data, "12.4.0.1", "12.4.0.2") == ["affected", "possible"]


def test_the_vendors_later_fix_of_the_line_holds():
    """Linux CVE-2024-42068: the kernel's own record fixes 6.6 in 6.6.160, the NVD's range still ends before 6.6.37."""
    rows = [{"version": "3.18", "status": "affected"}, {"version": "6.6.160", "lessThanOrEqual": "6.6.*", "status": "unaffected"}, {"version": "6.10", "lessThanOrEqual": "*", "status": "unaffected"}]
    data = {**_data("Linux", "Linux", rows, "affected"), "configs": _configs("o:linux:linux_kernel", ("6.2", "6.6.37", "*"))}
    assert _status("linux", data, "6.6.36", "6.6.37", "6.6.159", "6.6.160") == ["affected", "affected", "affected", "not_affected"]
    fix = {**_data("Ivanti", "Avalanche", [{"version": "6.4.7", "status": "unaffected"}], "affected"), "configs": _configs("a:ivanti:avalanche", (None, "6.4.6", "*"))}
    assert _status("ivanti-avalanche", fix, "6.4.5", "6.4.6", "6.4.7") == ["affected", "affected", "not_affected"]


# ---------------------------------------------------------------- how much work a long list makes


def _work(monkeypatch, n: int, version: str = "17.12") -> int:
    """How many rows are judged for a short version against a list of n releases."""
    data = _data("Cisco", "Cisco IOS XE Software", [{"version": f"17.12.{i}", "status": "affected"} for i in range(n)], "unknown")
    seen = [0]
    real = vm._eval_cna

    def counted(product, affected, v, by="vendor"):
        seen[0] += sum(len(a["versions"]) for s in affected for a in s["affectedData"])
        return real(product, affected, v, by)

    monkeypatch.setattr(vm, "_eval_cna", counted)
    assert evaluate(catalog.product("cisco-ios-xe"), "cvelist", data, version).status in ("affected", "possible")
    monkeypatch.setattr(vm, "_eval_cna", real)
    return seen[0]


def test_a_short_version_against_a_long_list_is_linear(monkeypatch):
    assert _work(monkeypatch, 4000) <= 4000 * (vm.PROBES + 1)
    assert _work(monkeypatch, 4000) <= 4.2 * _work(monkeypatch, 1000)


def test_a_short_version_is_still_decided_where_all_agree():
    rows = [{"version": "17.12.0", "lessThanOrEqual": "17.12.9", "status": "affected"}, {"version": "17.15.0", "lessThan": "17.15.3", "status": "affected"}]
    data = _data("Cisco", "Cisco IOS XE Software", rows, "unaffected")
    assert _status("cisco-ios-xe", data, "17.15", "17.12", "17.9") == ["possible", "possible", "not_affected"]
    whole = _data("Cisco", "Cisco IOS XE Software", [{"version": "17.12", "lessThan": "17.13.1", "status": "affected"}], "unaffected")
    assert _status("cisco-ios-xe", whole, "17.12") == ["affected"]
    many = _data("Cisco", "Cisco IOS XE Software", [*whole["cna"][0]["affectedData"][0]["versions"], *({"version": f"17.12.{i}", "status": "affected"} for i in range(300))], "unaffected")
    assert _status("cisco-ios-xe", many, "17.12") == ["possible"]  # more than are asked one by one


def test_a_list_of_fixes_in_every_row_is_read_once(monkeypatch):
    """1,000 rows with a list of releases each as their end: 10,000 took more than four seconds for every evaluation."""
    ends = ", ".join(f"17.{m}.5" for m in range(1, 9))
    data = _data("Cisco", "Cisco IOS XE Software", [{"version": f"17.12.{i}", "lessThan": f"{ends}, 18.{i}.1", "status": "affected"} for i in range(1000)], "unknown")
    seen = [0, 0]
    rows, version = vm._rows, vm._cna_version
    monkeypatch.setattr(vm, "_rows", lambda raw: (seen.__setitem__(0, seen[0] + 1), rows(raw))[1])
    monkeypatch.setattr(vm, "_cna_version", lambda s, t: (seen.__setitem__(1, seen[1] + 1), version(s, t))[1])
    vm._listed_ends.cache_clear()
    evaluate(catalog.product("cisco-ios-xe"), "cvelist", data, "17.12")  # up to PROBES evaluations, and the fix
    assert seen[0] == 1
    once = [0]
    monkeypatch.setattr(vm, "_cna_version", lambda s, t: (once.__setitem__(0, once[0] + 1), version(s, t))[1])
    vm._listed_ends.cache_clear()
    evaluate(catalog.product("cisco-ios-xe"), "cvelist", data, "17.12.3")
    again, once[0] = once[0], 0
    evaluate(catalog.product("cisco-ios-xe"), "cvelist", data, "17.12.4")
    assert again - once[0] >= 8 * 1000 + 900  # the lists are not parsed a second time
    assert once[0] <= 13 * 1000


# ---------------------------------------------------------------- KEV entries no product was linked to


def test_the_release_of_a_sap_component():
    """SAP's rows name components: SAP_BASIS is what is entered for NetWeaver, the kernel has numbers of its own."""
    rows = [{"version": t, "status": "affected"} for t in ("KRNL64UC 7.53", "KERNEL 7.53", "7.54", "9.16")]
    kernel = _data("SAP_SE", "SAP NetWeaver Application Server for ABAP", rows, "unaffected")
    assert _status("sap-netweaver-abap", kernel, "7.58", "7.53", "SAP_BASIS 758") == ["possible"] * 3
    basis = _data("SAP_SE", "SAP NetWeaver AS ABAP and ABAP Platform (SAML2 Service Provider)", [{"version": "SAP_BASIS 750", "status": "affected"}, {"version": "751", "status": "affected"}], "unaffected")
    assert _status("sap-netweaver-abap", basis, "7.50", "7.51", "7.58") == ["affected", "affected", "not_affected"]
    both = _data("SAP_SE", "ABAP Platform", [*rows, {"version": "SAP_BASIS 758", "status": "affected"}], "unaffected")
    assert _status("sap-netweaver-abap", both, "7.58", "7.50") == ["affected", "possible"]
    java = _data("SAP_SE", "SAP NetWeaver AS Java (Deploy Web Service)", [{"version": "J2EE-APPS 7.50", "status": "affected"}], "unaffected")
    assert _status("sap-netweaver-java", java, "7.50", "7.40") == ["affected", "not_affected"]  # (was read as 2.7.50)
    assert evaluate(catalog.product("sap-netweaver-abap"), "cvelist", java, "7.50") is None


def test_a_module_of_a_suite():
    """CVE-2025-61882: the product of Oracle's record is "Oracle Concurrent Processing"."""
    rows = [{"version": "12.2.3", "lessThanOrEqual": "12.2.14", "status": "affected"}]
    data = _data("Oracle Corporation", "Oracle Concurrent Processing", rows, None)
    p = catalog.product("oracle-ebs")
    assert evaluate(p, "cvelist", data, "12.2.9") is None
    data["desc"] = "Vulnerability in the Oracle Concurrent Processing product of Oracle E-Business\nSuite (component: BI Publisher Integration)."
    assert _status("oracle-ebs", data, "12.2.3", "12.2.14", "12.2.15") == ["affected", "affected", "not_affected"]


def test_the_monthly_patches_of_adobe_commerce():
    """CVE-2026-92922: since July 2026 the patches are named by their month, and one field lists the last of every release."""
    last, fix = (", ".join(f"2.4.{n}-2026-{m}" for n in (9, 8, 7)) for m in ("sep", "oct"))
    rows = [{"version": "0", "lessThanOrEqual": last, "status": "affected"}, {"version": f"2.4.10-alpha1,{fix}", "status": "unaffected"}]
    data = _data("Adobe", "Adobe Commerce", rows, "unaffected")
    assert _status("magento", data, "2.4.8-p4", "2.4.8", "2.4.8-2026-sep", "2.4.9-2026-aug", "2.4.6-p13") == ["affected"] * 5
    assert _status("magento", data, "2.4.8-2026-oct", "2.4.7-2026-nov", "2.4.9-2026-oct") == ["not_affected"] * 3
    # CVE-2026-71362 calls the same patch the last affected and the first fixed one
    data["cna"][0]["affectedData"][0]["versions"] = [{"version": "0", "lessThanOrEqual": last, "status": "affected"}, {"version": last, "status": "unaffected"}]
    assert _status("magento", data, "2.4.8-2026-aug", "2.4.8-2026-sep", "2.4.8-2026-oct") == ["affected", "possible", "not_affected"]


# ---------------------------------------------------------------- words next to the NVD's analysis


def test_the_fix_of_the_long_term_line_next_to_all_previous_versions():
    """Kemp LoadMaster CVE-2026-59686: "All Previous Versions" below 7.2.63.3 – the NVD also ends 7.2.54.x at 7.2.54.19."""
    rows = [{"version": "All Previous Versions", "lessThan": "7.2.63.3", "status": "affected"}]
    cfg = _configs("a:progress:loadmaster", ("7.2.49.0", "7.2.54.19", "*"), ("7.2.55.0", "7.2.63.3", "*"))
    data = {**_data("Progress", "LoadMaster", rows, "unaffected"), "configs": cfg}
    key = next(p["key"] for p in catalog.load()["products"] if "a:progress:loadmaster" in (p.get("cpes") or []))
    assert _status(key, data, "7.2.54.18", "7.2.54.19", "7.2.63.2", "7.2.63.3") == ["affected", "not_affected", "affected", "not_affected"]


def test_a_record_that_names_only_a_fix_and_the_nvd():
    """Keycloak CVE-2023-4918 (Red Hat: "unaffected 22.0.3" and nothing else)."""
    data = {**_data("redhat", "keycloak", [{"version": "22.0.3", "status": "unaffected"}], None), "configs": _configs("a:redhat:keycloak", (None, "22.0.3", "*"))}
    assert _status("keycloak", data, "22.0.2", "22.0.3", "24.0.1") == ["affected", "not_affected", "not_affected"]


def test_older_unsupported_versions_after_the_ranges():
    """Spring: "6.3.0 - 6.3.4, 6.2.0 - 6.2.7, Older unsupported versions are also affected"."""
    rows = [{"version": "6.3.0 - 6.3.4, 6.2.0 - 6.2.7, Older unsupported versions are also affected", "status": "affected"}]
    data = _data("Spring", "Spring Security", rows, "unaffected")
    assert _status("spring-security", data, "6.3.4", "6.2.1", "5.8.1", "6.3.5") == ["affected", "affected", "affected", "not_affected"]


def test_the_fix_of_a_record_that_calls_the_rest_affected():
    """TeamViewer CVE-2026-146956: "Host" ends before 15.85 and has the default "affected" – "Full Client" the same rows, "unaffected"."""
    rows = [{"version": "15.0", "lessThan": "15.85", "status": "affected"}, {"version": "14.7.0", "lessThan": "14.7.48894", "status": "affected"}]
    data = _data("TeamViewer", "Host", rows, "affected")
    assert _status("teamviewer", data, "15.84", "15.85", "14.7.48893", "14.7.48894") == ["affected", "possible", "affected", "not_affected"]


def test_a_patch_nobody_can_read_of_another_release():
    """CPEs like 2.4.2:ext-1 (Adobe Commerce) or 8.0:24022510 (ESXi): they concern their own release only."""
    crit = lambda cpe, v: {"vulnerable": True, "criteria": f"cpe:2.3:{cpe}:{v}:*:*:*:*:*:*"}  # noqa: E731
    shop = {"configs": [{"nodes": [{"cpeMatch": [crit("a:adobe:commerce", v) for v in ("2.4.2:ext-1", "2.4.3:p1")]}]}], "cna": [], "desc": ""}
    assert [evaluate(catalog.product("magento"), "nvd", shop, v).status for v in ("2.4.3-p1", "2.4.7", "2.4.2-p2")] == ["affected", "not_affected", "possible"]
    esxi = {"configs": [{"nodes": [{"cpeMatch": [crit("o:vmware:esxi", v) for v in ("8.0:esxi80-patch", "8.0:update_2")]}]}], "cna": [], "desc": ""}
    assert evaluate(catalog.product("esxi"), "nvd", esxi, "8.0 U3k").status == "possible"


def test_the_one_release_listed_is_the_fix_of_the_nvd():
    """Nextcloud CVE-2020-8236: HackerOne lists 19.0.2 as "affected", the NVD's range ends before it. Red Hat did the same for Moodle."""
    match = {"vulnerable": True, "criteria": "cpe:2.3:a:nextcloud:nextcloud_server:*:*:*:*:*:*:*:*", "versionEndExcluding": "19.0.2"}
    data = _data("Nextcloud", "Nextcloud Server", [{"version": "19.0.2", "status": "affected"}], None) | {"configs": [{"nodes": [{"cpeMatch": [match]}]}]}
    got = {v: evaluate(catalog.product("nextcloud"), "nvd", data, v) for v in ("19.0.1", "19.0.2", "19.0.3")}
    assert {v: g.status for v, g in got.items()} == {"19.0.1": "affected", "19.0.2": "possible", "19.0.3": "not_affected"}
    assert got["19.0.2"].reason == "line_fixed_nvd"
    match = {"vulnerable": True, "criteria": "cpe:2.3:o:google:android:*:*:*:*:*:*:*:*", "versionEndExcluding": "14.0"}
    data = _data("Google", "Android", [{"version": "14", "status": "affected"}], "unaffected") | {"configs": [{"nodes": [{"cpeMatch": [match]}]}]}
    assert evaluate(catalog.product("android"), "nvd", data, "14.0").status == "possible"  # CVE-2023-21320


def test_esxi_without_a_vendor_and_the_beta_next_to_it():
    """CVE-2025-22226 (exploited): VMware wrote "n/a / ESXi", and the NVD lists "8.0:beta" next to the updates – a patched host is patched."""
    crit = [{"vulnerable": True, "criteria": f"cpe:2.3:o:vmware:esxi:8.0:{u}:*:*:*:*:*:*"} for u in ("-", "beta", "update_2d", "update_3", "update_3c")]
    rows = [{"version": "8.0", "lessThan": "ESXi80U3d-24585383", "status": "affected"}, {"version": "8.0", "lessThan": "ESXi80U2d-24585300", "status": "affected"}]
    alone = {"configs": [{"nodes": [{"cpeMatch": crit}]}], "cna": [], "desc": ""}
    assert [evaluate(catalog.product("esxi"), "nvd", alone, v).status for v in ("8.0 U3c", "8.0 U3d")] == ["affected", "not_affected"]
    cna = _data("n/a", "ESXi", rows, "unaffected")
    assert _status("esxi", cna, "8.0 U3c", "8.0 U3d", "8.0 U2c", "8.0 U2d") == ["affected", "not_affected", "affected", "not_affected"]


def test_a_security_update_of_another_macos():
    """CVE-2021-4187: "10.15.7:security_update_2022-004" says nothing about macOS 12.3."""
    crit = {"vulnerable": True, "criteria": "cpe:2.3:o:apple:macos:10.15.7:security_update_2022-004:*:*:*:*:*:*"}
    end = {"vulnerable": True, "criteria": "cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*", "versionStartIncluding": "12.0", "versionEndExcluding": "12.3"}
    data = {"configs": [{"nodes": [{"cpeMatch": [crit, end]}]}], "cna": [], "desc": ""}
    assert [evaluate(catalog.product("macos"), "nvd", data, v).status for v in ("12.2", "12.3", "10.15.7")] == ["affected", "not_affected", "possible"]


def test_a_security_only_build_of_esxi():
    """CVE-2024-37086: "ESXi70U3sq-23794019" is the fix 7.0 U3q – it was no version, and 7.0 U3w and 9.0 stayed affected."""
    rows = [{"version": "8.0", "lessThan": "ESXi80U3-24022510", "status": "affected"}, {"version": "7.0", "lessThan": "ESXi70U3sq-23794019", "status": "affected"}]
    data = _data("VMware", "ESXi", rows, "unaffected")
    assert _status("esxi", data, "7.0 U3p", "7.0 U3q", "7.0 U3w", "8.0 U2b", "8.0 U3", "9.0.2") == ["affected", "not_affected", "not_affected", "affected", "not_affected", "not_affected"]


def test_a_complete_record_keeps_its_word_against_the_nvd():
    """CVE-2024-42075: kernel.org lists 6.9 as affected next to the fixed releases, the NVD split its range around 6.9.0."""
    ends = ({"versionEndExcluding": "6.9"}, {"versionStartIncluding": "6.9.1", "versionEndExcluding": "6.9.8"})
    match = [{"vulnerable": True, "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"} | e for e in ends]
    rows = [{"version": "6.9", "status": "affected"}, {"version": "0", "lessThan": "6.9", "status": "unaffected"}, {"version": "6.9.8", "lessThanOrEqual": "6.9.*", "status": "unaffected"}]
    data = _data("Linux", "Linux", rows, "affected") | {"configs": [{"nodes": [{"cpeMatch": match}]}]}
    assert [evaluate(catalog.product("linux"), "nvd", data, v).status for v in ("6.9", "6.9.7", "6.9.8")] == ["affected", "affected", "not_affected"]


# ---------------------------------------------------------------- 0.1.62, second review: what a record calls affected


def _row(start: str, *, below: str | None = None, upto: str | None = None, status: str = "affected") -> dict:
    return {"version": start, "status": status, "versionType": "custom", **({"lessThan": below} if below else {}), **({"lessThanOrEqual": upto} if upto else {})}


@pytest.mark.parametrize("default", [None, "unknown", "unaffected"])
def test_a_range_that_ends_where_it_begins_names_the_last_release(default):
    """Ivanti "9.1R18 ≤ 9.1R18" (CVE-2023-46805, exploited): 9.x and 22.x are affected, the row only names the last
    release – nothing below it is "not affected"."""
    data = _data("Ivanti", "ICS", [_row("9.1R18", upto="9.1R18"), _row("22.6R2", upto="22.6R2")], default)
    assert _status("ivanti-connect-secure", data, "9.1R14.3", "9.1R18.1", "22.5R2.1") == ["possible"] * 3
    assert _status("ivanti-connect-secure", data, "9.1R18", "22.6R2") == ["affected"] * 2
    data = _data("Ivanti", "EPM", [_row("2022 SU5", upto="2022 SU5")], default)
    assert _status("ivanti-epm", data, "2022 SU4", "2021.1 SU5") == ["possible"] * 2
    data = _data("Ivanti", "EPMM", [_row("12.1.0.0", below="12.1.0.0")], default)
    assert _status("ivanti-epmm", data, "11.12.0.0", "12.0.0.0") == ["possible"] * 2


def test_next_to_real_ranges_it_speaks_for_its_own_line_only():
    """Fortinet "7.6.0 ≤ 7.6.0" next to "7.4.0 ≤ 7.4.5": the patched 7.4.6 and the lines without a row stay as they are."""
    data = _data("Fortinet", "FortiOS", [_row("7.6.0", upto="7.6.0"), _row("7.4.0", upto="7.4.5")], "unaffected")
    assert _status("fortios", data, "7.6.0", "7.4.5", "7.4.6", "7.2.11", "7.6.1") == ["affected", "affected", "not_affected", "not_affected", "not_affected"]


@pytest.mark.parametrize(
    ("typed", "same"),
    [
        ("9.3p1", "9.3 p1"), ("9.3p1", "9.3-p1"), ("9.3p1", "9.3_p1"), ("8.4p1", "8.4 Patch 1"), ("5.36patch1", "5.36 Patch 1"), ("2.4patch_1", "2.4 Patch 1"),
        ("11.2p4", "11.2-RELEASE-p4"), ("5.36(ABFW.1)", "5.36 Patch 1"), ("V5.36(ABFW.1)C0", "5.36 Patch 1"), ("V5.36(ABFW.0)", "5.36"), ("2.80(AAHL.0)C0", "2.80"),
    ],
)  # fmt: skip
def test_a_glued_patch_level_is_the_same(typed, same):
    assert parse("generic", typed) == parse("generic", same)


def test_a_beta_of_zyxels_firmware_lies_before_it():
    assert parse("generic", "V5.36(ABFW.0)") < parse("generic", "V5.36(ABFW.1)b2") < parse("generic", "V5.36(ABFW.1)C0") < parse("generic", "5.37")


def test_glued_patch_levels_meet_the_nvds_and_the_vendors():
    data = {"configs": _configs("a:openbsd:openssh", (None, "9.3", "*"), ("=9.3", None, "p1")), "cna": [], "desc": ""}
    assert _status("openssh", data, "9.2p1", "9.3p1", "9.3 p1") == ["affected"] * 3
    data = _data("Zyxel", "ATP series firmware", [{"version": "4.60 through 5.36 Patch 1", "status": "affected"}], "unaffected")
    assert _status("zyxel-firewall", data, "5.36(ABFW.1)", "V5.36(ABFW.1)C0", "5.36p1", "5.36patch1", "5.35") == ["affected"] * 5
    assert _status("zyxel-firewall", data, "5.36 Patch 2", "V5.36(ABFW.2)C0", "5.37") == ["not_affected"] * 3


def test_a_before_b_is_a_range():
    """FreeBSD CVE-2018-17154 "11.2 before 11.2-RELEASE-p4" – where the NVD lists p4 itself and everything below 11.2."""
    data = _data("FreeBSD", "FreeBSD", [{"version": "11.2 before 11.2-RELEASE-p4", "status": "affected"}, {"version": "11.1 before 11.1-RELEASE-p15", "status": "affected"}])
    data["configs"] = _configs("o:freebsd:freebsd", (None, "11.2", "*"), ("=11.1", None, "p15"), ("=11.2", None, "p4"))
    assert _status("freebsd", data, "11.2", "11.2-RELEASE-p3", "11.1-RELEASE-p14", "11.2-RELEASE-p5", "12.0") == ["affected", "affected", "affected", "not_affected", "not_affected"]


def test_words_that_name_the_installed_release_are_not_overruled():
    """Cortex XDR CVE-2021-3042 "6.1.* without content update 181", SonicWall "SonicOSv - 6.5.4.4-44v-21-955": unread, but
    they name the installed release – the NVD's "not affected" does not settle it. Prose about another line does not count."""
    data = _data("Palo Alto Networks", "Cortex XDR Agent", [{"version": "6.1.* without content update 181 or later", "status": "affected"}, {"version": "6.1.* with content update 181 or later", "status": "unaffected"}])
    data["configs"] = _configs("a:paloaltonetworks:cortex_xdr_agent", ("=6.1", None, "-"), ("=7.2", None, "-"))
    assert _status("cortex-xdr", data, "6.1.1", "7.9.0") == ["possible", "not_affected"]
    data = _data("SonicWall", "SonicOS", [{"version": "SonicOSv - 6.5.4.4-44v-21-955", "status": "affected"}, {"version": "SonicOS - 7.0.1-R1036 and earlier", "status": "affected"}, {"version": "SonicOS - 7.0.0.375 and earlier", "status": "affected"}])
    data["configs"] = _configs("o:sonicwall:sonicos", ("7.0.0", "7.0.0.376", "*"), ("=6.5.4.7-83n", None, "*"))
    assert _status("sonicwall-sonicos", data, "6.5.4.4-44v-21-955", "6.5.4.15-117n", "7.0.0.376", "7.1.1-7040") == ["possible", "not_affected", "not_affected", "not_affected"]


def test_a_fix_counts_for_its_own_prefix_only():
    """AMD CVE-2025-0033: Milan is fixed in 1.0.0.H, Turin in 1.0.0.6."""
    milan = {"vendor": "AMD", "product": "AMD EPYC™ 7003 Series Processors", "defaultStatus": "affected", "versions": [{"version": "MilanPI 1.0.0.H", "status": "unaffected"}]}
    turin = {"vendor": "AMD", "product": "AMD EPYC™ 9005 Series Processors", "defaultStatus": "affected", "versions": [{"version": "TurinPI 1.0.0.6", "status": "unaffected"}]}
    data = {"configs": [], "desc": "", "cna": [{"source": "cna", "affectedData": [milan, turin]}]}
    assert _status("amd-epyc", data, "MilanPI 1.0.0.6", "MilanPI 1.0.0.H", "TurinPI 1.0.0.5", "TurinPI 1.0.0.6", "1.0.0.6", "RomePI 1.0.0.J") == ["affected", "not_affected", "affected", "not_affected", "possible", "possible"]


def test_an_end_named_none_is_no_row():
    """Adobe CVE-2023-26360 "unspecified ≤ CF2018U15", "≤ CF2021U5", "≤ None": Update 6 is the fix."""
    data = _data("Adobe", "ColdFusion", [_row("unspecified", upto=e) for e in ("CF2018U15", "CF2021U5", "None")])
    data["configs"] = _configs("a:adobe:coldfusion", *[("=2021", None, f"update{n}") for n in range(1, 6)], ("=2018", None, "update15"))
    assert _status("coldfusion", data, "2021 Update 5", "2021 Update 6", "2018 Update 15") == ["affected", "not_affected", "affected"]


def test_a_beta_in_the_nvds_update_field_is_no_patch():
    """CVE-2024-34102 (exploited): the NVD lists magento 2.4.7:b1, the beta – read as 2.4.7-p1 the fix was "affected"."""
    data = {"configs": _configs("a:adobe:commerce", ("=2.4.7", None, "-"), ("=2.4.7", None, "b1"), ("=2.4.6", None, "p5")), "cna": [], "desc": ""}
    assert _status("magento", data, "2.4.7", "2.4.7-p1", "2.4.7-beta1", "2.4.6-p5") == ["affected", "not_affected", "affected", "affected"]
