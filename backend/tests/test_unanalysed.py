"""Records the NVD has not analysed (no CPE) reach a product by the names in their rows alone – and vendors write them in
other ways than the catalogue: a short form in brackets, models and release lines in the name, the form it is delivered
in, "Red Hat" where the CPE says "redhat" (0.1.62). What is new then: the verdicts of rows that name no release of the
product. Real records: tests/reference/cases/unanalysed.yaml."""

import pytest
from sqlalchemy import select

from app import db, vendor, version_input
from app import vendor_catalog as catalog
from app.models import VendorAdvisory
from app.vendor_match import cna_named, entries_for, evaluate, name_matches, siemens_line

PACKAGES = [{"version": "0:4.18.0-202507", "lessThan": "*", "status": "unaffected", "versionType": "rpm"}]


def _row(who: str, name: str, *versions: dict | tuple, default: str = "unaffected") -> dict:
    rows = [v if isinstance(v, dict) else {"version": v[0], "lessThan": v[1], "status": "affected"} for v in versions]
    return {"vendor": who, "product": name, "defaultStatus": default, "versions": rows or [{"version": "0", "lessThan": "*", "status": "affected"}]}


def _one(text: str) -> dict:
    return {"version": text, "status": "affected"}


def _rec(*rows: dict, source: str = "nvd", adp: tuple = (), **data) -> dict:
    data = {"desc": "", "configs": [], "cna": [{"affectedData": list(rows)}], "adp": [{"affectedData": list(adp)}] if adp else [], **data}
    return {"source": source, "ident": "CVE-2026-1", "data": data}


def _links(*rows: dict, **kw) -> set[str]:
    return vendor.link(_rec(*rows, **kw), vendor.build_index())


def _says(key: str, version: str | None, *rows: dict, **kw) -> tuple:
    rec = _rec(*rows, **kw)
    got = evaluate(catalog.product(key), rec["source"], rec["data"], version)
    return (got.status, got.reason, got.fixed) if got else (None, None, None)


# ---------------------------------------------------------------- the names


@pytest.mark.parametrize(
    ("who", "name", "key"),
    [
        ("Hewlett Packard Enterprise (HPE)", "ClearPass Policy Manager (CPPM)", "aruba-clearpass"),
        ("Zimbra", "Zimbra Collaboration Suite (ZCS)", "zimbra"),
        ("SEPPmail AG", "SEPPmail Secure Email Gateway (SEG)", "seppmail"),
        ("Cisco", "Cisco Adaptive Security Appliance (ASA) Software", "cisco-asa"),  # the short form within the name: as before
        ("Red Hat", "Red Hat OpenShift Container Platform 4.18", "red-hat-openshift"),
        ("Red Hat", "Red Hat Ansible Automation Platform 2.6", "red-hat-ansible-automation-platform"),
        ("Mozilla", "Firefox", "firefox"),
        ("Dell", "PowerStore 500T", "dell-powerstore"),
        ("DrayTek", "Vigor2960", "draytek-vigor"),
        ("CODESYS", "CODESYS Control for PFC200 SL", "codesys"),
        ("Moxa", "NPort 5000AI-M12 Series", "moxa"),
        ("WAGO", "PFC200 G2 750-821x-xxx-xxx", "wago-pfc"),
        ("AMD", "AMD Ryzen™ Embedded R1000 Series Processors", "amd-ryzen"),
        ("Siemens", "SCALANCE M876-3 (6GK5876-3AA02-2BA2)", "siemens-scalance"),
        ("Siemens", "SIMATIC WinCC V8.0", "siemens-wincc"),
        ("Ivanti", "Neurons for ITSM (On-Premise)", "ivanti-neurons-itsm"),
        ("Microsoft", "Microsoft Exchange Server Subscription Edition CU1", "msexchange"),
        ("VMware", "Workstation", "vmware-workstation"),
        ("VMware", "SDDC Manager", "vmware-cloud-foundation"),
        ("HashiCorp", "Vault Enterprise", "hashicorp-vault"),
        ("NVIDIA", "GeForce", "nvidia"),
        ("Veeam", "Backup for Microsoft 365", "veeam-backup-for-microsoft-365"),
        ("Veeam", "Backup for Microsoft Windows", "veeam-agent"),  # CVE-2025-24287, KB4743: Veeam Agent for Microsoft Windows
    ],
)
def test_the_vendors_own_name_reaches_the_product(who, name, key):
    for source in ("nvd", "cvelist"):
        assert key in _links(_row(who, name), source=source), source


@pytest.mark.parametrize(
    ("who", "name", "key"),
    [
        ("Dell", "Ansible Modules for PowerStore", "dell-powerstore"),
        ("Dell", "Terraform Provider for PowerStore", "dell-powerstore"),
        ("HashiCorp", "Terraform Enterprise", "terraform"),
        ("Oracle Corporation", "MySQL Cluster", "mysql"),
        ("Red Hat", "Red Hat OpenShift AI 2.25", "red-hat-openshift"),
        ("Red Hat", "Red Hat OpenShift Dev Spaces 3.30", "red-hat-openshift"),
        ("Ivanti", "Neurons for ITSM (Cloud)", "ivanti-neurons-itsm"),
        ("Canon Inc.", "CARPS2 Printer Driver", "mfp-canon"),
        ("Siemens", "RUGGEDCOM ROX RX1500", "siemens-ruggedcom-ros"),
        ("Siemens", "RUGGEDCOM RST2428P (6GK6242-6PA00)", "siemens-ruggedcom-ros"),
        ("Siemens", "SIMATIC WinCC V17", "siemens-wincc"),  # of the TIA Portal
        ("Siemens", "SIMATIC WinCC OA V3.20", "siemens-wincc"),
        ("Mozilla", "Firefox for iOS", "firefox"),
        ("qt", "Qt for MCUs", "qt"),
        ("IBM", "MQ for HPE NonStop", "ibm-mq"),
        ("Veeam", "Backup for Microsoft 365", "veeam-backup-azure"),
        ("Somebody else", "PowerStore 500T", "dell-powerstore"),
    ],
)
def test_another_product_of_the_vendor_does_not(who, name, key):
    assert key not in _links(_row(who, name))


def test_a_short_form_has_to_be_one():
    assert name_matches("ClearPass Policy Manager (CPPM)", "ClearPass Policy Manager")
    assert not name_matches("Neurons for ITSM (SAAS)", "Neurons for ITSM") and not name_matches("Neurons for ITSM (Cloud)", "Neurons for ITSM")


def test_the_beginning_of_a_name():
    assert cna_named("Moxa", "NPort 6150", "Moxa", "NPort*") and cna_named("MOXA", "nport_5110", "Moxa", "NPort*")
    assert not cna_named("Moxa", "MXview One", "Moxa", "NPort*")
    assert not cna_named("Moxa Technologies", "NPort 6150", "Moxa", "NPort*")  # exactly that vendor


def test_names_taken_from_the_cpes_count_only_until_the_nvd_has_analysed_the_record():
    """Then its configurations say what it is about: Chrome's "in Firefox" records must not come twice."""
    other = [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:example:other:*:*:*:*:*:*:*:*"}]}]}]
    assert "firefox" in _links(_row("Mozilla", "Firefox"))
    assert "firefox" not in _links(_row("Mozilla", "Firefox"), configs=other)


def test_red_hats_rows_in_the_records_of_others():
    row = {"vendor": "Red Hat", "product": "Red Hat Ansible Automation Platform 2", "defaultStatus": "affected"}
    assert "red-hat-ansible-automation-platform" in _links(_row("example", "banks"), adp=(row,))
    assert _says("red-hat-ansible-automation-platform", "2.6", _row("example", "banks"), adp=(row,))[:2] == ("possible", "unparsed_data")


def test_the_index_finds_what_the_evaluation_names():
    """link() preselects by the first word of a name – nothing the matching itself would take may be lost there."""
    ix = vendor.build_index()
    for who, name in (("Red Hat", "Red Hat Satellite 6.18 for RHEL 9"), ("Canon Inc.", "i-SENSYS MF750C Series"), ("Cisco", "Cisco NX-OS Software"), ("Google", "Chrome"), ("Siemens", "SIPLUS S7-1200 CPU 1214C")):
        rec = _rec(_row(who, name))
        assert vendor.link(rec, ix) == {p["key"] for p in ix.products if evaluate(p, "nvd", rec["data"], None) is not None} != set(), name


# ---------------------------------------------------------------- rows that name no release of the product


@pytest.mark.parametrize("row", [_row("Red Hat", "Red Hat OpenShift Container Platform 4.18", *PACKAGES, default="affected"), _row("Red Hat", "Red Hat OpenShift Container Platform 4", default="affected") | {"versions": []}])
def test_package_versions_are_no_versions_of_the_platform(row):
    assert _says("red-hat-openshift", "4.18.30", row) == ("possible", "unparsed_data", None)


def test_one_product_for_many_models():
    """The row may speak of another model with numbers of its own: "possibly", and past its end not affected. A row of
    the whole family is as firm as ever."""
    one = _row("Siemens", "SIMATIC S7-1500 CPU 1511-1 PN (6ES7511-1AK02-0AB0)", ("0", "V3.1.6"))
    assert _says("siemens-s7-1500", "3.1.5", one)[0] == "possible" and _says("siemens-s7-1500", "3.1.6", one)[0] == "not_affected"
    family = _row("Siemens", "SIMATIC S7-1500 CPU family (incl. related ET200 CPUs and SIPLUS variants)", ("0", "V3.1.6"))
    assert _says("siemens-s7-1500", "3.1.5", one, family) == ("affected", "in_range", "V3.1.6")


def test_codesys_has_two_lines_of_numbers():
    rows = (_row("CODESYS", "CODESYS Control Win (SL)", ("0.0.0", "3.5.22.0")), _row("CODESYS", "CODESYS Control for PFC200 SL", ("0.0.0", "4.21.0.0")))
    assert _says("codesys", "3.5.22.0", *rows)[0] == "not_affected" and _says("codesys", "3.5.21.0", *rows) == ("affected", "in_range", "3.5.22.0")
    assert _says("codesys", "4.20.0.0", *rows) == ("affected", "in_range", "4.21.0.0") and _says("codesys", "4.21.0.0", *rows)[0] == "not_affected"


def test_siemens_release_lines_are_read_together():
    assert siemens_line("Siemens", "RUGGEDCOM RS900 (32M) V5.X") == ("RUGGEDCOM RS900 (32M)", "5") and siemens_line("Other", "Tool V5") == ("Tool V5", "")
    rows = [_row("Siemens", f"SIMATIC WinCC V{n}", ("0", end), default="unknown") for n, end in (("7.5", "*"), ("8.0", "V8.0 Update 11"), ("8.1", "V8.1 Update 7"))]
    want = {"7.5 SP2 Update 18": "affected", "8.0 Update 10": "affected", "8.0 Update 11": "not_affected", "8.1 Update 6": "affected", "8.1 Update 7": "not_affected", "7.4": "possible"}
    assert {v: _says("siemens-wincc", v, *rows)[0] for v in want} == want


def test_siemens_release_lines_in_its_own_advisory():
    """SSA-550198 as the CSAF document has it – it reached no product at all."""
    p = catalog.product("siemens-wincc")
    docs = [("SIMATIC WinCC V7.5", {"all": True}), ("SIMATIC WinCC V8.0", {"to": "8.0.0.11", "to_incl": False}), ("SIMATIC WinCC V8.1", {"to": "8.1.7", "to_incl": False}), ("SIMATIC WinCC OA V3.20", {"all": True})]
    data = {"provider": "siemens", "products": [{"vendor": "Siemens", "name": n, "cpe": "", "affected": [r], "fixed": [], "not_affected": []} for n, r in docs]}
    assert len(entries_for(p, data)) == 1
    want = {"7.5 SP2": "affected", "8.0.0.10": "affected", "8.0.0.11": "not_affected", "8.1.6": "affected", "8.1.7": "not_affected", "7.4": "possible"}
    assert {v: evaluate(p, "csaf", data, v).status for v in want} == want


def test_a_model_in_siemens_own_advisory():
    p = catalog.product("siemens-scalance")
    data = {"provider": "siemens", "products": [{"vendor": "Siemens", "name": "SCALANCE M876-3 (6GK5876-3AA02-2BA2)", "cpe": "", "affected": [{"to": "8.3", "to_incl": False}], "fixed": [], "not_affected": []}]}
    assert evaluate(p, "csaf", data, "8.2").status == "possible" and evaluate(p, "csaf", data, "8.3").status == "not_affected"


@pytest.mark.parametrize(
    ("key", "name", "release", "want"),
    [
        ("sap-hana", "SAP HANA 2.0 (hdbrss)", "HDB 2.00", {"2.00": "affected", "2.00.079.00": "possible", "1.00.122": "not_affected"}),
        ("sap-businessobjects", "SAP BusinessObjects Business Intelligence Platform", "ENTERPRISE 430", {"4.3": "affected", "4.3 SP5": "possible", "4.2 SP9": "not_affected"}),
        ("sap-businessobjects", "SAP BusinessObjects Business Intelligence Platform", "2025", {"2025": "affected", "2025 SP1": "possible", "4.3 SP5": "possible"}),
    ],
)
def test_sap_names_the_release_not_the_patch(key, name, release, want):
    """The patch that fixes it stands in SAP's note – a support package above the bare release was "not affected"."""
    rows = [_one(release)] + ([_one("ENTERPRISE 430")] if release == "2025" else [])
    assert {v: _says(key, v, _row("SAP_SE", name, *rows))[0] for v in want} == want


def test_a_release_update_against_a_build():
    row = _row("Broadcom", "Symantec Endpoint Protection Windows Client", _one("14.3.12154.10000"))
    assert _says("symantec-endpoint", "14.3 RU9", row)[:2] == ("possible", "other_scale")
    assert _says("symantec-endpoint", "14.3.12154.10000", row)[0] == "affected"


def test_vault_and_its_enterprise_edition():
    rows = (_row("HashiCorp", "Vault", ("1.15.0", "1.21.0")), _row("HashiCorp", "Vault Enterprise", ("1.15.0", "1.21.2")))
    assert _says("hashicorp-vault", "1.20.0", *rows) == ("affected", "in_range", "1.21.0")
    assert _says("hashicorp-vault", "1.21.0", *rows) == ("possible", "unparsed_data", "1.21.2")  # fixed in one edition only
    assert _says("hashicorp-vault", "1.21.2", *rows)[0] == "not_affected"


def test_the_nvd_names_some_models_only():
    """Moxa CVE-2023-4929: the NVD's "NPort 5150 up to 3.10" does not clear an NPort 5400 with 3.14."""
    configs = [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:o:moxa:nport_5150_firmware:*:*:*:*:*:*:*:*", "versionEndIncluding": "3.10"}]}]}]
    rows = [_row("Moxa", f"NPort {m} Series", {"version": "1.0", "lessThanOrEqual": end, "status": "affected"}) for m, end in (("5100", "3.10"), ("5400", "3.14"))]
    assert _says("moxa", "3.14", *rows, configs=configs)[:2] == ("possible", "unparsed_data")
    assert _says("moxa", "3.15", *rows, configs=configs)[0] == "not_affected" and _says("moxa", "3.9", *rows, configs=configs)[0] == "affected"


def test_a_range_that_ends_before_its_own_fix():
    """Rancher CVE-2026-44945: "2.14.0 < 2.14.2", unaffected from 2.14.4 on – 2.14.3 was "fixed"."""
    row = _row("SUSE", "Rancher", {"version": "2.14.0", "lessThan": "2.14.2", "status": "affected", "changes": [{"at": "2.14.4", "status": "unaffected"}]})
    assert _says("rancher", "2.14.1", row)[0] == "affected" and _says("rancher", "2.14.3", row) == ("possible", "unparsed_data", "2.14.4")
    assert _says("rancher", "2.14.4", row)[0] == "not_affected"
    # … two fixes of two branches are not that
    two = _row("Juniper Networks", "Junos OS", {"version": "21.2", "lessThan": "21.2R2-S2", "status": "affected", "changes": [{"at": "21.2R3", "status": "unaffected"}]})
    assert _says("junos", "21.2R2-S2", two)[0] == "not_affected"
    app = _row("Palo Alto Networks", "GlobalProtect App", {"version": "6.3.0", "lessThan": "6.3.2-566", "status": "affected", "changes": [{"at": "6.3.3-h1", "status": "unaffected"}, {"at": "6.3.2-566", "status": "unaffected"}]})
    assert _says("pangp", "6.3.3", app)[0] == "not_affected"


@pytest.mark.parametrize(
    ("key", "who", "name", "listed", "installed"),
    [
        ("keycloak", "Red Hat", "keycloak", "3.4.3.Final, 4.0.0.Beta2, 4.3.0.Final", "4.3.0.Final"),
        ("wildfly", "Red Hat", "wildfly", "7.2.0.GA, 7.2.3.GA, 7.2.5.CR2", "7.2.3.GA"),
        ("huawei-usg", "n/a", "USG9500", "V500R001C60SPC500,V500R005C00SPC100,V500R005C00SPC200", "V500R005C00SPC100"),
    ],
)
def test_every_release_of_a_list_counts(key, who, name, listed, installed):
    assert _says(key, installed, _row(who, name, _one(listed)))[:2] == ("affected", "in_list")


def test_the_first_affected_release_is_not_the_only_one():
    """ControlLogix CVE-2024-6207: Rockwell names "V28.011", CISA 28.011 – < 33.017."""
    cisa = {"vendor": "rockwellautomation", "product": "controllogix_5580_firmware", "defaultStatus": "unknown", "cpes": ["cpe:2.3:o:rockwellautomation:controllogix_5580_firmware:28.011:*:*:*:*:*:*:*"], "versions": [{"version": "28.011", "lessThan": "33.017", "status": "affected"}]}
    row = _row("Rockwell Automation", "ControlLogix® 5580", _one("V28.011"))
    for source in ("nvd", "cvelist"):
        assert _says("rockwell-controllogix", "33.010", row, source=source, adp=(cisa,))[:2] == ("possible", "cisa_affected")
        assert _says("rockwell-controllogix", "33.017", row, source=source, adp=(cisa,))[0] == "not_affected"
    # … also next to the NVD's analysis, whose 34.011 is the first affected release of that line, CISA's is 34.0
    cisa["versions"].append({"version": "34.0", "lessThan": "34.014", "status": "affected"})
    configs = _nvd("o:rockwellautomation:controllogix_5580_firmware", ("28.011", "33.017"), ("34.011", "34.014"))
    assert _says("rockwell-controllogix", "34.10", row, adp=(cisa,), configs=configs)[:2] == ("possible", "cisa_affected")
    assert [_says("rockwell-controllogix", v, row, adp=(cisa,), configs=configs)[0] for v in ("33.010", "33.017", "34.014")] == ["affected", "not_affected", "not_affected"]


def test_a_cisa_row_for_several_products():
    """ControlLogix CVE-2024-6077: CISA's row is called "compactlogix_5480_firmware", its CPEs name the ControlLogix as well."""
    cpes = [f"cpe:2.3:o:rockwellautomation:{n}_firmware:*:*:*:*:*:*:*:*" for n in ("controllogix_5580", "compactlogix_5480")]
    cisa = {"vendor": "rockwellautomation", "product": "compactlogix_5480_firmware", "defaultStatus": "unaffected", "cpes": cpes, "versions": [{"version": a, "lessThan": b, "status": "affected"} for a, b in (("32 .011", "33.017"), ("34.0", "34.014"))]}
    row = _row("Rockwell Automation", "ControlLogix® 5580", _one("v.32.011"))
    got = [_says("rockwell-controllogix", v, row, adp=(cisa,), source="cvelist")[:2] for v in ("32.011", "33.011", "33.017", "34.011", "34.014")]
    assert [s for s, _ in got] == ["affected", "possible", "not_affected", "possible", "not_affected"]
    assert got[3][1] == "cisa_affected"
    other = {**cisa, "cpes": cpes[1:]}
    assert _says("rockwell-controllogix", "34.011", row, adp=(other,), source="cvelist")[0] == "not_affected"


def test_the_vendors_ranges_in_words_are_no_first_releases():
    """Confluence CVE-2024-21686: "7.19.0 to 7.19.21" – CISA's one range over all lines begins with one of them."""
    cisa = {"vendor": "atlassian", "product": "confluence_data_center", "defaultStatus": "unknown", "versions": [{"version": "7.13.0", "lessThan": "8.9.1", "status": "affected"}]}
    row = _row("Atlassian", "Confluence Data Center", _one("7.13.0"), _one("7.19.0 to 7.19.21"), {"version": "7.19.22 to 7.19.25", "status": "unaffected"})
    assert _says("confluence", "7.19.22", row, adp=(cisa,), source="cvelist")[0] == "not_affected"


def test_a_row_that_names_the_main_line_in_words():
    """OpenShift CVE-2019-19355: "Openshift 4", and nothing else in the record: 4.22 was "newer than listed"."""
    for text in ("Openshift 4", "4", "Version 4"):
        assert _says("red-hat-openshift", "4.22.18", _row("Red Hat", "openshift", _one(text)))[:2] == ("possible", "short_version"), text
        assert _says("red-hat-openshift", "5.1.0", _row("Red Hat", "openshift", _one(text)))[0] == "not_affected", text
    assert _says("red-hat-openshift", "4.22.18", _row("Red Hat", "openshift", _one("Openshift 4"), ("4.2.0", "4.2.27")))[0] == "not_affected"  # an end is named


def test_wagos_version_without_its_firmware_index():
    """PFC200 is counted by its index (FW27 is 4.5.10). CVE-2024-1490 "≤ 4.5.10", CVE-2025-0101 "< 04.07.01": 27 was above
    it, "not affected". "(70)" and "(80)" behind a version name a variant of the firmware, no index."""
    def said(end: str, kind: str, *versions: str) -> list:
        return [_says("wago-pfc", v, _row("WAGO", "PFC200 G2 750-821x-xxx-xxx", {"version": "0.0.0", kind: end, "status": "affected"}))[0] for v in versions]

    assert said("4.5.10", "lessThanOrEqual", "FW27", "04.06.03(28)") == ["possible", "possible"]
    assert said("4.5.10 (FW27)", "lessThanOrEqual", "FW27", "04.06.03(28)") == ["affected", "not_affected"]
    assert said("3.10.11 (FW22 Patch 2)", "lessThan", "FW22", "FW23") == ["affected", "not_affected"]
    assert said("04.07.01 (70)", "lessThan", "FW28", "FW29", "04.04.03(70)") == ["possible", "possible", "possible"]


# ---------------------------------------------------------------- one product, many models


def _nvd(cpe: str, *ranges: tuple) -> list:
    """The NVD's ranges (start, end) of one CPE; an empty one: the CPE without any version."""
    keys = ("versionStartIncluding", "versionEndExcluding")
    return [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": f"cpe:2.3:{cpe}:*:*:*:*:*:*:*:*", **{k: t for k, t in zip(keys, r, strict=False) if t}} for r in ranges]}]}]


S7 = "SIMATIC S7-1500 CPU 15{}-1 PN (6ES7511-1AK0{}-0AB0)"


def test_the_fix_of_one_model_clears_no_other():
    """S7-1500 CVE-2023-28831: 60 CPUs are fixed in 2.9.7, 27 others in 3.0.3 – which one is installed nobody says."""
    rows = [_row("Siemens", S7.format(n, n), ("0", end), default="unknown") for n, end in enumerate(("V2.9.7", "V2.9.7", "V3.0.3"), 1)]
    for source in ("nvd", "cvelist"):
        got = {v: _says("siemens-s7-1500", v, *rows, source=source) for v in ("2.9.6", "2.9.7", "3.0.1", "3.0.3")}
        assert {v: g[0] for v, g in got.items()} == {"2.9.6": "possible", "2.9.7": "possible", "3.0.1": "possible", "3.0.3": "not_affected"}, source
        # the fix of the installed main line – not the one of another model, and none where two models of it need different ones
        assert [got[v][2] for v in ("2.9.6", "2.9.7", "3.0.1")] == ["V2.9.7", None, "V3.0.3"], source
    rows.append(_row("Siemens", S7.format(9, 9), ("0", "V3.1.2"), default="unknown"))
    assert _says("siemens-s7-1500", "3.0.1", *rows)[2] == "V3.0.3" and _says("siemens-s7-1500", "3.1.0", *rows)[2] == "V3.1.2"


def test_the_fix_of_another_scale():
    """The same CVE: the NVD writes the Software Controller's 21.9.7 at CPUs – 3.0.1 was told to go there."""
    cpu, soft = "o:siemens:simatic_s7-1500_cpu_1511-1_pn_firmware", "o:siemens:simatic_s7-1500_software_controller_firmware"
    rows = [_row("Siemens", S7.format(1, 1), ("0", "V3.0.3"), default="unknown")]
    assert _says("siemens-s7-1500", "3.0.1", *rows, configs=_nvd(cpu, ("", "21.9.7")) + _nvd(soft, ("", "2.9.7"))) == ("affected", "in_range", "V3.0.3")
    assert _says("siemens-s7-1500", "3.0.1", configs=_nvd(cpu, ("", "21.9.7")))[2] is None
    assert _says("siemens-s7-1500", "21.9.5", configs=_nvd(cpu, ("", "21.9.7")))[2] == "21.9.7"


@pytest.mark.parametrize(
    ("cisa", "configs", "want"),
    [
        ((), _nvd("o:siemens:scalance_m-800_firmware", ("", "6.4")), "not_affected"),
        ((), _nvd("o:siemens:scalance_m-800_firmware", ("", "6.4")) + _nvd("o:siemens:scalance_w700_firmware", ()), "possible"),  # SCALANCE CVE-2020-28400
        ((), _nvd("o:siemens:scalance_m-800_firmware", ("", "6.4")) + _nvd("o:siemens:scalance_s615_firmware", ("", "6.6")), "affected"),
        (({"vendor": "siemens", "product": "scalance_w700_firmware", "defaultStatus": "unknown", "versions": [{"version": "0", "lessThan": "7.0", "status": "affected"}]},), [], "possible"),
    ],
)
def test_every_source_has_to_clear_every_model(cisa, configs, want):
    """The vendor's rows clear 6.4 – one model CISA calls affected or the NVD does not limit leaves it open."""
    row = _row("Siemens", "SCALANCE M876-3 (6GK5876-3AA02-2BA2)", ("0", "V6.4"), default="unknown")
    for source in ("nvd", *(() if configs else ("cvelist",))):
        assert _says("siemens-scalance", "6.4", row, adp=cisa, configs=configs, source=source)[0] == want, source


def test_what_says_nothing_about_a_version_leaves_nothing_open():
    """Cisco's "N/A" for Meraki MX (CVE-2024-20498), the NVD's CPE "-" of the Software Controller (CVE-2021-44694), Siemens'
    ">= V2.5 and < V2.8" (CVE-2019-19281) – which is read as the range it is."""
    mx = [c for k in ("mx64", "mx450") for c in _nvd(f"o:cisco:meraki_{k}_firmware", ("16.2", "18.211.2"))]
    assert _says("cisco-meraki", "18.211.2", _row("Cisco", "Cisco Meraki MX Firmware", _one("N/A")), configs=mx)[0] == "not_affected"
    dash = [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:o:siemens:simatic_s7-1500_software_controller_firmware:-:*:*:*:*:*:*:*"}]}]}]
    cpu = _nvd("o:siemens:simatic_s7-1500_cpu_1511-1_pn_firmware", ("", "3.0.1"))
    assert _says("siemens-s7-1500", "3.0.1", _row("Siemens", S7.format(1, 1), ("0", "V3.0.1"), default="unknown"), configs=cpu + dash)[0] == "not_affected"
    row = _row("Siemens", "SIMATIC S7-1500 CPU family", _one("All versions >= V2.5 and < V2.8"))
    assert [_says("siemens-s7-1500", v, row)[0] for v in ("2.6", "2.8", "2.9")] == ["affected", "not_affected", "not_affected"]


def test_each_model_in_the_vendors_own_advisory():
    """The CSAF document of CVE-2023-28831: an entry a model."""
    def entry(name: str, fix: str) -> dict:
        return {"name": name, "vendor": "Siemens", "affected": [{"to": fix, "incl": False}], "fixed": [], "not_affected": []}

    data = {"products": [entry(S7.format(1, 1), "2.9.7"), entry(S7.format(2, 2), "3.0.3"), entry("SIMATIC S7-1500 Software Controller V2", "21.9.7")]}
    got = {v: evaluate(catalog.product("siemens-s7-1500"), "csaf", data, v) for v in ("2.9.6", "2.9.7", "3.0.1")}
    assert {v: (g.status, g.fixed) for v, g in got.items()} == {"2.9.6": ("possible", "2.9.7"), "2.9.7": ("possible", None), "3.0.1": ("possible", "3.0.3")}


# ---------------------------------------------------------------- a product followed later


async def test_stored_records_are_found_for_a_product_followed_later(admin_client):
    """relink() reads only what its query on the JSON finds: the names of every way above."""
    recs = {
        "red-hat-openshift": _rec(_row("Red Hat", "Red Hat OpenShift Container Platform 4.18", *PACKAGES)),
        "moxa": _rec(_row("Moxa", "NPort 6150 Series")),
        "red-hat-ansible-automation-platform": _rec(_row("example", "banks"), adp=({"vendor": "Red Hat", "product": "Red Hat Ansible Automation Platform 2", "defaultStatus": "affected"},)),
        "siemens-tia-portal": _rec(_row("Siemens", "Totally Integrated Automation Portal (TIA Portal) V19", ("0", "V19 Update 4"))),
    }
    async with db.session() as s:
        for n, (key, r) in enumerate(recs.items()):
            s.add(VendorAdvisory(id=f"nvd:CVE-2026-7{n}", source="nvd", ident=f"CVE-2026-7{n}", title=key, cves=[f"CVE-2026-7{n}"], url="https://nvd.nist.gov/", data=r["data"]))
        await s.commit()
        for n, key in enumerate(recs):
            found = list(await s.scalars(select(VendorAdvisory.id).where(vendor._relink_candidates(catalog.product(key)))))
            assert f"nvd:CVE-2026-7{n}" in found, key


# ---------------------------------------------------------------- the release line in the product's name, for every vendor


def _cf(*ends: str) -> list[dict]:
    return [_row("Adobe", f"ColdFusion {y}", ("0", ""), default="unaffected") | {"versions": [{"version": "0", "lessThanOrEqual": e, "status": "affected"}, {"version": f, "status": "unaffected"}]} for y, e, f in zip((2025, 2023), ends[::2], ends[1::2], strict=True)]


@pytest.mark.parametrize(
    ("version", "want"),
    [
        ("2025.0.1", "affected"),
        ("2025 Update 10", "affected"),
        ("2025,0,14,332029", "affected"),
        ("2025.0.15", "not_affected"),
        ("2023.0.26", "affected"),
        ("2023 Update 27", "not_affected"),
        ("2021.0.23", "possible"),  # out of support: by its numbers the row of 2023 begins before it, by its name it does not
    ],
)
def test_updates_counted_within_the_line_of_the_name(version, want):
    assert _says("coldfusion", version, *_cf("14", "15", "26", "27"))[0] == want  # CVE-2026-141487
    assert _says("coldfusion", version, *_cf("2025.0.14", "2025.0.15", "2023.0.26", "2023.0.27"))[0] == want


def test_the_nvds_updates_of_coldfusion():
    listed = [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": f"cpe:2.3:a:adobe:coldfusion:{v}:*:*:*:*:*:*"} for v in ("2025:-", "2025:update1", "2025:update2", "2023:update9")]}]}]
    assert [_says("coldfusion", v, configs=listed)[0] for v in ("2025.0.2", "2025 Update 2", "2025.0.3.331000", "2023.0.9")] == ["affected", "affected", "not_affected", "affected"]
    # the vendor's word about exactly this version against the NVD's list (CVE-2026-105899)
    assert _says("coldfusion", "2025.0.2", *_cf("2025.0.1", "2025.0.2", "2023.0.9", "2023.0.10"), configs=listed)[:2] == ("possible", "vendor_unaffected")


@pytest.mark.parametrize("end", ["2021.22", "CF2021U22", "2021u22", "2021.0_update22", "2021.0.22"])
def test_the_ways_adobe_writes_an_update(end):
    """… in a row without a line in its name: 2021.0.23 lies above "≤ 2021.22" (CVE-2025-61808)."""
    row = _row("Adobe", "ColdFusion") | {"versions": [{"version": "0", "lessThanOrEqual": end, "status": "affected"}]}
    assert [_says("coldfusion", v, row)[0] for v in ("2021.0.22", "2021 Update 22", "2021.22", "v2021.22", "2021.0.23")] == ["affected"] * 4 + ["not_affected"]


def test_the_version_as_the_product_shows_it():
    """The build stays in what is kept – endoflife.date names the newest with it – and is left out of the comparison."""
    cf, acronis = catalog.product("coldfusion"), catalog.product("acronis-cyber-protect")
    assert [version_input.effective(cf, v) for v in ("2025 Update 14", "2025,0,14,332029", "2025.0.14.332029", "2025")] == ["2025.0.14", "2025.0.14.332029", "2025.0.14.332029", "2025"]
    assert version_input.effective(acronis, "16 (build 39938)") == "16.0.39938"


def test_a_patch_of_the_release_in_the_name():
    row = _row("Microsoft", "Azure DevOps Server 2025", ("1.0.0.0", "Patch 9"))  # CVE-2026-109467
    assert _says("azure-devops-server", "2025 Patch 8", row) == ("affected", "in_range", "2025 Patch 9")
    assert _says("azure-devops-server", "2025 Patch 9", row)[0] == "not_affected"
    assert {_says("azure-devops-server", v, row)[0] for v in ("2022.2 Patch 5", "20.256.1")} == {"possible"}
    assert _says("azure-devops-server", "2025 Patch 8", _row("Microsoft", "Azure DevOps Server", ("1.0.0", "Patch 8")))[0] == "possible"  # of which release, nobody says


def test_the_default_of_a_row_is_about_its_own_line():
    rows = [_row("IGEL", "IGEL OS 12", ("12.0.0", "12.7.6"), default="affected"), _row("IGEL", "IGEL OS 11", ("11.0.0", "11.11.150"), default="affected")]
    assert _says("igel-os", "11.11.149", *rows) == ("affected", "in_range", "11.11.150")  # CVE-2026-82017
    assert _says("igel-os", "11.11.150", *rows)[0] == "not_affected"
    assert _says("igel-os", "10.06.200", *rows)[0] == "affected"  # a line nobody names: the default


def test_builds_of_several_products_under_one_name():
    rows = [_row("Acronis", f"Acronis Cyber Protect {n}", ("unspecified", b)) for n, b in (("Cloud Agent", "39870"), ("16", "39938"), ("15", "41800"))]
    assert _says("acronis-cyber-protect", "16 (build 39900)", *rows) == ("affected", "in_range", "16.0.39938")  # CVE-2025-30410
    assert {_says("acronis-cyber-protect", v, *rows)[0] for v in ("39938", "16 (build 39938)", "15 Update 1")} == {"possible"}


def test_a_placeholder_begins_with_the_line():
    rows = [_row("Microsoft", "PowerShell 7.6", ("7.6.0", "7.6.11")), _row("Microsoft", "PowerShell 7.7", ("1.0.0", "7.7.1"))]
    assert _says("powershell", "7.6.11", *rows)[0] == "not_affected"  # CVE-2026-142658
    assert _says("powershell", "7.7.0", *rows) == ("affected", "in_range", "7.7.1")


def test_a_model_number_is_no_release_line():
    assert _says("dell-idrac", "5.10.00.00", _row("Dell", "Integrated Dell Remote Access Controller 9", ("unspecified", "5.10.10.00")))[0] == "affected"
    assert _says("dell-powerstore", "5.0.0.0", _row("Dell", "PowerStore 1500", ("0", "5.1.0.0-2798105 or later")))[0] == "affected"


def test_a_range_in_one_field_without_an_operator_before_it():
    row = _row("eWON", "eWON", _one("12.2 <= 13.0"))  # CVE-2019-25470
    assert [_says("ewon", v, row)[0] for v in ("12.3", "13.0", "14.0")] == ["affected", "affected", "not_affected"]


# ---------------------------------------------------------------- numbers of something else


@pytest.mark.parametrize(
    ("key", "version", "row"),
    [
        ("openstack", "2025.1", _row("OpenStack", "Neutron", ("14.0.0", "26.0.6"), ("27.0.0", "27.0.4"), ("28.0.0", "28.0.2"))),  # CVE-2026-55707
        ("openldap", "2.6.10", _row("OpenLDAP Foundation", "OpenLDAP", ("0.9.14", "0.9.34"))),  # LMDB, CVE-2026-22185
        ("rancher", "2.13.1", _row("SUSE", "Rancher", ("0.16.0", "0.16.3"), ("0", "0.12"))),  # Fleet, CVE-2026-104615
        ("rapid7-insight-agent", "4.0.14.12", _row("Rapid7", "Insight Agent", ("0", "0.0.245.0"))),  # assessment content, CVE-2026-14172
        ("linuxmint", "22.2", _row("linuxmint", "linuxmint", _one(">= 5.4.8, < 5.5.4.3"), _one(">= 6.1.0, < 6.1.5.1"))),  # its Update Manager, CVE-2026-59159
        ("teams", "25060.205.3499.6849", _row("Microsoft", "Microsoft Teams", ("2.0.0", "1416/1.0.0.2026202302"))),  # the app, CVE-2026-122783
        ("azure-local", "10.0.25398.1611", _row("Microsoft", "Azure Local", ("1.0.0", "1.2610.2.3134"))),  # CVE-2026-105734
        ("rockwell-controllogix", "35.013", _row("Rockwell Automation", "ControlLogix® 5580", _one("Boot firmware versions before 1.072"))),  # CVE-2025-11698
    ],
)
def test_far_from_every_number_of_the_record_is_not_cleared(key, version, row):
    assert _says(key, version, row)[:2] == ("possible", "other_scale")


@pytest.mark.parametrize(
    ("key", "version", "who", "name", "end"),
    [
        ("macos", "27.1", "Apple", "macOS", "15.7"),  # endoflife.date knows both
        ("discourse", "2026.8.1", "discourse", "discourse", "3.5.1"),
        ("firefox", "159.0", "Mozilla", "Firefox", "78.0.2"),  # older than the lines it lists, but next to them
        ("nagios-xi", "2024R1.3", "Nagios", "XI", "5.9.3"),  # numbers_before
        ("gitea", "28.1.0", "Gitea", "Gitea", "1.27.4"),
        ("grafana", "13.2.5", "Grafana", "Grafana", "11.6.2"),
        ("fortios", "7.6.4", "Fortinet", "FortiOS", "7.4.9"),
    ],
)
def test_a_newer_version_of_the_same_numbers_stays_cleared(key, version, who, name, end):
    assert _says(key, version, _row(who, name, ("0", end)))[0] == "not_affected"


def test_the_nvds_analysis_is_about_the_product_itself():
    # Chrome 91 for a 159 the NVD has looked at: only a year against numbers that are none stays open
    assert _says("openstack", "2025.1", configs=_nvd("a:openstack:neutron", (None, "26.0.3")))[:2] == ("possible", "other_scale")
    assert _says("bitcoin-core", "30.0", configs=_nvd("a:bitcoin:bitcoin_core", (None, "0.20.0")))[0] == "not_affected"


def test_the_fix_of_a_line_of_two_part_versions():
    row = _row("VMware", "SALT", ("3006.0", "3006.31"), ("3007.0", "3007.18"), ("3008.0", "3008.6"), default="")  # CVE-2026-59384
    assert [_says("salt", v, row)[0] for v in ("3006.30", "3006.31", "3007.17", "3007.18", "3005.2")] == ["affected", "not_affected", "affected", "not_affected", "possible"]


def test_hpes_range_from_zero():
    row = _row("Hewlett Packard Enterprise (HPE)", "Instant ON", default="affected") | {"versions": [{"version": "0.0.0.0", "lessThanOrEqual": "3.4.1.0", "status": "affected"}]}
    assert [_says("aruba-instant-on", v, row)[0] for v in ("3.1.0.0", "3.4.1.0", "3.5.0.0")] == ["affected", "affected", "possible"]  # CVE-2026-76738


def test_the_last_affected_release_and_the_fix_say_nothing_about_older_ones():
    row = _row("Broadcom", "Symantec Endpoint Protection Windows Client", _one("14.3.12154.10000"), {"version": "14.3.12167.10000", "status": "unaffected"})  # CVE-2025-13918
    said = {v: _says("symantec-endpoint", v, row)[0] for v in ("14.3.11213.9000", "14.3.12154.9999", "14.3.12154.10000", "14.3.12167.10000")}
    assert said == {"14.3.11213.9000": "possible", "14.3.12154.9999": "possible", "14.3.12154.10000": "affected", "14.3.12167.10000": "not_affected"}


def test_a_main_version_alone_where_nobody_says_how_long_one_is():
    row = _row("Mitel", "OpenScape 4000", ("V11 R0.22", "V11 R2.14"))  # CVE-2026-137721
    assert _says("unify-openscape", "V11", row) == ("possible", "short_version", "V11 R2.14")
    assert _says("unify-openscape", "V11 R2.14", row)[0] == "not_affected"
