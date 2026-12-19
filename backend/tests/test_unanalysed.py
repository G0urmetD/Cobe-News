"""Records the NVD has not analysed (no CPE) reach a product by the names in their rows alone – and vendors write them in
other ways than the catalogue: a short form in brackets, models and release lines in the name, the form it is delivered
in, "Red Hat" where the CPE says "redhat" (0.1.62). What is new then: the verdicts of rows that name no release of the
product. Real records: tests/reference/cases/unanalysed.yaml."""

import pytest
from sqlalchemy import select

from app import db, vendor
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
