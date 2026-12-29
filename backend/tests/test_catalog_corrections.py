"""CVE records the vendor never corrected (app/catalog/corrections.yaml): its own page decides – in Vendor News and in a
story's details, for every record stored of the CVE; every entry is a case of the reference set as well."""

import json
from pathlib import Path
from types import SimpleNamespace

import yaml

from app import catalog_corrections, cvelist, story_details, vendor
from app import vendor_catalog as catalog
from app import vendor_sources as src

HERE = Path(__file__).parent / "reference"
CVE = "CVE-2024-38812"


def _records() -> list[dict]:
    return [*src.parse_nvd((HERE / "records" / f"nvd_{CVE}.json").read_bytes())[1], cvelist.parse_one((HERE / "records" / f"{CVE}.json").read_bytes())]


def test_entries_name_products_and_have_a_reference_case():
    cases = {(c["cve"], p) for f in (HERE / "cases").glob("*.yaml") for c in yaml.safe_load(f.read_text()) for p in c["products"]}
    for c in catalog_corrections.entries():
        for key in c.products:
            p = catalog.product(key)
            assert p is not None and (c.cve, key) in cases, (c.cve, key)
            for line in c.affected:  # readable by the matcher, and in order: the start affected, the fix not
                data = catalog_corrections.of(p, c.cve)
                assert vendor.evaluate(p, "cvelist", data, line.start).status in ("affected", "possible"), line
                assert vendor.evaluate(p, "cvelist", data, line.before).status == "not_affected", line


def test_the_first_patch_is_neither_safe_nor_recommended():
    p = catalog.product("vcenter")
    recs = _records()
    for some in (recs, recs[:1], recs[1:]):
        (g,) = vendor.groups_of([SimpleNamespace(**a) for a in some])
        got = {v: vendor.group_verdict(p, g, v) for v in ("8.0 U3", "8.0 U3b", "8.0 U3d", "8.0 U2e")}
        assert {v: (x.status, x.fixed) for v, x in got.items()} == {
            "8.0 U3": ("affected", "8.0 U3d"),
            "8.0 U3b": ("affected", "8.0 U3d"),
            "8.0 U3d": ("not_affected", None),
            "8.0 U2e": ("not_affected", None),
        }


def test_other_cves_and_products_keep_their_records():
    p = catalog.product("vcenter")
    assert catalog_corrections.of(p, "CVE-2024-37079") is None and catalog_corrections.of(p, None) is None
    assert catalog_corrections.of(catalog.product("esxi"), CVE) is None


def test_a_storys_details_say_the_same():
    p = catalog.product("vcenter")
    recs = _records()
    v = SimpleNamespace(id=None, version="8.0 U3b", label="")
    new = {"cves": [CVE, "CVE-2024-38813"], "match": [{"source": a["source"], "cve": CVE, "data": a["data"]} for a in recs]}
    old = {"cves": [CVE], "match": [{"source": a["source"], "data": a["data"]} for a in recs]}  # stored before 0.1.62
    for details in (new, old):
        (hit,) = story_details.matches(json.loads(json.dumps(details)), [(p, [v])])
        assert (hit["versions"][0]["status"], hit["versions"][0]["fixed"]) == ("affected", "8.0 U3d")
