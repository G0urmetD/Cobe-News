"""Reference set: real CVE records of important products with what the VENDOR says – installed version → affected, not
affected, and the fix. The expectation never comes from our own output: it is taken from the vendor's page (`source`,
basis: vendor) or, where that page cannot be read without a browser, from the CVE record of the vendor as its CNA
(basis: record). Offline, part of the normal tests – a release with a CVE silently missing or wrongly "not affected" for
one of these does not get built.

A new case needs no code (docs/BETRIEB.md, "Referenzsatz"):
- tests/reference/cases/<any>.yaml: cve, products (catalogue keys), source (URL), basis, why, versions;
- tests/reference/records/<CVE>.json as cve.org has it (cvelistV5) and/or nvd_<CVE>.json as the NVD's API answers it
  (cveId=…), pan_<CVE>.json for Palo Alto's own advisory (its list with the one entry) – as downloaded, or fetched and
  cut to the product by `python tests/reference/add.py CVE-… product`.

A version's expectation is "affected" or "not affected" – the truth. Where the data leaves it open and Vendor News says
"möglicherweise betroffen", the case says so with its reason: {is: affected, shown: possibly, why: …}. The records
themselves are wrong now and then: {is: not affected, shown: affected, why: …} is a false alarm we know of – the opposite
(affected, shown as not affected) is never accepted. `early`: why a fixed version may read "affected" as long as only one
of the records is there. `fix`: the fixed version shown.

Checked is the whole way – from the raw record through the parser and the linking (the catalogue's CPEs and CNA names) to
the verdict of the finding – and, besides the finding of all records together, the days before: first there is only
cvelistV5, then the NVD's record without its analysis next to it, and each record alone. At least one record of every
stage has to reach the product, and no stage may say the opposite of the truth.
"""

import functools
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from app import cvelist, vendor
from app import vendor_catalog as catalog
from app import vendor_sources as src

HERE = Path(__file__).parent / "reference"
STATUS = {"affected": "affected", "not affected": "not_affected", "possibly": "possible"}
CASES = [c | {"file": f.name} for f in sorted((HERE / "cases").glob("*.yaml")) for c in yaml.safe_load(f.read_text())]
PARAMS = [pytest.param(c, p, id=f"{p}-{c['cve']}") for c in CASES for p in c["products"]]


@functools.cache
def index() -> vendor.Index:
    return vendor.build_index()


@functools.cache
def records(cve: str) -> tuple[dict, ...]:
    """The stored advisories of a CVE's records, as the round would store them."""
    out = []
    if (f := HERE / "records" / f"pan_{cve}.json").exists():
        out += src.parse_pan(f.read_bytes())
    if (f := HERE / "records" / f"nvd_{cve}.json").exists():
        out += src.parse_nvd(f.read_bytes())[1]
    if (f := HERE / "records" / f"{cve}.json").exists():
        out.append(cvelist.parse_one(f.read_bytes()))
    assert out and all(isinstance(a, dict) for a in out), f"tests/reference/records: no readable record of {cve}"
    return tuple(out)


def stages(cve: str) -> dict[str, list[dict]]:
    """What Vendor News has of the CVE over time: each record alone, the NVD's before its analysis, all together."""
    recs = list(records(cve))
    out = {"all records": recs}
    for a in recs:
        if len(recs) > 1 and not (a["source"] == "nvd" and not a["data"]["configs"]):
            out[f"{a['source']} alone"] = [a]
    if any(a["source"] == "nvd" and a["data"]["configs"] for a in recs) and len(recs) > 1:
        out["nvd before its analysis"] = [a | {"data": a["data"] | {"configs": []}} if a["source"] == "nvd" else a for a in recs]
    return out


def verdict(product: dict, recs: list[dict], version: str):  # noqa: ANN201
    (group,) = vendor.groups_of([SimpleNamespace(**a) for a in recs])
    return vendor.holding_fix(vendor.group_verdict(product, group, version), lambda fixed: vendor.group_verdict(product, group, fixed), version)


@pytest.mark.parametrize(("case", "key"), PARAMS)
def test_the_vendor_is_right(case, key):
    product = catalog.product(key)
    assert product is not None, f"{key}: not in the catalogue"
    wrong = []
    for stage, recs in stages(case["cve"]).items():
        linked = [a for a in recs if key in vendor.link(a, index())]
        if not linked:
            if stage not in (case.get("not_linked") or {}):
                wrong.append(f"{stage}: the record is not linked to {key} – the CVE would be missing")
            continue
        for installed, want in case["versions"].items():
            want = want if isinstance(want, dict) else {"is": want}
            truth, shown = STATUS[want["is"]], STATUS[want.get("shown", want["is"])]
            ok, text, *_ = vendor.validate_version(product, str(installed))
            assert ok, f"{key}: {installed} cannot be entered"
            got = verdict(product, linked, text)
            status = got.status if got is not None else "not_affected"
            if stage == "all records":
                if status != shown:
                    wrong.append(f"{installed}: {shown} expected, shown as {status} ({got and got.reason})")
            elif {status, truth} == {"affected", "not_affected"} and not (truth == "not_affected" and ("early" in want or shown == status)):
                wrong.append(f"{stage}: {installed} is {want['is']}, shown as {status} ({got and got.reason})")
            if stage == "all records" and "fix" in want and got.fixed != str(want["fix"]):
                wrong.append(f"{installed}: fixed by {want['fix']}, shown: {got.fixed}")
    assert not wrong, f"{case['cve']} ({case['source']}; {case['why']}):\n  " + "\n  ".join(wrong)


def test_every_case_says_where_it_comes_from():
    """Source, basis and a reason on every case; "possibly" only with its reason; every record used."""
    for c in CASES:
        assert c["source"].startswith("https://") and c["basis"] in ("vendor", "record") and c["why"] and c["versions"], c["cve"]
        for v, want in c["versions"].items():
            assert isinstance(v, str), f"{c['file']}, {c['cve']}: quote the version {v}"
            if isinstance(want, dict):
                assert {"is"} <= set(want) <= {"is", "shown", "why", "early", "fix"} and ("shown" in want) == ("why" in want), (c["cve"], v)
                assert not (want["is"] == "affected" and want.get("shown") == "not affected"), f"{c['cve']}, {v}: never accepted"
    used = {c["cve"] for c in CASES}
    assert {f.stem.partition("_")[2] or f.stem for f in (HERE / "records").glob("*.json")} == used
