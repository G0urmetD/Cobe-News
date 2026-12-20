"""The catalogue against the NVD's data feeds (python -m app.catalog_nvd) – with a tiny NVD of its own."""

import gzip
import hashlib
import io
import json
import tarfile
from datetime import UTC, date, datetime

import pytest

from app import catalog_nvd, catalog_oracle, vendor_catalog
from app.catalog_nvd import Facts, Finding, add_cves, add_dictionary, check, check_gaps, check_kev, split

TODAY = date(2026, 12, 18)


def _cve(n: int, *cpes: str, names: tuple = (), published: str = "2026-11-01", status: str = "Analyzed") -> dict:
    match = [{"vulnerable": True, "criteria": f"cpe:2.3:{c}:1.0:*:*:*:*:*:*:*"} for c in cpes]
    return {"cve": {
        "id": f"CVE-2026-{n}", "published": published, "vulnStatus": status,
        "configurations": [{"nodes": [{"cpeMatch": match}]}] if cpes else [],
        "affected": [{"source": "cna@example.com", "affectedData": [{"vendor": v, "product": p} for v, p in names]}],
    }}  # fmt: skip


def _entry(cpe: str, by: str | None = None) -> dict:
    return {"cpe": {"cpeName": f"cpe:2.3:{cpe}:1.0:*:*:*:*:*:*:*", "deprecated": by is not None, "deprecatedBy": [{"cpeName": f"cpe:2.3:{by}:1.0:*:*:*:*:*:*:*"}] if by else []}}


def _facts(cves: list[dict], entries: list[dict] = ()) -> Facts:
    f = Facts()
    add_cves(f, {"vulnerabilities": cves}, "2025-06-01")
    add_dictionary(f, {"products": list(entries)})
    return f


def _p(**kw) -> dict:
    return {"key": "shield", "label": "Acme Shield", "vendor": "Acme", "scheme": "generic", **kw}


def _found(product: dict | list, facts: Facts) -> set[tuple[str, str]]:
    return {(f.check, f.value) for f in check(product if isinstance(product, list) else [product], facts)}


OWN = [_cve(n, "a:acme:shield", names=(("Acme", "Shield"),)) for n in (1, 2)]


def test_a_product_in_order_says_nothing():
    assert _found(_p(cpes=["a:acme:shield"]), _facts(OWN, [_entry("a:acme:shield")])) == set()


def test_an_unknown_name():
    assert _found(_p(cpes=["a:acme:shield", "a:acme:sheild"]), _facts(OWN)) == {("unknown", "a:acme:sheild")}


def test_a_name_the_dictionary_knows_is_not_unknown_but_without_cves():
    assert _found(_p(cpes=["a:acme:shield"]), _facts([], [_entry("a:acme:shield")])) == {("none", "*")}


def test_a_deprecated_name_whose_successor_is_missing():
    facts = _facts([_cve(1, "o:acme:shield_os")], [_entry("a:acme:shield", "o:acme:shield_os")])
    assert ("deprecated", "o:acme:shield_os") in _found(_p(cpes=["a:acme:shield"]), facts)
    assert _found(_p(cpes=["a:acme:shield", "o:acme:shield_os"]), facts) == set()


def test_a_few_deprecated_entries_matter_only_when_their_successor_has_cves_of_its_own():
    entries = [_entry("a:acme:shield"), _entry("a:acme:shield", "a:acme:shield_2")]
    assert _found(_p(cpes=["a:acme:shield"]), _facts(OWN, entries)) == set()
    assert _found(_p(cpes=["a:acme:shield"]), _facts([*OWN, _cve(9, "a:acme:shield_2")], entries)) == {("deprecated", "a:acme:shield_2")}


def test_the_sibling_that_gets_the_cves():
    # Cisco ASA: the catalogue had the a: name, the CVEs stand under the o: name
    facts = _facts([*OWN, *(_cve(n, "o:acme:shield_software") for n in range(10, 17))])
    assert _found(_p(cpes=["a:acme:shield"]), facts) == {("sibling", "o:acme:shield_software")}
    # the same CVEs under both names, or a name another product has: nothing to do
    both = _facts([_cve(n, "a:acme:shield", "o:acme:shield_software") for n in range(10, 17)])
    assert _found(_p(cpes=["a:acme:shield"]), both) == set()
    assert _found([_p(cpes=["a:acme:shield"]), _p(key="other", label="Other", cpes=["o:acme:shield_software"])], facts) == set()


def test_old_cves_of_a_sibling_do_not_count():
    facts = _facts([*OWN, *(_cve(n, "o:acme:shield_software", published="2020-01-01") for n in range(10, 17))])
    assert _found(_p(cpes=["a:acme:shield"]), facts) == set()


def test_a_cna_name_that_is_not_linked():
    cves = [_cve(n, "a:acme:shield", names=(("Acme Networks, Inc.", "Acme Shield Adaptive Security"),)) for n in (1, 2, 3)]
    p = _p(cpes=["a:acme:shield"], cna=[["Acme", "Wall"]])
    assert _found(p, _facts(cves)) == {("name", "Acme Networks, Inc. / Acme Shield Adaptive Security")}
    assert _found({**p, "cna": [["Acme Networks, Inc.", "Acme Shield Adaptive Security"]]}, _facts(cves)) == set()
    assert _found({**p, "scheme": "distro"}, _facts(cves)) == set()  # judged by the distribution's data


def test_a_name_that_reads_differently_counts_where_the_record_is_about_nothing_else():
    # "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software" in the records of a:cisco:adaptive_…
    p = _p(cpes=["a:acme:shield"], cna=[["Acme", "Wall"]])
    names = (("Acme", "Guardian X"),)
    assert _found(p, _facts([_cve(n, "a:acme:shield", names=names) for n in (1, 2, 3)])) == {("name", "Acme / Guardian X")}
    assert _found(p, _facts([_cve(n, "a:acme:shield", "a:acme:guardian_x", names=names) for n in (1, 2, 3)])) == set()


def test_a_product_without_any_name():
    facts = _facts([_cve(n, "a:acme:shield") for n in (1, 2, 3)])
    assert _found(_p(), facts) == {("uncovered", "a:acme:shield")}
    assert _found(_p(scheme="cloud"), facts) == set()


def _kev(n: int, *cpes: str, names: tuple = (), published: str = "2026-11-01", text: str = "") -> dict:
    c = _cve(n, *cpes, names=names, published=published)
    c["cve"] |= {"cisaExploitAdd": "2026-11-02", "descriptions": [{"lang": "en", "value": text}]}
    return c


def _kev_found(products: list[dict], *cves: dict) -> list[tuple[str, str, str]]:
    return [(f.product, f.check, f.value) for f in check_kev(products, _facts(list(cves)))]


def test_an_exploited_cve_without_a_product():
    """CVE-2025-31324 (SAP NetWeaver Java): neither its CPE nor the name in SAP's record was in the catalogue."""
    ours = _p(cpes=["a:acme:shield"], cna=[["Acme", "Shield"]])
    lost = _kev(1, "a:acme:sword", names=(("Acme", "Sword"),))
    assert _kev_found([ours], lost) == [("kev", "kev", "a:acme:sword")]
    assert _kev_found([ours], _kev(2, names=(("Acme", "Sword (Blade)"),))) == [("kev", "kev", "Acme / Sword (Blade)")]  # before the NVD's analysis
    assert _kev_found([ours], _kev(3, "a:other:thing", names=(("Other", "Thing"),)), _cve(4, "a:acme:sword")) == []  # no vendor of ours; not exploited
    assert _kev_found([ours, _p(key="sword", label="Acme Sword", cpes=["a:acme:sword"], cna=[["Acme", "Sword"]])], lost) == []


def test_an_exploited_cve_linked_only_by_the_nvds_analysis():
    ours = _p(cpes=["a:acme:shield"], cna=[["Acme", "Shield"]])
    late = {"cpes": ("a:acme:shield",), "names": (("Acme", "Shield Web Server"),)}
    assert _kev_found([ours], _kev(1, *late["cpes"], names=late["names"])) == [("shield", "kev-name", "Acme / Shield Web Server")]
    assert _kev_found([ours], _kev(1, *late["cpes"], names=late["names"], published="2023-01-01")) == []  # old: analysed long ago


def test_an_exploited_cve_of_a_suite_is_found_by_its_description():
    suite = _p(cna=[["Acme", "Suite"]], suite="Acme Business Suite")
    text = "Vulnerability in the Acme Ledger product of Acme Business Suite (component: Ink)."
    assert _kev_found([suite], _kev(1, "a:acme:ledger", names=(("Acme", "Acme Ledger"),), text=text)) == []
    assert _kev_found([suite], _kev(1, "a:acme:ledger", names=(("Acme", "Acme Ledger"),), text="Vulnerability in Acme Ledger")) == [("kev", "kev", "Acme / Acme Ledger")]


def _gaps(monkeypatch, products: list[dict], *cves: dict) -> list[tuple[str, str, str]]:
    catalog_nvd._heads.cache_clear()
    catalog_nvd._whole.cache_clear()
    monkeypatch.setattr(catalog_nvd.catalog, "load", lambda: {"products": products})
    monkeypatch.setattr(catalog_nvd.vendor, "build_index", lambda: catalog_nvd.vendor.index_of(products))
    try:
        return [(f.product, f.value, f.text) for f in check_gaps(products, _facts(list(cves)))]
    finally:
        catalog_nvd._heads.cache_clear()
        catalog_nvd._whole.cache_clear()


def _unread(n: int, vendor: str, product: str, status: str = "affected", **kw) -> dict:
    """A record the NVD has not analysed, with a row that calls a version affected."""
    cve = _cve(1000 + n, names=((vendor, product),), status="Awaiting Analysis", **kw)
    cve["cve"]["sourceIdentifier"] = "cna@example.com"
    cve["cve"]["affected"][0]["affectedData"][0]["versions"] = [{"version": "1.0", "status": status}]
    return cve


def test_a_record_without_an_analysis_that_reaches_no_product(monkeypatch):
    """From the first record on, grouped by the name: "Shield Gateway" of "Acme AG" has the product's word."""
    ours = _p(cpes=["a:acme:shield"], cna=[["Acme", "Shield"]])
    found = _gaps(monkeypatch, [ours], _unread(1, "Acme AG", "Shield Gateway"), _unread(2, "Acme AG", "Shield Gateway"), _unread(3, "ACME", "The Shield"))
    assert [f[:2] for f in found] == [("shield", "Acme AG / Shield Gateway"), ("shield", "ACME / The Shield")]
    assert found[0][2] == "2 recent CVEs reach no product, e.g. CVE-2026-1002"


def test_what_is_no_gap(monkeypatch):
    ours = _p(cpes=["a:acme:shield"], cna=[["Acme", "Shield"]])
    assert _gaps(monkeypatch, [ours], _unread(1, "Acme", "Shield")) == []  # linked
    assert _gaps(monkeypatch, [ours], _unread(1, "Acme", "Sword"), _unread(2, "Other", "The Shield")) == []  # another product, another vendor
    assert _gaps(monkeypatch, [ours], _unread(1, "Acme AG", "Shield Gateway", published="2024-01-01")) == []  # old
    assert _gaps(monkeypatch, [ours], _unread(1, "Acme AG", "Shield Gateway", status="unaffected")) == []  # the row says: not this one
    analysed = _cve(1001, "a:acme:gateway", names=(("Acme AG", "Shield Gateway"),))
    assert _gaps(monkeypatch, [ours], analysed) == []  # the NVD names what it is about


@pytest.mark.parametrize("name", ["Terraform Provider for Shield", "Shield SDK for Java", "Shield Plugin for Jenkins", "Ansible Modules for Shield", "Shield Client Library"])
def test_what_stands_beside_a_product_is_no_gap(monkeypatch, name):
    assert _gaps(monkeypatch, [_p(cna=[["Acme", "Shield Server"], ["Acme", "Shield"]])], _unread(1, "Acme AG", name)) == []


@pytest.mark.parametrize(
    ("who", "name"),
    [
        ("Nextcloud", "Server"),
        ("Nextcloud", "Nextcloud Core"),
        ("nextcloud", "nextcloud/server"),
        ("", "nextcloud/server"),  # no vendor at all ("mautic/core")
        ("The Nextcloud Foundation", "Nextcloud 34"),  # "The NetBSD Foundation / NetBSD"
        ("Other", "Nextcloud"),  # "VMware / SALT"
    ],
)
def test_a_product_called_like_its_vendor(monkeypatch, who, name):
    """Without the vendor's word nothing is left of "Nextcloud": 181 products could not be reported."""
    ours = _p(key="nextcloud", label="Nextcloud", vendor="Nextcloud", cpes=["a:nextcloud:nextcloud_server"], cna=[["nextcloud", "nextcloud files server"]])
    assert [f[:2] for f in _gaps(monkeypatch, [ours], _unread(1, who, name))] == [("nextcloud", f"{who} / {name}")]


def test_another_thing_with_the_vendors_word_is_no_gap(monkeypatch):
    ours = _p(key="nextcloud", label="Nextcloud", vendor="Nextcloud", cpes=["a:nextcloud:nextcloud_server"], cna=[["nextcloud", "nextcloud"]])
    theirs = _p(key="kaspersky-sc", label="Kaspersky Security Center", vendor="Kaspersky", cna=[["kaspersky", "security center"]])
    assert _gaps(monkeypatch, [ours, theirs], _unread(1, "Nextcloud", "Nextcloud Mail"), _unread(2, "Other", "Nextcloud Talk"), _unread(3, "Tenable", "Security Center")) == []


def test_an_abbreviation_of_the_vendor(monkeypatch):
    ours = _p(key="instant-on", label="HPE Aruba Instant On", vendor="HPE Aruba Networking", cna=[["hpe", "aruba instant on"]], aliases=["Instant On"])
    assert [f[0] for f in _gaps(monkeypatch, [ours], _unread(1, "Hewlett Packard Enterprise (HPE)", "Instant ON"))] == ["instant-on"]


def test_an_example_on_another_scale():
    """The catalogue's example version, cleared by rows that count a component (OpenStack 2025.1, "Neutron < 26.0.6")."""
    judge = catalog_oracle.judge_example

    def rows(*ends: str, name: str = "Shield") -> dict:
        return {"desc": "", "configs": [], "adp": [], "cna": [{"affectedData": [{"vendor": "Acme", "product": name, "defaultStatus": "unaffected", "versions": [{"version": "0", "lessThan": e, "status": "affected"} for e in ends]}]}]}

    shield = _p(cna=[["Acme", "Shield"]])
    off = [(e, v) for e, v in (("26.0.6", 2025), ("0.9.34", 2), ("5.5.4", 22), ("2026.1", 4)) if catalog_oracle.off_scale(shield, {int(e.split(".")[0])}, v)]
    assert off == [("26.0.6", 2025), ("0.9.34", 2), ("5.5.4", 22), ("2026.1", 4)]
    assert not any(catalog_oracle.off_scale(shield, n, v) for n, v in (({7, 8}, 9), ({2019, 14}, 14), ({2023}, 2025), ({0}, 1), ({12}, 20)))
    assert not catalog_oracle.off_scale({**shield, "numbers_before": 5}, {5}, 2024)  # Nagios XI 5.11, then 2024R1
    assert judge(shield, "CVE-2026-1", rows("8.1.2"), "9.0.1") == ([1, 1, 1], [])
    assert judge(shield, "CVE-2026-1", rows("26.0.6"), "2025.1") == ([1, 0, 0], [])  # (the matching leaves it open: other_scale)


def test_an_example_every_record_clears(monkeypatch):
    run = catalog_oracle.Run(examples={"shield": [5, 5, 0], "sword": [5, 5, 1], "axe": [5, 4, 0], "bow": [4, 4, 0]})
    monkeypatch.setattr(catalog_oracle, "run", lambda files, only: run)
    monkeypatch.setattr(catalog_nvd.catalog, "product", lambda key: {"key": key, "example": "7.1"})
    assert [(f.product, f.check, f.value) for f in catalog_nvd.check_records([], None, None)] == [("shield", "example", "7.1")]


def test_commits_alone_are_no_gap(monkeypatch):
    cve = _unread(1, "Acme AG", "Shield Gateway")
    cve["cve"]["affected"][0]["affectedData"][0]["versions"] = [{"version": "0", "lessThan": "b4c199c5906ff53368926c2a5839881f41957e7f", "status": "affected"}]
    assert _gaps(monkeypatch, [_p(cna=[["Acme", "Shield"]])], cve) == []


def test_what_the_gaps_cannot_find_is_counted(monkeypatch):
    products = [_p(cna=[["Acme", "Shield"]]), _p(key="plesk", label="Plesk", vendor="Plesk"), _p(key="debian", label="Debian", vendor="Debian", scheme="distro")]
    catalog_nvd._whole.cache_clear()
    monkeypatch.setattr(catalog_nvd.catalog, "load", lambda: {"products": products})
    assert catalog_nvd.gap_limits(products) == (1, 1)
    catalog_nvd._whole.cache_clear()


def test_gaps_in_the_rows_others_add(monkeypatch):
    """A row in the block of another (ADP) counts as well – not for a vendor whose own advisories Vendor News reads."""
    cve = _unread(1, "Other", "Thing")
    row = {"vendor": "Acme AG", "product": "Shield Gateway", "defaultStatus": "affected"}
    cve["cve"]["affected"].append({"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0", "affectedData": [row]})
    found = _gaps(monkeypatch, [_p(cna=[["Acme", "Shield"]])], cve)
    own = _gaps(monkeypatch, [_p(cna=[["Acme", "Shield"]], adv="fortinet")], cve)
    assert ([f[:2] for f in found], own) == ([("shield", "Acme AG / Shield Gateway")], [])


def test_a_gap_fails_the_check(monkeypatch, tmp_path, capsys):
    """Part of --names as well; a reviewed entry with a pattern takes it back."""
    ours = _p(cpes=["a:acme:shield"], cna=[["Acme", "Shield"]])
    monkeypatch.setattr(catalog_nvd.catalog, "load", lambda: {"products": [ours]})
    monkeypatch.setattr(catalog_nvd.vendor, "build_index", lambda: catalog_nvd.vendor.index_of([ours]))
    monkeypatch.setattr(catalog_nvd, "reviewed", lambda: [])
    catalog_nvd._heads.cache_clear()
    now = datetime.now(UTC).date().isoformat()
    files, _ = _nvd([_cve(1, "a:acme:shield", published=now), _unread(2, "Acme AG", "Shield Gateway", published=now)], [_entry("a:acme:shield")])
    assert _run(files, [], tmp_path) == 1
    assert "Acme AG / Shield Gateway" in capsys.readouterr().out
    monkeypatch.setattr(catalog_nvd, "reviewed", lambda: [{"product": "shield", "value": "Acme* / Shield G*", "reason": "a product of its own"}])
    assert _run(files, [], tmp_path) == 0
    catalog_nvd._heads.cache_clear()


def test_rejected_records_do_not_count():
    assert _found(_p(cpes=["a:acme:shield"]), _facts([_cve(1, "a:acme:shield", status="Rejected")], [_entry("a:acme:shield")])) == {("none", "*")}


def test_reviewed_entries_and_those_nobody_needs_any_more():
    found = [Finding("shield", "name", "Acme / Shield 4", ""), Finding("shield", "none", "*", ""), Finding("wall", "unknown", "a:acme:wall", "")]
    known = [{"product": "*", "value": "Acme / *", "reason": "x"}, {"product": "shield", "value": "none", "reason": "x"}, {"product": "gone", "value": "none", "reason": "x"}]
    left, stale = split(found, known)
    assert left == [found[2]]
    assert stale == [known[2]]


def test_the_reviewed_file_has_a_reason_for_products_that_exist():
    keys = {p["key"] for p in vendor_catalog.load()["products"]}
    rows = catalog_nvd.reviewed()
    assert rows
    assert [r["product"] for r in rows if "*" not in r["product"] and r["product"] not in keys | {"kev"}] == []


def test_a_reviewed_entry_without_a_reason_is_refused(tmp_path):
    f = tmp_path / "r.yaml"
    f.write_text("- {product: a, value: none}\n")
    with pytest.raises(ValueError, match="reason"):
        catalog_nvd.reviewed(f)


# ---------------------------------------------------------------- the files


def _nvd(cves: list[dict], entries: list[dict]) -> tuple[dict[str, bytes], list[str]]:
    """Everything the script asks for: address → answer; and what was asked."""
    year = datetime.now(UTC).year
    files = {}
    for y in range(catalog_nvd.FIRST_YEAR, year + 1):
        raw = json.dumps({"vulnerabilities": cves if y == year else []}).encode()
        files[f"cve/2.0/nvdcve-2.0-{y}.json.gz"] = gzip.compress(raw)
        files[f"cve/2.0/nvdcve-2.0-{y}.meta"] = f"size:{len(raw)}\r\nsha256:{hashlib.sha256(raw).hexdigest().upper()}\r\n".encode()
    buf, raw = io.BytesIO(), json.dumps({"products": entries}).encode()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo("nvdcpe-2.0-chunks/nvdcpe-2.0-chunk-00001.json")
        info.size = len(raw)
        tar.addfile(info, io.BytesIO(raw))
    files["cpe/2.0/nvdcpe-2.0.tar.gz"], files["cpe/2.0/nvdcpe-2.0.meta"] = buf.getvalue(), b"sha256:" + b"0" * 64
    return files, []


@pytest.fixture
def shield(monkeypatch):
    monkeypatch.setattr(catalog_nvd.catalog, "load", lambda: {"products": [_p(cpes=["a:acme:shield"])]})
    monkeypatch.setattr(catalog_nvd, "reviewed", lambda: [])


def _run(files, asked, cache, records: bool = False) -> int:
    def fetch(url: str) -> bytes:
        asked.append(url.removeprefix(catalog_nvd.FEEDS + "/"))
        return files[asked[-1]]

    return catalog_nvd.main(["--cache", str(cache), *(() if records else ("--names",))], fetch=fetch, pause=0)


def test_exit_codes_and_the_cache(shield, tmp_path, capsys):
    now = datetime.now(UTC).date().isoformat()
    files, asked = _nvd([_cve(1, "a:acme:shield", published=now)], [_entry("a:acme:shield")])
    assert _run(files, asked, tmp_path) == 0
    assert any(a.endswith(".json.gz") for a in asked)
    asked.clear()
    assert _run(files, asked, tmp_path) == 0  # nothing new at the NVD: only the small .meta files
    assert asked
    assert all(a.endswith(".meta") for a in asked)
    files, asked = _nvd([_cve(n, "o:acme:shield", published=now) for n in range(1, 8)], [_entry("o:acme:shield")])
    assert _run(files, asked, tmp_path) == 1
    assert "sibling" in capsys.readouterr().out


def test_no_answer_is_no_all_clear(shield, tmp_path, capsys):
    def down(url: str) -> bytes:
        raise OSError("503")

    assert catalog_nvd.main(["--cache", str(tmp_path)], fetch=down, pause=0) == 2
    assert "nothing was checked" in capsys.readouterr().err
    files, asked = _nvd([], [])  # an answer without any record is none either
    assert _run(files, asked, tmp_path) == 2


def test_a_file_that_is_not_what_its_meta_names(shield, tmp_path):
    files, asked = _nvd([_cve(1, "a:acme:shield")], [_entry("a:acme:shield")])
    name = f"cve/2.0/nvdcve-2.0-{catalog_nvd.FIRST_YEAR}.json.gz"
    files[name] = gzip.compress(b'{"vulnerabilities": [], "x": 1}')
    assert _run(files, asked, tmp_path) == 2


# ---------------------------------------------------------------- the verdicts and links of every record


@pytest.fixture
def records(shield, monkeypatch):
    """What the oracle and the last release answer – their own tests: tests/test_oracle.py."""
    now = {"CVE-2026-1": (("shield",), ("shield",)), "CVE-2026-3": (("shield",), ())}
    then = {"CVE-2026-1": (("shield",), ("shield",)), "CVE-2026-2": (("shield",), ()), "CVE-2026-3": (("shield",), ("shield",))}
    run = catalog_oracle.Run(links=now, asked=7, misses=[])
    asked = []
    monkeypatch.setattr(catalog_oracle, "run", lambda files, only: run)
    monkeypatch.setattr(catalog_oracle, "last_release", lambda repo: "v1.0")
    monkeypatch.setattr(catalog_oracle, "unpack", lambda repo, rev, to: asked.append(rev) or to)
    monkeypatch.setattr(catalog_oracle, "links_of", lambda root, files: then if all(f.name.endswith(".json.gz") for f in files) else 1 / 0)
    return run, then, asked


def test_a_wrong_verdict_and_a_lost_link_are_something_to_look_at(records, tmp_path, capsys):
    run, then, asked = records
    now = datetime.now(UTC).date().isoformat()
    files, _ = _nvd([_cve(1, "a:acme:shield", published=now)], [_entry("a:acme:shield")])
    run.misses.append(catalog_oracle.Miss("CVE-2026-1", "shield", "cna", "last", "9.1R18.1", "not_affected/out_of_range"))
    run.misses.append(catalog_oracle.Miss("CVE-2026-1", "shield", "nvd", "fix-cpe", "9.1R19", "affected/in_range"))
    run.add_left({"refused by the version form: format": [2, 3]})
    run.add_left({"refused by the version form: format": [1, 1]})
    assert _run(files, [], tmp_path, records=True) == 1
    out, err = capsys.readouterr()
    assert "9.1R19  –  affected/in_range, but the record names it as fixed (fix-cpe)" in out
    assert "3        4  refused by the version form: format" in err
    assert "CVE-2026-1 cna 9.1R18.1" in out and "CVE-2026-2  –  linked by v1.0" in out and "CVE-2026-3 rows" in out
    assert asked == ["v1.0"]
    run.misses.clear()
    then.clear()
    assert _run(files, [], tmp_path, records=True) == 0


def test_a_release_that_does_not_answer_is_no_all_clear(records, tmp_path, monkeypatch, capsys):
    def silent(*_a):
        raise ValueError("the older revision did not answer: []")

    monkeypatch.setattr(catalog_oracle, "links_of", silent)
    now = datetime.now(UTC).date().isoformat()
    files, _ = _nvd([_cve(1, "a:acme:shield", published=now)], [_entry("a:acme:shield")])
    assert _run(files, [], tmp_path, records=True) == 2
    assert "not checked" in capsys.readouterr().err
