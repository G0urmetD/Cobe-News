"""A CVE's records for the reference set, cut to some products – so a case needs only its lines in cases/*.yaml:

    uv run python tests/reference/add.py CVE-2025-20333 cisco-asa cisco-ftd

Asks cve.org's list (raw.githubusercontent.com/CVEProject/cvelistV5) and the NVD once each and writes
records/<CVE>.json and records/nvd_<CVE>.json: the entries that name the products, one other entry (a record names more
than ours) and what the parsers read besides – no text beyond the first description."""

import json
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent.parent))

from app import vendor_catalog as catalog  # noqa: E402
from app import vendor_sources as src  # noqa: E402
from app.vendor_match import cpe_fields, evaluate  # noqa: E402

AGENT = "Mozilla/5.0 (compatible; version-check)"


def _get(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": AGENT}), timeout=90) as r:  # noqa: S310 - fixed https addresses
        return r.read(64 * 1024 * 1024)


def _ours(entries: list[dict], products: list[dict], cna: dict) -> list[dict]:
    """The affected entries a product is judged by, and the first other one."""
    ours, other = [], []
    for a in entries:
        rows = [{k: a[k] for k in ("vendor", "product", "defaultStatus", "versions", "cpes", "packageName", "collectionURL") if k in a}]
        hit = any(evaluate(p, "cvelist", {"cna": [{"affectedData": rows}], **cna}, None) is not None for p in products)
        (ours if hit else other).append(rows[0])
    for a in other[:1]:
        a["versions"] = a.get("versions", [])[:3]
    return ours + other[:1]


def cut_cve(raw: dict, products: list[dict]) -> dict:
    """A cvelistV5 record."""
    cna = raw["containers"]["cna"]
    meta = {k: raw["cveMetadata"][k] for k in ("cveId", "state", "assignerOrgId", "assignerShortName", "datePublished", "dateUpdated") if k in raw["cveMetadata"]}
    who = {"assigner": meta.get("assignerShortName") or "", "desc": _first(cna)}
    keep = {"providerMetadata": cna.get("providerMetadata", {}), "affected": _ours(cna.get("affected") or [], products, who), "descriptions": _short(cna.get("descriptions"))}
    adp = []  # CISA's rows, where the CNA does not name the product (VMware NSX CVE-2024-38817: only its CPE does)
    ends = any(v.get("lessThan") or v.get("lessThanOrEqual") for a in keep["affected"] for v in a.get("versions") or [])  # … or names single releases only (CVE-2024-6207)
    if not ends or not any(evaluate(p, "cvelist", {"cna": [{"affectedData": keep["affected"]}], **who}, None) is not None for p in products):
        adp = [{"providerMetadata": a.get("providerMetadata", {}), "affected": a["affected"]} for a in raw["containers"].get("adp") or [] if a.get("affected")]
    return {"dataType": raw.get("dataType"), "dataVersion": raw.get("dataVersion"), "cveMetadata": meta, "containers": {"cna": keep, **({"adp": adp} if adp else {})}}


def _short(texts: list | None) -> list[dict]:
    return [{"lang": "en", "value": d["value"][:200]} for d in texts or [] if d.get("lang", "").startswith("en")][:1]


def _first(entry: dict) -> str:
    """The description as _short keeps it – it names the suite a module belongs to (Oracle E-Business Suite)."""
    return next((d["value"] for d in _short(entry.get("descriptions"))), "")


def cut_nvd(raw: dict, products: list[dict]) -> dict:
    """An NVD record (the API's "cve")."""
    want = {tuple(c.split(":")[1:3]) for p in products for c in p.get("cpes") or []}
    configs = []
    for cfg in raw.get("configurations") or []:
        nodes = []
        for n in cfg["nodes"]:
            ms = [{k: v for k, v in m.items() if k != "matchCriteriaId"} for m in n["cpeMatch"]]
            mine = [m for m in ms if tuple(x.replace("\\", "") for x in cpe_fields(m["criteria"])[1:3]) in {tuple(y.replace("\\", "") for y in w) for w in want}]
            if mine:
                nodes.append({"operator": n.get("operator", "OR"), "negate": False, "cpeMatch": mine})
        if nodes:
            configs.append({"nodes": nodes})
    out = {k: raw[k] for k in ("id", "sourceIdentifier", "published", "lastModified", "vulnStatus") if k in raw}
    out |= {"descriptions": _short(raw.get("descriptions")), "metrics": {}, "references": [], "configurations": configs}
    who = {"assigner": raw.get("sourceIdentifier") or "", "desc": _first(raw)}
    affected = [{"source": s.get("source"), "affectedData": _ours(s.get("affectedData") or [], products, who)} for s in raw.get("affected") or []]
    if not any(evaluate(p, "cvelist", {"cna": affected[:1], **who}, None) is not None for p in products):
        affected = affected[:1] + (raw.get("affected") or [])[1:]  # CISA's rows whole, as in cut_cve
    return out | {"affected": [s for s in affected if s["affectedData"]]}


def write(cve: str, keys: list[str], raw_cve: dict | None, raw_nvd: dict | None) -> None:
    products = [p for k in keys if (p := catalog.product(k)) is not None]
    assert len(products) == len(keys), f"not in the catalogue: {sorted(set(keys) - {p['key'] for p in products})}"
    if raw_cve:
        (HERE / "records" / f"{cve}.json").write_text(json.dumps(cut_cve(raw_cve, products), separators=(",", ":"), ensure_ascii=False) + "\n")
    if raw_nvd:
        doc = {"totalResults": 1, "vulnerabilities": [{"cve": cut_nvd(raw_nvd, products)}]}
        (HERE / "records" / f"nvd_{cve}.json").write_text(json.dumps(doc, separators=(",", ":"), ensure_ascii=False) + "\n")


def main(cve: str, keys: list[str]) -> None:
    _, year, n = cve.split("-")
    raw_cve = json.loads(_get(f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{int(n) // 1000}xxx/{cve}.json"))
    raw_nvd = json.loads(_get(src.nvd_url(cveId=cve)))["vulnerabilities"]
    time.sleep(6.5)  # the NVD's public limit (5 requests in 30 s), also when this runs in a loop
    write(cve, keys, raw_cve, raw_nvd[0]["cve"] if raw_nvd else None)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2:])
