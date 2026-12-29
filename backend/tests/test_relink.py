"""relink() reads only the stored records that _relink_candidates finds for a product – link() decides about those. What
the query does not bring never reaches a product followed later: Oracle E-Business Suite is named in the description of
its records, and 167 of 171 were left out (0.1.62). Here both over the whole catalogue, a record for every way link()
knows."""

from sqlalchemy import insert, select

from app import db, vendor
from app import vendor_catalog as catalog
from app.models import VendorAdvisory

VERSIONS = [{"version": "0", "lessThan": "*", "status": "affected"}]


def _record(desc: str = "", cna: tuple = (), adp: tuple = (), cpe: str = "", packages: tuple = ()) -> dict:
    row = [{"affectedData": [{"vendor": v, "product": n, "versions": VERSIONS, **({"cpes": [c]} if c else {})}]} for v, n, c in cna]
    cisa = [{"affectedData": [{"vendor": v, "product": n, "versions": VERSIONS, **({"cpes": [c]} if c else {})}]} for v, n, c in adp]
    configs = [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": cpe}]}]}] if cpe else []
    return {"packages": [{"ecosystem": e, "name": n, "ranges": [{"events": [{"introduced": "0"}]}]} for e, n in packages]} if packages else {"desc": desc, "configs": configs, "cna": row, "adp": cisa}


def _ways(p: dict) -> list[tuple[str, dict]]:
    """A record for each way a product can be named."""
    out = []
    for c in p.get("cpes") or []:
        full = f"cpe:2.3:{c}:*:*:*:*:*:*:*:*"
        out += [("nvd", _record(cpe=full)), ("nvd", _record(cpe=full.replace("\\", ""))), ("cvelist", _record(cna=(("n/a", "n/a", ""),), adp=(("x", "x", full),)))]
    for vendor_name, name in vendor.cna_names(p):
        row = (vendor_name, "net/http" if name.strip("*") == "" else name.rstrip("*"), "")
        out += [("nvd", _record(cna=(row,))), ("cvelist", _record(cna=(row,))), ("nvd", _record(cna=(("other", "thing", ""),), adp=(row,)))]
    if p.get("suite"):
        text = f"Vulnerability in the Oracle Thing product of  {p['suite']}\n(component: Core)."
        out += [("nvd", _record(desc=text, cna=(("Oracle Corporation", "Oracle Thing", ""),))), ("cvelist", _record(desc=text, cna=(("Oracle Corporation", "Oracle Thing", ""),)))]
    out += [("osv", _record(packages=((str(e), str(n)),))) for e, n in p.get("osv") or []]
    return out


async def test_relink_finds_every_stored_record_that_link_would_take(admin_client):
    products = catalog.load()["products"]
    ix = vendor.build_index()
    recs = {f"{source}:T-{i}-{n}": (source, data) for i, p in enumerate(products) for n, (source, data) in enumerate(_ways(p))}
    wanted: dict[str, set[str]] = {}
    for aid, (source, data) in recs.items():
        for key in vendor.link({"id": aid, "source": source, "data": data, "names": []}, ix):
            wanted.setdefault(key, set()).add(aid)
    assert len(wanted) > 750 and len(recs) > 5000  # (the records do reach their products)
    rows = [{"id": a, "source": s, "ident": a, "title": a, "cves": [], "url": "", "data": d} for a, (s, d) in recs.items()]
    async with db.session() as s:
        for i in range(0, len(rows), 1000):
            await s.execute(insert(VendorAdvisory), rows[i : i + 1000])
        await s.commit()
        lost = {}
        for p in products:
            if want := wanted.get(p["key"]):
                found = set(await s.scalars(select(VendorAdvisory.id).where(vendor._relink_candidates(p))))
                if missing := want - found:
                    lost[p["key"]] = [recs[a][1] for a in sorted(missing)[:2]]
    assert not lost, {k: lost[k] for k in sorted(lost)[:20]}
