"""Vendor News: followed products and their versions → vulnerabilities that affect exactly them, newer versions and
EOL dates, related stories – and notifications about what is new.

Background (its own asyncio task, `VendorLoop`, so slow rate-limited requests never hold up the news round): every
minute it looks what is due – advisories and NVD every `every_h` hours (default 6), endoflife.date and the CISA KEV
every `eol_every_h` hours (default 24) – one request after the other, each host with its own minimum gap (NVD: 6.5 s
without an API key, i.e. at most 5 requests per 30 s; 0.8 s with one), conditional requests where the source supports
them, growing pauses after errors (Retry-After respected, at least an hour after 429/503). Nothing is requested while
the feature is switched off or nothing is followed.

The structured sources run in the same task (sync_structured, after_round – each switchable): the CSAF providers of the
followed vendors (csaf_providers), cvelistV5's hourly delta and single records (cvelist), OSV and EPSS for the CVEs of
the findings (osv, epss). Verdict order per vulnerability: the vendor's own advisory first, then per CVE the NVD where
it analysed the CVE, cvelistV5 where it did not, OSV where those leave it open (cve_verdict). Rating per vulnerability
("Hersteller zählt", rating): the vendor's own advisory and the CNA's rating of each CVE; the NVD's own analysis, a
coordinator's document (the BSI) and CISA's ADP only for a CVE none of those rated – NVD's value shown beside it.

After a round (and right after a version is added or changed) every followed product is evaluated; what is new becomes
a VendorEvent (once per product, version and finding). The first evaluation of a new product or version is the
baseline: shown on the page, not notified – as the news rules send no backlog either.
"""

import asyncio
import bisect
import json
import logging
import re
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from urllib.parse import urlsplit

from sqlalchemy import Text, and_, cast, delete, func, literal, not_, or_, select, update
from sqlalchemy.dialects.postgresql import JSONPATH
from sqlalchemy.dialects.postgresql import array as pg_array
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import set_committed_value

from app import advisory_changes as changes_svc
from app import catalog_corrections, catch_up, cve_watch
from app import db as dbm
from app import news as news_svc
from app import release_sources
from app import settings as settings_store
from app import source_health
from app import vendor_catalog as catalog
from app import vendor_sources as src
from app import vendor_titles as titles
from app import build_maps, known_versions, version_input, vendor_match
from app.config import get_config, tls_verify
from app.crypto import decrypt_str
from app.models import Counter, NewsItem, NewsItemSource, NewsSource, VendorAdvisory, VendorAdvisoryProduct, VendorAdvisoryState, VendorEvent, VendorFetch, VendorFollow, VendorKev, VendorVersion
from app.news import NewsError
from app.vendor_match import BY_VENDOR, ORDER, THIRD_PARTY, Verdict, as_installed, cna_named, csaf_by, evaluate, holding_fix, name_words, of_suite, with_third_party
from app.vendor_match import _cna_names as cna_names
from app.vendor_versions import BUILD_DEPTH, VEEAM_BUILD_DEPTH, V, parse

log = logging.getLogger("cobe_news.vendor")

DEFAULTS = settings_store.DEFAULTS["vendor"]
MAX_BACKOFF = timedelta(hours=24)
NVD_MAX_RESULTS = 2000  # per CPE: the newest 2000 CVEs (Linux kernel, Chrome, Windows have more)
NVD_LIMIT = 24 * 1024 * 1024  # one page of 500 records with their configurations
PAN_MAX_PAGES = 60  # 25 advisories a page – the whole history of a product line on the first run
FORTI_MAX_CSAF = 60
EVENT_FRESH = timedelta(days=30)  # older advisories (a backfill, NVD analysing an old CVE): shown, not notified
# "Support endet bald": less than half a year left – what an upgrade needs to be planned. The same number on both sides:
# the drawer computes it in the browser (frontend lib/vendor-api.ts SUPPORT_SOON_DAYS – vendor-api.test.ts pins both).
EOL_SOON_DAYS = 183
EOL_SOON = timedelta(days=EOL_SOON_DAYS)
# the pre-warnings per version entered (0.1.34): 90 and 30 days before its support ends, and when it has ended – each
# stage once per version and date (eol_stage, _eol_stages). Kind "eol" like "Support endet bald" – the rules and the
# personal ways with "Versionen & EOL" get them.
EOL_STAGES = ((30, "30"), (90, "90"))
EOL_STAGE_RANK = {"90": 1, "30": 2, "past": 3}
STORE_BATCH = 500  # advisories per write transaction (an NVD backfill brings up to NVD_MAX_RESULTS at once)
KEYWORD_DAYS = 30  # NVD keyword search for CVEs not analysed yet (no CPEs): the last days only
transport = None  # tests: an httpx.MockTransport – never the real vendors
# records about one CVE (not a vendor's advisory): grouped under the vendor advisory naming their CVE, judged after it
CVE_SOURCES = ("nvd", "cvelist", "osv")
# vendor_fetch rows of single lookups (one per CVE: when it was asked) – no sources of their own
PER_CVE = ("nvdcve:", "cvelistcve:", "osvcve:")
GAPS = {
    "services.nvd.nist.gov": 6.5,
    "security.paloaltonetworks.com": 3.0,
    "filestore.fortinet.com": 2.0,
    "endoflife.date": 5.0,
    "www.cisa.gov": 60.0,
    "www.veeam.com": 60.0,
    # the structured sources (csaf_providers, cvelist, epss, osv)
    "api.github.com": 5.0,  # unauthenticated: 60 requests an hour – cvelistV5 asks about one an hour
    "github.com": 2.0,
    "raw.githubusercontent.com": 1.0,
    "gitlab.com": 2.0,  # the Exploit-DB list (app/exploits.py), daily
    "api.first.org": 2.0,
    "api.osv.dev": 1.0,
    "wid.cert-bund.de": 1.0,
    "cert-portal.siemens.com": 1.0,
    "www.cisco.com": 1.0,
    "www.se.com": 1.0,
}
# hosts the news fetch asks too: one shared minimum gap (one request per site and minute, as the news promise)
SHARED_HOSTS = ("www.cisa.gov", "www.veeam.com")
NVD_GAP_KEY = 0.8
_last: dict[str, float] = {}


class _Gen:
    """Bumped on every write (stored advisories, edited follows): the cached evaluations are recomputed."""

    value = 0  # any change (the news hints use it)
    epoch = 0  # a change for every product (KEV, catalogue)


gen = _Gen()
_pgen: dict[str, int] = {}  # per product: its advisories or its follow changed (the view is recomputed before it is shown)
_rgen: dict[str, int] = {}  # per product: its stored records changed (or may have) – not its follow or versions
_sgen: dict[str, int] = {}  # per product: data it shows changed (EPSS scores, exploit lists) – the old view may be shown meanwhile


def bump(products: "list[str] | set[str] | None" = None, *, soft: bool = False, records: bool = True) -> None:
    """Cached views recomputed: of these products only (an advisory stored for them, their follow or versions edited) –
    or of all (None: the catalogue, the settings, EPSS). `soft`: only data the views show changed (EPSS, exploit lists –
    not what decides a verdict). `records` False: only the follow or its versions were edited, the stored records are the
    same (known_versions_of keeps what it read). A change for all and a soft one let the overview, the badge and the counts show the
    previous view until the new one is ready (product_view, stale_wait) – recomputed in the background right away
    (_warm); one of the product's own advisories or versions is recomputed before it is shown. KEV and EUVD need no
    bump of the views: each view knows the KEV entries and EUVD CVEs of its own CVEs (_shared)."""
    gen.value += 1
    if products is None:
        gen.epoch += 1
        kev_changed()  # everything may have changed: the KEV and the EUVD CVEs are read again too
        euvd_changed()
        from app import epss

        epss.invalidate()  # the stored scores are read again with the views
        _warm_soon()
        return
    for k in products:
        if soft:
            _sgen[k] = _sgen.get(k, 0) + 1
        else:
            _pgen[k] = _pgen.get(k, 0) + 1
            if records:
                _rgen[k] = _rgen.get(k, 0) + 1
    if soft and products:
        _warm_soon()


async def bump_cves(db: AsyncSession, cves: "set[str] | list[str]", *, soft: bool = True) -> int:
    """The views of the products whose advisories name one of these CVEs (EPSS scores or exploit lists changed for
    them) – not every product's. Returns how many products."""
    want = sorted({str(c).upper() for c in cves or [] if c})
    if not want:
        gen.value += 1
        return 0
    keys: set[str] = set()
    for i in range(0, len(want), 5000):
        part = want[i : i + 5000]
        keys.update(
            await db.scalars(
                select(VendorAdvisoryProduct.product)
                .join(VendorAdvisory, VendorAdvisory.id == VendorAdvisoryProduct.advisory_id)
                .where(VendorAdvisory.cves.op("?|")(pg_array(part)))
                .distinct()
            )
        )
    bump(keys, soft=soft)
    return len(keys)


def reset() -> None:
    """In-process state back to the start (tests: every test has its own database)."""
    from app import exploits

    exploits.reset()
    _last.clear()
    _blocked.clear()
    _locks.clear()
    _evaluated.clear()
    _eval_failures.clear()
    _last_full[0] = None
    _rated_primed.clear()
    _rated_loaded[0] = False
    _flight.clear()
    _related.clear()
    _pruned[0] = None
    cve_watch.reset()
    _views.clear()
    _known_versions.clear()
    _failed.clear()
    _sgen.clear()
    _kev_cache.clear()
    _euvd_cache.clear()
    _warm_on[0] = False
    bump()


# ---------------------------------------------------------------- settings


async def config(db: AsyncSession) -> dict:
    return await settings_store.get(db, "vendor")


def nvd_key(cfg: dict) -> str:
    enc = cfg.get("nvd_key_enc") or ""
    if not enc:
        return ""
    try:
        return decrypt_str(enc)
    except Exception:  # noqa: BLE001 - key changed: like no key (the settings say "set", a test shows it fails)
        return ""


# ---------------------------------------------------------------- products


async def follows(db: AsyncSession, *, enabled_only: bool = True) -> list[VendorFollow]:
    stmt = select(VendorFollow).order_by(VendorFollow.created_at)
    if enabled_only:
        stmt = stmt.where(VendorFollow.enabled.is_(True))
    return list(await db.scalars(stmt))


def product_of(f: VendorFollow) -> dict | None:
    if f.custom:
        return catalog.custom_product({**f.custom, "key": f.product})
    return catalog.product(f.product)


async def versions_of(db: AsyncSession, follow_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[VendorVersion]]:
    out: dict[uuid.UUID, list[VendorVersion]] = {}
    if not follow_ids:
        return out
    for v in await db.scalars(select(VendorVersion).where(VendorVersion.follow_id.in_(follow_ids)).order_by(VendorVersion.created_at)):
        out.setdefault(v.follow_id, []).append(v)
    return out


# ---------------------------------------------------------------- linking advisories to products


@dataclass
class Index:
    products: list[dict]
    by_cpe: dict[str, list[dict]]
    by_name: dict[str, dict[str, list[dict]]]  # source → lower name → products
    by_word: dict[str, list[tuple[str, str, dict, bool]]]  # first word of a CNA name ("*vendor": all of its products) → vendor, name, product, also for the NVD
    by_osv: dict[tuple[str, str], list[dict]] = field(default_factory=dict)  # (ecosystem, package), lower → products
    suites: list[dict] = field(default_factory=list)


def index_of(prods: list[dict]) -> Index:
    """The lookups link() needs for these products."""
    by_cpe: dict[str, list[dict]] = {}
    by_name: dict[str, dict[str, list[dict]]] = {"paloalto": {}, "fortinet": {}}
    by_osv: dict[tuple[str, str], list[dict]] = {}
    for p in prods:
        for c in p.get("cpes") or []:
            by_cpe.setdefault(cpe_key(c), []).append(p)
        if p.get("adv") in by_name:
            for n in p.get("names") or []:
                by_name[p["adv"]].setdefault(n.lower(), []).append(p)
        for eco, name in p.get("osv") or []:
            by_osv.setdefault((str(eco).lower(), str(name).lower()), []).append(p)
    by_word: dict[str, list[tuple[str, str, dict, bool]]] = {}
    for p in prods:
        for wv, want in cna_names(p):
            if want.endswith("*"):
                by_word.setdefault("*" + " ".join(name_words(wv)), []).append((wv, want, p, True))
            elif words := name_words(want):
                # NVD records of a distribution: only those whose configurations name it
                by_word.setdefault(words[0], []).append((wv, want, p, bool(p.get("cna")) or p.get("scheme") != "distro"))
    return Index(prods, by_cpe, by_name, by_word, by_osv, [p for p in prods if p.get("suite")])


def build_index(extra: list[dict] | None = None) -> Index:
    return index_of(list(catalog.load()["products"]) + list(extra or []))


async def current_index(db: AsyncSession) -> Index:
    """The catalogue with the products added by CPE – what every store() needs, also the story details': a record they
    store first would otherwise never be linked to a custom product (store skips unchanged records later)."""
    customs = [p for f in await follows(db, enabled_only=False) if f.custom and (p := product_of(f))]
    return build_index(customs)


def link(adv: dict, ix: Index) -> set[str]:
    """The catalogue products an advisory concerns – each candidate checked by the matching itself."""
    cands: dict[str, dict] = {}
    s = adv["source"]
    if s == "csaf":
        from app.vendor_match import entries_for

        for p in ix.products:
            if entries_for(p, adv["data"]):
                cands[p["key"]] = p
    elif s == "veeam":
        cands = {p["key"]: p for p in ix.products if p.get("adv") == "veeam"}  # a handful – the matching decides by name
    elif s in ("paloalto", "fortinet"):
        for n in adv.get("names") or []:
            low = n.lower()
            for name, ps in ix.by_name[s].items():
                if low == name or low.startswith(name + " "):
                    for p in ps:
                        cands[p["key"]] = p
    elif s == "osv":
        for pkg in adv["data"].get("packages") or []:
            if isinstance(pkg, dict):
                for p in ix.by_osv.get((str(pkg.get("ecosystem") or "").split(":")[0].lower(), str(pkg.get("name") or "").lower()), []):
                    cands[p["key"]] = p
    else:  # nvd, cvelist: CPE configurations, the CNA's affected data (cvelist: also CISA's ADP rows with their CPEs)
        data = adv["data"]
        for x in data.get("adp") or []:
            for a in x.get("affectedData") or [] if isinstance(x, dict) else []:
                for c in a.get("cpes") or [] if isinstance(a, dict) else []:
                    parts = re.split(r"(?<!\\):", str(c))
                    if len(parts) > 4:
                        for p in ix.by_cpe.get(f"{parts[3]}:{parts[4]}".replace("\\", ""), []):
                            cands[p["key"]] = p
        for cfg in data.get("configs") or []:
            for node in cfg.get("nodes") or []:
                for m in node.get("cpeMatch") or []:
                    parts = re.split(r"(?<!\\):", m.get("criteria") or "")
                    if len(parts) > 4:
                        for p in ix.by_cpe.get(f"{parts[3]}:{parts[4]}".replace("\\", ""), []):
                            cands[p["key"]] = p
        rows = [(str(a.get("vendor") or ""), str(a.get("product") or "")) for x in data.get("cna") or [] for a in x.get("affectedData") or []]
        unread = s != "nvd" or not data.get("configs")
        if unread:  # Red Hat speaks about its products in the records of others, next to CISA
            rows += [(str(a.get("vendor") or ""), str(a.get("product") or "")) for x in data.get("adp") or [] if isinstance(x, dict) for a in x.get("affectedData") or [] if isinstance(a, dict)]
        for vendor, prod in set(rows):
            # the names the catalogue gives, else the CPE's, as the matching itself judges them (eval_cna) – also in the
            # NVD's records: many are never analysed, and have no configuration that could find the product
            for word in {*name_words(prod), "*" + " ".join(name_words(vendor))}:
                for wv, want, p, nvd in ix.by_word.get(word, ()):
                    if p["key"] not in cands and (nvd or s != "nvd") and (unread or p.get("cna")) and cna_named(vendor, prod, wv, want):
                        cands[p["key"]] = p
        if rows:
            cands |= {p["key"]: p for p in ix.suites if of_suite(p, data)}
    return {k for k, p in cands.items() if evaluate(p, s, adv["data"], None) is not None}


def _same(old: VendorAdvisory | None, a: dict) -> bool:
    return old is not None and old.updated_at == a.get("updated_at") and old.data == a.get("data") and old.cves == a.get("cves") and old.title == a.get("title")


def _same_owner(old: VendorAdvisory | None, a: dict) -> bool:
    """Whether `a` may replace the stored record: always, except a CSAF record of another publisher (another name or
    another publisher namespace) – a CSAF provider or a story never overwrites the advisory of someone else."""
    if old is None or old.source != "csaf" or a.get("source") != "csaf":
        return True
    od, nd = old.data or {}, a.get("data") or {}
    if (od.get("publisher") or "") != (nd.get("publisher") or ""):
        return False
    return not (od.get("provider") and nd.get("provider") and od["provider"] != nd["provider"])


async def store(db: AsyncSession, advs: list[dict], ix: Index, skipped: list[str] | None = None) -> int:
    """Advisories as they are now (insert or replace) and their products; returns how many changed. Batches of
    STORE_BATCH: what changed is found by reading and linked off the event loop first, then written in one short
    transaction each – the database is never held while products are matched. Each advisory is written under a
    savepoint of its own: one the database refuses is left out (logged, its id added to `skipped`) instead of taking
    the batch – and the source's cursor – down with it. An advisory stored before whose content changed becomes a
    revision (app/advisory_changes.py) – with events for the followed products it concerns."""
    await dbm.release(db)  # the caller's pending state goes first, on its own
    changed = 0
    touched: set[str] = set()  # the products whose view changes (linked before or now)
    known_keys = [p["key"] for p in ix.products]
    targets: dict[str, dict] | None = None  # the followed products and versions – read once, when a stored one comes again
    poc_moved: list[str] = []  # CVEs whose SSVC "poc" came or went: the news naming them get their topics again
    rerated: set[str] = set()  # products of records rated anew by a parser fix (_change_plans): their ratings taken quietly
    written_cves: list[str] = []  # CVE records written: a coordinator's document naming one is rated by it (cve_ratings)
    rerated_cves: list[str] = []  # … of them those rated anew
    for i in range(0, len(advs), STORE_BATCH):
        part = list({a["id"]: a for a in advs[i : i + STORE_BATCH]}.values())
        ids = [a["id"] for a in part]
        olds = {o.id: o for o in await db.scalars(select(VendorAdvisory).where(VendorAdvisory.id.in_(ids)).execution_options(populate_existing=True))}
        todo = [a for a in part if not _same(olds.get(a["id"]), a)]
        for a in [a for a in todo if not _same_owner(olds.get(a["id"]), a)]:
            # a CSAF record is replaced only by its own publisher (security review 0.1.26 H2)
            log.warning("vendor: advisory %s not replaced: another publisher (%s)", str(a["id"])[:120], str((a.get("data") or {}).get("publisher"))[:60])
            if skipped is not None:
                skipped.append(str(a["id"]))
            todo.remove(a)
        if not todo:
            continue
        linked: dict[str, set[str]] = {}
        for prod, aid in (await db.execute(select(VendorAdvisoryProduct.product, VendorAdvisoryProduct.advisory_id).where(VendorAdvisoryProduct.advisory_id.in_([a["id"] for a in todo])))).all():
            linked.setdefault(aid, set()).add(prod)
            touched.add(prod)
        again = [a["id"] for a in todo if a["id"] in olds]
        prev: dict[str, tuple] = {}
        if again:
            if targets is None:
                targets = await change_targets(db)
            states = {s.advisory_id: s for s in await db.scalars(select(VendorAdvisoryState).where(VendorAdvisoryState.advisory_id.in_(again)))}
            for aid in again:
                o, s_ = olds[aid], states.get(aid)
                prev[aid] = (o.source, o.severity, o.cvss, list(o.cves or []), o.data, (s_.facts, s_.revision) if s_ is not None else None)
        # control characters out of everything written (the parsers clean already – this also covers other callers)
        links = await asyncio.to_thread(lambda todo=todo: [(src.clean(a), link(a, ix)) for a in todo])
        plans = await asyncio.to_thread(_change_plans, links, prev, linked, targets or {}) if prev else {}
        for _, keys in links:
            touched.update(keys)
        now = datetime.now(UTC)
        for a, keys in links:
            row = {k: a.get(k) for k in ("id", "source", "ident", "title", "summary", "url", "cves", "cvss", "severity", "published_at", "updated_at", "data")}
            row["exploited"] = bool(a.get("exploited"))
            row["fetched_at"] = now
            plan = plans.get(a["id"])
            try:
                async with db.begin_nested():
                    stmt = pg_insert(VendorAdvisory).values(**row)
                    await db.execute(stmt.on_conflict_do_update(index_elements=["id"], set_={k: v for k, v in row.items() if k != "id"}))
                    # only the links of the products this index knows: a product added (by CPE) after the index was
                    # built keeps what its relink found – the round's next store() must not take it away again
                    await db.execute(delete(VendorAdvisoryProduct).where(VendorAdvisoryProduct.advisory_id == a["id"], VendorAdvisoryProduct.product.in_(known_keys)))
                    if keys:
                        await db.execute(pg_insert(VendorAdvisoryProduct).on_conflict_do_nothing(), [{"product": k, "advisory_id": a["id"]} for k in keys])
                    if plan is not None:
                        await _write_plan(db, a, plan, now)
            except DBAPIError as exc:
                log.warning("vendor: advisory %s not stored: %s", str(a.get("id"))[:120], str(exc.orig if exc.orig is not None else exc).splitlines()[0][:160])
                if skipped is not None:
                    skipped.append(str(a.get("id")))
                continue
            changed += 1
            if a.get("source") in CVE_SOURCES:
                written_cves.append(str(a.get("ident") or "").upper())
            if plan is not None and "rerated" in plan:
                rerated.update(plan["rerated"])
                if a.get("source") in CVE_SOURCES:
                    rerated_cves.append(str(a.get("ident") or "").upper())
            if a.get("source") == "cvelist" and _ssvc_poc(olds[a["id"]].data if a["id"] in olds else None) != _ssvc_poc(a.get("data")):
                poc_moved.append(str(a.get("ident") or ""))
        await db.commit()
    # the products of a coordinator's document naming a CVE written here: their findings are rated by its record too
    # (cve_ratings) – their views are recomputed, and a re-rating is taken quietly there as well
    touched |= await _csaf_naming(db, written_cves)
    rerated |= await _csaf_naming(db, rerated_cves)
    if rerated:
        await unprime(db, rerated)
    if changed:
        bump(touched)
    if poc_moved:
        from app import news

        await news.retopic_cves(db, poc_moved)  # "Exploit veröffentlicht" (news.exploit_cves)
        await db.commit()
    return changed


async def _csaf_naming(db: AsyncSession, cves: list[str]) -> set[str]:
    """The products linked to a CSAF document that names one of these CVEs (the GIN index on cves)."""
    out: set[str] = set()
    for i in range(0, len(cves), 1000):
        part = sorted(set(cves[i : i + 1000]))
        q = select(VendorAdvisoryProduct.product).join(VendorAdvisory, VendorAdvisory.id == VendorAdvisoryProduct.advisory_id).where(VendorAdvisory.source == "csaf", VendorAdvisory.cves.op("?|")(pg_array(part)))
        out.update(await db.scalars(q.distinct()))
    return out


def _ssvc_poc(data: dict | None) -> bool:
    ssvc = (data or {}).get("ssvc") if isinstance(data, dict) else None
    return isinstance(ssvc, dict) and str(ssvc.get("exploitation") or "").lower() == "poc"


async def change_targets(db: AsyncSession) -> dict[str, dict]:
    """The followed products (switched on) with their versions – what a revision is judged against (advisory_changes)."""
    fs = await follows(db)
    vers = await versions_of(db, [f.id for f in fs])
    out: dict[str, dict] = {}
    for f in fs:
        p = product_of(f)
        if p is not None:
            vs = [{"id": str(v.id), "version": v.version, "label": v.label or ""} for v in vers.get(f.id, [])]
            out[f.product] = {"key": f.product, "label": p.get("label") or f.product, "product": p, "versions": vs, "baseline": f.baseline_at is None}
    return out


def _stamped(facts: dict, source: str) -> dict:
    return {**facts, "v": changes_svc.EXTRACT_V, "p": changes_svc.PARSER_V.get(source, 1)}


def _change_plans(links: list[tuple[dict, set[str]]], prev: dict[str, tuple], linked: dict[str, set[str]], targets: dict[str, dict]) -> dict[str, dict]:
    """(Off the event loop) per advisory stored before: its facts now and – when the content changed – the revision
    (diff, impact, the followed products it concerns). Silent (facts set anew, no revision): another parser version of
    the source, a CSAF provider's first fill, a batch where most known advisories changed at once (a reformat)."""
    plans: dict[str, dict] = {}
    for a, keys in links:
        if a["id"] not in prev:
            continue
        source, sev, cvss, cves, data, state = prev[a["id"]]
        new = changes_svc.facts_of(source, a.get("severity"), a.get("cvss"), a.get("cves"), a.get("data"))
        stored = state[0] if state is not None else None
        if stored and stored.get("v") == changes_svc.EXTRACT_V:
            before = stored
        else:  # no state yet (stored before 0.1.32) or another extractor: the stored record, read as now
            before = changes_svc.facts_of(source, sev, cvss, cves, data)
        if changes_svc.rerated(source, data, a.get("data")):
            # Palo Alto's record of the parser before 0.1.57, which rated by the CVSS base: the vendor's own rating now
            # (its threat score) is no revision and no event – what else changed in the same record still is
            before = {**before, "sev": new["sev"], "cvss": new["cvss"]}
        silent = changes_svc.reparsed(source, stored, data, a.get("data")) or bool((a.get("data") or {}).get("initial"))
        merged = new if silent else changes_svc.merge(before, new)  # silent: as the source says now, nothing kept
        facts = _stamped(merged, source)
        plan = {"facts": facts, "revision": state[1] if state is not None else 1, "change": None, "write": stored != facts}
        whole = isinstance(data, dict) and bool(data.get("old_limit"))  # stored cut before 0.1.62, read again
        if whole or (changes_svc.rerated(source, data, a.get("data")) and (sev, cvss) != (a.get("severity"), a.get("cvss"))):
            # rated anew by a parser fix: its products' next evaluation takes their findings' ratings as they are then
            # (unprime: no "jetzt höher eingestuft", a confirmation stays – finding_confirm.check)
            plan["rerated"] = sorted((linked.get(a["id"]) or set()) | keys)
        if not silent:
            diff = changes_svc.diff(before, merged)
            tg = [targets[k] for k in sorted((linked.get(a["id"]) or set()) | keys) if k in targets]
            impact, relevant = changes_svc.impacts(tg, source, data, a.get("data")) if tg else ([], set())
            if diff or impact:
                plan["change"] = {"diff": diff, "impact": impact, "relevant": relevant, "targets": tg, "products": sorted((linked.get(a["id"]) or set()) | keys)}
        plans[a["id"]] = plan
    n = sum(1 for p in plans.values() if p["change"])
    if n >= changes_svc.MASS_MIN and n >= changes_svc.MASS_SHARE * len(plans):
        log.warning("vendor: %d of %d known advisories changed at once – taken as a reformatted source, no revisions", n, len(plans))
        for p in plans.values():
            p["change"] = None
    return plans


async def _write_plan(db: AsyncSession, a: dict, plan: dict, now: datetime) -> None:
    """The advisory's facts (and, with a change, its revision and events) – inside the advisory's savepoint."""
    revision, changed_at = plan["revision"], None
    if plan["change"]:
        c = plan["change"]
        revision = await changes_svc.next_revision(db, a["id"], revision + 1)
        changed_at = now
        await changes_svc.record(db, a, revision=revision, changes=c["diff"], impact=c["impact"], products=c["products"], targets=c["targets"], relevant=c["relevant"], now=now)
    elif not plan["write"]:
        return
    values = {"advisory_id": a["id"], "facts": plan["facts"], "revision": revision, "changed_at": changed_at}
    set_ = {"facts": plan["facts"], "revision": revision, **({"changed_at": changed_at} if changed_at else {})}
    await db.execute(pg_insert(VendorAdvisoryState).values(**values).on_conflict_do_update(index_elements=["advisory_id"], set_=set_))


def _skipped_note(st: VendorFetch, skipped: list[str]) -> None:
    """After a fetch that worked: records the database refused show as the query's error (Quellen mit Fehlern) – the
    others are stored and the cursor moved on."""
    if skipped:
        st.error = f"format: {len(skipped)} record(s) not stored, e.g. {skipped[0]}"[:200]


RELINK_BATCH = 2000


def _jp_string(text: str) -> str:
    """A string literal for a SQL/JSON path expression."""
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _relink_candidates(product: dict):  # noqa: ANN202
    """Which stored advisories can concern the product at all – decided by PostgreSQL on the JSONB, so only those are
    shipped and matched in Python (not 60k NVD records as JSON text: following a product took ~1 s). Every advisory of
    the vendors' own sources (a few hundred); NVD records only where a configuration names one of its CPEs (as written
    in the catalogue and without CPE escapes), the CNA data names a word of its CNA product names or the description its
    suite. link() decides (test_relink: both agree over the whole catalogue)."""
    paths = []
    for c in product.get("cpes") or []:
        for form in dict.fromkeys((c, c.replace("\\", ""))):
            paths.append(f"$.configs[*].nodes[*].cpeMatch[*].criteria ? (@ starts with {_jp_string(f'cpe:2.3:{form}:')})")
            paths.append(f"$.adp[*].affectedData[*].cpes[*] ? (@ starts with {_jp_string(f'cpe:2.3:{form}:')})")  # cvelist: CISA's ADP

    def word_of(want: str) -> str | None:
        words = [w for w in name_words(want.rstrip("*")) if w != "and"]
        return max(words, key=len) if words else None  # name_matches needs every word of the wanted name: the longest is the rarest

    for vendor, want in product.get("cna") or []:
        name, field = (vendor, "vendor") if want.strip("*") == "" else (want, "product")  # every product of the vendor (Go's packages)
        if word := word_of(name):
            paths += [f"$.{k}[*].affectedData[*].{field} ? (@ like_regex {_jp_string(re.escape(word))} flag \"i\")" for k in ("cna", "adp")]
    conds = [VendorAdvisory.data.op("@?")(cast(literal(pth), JSONPATH)) for pth in paths]
    if not product.get("cna"):
        # records without a CPE configuration (cvelistV5's, the NVD's before its analysis): their rows are judged by the
        # CPE's names (link()) – only for them (a word of a CPE name like "server" is in thousands of NVD records)
        unread = or_(VendorAdvisory.source == "cvelist", not_(VendorAdvisory.data.op("@?")(cast(literal("$.configs[*]"), JSONPATH))))
        words = {w for _, want in cna_names(product) if (w := word_of(want))}
        for path in (f"$.{k}[*].affectedData[*].product ? (@ like_regex {_jp_string(re.escape(w))} flag \"i\")" for w in sorted(words) for k in ("cna", "adp")):
            conds.append(and_(unread, VendorAdvisory.data.op("@?")(cast(literal(path), JSONPATH))))
    for _eco, name in product.get("osv") or []:
        conds.append(VendorAdvisory.data.op("@?")(cast(literal(f"$.packages[*].name ? (@ == {_jp_string(str(name))})"), JSONPATH)))  # OSV: its packages
    if suite := product.get("suite"):  # named in the description, the row names the module (of_suite)
        conds.append(func.regexp_replace(VendorAdvisory.data["desc"].as_string(), r"\s+", " ", "g").icontains(f"product of {suite}", autoescape=True))
    return or_(VendorAdvisory.source.not_in(CVE_SOURCES), *conds)


async def relink(db: AsyncSession, product: dict, *, quiet: bool = False) -> int:
    """A product followed later (or added by CPE, or given more CPEs or names by a catalogue change): the stored
    advisories that concern it are linked now – the queries of other products may have brought them already. Only the
    candidates (_relink_candidates) are read, in batches as raw JSON text, decoded and matched off the event loop: a
    database with 60k NVD records never stalls the requests. `quiet`: the links it adds are quiet – a finding that
    exists only through them is shown, never notified (a catalogue change is no news, relink_catalog)."""
    one = index_of([product])
    have = set(await db.scalars(select(VendorAdvisoryProduct.advisory_id).where(VendorAdvisoryProduct.product == product["key"])))

    def match(rows: list) -> list[str]:
        hits = []
        for aid, source, raw in rows:
            if aid in have:
                continue
            data = json.loads(raw) if raw else {}
            data = data if isinstance(data, dict) else {}
            if source == "fortinet":
                names = list((data.get("products") or {}).keys())
            else:
                names = list(data.get("products") or []) + [x.get("name", "") for x in data.get("lines") or [] if isinstance(x, dict)]
            if product["key"] in link({"id": aid, "source": source, "data": data, "names": names}, one):
                hits.append(aid)
        return hits

    hits: list[str] = []
    # the candidates' ids in one pass over the table (PostgreSQL checks the JSONB), then their data in batches by id
    ids = [x for x in await db.scalars(select(VendorAdvisory.id).where(_relink_candidates(product)).order_by(VendorAdvisory.id)) if x not in have]
    await dbm.release(db)
    for i in range(0, len(ids), RELINK_BATCH):
        rows = (await db.execute(select(VendorAdvisory.id, VendorAdvisory.source, cast(VendorAdvisory.data, Text)).where(VendorAdvisory.id.in_(ids[i : i + RELINK_BATCH])))).all()
        hits += await asyncio.to_thread(match, rows)
        await dbm.release(db)  # the read transaction ends between batches
    if hits:
        await db.execute(pg_insert(VendorAdvisoryProduct).on_conflict_do_nothing(), [{"product": product["key"], "advisory_id": x, "quiet": quiet} for x in hits])
    await db.commit()
    added = len(hits)
    if added:
        bump([product["key"]])
    return added


LINES_SEEN = "vendor_lines_seen"  # settings row: {product key: where its release lines came from when it was last evaluated}
RELINK_STATE = "catalog_relink"  # settings row: {version, done: [product keys], complete}
RELINK_PRODUCTS = 10  # followed products relinked per round – a database with many products is done over a few rounds


async def relink_catalog(db: AsyncSession) -> int | None:
    """Once per catalogue version (catalog.yaml catalog_version): the followed products linked again against the stored
    advisories – a new catalogue can give a product names (CNA names, CPEs) its stored advisories carry, which only
    new or updated advisories would get linked by otherwise. RELINK_PRODUCTS a round; where it got to is kept (settings
    row RELINK_STATE), so a restart goes on, nothing is done twice; a product relinked already finds nothing new
    (relink skips links that are there). The links it adds are quiet: what appears only through them is the baseline
    – shown, not sent – as a catalogue rollout is no news, and an advisory linked this way is an old one (the round
    links new and updated advisories with the current catalogue anyway). None: nothing (left) to do."""
    version = catalog.catalog_version()
    state = await settings_store.get(db, RELINK_STATE)
    if state.get("version") == version and state.get("complete"):
        return None
    fs = [f for f in await follows(db, enabled_only=False) if not f.custom]
    if state.get("version") != version:
        state = {"version": version, "done": [], "complete": False}
        # what the new names bring is no news – also what their first queries fetch (app/catch_up.py)
        await catch_up.start(db, [f.product for f in fs if f.enabled and f.baseline_at is not None])
    done = set(state.get("done") or [])
    keys = sorted({f.product for f in fs})
    todo = [k for k in keys if k not in done]
    added = 0
    for k in todo[:RELINK_PRODUCTS]:
        if (p := catalog.product(k)) is not None:
            if n := await relink(db, p, quiet=True):
                await unprime(db, [k])  # the NVD's record may lead a finding now: its confirmation moves along
            added += n
        done.add(k)
    state = {"version": version, "done": sorted(done & set(keys)), "complete": len(todo) <= RELINK_PRODUCTS}
    await settings_store.put(db, RELINK_STATE, state)
    await db.commit()
    if added:
        log.info("vendor: catalogue %s – %d stored advisories linked to followed products (quiet)", version, added)
    return added


async def repair_advisory_cves(db: AsyncSession) -> int:
    """Palo Alto advisories stored before 0.1.4 kept only the CVE of their ID, not the others their title names – the
    NVD records of those were judged on their own (an advisory about two PHP CVEs, the second one shown as "possibly
    affected" although the vendor's fixed versions decide it). Run at start; changes nothing once repaired."""
    fixed = 0
    for a in await db.scalars(select(VendorAdvisory).where(VendorAdvisory.source == "paloalto")):
        want = src.pan_cves(a.ident, a.title or "", a.summary or "")
        if want != list(a.cves or []):
            a.cves = want
            fixed += 1
            # its facts are made again from the repaired record (advisory_changes) – the repair is no revision
            await db.execute(delete(VendorAdvisoryState).where(VendorAdvisoryState.advisory_id == a.id))
    if fixed:
        await db.commit()
        bump()
        log.info("vendor: %d Palo Alto advisories now list all their CVEs", fixed)
    return fixed


# ---------------------------------------------------------------- requests


_locks: dict[str, asyncio.Lock] = {}
# a host that answered 429/503 (NVD also 403): no request at all until then – for every caller (the round's other CPEs,
# the story details, the CPE search), not only the query that met it
_blocked: dict[str, float] = {}
BLOCK_DEFAULT = 600.0  # without Retry-After
BLOCK_MAX = 3600.0


def blocked_for(host: str) -> float:
    """Seconds this host is paused for (0: not paused)."""
    return max(0.0, _blocked.get(host, 0.0) - time.monotonic())


async def _gate(host: str, has_key: bool) -> None:
    """The host's minimum gap – one caller at a time (a CPE search during the round waits its turn instead of sending a
    second request into the same gap)."""
    lock = _locks.setdefault(host, asyncio.Lock())
    async with lock:
        if (left := blocked_for(host)) > 0:
            raise NewsError("rate_limited", "paused", timedelta(seconds=left))
        gap = NVD_GAP_KEY if host == "services.nvd.nist.gov" and has_key else GAPS.get(host, 2.0)
        last = max(news_svc._host_last.get(host, -1e9), _last.get(host, -1e9)) if host in SHARED_HOSTS else _last.get(host, -1e9)
        wait = gap - (time.monotonic() - last)
        if wait > 0 and transport is None:
            await asyncio.sleep(wait)
        _last[host] = time.monotonic()
        if host in SHARED_HOSTS:
            news_svc._host_last[host] = time.monotonic()


async def _state(db: AsyncSession, key: str) -> VendorFetch:
    """A query's state; a new one is pending (written with the next release/commit – not flushed into a transaction
    that would then wait on the network)."""
    st = await db.get(VendorFetch, key)
    if st is None:
        st = VendorFetch(key=key[:300], failures=0, items=0)
        db.add(st)
    return st


def _due(st: VendorFetch, now: datetime, force: bool) -> bool:
    if force and not (st.error or "").startswith("rate_limited"):
        return True
    return st.next_fetch_at is None or st.next_fetch_at <= now


def _ok(st: VendorFetch, every: timedelta, items: int | None = None, *, complete: bool = True) -> None:
    """The query worked. The validators of its answer (ETag / Last-Modified, held back by get()) are kept only when
    everything it lists was fetched: written earlier, a later failure or a cap left the rest behind a 304 until the
    feed itself changed (bug hunt 0.1.16 M8)."""
    now = datetime.now(UTC)
    st.failures, st.error, st.last_ok_at, st.next_fetch_at = 0, None, now, now + every
    st.first_ok_at = st.first_ok_at or now
    if items is not None:
        st.items = items
    pending = st.__dict__.pop("_validators", None)
    if pending is not None and complete:
        st.etag, st.last_modified = pending


def _fail(st: VendorFetch, exc: Exception, every: timedelta) -> NewsError:
    if not isinstance(exc, NewsError):
        exc = NewsError("format", type(exc).__name__)
    if exc.category == "rate_limited" and exc.detail == "paused":
        # not asked at all – the host pauses after another query's 429: no failure of this one, just later
        st.next_fetch_at = datetime.now(UTC) + (exc.wait or timedelta(minutes=10))
        st.error = "rate_limited: paused"
        return exc
    st.failures = (st.failures or 0) + 1
    pause = min(every, timedelta(hours=1)) * (2 ** min(st.failures, 6))
    if exc.category == "rate_limited":
        pause = max(pause, exc.wait or timedelta(hours=1))
    st.next_fetch_at = datetime.now(UTC) + min(pause, MAX_BACKOFF)
    st.error = (f"{exc.category}: {exc.detail}" if exc.detail else exc.category)[:200]
    log.info("vendor %s: %s", st.key, st.error)
    return exc


def _record(db: AsyncSession, st: VendorFetch, meter: source_health.Meter, *, exc: Exception | None = None, items: int = 0, parse_errors: int = 0) -> None:
    """The fetch's row for the source health (nothing when it never asked the network – e.g. the host paused)."""
    source_health.record(db, source_health.kind_of(st.key), st.key, ok=exc is None, meter=meter, exc=exc, items=items, parse_errors=parse_errors)


async def get(
    url: str,
    *,
    db: AsyncSession | None = None,
    st: VendorFetch | None = None,
    headers: dict | None = None,
    limit: int = news_svc.MAX_FEED_BYTES,
    has_key: bool = False,
    conditional: bool = True,
    only=None,  # noqa: ANN001
    timeout: float | None = None,
) -> bytes | None:
    """One GET through the news fetcher's hardened download. None: 304 (unchanged). Errors as NewsError. `only`: a check
    of the URL every request – redirects included – must pass (a CSAF provider's own hosts, an exploit list's host).
    `timeout`: seconds for the whole download (default: the feeds' DOWNLOAD_S).
    `db`: the caller's session – what it has pending is written first (`release`), so no write transaction waits on
    this host's gap or the download. `st` is updated only after the answer."""
    if db is not None:
        await dbm.release(db)
    host = urlsplit(url).hostname or ""
    await _gate(host, has_key)
    h = {"Accept": "application/json, application/xml;q=0.9, */*;q=0.1", **(headers or {})}
    if st is not None and conditional:
        if st.etag:
            h["If-None-Match"] = st.etag
        if st.last_modified:
            h["If-Modified-Since"] = st.last_modified
    asked = datetime.now(UTC)
    try:
        # a request with the NVD API key follows no redirect: httpx would send the apiKey header to any other host
        # (it strips only Authorization) – NVD's API answers directly (security review 0.1.16 L5)
        keyed = any(k.lower() == "apikey" for k in h)
        got = await news_svc.download(
            url, proxy=get_config().proxy, verify=tls_verify(), headers=h, limit=limit, transport=transport, follow_redirects=not keyed, only=only, timeout=timeout
        )
    finally:
        if st is not None:
            st.last_fetch_at = asked
    if got.status == 304:
        return None
    if got.status in (429, 503) or (got.status == 403 and host == "services.nvd.nist.gov"):
        wait = news_svc._retry_after(got.headers)
        _blocked[host] = time.monotonic() + min(BLOCK_MAX, max(30.0, wait.total_seconds() if wait else BLOCK_DEFAULT))
        raise NewsError("rate_limited", f"HTTP {got.status}", wait)
    if got.status >= 400 or (keyed and 300 <= got.status < 400):
        raise NewsError("http", f"HTTP {got.status}")
    if st is not None and conditional:
        # held back – _ok() writes them when the whole query worked (a store() in between commits the session)
        st.__dict__["_validators"] = ((got.headers.get("etag") or "")[:300] or None, (got.headers.get("last-modified") or "")[:100] or None)
    return got.body


# ---------------------------------------------------------------- one source each


async def sync_paloalto(db: AsyncSession, name: str, every: timedelta, ix: Index, force: bool) -> int | None:
    """Palo Alto's advisories of one product name, newest updated first, until the ones known from the last run."""
    st = await _state(db, f"paloalto:{name}")
    if not _due(st, datetime.now(UTC), force):
        return None
    changed, newest = 0, st.cursor
    skipped: list[str] = []
    meter = source_health.start()
    try:
        for page in range(1, PAN_MAX_PAGES + 1):
            body = await get(src.pan_url(name, page), db=db, st=st if page == 1 else None, conditional=page == 1)
            if body is None:
                break  # 304: nothing changed since the last run
            advs = src.parse_pan(body)
            if not advs:
                break
            newest = max([newest or "", *(a["updated_at"].isoformat() for a in advs if a["updated_at"])]) or newest
            changed += await store(db, advs, ix, skipped)
            if st.cursor and all(a["updated_at"] and a["updated_at"].isoformat() <= st.cursor for a in advs):
                break  # older than what the last run saw – the rest is known
            if len(advs) < 25:
                break
        st.cursor = newest
        _ok(st, every, changed)
        _skipped_note(st, skipped)
        _record(db, st, meter, items=changed)
    except Exception as exc:  # noqa: BLE001 - this source pauses, the others go on
        await db.rollback()
        st = await _state(db, f"paloalto:{name}")
        _record(db, st, meter, exc=_fail(st, exc, every))
    await db.commit()
    return changed


async def sync_fortinet(db: AsyncSession, every: timedelta, ix: Index, force: bool) -> int | None:
    """Fortinet's PSIRT RSS and the CSAF file of every advisory not stored yet (or updated since)."""
    st = await _state(db, "fortinet:rss")
    if not _due(st, datetime.now(UTC), force):
        return None
    changed = 0
    skipped: list[str] = []
    meter = source_health.start()
    try:
        body = await get(src.FORTI_RSS, db=db, st=st)
        if body is not None:
            items = src.parse_forti_rss(body)
            done, complete = 0, True
            for it in items:
                if not it["csaf"]:
                    continue
                known = await db.get(VendorAdvisory, f"fortinet:{it['ident']}")
                if known is not None and it["date"] and known.updated_at and known.updated_at >= it["date"]:
                    continue
                if done >= FORTI_MAX_CSAF:
                    complete = False  # the rest next round – the feed must not answer 304 then
                    continue
                done += 1
                try:
                    raw = await get(it["csaf"], db=db, conditional=False, limit=2 * 1024 * 1024)
                    if raw:
                        changed += await store(db, [src.parse_forti_csaf(raw, it)], ix, skipped)
                except NewsError as exc:
                    if exc.category == "rate_limited":
                        raise  # the whole source pauses – not one refused file after the other
                    complete = False
                    log.info("vendor fortinet %s: %s", it["ident"], exc.category)
            _ok(st, every, changed, complete=complete)
        else:
            _ok(st, every, changed)
        _skipped_note(st, skipped)
        _record(db, st, meter, items=changed)
    except Exception as exc:  # noqa: BLE001
        await db.rollback()
        st = await _state(db, "fortinet:rss")
        _record(db, st, meter, exc=_fail(st, exc, every))
    await db.commit()
    return changed


async def sync_veeam(db: AsyncSession, every: timedelta, ix: Index, force: bool) -> int | None:
    """Veeam's security KB feed (one request, conditional when the server sends ETag / Last-Modified): every KB
    article with its affected and fixed builds. Only articles that changed are written (store compares)."""
    st = await _state(db, "veeam:feed")
    if not _due(st, datetime.now(UTC), force):
        return None
    changed = 0
    meter = source_health.start()
    try:
        body = await get(src.VEEAM_FEED, db=db, st=st, headers={"Accept": "application/atom+xml, application/xml;q=0.9, */*;q=0.1"})
        if body is not None:
            advs = await asyncio.to_thread(src.parse_veeam, body)
            skipped: list[str] = []
            changed = await store(db, advs, ix, skipped)
            _ok(st, every, len(advs))
            _skipped_note(st, skipped)
        else:
            _ok(st, every)
        _record(db, st, meter, items=changed)
    except Exception as exc:  # noqa: BLE001 - this source pauses, the others go on
        await db.rollback()
        st = await _state(db, "veeam:feed")
        _record(db, st, meter, exc=_fail(st, exc, every))
    await db.commit()
    return changed


NVD_WINDOW_MAX = 20000  # records changed in one window: paged through completely up to this, else a full fetch next time
NVD_FULL_EVERY = timedelta(days=7)  # a full fetch: what NVD no longer lists for the CPE (rejected, CPE removed) goes


async def drop_advisories(db: AsyncSession, ids: list[str], *, withdrawn: bool = True) -> int:
    """Records NVD rejected (cvelistV5 too, OSV withdrew): no advisory any more – removed with their links. `withdrawn`:
    the source took it back – a last revision says so (advisory_changes; False: it only no longer says anything we can
    use)."""
    if not ids:
        return 0
    links = (await db.execute(select(VendorAdvisoryProduct.product, VendorAdvisoryProduct.advisory_id).where(VendorAdvisoryProduct.advisory_id.in_(ids)))).all()
    touched = {p for p, _ in links}
    ended = 0
    if withdrawn:
        # a watched CVE (CVE beobachten): its advisory withdrawn – said before the record goes
        gone = (await db.execute(select(VendorAdvisory.id, VendorAdvisory.source, VendorAdvisory.ident, VendorAdvisory.title, VendorAdvisory.cves).where(VendorAdvisory.id.in_(ids)))).all()
        await cve_watch.withdrawn(db, [tuple(r) for r in gone])
    if withdrawn and links:
        # a confirmed finding of a withdrawn advisory: the confirmation ends (app/finding_confirm.py)
        from app import finding_confirm

        ended = await finding_confirm.withdrawn(db, [(p, aid) for p, aid in links], {p: str((catalog.product(p) or {}).get("label") or p) for p, _ in links})
        linked: dict[str, set[str]] = {}
        for p, aid in links:
            linked.setdefault(aid, set()).add(p)
        await _side_changes(db, list(linked), linked, lambda a: [{"f": "withdrawn"}], gone=True)
    await db.execute(delete(VendorAdvisoryProduct).where(VendorAdvisoryProduct.advisory_id.in_(ids)))
    n = (await db.execute(delete(VendorAdvisory).where(VendorAdvisory.id.in_(ids)))).rowcount or 0
    await db.commit()
    if ended:
        from app import finding_confirm

        finding_confirm.changed()  # after the commit (API v1's cached lists)
    if touched:
        bump(touched)
    return int(n)


async def _side_changes(db: AsyncSession, ids: list[str], linked: dict[str, set[str]], what, *, gone: bool = False) -> int:  # noqa: ANN001
    """A revision of stored advisories that does not come with a new record: withdrawn (`gone` – no data afterwards) or
    listed in CISA's KEV. `what(advisory)` → its diff entries (none: no revision). Written with the caller's transaction."""
    targets = await change_targets(db)
    advs = list(await db.scalars(select(VendorAdvisory).where(VendorAdvisory.id.in_(ids))))
    states = {s.advisory_id: s for s in await db.scalars(select(VendorAdvisoryState).where(VendorAdvisoryState.advisory_id.in_(ids)))}
    now = datetime.now(UTC)
    n = 0
    for a in advs:
        entries = what(a)
        if not entries:
            continue
        keys = sorted(linked.get(a.id) or set())
        tg = [targets[k] for k in keys if k in targets]
        impact, relevant = await asyncio.to_thread(changes_svc.impacts, tg, a.source, a.data or {}, None if gone else a.data or {}) if tg else ([], set())
        st = states.get(a.id)
        revision = await changes_svc.next_revision(db, a.id, (st.revision if st is not None else 1) + 1)
        row = {"id": a.id, "source": a.source, "ident": a.ident, "title": a.title, "url": a.url, "severity": a.severity, "cves": a.cves or [], "data": a.data or {}}
        await changes_svc.record(db, row, revision=revision, changes=entries, impact=impact, products=keys, targets=tg, relevant=relevant, now=now)
        if not gone:
            facts = st.facts if st is not None and st.facts.get("v") == changes_svc.EXTRACT_V else _stamped(changes_svc.facts_of(a.source, a.severity, a.cvss, a.cves, a.data), a.source)
            values = {"advisory_id": a.id, "facts": facts, "revision": revision, "changed_at": now}
            await db.execute(pg_insert(VendorAdvisoryState).values(**values).on_conflict_do_update(index_elements=["advisory_id"], set_={"revision": revision, "changed_at": now}))
        n += 1
    return n


KEV_CHANGES_MAX = 300  # more new KEV entries at once: the catalogue was reloaded (not news) – no revisions


async def _kev_changes(db: AsyncSession, added: list[dict]) -> int:
    """New entries in CISA's KEV: a revision of each stored advisory naming one of their CVEs."""
    by_cve = {r["cve"]: r for r in added}
    rows = (
        await db.execute(
            select(VendorAdvisory.id, VendorAdvisory.cves)
            .where(VendorAdvisory.cves.op("?|")(pg_array(list(by_cve))))
            .where(VendorAdvisory.id.in_(select(VendorAdvisoryProduct.advisory_id)))
        )
    ).all()
    if not rows:
        return 0
    ids = [aid for aid, _ in rows]
    linked: dict[str, set[str]] = {}
    for p, aid in (await db.execute(select(VendorAdvisoryProduct.product, VendorAdvisoryProduct.advisory_id).where(VendorAdvisoryProduct.advisory_id.in_(ids)))).all():
        linked.setdefault(aid, set()).add(p)

    def what(a: VendorAdvisory) -> list[dict]:
        return [{"f": "kev", "cve": c, "added": by_cve[c].get("date_added") or "", "ransomware": bool(by_cve[c].get("ransomware"))} for c in a.cves or [] if c in by_cve][:5]

    return await _side_changes(db, ids, linked, what)


def cpe_key(cpe: str) -> str:
    """vendor:product of a catalogue CPE (part:vendor:product) without NVD's escapes – an escaped colon stays inside its
    field (a:mailcow:mailcow\\:_dockerized → mailcow:mailcow:_dockerized), the way the advisories' CPEs are read."""
    return ":".join(re.split(r"(?<!\\):", cpe)[1:3]).replace("\\", "")


async def _unlisted(db: AsyncSession, cpe: str, ix: Index, got: list[dict], complete: bool) -> int:
    """After a full fetch: stored NVD records of this CPE that NVD no longer lists for it (its configuration changed, the
    CPE was removed) – within the time the fetch covers – lose the links of the products that have this CPE. A record
    linked to nothing else goes. Never more than a tenth of what came back (an odd answer must not empty a product)."""
    plain = cpe.replace("\\", "")
    keys = [p["key"] for p in ix.by_cpe.get(cpe_key(cpe), [])]
    if not keys or not got:
        return 0
    seen = {a["id"] for a in got}
    oldest = None if complete else min((a["published_at"] for a in got if a.get("published_at")), default=None)
    stmt = (
        select(VendorAdvisory.id, cast(VendorAdvisory.data, Text))
        .join(VendorAdvisoryProduct, VendorAdvisoryProduct.advisory_id == VendorAdvisory.id)
        .where(VendorAdvisory.source == "nvd", VendorAdvisoryProduct.product.in_(keys))
        .distinct()
    )
    if oldest is not None:
        stmt = stmt.where(VendorAdvisory.published_at >= oldest)
    pattern = f"cpe:2.3:{plain}:"
    gone = [aid for aid, raw in (await db.execute(stmt)).all() if aid not in seen and pattern in (raw or "").replace("\\", "")]
    if not gone:
        return 0
    if len(gone) > max(20, len(seen) // 10):
        log.warning("vendor nvd:%s: %d stored records not listed any more – too many, left as they are", cpe, len(gone))
        return 0
    for i in range(0, len(gone), 500):
        part = gone[i : i + 500]
        await db.execute(delete(VendorAdvisoryProduct).where(VendorAdvisoryProduct.advisory_id.in_(part), VendorAdvisoryProduct.product.in_(keys)))
    orphans = [aid for aid in gone if not await db.scalar(select(VendorAdvisoryProduct.advisory_id).where(VendorAdvisoryProduct.advisory_id == aid).limit(1))]
    if orphans:
        await db.execute(delete(VendorAdvisory).where(VendorAdvisory.id.in_(orphans)))
    await db.commit()
    bump(set(keys))
    log.info("vendor nvd:%s: %d records no longer listed by NVD – unlinked", cpe, len(gone))
    return len(gone)


async def sync_nvd_cpe(db: AsyncSession, cpe: str, every: timedelta, ix: Index, key: str, force: bool) -> int | None:
    """All CVEs of one CPE (part:vendor:product): the first time (and weekly) the newest NVD_MAX_RESULTS, in between
    every record NVD changed since the last run (lastModStartDate, all pages of the window – none left out). Rejected
    records are removed; after a full fetch, records NVD no longer lists for the CPE are unlinked."""
    st = await _state(db, f"nvd:{cpe}")
    now = datetime.now(UTC)
    if not _due(st, now, force):
        return None
    match = f"cpe:2.3:{cpe}"
    has_key = bool(key)
    headers = {"apiKey": key} if key else {}
    changed = 0
    meter = source_health.start()

    short: list[str] = []  # pages with fewer records than announced: what is missing must not be passed over

    async def page(start: int, window: dict, rejected: list[str]) -> tuple[int, list[dict]]:
        body = await get(src.nvd_url(virtualMatchString=match, resultsPerPage=src.NVD_PAGE, startIndex=start, **window), db=db, headers=headers, limit=NVD_LIMIT, has_key=has_key, conditional=False)
        came: list[int] = []
        total, advs = await asyncio.to_thread(src.parse_nvd, body or b'{"vulnerabilities": []}', rejected, came)
        want = min(src.NVD_PAGE, max(0, total - start))
        if came and came[0] < want:
            short.append(f"{came[0]} of {want} records")
        return total, advs

    try:
        since = datetime.fromisoformat(st.cursor) if st.cursor else None
        full = since is None or now - since >= timedelta(days=119) or st.full_at is None or now - st.full_at >= NVD_FULL_EVERY
        window = {} if full else {"lastModStartDate": src.nvd_time(since - timedelta(minutes=5)), "lastModEndDate": src.nvd_time(now)}
        rejected: list[str] = []
        total, advs = await page(0, window, rejected)
        complete = total <= len(advs)
        if window and total > NVD_WINDOW_MAX:
            full, window, complete = True, {}, False  # more than a window should ever hold: the newest records instead
            total, advs = await page(0, {}, rejected)
        if total > len(advs):
            if window:
                # changed records: every page – none is thrown away, none left out (the cursor moves on only after all)
                for s in range(len(advs), total, src.NVD_PAGE):
                    advs += (await page(s, window, rejected))[1]
                complete = True
            else:
                # newest first: NVD lists oldest first – take the last pages, at most NVD_MAX_RESULTS records
                starts = list(range(max(0, total - NVD_MAX_RESULTS), total, src.NVD_PAGE))
                starts = [s for s in starts if s != 0][-((NVD_MAX_RESULTS // src.NVD_PAGE)) :]
                if total > NVD_MAX_RESULTS:
                    advs = []  # the first page holds the oldest ones – not kept when there are more than the cap
                complete = total <= NVD_MAX_RESULTS
                for s in reversed(starts):
                    advs += (await page(s, {}, rejected))[1]
        listed = advs  # what the full fetch listed – the base for _unlisted
        if full and not complete and since is not None and now - since < timedelta(days=119):
            # the full fetch holds only the newest NVD_MAX_RESULTS: what NVD changed since the last run among the older
            # records comes from the window as usual – else the cursor moved past those changes (bug hunt 0.1.16 M9)
            win = {"lastModStartDate": src.nvd_time(since - timedelta(minutes=5)), "lastModEndDate": src.nvd_time(now)}
            wtotal, wadvs = await page(0, win, rejected)
            for s in range(len(wadvs), min(wtotal, NVD_WINDOW_MAX), src.NVD_PAGE):
                wadvs += (await page(s, win, rejected))[1]
            advs = list({a["id"]: a for a in [*advs, *wadvs]}.values())
        known = set(await db.scalars(select(VendorAdvisory.id).where(VendorAdvisory.id.in_([a["id"] for a in advs])))) if window and advs else set()
        skipped: list[str] = []
        changed = await store(db, advs, ix, skipped)
        if st.last_ok_at is None:
            # a CPE asked for the first time – for a product followed before it is one the catalogue gained: the NVD's
            # records lead findings a cvelistV5 record led so far, their confirmations move along (finding_confirm.check)
            await unprime(db, [p["key"] for p in ix.products if cpe in (p.get("cpes") or [])])
        await drop_advisories(db, rejected)
        if short:
            # an incomplete answer: what came is stored, the cursor stays – the next run asks for the same time again
            raise NewsError("format", f"incomplete answer: {short[0]}")
        if full and st.full_at is not None:
            await _unlisted(db, cpe, ix, listed, complete)  # not on the very first fetch: nothing stored to compare yet
        st = await _state(db, f"nvd:{cpe}")
        st.cursor = now.isoformat()
        if full:
            st.full_at = now
        # records of the CPE: all on a full fetch, plus the new ones of a window (not the changed ones again)
        _ok(st, every, total if full else (st.items or 0) + len([a for a in advs if a["id"] not in known]))
        _skipped_note(st, skipped)
        _record(db, st, meter, items=changed)
    except Exception as exc:  # noqa: BLE001
        await db.rollback()
        st = await _state(db, f"nvd:{cpe}")
        _record(db, st, meter, exc=_fail(st, exc, every))
    await db.commit()
    return changed


async def sync_nvd_keyword(db: AsyncSession, product: dict, every: timedelta, ix: Index, key: str, force: bool) -> int | None:
    """New CVEs NVD has not analysed yet (no CPEs – a growing backlog): a keyword search of the last days, kept only
    where the CNA's affected data names the product. For a suite whose modules the NVD gives a name each (Oracle
    E-Business Suite: over 150) it is the search for all of them: without the window the first time and weekly."""
    words = _keyword_words(product)
    if not words:
        return None
    st = await _state(db, f"nvdkw:{product['key']}")
    now = datetime.now(UTC)
    if not _due(st, now, force):
        return None
    meter = source_health.start()
    full = bool(product.get("suite")) and (st.full_at is None or now - st.full_at >= NVD_FULL_EVERY)
    window = {} if full else {"pubStartDate": src.nvd_time(now - timedelta(days=KEYWORD_DAYS)), "pubEndDate": src.nvd_time(now)}

    async def page(start: int) -> tuple[int, list[dict]]:
        body = await get(
            src.nvd_url(keywordSearch=words, resultsPerPage=src.NVD_PAGE, startIndex=start or None, **window),
            db=db,
            headers={"apiKey": key} if key else {},
            limit=NVD_LIMIT,
            has_key=bool(key),
            conditional=False,
        )
        return await asyncio.to_thread(src.parse_nvd, body or b'{"vulnerabilities": []}')

    try:
        total, advs = await page(0)
        if full and total > len(advs):  # the newest NVD_MAX_RESULTS, as for a CPE (the NVD lists the oldest first)
            first = max(1, -(-(total - NVD_MAX_RESULTS) // src.NVD_PAGE))
            for s in range(first * src.NVD_PAGE, total, src.NVD_PAGE):
                advs += (await page(s))[1]
        # only records that concern a catalogue product (the CNA names it) – "PHP" finds every WordPress plugin too
        keep = await asyncio.to_thread(lambda: [a for a in advs if link(a, ix)])
        skipped: list[str] = []
        changed = await store(db, keep, ix, skipped)
        st = await _state(db, f"nvdkw:{product['key']}")
        if full:
            st.full_at = now
        _ok(st, every, len(keep))
        _skipped_note(st, skipped)
        _record(db, st, meter, items=changed)
    except Exception as exc:  # noqa: BLE001
        await db.rollback()
        st = await _state(db, f"nvdkw:{product['key']}")
        _record(db, st, meter, exc=_fail(st, exc, every))
        changed = 0
    await db.commit()
    return changed


async def kev_every(db: AsyncSession) -> timedelta:
    cfg = await config(db)
    return timedelta(hours=max(6, int(cfg.get("eol_every_h") or 24)))


async def kev_wanted(db: AsyncSession) -> bool:
    """Whether the KEV catalogue is fetched: for Vendor News' findings (switched on, something followed) – and for the
    news' topics ("Aktiv ausgenutzt" by CVE) while the news are switched on, also with nothing followed."""
    cfg = await config(db)
    if cfg.get("enabled", True) and await db.scalar(select(VendorFollow.product).where(VendorFollow.enabled.is_(True)).limit(1)) is not None:
        return True
    return bool((await news_svc.config(db)).get("enabled"))


async def _kev_by_news(db: AsyncSession) -> bool:
    """The news fetch the KEV (source cisa-kev switched on and healthy): one download feeds both (news.fetch_source →
    kev_received) – this fetch waits. A failing source (refused, the mirror too): Vendor News asks itself, daily."""
    if not (await news_svc.config(db)).get("enabled"):
        return False
    s = await db.scalar(select(NewsSource).where(NewsSource.key == news_svc.KEV_KEY))
    return s is not None and s.enabled and not s.failures


async def kev_store(db: AsyncSession, body: bytes) -> tuple[int, list[dict], bool]:
    """The whole catalogue from one KEV download: vendor_kev replaced; newly listed CVEs → a revision of the advisories
    naming them (not on the first fetch – the whole catalogue) and the topics of the stories naming them (on the first
    fetch: every story again, by the background job). (entries, newly listed, first fetch) – in the caller's transaction."""
    rows = await asyncio.to_thread(src.parse_kev, body)
    known = set(await db.scalars(select(VendorKev.cve)))
    kev_changed()  # (again after the caller's commit: kev_received, sync_kev)
    await db.execute(delete(VendorKev))
    if rows:
        await db.execute(pg_insert(VendorKev).on_conflict_do_nothing(), rows)
    added = [r for r in rows if r["cve"] not in known] if known else []
    if 0 < len(added) <= KEV_CHANGES_MAX:
        await _kev_changes(db, added)
    if not known and rows:
        await news_svc.topics_again(db)
    elif added:
        await news_svc.retopic_cves(db, [r["cve"] for r in added])
    return len(rows), added, not known


async def kev_received(db: AsyncSession, body: bytes) -> int:
    """The news fetched the KEV (200): the same body is Vendor News' catalogue – no second download. Its state counts as
    fetched (the daily fetch of its own waits a day)."""
    st = await _state(db, "kev")
    before = st.items or 0
    n, _, _ = await kev_store(db, body)
    _ok(st, await kev_every(db), n)
    st.last_fetch_at = datetime.now(UTC)
    st.error = None
    await db.commit()
    kev_changed()
    bump([])  # the views know the KEV entries of their CVEs (_shared): none is recomputed for an unrelated entry
    log.debug("vendor kev: %d entries from the news fetch (%+d)", n, n - before)
    return n


async def kev_checked(db: AsyncSession) -> None:
    """The news' KEV fetch answered 304: the catalogue is current – the state says so, the own fetch waits."""
    st = await _state(db, "kev")
    _ok(st, await kev_every(db))
    st.last_fetch_at = datetime.now(UTC)
    await db.commit()


async def sync_kev(db: AsyncSession, every: timedelta, force: bool) -> int | None:
    """CISA's KEV, daily – unless the news fetch it already (source cisa-kev on and healthy, see _kev_by_news). After
    a 403 of www.cisa.gov (bot protection) the same JSON from CISA's mirror on GitHub."""
    st = await _state(db, "kev")
    if not _due(st, datetime.now(UTC), force) or await _kev_by_news(db):
        return None
    meter = source_health.start()
    try:
        before = st.items or 0
        try:
            body = await get(src.KEV_URL, db=db, st=st, limit=news_svc.KEV_LIMIT)
        except NewsError as exc:
            if exc.detail != "HTTP 403":
                raise
            log.info("vendor kev: www.cisa.gov refused (403) – the catalogue from CISA's mirror on GitHub")
            body = await get(news_svc.KEV_MIRROR, db=db, st=st, limit=news_svc.KEV_LIMIT)
        if body is not None:
            n, _, _ = await kev_store(db, body)
            _ok(st, every, n)
            _record(db, st, meter, items=max(0, n - before) if before else 0)  # new entries (not the whole catalogue the first time)
            await db.commit()
            kev_changed()
            bump([])  # the views know the KEV entries of their CVEs (_shared)
        else:
            _ok(st, every)
            _record(db, st, meter)
    except Exception as exc:  # noqa: BLE001
        await db.rollback()
        st = await _state(db, "kev")
        _record(db, st, meter, exc=_fail(st, exc, every))
    await db.commit()
    return 0


async def sync_eol(db: AsyncSession, every: timedelta, force: bool) -> int | None:
    """endoflife.date's full product list (one request, ~3 MB): the catalogue with fresh release lines and dates."""
    st = await _state(db, "eol")
    if not _due(st, datetime.now(UTC), force):
        return None
    meter = source_health.start()
    try:
        had = st.items or 0
        body = await get(src.EOL_FULL, db=db, st=st, limit=16 * 1024 * 1024)
        if body is not None:
            eol = await asyncio.to_thread(src.parse_eol, body)
            cat = await asyncio.to_thread(catalog.build, eol)
            before = {f.product: _match_sig(p) for f in await follows(db, enabled_only=False) if not f.custom and (p := catalog.product(f.product))}
            await asyncio.to_thread(catalog.save_refreshed, cat)
            _ok(st, every, len(cat["products"]))
            _record(db, st, meter, items=max(0, len(cat["products"]) - had) if had else 0)
            await db.commit()
            bump()
            # a followed product with new CPEs or names: the stored advisories that concern it now are linked –
            # quietly, as after a catalogue update (relink_catalog): old advisories found anew are no news
            for key, sig in before.items():
                if (p := catalog.product(key)) is not None and _match_sig(p) != sig:
                    await catch_up.start(db, [key])
                    await relink(db, p, quiet=True)
        else:
            _ok(st, every)
            _record(db, st, meter)
    except Exception as exc:  # noqa: BLE001
        await db.rollback()
        st = await _state(db, "eol")
        _record(db, st, meter, exc=_fail(st, exc, every))
    await db.commit()
    return 0


def _match_sig(p: dict) -> tuple:
    """What linking a product depends on (a catalogue refresh may change it)."""
    return (tuple(p.get("cpes") or []), tuple(p.get("names") or []), tuple(map(tuple, p.get("cna") or [])), p.get("adv"))


def fetch_keys(product: dict, cfg: dict | None = None) -> list[str]:
    """The queries a followed product needs – their state says whether it was fetched once (baseline). `cfg`: the
    settings (the CSAF providers of its vendor only while they are switched on)."""
    keys = []
    if cfg is None or cfg.get("csaf", True):
        from app import csaf_providers

        keys += [f"csaf:{x['key']}" for x in csaf_providers.providers_for(product)]
    if product.get("adv") == "paloalto":
        keys += [f"paloalto:{n}" for n in product.get("names") or []]
    if product.get("adv") == "fortinet":
        keys.append("fortinet:rss")
    if product.get("adv") == "veeam":
        keys.append("veeam:feed")
    if product.get("scheme") not in ("distro",):
        keys += [f"nvd:{c}" for c in product.get("cpes") or []]
    return keys


def _keyword_words(product: dict) -> str | None:
    return (product.get("kw") or [product.get("label")])[0]


def _keyword_search(product: dict) -> bool:
    """Whether the round asks NVD's keyword search for the product (CVEs not analysed yet)."""
    return product.get("scheme") not in ("distro", "cloud") and bool(product.get("cna") or product.get("cpes")) and bool(_keyword_words(product))


async def active_keys(db: AsyncSession) -> set[str]:
    """The queries the round asks now (the source health: anything else in vendor_fetch is switched off – a product no
    longer followed, Vendor News off). As run_round: nothing at all while nothing is followed."""
    cfg = await config(db)
    from app import exploits

    kev = {"kev"} if await kev_wanted(db) else set()
    kev |= await exploits.active_keys(db, cfg)  # the exploit lists: as the KEV, and for the watched CVEs
    if not cfg.get("enabled", True):
        return kev
    from app import epss

    products = [p for f in await follows(db) if (p := product_of(f))]
    # EPSS: for the findings – and the CVEs of the stories, while their details are fetched (epss.wanted)
    extra = {epss.KEY} if cfg.get("epss", True) and (products or await epss.stories_on(db)) else set()
    if not products:
        return extra | kev
    keys = {"kev", "eol"}
    from app import release_sources

    keys |= {release_sources.fetch_key(p) for p in release_sources.wanted(products)}
    for p in products:
        keys.update(k[:300] for k in fetch_keys(p, cfg))
        if _keyword_search(p):
            keys.add(f"nvdkw:{p['key']}"[:300])
    from app import csaf_providers, cvelist, osv

    if cfg.get("csaf", True) and any(k.startswith("csaf:") for k in keys):
        keys.add(csaf_providers.AGGREGATOR_KEY)
    if cfg.get("cvelist", True):
        keys |= {cvelist.DELTA_KEY, cvelist.SINGLE_KEY}
    if cfg.get("osv", True) and any(p.get("osv") for p in products):
        keys.add(osv.KEY)
    return keys | extra


async def run_round(*, force: bool = False, only: str | None = None) -> dict:
    """What is due: KEV and endoflife.date daily, then per followed product its advisories and CVEs. `only`: the
    catalogue alone (admin's "Katalog aktualisieren")."""
    out: dict[str, int] = {}
    async with dbm.session() as db:
        cfg = await config(db)
        every = timedelta(hours=max(1, int(cfg.get("every_h") or 6)))
        eol_every = timedelta(hours=max(6, int(cfg.get("eol_every_h") or 24)))
        if only == "catalog":
            # the admin's "Katalog aktualisieren": also while Vendor News is switched off (the API said "ok")
            await sync_eol(db, eol_every, True)
            # the release sources of the followed products too (app/release_sources.py) – never of others
            from app import release_sources

            await release_sources.sync(db, [p for f in await follows(db) if (p := product_of(f))], eol_every, True)
            return {"catalog": 1}
        # the KEV also with nothing followed (or Vendor News off) while the news are on: their topics need it
        if await kev_wanted(db):
            await sync_kev(db, eol_every, force)
        # the exploit lists (app/exploits.py): daily, for the findings, the news' topics and the watched CVEs
        from app import exploits

        try:
            out |= await exploits.sync_all(db, force)
        except Exception:  # noqa: BLE001 - the exploit lists never stop the round
            await db.rollback()
            log.exception("exploit lists failed")
        if not cfg.get("enabled", True):
            return out
        fs = await follows(db)
        if not fs:
            return out  # nothing followed: no other request
        products = [p for f in fs if (p := product_of(f))]
        # every query's state in one read, held for the round: _state() then finds it in the session instead of asking
        # the database once per query (the session keeps loaded rows only while somebody holds them)
        held = list(await db.scalars(select(VendorFetch)))
        ix = await current_index(db)
        key = nvd_key(cfg)
        await sync_eol(db, eol_every, False)
        from app import release_sources  # release data endoflife.date lacks: GitHub releases, vendors' pages

        out |= await release_sources.sync(db, products, eol_every, force)
        try:
            if (r := await relink_catalog(db)) is not None:
                out["relink:catalog"] = r
        except Exception:  # noqa: BLE001 - the relink never stops the round; it goes on next round
            await db.rollback()
            log.exception("vendor: relinking after the catalogue change failed")
        names = list(dict.fromkeys(n for p in products if p.get("adv") == "paloalto" for n in p.get("names") or []))
        for n in names:
            if (r := await sync_paloalto(db, n, every, ix, force)) is not None:
                out[f"paloalto:{n}"] = r
        if any(p.get("adv") == "fortinet" for p in products):
            if (r := await sync_fortinet(db, every, ix, force)) is not None:
                out["fortinet"] = r
        if any(p.get("adv") == "veeam" for p in products):  # only with a Veeam product followed
            if (r := await sync_veeam(db, every, ix, force)) is not None:
                out["veeam"] = r
        cpes = list(dict.fromkeys(c for p in products if p.get("scheme") not in ("distro",) for c in p.get("cpes") or []))
        for c in cpes:
            if blocked_for("services.nvd.nist.gov"):
                break  # NVD refused (429): the other CPEs wait for the next round instead of asking into the pause
            if (r := await sync_nvd_cpe(db, c, every, ix, key, force)) is not None:
                out[f"nvd:{c}"] = r
                if not (await config(db)).get("enabled", True):
                    break  # switched off while that one was fetched
        for p in products:
            if not _keyword_search(p):
                continue
            if blocked_for("services.nvd.nist.gov"):
                break
            await sync_nvd_keyword(db, p, every, ix, key, force)
        out |= await sync_structured(db, cfg, products, every, ix, force)
        del held
    return out


async def sync_structured(db: AsyncSession, cfg: dict, products: list[dict], every: timedelta, ix: Index, force: bool) -> dict[str, int]:
    """The structured sources of the round (each switchable in the settings): the CSAF providers of the followed vendors,
    cvelistV5's hourly delta and the CVE records findings still lack (the NVD has not analysed them). EPSS and OSV come
    after the round (VendorLoop.round): they need the findings."""
    from app import csaf_providers, cvelist

    out: dict[str, int] = {}
    green = csaf_providers.green_allowed(cfg)
    try:
        # TLP:GREEN of a provider no longer allowed to bring it: gone before anything else is read (also with CSAF off)
        if n := await csaf_providers.purge_green(db, green):
            out["csaf:tlp_green_removed"] = n
    except Exception:  # noqa: BLE001 - tried again next round
        await db.rollback()
        log.exception("vendor: removing TLP:GREEN advisories failed")
    if cfg.get("csaf", True):
        for k, n in (await csaf_providers.sync_all(db, products, every, ix, force, green)).items():
            out[k] = n
    if cfg.get("cvelist", True):
        if (r := await cvelist.sync_delta(db, products, ix, force)) is not None:
            out[cvelist.DELTA_KEY] = r
        if (r := await cvelist.backfill(db, products, ix, force)) is not None:
            out[cvelist.SINGLE_KEY] = r
    return out


# ---------------------------------------------------------------- evaluation


SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass(frozen=True, slots=True)
class Kev:
    """One entry of CISA's KEV as the views read it (a plain copy: kept across requests, not tied to a session)."""

    cve: str
    vendor: str
    product: str
    name: str
    date_added: str
    due: str
    ransomware: bool


_kev_cache: dict[str, object] = {}  # "gen" → the KEV's generation, "rows" → {cve: Kev}
_kev_gen = [0]


def kev_changed() -> None:
    """The KEV table was written (kev_store): the cached copy is read again."""
    _kev_gen[0] += 1


async def kev_index(db: AsyncSession) -> dict[str, Kev]:
    """The KEV by CVE – read once per change of the table, not on every request (the overview, the badge and the
    counts each asked for all ~1500 rows)."""
    if _kev_cache.get("gen") == _kev_gen[0]:
        return _kev_cache["rows"]  # type: ignore[return-value]
    at = _kev_gen[0]
    rows = {k.cve: Kev(k.cve, k.vendor or "", k.product or "", k.name or "", k.date_added or "", k.due or "", bool(k.ransomware)) for k in await db.scalars(select(VendorKev))}
    if at == _kev_gen[0]:
        _kev_cache.update(gen=at, rows=rows)
    return rows


EUVD_TTL = 300.0  # seconds: the EUVD CVEs are read again at the latest then (a story removed by the retention)
_euvd_cache: dict[str, object] = {}  # "gen", "at", "cves"
_euvd_gen = [0]


def euvd_changed() -> None:
    """Stories were stored (news.store): the EUVD CVEs are read again with the next request."""
    _euvd_gen[0] += 1


async def euvd_cves(db: AsyncSession) -> frozenset[str]:
    """CVEs ENISA's EUVD lists as exploited – from the news (source enisa-euvd, if switched on): its own stories and
    those of the CISA KEV it carries too (the same CVE is one story, "also in"). Read once per change of the stories
    (euvd_changed) or EUVD_TTL – a request used to ask several times (1.9 ms, 3 200 buffers each)."""
    now = time.monotonic()
    if _euvd_cache.get("gen") == _euvd_gen[0] and now - float(_euvd_cache.get("at") or 0) < EUVD_TTL:
        return _euvd_cache["cves"]  # type: ignore[return-value]
    at = _euvd_gen[0]
    out: set[str] = set()
    euvd = await db.scalar(select(NewsSource.id).where(NewsSource.key == "enisa-euvd"))
    if euvd is not None:
        # its own stories and those it carries: two index lookups (an OR of both would read every story)
        own = select(NewsItem.cves).where(NewsItem.source_id == euvd)
        carried = select(NewsItem.cves).join(NewsItemSource, NewsItemSource.item_id == NewsItem.id).where(NewsItemSource.source_id == euvd)
        for cves in await db.scalars(own.union_all(carried)):
            out.update(str(c).upper() for c in cves or [])
    got = frozenset(out)
    if at == _euvd_gen[0]:
        _euvd_cache.update(gen=at, at=now, cves=got)
    return got


def stored_v(product: dict, text: str | None) -> V | None:
    """A stored version as the evaluation compares it (app/version_input.effective: "2019 CU15" for Exchange is
    15.2.1748; a version the product's rules refuse is None)."""
    eff = version_input.effective(product, text) if text else None
    return parse(product.get("scheme") or "generic", eff) if eff else None


# "unklare Altdaten": a "possible" whose reason is unclear data (no version bound, a list without the version, a line the
# data does not name, a version text of the source we cannot compare) – not one about the installed version itself –
# for a CVE published at least STALE_MARGIN before the installed release line came out (CVE-2009-3631 for TYPO3 13.4.37).
# Shown folded in the drawer, never counted, never notified. Exploited CVEs are never folded.
STALE_MARGIN = timedelta(days=365)
UNCLEAR = frozenset({"all_versions", "no_version", "not_listed", "line_not_listed", "unparsed_data"})


_SLOT = {"nvd": "nvd", "cvelist": "cve", "osv": "osv"}


def groups_of(advs: list[VendorAdvisory]) -> list[dict]:
    """One group per vulnerability: a vendor advisory with the CVE records of its CVEs (NVD, cvelistV5, OSV), or the
    CVE records of one CVE alone (NVD first, else cvelistV5)."""
    vendor = [a for a in advs if a.source not in CVE_SOURCES]
    groups: list[dict] = []
    by_cve: dict[str, dict] = {}
    for a in sorted(vendor, key=lambda x: x.published_at or datetime.min.replace(tzinfo=UTC)):
        g = {"primary": a, "nvd": [], "cve": [], "osv": []}
        groups.append(g)
        for c in a.cves or []:
            by_cve.setdefault(c, g)
    for src_ in CVE_SOURCES:  # NVD before cvelistV5 before OSV: the first record of a CVE without vendor advisory leads
        for a in advs:
            if a.source != src_:
                continue
            g = by_cve.get(a.ident)
            if g is None:
                g = by_cve[a.ident] = {"primary": a, "nvd": [], "cve": [], "osv": []}
                groups.append(g)
            elif g["primary"] is not a:
                g[_SLOT[src_]].append(a)
    return groups


def _first(xs: list, ident: str):  # noqa: ANN202
    return next((x for x in xs if x.ident == ident), None)


def cve_verdict(product: dict, nvd, cvl, osv, text: str | None) -> Verdict | None:  # noqa: ANN001
    """One CVE judged by its CVE records: the NVD where it analysed the CVE (CPE configurations); cvelistV5 (the CNA's
    current data, else CISA's ADP) where the NVD has no configuration or no record; the NVD's copy of the CNA data last.
    OSV (open-source packages) where these leave it open: it decides a "possibly" and names a missing fixed version."""
    if catalog_corrections.concern(product) and (data := catalog_corrections.of(product, next((x.ident for x in (nvd, cvl, osv) if x is not None), None))):
        return evaluate(product, "cvelist", data, text)  # the vendor's page says something else than the records
    r = None
    analysed = nvd is not None and bool((nvd.data or {}).get("configs"))
    if analysed:
        r = evaluate(product, "nvd", nvd.data or {}, text)
    if r is None and cvl is not None:
        r = evaluate(product, "cvelist", cvl.data or {}, text)
    if r is None and nvd is not None and not analysed:
        r = evaluate(product, "nvd", nvd.data or {}, text)
    if osv is not None and (r is None or r.status == "possible" or (r.status == "affected" and not r.fixed)):
        o = evaluate(product, "osv", osv.data or {}, text)
        if o is not None:
            if r is None or (r.status == "possible" and o.status in ("affected", "not_affected")):
                r = o
            elif r.status == "affected" and o.status == "affected" and o.fixed:
                r = Verdict(r.status, r.reason, o.fixed, r.detail)
    return r


def _cve_records(g: dict) -> dict[str, tuple]:
    """Per CVE of a group its records (NVD, cvelistV5, OSV) – computed once per group."""
    if (hit := g.get("_recs")) is not None:
        return hit
    out: dict[str, tuple] = {}
    for c in dict.fromkeys(x.ident for k in ("nvd", "cve", "osv") for x in g[k]):
        out[c] = (_first(g["nvd"], c), _first(g["cve"], c), _first(g["osv"], c))
    g["_recs"] = out
    return out


STORED_CVES = 30  # a stored CSAF document keeps its first 30 CVEs (story_details.csaf_advisory)


def _all_judged(a: VendorAdvisory, judged: set[str]) -> bool:
    """Every CVE of a third party's document has a record that judged the product (vendor_match.with_third_party). A
    document with the full STORED_CVES may name more than were stored: never complete."""
    cves = {str(c).upper() for c in a.cves or []}
    return bool(cves) and len(a.cves or []) < STORED_CVES and cves <= judged


def group_verdict(product: dict, g: dict, text: str | None) -> Verdict | None:
    """The verdict of one vulnerability for one version: the vendor decides; its CVE records (cve_verdict) only where the
    vendor's data does not. A third party's document (the BSI's CSAF) is no vendor: next to the CVE records it decides
    only where they do not (vendor_match.with_third_party). (Called very often by target_versions: the common groups –
    an NVD record alone, a vendor advisory with NVD records only – take the short way they always took.)"""
    a: VendorAdvisory = g["primary"]
    if not (g["cve"] or g["osv"] or catalog_corrections.concern(product)):
        verdict = evaluate(product, a.source, a.data or {}, text)
        if a.source == "nvd" or not g["nvd"]:
            return verdict
        extra = None
        judged: set[str] = set()  # the CVEs whose record judged the product
        for n in g["nvd"]:
            r = evaluate(product, "nvd", n.data or {}, text)
            extra = r if extra is None or (r and ORDER[r.status] > ORDER[extra.status]) else extra
            if r is not None:
                judged.add(n.ident.upper())
        if verdict is not None and verdict.detail.get("by") in THIRD_PARTY:
            return with_third_party(verdict, extra, _all_judged(a, judged))
        if verdict is None or (verdict.status not in ("affected", "not_affected") and extra is not None and ORDER[extra.status] > ORDER[verdict.status]):
            verdict = extra or verdict
        return verdict
    if a.source in CVE_SOURCES:
        nvd = a if a.source == "nvd" else None
        cvl = a if a.source == "cvelist" else _first(g["cve"], a.ident)
        osv = a if a.source == "osv" else _first(g["osv"], a.ident)
        return cve_verdict(product, nvd, cvl, osv, text)
    verdict = evaluate(product, a.source, a.data or {}, text)
    extra = None
    judged = set()
    for cve, (n, c, o) in _cve_records(g).items():
        r = cve_verdict(product, n, c, o, text)
        extra = r if extra is None or (r and ORDER[r.status] > ORDER[extra.status]) else extra
        if r is not None:
            judged.add(cve.upper())
    if verdict is not None and verdict.detail.get("by") in THIRD_PARTY:
        return with_third_party(verdict, extra, _all_judged(a, judged))
    if verdict is None or (verdict.status not in ("affected", "not_affected") and extra is not None and ORDER[extra.status] > ORDER[verdict.status]):
        verdict = extra or verdict
    return verdict


def _day(text: str | None) -> date | None:
    try:
        return date.fromisoformat(str(text or "")[:10])
    except ValueError:
        return None


def findings(
    product: dict,
    advs: list[VendorAdvisory],
    versions: list[VendorVersion],
    kev: dict,
    euvd: set[str],
    groups: list[dict] | None = None,
    epss: dict | None = None,
    rated: "dict[str, list[Adv]] | None" = None,
) -> list[dict]:
    """One row per vulnerability (a vendor advisory with the CVE records of its CVEs, or the records of one CVE alone),
    with a verdict per followed version – or "unversioned" when the product has no version. `epss`: CVE → score row.
    `rated`: CVE → its CVE records not linked to the product, for the rating only (cve_ratings)."""
    rated = rated or {}
    groups = groups if groups is not None else groups_of(advs)
    epss = epss or {}
    out = []
    targets: list[tuple[VendorVersion | None, str | None]] = [(v, v.version) for v in versions] or [(None, None)]
    lines = {text: line_of(product, text) for _, text in targets if text}
    for g in groups:
        a: VendorAdvisory = g["primary"]
        others = [*g["nvd"], *g["cve"], *g["osv"]] if g["cve"] or g["osv"] else g["nvd"]
        cves = list(dict.fromkeys([*(a.cves or []), *(c for n in others for c in n.cves or [])])) if others else list(dict.fromkeys(a.cves or []))
        all_advs = [a, *others]
        k = next((kev[c] for c in cves if c in kev), None)
        exploited = bool(k) or any(x.exploited for x in all_advs) or any(c in euvd for c in cves)
        first_pub = min((x.published_at for x in all_advs if x.published_at), default=None)
        rows = []
        for ver, text in targets:
            verdict = group_verdict(product, g, text)
            if verdict is None:
                continue
            if others:  # several records: the fix one of them names must hold for the finding (one alone: evaluate did)
                verdict = holding_fix(verdict, lambda fixed, g=g: group_verdict(product, g, fixed), text)
            if verdict.status == "possible" and verdict.reason in UNCLEAR and not exploited and text and first_pub is not None:
                line = lines.get(text)
                released = _day(line.get("releaseDate")) if line else None
                if released is not None and first_pub.date() <= released - STALE_MARGIN:
                    verdict = Verdict("stale", "predates_line", verdict.fixed, {"line": str(line["name"]), "released": released.isoformat()})
            rows.append((ver, text, verdict))
        if not rows:
            continue
        cvss, sev, nvd_own = rating([*all_advs, *(x for c in cves for x in rated.get(str(c).upper(), ()))] if rated else all_advs, cves)
        if exploited and SEV_RANK.get(sev, 0) < SEV_RANK["high"]:
            sev = "high"
        worst = max((r[2] for r in rows), key=lambda v: ORDER[v.status])
        data = a.data or {}
        top = max((epss[c] for c in cves if c in epss and epss[c].get("score") is not None), key=lambda e: e["score"], default=None) if epss else None
        ssvc = next(((x.data or {}).get("ssvc") for x in (a, *g["cve"]) if x.source == "cvelist" and (x.data or {}).get("ssvc")), None) if g["cve"] or a.source == "cvelist" else None
        out.append(
            {
                "id": a.id,
                "source": a.source,
                "ident": a.ident,
                "title": a.title,
                "headline": titles.headline(a.source, a.title or "", data.get("desc") or a.summary or "", data.get("cwe"), product.get("label") or ""),
                "summary": a.summary,
                "url": a.url,
                "also": [{"source": n.source, "ident": n.ident, "url": n.url} for n in others][:6],
                "cves": cves[:30],
                "cvss": cvss,
                # Palo Alto rates by its threat score (CVSS-BT, vendor_sources._pan_one): the CVSS base beside it
                "cvss_base": _base_beside(a, cvss),
                # NVD's own analysis where it differs from the rating that counts (the vendor's, the CNA's): "NVD 8.8"
                "cvss_nvd": nvd_own,
                "severity": sev,
                "exploited": exploited,
                "kev": {"added": k.date_added, "due": k.due, "ransomware": k.ransomware} if k else None,
                "euvd": any(c in euvd for c in cves),
                # FIRST EPSS: the CVE of the group most likely to be exploited in the next 30 days (epss.py)
                "epss": {"cve": top["cve"], "score": top["score"], "percentile": top["percentile"], "date": top["date"]} if top else None,
                "ssvc": ssvc,  # CISA's SSVC decision points (cvelistV5 ADP): exploitation, automatable, technical impact
                # a record stored cut by a version before 0.1.62 and not read again yet (evaluate: "list_cut")
                "unread": any((x.data or {}).get("old_limit") for x in all_advs),
                # an advisory a CSAF provider brought with its first fill: shown, never notified (csaf_providers) –
                # as a finding only links of the relink after a catalogue change make (relink_catalog)
                "quiet": bool(data.get("initial")) or all(getattr(x, "quiet", False) for x in all_advs),
                # from a CSAF provider's TLP:GREEN document (allowed per provider): labelled wherever it is shown or sent
                "tlp": "GREEN" if any((x.data or {}).get("tlp") == "GREEN" for x in all_advs) else None,
                "published_at": (a.published_at or a.updated_at).isoformat() if (a.published_at or a.updated_at) else None,
                "status": worst.status,
                "versions": [
                    {"id": str(ver.id) if ver else None, "version": text, "status": vd.status, "reason": vd.reason, "fixed": vd.fixed, "detail": vd.detail}
                    | ({"fixed_pre": True} if release_sources.is_prerelease(vd.fixed) else {})
                    for ver, text, vd in rows
                ],
            }
        )
    # the most relevant first; within the same status, exploitation and CVSS the newest first
    out.sort(key=lambda f: f["published_at"] or "", reverse=True)
    out.sort(key=lambda f: (-ORDER[f["status"]], not f["exploited"], -(f["cvss"] or 0)))
    return out


# ---------------------------------------------------------------- the rating of a finding
# "Hersteller zählt" (0.1.57): what counts is the rating of who publishes the vulnerability – the vendor's own advisory
# (Palo Alto, Fortinet, Veeam, a vendor's CSAF document: Siemens, Cisco, the CSAF providers) and the CNA's rating of
# each CVE (its CVE record, as cve.org shows it – the NVD record keeps it, vendor_sources._nvd_metrics). The NVD's own
# analysis, a coordinator's document (the BSI's WID) and CISA's ADP are a fallback: only for a CVE nobody of those rated.
# Before, the highest score of all records counted – NVD's 8.8 HIGH over GitLab's own 3.1 LOW (CVE-2025-2938), the
# BSI's one score for 11 CVEs over each of them.
VENDOR_OWN = ("paloalto", "fortinet", "veeam")


def _rated(x: VendorAdvisory) -> bool:
    return x.cvss is not None or SEV_RANK.get(x.severity or "", 0) > 0


def _rated_by(x: VendorAdvisory) -> str | None:
    """Whose rating a CVE record carries: "cna", "nvd" (NVD's own analysis), "adp" (CISA) – None for a record of the
    parser before 0.1.57, which does not say (it counts as it was stored, until its next fetch)."""
    data = x.data or {}
    if x.source == "cvelist":
        return data.get("rated") or ("adp" if data.get("cvss_from_adp") else "cna")
    r = data.get("rated")
    return r if isinstance(r, str) else None


def _counts(x: VendorAdvisory) -> bool:
    """The record's rating is the vendor's or the CNA's own word."""
    if x.source in VENDOR_OWN:
        return True
    if x.source == "csaf":
        return csaf_by(x.data or {}) == BY_VENDOR
    if x.source in ("nvd", "cvelist"):
        return _rated_by(x) in ("cna", None)
    return False  # OSV: no rating of its own


def _fallback(x: VendorAdvisory, cve: str) -> tuple[int, float | None, str] | None:
    """A rating of `cve` from a record that does not count by itself – (rank, CVSS, severity), the lowest rank first:
    NVD's own analysis, a coordinator's score of this CVE, CISA's ADP, a coordinator's one score of its document."""
    if x.source in ("nvd", "cvelist") and x.ident.upper() == cve:
        by = _rated_by(x)
        if by == "nvd":
            return 1, x.cvss, x.severity
        if by == "adp":
            return 3, x.cvss, x.severity
        return None
    if x.source == "csaf" and cve in {str(c).upper() for c in x.cves or []}:
        score = src._score(src._d((x.data or {}).get("scores")).get(cve))
        if score is not None:
            return 2, score, src.severity_of(score)
        return 4, x.cvss, x.severity
    return None


def rating(advs: list[VendorAdvisory], cves: list[str]) -> tuple[float | None, str, float | None]:
    """(CVSS, severity, NVD's own CVSS beside it) of a finding from its records (the vendor's advisory, the CVE records
    of its CVEs): the highest of the ratings that count – the vendor's own advisory (for each of its CVEs) and the CNA's
    rating of each CVE –, for a CVE none of them rated its best fallback (_fallback). What the NVD rates the finding
    (the highest of its CVEs, where it rates each of them) is returned where it differs, else None."""
    got: list[tuple[float | None, str]] = []
    covered: set[str] = set()
    # the vendor's own advisory first: for its CVEs a CVE record (NVD, cvelistV5) says nothing more – where the vendor
    # is the CNA it is the same word, only read another way (Palo Alto's cvelistV5 record of before 0.1.57 carries the
    # pure CVSS-B 8.7 beside the threat score 6.6 of its advisory, CVE-2026-0331), and another CNA's rating does not
    # outweigh the vendor's
    for x in advs:
        if x.source not in ("nvd", "cvelist") and _rated(x) and _counts(x):
            got.append((x.cvss, x.severity))
            covered |= {str(c).upper() for c in x.cves or []}
    cna = [x for x in advs if x.source in ("nvd", "cvelist") and _rated(x) and _counts(x) and x.ident.upper() not in covered]
    got += [(x.cvss, x.severity) for x in cna]
    covered |= {x.ident.upper() for x in cna}
    for c in dict.fromkeys(str(c).upper() for c in cves):
        if c in covered:
            continue
        best = None
        for x in advs:
            f = _fallback(x, c)
            if f is not None and (f[1] is not None or SEV_RANK.get(f[2] or "", 0) > 0) and (best is None or (f[0], -(f[1] or 0)) < (best[0], -(best[1] or 0))):
                best = f
        if best is not None:
            got.append((best[1], best[2]))
    if not got:  # nothing rated by the rule (a document without CVEs, of a coordinator): what the records say
        got = [(x.cvss, x.severity) for x in advs if _rated(x)]
    cvss = max((v for v, _ in got if v is not None), default=None)
    sev = max((s for _, s in got), key=lambda s: SEV_RANK.get(s or "", 0), default="info") or "info"
    # what the NVD rates the finding: only where it rates each of its CVEs (a part of them would say less than it seems)
    own = {x.ident.upper(): v for x in advs if x.source == "nvd" and (v := _nvd_own(x)) is not None}
    want = {str(c).upper() for c in cves}
    nvd = max(own[c] for c in want) if want and want <= own.keys() else None
    return cvss, sev, (nvd if nvd is not None and (cvss is None or abs(nvd - cvss) >= 0.05) else None)


async def cve_ratings(db: AsyncSession, advs: "list[Adv]", off: frozenset[str] = frozenset()) -> "dict[str, list[Adv]]":
    """The CVE records (NVD, cvelistV5) of the CVEs a coordinator's document names (the BSI's WID: "Node.js: Mehrere
    Schwachstellen" listed with Panorama) that are not linked to the product – read for the rating only: their CNA's
    rating counts for them (rating), not the document's one word for all. One query by id; a few columns."""
    have = {a.ident.upper() for a in advs if a.source in ("nvd", "cvelist")}
    want = sorted({str(c).upper() for a in advs if a.source == "csaf" and csaf_by(a.data or {}) != BY_VENDOR for c in a.cves or []} - have)
    if not want:
        return {}
    ids = [f"{s_}:{c}" for c in want for s_ in ("nvd", "cvelist") if s_ not in off]
    cols = (VendorAdvisory.id, VendorAdvisory.source, VendorAdvisory.ident, VendorAdvisory.cvss, VendorAdvisory.severity, VendorAdvisory.data["rated"].as_string(), VendorAdvisory.data["cvss_from_adp"].as_boolean(), cast(VendorAdvisory.data["nvd_own"], Text))
    out: dict[str, list[Adv]] = {}
    for i in range(0, len(ids), 1000):
        for aid, source, ident, cvss, sev, by, from_adp, own in await db.execute(select(*cols).where(VendorAdvisory.id.in_(ids[i : i + 1000]))):
            data: dict = {k: v for k, v in (("rated", by), ("cvss_from_adp", from_adp)) if v is not None}
            if own:
                data["nvd_own"] = json.loads(own)
            out.setdefault(str(ident).upper(), []).append(Adv(aid, source, ident or "", "", "", "", [ident], cvss, sev or "info", False, None, None, data))
    return out


def _nvd_own(x: VendorAdvisory) -> float | None:
    """What the NVD rates the CVE of an NVD record: its own analysis where it differs from the record's rating
    (data["nvd_own"]), else the rating it shows. None for a record of the parser before 0.1.57 (it does not say)."""
    data = x.data or {}
    if "rated" not in data:
        return None
    own = src._score(src._d(data.get("nvd_own")).get("cvss"))
    return own if own is not None else x.cvss


def _base_beside(a: VendorAdvisory, cvss: float | None) -> float | None:
    """The CVSS base a Palo Alto advisory keeps beside its rating (the threat score) – where the finding shows that
    rating (not another record's higher score) and the base differs from it; else None."""
    if a.source != "paloalto" or a.cvss is None or cvss is None or abs(a.cvss - cvss) >= 0.05:
        return None
    base = src._d((a.data or {}).get("base")).get("cvss")
    return float(base) if isinstance(base, int | float) and not isinstance(base, bool) and abs(base - cvss) >= 0.05 else None


# ---------------------------------------------------------------- the version to go to




def _fix_v(scheme: str, text: str | None) -> V | None:
    if not text:
        return None
    v = parse(scheme, text)
    if v is None and scheme != "veeam":  # "13.1 Patch 2" is no Veeam build – never read as one
        v = parse("generic", text) or _lead_v(text)
    return v


def _lead_v(text: str | None) -> V | None:
    """A release with a suffix the schemes do not read ("16.0.4305.5 CU27+GDR"): its numeric start."""
    t = catalog.lead(text or "")
    return parse("generic", t) if t else None


def _line_name(rels: list[dict], product: dict, v: V) -> str:
    """The release line of a version: endoflife.date's line, else its first two parts (Windows: three)."""
    scheme = product.get("scheme") or "generic"
    r = _line(rels, v, product) if rels else None
    if r is not None:
        return str(r["name"])
    # build scheme (ManageEngine): the builds are one sequence – 14.6 → 14.9 is an update, the major its line
    return ".".join(str(x) for x in v.key[: 3 if scheme == "windows" else 1 if scheme == "build" else 2])


def _line_order(product: dict):  # noqa: ANN202
    """How release lines are ordered from old to new: endoflife.date's by the line's release date (its own data – a
    line's start, and its names are not always versions: "23h2", "se"); a release source's by the line's version – its
    dates are only when a release was published or seen, so an older line's late backport (Wazuh 4.10.5 after 4.14.7)
    would make 4.10 "newer" than 4.14."""
    if catalog.releases(product.get("eol")):
        return lambda r: (r.get("releaseDate") or "",)
    return lambda r: (v.key if (v := parse("generic", str(r.get("name") or ""))) is not None else ())


def newest_line(product: dict, rels: list[dict]) -> dict | None:
    """The newest of the product's release lines that is maintained (all, when none is): `_line_order`."""
    if not rels:
        return None
    maintained = [r for r in rels if r.get("isMaintained") or not r.get("isEol")]
    return max(maintained or rels, key=_line_order(product))


def target_versions(product: dict, groups: list[dict], found: list[dict], versions: list[VendorVersion]) -> dict[str, dict]:
    """Per installed version the version to go to: the smallest version of its own release line that fixes the most of
    the vulnerabilities affecting it (each candidate checked with the same matching as the version itself – a PAN-OS
    hotfix branch fixes only its own base, a Veeam build only its line). Candidates: the fixed versions the findings
    name, the latest release of the line and of the newest line (endoflife.date). Kinds: none (nothing affects it) |
    update (`to` in the own line; `open` remain – `newer` a newer line that fixes some of them) | newer_line (only a
    newer line fixes anything) | no_fix. A pre-release a record names as the fix ("5.0.0-beta3") is never a target:
    where only one fixes what stays open, `prerelease` says so ({"to", "fixes"}: no stable fix yet)."""
    scheme = product.get("scheme") or "generic"
    rels = catalog.release_lines(product)
    by_id = {g["primary"].id: g for g in groups}
    newest = newest_line(product, rels)
    out: dict[str, dict] = {}
    for ver in versions:
        vid = str(ver.id)
        rows = [(f, r) for f in found for r in f["versions"] if r["id"] == vid]
        aff = [(f, r) for f, r in rows if r["status"] == "affected"]
        t: dict = {"kind": "none", "to": None, "line": None, "fixes": 0, "total": len(aff), "open": 0, "possible": sum(1 for _, r in rows if r["status"] == "possible"), "newer": None}
        out[vid] = t
        if not aff:
            continue
        t |= {"kind": "no_fix", "open": len(aff)}
        v = stored_v(product, ver.version)
        if v is None:
            continue
        cands: dict[V, None] = {}
        pre: dict[str, tuple[V, str]] = {}  # finding → the pre-release a record names as its fix
        for f, r in aff:
            if (c := _fix_v(scheme, r["fixed"])) is not None and c > v:
                if release_sources.is_prerelease(r["fixed"]):
                    pre[f["id"]] = (c, str(r["fixed"]))
                else:
                    cands.setdefault(c)
        own = _line(rels, v, product, ver.version) if rels else None
        for r in (own, newest):
            if r is not None and (c := _fix_v(scheme, r.get("latest"))) is not None and c > v:
                cands.setdefault(c)
        per_line: dict[str, list[V]] = {}
        for c in sorted(cands):
            per_line.setdefault(_line_name(rels, product, c), []).append(c)
        mine = _line_name(rels, product, v)
        ids = {f["id"] for f, _ in aff}
        fixed_by: dict[V, set[str]] = {}

        def fixes(c: V, want: set[str]) -> set[str]:
            # which of `want` this candidate fixes – each (candidate, finding) checked once
            got = fixed_by.setdefault(c, set())
            for fid in want - got - checked.setdefault(c, set()):
                checked[c].add(fid)
                vd = group_verdict(product, by_id[fid], as_installed(c.text, ver.version))
                if vd is None or vd.status == "not_affected":
                    got.add(fid)
            return got & want

        checked: dict[V, set[str]] = {}
        hint = {f["id"]: _fix_v(scheme, r["fixed"]) for f, r in aff}

        def fixes_all(c: V, want: list[str]) -> bool:
            # stops at the first one it does not fix (the likeliest first: the highest fixed version)
            got = fixed_by.setdefault(c, set())
            for fid in want:
                if fid in got:
                    continue
                if fid in checked.setdefault(c, set()):
                    return False
                checked[c].add(fid)
                vd = group_verdict(product, by_id[fid], as_installed(c.text, ver.version))
                if vd is None or vd.status == "not_affected":
                    got.add(fid)
                else:
                    return False
            return True

        def best_in(cs: list[V], want: set[str]) -> V | None:
            """The smallest candidate of one line that fixes everything its largest one fixes: a later release of a
            line fixes what an earlier one did. Searched from the highest fixed version the findings name (below it a
            release is still affected) – a few checks per finding instead of one per candidate and finding."""
            if not cs:
                return None
            top = fixes(cs[-1], want)
            if not top:
                return None
            order = sorted(top, key=lambda fid: hint.get(fid) or V((), ""), reverse=True)
            floor = max((h for fid in top if (h := hint.get(fid)) is not None and h <= cs[-1]), default=None)
            lo, hi = (bisect.bisect_left(cs, floor) if floor is not None else 0), len(cs) - 1
            lo = min(lo, hi)
            while lo < hi:
                mid = (lo + hi) // 2
                if fixes_all(cs[mid], order):
                    hi = mid
                else:
                    lo = mid + 1
            if not fixes_all(cs[lo], order):  # the floor guessed wrong (a fix outside the line): the largest is sure
                return cs[-1]
            return cs[lo]

        def best_other(want: set[str]) -> V | None:
            # newer lines: the nearest few and the newest – the one that fixes the most, the nearer one on a tie
            names = [ln for ln in per_line if ln != mine]
            names = list(dict.fromkeys(names[:3] + names[-1:]))
            got = [(c, len(fixes(c, want))) for ln in names if (c := best_in(per_line[ln], want)) is not None]
            return max(got, key=lambda x: (x[1], -names.index(_line_name(rels, product, x[0]))))[0] if got else None

        others = [gid for gid in by_id if gid not in ids]

        def introduced(c: V) -> dict[str, Verdict]:
            # vulnerabilities that do not affect the installed version but the candidate (a regression of a later
            # release): a target must not trade the known holes for new ones
            return {gid: vd for gid in others if (vd := group_verdict(product, by_id[gid], as_installed(c.text, ver.version))) is not None and vd.status == "affected"}

        def settle(c: V) -> tuple[V, int]:
            """`c`, or a later release of its line that fixes what `c` fixes and is not affected by anything new – found
            through the fixed versions the new ones name. Else `c` with the number of new ones."""
            want = fixes(c, ids)
            for _ in range(4):
                bad = introduced(c)
                if not bad:
                    return c, 0
                nxt = [h for vd in bad.values() if (h := _fix_v(scheme, vd.fixed)) is not None and h > c and not release_sources.is_prerelease(vd.fixed)]
                c2 = max(nxt) if nxt else None
                if c2 is None or _line_name(rels, product, c2) != _line_name(rels, product, c) or not want <= fixes(c2, want):
                    return c, len(bad)
                c = c2
            return c, len(introduced(c))

        c = best_in(per_line.get(mine, []), ids)
        if c is not None:
            c, new = settle(c)
            t |= {"kind": "update", "to": c.text, "line": mine, "fixes": len(fixes(c, ids)), "open": len(ids - fixes(c, ids))}
            rest = ids - fixes(c, ids)
            if rest and (n := best_other(rest)) is not None:
                t["newer"] = {"to": n.text, "line": _line_name(rels, product, n), "fixes": len(fixes(n, rest))}
        elif (c := best_other(ids)) is not None:
            c, new = settle(c)
            t |= {"kind": "newer_line", "to": c.text, "line": _line_name(rels, product, c), "fixes": len(fixes(c, ids)), "open": len(ids - fixes(c, ids))}
        else:
            new = 0
        if new:
            t["introduces"] = new  # the target is itself affected by these (no release of its line avoids them yet)
        if pre:
            # what neither the target nor the newer line fixes – and a record names a pre-release as its fix: said so
            # ("behoben erst in 5.0.0-beta3, einer Vorabversion"), never offered as the version to go to
            done = (fixes(to, ids) if (to := _fix_v(scheme, t["to"])) is not None else set()) | (
                fixes(nv, ids) if t["newer"] and (nv := _fix_v(scheme, t["newer"]["to"])) is not None else set()
            )
            left = [pre[fid] for fid in ids - done if fid in pre]
            if left:
                t["prerelease"] = {"to": max(left)[1], "fixes": len(left)}
    return out


def urgency(counts: dict, releases: list[dict]) -> str:
    """How urgent a followed product is, for the order of the overview: exploited (an actively exploited vulnerability
    affects a version) → critical → affected (also: a version without support) → possible (also: no version given,
    support ends soon) → info (a cloud service the vendor fixes) → ok."""
    if counts.get("exploited_affected"):
        return "exploited"
    if counts.get("critical_affected"):
        return "critical"
    if counts.get("affected") or any(r.get("eol_state") == "past" for r in releases):
        return "affected"
    if counts.get("possible") or counts.get("unversioned") or any(r.get("eol_state") == "soon" for r in releases):
        return "possible"
    if counts.get("service"):
        return "info"
    return "ok"


def _number(scheme: str, text: object) -> V | None:
    return parse(scheme, str(text or "")) or parse("generic", str(text or "")) or _lead_v(text)


MODEL = re.compile(r"(?i)[a-z][a-z+]*-")  # "paperwhite-5", "ultra-3": a model, its number is no release


def _line(rels: list[dict], v: V, product: dict | None = None, typed: str = "", today: date | None = None) -> dict | None:
    """The release line of a version: the line of that name (devices: "ultra-3"); else the deepest line name it starts
    with; else the line whose newest release it is, or whose newest release has its build (10.0.20348 ↔ 2022); else the
    line its build table or the product's editions name (Exchange 15.2.1748 ↔ "2019 CU15", SharePoint 16.0.5500 ↔ 2016).
    Several lines of one number – SQL Server 2016 and its service packs – are told apart by their builds; where nothing
    tells them apart (Windows Home/Pro, Enterprise, LTSC), `also` names the others with their support ends."""
    p = product or {}
    scheme = p.get("scheme") or "generic"
    said = {re.sub(r"[\s_]+", "-", t.strip().lower()) for t in (typed, v.text) if t}
    for r in rels:
        if said & {str(r.get(k) or "").lower().replace(" ", "-") for k in ("name", "label")}:
            return r
    # a model without the maker's name ("haiku-5-5" of "claude-haiku-5-5")
    if said and len(own := [r for r in rels if any(re.match(r"[a-z]", t) and str(r["name"]).lower().endswith("-" + t) for t in said)]) == 1:
        return own[0]
    cands = [(r, k) for r in rels if not MODEL.match(r["name"]) and (k := parse("generic", r["name"])) is not None and v.startswith(k)]
    if not cands and scheme != "generic":  # SAP's 7.58 is 758
        cands = [(r, k) for r in rels if (k := parse(scheme, r["name"])) is not None and v.startswith(k)]
    if cands:
        deepest = max(k.depth for _, k in cands)
        named = [r for r, k in cands if k.depth == deepest]
        plain = next((r for r in named if re.fullmatch(r"[\d.]+", r["name"])), None)
        if plain is not None:  # "13.0" and its "13.0-sp3"
            at = parse("generic", plain["name"])  # (2008 is "10.0", its service packs "10.0-sp4" and "10.00-sp3")
            named = [plain, *(r for r in rels if (m := re.match(r"([\d.]+)-", r["name"])) and parse("generic", m[1]) == at)]
        return _by_build(named, v, scheme, today)
    newest = [(r, lat) for r in rels if (lat := _number(scheme, r.get("latest"))) is not None]
    if hits := [r for r, lat in newest if lat.depth >= 2 and lat == v]:
        return _by_build(hits, v, scheme, today)
    if same := [r for r, lat in newest if lat.depth >= 3 and v.key[:3] == lat.key[:3]]:
        return _by_build(same, v, scheme, today)
    names = [*build_maps.names_of(str(p.get("key") or ""), v.text), *(e["name"] for e in p.get("editions") or [] if vendor_match.in_edition(scheme, e, v))]
    return next((r for n in names for r in rels if re.match(re.escape(r["name"]) + r"(?:\W|$)", n, re.I)), None)


EDITIONS_MAX = 5


def _by_build(rows: list[dict], v: V, scheme: str, on: date | None = None) -> dict:
    """Of lines with the same number the one whose builds the version is among: the newest release of a line ends them
    (SQL Server 13.0.6441 is above SP2's 13.0.5893 and not above SP3's 13.0.6500)."""
    if len(rows) == 1:
        return rows[0]
    ends = [(lat, r) for r in rows if (lat := _number(scheme, r.get("latest"))) is not None and lat.depth >= 3]
    if ends:
        above = [lat for lat, _ in ends if lat >= v]
        end = min(above) if above else max(lat for lat, _ in ends)
        rows = [r for lat, r in ends if lat == end]
    if len(rows) == 1:
        return rows[0]
    today = (on or datetime.now(UTC).date()).isoformat()
    supported = [r for r in rows if not r.get("isEol") and not (r.get("eolFrom") and r["eolFrom"][:10] <= today)]
    # the first that ends – an earlier one that has ended is named beside it
    own = min(supported, key=lambda r: r.get("eolFrom") or "9999") if supported else max(rows, key=lambda r: r.get("eolFrom") or "")
    if len(rows) > EDITIONS_MAX:
        return own  # one firmware for a whole family of devices
    return own | {"also": [{"name": r["name"], "label": r.get("label"), "eol_from": r.get("eolFrom")} for r in sorted(rows, key=lambda r: r.get("eolFrom") or "9999") if r["name"] != own["name"]]}


def line_of(product: dict, version: str | None) -> dict | None:
    """The release line (endoflife.date) an installed version belongs to, with its release date."""
    rels = catalog.product_releases(product)
    v = stored_v(product, version) if version and rels else None
    return _line(rels, v, product, version or "") if v is not None else None


def release_info(product: dict, version: str | None, today: date | None = None, known: known_versions.Known | None = None) -> dict | None:
    """Release line of a version (endoflife.date, else the product's release source, else the catalogue's own lines): latest
    in the line, a newer line, support and EOL dates (a release source has none – unknown). `source`: where the lines
    come from; the product's own answer (no version) names a release source also before its first fetch. Without any of
    them, `known` – the versions the product's records name – makes the lines ("records": no dates, and nothing says
    that their newest version is the newest there is). `none`: why the product has no lines (catalogue `no_lines`)."""
    rels = catalog.release_lines(product)
    derived = False
    if not rels:
        rels = known_versions.lines(product, known)
        derived = bool(rels)
    if not rels:
        if version is not None:
            return None
        src_, none = catalog.release_source(product), product.get("no_lines")
        return {"lines": [], "source": src_} | ({"none": none} if none else {}) if src_ or none else None
    today = today or datetime.now(UTC).date()
    scheme = product.get("scheme") or "generic"
    v = stored_v(product, version) if version else None
    line = _line(rels, v, product, version or "", today) if v is not None else None

    def state(d: str | None) -> str:
        if not d:
            return "unknown"
        try:
            at = date.fromisoformat(d[:10])
        except ValueError:
            return "unknown"
        return "past" if at <= today else "soon" if at - today < EOL_SOON else "ok"

    newest = newest_line(product, rels)
    order = _line_order(product)
    out: dict = {"lines": [{k: r.get(k) for k in ("name", "label", "latest", "latestDate", "releaseDate", "eolFrom", "eoasFrom", "isEol", "isLts", "isMaintained")} | {"eol_state": state(r.get("eolFrom")) if r.get("eolFrom") else ("past" if r.get("isEol") else "unknown")} for r in rels[:30]]}
    out["source"] = {"kind": "records"} if derived else catalog.release_source(product)
    if v is None:
        return out
    if line is None:
        out["line"] = None
        return out
    latest = parse(scheme, line.get("latest") or "") or parse("generic", line.get("latest") or "") or _lead_v(line.get("latest"))
    update = bool(latest is not None and latest > v and not v.startswith(latest))
    # "12.3.2" without its build (or "1.27" for nginx 1.27.3) may be the latest already – or not: neither "update" nor
    # "current"
    listed = derived or bool(line.get("listed")) or (out["source"] or {}).get("kind") == "catalog"
    unknown = bool(update and latest.startswith(v) and (listed or short_version(product, v.text)))
    # whether the version is the newest of its line can only be said with the whole build: endoflife.date names Windows'
    # lines by "10.0.26100" alone, and "2019 CU15" without its security update stands for several builds
    current = latest is not None and not update and not (scheme == "windows" and latest.depth < 4) and not short_version(product, v.text)
    eol_state = state(line.get("eolFrom")) if line.get("eolFrom") else ("past" if line.get("isEol") else "unknown")
    newer = None
    if newest is not None and newest["name"] != line["name"] and order(newest) > order(line) and newest.get("name") != line.get("name"):
        newer = {"name": newest["name"], "label": newest.get("label"), "latest": newest.get("latest")}
    out |= {
        "line": {"name": line["name"], "label": line.get("label"), "latest": line.get("latest"), "latest_date": line.get("latestDate"), "release_date": line.get("releaseDate"), "eol_from": line.get("eolFrom"), "eoas_from": line.get("eoasFrom"), "lts": line.get("isLts"), "listed": listed} | ({"also": line["also"]} if line.get("also") else {}),
        "update_available": update and not unknown,
        "update_unknown": unknown,
        "current": current,
        "eol_state": eol_state,
        "newer_line": newer,
    }
    return out


@dataclass(slots=True)
class Adv:
    """What the evaluation needs of a stored advisory – read as plain columns (no ORM objects kept in a session), the
    JSON decoded off the event loop."""

    id: str
    source: str
    ident: str
    title: str
    summary: str
    url: str
    cves: list
    cvss: float | None
    severity: str
    exploited: bool
    published_at: datetime | None
    updated_at: datetime | None
    data: dict
    quiet: bool = False  # its link to the product is quiet (relink_catalog)


_ADV_COLS = (
    VendorAdvisory.id,
    VendorAdvisory.source,
    VendorAdvisory.ident,
    VendorAdvisory.title,
    VendorAdvisory.summary,
    VendorAdvisory.url,
    cast(VendorAdvisory.cves, Text),
    VendorAdvisory.cvss,
    VendorAdvisory.severity,
    VendorAdvisory.exploited,
    VendorAdvisory.published_at,
    VendorAdvisory.updated_at,
    cast(VendorAdvisory.data, Text),
)


def _advs(rows: list) -> list[Adv]:
    out = []
    for r in rows:
        data = json.loads(r[12]) if r[12] else {}
        quiet = bool(r[13]) if len(r) > 13 else False
        out.append(Adv(r[0], r[1], r[2] or "", r[3] or "", r[4] or "", r[5] or "", json.loads(r[6]) if r[6] else [], r[7], r[8] or "info", bool(r[9]), r[10], r[11], data if isinstance(data, dict) else {}, quiet))
    return out


async def load_advs(db: AsyncSession, product: str) -> list[Adv]:
    rows = (
        await db.execute(
            select(*_ADV_COLS, VendorAdvisoryProduct.quiet).join(VendorAdvisoryProduct, VendorAdvisoryProduct.advisory_id == VendorAdvisory.id).where(VendorAdvisoryProduct.product == product)
        )
    ).all()
    return await asyncio.to_thread(_advs, rows)


@dataclass(slots=True)
class _View:
    key: tuple  # (epoch, soft generation, own generation, follow updated_at, versions) it was computed for
    cves: frozenset  # every CVE of the product's advisories
    shared: tuple  # the KEV entries and EUVD CVEs among them when it was computed (_shared)
    view: dict
    stale_since: float | None = None  # monotonic time a request first found it out of date


STALE_MAX = 300.0  # seconds: a view out of date longer than this is not shown any more – the request waits for the new one
_failed: dict[str, float] = {}  # product → when its last computation failed: no previous view shown until one succeeds


_views: dict[str, _View] = {}  # product → its last view (kept after a change: shown while the new one is computed)
_flight: dict[str, tuple[tuple, asyncio.Task]] = {}  # product → the computation running now (single flight)
_stamp = [0]
# a request that may show the previous view (the overview, the badge, the counts) waits this long for the new one –
# then shows the previous one; the new one is stored when it is ready (a full bump: 4–9 s for 48 products)
STALE_WAIT = 0.15


def _key(f: VendorFollow, vers: list[VendorVersion]) -> tuple:
    return (gen.epoch, _sgen.get(f.product, 0), _pgen.get(f.product, 0), f.updated_at, tuple((v.id, v.version, v.updated_at) for v in vers))


def _shared(cves: frozenset, kev: dict, euvd: "set[str] | frozenset[str]") -> tuple:
    """What a view shows of the shared lists – the KEV entries and EUVD CVEs of its own CVEs: a change of the lists
    that touches none of them keeps the view (KEV and EUVD are read on every request, the views are not)."""
    k = frozenset((c, x.date_added, x.due, x.ransomware) for c in kev.keys() & cves if (x := kev[c]) is not None)
    return (k, frozenset(cves & euvd) if euvd else frozenset())


def stale_deadline(wait: float | None) -> float | None:
    """The point in time a request that may show the previous view stops waiting for the new one (wait seconds)."""
    return None if wait is None else asyncio.get_running_loop().time() + wait


async def product_view(
    db: AsyncSession, f: VendorFollow, vers: list[VendorVersion], *, kev: dict | None = None, euvd: "set[str] | frozenset[str] | None" = None, deadline: float | None = None
) -> dict:
    """Everything the page shows of one followed product – cached until its advisories, its follow or versions, the
    KEV entries or EUVD CVEs of its CVEs change. Computed once at a time per product (concurrent requests wait for the
    same result). `deadline` (loop time, stale_deadline): a change for all (bump()) or of shown data only (soft) – the
    previous view is shown when the new one is not ready by then (stale while revalidate, stale_deadline); one of the product's own
    advisories, its follow or its versions changed: always the new one."""
    kev = kev if kev is not None else await kev_index(db)
    euvd = euvd if euvd is not None else await euvd_cves(db)
    key = _key(f, vers)
    hit = _views.get(f.product)
    if hit is not None and hit.key == key and hit.shared == _shared(hit.cves, kev, euvd):
        return hit.view
    now = time.monotonic()
    if hit is not None and hit.stale_since is None:
        hit.stale_since = now
    # the previous view only while the new one is on its way: not after a failed computation (the error shows, as
    # before 0.1.51 – never an old "not affected" without a hint), not when it has been out of date for STALE_MAX
    stale_ok = (
        deadline is not None
        and hit is not None
        and hit.key[2:] == key[2:]
        and f.product not in _failed
        and now - (hit.stale_since or now) < STALE_MAX
    )
    run = _flight.get(f.product)
    if run is None or run[0] != key:
        run = (key, asyncio.ensure_future(_refresh(f, vers, kev, euvd, key, background=stale_ok)))
        run[1].add_done_callback(_retrieved)
        _flight[f.product] = run
    task = run[1]
    if stale_ok and not task.done():
        # only what all products share changed (or data it shows): the previous view, unless the new one is quick
        left = deadline - asyncio.get_running_loop().time()
        if left <= 0:
            return hit.view
        try:
            return await asyncio.wait_for(asyncio.shield(task), left)
        except TimeoutError:
            return hit.view
    return await asyncio.shield(task)


def _retrieved(task: asyncio.Task) -> None:
    """A computation nobody waits for any more (the previous view was shown): its error is taken here (logged by
    _refresh) – no "Task exception was never retrieved"."""
    if not task.cancelled():
        task.exception()


def _background() -> asyncio.Semaphore:
    """Recomputations while the previous view is shown go one at a time: 48 at once (one request of the badge after a
    change for all) held the interpreter so long that the requests showing the previous views took seconds too."""
    loop = asyncio.get_running_loop()
    if _bg[0] is None or _bg[0][0] is not loop:
        _bg[0] = (loop, asyncio.Semaphore(1))
    return _bg[0][1]


_bg: list[tuple[asyncio.AbstractEventLoop, asyncio.Semaphore] | None] = [None]


async def _refresh(f: VendorFollow, vers: list[VendorVersion], kev: dict, euvd: "set[str] | frozenset[str]", key: tuple, *, background: bool = False) -> dict:
    """One computation of a view – stored by itself when it is done (also when nobody waits for it any more).
    `background`: the previous view is shown meanwhile – one such computation at a time (_background)."""
    try:
        if background:
            async with _background():
                view, cves = await _compute_view(f, vers, kev, euvd)
        else:
            view, cves = await _compute_view(f, vers, kev, euvd)
        _failed.pop(f.product, None)
        _eval_failures.pop(f"view:{f.product}", None)
        if _key(f, vers)[:3] == key[:3]:
            _views[f.product] = _View(key, cves, _shared(cves, kev, euvd), view)  # not when something changed meanwhile
        return view
    except Exception as exc:
        # no previous view any more for this product until a computation succeeds: the requests get the error (logged
        # with its traceback once, then rate-limited – a broken record fails every round and every page request)
        _failed[f.product] = time.monotonic()
        _log_failure(f"view:{f.product}", f"vendor view of {f.product} could not be computed", exc)
        raise
    finally:
        run = _flight.get(f.product)
        if run is not None and run[0] == key:
            _flight.pop(f.product, None)


_warm_on = [False]  # the vendor loop runs (main.py): a change for all recomputes the views in the background at once
_warm_task: list[asyncio.Task | None] = [None]
WARM_DELAY = 2.0  # seconds: several changes in a row (EPSS batches, a round) are one recomputation


def _warm_soon() -> None:
    if not _warm_on[0]:
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    if _warm_task[0] is None or _warm_task[0].done():
        _warm_task[0] = loop.create_task(_warm())


async def _warm() -> None:
    """After a change for all: every followed product's view computed anew, one after the other – the overview, the
    badge and the counts meanwhile show the previous views, and find the new ones ready afterwards."""
    await asyncio.sleep(WARM_DELAY)
    try:
        async with dbm.session() as db:
            fs = await follows(db)
            vers = await versions_of(db, [f.id for f in fs])
            kev, euvd = await kev_index(db), await euvd_cves(db)
            await dbm.release(db)
            for f in fs:
                await product_view(db, f, vers.get(f.id, []), kev=kev, euvd=euvd)
    except Exception:  # noqa: BLE001 - the next request computes what is missing
        log.exception("vendor views: the background recomputation failed")


STRUCTURED = ("csaf", "cvelist", "epss", "osv")  # the structured sources, each switched on its own (settings)


def switched_off(cfg: dict) -> frozenset[str]:
    return frozenset(k for k in STRUCTURED if not cfg.get(k, True))


def counts(a: VendorAdvisory | Adv, off: frozenset[str]) -> bool:
    """Whether a stored record takes part in the verdicts: not one of a structured source switched off – it stays
    stored, switching the source on again uses it at once (security review 0.1.26 L9). CSAF: only what a provider's
    own feed brought (the stories' CSAF is part of the news, not of this switch)."""
    if not off:
        return True
    if a.source in ("cvelist", "osv"):
        return a.source not in off
    return not (a.source == "csaf" and "csaf" in off and (a.data or {}).get("feed"))


# ---------------------------------------------------------------- the versions the records name (app/known_versions.py)

_known_versions: dict[str, tuple[tuple, known_versions.Known]] = {}  # product → (its records' generation, the versions)
_known_flight: dict[str, tuple[tuple, asyncio.Task]] = {}


def _records_key(f: VendorFollow) -> tuple:
    return (gen.epoch, _rgen.get(f.product, 0), repr(f.custom) if f.custom else "")


def _collect(p: dict, advs: list) -> known_versions.Known | None:
    """None: a record that cannot be read – logged; nothing is said of the versions then, everything else goes on."""
    if not known_versions.judged(p):
        return known_versions.Known()
    try:
        got = known_versions.collect(p, advs)
        _eval_failures.pop(f"known:{p['key']}", None)
        return got
    except Exception as exc:  # noqa: BLE001 - a hint for the person who types a version, never a reason to fail
        _log_failure(f"known:{p['key']}", f"vendor: the versions known of {p['key']} could not be read", exc)
        return None


async def known_versions_of(f: VendorFollow) -> known_versions.Known | None:
    """The versions the stored records of a followed product name, for the form and "Versionen prüfen" – kept until its
    records change: entering a version does not evaluate every finding first. Never raises (None: not known)."""
    p = product_of(f)
    if p is None or not known_versions.judged(p):
        return None
    key = _records_key(f)
    hit = _known_versions.get(f.product)
    if hit is not None and hit[0] == key:
        return hit[1]
    run = _known_flight.get(f.product)
    if run is None or run[0] != key:
        run = (key, asyncio.ensure_future(_read_known(f, p, key)))
        _known_flight[f.product] = run
    return await asyncio.shield(run[1])


async def _read_known(f: VendorFollow, p: dict, key: tuple) -> known_versions.Known | None:
    name = f.product
    try:
        async with dbm.session() as db:
            advs = await load_advs(db, name)
            if off := switched_off(await config(db)):
                advs = [a for a in advs if counts(a, off)]
        got = await asyncio.to_thread(_collect, p, advs)
        if got is not None and _records_key(f) == key:
            _known_versions[name] = (key, got)
        return got
    except Exception as exc:  # noqa: BLE001 - as _collect
        _log_failure(f"known:{name}", f"vendor: the versions known of {name} could not be read", exc)
        return None
    finally:
        run = _known_flight.get(name)
        if run is not None and run[0] == key:
            _known_flight.pop(name, None)


async def _compute_view(f: VendorFollow, vers: list[VendorVersion], kev: dict, euvd: "set[str] | frozenset[str]") -> tuple[dict, frozenset]:
    p = product_of(f) or {"key": f.product, "label": f.product, "vendor": "", "category": "other", "scheme": "generic"}
    rkey = _records_key(f)  # before the records are read: one stored meanwhile makes what was read old
    async with dbm.session() as db:  # its own session: a request that waits for it may end first
        advs = await load_advs(db, f.product)
        off = switched_off(await config(db))
        if off:
            advs = [a for a in advs if counts(a, off)]
        rated = await cve_ratings(db, advs, off)

    hit = _known_versions.get(f.product)
    known = hit[1] if hit is not None and hit[0] == rkey else None

    def evaluate_all() -> tuple[list[dict], dict[str, dict], known_versions.Known | None]:
        groups = groups_of(advs)
        found = findings(p, advs, vers, kev, euvd, groups, rated=rated)
        return found, target_versions(p, groups, found, vers), known if known is not None else _collect(p, advs)

    found, targets, known = await asyncio.to_thread(evaluate_all)
    if known is not None and _records_key(f) == rkey:
        _known_versions[f.product] = (rkey, known)
    if "epss" not in off:
        await _add_epss(found)
    await _add_exploits(found)
    _stamp[0] += 1
    cves = frozenset(str(c).upper() for a in advs for c in a.cves or [])
    return {"product": p, "findings": found, "targets": targets, "known": known, "stamp": _stamp[0]}, cves


async def _add_epss(found: list[dict]) -> None:
    """FIRST EPSS on the findings that concern a version (the not affected ones need none): one query for their CVEs."""
    from app import epss as epss_svc

    hits = [x for x in found if x["status"] != "not_affected" and x["cves"]]
    if not hits:
        return
    async with dbm.session() as db:
        scores = await epss_svc.scores(db, {c for x in hits for c in x["cves"]})
    if not scores:
        return
    for x in hits:
        top = max((scores[c] for c in x["cves"] if c in scores), key=lambda e: e["score"], default=None)
        if top is not None:
            x["epss"] = top


async def _add_exploits(found: list[dict]) -> None:
    """Exploit-Hinweise on every finding with a CVE some switched-on list names (app/exploits.py – from memory)."""
    from app import exploits

    hits = [x for x in found if x["cves"]]
    if not hits:
        return
    async with dbm.session() as db:
        got = await exploits.of_cves(db, {c for x in hits for c in x["cves"]})
    for x in hits:
        if got and (e := exploits.brief(got, x["cves"], 4)):
            x["exploit"] = e


def summary(view: dict, vers: list[VendorVersion], skip: frozenset[str] = frozenset()) -> dict:
    """The card: per version how many vulnerabilities affect it (critical / exploited ones apart; "unklare Altdaten"
    apart and not counted), the version to go to, the worst state. `skip`: the ids of confirmed findings
    (app/finding_confirm.py) – handled, not counted; then computed anew, not kept with the view."""
    if not skip and (hit := view.get("_summary")) is not None:
        return hit  # computed once per view (the overview asks for it on every load)
    fs = [f for f in view["findings"] if f["id"] not in skip] if skip else view["findings"]

    def blank() -> dict:
        return {"affected": 0, "possible": 0, "critical": 0, "exploited": 0, "service": 0, "unversioned": 0, "stale": 0}

    per: dict[str | None, dict] = {str(v.id): blank() for v in vers}
    for f in fs:
        for r in f["versions"]:
            s = per.get(r["id"])
            if s is None:
                s = per[r["id"]] = blank()
            if r["status"] in s:
                s[r["status"]] += 1
            if r["status"] in ("affected", "possible"):
                s["critical"] += f["severity"] == "critical"
                s["exploited"] += bool(f["exploited"])
    for vid, t in (view.get("targets") or {}).items():
        if vid in per:
            per[vid]["target"] = t
    worst = "none"
    for f in fs:
        if f["status"] not in ("not_affected", "stale") and (worst == "none" or ORDER[f["status"]] > ORDER.get(worst, -1)):
            worst = f["status"]
    out = {"per_version": per, "worst": worst}
    if not skip:
        view["_summary"] = out
    return out


# ---------------------------------------------------------------- related stories


def _kw_regex(words: list[str]) -> re.Pattern | None:
    ws = [re.escape(w.strip()) for w in words if w and len(w.strip()) >= 3]
    return re.compile(r"(?<![\w-])(?:" + "|".join(ws) + r")(?![\w-])", re.I) if ws else None


_related: "OrderedDict[tuple, tuple[float, list[dict]]]" = OrderedDict()
RELATED_TTL = 600.0
RELATED_CACHE = 200  # least recently used out first – a reader paging through many products never clears the rest


def _pg_word(w: str) -> str:
    """`w` as a whole word for PostgreSQL's case-insensitive regex (~*): not inside another word ("Git" in "GitHub",
    "digital") – as _kw_regex. Every character that is not a letter, digit or space is escaped (a literal in ARE)."""
    body = re.sub(r"([^\w\s])", r"\\\1", w.strip())
    return f"(^|[^[:alnum:]_-])({body})($|[^[:alnum:]_-])"


async def related_news(db: AsyncSession, product: dict, cves: list[str], limit: int = 30) -> list[dict]:
    """Stories of the news feed about the product: one of its CVEs, or its name as a word in title or summary. Cached per
    product and CVE list until a story arrives (the arrival number) or for 10 minutes (stories read, hidden, pruned) –
    the search over every story costs up to a few hundred ms for a product with many CVEs."""
    ck = (product.get("key"), tuple(cves[:40]), limit, await news_svc.last_seq(db))
    hit = _related.get(ck)
    if hit and time.monotonic() - hit[0] < RELATED_TTL:
        _related.move_to_end(ck)
        return hit[1]
    out = await _related_news(db, product, cves, limit)
    _related[ck] = (time.monotonic(), out)
    _related.move_to_end(ck)
    while len(_related) > RELATED_CACHE:
        _related.popitem(last=False)
    return out


async def _related_news(db: AsyncSession, product: dict, cves: list[str], limit: int) -> list[dict]:
    """Two queries, each with its own limit: the stories that list one of the CVEs, and the stories naming the product
    as a word – a short name ("Git", "Bun", "Lua") is part of many other words, and hundreds of such stories must not push
    a story with the product's CVE out of the list (bug hunt 0.1.16 M7)."""
    words = [w for w in dict.fromkeys([*(product.get("kw") or []), product.get("label") or ""]) if w and len(w.strip()) >= 3][:6]
    rx = _kw_regex(words)
    wanted = list(dict.fromkeys(c.upper() for c in cves[:40]))
    base = select(NewsItem, NewsSource).join(NewsSource, NewsSource.id == NewsItem.source_id).where(news_svc.visible())
    rows: dict = {}
    if wanted:
        # the trigram index finds the candidates (the CVE in the folded text), the list of the story's CVEs decides
        by_cve = base.where(or_(*[NewsItem.search.like(dbm.contains(c)) for c in wanted]), NewsItem.cves.op("?|")(pg_array(wanted)))
        for i, s in (await db.execute(by_cve.order_by(NewsItem.published_at.desc()).limit(limit))).all():
            rows[i.id] = (i, s)
    if words:
        text_ = NewsItem.title + "\n" + NewsItem.summary
        by_name = base.where(or_(*[and_(NewsItem.search.like(dbm.contains(w)), text_.op("~*")(_pg_word(w))) for w in words]))
        for i, s in (await db.execute(by_name.order_by(NewsItem.published_at.desc()).limit(limit))).all():
            rows.setdefault(i.id, (i, s))
    cset = set(wanted)
    out = []
    for i, s in sorted(rows.values(), key=lambda r: r[0].published_at, reverse=True):
        hit_cves = sorted(cset.intersection(c.upper() for c in i.cves or []))
        if not hit_cves and not (rx and rx.search(f"{i.title}\n{i.summary}")):
            continue
        out.append(
            {
                "id": str(i.id),
                "title": i.title,
                "summary": i.summary[:300],
                "url": i.url,
                "source": {"id": str(s.id), "name": s.name, "logo": bool(s.logo)},
                "published_at": i.published_at.isoformat(),
                "severity": i.severity,
                "cves": hit_cves[:5],
                "by": "cve" if hit_cves else "name",
            }
        )
        if len(out) >= limit:
            break
    return out


# ---------------------------------------------------------------- events (notifications)


READY_AFTER_FAILURES = 3


async def _answered(db: AsyncSession) -> set[str]:
    """The queries that answered once – or failed again and again (a feed that refuses us, 403): that one source must
    not hold back the events of all the others for good. One read for all products."""
    return set(await db.scalars(select(VendorFetch.key).where(or_(VendorFetch.last_ok_at.is_not(None), VendorFetch.failures >= READY_AFTER_FAILURES))))


async def answered_keys(db: AsyncSession) -> set[str]:
    """_answered – and the CSAF queries while CSAF is switched off (nothing to wait for)."""
    answered = await _answered(db)
    if not (await config(db)).get("csaf", True):
        from app import csaf_providers

        answered |= {f"csaf:{x['key']}" for x in csaf_providers.providers()}
    return answered


async def loading(db: AsyncSession, fs: list[VendorFollow]) -> set[str]:
    """The followed products whose queries have not all answered once yet: their findings are not known yet – a card
    must not say "Alles aktuell" for them (it says "Daten werden geladen"). Read on every overview: only the keys the
    products need (vendor_fetch also holds the per-CVE lookups of 30 days)."""
    cfg = await config(db)
    need = {f.product: {k[:300] for k in fetch_keys(p, cfg)} for f in fs if (p := product_of(f)) is not None}
    keys = set().union(*need.values()) if need else set()
    if not keys:
        return set()
    answered: set[str] = set()
    ready = or_(VendorFetch.last_ok_at.is_not(None), VendorFetch.failures >= READY_AFTER_FAILURES)
    ks = sorted(keys)
    for i in range(0, len(ks), 1000):
        answered.update(await db.scalars(select(VendorFetch.key).where(VendorFetch.key.in_(ks[i : i + 1000]), ready)))
    return {product for product, k in need.items() if not k <= answered}


def _ready(product: dict, answered: set[str]) -> bool:
    """Every query of the product has answered once – before that a "new" finding is only data not fetched yet."""
    return set(fetch_keys(product)) <= answered


def _fresh(f: dict, now: datetime) -> bool:
    pub = datetime.fromisoformat(f["published_at"]) if f.get("published_at") else None
    kev_added = f.get("kev") and f["kev"].get("added")
    if kev_added:
        try:
            if now - datetime.fromisoformat(kev_added).replace(tzinfo=UTC) <= EVENT_FRESH:
                return True
        except ValueError:
            pass
    return pub is not None and now - pub <= EVENT_FRESH


EVAL_FULL = timedelta(hours=1)  # also without a change: dates move on (EOL "soon", a KEV listing becomes old)
_evaluated: dict[str, tuple] = {}  # product → what its events were last evaluated from
_last_full: list[datetime | None] = [None]


def _fresh_exploit(f: dict, now: datetime) -> bool:
    """"Now actively exploited" is news when the KEV listed it recently – or, without a KEV date (EUVD, the vendor), when
    the vulnerability itself is recent."""
    added = f.get("kev") and f["kev"].get("added")
    if added:
        try:
            return now - datetime.fromisoformat(added).replace(tzinfo=UTC) <= EVENT_FRESH
        except ValueError:
            pass
    return _fresh(f, now)


def _no_cve(finding_id: str) -> str:
    """The stand-in for the CVE of a finding without one (a vendor advisory naming none): its record – so it, too, is
    notified once and can become "jetzt aktiv ausgenutzt" later."""
    return f"#{finding_id}"


RATED = "rated"  # the key prefix of "jetzt höher eingestuft": rated:<severity>:<scope>:<finding id>
# counters "vendor_rated_primed:<product>": that product's ratings were noted once (its first evaluation by 0.1.53 –
# silently). Per product: one not ready yet (its sources not answered once, held for a keyword search) is primed when it
# is evaluated, not taken as primed by the others' first round – its rises of before would come as a flood later
RATED_PRIMED = "vendor_rated_primed"
_rated_primed: set[str] = set()  # the primed products – read once per process
_rated_loaded = [False]


async def _primed_products(db: AsyncSession) -> set[str]:
    if not _rated_loaded[0]:
        names = await db.scalars(select(Counter.name).where(Counter.name.like(f"{RATED_PRIMED}:%")))
        _rated_primed.update(n.partition(":")[2] for n in names)
        _rated_loaded[0] = True
    return _rated_primed


async def unprime(db: AsyncSession, products: "set[str] | list[str]") -> None:
    """Records of these products were rated anew by a parser fix (advisory_changes.rerated – "Hersteller zählt", Palo
    Alto's threat score): their next evaluation is a first one again for the ratings (rated_quiet) – a finding rated
    higher by it is no "jetzt höher eingestuft" and its confirmation stays (finding_confirm.check: the severity is taken
    as it is then); a lowering never was news. Committed here."""
    keys = sorted(set(products))
    if not keys:
        return
    await _primed_products(db)
    await db.execute(delete(Counter).where(Counter.name.in_([f"{RATED_PRIMED}:{k}" for k in keys])))
    await db.commit()
    _rated_primed.difference_update(keys)


def pending_rerate(products: "set[str] | list[str]") -> frozenset[str]:
    """Of these products the ones whose ratings are taken anew by their next evaluation (unprime) – known once the
    primed products were read (_primed_products); before that none."""
    if not _rated_loaded[0]:
        return frozenset()
    return frozenset(k for k in products if k not in _rated_primed)


def event_rest(key: str) -> str:
    """A vulnerability event's key without its marker: <scope>:<finding id> – of the first event, of "now exploited"
    (exploited:<scope>:<id>) and of "now rated higher" (rated:<severity>:<scope>:<id>)."""
    if key.startswith("exploited:"):
        return key[len("exploited:") :]
    if key.startswith(RATED + ":"):
        return key[len(RATED) + 1 :].partition(":")[2]
    return key


@dataclass
class _Said:
    """What the vulnerability events of a product's scopes said already (_known)."""

    keys: set[str]
    cves: dict[str, set[str]]  # per scope: the CVEs notified there (once per CVE, whichever record brought it)
    exploited: dict[str, set[str]]  # per scope: the CVEs said to be exploited
    rank: dict[str, dict[str, int]]  # per scope and CVE: the highest severity (SEV_RANK) an event of it was stored with
    held: dict[str, set[str]]  # per scope: shown as "possibly" without a message while catching up, exploited then already


async def _known(db: AsyncSession, scopes: list[str]) -> _Said:
    """The vulnerability events of these scopes (product + version): their keys, the CVEs notified per scope, the CVEs
    already said to be exploited and the highest severity said of each – read by the scope's index, not the whole
    table. Baseline events count: what was shown is known, a later rise is news (when it is fresh)."""
    said = _Said(set(), {s: set() for s in scopes}, {s: set() for s in scopes}, {s: {} for s in scopes}, {s: set() for s in scopes})
    if not scopes:
        return said
    stmt = select(VendorEvent.key, VendorEvent.scope, VendorEvent.severity, VendorEvent.data["cves"], VendorEvent.data["exploited"].as_boolean(), VendorEvent.data["exploited_untold"].as_boolean()).where(
        VendorEvent.scope.in_(scopes)
    )
    for key, scope, sev, raw, expl, untold in (await db.execute(stmt)).all():
        said.keys.add(key)
        got = {str(c) for c in raw} if isinstance(raw, list) else set()
        if not got and scope and (rest := event_rest(key)).startswith(scope + ":"):
            got = {_no_cve(rest[len(scope) + 1 :])}  # a finding without CVE: known by its record
        said.cves.setdefault(scope, set()).update(got)
        if untold:
            said.held.setdefault(scope, set()).update(got)
        elif expl:
            said.exploited.setdefault(scope, set()).update(got)
        ranks = said.rank.setdefault(scope, {})
        for c in got:
            ranks[c] = max(ranks.get(c, -1), SEV_RANK.get(sev, 0))
    return said


def eol_stage(eol_from: str | None, today: date) -> tuple[str, date, int] | None:
    """The pre-warning stage of a support end: "past" (ended – on the day itself, as release_info), "30" (30 days or
    less left), "90" (90 or less) – or None (further off, or no date). With the date and the days left."""
    if not eol_from:
        return None
    try:
        at = date.fromisoformat(str(eol_from)[:10])
    except ValueError:
        return None
    days = (at - today).days
    if days <= 0:
        return "past", at, days
    for limit, stage in EOL_STAGES:
        if days <= limit:
            return stage, at, days
    return None


async def _eol_known(db: AsyncSession, scopes: list[str]) -> dict[str, list[tuple[str, str, datetime]]]:
    """The pre-warnings written so far per version (scope eol:<product>:<version>): (date, stage, when)."""
    out: dict[str, list[tuple[str, str, datetime]]] = {}
    if not scopes:
        return out
    stmt = select(VendorEvent.scope, VendorEvent.data["eol_from"].as_string(), VendorEvent.data["stage"].as_string(), VendorEvent.created_at).where(VendorEvent.kind == "eol", VendorEvent.scope.in_(scopes))
    for sc, at, st, created in (await db.execute(stmt)).all():
        if at and st:
            out.setdefault(sc, []).append((at, st, created))
    return out


async def _eol_stage_silent(db: AsyncSession, product: str, line: dict, stage: str, at: date, had: list[tuple[str, str, datetime]], now: datetime) -> bool:
    """Whether this version's pre-warning comes silently (shown, not sent): no catch-up and no second message.
    - "past" of a date long gone (more than EVENT_FRESH ago), or one the line's "Support beendet" of 0.1.33 and before
      said already (the first round after the update: only the state of now, no flood of old ends);
    - the vendor moved the date: the stage of the new date is news only when it is more urgent than what was said of
      the date before (30 days before, now 90 days before a later date: silent – the 30 days of the new date come);
    - a stage that is less urgent than one said of the same date (the clock never goes back – a safeguard)."""
    rank = EOL_STAGE_RANK[stage]
    iso = at.isoformat()
    same = [EOL_STAGE_RANK.get(s, 0) for d, s, _ in had if d == iso]
    if same and max(same) >= rank:
        return True
    if not same:
        other = [(c, d) for d, _s, c in had if d != iso]
        if other:
            last_date = max(other)[1]
            said = max(EOL_STAGE_RANK.get(s, 0) for d, s, _ in had if d == last_date)
            if rank <= said:
                return True
    if stage == "past":
        if now.date() - at > EVENT_FRESH:
            return True
        legacy = await db.scalar(select(VendorEvent.data["eol_from"].as_string()).where(VendorEvent.key == f"eol:{product}:{line['name']}:past"[:400]))
        if legacy is not None and str(legacy)[:10] == iso:
            return True
    return False


LINES_FRESH = timedelta(days=3)


def _just(at: "str | date | None", now: datetime) -> bool:
    """Whether a date is one of the last days (a round may be late by a weekend) – None: not known, so no."""
    try:
        d = date.fromisoformat(at[:10]) if isinstance(at, str) else at
    except ValueError:
        return False
    return d is not None and now.date() - d <= LINES_FRESH


async def prune_events(db: AsyncSession, fs: list[VendorFollow], vers: dict) -> int:
    """Events of products no longer followed and of versions no longer entered (an edited version is a new one): they
    only served to notify each finding once – a version entered again starts with a new, silent baseline. Keeps the
    table as big as what is followed now instead of growing with every edit."""
    keep = {f"vuln:{f.product}:{v.version}" for f in fs for v in vers.get(f.id, [])} | {f"vuln:{f.product}:*" for f in fs if not vers.get(f.id)}
    keep_eol = {f"eol:{f.product}:{v.version}" for f in fs for v in vers.get(f.id, [])}
    products = {f.product for f in fs}
    # the events of a watched CVE (kind "watch") belong to no product – they go with cve_watch.prune
    stale = and_(
        VendorEvent.kind != "watch",
        or_(
            VendorEvent.product.not_in(products),
            (VendorEvent.kind == "vuln") & VendorEvent.scope.is_not(None) & VendorEvent.scope.not_in(keep),
            (VendorEvent.kind == "eol") & VendorEvent.scope.is_not(None) & VendorEvent.scope.not_in(keep_eol),
        ),
    )
    # only what goes, in short batches (each event takes its sent marks along); a row another transaction holds (a
    # delivery being marked) is left for the next full evaluation
    return await dbm.delete_batched(db, VendorEvent, stale, batch=500)


async def evaluate_events(db: AsyncSession, *, full: bool = False) -> int:
    """New findings, newer versions and EOL dates of the followed products as events – each once – and "now actively
    exploited" for a finding notified before without it. Returns how many events (not baseline) were created. Only
    products whose view or versions changed since the last evaluation are looked at (all of them hourly); each
    product's events are read by their scope and written in a short transaction of its own. A product that fails is
    logged (rate-limited, _eval_failed_log) and tried again next round – the products after it are evaluated all the
    same."""
    from app import csaf_providers

    now = datetime.now(UTC)
    # TLP:GREEN of a provider no longer allowed (switched off while the round read its documents): gone before any event
    # is made of it – never stored as news, never sent
    try:
        if await csaf_providers.purge_green(db, csaf_providers.green_allowed(await config(db))):
            await db.commit()
    except Exception:  # noqa: BLE001 - tried again with the next round (the round's own first step does it as well)
        await db.rollback()
        log.exception("vendor: removing TLP:GREEN advisories failed")
    fs = await follows(db)
    vers = await versions_of(db, [f.id for f in fs])
    kev, euvd = await kev_index(db), await euvd_cves(db)
    # "now rated higher" (0.1.53): a product's first evaluation that knows it only notes the ratings of now – a finding
    # rated higher before the update is no news (and no flood of them at once); a product not primed yet is evaluated
    # whatever its signature says
    primed = await _primed_products(db)
    if full or _last_full[0] is None or now - _last_full[0] >= EVAL_FULL:
        full = True
        _last_full[0] = now
        await prune_events(db, fs, vers)
    created = 0
    answered = await answered_keys(db)
    from app import advisory_cleanup

    catching = await catch_up.marks(db)  # products whose findings an update made better: shown, not sent
    relinked = await settings_store.get(db, RELINK_STATE) if catching else {}
    lines_seen = dict(await settings_store.get(db, LINES_SEEN))
    held = await advisory_cleanup.waiting(db)  # a keyword search the cleanup reset: waited for as well
    # one product that fails (a record its view cannot read, an error in its evaluation) never stops the others: its
    # view and evaluation are tried on their own, the rest goes on. A rollback expires every loaded object, so the loop
    # works from the ids and names taken here and reads the follows and versions again after one
    order = [(f.id, f.product) for f in fs]
    by_id = {f.id: f for f in fs}
    for fid, key in order:
        f = by_id.get(fid)
        if f is None:
            continue  # removed while the round ran
        try:
            p = product_of(f)
            # held for the keyword search only while the round still asks it (a catalogue change may have ended it)
            if p is None or not _ready(p, answered) or (p["key"] in held and _keyword_search(p)):
                continue
            vs = vers.get(fid, [])
            mark = catching.get(key)
            linked = bool(f.custom) or (relinked.get("version") == catalog.catalog_version() and (bool(relinked.get("complete")) or key in (relinked.get("done") or [])))
            settled = mark is not None and await catch_up.settled(db, p, mark, linked, now)
            cut_waits = mark is not None and not settled and not catch_up.late(mark, now)
            view = await product_view(db, f, vs, kev=kev, euvd=euvd)
            sig = (view["stamp"], f.baseline_at is None, tuple((v.id, v.version, v.baseline_at is None) for v in vs))
            quiet = key not in primed
            src_now = catalog.lines_sig(p)
            new_lines = lines_seen.get(key) != src_now
            if not full and not quiet and not new_lines and _evaluated.get(key) == sig:
                if settled:
                    await catch_up.end(db, key)  # evaluated like this already
                _eval_recovered(key)
                continue  # nothing new for this product
            n = await _evaluate_product(db, f, p, vs, view, now, rated_quiet=quiet, catch=mark, cut_waits=cut_waits, new_lines=new_lines)
            created += n
            if new_lines:
                lines_seen = {k: v for k, v in lines_seen.items() if k in {name for _, name in order}} | {key: src_now}
                await settings_store.put(db, LINES_SEEN, lines_seen)
                await db.commit()
            if settled:
                await catch_up.end(db, key)
            _evaluated[key] = (view["stamp"], False, tuple((v.id, v.version, False) for v in vs))
            if quiet:
                await db.execute(pg_insert(Counter).values(name=f"{RATED_PRIMED}:{key}", value=1).on_conflict_do_nothing())
                await db.commit()
                primed.add(key)
            _eval_recovered(key)
        except Exception as exc:  # noqa: BLE001 - logged; this product (not marked evaluated) comes again next round
            await db.rollback()  # expires every loaded object – read again below before the next product
            _eval_failed_log(key, exc)
            _evaluated.pop(key, None)
            try:
                by_id = {x.id: x for x in await follows(db)}
                vers = await versions_of(db, list(by_id))
            except Exception:  # noqa: BLE001 - the database itself is gone: the rest comes next round
                await db.rollback()
                log.exception("vendor: reading the followed products again failed")
                break
    return created


EVAL_FAIL_LOG = timedelta(hours=1)  # a product that fails every round: its traceback once, then hourly (or on a new error)
_eval_failures: dict[str, tuple[str, datetime]] = {}  # "eval:<product>"/"view:<product>" → (the error, logged at)


def _log_failure(slot: str, message: str, exc: BaseException) -> None:
    """A product's evaluation or view failed: logged with the traceback – once, again when the error changes or an hour
    passed; in between a short warning (it fails every round until the data or the code is fixed)."""
    now = datetime.now(UTC)
    what = f"{type(exc).__name__}: {exc}"[:500]
    seen = _eval_failures.get(slot)
    if seen is None or seen[0] != what or now - seen[1] >= EVAL_FAIL_LOG:
        _eval_failures[slot] = (what, now)
        log.error("%s", message, exc_info=exc)
    else:
        log.warning("%s – still (%s)", message, what)


def _eval_failed_log(key: str, exc: BaseException) -> None:
    _log_failure(f"eval:{key}", f"vendor: evaluating {key} failed – the other products go on", exc)


def _eval_recovered(key: str) -> None:
    if _eval_failures.pop(f"eval:{key}", None) is not None:
        log.info("vendor: evaluating %s works again", key)


def _sev_name(rank: int) -> str:
    return next((k for k, v in SEV_RANK.items() if v == rank), "info")


async def _evaluate_product(db: AsyncSession, f: VendorFollow, p: dict, vs: list[VendorVersion], view: dict, now: datetime, *, rated_quiet: bool = False, catch: dict | None = None, cut_waits: bool = False, new_lines: bool = False) -> int:
    """One product's events (evaluate_events). `rated_quiet`: "now rated higher" only noted, never sent (the first
    evaluation that knows it – the ratings of before are no news). `catch`: the product catches up after an update that
    made the matching better (app/catch_up.py) – only what is really new is sent, and an affected version whose CVE
    became known as exploited lately and not to this installation. `cut_waits`: a record that was cut is being read again –
    no interim "possibly" of it (unless it is exploited). `new_lines`: its release lines come from somewhere else than
    at the last evaluation (an update of the catalogue knows them now) – only what happened in these days is sent, not
    every support end and release of the past months at once."""
    from app import finding_confirm

    created = 0
    # a confirmed finding that changed materially: the confirmation ends before the events are made – the event of the
    # change goes out and says so (app/finding_confirm.py)
    lapsed = await finding_confirm.check(db, p, view["findings"], now, rerate=rated_quiet)
    targets = [(v.version, v) for v in vs] or [("*", None)]
    scopes = [f"vuln:{f.product}:{text}" for text, _ in targets]
    said = await _known(db, scopes)
    known, known_cves, known_exploited, known_rank = said.keys, said.cves, said.exploited, said.rank
    made: list[VendorEvent] = []  # the events of this evaluation – stamped when they are committed (see below)
    told = await catch_up.news(db, p, view["findings"], catch, now) if catch is not None else None
    first: dict[tuple[str, str], VendorEvent] = {}  # (scope, CVE) → the first event of it, made in this evaluation
    other_keys: list[str] = []
    for text, ver in targets:
        if ver is not None:
            info = release_info(p, ver.version)
            if info and info.get("line"):
                line = info["line"]
                if info.get("update_available") and line.get("latest"):
                    other_keys.append(f"version:{f.product}:{ver.version}:{line['latest']}"[:400])
                if info.get("eol_state") in ("soon", "past"):
                    other_keys.append(f"eol:{f.product}:{line['name']}:{info['eol_state']}"[:400])
    if other_keys:
        known |= set(await db.scalars(select(VendorEvent.key).where(VendorEvent.key.in_(other_keys))))
    staged = await _eol_known(db, [f"eol:{f.product}:{v.version}" for v in vs]) if vs else {}
    for text, ver in targets:
        # a follow without baseline (new, or switched on again) makes all its versions a baseline, too
        base = f.baseline_at is None or (ver is not None and ver.baseline_at is None)
        scope = f"vuln:{f.product}:{text}"
        for fd in view["findings"]:
            row = next((r for r in fd["versions"] if r["version"] == (None if text == "*" else text)), None)
            if row is None or row["status"] not in ("affected", "possible", "unversioned", "service"):
                continue
            if row["reason"] == "list_cut" and fd.get("unread") and cut_waits and not fd["exploited"]:
                continue  # decided once the whole record was read again (a matter of rounds) – no "possibly" in between
            cves = set(fd["cves"]) or {_no_cve(fd["id"])}
            data = {
                "product": p.get("label"),
                "product_key": f.product,
                "version": None if text == "*" else text,
                "label": ver.label if ver else "",
                "status": row["status"],
                "reason": row["reason"],
                "fixed": row["fixed"],
                "title": fd["title"],
                "headline": fd.get("headline") or "",
                "summary": (fd["summary"] or "")[:400],
                "url": fd["url"],
                "ident": fd["ident"],
                "cves": fd["cves"],
                "cvss": fd["cvss"],
                "exploited": fd["exploited"],
                "published_at": fd["published_at"],
                **({"tlp": fd["tlp"]} if fd.get("tlp") else {}),
                **({"confirm_lapsed": lapsed[fd["id"]]} if fd["id"] in lapsed else {}),
            }
            key = f"{scope}:{fd['id']}"[:400]
            rank = SEV_RANK.get(fd["severity"], 0)
            ranks = known_rank.setdefault(scope, {})
            # told before only when every CVE of it was: an advisory of the CVE known from last week and a second one is
            # news because of the second
            if key not in known and not cves <= known_cves[scope]:
                silent = base or not _fresh(fd, now) or bool(fd.get("quiet"))
                if told is not None and not base:
                    silent = silent or fd["id"] not in told
                    if row["status"] in ("affected", "unversioned") and fd["exploited"] and _fresh_exploit(fd, now) and not (cves & known_exploited[scope]):
                        silent = False
                # shown as "possibly" only, without a message: that it is exploited is still untold – for the moment it
                # turns out to be affected (_known: `held`)
                untold = fd["exploited"] and silent and not base and row["status"] == "possible"
                if untold:
                    data |= {"exploited_untold": True}
                    said.held.setdefault(scope, set()).update(cves)
                ev = VendorEvent(key=key, kind="vuln", product=f.product, severity=fd["severity"], data=data, baseline=silent, created_at=now, scope=scope)
                db.add(ev)
                made.append(ev)
                known.add(key)
                known_cves[scope] |= cves
                if fd["exploited"] and not untold:
                    known_exploited[scope] |= cves
                for c in cves:
                    ranks[c] = max(ranks.get(c, -1), rank)
                    first.setdefault((scope, c), ev)
                created += 0 if silent else 1
                continue
            # notified before (by this record or another one of the same CVE) – but not as exploited: now it is
            ekey = f"exploited:{scope}:{fd['id']}"[:400]
            if fd["exploited"] and cves and not (cves & known_exploited[scope]) and ekey not in known and not (row["status"] == "possible" and cves & said.held.get(scope, set())):
                silent = base or not _fresh_exploit(fd, now)
                sev = fd["severity"] if SEV_RANK.get(fd["severity"], 0) >= SEV_RANK["high"] else "high"
                ev = VendorEvent(key=ekey, kind="vuln", product=f.product, severity=sev, data=data | {"now_exploited": True, "kev": fd.get("kev")}, baseline=silent, created_at=now, scope=scope)
                db.add(ev)
                made.append(ev)
                known.add(ekey)
                known_exploited[scope] |= cves
                for c in cves:
                    ranks[c] = max(ranks.get(c, -1), SEV_RANK[sev])
                created += 0 if silent else 1
            # notified before – rated lower than now (NVD "awaiting analysis" or OSV without a rating first, 9.8 a few
            # days later; the vendor's "critical" after NVD's "high"): a rule of "critical, high" never got the first
            # event, it filters by the severity it was stored with. Only upward, once per level and CVE (whichever
            # record rates it so); silent where a new event would be (a baseline, not fresh, a quiet first fill) – and
            # in the first evaluation that knows it (rated_quiet: the rises of before are no news, no flood)
            said_rank = max((ranks.get(c, -1) for c in cves), default=-1)
            if cves and rank > said_rank >= 0:
                same = [first[(scope, c)] for c in cves if (scope, c) in first]
                if same:
                    # the first event of this CVE is made in this very evaluation (two records of it, the lower one
                    # first): it says the highest rating itself – no second message a moment later
                    for ev in same:
                        if SEV_RANK.get(ev.severity, 0) < rank:
                            ev.severity = fd["severity"]
                    for c in cves:
                        ranks[c] = max(ranks.get(c, -1), rank)
                    continue
                rkey = f"{RATED}:{fd['severity']}:{scope}:{fd['id']}"[:400]
                if rkey not in known:
                    silent = rated_quiet or (told is not None and fd["id"] not in told) or base or not _fresh(fd, now) or bool(fd.get("quiet"))
                    rated = {"rated_higher": {"from": _sev_name(said_rank), "to": fd["severity"]}}
                    ev = VendorEvent(key=rkey, kind="vuln", product=f.product, severity=fd["severity"], data=data | rated, baseline=silent, created_at=now, scope=scope)
                    db.add(ev)
                    made.append(ev)
                    known.add(rkey)
                    created += 0 if silent else 1
                for c in cves:
                    ranks[c] = max(ranks.get(c, -1), rank)
        if ver is not None:
            info = release_info(p, ver.version)
            if info and info.get("line"):
                line = info["line"]
                evs = []
                if info.get("update_available") and line.get("latest"):
                    # silent also for a release that was out when the product's release source was first read
                    quiet_rel = catalog.release_baseline(p, line["latest"]) or (new_lines and not _just(line.get("latest_date"), now))
                    evs.append(("version", f"version:{f.product}:{ver.version}:{line['latest']}", "low", {"latest": line["latest"]}, base or quiet_rel, None))
                for other in line.get("also") or []:  # the other editions of this build, each with a date of its own
                    if (reached := eol_stage(other.get("eol_from"), now.date())) is None or other["eol_from"] == line.get("eol_from"):
                        continue
                    st, at, days = reached
                    had = staged.get(f"eol:{f.product}:{ver.version}", [])
                    key = f"eolw:{f.product}:{ver.version}:{at.isoformat()}:{st}"[:400]
                    if key in known or any(d == at.isoformat() and x == st for d, x, _c in had):
                        continue
                    # silent unless reached these days: an end of long ago is no news
                    silent = base or not _just(at - timedelta(days=int(st) if st.isdigit() else 0), now)
                    extra = {"eol_state": "past" if st == "past" else "soon", "eol_from": at.isoformat(), "stage": st, "days": max(0, days), "line": other.get("label") or other["name"]}
                    evs.append(("eol", key, "medium" if st == "90" else "high", extra, silent, f"eol:{f.product}:{ver.version}"))
                    staged.setdefault(f"eol:{f.product}:{ver.version}", []).append((at.isoformat(), st, now))
                stage = eol_stage(line.get("eol_from"), now.date())
                if stage is not None:
                    # the pre-warning of this version (90, 30 days, ended) – it says more than "Support endet bald" of
                    # its line, which then comes silently (no second message of the same date)
                    st, at, days = stage
                    others = {str(o.get("eol_from"))[:10] for o in line.get("also") or []} - {at.isoformat()}
                    had = [h for h in staged.get(f"eol:{f.product}:{ver.version}", []) if h[0] not in others]  # not a moved date
                    key = f"eolw:{f.product}:{ver.version}:{at.isoformat()}:{st}"
                    if key[:400] not in known and not any(d == at.isoformat() and x == st for d, x, _c in had):
                        reached = at - timedelta(days=int(st) if st.isdigit() else 0)
                        silent = base or (new_lines and not _just(reached, now)) or await _eol_stage_silent(db, f.product, line, st, at, had, now)
                        state = "past" if st == "past" else "soon"
                        evs.append(("eol", key, "medium" if st == "90" else "high", {"eol_state": state, "eol_from": at.isoformat(), "stage": st, "days": max(0, days)}, silent, f"eol:{f.product}:{ver.version}"))
                        staged.setdefault(f"eol:{f.product}:{ver.version}", []).append((at.isoformat(), st, now))
                    if info.get("eol_state") == "soon":
                        evs.append(("eol", f"eol:{f.product}:{line['name']}:soon", "medium", {"eol_state": "soon", "eol_from": line.get("eol_from")}, True, None))
                elif info.get("eol_state") == "soon" or (info.get("eol_state") == "past" and not line.get("eol_from")):
                    # "Support endet bald" (EOL_SOON) of the line – and an end without a date (isEol only): as before
                    evs.append(("eol", f"eol:{f.product}:{line['name']}:{info['eol_state']}", "high" if info["eol_state"] == "past" else "medium", {"eol_state": info["eol_state"], "eol_from": line.get("eol_from")}, base or new_lines, None))
                for kind, key, sev, extra, silent, ev_scope in evs:
                    if key[:400] in known:
                        continue
                    data = {"product": p.get("label"), "product_key": f.product, "version": ver.version, "label": ver.label, "line": line.get("label") or line["name"], **extra}
                    ev = VendorEvent(key=key[:400], kind=kind, product=f.product, severity=sev, data=data, baseline=silent, created_at=now, scope=ev_scope)
                    db.add(ev)
                    made.append(ev)
                    known.add(key[:400])
                    created += 0 if silent else 1
            if ver.baseline_at is None:
                # only the version evaluated here, and only while nobody set it anew meanwhile: an admin who corrects the
                # version during the round makes it a new baseline – an ORM write of this (stale) object would overwrite
                # that and turn the new version's findings into notifications; a deleted version is simply no row
                res = await db.execute(
                    update(VendorVersion)
                    .where(VendorVersion.id == ver.id, VendorVersion.version == ver.version, VendorVersion.baseline_at.is_(None))
                    .values(baseline_at=now)
                    .execution_options(synchronize_session=False)
                )
                if res.rowcount:
                    set_committed_value(ver, "baseline_at", now)
    if f.baseline_at is None:
        res = await db.execute(update(VendorFollow).where(VendorFollow.id == f.id, VendorFollow.baseline_at.is_(None)).values(baseline_at=now).execution_options(synchronize_session=False))
        if res.rowcount:
            set_committed_value(f, "baseline_at", now)
    # the events' time as close to their commit as it gets – not the round's start: a rule switched on (or a channel
    # added) while the round evaluated the products before this one would take an event stamped earlier as "before
    # me" and never send it (notify.vendor_pending: created after the rule). The round's `now` still decides freshness.
    at = datetime.now(UTC)
    for ev in made:
        ev.created_at = at
    await db.commit()
    if lapsed:
        finding_confirm.changed()  # after the commit (API v1's cached lists)
    return created


# ---------------------------------------------------------------- the background loop


LOOKUP_KEEP = timedelta(days=30)  # a single lookup's row (nvdcve:, cvelistcve:, osvcve:) older than this goes
PRUNE_EVERY = timedelta(hours=24)
_pruned: list[datetime | None] = [None]


async def prune_lookups(db: AsyncSession, now: datetime | None = None) -> int:
    """The rows of single CVE lookups (when one CVE was asked: story details, cvelistV5, OSV) older than LOOKUP_KEEP –
    each is asked again after at most a week anyway, so an old row only grows the table (security review L8)."""
    now = now or datetime.now(UTC)
    old = or_(VendorFetch.last_fetch_at.is_(None), VendorFetch.last_fetch_at < now - LOOKUP_KEEP)
    return await dbm.delete_batched(db, VendorFetch, or_(*(VendorFetch.key.startswith(p, autoescape=True) for p in PER_CVE)), old)


PRUNE_RETRY = timedelta(hours=1)  # a daily prune that failed: tried again this much later, not a day later


async def daily_prunes(db: AsyncSession, now: datetime | None = None) -> dict[str, int | None]:
    """Once a day (and after a failure an hour later): the old single lookups, the old advisory revisions and change
    events, the EPSS scores nobody asked for a month, the advisories of products no longer followed (advisory_cleanup)
    – whether Vendor News is switched on or not (story details make
    single lookups and EPSS keeps scores without it). Each one on its own: a failure is logged and rolled back, the
    others run. Returns what each removed (None: failed); {} when not due."""
    from app import advisory_cleanup, epss

    now = now or datetime.now(UTC)
    if _pruned[0] is not None and now - _pruned[0] < PRUNE_EVERY:
        return {}
    out: dict[str, int | None] = {}
    steps = (
        ("single lookups", lambda: prune_lookups(db, now)),
        ("advisory revisions", lambda: changes_svc.prune(db, now)),
        ("epss", lambda: epss._prune(db)),
        # after the revisions: an advisory with a revision within a year stays (advisory_cleanup)
        ("unfollowed advisories", lambda: advisory_cleanup.prune(db, now)),
    )
    for name, fn in steps:
        try:
            out[name] = n = await fn()
            if n:
                log.info("vendor: %d %s removed (retention)", n, name)
        except Exception:  # noqa: BLE001 - logged; the other prunes run, this one again in PRUNE_RETRY
            out[name] = None
            await db.rollback()
            log.exception("vendor: pruning the %s failed", name)
    # all done: the next in a day; one failed: in PRUNE_RETRY (pretending the last run was that much less than a day ago)
    _pruned[0] = now if all(v is not None for v in out.values()) else now - PRUNE_EVERY + PRUNE_RETRY
    return out


async def after_round(db: AsyncSession, cfg: dict, force: bool = False) -> None:
    """OSV and EPSS: they look at the findings (and EPSS at the stories) – after the round's records are stored. Each
    one's failure is its own (logged, its state pauses), never the round's. (The daily prunes: daily_prunes.)"""
    from app import epss, osv

    if cfg.get("osv", True):
        try:
            await osv.refresh(db, force=force)
        except Exception:  # noqa: BLE001
            await db.rollback()
            log.exception("osv round failed")
    if cfg.get("epss", True):
        try:
            await epss.refresh(db, force=force)
        except Exception:  # noqa: BLE001
            await db.rollback()
            log.exception("epss round failed")


class VendorLoop:
    """Its own task: a slow, rate-limited NVD round never delays the news. `wake()` after an edit evaluates at once;
    `force()` ("Jetzt abrufen") fetches every source not pausing after a refusal."""

    def __init__(self, notify_wake=None) -> None:  # noqa: ANN001
        self.event = asyncio.Event()
        self.lock = asyncio.Lock()
        self.forced = False
        self.catalog = False
        self.notify_wake = notify_wake
        self.running = False
        self.last_round_at: datetime | None = None

    def wake(self) -> None:
        self.event.set()

    def force(self) -> None:
        self.forced = True
        self.event.set()

    def refresh_catalog(self) -> None:
        self.catalog = True
        self.event.set()

    async def round(self) -> None:
        async with self.lock:
            self.running = True
            try:
                if self.catalog:
                    self.catalog = False
                    await run_round(only="catalog")
                force, self.forced = self.forced, False
                got = await run_round(force=force)
                if got:
                    log.info("vendor: %s", {k: v for k, v in got.items() if v})
                async with dbm.session() as db:
                    from app import story_details

                    # Details aus der Quelle for the news (CSAF, NVD) – the same rate-limited request path
                    try:
                        await story_details.enrich_round(db)
                    except Exception:  # noqa: BLE001 - the details never stop Vendor News
                        log.exception("story details round failed")
                    # the stories' products ("Betrifft unsere Produkte"): once after the upgrade, then for the products
                    # whose follow or versions changed – after the details, in the same loop (never both at once)
                    try:
                        await story_details.products_round(db)
                    except Exception:  # noqa: BLE001 - never stops Vendor News
                        await db.rollback()
                        log.exception("story products round failed")
                    # the retention of single lookups, revisions and EPSS scores – also with Vendor News switched off
                    await daily_prunes(db)
                    cfg = await config(db)
                    if cfg.get("enabled", True):
                        await after_round(db, cfg, force)
                        try:
                            n = await evaluate_events(db)
                        except Exception:  # noqa: BLE001 - logged; the CVE watch and the wake of the news loop still come
                            await db.rollback()
                            log.exception("vendor: evaluating the events failed")
                            n = 1  # events of the products before the error may wait: the news loop looks anyway
                        try:
                            # CVE beobachten: what changed for a watched CVE since the last check (stored data only)
                            n += await cve_watch.evaluate_due(db, (gen.value, gen.epoch))
                        except Exception:  # noqa: BLE001 - the watch never stops Vendor News
                            await db.rollback()
                            log.exception("cve watch round failed")
                        if n and self.notify_wake:
                            self.notify_wake()  # the news loop sends them with its next notify step
                self.last_round_at = datetime.now(UTC)
            finally:
                self.running = False

    async def run(self) -> None:
        _warm_on[0] = True  # from now on a change for all recomputes the views in the background (product_view)
        while True:
            self.event.clear()
            try:
                await self.round()
            except Exception:  # noqa: BLE001 - one bad round must not end the loop
                log.exception("vendor round failed")
            try:
                await asyncio.wait_for(self.event.wait(), 60)
            except TimeoutError:
                pass


def validate_version(product: dict, text: str) -> tuple[bool, str, str]:
    """(ok, normalised, reason) of a version typed for a product (app/version_input.py): vCenter and ESXi also take what
    their consoles show (8.0.3.00400, builds), Exchange and SQL Server the names of their updates (2019 CU15 Apr25HU,
    2022 CU16), VMware Tools its code (12416), GlobalProtect its build (6.2.8-c948) – looked up in the build tables
    (app/build_maps.py) and stored as what advisories compare; a version far beyond every release line of the product
    ("2019 CU15" for Exchange, 15.x) is refused."""
    c = version_input.check(product, text)
    return c.ok, c.value, c.reason


def version_mapped(product: dict, text: str) -> bool:
    """Whether a typed version was looked up or normalised (8.0.3.00400 → 8.0 U3d, 2019 CU15 → 15.2.1748)."""
    return version_input.check(product, text).mapped


def short_version(product: dict, text: str) -> bool:
    """A version with fewer parts than the product's releases ("7.4" for FortiOS 7.4.8, "1.25" for nginx 1.25.5): it
    stands for several releases – "möglicherweise betroffen" wherever they differ. The form says so."""
    scheme = product.get("scheme") or "generic"
    if scheme in ("panos", "windows", "ivanti", "cloud", "distro", "sap"):
        return False
    v = stored_v(product, text)
    # without release data nothing says how long a complete version is (7-Zip 24.09, KeePass 2.59): never short
    want = VEEAM_BUILD_DEPTH if scheme == "veeam" else BUILD_DEPTH if scheme == "build" else catalog.want_depth(product)
    return v is not None and want is not None and v.depth < want


def verdict_dict(v: Verdict | None) -> dict | None:
    return None if v is None else {"status": v.status, "reason": v.reason, "fixed": v.fixed, "detail": v.detail}
