"""The versions of a product that its sources name – so that a typing mistake ("4.35" for TeamViewer, whose line 4
ended with 4.1) is noticed, and so that a product without release data still shows its release lines.

`collect` reads them from the product's stored records: the versions listed and the ends of the ranges about this very
product – the NVD's CPEs, the CNA's and CISA's rows, OSV, the vendor's own CSAF documents and advisories. A range says
nothing about the versions inside it ("before 15.74.3" does not mean there was a 4.35), only its ends are versions.
Coordinators' documents (the BSI's) are left out: they name other products of the vendor under the same name.

`judge` compares a version with them and with the release data. The sources are never complete, so it only speaks when
they contradict the version, and nothing is ever refused because of it:
- a version they name, or another build of a release they name (15.74.9 next to 15.74.3): known
- one above everything known: a new release – unless its number is far beyond (implausibly high)
- one the release data would name, because they list the lines before and after it (FortiOS 7.5): unknown
- one well above the last release known of an older line (4.35: line 4 ended with 4.1): unknown – with what is known of
  that line and the newest version at all
- everything else fits: not every release had a vulnerability

What the page does with it: the form warns and takes the version all the same when the admin says so ("trotzdem
eintragen"); a stored version nobody confirmed is marked "Version unbekannt – bitte prüfen" and stands in "Versionen
prüfen". No verdict, no count and no notification depends on it: a version that does exist never loses a vulnerability.

`lines` makes release lines of them for a product without release data: the newest version known per line, no dates. They
are shown as what they are ("aus Schwachstellendaten") and never announce a new version."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from app.vendor_match import (
    BY_VENDOR,
    _adp_product,
    _adp_rows,
    _cna_names,
    _forti_expr,
    _names_product,
    bound_v,
    cpe_fields,
    csaf_by,
    entries_for,
    osv_packages,
    veeam_name,
)
from app.vendor_versions import V

# no versions of their own to compare: Windows builds and distributions (their lines are complete elsewhere), builds
# looked up in a table, component releases, firmware indexes
SKIP_SCHEMES = frozenset({"windows", "distro", "cloud", "vmware", "sap", "fw_index", "agesa"})
NO_COMMON = ("models", "service")  # no versions all installations share
FAR_FACTOR = 1.5  # a major far beyond everything known: 1.5 times the highest and 10 more (as version_input)
FAR_MARGIN = 10
MIN_KNOWN = 5  # fewer versions than this say too little to call another one unknown
MIN_NAMES = 3  # release lines that make the release data a list to rely on
GAP_FACTOR, GAP_MARGIN = 1.5, 3  # above the last known release of an older line: 10.7 after 10.6 may be one without a CVE
LINES_MAX = 30
LINES_WIDE = 12  # more two-part lines than this: the major version is the line (TeamViewer's 15.1 … 15.85)
PLAIN = re.compile(r"(?i)^v?\d+(?:\.\d+)+")
SPAN = re.compile(r"(?i)[,<>=|]|\s(?:to|and|or|through|bis|und|oder|before|prior|-)\s")
PRE = re.compile(r"(?i)(?:^|[^a-z])(?:rc|beta|alpha|preview|dev|snapshot|milestone|canary|nightly)(?:[^a-z]|$)")


@dataclass(frozen=True)
class Known:
    """The versions the records of a product name, smallest first."""

    versions: tuple[V, ...] = ()


@dataclass(frozen=True)
class Judged:
    unknown: bool
    line: str = ""  # the line of the version ("4")
    near: tuple[str, ...] = field(default=())  # what is known of that line, newest first
    newest: str = ""


NOTHING = Judged(False)


def checked(product: dict) -> bool:
    """Whether the product's versions can be judged and shown as lines: not one product for many models."""
    return (product.get("scheme") or "generic") not in SKIP_SCHEMES and not product.get("models") and not product.get("cloud")


def judged(product: dict) -> bool:
    """Whether a version of it is ever compared with what the sources know – else its records need not be read for it."""
    return checked(product) and product.get("no_lines") not in NO_COMMON


# ---------------------------------------------------------------- the versions of the records


def _rows(product: dict, blocks: object) -> Iterator[str]:
    names = _cna_names(product)
    for b in blocks if isinstance(blocks, list) else []:
        for a in (b.get("affectedData") or []) if isinstance(b, dict) else []:
            if not isinstance(a, dict) or not _names_product(product, names, a):
                continue
            for x in a.get("versions") or []:
                if not isinstance(x, dict) or x.get("versionType") == "git":
                    continue
                yield from (str(x.get(k) or "") for k in ("version", "lessThan", "lessThanOrEqual"))
                yield from (str(c.get("at") or "") for c in x.get("changes") or [] if isinstance(c, dict))


def _configs(product: dict, configs: object) -> Iterator[str]:
    own = {c.replace("\\", "") for c in product.get("cpes") or []}

    def walk(nodes: object) -> Iterator[dict]:
        for n in nodes if isinstance(nodes, list) else []:
            if isinstance(n, dict):
                yield from (m for m in n.get("cpeMatch") or [] if isinstance(m, dict))
                yield from walk(n.get("nodes"))
                yield from walk(n.get("children"))

    for m in walk(configs):
        f = cpe_fields(str(m.get("criteria") or ""))
        if len(f) < 4 or ":".join(f[:3]) not in own:
            continue
        yield f[3] if len(f) < 5 or f[4] in ("*", "-", "") else f"{f[3]} {f[4]}"
        yield from (str(m.get(k) or "") for k in ("versionStartIncluding", "versionEndIncluding", "versionEndExcluding"))


def _texts(product: dict, source: str, data: dict) -> Iterator[str]:
    if source in ("nvd", "cvelist"):
        yield from _configs(product, data.get("configs"))
        yield from _rows(product, data.get("cna"))
        if product.get("cpes"):
            yield from _rows(_adp_product(product), _adp_rows(data.get("adp") or []))
    elif source == "osv":
        for p in osv_packages(product, data):
            yield from (str(x) for x in p.get("versions") or [])
            for r in p.get("ranges") or []:
                if isinstance(r, dict):
                    yield from (str(r.get(k) or "") for k in ("introduced", "fixed", "last_affected"))
    elif source == "csaf":
        if csaf_by(data) == BY_VENDOR:
            for e in entries_for(product, data):
                for r in [*(e.get("affected") or []), *(e.get("fixed") or []), *(e.get("not_affected") or [])]:
                    if isinstance(r, dict):
                        yield from (str(r.get(k) or "") for k in ("from", "to", "exact"))
    elif source == "fortinet":
        wanted = {str(n).lower(): str(n) for n in product.get("names") or []}
        for name, e in (data.get("products") or {}).items():
            if name.lower() in wanted and isinstance(e, dict):
                for expr in [*(e.get("affected") or []), *(e.get("not_affected") or [])]:
                    kind, val = _forti_expr(str(expr), name) or ("", None)
                    yield from (b.text for _, b in val) if kind == "range" else [val.text] if kind == "exact" else []
    elif source == "paloalto":
        names = [str(n) for n in product.get("names") or []]
        for t in data.get("affected_list") or []:
            for n in names:
                if str(t).lower().startswith(n.lower() + " "):
                    yield str(t)[len(n) + 1 :]
    elif source == "veeam":
        names = [str(n) for n in product.get("names") or []]
        for i in data.get("issues") or []:
            for r in [*(i.get("affected") or []), *(i.get("fixed") or [])] if isinstance(i, dict) else []:
                if isinstance(r, dict) and veeam_name(str(r.get("product") or ""), names):
                    yield from (str(v) for k, v in r.items() if k != "product" and isinstance(v, str))


def read(product: dict, texts: Iterable[str]) -> Known:
    """The texts that are one released version of at least two parts – a bare "15" is a line, "8.0.0 < 8.0.37" a range."""
    scheme = product.get("scheme") or "generic"
    out: dict[V, None] = {}
    for t in {x.strip() for x in texts}:
        if not t or len(t) > 64 or SPAN.search(t) or not (PLAIN.match(t) or scheme in ("cisco", "ivanti", "build")) or PRE.search(t):
            continue
        v = bound_v(scheme, t)
        if v is not None and v.depth >= 2 and all(0 <= k < 10**9 for k in v.key):
            out[v] = None
    return Known(tuple(sorted(out)))


def collect(product: dict, advs: Iterable) -> Known:  # noqa: ANN001
    """`advs`: the stored records linked to the product (vendor.load_advs)."""
    if not checked(product):
        return Known()
    return read(product, (t for a in advs if isinstance(a.data, dict) for t in _texts(product, a.source, a.data)))


# ---------------------------------------------------------------- does a version fit


def _listed(product: dict) -> bool:
    """Whether the release lines are a list without gaps, so that a line missing between two others does not exist:
    endoflife.date's, a lifecycle table in the catalogue (each line with a date), every tag of a repository. Lines
    gathered from single pages, or the newest ones a page names, have gaps."""
    from app import release_sources, vendor_catalog

    if vendor_catalog.releases(product.get("eol")):
        return True
    if rows := (product.get("lines") or {}).get("rows"):
        return all(r.get("released") or r.get("eol") for r in rows)
    return bool((release_sources.info(product) or {}).get("complete"))


def _line_v(scheme: str, name: object) -> V | None:
    """A line's name as a version – Java's "1.4" is release 4, as its versions are read."""
    from app import vendor_catalog

    lead = vendor_catalog.lead(str(name or "")) or ""
    return (bound_v("java", lead) if scheme == "java" else None) or bound_v("generic", lead)


def _released(product: dict) -> tuple[list[V], list[V]]:
    """The product's release data: (its versions, its lines as versions) – the lines only where they are named as the
    versions begin (SQL Server's are "2022", its versions 16.0)."""
    from app import release_sources, vendor_catalog

    scheme = product.get("scheme") or "generic"

    def number(text: object) -> V | None:
        return bound_v(scheme, str(text or "")) or bound_v("generic", vendor_catalog.lead(str(text or "")) or "")

    rels = vendor_catalog.release_lines(product)
    vs, names, odd = [], [], 0
    for r in rels:
        name, latest = _line_v(scheme, r.get("name")), number(r.get("latest"))
        if latest is not None:
            vs.append(latest)
        if name is not None:
            names.append(name)
        odd += name is None or (latest is not None and not latest.startswith(name))
    if rels and not vendor_catalog.releases(product.get("eol")):
        vs += [v for t in release_sources.versions(product) if (v := bound_v(scheme, t)) is not None]
    # a few that are named otherwise ("continuous", a wrong newest version) stay names – one dropped would call the
    # versions on it unknown
    return vs, names if _listed(product) and odd * 4 <= len(rels) else []


def _line_names(product: dict) -> list[V]:
    from app import vendor_catalog

    return [v for r in vendor_catalog.release_lines(product) if (v := _line_v(product.get("scheme") or "generic", r.get("name"))) is not None]


def _is_line(product: dict, text: str) -> bool:
    """Devices: "L4" is the name of the line itself."""
    from app import vendor_catalog

    t = re.sub(r"[\s_]+", "-", text.strip().lower())
    return any(t in (str(r.get("name") or "").lower(), str(r.get("label") or "").lower().replace(" ", "-")) for r in vendor_catalog.release_lines(product))


def _far(major: int, top: int) -> bool:
    return major > max(top * FAR_FACTOR, top + FAR_MARGIN)


def judge(product: dict, v: V | None, known: Known | None) -> Judged:
    if v is None or not v.key or not judged(product):
        return NOTHING
    released, names = _released(product)
    records = list(known.versions) if known else []
    if released:  # a number far beyond every release counts something else (PostgreSQL's JDBC driver 42.2.5)
        highest = max(x.key[0] for x in (*released, *names))
        records = [k for k in records if not _far(k.key[0], highest)]
    every = sorted({*records, *released})
    if len(every) < MIN_KNOWN and len(names) < MIN_NAMES:
        return NOTHING
    if any(v.startswith(n) for n in names if n.depth >= 2) or any(k.startswith(v) for k in (*every, *names)):
        return NOTHING  # on a line of the release data; "15" or "15.74" stands for the known ones that begin so
    if any(k.key[:2] == v.key[:2] for k in every):
        return NOTHING  # another build of a known release
    if any(v.startswith(n) if n.depth >= 2 else n == v for n in _line_names(product)) or _is_line(product, v.text):
        return NOTHING  # a line the page shows, however the others are named (SAP BusinessObjects "2025")
    top = max(every or names)
    line = [k for k in every if k.key[0] == v.key[0]]
    if v > top:
        return _said(v, line, top) if _far(v.key[0], top.key[0]) else NOTHING
    if len(names) >= MIN_NAMES and v > min(names):  # the release data go back further: they would name its line
        whole = {n.key[0] for n in names if n.depth == 1}
        if v.key[0] not in whole:
            return _said(v, line, top)
    if not line or v.key[0] == top.key[0] or v.depth < 2:
        return NOTHING
    end = line[-1].key[1] if line[-1].depth > 1 else 0
    return _said(v, line, top) if v.key[1] > end * GAP_FACTOR + GAP_MARGIN else NOTHING


def _said(v: V, line: list[V], top: V) -> Judged:
    return Judged(True, str(v.key[0]), tuple(_shown(k) for k in reversed(line[-3:])), _shown(top))


def _shown(v: V) -> str:
    return re.sub(r"(?i)^v(?=\d)", "", v.text)


# ---------------------------------------------------------------- release lines of the records


def lines(product: dict, known: Known | None) -> list[dict]:
    """Release lines in endoflife.date's shape (vendor_catalog.release_lines) from the versions of the records, newest
    first – only for a product whose release data are missing without a reason."""
    if known is None or not known.versions or not checked(product) or product.get("no_lines") not in (None, "unsourced"):
        return []
    scheme = product.get("scheme") or "generic"
    depth = 1 if scheme == "build" or len({v.key[:2] for v in known.versions}) > LINES_WIDE else 2
    best: dict[tuple[int, ...], V] = {}
    for v in known.versions:
        best[v.key[:depth]] = v  # sorted: the last one is the highest
    out = []
    for k in sorted(best, reverse=True)[:LINES_MAX]:
        latest = _shown(best[k])
        name = ".".join(str(x) for x in k)
        out.append({"name": name, "label": name, "latest": latest, "latestDate": None, "releaseDate": None, "eolFrom": None, "eoasFrom": None, "isEol": None, "isLts": None, "isMaintained": None})
    return out
