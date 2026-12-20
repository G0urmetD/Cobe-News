"""The catalogue against the NVD – by hand, before a release (docs/BETRIEB.md, "Katalog gegen die NVD prüfen"):

    uv run python -m app.catalog_nvd            # exit code 0: nothing to do, 1: something to look at, 2: no data

A wrong or outdated name in the catalogue is silent: the product is followed, and its CVEs never come. This compares
every product with everything the NVD publishes – its CPE dictionary and the CVE records since FIRST_YEAR, the data
feeds (files, refreshed once a day), not one request per product: about 330 MB the first time, kept in a directory
(--cache, default: the system's temporary one) and fetched again only when the NVD has a newer file. One download at a
time, with a pause; no key. Not part of the release workflow – an outage of the NVD must not stop a build.

What it reports, per product:
  unknown     a CPE that neither the dictionary nor any CVE record knows
  deprecated  a CPE all of whose entries are deprecated (or partly, and the new name has CVEs of its own) and whose
              successor the catalogue does not list
  sibling     another CPE of the vendor that reads like the product and has more recent CVEs than the product
  none        no CVE at all although the product has CPEs or CNA names
  name        a vendor/product name CNAs use in recent records that reads like the product but is not linked to it
  uncovered   a product without any CPE and CNA name although the NVD has CVEs under its name
  gap         a name in recent records the NVD has not analysed (no CPE) that reach no product at all, although it has
              all the words of a product of this vendor – from one record on; a plugin, module, provider or SDK is no such
              name
And for the CVEs CISA's catalogue of known exploited ones (KEV) lists, whose vendor the catalogue has a product of:
  kev         one no product is linked to (product "kev", the value is its CPE, else the CNA's name)
  kev-name    one linked only by the NVD's analysis – the name of the CNA's recent record is missing
And the matching over every record (app/catalog_oracle.py; with all processors, several minutes – --names leaves it out):
  verdict     a version the record itself calls affected is "not affected", or the record does not concern the product
              (value: CVE, what was judged – cna, nvd or both –, the version)
  lost        a product the last release linked to the CVE, and this one does not (value: CVE, "rows" where only the
              CNA's and CISA's rows lost it; --against: another tag or commit)
Reviewed cases stand in catalog/nvd_reviewed.yaml with their reason (product, value, reason; * stands for
anything; the name of a check as value covers that check) – so the output is empty
when all is well. A line there that nothing matches any more is named at the end (it does not change the exit code).
"""

import argparse
import functools
import gzip
import hashlib
import json
import re
import sys
import tarfile
import tempfile
import time
import urllib.request
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from fnmatch import fnmatchcase
from pathlib import Path

import yaml

from app import catalog_data, catalog_oracle, vendor, vendor_sources
from app import vendor_catalog as catalog
from app.csaf_providers import providers_for
from app.vendor_match import _COMMIT, _cna_names, _names_product, _norm, cpe_fields, name_matches, of_suite

FEEDS = "https://nvd.nist.gov/feeds/json"
FIRST_YEAR = 2018  # the product names of today – older records rarely say anything about them
RECENT = timedelta(days=550)  # about 18 months
PAUSE_S = 6.5  # between two downloads, as the NVD asks of its API's users without a key (5 in 30 s)
MAX_FILE = 600 * 1024 * 1024
AGENT = "Mozilla/5.0 (compatible; catalogue-check)"
REVIEWED = catalog_data.DIR / "nvd_reviewed.yaml"
REPO = catalog_data.DIR.parents[2]
MIN_SIBLING = 5  # recent CVEs a sibling needs
MIN_EXAMPLE = 5  # records that judge a product's example version
MIN_NAME = 3  # recent records a CNA name needs
# words that do not tell two products of a vendor apart
GENERIC = frozenset("a an and the for of os firmware software server client app application platform system suite edition enterprise community standard professional pro".split())

# … and those of something of its own next to a product, in a name that has the product's words too
BESIDE = frozenset(
    "addon ansible connector connectors driver drivers exporter extension extensions integration integrations library libraries mcp module modules pack plugin plugins provider "
    "providers sdk sdks terraform toolkit tools".split()
)


# … and those beside the name of a product that is called like its vendor: "Nextcloud Server", "mautic/core", "Qt Framework"
PLAIN = frozenset("core framework foundation services".split())


@dataclass
class Facts:
    cves: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))  # part:vendor:product → the CVEs that name it as vulnerable
    recent: set[str] = field(default_factory=set)  # the CVEs of the last RECENT …
    named: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))  # … and the CPEs each of them names
    names: dict[tuple[str, str], set[str]] = field(default_factory=lambda: defaultdict(set))  # (vendor, product) of a CNA → its recent CVEs
    rows: dict[str, set[tuple[str, str]]] = field(default_factory=lambda: defaultdict(set))  # recent CVE → those names
    entries: Counter = field(default_factory=Counter)  # part:vendor:product → entries in the dictionary …
    deprecated: Counter = field(default_factory=Counter)  # … how many of them are deprecated …
    kev: dict[str, tuple[set[str], set[tuple[str, str]], str, bool]] = field(default_factory=dict)  # a CVE in the KEV → its CPEs, the CNA's names, its description, recent
    unread: dict[str, dict] = field(default_factory=dict)  # recent CVEs without any CPE → the record as the app stores it
    successors: dict[str, Counter] = field(default_factory=lambda: defaultdict(Counter))  # … and what replaces them


@dataclass(frozen=True)
class Finding:
    product: str
    check: str
    value: str
    text: str


# ---------------------------------------------------------------- the NVD's files


def _fetch(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": AGENT}), timeout=300) as r:  # noqa: S310 - fixed https addresses
        data = r.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError(f"{url}: too large")
    return data


def download(names: Iterable[str], cache: Path, fetch=_fetch, pause: float = PAUSE_S) -> list[Path]:  # noqa: ANN001
    """The feed files, from the cache where the NVD's .meta names the same content."""
    cache.mkdir(parents=True, exist_ok=True)
    out = []
    for i, (meta, name) in enumerate(names):
        if i and pause:
            time.sleep(pause)
        stamp = fetch(f"{FEEDS}/{meta}")
        if b"sha256:" not in stamp:
            raise ValueError(f"{meta}: not a .meta file of the NVD")
        file, seen = cache / name.rsplit("/", 1)[-1], cache / meta.rsplit("/", 1)[-1]
        if not (file.exists() and seen.exists() and seen.read_bytes() == stamp):
            if pause:
                time.sleep(pause)
            print(f"  {name} …", file=sys.stderr, flush=True)
            data = fetch(f"{FEEDS}/{name}")
            want = re.search(rb"sha256:([0-9A-Fa-f]{64})", stamp)
            if name.endswith(".json.gz") and want and hashlib.sha256(gzip.decompress(data)).hexdigest() != want[1].decode().lower():
                raise ValueError(f"{name}: not the content its .meta file names")
            file.write_bytes(data)
            seen.write_bytes(stamp)
        out.append(file)
    return out


def feed_names(today: date) -> list[tuple[str, str]]:
    years = [(f"cve/2.0/nvdcve-2.0-{y}.meta", f"cve/2.0/nvdcve-2.0-{y}.json.gz") for y in range(FIRST_YEAR, today.year + 1)]
    return [*years, ("cpe/2.0/nvdcpe-2.0.meta", "cpe/2.0/nvdcpe-2.0.tar.gz")]


def short(name: str) -> str:
    return ":".join(cpe_fields(name)[:3])


def add_cves(facts: Facts, doc: dict, since: str) -> None:
    for item in doc.get("vulnerabilities") or []:
        c = item.get("cve") or {}
        cid = str(c.get("id") or "")
        if not cid or c.get("vulnStatus") == "Rejected":
            continue
        cpes = {short(str(m.get("criteria") or "")) for cfg in c.get("configurations") or [] for node in cfg.get("nodes") or [] for m in node.get("cpeMatch") or [] if m.get("vulnerable")}
        for s in cpes:
            facts.cves[s].add(cid)
        if c.get("cisaExploitAdd"):
            rows = {(str(a.get("vendor") or ""), str(a.get("product") or a.get("packageName") or "")) for b in (c.get("affected") or [])[:1] for a in b.get("affectedData") or []}
            desc = next((str(d.get("value") or "") for d in c.get("descriptions") or [] if d.get("lang") == "en"), "")
            facts.kev[cid] = (cpes, {r for r in rows if _norm(r[1]) not in ((), ("n", "a"))}, desc, str(c.get("published") or "") >= since)
        if str(c.get("published") or "") < since:
            continue
        facts.recent.add(cid)
        facts.named[cid] = cpes
        if not cpes and any(_row_heads(str(a.get("vendor") or "")) & _heads() or _plain(str(a.get("vendor") or ""), str(a.get("product") or "")) in _whole() for b in c.get("affected") or [] for a in b.get("affectedData") or []) and (adv := vendor_sources._nvd_one(item, None)) is not None:
            facts.unread[cid] = adv
        for block in c.get("affected") or []:
            for a in block.get("affectedData") or []:
                prod = str(a.get("product") or a.get("packageName") or "")
                if _norm(prod) not in ((), ("n", "a")):
                    pair = (str(a.get("vendor") or ""), prod)
                    facts.names[pair].add(cid)
                    facts.rows[cid].add(pair)


def add_dictionary(facts: Facts, doc: dict) -> None:
    for item in doc.get("products") or []:
        c = item.get("cpe") or {}
        s = short(str(c.get("cpeName") or ""))
        facts.entries[s] += 1
        if c.get("deprecated"):
            facts.deprecated[s] += 1
            for by in c.get("deprecatedBy") or []:
                if (to := short(str(by.get("cpeName") or ""))) and to != s:
                    facts.successors[s][to] += 1


def read(files: Iterable[Path], today: date) -> Facts:
    facts = Facts()
    since = (today - RECENT).isoformat()
    for f in files:
        if f.name.endswith(".tar.gz"):
            with tarfile.open(f) as tar:  # read member by member – nothing is written to disk
                for m in tar:
                    if m.isfile() and m.name.endswith(".json") and (fh := tar.extractfile(m)) is not None:
                        add_dictionary(facts, json.load(fh))
        else:
            with gzip.open(f) as fh:
                add_cves(facts, json.load(fh), since)
    return facts


# ---------------------------------------------------------------- the checks


def _words(text: str) -> frozenset[str]:
    return frozenset(w for w in re.split(r"[^a-z0-9]+", text.lower()) if w and w not in GENERIC)


def _alike(name: str, wanted: Iterable[frozenset[str]]) -> bool:
    """The same words as one of the product's names, apart from a year or version and GENERIC ones."""
    got = frozenset(w for w in _words(name) if not re.fullmatch(r"v?\d+[a-z]?", w))
    return bool(got) and any(got == frozenset(w for w in x if not re.fullmatch(r"v?\d+[a-z]?", w)) for x in wanted)


def check(products: list[dict], facts: Facts) -> Iterator[Finding]:
    owners = {c.replace("\\", "") for p in products for c in p.get("cpes") or []}
    by_vendor: dict[str, set[str]] = defaultdict(set)
    by_words: dict[frozenset[str], set[str]] = defaultdict(set)
    for c in facts.cves:
        parts = c.split(":", 2)
        if len(parts) == 3:
            by_vendor[parts[1]].add(c)
            by_words[_words(parts[2])].add(c)
    first: dict[str, list[tuple[str, str]]] = defaultdict(list)  # a CNA name by each of its first words
    for pair in facts.names:
        for w in {*_norm(pair[1])[:3]}:
            first[w].append(pair)
        first["*" + " ".join(_norm(pair[0]))].append(pair)  # every product of a vendor (cna: [[Go standard library, "*"]])
    linked = {p["key"]: _linked(p, first) for p in products}
    anywhere = set().union(*linked.values())  # a name another product has (Windows Server 2025) is nobody's gap
    for p in products:
        if p.get("scheme") != "distro":  # judged by the distribution's own data, not by CPE or CNA name
            yield from _check_one(p, facts, owners, by_vendor, by_words, first, linked[p["key"]], anywhere)


def _linked(p: dict, first: dict) -> set[tuple[str, str]]:
    names = _cna_names(p)
    return {pair for w in names for pair in first.get("*" + " ".join(_norm(w[0])) if w[1].endswith("*") else (_norm(w[1]) or ("",))[0], []) if _names_product(p, names, {"vendor": pair[0], "product": pair[1]})}


def _check_one(p: dict, facts: Facts, owners: set[str], by_vendor: dict, by_words: dict, first: dict, linked: set, anywhere: set) -> Iterator[Finding]:
    key = p["key"]
    own = {c.replace("\\", "") for c in p.get("cpes") or []}
    label = re.sub(r"\s*\([^)]*\)", "", p["label"])
    if not own and not p.get("cna"):
        if p.get("scheme") != "cloud" and not p.get("adv"):
            vendor = _words(p.get("vendor") or "") | _words(label) | _words(key)
            same = {_words(label), _words(key), _words(label) - _words(p.get("vendor") or "")}
            for c in sorted(set().union(*(by_words.get(w, set()) for w in same if w))):
                n = len(facts.cves[c] & facts.recent)
                if c not in owners and n >= MIN_NAME and _words(c.split(":")[1]) & vendor:
                    yield Finding(key, "uncovered", c, f"no CPE in the catalogue, {n} recent CVEs under this one")
        return
    mine = set().union(*(facts.cves.get(c, set()) for c in own)) if own else set()
    said: set[str] = set()
    for c in sorted(own):
        if not facts.entries[c] and not facts.cves.get(c):
            yield Finding(key, "unknown", c, "neither in the CPE dictionary nor in a CVE record")
            continue
        all_gone = facts.entries[c] and facts.deprecated[c] == facts.entries[c]
        new = [(to, n) for to, n in facts.successors.get(c, Counter()).most_common() if to not in own]
        for to, n in new:
            missing = len((facts.cves.get(to, set()) - mine) & facts.recent)
            if to not in said and to not in owners and ((all_gone and not set(facts.successors[c]) & own) or missing):
                said.add(to)
                yield Finding(key, "deprecated", to, f"replaces {c} ({n} of {facts.entries[c]} entries), {missing} recent CVEs the product misses")
    wanted = [_words(c.split(":", 2)[2]) for c in own] + [_words(label)]
    ours = len(mine & facts.recent)
    for c in sorted(set().union(*(by_vendor.get(c.split(":")[1], set()) for c in own)) - own - owners - said) if own else []:
        missing = len((facts.cves[c] - mine) & facts.recent)
        if missing >= MIN_SIBLING and missing > ours and _alike(c.split(":", 2)[2], wanted):
            yield Finding(key, "sibling", c, f"{missing} recent CVEs the product misses (it has {ours})")
    names = _cna_names(p)
    if not mine and not linked:
        yield Finding(key, "none", "*", f"no CVE since {FIRST_YEAR} and no CNA name in the recent records")
    # names the product's records carry – any name where the record is about nothing else – and names that read like the label
    unnamed: Counter = Counter()
    for cid in mine & facts.recent:
        rows = facts.rows.get(cid) or set()
        if len(rows) == 1 and facts.named[cid] <= own:
            unnamed.update(rows - anywhere)
        elif rows and not rows & linked:
            unnamed.update(r for r in rows if r not in anywhere and (_alike(r[1], wanted) or any(name_matches(r[1], lab, r[0]) for lab in (label, *(n for _, n in names)))))
    excluded = p.get("excluded_names") or []
    for w in {*_norm(label)[:2]}:
        for pair in first.get(w, []):
            if pair not in anywhere and _norm(pair[0])[:1] == _norm(p.get("vendor") or "")[:1] and name_matches(pair[1], label, pair[0]) and not any(name_matches(pair[1], x, pair[0]) for x in excluded):
                unnamed[pair] = max(unnamed[pair], len(facts.names[pair]))
    for (vendor, prod), n in sorted(unnamed.items(), key=lambda x: (-x[1], x[0])):
        if n >= MIN_NAME:
            yield Finding(key, "name", f"{vendor} / {prod}", f"{n} recent records use this name – not linked before the NVD's analysis")


def _vendors(p: dict) -> set[tuple[str, ...]]:
    """The first word of each name the product's vendor goes by: the catalogue's, the CNA names', the CPEs'."""
    names = (p.get("vendor") or "", *(a for a, _ in p.get("cna") or []), *(c.split(":")[1].replace("_", " ") for c in p.get("cpes") or []))
    return {n[:1] for v in names if (n := _norm(v)) and n != ("n", "a")}


@functools.cache
def _heads() -> frozenset[tuple[str, ...]]:
    return frozenset().union(*map(_vendors, catalog.load()["products"]))


def _row_heads(vendor: str) -> set[tuple[str, ...]]:
    """… and of a row's vendor, with its own abbreviation: "Hewlett Packard Enterprise (HPE)"."""
    return {_norm(v)[:1] for v in (vendor, *re.findall(r"\(([^()]+)\)", vendor)) if _norm(v)}


def _plain(vendor: str, name: str) -> frozenset[str]:
    """The words of a product's name without its version and what any product may be called besides; where nothing is left
    ("Nextcloud / Server"), the vendor's."""
    for text in (name, vendor):
        if got := frozenset(w for w in _words(text) - PLAIN if not re.fullmatch(r"v?\d+[a-z]?", w)):
            return got
    return frozenset()


def _names(p: dict) -> list[str]:
    return [re.sub(r"\([^)]*\)", "", p["label"]), *(b.rstrip("*") for _, b in _cna_names(p)), *(c.split(":", 2)[2].replace("_", " ") for c in p.get("cpes") or []), *(p.get("aliases") or [])]


def _asked(p: dict) -> bool:
    return p.get("scheme") != "distro"  # (judged by its release line)


@functools.cache
def _whole() -> dict[frozenset[str], str]:
    """The whole names of the products – a row that has one is about it, whoever its vendor is said to be ("VMware / SALT",
    "gravitational / teleport")."""
    out: dict[frozenset[str], str] = {}
    for p in reversed(catalog.load()["products"]):
        own = {h[0] for h in _vendors(p)}
        for n in _names(p) if _asked(p) else ():
            # not the vendor's short name of it ("Security Center", "Gateway"): under another vendor it is something else
            if (w := _plain("", n)) and (w <= own or n == p["label"]):
                out[w] = p["key"]
    return out


def _says_affected(a: dict) -> bool:
    """… with a version, not with commits alone: those the matching cannot compare with a release (FFmpeg, OpenBSD)."""
    rows = [x for x in a.get("versions") or [] if isinstance(x, dict)]
    if rows and all(any(_COMMIT.match(str(x.get(k) or "")) for k in ("version", "lessThan", "lessThanOrEqual")) for x in rows):
        return False
    return a.get("defaultStatus") == "affected" or any(x.get("status", "affected") == "affected" for x in rows)


def _core(text: str, vendor: frozenset[str]) -> frozenset[str]:
    """What tells a product apart from the vendor's others: its words without the vendor's and versions, if any is left."""
    got = frozenset(w for w in _words(text) - vendor if not re.fullmatch(r"v?\d+[a-z]?", w))
    return frozenset() if got <= PLAIN else got


def gap_limits(products: list[dict]) -> tuple[int, int]:
    """How many products check_gaps asks by their whole name only, as they are called like their vendor ("Nextcloud": without
    the vendor's word nothing is left), and how many it cannot ask at all."""
    whole, by_name, never = set(_whole().values()), 0, 0
    for p in products:
        own = frozenset(w for h in _vendors(p) for w in h)
        if not _asked(p) or not any(_core(n, own) for n in _names(p)):
            by_name, never = (by_name + 1, never) if p["key"] in whole else (by_name, never + 1)
    return by_name, never


def check_gaps(products: list[dict], facts: Facts) -> Iterator[Finding]:
    """Records without an analysis that reach no product, although a row has the words of one of its names: the vendor
    writes the name in another way ("ClearPass Policy Manager (CPPM)", "PowerStore 500T"), and the CVE never comes. A product
    called like its vendor, or a row of another vendor ("VMware / SALT"), counts by the whole name."""

    wanted: dict[tuple[str, ...], list[tuple[str, frozenset[str], set[frozenset[str]]]]] = defaultdict(list)
    whole = {w: k for w, k in _whole().items() if any(p["key"] == k for p in products)}
    for p in filter(_asked, products):
        heads = _vendors(p)
        own = frozenset(w for h in heads for w in h)
        words = {w for n in _names(p) if (w := _core(n, own))}
        for h in heads:
            wanted[h].append((p["key"], own, words))
    # … whose advisories Vendor News reads itself: what they add to the records of others (Siemens on its devices with a
    # Linux inside: hundreds of the kernel's) stands there in one advisory; their own records have to be linked all the same
    own_source = {p["key"] for p in products if p.get("adv") or providers_for(p)}
    ix = vendor.build_index()
    gaps: dict[tuple[str, str], tuple[str, set[str]]] = {}
    for cid, adv in facts.unread.items():
        found = {}
        for third, block in (*((False, b) for b in adv["data"].get("cna") or []), *((True, b) for b in adv["data"].get("adp") or [])):
            for a in block.get("affectedData") or []:
                pair = (str(a.get("vendor") or ""), str(a.get("product") or ""))
                if pair in found or not _says_affected(a):
                    continue
                got = _words(pair[1])
                hits = [(-len(w), key) for h in sorted(_row_heads(pair[0])) for key, own, names in wanted.get(h, []) for w in names if w <= got and not BESIDE & (got - w)]
                if not hits and (key := whole.get(_plain(*pair))):
                    hits = [(0, key)]  # named like its vendor (nothing is left without it), or under another one
                if hits and not (third and min(hits)[1] in own_source):
                    found[pair] = min(hits)[1]
        if found and not vendor.link(adv, ix):
            for pair, key in found.items():
                gaps.setdefault(pair, (key, set()))[1].add(cid)
    for (who, name), (key, cves) in sorted(gaps.items(), key=lambda x: (-len(x[1][1]), x[0])):
        yield Finding(key, "gap", f"{who} / {name}", f"{len(cves)} recent CVEs reach no product, e.g. {max(cves)}")


def check_kev(products: list[dict], facts: Facts) -> Iterator[Finding]:
    """Every exploited CVE of a vendor in the catalogue reaches a product – by its CPE or the name in the CNA's record;
    a recent one also by the name alone (the NVD's analysis comes days later, if at all)."""
    owners: dict[str, str] = {c.replace("\\", ""): p["key"] for p in reversed(products) for c in p.get("cpes") or []}
    named = [(p, _cna_names(p)) for p in products if p.get("scheme") != "distro"]
    cpe_vendors = {c.split(":")[1] for c in owners}
    vendors = {n for p in products for v in (p.get("vendor") or "", *(a for a, _ in p.get("cna") or [])) if (n := _norm(v)[:1]) and n != ("n",)}
    lost: dict[str, set[str]] = defaultdict(set)
    late: dict[tuple[str, str], set[str]] = defaultdict(set)
    for cid, (cpes, rows, desc, recent) in facts.kev.items():
        by_cpe = next((owners[c] for c in sorted(cpes) if c in owners), None)
        by_name = any(of_suite(p, {"desc": desc}) or any(_names_product(p, names, {"vendor": v, "product": n}) for v, n in rows) for p, names in named)
        ours = sorted(r for r in rows if _norm(r[0])[:1] in vendors)
        if by_cpe is None and not by_name:
            for name in sorted(c for c in cpes if c.split(":")[1] in cpe_vendors) or [f"{v} / {n}" for v, n in ours]:
                lost[name].add(cid)
        elif not by_name and recent:
            for v, n in ours:
                late[(by_cpe or "kev", f"{v} / {n}")].add(cid)
    for name, cves in sorted(lost.items()):
        yield Finding("kev", "kev", name, f"exploited (KEV), no product: {', '.join(sorted(cves, reverse=True)[:5])}")
    for (key, name), cves in sorted(late.items()):
        yield Finding(key, "kev-name", name, f"exploited (KEV), not linked before the NVD's analysis: {', '.join(sorted(cves, reverse=True)[:5])}")


def verdict(m: catalog_oracle.Miss) -> Finding:
    if m.kind == "empty":
        text = "two versions that read as one – the range is empty"
    elif m.kind == "fix-shown":
        text = m.got  # "recommended for 11.0.5, and affected itself"
    elif m.kind == "scale":
        text = f"{m.got}, but the numbers of the record count something else (scale)"
    else:
        text = f"{m.got}, but the record {'names it as fixed' if m.kind.startswith('fix') else 'calls it affected'} ({m.kind})"
    return Finding(m.product, "verdict", f"{m.cve} {m.part} {m.version}", text)


def check_records(files: list[Path], only: frozenset[str] | None, against: str | None) -> Iterator[Finding]:
    """The verdicts and links of every CVE record (app/catalog_oracle.py)."""
    if against:
        with tempfile.TemporaryDirectory(prefix="cobe-news-release-") as d:
            old = catalog_oracle.links_of(catalog_oracle.unpack(REPO, against, Path(d)), files)
    got = catalog_oracle.run(files, only)
    print(f"{sum(len(a) for a, _ in got.links.values())} links, {got.asked} verdicts asked for", file=sys.stderr)
    if got.left:
        print("not asked (records × products, versions):", file=sys.stderr)
        for cause, (pairs, versions) in sorted(got.left.items(), key=lambda x: (-x[1][1], x[0])):
            print(f"  {pairs:8} {versions:8}  {cause}", file=sys.stderr)
    yield from map(verdict, got.misses)
    for key, (judged, cleared, alike) in sorted(got.examples.items()):
        if judged >= MIN_EXAMPLE and cleared == judged and not alike:
            yield Finding(key, "example", str(catalog.product(key)["example"]), f"not affected by any of its {judged} records, and none names a version like it")
    if against:
        for cve, key, rows in sorted(catalog_oracle.lost(old, got.links)):
            if only is None or key in only:
                yield Finding(key, "lost", f"{cve} rows" if rows else cve, f"linked by {against}")


def reviewed(path: Path = REVIEWED) -> list[dict]:
    """The reviewed cases, one row each (value may be a list: several CVEs for one reason)."""
    rows = []
    for r in yaml.safe_load(path.read_text(encoding="utf-8")) or []:
        rows += [{**r, "value": x} for x in r["value"]] if isinstance(r, dict) and isinstance(r.get("value"), list) else [r]
    for r in rows:
        if not isinstance(r, dict) or set(r) != {"product", "value", "reason"} or not all(isinstance(x, str) and x.strip() for x in r.values()):
            raise ValueError(f"{path.name}: each entry needs product, value and reason – {r!r}")
    return rows


def _covers(r: dict, f: Finding) -> bool:
    return fnmatchcase(f.product, r["product"]) and (r["value"] == f.check or fnmatchcase(f.value, r["value"]))


def split(found: Iterable[Finding], known: list[dict]) -> tuple[list[Finding], list[dict]]:
    """(what is left to look at, reviewed entries that nothing needs any more)."""
    found = list(found)
    return [f for f in found if not any(_covers(r, f) for r in known)], [r for r in known if not any(_covers(r, f) for f in found)]


def main(argv: list[str] | None = None, fetch=_fetch, pause: float = PAUSE_S) -> int:  # noqa: ANN001
    ap = argparse.ArgumentParser(prog="python -m app.catalog_nvd", description="Compare the product catalogue with the NVD's data feeds.")
    ap.add_argument("--cache", type=Path, default=Path(tempfile.gettempdir()) / "cobe-news-nvd", help="where the NVD's files are kept")
    ap.add_argument("--product", action="append", help="only this product (key); may be repeated")
    ap.add_argument("--names", action="store_true", help="only the catalogue's names, not the matching over every record")
    ap.add_argument("--against", metavar="REVISION", help="the release whose links are compared (default: the last release tag before this commit)")
    args = ap.parse_args(argv)
    today = datetime.now(UTC).date()
    try:
        files = download(feed_names(today), args.cache, fetch, pause)
        facts = read(files, today)
        if not facts.recent or not facts.entries:
            raise ValueError("the NVD's files are empty")
    except (OSError, ValueError, EOFError, tarfile.TarError) as e:
        print(f"no answer from the NVD's feeds – nothing was checked: {e}", file=sys.stderr)
        return 2
    products = [p for p in catalog.load()["products"] if not args.product or p["key"] in args.product]
    found = [*check(products, facts), *check_gaps(products, facts), *(check_kev(products, facts) if not args.product else ())]
    if not args.names:
        against = args.against or catalog_oracle.last_release(REPO)
        if not against:
            print("no release tag in this repository – lost links are not checked", file=sys.stderr)
        try:
            found += check_records([f for f in files if f.name.endswith(".json.gz")], frozenset(args.product) if args.product else None, against)
        except ValueError as e:
            print(f"the records were not checked: {e}", file=sys.stderr)
            return 2
    left, stale = split(found, reviewed())
    for f in left:
        print(f"{f.product:34} {f.check:11} {f.value}  –  {f.text}")
    if not args.product:
        for r in stale if not args.names else (r for r in stale if not r["value"].startswith("CVE-")):
            print(f"nvd_reviewed.yaml: {r['product']} / {r['value']} is not needed any more", file=sys.stderr)
    by_name, never = gap_limits(products)
    print(f"gap: {by_name} products are called like their vendor and found by exactly that name only, {never} cannot be asked (distributions)", file=sys.stderr)
    print(f"{len(products)} products, {len(left)} to look at", file=sys.stderr)
    return 1 if left else 0


if __name__ == "__main__":
    sys.exit(main())
