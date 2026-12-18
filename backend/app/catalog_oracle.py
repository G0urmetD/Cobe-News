"""What a CVE record itself calls affected is never "not affected" – checked over all records of the NVD's feeds
(docs/BETRIEB.md, "Katalog gegen die NVD prüfen"; part of `python -m app.catalog_nvd`, a sample in tests/test_oracle.py).

The matching (app/vendor_match.py) knows dozens of ways CNAs write versions, and each rule that makes a patched system
"not affected" may take in an affected one. This knows none of those rules. It reads a record in the plainest way:

  single      a version listed as affected
  start       the first version of an affected range
  last        the last affected version ("≤ 9.1R18")
  below       the version right below the first fixed one, or below the last affected one, in the same release line (in
              the line before where one range without a beginning is all the record names)
  line        a release of a line listed as affected ("6.1.*")
  series      the bare number of a fix, where another series of the same record is fixed later only
  cpe         a vulnerable CPE with a version (and update: "9.3:p1")
  cpe-start   … and the ends of the NVD's ranges in the same way: cpe-last, cpe-below

Each also as an admin would type it (9.3p1, 9.3 p1, 9.3-p1, v9.3p1, Zyxel's 5.36(ABFW.1)C0). Judged by the CNA's rows
alone (the days before the NVD's analysis), by the NVD's analysis alone and by both, none of them may be "not affected"
or not concern the product at all. What the record contradicts itself – a row of the same part that calls exactly this
version unaffected – is left out; what is right all the same stands in catalog/nvd_reviewed.yaml with its reason.

The same run notes which product each record is linked to – with the NVD's analysis and by the CNA's and CISA's rows alone
–, and links_of() asks an older revision of this code the same: what it found and this one does not is reported as lost."""

import gzip
import json
import logging
import os
import re
import subprocess
import sys
from collections.abc import Iterable, Iterator
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from app import catalog_corrections, version_input
from app.vendor_match import _cna_names, _names_product, _read_once, cpe_fields, evaluate
from app.vendor_versions import V, parse

MAX_CLAIMS = 800  # versions asked for of one record and product; Cisco lists up to 8 200 – then every n-th of them
OPEN = frozenset({"", "0", "*", "-", "n/a", "na", "none", "unspecified", "unknown", "all", "any", "next of", "various", "multiple"})
_TAIL = re.compile(r"(?i)^(v?\d+(?:\.\d+)*)[\s_-]*(patch|update|hotfix|p|u|sp|cu|hf|h|mr)[\s_-]*(\d+[a-z]?)$")
_UPDATE = re.compile(r"(?i)^20\d\d\s(?:SU|CU|Update\s)\d+$")  # Ivanti's "2022 SU5": a year and its update
_LINE = re.compile(r"(?i)^v?(\d+(?:\.\d+)+)\.[*x](?=\s+\D|\s*$)")  # "6.1.* without content update 181": some release of the line
_SERIES = re.compile(r"^([A-Za-z][\w -]*?)[ _-]*(\d+\.\d+\.\d+\.\w{1,2})$")  # "MilanPI 1.0.0.H", "StrixKrackanPI-FP8_1.1.0.2g"
_TOKEN = r"[Vv]?\d[\w.()]*(?:-[\w.]+)*"
_SPAN = re.compile(rf"(?i)^(?:from\s+)?({_TOKEN})\s*(?:\s-\s|[–—]|\s(?:to|through|thru)\s)\s*({_TOKEN})$")
_UPTO = re.compile(rf"(?i)^({_TOKEN})\s+(?:and|or)\s+(?:all\s+)?(?:below|earlier|prior|previous|older|lower)(?:\s+versions?)?$")
_LIST = re.compile(rf"^{_TOKEN}(?:\s*,\s*{_TOKEN})+$")
_LINES = re.compile(r"(?i)^(?:[a-z][\w-]*\s+)?(\d+(?:\.\d+){2,})\s?-\s?(\d+(?:\.\d+){2,})$")  # "BIG-IP 14.1.0-14.1.0.5"
_OPS = re.compile(r"^\s*(>=|=>|<=|>|<|=)\s*([^\s<>=]+)\s*$")


@dataclass(frozen=True)
class Claim:
    part: str  # cna | nvd
    kind: str
    version: str


@dataclass(frozen=True)
class Miss:
    cve: str
    product: str
    part: str  # judged by: cna | nvd | both
    kind: str
    version: str
    got: str  # "not_affected/fixed" … or "none"


def spelled(version: str, update: str = "") -> list[str]:
    """A version (and its CPE update) as an admin may type it."""
    version, update = version.replace("\\", "").strip(), update.replace("\\", "").strip()
    if update in ("", "*", "-"):
        texts = [version]
    elif m := re.fullmatch(r"(?:b|beta)_?(\d+)(-p\d+)?", update.lower()):
        texts = [f"{version} beta{m[1]}{m[2] or ''}", f"{version}-beta{m[1]}{m[2] or ''}", *([] if m[2] else [f"{version}b{m[1]}"])]
    elif update.lower() == "r":
        return []  # Junos "16.1:r" – of which R release, the NVD does not say
    elif version[-1:].isalpha():
        texts = [f"{version} {update.replace('_', ' ')}"]  # "7.8a:build002" – nobody glues that
    elif update[:1].isdigit():
        texts = [f"{version} {update}"]  # "12.5:10130" – glued it is another number
    else:
        texts = [f"{version} {update.replace('_', ' ')}", f"{version}{update}", f"{version}-{update}"]
    out = list(texts)
    for t in texts:
        if m := _TAIL.match(t):
            out += [f"{m[1]}{m[2]}{m[3]}", f"{m[1]} {m[2]}{m[3]}", f"{m[1]} {m[2]} {m[3]}", f"{m[1]}-{m[2]}{m[3]}"]
        if t[:1].isdigit() and "." in t:
            out.append(f"v{t}")
    return list(dict.fromkeys(out))


def below(scheme: str, text: str, start: str = "") -> str | None:
    """The version right below, in the same release line: 2.4.50 → 2.4.49, 11.2.4-h3 → 11.2.4-h2, AMD's MilanPI 1.0.0.H →
    MilanPI 1.0.0.G, Ivanti's 2022 SU5 → 2022 SU4 (None: 2.4.0)."""
    if scheme == "agesa" and (m := re.search(r"(?<=[.\da-zA-Z])[b-zB-Z]$", text)):
        low = text[:-1] + chr(ord(m[0]) - 1)
        return low if parse(scheme, low) is not None else None
    m = re.search(r"(\d+)(\D*)$", text)
    if not m or m[2] not in ("", ")", "-EVO", "-evo") or not int(m[1]):
        return None
    if m[2] == ")" and (int(m[1]) == 1 or not re.fullmatch(r"\d+\.\d+\(\d+\)", text)):
        return None  # Cisco's 9.2(2) → 9.2(1), the first of them; not "2023.0.7 (15.0.6)"
    low = text[: m.start(1)] + str(int(m[1]) - 1).zfill(len(m[1]) if m[1][0] == "0" else 0) + m[2]
    v, end, lo = parse(scheme, low), parse(scheme, text), parse(scheme, start) if start else None
    if v is None or end is None or not v < end or (end.depth < 3 and not _UPDATE.search(text)) or v.key[: min(2, end.depth - 1)] != end.key[: min(2, end.depth - 1)] or (lo is not None and v < lo):
        return None
    return low


def line_below(scheme: str, text: str) -> str | None:
    """… in the line before where the end is the first of its line: 4.4.0 → 4.3.0. Asked for only where a record has one
    affected range and that one begins nowhere – every older version is in it."""
    m = re.fullmatch(r"(v?\d+\.)(\d+)((?:\.0)+)", text, re.IGNORECASE)
    return f"{m[1]}{int(m[2]) - 1}{m[3]}" if m and int(m[2]) and parse(scheme, text) is not None else None


def _rows(product: dict, blocks: object) -> Iterator[tuple[dict, dict]]:
    names = _cna_names(product)
    for b in blocks if isinstance(blocks, list) else []:
        for a in (b.get("affectedData") or []) if isinstance(b, dict) else []:
            if isinstance(a, dict) and _names_product(product, names, a):
                for x in a.get("versions") or []:
                    if isinstance(x, dict) and str(x.get("versionType") or "").lower() != "git":
                        yield a, x


def _plain(x: dict) -> list[tuple[str, str, str]]:
    """(start, end, kind of the end: lt | le | "") of a row – its version field also where it holds a simple range."""
    text = str(x.get("version") or "").strip()
    if x.get("lessThan") or x.get("lessThanOrEqual"):
        k, end = ("lt", x["lessThan"]) if x.get("lessThan") else ("le", x["lessThanOrEqual"])
        if m := _UPTO.match(text):
            return [("", m[1], "le")]  # "2023.1 and prior versions ≤ 2023.2": the words say which end is meant
        return [(text.lstrip("<=> "), e.strip().lstrip("<=> "), "lt" if re.match(r"\s*<(?!=)", e) else k) for e in str(end).split(",")]
    if m := _SPAN.match(text) or _LINES.match(text):
        return [(m[1], m[2], "le")]
    if m := _UPTO.match(text):
        return [("", m[1], "le")]
    if _LIST.match(text) and (several := [(m[1], m[2], "le") if (m := _LINES.match(p.strip())) else (p.strip(), "", "") for p in text.split(",")]):
        return several
    lo = hi = kind = ""
    text = re.sub(r"^(?:[A-Za-z][\w/.-]*\s+)+(?=[<>=])", "", text)  # "flux2 < v0.29.0 >= v0.1.0"
    for part in re.split(r"\s*,\s*|\s+(?=[<>])", text):
        if not (m := _OPS.match(part)):
            return [(text, "", "")]
        if m[1] in (">=", "=>", "="):
            lo = m[2]
        elif m[1] == ">":
            return [("", "", "")]  # the first version after it, nobody knows
        else:
            hi, kind = m[2], "lt" if m[1] == "<" else "le"
    return [(lo, hi, kind)]


def _first_fixes(scheme: str, spans: list[tuple[str, str, str]], kind: str) -> list[tuple[str, str, str]]:
    """Of several fixed releases at one end ("24.2R1-S2, 24.2R2") the first of each release line – below the second the
    line is fixed already; PAN-OS names one for each maintenance release."""
    if len(spans) < 2 or kind != "lt":
        return spans
    n = 3 if scheme == "panos" else 2
    best: dict[tuple[int, ...], tuple[V, tuple[str, str, str]]] = {}
    for s in spans:
        if (v := parse(scheme, s[1])) is not None and (v.key[:n] not in best or v < best[v.key[:n]][0]):
            best[v.key[:n]] = (v, s)
    return [s for _, s in best.values()]


def _series_claims(product: dict, blocks: object) -> Iterator[Claim]:
    """AMD counts each processor series for itself ("MilanPI 1.0.0.H", "TurinPI 1.0.0.6", CVE-2025-0033): the fix of one
    is below the fix of another, so the bare number is fixed for one of them only."""
    fixes = {
        (m[1].lower(), m[2]): (*(int(n) for n in m[2].split(".")[:3]), int(m[2].split(".")[3], 36))
        for a, x in _rows(product, blocks)
        if x.get("status") == "unaffected" and a.get("defaultStatus") == "affected" and not x.get("lessThan") and (m := _SERIES.match(str(x.get("version") or "")))
    }
    for (name, number), key in fixes.items():
        if any(other != name and key < k for (other, _), k in fixes.items()):
            yield Claim("cna", "series", number)


def _cna_claims(product: dict, blocks: object) -> Iterator[Claim]:
    scheme = product.get("scheme") or "generic"
    yield from _series_claims(product, blocks)
    rows = list(_rows(product, blocks))
    alone = len({(str(x.get("version")), str(x.get("lessThan") or x.get("lessThanOrEqual"))) for _, x in rows}) == 1
    for a, x in rows:
        if x.get("status") == "affected":
            if (m := _LINE.match(str(x.get("version") or ""))) and not (x.get("lessThan") or x.get("lessThanOrEqual") or x.get("changes")):
                yield Claim("cna", "line", f"{m[1]}.1")
            spans = _plain(x)
            if kinds := {k for _, _, k in spans} - {""}:
                spans = _first_fixes(scheme, spans, kinds.pop())
            for start, end, kind in spans:
                if "netscaler" in (product.get("normalize") or ()) and re.fullmatch(r"\d+\.\d+", start) and re.fullmatch(r"\d+\.\d+", end):
                    end = f"{start}-{end}"  # "14.1 ≤ 73.32": the build of the line
                v, e = parse(scheme, start), parse(scheme, end) if end else None
                slip = v is not None and e is not None and v > e  # "4.27.1 ≤ 4.27.0": nobody knows what was meant
                if start.lower() not in OPEN and "+security" not in start and not slip and not (kind == "lt" and v is not None and e is not None and v == e):
                    yield Claim("cna", "start" if end or x.get("changes") else "single", start)  # (not of "75.0.1 < 75.0.1")
                if slip or not end or end == "*" or end.endswith(".*"):
                    continue
                if kind == "le":
                    yield Claim("cna", "last", end)
                if (low := below(scheme, end, start)) is not None or (alone and start.lower() in OPEN and (low := line_below(scheme, end)) is not None):
                    yield Claim("cna", "below", low)
                elif start == end and (low := below(scheme, end) or (line_below(scheme, end) if alone and kind == "lt" else None)) is not None:
                    yield Claim("cna", "below", low)  # "9.1R18 ≤ 9.1R18": only where it ends
            for c in x.get("changes") or []:
                if isinstance(c, dict) and c.get("status") == "unaffected":
                    for _, at, _ in _first_fixes(scheme, [("", p.strip(), "lt") for p in str(c.get("at") or "").split(",")], "lt"):
                        if low := below(scheme, at, str(x.get("version") or "")):
                            yield Claim("cna", "below", low)
        elif x.get("status") == "unaffected" and a.get("defaultStatus") == "affected" and not x.get("lessThan") and str(x.get("version") or "") not in OPEN:
            if (low := below(scheme, str(x["version"]))) is not None:
                yield Claim("cna", "below", low)


def _cpes(product: dict, configs: object) -> Iterator[tuple[list[str], dict]]:
    mine = {c.replace("\\", "") for c in product.get("cpes") or []}
    only: dict[str, set[str]] = {}  # Firefox ESR: the CPE firefox with its edition "esr" alone
    for c, e in product.get("cpe_editions") or []:
        only.setdefault(str(c).replace("\\", ""), set()).add(str(e).lower())
    for cfg in configs if isinstance(configs, list) else []:
        for node in cfg.get("nodes") or [] if isinstance(cfg, dict) else []:
            for m in node.get("cpeMatch") or []:
                if isinstance(m, dict) and m.get("vulnerable"):
                    f = [x.replace("\\", "") for x in cpe_fields(str(m.get("criteria") or ""))]
                    f += ["*"] * (11 - len(f))
                    short = ":".join(f[:3])
                    if short in mine and (short not in only or f[7].lower() in only[short]):
                        yield f, m


def _bound(m: dict, key: str) -> str:
    return str(m.get(key) or "").replace("\\", "")


def _nvd_claims(product: dict, configs: object) -> Iterator[Claim]:
    scheme = product.get("scheme") or "generic"
    for f, m in _cpes(product, configs):
        flavour = f" {f[7].upper()}" if f[7].lower() in ("fips", "ndcpp") else ""
        if f[3] not in ("*", "-", ""):
            for t in spelled(f[3], f[4]):
                yield Claim("nvd", "cpe", t + flavour)
            continue
        start = _bound(m, "versionStartIncluding")
        lo, hi = parse(scheme, start) if start else None, parse(scheme, _bound(m, "versionEndExcluding")) if m.get("versionEndExcluding") else None
        if lo is not None and hi is not None and lo >= hi:
            continue  # "2.45.3 ≤ v < 2.45.3" (Git), "5.18 ≤ v < 5.17" (Linux)
        if start:
            yield Claim("nvd", "cpe-start", start + flavour)
        if last := _bound(m, "versionEndIncluding"):
            yield Claim("nvd", "cpe-last", last + flavour)
        if (end := (_bound(m, "versionEndExcluding") or last)) and (low := below(scheme, end, start)) and not (
            (after := _bound(m, "versionStartExcluding")) and (a := parse(scheme, after)) is not None and parse(scheme, low) <= a
        ):
            yield Claim("nvd", "cpe-below", low + flavour)


@lru_cache(maxsize=65536)
def _v(scheme: str, text: str) -> V | None:
    return parse(scheme, text)


def denied(product: dict, blocks: object, v: V) -> bool:
    """Whether a row of the record calls exactly this version unaffected: itself, or a range around it."""
    scheme = product.get("scheme") or "generic"
    for _a, x in _rows(product, blocks):
        for c in x.get("changes") or []:
            if isinstance(c, dict) and c.get("status") == "unaffected" and (at := _v(scheme, str(c.get("at") or ""))) is not None and at <= v and at.key[:2] == v.key[:2]:
                return True
        if x.get("status") != "unaffected":
            continue
        for start, end, kind in _plain(x):
            lo = _v(scheme, start) if start.lower() not in OPEN else None
            if lo is None and start.lower() not in OPEN:
                continue
            if not end:
                if lo is not None and lo == v:
                    return True
                continue
            if lo is not None and v < lo:
                continue
            if end == "*" or (end.endswith(".*") and (line := _v(scheme, end[:-2])) is not None and v.startswith(line)):
                return True
            hi = _v(scheme, end)
            if hi is not None and (v < hi or (kind == "le" and v == hi)):
                return True
    return False


def _line_ended(product: dict, configs: object, v: V) -> bool:
    ends = (_v(product.get("scheme") or "generic", _bound(m, "versionEndExcluding")) for _, m in _cpes(product, configs))
    return any(e is not None and e <= v and e.key[:2] == v.key[:2] for e in ends)


def claims(product: dict, data: dict) -> list[Claim]:
    """What the record calls affected, in the plainest reading."""
    out: dict[Claim, None] = {}
    for c in _cna_claims(product, data.get("cna")):
        for t in spelled(c.version):
            out[Claim(c.part, c.kind, t)] = None
    for c in _nvd_claims(product, data.get("configs")):
        out[c] = None
        if c.kind != "cpe":
            for t in spelled(c.version):
                out[Claim(c.part, c.kind, t)] = None
    return list(out)


def check(product: dict, cve: str, data: dict) -> tuple[int, list[Miss]]:
    """(verdicts asked for, those that are wrong) of one record and product."""
    scheme = product.get("scheme") or "generic"
    if scheme in ("cloud", "distro"):
        return 0, []
    data = catalog_corrections.of(product, cve) or data  # the vendor's page instead of its record
    data = _read_once(product, data)
    halves = {"cna": ("cvelist", {**data, "configs": []}), "nvd": ("nvd", {**data, "cna": [], "adp": []}), "both": ("nvd", data)}
    asked, out = 0, []
    seen: dict[tuple[str, str], str] = {}
    said = claims(product, data)
    for c in said[:: -(-len(said) // MAX_CLAIMS) or 1]:
        got = version_input.check(product, c.version)
        if not got.ok or (v := _v(scheme, got.value)) is None:
            continue
        for part in (c.part, "both"):
            if part == "both" and not (data.get("cna") and data.get("configs")):
                continue
            if part == "both" and c.kind == "line" and _line_ended(product, data.get("configs"), v):
                continue  # "17.0.x" of the CNA, and the NVD names the fix of that line
            key = (part, got.value)
            if key not in seen:
                asked += 1
                source, d = halves[part]
                q = evaluate(product, source, d, got.value)
                seen[key] = "none" if q is None else f"{q.status}/{q.reason}"
            if part == "nvd" and seen[key] == "none" and data.get("cna"):
                continue  # its CPE names another edition of the product – whether the CVE is lost, both together tell
            if (seen[key] == "none" or seen[key].startswith("not_affected")) and not (c.part == "cna" and c.kind != "series" and denied(product, data.get("cna"), v)):
                out.append(Miss(cve, product["key"], part, c.kind, c.version, seen[key]))
    return asked, out


# ---------------------------------------------------------------- all records

Links = dict[str, tuple[tuple[str, ...], tuple[str, ...]]]  # CVE → the products: by the whole record, by the CNA's and CISA's rows alone
SHARD_BYTES = 6_000_000  # of a packed year file: how much one job takes


@dataclass
class Run:
    links: Links = field(default_factory=dict)
    asked: int = 0
    misses: list[Miss] = field(default_factory=list)


def linked(file: str, shard: int, shards: int) -> Iterator[tuple[dict, tuple[str, ...], tuple[str, ...]]]:
    """Each record of a year file (of one shard of it) as the app stores it, with its products."""
    from app import vendor, vendor_sources

    logging.disable(logging.WARNING)
    ix = vendor.build_index()
    with gzip.open(file) as fh:
        items = json.load(fh).get("vulnerabilities") or []
    for item in items[shard::shards]:
        if (a := vendor_sources._nvd_one(item, None)) is not None:
            rows = {**a, "source": "cvelist", "data": {**a["data"], "configs": []}}
            yield a, tuple(sorted(vendor.link(a, ix))), tuple(sorted(vendor.link(rows, ix)))


def _job(args: tuple[str, int, int, frozenset[str] | None]) -> Run:
    from app import vendor_catalog

    file, shard, shards, only = args
    out = Run()
    for a, whole, rows in linked(file, shard, shards):
        if whole or rows:
            out.links[a["ident"]] = (whole, rows)
        for key in whole:
            if only is None or key in only:
                n, misses = check(vendor_catalog.product(key), a["ident"], a["data"])
                out.asked += n
                out.misses += misses
    return out


def _shards(files: Iterable[Path]) -> list[tuple[str, int, int]]:
    jobs = [(str(f), i, n) for f in files for n in [max(1, round(f.stat().st_size / SHARD_BYTES))] for i in range(n)]
    return sorted(jobs, key=lambda j: j[0], reverse=True)  # the newest years have the most to ask


def _workers() -> int:
    return max(1, (os.cpu_count() or 2) - 2)


def run(files: Iterable[Path], only: frozenset[str] | None = None) -> Run:
    out = Run()
    with ProcessPoolExecutor(_workers()) as ex:
        for r in ex.map(_job, [(*j, only) for j in _shards(files)]):
            out.links |= r.links
            out.asked += r.asked
            out.misses += r.misses
    return out


# what an older revision answers: its own code and catalogue, the same records
_OLD = """
import gzip, json, logging, sys
root, file, shard, shards = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
sys.path.insert(0, root)
from app import vendor, vendor_sources
logging.disable(logging.CRITICAL)
ix, out = vendor.build_index(), {}
for item in json.load(gzip.open(file)).get("vulnerabilities", [])[shard::shards]:
    a = vendor_sources._nvd_one(item, None)
    if a is not None:
        got = tuple(sorted(vendor.link(a, ix))), tuple(sorted(vendor.link({**a, "source": "cvelist", "data": {**a["data"], "configs": []}}, ix)))
        if any(got):
            out[a["ident"]] = got
sys.stdout.write(json.dumps(out))
"""


def links_of(root: Path, files: Iterable[Path]) -> Links:
    """The links an unpacked older backend/ finds in the same files."""

    def one(job: tuple[str, int, int]) -> Links:
        done = subprocess.run([sys.executable, "-I", "-B", "-c", _OLD, str(root), *map(str, job)], capture_output=True, check=False, cwd=root)  # noqa: S603 - this repository's own code
        if done.returncode:
            raise ValueError(f"the older revision did not answer: {done.stderr.decode(errors='replace').strip().splitlines()[-1:]}")
        return {cve: (tuple(a), tuple(b)) for cve, (a, b) in json.loads(done.stdout).items()}

    out: Links = {}
    with ThreadPoolExecutor(_workers()) as ex:
        for part in ex.map(one, _shards(files)):
            out |= part
    return out


def last_release(repo: Path) -> str | None:
    """The newest release tag before this commit (None: no git, no tag)."""
    done = subprocess.run(["git", "-C", str(repo), "describe", "--tags", "--abbrev=0", "--match", "v[0-9]*", "HEAD^"], capture_output=True, check=False)  # noqa: S603, S607
    return done.stdout.decode().strip() or None if done.returncode == 0 else None


def unpack(repo: Path, rev: str, to: Path) -> Path:
    """backend/app of a revision (a tag or commit), unpacked below `to`."""
    tar = subprocess.run(["git", "-C", str(repo), "archive", "--format=tar", rev, "backend/app"], capture_output=True, check=False)  # noqa: S603, S607
    if tar.returncode:
        raise ValueError(f"no revision {rev!r} in this repository")
    subprocess.run(["tar", "-x", "-C", str(to)], input=tar.stdout, check=True)  # noqa: S603, S607
    return to / "backend"


def lost(old: Links, new: Links) -> Iterator[tuple[str, str, bool]]:
    """(CVE, product, whether only the CNA's and CISA's rows lost it) of every link there was and is not."""
    for cve, (whole, rows) in old.items():
        now_whole, now_rows = new.get(cve, ((), ()))
        for key in whole:
            if key not in now_whole:
                yield cve, key, False
        for key in rows:
            if key not in now_rows and (key in now_whole or key not in whole):
                yield cve, key, True
