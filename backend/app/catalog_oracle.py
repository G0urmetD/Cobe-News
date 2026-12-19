"""What a CVE record itself calls affected is never "not affected", and what it names as the fix never "affected" – checked
over all records of the NVD's feeds (docs/BETRIEB.md, "Katalog gegen die NVD prüfen"; part of `python -m app.catalog_nvd`,
a sample in tests/test_oracle.py).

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
  model       of a product with `models`: every version asked for that the row or the CPE of one model takes in, whatever the
              others say of it – the fix of one may be affected in another (S7-1500 CVE-2023-28831: 2.9.7 and 3.0.3)
  scale       the catalogue's example version, "not affected" by rows whose numbers are all far from it: they count something
              else, a component or a tool (OpenStack 2025.1 and "Neutron < 26.0.6")
  empty       a range whose two ends read the same or the wrong way round ("8.2.0 – < 8.2.0_cbn3"): a suffix nobody read

and the other way round

  fix-end     the end of an affected range ("< 19.0.3"), every one of several
  fix-change  where a range changes to unaffected, fix-row: a version listed as unaffected
  fix-cpe     the exclusive end of an NVD range
  fix-shown   the version an "affected" verdict recommends

Each also as an admin would type it (9.3p1, 9.3 p1, 9.3-p1, v9.3p1, Zyxel's 5.36(ABFW.1)C0, 5.2.0.2851 without its "build
20240808"). Judged by the CNA's rows alone (the days before the NVD's analysis), by the NVD's analysis alone, by CISA's
rows alone and by all together, none of the first may be "not affected" or not concern the product at all, none of the
second "affected". What the record contradicts itself – a row that calls exactly this version unaffected, or affected – is
left out (of a product with `models` that is no contradiction, and asked as "model"); what is right all the same stands in catalog/nvd_reviewed.yaml with its reason. What is not asked at all is
counted, with its cause (`Run.left`).

The same run notes which product each record is linked to – with the NVD's analysis and by the CNA's and CISA's rows alone
–, and links_of() asks an older revision of this code the same: what it found and this one does not is reported as lost."""

import gzip
import json
import logging
import os
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Iterable, Iterator
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from app import catalog_corrections, version_input
from app.vendor_match import _adp_product, _cna_names, _is_commit, _names_product, _read_once, as_installed, cpe_fields, evaluate, siemens_line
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
_PATCH = re.compile(r"(?i)^(?:p|patch)[\s_-]*(\d+)$")
_OPS = re.compile(r"^\s*(>=|=>|<=|>|<|=)\s*([^\s<>=]+)\s*$")


_BUILD = re.compile(r"(?i)^(?:[a-z][\w.]*\s+)?([vh]?\d+(?:\.\d+)+)(?:\s+\(?build[\s_]*|-)\d+\)?$")  # "QTS 5.2.0.2851 build 20240808", "19.22.0-24"
_BRACKET = re.compile(r"(?i)^(v?\d+\.\d+)\([a-z]{3,5}\.\d+\)")  # Zyxel's "V2.70(AAHH.3)"
_HOTFIX = re.compile(r"(?i)(?:-h|\+security-)\d+$")
_SUFFIX = re.compile(r"(?i)^\+[a-z]+-\d+$")  # a change at "+security-01": of the end (Grafana)


@dataclass(frozen=True)
class Claim:
    part: str  # cna | nvd | adp
    kind: str
    version: str

    @property
    def fixed(self) -> bool:
        return self.kind.startswith("fix")


@dataclass(frozen=True)
class Miss:
    cve: str
    product: str
    part: str  # judged by: cna | nvd | adp | both
    kind: str
    version: str
    got: str  # "not_affected/fixed" … or "none"; "affected/in_range" of a fix; "unread" of an empty range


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
    if not m or m[2] not in ("", ")", "-EVO", "-evo") or not int(m[1]) or (int(m[1]) == 1 and re.search(r"[a-z]\s*_?$", text[: m.start(1)], re.IGNORECASE)):
        return None  # (nobody calls a version 7.0.2rc0, 13.1-RELEASE-p0)
    if m[2] == ")" and (int(m[1]) == 1 or not re.fullmatch(r"\d+\.\d+\(\d+\)", text)):
        return None  # Cisco's 9.2(2) → 9.2(1), the first of them; not "2023.0.7 (15.0.6)"
    low = text[: m.start(1)] + str(int(m[1]) - 1).zfill(len(m[1]) if m[1][0] == "0" else 0) + m[2]
    v, end, lo = parse(scheme, low), parse(scheme, text), parse(scheme, start) if start else None
    if v is None or end is None or not v < end or (end.depth < 3 and not _UPDATE.search(text)) or v.key[: min(2, end.depth - 1)] != end.key[: min(2, end.depth - 1)] or (lo is not None and v < lo):
        return None
    return low


def short_below(scheme: str, text: str, start: str = "", alone: bool = False) -> str | None:
    """… of an end with one or two parts: iOS 17.4 → 17.3 (the same major version), and where the range begins below it or is
    the only one, Firefox 120.0 → 119.0 and Android 14 → 13."""
    m = re.fullmatch(r"(v?)(\d+)(?:\.(\d+))?", text, re.IGNORECASE)
    if not m or scheme in ("sap", "fw_index", "panos", "windows", "veeam", "agesa") or parse(scheme, text) is None or (scheme == "build" and int(m[2]) >= 1000):
        return None  # (SAP's 758 is a release, a build number no line)
    if m[3] and int(m[3]):
        low, wide = f"{m[1]}{m[2]}.{int(m[3]) - 1}", True
    elif int(m[2]) > 1:
        low, wide = f"{m[1]}{int(m[2]) - 1}" + (".0" if m[3] else ""), alone
    else:
        return None
    v, lo = parse(scheme, low), parse(scheme, start) if start and start.lower() not in OPEN else None
    if v is None or (lo is not None and v < lo) or (lo is None and (start.lower() not in OPEN or not wide)):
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
                    if isinstance(x, dict) and not _is_commit(x):
                        yield a, x


def _plain(x: dict) -> list[tuple[str, str, str]]:
    """(start, end, kind of the end: lt | le | "") of a row – its version field also where it holds a simple range."""
    text = str(x.get("version") or "").strip()
    if x.get("lessThan") or x.get("lessThanOrEqual"):
        k, end = ("lt", x["lessThan"]) if x.get("lessThan") else ("le", x["lessThanOrEqual"])
        if (m := _PATCH.match(str(end).strip())) and re.match(r"(?i)\d[\d.]*-\w", text):
            return [(text, f"{text}-p{m[1]}", k)]  # FreeBSD "13.0-RELEASE" … "p11"
        if m := _UPTO.match(text):
            return [("", m[1], "le")]  # "2023.1 and prior versions ≤ 2023.2": the words say which end is meant
        return [(text.lstrip("<=> "), e.strip().lstrip("<=> "), "lt" if re.match(r"\s*<(?!=)", e) else k) for e in str(end).split(",")]
    if m := re.match(r"(?i)^(v?\d[\w.-]*) (?:before|<) ?(v?\d[\w.-]*)$", text):
        return [(re.sub(r"(?i)\.x$", "", m[1]), m[2], "lt")]  # FreeBSD "11.2 before 11.2-RELEASE-p4", PHP "7.3.x < 7.3.6"
    if m := _SPAN.match(text) or _LINES.match(text):
        return [(m[1], m[2], "le")]
    if m := _UPTO.match(text):
        return [("", m[1], "le")]
    if _LIST.match(text) and (several := [(m[1], m[2], "le") if (m := _LINES.match(p.strip())) else (p.strip(), "", "") for p in text.split(",")]):
        return several
    lo = hi = kind = ""
    ends: list[tuple[str, str, str]] = []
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
            ends.append(("", hi, kind))
    return ends if len(ends) > 1 and not lo else [(lo, hi, kind)]  # "<4.4.18, <5.2.9, <6.0.7"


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


def _glued(text: str) -> str:
    return re.sub(r"^v|[\s_.*-]", "", text.lower())


def unbuilt(version: str) -> str | None:
    """A version without the build or model behind it, as the product's form may show it (PAN-OS' "10.2.9-14" is a slip)."""
    m = _BUILD.match(version) or _BRACKET.match(version)
    return m[1] if m else None


def _empty(part: str, scheme: str, start: str, end: str, incl: bool, left: Counter) -> Iterator[Claim]:
    """A range without a version in it. Two texts that read as one version may be a slip of the reading (Fabric OS' "8.2.0 –
    < 8.2.0_cbn3" with the suffix lost); the same text twice (Git "2.45.3 ≤ v < 2.45.3") and an end before the beginning
    ("10.0.19043.0 – < 10.0.19041.3570") are one of the record, and counted."""
    lo, hi = parse(scheme, start), parse(scheme, end)
    if lo is None or hi is None or lo < hi or (incl and lo == hi):
        return
    if lo > hi:
        left["empty range: it ends before it begins"] += 1
    elif re.sub(r"(?i)^v|(?:\.0)+$", "", start) == re.sub(r"(?i)^v|(?:\.0)+$", "", end):
        left["empty range: the same version twice"] += 1
    else:
        yield Claim(part, "empty", f"{start} – {end}")


def _of_line(product: dict, start: str, end: str) -> str:
    """NetScaler's end is a build of the line the row begins with: "14.1 ≤ 73.32", "13.1-FIPS < 37.159"."""
    if "netscaler" in (product.get("normalize") or ()) and re.fullmatch(r"\d+\.\d+", end) and (m := re.fullmatch(r"(?i)(\d+\.\d+)(?:[-\s]*(fips|ndcpp))?", start)):
        return f"{m[1]}-{end}" + (f" {m[2].upper()}" if m[2] else "")
    return end


def _fixes(product: dict, blocks: object, part: str, left: Counter) -> Iterator[Claim]:
    """What the rows of a record name as fixed."""
    scheme = product.get("scheme") or "generic"
    for a, x in _rows(product, blocks):
        text = str(x.get("version") or "")
        if x.get("status") == "affected":
            for start, end, kind in _plain(x):
                if not end or "*" in end or "*" in start or end.lower() in OPEN:
                    continue
                end = _of_line(product, start, end)
                yield from _empty(part, scheme, start, end, kind == "le", left)
                suffixes = [c for c in x.get("changes") or [] if isinstance(c, dict) and _SUFFIX.match(str(c.get("at") or ""))]
                if kind == "lt" and not suffixes:
                    yield Claim(part, "fix-end", end)
                for c in suffixes:
                    yield Claim(part, "fix-change", f"{end}{c['at']}")
            for c in x.get("changes") or []:
                if isinstance(c, dict) and c.get("status") == "unaffected" and not _SUFFIX.match(str(c.get("at") or "")):
                    yield from (Claim(part, "fix-change", p.strip()) for p in str(c.get("at") or "").split(","))
        elif x.get("status") == "unaffected" and text.lower() not in OPEN and (not x.get("lessThan") or x["lessThan"] == "*"):
            yield from (Claim(part, "fix-row", s) for s, e, _ in _plain({"version": text}) if s and not e)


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


def _cna_claims(product: dict, blocks: object, left: Counter) -> Iterator[Claim]:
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
                end = _of_line(product, start, end)
                v, e = parse(scheme, start), parse(scheme, end) if end else None
                slip = v is not None and e is not None and v > e  # "4.27.1 ≤ 4.27.0": nobody knows what was meant
                if start.lower() not in OPEN and "+security" not in start and not slip and not (kind == "lt" and v is not None and e is not None and v == e):
                    yield Claim("cna", "start" if end or x.get("changes") else "single", start)  # (not of "75.0.1 < 75.0.1")
                if slip or not end or end == "*" or end.endswith(".*"):
                    continue
                if kind == "le" or any(isinstance(c, dict) and _SUFFIX.match(str(c.get("at") or "")) for c in x.get("changes") or []):
                    yield Claim("cna", "last", end)  # (Grafana "< 11.0.6", unaffected from "+security-01" on: 11.0.6 itself is affected)
                if (low := below(scheme, end, start)) is not None or (alone and start.lower() in OPEN and (low := line_below(scheme, end)) is not None):
                    yield Claim("cna", "below", low)
                elif (low := short_below(scheme, end, start, alone)) is not None:
                    yield Claim("cna", "below", low)
                elif start == end and (low := below(scheme, end) or (line_below(scheme, end) if alone and kind == "lt" else None)) is not None:
                    yield Claim("cna", "below", low)  # "9.1R18 ≤ 9.1R18": only where it ends
                else:
                    left["no version below the end known"] += 1
            for c in x.get("changes") or []:
                if isinstance(c, dict) and c.get("status") == "unaffected":
                    for _, at, _ in _first_fixes(scheme, [("", p.strip(), "lt") for p in str(c.get("at") or "").split(",")], "lt"):
                        if low := below(scheme, at, str(x.get("version") or "")):
                            if (last := _v(scheme, str(x.get("lessThanOrEqual") or ""))) is not None and _v(scheme, low) > last and not _v(scheme, low).startswith(last):
                                left["a version between the last affected one and the fix"] += 1  # Zabbix "≤ 6.2.8", fixed in 6.2.9rc2: rc1?
                            else:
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


def _nvd_claims(product: dict, configs: object, left: Counter) -> Iterator[Claim]:
    scheme = product.get("scheme") or "generic"
    matches = list(_cpes(product, configs))
    alone = sum(f[3] in ("*", "-", "") for f, _ in matches) == 1
    for f, m in matches:
        flavour = f" {f[7].upper()}" if f[7].lower() in ("fips", "ndcpp") else ""
        if f[3] not in ("*", "-", ""):
            for t in spelled(f[3], f[4]):
                yield Claim("nvd", "cpe", t + flavour)
            continue
        start = _bound(m, "versionStartIncluding")
        lo, hi = parse(scheme, start) if start else None, parse(scheme, _bound(m, "versionEndExcluding")) if m.get("versionEndExcluding") else None
        if end := _bound(m, "versionEndExcluding"):
            yield Claim("nvd", "fix-cpe", end + flavour)
        if lo is not None and hi is not None and lo >= hi:
            yield from _empty("nvd", scheme, start, end, False, left)  # "2.45.3 ≤ v < 2.45.3" (Git), "5.18 ≤ v < 5.17" (Linux)
            continue
        if start:
            yield Claim("nvd", "cpe-start", start + flavour)
        if last := _bound(m, "versionEndIncluding"):
            yield Claim("nvd", "cpe-last", last + flavour)
        if not (end := end or last):
            continue
        after = _bound(m, "versionStartExcluding")
        low = below(scheme, end, start) or short_below(scheme, end, start or after, alone)
        if low and not (after and (a := parse(scheme, after)) is not None and parse(scheme, low) <= a):
            yield Claim("nvd", "cpe-below", low + flavour)
        else:
            left["no version below the end known"] += 1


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


def affirmed_by_a_model(product: dict, blocks: object, v: V) -> bool:
    """Whether the entry of one model calls exactly this version affected – that another one is fixed there clears nothing."""
    names = _cna_names(product)
    for b in blocks if isinstance(blocks, list) else []:
        for a in (b.get("affectedData") or []) if isinstance(b, dict) else []:
            if isinstance(a, dict) and _names_product(product, names, a) and not siemens_line(str(a.get("vendor") or ""), str(a.get("product") or ""))[1]:
                one = [{"affectedData": [a]}]
                if affirmed(product, one, v) and not denied(product, one, v):
                    return True
    return False


def _first_releases(product: dict, data: dict) -> bool:
    """The CNA names single releases and no end, CISA a range that begins with one of them (ControlLogix CVE-2024-6207:
    "V28.011", "28.011 – < 33.017"): those are the first affected ones, and CISA's ranges count."""
    rows = [x for _, x in _rows(product, data.get("cna"))]
    if not rows or any(x.get("status") != "affected" or [(s, e) for s, e, _ in _plain(x)] != [(str(x.get("version") or "").strip(), "")] for x in rows):
        return False
    single = {str(x.get("version") or "").strip().lstrip("vV.") for x in rows} - OPEN
    return any(x.get("lessThan") and str(x.get("version") or "").replace(" ", "") in single for _, x in _rows(_adp_product(product), data.get("adp")))


def _unfixed(x: dict, scheme: str, v: V) -> bool:
    """No change inside the row makes the version unaffected."""
    for c in x.get("changes") or []:
        at = _v(scheme, str(c.get("at") or "")) if isinstance(c, dict) and c.get("status") == "unaffected" else None
        if at is not None and at <= v and at.key[:2] == v.key[:2]:
            return False
    return True


def affirmed(product: dict, blocks: object, v: V) -> bool:
    """Whether an entry of the record calls exactly this version affected: in a row, or by its word about every version its
    rows do not name ("affected"; Mozilla and JetBrains only name what is fixed)."""
    entries: dict[int, tuple[dict, list[dict]]] = {}
    for a, x in _rows(product, blocks):
        entries.setdefault(id(a), (a, []))[1].append(x)
    for a, rows in entries.values():
        if _in_rows(product, rows, v):
            return True
        fixed_only = all(x.get("status") == "unaffected" for x in rows) and a.get("defaultStatus") != "unaffected"
        if (a.get("defaultStatus") == "affected" or fixed_only) and not denied(product, [{"affectedData": [a]}], v):
            return True
    return False


def _in_rows(product: dict, rows: list[dict], v: V) -> bool:
    """Whether a row calls exactly this version affected – itself, or a range around it. Left out: the range whose end is
    this version with a build ("< 19.21 build 11" for 19.21), and, where another row ends the installed release line at or
    below the version, a range that does not begin in that line ("4.x ≤ 4.3.0" next to "4.0.x ≤ 4.0.3" for 4.0.4; "< 15.4"
    next to "< 14.7.5") – nor the wider one next to a hotfix of this very release (PAN-OS "10.1 < 10.1.11" next to "10.1 <
    10.1.10-h1", Grafana's "+security-02")."""
    scheme = product.get("scheme") or "generic"
    spans = [(x, s, _of_line(product, s, e), k) for x in rows if x.get("status") == "affected" for s, e, k in _plain(x)]
    over = patched = False
    for _, start, end, kind in spans:
        lo, hi = _v(scheme, start) if start.lower() not in OPEN else None, _v(scheme, end) if end else None
        patched = patched or (hi is not None and kind == "lt" and _HOTFIX.search(end) is not None and hi.key[:3] == v.key[:3] and hi <= v)
        if hi is not None and hi.depth > 2 and hi.key[:2] == v.key[:2] and (hi <= v if kind == "lt" else hi < v) and (lo is None or lo <= hi):
            over = True
    for x, start, end, kind in spans:
        opened = start.lower() in OPEN or start.lower().startswith("all ")  # "All Previous Versions < 7.2.63.3" (LoadMaster)
        lo = _v(scheme, start) if not opened else None
        if lo is None and not opened:
            # a release line the scheme does not read by itself: PAN-OS' 10.1, "7.0.x", the 10.0.0 of Windows
            if not end or (line := parse("generic", re.sub(r"(?i)(?:\.[x*])+$", "", start))) is None or parse("generic", v.text) is None or parse("generic", v.text) < line:
                continue
        if not end:
            if lo is not None and lo == v or (opened and start == "*"):
                return True
            continue
        if lo is not None and v < lo:
            continue
        line = _v(scheme, end[:-2]) if end.endswith(".*") else None
        hi = _v(scheme, end)
        if not (end == "*" or (line is not None and (v < line or v.startswith(line))) or (hi is not None and (v < hi or (kind == "le" and v == hi)))):
            continue
        if (low := unbuilt(end)) is not None and kind == "lt" and _v(scheme, low) == v:
            continue
        if over and (lo is None or re.fullmatch(r"v?\d+(?:\.[x*])?", start)) and (hi is None or hi.key[:2] != v.key[:2]):
            continue
        if patched and (hi is None or hi.key[:3] != v.key[:3] or hi < v):
            continue
        if _unfixed(x, scheme, v):
            return True
    return False


def affirmed_by_nvd(product: dict, configs: object, v: V) -> bool:
    scheme = product.get("scheme") or "generic"
    for f, m in _cpes(product, configs):
        if f[3] not in ("*", "-", ""):
            if any((k := _v(scheme, t)) is not None and k == v for t in spelled(f[3], f[4])[:1]):
                return True
            continue
        lo, after = _v(scheme, _bound(m, "versionStartIncluding")), _v(scheme, _bound(m, "versionStartExcluding"))
        hi, last = _v(scheme, _bound(m, "versionEndExcluding")), _v(scheme, _bound(m, "versionEndIncluding"))
        if (lo is not None and v < lo) or (after is not None and v <= after):
            continue
        if hi is None and last is None:
            if lo is not None or after is not None:
                return True  # "from 6.0.1 on" (OTRS Community Edition)
            continue
        if last is not None and v <= last:
            return True
        if hi is not None and v < hi and ((low := unbuilt(hi.text)) is None or _v(scheme, low) != v):
            return True
    return False


def _line_ended(product: dict, configs: object, v: V) -> bool:
    ends = (_v(product.get("scheme") or "generic", _bound(m, "versionEndExcluding")) for _, m in _cpes(product, configs))
    return any(e is not None and e <= v and e.key[:2] == v.key[:2] for e in ends)


def _cisa_in_line(product: dict, blocks: object, v: V) -> bool:
    """CISA's rows say something about the installed release line above the version, or name it itself."""
    scheme = product.get("scheme") or "generic"
    ends = [_v(scheme, end or start) for _, x in _rows(product, blocks) if x.get("status") == "affected" for start, end, _ in _plain(x)]
    return any(e is not None and e >= v and e.key[:2] == v.key[:2] for e in ends)


def claims(product: dict, data: dict, left: Counter | None = None) -> list[Claim]:
    """What the record calls affected and fixed, in the plainest reading. `left`: what it says and nobody is asked for."""
    left = Counter() if left is None else left
    out: dict[Claim, None] = {}
    rows: list[Claim] = [*_cna_claims(product, data.get("cna"), left), *_fixes(product, data.get("cna"), "cna", left)]
    if data.get("adp") and product.get("cpes"):
        cisa = _adp_product(product)
        rows += [Claim("adp", c.kind, c.version) for c in _cna_claims(cisa, data["adp"], left)]
        rows += _fixes(cisa, data["adp"], "adp", left)
    for c in rows:
        for t in spelled(c.version) if c.kind != "empty" else [c.version]:
            out[Claim(c.part, c.kind, t)] = None
        if c.kind in ("single", "start", "last") or c.fixed:
            if product.get("scheme") != "panos" and (low := unbuilt(c.version)) is not None and (c.fixed or c.kind == "single"):
                out[Claim(c.part, c.kind, low)] = None
    for c in _nvd_claims(product, data.get("configs"), left):
        out[c] = None
        if c.kind not in ("cpe", "empty"):
            for t in spelled(c.version):
                out[Claim(c.part, c.kind, t)] = None
            if c.fixed and (low := unbuilt(c.version)) is not None:
                out[Claim(c.part, c.kind, low)] = None
    return list(out)


def _each_product(blocks: object) -> list[dict]:
    """CISA's rows, once per product: one row stands for several, which only its CPEs name (ControlLogix CVE-2024-6077)."""
    out = []
    for a in (a for b in blocks if isinstance(b, dict) for a in b.get("affectedData") or []) if isinstance(blocks, list) else ():
        if isinstance(a, dict):
            named = {(str(a.get("vendor") or ""), str(a.get("product") or "")): a}
            for f in (cpe_fields(str(c)) for c in a.get("cpes") or [] if str(c).startswith("cpe:2.3:")):
                if len(f) > 2:
                    named.setdefault((f[1], f[2]), {**a, "vendor": f[1].replace("_", " "), "product": f[2].replace("_", " ")})
            out += named.values()
    return [{"affectedData": out}] if out else []


def example_of(product: dict) -> str | None:
    """The catalogue's example of a version as it would be stored; None: none, or a service."""
    if (product.get("scheme") or "generic") in ("cloud", "distro") or not product.get("example"):
        return None
    got = version_input.check(product, str(product["example"]))
    return got.value if got.ok else None


def _numbers(product: dict, data: dict) -> tuple[set[int], set[int]]:
    """The first numbers of what a record names for the product: in the CNA's rows (also "ColdFusion 2025", their name), in
    the NVD's CPEs."""
    rows, texts = set(), set()
    for a, x in _rows(product, data.get("cna")):
        rows |= {str(x.get(k) or "") for k in ("version", "lessThan", "lessThanOrEqual")} | {str(c.get("at") or "") for c in x.get("changes") or [] if isinstance(c, dict)}
        texts |= set(re.findall(r"(?<![\w.])\d+", str(a.get("product") or "")))
    cpes = {t for parts, m in _cpes(product, data.get("configs")) for t in (parts[3], *(_bound(m, k) for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")))}
    return tuple({int(n) for t in ts - OPEN for n in re.findall(r"(?<!\d)(?<!\d\.)\d+", t)} for ts in (rows | texts, cpes))  # type: ignore[return-value]


def off_scale(product: dict, named: set[int], major: int) -> bool:
    """Every number the rows name for the product is far from the version, and the product's release lines know none like
    them. (The matching has a rule of its own for that, _on_scale – this one is as simple as possible.)"""
    from app import vendor_catalog

    had = {int(m[1]) for r in vendor_catalog.product_releases(product) if (m := re.match(r"(?i)[vr]?(\d+)", str(r.get("name") or "")))}
    before, years = int(product.get("numbers_before") or 0), range(1990, 2100)
    if not named or named & had or (before and any((n <= before) != (major <= before) for n in named)):
        return False
    if major in years:
        return not any(n in years for n in named)
    if not (named := {n for n in named if n not in years}):  # (but "2019 (14.0)")
        return major < 1000
    if any(h not in years and h <= 2 * max(named) + 5 for h in had) and max(named) > 0:
        return False  # Firefox ESR 60, where the lines known begin with 78
    return major > 1 if not max(named) else major > 2 * max(named) + 5 or min(named) > 4 * major + 5


def judge_example(product: dict, cve: str, data: dict, example: str) -> tuple[list[int], list[Miss]]:
    """([the record judges the example version, it clears it, it names such a number], the miss of kind "scale")."""
    got = evaluate(product, "nvd", data, example)
    alone = evaluate(product, "cvelist", {**data, "configs": [], "adp": []}, example) if data.get("cna") else None
    if (m := re.search(r"\d+", example)) is None or got is None:
        return [0, 0, 0], []
    rows, cpes = _numbers(product, data)
    wrong = []
    if (product.get("scheme") or "generic") == "generic" and alone is not None and alone.status == "not_affected" and alone.reason in _BY_NUMBERS and off_scale(product, rows, int(m[0])):
        wrong = [Miss(cve, product["key"], "cna", "scale", example, f"{alone.status}/{alone.reason}")]
    major = int(m[0])
    alike = any(n == major or (n and n / 2 - 3 <= major <= 2 * n + 5) for n in rows | cpes)
    return [1, int(got.status == "not_affected"), int(alike)], wrong


_BY_NUMBERS = frozenset({"out_of_range", "newer_than_listed", "newer_line", "fixed"})


def check(product: dict, cve: str, data: dict, left: Counter | None = None) -> tuple[int, list[Miss]]:
    """(verdicts asked for, those that are wrong) of one record and product. `left` counts what was not asked, per cause."""
    scheme = product.get("scheme") or "generic"
    left = Counter() if left is None else left
    if scheme in ("cloud", "distro"):
        left[f"record and product: {'a service, no version' if scheme == 'cloud' else 'a distribution, its packages decide'}"] += 1
        return 0, []
    data = catalog_corrections.of(product, cve) or data  # the vendor's page instead of its record
    data = _read_once(product, data)
    halves = {
        "cna": ("cvelist", {**data, "configs": [], "adp": []}),
        "nvd": ("nvd", {**data, "cna": [], "adp": []}),
        "adp": ("cvelist", {**data, "configs": [], "cna": []}),
        "both": ("nvd", data),
    }
    cisa = _adp_product(product) if data.get("adp") else product
    data = {**data, "adp": _each_product(data.get("adp"))}  # (what is asked keeps the rows as they are)
    asked, out = 0, []
    seen: dict[tuple[str, str], tuple[str, str | None]] = {}

    def ask(part: str, version: str) -> tuple[str, str | None]:
        nonlocal asked
        if (part, version) not in seen:
            asked += 1
            source, d = halves[part]
            q = evaluate(product, source, d, version)
            seen[part, version] = ("none", None) if q is None else (f"{q.status}/{q.reason}", q.fixed if q.status == "affected" else None)
        return seen[part, version]

    said = claims(product, data, left)
    if not said:
        left["record and product: names no version"] += 1
    step = -(-len(said) // MAX_CLAIMS) or 1
    left["more versions than are asked for of one record"] += len(said) - len(said[::step])
    refused: dict[str, str] = {}
    taken: set[str] = set()
    first = bool(data.get("adp") and product.get("cpes")) and _first_releases(product, data)
    by_model: set[str] = set()
    for c in said[::step]:
        if c.kind == "empty":
            out.append(Miss(cve, product["key"], c.part, c.kind, c.version, "unread"))
            continue
        got = version_input.check(product, c.version)
        if not got.ok or (v := _v(scheme, got.value)) is None:
            refused.setdefault(_glued(c.version), got.reason or "not comparable")
            continue
        taken.add(_glued(c.version))
        if product.get("models") and got.value not in by_model:
            by_model.add(got.value)
            says = {
                "cna": affirmed_by_a_model(product, data.get("cna"), v),
                "adp": bool(product.get("cpes")) and affirmed_by_a_model(cisa, data.get("adp"), v),
                "nvd": affirmed_by_nvd(product, data.get("configs"), v),
            }
            several = sum(bool(data.get(k)) for k in ("cna", "configs", "adp")) > 1
            for part in [p for p, yes in says.items() if yes] + (["both"] if several and any(says.values()) else []):
                if (verdict := ask(part, got.value)[0]).startswith("not_affected"):
                    out.append(Miss(cve, product["key"], part, "model", c.version, verdict))
        for part in (c.part, "both"):
            if part == "both" and sum(bool(data.get(k)) for k in ("cna", "configs", "adp")) < 2:
                continue
            if part == "both" and c.kind == "line" and _line_ended(product, data.get("configs"), v):
                continue  # "17.0.x" of the CNA, and the NVD names the fix of that line
            if part == "both" and c.part == "adp" and not (first and not c.fixed) and (ask("cna", got.value)[0] != "none" or (c.fixed and ask("nvd", got.value)[0].startswith("affected"))):
                left["CISA's rows where the CNA's decide, or the NVD calls it affected"] += 1
                continue
            if part == "both" and c.part == "adp" and not c.fixed and _line_ended(product, data.get("configs"), v) and not _cisa_in_line(cisa, data.get("adp"), v):
                left["CISA's wider rows where the NVD names the fix of the installed line"] += 1
                continue
            verdict, _ = ask(part, got.value)
            if part == "nvd" and verdict == "none" and data.get("cna"):
                continue  # its CPE names another edition of the product – whether the CVE is lost, both together tell
            if c.fixed:
                wrong = verdict.startswith("affected") and not any(
                    (
                        part in ("cna", "both") and affirmed(product, data.get("cna"), v),
                        part in ("adp", "both") and affirmed(cisa, data.get("adp"), v),
                        part in ("nvd", "both") and affirmed_by_nvd(product, data.get("configs"), v),
                    )
                )
            else:
                wrong = (verdict == "none" or verdict.startswith("not_affected")) and not (
                    c.part in ("cna", "adp") and c.kind != "series" and (denied(product, data.get("cna"), v) or (c.part == "adp" and denied(cisa, data.get("adp"), v)))
                )
            if wrong:
                out.append(Miss(cve, product["key"], part, c.kind, c.version, verdict))
    for text, reason in refused.items():
        if text not in taken:  # (in no spelling)
            left[f"refused by the version form: {reason}"] += 1
    for (part, version), (_, fix) in list(seen.items()):
        if fix and ask(part, as_installed(fix, version))[0].startswith("affected"):
            out.append(Miss(cve, product["key"], part, "fix-shown", fix, f"recommended for {version}, and affected itself"))
    return asked, list(dict.fromkeys(out))


# ---------------------------------------------------------------- all records

Links = dict[str, tuple[tuple[str, ...], tuple[str, ...]]]  # CVE → the products: by the whole record, by the CNA's and CISA's rows alone
SHARD_BYTES = 6_000_000  # of a packed year file: how much one job takes


@dataclass
class Run:
    links: Links = field(default_factory=dict)
    asked: int = 0
    examples: dict[str, list[int]] = field(default_factory=dict)  # product → the records that judge its example version, those that clear it, those that name a number like it
    misses: list[Miss] = field(default_factory=list)
    left: dict[str, list[int]] = field(default_factory=dict)  # why something was not asked → records and products, versions

    def add_left(self, more: dict[str, list[int]]) -> None:
        for cause, (pairs, versions) in more.items():
            mine = self.left.setdefault(cause, [0, 0])
            mine[0] += pairs
            mine[1] += versions

    def add_examples(self, more: dict[str, list[int]]) -> None:
        for key, counts in more.items():
            self.examples[key] = [a + b for a, b in zip(self.examples.get(key, (0, 0, 0)), counts, strict=True)]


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
    examples = {p["key"]: e for p in vendor_catalog.load()["products"] if (e := example_of(p))}
    for a, whole, rows in linked(file, shard, shards):
        if whole or rows:
            out.links[a["ident"]] = (whole, rows)
        for key in whole:
            if only is None or key in only:
                left: Counter = Counter()
                n, misses = check(vendor_catalog.product(key), a["ident"], a["data"], left)
                out.asked += n
                out.misses += misses
                if e := examples.get(key):
                    counts, wrong = judge_example(vendor_catalog.product(key), a["ident"], a["data"], e)
                    out.misses += wrong
                    out.add_examples({key: counts})
                out.add_left({cause: [1, k] for cause, k in left.items() if k})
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
            out.add_left(r.left)
            out.add_examples(r.examples)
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
