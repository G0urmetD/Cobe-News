"""Is this installed version affected? One verdict per advisory, product and version – pure functions, no I/O (the
product's version rules and release lines come from the catalogue in memory, app/version_input.py).

Verdicts:
- ``affected``      the version is in an affected range or listed as affected
- ``possible``      "möglicherweise betroffen – Version nicht eindeutig": the data does not decide (a version string we
                    cannot compare, a range less precise than the version, a release line the advisory does not name …)
- ``not_affected``  only when the data decides it: the version is at or above the fix, its line is listed as not
                    affected, or it is newer than every version the advisory names for its line
- ``service``       a cloud service of the vendor (no version on the customer side) is named – the vendor fixes it
- ``unversioned``   the product is followed without a version: the advisory concerns the product
- ``stale``         set by vendor.findings, not here: "unklare Altdaten" – a "possible" whose data is unclear and that
                    was published long before the installed release line existed (not counted, not notified)

A product of the ``build`` scheme (Zoho ManageEngine: "14.6 Build 14600") is compared by its build; a fix is shown as a
build ("14.9 Build 14920": another source's build bound or the vendor's "versions below 14920" in the description),
never as NVD's version line ("< 14.9").

Sources: Palo Alto's advisory JSON (per product line "< 11.2.4-h22, < 11.2.7-h21, …" and an explicit list of affected
versions), Fortinet's CSAF ("FortiOS >=7.6.1|<=7.6.6", "FortiOS 7.4 all versions"), the NVD's CVE records (CPE
configurations with version ranges, and the CNA's affected data – Microsoft writes build ranges there), Veeam's
security KB articles (per CVE "13.1.1.18 and all earlier version 13.1 builds", fixed in "13.1.2 (build 13.1.2.57)"),
CSAF 2.0 documents (BSI, Siemens, Cisco …: ranges per product), the CVE records of cvelistV5 (the CNA's affected data,
else CISA's ADP enrichment with CPE names) and OSV records (ECOSYSTEM/SEMVER ranges of the product's packages).
"""

import functools
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import date, timedelta

from app import version_input
from app.vendor_versions import BUILD_DEPTH, VEEAM_BUILD_DEPTH, V, agesa_series, from_cpe, ios_classic, parse, windows_cpe

# The only reasons that may say "not affected" – each one a statement of the data, never a gap in it. Anything else is
# "possibly" (Verdict makes sure of it): a new rule has to name its reason here first.
NOT_AFFECTED = frozenset({
    "fixed",              # at or above the fix of its line / of the range
    "out_of_range",       # the data delimits the affected versions and calls the others unaffected
    "line_none",          # the data names the version or its line as not affected
    "newer_line",         # its line is newer than every line the data names (and the list is complete)
    "newer_than_listed",  # newer than every version the data names (and the list is complete)
    "edition_not_named",  # the record is about other editions of the product
    "panorama_only",      # Palo Alto: the advisory concerns Panorama, not the firewall
})  # fmt: skip
ORDER = {"affected": 5, "possible": 4, "service": 3, "unversioned": 2, "stale": 1, "not_affected": 0}


@dataclass
class Verdict:
    status: str
    reason: str
    fixed: str | None = None
    detail: dict = field(default_factory=dict)
    note: frozenset[str] = field(default=frozenset(), compare=False, repr=False)  # for combining the sources only (_nvd_verdict)
    fixes: tuple[str, ...] = field(default=(), compare=False, repr=False)  # a product with models: the fix of each (_model_fix)

    def __post_init__(self) -> None:
        if self.status == "not_affected" and self.reason not in NOT_AFFECTED:
            self.status = "possible"  # when in doubt "possibly" – never an unexplained "not affected"


def worst(a: Verdict | None, b: Verdict | None) -> Verdict | None:
    if a is None:
        return b
    if b is None:
        return a
    return a if ORDER[a.status] >= ORDER[b.status] else b


# Where a verdict comes from – Verdict.detail["by"]; the drawer says "laut Hersteller" only for the vendor's own word:
#   vendor  the vendor's advisory (Palo Alto, Fortinet, Veeam), a CSAF provider's own document, the CNA's affected
#           rows of a CVE record whose CNA is the product's vendor (cna_by; rows of a record that does not say who
#           wrote it – stored before 0.1.52 – count as the vendor's, as they did)
#   cna     the affected rows of a CVE record whose CNA is not the product's vendor (GitHub's advisory database, VulDB,
#           MITRE, HackerOne …: detail["cna"] names it) – a third party: never the vendor's weight against the NVD
#   nvd     the NVD's own analysis (CPE configurations)
#   adp     CISA's ADP enrichment of a CVE record
#   bsi     a CSAF document of the BSI (CERT-Bund) – a third party that sums up the vendors' data
#   csaf    a CSAF document of another publisher that is not a provider of csaf.yaml
#   osv     an OSV record (the ecosystem's advisory database)
BY_VENDOR = "vendor"
BY_CNA = "cna"
THIRD_PARTY = frozenset({"bsi", "csaf"})


def _from(v: Verdict | None, by: str | None, cna: str = "") -> Verdict | None:
    """The verdict with its origin – one that already has one keeps it (a combination takes the deciding side's).
    `cna`: the name of a CNA that is not the vendor (by "cna")."""
    if v is not None and by and "by" not in v.detail:
        v.detail = {**v.detail, "by": by, **({"cna": cna} if cna and by == BY_CNA else {})}
    return v


def _like(base: Verdict | None, status: str, reason: str, fixed: str | None = None) -> Verdict:
    """A verdict derived from another one (a version we cannot compare, a short version …): the same origin."""
    d = base.detail if base is not None else {}
    return Verdict(status, reason, fixed, {k: d[k] for k in ("by", "cna") if d.get(k)})


# ---------------------------------------------------------------- who wrote a CVE record: its CNA (catalog/cnas.yaml)


_CNA_SLD = frozenset({"co", "or", "com", "ac", "gov", "org", "net", "ne", "go"})


def _compact(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def _cna_token(ident: str) -> str:
    """The name in a CNA's identifier: a short name compacted ("palo_alto" → paloalto), the domain of an address
    without its top level ("psirt@paloaltonetworks.com" → paloaltonetworks, "security@qnapsecurity.com.tw" →
    qnapsecurity); "" for a UUID (the NVD names many CNAs only so)."""
    if "@" in ident and not ident.startswith("@"):
        labels = ident.rsplit("@", 1)[1].lower().split(".")[:-1]
        if len(labels) > 1 and labels[-1] in _CNA_SLD:
            labels = labels[:-1]
        return _compact(labels[-1]) if labels else ""
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", ident.lower()):
        return ""
    return _compact(ident)


# words that never decide alone which vendor a CNA is (cert.at is not cert-manager, an unknown "micro" no Micro Focus)
_CNA_STOP = frozenset(
    {"cert", "csirt", "psirt", "sirt", "cna", "cve", "sec", "security", "secure", "cyber", "micro", "open", "cloud", "soft", "software",
     "data", "net", "network", "networks", "tech", "technology", "technologies", "systems", "system", "info", "web", "smart", "digital",
     "global", "group", "labs", "lab", "solutions", "services", "project", "foundation", "inc", "corp", "the", "apps", "dev", "code", "linux"}
)  # fmt: skip
# what may follow the CNA's name in the vendor's name ("Palo Alto Networks" for palo_alto, "Juniper Networks" for
# juniper) – the legal form and the like, never a word of its own ("Phoenix Contact" is not Phoenix Technologies)
_VENDOR_TAIL = frozenset(
    {"networks", "network", "inc", "corp", "corporation", "co", "company", "ltd", "limited", "llc", "gmbh", "ag", "se", "sa", "plc", "bv",
     "systems", "software", "technologies", "technology", "security", "group", "labs", "international", "holdings", "project",
     "foundation", "communications", "enterprises", "enterprise", "solutions", "io", "team", "community", "org", "app", "and"}
)  # fmt: skip
# what may follow the vendor's name in a CNA's name (GitHub_M, GitHub_P, qnapsecurity.com.tw)
_CNA_TAIL = frozenset({"m", "p", "security", "sec", "psirt", "sirt", "cert", "cna", "cve"})


def _token_is(tok: str, vendor: str) -> bool:
    """A CNA's name is the vendor's: the same – or the vendor's name in whole words followed only by a legal form or the
    like (paloalto – Palo Alto Networks, juniper – Juniper Networks), or the vendor's name followed by a CNA suffix
    (githubm – GitHub, qnapsecurity – QNAP). The shorter one has 4 letters at least and is no generic word (_CNA_STOP):
    not git – GitHub, cert – cert-manager, phoenix – Phoenix Contact."""
    c = _compact(vendor)
    if not tok or not c:
        return False
    if tok == c:
        return True
    if len(tok) < len(c):
        if len(tok) < 4 or tok in _CNA_STOP or not c.startswith(tok):
            return False
        # on a word boundary of the vendor's name ("paloalto" – Palo Alto Networks; "cert" is no word of "certmanager"
        # written as one) – or a name written as one word ending in a legal form (CPE: arubanetworks, extremenetworks)
        words = [w for w in (_compact(x) for x in re.split(r"[^A-Za-z0-9]+", vendor)) if w]
        head = ""
        for i, w in enumerate(words):
            head += w
            if head == tok:
                return all(x in _VENDOR_TAIL for x in words[i + 1 :])
            if len(head) > len(tok):
                break
        return _tail_only(c[len(tok) :], _VENDOR_TAIL)
    return len(c) >= 4 and c not in _CNA_STOP and tok.startswith(c) and _tail_only(tok[len(c) :], _CNA_TAIL | _VENDOR_TAIL)


@functools.lru_cache(maxsize=4096)
def _tail_only(rest: str, tails: frozenset) -> bool:
    """`rest` is nothing but words of `tails`, written together ("networks", "softwarefoundation")."""
    return not rest or any(rest.startswith(w) and _tail_only(rest[len(w) :], tails) for w in tails)


@functools.cache
def _cna_table() -> tuple[dict[str, dict], dict[str, dict]]:
    """cnas.yaml as lookups: identifier → CNA, and domain → CNA for its "*@<domain>" entries."""
    from app import vendor_catalog

    ids: dict[str, dict] = {}
    domains: dict[str, dict] = {}
    for c in vendor_catalog.CNAS:
        for x in c.get("ids") or []:
            x = str(x).lower()
            if x.startswith("*@"):
                domains[x[2:]] = c
            else:
                ids[x] = c
    return ids, domains


@functools.lru_cache(maxsize=4096)
def _cna_origin(ident: str, vendor: str, cna_vendors: tuple, cpes: tuple) -> tuple[bool, str]:
    """(whether the CNA is the product's vendor, its shown name) – the vendor by the names it goes by: the catalogue's
    vendor ("Splunk (Cisco)": also Splunk and Cisco), the vendors of the product's CNA names and of its CPEs (NetScaler,
    vendor "Cloud Software Group": citrix)."""
    vendors = [n for n in _vendor_names(vendor) if n] + [str(a) for a in cna_vendors if a]
    vendors += [f[1].replace("_", " ") for c in cpes if len(f := cpe_fields(str(c))) == 3]
    low = ident.lower()
    ids, domains = _cna_table()
    c = ids.get(low) or (domains.get(low.rsplit("@", 1)[1]) if "@" in low and not low.startswith("@") else None)
    if c is not None:
        mine = {str(v).lower() for v in c.get("vendors") or []}
        return any(v.lower() in mine for v in vendors), str(c.get("name") or "")
    tok = _cna_token(ident)
    name = ident.rsplit("@", 1)[1] if "@" in ident and not ident.startswith("@") else ("" if not tok else ident)
    return any(_token_is(tok, v) for v in vendors), name


def cna_by(product: dict, data: dict) -> tuple[str, str]:
    """Who speaks in the CNA's affected rows of a CVE record (data["assigner"]: cvelistV5's assignerShortName, the
    NVD's sourceIdentifier): ("vendor", "") when its CNA is the product's vendor, ("cna", name) when it is someone else
    – GitHub's advisory database, VulDB, MITRE, an unknown CNA (the safe side: a third party). A record that does not
    say (stored before 0.1.52, until its next fetch): the vendor's, as before."""
    ident = data.get("assigner")
    if not isinstance(ident, str) or not ident.strip():
        return BY_VENDOR, ""
    mine, name = _cna_origin(ident.strip(), str(product.get("vendor") or ""), tuple(a for a, _ in product.get("cna") or []), tuple(product.get("cpes") or ()))
    return (BY_VENDOR, "") if mine else (BY_CNA, name)


# ---------------------------------------------------------------- helpers


_NON_WORD = re.compile(r"[^a-z0-9.]+")


@functools.lru_cache(maxsize=8192)
def _norm(s: str) -> tuple[str, ...]:
    """The words of a name, lower case ("&" is "and") – cached: the same few hundred product and vendor names are
    compared for every record of a product (a third of the evaluation's time before)."""
    return tuple(_NON_WORD.sub(" ", (s or "").lower().replace("&", " and ")).split())


def name_words(s: str) -> list[str]:
    """The words name_matches compares (vendor.relink preselects by them)."""
    return list(_norm(s))


_SHORT_FORM = re.compile(r"\s*\(([A-Z][A-Z0-9]{1,7})\)")


@functools.lru_cache(maxsize=8192)
def _without_short_form(name: str) -> str:
    """A name without its own abbreviation: "ClearPass Policy Manager (CPPM)", "Zimbra Collaboration Suite (ZCS)",
    "SEPPmail Secure Email Gateway (SEG)" – only where the letters in brackets are the capitals and initials of the words
    right before them ("Control Win (SL)", "Endpoint Security (HX)" say something else)."""
    if (m := _SHORT_FORM.search(name)) is None:
        return name
    initials = "".join(c for w in re.findall(r"[^\W_]+", name[: m.start()]) for i, c in enumerate(w) if i == 0 or c.isupper())
    return name[: m.start()] + name[m.end() :] if initials.upper().endswith(m[1]) else name


def name_matches(name: str, wanted: str, vendor: str = "") -> bool:
    """A product name in an advisory or CNA record is the wanted one: the same words, maybe after the vendor's name and
    followed by a version or edition number ("Microsoft Exchange Server 2019 Cumulative Update 14" is "Exchange Server";
    "phpMyAdmin" is not "PHP"), its own abbreviation or the word that it runs on the customer's side ("Neurons for ITSM
    (On-Premise)"). "*" is no name: only cna_named knows it, together with the vendor."""
    got, want = _norm(name), _norm(wanted)
    if not want:
        return False
    if "(" in name and (plain := _without_short_form(name)) != name and name_matches(plain, wanted, vendor):
        return True  # (or as it stands: "Cisco Adaptive Security Appliance (ASA) Software" is the catalogue's name)
    for v in _norm(vendor):
        if got[:1] == (v,) and want[:1] != (v,):
            got = got[1:]
    if got[: len(want)] != want:
        return False
    rest = got[len(want) :]
    if rest[:1] == ("version",):  # "Windows 11 Version 24H2"
        rest = rest[1:]
    if rest[:1] == ("on",) and rest[1:2] in (("prem",), ("premise",), ("premises",)):
        rest = rest[2:]
    return not rest or bool(re.match(r"^(?:lts|cu|sp)?\d", rest[0])) or rest[0] in ("cumulative", "update", "for", "sp", "cu", "lts", "x64", "server", "(chromium-based)", "chromium", "series")


_SAP_PART = re.compile(r"^((?!SAP NetWeaver\s*\()[^()]*[^()\s])\s*\([^()]*\)?$")


_SIEMENS_LINE = re.compile(r"^(.+?)\s+V(\d+(?:\.\d+)*)(?:\.X)?(?:\s*\(6[A-Z]{2}\d[^()]*\))?$")


def siemens_line(vendor: str, name: str) -> tuple[str, str]:
    """Siemens writes the release line into the product's name, a row and an entry for each: "SIMATIC WinCC V8.0",
    "Totally Integrated Automation Portal (TIA Portal) V19", "RUGGEDCOM RS900 (32M) V5.X" – the name and the line."""
    m = _SIEMENS_LINE.match(name) if vendor == "Siemens" else None
    return (m[1], m[2]) if m else (name, "")


# "ColdFusion 2025", "IGEL OS 11", "PowerShell 7.6": the release line at the end of the name
_NAME_LINE = re.compile(r"(?i)^(.*\S)\s+v?(\d{1,4}(?:\.\d{1,2})?)(?:\.x)?(?:\s+lts)?$")
_FROM_ONE = re.compile(r"^1(?:\.0){1,3}$")  # Microsoft's "1.0.0", "1.0.0.0": from the first version on, whatever it is


def named_line(product: dict, a: dict, versions: list[dict]) -> tuple[str, str, list[dict]] | None:
    """The release line any vendor writes into the product's name, a row for each – (the name without it, the line, its
    rows as versions of it). Only where the numbers of the rows confirm it: they are of that line ("IGEL OS 11": 11.0.0
    < 11.11.150), or count within it – updates and builds ("ColdFusion 2025" 0 ≤ 14 is 2025.0.14, "Cyber Protect 16"
    < 39938, "Azure DevOps Server 2025" < Patch 9). "iDRAC 9" (5.10.10.00) and "PowerStore 1500" name a model."""
    if (product.get("scheme") or "generic") != "generic" or a.get("vendor") in ("Siemens", "SAP_SE") or not (m := _NAME_LINE.match(str(a.get("product") or ""))):
        return None
    at, sure, out = V(tuple(int(p) for p in m[2].split(".")), m[2]), False, []
    for x in versions:
        y = dict(x)
        for k in ("version", "lessThan", "lessThanOrEqual"):
            t = str(x.get(k) or "").strip()
            if t in _OPEN or (k == "version" and _FROM_ONE.match(t) and at.key[0] != 1):
                continue
            if re.fullmatch(r"\d{1,6}", t) and int(t) != at.key[0]:
                y |= {k: f"{m[2]}.{t}" if at.depth > 1 else f"{m[2]}.0.{t}", "counted": True}
            elif _PATCH_END.match(t):
                y[k] = f"{m[2]} {t}"
            elif (n := bound_v("generic", t)) is None or not n.startswith(at):
                return None
            sure = True
        start = str(x.get("version") or "").strip()
        if start in _OPEN or (_FROM_ONE.match(start) and at.key[0] != 1):
            y |= {"version": f"{m[2]}.0.0-alpha0", "from_first": True}
            if _row_end(x) in ("", "*"):
                y |= {"lessThan": None, "lessThanOrEqual": f"{m[2]}.*", "worded": True, "lines": True}
        out.append(y)
    return (m[1].lower(), m[2], out) if sure else None


def cna_named(vendor: str, prod: str, wv: str, want: str) -> bool:
    """The product name of a CNA row is the one of the catalogue's pair. "*" there: every product of exactly that vendor –
    Go names each package of its standard library as a product ("Go standard library / net/http"). SAP writes the part
    in brackets behind the product: "SAP NetWeaver AS Java (Web Services)" – but "SAP NetWeaver (…)" alone may be either
    stack, that the catalogue lists. "org.eclipse.jetty*", "PFC200*": every name of that vendor that begins so."""
    if want.endswith("*"):
        return bool(_norm(wv)) and _norm(vendor) == _norm(wv) and prod.lower().startswith(want[:-1].lower())
    prod = siemens_line(vendor, prod)[0]
    if vendor == "SAP_SE" and (m := _SAP_PART.match(prod)) and name_matches(m[1], want, vendor):
        return True
    return name_matches(prod, want, vendor)


def _line_of(v: V, n: int = 2) -> tuple[int, ...]:
    return v.key[:n]


VTEXT_MAX = 1000  # a version expression of an advisory is short – a longer one is cut (the regexes below are quadratic on it)


def _vkey_text(text: str) -> str:
    return re.sub(r"\s*\([^)]*\)\s*", " ", text[:VTEXT_MAX].replace("*", "")).strip()


_ALT = re.compile(r"^(.*?\S)\s*\(([^()]*)\)\s*$")
# a knowledge-base article or a commit where a version should be – the generic rule skips the word and read the number
# as a version (KB88287 = 88287: every VMware Cloud Foundation release "affected, Fix KB88287")
_REFERENCE = re.compile(r"(?i)^(?:kb\s*-?\s*\d{4,}|commit\b)")
_PLAIN = re.compile(r"^v?\d+(?:\.\d+)+$")
_OWN_BRACKET = re.compile(r"(?i)^v?\d+\.\d+(?:\(\d|\s?\([a-z]{3,5}\.\d+\)\w*$)")  # a part of the version: Cisco's 11.5(1), Zyxel's 2.70(AAHH.3)
_ZYXEL = re.compile(r"(?i)^v?\d+\.\d+\s?\([a-z]{3,5}\.\d+\)\w*$")  # "V2.70(AAHH.3)": the model and its patch


def bound_v(scheme: str, text) -> V | None:
    """A version bound as advisories write it: "21.0 MR1 (21.0.1)" – two ways of saying one version, the plain one in
    brackets counts (read as a whole it was 21.0.1.21.0.1); "7.2.5 (build 208)" or "6.2.8-h2 (6.2.8-c243)" – the
    version in front counts. Else the scheme, then the generic rule."""
    if not isinstance(text, str):
        return None
    t = re.sub(r"(?i)^version\s+(?=v?\d)", "", text.strip())
    if scheme != "generic" and (own := parse(scheme, t)) is not None:
        return own  # NX-OS "10.3(2)", WAGO "03.00.39(12)": the bracket is part of the version
    if scheme == "fw_index":
        return _fw_bound(t)
    if _ZYXEL.match(t):
        return parse("generic", t)
    if _REFERENCE.match(t):
        return None  # "KB88287" (CISA's ADP for VCF), "commit 8670835" (BSI for FFmpeg): a document or a commit, no version
    if m := _ALT.match(t):
        outer, inner = m.group(1), m.group(2).strip()
        iv = (parse(scheme, inner) or parse("generic", inner)) if _PLAIN.match(inner) else None
        ov = parse(scheme, outer) or parse("generic", outer)
        if iv is not None and (ov is None or ov.key[:1] == iv.key[:1] or re.fullmatch(r"(?:19|20)\d{2}", outer)):
            return iv  # also "2019 (14.0)": the product's year, its version in brackets (Trend Micro Apex One)
        if ov is not None:
            return ov
    return parse(scheme, t) or parse("generic", t)


_FW_NAMED = re.compile(r"(?i)(?:^|\()FW\s?(\d{1,2})(?:\s+(?:patch|sp)\s+(\d+))?\)?$")


def _fw_bound(t: str) -> V | None:
    """A bound of a product counted by its firmware index, as WAGO writes it besides "FW27": "4.5.10 (FW27)", "FW22 Patch
    1". The version alone ("≤ 4.5.10", CVE-2024-1490) is not comparable – read as a number, FW27 was above it."""
    if m := _FW_NAMED.search(t):
        return V((int(m[1]), *((int(m[2]),) if m[2] else ())), t)
    return V((0,), t) if re.fullmatch(r"[01](?:\.0)+", t) else None  # "0.0.0", "1.0.0": from the first one on


_DATE = re.compile(r"^(?:19|20)\d{2}-(?:0[1-9]|1[0-2])(?:-(?:0[1-9]|[12]\d|3[01]))?$")  # 2022-03-17, Kaspersky's 2021-06
DATE_FROM = 1900  # a version whose first part is a year or more is itself written as a date (2024.3.1, 20250108)


_DATE_BUILD = re.compile(r"^(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?:\.\d{1,4})?$")
DATE_BUILD_FROM = 10000  # a version whose first part has five digits or more may itself be such a build


def _pick_fix(v: V, fixes: list[V]) -> V | None:
    """The fix to go to: above the installed version, of its line (14.7.5 for 14.7.4, not 15.4), else of its major
    version, else the lowest one – and none that is a pre-release itself."""
    above = [f for f in fixes if f > v and not _is_pre(f.text)]
    for n in (3, 2, 1):
        if same := [f for f in above if f.key[:n] == v.key[:n] and v.depth > n]:
            return min(same)
    return min(above, default=None)


def other_scale(text: str, v: V | None, scheme: str = "generic") -> bool:
    """A bound on a date scale against a version that is not: a date ("through 2022-03-17": 3CX CVE-2021-45491 – read
    as a version 2022.3.17, above every release 20.x) or a build named by its date (Azure DevOps Server "< 20230601.3"
    for an installed 2022.2 Patch 12 – read as a version 20230601, above every release). Not comparable."""
    if v is None or not v.key:
        return False
    t = text.strip()
    if (v.key[0] < DATE_FROM and bool(_DATE.match(t))) or (v.key[0] < DATE_BUILD_FROM and bool(_DATE_BUILD.match(t))):
        return True
    # a bare build number against a dotted version, on a scale far above its first part: Teams for Desktop
    # "< 25060212643" for 25060.205.3499.6849, Acronis "Cyber Protect 15 < 35979" for 16 (build 39938), Horizon's old
    # "< 2203" (YYMM) for 8.2412 – a year ("2019": Apex One's product line as the start of a range) is left as it was
    if scheme == "build":
        return False
    if v.depth < 2 and not _ALT.match(v.text):  # ("16 (build 39938)" against a bare build: below)
        # the other way round: a release named by year and month ("2409", Configuration Manager) against builds
        # ("< 5.00.9132.1031") – read as a version 2409 it was above every one of them, so "not affected"
        return v.key[0] >= 1000 and bool(_DOTTED.match(t)) and int(t.split(".", 1)[0]) * BARE_FACTOR <= v.key[0]
    if (m := _LEAD.match(t)) and not _YEAR.match(m.group(1)) and int(m.group(1)) >= BARE_FACTOR * max(v.key[0], 1):
        return True  # Office's "2401.17231.20236" (Version 2401, Build 17231.20236) for 16.0.18227.20162
    # a firmware code where a version should be (Lenovo XCC "tei392m" for 9.40): the generic rule skipped the letters;
    # or the number of something else (Junos "< SigPack 3598", Acronis "< build_37758", "SP1", "Q3"): no release
    return bool(_CODE.match(t) or _PART.match(t)) and v.text[:1].isdigit()


BARE_FACTOR = 100
_DOTTED = re.compile(r"^\d{1,9}(?:\.\d{1,9}){2,}$")
_YEAR = re.compile(r"^(?:19|20)\d{2}$")
_LEAD = re.compile(r"^(\d{4,})(?:[.-]\d+)*$")  # a bare number, or the first part of a version (Terraform's "202107-1")
_CODE = re.compile(r"^[a-z]{3,}\d{2,}[a-z]?$", re.I)
_PART = re.compile(r"(?i)^(?:builds?|patch|p|update|sp|service pack|hf|hotfix|cu|sigpack|plugin feed id|q)[\s_#-]*\d+(?![.\d])")


def upto(v: V, end: V, incl: bool, line: bool = False) -> bool:
    """v is below an upper bound: < end, or = end when it is inclusive. An inclusive bound with fewer parts than v
    stands for its whole line – "21.0.0 and older" (≤ 21.0.0) includes 21.0.0.169, Mozilla's "≤ 128.*" every 128.x
    (as Veeam's "13.1.1.18 and all earlier version 13.1 builds"). `line`: the bound was written "2.426.*"."""
    if v < end or (line and v == end):
        return True  # "1.0.0 < 1.0.*" begins with 1.0.0
    if incl and v == end:
        return True
    return (incl or line) and end.depth < v.depth and v.startswith(end)


_PORTABLE = re.compile(r"(?i)^v?\d+(?:\.\d+)+p\d+$")


def _portable(text: str, start: V, v: V) -> bool:
    """A range that begins at a patch level of exactly the installed release – OpenSSH "9.5p1" for an entered "9.5": the
    portable release is always called with its p1, so 9.5 may be it."""
    return v.depth < start.depth and start.startswith(v) and bool(_PORTABLE.match(text.strip()))


def _same_line(v: V, at: V) -> bool:
    """A change at 1.26.3 is about the line 1.26 (all parts but the last); R32 P1 about R32."""
    return len(at.key) > 1 and (v.key + (0,) * len(at.key))[: len(at.key) - 1] == at.key[:-1]


def edition_of(product: dict, name: str) -> dict | None:
    """The catalogue edition a CNA product name speaks of ("Microsoft SharePoint Server 2019" → 2019): all words of
    the edition's name in it, the most specific one."""
    words = set(_norm(name))
    hits = [e for e in product.get("editions") or [] if set(_norm(e["name"])) <= words]
    return max(hits, key=lambda e: len(_norm(e["name"])), default=None)


def in_edition(scheme: str, e: dict, v: V) -> bool:
    start = parse(scheme, e["from"]) or parse("generic", e["from"])
    below = (parse(scheme, e["below"]) or parse("generic", e["below"])) if e.get("below") else None
    return (start is None or v >= start) and (below is None or v < below)


def _edition_by_cpe(product: dict, token: str) -> dict | None:
    t = (token or "").replace("\\", "").lower()
    return next((e for e in product.get("editions") or [] if e.get("cpe") and e["cpe"].lower() == t), None) if t not in ("", "*", "-") else None


_FLAVOUR = re.compile(r"(?i)(?<![a-z])(fips|ndcpp)(?![a-z])")


def _flavours(text: str) -> set[str]:
    return {m.lower() for m in _FLAVOUR.findall(text)}


def _unflavoured(text) -> str:
    """"13.1-FIPS" → 13.1, "13.1.37.279 FIPS and NDcPP" → 13.1.37.279."""
    t = str(text or "")
    return re.sub(r"(?i)[\s,&+/-]*(?:and\s+)?(?<![a-z])(?:fips|ndcpp)(?![a-z])", "", t).strip(" -") if _FLAVOUR.search(t) else t


# ---------------------------------------------------------------- Palo Alto


_PAN_BOUND = re.compile(r"^(<=|>=|<|>|=)?\s*([0-9][0-9A-Za-z.\-]*)(?:\s+on\s+(.+))?$")


def _pan_bounds(text: str) -> tuple[list[tuple[str, V, str]], list[str], bool]:
    """'< 11.2.4-h22 on Panorama, >= 11.1.2-h9' → [(op, version, platform)], unparsed parts, all/none."""
    out, bad = [], []
    for part in (text or "").split(","):
        p = _vkey_text(part)
        if not p:
            continue
        m = _PAN_BOUND.match(p)
        v = parse("panos", m.group(2)) or parse("generic", m.group(2)) if m else None
        if not m or v is None:
            bad.append(p)
            continue
        out.append((m.group(1) or "=", v, (m.group(3) or "").strip()))
    return out, bad, False


def _pan_line(entry_name: str, names: list[str]) -> tuple[str, V | None] | None:
    """'PAN-OS 11.2' → ('PAN-OS', 11.2); 'GlobalProtect App 6.2' → ('GlobalProtect App', 6.2); 'Prisma Access' → (…, None)."""
    entry = re.sub(r"\s+", " ", entry_name.strip())
    for n in sorted(names, key=len, reverse=True):
        if entry.lower() == n.lower():
            return n, None
        if entry.lower().startswith(n.lower() + " "):
            rest = entry[len(n) + 1 :].strip()
            return n, parse("generic", rest)
    return None


def eval_paloalto(product: dict, data: dict, v: V | None) -> Verdict | None:
    names: list[str] = list(product.get("names") or [])
    if not names:
        return None
    lines = [x for x in data.get("lines") or [] if isinstance(x, dict)]
    is_panorama = product.get("key") == "panorama"
    own = []
    for x in lines:
        hit = _pan_line(str(x.get("name") or ""), names)
        if hit:
            own.append((hit[0], hit[1], str(x.get("affected") or ""), str(x.get("fixed") or "")))
    if not own:
        return None
    derived = False
    if is_panorama:
        pano = [o for o in own if o[0].lower() == "panorama"]
        if pano:
            own = pano
        else:
            own = [o for o in own if o[0].lower() == "pan-os"]
            # a PAN-OS advisory that never says "on Panorama": whether Panorama is affected stands in its text
            derived = not any("panorama" in (o[2] + o[3]).lower() for o in own)
    elif product.get("key") == "panos":
        # "< 11.2.4-h22 on Panorama": Panorama only – not the firewalls (its affected list names PAN-OS versions too)
        bounds_all = [b for _, _, a, _ in own for b in a.split(",") if b.strip() and b.strip().lower() not in ("none", "all")]
        if bounds_all and all("on panorama" in b.lower() for b in bounds_all):
            return Verdict("not_affected", "panorama_only") if v is not None else None
        own = [(n, ln, ",".join(b for b in a.split(",") if "on panorama" not in b.lower()) or "None", f) for n, ln, a, f in own if n.lower() == "pan-os"] or own
    any_affected = any(a.strip().lower() not in ("none", "") for _, _, a, _ in own)
    if product.get("cloud") or product.get("scheme") == "cloud":
        if not any_affected:
            return Verdict("not_affected", "line_none")
        return Verdict("service", "cloud", detail={"lines": [{"line": n + (f" {ln.text}" if ln else ""), "affected": a, "fixed": f} for n, ln, a, f in own]})
    if v is None:
        return Verdict("unversioned", "unversioned") if any_affected else None
    listed = {str(x).strip() for x in data.get("affected_list") or []}
    in_list = any(f"{n} {v.text}" in listed for n in names)
    # the entry for the installed line ("PAN-OS 11.2"), else one for all lines ("PAN-OS")
    line_entries = [o for o in own if o[1] is not None and v.startswith(o[1])]
    entry = max(line_entries, key=lambda o: o[1].depth) if line_entries else next((o for o in own if o[1] is None), None)
    if entry is None:
        if in_list:
            return Verdict("affected", "in_list")
        named = [o[1] for o in own if o[1] is not None]
        if named and all(v > ln and not v.startswith(ln) for ln in named):
            return Verdict("not_affected", "newer_line")
        return Verdict("possible", "line_not_listed")
    _, _, affected, fixed = entry
    verdict = _pan_affected(v, affected, fixed)
    if in_list and verdict.status != "affected":
        verdict = Verdict("affected", "in_list", verdict.fixed)
    if derived and verdict.status == "affected":
        verdict = Verdict("possible", "panorama_derived", verdict.fixed)
    return verdict


def _pan_affected(v: V, affected: str, fixed: str) -> Verdict:
    a = affected.strip()
    low = _vkey_text(a).lower()
    if low in ("none", "") or low.startswith("none on"):
        return Verdict("not_affected", "line_none")
    if low == "all" or low.startswith("all on"):
        return Verdict("affected", "line_all", None, {"platform": a[3:].strip()} if low.startswith("all on") else {})
    bounds, bad, _ = _pan_bounds(a)
    if bad and not bounds:
        return Verdict("possible", "unparsed_data")
    platforms = sorted({p for _, _, p in bounds if p})
    base = v.key[:3]
    same = [(op, b) for op, b, _ in bounds if b.key[:3] == base]
    uppers_same = [(op, b) for op, b in same if op in ("<", "<=")]
    lowers_same = [(op, b) for op, b in same if op in (">=", ">")]
    fixes = _fix_candidates(v, bounds, fixed)
    detail = {"platform": ", ".join(platforms)} if platforms else {}
    if uppers_same or lowers_same:
        above_lower = all(v > b or (op == ">=" and v == b) for op, b in lowers_same) if lowers_same else True
        below_upper = any(v < b or (op == "<=" and v == b) for op, b in uppers_same) if uppers_same else True
        if above_lower and below_upper:
            return Verdict("affected", "in_range", fixes, detail)
        return Verdict("not_affected", "fixed" if uppers_same and not below_upper else "out_of_range", None, detail)
    if bounds and all(op == "=" for op, _, _ in bounds):
        # "affected: 11.2.2, fixed: >= 11.2.3" – single releases; at or above the fix of the line is fixed
        if any(v == b for _, b, _ in bounds):
            return Verdict("affected", "in_list", fixes, detail)
        lows = [b for op, b, _ in _pan_bounds(fixed)[0] if op in (">=", ">")]
        own_line = [b for b in lows if b.key[:2] == v.key[:2]]
        if own_line and v >= min(own_line):
            return Verdict("not_affected", "fixed", None, detail)
        return Verdict("possible", "not_listed", fixes, detail)
    if any(op in (">=", ">") for op, _, _ in bounds):
        return Verdict("possible", "base_not_listed", fixes, detail)  # ranges that start somewhere: an unlisted base is unknown
    uppers = [b for op, b, _ in bounds if op in ("<", "<=")]
    if not uppers:
        return Verdict("possible", "unparsed_data")
    top = max(uppers)
    if v < top:
        return Verdict("affected", "in_range", fixes, detail)
    return Verdict("not_affected", "fixed", None, detail)


def _fix_candidates(v: V, bounds: list[tuple[str, V, str]], fixed: str) -> str | None:
    """The version to go to: the smallest fixed version on the same base (11.2.4-h22 for 11.2.4-h5), else the
    smallest fixed version above the installed one in its line."""
    cands = [b for op, b, _ in bounds if op == "<" and b > v]
    for part in (fixed or "").split(","):
        m = re.match(r"^>=\s*([0-9][0-9A-Za-z.\-]*)", _vkey_text(part))
        if m and (b := parse("panos", m.group(1)) or parse("generic", m.group(1))) and b > v:
            cands.append(b)
    if not cands:
        return None
    same = [b for b in cands if b.key[:3] == v.key[:3]]
    pick = min(same) if same else min((b for b in cands if b.key[:2] == v.key[:2]), default=min(cands))
    return pick.text


# ---------------------------------------------------------------- Fortinet (CSAF)


_FORTI_RANGE = re.compile(r"(>=|<=|>|<|=)?\s*([0-9][0-9.]*)")


def _forti_expr(expr: str, name: str) -> tuple[str, object] | None:
    """'FortiOS >=7.6.1|<=7.6.6' → ('range', [(op, V)]); 'FortiOS/ 7.4 all versions' → ('line', V);
    'FortiOS-7.6.7' → ('exact', V); 'FortiOS all versions' → ('all', None)."""
    e = expr.strip()
    if not e.lower().startswith(name.lower()):
        return None
    rest = e[len(name) :].strip(" /-")
    if re.fullmatch(r"(?i)all\s+versions?", rest):
        return "all", None
    m = re.fullmatch(r"(?i)([0-9]+\.[0-9]+(?:\.[0-9]+)?)\s+all\s+versions?", rest)
    if m:
        return "line", parse("generic", m.group(1))
    if "|" in rest or rest[:1] in "<>=":
        parts = []
        for p in rest.split("|"):
            pm = _FORTI_RANGE.fullmatch(p.strip())
            if not pm or not (pv := parse("generic", pm.group(2))):
                return "bad", None
            parts.append((pm.group(1) or "=", pv))
        return "range", parts
    pv = parse("generic", rest)
    return ("exact", pv) if pv else ("bad", None)


def _forti_hit(kind: str, val, v: V) -> bool | None:
    if kind == "all":
        return True
    if kind == "line":
        return v.startswith(val)
    if kind == "exact":
        return v == val
    if kind == "range":
        for op, b in val:
            ok = {"=": v == b, ">=": v >= b, ">": v > b, "<=": v <= b, "<": v < b}[op]
            if not ok:
                return False
        return True
    return None


def eval_fortinet(product: dict, data: dict, v: V | None) -> Verdict | None:
    names = list(product.get("names") or [])
    prods = data.get("products") or {}
    hit_name = next((n for n in prods if any(n.lower() == x.lower() for x in names)), None)
    if hit_name is None:
        return None
    entry = prods[hit_name]
    affected = [x for x in entry.get("affected") or [] if isinstance(x, str)]
    if not affected:
        return Verdict("not_affected", "line_none") if v is not None else None
    if v is None:
        return Verdict("unversioned", "unversioned")
    fix = _forti_fix(data.get("remediation") or "", hit_name, v)
    unknown = False
    lines_named: list[V] = []
    for expr in affected:
        got = _forti_expr(expr, hit_name)
        if got is None:
            continue
        kind, val = got
        if kind == "line":
            lines_named.append(val)
        elif kind == "range":
            lines_named += [V(b.key[:2], b.text) for _, b in val]
        elif kind == "exact":
            lines_named.append(V(val.key[:2], val.text))
        r = _forti_hit(kind, val, v)
        if r is None:
            unknown = True
        elif r:
            return Verdict("affected", "in_range" if kind != "line" else "line_all", fix)
    for expr in entry.get("not_affected") or []:
        got = _forti_expr(str(expr), hit_name)
        if got and _forti_hit(*got, v):
            return Verdict("not_affected", "line_none" if got[0] in ("line", "all") else "fixed")
    if unknown:
        return Verdict("possible", "unparsed_data", fix)
    if any(v.startswith(ln) for ln in lines_named):
        return Verdict("not_affected", "fixed")  # its line is named, the version lies above the affected range
    if lines_named and all(v > ln for ln in lines_named):
        return Verdict("not_affected", "newer_line")
    return Verdict("possible", "line_not_listed", fix)


def _forti_fix(text: str, name: str, v: V) -> str | None:
    """'FortiOS 7.6: Upgrade to 7.6.7 or above' for the installed line."""
    for line in text.splitlines():
        m = re.match(rf"^\s*{re.escape(name)}\s+([0-9]+\.[0-9]+)\s*:\s*upgrade to\s+([0-9][0-9.]*)", line, re.I)
        if m and (ln := parse("generic", m.group(1))) and v.startswith(ln):
            return m.group(2)
    return None


# ---------------------------------------------------------------- Veeam (security KB articles)


def veeam_name(written: str, names: list[str]) -> bool:
    """A product as a Veeam KB writes it is one of the catalogue product's names: "Veeam Backup Enterprise Manager
    (Veeam Backup & Replication)" is Enterprise Manager and B&R; "&" and "and" are the same."""
    outer = re.sub(r"\s*\([^)]*\)\s*", " ", written or "")
    cands = {" ".join(_norm(c)) for c in [outer, *re.findall(r"\(([^)]*)\)", written or "")] if c.strip()}
    return any(" ".join(_norm(n)) in cands for n in names)


def _vv(scheme: str, text) -> V | None:
    if not isinstance(text, str) or not text:
        return None
    if scheme == "veeam":
        return parse(scheme, text)  # "13.1 Patch 2" is no build – read as 13.1.2 it would decide wrongly
    return parse(scheme, text) or parse("generic", text)


def _veeam_fix(v: V, fixes: list[V]) -> str | None:
    """The build to go to: the first fixed build above the installed one in its line (13.0.3.63 for a 13.0.2), else in
    its major version, else the lowest one above it."""
    above = [f for f in fixes if f > v]
    for n in (2, 1):
        same = [f for f in above if f.key[:n] == v.key[:n]]
        if same:
            return min(same).text
    return min(above).text if above else None


def _veeam_issue(scheme: str, issue: dict, aff: list[dict], fix: list[dict], v: V) -> Verdict:
    """One CVE of a KB article for one installed build. Each affected statement is "up to this build, within these
    release lines" (no line: every earlier build); a build above it in such a line is not affected (the vendor bounds
    it), a line the vendor calls not affected is not, older lines follow the article's note ("Older versions are not
    affected" / "Unsupported versions … should be considered vulnerable"), anything else is "possibly"."""
    fixes = [f for f in (_vv(scheme, r.get("build")) for r in fix) if f is not None]
    fixed_to = _veeam_fix(v, fixes)
    not_lines = [ln for ln in (_vv("generic", x) for x in issue.get("not_lines") or []) if ln is not None]
    unknown = False
    lines_named: list[V] = []
    beyond = False  # in a named line, above its last affected build
    for r in aff:
        up = _vv(scheme, r.get("upto"))
        if up is None:
            unknown = True
            continue
        if not r.get("earlier"):  # this one build
            if v == up:
                return Verdict("affected", "in_list", fixed_to)
            lines_named.append(V(up.key[:2], up.text))
            continue
        lines = [ln for ln in (_vv("generic", x) for x in r.get("lines") or []) if ln is not None]
        if r.get("lines") and not lines:
            unknown = True
            continue
        in_line = any(v.startswith(ln) for ln in lines) if lines else True
        lines_named += lines or [V(up.key[:1], up.text)]
        if in_line and v <= up:
            return Verdict("affected", "in_range", fixed_to)
        if in_line:
            beyond = True
    if any(v.startswith(ln) for ln in not_lines):
        return Verdict("not_affected", "line_none")
    if beyond:
        return Verdict("not_affected", "fixed" if any(f <= v and f.key[:2] == v.key[:2] for f in fixes) else "out_of_range")
    if unknown:
        return Verdict("possible", "unparsed_data", fixed_to)
    if not aff:
        # only the fix is named ("resolved in 12.3.2.4854"): at or above it in its line fixed, below it unknown
        if any(f.key[:2] == v.key[:2] and v >= f for f in fixes):
            return Verdict("not_affected", "fixed")
        return Verdict("possible", "fix_only", fixed_to)
    if lines_named and all(v < ln for ln in lines_named):
        older = issue.get("older")
        if older == "not_affected":
            return Verdict("not_affected", "line_none")
        if older == "affected":
            return Verdict("affected", "older_untested", fixed_to)
        return Verdict("possible", "older_than_listed", fixed_to)
    if lines_named and all(v > ln and not v.startswith(ln) for ln in lines_named):
        return Verdict("not_affected", "newer_line")
    return Verdict("possible", "line_not_listed", fixed_to)


def eval_veeam(product: dict, data: dict, v: V | None) -> Verdict | None:
    """A Veeam KB article for a product: the worst of its CVEs that name the product. An article that names the product
    but no build it can compare: "possibly" (with a version) – never "not affected"."""
    names = [str(n) for n in product.get("names") or []]
    if not names or product.get("adv") != "veeam":
        return None
    scheme = product.get("scheme") or "generic"
    issues = [x for x in data.get("issues") or [] if isinstance(x, dict)]
    mine = []
    for x in issues:
        aff = [r for r in x.get("affected") or [] if isinstance(r, dict) and veeam_name(str(r.get("product") or ""), names)]
        fix = [r for r in x.get("fixed") or [] if isinstance(r, dict) and veeam_name(str(r.get("product") or ""), names)]
        if aff or fix:
            mine.append((x, aff, fix))
    if not mine:
        if data.get("none_affected") and not any(x.get("affected") for x in issues):
            return Verdict("not_affected", "line_none")  # "Veeam products … are not affected" (PHP2Shell)
        if not any(veeam_name(str(n), names) for n in data.get("products") or []):
            return None
        if any(x.get("affected") or x.get("fixed") for x in issues):
            return None  # the article's builds are about other products (an agent CVE in a B&R article)
        return Verdict("unversioned", "unversioned") if v is None else Verdict("possible", "unparsed_data")
    if v is None:
        return Verdict("unversioned", "unversioned")
    best: Verdict | None = None
    fixes: list[V] = []
    for x, aff, fix in mine:
        r = _veeam_issue(scheme, x, aff, fix, v)
        if r.status == "affected" and r.fixed and (f := _vv(scheme, r.fixed)) is not None:
            fixes.append(f)
        best = worst(best, r)
    if best is not None and best.status == "affected" and fixes:
        best = Verdict(best.status, best.reason, max(fixes).text, best.detail)  # the build that fixes every CVE of the article
    return best


# ---------------------------------------------------------------- NVD: CPE configurations


_ISE_BUILD = re.compile(r"^0*(\d+)\.0*(\d+)(?:\.0)?[.(](?:0+\.)?\d{3}\)?$")


def _cpe_parts(criteria: str) -> list[str]:
    # cpe:2.3:part:vendor:product:version:update:… (colons inside a value are escaped with a backslash)
    return re.split(r"(?<!\\):", criteria)


def cpe_fields(cpe: str) -> list[str]:
    """The fields of a CPE – "cpe:2.3:a:vendor:product:…", "cpe:/a:vendor:product" or the catalogue's "a:vendor:product"
    – split only at the colons between fields (NVD escapes one inside a field: a:mailcow:mailcow\\:_dockerized is the
    product "mailcow:_dockerized"), NVD's escapes removed."""
    t = str(cpe or "")
    t = t[8:] if t.startswith("cpe:2.3:") else t[5:] if t.startswith("cpe:/") else t
    return [re.sub(r"\\(.)", r"\1", f) for f in _cpe_parts(t)]


def cpe_vendor_product(cpe: str) -> str:
    """"vendor:product" of a CPE in any of the forms cpe_fields reads ("" when it has no product)."""
    f = cpe_fields(cpe)
    return f"{f[1]}:{f[2]}" if len(f) >= 3 and f[1] and f[2] else ""


WINDOWS_RELEASE_CPE = re.compile(r"^o:microsoft:windows(?:_|$)")


def product_cpes(product: dict, v: V | None) -> set[str]:
    """part:vendor:product of the product. A Windows build: the CPE of its release instead of the product's Windows
    release CPEs – its other CPEs stay (Azure Local's a:microsoft:azure_stack_hci)."""
    own = {c.replace("\\", "") for c in product.get("cpes") or []}
    if product.get("scheme") == "windows" and v is not None:
        one = windows_cpe(product.get("key", ""), v)
        rest = {c for c in own if not WINDOWS_RELEASE_CPE.match(c)}
        return ({one[8:]} if one else set()) | rest
    return own


def _cpe_line(product: dict, short: str) -> dict | None:
    """The release a CPE stands for (catalogue `cpe_lines`: a:microsoft:sql_server_2019 is 15.x), None: the product."""
    return next((c for c in product.get("cpe_lines") or [] if c["cpe"].replace("\\", "") == short), None)


# "enterprise_linux:9.0", "debian_linux:12.0", "openshift_container_platform:4.0": the vendors (and NVD) name the major
# version so – every 9.x, 12.x, 4.x. openSUSE Leap 15.0 and Ubuntu are releases of their own.
_MAJOR_VENDORS = frozenset({"redhat", "debian", "almalinux", "rockylinux", "rocky", "oracle", "centos"})


def _names_major(short: str, version: str, scheme: str) -> bool:
    vendor = short.split(":")[1] if short.count(":") == 2 else ""
    return vendor in _MAJOR_VENDORS and (scheme == "distro" or vendor == "redhat") and bool(re.fullmatch(r"\d+\.0", version))


def _count_numbers(text: str) -> int:
    return len(re.findall(r"\d+", text))


FLAVOURS = frozenset({"fips", "ndcpp"})


def _flavour_line(m: dict, version: str, scheme: str, v: V) -> tuple[int, ...] | None:
    """The release line a CPE match is about, where its edition is a build line of its own (NetScaler 13.1-FIPS)."""
    text = m.get("versionStartIncluding") or m.get("versionStartExcluding") or m.get("versionEndExcluding") or m.get("versionEndIncluding") or version
    got = None if text in ("*", "-", "") else parse(scheme, str(text))
    return (got.key + (0, 0))[:2] if got is not None else None


def _flavour_lines(configs: list, wanted: set[str], scheme: str, v: V, want_plain: bool) -> set:
    """The lines the record names for the installed kind of build (standard, or FIPS/NDcPP) – empty when it knows no such
    editions at all."""
    plain: set = set()
    special: set = set()
    for cfg in configs or []:
        for node in (cfg.get("nodes") or []) if isinstance(cfg, dict) else []:
            for m in node.get("cpeMatch") or []:
                if not isinstance(m, dict) or not m.get("vulnerable"):
                    continue
                parts = _cpe_parts(str(m.get("criteria") or ""))
                if len(parts) < 10 or ":".join(parts[2:5]).replace("\\", "") not in wanted:
                    continue
                (special if parts[9].lower() in FLAVOURS else plain).add(_flavour_line(m, parts[5], scheme, v))
    if not special:
        return set()
    return plain if want_plain else special


_TRIAL = re.compile(r"(?i)(?:alpha|beta|rc|preview)[-_.]?\d*$")  # what comes before the release itself


def eval_configs(product: dict, configs: list, v: V | None) -> Verdict | None:
    scheme = product.get("scheme") or "generic"
    wanted = product_cpes(product, v)
    if not wanted:
        return Verdict("possible", "unknown_build") if v is not None and product.get("scheme") == "windows" else None
    if product.get("scheme") == "windows" and v is not None and windows_cpe(product.get("key", ""), v) is None:
        # a build no Windows release has: only the product's other CPEs (Azure Local) – the release CPEs say nothing
        wanted_unknown = True
    else:
        wanted_unknown = False
    sw_editions: dict[str, set[str]] = {}
    for c, ed in product.get("cpe_editions") or []:
        sw_editions.setdefault(c.replace("\\", ""), set()).add(ed.lower())
    own_flavour = v is not None and bool(_FLAVOUR.search(v.text))
    other_lines = _flavour_lines(configs, wanted, scheme, v, not own_flavour) if v is not None else set()
    results: list[Verdict] = []
    listed: list[V] = []  # versions named one by one (Cisco lists every affected release)
    starts: list[V | None] = []  # where the ranges begin (None: from the first version)
    decided_not = False
    relevant = False
    cut = False  # the record's list was cut when it was stored: what it does not name may have been in the rest
    fixes: list[V] = []
    patch_list = False  # the patches of the installed release are listed one by one
    updates: list[V] = []  # … those of a release named by one number (ColdFusion 2021 Update 22: the update is its line)
    own_fix = False  # … and that end is the fix itself, of the installed maintenance release (12.4.0.2 for 12.4.0.x)
    own_major = False  # … of a product whose line is its major version (PostgreSQL "13.0 < 13.5")
    top: tuple[V, bool] | None = None  # the highest end of all, and whether it is a fix ("< x")
    own_end = False  # the end of the installed release line is named, and the version is past it
    at_end = False  # … and it is exactly the installed version: the fix
    unpatched: dict[tuple[int, int], bool] = {}  # ISE's releases listed by their build, and whether without any patch
    other_build = False  # Windows: a range of the other release under the same name (Server 2012 and 2012 R2)
    dashed = False  # "pan-os:-": the product without a version (NVD's "not applicable") – says nothing about versions
    for cfg in configs or []:
        cut = cut or (isinstance(cfg, dict) and bool(cfg.get("cut")))
        for node in (cfg.get("nodes") or []) if isinstance(cfg, dict) else []:
            for m in node.get("cpeMatch") or []:
                if not isinstance(m, dict) or not m.get("vulnerable"):
                    continue
                parts = _cpe_parts(str(m.get("criteria") or ""))
                short = ":".join(parts[2:5]).replace("\\", "") if len(parts) >= 7 else ""
                if not short or short not in wanted:
                    continue
                if short in sw_editions and (parts[9] if len(parts) > 9 else "*").lower() not in sw_editions[short]:
                    continue  # Firefox ESR's "esr" edition is not the release channel, Jenkins' "lts" not the weekly line
                ed = _edition_by_cpe(product, parts[5]) or _edition_by_cpe(product, parts[9] if len(parts) > 9 else "")
                if ed is not None and v is not None and not in_edition(scheme, ed, v):
                    end_v = parse(scheme, str(m.get("versionEndExcluding") or ""))
                    mine = next((e for e in product["editions"] if in_edition(scheme, e, v)), None)
                    if end_v is None or mine is None or in_edition(scheme, ed, end_v) or not in_edition(scheme, mine, end_v):
                        continue  # SharePoint 2019's CPE for an installed 2016 build
                    # (CVE-2025-27746: "Subscription Edition < 16.0.10417.20003" – a build of 2019, so 2019 is meant)
                if v is not None and (ln := _cpe_line(product, short)) is not None and not other_scale(ln["from"], v, scheme) and not in_edition(scheme, ln, v):
                    continue  # sql_server_2019 "< 15.0.2220.5" for an installed 2017 (14.x)
                relevant = True
                if v is None:
                    continue
                flavour = (parts[9] if len(parts) > 9 else "").lower()
                if (flavour in FLAVOURS) != own_flavour and _flavour_line(m, parts[5], scheme, v) in other_lines:
                    continue  # NetScaler: "fips < 13.1-37.272" for a standard 13.1 build (and the other way round): another build line
                if flavour in FLAVOURS and not own_flavour:
                    if _flavour_line(m, parts[5], scheme, v) == v.key[:2]:
                        results.append(Verdict("possible", "unparsed_data"))  # only the line's FIPS builds are named
                    continue
                cv, cu = parts[5], parts[6]
                if "ise_patch" in (product.get("normalize") or ()) and (i := _ISE_BUILD.match(cv.replace("\\", ""))):
                    cv = f"{i[1]}.{i[2]}.0"  # "2.4.0.357:patch1", "2.4\\(0.357\\)", Log4Shell's "003.000\\(000.458\\)": the build is no part of the version (version_input)
                    unpatched.setdefault((int(i[1]), int(i[2])), True)
                if "year_update" in (product.get("normalize") or ()) and re.fullmatch(r"\d{4}", cv) and (i := re.fullmatch(r"update_?(\d+)", cu.lower())):
                    patch_list = patch_list or v.key[0] == int(cv)
                    cv, cu = f"{cv}.0.{i[1]}", "-"  # "coldfusion:2025:update14" is 2025.0.14 (version_input)
                if cu not in ("*", "-", "") and (i := re.match(r"0*(\d+)\.0*(\d+)", cv)):
                    unpatched[(int(i[1]), int(i[2]))] = False
                if ed is not None and _edition_by_cpe(product, cv) is ed:
                    cv = "*"  # "sharepoint_server:2019": the edition, not a version – its ranges (if any) decide
                # (the NVD escapes brackets here as well: NX-OS "9.2\\(2\\)")
                bounds = {k: str(m[k]).replace("\\", "") for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding") if m.get(k)}
                if cv not in ("*", "-", ""):
                    exact, any_upd = from_cpe(scheme, cv, cu, product.get("adv") == "paloalto")
                    if exact is None:
                        base, n = from_cpe(scheme, cv, "-")[0], _count_numbers(cv.replace("\\", ""))
                        n = min(n, v.depth)
                        if base is not None and (n > 1 and v.key[:n] != base.key[:n] or v >= base and _TRIAL.match(cu)):
                            # "2.4.2:ext-1" (Adobe Commerce) for an installed 2.4.7: another release; "8.0:beta" (ESXi): before 8.0
                            listed.append(base)
                            continue
                        results.append(Verdict("possible", "unparsed_data"))
                        continue
                    listed.append(exact)
                    n = exact.depth if scheme == "build" else _count_numbers(cv.replace("\\", ""))
                    if cu not in ("*", "-", "") and v.depth > n and v.key[:n] == exact.key[:n] and exact.key[n:] > (0,):
                        patch_list = True  # (a pre-release – Go "1.27.0:rc3" – is no patch)
                        if n == 1:
                            updates.append(exact)
                    if v == exact:
                        results.append(Verdict("affected", "in_list"))
                    elif _build_unsaid(scheme, cv, v):
                        results.append(Verdict("possible", "build_number_needed"))  # SonicOS "7.1.2-7019" for a 7.1.2
                    elif any_upd and v.key[:n] == exact.key[:n] and any(x for x in v.key[n:]):
                        # "11.2.4 (any hotfix)" for an installed 11.2.4-h23: NVD does not say which hotfix fixed it
                        results.append(Verdict("possible", "imprecise"))
                    elif any_upd and v.key[:1] == exact.key[:1] and _names_major(short, cv.replace("\\", ""), scheme):
                        results.append(Verdict("possible", "imprecise"))  # RHEL "9.0" for an installed 9.4
                    continue
                if cv == "-" and not bounds:
                    # not "every version": usually the platform half of a "running on" pairing (PHP on PAN-OS) next
                    # to an explicit list of the affected releases – that list decides; alone at most "possibly"
                    dashed = True
                    continue
                if not bounds:
                    results.append(Verdict("possible", "all_versions"))
                    continue
                if any(other_scale(str(b), v, scheme) for b in bounds.values()):
                    results.append(Verdict("possible", "other_scale"))  # a date where a version should be (3CX "2022-03-17")
                    continue
                parsed = {k: parse(scheme, str(b)) for k, b in bounds.items()}
                if any(p is None for p in parsed.values()):
                    # one end is readable, lies in the installed line, and the version is on its inner side (NX-OS "from
                    # 7.0(3)I7(5a) to before 9.2(2)" for a 9.2(1))
                    inside = any(p is not None and p.key[:2] == v.key[:2] and (v >= p if "Start" in k else v < p) for k, p in parsed.items())
                    results.append(Verdict("possible", "unparsed_data", note=frozenset({"inside"} if inside else ())))
                    continue
                start = parsed.get("versionStartIncluding") or parsed.get("versionStartExcluding")
                end = parsed.get("versionEndIncluding") or parsed.get("versionEndExcluding")
                if start is not None and end is not None and end < start:
                    results.append(Verdict("possible", "unparsed_data"))  # an empty range: a slip – what was meant is unclear
                    continue
                if start is not None and end == start and "versionEndExcluding" in parsed:
                    # Git "2.45.3 ≤ v < 2.45.3": only the fix is right – below it in its line the record decides nothing
                    if v < end and v.key[:2] == end.key[:2]:
                        results.append(Verdict("possible", "unparsed_data"))
                        continue
                if scheme == "windows" and end is not None and end.depth > 2 and end.key[:3] != v.key[:3]:
                    other_build = True
                    continue
                starts.append(start)
                if end is not None and (top is None or end >= top[0]):
                    top = (end, "versionEndExcluding" in parsed)
                at_end = at_end or (v == end and "versionEndExcluding" in parsed)
                if end is not None and not upto(v, end, "versionEndIncluding" in parsed) and (start is None or v > start) and end.depth > 2 and end.key[:2] == v.key[:2]:
                    own_end = True
                    own_fix = own_fix or ("versionEndExcluding" in parsed and _same_line(v, end))
                if end is not None and not upto(v, end, "versionEndIncluding" in parsed) and start is not None and end.depth == 2 and start.key[:1] == end.key[:1] == v.key[:1]:
                    own_major = True
                if start is not None and _portable(str(bounds.get("versionStartIncluding") or bounds.get("versionStartExcluding")), start, v):
                    results.append(Verdict("possible", "short_version"))
                    continue
                lo_ok = start is None or v > start or (v == start and "versionStartIncluding" in parsed)
                hi_ok = end is None or upto(v, end, "versionEndIncluding" in parsed)
                if lo_ok and hi_ok and "versionEndExcluding" in bounds and _build_unsaid(scheme, str(bounds["versionEndExcluding"]), v):
                    results.append(Verdict("possible", "build_number_needed", parsed["versionEndExcluding"].text, note=frozenset({"inside"})))
                elif lo_ok and hi_ok:
                    fix = parsed["versionEndExcluding"].text if "versionEndExcluding" in parsed else None
                    if scheme == "build" and fix is not None and parsed["versionEndExcluding"].depth < BUILD_DEPTH:
                        fix = None  # "< 14.9" (NVD lists 14.9 Build 14910 as affected next to it): which build fixes it, the line does not say
                    if fix is not None:
                        fixes.append(parsed["versionEndExcluding"])
                    detail = {"after": parsed["versionEndIncluding"].text} if "versionEndIncluding" in parsed else {}
                    other = end is not None and end.key[:2] != v.key[:2] and (start is None or start.key[:2] != v.key[:2])
                    by_prefix = end is not None and "versionEndIncluding" in parsed and v > end
                    results.append(Verdict("affected", "in_range", fix, detail, frozenset(n for n, on in (("other_end", other), ("by_prefix", by_prefix)) if on)))
                else:
                    decided_not = True
    if not relevant:
        return Verdict("possible", "unknown_build") if wanted_unknown else None
    if v is None:
        return Verdict("unversioned", "unversioned")
    if v is not None and unpatched.get(v.key[:2]) and any(v.key[2:]):
        # ISE 3.0 is listed by its build alone (Log4Shell) – which of its patches fixed it, if any, the NVD does not say
        results.append(Verdict("possible", "imprecise"))
    best: Verdict | None = None
    for r in results:
        best = worst(best, r)
    if best is not None:
        if best.status == "affected" and best.fixed and (f := _pick_fix(v, fixes)) is not None:
            best = Verdict(best.status, best.reason, f.text, best.detail)
        if best.status == "affected" and own_end and all("other_end" in r.note for r in results if r.status == "affected"):
            return Verdict("possible", "line_fixed", best.fixed, best.detail)  # fixed in its line – and in the range of a later one
        if best.status == "possible" and any("inside" in r.note for r in results):
            best.note |= {"inside"}
        if best.status == "affected" and not all("by_prefix" in r.note for r in results if r.status == "affected"):
            best.note -= {"by_prefix"}
        return best  # affected – or the data does not decide (possible)
    if cut:
        return Verdict("possible", "list_cut")
    if dashed and not listed and not decided_not:
        return Verdict("possible", "no_version")
    if other_build and not listed and not decided_not:
        return Verdict("possible", "not_listed")
    if listed:
        same_line = [x for x in listed if x.key[:2] == v.key[:2]]
        if v > max(updates or same_line or listed):
            return Verdict("not_affected", "newer_than_listed", None, {}, frozenset({"patch_list"} if patch_list else ()))
        if not decided_not:
            return Verdict("possible", "not_listed")
    if decided_not:
        if starts and all(s is not None and v < s for s in starts) and not listed:
            return Verdict("possible", "older_than_listed")  # below every range: an old release nobody assessed
        return Verdict("not_affected", "fixed", None, {}, frozenset(n for n, on in (("own_line", own_end), ("own_fix", own_fix), ("own_major", own_major), ("at_end", at_end), ("past_fix", top is not None and top[1] and v >= top[0])) if on))
    return Verdict("possible", "not_listed")


# ---------------------------------------------------------------- NVD: the CNA's affected data (CVE 5 "affected")


def _cna_names(product: dict) -> list[tuple[str, str]]:
    names = [(str(a), str(b)) for a, b in product.get("cna") or []]
    if names:
        return names
    out = []
    for c in product.get("cpes") or []:
        parts = cpe_fields(c)
        if len(parts) == 3:
            out.append((parts[1].replace("_", " "), parts[2].replace("_", " ")))
            if parts[0] == "o" and parts[2].endswith("_firmware"):
                out.append((parts[1].replace("_", " "), parts[2].removesuffix("_firmware").replace("_", " ")))  # the NVD's word: the vendor says "Vigor2960"
    return out


def _cna_version(scheme: str, text) -> V | None:
    if not isinstance(text, str):
        return None
    t = text.strip()
    if t in _OPEN or t == "-":
        return None
    if scheme == "vmware" and (m := _ESXI_BUILD.match(t)):
        t = f"{m[1]}.{m[2]} U{m[3]}{m[4]}"  # ESXi80U3d-24585383: the name of the build of 8.0 U3d
    return bound_v(scheme, t[:-2] if t.endswith(".*") else t)


_OPEN = ("", "0", "*", "n/a", "N/A", "unspecified", "Unspecified")
_TWO = re.compile(r"^\d+\.\d+$")
_FIX_BUILD = re.compile(r"(?i)\+security-\d+$")
_HOTFIX = re.compile(r"(?i)-h\d+$")
# "ESXi70U3sq-23794019": the build of 7.0 U3q with its security fixes only (an s before the letter; "U3s" alone is the update s)
_ESXI_BUILD = re.compile(r"(?i)^ESXi(\d)(\d)U(\d+)(?:s(?=[a-z]))?([a-z]?)-\d+$")
# "2.4.8-p4", "2.4.9-2026-oct", "9.2.1.x", Red Hat's "4.0.0.Beta2, 4.3.0.Final", Huawei's "V500R005C00SPC100" – and release lines of one part ("9.6, 10, 11", Android's "13, 12L, 12, 11", NVIDIA's "R535, R570")
_LISTED = r"(?:\d+(?:\.\d+)+(?:-(?:(?:p|alpha|beta|rc)\d+|20\d\d-[a-z]{3})|\.x|\.(?:final|ga|(?:alpha|beta|cr|sp)\d+))?|\d{1,3}L?|R\d{3}|V\d{3}R\d{3}C\d\d(?:SPC\d+)?)"
_VERSION_LIST = re.compile(rf"(?i)^{_LISTED}(?:\s*,\s*{_LISTED})+$")


def _split_list(rows: list[dict]) -> list[dict]:
    """Several versions in one version field ("10.5, 11.1, 11.5, 12.1": IBM Db2) as a row each – read as one version
    they were 10.5.11.1.11.5.12.1 and everything above 10.5 "newer than listed"."""
    out: list[dict] = []
    for x in rows:
        text = x.get("version")
        if isinstance(text, str) and not x.get("lessThan") and not x.get("lessThanOrEqual") and _VERSION_LIST.match(text.strip()):
            out += [_line(y) for p in text.split(",") if (y := {**x, "version": p.strip()})]
        else:
            out.append(x)
    return out


def _line(x: dict) -> dict:
    """"9.2.1.x" in a list is every release of 9.2.1 – the NVD's analysis of the line is the more exact one ("lines")."""
    m = _WHOLE_LINE.match(str(x["version"]))
    return {**x, "version": m[1], "lessThanOrEqual": f"{m[1]}.*", "worded": True, "lines": True} if m else x


_OP = re.compile(r"^\s*(>=|<=|>|<|=)\s*([^\s,<>=]+)\s*$")
_OPS_SPLIT = re.compile(r"\s*,\s*|\s+(?:and\s+)?(?=[<>])")  # ">= 16.0.0, < 16.2.11", ">= 16.0.0 < 16.2.11", Siemens' ">= V2.5 and < V2.8"
# what stands before an operator without saying anything: Discourse's "beta < 3.2.0.beta2", Siemens' "All versions < V4.4.0"
_CHANNEL = re.compile(r"(?i)^\s*(?:stable|beta|tests-passed|latest|nightly|edge|(?:all\s+)?(?:firmware\s+)?versions?)\s*(?=[<>])")


# the end of a range that only names the patch of its beginning: FreeBSD "13.0-RELEASE" … "p11", Zimbra "9.0.0" … "patch41",
# Citrix "1912 LTSR" … "CU9", ColdFusion "2023" … "update_8"
# … and the beginning that names a whole line: VMware "9.0.x.x" … "9.0.2.0100"; Check Point writes a range as a sentence
_WHOLE_LINE = re.compile(r"(?i)^(h?\d+(?:\.\d+)*)(?:\.x)+$")  # also QNAP's "h5.1.x"
_NAME_FIRST = re.compile(r"(?i)^(?:(?!(?:and|or|to|before|prior|version|update|patch|pack|hotfix|build|cu|sp|release|rollup|all|fixed|not|from|since|after|until|through|in|for)\b)[a-z][\w®™-]*\s+){2,5}v?(\d+(?:\.\d+)*)$")
_AND_OLDER = re.compile(r"(?i)^v?(\S+(?:\s(?:hf|sp|cu)\s?\d+)?)\s+and\s+(?:all\s+)?(?:previous|prior|earlier|older)(?:\s+(?:versions?|releases?))?$")
_JUMBO = re.compile(r"(?i)^(R\d+(?:\.\d+)?)(?: \(EOS\))? with Jumbo Hotfix (?:Accumulator )?Take (\d{1,4}) or (?:below|lower)$")
_PATCH_END = re.compile(r"(?i)^(p|patch|update|cu|sp|hf|hotfix)[\s_-]*(\d+)$")


def _with_patch(x: dict) -> dict:
    start = str(x.get("version") or "").strip()
    if m := _JUMBO.match(start):  # "below Take 166" – a take is a number, and the next one is the fix Check Point names
        return {**x, "version": m[1], "lessThan": f"{m[1]} Take {int(m[2]) + 1}"} if not _row_end(x) else x
    if _row_end(x) and (m := _WHOLE_LINE.match(start) or _NAME_FIRST.match(start)):
        end, at = bound_v("generic", _row_end(x)), bound_v("generic", m[1])
        early = end is not None and at is not None and end < at and end.startswith(at)
        return {**x, "version": f"{m[1]}.0.0-alpha0" if early else m[1], **({"line_start": True} if _WHOLE_LINE.match(start) else {})}  # … "Apache Tomcat 10" < 10.0.2, or < 10.0.0-M10
    if start in _OPEN or not start[:1].isdigit():
        return x
    for k in ("lessThan", "lessThanOrEqual"):
        if m := _PATCH_END.match(str(x.get(k) or "").strip()):
            if _FROM_ONE.match(start):
                return x  # Azure DevOps Server "1.0.0 < Patch 8": the patch of which release, only the name may say (named_line)
            if m[1].lower() in ("p", "patch"):
                return {**x, k: f"{start}-p{m[2]}"}
            # "1912 CU 9" is 1912.0.9000, "2023 Update 8" 2023.0.8.x: against such a build of that line "possibly"
            return {**x, k: f"{start} {m[1]} {m[2]}", "named_patch": True}
    return x


# Ranges in words in the version field of a CVE record – Joomla "4.0.0-4.4.13", Kubernetes "v1.32.0 - v1.32.5", Atlassian
# "10.4.0 to 10.4.1", SolarWinds "12.8.8 HF1 and below", Brocade "before 9.2.1c2 and 9.2.2 through 9.2.2a". Read as one
# version they were 4.0.0.4.4.13, and every version inside was "not affected".
_VER = r"[Vv]?R?\d[\w.+]*(?:-[\w.+]+)*(?:\s(?:SP|HF|CU|GA|Patch|Update|Hotfix|P|U)\s?\d+)?"
_WORD_RANGE = re.compile(
    r"(?i)(?<![\w.])(?:to|through|thru|though|until|till|and|or|prior|before|after|later|earlier|below|above|lower|higher|older|newer|previous|since|from|up|all)(?![\w.])"
    r"|[–—&]|\s-\s"
)
_ARROW = re.compile(r"\s*-+>\s*")
_W_FIXED = re.compile(r"(?i)^(?:fixed|patched|resolved)(?:\s+(?:in|with|versions?|releases?))*\s*:?\s+(?=v?r?\d)")
_W_LEAD = re.compile(r"(?i)^(?:(?!(?:from|before|prior|up|until|through|below|older|earlier|lower|less|all|versions?|releases?|not|no|except|excluding|without|fixed|patched|resolved|after|since|above|later|newer|higher)\s)[a-z][\w®™()-]*\s+){0,6}(?:\d{1,2}\s+(?=\d+\.\d))?(?=\S)")  # "BIND 9 9.10.5 …", "SolarWinds Serv-U 15.5.2 …"
_W_KIND = re.compile(r"(?i)^(?:all\s+)?(?:server\s+)?(?:versions?|releases?)\s+(?=\S)")
_W_NOTE = re.compile(r"(?i)\s*\((?:platform-hotfix|EOS|inclusive)\)")
_W_SPLIT = re.compile(r"(?i)\s*,\s*(?:and\s+|or\s+)?|\s+and\s+(?=(?:(?:before|from|prior\s+to)\s+)?v?r?\d)")
_W_SPAN = re.compile(rf"(?i)(?:from\s+)?({_VER})\s*(?:\s(?:to|through|thru|though|until|till|up\s+to)\s|\s-\s|[–—])\s*({_VER})")
_W_UNTIL = re.compile(rf"(?i)(?:from\s+)?({_VER})\s+(?:and|or)\s+(?:all\s+|any\s+)?(?:below|earlier|older|prior|lower|previous)(?:\s+(?:versions?|releases?|builds?))?")
_W_BEFORE = re.compile(rf"(?i)(before|prior\s+to|earlier\s+than|older\s+than|lower\s+than|less\s+than|below|up\s+to|through|until)\s+(?:and\s+including\s+)?(?:version\s+)?({_VER})")
_W_FROM_BEFORE = re.compile(rf"(?i)({_VER})\s+(?:before|prior\s+to)\s+({_VER})")
_W_SINCE = re.compile(rf"(?i)(?:from\s+)?({_VER})\s+(?:and|or)\s+(?:all\s+)?(?:later|above|higher|newer|up|onwards?)(?:\s+(?:versions?|releases?|builds?))?")
_W_LINE = re.compile(r"(?i)(\d+(?:\.\d+)+)(?:\.x)?\s+all\s+versions?")
_W_ALL_BEFORE = re.compile(r"(?i)^(?:all\s+)?(?:versions?\s+)?(?:(?:prior\s+to|before|below)\b.*|(?:older|previous|earlier|prior)(?:\s+(?:versions?|releases?))?|all\s+versions?\s+prior\s+to)$")


_END_AND_UP = re.compile(rf"^\s*({_VER})\s*,\s*({_VER})\+\s*$")  # Spring's end "5.3.39, 6.0+": fixed there, and from 6.0 on
_W_OLDER = re.compile(r"(?i)older,?\s+unsupported\s+versions?(?:\s+(?:are|is))?(?:\s+also)?(?:\s+affected)?")  # Spring, after its ranges
_W_OTHERS = re.compile(r"(?i)all\s+other\s+versions?")


# EdgeConnect "ECOS 9.3.x.x: 9.3.3.0 and below" with the end "<=9.3.3.0", "ECOS 9.0.x.x: all builds …" with "<=9.0.x.x" (HPE)
_ECOS = re.compile(r"^ECOS (\d+(?:\.\d+)*(?:\.x)+):\s")


def _majors_span(a: str, b: str) -> bool:
    """Joomla's "1.5.0-5.4.8": a range over several major versions – both sides written alike, three parts at least, and
    a few major versions apart (a kernel's "4.18.0-348.7.1" and "6.8.0-56.58" are one version)."""
    lo, hi = bound_v("generic", a), bound_v("generic", b)
    return lo is not None and hi is not None and a.count(".") == b.count(".") >= 2 and 0 < hi.key[0] - lo.key[0] < 20


def _until_key(word: str) -> str:
    return "lessThanOrEqual" if word.lower()[:2] in ("up", "th", "un") else "lessThan"


def _worded(x: dict) -> list[dict]:
    """The rows a version field in words stands for: a range ("a to b", "a-b", both ends inside – as _span reads a CSAF
    text), an end ("before b", "a and below"), a beginning ("a and later"), or several of them. A text with such words
    that is not understood says so ("unread": "possibly") – it is never one version made of its digits. Real versions
    with a dash stay as they are: PAN-OS 11.2.4-h2, 6.4.0-rc1, Debian's 1.2.3-1.4, SonicWall's 7.2.0-7015. The rows say
    that they were words ("worded"): less exact than the NVD's analysis of the installed line (_nvd_verdict)."""
    text = x.get("version")
    if x.get("status") == "affected" and (m := _END_AND_UP.match(str(x.get("lessThan") or "")[:VTEXT_MAX])):
        return [*_worded({**x, "lessThan": m[1]}), {"version": m[2], "lessThan": "*", "status": "unaffected"}]
    if not isinstance(text, str) or len(text) > VTEXT_MAX or text.strip()[:1] in ("<", ">", "="):
        return [x]
    if x.get("lessThanOrEqual") and (m := _ECOS.match(text)):
        return [{**x, "version": m[1], "lessThanOrEqual": re.sub(r"(?:\.x)+$", ".*", _row_end(x).lstrip("<= "))}]
    if _CHANNEL.match(text) and not _row_end(x):
        return [got] if _row_end(got := _range_row(x)) else [{**x, "unread": True}]
    t = _ARROW.sub(" to ", text.strip())  # ISC: "9.10.0->9.10.8"
    if "," in t and not _row_end(x) and any(isinstance(_span(p.strip()), dict) for p in t.split(",")) and all(_SPAN_DASH.fullmatch(p.strip()) or _PLAIN.match(p.strip()) for p in t.split(",")):
        # F5: "15.1.0-15.1.0.4, 15.0.0-15.0.1.3"
        return [y for p in t.split(",") for y in _worded({**x, "version": p.strip()})]
    dash = _SPAN_DASH.fullmatch(t)
    if dash and dash[1] == dash[2] and not _row_end(x):
        return [{**x, "version": dash[1]}]  # Joomla's "6.2.0-6.2.0": this one release
    fixed = _W_FIXED.match(t) if x.get("status") == "affected" and not _row_end(x) else None
    if not dash and not fixed and (not _WORD_RANGE.search(t) or _FLAVOUR.search(t) or _JUMBO.match(t)):
        return [x]
    if x.get("lessThan") or x.get("lessThanOrEqual"):
        # the end stands in its own field: only where the range begins is asked ("19.8 through 19.10", "prior to 9.10")
        if m := _W_SPAN.fullmatch(t):
            return [{**x, "version": m[1]}]
        if (m := _AND_OLDER.match(t)) and (last := bound_v("generic", m[1])) is not None and (end := bound_v("generic", _row_end(x))) is not None:
            # SolarWinds "2020.2.6 and previous versions < 2020.2.6 HF1" – or "2023.1 and prior versions ≤ 2023.2", where
            # the end is the fix: up to the version in words it is affected, for the rest the NVD decides
            if x.get("lessThan") and end == last:  # "2022.2.3 and previous versions < 2022.2.3": 2022.2.3 itself stays open
                return [{**x, "version": "0"}, {"version": m[1], "lessThanOrEqual": m[1], "status": "unknown", "named": True}]
            if x.get("lessThan") or end <= last:
                return [{**x, "version": "0"}]
            own = {k: v for k, v in x.items() if k != "lessThanOrEqual"}
            return [{**own, "version": "0", "lessThanOrEqual": m[1]}, {**own, "version": "0", "lessThanOrEqual": x["lessThanOrEqual"], "status": "unknown"}]
        return [{**x, "version": "0", "worded": True}] if _W_ALL_BEFORE.match(t) else [x]
    rest = {k: v for k, v in x.items() if k not in ("version", "changes")} | {"worded": True}
    if fixed:  # "Fixed in 18.0.1, 17.0.4, and 16.0.9", called "affected": the fix of each line
        ends = _W_SPLIT.split(t[fixed.end() :].rstrip(". "))
        return [{**rest, "version": "0", "lessThan": e} for e in ends] if all(re.fullmatch(_VER, e) for e in ends) else [{**x, "unread": True}]
    if dash:
        if isinstance(got := _span(t), dict) or _majors_span(*dash.groups()):
            return [{**rest, "version": dash[1], "lessThanOrEqual": dash[2]}]
        return [x]
    if x.get("status") == "unaffected" and _W_OTHERS.fullmatch(t):
        return []  # Atlassian's "All other versions" – what defaultStatus says
    t = _W_KIND.sub("", _W_LEAD.sub("", _W_NOTE.sub("", t).rstrip(". "), count=1))
    if (m := _W_FROM_BEFORE.fullmatch(t)) and (lo := bound_v("generic", m[1])) is not None and (hi := bound_v("generic", m[2])) is not None and lo < hi and hi.startswith(lo):
        return [{**rest, "version": m[1], "lessThan": m[2]}]  # FreeBSD "11.2 before 11.2-RELEASE-p4"
    out: list[dict] = []
    parts = [_W_KIND.sub("", p.strip()) for p in _W_SPLIT.split(t)]
    if len(parts) > 1 and (m := _W_BEFORE.fullmatch(parts[0])) and all(re.fullmatch(_VER, p) for p in parts[1:]):
        # "before 6.8.9 and 7.7.0" (Elastic), "prior to version 8.2.1, 8.1.2f, 7.4.2d" (Brocade): the end of each line –
        # or an end and single versions: such a version itself stays open
        k = _until_key(m[1])
        return [{**rest, "version": "0", k: e} for e in (m[2], *parts[1:])] + [{**rest, "version": e, "status": "unknown"} for e in parts[1:] if k == "lessThan"]
    older = _W_OLDER.fullmatch(parts[-1]) and parts.pop()
    for part in parts:
        if m := _W_SPAN.fullmatch(part):
            lo, hi = bound_v("generic", m[1]), bound_v("generic", m[2])
            if lo is None or hi is None or hi < lo:
                return [{**x, "unread": True}]
            out.append({**rest, "version": m[1], "lessThanOrEqual": m[2]})
        elif m := _W_UNTIL.fullmatch(part):
            out.append({**rest, "version": "0", "lessThanOrEqual": m[1]})
        elif m := _W_BEFORE.fullmatch(part):
            out.append({**rest, "version": "0", _until_key(m[1]): m[2]})
        elif m := _W_SINCE.fullmatch(part):
            out.append({**rest, "version": m[1], "lessThan": "*"})
        elif m := _W_LINE.fullmatch(part):
            out.append({**rest, "version": m[1], "lessThanOrEqual": f"{m[1]}.*"})
        elif re.fullmatch(_VER, part):
            out += [{**rest, "version": part}] if not (d := _span(part)) else [{**rest, "version": d["from"], "lessThanOrEqual": d["to"]}]
        else:
            return [{**x, "unread": True}]
    if older:
        lows = [(k, y["version"]) for y in out if (k := bound_v("generic", y["version"])) is not None]
        if not lows:
            return [{**x, "unread": True}]
        out.append({**rest, "version": "0", "lessThan": min(lows)[1]})
    return out or [{**x, "unread": True}]


_W_TOKEN = re.compile(r"(?i)(?<![\w.])v?(\d+(?:\.\d+)+(?:-[\w.]+(?:-[\w.]+)*)?)(\.[*x])?(?![\w*])")
_W_AND_OLDER = re.compile(r"(?i)\b(?:earlier|prior|below|older|lower|previous|before|up\s+to|through|until)\b")


@functools.lru_cache(maxsize=16384)
def _word_versions(text: str) -> tuple[tuple[V, bool], ...]:
    return tuple((v, bool(m[2])) for m in _W_TOKEN.finditer(text[:VTEXT_MAX]) if (v := bound_v("generic", m[1])) is not None)


def _words_name(texts: list[str], v: V) -> bool:
    """Words that could not be read name the installed release: exactly it ("SonicOSv - 6.5.4.4-44v-21-955"), its line
    ("6.1.* without content update 181 or later"), or a later one of its line and the earlier ones ("7.0.1-R1036 and
    earlier" – but not where others end the installed maintenance release already: "7.0.0.375 and earlier" for 7.0.0.376)."""
    named = [(at, line, bool(_W_AND_OLDER.search(t))) for t in texts for at, line in _word_versions(t)]
    if any(at == v or (line and v.startswith(at)) for at, line, _ in named):
        return True
    over = any(older and at < v and at.key[:3] == v.key[:3] for at, _, older in named)
    return not over and any(older and v < at and v.key[:2] == at.key[:2] for at, _, older in named)


def _halves(rows: list[dict]) -> list[dict]:
    """Records converted from the old format write a range as two rows: "5.5.0 < unspecified", "unspecified < 5.5.8"
    (Atlassian, Apache) – one range where they follow each other and fit."""
    out: list[dict] = []
    for x in rows:
        last = out[-1] if out else {}
        if str(last.get("lessThan") or "").lower() == "unspecified" and str(x.get("version") or "").lower() == "unspecified" and _row_end(x) and last.get("status") == x.get("status"):
            lo, hi = bound_v("generic", last.get("version")), bound_v("generic", _row_end(x))
            if lo is not None and hi is not None and lo < hi:
                out[-1] = {**x, "version": last["version"]}
                continue
        out.append(x)
    return out


_SUFFIX = re.compile(r"^\+[a-z]+-\d+$", re.I)


def _suffix_fixes(rows: list[dict]) -> list[dict]:
    """Grafana CVE-2024-9264: "11.0.0 < 11.0.5", changed at "+security-01" – the fix is the build 11.0.5+security-01, and
    11.0.5 itself is affected, as is 11.0.6 of the row "11.0.0 < 11.0.6" beside it, up to 11.0.6+security-01 (CISA's rows
    say so). Read as a version of its own it was 1, and every release past it fixed."""
    out: list[dict] = []
    done: dict[str, list[str]] = {}  # the start of a range → the releases fixed by a security build so far
    for x in rows:
        suffix = next((str(c.get("at")).strip() for c in x.get("changes") or [] if isinstance(c, dict) and c.get("status") == "unaffected" and _SUFFIX.match(str(c.get("at") or "").strip())), "")
        end = _row_end(x)
        if not suffix or not (v := bound_v("generic", end)) or not re.fullmatch(r"\d+\.\d+\.\d+", end):
            out.append(x)
            continue
        before = [k for e in done.get(str(x.get("version")), []) if (k := bound_v("generic", e)) is not None and k < v and k.key[:2] == v.key[:2]]
        done.setdefault(str(x.get("version")), []).append(end)
        start = f"{v.key[0]}.{v.key[1]}.{max(before).key[2] + 1}" if before else x.get("version")  # the releases after the first fixed one
        out.append({**{k: val for k, val in x.items() if k not in ("changes", "lessThanOrEqual")}, "version": start, "lessThan": f"{end}{suffix}"})
    return out


def _line_ends(x: dict) -> list[dict]:
    """"<4.4.18, <5.2.9, <6.0.7" (Mautic), "<13.0.3, <12.0.8" (Nextcloud): the fix of each release line, a row each."""
    text = x.get("version")
    if not isinstance(text, str) or _row_end(x) or text.count("<") < 2:
        return [x]
    ends = [_OP.match(p) for p in _OPS_SPLIT.split(text.strip())]
    if not all(ends) or len({m[1] for m in ends}) != 1 or ends[0][1][:1] != "<":  # "<= 3.0.0, < 3.4.5" (Traefik) is one range
        return [x]
    best: dict[tuple[int, ...], tuple[V, str]] = {}
    for m in ends:
        if (k := bound_v("generic", m[2])) is None:
            return [x]
        if k.key[:2] not in best or best[k.key[:2]][0] < k:
            best[k.key[:2]] = (k, m[2])
    return [{**x, "version": f"{ends[0][1]} {t}"} for _, t in best.values()]


_HF_LIST = re.compile(r"(?i)^(?:hf|hotfix)\s+v?\d+(?:\.\d+)+\s*(?:,|$)")  # Avamar "< HF 19.1, 19.2, 19.3": the hotfix for each of them


def _rows(raw) -> list[dict]:
    """A CVE record's "versions" as the matching reads them: one range or one version a row."""
    rows = _split_list([_with_patch(_range_row(z)) for x in raw or [] if isinstance(x, dict) and not _is_commit(x) for y in _worded(x) for z in _line_ends(y)])
    rows = [{**x, "unread": True} if _HF_LIST.match(_row_end(x)) else x for x in _halves(rows)]
    real = [x for x in rows if _row_end(x).lower() not in ("none", "null")]  # Adobe's "unspecified ≤ None" next to "≤ CF2021U5"
    return _suffix_fixes(real if any(x.get("status") == "affected" for x in real) else rows)


ROWS_READ = "_rows"


def _below_fix(product: dict, a: dict) -> object:
    """AMD's rows: "various < ComboAM4v2PI 1.2.0.cb" is the fix of a processor series – in some records the same row stands
    as "affected" and as "unaffected" (CVE-2023-31315), next to every other version "affected". What is below is affected."""
    rows = a.get("versions")
    if product.get("scheme") != "agesa" or a.get("defaultStatus") != "affected" or not isinstance(rows, list):
        return rows
    return [
        {**x, "status": "affected"} if isinstance(x, dict) and x.get("status") == "unaffected" and x.get("lessThan") not in (None, "", "*") and str(x.get("version")).lower() == "various" else x
        for x in rows
    ]


_SOON = timedelta(days=120)


def _line_unsaid(product: dict, v: V, tops: list[V]) -> bool:
    """A release line the record does not name, of a vendor whose records leave out what is out of support (the
    catalogue's older_unsaid): Citrix – every line below the named ones; "eol" (Broadcom, Spring) – a line whose support
    had ended when the newest named one came out, or ended soon after (vCenter 6.7 four days after 8.0): the record was
    written later. Broadcom does not look at what is past its general support; Spring adds it later, if at all."""
    how = product.get("older_unsaid")
    if not how or not tops:
        return False
    named, line = {k.key[:2] for k in tops}, v.key[:2]
    if how is True:
        return line < min(named)
    if line in named or line > max(named):
        return False
    from app import vendor_catalog

    lines = {k.key[:2]: r for r in vendor_catalog.product_releases(product) if (k := parse("generic", str(r.get("name") or ""))) is not None}
    if line not in lines:
        return line < min([*named, *lines])
    came = max((str(lines[n].get("releaseDate") or "") for n in named if n in lines), default="")
    if not came or not (ended := str(lines[line].get("eolFrom") or "")):
        return False
    try:
        return date.fromisoformat(ended[:10]) < date.fromisoformat(came[:10]) + _SOON
    except ValueError:
        return False  # no date: nothing to conclude from


def _read_once(product: dict, data: dict) -> dict:
    """The record with the rows of its CNA about this product as _rows reads them: a short version is judged up to PROBES
    times, the fix once more each."""
    if ROWS_READ in data or not data.get("cna"):
        return data
    names = _cna_names(product)
    blocks = []
    for src in data["cna"]:
        if isinstance(src, dict):
            named = [isinstance(a, dict) and _names_product(product, names, a) for a in src.get("affectedData") or []]
            src = {
                **src,
                "affectedData": [
                    {**a, ROWS_READ: _rows(_below_fix(product, a))} if yes else a for a, yes in zip(src.get("affectedData") or [], named, strict=True)
                ],
            }
        blocks.append(src)
    return {**data, "cna": blocks, ROWS_READ: True}


_FROM_TO = re.compile(rf"^\s*({_VER})\s*(<=?)\s*({_VER})\s*$")  # eWON "12.2 <= 13.0" (CVE-2019-25470)


def _range_row(x: dict) -> dict:
    """A range written into the version field, as GitHub's advisories and many CNAs do (">= 3.2.0, < 4.7.1", "< 25.7.0",
    "<= 2.1", "= 1.4.0") – as the CVE 5 form: version / lessThan / lessThanOrEqual. Read as one version it was
    3.2.0.4.7.1 (anything above 3.2.0 "newer than listed") and "< 25.7.0" the fixed release 25.7.0 itself ("listed as
    affected"). "> a" counts from a (rare – a itself then reads affected rather than missed). Operators in the bounds of
    a CVE 5 row ("<11 … lessThanOrEqual: <11", Mattermost) are read too. Anything else unchanged."""
    text = x.get("version")
    if isinstance(text, str) and not _row_end(x):
        text = _CHANNEL.sub("", text)
    k = "lessThan" if x.get("lessThan") else "lessThanOrEqual"
    if isinstance(x.get(k), str) and (m := re.match(r"^\s*(<=?)\s*(?:<=?\s*)?([^\s<>=]+)\s*$", x[k])):
        out = {a: b for a, b in x.items() if a not in ("lessThan", "lessThanOrEqual")}
        out["lessThan" if m[1] == "<" and k == "lessThanOrEqual" else k] = m[2]
        if isinstance(text, str) and text.strip()[:1] in ("<", ">", "="):
            out["version"] = "0" if text.strip()[:1] == "<" else text.strip().lstrip(">= ")
        return out
    if isinstance(text, str) and not _row_end(x) and (m := _FROM_TO.match(text)):
        return {**x, "version": m[1], "lessThan" if m[2] == "<" else "lessThanOrEqual": m[3]}
    if not isinstance(text, str) or x.get("lessThan") or x.get("lessThanOrEqual") or not text.strip()[:1] in "<>=":
        return x
    parts = _OPS_SPLIT.split(text.strip())
    if text.strip()[:1] == "<" and (ends := [(b, m[1], m[2]) for p in parts if (m := _OP.match(p)) and m[1][:1] == "<" and (b := bound_v("generic", m[2])) is not None]) and len(ends) == len(parts) > 1:
        _, op, val = max(ends, key=lambda e: (e[0], e[1] == "<="))  # "<= 3.5.5, <= 3.5.6" (Kirby): the highest
        return {k: v for k, v in x.items() if k != "version"} | {"version": "0", "lessThan" if op == "<" else "lessThanOrEqual": val}
    lo = hi = hie = eq = None
    for part in parts:
        m = _OP.match(part)
        if m is None:
            return x
        op, val = m.groups()
        if op in (">=", ">"):
            lo = lo or val
        elif op == "<":
            hi = hi or val
        elif op == "<=":
            hie = hie or val
        else:
            eq = eq or val
    if eq and not (lo or hi or hie):
        return {**x, "version": eq}
    if not (hi or hie):
        return x  # only a lower bound: "everything from a on" is no range this reads – left as it was (unparsed)
    out = {k: val for k, val in x.items() if k != "version"}
    out["version"] = lo or "0"
    out["lessThan" if hi else "lessThanOrEqual"] = hi or hie
    return out


def _adp_rows(blocks: list) -> list:
    """CISA's ADP rows for eval_cna: their defaultStatus "affected" sits next to a range and is no statement about every
    other version (GitLab CVE-2024-4835: 15.11 – < 17.0.1, default affected) – read as "unknown" (but Red Hat says of its
    platforms in the records of others just that, without any version: "Ansible Automation Platform 2"). And they carry the
    backslashes of the CPE: "9.3\\(10\\)" (NX-OS CVE-2024-20291). One row also stands for several products, which only its
    CPEs name ("compactlogix_5480_firmware" with the CPE of the ControlLogix 5580: CVE-2024-6077)."""

    def plain(x: object) -> object:
        return {k: t.replace("\\", "") if isinstance(t, str) else t for k, t in x.items()} if isinstance(x, dict) else x

    out = []
    for b in blocks or []:
        if not isinstance(b, dict):
            continue
        rows = [{**a, "defaultStatus": "unknown"} if isinstance(a, dict) and a.get("defaultStatus") == "affected" and (a.get("versions") or a.get("vendor") != "Red Hat") else a for a in b.get("affectedData") or []]
        rows = [{**a, "versions": [plain(x) for x in a["versions"]]} if isinstance(a, dict) and "\\" in str(a.get("versions")) and isinstance(a["versions"], list) else a for a in rows]
        out.append({**b, "affectedData": [x for a in rows for x in _of_each_cpe(a)]})
    return out


def _of_each_cpe(a: object) -> list:
    if not isinstance(a, dict) or not isinstance(a.get("cpes"), list):
        return [a]
    named = {(f[1], f[2]) for c in a["cpes"] if str(c).startswith("cpe:2.3:") and len(f := cpe_fields(str(c).replace("\\", ""))) > 2}
    own = str(a.get("product") or "").replace(" ", "_").lower()
    return [a, *({**a, "vendor": v.replace("_", " "), "product": p.replace("_", " ")} for v, p in sorted(named) if p.lower() != own)]


def eval_cna(product: dict, affected: list, v: V | None, by: str = BY_VENDOR, cna: str = "") -> Verdict | None:
    """CVE 5 affected rows (the CNA's – `by` "vendor", or "cna" with its name when the CNA is not the vendor – or
    CISA's ADP rows, `by` "adp")."""
    got = _eval_cna(product, affected, v, by)
    if got is not None and v is not None and product.get("models"):
        got = _cna_models(product, affected, v, by, got)
    if got is not None and got.status == "not_affected" and (rows := _only(affected, lambda n: n == "Vault Enterprise")):
        # skipped next to a row "Vault" (_eval_cna) – but the version typed does not say which edition it is
        ent = _eval_cna(product, rows, v, by)
        if ent is not None and ent.status == "affected":
            got = Verdict("possible", "unparsed_data", ent.fixed, note=frozenset({"contradicts"}))
    return _from(got, by, cna)


def _cna_models(product: dict, affected: list, v: V, by: str, got: Verdict) -> Verdict:
    """The rows of a product with `models`: each model counts its firmware for itself, and which one is installed nobody
    says. One row that takes the version in makes it "possibly" – a row of the whole family "affected" –, "not affected" it
    is only where every model's rows say so (S7-1500 CVE-2023-28831: 2.9.7 is the fix of 60 CPUs, 27 others need 3.0.3)."""
    each = [r for rows in _by_model(product, affected) if (r := _eval_cna(product, rows, v, by)) is not None]
    hits = [r for r in each if r.status == "affected"]
    fixes = tuple(dict.fromkeys(r.fixed for r in each if r.fixed and r.status != "not_affected"))
    fixed = _model_fix(product, v, fixes)
    if hits or got.status == "affected":
        # the NVD's analysis does not clear it either: it names some models only (Moxa CVE-2023-4929: 5110, 5150 and 5230 of 13)
        firm = _eval_cna(product, _only(affected, _family), v, by) if got.status == "affected" else None
        if firm is not None and firm.status == "affected":
            return Verdict(firm.status, firm.reason, fixed, firm.detail, firm.note, fixes)
        return Verdict("possible", "unparsed_data", fixed, note=frozenset({"contradicts"}), fixes=fixes)
    if got.status == "not_affected" and (unsure := next((r for r in each if r.status != "not_affected"), None)) is not None:
        return Verdict("possible", unsure.reason, fixed, unsure.detail, unsure.note, fixes)
    return Verdict(got.status, got.reason, fixed if got.fixed else None, got.detail, got.note, fixes)


def _by_model(product: dict, affected: list) -> list[list]:
    """The rows of each model (Siemens' release lines of one belong together) – of models with the same rows only one."""
    names = _cna_names(product)
    models: dict[str, list[dict]] = {}
    for s in affected or []:
        for a in (s.get("affectedData") or []) if isinstance(s, dict) else []:
            if isinstance(a, dict) and _names_product(product, names, a):
                vendor, name = str(a.get("vendor") or ""), str(a.get("product") or "")
                models.setdefault(siemens_line(vendor, name)[0].lower(), []).append({**s, "affectedData": [a]})
    out: dict[str, list[dict]] = {}
    for rows in models.values():
        said = [(siemens_line(str(a.get("vendor") or ""), str(a.get("product") or ""))[1], a.get("defaultStatus"), a.get("versions"), bool(a.get("cut") or s.get("cut"))) for s in rows for a in s["affectedData"]]
        out.setdefault(json.dumps(said, sort_keys=True, default=str), rows)
    return list(out.values())


def _model_fix(product: dict, v: V, fixes: Iterable[str]) -> str | None:
    """The fix to show for a product with `models`: one of the installed main line (S7-1500 3.0.1: 3.0.3, not the Software
    Controller's 21.9.7). Where the models need different ones the one of the installed line, else none."""
    scheme = product.get("scheme") or "generic"
    found: dict[V, str] = {}
    for text in fixes:
        if (f := _cna_version(scheme, text)) is not None and f > v:
            found.setdefault(f, text)
    for n in (1, 2):
        if v.key[0] < DATE_FROM:  # (Samsung's releases are months: the next year is no other line)
            found = {f: text for f, text in found.items() if f.key[:n] == v.key[:n]}
        if len(found) < 2:
            break
    return next(iter(found.values())) if len(found) == 1 else None


def _only(affected: list, name) -> list:  # noqa: ANN001
    """The affected rows whose product name passes."""
    out = [{**s, "affectedData": [a for a in s.get("affectedData") or [] if isinstance(a, dict) and name(a.get("product"))]} for s in affected or [] if isinstance(s, dict)]
    return [s for s in out if s["affectedData"]]


def _family(name) -> bool:
    """"SIMATIC S7-1500 CPU family (incl. SIPLUS variants)": all the models of a product together."""
    return " family" in str(name or "").lower()


_COMMIT = re.compile(r"(?i)^(?=.*[a-f]|.{20})[0-9a-f]{7,64}$")


def _is_commit(x: dict) -> bool:
    """A row that names commits, not releases: versionType "git" with a hash at either end (or no version at all)."""
    if str(x.get("versionType") or "").lower() != "git":
        return False
    texts = [str(x.get(k) or "").strip() for k in ("version", "lessThan", "lessThanOrEqual")]
    return any(_COMMIT.match(t) for t in texts) or all(t in _OPEN for t in texts)


def _packages_only(a: dict) -> bool:
    """A row of Red Hat about one of its platforms: its versions are those of the packages and images inside
    ("4:4.9.4-14.rhaos4.16.el8", "1778036641", "sha256:…") – or there is none, only "affected" for "OpenShift Container
    Platform 4". No release of the product can be compared with it. (Mozilla writes "rpm" next to Firefox' own versions.)"""
    return a.get("vendor") == "Red Hat" and all(
        str(x.get("versionType") or "").lower() == "rpm" or str(x.get("version") or "").startswith("sha256:") for x in a.get("versions") or [] if isinstance(x, dict)
    )


NO_VENDOR = {(), ("n", "a"), ("na",), ("unknown",), ("unspecified",), ("none",)}


def _vendor_fits(vendor: str, prod: str, wv: str, want: str) -> bool:
    """The vendor of a CNA row is the wanted one. Rows without a vendor (Red Hat's and others' "packageName: keycloak",
    VMware's "n/a / VMware vCenter Server") count by their product name: with the vendor's name in front, or exactly
    the wanted name where that is a name of its own ("openssh", "Keycloak" – not "Server" or "Core") or the catalogue
    names the row without a vendor itself ("n/a / ESXi")."""
    got = _norm(vendor)
    if want.endswith("*"):
        return got == _norm(wv)
    if got not in NO_VENDOR:
        # (a CPE writes the vendor as one word: "redhat" for "Red Hat")
        return got[:1] == _norm(wv)[:1] or name_matches(vendor, wv) or "".join(got) == wv.lower()
    p, w, v = _norm(prod), _norm(want), _norm(wv)
    if v and p[:1] == v[:1] and len(p) > 1:
        return True
    return p == w and (v in NO_VENDOR or p[:1] == v[:1] or (len("".join(w)) >= 5 and not set(w) <= _COMMON_WORDS))


_COMMON_WORDS = frozenset(
    "access agent analyzer api app application backup bridge browser center central chat client cloud cluster common connect connector console container "
    "control controller core database desktop director directory dns document edge endpoint engine enterprise essentials files firewall "
    "foundation framework gateway identity ios kernel library mail manager mobile monitor network office operator orchestrator platform player plugin portal "
    "protect proxy reader remote router runtime scanner security server service services software standard storage studio suite support switch "
    "system tools vault view viewer web windows workspace workstation".split()
)


def _names_product(product: dict, names: list[tuple[str, str]], a: dict) -> bool:
    """A CNA row is about this product (its name and vendor), and not about another one the names would take."""
    vendor, prod = str(a.get("vendor") or ""), str(a.get("product") or "")
    if not any(cna_named(vendor, prod, wv, want) and _vendor_fits(vendor, prod, wv, want) for wv, want in names):
        return False
    if product.get("scheme") == "distro" and vendor == "Red Hat":
        return False  # RHEL: thousands of package rows – a distribution is judged by its release line
    return not any(name_matches(prod, n, vendor) for n in product.get("excluded_names") or [])  # Dovecot: OX Dovecot Pro


def _row_end(x: dict) -> str:
    """The upper bound of a range row as a version: Dell's "7.30.10.50 or later" – fixed in that version (or a later
    one). A list ("24.2R1-S2, 24.2R2") was reduced to the installed line's by _own_ends."""
    return re.sub(r"(?i)\s+or\s+later\s*$", "", str(x.get("lessThan") or x.get("lessThanOrEqual") or "")).strip()


def _one_per_line(scheme: str, rows: list[dict], v: V) -> bool:
    """Affected releases only, without a range, and a single one of the installed version's line."""
    if any(x.get("status") != "affected" or _row_end(x) for x in rows):
        return False
    line = (*v.key, 0)[:2]  # "14" for an installed 14.0
    return sum((o := _cna_version(scheme, x.get("version"))) is not None and (*o.key, 0)[:2] == line for x in rows) == 1


def _pan_end(x: dict, v: V) -> dict | None:
    """A PAN-OS row of the installed release line with the one fix that counts for the installed version. Palo Alto
    fixes a line in several maintenance releases at once and writes them as the end ("11.2.10-h2, 11.2.7-h8,
    11.2.4-h15"), as the row's changes, or some here and some there (CVE-2025-0133: end 11.1.6-h14, change
    11.1.10-h1). Each is the fix for the releases up to its own: 11.2.5 to 11.2.7 go to 11.2.7-h8 – so the first one
    whose maintenance release is not below the installed one; above all of them it is fixed ("and all later
    versions"). None: not such a row (another line, a change that is no fix, an end that cannot be read)."""
    if x.get("status") != "affected" or x.get("lessThanOrEqual"):
        return None
    start = _cna_version("panos", x.get("version"))
    if start is None or start.key[:2] != v.key[:2] or v.depth < 3:
        return None
    changes = x.get("changes") or []
    if any(not isinstance(c, dict) or c.get("status") != "unaffected" for c in changes):
        return None
    texts = [t.strip() for t in str(x.get("lessThan") or "").split(",") if t.strip()] + [str(c.get("at") or "").strip() for c in changes]
    ends = [_cna_version("panos", t) for t in texts]
    if not ends or any(e is None or e.key[:2] != v.key[:2] or e.depth < 3 for e in ends):
        return None
    base = v.key[:3]
    end = min((e for e in ends if e.key[:3] >= base), default=None, key=lambda e: e.key) or max(ends, key=lambda e: e.key)
    return {k: val for k, val in x.items() if k != "changes"} | {"lessThan": end.text, "whole_line": True}


@functools.lru_cache(maxsize=16384)
def _listed_ends(scheme: str, text: str) -> tuple[tuple[V, str], ...]:
    """The fixed releases an upper bound lists, in order – the same text is asked for every version and probe."""
    return tuple(sorted((e, p) for p in (_row_end({"lessThan": t}) for t in text.split(",")) if p and (e := _cna_version(scheme, p)) is not None))


def _own_ends(scheme: str, rows: list[dict], v: V) -> list[dict]:
    """Rows whose upper bound lists several fixed releases: of those in the installed version's line the first
    (Juniper "24.2R1-S2, 24.2R2" – the second is a later one of the line), else the next one above it, else the highest
    (TeamCity "2026.3, 2026.2.3, 2026.1.7", Flink "1.20.4,2.0.2,2.1.2"). PAN-OS: _pan_end."""
    out: list[dict] = []
    for x in rows:
        if scheme == "panos" and (own := _pan_end(x, v)) is not None:
            out.append(own)
            continue
        k = "lessThan" if x.get("lessThan") else "lessThanOrEqual"
        text = x.get(k)
        if isinstance(text, str) and "," in text:
            ends = _listed_ends(scheme, text)
            mine = [(e, p) for e, p in ends if e.key[:2] == v.key[:2]]
            if scheme != "junos" and len({e.key[:3] for e, _ in mine}) > 1:
                # several fixed releases of one line (Adobe Commerce "2.4.9-p1, 2.4.8-p3, 2.4.7-p8"): that of the installed
                # one, else the next one above it
                mine = [(e, p) for e, p in mine if e.key[:3] >= v.key[:3]] or mine[-1:]
            mine = [p for _, p in mine] or [p for e, p in ends if e > v] or [p for _, p in ends[-1:]]
            x = {**x, k: mine[0] if mine else text.split(",")[0].strip()}
        out.append(x)
    return out


@dataclass
class _Open:
    """The rows of a record without a lower bound ("< 14.7.5", "< 15.4"), each the fix of one release line – Apple and
    others write one per line, also in blocks of their own. The end of the installed line decides; read one by one
    "< 15.4" made a patched 14.7.5 affected."""

    end: V | None = None  # the end that speaks for the installed version (None: it is newer than all of them)
    unsure: bool = False  # between the lines: above the fix of an older line of its major version, below the next one


def _open_line(v: V, ends: list[tuple[V, int]]) -> _Open | None:
    """`ends`: (end, block). None: fewer than two lines – each row counts as it is written."""
    if len({e.key[:2] for e, _ in ends}) < 2:
        return None
    mine = min((e.key[:2] for e, _ in ends if e.key[:2] >= v.key[:2]), default=None)
    if mine is None:
        return _Open()
    end = max(e for e, _ in ends if e.key[:2] == mine)
    if v < end:
        return _Open(end, any(e.key[:1] == v.key[:1] and e <= v for e, _ in ends))
    # fixed in its own line – but a higher fix of the same major version from another block may be another platform's
    # ("Windows < 6.3.0", "macOS < 6.2.10"): not sure then
    blocks = {i for e, i in ends if e == end}
    return _Open(end, any(e > v and e.key[:1] == v.key[:1] and i not in blocks for e, i in ends))


def _ends_in_own(product: dict, ed: dict, rows: list[dict], v: V) -> bool:
    """A row of another edition whose fix is a build of the installed one: Dynamics 365 "version 9.0", 9.0.0 < 9.1.0044.0015."""
    scheme = product.get("scheme") or "generic"
    mine = next((e for e in product.get("editions") or [] if in_edition(scheme, e, v)), None)
    ends = [e for x in rows if (e := _cna_version(scheme, x.get("lessThan"))) is not None]
    return mine is not None and bool(ends) and not any(in_edition(scheme, ed, e) for e in ends) and any(in_edition(scheme, mine, e) for e in ends)


def _own_series(rows: list[dict], v: V) -> list[dict]:
    """AMD numbers the firmware of each processor series for itself: 1.0.0.6 is Turin's fix, Milan's is 1.0.0.H (CVE-2025-0033).
    Only the rows of the installed version's series count – none for a number alone."""
    mine = agesa_series(v.text)
    own = [x for x in rows if mine and mine in (agesa_series(str(x.get("version") or "")), agesa_series(_row_end(x)))]
    return [{**x, "version": "0"} if _row_end(x) and _cna_version("agesa", x.get("version")) is None else x for x in own]  # "various < MilanPI 1.0.0.D"


def _eval_cna(product: dict, affected: list, v: V | None, by: str = BY_VENDOR) -> Verdict | None:
    scheme = product.get("scheme") or "generic"
    names = _cna_names(product)
    results: list[Verdict] = []
    relevant = False
    cut = False  # a list that was cut when it was stored: what it does not name may have been in the rest
    fix_had = False  # the version is the fix a row names, or a later build of it ("R36 P4", "8.3 P3")
    tops: list[V] = []
    fixes: list[V] = []
    # Windows: a row is about the build its end names – older records begin each at 10.0.0 ("Windows 11 version 21H2":
    # "10.0.0 < 10.0.22000.1455" says nothing about 10.0.17763)
    depth = int(product.get("line_depth") or (3 if scheme == "windows" else 0))
    lines_named: set[tuple[int, ...]] = set()  # line_depth: the lines the record has rows for (Exchange's CUs)
    edition_skipped = False
    spoke = False  # a row that speaks for the installed version's edition / line
    blocks: list[tuple[dict, list[dict]]] = []
    by_line: list[dict] = []  # the rows of Siemens' release lines, read together ("WinCC V8.0", "WinCC V8.1")
    in_name: dict[str, tuple[list[V], list[dict]]] = {}  # … and those of other vendors, by the name without the line
    packages = False  # a row that says "affected", with the versions of packages only
    nobody = not any(  # the record calls nothing at all affected
        isinstance(a, dict) and (a.get("defaultStatus") == "affected" or any(isinstance(x, dict) and x.get("status") == "affected" for x in a.get("versions") or []))
        for src in affected or []
        if isinstance(src, dict)
        for a in src.get("affectedData") or []
    )
    vault = {str(a.get("product")).lower() for s in affected or [] if isinstance(s, dict) for a in s.get("affectedData") or [] if isinstance(a, dict) and a.get("vendor") == "HashiCorp"} & {"vault", "vault enterprise"}
    for src in affected or []:
        for a in (src.get("affectedData") or []) if isinstance(src, dict) else []:
            if not isinstance(a, dict) or not _names_product(product, names, a):
                continue
            raw = [x for x in a.get("versions") or [] if isinstance(x, dict)]
            # commit ranges (the Linux kernel's versionType "git": "6fa01ccd… < 8dbed691…") say nothing about a release –
            # read as versions they were an "affected, fix 8dbed691…" for every kernel; the semver rows decide
            # (but many CNAs write "git" next to plain versions: Zabbix "7.0.0 – 7.0.13", Symfony, wolfSSL – those count)
            versions = a[ROWS_READ] if ROWS_READ in a else _rows(_below_fix(product, a))
            if raw and not versions:
                continue
            if not any(x.get("status") == "affected" for x in versions) and a.get("defaultStatus") != "affected":
                if not _names_fixes(versions, a.get("defaultStatus"), nobody):
                    continue
            relevant = True
            if v is None:
                continue
            if _packages_only(a):
                packages = True
                continue
            if len(vault) > 1 and str(a.get("product") or "").lower() == "vault enterprise":
                continue  # "Vault < 1.21.0" next to "Vault Enterprise < 1.21.2" – whose versions are written "1.21.0+ent"
            ed = edition_of(product, str(a.get("product") or ""))
            if ed is not None and not in_edition(scheme, ed, v) and not _ends_in_own(product, ed, versions, v):
                edition_skipped = True
                continue  # SharePoint 2019's row for an installed 2016 build
            cut = cut or bool(a.get("cut") or src.get("cut"))
            if scheme == "agesa" and not (versions := _own_series(versions, v)):
                continue
            versions = _own_way(product, a, versions, v)
            if (own := named_line(product, a, versions)) is not None:
                if own[0] not in in_name:
                    in_name[own[0]] = ([], [])
                    blocks.append((a, in_name[own[0]][1]))
                in_name[own[0]][0].append(at := V(tuple(int(p) for p in own[1].split(".")), own[1]))
                if v.startswith(at) and any(x.get("counted") for x in own[2]) and (v.depth < 3 or (at.depth == 1 and v.key[1] != 0)):
                    results.append(Verdict("possible", "other_scale"))  # "15 Update 1" against builds of Cyber Protect 15
                    continue
                # in its own line a row begins where it always did: with the first version
                in_name[own[0]][1].extend({**x, "version": "0", "from_first": False} if x.get("from_first") and v.startswith(at) else x for x in own[2])
                continue
            if line := siemens_line(str(a.get("vendor") or ""), str(a.get("product") or ""))[1]:
                if not by_line:
                    blocks.append((a, by_line))
                by_line += [_within_line(x, line) for x in versions]
                continue
            blocks.append((a, _own_ends(scheme, versions, v)))
    if not relevant:
        return None
    if v is not None and packages and not blocks:
        return Verdict("possible", "unparsed_data")
    if scheme == "agesa" and v is not None and not blocks:
        return Verdict("possible", "not_listed")  # the series is not said, or the record does not name it
    if v is None:
        return Verdict("unversioned", "unversioned")
    # what the rows say together: a row alone may be open where another one of the same product is not
    starts: list[V] = []  # where the affected ranges with an end begin
    own_lines: set[tuple[int, ...]] = set()  # the release lines a (sound) range begins or ends in
    ends: list[tuple[V, int]] = []  # the ends of those without a beginning
    sound = False  # a range that begins below its end
    vmw: set[V] = set()  # ESXi: the fix of the installed update ("8.0 U2d" next to "8.0 U3d")
    special: set[tuple[int, ...]] = set()  # the lines with rows for the installed FIPS/NDcPP build
    mine_flav = _flavours(v.text)
    any_end = any(_row_end(x) or x.get("changes") for _, versions in blocks for x in versions)
    for i, (_a, versions) in enumerate(blocks):
        for x in versions:
            if x.get("status") != "affected" or not (x.get("lessThan") or x.get("lessThanOrEqual")):
                continue
            if flav := _flavours(f"{x.get('version')} {_row_end(x)}"):
                if flav & mine_flav and (k := _cna_version(scheme, _unflavoured(x.get("version"))) or _cna_version(scheme, _unflavoured(_row_end(x)))) is not None:
                    special.add(k.key[:2])
                continue
            end = _cna_version(scheme, _row_end(x))
            if end is None:
                continue
            start = _cna_version(scheme, x.get("version"))
            if start is None or end > start:
                sound = True
                own_lines |= {at.key[:2] for at in (start, end) if at is not None}
            if start is not None:
                starts.append(start)
            elif str(x.get("version") or "").strip() in _OPEN and not depth and not other_scale(_row_end(x), v, scheme):
                ends.append((end, i))
            if scheme == "vmware" and "lessThan" in x and end.key[:3] == (v.key + (0, 0, 0))[:3] and end.depth > 3:
                vmw.add(end)
    open_line = _open_line(v, ends)
    unsaid = by != "adp" and any(a.get("defaultStatus") == "unknown" for a, _ in blocks)  # (an ADP's is set by _adp_rows)
    # a row names something above the version in its own line (Linux: "6.6.160 and up" for an installed 6.6.37, where the
    # NVD still says "< 6.6.37"; Ivanti Avalanche: fixed in 6.4.7, the NVD's range ends before 6.4.6)
    named_above = any(
        k is not None and k.key[:2] == v.key[:2] and k > v for _, versions in blocks for x in versions for k in (_cna_version(scheme, x.get("version")), _cna_version(scheme, _row_end(x)))
    )
    if packages:
        results.append(Verdict("possible", "unparsed_data"))
    words: list[str] = []  # the affected rows in words nobody could read
    fix_tops: set[V] = set()  # those of `tops` that are a fix ("< 5.0"), not the last affected version known
    line_fixed = False  # past the fix of the installed release line – which another range may still take in
    fixed_here = False  # a row names the fixed build of exactly the installed release (Grafana's "+security-02")
    flavoured = v.key[:2] in special  # a FIPS build: its own rows decide, not the standard ones
    for a, versions in blocks:
        mine = next((lines for lines, rows in in_name.values() if rows is versions), [])
        if mine and not any(v.startswith(n) for n in mine) and a.get("defaultStatus") != "affected" and any(x.get("from_first" if v < max(mine) else "counted") for x in versions):
            # "ColdFusion 2023": 0 ≤ 2023.0.25 – taken by its numbers it begins before 2021, by the name it is about 2023
            # only; "Cyber Protect 15 < 35979": whether that build fixes 16 as well, nobody says
            tops += [t for x in versions for k in ("version", "lessThan", "lessThanOrEqual") if (t := _cna_version(scheme, x.get(k))) is not None]
            results.append(Verdict("possible", "line_not_listed"))
            spoke = True
            continue
        matched = False
        row_spoke = False
        past_end = at_fix = False
        alone: bool | None = None  # one release of the line listed, no range – asked for once
        up_to = False  # … of one row that says "everything up to X"
        hpe = str(a.get("vendor") or "").startswith(_DEFAULT_ANYWAY)
        last_named = False  # below the one release a row names as beginning and end ("9.1R18 ≤ 9.1R18")
        above_fix = False  # above the end of an affected range of the installed version's line: fixed there
        # NetScaler writes FIPS/NDcPP builds as lines of their own ("13.1-FIPS"): for a standard build they count
        # only where the record has no standard row for that line (12.1 – then they stay "possibly")
        plain = {
            k.key[:2]
            for x in versions
            if not _flavours(f"{x.get('version')} {_row_end(x)}") and (k := _cna_version(scheme, x.get("version")) or _cna_version(scheme, _row_end(x))) is not None
        }
        # (only exclusive ends: Fortinet's "7.4.0 – ≤ 7.4.4" next to "7.6.0" names the last affected release of each line)
        has_ranges = any(x.get("status") == "affected" and x.get("lessThan") for x in versions)
        ranged = [x for x in versions if x.get("status") == "affected" and _row_end(x)]
        line_starts = [k for x in ranged if x.get("line_start") and (k := _cna_version(scheme, x.get("version"))) is not None and (e := _cna_version(scheme, _row_end(x))) is not None and e.startswith(k)]
        fixed_builds = [e for x in ranged if x.get("lessThan") and _FIX_BUILD.search(_row_end(x)) and (e := _cna_version(scheme, _row_end(x))) is not None]
        named_fixes: list[V] | None = None  # the fixed versions of the rows – asked for once
        hotfixes = [e for x in ranged if scheme == "panos" and x.get("lessThan") and _HOTFIX.search(_row_end(x)) and (e := _cna_version(scheme, _row_end(x))) is not None and e.key[:3] == v.key[:3]]
        line_over: bool | None = None  # the last affected release of the installed line lies below the version – asked for once
        for x in versions:
            status = x.get("status")
            start_text = x.get("version")
            end_text = x.get("lessThan") or x.get("lessThanOrEqual")
            if x.get("unread"):
                # a range in words nobody could read – which may name the installed release all the same (_nvd_verdict)
                if status == "affected":
                    words.append(str(start_text or ""))
                results.append(Verdict("possible", "unparsed_data"))
                continue
            incl = "lessThanOrEqual" in x and "lessThan" not in x
            flavour = _flavours(f"{start_text} {end_text}")
            if flavour and not flavour & mine_flav:
                own = _cna_version(scheme, _unflavoured(start_text)) or _cna_version(scheme, _unflavoured(_row_end(x)))
                if own is None or own.key[:2] != v.key[:2] or own.key[:2] in plain:
                    continue  # 13.1-FIPS next to 13.1 (or another line): says nothing about a standard build
                results.append(Verdict("possible", "unparsed_data"))  # 12.1: only its FIPS builds are named
                continue
            if flavoured and not flavour:
                continue
            base = _unflavoured(start_text).strip(" -")
            if end_text:
                end_text = _unflavoured(_row_end(x)) if flavour else _row_end(x)
            if end_text and _TWO.match(base) and _TWO.match(end_text) and (x.get("versionType") == "patch" or "netscaler" in (product.get("normalize") or ())) and not end_text.startswith(base):
                # NetScaler: version "14.1", lessThan "8.50" – the build within the line: below 14.1-8.50 (whatever its
                # versionType says; others call plain versions a "patch": Concrete CMS 9.0.0 < 9.4.3)
                end_text = f"{base}-{end_text}"
            if end_text:
                line = end_text.endswith(".*")
                start = _cna_version(scheme, base if flavour else start_text)
                if start is None and hpe and (m := _HPE_LINE.match(str(start_text or ""))):
                    start = _cna_version(scheme, m[1])
                end = None if end_text == "*" else _cna_version(scheme, end_text)
                if (start is None and str(start_text or "").strip() not in _OPEN) or (end is None and end_text != "*"):
                    # "15.9.0 < publication" (Microsoft): no end to be read – but it begins in the installed line; "? < h6.0.0.3397
                    # build 20260206" (QNAP): no beginning – but it ends above the version in its line
                    begun = start is not None and v >= start and v.key[:2] == start.key[:2]
                    ends_above = start is None and end is not None and v < end and v.key[:2] == end.key[:2]
                    results.append(Verdict("possible", "unparsed_data", note=frozenset({"named"} if status == "affected" and (begun or ends_above) else ())))
                    continue
                if hpe and start is not None and not any(start.key):
                    start = None  # "0.0.0.0 ≤ 3.4.1.0" (Instant On): everything up to the last affected release
                if any(_PART.match(str(t or "").strip()) for t in (start_text, end_text)) and v.text[:1].isdigit():
                    results.append(Verdict("possible", "unparsed_data"))  # "< SigPack 3598", "< build_37758": no release
                    continue
                if other_scale(end_text, v, scheme) or other_scale(str(start_text or ""), v, scheme):
                    # Azure DevOps Server "< 20230601.3" (a build named by its date) for 2022.2 Patch 12: not
                    # comparable – and no "not affected" of NVD's listed patches outweighs it (not unparsed_data)
                    results.append(Verdict("possible", "other_scale"))
                    continue
                if depth and end is not None:
                    lines_named.add(end.key[:depth])
                    if (v.key + (0,) * depth)[:depth] != (end.key + (0,) * depth)[:depth]:
                        continue  # Exchange: the row of 2019 CU15 says nothing about a CU14 build
                row_spoke = True
                if status == "affected" and start is not None and _portable(str(start_text), start, v):
                    matched = True
                    results.append(Verdict("possible", "short_version"))
                    continue
                if status == "affected" and start is not None and v.key[:2] == start.key[:2] and _FIX_BUILD.search(str(start_text)):
                    # Grafana CVE-2025-4123 "11.6.1+security-01 < 11.6.2": the fixed build as the start of the range
                    matched = True
                    results.append(Verdict("possible", "unparsed_data"))
                    continue
                if x.get("named_patch") and start is not None and v.key[:1] == start.key[:1] and (v.depth > start.depth + 1 or v.key[start.depth : start.depth + 1] >= (1000,)):
                    matched = True
                    results.append(Verdict("possible", "unparsed_data"))
                    continue
                if status == "affected" and end is not None and end == start and not line and v < end and (not sound or v.key[:2] == end.key[:2]) and end.depth == start.depth:
                    # Ivanti, HackerOne: the last affected release, or the first fixed one ("12.1.0.0 < 12.1.0.0") – of the
                    # older ones the row says nothing (next to ranges it is only its line's: Fortinet "7.6.0 ≤ 7.6.0") – but
                    # MongoDB's "8.1 ≤ 8.1.0" is a range that begins with its line
                    if line_over is None:
                        # React "19.0.2 ≤ 19.0.2" for 19.0.3, next to 19.1.3 (Ivanti's 11.9.0.0 stands for later 11.9.0.x and 11.9.1.x too)
                        line_over = not str(product.get("vendor") or "").startswith("Ivanti") and any(
                            (e := _cna_version(scheme, _row_end(y))) is not None and e < v and e.depth > 2 and e.key[:2] == v.key[:2] for y in ranged
                        )
                    last_named = last_named or not line_over
                if status == "affected" and start is not None and end is not None and not line and (end < start or (end == start and not incl)):
                    # an empty range ("4.22.0 < 4.21.5", Samba): a slip – for that release line, and for what lies between
                    # its two ends and has no row of its own, the record decides nothing
                    if v.key[:2] == start.key[:2] or (end <= v <= start and v.key[:2] not in own_lines):
                        matched = True
                        # (right below a first fixed release named twice: nothing else in the record clears it)
                        results.append(Verdict("possible", "unparsed_data", note=frozenset({"named"} if end == start and v < end else ())))
                    if end == start:
                        tops.append(end)  # Chrome 151 for "150.0.7871.47 < 150.0.7871.47": newer than all the record names
                    continue
                if end is not None:
                    tops.append(end)
                    if not incl and not line and status == "affected":
                        fix_tops.add(end)
                if status == "affected" and x.get("line_start") and start is not None and any(k.startswith(start) and k.depth > start.depth and v.startswith(k) for k in line_starts):
                    continue  # Camel "4.x ≤ 4.3.0" next to "4.0.x ≤ 4.0.3" for an installed 4.0: that line has its own row
                if status == "affected" and end is None and start is not None and not x.get("changes") and any(start < k <= v for k in starts):
                    continue  # "1.7 < *" next to "3.0 < 3.4.1" (Traefik): the later line has its own row, with its fix
                if status == "affected" and vmw and end is not None and end not in vmw:
                    continue  # ESXi "8.0 < 8.0 U3d" for an installed 8.0 U2d: its own update has a fix
                if flavoured and start is None and end is not None and end.key[:2] != v.key[:2]:
                    continue  # the FIPS build line of another release
                if status == "affected" and start is None and end is not None and open_line is not None and not flavour:
                    if end != open_line.end:
                        continue  # another line's fix
                    if open_line.unsure:
                        matched = True
                        results.append(Verdict("possible", "line_not_listed", end.text if end > v and not incl else None))
                        continue
                if status == "affected" and scheme == "ivanti" and incl and end is not None and v > end and v.key[: 2 if start == end else 3] == end.key[: 2 if start == end else 3] and not any(end.key[3:]):
                    # "≤ 22.6R2" for an installed 22.6R2.1 (CVE-2023-46805, exploited, fixed in 22.6R2.3): whether the
                    # sub-releases are meant, the record does not say – nor, where it only names the last affected release
                    # of a line ("22.6R1 ≤ 22.6R1" for Policy Secure), whether a later one of it is fixed
                    matched = True
                    results.append(Verdict("possible", "imprecise"))
                    continue
                if status == "affected" and start is not None and v <= start and x.get("changes") and _before_start(scheme, x["changes"], start):
                    matched = True
                    results.append(Verdict("possible", "unparsed_data"))
                    continue
                inside = (start is None or v >= start) and (end is None or upto(v, end, incl, line))
                if inside and status == "affected" and incl and end is not None and v > end:
                    # in it only as a build of its end: Grafana's "12.4.0 ≤ 12.4.3" next to "12.4.3 < 12.4.3+security-02",
                    # Adobe's "≤ 2.4.9" next to "2.4.9-2026-jul", unaffected – a row of its own says where 12.4.3 is fixed
                    if named_fixes is None:
                        texts = [_row_end(y) for y in ranged if y.get("lessThan")] + [t for y in versions if y.get("status") == "unaffected" and not _row_end(y) for t in str(y.get("version") or "").split(",")]
                        named_fixes = [k for t in texts if (k := _cna_version(scheme, t.strip())) is not None]
                    inside = not any(k.startswith(end) and k.depth > end.depth and v >= k for k in named_fixes)
                if inside and status == "affected" and hotfixes and end is not None and end.key[:3] != v.key[:3] and all(v >= k for k in hotfixes):
                    inside = False  # PAN-OS "10.1 < 10.1.11" next to "10.1 < 10.1.10-h1": 10.1.10 has its fix from -h1 on
                if inside and status == "affected" and end is not None and _build_unsaid(scheme, end_text, v):
                    matched = True
                    results.append(Verdict("possible", "build_number_needed", None if incl else end.text, note=frozenset({"build_unsaid"})))
                    continue
                if not inside and status == "affected" and end is not None and not incl and v >= end and (late := _late_fix(scheme, x.get("changes"), v, end)) is not None:
                    matched = True
                    results.append(Verdict("possible", "unparsed_data", late.text))
                    continue
                if not inside:
                    if status == "affected" and end is not None and not incl and not line and (v == end or (v > end and v.depth == end.depth > 1 and v.key[:-1] == end.key[:-1])):
                        fix_had = True
                    if status == "affected" and x.get("changes") and end is not None and v > end and v.key[:2] == end.key[:2] and _apply_changes(scheme, status, x["changes"], v, end) == "unaffected":
                        above_fix = True  # Zabbix "6.0.0 ≤ 6.0.17", unaffected from 6.0.18rc1 on
                    if status == "affected" and end is not None and not incl and not line and v >= end and end.depth > 2 and end.key[:2] == v.key[:2] and (start is None or v >= start):
                        line_fixed = True
                    at_fix = at_fix or (status == "affected" and end is not None and not incl and not line and v == end)
                    if status == "affected" and end is not None and v >= end:
                        # past the end of its own line, or of the one range over everything (_nvd_verdict)
                        alone = start is None and sum(y.get("status") == "affected" for y in versions) == 1
                        up_to = up_to or alone
                        past_end = past_end or alone or (len(end.key) > 2 and end.key[:2] == v.key[:2])
                    if status == "affected" and end is not None and not incl and not line and len(end.key) >= 3 and (start is None or v >= start) and (scheme == "build" or x.get("whole_line") or _same_line(v, end)) or (
                        status == "affected" and end is not None and not incl and not line and scheme == "generic" and a.get("defaultStatus") != "affected" and end.depth == v.depth == 2 and start is not None and v >= end and start.key == (v.key[0], 0) and start.key[0] == end.key[0] and len(ranged) > 1
                    ):
                        # only an exclusive bound is a fix ("< 12.9.8"); "≤ 12.9.7" or "≤ 12.9.*" names the last
                        # affected release known – above it the defaultStatus still speaks; a two-part end ("< 12.9")
                        # is no fix of the whole major line 12 (12.10.1): the defaultStatus decides
                        above_fix = True  # GitLab ">=12.8, <12.9.8" for 12.9.8, PAN-OS "12.2.0 < 12.2.4" for 12.2.4-h1
                    continue
                matched = True
                st = _apply_changes(scheme, status, x.get("changes"), v, end)
                if st == "affected":
                    if end is not None and not incl and not line:
                        fixes.append(end)
                        fixed_here = fixed_here or end in fixed_builds
                    detail = {"after": end.text} if incl and end else {}
                    note = set()
                    if start is not None and start.key[:2] == v.key[:2]:
                        note.add("own_start")  # the range begins in the installed release line – it was meant (_other_line)
                    elif end is not None and end.key[:2] != v.key[:2]:
                        note.add("other_end")  # it ends in a later line
                    if incl and end is not None and v > end:
                        note.add("by_prefix")  # Veeam "≤ 12.3" for 12.3.1.1139: the record does not name the build
                    if incl and end is not None and v == end:
                        note.add("last")
                    if start is None and end is not None and end.key[:3] != v.key[:3]:
                        note.add("later_end")
                    if x.get("worded"):
                        note.add("worded")
                        if end is None:
                            note.add("no_end")  # Samba "4.1 and newer"
                        elif x.get("lines") or (start is None and end.key[:2] != v.key[:2]) or (start is not None and start.depth <= 2 and end.depth <= 2):
                            note.add("lines")  # "8.0.19 and prior" for a 5.7, "v9.6 to v14": it names release lines, not releases
                    to = end.text if end is not None and not incl and not line else None
                    if to is None and incl and end is not None and not line and (next_one := _next_unaffected(scheme, versions, end)) is not None:
                        to = next_one.text  # ColdFusion 2025 "0 ≤ 14" next to "15", unaffected: the fix, by the vendor's word
                        fixes.append(next_one)
                    results.append(Verdict("affected", "in_range", to, detail, frozenset(note)))
                elif st == "unaffected":
                    results.append(Verdict("not_affected", "fixed"))
                else:
                    # "unknown" – or a fix we cannot read
                    results.append(Verdict("possible", "unparsed_data", note=frozenset({"named"} if x.get("named") else ())))
            elif x.get("changes") and (start := _cna_version(scheme, start_text)) is not None:
                # PAN-OS writes "from 12.1.0 on, fixed by hotfix branches" without lessThan
                row_spoke = True
                tops.append(start)
                if v < start or v.key[:2] != start.key[:2]:
                    continue  # from 12.1.0 on – within the 12.1 line
                matched = True
                st = _apply_changes(scheme, status, x.get("changes"), v)
                if st == "affected":
                    found = sorted(at for c in x.get("changes") or [] if isinstance(c, dict) and c.get("status") == "unaffected" and (at := _cna_version(scheme, c.get("at"))) is not None and at > v)
                    same = [at for at in found if at.key[:3] == v.key[:3]] or [at for at in found if at.key[:2] == v.key[:2]]
                    fixes += same[:1]
                    results.append(Verdict("affected", "in_range", same[0].text if same else None))
                elif st == "unaffected":
                    results.append(Verdict("not_affected", "fixed"))
                else:
                    results.append(Verdict("possible", "unparsed_data"))
            else:
                if status == "affected" and a.get("defaultStatus") != "affected" and v.key[:2] not in own_lines and _whole_line(scheme, start_text, v, versions):
                    matched = row_spoke = True
                    results.append(Verdict("possible", "short_version", note=frozenset({"named", "whole_line"})))
                    continue
                ev = _cna_version(scheme, start_text)
                if ev is not None and _PART.match(str(start_text).strip()) and v.text[:1].isdigit():
                    ev = None  # "Update 3", "SP1" alone: of which release, the row does not say
                if ev is None:
                    if str(start_text or "").strip() not in _OPEN:
                        results.append(Verdict("possible", "unparsed_data"))
                    continue
                if _RELEASE_UPDATE.search(v.text) and _DOTTED.match(str(start_text)) and ev.key[:2] == v.key[:2]:
                    matched = True
                    results.append(Verdict("possible", "other_scale"))
                    continue
                row_spoke = True
                tops.append(ev)
                # build scheme: a bare line ("14.6") names every build of it – "14.6 Build 14600" is in it, not newer
                line_only = scheme == "build" and ev.depth < BUILD_DEPTH <= v.depth and v.key[:2] == ev.key[:2]
                if v == ev or line_only:
                    matched = True
                    # only "unaffected" clears it – "unknown" (or no status) leaves it open
                    if status == "affected":
                        if alone is None:
                            alone = _one_per_line(scheme, versions, v)
                        results.append(Verdict("affected", "in_list", note=frozenset([*(["worded"] if x.get("worded") else []), *(["alone"] if alone else [])])))
                    elif status == "unaffected":
                        results.append(Verdict("not_affected", "line_none"))
                    else:
                        results.append(Verdict("possible", "not_listed"))
                elif status == "affected" and a.get("defaultStatus") != "affected" and (_bare_line(str(start_text) if any_end else _unnamed(str(start_text)), ev, v, has_ranges) or (x.get("release") and v.startswith(ev))):
                    matched = True
                    results.append(Verdict("possible", "short_version"))
        spoke = spoke or row_spoke or not versions
        if not matched and above_fix:
            # the fixed release (or a later one) of a line the row names: fixed – not the defaultStatus, which is
            # about the versions the rows do not name (PAN-OS writes "affected" there, its older lines)
            results.append(Verdict("not_affected", "fixed"))
        elif not matched and (row_spoke or not versions or not depth):
            d = a.get("defaultStatus")
            if (got := _fixed_only(scheme, versions, v, d, by)) is not None:
                results.append(got)
            elif d == "affected":
                got = _default_affected(scheme, versions, v)
                if (past_end or at_fix) and got.status == "affected":
                    got.note = frozenset({"past_end"})
                    if line_fixed or at_fix:
                        # the record names the fix of the line, and calls all it does not name affected (TeamViewer
                        # CVE-2026-146956: "Host < 15.85", default "affected" – "Full Client" the same row, "unaffected")
                        got = Verdict("possible", "not_listed", got.fixed, got.detail, got.note)
                    elif up_to:
                        # "everything up to X" and every other version "affected" as well: the record contradicts itself
                        # (SolarWinds "12.8.8 HF1 and below" – the default takes in the fixed 2026.1)
                        got = Verdict("possible", "not_listed", got.fixed, got.detail, got.note)
                    elif hpe:
                        # HPE sets the default "affected" in nearly every record, next to the last affected release of each
                        # line (ClearPass "6.12.0 ≤ 6.12.8", EdgeConnect "9.5.0 ≤ 9.6.0"): above it in that line nobody says
                        # what is right – of the lines below all it names (EdgeConnect 9.3, out of support) the word counts
                        got = Verdict("possible", "not_listed", got.fixed, got.detail, got.note)
                elif hpe and got.status == "affected" and (ends := [e for x in versions if x.get("status") == "affected" and (e := _cna_version(scheme, _row_end(x))) is not None]) and v > max(ends):
                    # … nor of a line later than all it names: 30 of ClearPass' records end at "6.11.14" and do not mention
                    # 6.12, where others name "6.12.0 ≤ 6.12.8" next to it. A line between them is meant (ArubaOS 10.5,
                    # out of support between 10.4 and 10.7: CVE-2025-37136)
                    got = Verdict("possible", "not_listed", got.fixed, got.detail, got.note)
                if got.status == "affected" and not named_above:
                    got.note |= {"line_unnamed", *(("names_fixes",) if all(x.get("status") == "unaffected" for x in versions) else ())}
                results.append(got)
            elif d == "unaffected":
                # Citrix: the rows name the supported lines only, the bulletin calls the older ones end of life and vulnerable
                older = last_named or _line_unsaid(product, v, tops) or _last_and_fix(scheme, versions, v)
                results.append(Verdict("possible", "older_than_listed") if older else Verdict("not_affected", "out_of_range"))
    best: Verdict | None = None
    for r in sorted(results, key=lambda r: r.reason != "other_scale"):  # of several doubts the one NVD's data does not settle
        best = worst(best, r)
    if best is not None and best.status == "possible" and (any("named" in r.note for r in results) or (words and _words_name(words, v))):
        best.note |= {"named", *(("whole_line",) if any("whole_line" in r.note for r in results) else ())}
    if best is None:
        # (Siemens names every release line: past the end of its own, "V19 Update 4", it is fixed – whatever V20 says)
        best = Verdict("not_affected", "fixed") if (by_line or in_name) and fix_had else _cna_undecided(v, depth, lines_named, tops, edition_skipped, spoke)
        if best.reason == "newer_than_listed" and not any(x.get("status") == "affected" for _, versions in blocks for x in versions):
            best = Verdict("possible", "not_listed", note=frozenset({"unsaid"}))  # no row says what is affected ("unknown: consult Xen advisory XSA-467")
        if unsaid and best.reason == "newer_than_listed" and (top := max(tops)) not in fix_tops and (by != BY_VENDOR or any(t.key[:2] == v.key[:2] for t in tops)):
            # every version the record does not name is "unknown": above the last affected one it knows nobody says where
            # it ends (Cisco ISE CVE-2025-20286 lists 3.4 Patch 1, the fix is Patch 3 – Patch 2 came later). The
            # vendor's later release lines stay as they are, as does a list without such a word (Cisco ASA: complete)
            best = Verdict("possible", "not_listed", None, {"after": top.text}, frozenset({"unsaid"}))
    if best.status == "affected" and (best.fixed or fixed_here) and (f := _pick_fix(v, fixes)) is not None:
        best = Verdict(best.status, best.reason, f.text, best.detail, best.note)
    if best.status == "affected" and line_fixed and all("other_end" in r.note for r in results if r.status == "affected"):
        best = Verdict("possible", "line_fixed", best.fixed, best.detail)  # WatchGuard: 12.5.15 (T15/T35) and 12.11.6 (the rest)
    if best.status == "affected":
        hits = [r.note for r in results if r.status == "affected"]
        shared = {"worded", "no_end", "lines", "later_end", "by_prefix"}
        every = frozenset.intersection(*hits) if hits else frozenset()
        if "last" in every and any(r.reason == "line_none" for r in results):
            # the last affected version and the fix are the same one (Adobe CVE-2026-71362: 2.4.8-2026-aug is both)
            return Verdict("possible", "unparsed_data", note=frozenset({"contradicts"}))
        best.note = (best.note - shared) | (every & shared) | {"own_start" for n in hits if "own_start" in n}
    if cut and best.status == "not_affected":
        return Verdict("possible", "list_cut")
    if fix_had and best.status != "affected":
        best.note |= {"fix_had"}
    return best


def _next_unaffected(scheme: str, rows: list[dict], end: V) -> V | None:
    """The release a row of its own calls unaffected, right after the last affected one ("≤ end") of the same line."""
    alone = [k for x in rows if x.get("status") == "unaffected" and not _row_end(x) and (k := _cna_version(scheme, x.get("version"))) is not None]
    return min((k for k in alone if k > end and k.key[:2] == end.key[:2] and k.depth >= end.depth and not _is_pre(k.text)), default=None)


def _last_and_fix(scheme: str, rows: list[dict], v: V) -> bool:
    """The rows name one affected release of the installed line and the fixed one after it, without a range: the last
    affected and the fix. Of those before, the record says nothing (Symantec Endpoint Protection CVE-2025-13918:
    14.3.12154.10000 affected, 14.3.12167.10000 not – the text: "prior to 14.3 RU10 Patch 1")."""
    if v.depth < 3 or any(_row_end(x) for x in rows):
        return False
    mine = [(k, x.get("status")) for x in rows if (k := _cna_version(scheme, x.get("version"))) is not None and k.key[:2] == v.key[:2]]
    bad, good = [k for k, st in mine if st == "affected"], [k for k, st in mine if st == "unaffected"]
    return len(bad) == 1 and bool(good) and bad[0] < min(good) and v < min(good)


_DEFAULT_ANYWAY = ("Hewlett Packard Enterprise", "HPE")
# … its lines in words: "Orchestrator 9.3.x ≤ 9.3.0", "Version 10.10.0000: 10.10.1140 and below ≤ 10.10.1140"
_HPE_LINE = re.compile(r"(?i)^(?:orchestrator|version)\s+(\d+(?:\.\d+)+)(?:\.x\s*$|:)")


# a fixed version with its build: "QTS 5.2.0.2851 build 20240808", "19.21 build 11", "19.22.0-24", SonicWall's "7.3.2-7010"
_WITH_BUILD = re.compile(r"(?i)^(?:[a-z][\w.]*(?:\s+|-))?([vh]?\d+(?:\.\d+)+)(?:\s+\(?build[\s_]*|-)\d+\)?$")


def _build_unsaid(scheme: str, end: str, v: V) -> bool:
    """The installed version is the fixed one as far as it goes, without the build the fix carries: whether it has that
    build, nobody can tell."""
    if scheme not in ("generic", "vmware") or _WITH_BUILD.match(v.text) or _ZYXEL_BUILD.search(v.text):
        return False
    m = _WITH_BUILD.match(end.strip()) or re.match(r"(?i)^(v?\d+\.\d+)\\?\([a-z]{3,5}\.\d+\\?\)", end.strip())
    return m is not None and parse(scheme, m[1]) == v


_ZYXEL_BUILD = re.compile(r"(?i)\([a-z]{3,5}\.\d+\)")  # "V2.70(AAHH.3)": the model and its patch


def _within_line(x: dict, line: str) -> dict:
    """A version row of one release line (siemens_line): "0 … V8.0.0.11" begins with 8.0, "0 … *" is every release of it."""
    x = {**x, "version": line} if str(x.get("version") or "").strip() in _OPEN else x
    return {**x, "lessThan": None, "lessThanOrEqual": f"{line}.*", "worded": True, "lines": True} if _row_end(x) in ("", "*") else x


_SAP_RELEASE = re.compile(r"^(?:(?:HDB|ENTERPRISE) )?(\d+(?:\.\d+)?)$")


def _own_way(product: dict, a: dict, rows: list[dict], v: V) -> list[dict]:
    """The rows of a vendor that writes versions in a way of its own."""
    if (product.get("scheme") or "generic") != "generic":
        return rows
    if a.get("vendor") == "SAP_SE":
        return [_sap_release(x, v) for x in rows]
    if "year_update" in (product.get("normalize") or ()):  # Adobe: "≤ 2021.22", "≤ CF2021U5" and "≤ 2021u13" are updates, "≤ 2025.0" is the release
        return [{**x, **{k: re.sub(r"^(20\d\d\.0)$", r"\1.0", version_input.year_update(str(x[k]).strip())) for k in ("version", "lessThan", "lessThanOrEqual") if x.get(k)}} for x in rows]
    return rows


def _sap_release(x: dict, v: V) -> dict:
    """SAP names the release, the patch stands in its note only: "HDB 2.00" is HANA 2.00.079 as well, "ENTERPRISE 430"
    (older records: "430") BusinessObjects 4.3 SP5, "2025" 2025 SP1 – above or beside it they read as "not affected"."""
    if _row_end(x) or (m := _SAP_RELEASE.match(str(x.get("version") or "").strip())) is None:
        return x
    n = m[1]
    if re.fullmatch(r"4\d0", n) and v.key[0] < 100:
        n = f"4.{n[1]}"
    return {**x, "version": n, "release": True}


# "14.3 RU9" (Symantec Endpoint Protection) – its records write the build, 14.3.12154.10000
_RELEASE_UPDATE = re.compile(r"(?i)\bRU\s?\d")


def _unnamed(text: str) -> str:
    """A bare release line without the name before it: "Openshift 4" (CVE-2019-19355), "Version 12" – where no row of the
    record names an end, that is all it says ("Update 3" is none: _PART)."""
    m = _NAMED_LINE.match(text.strip())
    return m[1] if m and not _PART.match(text.strip()) else text


_NAMED_LINE = re.compile(r"(?i)^(?:[a-z][\w®™-]*\s+)+v?(\d{1,3}(?:\.\d+)?)$")


def _bare_line(text: str, ev: V, v: V, has_ranges: bool) -> bool:
    """A single affected "version" that may stand for its whole release line: "12.1" (IBM Db2: 12.1.0 – 12.1.2 in the
    advisory), or "6.1.0" next to ranges of other lines (Palo Alto GlobalProtect: "6.1 All on Windows"). For a
    version of that line "possibly" – the record does not say which releases it means. So "12" for PostgreSQL's 12.2.
    The other way round: "V2.70(AAHH.3)" (Zyxel) for an installed "V2.70" – which 2.70 that is, the version does not say."""
    if _ZYXEL_BUILD.search(text):
        return not _ZYXEL_BUILD.search(v.text) and v.depth == 2 and v.key == ev.key[:2]
    if re.fullmatch(r"v?\d{1,3}|R\d{3}", text.strip()):  # (R570: a driver branch of NVIDIA)
        return v.depth > 1 and v.key[:1] == ev.key[:1]
    if v.depth <= 2 or v.key[:2] != (ev.key + (0, 0))[:2]:
        return False
    if re.fullmatch(r"v?\d+\.\d+", text.strip()):
        return True
    return has_ranges and ev.depth > 2 and not any(ev.key[2:])


_LINE_ROW = re.compile(r"(?i)^v?(\d+(?:\.\d+)+)\.[*x]$")


def _whole_line(scheme: str, text: object, v: V, versions: list[dict]) -> bool:
    """A release line listed as affected ("10.1.*", "17.0.x") that the version is of: up to which release the line is
    affected the row does not say – unless another one names a fixed release of it that the version has."""
    if not isinstance(text, str) or not (m := _LINE_ROW.match(text.strip())) or (line := _cna_version(scheme, m[1])) is None or v == line or not v.startswith(line):
        return False
    fixed = [_cna_version(scheme, x.get("version")) for x in versions if x.get("status") == "unaffected"]
    return not any(k is not None and k <= v and k.startswith(line) for k in fixed)


_NO_VERSION = frozenset({"", "0", "*", "all", "n/a", "na", "-", "none", "unspecified"})


def _names_fixes(versions: list[dict], default, nobody: bool) -> bool:
    """Rows without an affected one that speak about the product all the same: Mozilla (since 2025) and JetBrains name
    only what is fixed ("unaffected from 146 on", no word or "unknown" about the rest), Xen refers to its advisory
    ("unknown: consult Xen advisory XSA-467"). With every other version "unaffected" it is a statement that the product
    has no part in it (GlobalProtect in a PAN-OS record) – unless the whole record calls nothing affected and names a
    version (`nobody`; Ivanti CVE-2025-6771: fixed in 12.5.0.2, 12.4.0.3 and 12.3.0.3, the rest "unaffected" by mistake)."""
    named = any(str(x.get("version") or "").strip().lower() not in _NO_VERSION for x in versions)
    return named and (default != "unaffected" or nobody)


def _fixed_only(scheme: str, versions: list[dict], v: V, default, by: str) -> Verdict | None:
    """The version is in no row, and all the rows say "unaffected" without the rest being "affected" (_names_fixes):
    below the fix of its line, or below the one from which everything is fixed ("146 and up"), it is affected where the
    vendor says so itself – else, and where only single versions are named, possibly. None: no such record."""
    if not versions or default == "affected" or any(x.get("status") != "unaffected" for x in versions):
        return None
    fixed = [(k, x) for x in versions if (k := _cna_version(scheme, x.get("version"))) is not None]
    fix = _pick_fix(v, [k for k, _ in fixed])
    if fix is None:
        near = any(not x.get("lessThanOrEqual") and not x.get("lessThan") and k <= v and _same_line(v, k) for k, x in fixed)
        # (above every fix it names: the NVD decides, _nvd_verdict)
        return Verdict("not_affected", "fixed") if near else Verdict("possible", "not_listed", note=frozenset({"unsaid", "above_fixes"}))
    open_top = any(str(x.get("lessThanOrEqual") or x.get("lessThan") or "").strip() == "*" for _, x in fixed)
    return Verdict("affected" if open_top and by == BY_VENDOR and default != "unaffected" else "possible", "in_range" if open_top else "not_listed", fix.text)


def _agesa_fixed(fixed: list[V], v: V) -> Verdict | None:
    """AMD's fixes of the installed series, sometimes one for each of its branches (Strix Point CVE-2026-0004: 1.1.0.0h
    and 1.1.0.2g): that of the branch decides, then the highest; between two of them nobody says. None: below them all."""
    line = [k for k in fixed if k.key[:3] == v.key[:3]]
    if branch := [k for k in line if len(k.key) == len(v.key) > 4 and k.key[:4] == v.key[:4]]:
        return Verdict("not_affected", "fixed") if min(branch) < v else Verdict("affected", "default_affected", min(branch).text)
    if line and v > max(line):
        return Verdict("not_affected", "fixed")
    return Verdict("possible", "not_listed") if line and v > min(line) else None


def _default_affected(scheme: str, versions: list[dict], v: V) -> Verdict:
    """The version is named by no row and the record calls every other one affected. Rows that name only the fixed
    releases ("12.10.0.0, 12.9.0.2, 12.8.0.4 unaffected", Ivanti): a later build of a fixed line is fixed as well, a
    version above all of them – or above the fix of its line – is not surely affected."""
    single = [x for x in versions if not x.get("lessThan") and not x.get("lessThanOrEqual") and not x.get("changes")]
    if versions and len(single) == len(versions) and all(x.get("status") == "unaffected" for x in versions):
        fixed = [k for x in versions if (k := _cna_version(scheme, x.get("version"))) is not None]
        if scheme == "agesa" and (got := _agesa_fixed(fixed, v)) is not None:
            return got
        if any(k < v and len(k.key) > 2 and k.key[:-1] == (v.key + (0,) * len(k.key))[: len(k.key) - 1] for k in fixed):
            return Verdict("not_affected", "fixed")
        if fixed and (v > max(fixed) or any(k < v and k.key[:2] == v.key[:2] for k in fixed)):
            return Verdict("possible", "not_listed")
        fix = _pick_fix(v, fixed)
        return Verdict("affected", "default_affected", fix.text if fix is not None and fix.key[:1] == v.key[:1] else None)
    ends = [_cna_version(scheme, _row_end(x)) if x.get("lessThan") and x["lessThan"] != "*" else None for x in versions if x.get("status") == "affected"]
    if ends and all(e is not None and e.depth > 2 and e.key[:2] < v.key[:2] for e in ends):
        return Verdict("possible", "not_listed")  # PHP 8.5 for fixes in 8.1 to 8.4: a line that came after them
    return Verdict("affected", "default_affected")


def _cna_undecided(v: V, depth: int, lines_named: set, tops: list[V], edition_skipped: bool, spoke: bool) -> Verdict:
    """No row speaks for the version: newer than everything the record names – or not decided."""
    if edition_skipped and not spoke:
        return Verdict("not_affected", "edition_not_named")  # the record names other editions only (SharePoint 2016/2019, not SE)
    if depth and lines_named and not spoke:
        mine = (v.key + (0,) * depth)[:depth]
        if all(mine > ln for ln in lines_named):
            return Verdict("not_affected", "newer_line")  # Exchange SE for a record of 2019 CU14/CU15 only
        if all(mine < ln for ln in lines_named):
            return Verdict("possible", "older_than_listed")
        return Verdict("possible", "line_not_listed")
    if tops and all(v >= t for t in tops):
        return Verdict("not_affected", "newer_than_listed")
    return Verdict("possible", "not_listed")


def _vendor_ranges(product: dict, affected: list) -> bool:
    """The product's own vendor wrote the CNA rows, with ranges (vendor_unaffected: its "not affected" may outweigh NVD's
    range). The rows' vendor is the catalogue's (its vendor or CNA names – not only a CPE's), and they delimit ranges
    (lessThan / lessThanOrEqual): a CNA listing single versions with defaultStatus "unaffected" (VulDB, MITRE) leaves
    NVD's analysis as it is."""
    names = [str(wv) for wv, _ in product.get("cna") or []] + [n for n in _vendor_names(str(product.get("vendor") or "")) if n]
    if not names:
        return False
    wanted = _cna_names(product)
    for src in affected or []:
        for a in (src.get("affectedData") or []) if isinstance(src, dict) else []:
            if not isinstance(a, dict):
                continue
            vendor, prod = str(a.get("vendor") or ""), str(a.get("product") or "")
            if not any(cna_named(vendor, prod, wv, w) for wv, w in wanted) or not any(_same_vendor(vendor, n) for n in names):
                continue
            if any(isinstance(x, dict) and (x.get("lessThan") or x.get("lessThanOrEqual")) for x in _rows(a.get("versions"))):
                return True
    return False


def _before_start(scheme: str, changes: object, start: V) -> bool:
    """A fix below the beginning of the range: the beginning is wrong (Vault CVE-2024-2048 "1.15.5 < 1.16.0", 1.14.10 fixed:
    1.15.5 is the fix of its line)."""
    return any(isinstance(c, dict) and (at := _cna_version(scheme, c.get("at"))) is not None and at < start for c in changes if c.get("status") == "unaffected") if isinstance(changes, list) else False


def _late_fix(scheme: str, changes, v: V, end: V) -> V | None:
    """The fix of a range named above its end: Rancher "2.14.0 < 2.14.2", unaffected from 2.14.4 on (Zabbix "6.0.0 < 6.0.34",
    from 6.0.35rc1 – its end is the last affected release) – for a 2.14.3 the row says both. Not where the end is a fix of
    its own, next to the one of another branch (Palo Alto: 6.3.2-566 and 6.3.3-h1, Juniper: 21.2R2-S2 and 21.2R3)."""
    if scheme != "generic" or not re.fullmatch(r"v?\d+(?:\.\d+)+", end.text):
        return None
    at = [k for c in changes or [] if isinstance(c, dict) and c.get("status") == "unaffected" and (k := _cna_version(scheme, c.get("at"))) is not None]
    return None if end in at else min((k for k in at if k.key[:2] == end.key[:2] == v.key[:2] and v < k), default=None)


def _apply_changes(scheme: str, status, changes, v: V, end: V | None = None) -> str:
    """CVE 5 "changes" inside a range: from `at` on the status changes. PAN-OS writes hotfix branches there
    (at 11.1.0-h3: unaffected) – a hotfix change only applies to its own base (11.1.0-h4, not 11.1.1). Others write a
    fix per line too (NGINX: at 1.27.4 and at 1.26.3; NGINX Plus: at R32 P1 and R31 P3): a change of the installed
    line decides; without one the changes apply only to a version above all of them (1.28.0) – a 1.27.2 is not fixed
    by 1.26.3, and nothing in the line the range itself ends in (Vault "1.12.0 < 1.15.4", 1.14.8 and 1.13.12 fixed)."""
    st = str(status or "unknown")
    unread = False  # a fix we cannot read: the version may have it
    found: list[tuple[V, str]] = []
    for c in changes or []:
        if not isinstance(c, dict):
            continue
        at = _cna_version(scheme, c.get("at"))
        if at is not None and (m := _ALT.match(str(c.get("at")).strip())) and re.search(r"[a-z]{2,}\s+[a-z]{2,}", m[2], re.I):
            unread = unread or v >= at  # Commvault "11.46.50 (with latest quick fixes)": the number alone does not say it
            continue
        if at is None:
            # F5: at "Hotfix-BIGIP-17.1.0.3.0.75.4-ENG.iso" – from that build on it depends on the hotfix
            m = re.search(r"\d+(?:\.\d+){2,}", str(c.get("at") or ""))
            named = _cna_version(scheme, m.group(0)) if m else None
            unread = unread or named is None or v >= named
            continue
        found.append((at, str(c.get("status") or "")))
    found.sort(key=lambda x: x[0])
    if scheme == "panos":
        for at, s in found:
            if at.key[3:4] not in ((), (0,)):
                if v.key[:3] == at.key[:3] and v >= at:
                    st = s
            elif v >= at:
                st = s
        return "unknown" if unread and st == "affected" else st
    if unread and st == "affected" and not any(v >= at for at, _ in found):
        return "unknown"
    same = [(at, s) for at, s in found if _same_line(v, at)]
    if not same and (not all(v >= at for at, _ in found) or (end is not None and v < end and v.key[:2] == end.key[:2])):
        return st  # between the lines that have a fix, or in the one whose fix is the range's end: none of them fixes this one
    for at, s in same or found:
        if v >= at:
            st = s
    return st


def _adp_product(product: dict) -> dict:
    """The product as CISA's ADP names it: by its CPEs (vendor "paloaltonetworks", product "pan-os") – the ADP's affected
    rows carry CPE names, not the CNA's."""
    names = []
    for c in product.get("cpes") or []:
        parts = cpe_fields(c)
        if len(parts) == 3:
            names.append((parts[1].replace("_", " "), parts[2].replace("_", " ")))
    return {**product, "cna": names}


def filter_ok(product: dict, data: dict) -> bool:
    """A product sharing its CPEs with others (Windows roles share the Windows Server CPEs): a CVE counts only when its
    description mentions the product's `filter` – one of its alternatives ("Remote Desktop Gateway|Remote Desktop
    Services")."""
    flt = product.get("filter")
    if not flt:
        return True
    desc = (data.get("desc") or "").lower()
    return any(w.strip() and w.strip().lower() in desc for w in str(flt).split("|"))


# build scheme: the build that fixes it, as the vendor's text says it ("ServiceDesk Plus versions below 14920",
# "ADSelfService Plus before build 6003", "OpManager before 12.3 Build 123196", "Password Manager Pro before 11.2 11200")
_BUILD_TOKEN = r"(\d{1,2}\.\d\.\d{3}|(?:\d{1,2}\.\d{1,2}\s*,?\s*)?(?:build\s*)?\d{4,6})"
_BUILD_BEFORE = r"(?:\s+\([\w ]{1,20}\))?\s+(?:\d{1,2}(?:\.\d{1,2})?\s+)?(?:(?:versions?|builds?)\s+)?(?:before|below|prior\s+to|lower\s+than|earlier\s+than)\s+(?:version\s+|build\s+number\s+)?"


def _build_names(product: dict) -> list[str]:
    names = [str(k) for k in product.get("kw") or []] + [b for _, b in product.get("cna") or []]
    return sorted({n for n in names if len(n) >= 3}, key=len, reverse=True)


@functools.lru_cache(maxsize=256)
def _build_fix_rx(name: str) -> re.Pattern:
    return re.compile(r"(?i)(?<![\w-])" + re.escape(name) + _BUILD_BEFORE + _BUILD_TOKEN + r"(?![\w.])")


def text_build_fix(product: dict, text: str) -> V | None:
    """The fixed build a description names for the product – the text right after its name, so "ServiceDesk Plus MSP
    before 10530" is not ServiceDesk Plus' fix. Only read for the fix shown (never for the verdict)."""
    for name in _build_names(product):
        if (m := _build_fix_rx(name).search(text[: VTEXT_MAX * 2])) is not None:
            got = parse("build", m.group(1).strip())
            if got is not None and got.depth >= BUILD_DEPTH:
                return got
    return None


def _with_build_fix(product: dict, data: dict, got: Verdict | None, v: V | None, *more: Verdict | None) -> Verdict | None:
    """Build scheme: an affected verdict without a build as its fix gets the build another source names (the CNA's
    "< 6402" next to NVD's "< 6.4"), else the one the description names ("versions below 14920") – a build above the
    installed one; never a version line ("14.9") as the fix."""
    if got is None or got.status != "affected" or v is None or (product.get("scheme") or "generic") != "build":
        return got
    fixed = parse("build", got.fixed) if got.fixed else None
    if fixed is not None and fixed.depth >= BUILD_DEPTH:
        return got
    detail = dict(got.detail)
    after = parse("build", str(detail.get("after") or "")) if detail.get("after") else None
    if after is None or after.depth < BUILD_DEPTH:
        # "≤ 14.7" (NVD) next to the CNA's "≤ 14810": the last affected build the other source names
        lasts = [f for m in more if m is not None and m.status == "affected" and m.detail.get("after") and (f := parse("build", str(m.detail["after"]))) is not None and f.depth >= BUILD_DEPTH and f >= v]
        if lasts:
            detail["after"] = max(lasts).text
    cands = [f for m in more if m is not None and m.status == "affected" and m.fixed and (f := parse("build", m.fixed)) is not None and f.depth >= BUILD_DEPTH and f > v]
    if not cands and (f := text_build_fix(product, str(data.get("desc") or ""))) is not None and f > v:
        cands = [f]
    if cands:
        return Verdict(got.status, got.reason, min(cands).text, detail)
    # no build anywhere: no fix shown rather than the line ("14.9" – every build of it, also the affected ones)
    return Verdict(got.status, got.reason, None, detail)


def eval_cvelist(product: dict, data: dict, v: V | None) -> Verdict | None:
    """A CVE record of cvelistV5: the CNA's affected data decides (the vendor itself, mostly); CISA's ADP enrichment only
    where the CNA does not name the product – its rows are less precise (no hotfix changes, CPE names)."""
    if not filter_ok(product, data):
        return None
    got = eval_cna(product, data.get("cna") or [], v, *cna_by(product, data))
    if got is None and data.get("adp") and product.get("cpes"):
        got = eval_cna(_adp_product(product), _adp_rows(data.get("adp")), v, "adp")
    got = _first_release(product, data.get("cna") or [], data.get("adp") or [], got, v) or got
    if got is not None and got.status == "not_affected" and v is not None and product.get("models"):
        got = _cisa_unsure(product, data, v) or got
    return _with_build_fix(product, data, _on_scale(product, data, got, v, False), v)


def osv_packages(product: dict, data: dict) -> list[dict]:
    """The packages of an OSV record that are this product (its catalogue `osv` entries: ecosystem and package name)."""
    want = {(str(e).lower(), str(n).lower()) for e, n in product.get("osv") or []}
    if not want:
        return []
    return [p for p in data.get("packages") or [] if isinstance(p, dict) and (str(p.get("ecosystem") or "").split(":")[0].lower(), str(p.get("name") or "").lower()) in want]


def eval_osv(product: dict, data: dict, v: V | None) -> Verdict | None:
    """OSV ranges of the product's packages (ECOSYSTEM/SEMVER events: introduced … fixed / last_affected; GIT ranges are
    never stored). Affected inside a range, not affected when the ranges decide it, possible when a bound cannot be read."""
    pkgs = osv_packages(product, data)
    if not pkgs:
        return None
    if v is None:
        return Verdict("unversioned", "unversioned")
    scheme = product.get("scheme") or "generic"
    best: Verdict | None = None
    named = False
    for p in pkgs:
        if v.text in [str(x) for x in p.get("versions") or []]:
            best = worst(best, Verdict("affected", "in_list"))
        for r in p.get("ranges") or []:
            if not isinstance(r, dict):
                continue
            lo_t, hi_t, last_t = r.get("introduced"), r.get("fixed"), r.get("last_affected")
            lo = None if str(lo_t or "0") in ("0", "") else _v(scheme, str(lo_t))
            hi = _v(scheme, str(hi_t)) if hi_t else None
            last = _v(scheme, str(last_t)) if last_t else None
            if (str(lo_t or "0") not in ("0", "") and lo is None) or (hi_t and hi is None) or (last_t and last is None):
                best = worst(best, Verdict("possible", "unparsed_data"))
                continue
            named = True
            inside = (lo is None or v >= lo) and (hi is None or v < hi) and (last is None or upto(v, last, True))
            if inside:
                best = worst(best, Verdict("affected", "in_range", hi.text if hi is not None else None, {"after": last.text} if last is not None else {}))
    if best is not None:
        if best.status == "affected" and not best.fixed:
            # the fix of the installed line, when another range names one (OSV lists a range per line)
            fixes = [f for p in pkgs for r in p.get("ranges") or [] if isinstance(r, dict) and (f := _v(scheme, str(r.get("fixed") or ""))) is not None and f > v]
            same = [f for f in fixes if f.key[:2] == v.key[:2]]
            if same or fixes:
                best.fixed = min(same or fixes).text
        return best
    return Verdict("not_affected", "fixed") if named else None


def eval_nvd(product: dict, data: dict, v: V | None) -> Verdict | None:
    if not filter_ok(product, data):
        return None
    got, a, b = _nvd_verdict(product, data, v)
    return _with_build_fix(product, data, _on_scale(product, data, got, v, a is not None), v, a, b)


YEARS = range(1990, 2100)
_OWN_COUNT = ("fw_index", "agesa", "sap", "cloud", "distro")  # schemes whose first number is no major version


def _on_scale(product: dict, data: dict, got: Verdict | None, v: V | None, analysed: bool) -> Verdict | None:
    """"Not affected" needs numbers that count what the installed version counts. A record may name a component, a tool
    or an app with numbers of its own under the product's name: OpenStack "Neutron < 26.0.6" for a 2025.1, OpenLDAP's
    LMDB "< 0.9.34" for 2.6, Rancher's Fleet "< 0.16.3" for 2.13, Azure Local "< 1.2610.2" for 10.0.25398. Where the
    installed major version (or year) is far from every number the record names: "possibly". Where the NVD analysed the
    record for the product only a year against numbers that are none counts – the rest it has looked at. The release lines
    say which numbers the product has had itself (macOS 15 and 26, Discourse 3.5 and 2026.1), else `numbers_before`."""
    if got is None or v is None or got.status != "not_affected" or got.reason == "edition_not_named" or (product.get("scheme") or "generic") in _OWN_COUNT:
        return got
    named = {k.key[0] for k in _bounds(product, data, analysed, v)}
    if not named or any(_near(v.key[0], n, analysed) for n in named):
        return got
    own = _own_numbers(product)
    named = {n for n in named if n} or named
    years = v.key[0] in YEARS
    before = int(product.get("numbers_before") or 0)
    if before and any((n <= before) != (v.key[0] <= before) for n in named):
        return got
    if years and any(n not in YEARS and n <= max((o for o in own if o not in YEARS), default=-1) for n in named):
        return got
    if not analysed and own and not years and all(n in own or (n > 0 and any(_near(o, n, False) for o in own)) for n in named) and (v.key[0] in own or v.key[0] > max(own)):
        return got  # (the lines known begin with Firefox 120, LibreOffice 7.3 – 78 and 6.4 are right before them)
    return _like(got, "possible", "other_scale")


def _near(major: int, named: int, analysed: bool) -> bool:
    if (major in YEARS) != (named in YEARS):
        return major not in YEARS and (analysed or major >= 1000)  # (Citrix' 2409 is year and month)
    if analysed or major in YEARS:
        return True
    return not major or (major < 2 if named == 0 else named <= major * 3 + 5 and major <= named * 1.7 + 3)


def _own_numbers(product: dict) -> set[int]:
    """The first numbers of the product's release lines."""
    from app import vendor_catalog

    names = [str(r.get("name") or "") for r in vendor_catalog.product_releases(product)]
    return {k.key[0] for n in names if re.match(r"(?i)[vr]?\d", n) and (k := parse("generic", n)) is not None}  # (not Linux Mint's "lmde-6")


def _bounds(product: dict, data: dict, analysed: bool, v: V) -> set[V]:
    """The versions a record names for the product – its CNA's, else CISA's, and the NVD's."""
    scheme = product.get("scheme") or "generic"
    texts: list[str] = []
    for p, blocks in ((product, data.get("cna") or []), (_adp_product(product), _adp_rows(data.get("adp")) if product.get("cpes") else [])):
        names = _cna_names(p)
        for s in blocks if not texts else []:
            for a in (s.get("affectedData") or []) if isinstance(s, dict) else []:
                if not isinstance(a, dict) or not _names_product(p, names, a) or _packages_only(a):
                    continue
                rows = a[ROWS_READ] if ROWS_READ in a else _rows(a.get("versions"))
                rows = _own_way(product, a, rows, v)
                line = named_line(product, a, rows)
                for x in line[2] if line else rows:
                    texts += [str(x.get(k) or "") for k in ("version", "lessThan", "lessThanOrEqual")] + [str(c.get("at") or "") for c in x.get("changes") or [] if isinstance(c, dict)]
    if analysed:
        wanted = product_cpes(product, None)
        for cfg in data.get("configs") or []:
            for node in (cfg.get("nodes") or []) if isinstance(cfg, dict) else []:
                for m in node.get("cpeMatch") or []:
                    if isinstance(m, dict) and m.get("vulnerable") and ":".join((f := cpe_fields(str(m.get("criteria") or "")))[:3]).replace("\\", "") in wanted:
                        texts += [f[3] if len(f) > 3 else "", *(str(m.get(k) or "") for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"))]
    return {k for t in set(texts) if (k := _cna_version(scheme, t.replace("\\", ""))) is not None and k.key}


def of_suite(product: dict, data: dict) -> bool:
    """A CVE record of a suite whose vendor names the single module as the product (`suite`; Oracle: "Vulnerability in the
    Oracle Concurrent Processing product of Oracle E-Business Suite (component: …)") – there are about 300 of them."""
    suite = product.get("suite")
    return bool(suite) and f"product of {suite}".lower() in re.sub(r"\s+", " ", str(data.get("desc") or "")).lower()


_SINGLE = re.compile(r"(?i)^(?:version\s+)?(?:v\.?)?\d[\w.]*$")


def _first_release(product: dict, cna: list, adp: list, b: Verdict | None, v: V | None) -> Verdict | None:
    """The vendor names one release, CISA a range that begins with it ("V28.011", "28.011 – < 33.017": ControlLogix
    CVE-2024-6207): it is the first affected one, not the only – "possibly" within CISA's range, not "not affected"."""
    if b is None or b.status != "not_affected" or not adp or not product.get("cpes"):
        return None
    names = _cna_names(product)
    rows = [x for s in cna if isinstance(s, dict) for a in s.get("affectedData") or [] if isinstance(a, dict) and _names_product(product, names, a) for x in a.get("versions") or [] if isinstance(x, dict)]
    if any(_row_end(x) or x.get("status") != "affected" or not _SINGLE.match(str(x.get("version") or "").strip()) for x in rows):
        return None  # (Confluence CVE-2024-21686 "8.5.0 to 8.5.8": the vendor's own range)
    alone = {re.sub(r"(?i)^v\.?(?=\d)", "", str(x.get("version") or "").strip()) for x in rows if x.get("status") == "affected"} - {"", "0"}
    begin = [s for s in _adp_rows(adp) if any(re.sub(r"\s+(?=\.)", "", str(x.get("version"))) in alone for a in s.get("affectedData") or [] if isinstance(a, dict) for x in a.get("versions") or [] if isinstance(x, dict))]
    cisa = eval_cna(_adp_product(product), begin, v, "adp") if begin else None
    return _like(cisa, "possible", "cisa_affected") if cisa is not None and cisa.status == "affected" and cisa.reason == "in_range" else None


def _eval_configs_models(product: dict, configs: list, v: V | None) -> Verdict | None:
    """eval_configs, and for a product with `models` each CPE for itself: "not affected" only where all of them say so."""
    got = eval_configs(product, configs, v)
    if got is None or v is None or not product.get("models"):
        return got
    # (a CPE "-" next to others says nothing about versions: dashed)
    each = [r for part in _by_cpe(product, configs, v) if (r := eval_configs(product, part, v)) is not None and r.reason != "no_version"]
    fixes = tuple(dict.fromkeys(r.fixed for r in each if r.fixed and r.status != "not_affected"))
    if got.status == "not_affected" and (unsure := next((r for r in each if r.status != "not_affected"), None)) is not None:
        got = unsure
    return Verdict(got.status, got.reason, _model_fix(product, v, fixes) if got.fixed else None, got.detail, got.note, fixes)


def _by_cpe(product: dict, configs: list, v: V) -> list[list]:
    """The NVD's configurations with the matches of one CPE of the product each – of CPEs with the same ones only one."""
    wanted = product_cpes(product, v)
    parts: dict[str, list[dict]] = {}
    for cfg in configs or []:
        for node in (cfg.get("nodes") or []) if isinstance(cfg, dict) else []:
            for m in node.get("cpeMatch") or []:
                if isinstance(m, dict) and m.get("vulnerable") and (short := ":".join(cpe_fields(str(m.get("criteria") or ""))[:3]).replace("\\", "")) in wanted:
                    parts.setdefault(short, []).append({"cut": cfg.get("cut"), "nodes": [{"cpeMatch": [m]}]})
    out: dict[str, list[dict]] = {}
    for short, rows in parts.items():
        out.setdefault(json.dumps(rows, sort_keys=True, default=str).replace("\\", "").replace(short, ""), rows)
    return list(out.values())


def _nvd_verdict(product: dict, data: dict, v: V | None) -> tuple[Verdict | None, Verdict | None, Verdict | None]:
    """The verdict of an NVD record – and the two it was made of (NVD's analysis, the CNA's or CISA's rows)."""
    got, a, b = _nvd_merged(product, data, v)
    if got is None or v is None or not product.get("models"):
        return got, a, b
    said = [x for x in (a, b) if x is not None]
    if got.status == "not_affected" and b is not None and b.reason == "not_listed" and not _names_a_version(product, data):
        said.remove(b)  # Cisco's "N/A" for Meraki MX (CVE-2024-20498): the NVD alone names versions
    if got.status == "not_affected":
        if (cisa := _cisa_unsure(product, data, v)) is not None:
            said.append(cisa)
        if (unsure := next((x for x in said if x.status != "not_affected"), None)) is not None:
            got = _like(unsure, "possible", unsure.reason)
    if got.status == "not_affected":
        return got, a, b
    fixes = tuple(dict.fromkeys(f for x in said for f in x.fixes))
    return Verdict(got.status, got.reason, _model_fix(product, v, fixes), got.detail, got.note, fixes), a, b


def _cisa_unsure(product: dict, data: dict, v: V) -> Verdict | None:
    """A product with `models`: CISA's rows where they do not clear the version the vendor's clear."""
    if not data.get("adp") or not product.get("cpes"):
        return None
    cisa = eval_cna(_adp_product(product), _adp_rows(data["adp"]), v, "adp")
    if cisa is None or cisa.status == "not_affected":
        return None
    return _like(cisa, "possible", "cisa_affected") if cisa.status == "affected" else cisa


def _names_a_version(product: dict, data: dict) -> bool:
    """Whether a row of the CNA about the product names any version."""
    names = _cna_names(product)
    rows = [x for s in data.get("cna") or [] if isinstance(s, dict) for a in s.get("affectedData") or [] if isinstance(a, dict) and _names_product(product, names, a) for x in a.get("versions") or [] if isinstance(x, dict)]
    return any(_row_end(x) or str(x.get("version") or "").strip().lower() not in _NO_VERSION for x in rows)


def _nvd_merged(product: dict, data: dict, v: V | None) -> tuple[Verdict | None, Verdict | None, Verdict | None]:
    a = _from(_eval_configs_models(product, data.get("configs") or [], v), "nvd")
    cna, adp = data.get("cna") or [], data.get("adp") or []
    if "adp" not in data and len(cna) > 1:
        cna, adp = cna[:1], cna[1:]  # stored before 0.1.47 (one list, the CNA's block first): the others are ADPs
    b = eval_cna(product, cna, v, *cna_by(product, data))
    if b is None and a is not None and a.status == "not_affected" and adp and product.get("cpes"):
        # no row of the CNA is about the product, CISA's calls the version affected and the NVD's narrower analysis clears
        # it (ArubaOS CVE-2024-25611: 10.3, out of support): nobody says which is right. But where the NVD names the fix of
        # the installed line and CISA only a range over several, that fix counts (Linux CVE-2024-1086, Fluent Bit
        # CVE-2024-4323: 2.2.3, VMware Cloud Foundation CVE-2022-22948: CISA "4.0 – < 5.0", NVD "< 4.4.1")
        cisa = eval_cna(_adp_product(product), _adp_rows(adp), v, "adp")
        if cisa is not None and cisa.status == "affected" and cisa.reason in ("in_range", "in_list") and not ("own_fix" in a.note and _other_line(product, cisa, v)):
            return _like(cisa, "possible", "cisa_affected"), a, cisa
    if b is None and (a is None or (a.status == "possible" and a.reason != "line_fixed")) and adp and product.get("cpes"):
        # CISA's ADP only where the CNA does not name the product and NVD's analysis decides nothing (none, or only
        # "possibly": vCenter's exact update CPEs, CVE-2024-37080 – CISA's "8.0 < 8.0u2d" settles it) – never over a
        # clear NVD verdict
        b = eval_cna(_adp_product(product), _adp_rows(adp), v, "adp")
    if (a is None or a.status != "affected") and (first := _first_release(product, cna, adp, b, v)) is not None and not (a is not None and "own_fix" in a.note and _other_line(product, first, v)):
        return first, a, b
    if a is None or b is None:
        if b is not None and a is None and _prerelease_only(product, data, cna, b, v):
            return _like(b, "possible", "prerelease_only", b.fixed), a, b
        return a or b, a, b
    if a.status != "affected" and _prerelease_only(product, data, cna, b, v):
        # a third party's "0 < 5.0.0-beta3" for a record about a beta only (CVE-2026-67307): possibly, never surely
        return _like(b, "possible", "prerelease_only", b.fixed), a, b
    if a.status == "affected" and b.status == "not_affected" and b.reason in ("out_of_range", "fixed", "line_none") and b.detail.get("by") == BY_VENDOR and _vendor_ranges(product, cna):
        # (only the vendor's own word – a CNA that is not the vendor, by "cna", leaves NVD's "affected" as it is)
        # the vendor names its affected ranges and says this version is not affected – outside of them with every
        # other version "unaffected" (defaultStatus), or the fix of its line (GitLab CVE-2026-84284: "19.3 < 19.3.6"
        # for 19.3.7) –, NVD's range takes in more (PAN-OS CVE-2026-0262: NVD "< 10.2.7", the vendor 10.2 on only;
        # GitLab: NVD "< 19.4.2"): one says no, the other yes – "possibly", with both named
        return Verdict("possible", "vendor_unaffected", a.fixed, {"by": "nvd"}), a, b
    if a.status == "affected" and "by_prefix" in a.note and "fix_had" in b.note:
        return b, a, b  # NGINX Plus "≤ r36", RSA "≤ 8.3": the CNA names the patch of it that is the fix (R36 P4, 8.3 P3)
    if a.status == "affected" and b.status == "affected" and product.get("scheme") == "windows" and a.fixed and _hotpatched(b, parse("windows", a.fixed)):
        return Verdict(a.status, a.reason, b.fixed, a.detail), a, b  # the cumulative update, which every machine gets
    if a.status == "affected" and b.status == "affected" and not a.fixed and b.fixed:
        return Verdict(a.status, a.reason, b.fixed, a.detail), a, b  # NVD lists the affected releases only, the CNA names the fix (Junos)
    if a.status == "not_affected" and "contradicts" in b.note:
        return b, a, b
    own_line = a.status == "not_affected" and "own_line" in a.note
    if own_line and "own_fix" in a.note and "build_unsaid" in b.note:
        return a, a, b  # QNAP "< 5.2.0.2851 build 20240808": the NVD calls 5.2.0.2851 itself fixed
    patched = a.reason == "fixed" or (a.reason == "newer_than_listed" and "patch_list" in a.note)
    if a.status == "not_affected" and patched and b.status in ("affected", "possible") and ("past_end" in b.note or (own_line and "by_prefix" in b.note)):
        # HPE, pgAdmin: every version "affected" by default next to "≤ 10.4.1.8" – for 10.4.1.9 the rows end as NVD's
        # range does, and NVD names the fix; Veeam "≤ 12.3": NVD names the build that fixed it (12.3.1.1139); ColdFusion:
        # Adobe's one row ends at 2021 Update 22, the NVD lists the updates of 2021, 2023 and 2025 up to the fix of each
        return a, a, b
    if a.status == "not_affected" and "past_fix" in a.note and ("unsaid" in b.note or (b.status == "affected" and "no_end" in b.note)):
        # above the last affected version the CNA knows everything is "unknown" (MITRE, Fedora for Moodle), or it names
        # only a beginning ("Samba 4.1 and newer") – the NVD names the fix, and the version is past all of them
        return a, a, b
    if a.status == "not_affected" and a.reason == "newer_than_listed" and "above_fixes" in b.note:
        return a, a, b  # newer than all the NVD lists, and than the fix the CNA names (Keycloak CVE-2023-4918: 22.0.3)
    if a.status == "not_affected" and "at_end" in a.note and b.status == "affected" and "alone" in b.note:
        # the one release (of its line) the CNA lists is the one the NVD calls fixed: HackerOne and Red Hat listed the fixed release for
        # years (Nextcloud CVE-2020-8236: 19.0.2, Moodle CVE-2019-3849: 3.6.3) – the record alone does not tell
        return _like(b, "possible", "line_fixed_nvd"), a, b
    if (own_line or "own_major" in a.note) and b.status == "affected" and "worded" in b.note:
        # words against the NVD's analysis of the installed line: where they name no release of it ("8.0.19 and prior",
        # "v9.6 to v14", "4.1 and newer") the analysis counts, else nobody says which of the two is right (Apache
        # CVE-2020-11984 "2.4.32 to 2.4.44", fixed in 2.4.44; Joomla "1.5.0-5.4.8", the NVD's "< 5.4.8")
        # – and the fix of exactly the installed release counts against "all previous versions" below a later one (LoadMaster
        # CVE-2026-59686: 7.2.54.19 for the long-term line, 7.2.63.3 else)
        own = "own_fix" in a.note and "later_end" in b.note
        return (a if own or b.note & {"lines", "no_end"} else _like(b, "possible", "line_fixed_nvd")), a, b
    if own_line and b.status == "affected" and "line_unnamed" in b.note:
        # no row of the CNA is about the installed line, only its word about every other version. Where it names nothing
        # but a fix (Ivanti EPMM CVE-2025-4428: 12.5.0.1), the NVD's fix of exactly this release (12.4.0.2) counts; next
        # to ranges of other lines (EdgeConnect 9.4 and 9.5, the NVD's 9.3.6) nobody says what is right
        return (a if "own_fix" in a.note and "names_fixes" in b.note else _like(b, "possible", "line_fixed_nvd")), a, b
    if own_line and b.status == "affected" and _other_line(product, b, v):
        # one range over every line ("< 8.2.2": Redis CVE-2025-49844), where NVD names the fix of the installed one (7.4.6)
        return _like(b, "possible", "line_fixed_nvd"), a, b
    if own_line and b.status == "affected" and product.get("scheme") == "windows" and _hotpatched(b, v):
        return _like(b, "possible", "line_fixed_nvd"), a, b
    if a.status == "not_affected" and b.status == "affected" and "line_unnamed" in b.note and (a.reason == "newer_than_listed" or "past_fix" in a.note):
        # newer than all the NVD lists, and the CNA's word about every version it does not name (EdgeConnect
        # CVE-2025-37181: 9.6.1 for "9.5.0 ≤ 9.6.0", QEMU CVE-2023-3180: 8.1.0 without any row)
        return _like(b, "possible", "line_fixed_nvd"), a, b
    if a.status == "affected" or b.status == "affected":
        return (a if a.status == "affected" else b), a, b
    if a.status == "not_affected" and "whole_line" in b.note:
        return (a if own_line and a.note & {"own_fix", "past_fix"} else b), a, b  # "17.0.x" – and the NVD's fix of the line, if it has one
    if own_line and b.status == "possible" and b.reason == "not_listed":
        return a, a, b  # the CNA lists some releases one by one, NVD names the end of the installed line (MySQL 8.0.x)
    if b.status == "not_affected" and b.reason == "newer_than_listed" and "inside" in a.note:
        return a, a, b  # the CNA names an end of another line only, the NVD one of the installed line that is not reached
    if b.status == "not_affected" and a.status in ("possible", "not_affected"):
        return b, a, b  # the CNA (mostly the vendor itself) decides where NVD's CPEs are less precise
    if a.status == "not_affected" and "patch_list" not in a.note and "named" not in b.note and b.status == "possible" and b.reason == "unparsed_data":
        # (a list of releases is no range: Check Point's takes stand in it only as far as the NVD knows them; and words
        # that name the installed release itself are a statement about it: Cortex XDR "6.1.* without content update 181")
        return a, a, b  # the CNA wrote prose ("versions prior to v22.09"): NVD's analysed ranges decide (BookStack CVE-2022-40690)
    return worst(a, b), a, b


HOTPATCH_STEP = 100  # how far the build of a month's hotpatch lies below the one of its cumulative update (59–79 seen)


def _hotpatched(b: Verdict, v: V | None) -> bool:
    """Windows has two fixes a month: Microsoft's record names the cumulative update (26200.9974), the NVD often the
    hotpatch (26200.9911). A build from the hotpatch on, right below the update, may be patched: not "affected" – and
    not cleared either (an update Microsoft fixed again later lies further apart and stays "affected")."""
    fix = parse("windows", b.fixed) if b.fixed else None
    return fix is not None and v is not None and fix.key[:3] == v.key[:3] and 0 < fix.key[3] - v.key[3] <= HOTPATCH_STEP


def _other_line(product: dict, b: Verdict, v: V | None) -> bool:
    """The CNA's fix is one of another release line than the installed version – unless the vendor itself begins a range
    in that line (Grafana CVE-2026-28375 "12.0.0 < 12.1.10", which NVD's analysis turned inside out)."""
    if "own_start" in b.note and b.detail.get("by") == BY_VENDOR:
        return False
    end = b.fixed or b.detail.get("after")
    fix = parse(product.get("scheme") or "generic", end) if end else None
    return b.reason == "in_range" and v is not None and fix is not None and fix.key[:2] != v.key[:2]


_PRE_TOKEN = re.compile(r"(?i)(?<![\w.])v?\d{1,9}(?:\.\d{1,9})+(?:[-.]?(?:alpha|beta|rc|pre|preview|dev|ea|cr|m|a|b)\.?\d{0,6}(?![a-z]))?")


def _is_pre(text: str) -> bool:
    from app.release_sources import is_prerelease

    return is_prerelease(text)


def _nvd_names_only_prereleases(product: dict, configs: list) -> bool | None:
    """Whether NVD's analysis names the product only in pre-release versions (cpe …:5.0.0:beta1:…): True / False (also a
    stable version, a range, every version) / None (it does not name the product)."""
    wanted = {c.replace("\\", "") for c in product.get("cpes") or []}
    seen = False
    stack = list(configs or [])
    while stack:
        node = stack.pop()
        if not isinstance(node, dict):
            continue
        stack.extend(node.get("nodes") or [])
        stack.extend(node.get("children") or [])
        for m in node.get("cpeMatch") or []:
            if not isinstance(m, dict) or not m.get("vulnerable", True):
                continue
            f = cpe_fields(str(m.get("criteria") or ""))
            if len(f) < 4 or ":".join(f[:3]) not in wanted:
                continue
            seen = True
            bounds = [m.get(k) for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding") if m.get(k)]
            ver, upd = f[3], (f[4] if len(f) > 4 else "*")
            text = ver + (f"-{upd}" if upd not in ("*", "-", "") else "")
            if bounds or ver in ("*", "-", "") or not _is_pre(text):
                return False
    return True if seen else None


def _prerelease_only(product: dict, data: dict, cna: list, b: Verdict | None, v: V | None) -> bool:
    """A third party's affected range that starts at 0 (or has no lower bound) for a record about pre-releases only: a
    CNA that is not the vendor (VulnCheck, by "cna") writes "0 < 5.0.0-beta3", while NVD's analysis names only 5.0.0
    beta1 and the description "Wazuh 5.0.0-beta1 (fixed in 5.0.0-beta3)" – a stable installed version is "possibly"
    affected, not surely (CVE-2026-67307). Narrow: the vendor as CNA stays authoritative; a range with a lower bound,
    NVD naming a stable version or a range, or a description naming a stable version – the range counts as written."""
    if b is None or b.status != "affected" or b.detail.get("by") != BY_CNA or v is None or any(k < 0 for k in v.key):
        return False
    names = _cna_names(product)
    rows: list[dict] = []
    for src in cna or []:
        for a in (src.get("affectedData") or []) if isinstance(src, dict) else []:
            if not isinstance(a, dict):
                continue
            vendor, prod = str(a.get("vendor") or ""), str(a.get("product") or "")
            if any(cna_named(vendor, prod, wv, want) and (_norm(vendor)[:1] == _norm(wv)[:1] or name_matches(vendor, wv)) for wv, want in names):
                rows += [x for x in _rows(a.get("versions")) if x.get("status") == "affected"]
    if not rows or not all(str(x.get("version") or "").strip() in _OPEN and (x.get("lessThan") or x.get("lessThanOrEqual")) for x in rows):
        return False
    nvd = _nvd_names_only_prereleases(product, data.get("configs") or [])
    tokens = _PRE_TOKEN.findall(str(data.get("desc") or ""))
    desc = (all(_is_pre(t) for t in tokens) if tokens else None)
    return nvd is not False and desc is not False and bool(nvd or desc)


# ---------------------------------------------------------------- CSAF advisories (BSI, Siemens, Cisco): ranges per product

def range_of(text: str) -> dict | None:
    """'<19.5.1' → {to}, '>=7.6.1|<=7.6.6' → {from, to}, 'vers:intdot/>=1.0|<2.0', 'vers:all/*' → {all}, '17.2.6' → {exact}.
    One range: a text with several of them gives its first (ranges_of gives all)."""
    got = ranges_of(text)
    return got[0] if got else None


def _starts_new(out: dict, key: str, ver: str) -> bool:
    """Whether a bound / an exact version begins the next range of a text with several (ranges_of)."""
    if key in out:
        return True  # a second end, a second start, a second exact version
    if key == "exact":
        return "from" in out or "to" in out
    if "exact" in out:
        return True
    if key == "from" and "to" in out:
        # 'vers:intdot/>=1.2.0|<1.2.5|>=1.2.8|<1.2.9': a start at or after the end – the next interval ('<=7.4.8, >=7.4.5'
        # written the other way round stays one)
        start, end = _v("generic", ver), _v("generic", out["to"])
        return start is None or end is None or start >= end
    return False


# A range written in words or with a dash – no operator: "2.0 to 2.4", "1.0 - 1.5", "V10.3.1050.0 – V10.3.1064.1", the
# BSI's product_version "8.0.0-8.0.37" (MySQL: every version from 8.0.0 through 8.0.37). Read as one version they were
# 8.0.0.8.0.37 – below 8.0.20, which then came out "nicht betroffen, neuer als alle genannten" (WID-SEC-W-2026-4081).
# Both ends count (the BSI's "8.0.0-8.0.37" names 8.0.37 itself as affected).
_SPAN_WORDS = re.compile(r"(?i)([Vv]?\d[0-9A-Za-z.+_]*)\s*(?:\s(?:to|bis|through|thru|until)\s|\s-\s|[–—])\s*([Vv]?\d[0-9A-Za-z.+_]*)")
# "8.0.0-8.0.37" without spaces – also a single version in some schemes (NetScaler's "14.1-73.57", a kernel's
# "5.10.0-60.18.0.50.h602", Debian's "1.2.3-1.4"): a range only when both sides are plain dotted versions of the same
# major version and the second is higher and at least as long – or has three parts (F5's "15.1.0.4-15.1.3")
_SPAN_DASH = re.compile(r"([Vv]?\d+(?:\.\d+)+)-([Vv]?\d+(?:\.\d+)+)")
# words of prose around versions ("1.0 and later", "before V22.6.3 or 23.1.0", "prior to 3.1"): such a text is not
# read at all – never as the one version its digits make
_PROSE = re.compile(r"(?i)\b(?:to|bis|through|thru|until|till|and|or|und|oder|later|earlier|prior|before|after|since|newer|older|higher|lower|above|below|ab)\b|\s-\s|[–—]")


def _span(part: str) -> dict | None | bool:
    """A part of a version text that is a range of two versions ("2.0 to 2.4", "8.0.0-8.0.37"): {from, to} with both
    ends; False when it is written as one but cannot be read (the end below the start, a side no version); None when
    it is no such range."""
    if m := _SPAN_WORDS.fullmatch(part):
        lo, hi = bound_v("generic", m.group(1)), bound_v("generic", m.group(2))
        if lo is None or hi is None or hi < lo:
            return False
    elif m := _SPAN_DASH.fullmatch(part):
        lo, hi = bound_v("generic", m.group(1)), bound_v("generic", m.group(2))
        if lo is None or hi is None or lo.key[:1] != hi.key[:1] or hi.depth < min(lo.depth, 3) or hi <= lo:
            return None  # one version with a dash in it (14.1-73.57)
    else:
        return None
    return {"from": m.group(1), "from_incl": True, "to": m.group(2), "to_incl": True}


def ranges_of(text: str) -> list[dict]:
    """The ranges of one version text, as range_of – but a text with several of them ('vers:intdot/>=1.2.0|<1.2.5|>=1.2.8|
    <1.2.9': two intervals, '<19.5.1, <19.4.3': two lines, '2.4.1|2.4.3': two versions, Siemens' older 'V15, V15.1, V16
    and V17') gives each of them, not only the last one. A range in words or with a dash ('2.0 to 2.4', '8.0.0-8.0.37')
    is a range with both ends (_span); a version may carry Siemens' "V" ('< V3.1', 'vers:intdot/<V3.1'). [] when it
    cannot be read – also prose around versions ('1.0 and later'): never one version made of its digits."""
    t = (text or "").strip()
    if len(t) > VTEXT_MAX:
        return []  # no range anyone wrote – and splitting it would be quadratic
    t = re.sub(r"^vers:[a-z]+/", "", t)
    if t in ("*", "all", "") or re.fullmatch(r"(?i)all\s+versions?", t):
        return [{"all": True, "text": "alle Versionen" if t else ""}]
    if m := re.fullmatch(r"(?i)(\d+(?:\.\d+)*)\s+all\s+versions?", t):
        return [{"line": m.group(1), "text": f"{m.group(1)}.x"}]
    t = re.sub(r"(?i)^all\s+versions?\s*(?=[<>=])", "", t)  # Siemens' older "All versions < V3.1"
    found: list[dict] = []
    parts: list[list[str]] = [[]]  # the written parts of each range (its text when there are several)
    out: dict = {"text": text.strip()[:80]}
    for part in re.split(r"\s*[|,]\s*|\s+(?=[<>=])|\s+(?:and|or|und|oder)\s+(?=[<>=]?\s*[Vv]?\d)", t):
        span = _span(part.strip())
        if span is False:
            return []
        if span:
            if any(k in out for k in ("from", "to", "exact")):
                found.append(out)
                out = {"text": ""}
                parts.append([])
            parts[-1].append(part.strip())
            out |= span
            continue
        m = re.fullmatch(r"(<=|>=|<|>|=)?\s*([Vv]?[0-9][0-9A-Za-z.\-_()+ ]*?)", part.strip())
        if not m or _PROSE.search(m.group(2)):
            return []
        op, ver = m.group(1) or "=", m.group(2).strip()
        key = "to" if op in ("<", "<=") else "from" if op in (">=", ">") else "exact"
        if _starts_new(out, key, ver):
            found.append(out)
            out = {"text": ""}
            parts.append([])
        parts[-1].append(part.strip())
        if key == "to":
            out |= {"to": ver, "to_incl": op == "<="}
        elif key == "from":
            out |= {"from": ver, "from_incl": op == ">="}
        else:
            out["exact"] = ver
    found.append(out)
    if len(found) > 1:
        for r, written in zip(found, parts, strict=True):
            r["text"] = " ".join(written)[:80]
    return found


def _v(scheme: str, text: str | None) -> V | None:
    if not text:
        return None
    return bound_v(scheme, text)


def eval_ranges(scheme: str, entry: dict, v: V | None) -> Verdict | None:
    """_eval_ranges – a list that was cut (story_details.MAX_VERSIONS) never says "not affected" but by its fix."""
    got = _eval_ranges(scheme, entry, v)
    if got is not None and entry.get("cut") and got.status == "not_affected" and got.reason in ("newer_than_listed", "newer_line", "out_of_range"):
        return Verdict("possible", "list_cut")
    return got


def _eval_ranges(scheme: str, entry: dict, v: V | None) -> Verdict | None:
    """One product of a CSAF document against an installed version. Upper bounds without a start are per line
    (BSI: "<19.5.1, <19.4.3": a 19.4.5 is fixed, a 19.5.0 is not); exact versions are a list (Cisco)."""
    ranges = [r for r in entry.get("affected") or [] if isinstance(r, dict)]
    fixed = [x for x in (_v(scheme, f) for f in entry.get("fixed") or []) if x is not None]
    if not ranges:
        return None
    if v is None:
        return Verdict("unversioned", "unversioned")
    if any(f == v for f in fixed):
        return Verdict("not_affected", "fixed")
    for n in entry.get("not_affected") or []:
        for r in ranges_of(n):
            ln = _v(scheme, r.get("line")) if r.get("line") else None
            if (ln is not None and v.startswith(ln)) or (r.get("exact") and _v(scheme, r["exact"]) == v):
                return Verdict("not_affected", "line_none" if ln is not None else "fixed")
    named: list[V] = []  # the release lines the document speaks about
    best: Verdict | None = None
    uppers: list[tuple[V, bool]] = []
    exacts: list[V] = []
    for r in ranges:
        if r.get("all"):
            best = worst(best, Verdict("affected", "all_listed"))
            continue
        if r.get("line"):
            ln = _v(scheme, r["line"])
            if ln is None:
                best = worst(best, Verdict("possible", "unparsed_data"))
            elif v.startswith(ln):
                best = worst(best, Verdict("affected", "line_all"))
            continue
        lo, hi = _v(scheme, r.get("from")), _v(scheme, r.get("to"))
        named += [x for x in (lo, hi, _v(scheme, r.get("exact")), _v(scheme, r.get("line"))) if x is not None]
        if (r.get("from") and lo is None) or (r.get("to") and hi is None):
            best = worst(best, Verdict("possible", "unparsed_data"))
            continue
        if r.get("exact"):
            ex = _v(scheme, r["exact"])
            if ex is None:
                best = worst(best, Verdict("possible", "unparsed_data"))
            else:
                exacts.append(ex)
                if ex == v:
                    best = worst(best, Verdict("affected", "in_list"))
            continue
        if lo is None and hi is not None:
            uppers.append((hi, bool(r.get("to_incl"))))
            continue
        inside = (lo is None or v > lo or (v == lo and r.get("from_incl", True))) and (hi is None or upto(v, hi, bool(r.get("to_incl"))))
        if inside:
            best = worst(best, Verdict("affected", "in_range", None if r.get("to_incl") or hi is None else hi.text))
    if uppers:
        same = [(h, incl) for h, incl in uppers if h.key[:2] == v.key[:2]]
        if same:
            if any(upto(v, h, incl) for h, incl in same):
                fix = min((h for h, incl in same if not incl and v < h), default=None)
                best = worst(best, Verdict("affected", "in_range", fix.text if fix else None))
            else:
                best = worst(best, Verdict("not_affected", "fixed"))
        elif all(v > h for h, _ in uppers):
            best = worst(best, Verdict("not_affected", "newer_line"))
        else:
            best = worst(best, Verdict("possible", "line_not_listed"))
    if best is not None and best.status == "affected" and not best.fixed:
        cand = [f for f in fixed if f > v]
        same = [f for f in cand if f.key[:2] == v.key[:2]]
        if cand:
            best.fixed = min(same or cand).text
    if best is None and exacts:
        # newer than every version named – the ends of ranges next to the list as well (the BSI's MySQL: "9.7.3" and
        # "9.7.0-9.7.3" next to "8.0.0-8.0.49": 8.0.50 is newer than its line's range, 9.7.4 than its line's list)
        same = [x for x in named if x.key[:2] == v.key[:2]]
        if v > max(same or named):
            return Verdict("not_affected", "newer_than_listed")
        return Verdict("possible", "not_listed")
    if best is None:
        same_fix = [f for f in fixed if f.key[:2] == v.key[:2]]
        if same_fix and v >= min(same_fix):
            return Verdict("not_affected", "fixed")
        if uppers:
            return Verdict("possible", "not_listed")
        if any(x.key[:2] == v.key[:2] for x in named):
            return Verdict("not_affected", "out_of_range")  # its line is named, the version lies outside the range
        if named and all(v > x for x in named):
            return Verdict("not_affected", "newer_line")
        return Verdict("possible", "line_not_listed")
    return best


def _provider(key: str) -> dict | None:
    from app import vendor_catalog

    return next((p for p in vendor_catalog.CSAF_PROVIDERS if p["key"] == key), None)


def _same_vendor(a: str, b: str) -> bool:
    """Two vendor names for the same company (as eval_cna compares them): the same first word, or one names the other."""
    na, nb = _norm(a), _norm(b)
    return bool(na and nb) and (na[:1] == nb[:1] or name_matches(a, b) or name_matches(b, a))


def _vendor_names(vendor: str) -> list[str]:
    """A catalogue vendor and the names in it: "Splunk (Cisco)" → Splunk (Cisco), Splunk, Cisco – a Cisco document may
    list a Splunk product in its Cisco or in a Splunk branch."""
    m = re.match(r"^(.*?)\s*\((.+)\)\s*$", vendor)
    return [vendor, m.group(1), m.group(2)] if m else [vendor]


def csaf_speaks_for(product: dict, data: dict) -> bool:
    """A CSAF provider's document (data["provider"], csaf.yaml) speaks only for the products of the vendors csaf.yaml
    maps the provider to – a Schneider Electric server never decides about Apache Tomcat (security review 0.1.26 H1).
    Documents without a provider (BSI, the stories' own CSAF) are not limited here."""
    key = data.get("provider")
    if not key:
        return True
    prov = _provider(str(key))
    if prov is None:
        return False  # a provider no longer in csaf.yaml: its documents speak for nobody
    pv = str(product.get("vendor") or "").strip().lower()
    return bool(pv) and pv in {v.lower() for v in prov["vendors"]}


def entries_for(product: dict, data: dict) -> list[dict]:
    """The products of a CSAF document that are this catalogue product – by CPE, else by name. A provider's document:
    only for its own vendors' products, and only entries in the product's vendor branch (csaf_speaks_for)."""
    if not csaf_speaks_for(product, data):
        return []
    own = str(product.get("vendor") or "") if data.get("provider") else ""
    cpes = {cpe_vendor_product(c) for c in product.get("cpes") or []} - {""}
    names = [(str(a), str(b)) for a, b in product.get("cna") or []] + [("", str(product.get("label") or ""))]
    names += [("", re.sub(r"\s*\(.*?\)\s*$", "", str(product.get("label") or "")))]
    excluded = [str(n) for n in product.get("excluded_names") or []]
    out = []
    lines: dict = {}  # Siemens' release lines as one entry ("WinCC V8.0: < 8.0.0.11", "WinCC V7.5: all versions")
    for e in data.get("products") or []:
        if own and not any(_same_vendor(str(e.get("vendor") or ""), o) for o in _vendor_names(own)):
            continue  # another vendor's branch in a provider's document
        if excluded and any(name_matches(str(e.get("name") or ""), n, str(e.get("vendor") or "")) for n in excluded):
            continue  # another product under the same CPE (Dovecot: OX Dovecot Pro)
        cpe = e.get("cpe") or ""
        if cpe and cpe_vendor_product(cpe) in cpes:  # an escaped colon stays in its field (mailcow:_dockerized)
            out.append(e)
            continue
        by, name = str(e.get("vendor") or ""), str(e.get("name") or "")
        if not cpe and any(w and (cna_named(by, name, v, w) if w.endswith("*") else name_matches(siemens_line(by, name)[0], w, by)) for v, w in names):
            base, line = siemens_line(by, name)
            if not line:
                out.append(e)
            elif not lines:
                out.append(lines := _entry_line({**e, "name": base, "affected": [], "fixed": [], "not_affected": []}, e, line))
            else:
                _entry_line(lines, e, line)
    return out


def _entry_line(into: dict, e: dict, line: str) -> dict:
    """The entry of one release line added to that of them all: "every version" is every version of the line, and a
    range without a beginning begins with it."""
    for r in e.get("affected") or []:
        if isinstance(r, dict):
            into["affected"].append({"line": line} if r.get("all") else {"from": line, **r} if r.get("to") else r)
    into["fixed"] += e.get("fixed") or []
    into["not_affected"] += e.get("not_affected") or []
    into["cut"] = into.get("cut") or e.get("cut")
    return into


# CSAF publishers that are the vendor itself (the stories' own documents of Siemens, Cisco, Fortinet – older records
# without the provider key); every other provider-less document comes from a coordinator (the BSI's WID)
VENDOR_PUBLISHERS = ("siemens", "cisco", "fortinet")


def csaf_by(data: dict) -> str:
    """Who speaks in a CSAF document: "vendor" (a CSAF provider of csaf.yaml – its documents are checked to be its own
    –, or a vendor's document that came with a story), "bsi" (CERT-Bund's WID documents) or "csaf" (another publisher)."""
    if data.get("provider"):
        return BY_VENDOR
    pub = str(data.get("publisher") or "").strip().lower()
    if pub.startswith("bsi") or str(data.get("kind") or "") == "bsi":
        return "bsi"
    if any(pub.startswith(n) for n in VENDOR_PUBLISHERS) or str(data.get("kind") or "") in VENDOR_PUBLISHERS:
        return BY_VENDOR
    return "csaf"


def eval_csaf(product: dict, data: dict, v: V | None) -> Verdict | None:
    best = None
    fixes: list[str] = []
    for e in entries_for(product, data):
        got = eval_ranges(product.get("scheme") or "generic", e, v)
        if got is not None and got.status == "affected" and got.fixed:
            fixes.append(got.fixed)
        if got is not None and got.status == "affected" and product.get("models") and not _family(e.get("name")):
            got = Verdict("possible", "unparsed_data")
        best = worst(best, got)
    if best is not None and best.status != "not_affected" and v is not None and product.get("models"):
        best = Verdict(best.status, best.reason, _model_fix(product, v, fixes), best.detail, best.note)
    return _from(best, csaf_by(data))


def with_third_party(own: Verdict | None, records: Verdict | None, complete: bool = True) -> Verdict | None:
    """A third party's verdict (a BSI document: csaf_by "bsi"/"csaf") next to the CVE records of its CVEs (the CNA –
    the vendor –, the NVD, CISA, OSV): the third party sums up several CVEs and the vendors' data, it does not decide
    against them.
    - "every version affected" without a version (all_listed) against records that say "not affected": "possibly",
      with the source named (BSI lists "Red Hat Enterprise Linux" for a package of it)
    - "not affected" against records that say "affected": the records (BSI's per-line bounds "<3.16.0, <3.15.2"
      merge two CVEs – one of them affects 3.15.2, CVE-2026-103995)
    - "possibly" (or nothing): the records where they decide – their "not affected" only when `complete`: every CVE
      of the document has a record that judged the product (a CVE without one, or whose record does not name the
      product, may be the one that affects the version: the third party's "possibly" stays)
    Otherwise the third party's verdict stays (its range, where the records do not decide)."""
    if own is None:
        return records
    if records is None:
        return own
    who = own.detail.get("by")
    if own.status == "affected" and own.reason == "all_listed":
        if records.status == "not_affected":
            return Verdict("possible", "all_listed_disputed", None, {"by": who} if who else {})
        if records.status == "affected":
            return records  # the records' range (with its fix) is more precise than "every version"
        return own
    if own.status == "not_affected" and records.status == "affected":
        return records
    if own.status not in ("affected", "not_affected") and (records.status == "affected" or (records.status == "not_affected" and complete)):
        return records
    return own



VEEAM_TOP = 10**9  # "every build of 12.3.2": 12.3.2.0 … 12.3.2.<this>
_TOKEN = re.compile(r"(?<![\w.])v?\d{1,9}(?:\.\d{1,9})+(?:[-.]?[a-z]{1,2}\d{1,6})?", re.I)


def _depth(product: dict) -> int:
    """0: unknown (no release data) – no version is short then (as vendor.short_version)."""
    from app import vendor_catalog  # the release lines say how long a complete version is

    if (product.get("scheme") or "generic") == "veeam":
        return VEEAM_BUILD_DEPTH  # a complete Veeam build has four parts (as the form says)
    return vendor_catalog.want_depth(product) or 0


def _short_probes(scheme: str, data: dict, v: V, depth: int) -> list[V]:
    """The versions a short version ("7.4", "1.25") stands for that the data can tell apart: the first and the last
    possible one, and every version the data names inside it with its neighbours (a range 7.4.5–7.4.8 inside "7.4").
    Empty: the data names nothing more precise than the version – it decides as it is."""
    inside: set[tuple[int, ...]] = set()
    for tok in set(_TOKEN.findall(json.dumps(data, default=str))):
        t = parse(scheme, tok) or parse("generic", tok)
        if t is not None and t.depth > v.depth and t.startswith(v):
            inside.add(t.key)
    if not inside:
        return []
    deep = max(depth, *(len(k) for k in inside))
    keys = {v.key + (0,) * (deep - v.depth), v.key + (VEEAM_TOP,) * (deep - v.depth)}
    for k in inside:
        keys |= {k, k[:-1] + (k[-1] + 1,)}
        if k[-1] > 0:
            keys.add(k[:-1] + (k[-1] - 1,))
    return [V(k, v.text) for k in sorted(keys)]


FIX_STEPS = 8
# A short version against a list of thousands (Cisco: "17.12" next to every release): each probe judges the whole record.
# PROBES_ALL are always asked; after that it stops as soon as two differ; beyond PROBES it is "possibly" – the time grows
# with the record, not with its square
PROBES_ALL = 32
PROBES = 128


# "not affected" because the record does not name the version – void where the record was stored incompletely
NOT_NAMED = frozenset({"out_of_range", "line_none", "newer_line", "newer_than_listed"})


def evaluate(product: dict, source: str, data: dict, version: str | None) -> Verdict | None:
    """The verdict of one advisory for one product and (optional) version. None: the advisory does not concern it. The
    fix it names is one the same record does not call affected (_checked_fix)."""
    if version and source in ("nvd", "cvelist"):
        data = _read_once(product, data)
    got = _checked_fix(product, source, data, _judge(product, source, data, version), version)
    if got is not None and got.status == "not_affected" and data.get("old_limit") and (
        got.reason in NOT_NAMED or (got.detail.get("by") == "nvd" and "own_line" not in got.note) or _cut_text(product, data)
    ):
        # stored by a parser before 0.1.62, which cut the lists at 200 versions and a text at 64 characters (migration
        # 0054): until it is read again
        return Verdict("possible", "list_cut")
    return got


OLD_TEXT = 64  # characters of a version text that a parser before 0.1.62 kept


def _cut_text(product: dict, data: dict) -> bool:
    """A row of this product with a version text of that length: what it ended with may be missing ("…, 11.1.4-")."""
    names = _cna_names(product)
    for src in [*(data.get("cna") or []), *(data.get("adp") or [])]:
        for a in src.get("affectedData") or [] if isinstance(src, dict) else []:
            if isinstance(a, dict) and _names_product(product, names, a):
                for x in a.get("versions") or []:
                    texts = [x.get(k) for k in ("version", "lessThan", "lessThanOrEqual")] + [c.get("at") for c in x.get("changes") or [] if isinstance(c, dict)]
                    if any(isinstance(t, str) and OLD_TEXT - 1 <= len(t) <= OLD_TEXT for t in texts):  # (a space at the end went)
                        return True
    return False


def _checked_fix(product: dict, source: str, data: dict, got: Verdict | None, version: str | None) -> Verdict | None:
    """An affected verdict with its fix judged by the same record: where the record calls the fix itself affected (two
    ranges that overlap – nginx "0.6.27 < 1.30.6" and "1.31.0 < 1.31.7" read as "< 1.31.7" for both; NVD's "< 1.29.8"
    next to the vendor's "< 1.30.4"), the next fix is taken; none that holds: none is shown. (A pre-release that is the
    only fix stays, named as such – "fixed_pre".)"""
    return holding_fix(got, lambda fixed: _judge(product, source, data, fixed), version)


def _names_build(data: dict, front: str, build: str) -> bool:
    """Whether the NVD names a build of exactly this release (Parallels "18.0.0_(53049)", the first of a range) – then
    the build counts. (The CNA's rows are read without it.)"""
    if not build.isdigit() or not data.get("configs"):
        return False
    rx = re.compile(rf"(?<![\d.]){re.escape(front.strip(' _').lstrip('vV'))}[\s_]*\(\d+\)")
    return rx.search(json.dumps(data["configs"], default=str).replace("\\", "")) is not None and not rx.search(json.dumps(data.get("cna"), default=str))


def as_installed(fixed: str, version: str | None) -> str:
    """A fixed version as the installed kind of build: the fix of NetScaler 13.1-37.235 FIPS is 13.1-37.236 FIPS – judged
    as the standard build 13.1-37.236 it was affected, and the standard fix 13.1-59.19 was shown instead."""
    kind = _FLAVOUR.search(version or "")
    return f"{fixed} {kind[0].upper()}" if kind and not _FLAVOUR.search(fixed) else fixed


def holding_fix(got: Verdict | None, judge: Callable[[str], Verdict | None], version: str | None = None) -> Verdict | None:
    """An affected verdict whose fix `judge` does not call affected itself – a later one it names, else none. `version`:
    the installed one (its fix is a build of the same kind, as_installed)."""
    if got is None or got.status != "affected" or not got.fixed:
        return got
    seen: set[str] = set()
    fixed: str | None = got.fixed
    while fixed and fixed not in seen and len(seen) < FIX_STEPS:
        seen.add(fixed)
        q = judge(as_installed(fixed, version))
        if q is None or q.status != "affected":
            return got if fixed == got.fixed else Verdict(got.status, got.reason, fixed, got.detail)
        fixed = q.fixed
    return Verdict(got.status, got.reason, None, got.detail)


def _judge(product: dict, source: str, data: dict, version: str | None) -> Verdict | None:
    """evaluate() without the check of the fix.
    A stored version is compared as the product's rules read it (app/version_input.py: "2019 CU15" for Exchange is
    15.2.1748, "iLO 6 v1.62" is 1.62) – one the rules refuse is not compared ("möglicherweise betroffen")."""
    scheme = product.get("scheme") or "generic"
    if version:
        version = version_input.effective(product, version)
        if version is None:
            base = evaluate(product, source, data, None)
            return _like(base, "possible", "unparsed_version") if base is not None and base.status != "not_affected" else base
    v = parse(scheme, version) if version and not _COMMIT.match(version.strip()) else None  # (a commit hash has no order)
    if v is not None and scheme == "generic" and (m := _ALT.match(version)) and not _OWN_BRACKET.match(version) and not _names_build(data, m[1], m[2]) and (b := bound_v(scheme, version)) is not None:
        # "20.1.1 (55740)" as the records' own are read: the version in front counts (a glued bracket is a part of it:
        # Cisco's 11.5(1), Zyxel's 2.70(AAHH.3))
        v = V(b.key, version)
    if v is not None and v.depth > 3 and "year_update" in (product.get("normalize") or ()):
        v = V(v.key[:3], version)  # ColdFusion 2025.0.14.332029: the records name the update, not its build
    if scheme == "cisco" and v is not None and ios_classic(v.text):
        # classic IOS (15.9(3)M9): compared within its train only – a listed release says "affected", nothing says
        # "not affected" (the next train may be unassessed)
        got = _evaluate(product, source, data, v)
        if got is not None and got.status == "not_affected":
            return _like(got, "possible", "ios_train")
        return got
    if version and v is None and scheme not in ("cloud",):
        # a version we cannot compare: never "not affected" – but only for advisories that concern the product at all
        base = evaluate(product, source, data, None)
        return _like(base, "possible", "unparsed_version") if base is not None and base.status != "not_affected" else base
    if scheme == "veeam" and v is not None and v.depth < VEEAM_BUILD_DEPTH:
        # "12.3.2" without its build: decided only where the first and the last build of 12.3.2 get the same verdict
        pad = VEEAM_BUILD_DEPTH - v.depth
        lo = _evaluate(product, source, data, V(v.key + (0,) * pad, v.text))
        hi = _evaluate(product, source, data, V(v.key + (VEEAM_TOP,) * pad, v.text))
        if lo is None or hi is None or lo.status == hi.status:
            return lo or hi
        return _like(lo, "possible", "build_needed", lo.fixed or hi.fixed)
    if scheme == "build" and v is not None and v.depth < BUILD_DEPTH:
        # "14.6" without its build: decided only where the first and the last build of 14.6 get the same verdict
        # (build bounds "< 14620" inside the line: "möglicherweise"; "< 10509" or "≤ 14.7": the same for every build)
        lo = _evaluate(product, source, data, V(v.key + (0,) * (BUILD_DEPTH - v.depth), v.text))
        hi = _evaluate(product, source, data, V(v.key + (VEEAM_TOP,) * (BUILD_DEPTH - v.depth), v.text))
        if lo is None or hi is None or lo.status == hi.status:
            return lo or hi
        return _like(lo, "possible", "build_number_needed", lo.fixed or hi.fixed)
    if v is not None and scheme not in ("panos", "windows", "ivanti", "cloud", "distro", "sap") and v.depth < (depth := _depth(product)):
        # a short version ("7.4" for FortiOS, "1.25" for nginx) stands for every release inside it: decided only where
        # all of them the data can tell apart get the same verdict – never "not affected" because 7.4 = 7.4.0 is
        probes = _short_probes(scheme, data, v, depth)
        if probes:
            got: list[Verdict | None] = []
            for p in probes[:PROBES]:
                got.append(_evaluate(product, source, data, p))
                if len(got) >= PROBES_ALL and len({g and g.status for g in got}) > 1 and any(g and g.fixed for g in got):
                    break  # decided: not the same for all of them
            known = [g for g in got if g is not None]
            if not known:
                return None
            if len({g.status for g in known}) == 1 and len(known) == len(got) == len(probes):
                return known[0]
            fix = next((g.fixed for g in known if g.status == "affected" and g.fixed), None)
            return _like(next((g for g in known if g.status == "affected"), known[0]), "possible", "short_version", fix)
    got = _evaluate(product, source, data, v)
    if got is not None and v is not None and got.status == "not_affected" and v.depth < 3 and scheme == "generic" and not _depth(product):
        # how long a complete version is, nobody says: "V11" for OpenScape's "V11 R0.22 < V11 R2.14" – not cleared, where
        # the record calls a release inside it affected
        inside = {k for b in _bounds(product, data, bool(data.get("configs")), v) if b.depth > v.depth and b.startswith(v) for k in (b.key, (*b.key[:-1], max(b.key[-1] - 1, 0)))}
        for p in [V(k, v.text) for k in sorted(inside)][:PROBES_ALL]:
            if (inner := _evaluate(product, source, data, p)) is not None and inner.status == "affected":
                return _like(inner, "possible", "short_version", inner.fixed)
    return got


_COMPONENT = re.compile(r"^\s*[<=>]*\s*([A-Za-z][\w-]*(?: [A-Za-z][\w-]*)*)[ _]+(?=\d)")


def _other_components(product: dict, data: dict) -> tuple[dict, bool]:
    """A record whose rows name components (SAP: "SAP_BASIS 758", "KERNEL 7.93", a bare "9.16" belongs to the one before)
    without the rows of those the installed version is not about – and whether there were any. 7.93 of the kernel said
    "not affected" for SAP_BASIS 7.58."""
    own = {c.upper() for c in product.get("components") or []}
    names = _cna_names(product)
    other = False
    blocks = []
    for src in data.get("cna") or []:
        rows = []
        for a in (src.get("affectedData") or []) if isinstance(src, dict) else []:
            if isinstance(a, dict) and _names_product(product, names, a):
                cur, keep = "", []
                for x in a.get("versions") or []:
                    if isinstance(x, dict) and (m := _COMPONENT.match(str(x.get("version") or ""))):
                        cur = m[1].replace(" ", "_").upper()
                    if not cur or cur in own:
                        keep.append(x)
                if len(keep) < len(a.get("versions") or []):
                    other = True
                    a = {k: w for k, w in a.items() if k != ROWS_READ} | {"versions": keep}
            rows.append(a)
        blocks.append({**src, "affectedData": rows} if isinstance(src, dict) else src)
    return ({**data, "cna": blocks} if other else data), other


def _evaluate(product: dict, source: str, data: dict, v: V | None) -> Verdict | None:
    scheme = product.get("scheme") or "generic"
    if source in ("nvd", "cvelist"):
        if of_suite(product, data):
            product = {**product, "cna": [[wv, "*"] for wv in dict.fromkeys(wv for wv, _ in product.get("cna") or [])]}
        if v is not None and product.get("components"):
            mine, other = _other_components(product, data)
            if other:
                got = _evaluate({**product, "components": None}, source, data, v)
                if got is None or (got.status == "affected" and (said := eval_cna(product, mine.get("cna") or [], v)) is not None and said.status == "affected"):
                    return got
                return _like(got, "possible", "unparsed_data")  # (the NVD's CPEs name the component's number as the product's)
    if source == "veeam":
        return _from(eval_veeam(product, data, v), BY_VENDOR)
    if source == "paloalto":
        return _from(eval_paloalto(product, data, v), BY_VENDOR)
    if source == "fortinet":
        return _from(eval_fortinet(product, data, v), BY_VENDOR)
    if source == "csaf":
        return eval_csaf(product, data, v)
    if source == "nvd":
        if scheme == "cloud":
            r = eval_nvd(product, data, None)
            return _like(r, "service", "cloud") if r is not None else None
        return eval_nvd(product, data, v)
    if source == "cvelist":
        if scheme == "cloud":
            r = eval_cvelist(product, data, None)
            return _like(r, "service", "cloud") if r is not None else None
        return eval_cvelist(product, data, v)
    if source == "osv":
        return _from(eval_osv(product, data, v), "osv") if scheme != "cloud" else None
    return None
