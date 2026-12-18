"""When in doubt "possibly" (app/vendor_match.py, NOT_AFFECTED): random records – the same ones in every run – against
what must hold for every record: a gap, a word nobody can read or a contradiction never becomes "not affected", a wider
range never turns "affected" into "not affected", the order of a record's rows does not matter, and a fix that is shown
is itself not affected."""

import copy
import random

import pytest

from app import vendor_catalog as catalog
from app import vendor_match as vm
from app.vendor_match import evaluate

N = 200  # records per product and property
# product → (how its versions are written, NVD's CPE, the CNA's names)
PRODUCTS = {
    "gitlab": (lambda a, b, c: f"{a}.{b}.{c}", "a:gitlab:gitlab", ("GitLab", "GitLab")),
    "zabbix": (lambda a, b, c: f"{a}.0.{b * 10 + c}", "a:zabbix:zabbix", ("Zabbix", "Zabbix")),
    "fortios": (lambda a, b, c: f"{a}.{b}.{c}", "o:fortinet:fortios", ("Fortinet", "FortiOS")),
    "panos": (lambda a, b, c: f"{a}.{b}.{c}", "o:paloaltonetworks:pan-os", ("Palo Alto Networks", "PAN-OS")),
    "cisco-asa": (lambda a, b, c: f"9.{a}.{b}.{c}", "o:cisco:adaptive_security_appliance_software", ("Cisco", "Cisco Adaptive Security Appliance (ASA) Software")),
    "junos": (lambda a, b, c: f"{a + 10}.4R{b + 1}-S{c + 1}", "o:juniper:junos", ("Juniper Networks", "Junos OS")),
}
UNREADABLE = ("see advisory", "TBD", "all supported builds", "current", "?", "Refer to the vendor", "Q3 release", "v.next", "–")


def _triple(r: random.Random) -> tuple[int, int, int]:
    return r.randint(9, 14), r.randint(0, 4), r.randint(0, 9)


class Rec:
    """Ranges [start, end) of number triples as an NVD record, a CNA's rows or both – and whether a version is in one."""

    def __init__(self, r: random.Random, product: str, shape: str):
        self.r, self.product, self.shape = r, product, shape
        self.text, self.cpe, self.name = PRODUCTS[product]
        self.ranges = []
        for line in r.sample(range(9, 15), r.randint(1, 4)):
            lo, hi = sorted(r.sample(range(50), 2))
            self.ranges.append([(line, lo // 10, lo % 10), (line, hi // 10, hi % 10)])

    def hits(self, v: tuple) -> bool:
        return any(a <= v < b for a, b in self.ranges)

    def data(self, ranges: list | None = None) -> dict:
        ranges = ranges if ranges is not None else self.ranges
        d: dict = {"configs": [], "cna": [], "desc": "x"}
        if self.shape in ("nvd", "both"):
            d["configs"] = [{"nodes": [{"cpeMatch": [self.match(a, b) for a, b in ranges]}]}]
        if self.shape in ("cna", "both"):
            rows = [{"version": self.text(*a), "lessThan": self.text(*b), "status": "affected", "versionType": "custom"} for a, b in ranges]
            d["cna"] = [{"source": "cna", "affectedData": [{"vendor": self.name[0], "product": self.name[1], "defaultStatus": "unaffected", "versions": rows}]}]
        return d

    def match(self, a, b) -> dict:
        return {"vulnerable": True, "criteria": f"cpe:2.3:{self.cpe}:*:*:*:*:*:*:*:*", "versionStartIncluding": self.text(*a), "versionEndExcluding": self.text(*b)}

    def judge(self, data: dict, v: tuple | str):
        return evaluate(catalog.product(self.product), "cvelist" if self.shape == "cna" else "nvd", data, v if isinstance(v, str) else self.text(*v))


def _records(product: str, shape: str, what: str):
    r = random.Random(f"{product} {shape} {what}")
    for _ in range(N):
        rec = Rec(r, product, shape)
        a, b = r.choice(rec.ranges)
        v = r.choice([a, (a[0], *divmod((a[1] * 10 + a[2] + b[1] * 10 + b[2]) // 2, 10)), _triple(r), b])
        yield r, rec, v


each = pytest.mark.parametrize("shape", ["nvd", "cna", "both"])
every = pytest.mark.parametrize("product", sorted(PRODUCTS))


def _rows(data: dict) -> list[dict]:
    return [m for c in data["configs"] for n in c["nodes"] for m in n["cpeMatch"]] + [x for s in data["cna"] for a in s["affectedData"] for x in a["versions"]]


def _bounds(row: dict) -> list[str]:
    return [k for k in ("versionStartIncluding", "versionEndExcluding", "version", "lessThan") if k in row]


@each
@every
def test_the_verdict_is_the_range(product, shape):
    """The generator itself: without any damage the verdict is what the ranges say (older than all of them: "possibly")."""
    for _, rec, v in _records(product, shape, "plain"):
        got = rec.judge(rec.data(), v)
        older = all(v < a for a, _ in rec.ranges)
        assert got.status in (("affected",) if rec.hits(v) else ("not_affected", "possible") if older else ("not_affected",)), (rec.ranges, v, got)


@each
@every
def test_a_bound_nobody_can_read_is_no_all_clear(product, shape):
    for r, rec, v in _records(product, shape, "unreadable"):
        if not rec.hits(v):
            continue
        data = rec.data()
        for row in _rows(data):  # every source alike: none of them says any more where the range ends
            for k in r.sample(_bounds(row), r.randint(1, 2)):
                row[k] = r.choice(UNREADABLE)
        got = rec.judge(data, v)
        assert got is None or got.status != "not_affected", (_rows(data), v, got)


@each
@every
def test_a_contradiction_is_no_all_clear(product, shape):
    """Start and end exchanged: nobody knows what was meant."""
    for _, rec, v in _records(product, shape, "contradiction"):
        if not rec.hits(v):
            continue
        got = rec.judge(rec.data([[b, a] if a <= v < b else [a, b] for a, b in rec.ranges]), v)
        assert got is None or got.status != "not_affected", (rec.ranges, v, got)


@each
@every
def test_a_cut_record_is_no_all_clear(product, shape):
    """A record known to be cut (the row of the installed version may be the one that is missing)."""
    for _, rec, v in _records(product, shape, "cut"):
        if not rec.hits(v):
            continue
        data = rec.data([x for x in rec.ranges if not x[0] <= v < x[1]])
        got = rec.judge({**data, "old_limit": True}, v)
        assert got is None or got.status != "not_affected", (data, v, got)


@each
@every
def test_an_unknown_status_is_no_all_clear(product, shape):
    for r, rec, v in _records(product, shape, "status"):
        if not rec.hits(v) or shape == "nvd":  # a CPE match has no status
            continue
        data = rec.data()
        data["configs"] = []
        for s in data["cna"]:
            for a in s["affectedData"]:
                a["defaultStatus"] = r.choice(["unknown", "", None, "n/a"])
                for x in a["versions"]:
                    x["status"] = r.choice(["unknown", "", None, "maybe"])
        got = rec.judge(data, v)
        assert got is None or got.status != "not_affected", (data, v, got)


@each
@every
def test_a_wider_range_never_gives_an_all_clear(product, shape):
    for r, rec, v in _records(product, shape, "wider"):
        if rec.judge(rec.data(), v).status != "affected":
            continue
        wider = [[(a[0], *divmod(r.randint(0, a[1] * 10 + a[2]), 10)), (b[0], *divmod(r.randint(b[1] * 10 + b[2], 60), 10))] for a, b in rec.ranges]
        got = rec.judge(rec.data(wider), v)
        assert got.status != "not_affected", (rec.ranges, wider, v, got)


@each
@every
def test_the_order_of_the_rows_does_not_matter(product, shape):
    for r, rec, v in _records(product, shape, "order"):
        data = rec.data()
        for row in _rows(data):  # … also with gaps in it
            if r.random() < 0.2:
                row[r.choice(_bounds(row))] = r.choice(UNREADABLE)
        want = rec.judge(data, v)
        other = copy.deepcopy(data)
        for c in other["configs"]:
            for n in c["nodes"]:
                r.shuffle(n["cpeMatch"])
        for s in other["cna"]:
            for a in s["affectedData"]:
                r.shuffle(a["versions"])
        got = rec.judge(other, v)
        assert (got.status, got.fixed) == (want.status, want.fixed), (_rows(data), v, want, got)


@each
@every
def test_a_fix_that_is_shown_is_not_affected_itself(product, shape):
    seen = 0
    for r, rec, v in _records(product, shape, "fix"):
        data = rec.data()
        if shape == "both" and r.random() < 0.5:  # the sources disagree about the end
            rec.shape = "nvd"
            data["configs"] = rec.data([[a, (b[0], *divmod(b[1] * 10 + b[2] + r.randint(1, 5), 10))] for a, b in rec.ranges])["configs"]
            rec.shape = "both"
        got = rec.judge(data, v)
        if got.status == "not_affected" or not got.fixed:
            continue
        seen += 1
        fixed = rec.judge(data, got.fixed)
        assert fixed.status != "affected", (_rows(data), v, got, fixed)
        assert shape == "both" or fixed.status == "not_affected", (_rows(data), v, got, fixed)
    assert seen > N / 10


@every
def test_a_record_that_says_nothing_is_no_all_clear(product):
    """Rows of noise: no exception, no "not affected"."""
    r = random.Random(f"{product} noise")
    words = (*UNREADABLE, "", " ", None, [], {}, "*", "-", "n/a", "<", ">= ", "<=", "\u0000")
    for _ in range(N):
        rows = [{k: r.choice(words) for k in r.sample(["version", "lessThan", "lessThanOrEqual", "status", "versionType", "changes"], r.randint(1, 5))} for _ in range(r.randint(0, 4))]
        _, cpe, name = PRODUCTS[product]
        match = {"vulnerable": True, "criteria": f"cpe:2.3:{cpe}:{r.choice(['*', '-', '?', 'x'])}:*:*:*:*:*:*:*", **{k: r.choice(words) for k in r.sample(["versionStartIncluding", "versionEndExcluding", "versionEndIncluding"], r.randint(0, 3))}}
        data = {"configs": r.choice([[], [{"nodes": [{"cpeMatch": [match]}]}]]), "cna": [{"source": "cna", "affectedData": [{"vendor": name[0], "product": name[1], "versions": rows}]}], "desc": "x"}
        for source in ("nvd", "cvelist"):
            got = evaluate(catalog.product(product), source, data, PRODUCTS[product][0](*_triple(r)))
            assert got is None or got.status != "not_affected", (data, got)


# ---------------------------------------------------------------- classes that slipped through once


@every
def test_several_fixes_in_one_row(product):
    """"11.2.0 < 11.2.10-h2, 11.2.7-h8, 11.2.4-h15": a list of ends is one range per line, or the fix of the next release."""
    r = random.Random(f"{product} ends")
    text, _, name = PRODUCTS[product]
    for _ in range(N):
        line, low = r.randint(9, 14), r.randint(0, 4)
        ends = sorted(r.sample(range(1, 10), r.randint(2, 4)))
        if product == "panos":  # the same line, a hotfix of several maintenance releases
            fixes = [(e, f"{line}.{low}.{e}-h{r.randint(2, 9)}") for e in ends]
            row = {"version": f"{line}.{low}.0", "lessThan": ", ".join(t for _, t in r.sample(fixes, len(fixes))), "status": "affected"}
            probes = [(f"{line}.{low}.{e - 1}", e - 1 not in ends) for e in ends if e > 1] + [(f"{line}.{low}.{e}-h1", True) for e in ends]
            patched = [t for _, t in fixes]
        else:  # one end for each line
            lines = range(9, 9 + len(ends))
            fixes = [text(n, e % 5, e) for n, e in zip(lines, ends, strict=True)]
            row = {"version": "0", "lessThan": ", ".join(r.sample(fixes, len(fixes))), "status": "affected"}
            probes = [(text(n, e % 5, e - 1), True) for n, e in zip(lines, ends, strict=True)]
            patched = fixes
        data = {"cna": [{"source": "cna", "affectedData": [{"vendor": name[0], "product": name[1], "defaultStatus": r.choice(["unaffected", "unknown", None]), "versions": [row]}]}], "desc": "x"}
        judge = lambda v: evaluate(catalog.product(product), "cvelist", data, v).status  # noqa: E731, B023
        assert all(judge(v) == "affected" for v, hit in probes if hit), (row, probes)
        assert all(judge(v) == "not_affected" for v in patched), (row, patched)


SPANS = ("{a} - {b}", "{a}-{b}", "{a} – {b}", "{a} to {b}", "{a} through {b}", "from {a} to {b}", "{a} up to {b}", "v{a} - v{b}")
NO_SPANS = ("{a} and some builds up to {b}", "between {a} or so and {b}", "{a} to {b} on certain models", "{a} through the latest")


@pytest.mark.parametrize("product", ["fortios", "gitlab", "zabbix"])
def test_a_range_written_into_the_version_field(product):
    r = random.Random(f"{product} span")
    text, _, name = PRODUCTS[product]
    for _ in range(N):
        line, (lo, mid, hi) = r.randint(9, 14), sorted(r.sample(range(50), 3))
        a, v, b = (text(line, n // 10, n % 10) for n in (lo, mid, hi))
        for words, sure in ((r.choice(SPANS), True), (r.choice(NO_SPANS), False)):
            row = {"version": words.format(a=a, b=b), "status": "affected"}
            data = {"cna": [{"source": "cna", "affectedData": [{"vendor": name[0], "product": name[1], "defaultStatus": r.choice(["unaffected", "unknown", None]), "versions": [row]}]}], "desc": "x"}
            got = [evaluate(catalog.product(product), "cvelist", data, x).status for x in (a, v, b)]
            assert got == ["affected"] * 3 if sure else "not_affected" not in got, (row, v, got)


@pytest.mark.parametrize("product", sorted(set(PRODUCTS) - {"cisco-asa"}))  # (complete lists: test_vendor_ranges.py)
def test_nothing_is_known_about_versions_above_a_list(product):
    """defaultStatus "unknown" (Cisco ISE CVE-2025-20286): above the last release named nobody says "not affected"."""
    r = random.Random(f"{product} unknown")
    text, _, name = PRODUCTS[product]
    for _ in range(N):
        line, low, n = r.randint(9, 14), r.randint(0, 4), r.randint(1, 7)
        rows = [{"version": text(line, low, i), "status": "affected"} for i in range(n)]
        data = {"cna": [{"source": "cna", "affectedData": [{"vendor": name[0], "product": name[1], "defaultStatus": "unknown", "versions": r.sample(rows, n)}]}], "desc": "x"}
        got = [evaluate(catalog.product(product), "cvelist", data, text(line, low, i)).status for i in (r.randrange(n), n, n + 1)]
        assert got[0] == "affected" and "not_affected" not in got[1:], (rows, got)


def test_the_kind_of_the_build_decides():
    """NetScaler: FIPS builds have fixes of their own (13.1-37.x), the standard ones theirs (13.1-59.x)."""
    r = random.Random("netscaler flavour")
    p = catalog.product("netscaler-adc")
    for _ in range(N):
        fips, std = r.randint(200, 260), r.randint(5, 30)
        ms = [{"vulnerable": True, "criteria": f"cpe:2.3:a:citrix:netscaler_application_delivery_controller:*:*:*:*:{ed}:*:*:*", "versionStartIncluding": "13.1", "versionEndExcluding": end} for ed, end in (("fips", f"13.1-37.{fips}"), ("-", f"13.1-59.{std}"))]
        data = {"configs": [{"nodes": [{"cpeMatch": r.sample(ms, 2)}]}], "cna": [], "desc": "x"}
        old, new = evaluate(p, "nvd", data, f"13.1-37.{fips - r.randint(1, 9)} FIPS"), evaluate(p, "nvd", data, f"13.1-37.{fips + r.randint(0, 9)} FIPS")
        assert (old.status, old.fixed, new.status) == ("affected", f"13.1-37.{fips}", "not_affected"), (data, old, new)
        old, new = evaluate(p, "nvd", data, f"13.1-59.{std - r.randint(1, 4)}"), evaluate(p, "nvd", data, f"13.1-59.{std + r.randint(0, 9)}")
        assert (old.status, old.fixed, new.status) == ("affected", f"13.1-59.{std}", "not_affected"), (data, old, new)


def test_only_the_listed_reasons_may_say_not_affected():
    assert vm.Verdict("not_affected", "no_idea").status == "possible"
    assert all(vm.Verdict("not_affected", x).status == "not_affected" for x in vm.NOT_AFFECTED)
    assert len(vm.NOT_AFFECTED) <= 7  # a new one: name it there with the statement of the data it stands for – and here
