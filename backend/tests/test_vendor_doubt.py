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


def test_only_the_listed_reasons_may_say_not_affected():
    assert vm.Verdict("not_affected", "no_idea").status == "possible"
    assert all(vm.Verdict("not_affected", x).status == "not_affected" for x in vm.NOT_AFFECTED)
    assert len(vm.NOT_AFFECTED) <= 7  # a new one: name it there with the statement of the data it stands for – and here
