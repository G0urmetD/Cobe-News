"""Every product of the catalogue shows release lines or says why it has none – a product added without either fails
here, so that none is forgotten."""

import re
import signal
import time

from app import release_sources, vendor_catalog

SOURCES = ("eol", "releases", "lines")
PRODUCTS = {p["key"]: p for p in vendor_catalog.load()["products"]}


def test_every_product_has_release_lines_or_a_reason():
    missing = [k for k, p in PRODUCTS.items() if not p.get("cloud") and not p.get("no_lines") and not any(p.get(s) for s in SOURCES)]
    assert not missing, f"{len(missing)} products without release lines (eol, releases, lines) or a reason (no_lines): {missing[:20]}"


def test_endoflife_keys_exist():
    wrong = {k: p["eol"] for k, p in PRODUCTS.items() if p.get("eol") and not vendor_catalog.releases(p["eol"])}
    assert not wrong


def test_lines_of_the_catalogue_can_be_compared_with_versions():
    """A line name the version scheme cannot read would never match an entered version."""
    from app import known_versions

    odd = []
    for k, p in PRODUCTS.items():
        rows = (p.get("lines") or {}).get("rows") or []
        if rows and not vendor_catalog.releases(p.get("eol")) and known_versions.checked(p):
            odd += [f"{k}: {r['name']}" for r in rows if not any(ch.isdigit() for ch in r["name"])]
    assert not odd


def test_no_pattern_of_a_release_page_can_stop_the_app():
    """`re` holds the interpreter while it searches: a page broken in the wrong way (thousands of blank lines, a number
    without end, the same words over and over) must not cost a pattern more than a moment. Through page_text, as the app
    reads a page; CPU time of a small page – a pattern that grows with the square of the text shows there already (0.6 s
    and more before page_text tidied the text) – and stopped after two seconds."""

    def stop(*_a):  # noqa: ANN002
        raise TimeoutError

    slow = []
    before = signal.signal(signal.SIGVTALRM, stop)
    try:
        for p in PRODUCTS.values():
            cfg = p.get("releases") or {}
            if not cfg.get("page"):
                continue
            words = sorted(re.findall(r"[A-Za-z][A-Za-z ]{2,}", re.sub(r"\\[A-Za-z]|\(\?P<\w+>", "\n", cfg["pattern"])), key=len)[-2:]
            units = ["\n", "<br> ", "1", "1.", "1.1.1.1", "1 ", "1.1.1\n", "2026-12-01 ", "Dec 1, 2026 ", "a", "A b "]
            units += [w + end for w in words for end in ("", "1", " 1.1\n", " ", "\n")]
            for unit in units:
                text = release_sources.page_text(("<p>" + unit * (20_000 // len(unit))).encode())
                at = time.process_time()
                signal.setitimer(signal.ITIMER_VIRTUAL, 2)
                try:
                    sum(1 for _ in zip(re.finditer(cfg["pattern"], text), range(release_sources.KEEP_VERSIONS)))
                except TimeoutError:
                    pass
                finally:
                    signal.setitimer(signal.ITIMER_VIRTUAL, 0)
                if (took := time.process_time() - at) > 0.3:
                    slow.append((p["key"], unit, round(took, 2)))
                    break
    finally:
        signal.signal(signal.SIGVTALRM, before)
    assert not slow, slow
