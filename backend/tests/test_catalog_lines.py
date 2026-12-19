"""Every product of the catalogue shows release lines or says why it has none – a product added without either fails
here, so that none is forgotten."""

from app import vendor_catalog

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
