"""CVE records that are wrong and stay wrong: what the vendor's own advisory says instead (catalog/corrections.yaml).

A vendor sometimes replaces a fix that did not hold and corrects only its page, not its CVE record – the record then calls
a vulnerable version "not affected" and recommends it as the fix (CVE-2024-38812, vCenter 8.0 U3b). The entries here are
read like the affected rows of a CVE record, by the same matcher; nothing else is special about them."""

import datetime
import functools

import yaml
from pydantic import BaseModel, ConfigDict, Field

from app import catalog_data
from app.vendor_match import _cna_names as cna_names

FILE = catalog_data.DIR / "corrections.yaml"


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Line(_M):
    start: str = Field(alias="from", min_length=1)
    before: str = Field(min_length=1)


class Correction(_M):
    cve: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    products: list[str] = Field(min_length=1)
    source: str = Field(pattern=r"^https://")
    checked: datetime.date
    why: str = Field(min_length=1)
    affected: list[Line] = Field(min_length=1)

    def data(self, vendor: str, name: str) -> dict:
        """As the data of a stored cvelistV5 record (cvelist.parse_one), under a name the product goes by there."""
        rows = [{"version": x.start, "lessThan": x.before, "status": "affected", "versionType": "custom"} for x in self.affected]
        return {"configs": [], "adp": [], "cna": [{"affectedData": [{"vendor": vendor, "product": name, "defaultStatus": "unaffected", "versions": rows}]}]}


@functools.cache
def entries() -> tuple[Correction, ...]:
    return tuple(Correction.model_validate(x) for x in yaml.safe_load(FILE.read_text(encoding="utf-8")) or [])


@functools.cache
def _by_product() -> dict[str, dict[str, Correction]]:
    out: dict[str, dict[str, Correction]] = {}
    for c in entries():
        for key in c.products:
            out.setdefault(key, {})[c.cve] = c
    return out


def of(product: dict, cve: str | None) -> dict | None:
    """The data that takes the place of the CVE's records for this product, or None (nearly always)."""
    mine = _by_product().get(product["key"])
    if not mine or not cve or (c := mine.get(cve.upper())) is None:
        return None
    vendor, name = cna_names(product)[0]
    return c.data(vendor, name)


def concern(product: dict) -> bool:
    return product["key"] in _by_product()
