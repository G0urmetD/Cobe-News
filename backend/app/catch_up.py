"""What appears only because our matching got better is no news (0.1.62).

An update can bring a product more CPE or CNA names, whole version lists instead of cut ones, corrected verdicts or
another rule for what counts as told before. Its followers then see findings that were there all along. They are shown
at once – but none of them is sent as "new vulnerability", however recent it is. A mark per product says that it is
catching up: set by the migration of such a release (0054) and by a new catalogue version (vendor.relink_catalog), kept
in the settings (row NAME), so neither a restart nor a product evaluated late loses it.

While a product is catching up, an event is sent only for

- what is really new (`news`): a record stored after the update and published after the version before last looked
  (`seen`), one that came to a query of the NVD that had been answered before (the NVD analyses a CVE days after it is
  published – the 30 days of every new finding count then), or one whose content the vendor changed after the update
  (advisory_changes: a revision – a record only read better is none);
- an affected version with an active exploitation that became known in the last 30 days and that this installation did
  not know of (vendor._evaluate_product). One shown as "possibly" keeps it for later: it is told when the version turns
  out to be affected.

It ends with the first evaluation after everything the update set off is done (`settled`): the product linked again to the
stored records, each of its NVD queries answered, no record left that was cut – after MAX the records are no longer waited
for, and only what came with the first answer of a new query is held back (`late`). A query that has never answered is
waited for as long as it takes: its first answer brings the records of years."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app import settings as settings_store
from app.models import VendorAdvisory, VendorAdvisoryProduct, VendorAdvisoryState, VendorFetch

NAME = "vendor_catch_up"  # settings row: {product key: {"at": the update, "seen": what was published before is not new}}
MAX = timedelta(days=7)  # a record nobody delivers any more, a relink that does not come to an end: not waited for longer
# what was published this long before the last look may have been missed by it: a query runs every few hours (at most
# daily), a vendor's page gives only the day, the NVD publishes a little after the CNA
MARGIN = timedelta(days=1)


async def marks(db: AsyncSession) -> dict[str, dict]:
    return {k: v for k, v in (await settings_store.get(db, NAME)).items() if isinstance(v, dict) and v.get("at") and v.get("seen")}


async def start(db: AsyncSession, products: "set[str] | list[str]", now: datetime | None = None) -> None:
    """These products catch up from now on; one that does already keeps its time. Not committed here."""
    have = await marks(db)
    new = [k for k in sorted(set(products)) if k not in have]
    if not new:
        return
    now = now or datetime.now(UTC)
    last = await db.scalar(select(func.max(VendorFetch.last_ok_at)).where(VendorFetch.key.startswith("nvd", autoescape=True)))
    mark = {"at": now.isoformat(), "seen": (min(last or now, now) - MARGIN).isoformat()}
    await settings_store.put(db, NAME, {**have, **{k: mark for k in new}})


async def end(db: AsyncSession, product: str) -> None:
    have = await marks(db)
    if have.pop(product, None) is not None:
        await settings_store.put(db, NAME, have)
        await db.commit()


async def settled(db: AsyncSession, product: dict, mark: dict, linked: bool, now: datetime) -> bool:
    """Whether nothing the update set off is under way for this product any more (`linked`: linked again to the stored
    records). Asked before its view is computed: the evaluation that follows has seen it all."""
    from app import vendor

    at = datetime.fromisoformat(mark["at"])
    if not linked and not late(mark, now):
        return False
    keys = [k for k in vendor.fetch_keys(product) if k.startswith("nvd:")]
    if vendor._keyword_search(product):
        keys.append(f"nvdkw:{product['key']}")
    keys = [k[:300] for k in keys]
    if keys:
        done = set(await db.scalars(select(VendorFetch.key).where(VendorFetch.key.in_(keys), VendorFetch.last_ok_at >= at)))
        if not set(keys) <= done:
            return False
    if late(mark, now):
        return True
    # (a cut record of cvelistV5 is read again only while that source is switched on)
    sources = ("nvd", "cvelist") if (await vendor.config(db)).get("cvelist", True) else ("nvd",)
    cut = (
        select(VendorAdvisory.id)
        .join(VendorAdvisoryProduct, VendorAdvisoryProduct.advisory_id == VendorAdvisory.id)
        .where(VendorAdvisoryProduct.product == product["key"], VendorAdvisory.source.in_(sources), VendorAdvisory.data["old_limit"].as_boolean().is_(True))
        .limit(1)
    )
    return await db.scalar(cut) is None


def late(mark: dict, now: datetime) -> bool:
    """Catching up for longer than MAX – because a query has not answered yet."""
    return now - datetime.fromisoformat(mark["at"]) >= MAX


def _cpes(data: object) -> set[str]:
    """The CPEs (part:vendor:product) an NVD record's configurations name as vulnerable."""
    from app.vendor_match import cpe_fields

    out: set[str] = set()
    for cfg in (data.get("configs") or []) if isinstance(data, dict) else []:
        for node in (cfg.get("nodes") or []) if isinstance(cfg, dict) else []:
            for m in node.get("cpeMatch") or []:
                if isinstance(m, dict) and m.get("vulnerable", True):
                    out.add(":".join(cpe_fields(str(m.get("criteria") or ""))[:3]).replace("\\", ""))
    return out


async def news(db: AsyncSession, product: dict, findings: list[dict], mark: dict, now: datetime) -> set[str]:
    """The ids of the findings that are really new, not only to us – after MAX: all but those that came with the first
    answer of a query."""
    at, seen = datetime.fromisoformat(mark["at"]), datetime.fromisoformat(mark["seen"])
    of: dict[str, set[str]] = {}  # record → the findings it is part of
    for f in findings:
        for rid in (f["id"], *(f"{x['source']}:{x['ident']}" for x in f.get("also") or [])):
            of.setdefault(rid, set()).add(f["id"])
    # when each of the product's CPEs was first answered: what came later than that came to a query asked all along
    cpes = {f"nvd:{c}"[:300]: str(c).replace("\\", "") for c in product.get("cpes") or []}
    first = {cpes[k]: t for k, t in (await db.execute(select(VendorFetch.key, VendorFetch.first_ok_at).where(VendorFetch.key.in_(cpes), VendorFetch.first_ok_at.is_not(None)))).all()}
    is_late = late(mark, now)
    out: set[str] = set()
    ids = sorted(of)
    for i in range(0, len(ids), 1000):
        A, S = VendorAdvisory, VendorAdvisoryState  # noqa: N806
        stmt = select(A.id, A.stored_at, A.published_at, S.changed_at).outerjoin(S, S.advisory_id == A.id).where(A.id.in_(ids[i : i + 1000]))
        ask: dict[str, datetime] = {}
        for rid, stored, published, changed in await db.execute(stmt):
            if (is_late and stored <= at) or (stored > at and published is not None and published >= seen) or (changed is not None and changed > at):
                out |= of[rid]
            elif stored > at and rid.startswith("nvd:"):
                ask[rid] = stored
        if ask and first:
            for rid, data in await db.execute(select(A.id, A.data).where(A.id.in_(ask))):
                if any(first[c] < ask[rid] for c in _cpes(data) if c in first):
                    out |= of[rid]
    return out
