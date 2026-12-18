"""What appears only because our matching got better is no news (0.1.62).

An update can bring a product more CPE or CNA names, whole version lists instead of cut ones, corrected verdicts or
another rule for what counts as told before. Its followers then see findings that were there all along. They are shown
at once – but none of them is sent as "new vulnerability", however recent it is. A mark per product says that it is
catching up: set by the migration of such a release (0054) and by a new catalogue version (vendor.relink_catalog), kept
in the settings (row NAME), so neither a restart nor a product evaluated late loses it.

While a product is catching up, an event is sent only for

- what is really new (`news`): a record stored after the update and published after the version before last looked
  (`seen`), or one whose content the vendor changed after the update (advisory_changes: a revision – a record only read
  better is none);
- an affected version with an active exploitation that became known in the last 30 days and that this installation did
  not know of (vendor._evaluate_product, `catch`).

It ends with the first evaluation after everything the update set off is done (`settled`): the product linked again to the
stored records, each of its NVD queries answered, no record left that was cut – at the latest after MAX."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app import settings as settings_store
from app.models import VendorAdvisory, VendorAdvisoryProduct, VendorAdvisoryState, VendorFetch

NAME = "vendor_catch_up"  # settings row: {product key: {"at": the update, "seen": what was published before is not new}}
MAX = timedelta(days=7)  # a query that keeps failing, a record nobody delivers any more: normal again after this long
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
    if now - at >= MAX:
        return True
    if not linked:
        return False
    keys = [k for k in vendor.fetch_keys(product) if k.startswith("nvd:")]
    if vendor._keyword_search(product):
        keys.append(f"nvdkw:{product['key']}")
    keys = [k[:300] for k in keys]
    if keys:
        done = set(await db.scalars(select(VendorFetch.key).where(VendorFetch.key.in_(keys), VendorFetch.last_ok_at >= at)))
        if not set(keys) <= done:
            return False
    cut = (
        select(VendorAdvisory.id)
        .join(VendorAdvisoryProduct, VendorAdvisoryProduct.advisory_id == VendorAdvisory.id)
        .where(VendorAdvisoryProduct.product == product["key"], VendorAdvisory.source.in_(("nvd", "cvelist")), VendorAdvisory.data["old_limit"].as_boolean().is_(True))
        .limit(1)
    )
    return await db.scalar(cut) is None


async def news(db: AsyncSession, findings: list[dict], mark: dict) -> set[str]:
    """The ids of the findings that are really new, not only to us."""
    at, seen = datetime.fromisoformat(mark["at"]), datetime.fromisoformat(mark["seen"])
    of: dict[str, set[str]] = {}  # record → the findings it is part of
    for f in findings:
        for rid in (f["id"], *(f"{x['source']}:{x['ident']}" for x in f.get("also") or [])):
            of.setdefault(rid, set()).add(f["id"])
    out: set[str] = set()
    ids = sorted(of)
    for i in range(0, len(ids), 1000):
        stmt = (
            select(VendorAdvisory.id)
            .outerjoin(VendorAdvisoryState, VendorAdvisoryState.advisory_id == VendorAdvisory.id)
            .where(
                VendorAdvisory.id.in_(ids[i : i + 1000]),
                or_((VendorAdvisory.stored_at > at) & (VendorAdvisory.published_at >= seen), VendorAdvisoryState.changed_at > at),
            )
        )
        for rid in await db.scalars(stmt):
            out |= of[rid]
    return out
