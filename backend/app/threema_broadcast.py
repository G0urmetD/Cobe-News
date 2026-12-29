"""Threema Broadcast: the channel type "threema_bc" – a distribution list or a group of the organisation's Threema
Broadcast (Threema Work).

Threema Broadcast (https://broadcast.threema.ch/de/api-doc) is Threema Work's tool for one-to-many messages: a
"Broadcast ID" (an identity like *BC00001) owns distribution lists (each member gets the message in a 1:1 chat with that
ID) and groups (one Threema group, everybody sees everybody). Cobe News only *sends* – who is in the list or group is
managed in Threema Broadcast itself.

- Base https://broadcast.threema.ch/api/v1, header X-API-Key. Only this host, only https, public addresses, TLS
  verified, redirects are not followed, timeouts; through HTTPS_PROXY as every channel.
- The API key is a channel secret: encrypted at rest (notify_channels.secrets["api_key"]), sent in the header only,
  never in a URL, never logged and never returned to the browser. Threema lets the key be bound to an IP address –
  docs/BETRIEB.md recommends it.
- Uids (identity, list, group) come from the admin or from Threema's own answer (the picker): they are checked against a
  safe character set before they go into a URL path.
- Threema's documentation: "Requests must be limited to 10,000 per day" (HTTP 429 beyond) – it does not say whether per
  key or per account. One request per message, one for the test, a few for the picker. DAILY_BUDGET counts all
  "threema_bc" channels and keys together (in this process – the app runs one worker): an event storm never uses up the
  day, whichever keys belong to one account.
- The lists of identities, distribution lists and groups have no paging (none documented): one request each.
- A message sent without a readable answer (a read timeout, a broken connection, a 2xx without a message) may have gone
  out: BroadcastError.maybe – the channel counts it as sent instead of posting it to the whole list again.
- Text ≤ TEXT_MAX bytes (the caller cuts it). Distribution lists take the text per language ({"de": "…"}), groups a plain
  string.
"""

import asyncio
import json
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from app import bounded, netaddr
from app.config import get_config, tls_verify

log = logging.getLogger("cobe_news.threema_broadcast")

HOST = "broadcast.threema.ch"
BASE = f"https://{HOST}/api/v1"
# documented as exactly 10 characters (examples: xxyyzz0099); the examples of the group list use 6 – a tolerant
# length, but only letters and digits: nothing that could change the path or add a query
UID = re.compile(r"^[A-Za-z0-9]{4,32}$")
API_KEY = re.compile(r"^[\x21-\x7e]{16,256}$")  # printable ASCII, no blank (an HTTP header value)
TEXT_MAX = 3500  # bytes
TIMEOUT = httpx.Timeout(10.0, connect=10.0)
DEADLINE_S = 20.0
BODY_MAX = 512 * 1024  # lists of lists/groups; a send answer is small
RATE_LIMIT_DEFAULT_S = 300
DAILY_BUDGET = 9000  # of the 10 000 requests a day (all keys together) – the rest stays for people working in Threema Broadcast itself
KINDS = ("list", "group")
transport: httpx.AsyncBaseTransport | None = None  # tests: a MockTransport – never the real service

_spent: dict[str, tuple[str, int]] = {}  # "all" → (UTC day, requests) – one counter for every key


class BroadcastError(Exception):
    """code: invalid | auth | forbidden | not_found | rate_limited | http | timeout | connection | proxy |
    bad_response | forbidden_target. Never carries the key. `maybe`: the request was written, its answer is missing or unreadable – a
    message may have gone out."""

    def __init__(self, code: str, status: int | None = None, retry_after: float | None = None, detail: str = "", *, maybe: bool = False) -> None:
        super().__init__(code)
        self.code, self.status, self.retry_after, self.detail, self.maybe = code, status, retry_after, detail[:64], maybe


def reset() -> None:
    _spent.clear()


def uid_ok(v: object) -> bool:
    return isinstance(v, str) and bool(UID.match(v))


def key_ok(v: object) -> bool:
    return isinstance(v, str) and bool(API_KEY.match(v))


def _retry_after(headers: httpx.Headers) -> float | None:
    try:
        v = float(headers.get("retry-after") or "")
    except ValueError:
        return None
    return min(v, 6 * 3600.0) if 0 <= v < 10**7 else None


def _spend(api_key: str, now: datetime | None = None) -> None:
    """Counts one request of the day – one counter for all keys (Threema's limit may be the account's). Over the
    budget: rate_limited until the next day (UTC) – Cobe News stops before Threema refuses the account's API use."""
    now = now or datetime.now(UTC)
    day = now.strftime("%Y%m%d")
    seen = _spent.get("all")
    n = (seen[1] if seen and seen[0] == day else 0) + 1
    _spent["all"] = (day, n)
    if n > DAILY_BUDGET:
        midnight = (now + timedelta(days=1)).replace(hour=0, minute=5, second=0, microsecond=0)
        raise BroadcastError("rate_limited", None, (midnight - now).total_seconds(), "daily budget")


async def _call(method: str, path: str, api_key: str, *, body: dict | None = None, use_proxy: bool = True) -> Any:
    """One API call – the parsed JSON answer, or BroadcastError. `path` is built from checked uids only."""
    if not key_ok(api_key):
        raise BroadcastError("auth")
    url = BASE + path
    policy = {"private_ok": False, "allow": ()}
    proxy = get_config().proxy if use_proxy else None
    if netaddr.forbidden_literal(url, **policy):
        raise BroadcastError("forbidden_target")
    _spend(api_key)
    headers = {"X-API-Key": api_key, "Accept": "application/json", "User-Agent": "Cobe-News-Broadcast/1", "Accept-Encoding": bounded.ACCEPT_ENCODING}
    verify = tls_verify()
    wire = netaddr.Wire(assume=transport is not None)  # was the request written? (a test's transport reports nothing)
    try:
        async with (
            asyncio.timeout(DEADLINE_S),
            httpx.AsyncClient(
                timeout=TIMEOUT,
                follow_redirects=False,
                proxy=proxy if transport is None else None,
                # without a proxy: the name is resolved once, checked and exactly that address connected to
                transport=transport or (None if proxy else netaddr.pinned_transport(verify, **policy)),
                trust_env=False,
                verify=verify,
            ) as c,
            c.stream(method, url, headers=headers, extensions={"trace": wire.trace}, **({"json": body} if body is not None else {})) as resp,
        ):
            status, resp_headers = resp.status_code, resp.headers
            try:
                data = await bounded.read_limited(resp, BODY_MAX, truncate=True)
            except bounded.BadEncoding:
                data = b""
    except (httpx.ConnectTimeout, httpx.PoolTimeout, httpx.WriteTimeout):
        raise BroadcastError("timeout", detail="connect") from None  # not written: nothing was sent
    except (TimeoutError, httpx.TimeoutException):
        # written, the answer missing – before that (a hanging proxy, TLS handshake): nothing was sent
        raise BroadcastError("timeout", detail="" if wire.written else "connect", maybe=wire.written) from None
    except httpx.ProxyError as exc:  # the proxy did not let us through (403, 407, 502 …) – Threema was never asked
        raise BroadcastError("proxy", detail=netaddr.proxy_status(exc)) from None
    except httpx.ConnectError as exc:
        text = str(exc).lower()
        if "forbidden target" in text:
            raise BroadcastError("forbidden_target") from None
        raise BroadcastError("connection", detail="dns" if "cannot resolve" in text else "tls" if ("ssl" in text or "certificate" in text) else "ConnectError") from None
    except httpx.WriteError:
        raise BroadcastError("connection", detail="WriteError") from None
    except Exception as exc:  # noqa: BLE001 - the name only: an exception's text is no place for request details
        raise BroadcastError("connection", detail=type(exc).__name__, maybe=wire.written) from None
    if status == 429:
        raise BroadcastError("rate_limited", status, _retry_after(resp_headers) or RATE_LIMIT_DEFAULT_S)
    if status == 401:
        raise BroadcastError("auth", status)  # key wrong, revoked – or bound to another IP address
    if status == 403:
        raise BroadcastError("forbidden", status)
    if status == 404:
        raise BroadcastError("not_found", status)  # identity, list or group unknown (or not reachable with this key)
    if not 200 <= status < 300:
        raise BroadcastError("http", status)
    try:
        return json.loads(data) if data else {}
    except (ValueError, UnicodeDecodeError):
        raise BroadcastError("bad_response", status, maybe=True) from None  # 2xx: a POST may have gone through


def _items(answer: Any, name: str) -> list[dict]:
    rows = answer.get(name) if isinstance(answer, dict) else None
    if not isinstance(rows, list):
        raise BroadcastError("bad_response")
    return [r for r in rows if isinstance(r, dict)]


def _name(v: Any) -> str:
    from app.plaintext import neutral

    return " ".join(neutral(v).split())[:120] if isinstance(v, str) else ""


async def identities(api_key: str, *, use_proxy: bool = True) -> list[dict]:
    """The Broadcast IDs this key may use – also the harmless check whether a key works (GET, nothing is sent)."""
    out = []
    for r in _items(await _call("GET", "/identities", api_key, use_proxy=use_proxy), "identities"):
        if uid_ok(r.get("id")):
            # `nickname` (API documentation 1.12) – none set: the picker shows its Threema ID
            out.append({"id": r["id"], "threema_id": _name(r.get("threemaId"))[:8], "name": _name(r.get("nickname"))})
    return out


async def targets(api_key: str, identity: str, *, use_proxy: bool = True) -> dict:
    """The active distribution lists and groups of one Broadcast ID – for the picker, so nobody types uids."""
    if not uid_ok(identity):
        raise BroadcastError("invalid")
    lists = _items(await _call("GET", f"/identities/{identity}/distribution_lists", api_key, use_proxy=use_proxy), "distributionLists")
    groups = _items(await _call("GET", f"/identities/{identity}/groups", api_key, use_proxy=use_proxy), "groups")

    def active(rows: list[dict]) -> list[dict]:  # Threema keeps deleted ones in the answer (state "deleted")
        return [{"id": r["id"], "name": _name(r.get("name"))} for r in rows if uid_ok(r.get("id")) and r.get("state", "active") == "active"]

    return {"lists": active(lists), "groups": active(groups)}


def chat_body(kind: str, text: str, lang: str) -> dict:
    """The request body: a distribution list takes the text per language, a group a plain string."""
    if kind == "list":
        return {"type": "text", "body": {lang if lang in ("de", "en") else "de": text}}
    return {"type": "text", "body": text}


async def send(api_key: str, identity: str, kind: str, target: str, text: str, lang: str, *, use_proxy: bool = True) -> str:
    """One message into a distribution list (kind "list") or a group (kind "group"): the uid of the message."""
    if kind not in KINDS or not uid_ok(identity) or not uid_ok(target):
        raise BroadcastError("invalid")
    if not text or len(text.encode()) > TEXT_MAX:
        raise BroadcastError("invalid")
    path = f"/identities/{identity}/{'distribution_lists' if kind == 'list' else 'groups'}/{target}/chat"
    answer = await _call("POST", path, api_key, body=chat_body(kind, text, lang), use_proxy=use_proxy)
    if not isinstance(answer, dict):
        raise BroadcastError("bad_response", maybe=True)
    mid = answer.get("uid") or answer.get("id") or answer.get("messageId")
    if not isinstance(mid, str | int) or not str(mid):
        raise BroadcastError("bad_response", maybe=True)  # 2xx without a message id: it may have gone out
    return str(mid)[:64]
