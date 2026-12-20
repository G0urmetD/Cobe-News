"""Threema Gateway: Cobe News sends Threema messages from the organisation's Gateway ID (*XXXXXXX) – in end-to-end mode
or, for an ID set up that way at Threema, in basic mode (0.1.62).

Who uses it: the channel type "threema" (app/threema_channel.py – a list of verified Threema IDs) and the personal way
"threema" (app/threema_link.py – a person links their own Threema ID). Threema (private) and Threema Work users are
reached the same way: a recipient is a plain 8-character Threema ID. Only outbound HTTPS to msgapi.threema.ch – no
callback, Cobe News is not reachable from outside; so no delivery receipts either (noDeliveryReceipts).

- **Off until set up.** An admin enters the Gateway ID, its secret and private key (or generates a key pair here) under
  Einstellungen › Kanäle & Regeln › Threema Gateway and switches it on (settings section "threema"). Secret and private
  key are encrypted at rest (crypto, *_enc) and never returned to the browser, logged or written into the audit log –
  except a key pair generated here: its private key is in that one answer, for the admin's backup (Threema keeps an
  end-to-end ID's key for good: a lost private key loses the ID). A replaced key holds every send (key_replaced) until
  the admin's check saw it match the key registered at Threema; the confirmed key of a switched-on Gateway is never
  replaced (threema_api).
- **Two modes** (settings `mode`; Threema ties the mode to the ID, the other mode's calls are refused with HTTP 400):
  "e2e" – as described below – and "basic": only Gateway ID and secret, one send_simple per recipient, the text goes to
  Threema over TLS and Threema encrypts it for the recipient – so Threema can read it. No key is looked up or pinned in
  basic mode (the server holds the keys); a stored private key is kept, unused.
- **End-to-end.** Every message is encrypted here (NaCl crypto_box: our private key, the recipient's public key, a random
  24-byte nonce). Threema's servers only see who sends to whom and when – not the text. The container is the type byte
  0x01 (text) + the UTF-8 text + PKCS#7 padding of a random 1..255 bytes, raised so text + padding are at least 32 bytes.
  Text at most TEXT_MAX bytes: with the type byte and at most 255 bytes of padding the box stays below what the API takes.
- **Pinned keys.** A recipient's public key comes from /pubkeys/{id} (cached PUBKEY_TTL in this process – the API asks
  for caching; a send to a pinned key uses a cached key at most PINNED_TTL old). A caller that pinned a key (`expected`)
  gets "key_changed" instead of a message encrypted to a key nobody confirmed. Only a lookup's 404 means "unknown ID";
  a send's 400/404 is "refused" (the sender or the request) – no reason to pause anybody.
- **Maybe sent.** A send whose request was written but whose answer is missing or unreadable may have gone out
  (ThreemaError.maybe / SendResult.maybe): the callers count it as sent instead of repeating it. Whether it was written
  is watched on the connection (netaddr.Wire), not guessed from the error: a proxy that refuses the CONNECT ("proxy"), a
  name server or a TLS handshake that hangs delivered nothing.
- **The secret** goes in the POST body for send_e2e; the lookups (pubkeys, capabilities, credits) and send_e2e_bulk only
  take `from`/`secret` as query parameters – those URLs hold the secret, so they are never logged: our log lines name only
  the code, exceptions are re-raised without their text (an httpx error may quote the URL), and a filter on the
  httpx/httpcore loggers cuts every `secret=` (should someone raise their level).
- **Egress.** Only https://msgapi.threema.ch (no configurable address), TLS verified (CA_FILE as everywhere), public
  addresses only (notify.PUBLIC_ONLY – never WEBHOOK_PRIVATE_NETS), no redirects, timeouts; through HTTPS_PROXY when the
  admin leaves "Proxy verwenden" on. Tests replace the transport (an httpx.MockTransport) – never the real Gateway.
- **Credits.** /credits is asked on the admin's test and every CREDITS_EVERY by the background loop (only while the
  Gateway is on); the last answer is kept (settings section "threema_state") and shown with a warning below the
  admin's threshold. A send refused with 402 sets it to 0 – asked again after CREDITS_ZERO_EVERY.
"""

import asyncio
import base64
import hmac
import json
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from nacl.exceptions import CryptoError
from nacl.public import Box, PrivateKey, PublicKey
from nacl.utils import random as nacl_random
from sqlalchemy.ext.asyncio import AsyncSession

from app import bounded, netaddr
from app import settings as settings_store
from app.config import get_config, tls_verify
from app.crypto import decrypt_str

log = logging.getLogger("cobe_news.threema")

API = "https://msgapi.threema.ch"
SECTION = "threema"
STATE = "threema_state"  # {credits, credits_at} – written by the checks, not an admin's form (no rev)
ID = re.compile(r"^(?:\*[A-Z0-9]{7}|[A-Z0-9]{8})$")  # a person's ID, or a Gateway ID: "*" and 7 more – "*" nowhere else
HEX_KEY = re.compile(r"^[0-9a-f]{64}$")
MESSAGE_ID = re.compile(r"^[0-9a-f]{16}$")
SECRET = re.compile(r"^[\x21-\x7e]{8,64}$")  # printable ASCII, no blank – the Gateway's API secret
TEXT_MAX = 3500  # bytes of UTF-8 text in one message
BOX_MAX = 7812  # what the API takes for `box` (hex characters)
BULK_MAX = 1000  # messages per send_e2e_bulk request
MODES = ("e2e", "basic")
SIMPLE_AT_ONCE = 5  # basic mode has no bulk call: this many send_simple requests at the same time
NONCE_SIZE = Box.NONCE_SIZE  # 24
TYPE_TEXT = 0x01
PAD_MIN_TOTAL = 32
PUBKEY_TTL = 24 * 3600.0
PINNED_TTL = 3600.0  # a send to a pinned key: the cached key at most this old (a changed key is noticed within the hour)
PUBKEY_CACHE_MAX = 5000
BODY_MAX = 256 * 1024  # a bulk answer: up to 1000 small objects
TIMEOUT = httpx.Timeout(15.0, connect=10.0)
DEADLINE_S = 30.0
CREDITS_EVERY = timedelta(hours=6)
CREDITS_ZERO_EVERY = timedelta(minutes=15)  # after a 402 (credits 0): asked again soon – bought credits count quickly
CREDIT_WARN_DEFAULT = 500
transport: httpx.AsyncBaseTransport | None = None  # tests: a MockTransport – never the real Gateway

# what an answer's HTTP status means (the Gateway's API documentation). Only a lookup's 404 says the ID is unknown – a
# send's 400/404 ("recipient invalid or the account is not set up for end-to-end mode") says nothing certain about the
# recipient: "refused", never a reason to pause a recipient or end a link.
STATUS_CODES = {400: "refused", 401: "auth", 402: "no_credits", 404: "refused", 413: "too_long", 429: "rate_limited"}
LOOKUP_CODES = {**STATUS_CODES, 404: "unknown_id"}


class ThreemaError(Exception):
    """code: not_configured | invalid_id | unknown_id | refused | no_credits | rate_limited | too_long | auth | http |
    key_changed | timeout | connection | proxy | forbidden_target | bad_response. `detail` is a short word for the admin (an
    exception's class name, the HTTP status) – never a URL or a secret. `maybe`: the request was written and its answer
    is missing or unreadable (a read timeout, a broken connection, a 200 without a message id) – a send may have gone
    out and must not be repeated; without it the message certainly did not go out."""

    def __init__(self, code: str, detail: str = "", status: int | None = None, *, maybe: bool = False):
        super().__init__(code)
        self.code, self.detail, self.status, self.maybe = code, detail[:64], status, maybe


@dataclass
class SendResult:
    ok: bool
    message_id: str | None = None
    error: str | None = None  # a ThreemaError code on failure
    detail: str = ""
    status: int | None = None
    maybe: bool = False  # not confirmed, but it may have gone out (ThreemaError.maybe) – never sent again
    own: bool = False  # the Gateway answered for this recipient alone (its errorCode, its key lookup) – not for the request


class _NoSecret(logging.Filter):
    """Defence in depth: a request line of httpx (if its level was raised to INFO/DEBUG) without the secret."""

    _secret = re.compile(r"(secret=)[^&\s\"']+", re.IGNORECASE)

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001
            return True
        if "secret=" in msg.lower():
            record.msg, record.args = self._secret.sub(r"\1<redacted>", msg), ()
        return True


for _name in ("httpx", "httpcore"):
    logging.getLogger(_name).addFilter(_NoSecret())


# ---------------------------------------------------------------- values


def valid_id(v: object) -> str | None:
    """A Threema ID upper-cased, or None. Gateway IDs start with "*"."""
    if not isinstance(v, str):
        return None
    s = v.strip().upper()
    return s if ID.match(s) else None


def person_id(v: object) -> str | None:
    """A Threema ID a person's app has (not a Gateway ID) – or None."""
    s = valid_id(v)
    return s if s is not None and not s.startswith("*") else None


def gateway_id_ok(v: object) -> str | None:
    s = valid_id(v)
    return s if s is not None and s.startswith("*") else None


def parse_private_key(v: str) -> bytes:
    """The ID's private key: 64 hex characters, or "private:<hex>" as the Threema Gateway tools write it."""
    s = "".join((v or "").split()).lower()
    if s.startswith("private:"):
        s = s[len("private:") :]
    if not HEX_KEY.match(s) or s == "0" * 64:
        raise ValueError("private key")
    return bytes.fromhex(s)


def public_of(private_key: bytes) -> bytes:
    return bytes(PrivateKey(private_key).public_key)


def generate_keypair() -> tuple[bytes, bytes]:
    k = PrivateKey.generate()
    return bytes(k), bytes(k.public_key)


def cut_text(text: str, limit: int = TEXT_MAX) -> str:
    """At most `limit` bytes of UTF-8, cut on a character boundary and marked with "…"."""
    raw = text.encode("utf-8")
    if len(raw) <= limit:
        return text
    ell = "…".encode()
    return raw[: limit - len(ell)].decode("utf-8", "ignore").rstrip() + "…"


# ---------------------------------------------------------------- the end-to-end container


def padding(data_len: int, pad: int | None = None) -> bytes:
    """PKCS#7 padding: a random 1..255 bytes, each holding the length – raised so data + padding is at least 32 bytes."""
    n = pad if pad is not None else 1 + int.from_bytes(nacl_random(2), "big") % 255
    if not 1 <= n <= 255:
        raise ValueError("padding")
    n = max(n, PAD_MIN_TOTAL - data_len)
    return bytes([n]) * n


def text_container(text: str, *, pad: int | None = None) -> bytes:
    """Type 0x01 + UTF-8 text + padding. More than TEXT_MAX bytes: ThreemaError("too_long") – callers cut first."""
    data = text.encode("utf-8")
    if len(data) > TEXT_MAX:
        raise ThreemaError("too_long")
    return bytes([TYPE_TEXT]) + data + padding(len(data), pad)


def open_container(container: bytes) -> tuple[int, bytes]:
    """(type, data) of a decrypted container – the padding checked and removed."""
    if len(container) < 2:
        raise ValueError("container too short")
    n = container[-1]
    if n == 0 or n > len(container) - 1 or container[-n:] != bytes([n]) * n:
        raise ValueError("bad padding")
    return container[0], container[1:-n]


def encrypt(container: bytes, our_private: bytes, their_public: bytes, *, nonce: bytes | None = None) -> tuple[bytes, bytes]:
    """(nonce, box): crypto_box with a fresh random nonce."""
    nonce = nonce if nonce is not None else nacl_random(NONCE_SIZE)
    enc = Box(PrivateKey(our_private), PublicKey(their_public)).encrypt(container, nonce)
    return nonce, enc.ciphertext


def decrypt(nonce: bytes, box: bytes, our_private: bytes, their_public: bytes) -> bytes:
    try:
        return Box(PrivateKey(our_private), PublicKey(their_public)).decrypt(box, nonce)
    except CryptoError as exc:
        raise ValueError("box") from exc


# ---------------------------------------------------------------- settings


async def config(db: AsyncSession) -> dict:
    return await settings_store.get(db, SECTION)


def basic(cfg: dict) -> bool:
    """Basic mode: Threema encrypts (send_simple). Without a stored mode: end-to-end, as before 0.1.62."""
    return cfg.get("mode") == "basic"


def complete(cfg: dict) -> bool:
    """Gateway ID and secret – and in end-to-end mode the private key – are stored (whether switched on or not)."""
    return bool(gateway_id_ok(cfg.get("gateway_id") or "") and cfg.get("secret_enc") and (basic(cfg) or cfg.get("private_key_enc")))


def ready(cfg: dict) -> bool:
    """Set up and switched on – the channels and the personal way send only then. A replaced private key holds every
    send until "Prüfen" ran (key_replaced), a key "Prüfen" saw not to belong to the Gateway ID until it is the right one
    (key_mismatch): nobody could read the messages, and each costs a credit. A key Threema does not name holds nothing.
    Basic mode uses no key of ours: none of that counts."""
    return bool(cfg.get("enabled")) and complete(cfg) and (basic(cfg) or not cfg.get("key_replaced") and not key_mismatch(cfg))


def key_tag(cfg: dict) -> str:
    """What a confirmed key is noted as: the Gateway ID and the public key (not secret)."""
    return f"{cfg.get('gateway_id') or ''}:{cfg.get('public_key') or ''}"


def key_confirmed(cfg: dict) -> bool:
    """"Prüfen" saw the stored key match the key registered at Threema for the Gateway ID set now."""
    return bool(cfg.get("public_key")) and cfg.get("key_confirmed") == key_tag(cfg)


def key_mismatch(cfg: dict) -> bool:
    """"Prüfen" saw another key registered at Threema for the Gateway ID set now than the one that belongs to the stored
    private key – proven, not just not answered. Another key or Gateway ID: the note no longer counts."""
    return bool(cfg.get("public_key")) and cfg.get("key_mismatch") == key_tag(cfg)


def readable(enc: object) -> bool:
    """A stored secret can be decrypted (not after a change of the master key)."""
    try:
        return bool(decrypt_str(str(enc or "")))
    except Exception:  # noqa: BLE001 - whatever is wrong with it: unusable
        return False


def unreadable(cfg: dict) -> bool:
    """The secret or the private key is stored, but not readable with this server's key: the admin enters both again."""
    return any(cfg.get(k) and not readable(cfg[k]) for k in (("secret_enc",) if basic(cfg) else ("secret_enc", "private_key_enc")))


def key_in_use(cfg: dict) -> bool:
    """The key of a working, switched-on Gateway: Threema keeps an end-to-end ID's key for good – replacing it would
    silence the ID. Refused until the admin switches the Gateway off (and then confirms)."""
    return bool(cfg.get("enabled")) and key_confirmed(cfg)


def credit_warn(cfg: dict) -> int:
    try:
        return max(0, min(int(cfg.get("credit_warn", CREDIT_WARN_DEFAULT)), 10**9))
    except (TypeError, ValueError):
        return CREDIT_WARN_DEFAULT


@dataclass(repr=False)
class Gateway:
    """The Gateway ready to send: its secret and private key decrypted (only in memory, only for this round). In basic
    mode `private_key` is empty."""

    gateway_id: str
    secret: str
    private_key: bytes
    use_proxy: bool = True
    basic: bool = False
    credits_zero: list[bool] = field(default_factory=list)  # a send refused with 402 (the caller notes it)

    def secrets(self) -> tuple[str, ...]:
        """What must never show up in a stored error text (delivery_log.sanitize)."""
        return (self.secret, self.private_key.hex()) if self.private_key else (self.secret,)


def gateway_of(cfg: dict, *, enabled_only: bool = True) -> Gateway:
    gw = gateway_id_ok(cfg.get("gateway_id") or "")
    if (enabled_only and not ready(cfg)) or gw is None or not complete(cfg):
        held = enabled_only and complete(cfg)
        raise ThreemaError("not_configured", "key_mismatch" if held and key_mismatch(cfg) else "key_unconfirmed" if held and cfg.get("key_replaced") else "")
    try:
        secret = decrypt_str(cfg["secret_enc"])
        priv = b"" if basic(cfg) else parse_private_key(decrypt_str(cfg["private_key_enc"]))
    except Exception:  # noqa: BLE001 - another master key (or a broken value): the admin enters them again
        raise ThreemaError("not_configured", "secret_unreadable") from None
    return Gateway(gw, secret, priv, bool(cfg.get("use_proxy", True)), basic(cfg))


async def gateway(db: AsyncSession, *, enabled_only: bool = True) -> Gateway:
    return gateway_of(await config(db), enabled_only=enabled_only)


# ---------------------------------------------------------------- HTTP


def _error(status: int, *, lookup: bool = False) -> ThreemaError:
    return ThreemaError((LOOKUP_CODES if lookup else STATUS_CODES).get(status, "http"), f"HTTP {status}", status)


async def _request(gw: Gateway, method: str, path: str, *, form: dict | None = None, body: Any = None, auth_in_query: bool = False, wire: netaddr.Wire | None = None) -> tuple[int, bytes]:
    """One API call: (status, body). `wire` (for a caller that may be cancelled): whether the request went out.
    `auth_in_query`: from/secret as query parameters (the lookups, bulk) – that URL is
    never logged or put into an exception. No redirects; without a proxy the name is resolved once, checked (public
    addresses only) and exactly that address connected to (netaddr)."""
    url = API + path
    policy = {"private_ok": False, "allow": ()}
    proxy = get_config().proxy if gw.use_proxy else None
    if netaddr.forbidden_literal(url, **policy):
        raise ThreemaError("forbidden_target")
    kw: dict[str, Any] = {"headers": {"User-Agent": "Cobe-News-Threema/1", "Accept": "*/*", "Accept-Encoding": bounded.ACCEPT_ENCODING}}
    if auth_in_query:
        kw["params"] = {"from": gw.gateway_id, "secret": gw.secret}
    if form is not None:
        kw["data"] = {"from": gw.gateway_id, "secret": gw.secret, **form}
    if body is not None:
        kw["content"] = json.dumps(body, separators=(",", ":")).encode()
        kw["headers"]["Content-Type"] = "application/json"
    verify = tls_verify()
    wire = wire if wire is not None else netaddr.Wire()
    wire.written = transport is not None  # a test's transport reports nothing
    try:
        async with (
            asyncio.timeout(DEADLINE_S),
            httpx.AsyncClient(
                timeout=TIMEOUT,
                follow_redirects=False,
                proxy=proxy if transport is None else None,
                transport=transport or (None if proxy else netaddr.pinned_transport(verify, **policy)),
                trust_env=False,
                verify=verify,
            ) as c,
            c.stream(method, url, extensions={"trace": wire.trace}, **kw) as resp,
        ):
            status = resp.status_code
            try:
                data = await bounded.read_limited(resp, BODY_MAX, truncate=True)
            except bounded.BadEncoding:
                data = b""
    except (httpx.ConnectTimeout, httpx.PoolTimeout):
        raise ThreemaError("timeout", "connect") from None  # no connection: nothing was sent
    except httpx.WriteTimeout:
        raise ThreemaError("timeout", "write") from None  # the request not even written out: not taken
    except (TimeoutError, httpx.TimeoutException):
        # written, the answer missing: it may have gone out – before that (a hanging proxy, TLS handshake): not sent
        raise ThreemaError("timeout", "" if wire.written else "connect", maybe=wire.written) from None
    except httpx.ProxyError as exc:  # the proxy did not let us through (403, 407, 502 …) – Threema was never asked
        raise ThreemaError("proxy", netaddr.proxy_status(exc)) from None
    except httpx.ConnectError as exc:
        # nothing reached the Gateway: a refused name, address or TLS handshake – the message certainly did not go out
        text = str(exc).lower()
        code = "forbidden_target" if "forbidden target" in text else "connection"
        detail = "dns" if "cannot resolve" in text else "tls" if ("ssl" in text or "certificate" in text) else "ConnectError"
        raise ThreemaError(code, detail if code == "connection" else "") from None
    except httpx.WriteError:
        raise ThreemaError("connection", "WriteError") from None
    except Exception as exc:  # noqa: BLE001 - the class name only: an httpx error's text may quote the URL (and the secret)
        raise ThreemaError("connection", type(exc).__name__, maybe=wire.written) from None  # e.g. a connection broken while reading
    return status, data


def _text(data: bytes) -> str:
    try:
        return data.decode("ascii").strip()
    except UnicodeDecodeError:
        return ""


_pubkeys: dict[str, tuple[bytes, float]] = {}  # Threema ID → (public key, when looked up) – PUBKEY_TTL


def reset() -> None:
    """Tests: the key cache (and the last failed credits check) of the previous test's Gateway."""
    global _credits_failed  # noqa: PLW0603
    _pubkeys.clear()
    _credits_failed = None


async def public_key(gw: Gateway, threema_id: str, *, fresh: bool = False, max_age: float = PUBKEY_TTL) -> bytes:
    """The ID's public key (cached at most `max_age` seconds; `fresh` asks the Gateway). ThreemaError("unknown_id") when
    there is none (HTTP 404 of the lookup – the only answer that says so)."""
    tid = valid_id(threema_id)
    if tid is None:
        raise ThreemaError("invalid_id")
    hit = _pubkeys.get(tid)
    if not fresh and hit is not None and time.monotonic() - hit[1] < min(max_age, PUBKEY_TTL):
        return hit[0]
    status, data = await _request(gw, "GET", f"/pubkeys/{tid}", auth_in_query=True)
    if status != 200:
        raise _error(status, lookup=True)
    hexkey = _text(data).lower()
    if not HEX_KEY.match(hexkey):
        raise ThreemaError("bad_response", "pubkey format")
    if len(_pubkeys) > PUBKEY_CACHE_MAX:
        _pubkeys.clear()
    _pubkeys[tid] = (bytes.fromhex(hexkey), time.monotonic())
    return bytes.fromhex(hexkey)


async def capabilities(gw: Gateway, threema_id: str) -> set[str]:
    """What the ID's app can receive ("text", "image", "file", …) – the list may grow, unknown entries are kept."""
    tid = valid_id(threema_id)
    if tid is None:
        raise ThreemaError("invalid_id")
    status, data = await _request(gw, "GET", f"/capabilities/{tid}", auth_in_query=True)
    if status != 200:
        raise _error(status, lookup=True)
    return {c.strip().lower() for c in _text(data).split(",") if c.strip()}


async def credits(gw: Gateway) -> int:
    """Remaining credits of the Gateway account (all its IDs share them)."""
    status, data = await _request(gw, "GET", "/credits", auth_in_query=True)
    if status != 200:
        raise _error(status)
    t = _text(data)
    if not t.isdigit() or len(t) > 12:
        raise ThreemaError("bad_response", "credits format")
    return int(t)


async def check(gw: Gateway) -> dict:
    """The admin's test: the credentials (via /credits) and whether our private key belongs to the public key registered
    for the Gateway ID (/pubkeys/<gateway id>): True, False – or None when Threema does not say (its documentation does
    not tell whether a Gateway ID can be looked up). Raises ThreemaError for the credentials, and when the lookup got no
    proper answer (no connection, throttled, HTTP 5xx): asked again later, not "cannot be checked". Basic mode has no key
    to compare: only the credentials (whether the ID may send in basic mode shows only a message)."""
    n = await credits(gw)
    if gw.basic:
        return {"credits": n, "key_match": None}
    try:
        registered = await public_key(gw, gw.gateway_id, fresh=True)
        match: bool | None = hmac.compare_digest(registered, public_of(gw.private_key))
    except ThreemaError as exc:
        # the credentials just worked: any other 4xx or an unreadable answer is about this lookup, not about them
        if not (exc.code == "bad_response" or (exc.status is not None and 400 <= exc.status < 500 and exc.status != 429)):
            raise
        match = None
    return {"credits": n, "key_match": match}


# ---------------------------------------------------------------- the last known credits


async def state(db: AsyncSession) -> dict:
    return await settings_store.get(db, STATE)


async def remember_credits(db: AsyncSession, n: int) -> None:
    """The last answer of /credits (or 0 after a 402) – committed by the caller."""
    await settings_store.put(db, STATE, {**(await state(db)), "credits": int(n), "credits_at": datetime.now(UTC).isoformat()})


def low(cfg: dict, st: dict) -> bool:
    """The last known credits are below the admin's threshold."""
    n = st.get("credits")
    return isinstance(n, int) and n < credit_warn(cfg)


_credits_failed: datetime | None = None  # the last time /credits gave no answer – asked again after CREDITS_ZERO_EVERY


async def check_credits(db: AsyncSession, *, now: datetime | None = None) -> int | None:
    """Background loop (every round): every CREDITS_EVERY – after a 402 or a failed try every CREDITS_ZERO_EVERY –, while
    the Gateway is on, the credits asked and kept; below the threshold a warning in the log (the admins see it on the
    Gateway's card). Returns the credits asked, or None."""
    global _credits_failed  # noqa: PLW0603 - one Gateway, one process
    cfg = await config(db)
    if not ready(cfg):
        return None
    st = await state(db)
    now = now or datetime.now(UTC)
    try:
        last = datetime.fromisoformat(st["credits_at"]) if st.get("credits_at") else None
    except (TypeError, ValueError):
        last = None
    every = CREDITS_ZERO_EVERY if st.get("credits") == 0 else CREDITS_EVERY  # after a 402: soon again
    if last is not None and now - last < every or _credits_failed is not None and now - _credits_failed < CREDITS_ZERO_EVERY:
        return None
    try:
        n = await credits(gateway_of(cfg))
        _credits_failed = None
    except ThreemaError as exc:
        _credits_failed = now
        log.info("threema credits: %s %s", exc.code, exc.detail)
        return None
    await remember_credits(db, n)
    await db.commit()
    if n < credit_warn(cfg):
        log.warning("threema: %s credits left (warning below %s) – buy credits at gateway.threema.ch", n, credit_warn(cfg))
    return n


# ---------------------------------------------------------------- sending


async def _prepare(gw: Gateway, threema_id: str, text: str, expected: bytes | None) -> tuple[str, bytes, bytes]:
    tid = valid_id(threema_id)
    if tid is None:
        raise ThreemaError("invalid_id")
    if expected == b"":  # confirmed in basic mode, without a key – never encrypted to a key nobody confirmed
        raise ThreemaError("not_configured", "no pinned key")
    container = text_container(text)
    current = await public_key(gw, tid, max_age=PINNED_TTL if expected is not None else PUBKEY_TTL)
    if expected is not None and not hmac.compare_digest(current, expected):
        current = await public_key(gw, tid, fresh=True)  # the cache may be older than the pin: asked once more
        if not hmac.compare_digest(current, expected):
            raise ThreemaError("key_changed")
    nonce, box = encrypt(container, gw.private_key, current)
    if len(box) * 2 > BOX_MAX:  # cannot happen with TEXT_MAX – a clear refusal instead of a 413 should it change
        raise ThreemaError("too_long")
    return tid, nonce, box


async def send_text(gw: Gateway, threema_id: str, text: str, *, expected_key: bytes | None = None, wire: netaddr.Wire | None = None) -> SendResult:
    """One text message: end-to-end (send_e2e) or, in basic mode, send_simple. `expected_key`: the recipient's pinned key
    – a different current key is refused with "key_changed" (nothing is sent); basic mode knows no keys and ignores it.
    Never raises for Gateway problems: the code is in SendResult.error. A failure before the send (the key lookup – also
    its read timeout) is never "maybe": nothing went out yet."""
    try:
        if gw.basic:
            tid = valid_id(threema_id)
            if tid is None:
                raise ThreemaError("invalid_id")
            path, form = "/send_simple", {"to": tid, "text": cut_text(text)}
        else:
            try:
                tid, nonce, box = await _prepare(gw, threema_id, cut_text(text), expected_key)
            except ThreemaError as exc:
                exc.maybe = False  # only the lookup was asked – the message itself was not sent
                raise
            path, form = "/send_e2e", {"to": tid, "nonce": nonce.hex(), "box": box.hex(), "noDeliveryReceipts": "1"}
        status, data = await _request(gw, "POST", path, form=form, wire=wire)
        if status != 200:
            raise _error(status)
        mid = _text(data).lower()
        if not MESSAGE_ID.match(mid):
            raise ThreemaError("bad_response", "answer format", status, maybe=True)  # 200 without a message id: maybe sent
        return SendResult(True, mid)
    except ThreemaError as exc:
        if exc.code == "no_credits":
            gw.credits_zero.append(True)
        if exc.code not in ("not_configured", "key_changed"):
            log.info("threema send: %s %s%s", exc.code, exc.detail, " (maybe sent)" if exc.maybe else "")
        return SendResult(False, None, exc.code, exc.detail, exc.status, exc.maybe)


def _error_code(v: object) -> int | None:
    """A bulk answer's `errorCode` (an HTTP status, e.g. 402) – a number, also when it comes as a string of digits."""
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v if 100 <= v <= 599 else None
    if isinstance(v, str) and v.strip().isascii() and v.strip().isdigit() and len(v.strip()) == 3:
        return int(v.strip())
    return None


# a request is started only with at least this much left of the caller's deadline: the connection is made (or certainly
# fails) before it – the deadline then cuts off at most a request already being written (maybe sent, never twice)
START_MARGIN = (TIMEOUT.connect or 10.0) + 2.0


# what one answer says about the whole Gateway or the connection: the items not started yet would fail the same way
_STOPPING = frozenset({"auth", "no_credits", "rate_limited", "proxy", "connection", "forbidden_target"})


async def _send_each(gw: Gateway, items: list[tuple[str, str]], progress: dict[int, SendResult | None], deadline: float | None) -> list[SendResult]:
    """send_bulk in basic mode: one send_simple per item, at most SIMPLE_AT_ONCE at a time – `progress` and `deadline` as
    there. After a refusal that concerns all (_STOPPING), a connection that cannot be made or an answer that is missing
    (the Gateway hangs: the few requests that are out may arrive), nothing more is started: the rest has that error, was
    certainly not sent and is tried again later. HTTP 400 is an answer for that one recipient (`own`)."""
    out: list[SendResult | None] = [None] * len(items)
    gate, loop = asyncio.Semaphore(SIMPLE_AT_ONCE), asyncio.get_running_loop()
    stopped: list[SendResult] = []

    async def one(i: int, threema_id: str, text: str) -> None:
        async with gate:
            if stopped:
                first = stopped[0]
                res = SendResult(False, None, first.error, first.detail, first.status)
            elif deadline is not None and loop.time() + START_MARGIN > deadline:
                res = SendResult(False, None, "timeout", "deadline")
            else:
                progress[i] = None  # out: may arrive from here on
                wire = netaddr.Wire()
                try:
                    res = await send_text(gw, threema_id, text, wire=wire)
                except asyncio.CancelledError:
                    if not wire.written:  # cut off while still connecting: certainly not sent
                        progress[i] = SendResult(False, None, "timeout", "deadline")
                    raise
                res.own = res.error in ("refused", "too_long", "http") and res.status is not None
                if res.maybe or res.error in _STOPPING or res.error == "timeout":
                    stopped.append(res)
            out[i] = progress[i] = res

    async with asyncio.TaskGroup() as tg:
        for i, (threema_id, text) in enumerate(items):
            tg.create_task(one(i, threema_id, text))
    return [r if r is not None else SendResult(False, None, "bad_response") for r in out]


async def send_bulk(
    gw: Gateway,
    items: list[tuple[str, str]],
    *,
    expected_keys: dict[str, bytes] | None = None,
    progress: dict[int, SendResult | None] | None = None,
    deadline: float | None = None,
) -> list[SendResult]:
    """Several (Threema ID, text) at once (send_e2e_bulk, at most BULK_MAX per request – split): one SendResult per
    item, in order. `expected_keys` by Threema ID: pinned keys as in send_text.
    `progress` (for a caller that may be cancelled – its deadline): each item's result as soon as it is certain, None
    while its request is out (it may arrive); an item not in it was not sent. `deadline` (the event loop's clock): no
    request is started with less than START_MARGIN left – those items are "timeout" (not sent, tried again later).
    Basic mode: one send_simple per item (_send_each)."""
    if gw.basic:
        return await _send_each(gw, items, progress if progress is not None else {}, deadline)
    out: list[SendResult | None] = [None] * len(items)
    pinned = {(valid_id(k) or k): v for k, v in (expected_keys or {}).items()}
    ready_items: list[tuple[int, dict]] = []
    for i, (threema_id, text) in enumerate(items):
        try:
            tid, nonce, box = await _prepare(gw, threema_id, cut_text(text), pinned.get(valid_id(threema_id) or ""))
        except ThreemaError as exc:
            out[i] = SendResult(False, None, exc.code, exc.detail, exc.status, own=exc.status is not None)  # only a lookup: nothing sent
            if progress is not None:
                progress[i] = out[i]
            continue
        entry = {"to": tid, "nonce": base64.b64encode(nonce).decode(), "box": base64.b64encode(box).decode(), "noDeliveryReceipts": True}
        ready_items.append((i, entry))
    loop = asyncio.get_running_loop()
    for start in range(0, len(ready_items), BULK_MAX):
        chunk = ready_items[start : start + BULK_MAX]
        if deadline is not None and loop.time() + START_MARGIN > deadline:
            for i, _ in chunk:
                out[i] = SendResult(False, None, "timeout", "deadline")
                if progress is not None:
                    progress[i] = out[i]
            continue
        if progress is not None:
            progress.update((i, None) for i, _ in chunk)  # out: may arrive from here on
        wire = netaddr.Wire()
        try:
            status, data = await _request(gw, "POST", "/send_e2e_bulk", body=[e for _, e in chunk], auth_in_query=True, wire=wire)
            if status != 200:
                raise _error(status)  # 400/404: the request as a whole (sender, a parameter) – "refused", no recipient's fault
            try:
                answer = json.loads(data)
            except (ValueError, UnicodeDecodeError):
                answer = None
            if not isinstance(answer, list) or len(answer) != len(chunk):
                raise ThreemaError("bad_response", "answer format", status, maybe=True)  # 200: it may have gone out
            for (i, _), a in zip(chunk, answer, strict=True):
                if isinstance(a, dict) and isinstance(a.get("messageId"), str) and MESSAGE_ID.match(a["messageId"].lower()):
                    out[i] = SendResult(True, a["messageId"].lower())
                elif isinstance(a, dict) and (ec := _error_code(a.get("errorCode"))) is not None:
                    e = _error(ec)
                    out[i] = SendResult(False, None, e.code, e.detail, e.status, own=True)
                else:
                    out[i] = SendResult(False, None, "bad_response", "answer format", status, True)
        except asyncio.CancelledError:
            if progress is not None and not wire.written:  # cut off while still connecting: certainly not sent
                progress.update((i, SendResult(False, None, "timeout", "deadline")) for i, _ in chunk)
            raise
        except ThreemaError as exc:
            log.info("threema bulk: %s %s%s", exc.code, exc.detail, " (maybe sent)" if exc.maybe else "")
            for i, _ in chunk:
                out[i] = SendResult(False, None, exc.code, exc.detail, exc.status, exc.maybe)
        if progress is not None:
            progress.update((i, out[i]) for i, _ in chunk)
    if any(r is not None and r.error == "no_credits" for r in out):
        gw.credits_zero.append(True)
    return [r if r is not None else SendResult(False, None, "bad_response") for r in out]


# ---------------------------------------------------------------- what a message may carry

# Threema's own markup: *bold*, _italic_, ~strikethrough~, and a mention @[ID]. Feed text must not start any of it – the
# markers become look-alikes that Threema does not read as markup, a mention's "@[" gets a zero-width space.
_MARKUP = str.maketrans({"*": "∗", "_": "＿", "~": "∼"})
_CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f\x85  ‪-‮⁦-⁩]")


def plain(v: object) -> str:
    """Free text (a title, a product, a source, a name) for a Threema message: one line, no markup, no mention."""
    from app.plaintext import neutral

    s = " ".join(_CONTROL.sub(" ", neutral(str(v or ""))).split())
    return s.translate(_MARKUP).replace("@[", "@​[")


def bold(v: str) -> str:
    """Our own bold – around text that went through plain() (no marker of its own left in it)."""
    return f"*{v}*" if v else ""


def link(url: str) -> str:
    """A link as Threema shows it (the app links it itself): http(s) only, no blank, no markup marker in it."""
    u = (url or "").strip()
    if not u.lower().startswith(("https://", "http://")):
        return ""
    return "".join(f"%{ord(c):02X}" if c in " *~<>\"'`\\|" or ord(c) < 32 or ord(c) == 127 else c for c in u)[:2000]
