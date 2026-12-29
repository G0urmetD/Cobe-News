"""Push notifications: **channels** (where to: e-mail through the SMTP server, Microsoft Teams, Slack, Discord, Telegram,
Mattermost, ntfy, Gotify, a generic HTTP webhook, Threema through the Gateway or Threema Broadcast – app/threema_channel.py) and **rules** (what: severities, sources – empty = all, language, on/off) that point to one or
several channels.

- after every fetch round (the background loop): every channel that is not pausing gets the stories its switched-on
  rules bring – only stories that arrived after the rule was created/switched on and the channel was added to it (by
  arrival number: a fetch under way at that moment still counts – arrived_after), each story at most once per channel
  (also when two rules bring it); a further source counts for a rule only by a fresh carry (news_item_sources.fresh),
- up to BATCH stories one message each; more in one summary (at most LIST stories listed, the rest counted),
- the channels are sent to side by side, each with its own deadline: a slow or failing channel never holds back the
  others. A failure keeps the stories for the next try, with a growing pause (2 min … 6 h, longer when the service
  asks for it with 429 / retry_after) and the error on the channel,
- a rule whose filter is widened (more severities, sources or kinds) sends what newly matches only from then on – not
  everything older (NotifyRule.earlier); a story that changes after the widening in a dimension the widening concerns
  (news.touched: rated higher, carried fresh by an added source, …) is judged by the new filter,
- incremental: a round looks at the rules only when a story or Vendor News event arrived, a channel or rule changed, a
  channel's retry is due, or FULL_EVERY passed (a story rated higher since) – otherwise it costs two small queries,
- one message the service refuses for good (HTTP 400 / 413 / 422, a mail gateway's 5xx after DATA) or that only some
  recipients of a Threema channel got does not stop the channel: the others go out, it is tried again on its own with a
  growing pause (NotifyChannel.partly) and given up after GIVE_UP attempts (a refused summary is halved first: the story it is about stands
  alone in the end) – only once the channel is known to work, see _planned,
- an older story – backlog, or from before the rule – that a catalogue lists as exploited from now on (NewsItem.
  exploited_seq) comes once as that, unless the rule says no (NotifyRule.older_exploited),
- one sender at a time per channel (sending): a round and a resend never send the same story side by side,
- at least once: each message is marked as sent right after it went out, in a short transaction of its own (a story or
  channel deleted meanwhile is simply not marked). Should the process stop or the database fail in that moment, the
  message comes again – a webhook's delivery id stays the same for the same message, so a receiver can drop it,
- secrets (webhook URLs, the Telegram bot token, HMAC secret, auth header value) are encrypted at rest and never sent
  back to the browser; they are never logged (httpx' request log is silenced – the Telegram token is in the URL path),
- feed text (titles, summaries, links) is escaped for each format: no @everyone / <!channel> / @channel, no own links or
  markup; ntfy and Gotify get plain text in a JSON body – nothing of the feed in a header, no CR/LF where none belongs,
- every attempt is recorded in the delivery log (app/delivery_log.py) – by reference and title, never a body or secret;
  a rule's matching is one set of pure filters (news_filter / vendor_filter / health_filter) shared by the round and
  the dry run (dry_run), and a failed delivery can be sent again by hand (resend).
"""

import asyncio
import hashlib
import hmac
import html
import json
import logging
import re
import socket
import ssl
import time
import uuid
from collections import Counter
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from email.utils import format_datetime, formataddr, make_msgid, parsedate_to_datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

import aiosmtplib
import httpx
from jinja2 import Environment, FileSystemLoader
from sqlalchemy import Boolean, ColumnElement, Integer, Text, Uuid, and_, case, cast, column, exists, false, func, literal, or_, select, text, true, update
from sqlalchemy.dialects.postgresql import JSONB, TIMESTAMP
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app import advisory_changes, audit, bounded, delivery_log, finding_confirm
from app import db as dbm
from app import concerns
from app import keywords as words_svc
from app import netaddr
from app import news as news_svc
from app import quiet, reader, release_sources
from app import systems as systems_svc
from app import settings as settings_store
from app import vendor_titles as titles
from app.config import get_config, tls_verify
from app.plaintext import neutral
from app.crypto import decrypt_str
from app.models import (
    DeliveryLog,
    NewsItem,
    NewsItemSource,
    NewsSource,
    NotifyChannel,
    NotifyDelivery,
    NotifyRule,
    NotifyRuleChannel,
    NotifyRuleTeam,
    SourceHealthDelivery,
    SourceHealthEvent,
    StoryDetail,
    TeamProduct,
    VendorDelivery,
    VendorEvent,
    VendorFollow,
)

log = logging.getLogger("cobe_news.notify")
TYPES = ("email", "teams", "slack", "discord", "telegram", "webhook", "ntfy", "gotify", "mattermost", "threema", "threema_bc")
BATCH = 3  # more than this in one round: one summary instead of one message per story
LIST = 10  # stories listed in a summary
PENDING_MAX = 1000
BACKOFF_MAX = timedelta(hours=6)
RETRY_AFTER_MAX = 6 * 3600
RETRY_INLINE_MAX = 5.0  # a 429 asking for at most this many seconds: wait (without blocking) and try once more
TIMEOUT = httpx.Timeout(15.0, connect=10.0)
REQUEST_DEADLINE = 25.0  # one request as a whole (a receiver that trickles bytes)
CHANNEL_DEADLINE = 90.0  # everything one channel sends in one round
MESSAGE_CODES = (400, 413, 422)  # HTTP answers that can be about this very message – the next one may go through
GIVE_UP = {"message": 5, "recipients": 8}  # automatic attempts (2, 4, 8 … min apart) of a message only it, or only some recipients, failed
SAME_ROUND = timedelta(seconds=45)  # something that got through so shortly before a refusal still shows that the channel works
PROBES = 3  # refusals in a round while nothing shows that the channel works: then the rest waits
ALONE_PAUSE_MAX = timedelta(minutes=30)  # nothing but such refusals so far: the longest pause – a new story tells which it is
BODY_MAX = 64 * 1024  # what is read of a response (Telegram / Discord errors, retry_after)
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
DISCORD_HOSTS = ("discord.com", "discordapp.com")
TELEGRAM_API = "https://api.telegram.org"
TELEGRAM_TOKEN = re.compile(r"^\d{5,12}:[A-Za-z0-9_-]{30,50}$")
TELEGRAM_CHAT = re.compile(r"^(-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$")
HEADER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}$")
HEADER_VALUE = re.compile(r"[\x20-\x7e]+")  # what a header can carry everywhere: printable ASCII
NTFY_TOPIC = re.compile(r"^[A-Za-z0-9_-]{1,64}$")  # ntfy's own rule for a topic name
# an ntfy access token ("tk_…") or a Gotify application token: never a line break, a blank or a header of its own
PUSH_TOKEN = re.compile(r"^[A-Za-z0-9_.~+/=-]{8,200}$")
NTFY_TAG = re.compile(r"^[A-Za-z0-9_+-]{1,40}$")  # ntfy shows a tag as text or, when it names an emoji, as that
NTFY_TAGS_MAX = 5
MATTERMOST_PATH = re.compile(r"/hooks/[A-Za-z0-9]{8,64}/?$")
# one bare address – what a recipient must be however it came (channel, the directory's `mail`, an admin's input)
MAIL_ADDRESS = re.compile(r"[^@\s,;<>\"()]{1,64}@[^@\s,;<>\"()]+\.[^@\s,;<>\"()]+")
# headers the client sets itself or that change how the request is read – never a "custom auth header"
RESERVED_HEADERS = {"host", "content-length", "content-type", "transfer-encoding", "connection", "user-agent", "te", "trailer", "upgrade", "expect", "cookie"}
transport: httpx.AsyncBaseTransport | None = None  # tests: a MockTransport – never Microsoft, Slack, Discord or Telegram

_env = Environment(loader=FileSystemLoader(Path(__file__).resolve().parent / "templates"), autoescape=True)


class _NoSecrets(logging.Filter):
    """Defence in depth: should a request line of httpx still be logged (level changed), the Telegram token in the URL
    path and webhook paths (their secret) are cut out."""

    _token = re.compile(r"/bot\d+:[A-Za-z0-9_-]+")
    _url = re.compile(r"(https?://[^/\s\"']+)/[^\s\"']*")

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001
            return True
        clean = self._url.sub(r"\1/…", self._token.sub("/bot<redacted>", msg))
        if clean != msg:
            record.msg, record.args = clean, ()
        return True


for _name in ("httpx", "httpcore"):
    logging.getLogger(_name).setLevel(logging.WARNING)  # "HTTP Request: POST https://api.telegram.org/bot<token>/…"
    logging.getLogger(_name).addFilter(_NoSecrets())


LABELS = {
    "de": {
        "sev": {"critical": "Kritisch", "high": "Hoch", "medium": "Mittel", "low": "Niedrig", "info": "Info"},
        "one": "Neue Security-Meldung",
        "many": "{n} neue Security-Meldungen",
        "more": "… und {n} weitere in Cobe News.",
        "article": "Artikel öffnen",
        "open": "In Cobe News öffnen",
        "button": "Cobe News öffnen",
        "test": "Testnachricht",
        "test_title": "Testnachricht von Cobe News – der Kanal „{rule}“ ist richtig eingerichtet.",
        "footer": "Diese Nachricht hat Cobe News automatisch versendet.",
        "footer2": "Welche Meldungen kommen, stellt ein Admin unter Einstellungen › Kanäle & Regeln ein.",
        "source": "Quelle",
        "severity": "Schwere",
        "published": "Veröffentlicht",
        # the mail (render_mail): subject, summary line, the story's marks, why it comes
        "subject_many": "{n} neue Meldungen",
        "top_sev": "Höchste Schwere: {sev}",
        "n_ours": ("1 betrifft eure Produkte", "{n} betreffen eure Produkte"),
        "n_exploited": "{n} aktiv ausgenutzt",
        "ours": "Betrifft eure Produkte",
        "exploited": "Aktiv ausgenutzt",
        "why_rule": ("Regel „{names}“", "Regeln {names}"),
        "edit_rule": ("Regel bearbeiten", "Regeln bearbeiten"),
        "why_test": "Testnachricht für „{rule}“",
        "edit_test": "Kanäle & Regeln",
        "quote": "„{}“",
        "also": "{source} (auch {own})",
        "hit": "Treffer",
    },
    "en": {
        "sev": {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"},
        "one": "New security story",
        "many": "{n} new security stories",
        "more": "… and {n} more in Cobe News.",
        "article": "Open article",
        "open": "Open in Cobe News",
        "button": "Open Cobe News",
        "test": "Test message",
        "test_title": "Test message from Cobe News – the channel “{rule}” is set up correctly.",
        "footer": "Sent automatically by Cobe News.",
        "footer2": "An admin chooses which stories come under Settings › Channels & rules.",
        "source": "Source",
        "severity": "Severity",
        "published": "Published",
        "subject_many": "{n} new stories",
        "top_sev": "Highest severity: {sev}",
        "n_ours": ("1 concerns your products", "{n} concern your products"),
        "n_exploited": "{n} actively exploited",
        "ours": "Concerns your products",
        "exploited": "Actively exploited",
        "why_rule": ("Rule “{names}”", "Rules {names}"),
        "edit_rule": ("Edit rule", "Edit rules"),
        "why_test": "Test message for “{rule}”",
        "edit_test": "Channels & rules",
        "quote": "“{}”",
        "also": "{source} (also {own})",
        "hit": "Match",
    },
}
# (text, background) for mails – mail clients know no oklch
SEV_COLORS = {
    "critical": ("#b3261e", "#fde8e6"),
    "high": ("#a8490c", "#fdeee2"),
    "medium": ("#8a6100", "#fdf3d7"),
    "low": ("#2a5d9f", "#e6eefa"),
    "info": ("#4a5066", "#eef0f6"),
}
ACCENTS = {"critical": "#c62828", "high": "#e0661c", "medium": "#c98a12", "low": "#3d55d4", "info": "#3d55d4"}


class NotifyError(Exception):
    """not_configured | invalid_url | host_not_allowed | forbidden_target | http | timeout | connection | auth |
    rejected | deferred (the mail server: not now, SMTP 4xx – nothing was taken) | tls | dns | refused | proxy |
    secret_unreadable | rate_limited | busy (another sender has the channel – nothing was tried). `detail` never holds a
    URL or a secret. `code`: the HTTP status of the answer, or the SMTP reply code of the mail server (the delivery log shows it). `scope`:
    "message" when the answer can be about this very message (the channel goes on with the next one). `refused`: a mail
    whose recipients were all refused – who, with the server's answer (refused_out). `partial`: some recipients of a
    Threema channel have the message (threema_channel.send). `maybe`: whether it may have arrived all the same – True: it
    was written and no answer came; False: certainly not; None: not known (then the category decides)."""

    def __init__(
        self,
        category: str,
        detail: str = "",
        retry_after: float | None = None,
        code: int | None = None,
        scope: str | None = None,
        refused: list[dict] | None = None,
        maybe: bool | None = None,
    ):
        super().__init__(category)
        self.category = category
        self.detail = detail
        self.retry_after = retry_after
        self.code = code
        self.scope = scope
        self.refused = refused or []
        self.partial = False
        self.whole = False
        self.served = False
        self.maybe = maybe


# ---------------------------------------------------------------- target URLs


def host_allowed(host: str) -> bool:
    """Teams / Slack webhooks: the hosts of WEBHOOK_HOSTS (Teams, Slack and own ones)."""
    host = host.lower().rstrip(".")
    for pat in get_config().webhook_hosts:
        if pat.startswith("*.") and host.endswith(pat[1:]) and len(host) > len(pat) - 1:
            return True
        if host == pat:
            return True
    return False


def header_value_ok(value: str) -> bool:
    """The value of a webhook's own header can be sent: printable ASCII ("schlüssel" cannot – no request would go out)."""
    return bool(HEADER_VALUE.fullmatch(value))


def mail_ok(address: str) -> bool:
    """One bare e-mail address that can be sent to – the same test when an address is saved and when a mail goes out."""
    return len(address) <= 254 and MAIL_ADDRESS.fullmatch(address) is not None


def check_url(kind: str, url: str, *, allow_http: bool = False) -> str:
    """The URL of a Teams / Slack / Discord / generic webhook channel – or NotifyError(invalid_url | host_not_allowed |
    forbidden_target). Only what is written in the URL is checked here; the address it resolves to is checked when
    connecting (pinned transport)."""
    url = url.strip()
    generic = kind == "webhook"
    if not netaddr.valid_url(url, https_only=not (generic and allow_http)):
        raise NotifyError("invalid_url")
    if netaddr.forbidden_literal(url, **netaddr.channel_policy()):
        raise NotifyError("forbidden_target")
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    if kind == "discord":
        if host not in DISCORD_HOSTS or parts.port not in (None, 443) or not re.match(r"^/api/webhooks/\d+/[A-Za-z0-9_-]+/?$", parts.path):
            raise NotifyError("host_not_allowed")
    elif kind in ("teams", "slack"):
        if not host_allowed(host):
            raise NotifyError("host_not_allowed")
    elif kind == "mattermost":
        # self-hosted: any (public, or WEBHOOK_PRIVATE_NETS) host – but the path of an incoming webhook
        if not MATTERMOST_PATH.search(parts.path) or parts.query or parts.fragment:
            raise NotifyError("invalid_url")
    elif kind in ("ntfy", "gotify"):
        # the server's address (also below a path, a reverse proxy's /ntfy) – the topic and the token are not in it
        if parts.query or parts.fragment:
            raise NotifyError("invalid_url")
    elif not generic:
        raise NotifyError("invalid_url")
    return url


def server_base(url: str) -> str:
    """An ntfy / Gotify server address without a trailing slash: "https://ntfy.corp.example" or "…/ntfy"."""
    return url.strip().rstrip("/")


def secret_hint(enc: str | None) -> str | None:
    """What the UI shows of a stored URL: the host only (the path holds the secret)."""
    if not enc:
        return None
    try:
        return urlsplit(decrypt_str(enc)).hostname
    except Exception:  # noqa: BLE001 - key changed: the URL has to be entered again
        return "?"


# ---------------------------------------------------------------- the stories as text


@dataclass
class Story:
    id: str
    title: str
    summary: str
    url: str
    severity: str
    source: str
    published_at: datetime
    cves: list[str] = field(default_factory=list)
    # "news" (a story of the feed) or a Vendor News event (vendor.vuln | vendor.version | vendor.eol) – then `link`
    # opens the product on the Vendor News page instead of a story
    kind: str = "news"
    link: str = ""
    # the card's fields (card_fields): the product when reliably known (with_products, vendor_story), the story's topics
    # (news.TOPICS), the kind of its source (authority | vendor | research | press | catalog | custom | vendor_news |
    # health | watch)
    product: str = ""
    topics: list[str] = field(default_factory=list)
    source_kind: str = ""
    # "GREEN": from a CSAF provider's TLP:GREEN document (allowed per provider) – every format labels it
    tlp: str = ""
    # "Betrifft eure Produkte": the followed products (their labels) the story concerns – a news story's
    # news_items.products (`product_keys`, the catalogue keys; resolved by with_products), a Vendor News vulnerability's
    # product. The mail marks such a story and lists it first (priority)
    ours: list[str] = field(default_factory=list)
    product_keys: list[str] = field(default_factory=list)
    # "Treffer": what the rule that brought it matched by – its systems (catalogue names) and its own words (rule_hits)
    hits: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        # feed text: no direction or control characters in any channel (app/plaintext.py)
        self.title, self.summary, self.source, self.product = (neutral(x) for x in (self.title, self.summary, self.source, self.product))
        self.ours = [neutral(x) for x in self.ours or []]
        self.hits = [neutral(x) for x in self.hits or []]

    @property
    def headline(self) -> str:
        """The title as the messages show it: without the publisher's status and severity tags in front (headline)."""
        return headline(self.title)


TLP_PREFIX = "[TLP:GREEN] "
# The tags the BSI's WID / CERT-Bund feed puts in front of a title: "[NEU] [hoch] Emerson Ovation: …", "[UPDATE]
# [kritisch] …", "[UNGEPATCHT] [hoch] …" – the state of the advisory and its rating, which every message shows anyway
# (the severity, the topic "Ohne Patch"). Only these words, only in front, only whole bracketed tags.
_STATUS_TAGS = re.compile(r"^(?:\s*\[(?:neu|update|ungepatcht|kritisch|hoch|mittel|niedrig)\])+\s*", re.I)


def headline(title: str) -> str:
    """A title without the publisher's status and severity tags in front ("[NEU] [hoch] Emerson Ovation: Mehrere
    Schwachstellen" → "Emerson Ovation: Mehrere Schwachstellen") – a TLP:GREEN prefix stays in front; a title that is
    nothing but tags stays as it is. Used by the mail, the chat cards and the push messages (not the webhook's JSON:
    the receiver gets the title as the source wrote it)."""
    t = title or ""
    pre = TLP_PREFIX if t.startswith(TLP_PREFIX) else ""
    rest = _STATUS_TAGS.sub("", t[len(pre) :], count=1)
    return pre + rest if rest.strip() else t


def priority(s: Story) -> tuple:
    """The order of the stories of one message (and which make the cut when there are more): the urgent ones first –
    actively exploited or critical –, then those concerning our products, then by severity, then the newest first. So a
    low or medium finding of a followed product never pushes an exploited or critical story out of a summary. Sort with
    reverse=True."""
    urgent = "exploited" in (s.topics or []) or s.severity == "critical"
    return (urgent, bool(s.ours), RANK.get(s.severity, 0), s.published_at)


def tlp_line(lang: str) -> str:
    """The label of a TLP:GREEN item, as each channel shows it."""
    return CARD_LABELS.get(lang, CARD_LABELS["de"])["tlp_green"]


def _link(story_id: str) -> str:
    return f"{get_config().base_url}/?story={story_id}"


def _open(s: Story) -> str:
    return s.link or _link(s.id)


def _date(d: datetime, lang: str, tz: str | None = None) -> str:
    """A story's time in a chat card, a push text or a team forward: local, with the zone (_local) – the installation's
    Europe/Berlin for channels, the person's zone for personal notifications."""
    return _local(d, lang, tz)


# ---------------------------------------------------------------- the general link of a message ("Cobe News öffnen")
#
# One story: the story itself (_open – a news story in the list, a Vendor News event where vendor_path puts it: its
# finding, the versions, the changes). Several news stories: the news list filtered to exactly them (NEWS_PATH?ids=…, at
# most NEWS_IDS_MAX – more, or a link longer than LINK_MAX: the news list); several Vendor News events: their product in
# Vendor News when it is one (at the finding or tab they share), else Vendor News (watched CVEs: the list of watched
# CVEs); source health: the health view; a mix of kinds: the start page.

NEWS_PATH = "/"  # the news list (the index route) – `?ids=<id>,<id>,…` shows only these stories ("Aus der Benachrichtigung (N)")
NEWS_IDS_MAX = 50  # stories the news list takes in `ids`
LINK_MAX = 1900  # characters of a general link (Slack's button takes 3000, _safe_url keeps 2000)


def _ref_kind(s: Story) -> str:
    return "news" if s.kind == "news" else "vendor" if s.kind.startswith("vendor.") else "health"


def overview_path(stories: list[Story], total: int, refs: list[tuple[str, str]] | None = None) -> str:
    """The path (of this app) that opens all `total` items of a message. `refs`: (kind, id) of every item – news,
    vendor, health – as the message carries them (Message.items); without them the stories shown (and the list is
    only complete when they are all)."""
    refs = refs if refs is not None else [(_ref_kind(s), s.id) for s in stories]
    kinds = {k for k, _ in refs}
    base = get_config().base_url
    if kinds == {"news"}:
        ids = list(dict.fromkeys(str(i) for _, i in refs))
        path = f"{NEWS_PATH}?{urlencode({'ids': ','.join(ids)}, safe=',')}"
        if len(ids) == total and len(ids) <= NEWS_IDS_MAX and len(base) + len(path) <= LINK_MAX:
            return path
        return NEWS_PATH
    if kinds == {"vendor"}:
        paths = [_open(s).removeprefix(base) for s in stories]
        where = {urlsplit(p).path for p in paths}
        if where == {"/watch"}:
            return "/watch"
        queries = [dict(parse_qsl(urlsplit(p).query)) for p in paths]
        products = {q.get("product", "") for q in queries}
        if where == {"/vendor"} and len(products) == 1 and "" not in products and len(stories) == total:
            # one product: at what they all are about – one finding (found, now exploited), the versions (a new
            # version, an end of support), the changes – else the product's drawer as it opens
            q = {"product": products.pop()}
            for k in ("finding", "view"):
                if len(vals := {x.get(k, "") for x in queries}) == 1 and (v := vals.pop()):
                    q[k] = v
            return "/vendor?" + urlencode(q)
        return "/vendor"
    if kinds == {"health"}:
        return "/settings/integrations?view=health"
    return "/"


def overview_link(stories: list[Story], total: int, refs: list[tuple[str, str]] | None = None, *, test: bool = False) -> str:
    """The URL of a message's button ("Cobe News öffnen"): one story – the story; more – overview_path; a test – the
    start page (its story may be an example)."""
    if test or not (stories or refs):
        return get_config().base_url + "/"
    if total == 1 and len(stories) == 1:
        return _open(stories[0])
    return get_config().base_url + overview_path(stories, total, refs)


def _head(lb: dict, total: int, test: bool) -> str:
    return lb["test"] if test else (lb["one"] if total == 1 else lb["many"].format(n=total))


_CONTROL = re.compile(r"[\x00-\x1f\x7f\x85\u2028\u2029]+")


def one_line(text: str) -> str:
    """A mail header value: line breaks and other control characters (from a rule or channel name, a product or version
    label, a story title) become spaces – the email package refuses a header with a line break, which made every mail
    of the channel fail and retry for ever."""
    return " ".join(_CONTROL.sub(" ", neutral(text)).split())


SUBJECT_MAX = 150  # characters of a summary's subject (the names of its stories, then "+N")
SUBJECT_NAME_MAX = 40  # characters of one story's name in it
COMPACT_FROM = 6  # stories in one mail from which it is a compact list (a line per story, no summaries) instead of cards
CVES_SHOWN = 3  # CVEs named on a mail's story (then "+N")
HOT_TOPICS = ("zeroday", "exploited", "ransomware")  # topic chips in the warning colour
# a product's version range ("Example Gateway < 2.4.1", "PAN-OS 11.1.2 → 11.1.6-h3", "GitLab 17.0 - 19.5") – not the
# numbers that are part of its name ("Exchange Server 2019 CU14", "Windows 11")
_RANGE = re.compile(r"(?:\s+v?\d[\w.-]*)?\s+(?:→|->).*$|\s+(?:<=?|>=?|≤|≥|=)\s*v?\d.*$|\s+v?\d[\w.]*\s*[-–]\s*v?\d.*$")


def product_name(product: str) -> str:
    """A product without its version range (the subject's and the compact line's name)."""
    return _RANGE.sub("", one_line(product)).strip()


def _local(d: datetime, lang: str, tz: str | None = None) -> str:
    """A mail's time: in the recipient's zone (a person's own, else the installation's Europe/Berlin – quiet.DEFAULT_TZ)
    with the zone's abbreviation, so it is never ambiguous: "04.11.2026 11:19 MEZ", "2026-11-04 11:19 CET"."""
    x = d.astimezone(quiet.zone(tz))
    abbr = x.tzname() or ""
    if lang == "de":
        abbr = {"CET": "MEZ", "CEST": "MESZ"}.get(abbr, abbr)
    return x.strftime("%d.%m.%Y %H:%M" if lang == "de" else "%Y-%m-%d %H:%M") + (f" {abbr}" if abbr else "")


def _cut(text: str, limit: int) -> str:
    """At most `limit` characters, cut at a blank (never inside a word) with "…"."""
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    head = text[: limit - 1]
    return (head.rsplit(" ", 1)[0] if " " in head else head).rstrip(",;:–—-") + "…"


def mail_name(s: Story) -> str:
    """What a summary's subject calls a story: the followed product it concerns, else what its title names before the
    colon ("Emerson Ovation: Mehrere Schwachstellen" → "Emerson Ovation"), else its product without the versions, else
    the title shortened."""
    if s.ours:
        return _cut(one_line(s.ours[0]), SUBJECT_NAME_MAX)
    title = one_line(s.headline.removeprefix(TLP_PREFIX))
    head, colon, _ = title.partition(": ")
    if colon and 2 <= len(head) <= SUBJECT_NAME_MAX:
        return head
    if s.product and (p := product_name(s.product)):
        return _cut(p, SUBJECT_NAME_MAX)
    return _cut(title, SUBJECT_NAME_MAX)


def _subject(rule: str, stories: list[Story], total: int, lang: str, test: bool) -> str:
    """One story: its severity and title. More: how many and what they are about – the names in the mail's order, as
    many as fit SUBJECT_MAX, then "+N" ("[Cobe News] 5 neue Meldungen: Emerson Ovation, SolarWinds Dameware +3")."""
    lb = LABELS[lang]
    if test:
        return f"[Cobe News] {lb['test']} · {rule}"
    if total == 1:
        s = stories[0]
        return f"[Cobe News] {lb['sev'][s.severity]}: {s.headline}"[:250]
    green = "[TLP:GREEN] " if any(s.tlp == "GREEN" for s in stories) else ""
    head = f"[Cobe News] {green}{lb['subject_many'].format(n=total)}"
    names: list[str] = []
    covered = 0
    for s in stories:
        name = mail_name(s)
        if name in names:
            covered += 1
            continue
        rest = total - covered - 1
        if len(f"{head}: {', '.join([*names, name])}") + (len(f" +{rest}") if rest else 0) > SUBJECT_MAX:
            break
        names.append(name)
        covered += 1
    if not names:
        return head
    rest = total - covered
    return f"{head}: {', '.join(names)}" + (f" +{rest}" if rest else "")


def _summary_line(lb: dict, stories: list[Story], total: int) -> str:
    """The line above the heading: the highest severity, how many concern our products, how many are actively exploited
    (each only when there are any). One story: its severity and marks."""
    top = max(stories, key=lambda s: RANK.get(s.severity, 0))
    ours = sum(1 for s in stories if s.ours)
    hot = sum(1 for s in stories if "exploited" in (s.topics or []))
    if total == 1:
        return " · ".join([f"{lb['severity']}: {lb['sev'][top.severity]}", *([lb["ours"]] if ours else []), *([lb["exploited"]] if hot else [])])
    parts = [lb["top_sev"].format(sev=lb["sev"][top.severity])]
    if ours:
        parts.append(lb["n_ours"][0] if ours == 1 else lb["n_ours"][1].format(n=ours))
    if hot:
        parts.append(lb["n_exploited"].format(n=hot))
    return " · ".join(parts)


def rule_link(rule_ids: list[str] | None = None) -> str:
    """Where a rule is edited: Einstellungen › Kanäle & Regeln › Regeln – one rule opens in the editor."""
    base = f"{get_config().base_url}/settings/rules?tab=rules"
    ids = [str(x) for x in rule_ids or [] if x]
    return f"{base}&{urlencode({'rule': ids[0]})}" if len(ids) == 1 else base


def _why(lb: dict, rule: str, rules: list[str] | None, rule_ids: list[str] | None, test: bool) -> dict:
    """The footer's first line: why the mail comes (the rule or rules) and where that is changed."""
    if test:
        return {"text": lb["why_test"].format(rule=rule), "label": lb["edit_test"], "url": f"{get_config().base_url}/settings/rules"}
    names = [n for n in rules or [] if n] or [rule]
    one = len(names) == 1
    shown = names[0] if one else ", ".join(lb["quote"].format(n) for n in names[:5]) + (" …" if len(names) > 5 else "")
    return {"text": lb["why_rule"][0 if one else 1].format(names=shown), "label": lb["edit_rule"][0 if one else 1], "url": rule_link(rule_ids)}


def _body_title(s: Story) -> str:
    """A title in the mail's body: a TLP:GREEN story has its pill (and its line in the text part) – the "[TLP:GREEN]"
    in front of the title would say it twice. The subject and the chat cards keep it."""
    return s.headline.removeprefix(TLP_PREFIX) if s.tlp == "GREEN" else s.headline


def _compact_name(s: Story) -> str:
    """The product in front of a compact line – only when neither the title (what it names before the colon) nor the
    "Betrifft eure Produkte" mark says it anyway."""
    name = product_name(s.product) if s.product and not s.ours else ""
    title = s.headline.removeprefix(TLP_PREFIX).lower()
    head = title.partition(": ")[0] if ": " in title else title
    low = name.lower()
    return "" if not name or title.startswith(low) or low.startswith(head) else name


def _facts(s: Story, lang: str) -> dict:
    """A story's facts line: the product (when known), its CVEs (CVES_SHOWN, then "+N"), its topics (news.TOPICS order)
    – and what the rule matched it by ("Treffer: PAN-OS")."""
    topics = CARD_LABELS[lang]["topics"]
    cves = list(dict.fromkeys(s.cves or []))
    return {
        "product": s.product,
        "cves": cves[:CVES_SHOWN],
        "cves_more": f"+{len(cves) - CVES_SHOWN}" if len(cves) > CVES_SHOWN else "",
        "topics": [{"label": topics[t], "hot": t in HOT_TOPICS} for t in news_svc.TOPICS if t in (s.topics or [])],
        "hits": hit_line(s, lang),
    }


def _facts_text(f: dict) -> str:
    cves = " ".join(x for x in (", ".join(f["cves"]), f["cves_more"]) if x)
    return " · ".join(x for x in (f["product"], cves, ", ".join(t["label"] for t in f["topics"]), f.get("hits") or "") if x)


HITS_SHOWN = 3  # names in a story's "Treffer"


def hits_text(s: Story) -> str:
    """The names a story matched by, one line: "PAN-OS, Palo Alto Networks" (HITS_SHOWN, then "+N")."""
    return names_text(s.hits)


def names_text(hits: list[str] | None) -> str:
    """hits_text of a list of names – also the Web Push of a person's desktop choice (webpush.story_payload)."""
    h = [one_line(x)[:60] for x in hits or [] if x]
    return ", ".join(h[:HITS_SHOWN]) + (f" +{len(h) - HITS_SHOWN}" if len(h) > HITS_SHOWN else "")


def hit_line(s: Story, lang: str) -> str:
    """ "Treffer: PAN-OS" / "Match: PAN-OS" – "" when the rule chose no systems or words."""
    text_ = hits_text(s)
    return f"{LABELS[lang]['hit']}: {text_}" if text_ else ""


def _dark_css() -> str:
    """The dark colours (Apple Mail, iOS Mail, Outlook for Mac, Thunderbird: prefers-color-scheme; Outlook.com: its
    [data-ogsc] / [data-ogsb] marks). The light colours stay inline – what Gmail and Outlook for Windows read."""
    rules = []
    for cls, (color, bg, border) in DARK.items():
        decl = [f"color:{color} !important"] if color else []
        decl += [f"background-color:{bg} !important"] if bg else []
        decl += [f"border-color:{border} !important"] if border else []
        rules.append((cls, decl, color, bg))
    dark = "".join(f".{c}{{{';'.join(d)}}}" for c, d, _, _ in rules if d)
    ogsc = "".join(f"[data-ogsc] .{c}{{color:{col} !important}}" for c, _, col, _ in rules if col)
    ogsb = "".join(f"[data-ogsb] .{c}{{background-color:{bg} !important}}" for c, _, _, bg in rules if bg)
    return f"@media (prefers-color-scheme: dark){{{dark}}}{ogsc}{ogsb}"


# (text, background, border) of the mail in dark mode, by class – text on its background at least 4.5:1
DARK = {
    "cn-page": ("#e8eaf0", "#0f1115", ""),
    "cn-card": ("", "#1a1d24", "#2f3340"),
    "cn-story": ("", "#1a1d24", "#2f3340"),
    "cn-ours": ("", "#1d2238", "#7d8fff"),
    "cn-text": ("#e8eaf0", "", ""),
    "cn-muted": ("#a6acbd", "", ""),
    "cn-body": ("#c3c8d6", "", ""),
    "cn-foot": ("#9097a8", "", ""),
    "cn-link": ("#a9b8ff", "", ""),
    "cn-line": ("", "", "#2f3340"),
    "cn-chip": ("#d0d4e0", "#2a2e3a", ""),
    "cn-hot": ("#ffb4ab", "#4a1d1a", ""),
    "cn-tlp": ("#9be3b4", "#173a24", ""),
    "cn-ourspill": ("#ffffff", "#4257d6", ""),
    **{f"cn-sev-{k}": v for k, v in {
        "critical": ("#ffb4ab", "#4f1b17", ""),
        "high": ("#ffc29b", "#4d2810", ""),
        "medium": ("#f3d27a", "#3f3200", ""),
        "low": ("#aac8ff", "#1b2f52", ""),
        "info": ("#c9cdd9", "#2b2f3b", ""),
    }.items()},
}  # fmt: skip
_DARK_CSS = _dark_css()


def render_mail(
    rule: str,
    stories: list[Story],
    total: int,
    lang: str,
    *,
    test: bool = False,
    footer: list[str] | None = None,
    rules: list[str] | None = None,
    rule_ids: list[str] | None = None,
    tz: str | None = None,
    refs: list[tuple[str, str]] | None = None,
) -> tuple[str, str, str]:
    """(subject, text, html) in the mail style (HTML escaped by Jinja's autoescape). The stories in their order
    (priority: our products, actively exploited, severity, newest); up to COMPACT_FROM - 1 as cards (facts line,
    summary, links), more as a compact list (a line each). Times in `tz` (the person's zone; else Europe/Berlin).
    `footer`: other closing lines than a rule's (the personal notifications say why the person gets it and where to
    change it) – without it the footer names the rule(s) (`rules`) with a link to edit them (`rule_ids`)."""
    lb = LABELS[lang]
    stories = sorted(stories, key=priority, reverse=True)
    top = max(stories, key=lambda s: RANK.get(s.severity, 0))
    heading = lb["test_title"].format(rule=rule) if test else (_body_title(stories[0]) if total == 1 else lb["many"].format(n=total))
    eyebrow = lb["test"] if test else _summary_line(lb, stories, total)
    more = lb["more"].format(n=total - len(stories)) if total > len(stories) else ""
    compact = len(stories) >= COMPACT_FROM
    cards = []
    for s in stories:
        facts = _facts(s, lang)
        cards.append(
            {
                "title": _body_title(s),
                "summary": s.summary,
                "url": _safe_url(s.url),
                "link": _open(s),
                "source": s.source,
                "date": _local(s.published_at, lang, tz),
                "sev": s.severity if s.severity in SEV_COLORS else "info",
                "sev_label": lb["sev"][s.severity],
                "sev_color": SEV_COLORS[s.severity][0],
                "sev_bg": SEV_COLORS[s.severity][1],
                "tlp": tlp_line(lang) if s.tlp == "GREEN" else "",
                "ours": f"{lb['ours']}: {', '.join(s.ours[:3])}" + (f" +{len(s.ours) - 3}" if len(s.ours) > 3 else "") if s.ours else "",
                "facts": facts,
                "facts_text": _facts_text(facts),
                "name": _compact_name(s),
            }
        )
    why = None if footer else _why(lb, rule, rules, rule_ids, test)
    button = overview_link(stories, total, refs, test=test)  # one story: it; more: exactly them in Cobe News
    footer = footer or [f"{lb['footer']} {lb['footer2']}"]
    subject = _subject(rule, stories, total, lang, test)
    body = _env.get_template("mail.html.j2").render(
        lang=lang,
        subject=subject,
        preheader=heading if total == 1 or test else f"{eyebrow} – {', '.join(mail_name(s) for s in stories[:3])}",
        rule=rule,
        accent=ACCENTS[top.severity],
        eyebrow=eyebrow,
        heading=heading,
        stories=cards,
        compact=compact,
        more=more,
        app_url=button,
        labels=lb,
        why=why,
        footer=footer,
        dark_css=_DARK_CSS,
    )
    # the text part: every field of one line stays one line (a title, product or rule name with a line break would
    # make a line of its own – "Bcc: …" looking like a header); only the summary keeps its lines (plain_block)
    ol = one_line
    lines = [ol(heading), ol(eyebrow), "=" * min(max(len(ol(heading)), len(ol(eyebrow))), 60), ""]
    for c in cards:
        mark = f" · {ol(c['ours'])}" if c["ours"] else ""
        if compact:
            green = TLP_PREFIX if c["tlp"] else ""  # the compact line's one TLP marker (no line of its own)
            lines += [f"• [{c['sev_label']}] {green}{ol(c['name']) + ' · ' if c['name'] else ''}{ol(c['title'])}{mark}", f"  {c['link']}"]
            continue
        lines += [f"[{c['sev_label']}]{mark}", ol(c["title"])]
        if c["facts_text"]:
            lines.append(ol(c["facts_text"]))
        lines.append(ol(f"{c['source']} · {c['date']}"))
        if c["tlp"]:
            lines.append(c["tlp"])
        if c["summary"]:
            lines.append(plain_block(c["summary"]))
        if c["url"]:
            lines.append(f"{lb['article']}: {c['url']}")
        lines += [f"{lb['open']}: {c['link']}", ""]
    if compact:
        lines.append("")
    if more:
        lines += [more, ""]
    lines += [f"{lb['button']}: {button}", "", "-- "]
    if why:
        lines.append(ol(f"{why['text']} · {why['label']}: {why['url']}"))
    lines += [ol(f) for f in footer]
    return subject, "\n".join(lines) + "\n", body


# ---------------------------------------------------------------- the card of one story (every chat channel)
#
# One story is a card with labelled fields – Produkt (only when reliably known: a followed product the details concern,
# the details' first affected product, a Vendor News event's product and version), Quelle, Kategorie (the topics and the
# severity; without a topic the kind of source) – and a short description (BRIEF_MAX characters, cut at the end of a
# sentence, never inside a word), then "In Cobe News öffnen". A summary of many stories is a compact list instead: one
# line per story (title · Produkt · Kategorie) and "… und N weitere".

CARD_LABELS = {
    "de": {
        "product": "Produkt",
        "source": "Quelle",
        "category": "Kategorie",
        "tlp": "TLP",
        "tlp_green": "TLP:GREEN – nur intern weitergeben",
        "topics": {
            "zeroday": "Zero-Day",
            "exploited": "Aktiv ausgenutzt",
            "poc": "Exploit veröffentlicht",
            "ransomware": "Ransomware",
            "nopatch": "Ohne Patch",
            "breach": "Vorfall/Datenleck",
            "supply": "Lieferkette",
            "phishing": "Phishing/Social Engineering",
            "ot": "OT/ICS",
        },
        "kinds": {
            "authority": "Behörde",
            "vendor": "Hersteller",
            "research": "Forschung",
            "press": "Presse",
            "catalog": "Katalog",
            "custom": "Eigene Quelle",
            "vendor_news": "Vendor News",
            "health": "Quellen-Gesundheit",
            "watch": "Beobachtete CVE",
        },
    },
    "en": {
        "product": "Product",
        "source": "Source",
        "category": "Category",
        "tlp": "TLP",
        "tlp_green": "TLP:GREEN – share internally only",
        "topics": {
            "zeroday": "Zero-day",
            "exploited": "Actively exploited",
            "poc": "Exploit published",
            "ransomware": "Ransomware",
            "nopatch": "No patch",
            "breach": "Incident/data leak",
            "supply": "Supply chain",
            "phishing": "Phishing/social engineering",
            "ot": "OT/ICS",
        },
        "kinds": {
            "authority": "Authority",
            "vendor": "Vendor",
            "research": "Research",
            "press": "Press",
            "catalog": "Catalogue",
            "custom": "Own feed",
            "vendor_news": "Vendor News",
            "health": "Source health",
            "watch": "Watched CVE",
        },
    },
}
BRIEF_MAX = 200  # characters of a card's short description
TOPICS_SHOWN = 3  # topics named in a card's category (in the order of news.TOPICS)
_SENTENCE_END = re.compile(r"[.!?…](?=\s|$)")


def brief(text: str, limit: int = BRIEF_MAX) -> str:
    """The first one or two sentences of a text, at most `limit` characters: cut at the end of a sentence – a first
    sentence longer than that at the last blank before the limit, with "…" – never inside a word. Each line of the text
    (a Vendor News event's status line) counts as a sentence of its own."""
    lines = [" ".join(x.split()) for x in str(text or "").replace("\r", "\n").split("\n")]
    sentences: list[str] = []
    for line in lines:
        start = 0
        for m in _SENTENCE_END.finditer(line):
            sentences.append(line[start : m.end()].strip())
            start = m.end()
        if line[start:].strip():
            sentences.append(line[start:].strip())
    sentences = [x for x in sentences if x]
    if not sentences:
        return ""
    out = ""
    for x in sentences[:2]:
        nxt = f"{out} {x}".strip()
        if len(nxt) > limit:
            break
        out = nxt
    if out:
        return out
    first = sentences[0]
    cut = first[: limit - 1].rsplit(" ", 1)[0].rstrip(",;:–—-") if " " in first[: limit - 1] else first[: limit - 1]
    return cut + " …"


def category(s: "Story", lang: str) -> str:
    """The card's "Kategorie": its topics and the severity – without a topic the kind of its source."""
    cl, lb = CARD_LABELS[lang], LABELS[lang]
    names = [cl["topics"][t] for t in news_svc.TOPICS if t in (s.topics or [])][:TOPICS_SHOWN]
    sev = lb["sev"].get(s.severity, s.severity)
    if names:
        return " · ".join([*names, sev])
    kind = cl["kinds"].get(s.source_kind or "")
    return f"{sev} · {kind}" if kind else sev


def card_fields(s: "Story", lang: str) -> list[tuple[str, str]]:
    """(label, value) of a card: Produkt (when known), Quelle, Kategorie – plain text, each channel escapes it."""
    cl = CARD_LABELS[lang]
    out = [(cl["tlp"], cl["tlp_green"])] if s.tlp == "GREEN" else []
    out += [(cl["product"], s.product)] if s.product else []
    out += [(LABELS[lang]["hit"], hits_text(s))] if s.hits else []
    return [*out, (cl["source"], s.source), (cl["category"], category(s, lang))]


def compact_extra(s: "Story", lang: str) -> str:
    """What a summary's line says after the title: Produkt (when known) · Kategorie."""
    return " · ".join(x for x in (s.product, category(s, lang)) if x)


def _compact(total: int) -> bool:
    """A summary of many stories (more than plan() sends one by one): a compact list instead of cards."""
    return total > BATCH


def _safe_url(url: str) -> str:
    """A story link inside Slack's <url|label>, Teams' / Discord's [label](url), Telegram's or a mail's href:
    characters that would end the link or start markup are percent-encoded; anything but http(s) is no link at all."""
    u = (url or "").strip()
    if not u.lower().startswith(("https://", "http://")):
        return ""
    return "".join(f"%{ord(c):02X}" if c in "|<>()[] \"'`\\" or ord(c) < 32 or ord(c) == 127 else c for c in u)[:2000]


def _one_line(v: str) -> str:
    return " ".join(neutral(str(v)).split())


def fit(esc, v: str, limit: int) -> str:  # noqa: ANN001
    """`esc(v)` in at most `limit` characters – the text is cut, never what escaping it made: a cut in the middle of
    "\\]" or "&amp;" leaves a backslash that escapes the link's own bracket, or a broken entity."""
    out = esc(v)
    if len(out) <= limit:
        return out
    lo, hi = 0, min(len(v), limit)
    while lo < hi:  # the longest beginning that fits (escaping only makes a text longer)
        mid = (lo + hi + 1) // 2
        lo, hi = (mid, hi) if len(esc(v[:mid] + "…")) <= limit else (lo, mid - 1)
    return esc(v[:lo].rstrip() + "…")


def _slack_md(v: str) -> str:
    return _one_line(v).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", "¦")


def _slack_esc(v: str, limit: int = 500) -> str:
    """Free text for Slack mrkdwn: no <!channel>, no <url|label> links of its own."""
    return fit(_slack_md, v, limit)


SLACK_SECTION_MAX = 2900  # a section's text: at most 3000 characters


def render_slack(rule: str, stories: list[Story], total: int, lang: str, *, test: bool = False, refs: list[tuple[str, str]] | None = None) -> dict:
    lb = LABELS[lang]
    head = _head(lb, total, test)
    # a header is plain text (no mentions) – angle brackets still swapped, so it never even looks like <!channel>
    plain = _one_line(rule).replace("<", "‹").replace(">", "›")
    blocks: list[dict] = [{"type": "header", "text": {"type": "plain_text", "text": f"{head} · {plain}"[:150]}}]
    if test:
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": _slack_esc(lb["test_title"].format(rule=rule))}})
    shown = len(stories)
    if _compact(total):
        lines = []
        for s in stories:
            url = _safe_url(_open(s))  # a summary's line opens the story in Cobe News
            title = _slack_esc(s.headline, 200)
            lines.append(f"• *<{url}|{title}>* · {_slack_esc(compact_extra(s, lang))}" if url else f"• *{title}* · {_slack_esc(compact_extra(s, lang))}")
        chunk = ""
        for line in lines:  # sections of at most SLACK_SECTION_MAX characters
            if chunk and len(chunk) + len(line) + 1 > SLACK_SECTION_MAX:
                blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": chunk}})
                chunk = ""
            chunk = f"{chunk}\n{line}" if chunk else line
        if chunk:
            blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": chunk}})
    else:
        for s in stories:
            url = _safe_url(s.url)
            blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": f"*<{url}|{_slack_esc(s.headline)}>*" if url else f"*{_slack_esc(s.headline)}*"}})
            # labelled fields (at most 10 per section, 2000 characters each)
            blocks.append({"type": "section", "fields": [{"type": "mrkdwn", "text": f"*{label}*\n{_slack_esc(value, 300)}"} for label, value in card_fields(s, lang)]})
            if b := brief(s.summary):
                blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": _slack_esc(b)}})
            blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": f"{_date(s.published_at, lang)} · <{_safe_url(_open(s))}|{lb['open']}>"}]})
    if total > shown:
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": _slack_esc(lb["more"].format(n=total - shown))}]})
    blocks.append({"type": "actions", "elements": [{"type": "button", "text": {"type": "plain_text", "text": lb["button"]}, "url": _safe_url(overview_link(stories, total, refs, test=test))}]})
    # at most 50 blocks: the button stays the last one
    blocks = [*blocks[:49], blocks[-1]] if len(blocks) > 50 else blocks
    return {"text": f"[Cobe News] {head}: " + _slack_esc("; ".join(s.headline for s in stories), 300), "blocks": blocks}


def _teams_md(v: str) -> str:
    return re.sub(r"([\\`*_\[\]()<>#~|])", r"\\\1", _one_line(v))


def _teams_esc(v: str, limit: int = 500) -> str:
    """Free text for an Adaptive Card TextBlock (a markdown subset): no links, emphasis or headings of its own."""
    return fit(_teams_md, v, limit)


TEAMS_COLOR = {"critical": "Attention", "high": "Warning", "medium": "Warning", "low": "Accent", "info": "Default"}


def render_teams(
    rule: str, stories: list[Story], total: int, lang: str, *, test: bool = False, refs: list[tuple[str, str]] | None = None, tz: str | None = None
) -> dict:
    lb = LABELS[lang]
    head = _head(lb, total, test)
    body: list[dict] = [{"type": "TextBlock", "text": f"{head} · {_teams_esc(rule)}", "weight": "Bolder", "size": "Medium", "wrap": True}]
    if test:
        body.append({"type": "TextBlock", "text": _teams_esc(lb["test_title"].format(rule=rule)), "wrap": True})
    for s in stories:
        url = _safe_url(s.url)
        title = f"[{_teams_esc(s.headline)}]({url})" if url else _teams_esc(s.headline)
        if _compact(total):
            # one line per story: title · Produkt · Kategorie, coloured by its severity
            line = f"{title} · {_teams_esc(compact_extra(s, lang))}"
            body.append({"type": "TextBlock", "text": line, "wrap": True, "spacing": "Small", "color": TEAMS_COLOR[s.severity]})
            continue
        items: list[dict] = [
            {"type": "TextBlock", "text": title, "weight": "Bolder", "wrap": True},
            {"type": "FactSet", "facts": [{"title": label, "value": _teams_esc(value, 300)} for label, value in card_fields(s, lang)]},
        ]
        if b := brief(s.summary):
            items.append({"type": "TextBlock", "text": _teams_esc(b), "wrap": True})
        items.append(
            {"type": "TextBlock", "text": f"{_date(s.published_at, lang, tz)} · [{_teams_esc(lb['open'])}]({_safe_url(_open(s))})", "isSubtle": True, "spacing": "Small", "wrap": True, "color": TEAMS_COLOR[s.severity]}
        )
        body.append({"type": "Container", "separator": True, "items": items, "selectAction": {"type": "Action.OpenUrl", "url": _open(s)}})
    if total > len(stories):
        body.append({"type": "TextBlock", "text": _teams_esc(lb["more"].format(n=total - len(stories))), "isSubtle": True, "wrap": True})
    card = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": body,
        "actions": [{"type": "Action.OpenUrl", "title": lb["button"], "url": _safe_url(overview_link(stories, total, refs, test=test))}],
    }
    return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]}


def _discord_plain(v: str) -> str:
    """Text Discord shows as it is (embed footer): only mentions are defused (a zero-width space after the @)."""
    return _one_line(v).replace("@", "@​")


def _discord_esc(v: str) -> str:
    """Free text for Discord markdown: no @everyone/@here/<@id>/<#channel>/<t:…>, no [masked](links), no emphasis,
    headings, quotes, spoilers or code of its own. Mentions would not ping anyway (allowed_mentions: parse = [])."""
    return re.sub(r"([\\`*_~|>\[\]()<#:-])", r"\\\1", _discord_plain(v))


DISCORD_COLORS = {"critical": 0xC62828, "high": 0xE0661C, "medium": 0xC98A12, "low": 0x3D55D4, "info": 0x6B7280}
DISCORD_EMBEDS = 10  # per message
DISCORD_FIELD = 1024  # characters of a field's value
DISCORD_TOTAL = 5800  # all embeds' text together (Discord: 6000)
DISCORD_LIST = 3900  # a summary's list (an embed's description: 4096)


def _embed_size(e: dict) -> int:
    return len(e.get("title", "")) + len(e.get("description", "")) + len((e.get("footer") or {}).get("text", "")) + sum(len(f["name"]) + len(f["value"]) for f in e.get("fields", []))


def render_discord(rule: str, stories: list[Story], total: int, lang: str, *, test: bool = False) -> dict:
    lb = LABELS[lang]
    content = f"**{_discord_esc(_head(lb, total, test))}** · {_discord_esc(rule)}"
    if test:
        content += "\n" + _discord_esc(lb["test_title"].format(rule=rule))
    embeds: list[dict] = []
    shown = 0
    if _compact(total):
        # one embed: a line per story (title · Produkt · Kategorie), coloured by the most severe of them
        lines: list[str] = []
        for s in stories:
            url = _safe_url(_open(s))  # a summary's line opens the story in Cobe News
            line = f"• [{fit(_discord_esc, s.headline, 200)}]({url}) · {_discord_esc(compact_extra(s, lang))}"
            if len("\n".join([*lines, line])) > DISCORD_LIST:
                break
            lines.append(line)
            shown += 1
        embeds.append({"description": "\n".join(lines), "color": DISCORD_COLORS.get(_top(stories), DISCORD_COLORS["info"])})
    else:
        for s in stories[:DISCORD_EMBEDS]:
            b = brief(s.summary)
            e: dict = {
                "title": fit(_discord_esc, s.headline, 250),
                "description": (f"{_discord_esc(b)}\n" if b else "") + f"[{_discord_esc(lb['open'])}]({_safe_url(_open(s))})",
                "color": DISCORD_COLORS.get(s.severity, DISCORD_COLORS["info"]),
                "fields": [{"name": label[:256], "value": fit(_discord_esc, value, DISCORD_FIELD) or "–", "inline": True} for label, value in card_fields(s, lang)],
                "footer": {"text": _date(s.published_at, lang)},
            }
            if url := _safe_url(s.url):
                e["url"] = url
            if sum(map(_embed_size, embeds)) + _embed_size(e) > DISCORD_TOTAL:
                break
            embeds.append(e)
            shown += 1
    if total > shown:
        content += "\n" + _discord_esc(lb["more"].format(n=total - shown))
    # allowed_mentions: whatever the text says, nobody is pinged – not @everyone, no role, no user
    return {"username": "Cobe News", "content": content[:1900], "embeds": embeds, "allowed_mentions": {"parse": []}}


def _tg(v: str) -> str:
    """Free text for Telegram's HTML parse mode: only &, < and > are special."""
    return html.escape(_one_line(v), quote=False)


def _tg_link(url: str, label: str) -> str:
    u = _safe_url(url)
    return f'<a href="{html.escape(u, quote=True)}">{_tg(label)}</a>' if u else f"<b>{_tg(label)}</b>"


TELEGRAM_MAX = 3900  # sendMessage: 4096 characters after entity parsing – room to spare


def render_telegram(rule: str, stories: list[Story], total: int, lang: str, *, test: bool = False) -> str:
    """The text of one sendMessage with parse_mode HTML: a card per story (labelled fields), a compact list for many."""
    lb = LABELS[lang]
    out = [f"<b>{_tg(_head(lb, total, test))}</b> · {_tg(rule)}"]
    if test:
        out.append(_tg(lb["test_title"].format(rule=rule)))
    if _compact(total):
        out.append("")
    shown = 0
    for s in stories:
        if _compact(total):
            block = [f"• {_tg_link(_open(s), s.headline[:200])} · {_tg(compact_extra(s, lang))}"]
        else:
            head = _tg_link(s.url, s.headline[:300])
            block = ["", head if head.startswith("<b>") else f"<b>{head}</b>", *(f"<b>{_tg(label)}:</b> {_tg(value[:300])}" for label, value in card_fields(s, lang))]
            if b := brief(s.summary):
                block.append(_tg(b))
            block.append(f"{_tg(_date(s.published_at, lang))} · {_tg_link(_open(s), lb['open'])}")
        if len("\n".join(out + block)) > TELEGRAM_MAX - 120:
            break
        out += block
        shown += 1
    if total > shown:
        out += ["", _tg(lb["more"].format(n=total - shown))]
    return "\n".join(out)


WEBHOOK_VERSION = 1


def render_webhook(channel: str, rules: list[str], stories: list[Story], total: int, lang: str, *, test: bool = False, delivery: str = "") -> dict:
    """The generic webhook's JSON (docs/BETRIEB.md: "Generischer Webhook"). The story fields are feed text – the receiver has to
    treat them as untrusted input."""
    return {
        "version": WEBHOOK_VERSION,
        "type": "news.test" if test else "news.stories",
        "id": delivery or str(uuid.uuid4()),
        "sent_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "app": "cobe-news",
        "app_url": get_config().base_url + "/",
        "channel": channel,
        "rules": rules,
        "lang": lang,
        "total": total,
        "more": max(0, total - len(stories)),
        "stories": [
            {
                "id": s.id,
                "title": s.title,
                "summary": s.summary,
                "url": s.url if s.url.lower().startswith(("https://", "http://")) else "",
                "link": _open(s),
                "severity": s.severity,
                "source": s.source,
                "published_at": s.published_at.astimezone(UTC).isoformat().replace("+00:00", "Z"),
                "cves": list(s.cves or []),
                "kind": s.kind,
                # 0.1.46, additive: the story's topics (news.TOPICS) and the product when reliably known ("" otherwise)
                "topics": list(s.topics or []),
                "product": s.product,
                # additive: "GREEN" for a CSAF provider's TLP:GREEN document (share internally only), else ""
                "tlp": s.tlp or "",
                # 0.1.53, additive: what the rule matched it by – its systems (catalogue names) and own words; [] else
                "match": list(s.hits or []),
            }
            for s in stories
        ],
    }


# ---------------------------------------------------------------- ntfy, Gotify, Mattermost

NTFY_PRIORITY = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}  # ntfy: 1 min … 5 max/urgent
GOTIFY_PRIORITY = {"critical": 10, "high": 8, "medium": 5, "low": 2, "info": 1}  # Gotify: 0 … 10 (8 and up: high)
# ntfy shows a tag that names an emoji as the emoji in front of the title
NTFY_SEV_TAGS = {"critical": "rotating_light", "high": "warning", "medium": "large_orange_diamond", "low": "small_blue_diamond", "info": "information_source"}
PUSH_TEXT_MAX = 3800  # UTF-8 bytes of an ntfy / Gotify message (ntfy: up to 4096 bytes, more would become an attachment)
_BLOCK_CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f\x85\u2028\u2029\u202a-\u202e\u2066-\u2069]")


def plain_block(text: str) -> str:
    """Plain text of several lines: line breaks kept (one empty line at most), every other control or direction
    character out."""
    text = _BLOCK_CONTROL.sub(" ", neutral(text or ""))
    return re.sub(r"\n{3,}", "\n\n", "\n".join(" ".join(x.split()) for x in text.split("\n"))).strip()


def cut_bytes(text: str, limit: int) -> str:
    """At most `limit` bytes in UTF-8, cut between two characters."""
    raw = text.encode()
    return text if len(raw) <= limit else raw[:limit].decode(errors="ignore").rstrip()


def _top(stories: list[Story]) -> str:
    return max(stories, key=lambda s: RANK.get(s.severity, 0)).severity


def render_push(rule: str, stories: list[Story], total: int, lang: str, *, test: bool = False, refs: list[tuple[str, str]] | None = None) -> tuple[str, str, str, str]:
    """(title, message, top severity, click URL) of an ntfy or Gotify message – plain text: neither renders anything of
    it (ntfy's markdown stays off, Gotify's content type is text/plain), and nothing of it goes into a header. The same
    card as the chats (Produkt, Quelle, Kategorie, short description), a compact list for many stories."""
    lb = LABELS[lang]
    if total == 1 and not test:
        title = f"{lb['sev'][stories[0].severity]}: {stories[0].headline}"
    else:
        title = f"{_head(lb, total, test)} · {rule}"
    out: list[str] = []
    if test:
        out.append(lb["test_title"].format(rule=rule))
    shown = 0
    for s in stories:
        if _compact(total):
            block = [f"• {one_line(s.headline)[:200]} · {one_line(compact_extra(s, lang))}"]
        else:
            block = [one_line(s.headline), *(f"{label}: {one_line(value)[:300]}" for label, value in card_fields(s, lang))]
            if b := brief(s.summary):
                block += ["", b]
            if url := _safe_url(s.url):
                block.append(f"{lb['article']}: {url}")
            block.append(f"{lb['open']}: {_safe_url(_open(s))}")
        sep = "\n" if _compact(total) and shown else "\n\n"
        if shown and len(sep.join(["\n".join(out), "\n".join(block)]).encode()) > PUSH_TEXT_MAX - 120:
            break  # whole stories; the first one always (cut at its end when it is too long on its own)
        if out:
            out += [*([""] if sep == "\n\n" else []), *block]
        else:
            out += block
        shown += 1
    if total > shown:
        out += ["", lb["more"].format(n=total - shown)]
    click = overview_link(stories, total, refs, test=test)  # one story: it; more: exactly them in Cobe News
    return one_line(title)[:250], cut_bytes(plain_block("\n".join(out)), PUSH_TEXT_MAX), _top(stories), click


def ntfy_payload(topic: str, title: str, message: str, severity: str, click: str, tags: list[str] | None = None) -> dict:
    """ntfy's JSON publishing (POST to the server's root): everything in the body – no header carries feed text."""
    extra = [x for x in tags or [] if NTFY_TAG.match(x)][:NTFY_TAGS_MAX]
    return {
        "topic": topic,
        "title": one_line(title)[:250],
        "message": cut_bytes(plain_block(message), PUSH_TEXT_MAX),
        "priority": NTFY_PRIORITY.get(severity, 3),
        "tags": [NTFY_SEV_TAGS.get(severity, "information_source"), *extra],
        "click": _safe_url(click),
        "markdown": False,
    }


def gotify_payload(title: str, message: str, severity: str, click: str) -> dict:
    """Gotify's POST /message: plain text (content type text/plain – no markdown), a click opens Cobe News."""
    return {
        "title": one_line(title)[:250],
        "message": cut_bytes(plain_block(message), PUSH_TEXT_MAX),
        "priority": GOTIFY_PRIORITY.get(severity, 5),
        "extras": {"client::display": {"contentType": "text/plain"}, "client::notification": {"click": {"url": _safe_url(click)}}},
    }


def mm_plain(v: str) -> str:
    """Text Mattermost shows as it is (an attachment's fallback, the notification): one line, mentions defused."""
    return _one_line(v).replace("@", "@\u200b")


def mm_esc(v: str) -> str:
    """Free text for Mattermost's Markdown: no link, image, emphasis, heading, code, table, emoji or ~channel of its
    own – the special characters backslash-escaped; @all / @channel / @here / @name defused by a zero-width space after
    the @ (Mattermost would highlight and notify them)."""
    return re.sub(r"([\\`*_~\[\]()<>#|:!$&{}])", r"\\\1", mm_plain(v))


MM_LIST = 3800  # characters of a summary's list
MM_COLORS = ACCENTS  # an attachment's colour bar by severity


def render_mattermost(rule: str, stories: list[Story], total: int, lang: str, *, test: bool = False) -> dict:
    """An incoming webhook's JSON: the heading as text, one attachment per story with its colour and labelled fields
    (Produkt, Quelle, Kategorie) – for many stories one attachment with a line each."""
    lb = LABELS[lang]
    text = f"**{mm_esc(_head(lb, total, test))}** · {mm_esc(rule)}"
    if test:
        text += "\n" + mm_esc(lb["test_title"].format(rule=rule))
    attachments = []
    if _compact(total):
        lines: list[str] = []
        for s in stories:
            url = _safe_url(_open(s))  # a summary's line opens the story in Cobe News
            line = f"• [{fit(mm_esc, s.headline, 200)}]({url}) · {mm_esc(compact_extra(s, lang))}"
            if lines and len("\n".join([*lines, line])) > MM_LIST:
                break  # whole lines only – the rest is counted below
            lines.append(line)
        attachments.append({"fallback": mm_plain(_head(lb, total, test))[:300], "color": MM_COLORS.get(_top(stories), MM_COLORS["info"]), "text": "\n".join(lines)})
        shown = len(lines)
    else:
        for s in stories[:10]:
            url = _safe_url(s.url)
            body = f"**[{fit(mm_esc, s.headline, 400)}]({url})**" if url else f"**{fit(mm_esc, s.headline, 400)}**"
            if b := brief(s.summary):
                body += "\n" + mm_esc(b)
            body += f"\n{mm_esc(_date(s.published_at, lang))} · [{mm_esc(lb['open'])}]({_safe_url(_open(s))})"
            fields = [{"title": mm_plain(label), "value": fit(mm_esc, value, 300), "short": True} for label, value in card_fields(s, lang)]
            attachments.append({"fallback": mm_plain(f"{lb['sev'][s.severity]}: {s.headline}")[:300], "color": MM_COLORS.get(s.severity, MM_COLORS["info"]), "text": body, "fields": fields})
        shown = len(stories[:10])
    if total > shown:
        text += "\n" + mm_esc(lb["more"].format(n=total - shown))
    return {"username": "Cobe News", "text": text[:4000], "attachments": attachments}


# ---------------------------------------------------------------- Threema (Gateway and Broadcast)


def render_threema(rule: str, stories: list[Story], total: int, lang: str, *, test: bool = False, refs: list[tuple[str, str]] | None = None, footer: list[str] | None = None, tz: str | None = None) -> str:
    """The text of one Threema message (Gateway or Broadcast): plain text with Threema's own *bold* for our headings only
    – feed text goes through threema.plain (no markup, no mention of its own), links through threema.link (the app
    links them itself; nothing is fetched). A card per story (Produkt, Quelle, Kategorie, short description), a compact
    list for many. At most threema.TEXT_MAX bytes: cut by whole stories ("… und N weitere"), then on a character."""
    from app import threema as th

    lb = LABELS[lang]
    head = th.bold(th.plain(_head(lb, total, test)))
    out = [f"{head} · {th.plain(rule)}" if rule else head]
    if test:
        out.append(th.plain(lb["test_title"].format(rule=rule)))
    tail = [th.plain(x) for x in footer or []]
    reserve = len("\n\n".join(["", lb["more"].format(n=total), *tail]).encode()) + 200
    shown = 0
    for s in stories:
        if _compact(total):
            block = [f"• {th.plain(s.headline)[:200]} · {th.plain(compact_extra(s, lang))}"]
            if u := th.link(_open(s)):
                block.append(f"  {u}")
        else:
            block = ["", th.bold(th.plain(s.headline)[:300]), *(f"{th.plain(label)}: {th.plain(value)[:300]}" for label, value in card_fields(s, lang))]
            if b := brief(s.summary):
                block.append(th.plain(b))
            if u := th.link(s.url):
                block.append(f"{th.plain(lb['article'])}: {u}")
            block.append(f"{th.plain(_date(s.published_at, lang, tz))} · {th.plain(lb['open'])}: {th.link(_open(s))}")
        if len("\n".join(out + block).encode()) > th.TEXT_MAX - reserve:
            break
        if _compact(total) and shown == 0:
            out.append("")
        out += block
        shown += 1
    if total > shown:
        out += ["", th.plain(lb["more"].format(n=total - shown))]
    if total > 1 and not test and (u := th.link(overview_link(stories, total, refs))):
        out.append(f"{th.plain(lb['button'])}: {u}")
    if tail:
        out += ["", *tail]
    return th.cut_text("\n".join(out))


async def send_text(t: "Target", *, title: str, message: str, severity: str, click: str, mattermost: dict) -> None:
    """One message to an ntfy, Gotify or Mattermost channel through the channels' own POST (egress checks, pinned
    connection, no redirects) – or NotifyError. ntfy / Gotify get `title` and `message` (plain text), Mattermost its
    JSON. The token goes only into its own header (checked: no line break, no blank)."""
    if not t.url:
        raise NotifyError("not_configured")
    if t.type == "mattermost":
        check_url("mattermost", t.url)
        await post(t.url, _json(mattermost), JSON_HEADERS)
        return
    base = server_base(check_url(t.type, t.url))
    if t.type == "ntfy":
        if not NTFY_TOPIC.match(t.topic) or (t.token and not PUSH_TOKEN.match(t.token)):
            raise NotifyError("not_configured")
        headers = {**JSON_HEADERS, **({"Authorization": f"Bearer {t.token}"} if t.token else {})}
        await post(base + "/", _json(ntfy_payload(t.topic, title, message, severity, click, t.tags)), headers)
    elif t.type == "gotify":
        if not PUSH_TOKEN.match(t.token):
            raise NotifyError("not_configured")
        await post(base + "/message", _json(gotify_payload(title, message, severity, click)), {**JSON_HEADERS, "X-Gotify-Key": t.token})
    else:
        raise NotifyError("not_configured")


def sign(secret: str, ts: str, body: bytes) -> str:
    """The signature: "sha256=" + HMAC-SHA256(secret, "<timestamp>.<body>")."""
    return "sha256=" + hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()


# ---------------------------------------------------------------- sending: mail


def _temporary(code: object) -> bool:
    """An SMTP reply code that says "not now" (4xx: greylisting, a full queue) – nothing was taken."""
    return isinstance(code, int) and 400 <= code < 500


def _classify_mail(exc: BaseException) -> str:
    if isinstance(exc, aiosmtplib.SMTPRecipientsRefused):  # one of them may be taken later: try again
        return "deferred" if any(_temporary(x.code) for x in exc.recipients) else "rejected"
    if isinstance(exc, aiosmtplib.SMTPResponseException) and _temporary(exc.code):
        return "deferred"
    if isinstance(exc, aiosmtplib.SMTPAuthenticationError):
        return "auth"
    if isinstance(exc, aiosmtplib.SMTPSenderRefused):
        return "rejected"
    seen: BaseException | None = exc
    while seen is not None:
        if isinstance(seen, ssl.SSLError):
            return "tls"
        if isinstance(seen, socket.gaierror):
            return "dns"
        if isinstance(seen, ConnectionRefusedError):
            return "refused"
        if isinstance(seen, TimeoutError | aiosmtplib.SMTPConnectTimeoutError | aiosmtplib.SMTPTimeoutError):
            return "timeout"
        seen = seen.__cause__ or seen.__context__
    if isinstance(exc, aiosmtplib.SMTPResponseException) and 500 <= (exc.code or 0) < 600:
        return "rejected"  # the server answered – and said no
    text = str(exc).lower()
    return "tls" if "tls" in text or "ssl" in text else "refused" if "refused" in text else "connection"


def refused_out(address: str, code: object, answer: object) -> dict:
    """One refused recipient as the channel and the delivery log keep it: the address, the reply code and what the server
    said about it (one line, cleaned as every stored error text)."""
    return {
        "address": one_line(str(address or ""))[:254],
        "code": int(code) if isinstance(code, int) and 200 <= code < 600 else None,
        "answer": (delivery_log.sanitize(str(answer or "")) or "")[:160],
    }


def result_out(exc: "NotifyError | None", refused: list[dict] | None = None) -> dict:
    """What a test or a resend answers: whether it went out, else the error – and who the mail server refused."""
    out: dict = {"ok": True} if exc is None else {"ok": False, "error": exc.category, "detail": delivery_log.sanitize(exc.detail) or ""}
    return out | ({"refused": refused} if refused else {})


async def send_mail(cfg: dict, to: list[str], subject: str, text: str, body: str) -> list[dict]:
    """One mail to all of `to` – or NotifyError. Returns the recipients the server refused while it took the mail for the
    others (refused_out; []: everyone gets it): the mail went out and must not be sent again, but someone has to know."""
    if not cfg.get("host") or not cfg.get("from_addr"):
        raise NotifyError("not_configured", "smtp")
    if not to:
        raise NotifyError("not_configured", "recipients")
    # the To header is where the recipients are read from: "me@corp.example,spy@evil.example" (an LDAP / Entra `mail`,
    # an e-mail field) would be two – also one outside the company
    if not all(mail_ok(a) for a in to):
        raise NotifyError("not_configured", "recipients")
    msg = EmailMessage()
    try:
        msg["From"] = formataddr((one_line(cfg.get("from_name") or "") or "Cobe News", cfg["from_addr"]))
        msg["To"] = ", ".join(to)
        msg["Subject"] = one_line(subject)
    except ValueError as exc:
        raise NotifyError("not_configured") from exc
    msg["Message-ID"] = make_msgid(domain=cfg["from_addr"].split("@")[-1])
    msg["Date"] = format_datetime(datetime.now(UTC))
    msg["Auto-Submitted"] = "auto-generated"  # no out-of-office replies back (RFC 3834)
    msg["X-Auto-Response-Suppress"] = "All"
    msg.set_content(text)
    msg.add_alternative(body, subtype="html")
    ctx = ssl.create_default_context()
    if not cfg.get("verify_cert", True):
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    enc = cfg.get("encryption", "starttls")
    password = None
    if cfg.get("username") and cfg.get("password_enc"):
        try:
            password = decrypt_str(cfg["password_enc"])
        except Exception as exc:  # noqa: BLE001
            raise NotifyError("secret_unreadable") from exc
    sock = None
    try:
        # the SMTP host is admin input like a webhook URL: checked and pinned the same way (netaddr.mail_socket)
        sock = await netaddr.mail_socket(cfg["host"], int(cfg.get("port") or 25), 20)
        errors, _ = await aiosmtplib.send(
            msg,
            hostname=cfg["host"],
            sock=sock,
            use_tls=enc == "tls",
            start_tls=enc == "starttls",
            tls_context=ctx,
            username=cfg.get("username") or None,
            password=password,
            timeout=20,
        )
        return [refused_out(a, x.code, x.message) for a, x in errors.items()]
    except netaddr.ForbiddenTarget as exc:
        raise NotifyError("forbidden_target") from exc
    except aiosmtplib.SMTPRecipientsRefused as exc:
        refused = [refused_out(x.recipient, x.code, x.message) for x in exc.recipients]
        category = _classify_mail(exc)
        code = next((x["code"] for x in refused if x["code"] and (category == "rejected" or _temporary(x["code"]))), None)
        raise NotifyError(category, code=code, refused=refused) from exc
    except (aiosmtplib.SMTPException, OSError, UnicodeError) as exc:
        # the category and the reply code only: the server's own text (its banner, an internal host name) is not shown
        # or stored. Refused for good after the content was sent (a filter, the size): that mail, not the server
        code = getattr(exc, "code", None)
        mine = (isinstance(exc, aiosmtplib.SMTPDataError) and code >= 500) or (isinstance(exc, aiosmtplib.SMTPSenderRefused) and code == 552)
        scope = "message" if mine else None
        raise NotifyError(_classify_mail(exc), code=code if isinstance(code, int) and 200 <= code < 600 else None, scope=scope) from exc
    finally:
        if sock is not None:
            sock.close()


# ---------------------------------------------------------------- sending: HTTP


@dataclass
class Reply:
    status: int
    headers: httpx.Headers
    body: bytes

    def json(self) -> dict:
        try:
            v = json.loads(self.body or b"{}")
        except (ValueError, UnicodeDecodeError):
            return {}
        return v if isinstance(v, dict) else {}


def _retry_after(reply: Reply) -> float | None:
    """Seconds a 429 or 503 asks to wait: Telegram's parameters.retry_after, Discord's retry_after (body), else the
    header – seconds or an HTTP date (RFC 9110); a date in the past asks for nothing."""
    data = reply.json()
    params = data.get("parameters") if isinstance(data.get("parameters"), dict) else {}
    for v in (params.get("retry_after"), data.get("retry_after"), reply.headers.get("retry-after")):
        try:
            if v is not None and float(v) >= 0:
                return min(float(v), RETRY_AFTER_MAX)
        except (TypeError, ValueError):
            continue
    try:
        until = parsedate_to_datetime(reply.headers.get("retry-after") or "")
    except (TypeError, ValueError):
        return None
    wait = ((until if until.tzinfo else until.replace(tzinfo=UTC)) - datetime.now(UTC)).total_seconds()
    return min(wait, RETRY_AFTER_MAX) if wait > 0 else None


async def _post_once(url: str, body: bytes, headers: dict[str, str], *, use_proxy: bool, policy: dict | None = None, wire: netaddr.Wire | None = None) -> Reply:
    """One POST: no redirects, timeouts, without a proxy the name is resolved once, checked (netaddr.channel_policy:
    public addresses, private ones only in WEBHOOK_PRIVATE_NETS, never loopback / link-local / own Docker networks / the
    Docker host – or `policy`, e.g. PUBLIC_ONLY) and exactly that address connected to. Errors carry no URL, but whether the request was written (NotifyError.maybe);
    `wire.written`: the same for a caller that cuts it off."""
    proxy = get_config().proxy if use_proxy else None
    policy = policy if policy is not None else netaddr.channel_policy()
    if netaddr.forbidden_literal(url, **policy):
        raise NotifyError("forbidden_target")
    wire = wire if wire is not None else netaddr.Wire()
    wire.written = transport is not None  # a test's transport reports nothing
    taken: Reply | None = None  # a 2xx: the receiver has the message – whatever happens to the answer's body after that
    try:
        async with (
            asyncio.timeout(REQUEST_DEADLINE),
            httpx.AsyncClient(
                timeout=TIMEOUT,
                proxy=None if transport else proxy,
                transport=transport or (None if proxy else netaddr.pinned_transport(tls_verify(), **policy)),
                follow_redirects=False,
                trust_env=False,
                verify=tls_verify(),
            ) as c,
            c.stream("POST", url, content=body, headers={"Accept-Encoding": bounded.ACCEPT_ENCODING, **headers}, extensions={"trace": wire.trace}) as resp,
        ):
            if 200 <= resp.status_code < 300:
                taken = Reply(resp.status_code, resp.headers, b"")
            else:
                wire.written = False  # answered: not taken
            try:  # only peeked at (errors, retry_after): up to BODY_MAX, also after decompression
                data = await bounded.read_limited(resp, BODY_MAX, truncate=True)
            except bounded.BadEncoding:
                data = b""
            return Reply(resp.status_code, resp.headers, data)
    except (TimeoutError, httpx.TimeoutException) as exc:
        if taken is not None:
            return taken  # sent – a retry would send it a second time
        raise NotifyError("timeout", maybe=wire.written and not isinstance(exc, (httpx.ConnectTimeout, httpx.PoolTimeout))) from exc
    except httpx.ProxyError as exc:  # the proxy does not let us through (403, 407, 502 …): the receiver was never asked
        raise NotifyError("proxy", netaddr.proxy_status(exc), maybe=False) from exc
    except httpx.ConnectError as exc:
        text = str(exc).lower()
        if "forbidden target" in text:
            raise NotifyError("forbidden_target", maybe=False) from exc
        if "cannot resolve" in text:
            raise NotifyError("dns", maybe=False) from exc
        if "ssl" in text or "certificate" in text:
            raise NotifyError("tls", maybe=False) from exc
        raise NotifyError("connection", "ConnectError", maybe=False) from exc
    except httpx.HTTPError as exc:
        if taken is not None:
            return taken
        raise NotifyError("connection", type(exc).__name__, maybe=wire.written) from exc


# public addresses only – whatever WEBHOOK_PRIVATE_NETS lists (a person's own Teams webhook, app/personal.py)
PUBLIC_ONLY: dict = {"private_ok": False, "allow": ()}


async def post(url: str, body: bytes, headers: dict[str, str], *, use_proxy: bool = True, describe=None, policy: dict | None = None, wire: netaddr.Wire | None = None) -> Reply:  # noqa: ANN001
    """POST a body; a 429 that asks for a short wait is waited for (asyncio.sleep – the event loop goes on) and tried
    once more; otherwise NotifyError with the wait the service asked for. `describe(reply)` gives a safe error detail.
    `policy`: the egress policy (netaddr) instead of the channels' one. `wire`: _post_once."""
    for attempt in (1, 2):
        reply = await _post_once(url, body, headers, use_proxy=use_proxy, policy=policy, wire=wire)
        if 200 <= reply.status < 300:
            return reply
        detail = (describe(reply) if describe else "") or f"HTTP {reply.status}"
        if reply.status == 429:
            wait = _retry_after(reply)
            if attempt == 1 and wait is not None and wait <= RETRY_INLINE_MAX:
                await asyncio.sleep(wait)
                continue
            raise NotifyError("rate_limited", detail, retry_after=wait, code=429)
        if reply.status in (401, 403):
            raise NotifyError("auth", detail, code=reply.status)
        if reply.status in (404, 410):
            raise NotifyError("rejected", detail, code=reply.status)
        # 503 with a Retry-After: the service says when to come back
        wait = _retry_after(reply) if reply.status == 503 else None
        raise NotifyError("http", detail, retry_after=wait, code=reply.status, scope="message" if reply.status in MESSAGE_CODES else None)
    raise NotifyError("rate_limited")  # pragma: no cover - the loop returns or raises


def _json(payload: dict) -> bytes:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()


JSON_HEADERS = {"Content-Type": "application/json", "User-Agent": "Cobe-News"}


def _telegram_detail(reply: Reply) -> str:
    """Telegram's own description ("Bad Request: chat not found") – never the URL (it holds the token)."""
    d = reply.json().get("description")
    if not isinstance(d, str):
        return ""
    d = re.sub(r"\d{5,12}:[A-Za-z0-9_-]{20,}", "<token>", d)
    return f"HTTP {reply.status}: {_one_line(d)[:120]}"


# ---------------------------------------------------------------- channels


@dataclass
class Target:
    """A channel ready to send to: its secrets decrypted (only in memory, only for this round)."""

    id: uuid.UUID
    name: str
    type: str
    recipients: list[str] = field(default_factory=list)
    url: str = ""
    token: str = ""
    chat_id: str = ""
    allow_http: bool = False
    use_proxy: bool = True
    hmac: str = ""
    header_name: str = ""
    header_value: str = ""
    topic: str = ""  # ntfy
    tags: list[str] = field(default_factory=list)  # ntfy
    # threema: the Gateway (decrypted) and the verified recipients (threema_channel.load), what each attempt did to them
    gateway: object | None = None
    threema: list = field(default_factory=list)
    outcomes: list = field(default_factory=list)
    # email: the recipients refused in the last message that went out to the others (send_mail)
    refused: list[dict] = field(default_factory=list)
    # threema_bc: the Broadcast ID, "list" | "group" and its uid (the API key is `token`)
    bc_identity: str = ""
    bc_kind: str = ""
    bc_target: str = ""
    # the event loop time this attempt must be done by (its asyncio timeout): a Threema request is not started too close
    # to it (threema.send_bulk START_MARGIN) – cut off while connecting, nothing would have gone out but all count as sent
    deadline: float | None = None

    def secrets(self) -> tuple[str, ...]:
        """What must never show up in a stored error text (app/delivery_log.sanitize)."""
        gw = self.gateway.secrets() if self.gateway is not None else ()  # type: ignore[attr-defined]
        return tuple(x for x in (self.url, self.token, self.hmac, self.header_value, self.topic, *gw) if x)


def _secret(ch: NotifyChannel, key: str) -> str:
    enc = (ch.secrets or {}).get(key)
    if not enc:
        return ""
    try:
        return decrypt_str(enc)
    except Exception as exc:  # noqa: BLE001
        raise NotifyError("secret_unreadable") from exc


def resolve(ch: NotifyChannel) -> Target:
    cfg = ch.config or {}
    t = Target(id=ch.id, name=ch.name, type=ch.type)
    if ch.type == "email":
        t.recipients = list(cfg.get("recipients") or [])
    elif ch.type == "telegram":
        t.token, t.chat_id = _secret(ch, "token"), str(cfg.get("chat_id") or "")
    elif ch.type == "threema":
        pass  # the Gateway and the recipients: threema_channel.load (prepare)
    elif ch.type == "threema_bc":
        t.token, t.use_proxy = _secret(ch, "api_key"), bool(cfg.get("use_proxy", True))
        t.bc_identity, t.bc_kind, t.bc_target = str(cfg.get("identity") or ""), str(cfg.get("kind") or ""), str(cfg.get("target") or "")
    elif ch.type in ("ntfy", "gotify"):
        # the server's address is no secret (config); the topic (on a public server the only protection) and the
        # tokens are
        t.url, t.token = str(cfg.get("server") or ""), _secret(ch, "token")
        if ch.type == "ntfy":
            t.topic, t.tags = _secret(ch, "topic"), [str(x) for x in cfg.get("tags") or []]
    else:
        t.url = _secret(ch, "url")
        if ch.type == "webhook":
            t.allow_http, t.use_proxy = bool(cfg.get("allow_http")), bool(cfg.get("use_proxy", True))
            t.hmac = _secret(ch, "hmac")
            t.header_name = str(cfg.get("header_name") or "")
            t.header_value = _secret(ch, "header_value") if t.header_name else ""
    return t


async def prepare(db: AsyncSession, ch: NotifyChannel) -> Target:
    """resolve – and what a channel needs from the database besides its own row: a "threema" channel's Gateway and its
    verified recipients. Or NotifyError (not_configured, secret_unreadable)."""
    t = resolve(ch)
    if ch.type == "threema":
        from app import threema_channel

        await threema_channel.load(db, t)
    return t


def after(t: Target | None) -> list:
    """Statements of what an attempt did besides the channel's own state: a "threema" channel's recipients (reached,
    paused after a changed key, their error) – written by the caller."""
    if t is None or t.type != "threema":
        return []
    from app import threema_channel

    return threema_channel.settle(t)


# webhook delivery ids: the same message (channel + its stories) keeps its id when it is sent again (retry, a send whose
# acknowledgment was lost) – the receiver can drop the second one
DELIVERY_NS = uuid.uuid5(uuid.NAMESPACE_URL, "urn:cobe-news:webhook-delivery")


def delivery_id(channel_id: uuid.UUID, key: str) -> str:
    return str(uuid.uuid5(DELIVERY_NS, f"{channel_id}|{key}")) if key else str(uuid.uuid4())


def _threema_rest(have: set[str], label: str, stories: list[Story], total: int, lang: str, refs: list[tuple[str, str]]) -> str:
    """A summary for a recipient that has some of it (`have`: their tags, Message.marks): the other stories only, counted
    and linked as a message of their own."""
    got = {":".join(x.split(":")[:2]) for x in have}
    left = [s for s in stories if f"{_ref_kind(s)}:{s.id}" not in got]
    return render_threema(label, left[:LIST], total - len(got), lang, refs=[(k, i) for k, i in refs if f"{k}:{i}" not in got])


async def deliver(
    t: Target,
    stories: list[Story],
    total: int,
    lang: str,
    label: str,
    *,
    rules: list[str] | None = None,
    smtp: dict | None = None,
    test: bool = False,
    key: str = "",
    rule_ids: list[str] | None = None,
    refs: list[tuple[str, str]] | None = None,
    more: list[Story] | None = None,
) -> None:
    """One message to one channel – or NotifyError. `key`: what the message carries (its stories / events) – the
    webhook's delivery id is derived from it (none, e.g. a test: a new id each time). `rule_ids`: the rules that brought
    it (the mail's footer links to them). `refs`: (kind, id) of everything the message carries – its general link
("Cobe News öffnen") opens exactly these (overview_link). `more`: the stories a summary counts but does not list – a
    Threema recipient that has some of it already gets the others (threema_channel.send)."""
    lang = lang if lang in LABELS else "de"
    t.refused = []
    if t.type == "email":
        subject, text, body = render_mail(label, stories, total, lang, test=test, rules=rules, rule_ids=rule_ids, refs=refs)
        t.refused = await send_mail(smtp or {}, t.recipients, subject, text, body)
        return
    if t.type == "telegram":
        if not TELEGRAM_TOKEN.match(t.token) or not TELEGRAM_CHAT.match(t.chat_id):
            raise NotifyError("not_configured")
        chat: int | str = int(t.chat_id) if t.chat_id.lstrip("-").isdigit() else t.chat_id
        payload = {"chat_id": chat, "text": render_telegram(label, stories, total, lang, test=test), "parse_mode": "HTML", "link_preview_options": {"is_disabled": True}}
        reply = await post(f"{TELEGRAM_API}/bot{t.token}/sendMessage", _json(payload), JSON_HEADERS, describe=_telegram_detail)
        if reply.json().get("ok") is False:
            raise NotifyError("rejected", _telegram_detail(reply))
        return
    if t.type in ("ntfy", "gotify", "mattermost"):
        title, message, severity, click = render_push(label, stories, total, lang, test=test, refs=refs)
        await send_text(t, title=title, message=message, severity=severity, click=click, mattermost=render_mattermost(label, stories, total, lang, test=test))
        return
    if t.type in ("threema", "threema_bc"):
        from app import threema_channel

        text = render_threema(label, stories, total, lang, test=test, refs=refs)
        if t.type == "threema":
            await threema_channel.send(t, text, key, lambda have: _threema_rest(have, label, [*stories, *(more or [])], total, lang, refs or []))
        else:
            await threema_channel.send_broadcast(t, text, lang)
        return
    if not t.url:
        raise NotifyError("not_configured")
    check_url(t.type, t.url, allow_http=t.allow_http)
    if t.type == "slack":
        await post(t.url, _json(render_slack(label, stories, total, lang, test=test, refs=refs)), JSON_HEADERS)
    elif t.type == "teams":
        await post(t.url, _json(render_teams(label, stories, total, lang, test=test, refs=refs)), JSON_HEADERS)
    elif t.type == "discord":
        await post(t.url, _json(render_discord(label, stories, total, lang, test=test)), JSON_HEADERS)
    elif t.type == "webhook":
        delivery = delivery_id(t.id, key)
        body = _json(render_webhook(t.name, rules or [], stories, total, lang, test=test, delivery=delivery))
        headers = {"Content-Type": "application/json", "User-Agent": "Cobe-News-Webhook/1", "X-Cobe-Event": "news.test" if test else "news.stories", "X-Cobe-Delivery": delivery}
        if t.hmac:  # signed exactly as sent: the body bytes, not a second serialisation
            ts = str(int(time.time()))
            headers |= {"X-Cobe-Timestamp": ts, "X-Cobe-Signature": sign(t.hmac, ts, body)}
        if t.header_name and t.header_value:
            if not header_value_ok(t.header_value):  # stored before it was checked when saved
                raise NotifyError("not_configured", "header_value")
            headers[t.header_name] = t.header_value
        await post(t.url, body, headers, use_proxy=t.use_proxy)
    else:
        raise NotifyError("not_configured")


# ---------------------------------------------------------------- the rules → the channels


def _story(i: NewsItem, s: NewsSource, hits: list[str] | None = None) -> Story:
    b = news_svc.BUILTIN_BY_KEY.get(s.key) if s.builtin else None
    topics = [t for t in news_svc.TOPICS if t in (i.topics or [])]
    return Story(
        str(i.id), i.title, i.summary, i.url, i.severity, s.name, i.published_at, list(i.cves or []), topics=topics, source_kind=b.category if b else "custom",
        product_keys=[str(k) for k in i.products or []], hits=list(hits or []),
    )


async def source_labels(db: AsyncSession, rows: list[tuple[NewsItem, NewsSource, NotifyRule]]) -> dict[uuid.UUID, str]:
    """The source a message names for a story a rule brought for one of ITS sources: the story was stored for another
    (its own source, A) and is carried by the rule's (B, news_item_sources) – "B (auch A)", not A alone, which the rule
    never asked for. Only for rules that name sources and stories whose own source is none of them; the first carrying
    source of the rule's by name, switched on (news.visible). One query for all of them."""
    want = [(i, s, r) for i, s, r in rows if r.sources and str(i.source_id) not in {str(x) for x in r.sources}]
    if not want:
        return {}
    q = (
        select(NewsItemSource.item_id, NewsSource.id, NewsSource.name)
        .join(NewsSource, NewsSource.id == NewsItemSource.source_id)
        .where(NewsItemSource.item_id.in_([i.id for i, _, _ in want]), NewsSource.enabled.is_(True))
        .order_by(NewsSource.name, NewsSource.id)
    )
    by: dict[uuid.UUID, list[tuple[str, str]]] = {}
    for iid, sid, name in (await db.execute(q)).all():
        by.setdefault(iid, []).append((str(sid), name))
    out = {}
    for i, s, r in want:
        mine = {str(x) for x in r.sources}
        hit = next((name for sid, name in by.get(i.id, []) if sid in mine), None)
        if hit:
            out[i.id] = neutral(LABELS.get(r.lang, LABELS["de"])["also"].format(source=hit, own=s.name))
    return out


async def rule_scopes(db: AsyncSession, rule_ids: list[uuid.UUID]) -> dict[uuid.UUID, set[str]]:
    """The products (catalogue keys) of the teams a rule is limited to (notify_rule_teams → team_products) – per rule
    that is limited to teams; a rule not in the result covers every followed product. One query for all the rules."""
    if not rule_ids:
        return {}
    q = (
        select(NotifyRuleTeam.rule_id, VendorFollow.product)
        .select_from(NotifyRuleTeam)
        .outerjoin(TeamProduct, TeamProduct.team_id == NotifyRuleTeam.team_id)
        .outerjoin(VendorFollow, VendorFollow.id == TeamProduct.follow_id)
        .where(NotifyRuleTeam.rule_id.in_(rule_ids))
    )
    out: dict[uuid.UUID, set[str]] = {}
    for rid, product in await db.execute(q):
        out.setdefault(rid, set())
        if product:
            out[rid].add(str(product))
    return out


def scope_of(rule_ids, scopes: dict[uuid.UUID, set[str]]) -> set[str] | None:  # noqa: ANN001
    """What "eure Produkte" means for a story the rules `rule_ids` brought: the union of what they cover – None (every
    followed product) as soon as one of them is not limited to teams."""
    keys: set[str] = set()
    for rid in rule_ids:
        if rid not in scopes:
            return None
        keys |= scopes[rid]
    return keys


async def with_products(db: AsyncSession, stories: list[Story], scope: dict[str, set[str] | None] | None = None) -> None:
    """The cards' "Produkt" of news stories – only what is reliably known: a followed product the story's details
    concern (with the version entered and its fix: "PAN-OS 11.1.2 → 11.1.6-h3"), else the details' first affected
    product with its range ("GitLab < 19.5.1", as the News page's card hint). Without details: no product (no guess).
    And "Betrifft eure Produkte": the labels of the followed products a story concerns (news_items.products, those
    still followed) – one query for all the stories. `scope`: per story id the products that count (the teams of the
    rules that brought it – scope_of); a story not in it, or None: every followed product."""
    from app import story_details

    scope = scope or {}
    keyed = [st for st in stories if st.kind == "news" and st.product_keys and not st.ours]
    if keyed:
        labels = await story_details.followed_labels(db)
        for st in keyed:
            allowed = scope.get(st.id)
            st.ours = [neutral(labels[k])[:120] for k in st.product_keys if k in labels and (allowed is None or k in allowed)]
    news_ids = {}
    for st in stories:
        if st.kind == "news" and not st.product:
            try:
                news_ids[uuid.UUID(st.id)] = st
            except ValueError:
                continue
    if not news_ids:
        return
    rows = dict((await db.execute(select(StoryDetail.item_id, StoryDetail.data).where(StoryDetail.item_id.in_(list(news_ids)), StoryDetail.data.is_not(None)))).all())
    if not rows:
        return
    fol = await story_details.followed(db)
    for iid, data in rows.items():
        try:
            news_ids[iid].product = card_product(data, story_details.matches(data, fol) if fol else [])
        except Exception:  # noqa: BLE001 - details nobody can read: the story goes out without its product
            log.warning("notify: product of story %s not read", iid, exc_info=True)


def card_product(data: dict | None, matched: list[dict]) -> str:
    """A news story's "Produkt" from its details: the first followed product (story_details.matches – the catalogue's
    label of today, also for a product split or merged since) with a version it concerns, that version and its fix –
    else the details' first affected product with its range. "" when neither (no guess). Also the team forward's card."""
    from app import story_details

    product = ""
    for m in matched:
        hit = next((v for v in m["versions"] if v["status"] in ("affected", "possible")), None)
        if hit is None:
            continue
        product = " ".join(x for x in (str(m.get("label") or m["product"]), str(hit.get("version") or "")) if x)
        if hit.get("fixed"):
            product += f" → {hit['fixed']}"
        break
    if not product and (h := story_details.hint(data)) and h.get("product"):
        product = str(h["product"])
    # the advisory's text: no direction or control characters (set after Story.__post_init__ – neutral here)
    return neutral(product)[:200]


# ---------------------------------------------------------------- what a rule lets through (the live round and the dry run)
#
# The filters below are the one matcher of the rules: built from the rule's fields only (severities, sources, topics,
# kinds, teams) – no channel, no "sent" marks, no time. The live round (pending / vendor_pending / health_pending) adds the
# time since the rule (and the link) and what the channel got already; the dry run (dry_run) adds only the time window.


def news_filter(rule: NotifyRule, *, quiet_too: bool = False, older: bool = False) -> list:
    """The stories a rule lets through (NewsSource joined as the story's own source – news.visible). `quiet_too` (the
    dry run – what the rule covers): a topic or system a story has only quietly counts as well – right after the
    upgrade every story's systems are quiet (the first backfill), and a "Palo Alto + Kritisch" preview over 30 days
    showed nothing. The live round never: an older story is no news because of a recompute. `older`: backlog too – for
    the stories that became "actively exploited" since (pending_exploited); everything else applies to them as well."""
    where = [] if older else [
        # no backlog: a source switched on later (or the news switched on for the first time) brings up to 200 older
        # stories at once – only what was fresh when it arrived is sent (news._backlog: decided once, when stored – the
        # same for the rules, the tab and Web Push)
        NewsItem.backlog.is_(False),
    ]
    if rule.severities:
        where.append(NewsItem.severity.in_(list(rule.severities)))
    # topics: one of them (OR within the topics, AND with the rest) – a story that gets one only later by an event of
    # its own (a new KEV entry, a list's new exploit entry, its details) matches from then on and is sent then, once
    # (pending: not sent to the channel yet); one gained quietly (a full recompute: an exploit list switched on or its
    # first import, a new rule version – news.loud_topic) never: an older story is no news because of that
    if topics := rule_topics(rule):
        where.append(news_svc.has_topic(topics) if quiet_too else news_svc.loud_topic(topics))
    # carried by a switched-on source (of the rule's, when it names some) – also as a further source ("also in"), when
    # that carry was fresh: a source switched on after weeks lists older stories others stored meanwhile – shown under
    # its name, not sent (news_item_sources.fresh, decided as `backlog`)
    ids = news_svc._ids(rule.sources)
    where.append(news_svc.visible(ids, fresh=True) if ids or not rule.sources else false())  # only unreadable ids: nothing, not "all"
    # "Betrifft": one of the rule's systems (exact or named – not only quietly: a catalogue change sends no older story)
    # or one of its words; a story that becomes a match only later (its details arrive) is sent then, once.
    # "Nicht senden, wenn enthalten": before everything else – such a story never comes by this rule (app/concerns.py:
    # the same clauses as the News list's filter and a person's own notifications)
    where += concerns.news_where(rule_systems(rule), rule_keywords(rule), rule_exclude(rule), quiet_too=quiet_too)
    return where


def _concerns(systems: list[dict] | None, words: list[str] | None, *, quiet_too: bool = False) -> ColumnElement | None:
    """SQL "Betrifft" of news (concerns.news_clause) – None: neither chosen (no restriction)."""
    return concerns.news_clause(systems, words, quiet_too=quiet_too)


def rule_topics(rule: NotifyRule) -> list[str]:
    """The rule's topics as news.TOPICS knows them (in their order) – empty: every story, whatever its topics."""
    return [t for t in news_svc.TOPICS if t in (getattr(rule, "topics", None) or [])]


def rule_systems(rule: NotifyRule) -> list[dict]:
    """The rule's systems as stored ([{"vendor"} | {"product"}]) – empty: every system."""
    return systems_svc.entries(getattr(rule, "systems", None))


def rule_keywords(rule: NotifyRule) -> list[str]:
    return [str(x) for x in getattr(rule, "keywords", None) or [] if str(x).strip()]


def rule_exclude(rule: NotifyRule) -> list[str]:
    return [str(x) for x in getattr(rule, "exclude", None) or [] if str(x).strip()]


def older_exploited(rule: NotifyRule) -> bool:
    """"Ältere Meldungen melden, sobald sie aktiv ausgenutzt werden" – on unless switched off."""
    return getattr(rule, "older_exploited", True) is not False


def rule_hits(i: NewsItem, rule: NotifyRule, want: list[str] | None = None) -> list[str]:
    """What a story matched `rule` by: the names of its systems (systems.hits – `want`: systems.wanted of the rule's,
    when known already) and the rule's words in its title or teaser – [] when the rule chose neither."""
    return concerns.story_hits(i, rule_systems(rule), rule_keywords(rule), want)


def _teams_clause(teams) -> ColumnElement:  # noqa: ANN001
    """Limited to teams: a stored rule's teams (a select of notify_rule_teams – none: every product) or a list (the dry
    run's form – empty: every product)."""
    if isinstance(teams, (list, tuple)):
        return _of_teams(list(teams)) if teams else true()
    return or_(~exists(teams), _of_teams(teams))


def vendor_filter(rule: NotifyRule, teams) -> list | None:  # noqa: ANN001
    """The Vendor News events a rule lets through – None: none of its kinds is a Vendor News one."""
    want = _vendor_kinds(rule_kinds(rule))
    if not want:
        return None
    where = [VendorEvent.kind.in_(want), VendorEvent.baseline.is_(False)]
    if rule.severities:
        where.append(or_(VendorEvent.kind.not_in(SEVERITY_KINDS), VendorEvent.severity.in_(list(rule.severities))))
    where.append(_teams_clause(teams))
    # a confirmed finding (app/finding_confirm.py) is handled: its events are not sent – also not once it is undone
    where.append(~finding_confirm.held())
    # the rule's systems: the event's product (a vendor: each of its catalogue products); its words and exclusions are
    # for news only
    if (c := concerns.vendor_clause(rule_systems(rule))) is not None:
        where.append(c)
    return where


def _of_systems(keys: list[str]) -> ColumnElement:
    """SQL: the Vendor News event's product is one of these – none (the catalogue knows none of them): no event."""
    return VendorEvent.product.in_(keys) if keys else false()


def health_filter(rule: NotifyRule) -> list | None:
    """The source health changes a rule lets through (its severities and sources do not apply) – None: not chosen."""
    if "source_health" not in rule_kinds(rule):
        return None
    return [SourceHealthEvent.notify.is_(True)]


def arrived_after(*bounds: tuple[datetime, int | None], exploited: bool = False) -> list:
    """SQL: the story arrived after each of these bounds – (the time, the arrival number then): the rule switched on, the
    channel added. By the number where it is known (news.last_seq when it happened): a fetch under way at that moment
    set its stories' fetched_at when it began, they become visible when it commits – after the bound, but with an
    earlier time, so a time cursor never sent them. The time for a bound from before the numbers were kept (and a story
    without one). `exploited`: not the story, but that a catalogue listed it as exploited (exploited_seq / _at)."""
    out = []
    if exploited:
        return [NewsItem.exploited_at > at if seq is None else NewsItem.exploited_seq > int(seq) for at, seq in bounds]
    for at, seq in bounds:
        if seq is None:
            out.append(NewsItem.fetched_at > at)
        else:
            out.append(or_(NewsItem.seq > int(seq), and_(NewsItem.seq.is_(None), NewsItem.fetched_at > at)))
    return out


async def pending(
    db: AsyncSession, rule: NotifyRule, channel_id: uuid.UUID, since: datetime, added: tuple[datetime, int | None] | None = None
) -> list[tuple[NewsItem, NewsSource]]:
    """The stories `rule` brings to a channel: arrived after the rule was switched on and the channel added to it
    (arrived_after – `since` alone: after that time), matching, not sent to that channel yet."""
    bounds = [(rule.active_since, rule.active_seq), added] if added is not None else [(since, None)]
    where = [*arrived_after(*bounds), *news_filter(rule), *_earlier_news(rule)]
    sent = exists().where(and_(NotifyDelivery.channel_id == channel_id, NotifyDelivery.item_id == NewsItem.id))
    stmt = select(NewsItem, NewsSource).join(NewsSource, NewsSource.id == NewsItem.source_id).where(*where, ~sent).order_by(NewsItem.published_at.desc()).limit(PENDING_MAX)
    return [(i, s) for i, s in (await db.execute(stmt)).all()]


async def pending_exploited(db: AsyncSession, rule: NotifyRule, channel_id: uuid.UUID, added: tuple[datetime, int | None]) -> list[tuple[NewsItem, NewsSource]]:
    """The older stories `rule` brings to a channel because a catalogue lists them as exploited now (NewsItem.exploited_seq
    – a fresh entry of the KEV or the EUVD, news._newly_exploited): backlog, from before the rule, or sent before it was
    exploited. Listed after the rule was switched on and the channel added; everything else of the rule applies; never a
    story that went out as exploited to this channel already (NotifyDelivery.exploited). [] when the rule does not want
    them."""
    if not older_exploited(rule):
        return []
    where = [NewsItem.exploited_seq.is_not(None), *arrived_after((rule.active_since, rule.active_seq), added, exploited=True)]
    where += [*news_filter(rule, older=True), *_earlier_news(rule, exploited=True)]
    told = exists().where(NotifyDelivery.channel_id == channel_id, NotifyDelivery.item_id == NewsItem.id, NotifyDelivery.exploited.is_(True))
    stmt = select(NewsItem, NewsSource).join(NewsSource, NewsSource.id == NewsItem.source_id).where(*where, ~told).order_by(NewsItem.exploited_seq.desc()).limit(PENDING_MAX)
    return [(i, s) for i, s in (await db.execute(stmt)).all()]


# ---------------------------------------------------------------- widening a rule: from then on


EARLIER_MAX = 10  # filters kept per rule; more: the two oldest become one (stricter, never wider)


def rule_filter(rule: NotifyRule, teams: list | None = None) -> dict:
    """What a rule lets through, normalised: severities / sources / topics / teams None = all (a rule's empty list).
    `teams`: the rule's team filter (notify_rule_teams – not on the rule row). "Betrifft": systems (as texts:
    systems.text_of) and words (folded) – both None: every story; exclude: the words that keep a story away (None:
    none)."""
    return {
        "severities": sorted(rule.severities or []) or None,
        "sources": sorted(str(x) for x in rule.sources or []) or None,
        "topics": sorted(rule_topics(rule)) or None,
        "kinds": sorted(rule_kinds(rule)),
        "teams": sorted(str(x) for x in teams or []) or None,
        "systems": sorted({systems_svc.text_of(e) for e in rule_systems(rule)}) or None,
        "keywords": words_svc.folded(rule_keywords(rule)) or None,
        "exclude": words_svc.folded(rule_exclude(rule)) or None,
        **({} if older_exploited(rule) else {"older_exploited": False}),  # missing: on
    }


def _concern(x: dict) -> tuple[set[str], set[str]] | None:
    """A filter's "Betrifft" of news (systems, words) – None: no restriction (neither chosen; a filter of before 0.1.53).
    Two earlier filters merged keep it of their own ("concern", _both_concern): their `systems` are the Vendor News
    events' then (None: every product), which a news "Betrifft" of words only (no systems) must not narrow."""
    if "concern" in x:
        c = x["concern"]
        return None if c is None else (set(c[0] or []), set(c[1] or []))
    s, k = x.get("systems"), x.get("keywords")
    return None if s is None and k is None else (set(s or []), set(k or []))


def widens(old: dict, new: dict) -> bool:
    """`new` lets through something `old` did not: another severity, source, topic, kind, team, system or word (or "all"
    instead of a choice), or an exclusion less. A filter of before topics (0.1.47) or systems (0.1.53) existed has
    none (missing: all)."""

    def more(a: list | None, b: list | None) -> bool:
        return a is not None and (b is None or bool(set(b) - set(a)))

    was, now = _concern(old), _concern(new)
    return (
        more(old["severities"], new["severities"])
        or more(old["sources"], new["sources"])
        or more(old.get("topics"), new.get("topics"))
        or bool(set(new["kinds"]) - set(old["kinds"]))
        or more(old.get("teams"), new.get("teams"))
        # "Betrifft" is systems OR words: another system or word, or no restriction any more
        or (was is not None and (now is None or bool(now[0] - was[0]) or bool(now[1] - was[1])))
        or bool(set(old.get("exclude") or []) - set(new.get("exclude") or []))
        or (old.get("older_exploited") is False and new.get("older_exploited") is not False)
    )


def _both_concern(a: dict, b: dict) -> list | None:
    """The news "Betrifft" both filters let through, at most (stricter, never wider): [systems, words] of both – None:
    neither restricts."""
    x, y = _concern(a), _concern(b)
    if x is None and y is None:
        return None
    if x is None or y is None:
        s, k = x or y
        return [sorted(s), sorted(k)]
    return [sorted(x[0] & y[0]), sorted(x[1] & y[1])]


def _both(a: list | None, b: list | None) -> list | None:
    return b if a is None else a if b is None else sorted(set(a) & set(b))


def _at(x: dict) -> datetime:
    return datetime.fromisoformat(x["at"])


def widened(rule: NotifyRule, before: dict, seq: int, at: datetime) -> None:
    """The rule's filter was widened when the last story was number `seq` (at `at`): whatever arrived up to then is sent
    only when it matched `before` as well – no flood of older stories that match only now. Filters from before the rule
    was (last) switched on are dropped: nothing older than that is sent anyway."""
    keep = [x for x in rule.earlier or [] if _at(x) > rule.active_since]
    keep.append({**before, "seq": int(seq), "at": at.isoformat()})
    while len(keep) > EARLIER_MAX:
        a, b = keep[0], keep[1]
        concern = _both_concern(a, b)
        merged = {
            "severities": _both(a["severities"], b["severities"]),
            "sources": _both(a["sources"], b["sources"]),
            "topics": _both(a.get("topics"), b.get("topics")),
            "kinds": sorted(set(a["kinds"]) & set(b["kinds"])),
            "teams": _both(a.get("teams"), b.get("teams")),
            # news: systems OR words of both (concern); Vendor News: the products of both (None – every product – only
            # when neither was limited: a filter of words alone never limited the events)
            "concern": concern,
            "systems": _both(a.get("systems"), b.get("systems")),
            "keywords": concern[1] if concern is not None else None,
            # what either kept away stays away
            "exclude": sorted(set(a.get("exclude") or []) | set(b.get("exclude") or [])) or None,
            **({"older_exploited": False} if False in (a.get("older_exploited"), b.get("older_exploited")) else {}),
        }
        keep[:2] = [{**merged, "seq": max(a["seq"], b["seq"]), "at": max(_at(a), _at(b)).isoformat()}]
    rule.earlier = keep


_TS = TIMESTAMP(timezone=True)


def _then(dim: str, at: datetime, now: ColumnElement) -> ColumnElement:
    """SQL: a story's value of a dimension kept as a list of changes (news_items.changes "sev": the rating, "text": the
    search text – news.noted) as it was at `at`: the value before the first change after it, else today's."""
    c = func.jsonb_array_elements(NewsItem.changes.op("->", return_type=JSONB)(literal(dim, Text))).table_valued(column("value", JSONB)).alias()
    when = cast(c.c.value.op("->>", return_type=Text)(literal(0, Integer)), _TS)
    first = select(c.c.value.op("->>", return_type=Text)(literal(1, Integer))).select_from(c).where(when > at).order_by(when).limit(1).scalar_subquery()
    return func.coalesce(first, now)


def _had(entries: ColumnElement, quiet_: ColumnElement, dim: str, want: list[str], at: datetime) -> ColumnElement:
    """SQL: the story had one of `want` (topics, system entries) loudly at `at` – gained before it (news_items.changes
    `dim`: when, per entry) or with the story itself (no time)."""
    e = func.jsonb_array_elements_text(entries).table_valued(column("value", Text)).alias()
    when = NewsItem.changes.op("->", return_type=JSONB)(literal(dim, Text)).op("->>", return_type=Text)(e.c.value)
    return select(1).select_from(e).where(e.c.value.in_(sorted(set(want))), ~quiet_.op("?", return_type=Boolean)(e.c.value), or_(when.is_(None), cast(when, _TS) <= at)).exists()


def _selected_then(ids: list[uuid.UUID], at: datetime) -> ColumnElement:
    """SQL: one of these sources carried the story at `at` – its own source, or a fresh carry noted before then (a carry
    of before 0.1.53 has no time: before)."""
    carry = select(NewsItemSource.item_id).where(
        NewsItemSource.source_id.in_(ids), NewsItemSource.fresh.is_(True), or_(NewsItemSource.carried_at.is_(None), NewsItemSource.carried_at <= at)
    )
    return or_(NewsItem.source_id.in_(ids), NewsItem.id.in_(carry))


def _earlier_news(rule: NotifyRule, *, exploited: bool = False) -> list:
    """Per widening: a story up to its number counts only when, in each dimension the filter before restricted
    (severities, sources, topics, "Betrifft", exclusions), it matched that filter as well – or that very dimension
    changed after the widening so that only then did the story match the filter the widening brought (news.noted):
    rated higher into a severity the widening added, carried fresh by a source it added, a topic or system gained
    loudly, a title or teaser that names a word now. Then the rule judges the change, as it would any change from then
    on. A change of another dimension (a fresh carry, its details, when the widening added a severity) sends nothing:
    the story matched the wider filter at the widening already, and the widening's point is to not send those. The
    filter a widening brought is the one before the next widening (the rule as it is now for the last); a dimension it
    did not restrict ("all"): the filter before decides alone.
    `exploited` (pending_exploited): what counts is when the story became exploited, not when it arrived."""
    came = NewsItem.exploited_seq if exploited else NewsItem.seq
    earlier = list(rule.earlier or [])
    if not earlier:
        return []
    afters = [*earlier[1:], rule_filter(rule)]
    out = []
    for x, after in zip(earlier, afters, strict=True):
        if "news" not in x["kinds"] or (exploited and x.get("older_exploited") is False):
            out.append(came > int(x["seq"]))
            continue
        if dims := _changed_into(x, after):
            out.append(or_(came > int(x["seq"]), and_(*dims)))
    return out


def _changed_into(x: dict, after: dict) -> list:
    """SQL per dimension `x` (a filter before a widening, at x["at"]) restricted: the story matches `x` there, or did not
    match `after` (the filter the widening brought) there at the widening – it changed into it since."""
    at = _at(x)
    dims = []
    if x["severities"] is not None:
        was = NewsItem.severity.in_(list(x["severities"]))
        dims.append(or_(was, _then("sev", at, NewsItem.severity).not_in(list(after["severities"]))) if after["severities"] else was)
    if x["sources"] is not None:
        ids = news_svc._ids(x["sources"])
        was = news_svc.carried(ids, fresh=True) if ids else false()
        now_ids = news_svc._ids(after["sources"]) if after["sources"] else []
        dims.append(or_(was, ~_selected_then(now_ids, at)) if now_ids else was)
    if x.get("topics") is not None:
        want = [t for t in x["topics"] if t in news_svc.TOPICS]
        was = news_svc.loud_topic(want) if want else false()
        now_topics = [t for t in after.get("topics") or [] if t in news_svc.TOPICS]
        dims.append(or_(was, ~_had(NewsItem.topics, NewsItem.quiet_topics, "topics", now_topics, at)) if now_topics else was)
    if (c := _concern(x)) is not None:
        was = _concerns(systems_svc.of_text(sorted(c[0])), sorted(c[1]))
        then = []
        if (n := _concern(after)) is not None:
            if n[0]:
                then.append(_had(NewsItem.systems, NewsItem.quiet_systems, "systems", systems_svc.wanted(systems_svc.of_text(sorted(n[0]))) or [""], at))
            if rx := words_svc.pattern(sorted(n[1]), older=True):
                then.append(_then("text", at, NewsItem.search).op("~", return_type=Boolean)(rx))
        dims.append(or_(was, ~or_(*then)) if then else was)
    if (ex := words_svc.none_of(x.get("exclude") or [])) is not None:
        # what the filter after keeps away was in the text then (it changed since): judged by the text of now
        rx = words_svc.pattern(after.get("exclude") or [], older=True)
        dims.append(or_(ex, _then("text", at, NewsItem.search).op("~", return_type=Boolean)(rx)) if rx else ex)
    return dims


def _vendor_kinds(kinds: list[str]) -> list[str]:
    return (["vuln"] if "vendor_vuln" in kinds else []) + (["version", "eol"] if "vendor_version" in kinds else []) + (["change"] if "vendor_change" in kinds else [])


SEVERITY_KINDS = ("vuln", "change")  # the event kinds a rule's severities filter (versions and EOL have their own)


def _of_teams(team_ids) -> ColumnElement:  # noqa: ANN001
    """SQL: the event's product belongs to one of these teams (a select of team ids, or a list) – and did so when the
    event was created (a product added to a team brings its events from then on, not its older ones)."""
    return exists().where(
        TeamProduct.team_id.in_(team_ids),
        VendorFollow.id == TeamProduct.follow_id,
        VendorFollow.product == VendorEvent.product,
        TeamProduct.added_at <= VendorEvent.created_at,
    )


def _earlier_vendor(rule: NotifyRule) -> list:
    """Per widening: a Vendor News event created up to then counts only when it matched the filter before as well."""
    out = []
    for x in rule.earlier or []:
        match = [VendorEvent.kind.in_(_vendor_kinds(x["kinds"]))]
        if x["severities"] is not None:
            match.append(or_(VendorEvent.kind.not_in(SEVERITY_KINDS), VendorEvent.severity.in_(list(x["severities"]))))
        if x.get("teams") is not None:
            match.append(_of_teams([uuid.UUID(t) for t in x["teams"]]))
        if x.get("systems") is not None:  # only words chosen (systems None): Vendor News events are not limited by them
            match.append(_of_systems(systems_svc.product_keys(systems_svc.of_text(x["systems"]))))
        out.append(or_(VendorEvent.created_at > _at(x), and_(*match)))
    return out


NEWS_KINDS = ("news",)
# vendor_change (0.1.32): an advisory of a followed product was revised (app/advisory_changes.py) – only rules that
# choose it; existing rules do not get it
VENDOR_KINDS = ("vendor_vuln", "vendor_version", "vendor_change")
HEALTH_KINDS = ("source_health",)  # a source became disturbed or dead, or is back (app/source_health.py)


def rule_kinds(rule: NotifyRule) -> list[str]:
    return [k for k in (rule.kinds or ["news"]) if k in (*NEWS_KINDS, *VENDOR_KINDS, *HEALTH_KINDS)]


async def vendor_pending(db: AsyncSession, rule: NotifyRule, channel_id: uuid.UUID, since: datetime) -> list[VendorEvent]:
    """Vendor News events a rule brings to a channel: of its kinds (a vulnerability of a followed product – of the rule's
    severities –, a newer version or EOL, a revised advisory – of the rule's severities too), created after `since`, not the baseline of a new product, not sent there yet."""
    # limited to teams: only the products of those teams (notify_rule_teams; none: every product)
    match = vendor_filter(rule, select(NotifyRuleTeam.team_id).where(NotifyRuleTeam.rule_id == rule.id))
    if match is None:
        return []
    where = [*match, VendorEvent.created_at > since, *_earlier_vendor(rule)]
    sent = exists().where(and_(VendorDelivery.channel_id == channel_id, VendorDelivery.event_id == VendorEvent.id))
    stmt = select(VendorEvent).where(*where, ~sent).order_by(VendorEvent.created_at.desc()).limit(PENDING_MAX)
    return list(await db.scalars(stmt))


def _earlier_health(rule: NotifyRule) -> list:
    """Per widening: a state change from before it counts only when the rule sent state changes then as well."""
    return [SourceHealthEvent.created_at > _at(x) for x in rule.earlier or [] if "source_health" not in x["kinds"]]


async def health_pending(db: AsyncSession, rule: NotifyRule, channel_id: uuid.UUID, since: datetime) -> list[SourceHealthEvent]:
    """State changes of the sources worth a message (into disturbed / dead, or back), after `since`, not sent there yet.
    The rule's severities and sources do not apply – a source's health is no story."""
    match = health_filter(rule)
    if match is None:
        return []
    sent = exists().where(and_(SourceHealthDelivery.channel_id == channel_id, SourceHealthDelivery.event_id == SourceHealthEvent.id))
    where = [*match, SourceHealthEvent.created_at > since, *_earlier_health(rule), ~sent]
    return list(await db.scalars(select(SourceHealthEvent).where(*where).order_by(SourceHealthEvent.created_at.desc()).limit(PENDING_MAX)))


HEALTH_LABELS = {
    "de": {
        "source": "Quellen-Gesundheit",
        "dead": "Quelle tot: {name}",
        "disturbed": "Quelle gestört: {name}",
        "back": "Quelle wieder in Ordnung: {name}",
        "vendor": "Vendor News",
        "news": "News",
        "reasons": {
            "blocked": "lehnt automatische Abrufe ab (HTTP 401/403/410)",
            "not_found": "Adresse nicht mehr vorhanden (HTTP 404)",
            "no_success": "seit 14 Tagen kein erfolgreicher Abruf",
            "stale": "seit 60 Tagen keine neuen Meldungen",
            "failing": "mehrere Fehlschläge in Folge",
            "error": "der letzte Abruf ist fehlgeschlagen",
            "parse": "Antwort in den letzten 24 Stunden nicht lesbar",
        },
        "was": "vorher: {state}",
        "states": {"healthy": "gesund", "slow": "langsam", "disturbed": "gestört", "dead": "tot", "off": "aus", "never": "noch nicht abgerufen"},
        "hint": "Details unter Einstellungen › Integrationen › Gesundheit.",
    },
    "en": {
        "source": "Source health",
        "dead": "Source dead: {name}",
        "disturbed": "Source disturbed: {name}",
        "back": "Source back to normal: {name}",
        "vendor": "Vendor News",
        "news": "News",
        "reasons": {
            "blocked": "refuses automatic fetches (HTTP 401/403/410)",
            "not_found": "address no longer exists (HTTP 404)",
            "no_success": "no successful fetch for 14 days",
            "stale": "no new stories for 60 days",
            "failing": "several failures in a row",
            "error": "the last fetch failed",
            "parse": "answer not readable within the last 24 hours",
        },
        "was": "before: {state}",
        "states": {"healthy": "healthy", "slow": "slow", "disturbed": "disturbed", "dead": "dead", "off": "off", "never": "not fetched yet"},
        "hint": "Details under Settings › Integrations › Health.",
    },
}
HEALTH_SEVERITY = {"dead": "high", "disturbed": "medium"}


def health_story(ev: SourceHealthEvent, lang: str) -> Story:
    """A source's state change as a story for the channels' formats; the link opens it on the health page."""
    lb = HEALTH_LABELS.get(lang, HEALTH_LABELS["de"])
    name = f"{ev.name or ev.key} ({lb['vendor' if ev.kind == 'vendor' else 'news']})"
    title = lb[ev.state if ev.state in ("dead", "disturbed") else "back"].format(name=name)
    why = [lb["reasons"].get(r, r) for r in ev.reasons or [] if r in lb["reasons"]]
    summary = " · ".join([*why, lb["was"].format(state=lb["states"].get(ev.prev or "", ev.prev or "?"))]) + "\n" + lb["hint"]
    link = f"{get_config().base_url}/settings/integrations?{urlencode({'view': 'health', 'source': f'{ev.kind}:{ev.key}'})}"
    return Story(str(ev.id), title[:300], summary[:600], link, HEALTH_SEVERITY.get(ev.state, "info"), lb["source"], ev.created_at, [], "source.health", link, source_kind="health")


VENDOR_LABELS = {
    "de": {
        "source": "Vendor News",
        "affected": "betroffen",
        "possible": "möglicherweise betroffen – Version nicht eindeutig",
        "unversioned": "betrifft das Produkt (ohne Versionsangabe)",
        "service": "betrifft den Cloud-Dienst – behebt der Hersteller",
        "status": "Status",
        "fix": "Fix",
        "pre": "Vorabversion – noch kein stabiler Fix",
        "exploited": "aktiv ausgenutzt",
        "now_exploited": "Jetzt aktiv ausgenutzt",
        "rated_higher": "Jetzt höher eingestuft: {to} (vorher {was})",
        # a confirmed finding that changed (app/finding_confirm.py): its confirmation ended by itself
        "confirm_lapsed": "Bestätigung aufgehoben: {why}",
        "lapse": {"exploited": "jetzt ausgenutzt", "severity": "höher eingestuft", "cves": "neue CVEs", "verdict": "Version jetzt betroffen", "withdrawn": "Advisory zurückgezogen", "regrouped": "neu zugeordnet"},
        "version": "{product} {version}: neue Version {latest} verfügbar",
        "version_text": "Release-Linie {line} – aktuellste Version {latest}.",
        "eol_soon": "{product} {version}: Ende des Supports am {date}",
        "eol_past": "{product} {version}: Support beendet seit {date}",
        "eol_days": "{product} {version}: Support endet in {days} Tagen ({date})",
        "eol_text": "Release-Linie {line}. Auf eine unterstützte Version aktualisieren.",
        "watch_source": "Beobachtete CVE",
        "watch_kev": "{cve}: jetzt in CISA KEV (aktiv ausgenutzt)",
        "watch_kev_text": "In den KEV-Katalog aufgenommen am {added}{due}.",
        "watch_kev_due": ", Frist für US-Bundesbehörden {due}",
        "watch_fix": "{cve}: Fix-Version verfügbar",
        "watch_fix_text": "Neu genannte Fix-Versionen: {fixed}",
        "watch_more": " und {n} weitere",
        "watch_epss": "{cve}: EPSS gestiegen auf {score}",
        "watch_epss_high": "Perzentil {pct} – unter den 10 % der CVEs, die am wahrscheinlichsten ausgenutzt werden.",
        "watch_epss_jump": "Vorher {before}.",
        "watch_withdrawn": "{cve}: Advisory zurückgezogen",
        "watch_withdrawn_text": "{ident} ({source}) wurde von der Quelle zurückgezogen.",
        "watch_exploit": "{cve}: Exploit veröffentlicht",
        "watch_exploit_text": "Öffentlich verfügbar: {where}.",
        "watch_hint": "Du beobachtest diese CVE in Cobe News.",
    },
    "en": {
        "source": "Vendor News",
        "affected": "affected",
        "possible": "possibly affected – version not decidable",
        "unversioned": "concerns the product (no version given)",
        "service": "concerns the cloud service – fixed by the vendor",
        "status": "Status",
        "fix": "Fix",
        "pre": "pre-release – no stable fix yet",
        "exploited": "actively exploited",
        "now_exploited": "Now actively exploited",
        "rated_higher": "Now rated higher: {to} (was {was})",
        "confirm_lapsed": "Confirmation lifted: {why}",
        "lapse": {"exploited": "now exploited", "severity": "rated higher", "cves": "new CVEs", "verdict": "version now affected", "withdrawn": "advisory withdrawn", "regrouped": "regrouped"},
        "version": "{product} {version}: new version {latest} available",
        "version_text": "Release line {line} – latest version {latest}.",
        "eol_soon": "{product} {version}: end of support on {date}",
        "eol_past": "{product} {version}: support ended on {date}",
        "eol_days": "{product} {version}: support ends in {days} days ({date})",
        "eol_text": "Release line {line}. Update to a supported version.",
        "watch_source": "Watched CVE",
        "watch_kev": "{cve}: now in CISA KEV (actively exploited)",
        "watch_kev_text": "Added to the KEV catalogue on {added}{due}.",
        "watch_kev_due": ", due date for US federal agencies {due}",
        "watch_fix": "{cve}: fixed version available",
        "watch_fix_text": "Newly named fixed versions: {fixed}",
        "watch_more": " and {n} more",
        "watch_epss": "{cve}: EPSS rose to {score}",
        "watch_epss_high": "Percentile {pct} – among the 10 % of CVEs most likely to be exploited.",
        "watch_epss_jump": "Before: {before}.",
        "watch_withdrawn": "{cve}: advisory withdrawn",
        "watch_withdrawn_text": "{ident} ({source}) was withdrawn by its source.",
        "watch_exploit": "{cve}: exploit published",
        "watch_exploit_text": "Publicly available: {where}.",
        "watch_hint": "You watch this CVE in Cobe News.",
    },
}


def label_now(key: str, stored: str = "") -> str:
    """The product's name as the catalogue has it today: an event keeps the label of its day (data.product), but a
    product may have been renamed, split (nginx / NGINX Plus) or merged into another key since (catalogue `replaces`,
    migration 0025 moved the events' key, not their data) – a custom product, unknown to the catalogue, keeps its own."""
    from app import vendor_catalog as catalog

    p = catalog.product(catalog.REPLACED.get(key, key))
    return str((p or {}).get("label") or stored or key)


def vendor_path(ev: VendorEvent) -> str:
    """The event in this app – the path every way that sends it links to (a rule's mail, card, chat message and webhook;
    a person's mail, Teams card, push and desktop notification; the weekly summary): the product's drawer in Vendor
    News at what the event is about – a vulnerability at its finding (also "now exploited" and "now rated higher"), a
    new version or an end of support at the versions, a revised advisory at the changes; a watched CVE in the list of
    watched CVEs. The page opens there on a fresh load as well (pages/vendor.tsx reads ?view= and ?finding=)."""
    if ev.kind == "watch":
        return "/watch?" + urlencode({"cve": str((ev.data or {}).get("cve") or "")})
    q = {"product": ev.product}
    if ev.kind == "vuln" and (finding := reader.finding_of(ev.key, ev.scope)):
        q["finding"] = finding
    elif ev.kind in ("version", "eol"):
        q["view"] = "versions"
    elif ev.kind == "change":
        q["view"] = "changes"
    return "/vendor?" + urlencode(q)


def vendor_story(ev: VendorEvent, lang: str) -> Story:
    """A Vendor News event as a story for the channels' formats (title, summary, link to the event: vendor_path)."""
    lb = VENDOR_LABELS.get(lang, VENDOR_LABELS["de"])
    d = ev.data or {}
    product = label_now(ev.product, str(d.get("product") or ""))
    version = str(d.get("version") or "")
    where = f"{product} {version}".strip() + (f" ({d['label']})" if d.get("label") else "")
    link = get_config().base_url + vendor_path(ev)
    if ev.kind == "vuln":
        parts = [f"{lb['status']}: {lb.get(str(d.get('status')), str(d.get('status')))}"]
        if d.get("fixed"):
            # a record that names only a pre-release as the fix ("5.0.0-beta3"): said so, never as the version to go to
            pre = release_sources.is_prerelease(str(d["fixed"]))
            parts.append(f"{lb['fix']}: {d['fixed']}" + (f" ({lb['pre']})" if pre else ""))
        if d.get("cvss") is not None:
            parts.append(f"CVSS {float(d['cvss']):.1f}")
        if d.get("exploited"):
            parts.append(lb["exploited"])
        if d.get("now_exploited") and (d.get("kev") or {}).get("ransomware"):
            parts.append("Ransomware")
        if why := d.get("confirm_lapsed"):
            parts.insert(0, lb["confirm_lapsed"].format(why=lb["lapse"].get(str(why), str(why))))
        summary = " · ".join(parts) + (f"\n{d['summary']}" if d.get("summary") else "")
        # the readable title (the vendor's, a short description – not NVD's marketing sentence); events from before
        # 0.1.14 have none stored: made the same way from what they have
        head = str(d.get("headline") or "") or titles.headline("nvd" if "nvd.nist.gov" in str(d.get("url") or "") else "vendor", str(d.get("title") or ""), str(d.get("summary") or ""), None, product)
        title = f"{where}: {d.get('ident') or ''} – {head}".strip(" –")
        if d.get("now_exploited"):
            title = f"{lb['now_exploited']}: {title}"
        elif isinstance(rated := d.get("rated_higher"), dict):
            # "now rated higher" (vendor._evaluate_product): first NVD's "awaiting analysis", now 9.8
            sev = LABELS.get(lang, LABELS["de"])["sev"]
            to, was = str(rated.get("to") or ev.severity), str(rated.get("from") or "")
            title = f"{lb['rated_higher'].format(to=sev.get(to, to), was=sev.get(was, was))}: {title}"
        tlp = "GREEN" if d.get("tlp") == "GREEN" else ""
        if tlp:
            title = TLP_PREFIX + title  # also in a subject, a compact list and a desktop notification
        product_line = f"{product} {version}".strip() + (f" → {d['fixed']}" if d.get("fixed") and version and not release_sources.is_prerelease(str(d["fixed"])) else "")
        return Story(
            str(ev.id), title[:300], summary[:600], str(d.get("url") or link), ev.severity, lb["source"], ev.created_at, list(d.get("cves") or []), "vendor.vuln", link,
            product=product_line, topics=["exploited"] if d.get("exploited") else [], source_kind="vendor_news", tlp=tlp,
            ours=[product],  # a Vendor News finding is one of a followed product
        )
    if ev.kind == "change":
        return change_story(ev, lang, where=product, link=link)
    if ev.kind == "watch":
        return watch_story(ev, lang)
    if ev.kind == "version":
        title = lb["version"].format(product=product, version=version, latest=d.get("latest", ""))
        text_ = lb["version_text"].format(line=d.get("line", ""), latest=d.get("latest", ""))
        product_line = f"{product} {version} → {d['latest']}".strip() if d.get("latest") else f"{product} {version}".strip()
        return Story(str(ev.id), title, text_, link, ev.severity, lb["source"], ev.created_at, [], "vendor.version", link, product=product_line, source_kind="vendor_news")
    if d.get("stage") in ("90", "30"):
        title = lb["eol_days"].format(product=product, version=version, days=d.get("days", d["stage"]), date=d.get("eol_from") or "?")
    else:
        title = lb["eol_past" if d.get("eol_state") == "past" else "eol_soon"].format(product=product, version=version, date=d.get("eol_from") or "?")
    eol_text = lb["eol_text"].format(line=d.get("line", ""))
    return Story(str(ev.id), title, eol_text, link, ev.severity, lb["source"], ev.created_at, [], "vendor.eol", link, product=f"{product} {version}".strip(), source_kind="vendor_news")


def _pct(x, lang: str) -> str:  # noqa: ANN001
    try:
        v = float(x) * 100
    except (TypeError, ValueError):
        return "–"
    s = f"{v:.1f} %"
    return s.replace(".", ",") if lang == "de" else s


def watch_story(ev: VendorEvent, lang: str) -> Story:
    """A watched CVE's event (app/cve_watch.py): a fix, KEV, EPSS, an advisory withdrawn. Plain text – every channel
    escapes it as it does a story's. The link opens the person's list of watched CVEs at it."""
    lb = VENDOR_LABELS.get(lang, VENDOR_LABELS["de"])
    d = ev.data or {}
    cve = str(d.get("cve") or "")
    link = f"{get_config().base_url}/watch?{urlencode({'cve': cve})}"
    what = d.get("what")
    if what == "kev":
        k = d.get("kev") or {}
        title = lb["watch_kev"].format(cve=cve)
        text = lb["watch_kev_text"].format(added=k.get("added") or "?", due=lb["watch_kev_due"].format(due=k["due"]) if k.get("due") else "")
        if k.get("ransomware"):
            text += " Ransomware."
    elif what == "fix":
        title = lb["watch_fix"].format(cve=cve)
        text = lb["watch_fix_text"].format(fixed="; ".join(str(x) for x in d.get("fixed") or [])) + (lb["watch_more"].format(n=d["more"]) if d.get("more") else "")
    elif what == "epss":
        title = lb["watch_epss"].format(cve=cve, score=_pct(d.get("score"), lang))
        parts = []
        if "high" in (d.get("reasons") or []):
            parts.append(lb["watch_epss_high"].format(pct=_pct(d.get("percentile"), lang)))
        if d.get("from") is not None:
            parts.append(lb["watch_epss_jump"].format(before=_pct(d.get("from"), lang)))
        text = " ".join(parts)
    elif what == "exploit":
        from app.exploits import SOURCES

        title = lb["watch_exploit"].format(cve=cve)
        names = [f"{SOURCES[x['source']].name} ({x.get('url') or ''})" if x.get("url") else SOURCES[x["source"]].name for x in d.get("exploits") or [] if isinstance(x, dict) and x.get("source") in SOURCES]
        text = lb["watch_exploit_text"].format(where="; ".join(names) or "?")
    else:
        title = lb["watch_withdrawn"].format(cve=cve)
        text = lb["watch_withdrawn_text"].format(ident=d.get("ident") or d.get("advisory") or "?", source=d.get("source") or "?")
    if d.get("title"):
        text += f"\n{d['title']}"
    text += f"\n{lb['watch_hint']}"
    return Story(
        str(ev.id), title[:300], text.strip()[:600], link, ev.severity, lb["watch_source"], ev.created_at, [cve] if cve else [], "vendor.watch", link,
        topics=["exploited"] if what == "kev" else [], source_kind="watch",
    )


def change_story(ev: VendorEvent, lang: str, *, where: str, link: str) -> Story:
    """A revised advisory (kind "change"): "Advisory geändert: PAN-OS – CVE-… (Revision 3)", the summary says what changed
    – the impact on the versions entered first ("PAN-OS 11.1.2: jetzt betroffen …"). Plain text: every channel escapes it
    as it does a story's."""
    lb = advisory_changes.TEXT.get(lang, advisory_changes.TEXT["de"])
    d = ev.data or {}
    lines = advisory_changes.describe(list(d.get("diff") or []), list(d.get("impact") or []), lang)
    rev = lb["revision"].format(n=d.get("revision") or "?")
    title = f"{lb['title']}: {where} – {d.get('ident') or ''} ({rev})".replace(" –  (", " (")
    summary = f"{rev}: " + "; ".join(lines) if lines else rev
    if d.get("title"):
        summary += f"\n{d['title']}"
    src_name = VENDOR_LABELS.get(lang, VENDOR_LABELS["de"])["source"]
    tlp = "GREEN" if d.get("tlp") == "GREEN" else ""
    if tlp:
        title = TLP_PREFIX + title
    return Story(str(ev.id), title[:300], summary[:600], str(d.get("url") or link), ev.severity, src_name, ev.created_at, list(d.get("cves") or []), "vendor.change", link, product=where, source_kind="vendor_news", tlp=tlp)


@dataclass
class Row:
    """One thing to send: a story of the feed or a Vendor News event, the rule that brought it, and its mark."""

    story: Story
    rule: NotifyRule
    mark: tuple[str, uuid.UUID]  # ("news", story id) | ("vendor", event id) | ("health", source health event id)
    again: bool = False  # an older story that became "actively exploited" (pending_exploited)
    listed: bool = False  # a catalogue lists it as exploited: told with this message, not once more after it

    @property
    def tag(self) -> str:
        return tag(self.mark[0], self.mark[1], self.again)


def tag(kind: str, item: uuid.UUID | str, again: bool = False) -> str:
    """"news:<id>" – what a message carries, as its key, its marks and the delivery log's refs name it. The same story as
    "actively exploited" is another message (`again`): a webhook's delivery id, a Threema recipient's mark and the log
    must not take it for the one sent before."""
    return f"{kind}:{item}" + (":exploited" if again else "")


async def channel_pending(db: AsyncSession, ch: NotifyChannel, lang_of=None) -> list[Row]:  # noqa: ANN001
    """Everything the switched-on rules of a channel bring, once – with the first rule (by name) that brought it."""
    links = (
        await db.execute(
            select(NotifyRule, NotifyRuleChannel.added_at, NotifyRuleChannel.added_seq)
            .join(NotifyRuleChannel, NotifyRuleChannel.rule_id == NotifyRule.id)
            .where(NotifyRuleChannel.channel_id == ch.id, NotifyRule.enabled.is_(True))
            .order_by(NotifyRule.name, NotifyRule.id)
        )
    ).all()
    if links:
        # "Unsere Produkte" (a rule's, or a filter before a widening): the products followed now – kept (vendor.gen,
        # FOLLOWED_TTL), not read per channel or per story
        await systems_svc.load_followed(db)
    out: dict[tuple[str, uuid.UUID], Row] = {}
    brought: dict[uuid.UUID, list[uuid.UUID]] = {}  # per news story: every rule that brought it ("eure Produkte")
    carried: list[tuple[NewsItem, NewsSource, NotifyRule]] = []  # stories a rule brought for a further source of its
    for rule, added, added_seq in links:
        since = max(rule.active_since, added)
        if "news" in rule_kinds(rule):
            want = systems_svc.wanted(rule_systems(rule))
            for i, s in await pending(db, rule, ch.id, since, (added, added_seq)):
                if ("news", i.id) not in out:
                    # what it matched by and its source: of the rule that brings it (the first by name)
                    out[("news", i.id)] = Row(_story(i, s, hits=rule_hits(i, rule, want)), rule, ("news", i.id), listed=i.exploited_seq is not None)
                    carried.append((i, s, rule))
                brought.setdefault(i.id, []).append(rule.id)
            for i, s in await pending_exploited(db, rule, ch.id, (added, added_seq)):
                if ("news", i.id) not in out:
                    out[("news", i.id)] = Row(_story(i, s, hits=rule_hits(i, rule, want)), rule, ("news", i.id), again=True)
                    carried.append((i, s, rule))
                brought.setdefault(i.id, []).append(rule.id)
        for ev in await vendor_pending(db, rule, ch.id, since):
            out.setdefault(("vendor", ev.id), Row(vendor_story(ev, rule.lang), rule, ("vendor", ev.id)))
        for hv in await health_pending(db, rule, ch.id, since):
            out.setdefault(("health", hv.id), Row(health_story(hv, rule.lang), rule, ("health", hv.id)))
    # a Vendor News finding is ours anyway (a rule limited to teams brings only its teams' products); a news story's
    # products count as far as the rules that brought it cover them – a team's rule calls only its products "eure"
    scopes = await rule_scopes(db, sorted({r for rs in brought.values() for r in rs}))
    scope = {str(i): scope_of(rs, scopes) for i, rs in brought.items()} if scopes else None
    await with_products(db, [r.story for r in out.values()], scope)
    for iid, label in (await source_labels(db, carried)).items():
        out[("news", iid)].story.source = label
    return list(out.values())


@dataclass
class Message:
    stories: list[Story]
    total: int
    lang: str
    label: str
    rules: list[str]
    items: list[tuple[str, uuid.UUID, uuid.UUID]]  # (kind, story or event, rule) – marked as sent once the message went out
    by: list[dict] = field(default_factory=list)  # the rules that brought it: [{"id", "name"}] (the delivery log)
    more: list[Story] = field(default_factory=list)  # counted in a summary, not listed in it (beyond LIST)
    again: frozenset[uuid.UUID] = frozenset()  # older stories it brings as "actively exploited" (Row.again)
    exploited: frozenset[uuid.UUID] = frozenset()  # every story it names as exploited (NotifyDelivery.exploited)
    # only this message (or some of its recipients) failed before, while the channel worked (_planned)
    proven: bool = False
    final: bool = False  # its last automatic attempt

    @property
    def refs(self) -> list[tuple[str, str]]:
        """(kind, id) of everything the message carries – the general link opens exactly these (overview_link)."""
        return [(kind, str(item)) for kind, item, _ in self.items]

    @property
    def marks(self) -> list[str]:
        """"kind:id" of everything the message carries, sorted (tag) – for what is remembered per story."""
        return sorted(tag(kind, item, item in self.again) for kind, item, _ in self.items)

    @property
    def key(self) -> str:
        """What the message carries – the same message sent again has the same key (webhook delivery id)."""
        return ",".join(self.marks)

    def log(self) -> dict:
        """What the delivery log keeps of it: the listed stories by reference and title, the rules, what a resend sends."""
        return {
            "ref": delivery_log.ref_of(self.key),
            "items": [{"kind": x.kind, "id": x.id, "title": x.title, "severity": x.severity, "topics": list(x.topics or []) if x.kind == "news" else []} for x in self.stories],
            "total": self.total,
            "rules": self.by,
            "refs": [f"{kind}:{item}:{rule}" + (":exploited" if item in self.again else "") for kind, item, rule in self.items],
            "lang": self.lang,
        }

    def without(self, done: set[str]) -> "Message | None":
        """The message without what the channel got meanwhile (`done`: tags) – None when nothing of it is left."""
        left = [x for x in self.items if tag(x[0], x[1], x[1] in self.again) not in done]
        if len(left) == len(self.items):
            return self
        ids = {str(x[1]) for x in left}
        stories = [x for x in [*self.stories, *self.more] if x.id in ids]
        return replace(self, items=left, stories=stories[:LIST], more=stories[LIST:], total=len(left)) if left else None


def _message(rows: list[Row], lang: str) -> Message:
    """One message of these rows: one story as itself, more as a summary (the LIST first by priority listed). What came
    because it is exploited now (`again`) is marked as that whatever its topics say: pending_exploited goes by that mark
    alone – without it the story would come again every round."""
    extra = {"again": frozenset(x.mark[1] for x in rows if x.again), "exploited": frozenset(x.mark[1] for x in rows if x.again or x.listed or "exploited" in (x.story.topics or []))}
    if len(rows) == 1:
        x = rows[0]
        return Message([x.story], 1, lang, x.rule.name, [x.rule.name], [(x.mark[0], x.mark[1], x.rule.id)], [{"id": str(x.rule.id), "name": x.rule.name}], **extra)
    names = sorted({x.rule.name for x in rows})
    label = ", ".join(names[:3]) + (" …" if len(names) > 3 else "")
    top = sorted(rows, key=lambda x: priority(x.story), reverse=True)
    by = sorted({str(x.rule.id): x.rule.name for x in rows}.items(), key=lambda kv: (kv[1], kv[0]))
    return Message([x.story for x in top[:LIST]], len(rows), lang, label, names, [(x.mark[0], x.mark[1], x.rule.id) for x in rows], [{"id": i, "name": n} for i, n in by], [x.story for x in top[LIST:]], **extra)


def _by_lang(rows: list[Row]) -> list[tuple[str, list[Row]]]:
    return [(lang, sorted((x for x in rows if x.rule.lang == lang), key=lambda x: x.story.published_at)) for lang in sorted({r.rule.lang for r in rows})]


def plan(rows: list[Row]) -> list[Message]:
    """Per language: up to BATCH stories one message each (oldest first), more in one summary (the LIST first by
    priority: our products, actively exploited, severity, newest)."""
    out: list[Message] = []
    for lang, group in _by_lang(rows):
        out += [_message([x], lang) for x in group] if len(group) <= BATCH else [_message([x for x in rows if x.rule.lang == lang], lang)]
    return out


def summary(stories: list[tuple[Story, str, uuid.UUID]], lang: str, rules: list[dict], again: frozenset[uuid.UUID] = frozenset()) -> Message:
    """One message of these stories (story, mark kind, rule id) – as plan() makes it: one story as itself, more as a
    summary (the LIST first by priority listed). A resend sends a delivery again this way."""
    names = sorted({r["name"] for r in rules if r.get("name")})
    label = ", ".join(names[:3]) + (" …" if len(names) > 3 else "") if names else "Cobe News"
    items = [(kind, uuid.UUID(st.id), rid) for st, kind, rid in stories]
    extra = {"again": again, "exploited": again | frozenset(uuid.UUID(st.id) for st, _, _ in stories if "exploited" in (st.topics or []))}
    if len(stories) == 1:
        return Message([stories[0][0]], 1, lang, label, names, items, rules, **extra)
    top = sorted((x[0] for x in stories), key=priority, reverse=True)
    return Message(top[:LIST], len(stories), lang, label, names, items, rules, top[LIST:], **extra)


# ---------------------------------------------------------------- messages only they themselves fail


@dataclass
class _Refused:
    """An earlier automatic attempt that failed without stopping the channel (DeliveryLog.scope)."""

    ref: str
    tags: list[str]
    scope: str  # message | maybe | recipients
    at: datetime


def _ref_tag(ref: str) -> str:
    """A log entry's "kind:id:rule[:exploited]" as a tag."""
    kind, item, *rest = str(ref).split(":")
    return tag(kind, item, len(rest) > 1 and rest[1] == "exploited")


async def _refused(db: AsyncSession, channel_id: uuid.UUID) -> tuple[list[_Refused], datetime | None]:
    """The channel's refused messages of the delivery log, newest first, and when a message last got through."""
    mine = (DeliveryLog.channel_id == channel_id, DeliveryLog.kind == "rule")
    q = select(DeliveryLog.ref, DeliveryLog.refs, DeliveryLog.scope, DeliveryLog.at).where(*mine, DeliveryLog.scope.is_not(None), DeliveryLog.manual.is_(False))
    rows = (await db.execute(q.order_by(DeliveryLog.at.desc()).limit(500))).all()
    if not rows:
        return [], None
    ok = await db.scalar(select(func.max(DeliveryLog.at)).where(*mine, DeliveryLog.ok.is_(True)))
    return [_Refused(ref, [_ref_tag(x) for x in refs or [] if str(x).count(":") > 1], scope, at) for ref, refs, scope, at in rows], ok


def _planned(rows: list[Row], past: list[_Refused], last_ok: datetime | None, *, retry: bool = True) -> tuple[list[Message], bool]:
    """plan(), with what was refused before kept apart (and whether some of it waits for its next attempt – `retry`: it is
    due, NotifyChannel.next_try_at):

    - a story that was in no refused message: as always. It shows whether the channel works,
    - refused while nothing showed that the channel works ("maybe" – a chat that does not exist answers 400 as well), and
      nothing got through since: the same message again, the one tried longest ago first (PROBES of them a round); from
      its second refusal on a summary is halved – the half without the story it is about goes through and is the proof,
    - something got through after that: all of those once more as always – refused now, it is the message,
    - refused although the channel works: that message alone, GIVE_UP attempts in all; a summary is halved, its halves go
      out as a message each – until the story it is about is alone. Given up only when something got through since its
      first attempt: a channel that began to refuse everything meanwhile loses nothing,
    - some recipients did not get it (Threema): exactly the same message again – the others have it already."""
    if not past:
        return plan(rows), False
    newest: dict[str, _Refused] = {}
    first: dict[str, datetime] = {}
    sure: set[str] = set()
    for e in past:
        for t in e.tags:
            newest.setdefault(t, e)
            first[t] = e.at
            if e.scope != "maybe":
                sure.add(t)
    tries = Counter(p.ref for p in past)
    since = {p.ref: p.at for p in past}  # newest first: what stays is the first attempt

    def works(ref: str, before: str = "") -> bool:
        """Something got through since the first attempt of this message (a new half: of the one it comes from)."""
        at = since.get(ref) or since.get(before)
        return at is None or (last_ok is not None and last_ok > at - SAME_ROUND)

    fresh: list[Row] = []
    cleared: list[Row] = []
    unclear: dict[str, tuple[_Refused, list[Row]]] = {}
    groups: dict[str, tuple[_Refused, list[Row]]] = {}
    for x in rows:
        e = newest.get(x.tag)
        if e is None:
            fresh.append(x)
        elif x.tag not in sure and last_ok is not None and last_ok > e.at:
            cleared.append(x)
        elif x.tag in sure or (last_ok is not None and last_ok > first[x.tag]):
            groups.setdefault(e.ref, (e, []))[1].append(x)
        else:
            unclear.setdefault(e.ref, (e, []))[1].append(x)
    out = plan(fresh)
    if not retry:
        return out, len(fresh) < len(rows)

    def halves(group: list[Row]) -> list[list[Row]]:
        group = sorted(group, key=lambda x: x.story.published_at)
        return [group[: len(group) // 2], group[len(group) // 2 :]] if len(group) > 1 else [group]

    for m in plan(cleared):
        out.append(replace(m, proven=True, final=m.total == 1 and tries[delivery_log.ref_of(m.key)] + 1 >= GIVE_UP["message"]))
    for e, group in groups.values():
        some = e.scope == "recipients"
        parts = [group] if some else halves(group)
        for m in [_message(xs, lang) for part in parts for lang, xs in _by_lang(part)]:
            sure_of_it = some or works(delivery_log.ref_of(m.key), e.ref)
            last = len(parts) == 1 and tries[e.ref] + 1 >= GIVE_UP["recipients" if some else "message"]
            out.append(replace(m, proven=sure_of_it, final=last and sure_of_it))
    for e, group in sorted(unclear.values(), key=lambda x: x[0].at):
        out += [_message(xs, lang) for part in (halves(group) if tries[e.ref] > 1 else [group]) for lang, xs in _by_lang(part)]
    return out, False


async def _may_probe(db: AsyncSession, ch: NotifyChannel, now: datetime) -> bool | None:
    """A paused channel whose last answer can as well have been about the message alone ("maybe"): what was never tried
    need not wait for the end of the pause – it may be the proof that the channel works. At most one such round per first
    pause (2 min): False = not yet. After any other error (a sign-in, no connection …) the pause holds: None."""
    q = select(DeliveryLog.scope, DeliveryLog.at).where(DeliveryLog.channel_id == ch.id, DeliveryLog.kind == "rule", DeliveryLog.manual.is_(False))
    last = (await db.execute(q.order_by(DeliveryLog.at.desc(), DeliveryLog.id.desc()).limit(1))).first()
    return last.at <= now - _pause(1) if last is not None and last.scope == "maybe" else None


def _pause(failures: int) -> timedelta:
    """2 min, 4, 8 … up to BACKOFF_MAX after so many failures in a row."""
    return min(timedelta(minutes=2 * 2 ** min(max(failures, 1) - 1, 12)), BACKOFF_MAX)


def _error_text(exc: NotifyError) -> str:
    return f"{exc.category}: {exc.detail}"[:200] if exc.detail else exc.category


def _failure(failures: int, exc: NotifyError, now: datetime) -> dict:
    """A channel's state after a failed round: a growing pause (at least what the service asked for) and the error."""
    failures += 1
    wait = _pause(failures)
    if exc.scope == "message" or getattr(exc, "served", False):
        wait = min(wait, ALONE_PAUSE_MAX)  # served: some recipients got it – new stories do not wait hours for the others
    if exc.retry_after:
        wait = max(wait, timedelta(seconds=exc.retry_after))
    return {"failures": failures, "next_try_at": now + wait, "last_error": _error_text(exc), "last_error_at": now}


# ---------------------------------------------------------------- the round

FULL_EVERY = 600.0  # seconds: all rules looked at even without anything new (a story rated higher or carried by another source since)


@dataclass
class _Seen:
    marks: tuple | None = None  # what _marks() said at the last full look
    full_at: float = -1e9
    generation: int = 0  # counted up by changed()


_seen = _Seen()


def changed() -> None:
    """A channel, a rule or the mail server changed: the next round looks at everything again."""
    _seen.generation += 1


def reset() -> None:
    """Forget the last round (tests: a database of their own each)."""
    global _seen
    _seen = _Seen()


async def _marks(db: AsyncSession) -> tuple:
    """Whether anything new can be there: the last story's arrival number, the newest Vendor News event (its number and
    time – one deleted and another added still moves it), the newest source health change and the changes of channels
    and rules. Four lookups by index."""
    vendor = (await db.execute(select(func.max(VendorEvent.n), func.max(VendorEvent.created_at)))).one()
    health = await db.scalar(select(func.max(SourceHealthEvent.n)))
    return (await news_svc.last_seq(db), tuple(vendor), health, _seen.generation)


@dataclass
class _Job:
    """One channel in this round – plain values: nothing of the session is touched while (or after) sending."""

    id: uuid.UUID
    name: str
    type: str
    failures: int
    messages: list[Message]
    held: bool = False  # a refused message waits for its next attempt: the channel's error and next try stay
    partly: bool = False  # NotifyChannel.partly: `failures` counts those attempts, not the channel's
    until: datetime | None = None  # its pause is not over: only what was never tried goes out (_planned, retry=False)
    turn: int = 0  # _Sending.turn when the messages were planned – another one since: something went out by hand
    skipped: bool = False  # could not look at (all of) its messages: the next round has to
    version: int = 0  # the channel as it was read: an admin's edit meanwhile (a new URL) wins over this round's outcome
    target: Target | None = None
    error: NotifyError | None = None  # could not even be set up (a secret unreadable)


async def _write(db: AsyncSession, gate: asyncio.Lock, what: str, *statements) -> bool:  # noqa: ANN002
    """Statements in a short transaction of their own; a failure is logged and rolled back – it never touches what the
    other channels write."""
    async with gate:  # one session: the channels' writes one after the other
        try:
            for st in statements:
                await db.execute(st)
            await db.commit()
            return True
        except Exception as exc:  # noqa: BLE001
            await db.rollback()
            log.warning("notify: %s not written (%s)", what, type(exc).__name__)
            return False


DELIVERIES = {"news": (NotifyDelivery, NewsItem, "item_id"), "vendor": (VendorDelivery, VendorEvent, "event_id"), "health": (SourceHealthDelivery, SourceHealthEvent, "event_id")}


def _marked(
    channel_id: uuid.UUID, items: list[tuple[str, uuid.UUID, uuid.UUID]], at: datetime, *, exploited: frozenset[uuid.UUID] = frozenset(), gave_up: bool = False
) -> list:
    """INSERTs marking a message's stories / events as sent – only those still there, and only while the channel is
    (INSERT … SELECT: a story pruned or a channel deleted meanwhile adds nothing instead of failing on its foreign key).
    `exploited`: the stories it named as actively exploited. `gave_up`: not sent – but not tried again either."""
    by: dict[tuple[str, uuid.UUID, bool], list[uuid.UUID]] = {}
    for kind, item, rule_id in items:
        by.setdefault((kind, rule_id, item in exploited), []).append(item)
    out = []
    for (kind, rule_id, as_exploited), ids in by.items():
        table, ref, col = DELIVERIES.get(kind, DELIVERIES["news"])
        alive = exists().where(NotifyChannel.id == channel_id)
        cols = {"channel_id": literal(channel_id, Uuid()), col: ref.id, "rule_id": literal(rule_id, Uuid()), "sent_at": literal(at, dbm.UTCDateTime()), "gave_up": literal(gave_up)}
        if table is NotifyDelivery:
            cols["exploited"] = literal(as_exploited)
        stmt = pg_insert(table).from_select(list(cols), select(*cols.values()).where(ref.id.in_(ids), alive))
        new = {k: stmt.excluded[k] for k in ("rule_id", "sent_at", "gave_up")}
        if table is NotifyDelivery:
            new["exploited"] = or_(NotifyDelivery.exploited, stmt.excluded.exploited)
        # there already: the story as "actively exploited" now, or one given up before that an admin sent by hand
        out.append(stmt.on_conflict_do_update(index_elements=["channel_id", col], set_=new))
    if not gave_up:
        out.append(update(NotifyChannel).where(NotifyChannel.id == channel_id).values(last_sent_at=at).execution_options(synchronize_session=False))
    return out


async def _got(db: AsyncSession, channel_id: uuid.UUID, items: list[tuple[str, uuid.UUID, bool]]) -> set[str]:
    """The tags of those of `items` ((kind, id, again)) the channel got already (given up does not count)."""
    out: set[str] = set()
    for kind, (table, _, col) in DELIVERIES.items():
        ids = {i: again for k, i, again in items if k == kind}
        if not ids:
            continue
        ref = getattr(table, col)
        exploited = table.exploited if table is NotifyDelivery else literal(True)
        for i, was in (await db.execute(select(ref, exploited).where(table.channel_id == channel_id, ref.in_(list(ids)), table.gave_up.is_(False)))).all():
            if was or not ids[i]:
                out.add(tag(kind, i, ids[i]))
    return out


# ---------------------------------------------------------------- one sender at a time per channel


@dataclass
class _Sending:
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    turn: int = 0  # counted up by everyone who sent


_channels: dict[uuid.UUID, _Sending] = {}


CLICK_WAIT = 8.0  # s: how long a click (a test, a forward) waits for a channel another sender has


class Busy(Exception):
    """Another sender has had the channel for the whole time waited."""


@asynccontextmanager
async def sending(channel_id: uuid.UUID, wait: float = CHANNEL_DEADLINE) -> AsyncIterator[_Sending]:
    """The channel to oneself while sending to it – the round, "Erneut senden", a test and a team forward: each reads what
    it needs (a Threema channel's recipients), sends and writes the outcome inside. What was read before has to be
    read again when somebody else had it meanwhile (`turn` moved on). Busy after `wait` seconds.
    In this process only: Cobe News runs as one (the round itself relies on that)."""
    c = _channels.setdefault(channel_id, _Sending())
    try:
        async with asyncio.timeout(wait):
            await c.lock.acquire()
    except TimeoutError as exc:
        raise Busy from exc
    try:
        yield c
    finally:
        c.turn += 1
        c.lock.release()


def _turn(channel_id: uuid.UUID) -> int:
    return _channels[channel_id].turn if channel_id in _channels else 0


async def _attempt(t: Target, m: Message, smtp: dict, deadline: float, who: str) -> NotifyError | None:
    """One message to one channel, done by `deadline` (the event loop's time) – the error, or None: it went out."""
    t.deadline = deadline
    t.refused = []
    try:
        async with asyncio.timeout_at(deadline):
            await deliver(t, m.stories, m.total, m.lang, m.label, rules=m.rules, smtp=smtp, key=m.key, rule_ids=[str(r.get("id") or "") for r in m.by], refs=m.refs, more=m.more)
    except NotifyError as exc:
        return exc
    except TimeoutError:
        return NotifyError("timeout")
    except Exception as exc:  # noqa: BLE001 - one broken channel must not stop the round
        log.warning("notify channel %s: %s", who, type(exc).__name__)
        return NotifyError("connection", type(exc).__name__)
    return None


def _scope(t: Target | None, exc: NotifyError) -> str | None:
    """Whether a failure concerns only the message ("message" – if the channel works), only some recipients of a Threema
    channel ("recipients": others got it, now or before) – or the channel (None)."""
    if getattr(exc, "partial", False):
        return "recipients"
    if getattr(exc, "whole", False):
        return None  # some may have it, but what failed is the Gateway: nothing is given up, the others get it later
    # cut off by the round's deadline: what is certain of each recipient is in the outcomes
    if t is not None and t.outcomes and (any(o.ok for o in t.outcomes) or len(t.outcomes) < len(t.threema)):
        return "recipients"
    return exc.scope


async def _run(db: AsyncSession, gate: asyncio.Lock, job: _Job, smtp: dict) -> int:
    """All messages of one channel, within its deadline; each marked as sent right after it went out. Returns how many
    stories / events went out."""
    deadline = asyncio.get_running_loop().time() + CHANNEL_DEADLINE
    try:
        async with sending(job.id) as mine:
            if mine.turn != job.turn and not await _reread(db, gate, job):
                job.skipped = True
                return 0
            return await _messages(db, gate, job, smtp, deadline) if job.messages else 0
    except Busy:
        job.skipped = True  # somebody else has been sending to it all the time: the next round looks again
        return 0


async def _reread(db: AsyncSession, gate: asyncio.Lock, job: _Job) -> bool:
    """Something was sent to the channel since its messages were planned ("Erneut senden"): what it got is taken out of
    them, a Threema channel's recipients are read anew. False: not readable."""
    async with gate:
        try:
            done = await _got(db, job.id, [(k, i, i in m.again) for m in job.messages for k, i, _ in m.items])
            if job.target is not None and job.type == "threema":
                from app import threema_channel

                await threema_channel.load(db, job.target)
            await db.commit()
        except NotifyError as exc:
            await db.rollback()
            job.error, job.target = exc, None
            return True
        except Exception as exc:  # noqa: BLE001
            await db.rollback()
            log.warning("notify channel %s: what it got meanwhile is not readable (%s)", job.id, type(exc).__name__)
            return False
    job.messages = [m for x in job.messages if (m := x.without(done)) is not None]
    return True


async def _messages(db: AsyncSession, gate: asyncio.Lock, job: _Job, smtp: dict, deadline: float) -> int:
    sent = 0
    err: NotifyError | None = None  # the channel failed: the rest waits for its next try
    soft: NotifyError | None = None  # only a message or some recipients did: the rest goes out
    works = False  # something shows that the channel itself works
    probes = 0  # refusals without such a sign
    refused: list[dict] | None = None  # what the last mail said of its recipients
    t = job.target
    # a channel that could not even be set up: its first message is the attempt that failed (the delivery log)
    for m in job.messages if t else job.messages[:1]:
        started = time.monotonic()
        exc = job.error if t is None else await _attempt(t, m, smtp, deadline, str(job.id))
        scope = _scope(t, exc) if exc is not None else None
        works = works or exc is None or m.proven or scope == "recipients"
        if scope == "message" and not works:
            scope = "maybe"
        if t is not None:
            if extra := after(t):  # a Threema channel's recipients: who got it, who pauses
                await _write(db, gate, f"recipients of channel {job.id}", *extra)
                t.outcomes.clear()
            refused = exc.refused if exc is not None and exc.refused else t.refused if exc is None else refused
        last = scope is not None and m.final
        entry = delivery_log.entry(
            kind="rule", channel_id=job.id, channel_name=job.name, channel_type=job.type, error=exc, secrets=t.secrets() if t else (), started=started,
            refused=exc.refused if exc is not None else t.refused if t else [], scope=scope, gave_up=last, **m.log()
        )  # fmt: skip
        if exc is None:
            sent += len(m.items)
            # the marks on their own: a delivery log entry that cannot be written never undoes them (no message twice)
            await _write(db, gate, f"sent marks of channel {job.id}", *_marked(job.id, m.items, datetime.now(UTC), exploited=m.exploited))
        await _write(db, gate, f"delivery log of channel {job.id}", entry)
        if exc is None:
            continue
        if scope is None:
            err = exc
            break
        soft = exc
        if last:
            log.warning("notify channel %s (%s): a message with %d item(s) given up (%s)", job.name, job.type, len(m.items), exc.category)
            await _write(db, gate, f"given up of channel {job.id}", *_marked(job.id, m.items, datetime.now(UTC), exploited=m.exploited, gave_up=True))
        if asyncio.get_running_loop().time() >= deadline:
            job.skipped = True  # no time left for the others: the next round
            break
        probes += scope == "maybe"
        if not works and probes >= PROBES:
            break  # it may well be the channel: the rest waits, and is tried first then
    now = datetime.now(UTC)
    if err is None and soft is not None and not works:
        err = soft  # nothing but refusals, and nothing that shows the channel works: it may be the channel
    if (exc := err or soft) is not None:
        partly = err is None
        again = job.failures > 0 and partly == job.partly  # the same kind of trouble as before: its pause grows
        values = {**_failure(job.failures if again else 0, exc, now), "partly": partly}
        log.info("notify channel %s (%s): %s%s", job.name, job.type, "goes on, but " if partly else "", values["last_error"])
        # counted in the database, not from what was read before sending
        values["failures"] = NotifyChannel.failures + 1 if again else 1
        if job.until is not None and (partly or err is soft):
            # only messages failed, tried within a pause: what waits for its end is not put off by that – and goes on at
            # once when the pause was the channel's and something showed now that it works
            values["next_try_at"] = now if works and not job.partly else min(values["next_try_at"], job.until)
    elif job.held and job.partly:
        values = {}  # what went out is news; the refused message's error and next try stay
    elif job.held:
        values = {"partly": True, "failures": 1, "next_try_at": now}  # the channel works: what was refused before goes on next
    else:
        values = {"failures": 0, "next_try_at": None, "last_error": None, "partly": False}
    if refused is not None:
        values["refused"] = refused
    if not values:
        return sent
    # only the channel as it was sent to: edited meanwhile (an admin fixed its URL, which resets its error and pause) –
    # the old target's outcome is not written over the fix
    stmt = update(NotifyChannel).where(NotifyChannel.id == job.id, NotifyChannel.version == job.version).values(**values)
    await _write(db, gate, f"state of channel {job.id}", stmt.execution_options(synchronize_session=False))
    return sent


async def dispatch(db: AsyncSession) -> dict[str, int]:
    """After a fetch round: every channel whose pause (after a failure) is over gets what its rules bring. The channels
    are sent to side by side (no database work open while sending); each message is marked as sent right after it went
    out and each channel's state is written on its own – a story, rule or channel deleted meanwhile, or one channel's
    failing write, never undoes or holds back the others. A channel whose rules cannot be read (a database error, a
    record the matcher does not understand) says so, pauses like after a failed delivery, and holds back nobody: each
    is looked at in a savepoint of its own.
    Nothing arrived and nothing changed since the last round: only the channels whose retry is due are looked at."""
    now = datetime.now(UTC)
    marks = await _marks(db)
    full = marks != _seen.marks or time.monotonic() - _seen.full_at > FULL_EVERY
    stmt = select(NotifyChannel).order_by(NotifyChannel.name)
    if not full:
        stmt = stmt.where(NotifyChannel.next_try_at.is_not(None), NotifyChannel.next_try_at <= now)
    smtp: dict = {}
    jobs: list[_Job] = []
    idle: list[uuid.UUID] = []
    unread: list[_Job] = []
    soon = False  # a channel whose new stories may go out in a moment (_may_probe): the next round looks again
    for ch in list(await db.scalars(stmt)):
        due = ch.next_try_at is None or ch.next_try_at <= now
        if not due and not ch.partly and not (probe := await _may_probe(db, ch, now)):
            soon = soon or probe is False
            continue
        job = _Job(ch.id, ch.name, ch.type, ch.failures or 0, [], partly=ch.partly, until=None if due else ch.next_try_at, version=ch.version, turn=_turn(ch.id))
        try:
            async with db.begin_nested():
                rows = await channel_pending(db, ch)
                if rows:
                    job.messages, job.held = _planned(rows, *await _refused(db, ch.id), retry=due)
                if job.messages:
                    try:
                        job.target = await prepare(db, ch)
                    except NotifyError as exc:
                        job.error = exc
                    if ch.type == "email" and not smtp:
                        smtp = await settings_store.get(db, "smtp")
        except Exception:  # noqa: BLE001 - one channel's rules unreadable: the others still go out
            log.exception("notify channel %s: rules not readable", job.id)
            job.error = NotifyError("rules_unreadable")
            unread.append(job)
            continue
        if job.messages:
            jobs.append(job)
        elif ch.next_try_at is not None and due:
            idle.append(ch.id)  # its retry is due but nothing waits any more: no retry (and no "next try" shown)
    await dbm.release(db)  # nothing pending or open while the channels are sent to
    gate = asyncio.Lock()
    if idle:
        mine = update(NotifyChannel).where(NotifyChannel.id.in_(idle)).execution_options(synchronize_session=False)
        # the error of a message given up (or gone) meanwhile is not the channel's: it works. A channel's own error stays
        fine = mine.where(NotifyChannel.partly.is_(True)).values(next_try_at=None, partly=False, failures=0, last_error=None, last_error_at=None)
        await _write(db, gate, "idle retries", fine, mine.values(next_try_at=None))
    complete = not soon
    for job in unread:
        values = {**_failure(0 if job.partly else job.failures, job.error, now), "partly": False}
        state = update(NotifyChannel).where(NotifyChannel.id == job.id, NotifyChannel.version == job.version).values(**values).execution_options(synchronize_session=False)
        complete = await _write(db, gate, f"state of channel {job.id}", state) and complete
        entry = delivery_log.entry(kind="rule", channel_id=job.id, channel_name=job.name, channel_type=job.type, ref=delivery_log.ref_of(f"rules:{job.id}"), total=0, error=job.error)
        await _write(db, gate, f"delivery log of channel {job.id}", entry)
    out: dict[str, int] = {}
    # return_exceptions: whatever goes wrong in one channel beyond what _run handles, the others are finished and counted
    for job, n in zip(jobs, await asyncio.gather(*(_run(db, gate, j, smtp) for j in jobs), return_exceptions=True), strict=True):
        if isinstance(n, BaseException):
            log.error("notify channel %s: round broken off", job.id, exc_info=n)
            complete = False
        else:
            complete = complete and not job.skipped
            if n:
                out[job.name] = n
    if full and complete:  # a channel not looked at: the next round looks at everything again
        _seen.marks, _seen.full_at = marks, time.monotonic()
    return out


EXAMPLE = Story(
    "00000000-0000-4000-8000-000000000001",
    "Example: critical vulnerability in Example Gateway (CVE-2026-0001)",
    "This is an example story. It shows how a story arrives in this channel.",
    "https://news.example.com/",
    "critical",
    "Example",
    datetime(2026, 1, 1, tzinfo=UTC),
    ["CVE-2026-0001"],
    product="Example Gateway < 2.4.1",
    topics=["exploited"],
    source_kind="press",
)


async def send_test(db: AsyncSession, ch: NotifyChannel, lang: str = "de") -> list[dict]:
    """_send_test with the channel to itself. Somebody is waiting for the answer: "busy" when the round (or another
    sender) still has it after CLICK_WAIT."""
    cid = ch.id
    await dbm.release(db)  # nothing open while waiting
    try:
        async with sending(cid, CLICK_WAIT):
            now = await db.get(NotifyChannel, cid, populate_existing=True)  # as it is after waiting
            if now is None:
                raise NotifyError("not_configured")
            return await _send_test(db, now, lang)
    except Busy as exc:
        raise NotifyError("busy") from exc


async def _send_test(db: AsyncSession, ch: NotifyChannel, lang: str) -> list[dict]:
    """A test message with the newest story (or an example) – marks nothing as sent. When it went out, the channel works:
    an old error is cleared and a pause ends (what waits for the retry goes out in the next round). Returns the
    recipients the mail server refused while the others got it (refused_out; []: none)."""
    row = (await db.execute(select(NewsItem, NewsSource).join(NewsSource, NewsSource.id == NewsItem.source_id).order_by(NewsItem.published_at.desc()).limit(1))).first()
    story = _story(row[0], row[1]) if row else EXAMPLE
    if row:
        await with_products(db, [story])
    smtp = await settings_store.get(db, "smtp") if ch.type == "email" else None
    who = {"channel_id": ch.id, "channel_name": ch.name, "channel_type": ch.type}
    started = time.monotonic()
    t: Target | None = None
    err: NotifyError | None = None
    try:
        t = await prepare(db, ch)
        await dbm.release(db)  # nothing open while the channel is asked
        t.deadline = asyncio.get_running_loop().time() + CHANNEL_DEADLINE
        async with asyncio.timeout_at(t.deadline):
            await deliver(t, [story], 1, lang, ch.name, rules=[], smtp=smtp, test=True)
    except TimeoutError as exc:
        err = NotifyError("timeout")
        raise err from exc
    except NotifyError as exc:
        err = exc
        raise
    except Exception as exc:
        err = NotifyError("connection", type(exc).__name__)
        raise
    finally:
        if extra := after(t):
            await _write(db, asyncio.Lock(), f"recipients of channel {ch.id}", *extra)
        item = {"kind": "example" if story is EXAMPLE else story.kind, "id": story.id, "title": story.title, "severity": story.severity}
        refused = err.refused if err else t.refused if t else []
        await delivery_log.record(
            db, kind="test", ref=uuid.uuid4().hex, items=[item], total=1, lang=lang, error=err, refused=refused, secrets=t.secrets() if t else (), started=started, **who
        )
    if ch.last_error or ch.next_try_at or ch.failures or (ch.refused or []) != refused:
        state = {"failures": 0, "next_try_at": None, "last_error": None, "last_error_at": None, "refused": refused, "partly": False}
        await db.execute(update(NotifyChannel).where(NotifyChannel.id == ch.id).values(**state).execution_options(synchronize_session=False))
        await db.commit()
        changed()
    return refused


# ---------------------------------------------------------------- resend (the delivery log's "Erneut senden")


class Gone(Exception):
    """Nothing of the delivery can be sent again: `reason` already_delivered (everything reached the channel since),
    gone (its stories / events no longer exist) or busy (the channel is being sent to all the time waited)."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _refs(refs: list) -> list[tuple[str, uuid.UUID, uuid.UUID | None, bool]]:
    """A log entry's refs ("kind:id:rule", with ":exploited" for an older story brought as that): (kind, id, rule, again)."""
    out = []
    for x in refs or []:
        try:
            kind, item, rule, *more = str(x).split(":")
            out.append((kind, uuid.UUID(item), uuid.UUID(rule) if rule and rule != "None" else None, more == ["exploited"]))
        except ValueError:
            continue
    return out


async def resend(db: AsyncSession, ch: NotifyChannel, row, actor=None) -> NotifyError | None:  # noqa: ANN001 - a DeliveryLog row, the admin
    """A rule's delivery sent again by hand: the same stories / events (those of it the channel has not got meanwhile and
    that still exist) as one message to the same channel, through the same sending (egress checks, the pinned
    connection; a webhook gets the same delivery id when it is the same message). The channel's pause does not apply
    (it is asked now, by an admin); quiet hours never apply to channels. Recorded as the delivery's next attempt
    (manual). Sent: marked as sent – the round never sends it again – and the channel's error and pause end, as after a
    test. Failed: the channel's pause and error stay as the round left them. Gone(reason) when nothing is left.
    `actor`: the admin who asked – delivery.resent in the audit log, committed with the attempt's entry.
    While the round is sending to the channel it waits for it, then looks at what is left (sending): never both at once."""
    cid = ch.id
    await dbm.release(db)  # nothing open while waiting
    try:
        async with sending(cid):
            ch = await db.get(NotifyChannel, cid, populate_existing=True)  # as it is now – edited or deleted while waiting
            if ch is None:
                raise Gone("gone")
            return await _resend(db, ch, row, actor)
    except Busy as exc:
        raise Gone("busy") from exc


async def _resend(db: AsyncSession, ch: NotifyChannel, row, actor) -> NotifyError | None:  # noqa: ANN001
    refs = _refs(row.refs)
    done = await _got(db, ch.id, [(k, i, again) for k, i, _, again in refs])
    left = [(k, i, r) for k, i, r, again in refs if tag(k, i, again) not in done]
    older = frozenset(i for _, i, _, again in refs if again)
    if not left:
        raise Gone("already_delivered")
    lang = row.lang if row.lang in LABELS else "de"
    found: dict[tuple[str, uuid.UUID], Story] = {}
    ids = [i for k, i, _ in left if k == "news"]
    if ids:
        for i, src in (await db.execute(select(NewsItem, NewsSource).join(NewsSource, NewsSource.id == NewsItem.source_id).where(NewsItem.id.in_(ids)))).all():
            found[("news", i.id)] = _story(i, src)
    ids = [i for k, i, _ in left if k == "vendor"]
    if ids:
        for ev in await db.scalars(select(VendorEvent).where(VendorEvent.id.in_(ids))):
            found[("vendor", ev.id)] = vendor_story(ev, lang)
    ids = [i for k, i, _ in left if k == "health"]
    if ids:
        for hv in await db.scalars(select(SourceHealthEvent).where(SourceHealthEvent.id.in_(ids))):
            found[("health", hv.id)] = health_story(hv, lang)
    stories = [(found[(k, i)], k, r) for k, i, r in left if (k, i) in found]
    if not stories:
        raise Gone("gone")
    # the rules of the delivery: their union decides what counts as "eure Produkte" (as in the round)
    rids = []
    for r in row.rules or []:
        try:
            rids.append(uuid.UUID(str(r.get("id"))))
        except (ValueError, AttributeError):
            continue
    scopes = await rule_scopes(db, rids)
    whole = scope_of(rids, scopes) if rids else None
    await with_products(db, [x[0] for x in stories], {x[0].id: whole for x in stories} if whole is not None else None)
    m = summary(stories, lang, list(row.rules or []), again=older)
    smtp = await settings_store.get(db, "smtp") if ch.type == "email" else None
    who = {"channel_id": ch.id, "channel_name": ch.name, "channel_type": ch.type}
    started = time.monotonic()
    t: Target | None = None
    err: NotifyError | None = None
    try:
        t = await prepare(db, ch)
    except NotifyError as exc:
        err = exc
    else:
        await dbm.release(db)  # nothing open while the channel is asked
        err = await _attempt(t, m, smtp or {}, asyncio.get_running_loop().time() + CHANNEL_DEADLINE, str(ch.id))
    refused = err.refused if err else t.refused if t else []
    scope = _scope(t, err) if err else None
    scope = "maybe" if scope == "message" else scope
    info = {**m.log(), "ref": row.ref}  # an attempt of the same delivery (also when fewer of its stories are left)
    gate = asyncio.Lock()
    if extra := after(t):
        await _write(db, gate, f"recipients of channel {ch.id}", *extra)
    if err is None:
        await _write(db, gate, f"sent marks of channel {ch.id}", *_marked(ch.id, m.items, datetime.now(UTC), exploited=m.exploited))
        await _write(
            db,
            gate,
            f"state of channel {ch.id}",
            update(NotifyChannel).where(NotifyChannel.id == ch.id).values(failures=0, next_try_at=None, last_error=None, last_error_at=None, refused=refused, partly=False).execution_options(synchronize_session=False),
        )
        changed()
    if actor is not None:
        audit.record(db, actor, "delivery.resent", audit.target("channel", ch.id, ch.name), {"ref": row.ref, "ok": err is None, **({"error": err.category} if err else {})})
    await delivery_log.record(db, kind="rule", error=err, refused=refused, scope=scope, secrets=t.secrets() if t else (), started=started, manual=True, **who, **info)
    return err


# ---------------------------------------------------------------- the dry run of a rule ("Probelauf")

DRY_DAYS = (1, 7, 30)
DRY_LIMIT = 200  # matches listed (all are counted)
DRY_TIMEOUT_MS = 5000  # each query of a dry run – it never holds the database for long
FLOOD_PER_DAY = 20  # messages a day from which the dry run warns: the channel would be flooded


def _bucket(d: datetime) -> datetime:
    return d.astimezone(UTC).replace(second=0, microsecond=0)


async def dry_run(db: AsyncSession, rule: NotifyRule, teams: list[uuid.UUID], days: int, now: datetime | None = None) -> dict:
    """What `rule` (a rule as it is being edited – not stored) would have brought in the last `days` days: the stored
    stories, Vendor News events and source health changes it matches – by the same filters as the live round
    (news_filter, vendor_filter, health_filter), as if a channel had been linked to it all along – with the older stories
    that became "actively exploited" in it (at that time), when the rule wants them; a topic or system a
    story has only quietly counts too (what the rule covers – the first backfill after the upgrade makes every story's
    systems quiet, the live round sends on loud ones only). Nothing is sent and
    nothing written: one read-only transaction (statement timeout DRY_TIMEOUT_MS), rolled back.

    The messages a day are estimated as the round sends them: what arrives within the same minute comes in one round –
    up to BATCH as single messages, more as one summary."""
    now = now or datetime.now(UTC)
    since = now - timedelta(days=days)
    lang = rule.lang if rule.lang in LABELS else "de"
    await systems_svc.load_followed(db)  # "Unsere Produkte": the products followed now
    restricted = {"severity": bool(rule.severities), "source": bool(rule.sources), "topic": bool(rule_topics(rule)), "teams": bool(teams)}
    wanted = set(rule_topics(rule))
    want_systems = systems_svc.wanted(rule_systems(rule))
    concern = bool(rule_systems(rule) or rule_keywords(rule))
    items: list[dict] = []
    buckets: dict[datetime, int] = {}
    total = 0
    await db.commit()  # whatever the request's session holds (the sign-in's own writes) – then a read-only transaction
    try:
        await db.execute(text("SET TRANSACTION READ ONLY"))
        await db.execute(text(f"SET LOCAL statement_timeout = {int(DRY_TIMEOUT_MS)}"))
        if "news" in rule_kinds(rule):
            # when it came: on its arrival – or, an older one (backlog, from before the window), when it became exploited
            fresh = and_(NewsItem.fetched_at > since, NewsItem.fetched_at <= now, NewsItem.backlog.is_(False))
            came = case((fresh, NewsItem.fetched_at), else_=NewsItem.exploited_at)
            turned = and_(NewsItem.exploited_at > since, NewsItem.exploited_at <= now)
            where = [or_(fresh, turned) if older_exploited(rule) else fresh, *news_filter(rule, quiet_too=True, older=True)]
            minute = func.date_trunc("minute", came)
            counted = select(minute, func.count()).select_from(NewsItem).join(NewsSource, NewsSource.id == NewsItem.source_id)  # visible() expects the own source joined
            for b, n in (await db.execute(counted.where(*where).group_by(minute))).all():
                buckets[_bucket(b)] = buckets.get(_bucket(b), 0) + int(n)
                total += int(n)
            stmt = select(NewsItem, NewsSource, came).join(NewsSource, NewsSource.id == NewsItem.source_id).where(*where).order_by(came.desc()).limit(DRY_LIMIT)
            found = (await db.execute(stmt)).all()
            labels = await source_labels(db, [(i, src, rule) for i, src, _ in found])  # "B (auch A)" as the message says it
            for i, src, at in found:
                # the topics it matched by (the rule's that the story has) – shown as "Thema: …"; its systems and words
                hit = [t for t in news_svc.TOPICS if t in wanted and t in (i.topics or [])]
                items.append(
                    {
                        "kind": "news",
                        "id": str(i.id),
                        "title": i.title,
                        "severity": i.severity,
                        "at": at.isoformat(),
                        "source": labels.get(i.id, src.name),
                        "topics": hit,
                        "hits": rule_hits(i, rule, want_systems),
                        "match": {"kind": "news", **restricted, "teams": False, "concern": concern},
                    }
                )
        match = vendor_filter(rule, list(teams))
        if match is not None:
            where = [VendorEvent.created_at > since, VendorEvent.created_at <= now, *match]
            vminute = func.date_trunc("minute", VendorEvent.created_at)
            for b, n in (await db.execute(select(vminute, func.count()).where(*where).group_by(vminute))).all():
                buckets[_bucket(b)] = buckets.get(_bucket(b), 0) + int(n)
                total += int(n)
            for ev in await db.scalars(select(VendorEvent).where(*where).order_by(VendorEvent.created_at.desc()).limit(DRY_LIMIT)):
                st = vendor_story(ev, lang)
                kind = {"vuln": "vendor_vuln", "change": "vendor_change"}.get(ev.kind, "vendor_version")
                severity_counts = ev.kind in SEVERITY_KINDS and restricted["severity"]
                items.append(
                    {
                        "kind": kind,
                        "id": str(ev.id),
                        "title": st.title,
                        "severity": ev.severity,
                        "at": ev.created_at.isoformat(),
                        "source": st.source,
                        "hits": [label_now(ev.product)] if rule_systems(rule) else [],
                        "match": {"kind": kind, "severity": severity_counts, "source": False, "topic": False, "teams": restricted["teams"], "concern": bool(rule_systems(rule))},
                    }
                )
        match = health_filter(rule)
        if match is not None:
            where = [SourceHealthEvent.created_at > since, SourceHealthEvent.created_at <= now, *match]
            hminute = func.date_trunc("minute", SourceHealthEvent.created_at)
            for b, n in (await db.execute(select(hminute, func.count()).where(*where).group_by(hminute))).all():
                buckets[_bucket(b)] = buckets.get(_bucket(b), 0) + int(n)
                total += int(n)
            for hv in await db.scalars(select(SourceHealthEvent).where(*where).order_by(SourceHealthEvent.created_at.desc()).limit(DRY_LIMIT)):
                st = health_story(hv, lang)
                items.append(
                    {
                        "kind": "source_health",
                        "id": str(hv.id),
                        "title": st.title,
                        "severity": st.severity,
                        "at": hv.created_at.isoformat(),
                        "source": st.source,
                        "hits": [],
                        "match": {"kind": "source_health", "severity": False, "source": False, "topic": False, "teams": False, "concern": False},
                    }
                )
    finally:
        await db.rollback()
    per_day: dict[str, dict] = {}
    for b, n in buckets.items():
        d = per_day.setdefault(b.date().isoformat(), {"day": b.date().isoformat(), "matches": 0, "messages": 0})
        d["matches"] += n
        d["messages"] += n if n <= BATCH else 1
    days_out = sorted(per_day.values(), key=lambda x: x["day"])
    peak = max((d["messages"] for d in days_out), default=0)
    items.sort(key=lambda x: x["at"], reverse=True)
    return {
        "days": days,
        "since": since.isoformat(),
        "count": total,
        "items": items[:DRY_LIMIT],
        "truncated": total > min(len(items), DRY_LIMIT),
        "per_day": days_out,
        "messages": sum(d["messages"] for d in days_out),
        "peak_per_day": peak,
        "flood": peak > FLOOD_PER_DAY,
        "flood_limit": FLOOD_PER_DAY,
    }
