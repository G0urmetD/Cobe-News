"""Threema (0.1.61): the Gateway in end-to-end mode (app/threema.py), the channels "threema" (verified Threema IDs,
app/threema_channel.py) and "threema_bc" (Threema Broadcast, app/threema_broadcast.py), the personal way (a person's
own linked ID, app/threema_link.py) and the admin and personal API (app/threema_api.py).

The Gateway and Broadcast are fakes behind an httpx.MockTransport – nothing goes to Threema. The fake Gateway decrypts
every box with the recipient's private key (PyNaCl), so the tests read what a phone would show."""

import base64
import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs

import httpx
import pytest
from conftest import add_user, make_client, sign_in
from nacl.public import Box, PrivateKey, PublicKey
from sqlalchemy import func, select, update
from test_notify import _dispatch, _rule, _source, _stories

from app import db, notify, personal, threema, threema_api, threema_broadcast, threema_channel, threema_link
from app import settings as settings_store
from app.crypto import decrypt_str
from app.models import AuditEntry, DeliveryLog, NotifyChannel, NotifyThreemaRecipient, PersonNotify, PersonThreema

GW_ID = "*COBENWS"
SECRET = "testonly-secret-1"  # test fixture only
BC_KEY = "testonly-broadcast-key-123456"  # test fixture only
ANNA = "ANNA1234"
BERT = "BERT5678"


class FakeGateway:
    """msgapi.threema.ch as the tests need it: keys per ID, credits, send_e2e and send_e2e_bulk – every message opened."""

    def __init__(self) -> None:
        self.gw_key = PrivateKey.generate()
        self.people: dict[str, PrivateKey] = {}
        self.caps: dict[str, str] = {}
        self.received: list[tuple[str, str]] = []
        self.requests: list[httpx.Request] = []
        self.credits = 1000
        self.registered: bytes | None = bytes(self.gw_key.public_key)
        self.bulk_errors: dict[str, int] = {}
        self.status: int | None = None  # every send answered with this status (402, 429 …)
        # a send that arrives but whose answer is lost: "timeout" (read timeout), "garbage" (200, unreadable) – and
        # "refused" (connect error: nothing arrives)
        self.answer: str | None = None
        # a key lookup that times out (read timeout) for this ID after this many answered ones (0: every one)
        self.lookup_timeout: dict[str, int] = {}
        self.lookups: dict[str, int] = {}
        self.basic = False  # the account is set up for basic mode (send_simple) – not end-to-end

    def person(self, tid: str) -> PrivateKey:
        self.people[tid] = PrivateKey.generate()
        return self.people[tid]

    def open(self, tid: str, nonce: bytes, box: bytes) -> str:
        container = Box(self.people[tid], PublicKey(bytes(self.gw_key.public_key))).decrypt(box, nonce)
        kind, data = threema.open_container(container)
        assert kind == threema.TYPE_TEXT and len(container) - 1 >= 32
        return data.decode()

    def texts(self, tid: str) -> list[str]:
        return [t for to, t in self.received if to == tid]

    def handler(self, req: httpx.Request) -> httpx.Response:
        assert req.url.scheme == "https" and req.url.host == "msgapi.threema.ch", req.url
        self.requests.append(req)
        q = parse_qs(req.url.query.decode())
        path = req.url.path
        if path.startswith("/pubkeys/") or path.startswith("/capabilities/") or path in ("/credits", "/send_e2e_bulk"):
            if q.get("from") != [GW_ID] or q.get("secret") != [SECRET]:
                return httpx.Response(401)
        if path.startswith("/pubkeys/"):
            tid = path.rsplit("/", 1)[1]
            self.lookups[tid] = self.lookups.get(tid, 0) + 1
            if tid in self.lookup_timeout and self.lookups[tid] > self.lookup_timeout[tid]:
                raise httpx.ReadTimeout("read timed out")
            if tid == GW_ID:
                return httpx.Response(200, text=self.registered.hex()) if self.registered else httpx.Response(404)
            return httpx.Response(200, text=bytes(self.people[tid].public_key).hex()) if tid in self.people else httpx.Response(404)
        if path.startswith("/capabilities/"):
            tid = path.rsplit("/", 1)[1]
            return httpx.Response(200, text=self.caps.get(tid, "text,image,file")) if tid in self.people else httpx.Response(404)
        if path == "/credits":
            return httpx.Response(200, text=str(self.credits))
        if path in ("/send_e2e", "/send_e2e_bulk", "/send_simple") and self.answer == "refused":
            raise httpx.ConnectError("connection refused")
        if path in ("/send_e2e", "/send_e2e_bulk") and self.basic or path == "/send_simple" and not self.basic:
            return httpx.Response(400)  # "… or the account is not set up for … mode"
        if path == "/send_simple":
            form = {k: v[0] for k, v in parse_qs(req.content.decode()).items()}
            if form.get("from") != GW_ID or form.get("secret") != SECRET:
                return httpx.Response(401)
            if self.status or form["to"] in self.bulk_errors:
                return httpx.Response(self.status or self.bulk_errors[form["to"]])
            if form["to"] not in self.people:
                return httpx.Response(400)
            self.received.append((form["to"], form["text"]))
            return self._lost() or httpx.Response(200, text=uuid.uuid4().hex[:16])
        if path == "/send_e2e":
            form = {k: v[0] for k, v in parse_qs(req.content.decode()).items()}
            if form.get("from") != GW_ID or form.get("secret") != SECRET:
                return httpx.Response(401)
            if self.status:
                return httpx.Response(self.status)
            self.received.append((form["to"], self.open(form["to"], bytes.fromhex(form["nonce"]), bytes.fromhex(form["box"]))))
            return self._lost() or httpx.Response(200, text=uuid.uuid4().hex[:16])
        if path == "/send_e2e_bulk":
            if self.status:
                return httpx.Response(self.status)
            out = []
            for item in json.loads(req.content):
                if item["to"] in self.bulk_errors:
                    out.append({"errorCode": self.bulk_errors[item["to"]]})
                    continue
                self.received.append((item["to"], self.open(item["to"], base64.b64decode(item["nonce"]), base64.b64decode(item["box"]))))
                out.append({"messageId": uuid.uuid4().hex[:16]})
            return self._lost() or httpx.Response(200, json=out)
        return httpx.Response(404)


    def _lost(self) -> httpx.Response | None:
        """The message arrived – its answer does not."""
        if self.answer == "timeout":
            raise httpx.ReadTimeout("read timed out")
        if self.answer == "garbage":
            return httpx.Response(200, text="<html>proxy</html>")
        return None


@pytest.fixture
def gw(monkeypatch):
    g = FakeGateway()
    monkeypatch.setattr(threema, "transport", httpx.MockTransport(g.handler))
    return g


async def _set_up(c, g: FakeGateway, **extra) -> dict:
    r = await c.put("/api/admin/notify/threema", json={"enabled": True, "gateway_id": GW_ID, "secret": SECRET, "private_key": bytes(g.gw_key).hex(), **extra})
    assert r.status_code == 200, r.text
    return r.json()


def _code(r: httpx.Response) -> str:
    return r.json()["detail"]["code"]


async def _threema_channel(c, name: str = "Threema SOC") -> str:
    r = await c.post("/api/admin/notify/channels", json={"name": name, "type": "threema"})
    assert r.status_code == 200, r.text
    return r.json()["id"]


async def _verified(c, g: FakeGateway, cid: str, tid: str) -> str:
    """A recipient added and confirmed with the code the fake phone received."""
    if tid not in g.people:
        g.person(tid)
    r = await c.post(f"/api/admin/notify/channels/{cid}/threema", json={"threema_id": tid.lower(), "label": "Bereitschaft"})
    assert r.status_code == 200, r.text
    rid = next(x["id"] for x in r.json()["items"] if x["threema_id"] == tid)
    r = await c.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/code", json={"lang": "de"})
    assert r.status_code == 200, r.text
    code = re.search(r"ist (\d{6})\.", g.texts(tid)[-1]).group(1)
    r = await c.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/verify", json={"code": code})
    assert r.status_code == 200, r.text
    return rid


async def _unpause():
    async with db.session() as s:
        await s.execute(update(NotifyChannel).values(next_try_at=datetime.now(UTC) - timedelta(seconds=1)))
        await s.commit()


async def _recipient(rid: str) -> NotifyThreemaRecipient:
    async with db.session() as s:
        return await s.get(NotifyThreemaRecipient, uuid.UUID(rid))


# ---------------------------------------------------------------- the container and its encryption


def test_text_container_padding_and_crypto_round_trip_with_pynacl():
    ours, theirs = PrivateKey.generate(), PrivateKey.generate()
    for text in ("", "a", "Grüezi – Lücke 🛡️", "x" * threema.TEXT_MAX):
        container = threema.text_container(text)
        assert container[0] == threema.TYPE_TEXT
        n = container[-1]
        assert 1 <= n <= 255 and container[-n:] == bytes([n]) * n and len(container) - 1 >= threema.PAD_MIN_TOTAL
        nonce, box = threema.encrypt(container, bytes(ours), bytes(theirs.public_key))
        assert len(nonce) == 24 and len(box) * 2 <= threema.BOX_MAX
        # the recipient opens it with its private key and our public key – and so does our own decrypt()
        assert Box(theirs, ours.public_key).decrypt(box, nonce) == container
        assert threema.open_container(threema.decrypt(nonce, box, bytes(theirs), bytes(ours.public_key))) == (1, text.encode())
    # a fresh nonce and random padding every time
    a, b = threema.encrypt(threema.text_container("x"), bytes(ours), bytes(theirs.public_key)), threema.encrypt(threema.text_container("x"), bytes(ours), bytes(theirs.public_key))
    assert a[0] != b[0]
    assert threema.padding(40, 1) == b"\x01" and threema.padding(2, 1) == bytes([30]) * 30
    with pytest.raises(threema.ThreemaError, match="too_long"):
        threema.text_container("x" * (threema.TEXT_MAX + 1))
    with pytest.raises(ValueError):
        threema.open_container(b"\x01abc\x05")
    with pytest.raises(ValueError):
        threema.decrypt(a[0], a[1], bytes(PrivateKey.generate()), bytes(ours.public_key))
    # long text is cut on a character, marked
    cut = threema.cut_text("ü" * 3000)
    assert len(cut.encode()) <= threema.TEXT_MAX and cut.endswith("…")


def test_keys_ids_and_secrets_are_checked():
    k = PrivateKey.generate()
    assert threema.parse_private_key(bytes(k).hex()) == bytes(k)
    assert threema.parse_private_key(f"private:{bytes(k).hex().upper()}") == bytes(k)
    for bad in ("", "0" * 64, "ab" * 31, "zz" * 32, "public:" + "ab" * 32):
        with pytest.raises(ValueError):
            threema.parse_private_key(bad)
    assert threema.public_of(bytes(k)) == bytes(k.public_key)
    assert threema.valid_id(" anna1234 ") == "ANNA1234" and threema.valid_id("ANNA123") is None and threema.valid_id("ANNA-123") is None
    assert threema.person_id(GW_ID) is None and threema.gateway_id_ok(GW_ID) == GW_ID and threema.gateway_id_ok(ANNA) is None
    gw_ = threema.Gateway(GW_ID, SECRET, bytes(k))
    assert SECRET in gw_.secrets() and bytes(k).hex() in gw_.secrets() and SECRET not in repr(gw_)


def test_feed_text_cannot_start_threema_markup_or_a_mention():
    evil = "*fett* _kursiv_ ~weg~ @[ANNA1234] ‮kehrt\r\nX-Evil: 1 zwei"
    p = threema.plain(evil)
    assert not any(c in p for c in "*_~\r\n ‮") and "@[" not in p
    assert "fett" in p and "ANNA1234" in p
    assert threema.bold(p).startswith("*") and threema.bold("") == ""
    assert threema.link("javascript:alert(1)") == "" and threema.link("ftp://x") == ""
    assert threema.link("https://x.example/a b*c~d") == "https://x.example/a%20b%2Ac%7Ed"
    stories = [
        notify.Story(
            id=str(uuid.uuid4()),
            title=f"*Lücke {n}* @[ANNA1234] _x_",
            summary="Was *passiert* ist. " * 40,
            url=f"https://news.example.org/{n}",
            severity="critical",
            source="Feed ~x~",
            published_at=datetime.now(UTC),
            cves=["CVE-2026-0001"],
        )
        for n in range(30)
    ]
    one = notify.render_threema("Regel *x*", stories[:1], 1, "de")
    assert one.startswith("*") and "@[ANNA1234]" not in one and "*Lücke" not in one and "Regel ∗x∗" in one
    many = notify.render_threema("Regel", stories, 30, "de")
    assert len(many.encode()) <= threema.TEXT_MAX and "weitere" in many


# ---------------------------------------------------------------- the Gateway (admin)


async def test_gateway_secrets_are_encrypted_never_returned_nor_audited(admin_client, gw):
    r = await admin_client.get("/api/admin/notify/threema")
    assert r.status_code == 200 and r.json()["enabled"] is False and r.json()["ready"] is False
    # switched on without what it needs: refused
    r = await admin_client.put("/api/admin/notify/threema", json={"enabled": True, "gateway_id": GW_ID})
    assert r.status_code == 422 and _code(r) == "threema_incomplete"
    r = await admin_client.put("/api/admin/notify/threema", json={"gateway_id": "COBENWS1"})
    assert r.status_code == 422 and _code(r) == "threema_gateway_id_invalid"
    r = await admin_client.put("/api/admin/notify/threema", json={"gateway_id": GW_ID, "secret": "kurz"})
    assert r.status_code == 422 and _code(r) == "threema_secret_invalid"
    out = await _set_up(admin_client, gw)
    priv = bytes(gw.gw_key).hex()
    assert out["ready"] and out["secret_set"] and out["private_key_set"] and out["public_key"] == bytes(gw.gw_key.public_key).hex()
    listed = (await admin_client.get("/api/admin/notify/threema")).text
    for x in (SECRET, priv):
        assert x not in json.dumps(out) and x not in listed
    async with db.session() as s:
        cfg = await settings_store.get(s, threema.SECTION)
        assert decrypt_str(cfg["secret_enc"]) == SECRET and decrypt_str(cfg["private_key_enc"]) == priv
        assert SECRET not in json.dumps(cfg) and priv not in json.dumps(cfg)
        audit = json.dumps([[a.action, a.details] for a in await s.scalars(select(AuditEntry))], default=str)
    assert "settings.changed" in audit and SECRET not in audit and priv not in audit
    # a stored private key is replaced only on purpose (the UI asks first)
    other = PrivateKey.generate()
    r = await admin_client.put("/api/admin/notify/threema", json={"enabled": True, "gateway_id": GW_ID, "private_key": bytes(other).hex(), "rev": out["rev"]})
    assert r.status_code == 409 and _code(r) == "threema_key_exists"
    r = await admin_client.post("/api/admin/notify/threema/keypair", json={"rev": out["rev"]})
    assert r.status_code == 409 and _code(r) == "threema_key_exists"
    # an older form is refused (another admin saved meanwhile)
    r = await admin_client.put("/api/admin/notify/threema", json={"enabled": False, "gateway_id": GW_ID, "rev": out["rev"] - 1})
    assert r.status_code == 409 and _code(r) == "stale"


async def test_a_generated_private_key_is_shown_exactly_once_and_never_audited(admin_client, gw, caplog):
    r = await admin_client.post("/api/admin/notify/threema/keypair", json={})
    assert r.status_code == 200, r.text
    pub = r.json()["public_key"]
    async with db.session() as s:
        priv = decrypt_str((await settings_store.get(s, threema.SECTION))["private_key_enc"])
        audit = json.dumps([a.details for a in await s.scalars(select(AuditEntry))], default=str)
    # the one answer that carries it – in the form Threema's tools read; never again, never in the audit log or a log
    assert r.json()["private_key"] == f"private:{priv}" and threema.parse_private_key(r.json()["private_key"]).hex() == priv
    assert threema.public_of(bytes.fromhex(priv)).hex() == pub
    assert priv not in (await admin_client.get("/api/admin/notify/threema")).text and priv not in audit and priv not in caplog.text
    assert r.json()["key_replaced"] is False  # the first key: nothing to hold
    # before the ID is requested a new pair is fine – but it holds every send until "Prüfen" confirms it
    r2 = await admin_client.post("/api/admin/notify/threema/keypair", json={"replace": True, "rev": r.json()["rev"]})
    assert r2.status_code == 200 and r2.json()["public_key"] != pub and r2.json()["private_key"] != r.json()["private_key"]
    assert r2.json()["key_replaced"] is True


async def test_the_gateway_check_asks_credits_compares_the_key_and_sends_a_test(admin_client, gw):
    gw.person(ANNA)
    await _set_up(admin_client, gw, credit_warn=2000)
    r = await admin_client.post("/api/admin/notify/threema/test", json={})
    assert r.json() == {"ok": True, "mode": "e2e", "credits": 1000, "key_match": True, "sent": None, "key_replaced": False}
    g = (await admin_client.get("/api/admin/notify/threema")).json()
    assert g["credits"] == 1000 and g["credits_low"] is True  # below the admin's threshold
    threema_api.reset()
    r = await admin_client.post("/api/admin/notify/threema/test", json={"to": ANNA.lower(), "lang": "en"})
    assert r.json()["sent"] is True and "Test message from Cobe News" in gw.texts(ANNA)[-1]
    # another key registered at Threema: said so
    gw.registered = bytes(PrivateKey.generate().public_key)
    threema_api.reset()
    assert (await admin_client.post("/api/admin/notify/threema/test", json={})).json()["key_match"] is False
    # rate-limited
    r = await admin_client.post("/api/admin/notify/threema/test", json={})
    assert r.status_code == 429


async def test_the_gateway_check_says_a_refused_secret_without_quoting_it(admin_client, gw, caplog):
    await _set_up(admin_client, gw)
    async with db.session() as s:
        cfg = await settings_store.get(s, threema.SECTION)
        from app.crypto import encrypt_str

        await settings_store.put(s, threema.SECTION, {**cfg, "secret_enc": encrypt_str("wrong-secret-1")})
        await s.commit()
    r = await admin_client.post("/api/admin/notify/threema/test", json={})
    assert r.json()["ok"] is False and r.json()["error"] == "auth"
    assert "wrong-secret-1" not in r.text and "wrong-secret-1" not in caplog.text


async def test_credits_are_asked_every_few_hours_while_on_and_warn_low(admin_client, gw, caplog):
    async with db.session() as s:
        assert await threema.check_credits(s) is None  # off: Threema is not asked
    await _set_up(admin_client, gw)
    gw.credits = 7
    async with db.session() as s:
        assert await threema.check_credits(s) == 7
        assert await threema.check_credits(s) is None  # asked a moment ago
        assert await threema.check_credits(s, now=datetime.now(UTC) + threema.CREDITS_EVERY + timedelta(minutes=1)) == 7
    assert "credits left" in caplog.text
    assert (await admin_client.get("/api/admin/notify/threema")).json()["credits_low"] is True


async def test_the_admin_endpoints_are_for_admins_only(reader_client, gw):
    for method, path in (
        ("GET", "/api/admin/notify/threema"),
        ("PUT", "/api/admin/notify/threema"),
        ("POST", "/api/admin/notify/threema/keypair"),
        ("POST", "/api/admin/notify/threema/test"),
        ("POST", "/api/admin/notify/threema-broadcast/lookup"),
        ("GET", f"/api/admin/notify/channels/{uuid.uuid4()}/threema"),
    ):
        r = await reader_client.request(method, path, json={})
        assert r.status_code == 403, (method, path, r.status_code)
    assert gw.requests == []


# ---------------------------------------------------------------- a "threema" channel: its recipients


async def test_a_recipient_is_verified_by_a_one_time_code_and_its_key_pinned(admin_client, gw):
    await _set_up(admin_client, gw)
    cid = await _threema_channel(admin_client)
    gw.person(ANNA)
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema", json={"threema_id": GW_ID})
    assert r.status_code == 422 and _code(r) == "threema_invalid_id"  # a Gateway ID is nobody's app
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema", json={"threema_id": ANNA})
    rid = r.json()["items"][0]["id"]
    assert r.json()["items"][0]["status"] == "new"
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema", json={"threema_id": ANNA.lower()})
    assert r.status_code in (409, 422) and _code(r) == "threema_exists"
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/verify", json={"code": "123456"})
    assert r.status_code == 409 and _code(r) == "threema_no_code"
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/code", json={"lang": "de"})
    assert r.status_code == 200 and r.json()["items"][0]["status"] == "code_sent"
    text = gw.texts(ANNA)[-1]
    assert "Threema SOC" in text and "Cobe News" in text
    code = re.search(r"ist (\d{6})\.", text).group(1)
    # one code a minute per recipient
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/code", json={"lang": "de"})
    assert r.status_code == 429 and _code(r) == "threema_code_wait"
    wrong = "000000" if code != "000000" else "111111"
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/verify", json={"code": wrong})
    assert r.status_code == 422 and _code(r) == "threema_code_wrong"
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/verify", json={"code": f"{code[:3]} {code[3:]}"})
    assert r.status_code == 200 and r.json()["items"][0]["status"] == "verified"
    rec = await _recipient(rid)
    assert rec.public_key == bytes(gw.people[ANNA].public_key).hex() and rec.gateway_id == GW_ID and rec.code_hash is None
    ch = next(x for x in (await admin_client.get("/api/admin/notify/channels")).json() if x["id"] == cid)
    assert ch["threema"] == {"total": 1, "verified": 1, "paused": 0}
    async with db.session() as s:
        details = [a.details for a in await s.scalars(select(AuditEntry).where(AuditEntry.action == "channel.changed"))]
    assert {"recipient_added", "recipient_verified"} <= {k for d in details for k in d}
    # removed: gone, audited
    r = await admin_client.delete(f"/api/admin/notify/channels/{cid}/threema/{rid}")
    assert r.status_code == 200 and r.json()["items"] == []


async def test_too_many_wrong_codes_end_the_code_and_a_key_changed_meanwhile_is_refused(admin_client, gw):
    await _set_up(admin_client, gw)
    cid = await _threema_channel(admin_client)
    gw.person(ANNA)
    rid = (await admin_client.post(f"/api/admin/notify/channels/{cid}/threema", json={"threema_id": ANNA})).json()["items"][0]["id"]
    await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/code", json={})
    code = re.search(r"ist (\d{6})\.", gw.texts(ANNA)[-1]).group(1)
    wrong = "000000" if code != "000000" else "111111"
    codes = [_code(await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/verify", json={"code": wrong})) for _ in range(threema_channel.CODE_TRIES)]
    assert codes[-1] == "threema_code_exhausted" and set(codes[:-1]) == {"threema_code_wrong"}
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/verify", json={"code": code})
    assert _code(r) == "threema_no_code"
    # a new code – and the ID gets another key before it is confirmed: the code proves nothing about the new key
    async with db.session() as s:
        await s.execute(update(NotifyThreemaRecipient).values(code_sent_at=datetime.now(UTC) - timedelta(minutes=5)))
        await s.commit()
    await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/code", json={})
    code = re.search(r"ist (\d{6})\.", gw.texts(ANNA)[-1]).group(1)
    gw.person(ANNA)
    threema.reset()
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/verify", json={"code": code})
    assert r.status_code == 409 and _code(r) == "threema_key_changed"
    assert (await _recipient(rid)).state == "new"


async def test_codes_need_the_gateway_and_are_limited_per_channel(admin_client, gw, monkeypatch):
    cid = await _threema_channel(admin_client)
    gw.person(ANNA)
    rid = (await admin_client.post(f"/api/admin/notify/channels/{cid}/threema", json={"threema_id": ANNA})).json()["items"][0]["id"]
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/code", json={})
    assert r.status_code == 409 and _code(r) == "threema_not_configured" and gw.requests == []
    await _set_up(admin_client, gw)
    monkeypatch.setattr(threema_channel, "CODES_PER_HOUR", 1)
    assert (await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/code", json={})).status_code == 200
    async with db.session() as s:
        await s.execute(update(NotifyThreemaRecipient).values(code_sent_at=datetime.now(UTC) - timedelta(minutes=5)))
        await s.commit()
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/code", json={})
    assert r.status_code == 429 and _code(r) == "threema_code_limit"


# ---------------------------------------------------------------- a "threema" channel: the round


async def test_the_round_sends_end_to_end_to_verified_recipients_only_once(admin_client, gw):
    await _set_up(admin_client, gw)
    cid = await _threema_channel(admin_client)
    await _verified(admin_client, gw, cid, ANNA)
    gw.person(BERT)
    await admin_client.post(f"/api/admin/notify/channels/{cid}/threema", json={"threema_id": BERT})  # never confirmed
    src = await _source()
    await _rule(admin_client, "Kritisch", [cid], severities=["critical"])
    await _stories(src, "critical", title="*Lücke* @[BERT5678] im ~VPN~")
    assert sum((await _dispatch()).values()) == 1
    got = gw.texts(ANNA)
    assert len(got) == 2  # the code and the story
    assert "Lücke" in got[-1] and "*Lücke*" not in got[-1] and "@[BERT5678]" not in got[-1] and "Kritisch" in got[-1]
    assert gw.texts(BERT) == []
    # nothing new: nothing sent again
    await _dispatch()
    assert len(gw.texts(ANNA)) == 2
    ch = next(x for x in (await admin_client.get("/api/admin/notify/channels")).json() if x["id"] == cid)
    assert ch["last_error"] is None and ch["last_sent_at"]
    # the channel's test message
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/test", json={"lang": "de"})
    assert r.json()["ok"] is True and len(gw.texts(ANNA)) == 3
    async with db.session() as s:
        blob = json.dumps([[x.detail, x.error, x.items, x.refs] for x in await s.scalars(select(DeliveryLog))], default=str)
    assert SECRET not in blob and bytes(gw.gw_key).hex() not in blob


async def test_a_channel_without_a_confirmed_recipient_or_gateway_says_so(admin_client, gw):
    cid = await _threema_channel(admin_client)
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/test", json={"lang": "de"})
    assert r.json()["ok"] is False and r.json()["error"] == "not_configured"
    await _set_up(admin_client, gw)
    from app import notify_api

    notify_api._last_test.clear()  # the test's own rate limit
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/test", json={"lang": "de"})
    assert r.json()["ok"] is False and r.json()["error"] == "no_recipients"
    assert not [q for q in gw.requests if q.url.path.startswith("/send")]


async def test_a_refused_recipient_is_retried_alone_the_others_get_it_once(admin_client, gw):
    await _set_up(admin_client, gw)
    cid = await _threema_channel(admin_client)
    await _verified(admin_client, gw, cid, ANNA)
    await _verified(admin_client, gw, cid, BERT)
    src = await _source()
    await _rule(admin_client, "Alles", [cid], severities=[])
    await _stories(src, "high")
    gw.bulk_errors[BERT] = 429
    await _dispatch()
    ch = next(x for x in (await admin_client.get("/api/admin/notify/channels")).json() if x["id"] == cid)
    assert ch["last_error"].startswith("rate_limited") and ch["next_try_at"] and ch["failures"] == 1
    assert len(gw.texts(ANNA)) == 2 and len(gw.texts(BERT)) == 1  # the codes – and Anna's story
    # the next try (after the pause): only Bert, Anna had it
    gw.bulk_errors.clear()
    await _unpause()
    await _dispatch()
    assert len(gw.texts(ANNA)) == 2 and len(gw.texts(BERT)) == 2
    ch = next(x for x in (await admin_client.get("/api/admin/notify/channels")).json() if x["id"] == cid)
    assert ch["last_error"] is None and ch["failures"] == 0


async def test_a_changed_key_pauses_the_recipient_and_nothing_goes_to_the_new_key(admin_client, gw):
    await _set_up(admin_client, gw)
    cid = await _threema_channel(admin_client)
    rid = await _verified(admin_client, gw, cid, ANNA)
    rid_b = await _verified(admin_client, gw, cid, BERT)
    gw.person(ANNA)  # a new phone without backup – or somebody else
    threema.reset()
    src = await _source()
    await _rule(admin_client, "Alles", [cid], severities=[])
    await _stories(src, "high")
    await _dispatch()
    a = await _recipient(rid)
    assert a.state == "paused" and a.pause_reason == "key_changed"
    assert len(gw.texts(ANNA)) == 1 and len(gw.texts(BERT)) == 2  # Anna only has the code (to the old key)
    assert (await _recipient(rid_b)).state == "verified"
    ch = next(x for x in (await admin_client.get("/api/admin/notify/channels")).json() if x["id"] == cid)
    assert ch["threema"] == {"total": 2, "verified": 1, "paused": 1} and ch["last_error"] is None
    # verified again with a new code: back
    async with db.session() as s:
        await s.execute(update(NotifyThreemaRecipient).values(code_sent_at=datetime.now(UTC) - timedelta(minutes=5)))
        await s.commit()
    await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/code", json={})
    code = re.search(r"ist (\d{6})\.", gw.texts(ANNA)[-1]).group(1)
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/verify", json={"code": code})
    assert r.status_code == 200 and (await _recipient(rid)).state == "verified"


async def test_no_credits_fail_the_channel_and_are_noted(admin_client, gw):
    await _set_up(admin_client, gw)
    cid = await _threema_channel(admin_client)
    await _verified(admin_client, gw, cid, ANNA)
    src = await _source()
    await _rule(admin_client, "Alles", [cid], severities=[])
    await _stories(src, "high")
    gw.status = 402
    await _dispatch()
    ch = next(x for x in (await admin_client.get("/api/admin/notify/channels")).json() if x["id"] == cid)
    assert ch["last_error"].startswith("no_credits") and ch["next_try_at"]
    g = (await admin_client.get("/api/admin/notify/threema")).json()
    assert g["credits"] == 0 and g["credits_low"] is True


async def test_another_gateway_id_pauses_recipients_and_ends_links(admin_client, gw):
    out = await _set_up(admin_client, gw)
    cid = await _threema_channel(admin_client)
    rid = await _verified(admin_client, gw, cid, ANNA)
    u = await add_user("pia")
    async with db.session() as s:
        s.add(PersonThreema(user_id=u.id, threema_id=BERT, status="active", public_key="ab" * 32, gateway_id=GW_ID, linked_at=datetime.now(UTC)))
        await s.commit()
    # the secret belongs to the old ID: typed again
    r = await admin_client.put("/api/admin/notify/threema", json={"enabled": True, "gateway_id": "*OTHERID", "rev": out["rev"]})
    assert r.status_code == 422 and _code(r) == "secret_required"
    r = await admin_client.put("/api/admin/notify/threema", json={"enabled": True, "gateway_id": "*OTHERID", "secret": "another-secret", "rev": out["rev"]})
    assert r.status_code == 200, r.text
    rec = await _recipient(rid)
    assert rec.state == "paused" and rec.pause_reason == "gateway_changed"
    async with db.session() as s:
        link = await s.get(PersonThreema, u.id)
        assert link.status == "ended" and link.ended_reason == "gateway_changed"
        entry = await s.scalar(select(AuditEntry).where(AuditEntry.action == "settings.changed").order_by(AuditEntry.id.desc()).limit(1))
    assert entry.details["recipients_paused"] == 1 and entry.details["links_ended"] == 1
    assert "another-secret" not in json.dumps(entry.details)


# ---------------------------------------------------------------- Threema Broadcast


class FakeBroadcast:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.status = 200
        self.retry_after: str | None = None
        self.answer: str | None = None

    def handler(self, req: httpx.Request) -> httpx.Response:
        assert req.url.scheme == "https" and req.url.host == "broadcast.threema.ch", req.url
        self.requests.append(req)
        if req.headers.get("X-API-Key") != BC_KEY:
            return httpx.Response(401)
        if self.status != 200:
            return httpx.Response(self.status, headers={"Retry-After": self.retry_after} if self.retry_after else {})
        p = req.url.path
        if p == "/api/v1/identities":
            return httpx.Response(200, json={"identities": [{"id": "ident01", "threemaId": "*BCAST01", "name": "SOC ‮Broadcast"}]})
        if p == "/api/v1/identities/ident01/distribution_lists":
            return httpx.Response(200, json={"distributionLists": [{"id": "list01", "name": "Bereitschaft"}]})
        if p == "/api/v1/identities/ident01/groups":
            return httpx.Response(200, json={"groups": [{"id": "grp01", "name": "SOC", "state": "active"}, {"id": "grp02", "name": "Alt", "state": "dissolved"}]})
        if p.endswith("/chat") and req.method == "POST":
            if self.answer == "garbage":  # it went out – the answer is unreadable
                return httpx.Response(201, text="<html>proxy</html>")
            return httpx.Response(201, json={"uid": "msg01"})
        return httpx.Response(404)


@pytest.fixture
def bcast(monkeypatch):
    b = FakeBroadcast()
    monkeypatch.setattr(threema_broadcast, "transport", httpx.MockTransport(b.handler))
    return b


async def test_broadcast_picker_channel_secrecy_and_sending(admin_client, bcast):
    r = await admin_client.post("/api/admin/notify/threema-broadcast/lookup", json={"api_key": BC_KEY})
    # an identity has no name at Threema: the picker shows its Threema ID
    assert r.json() == {"ok": True, "identities": [{"id": "ident01", "threema_id": "*BCAST01", "name": ""}]}
    threema_api.reset()
    r = await admin_client.post("/api/admin/notify/threema-broadcast/lookup", json={"api_key": BC_KEY, "identity": "ident01"})
    assert r.json() == {"ok": True, "lists": [{"id": "list01", "name": "Bereitschaft"}], "groups": [{"id": "grp01", "name": "SOC"}]}
    assert all(q.method == "GET" for q in bcast.requests)  # looking up sends nothing
    body = {"name": "Threema Liste", "type": "threema_bc", "api_key": BC_KEY, "bc_identity": "ident01", "bc_kind": "list", "bc_target": "list01", "bc_target_name": "Bereitschaft"}
    r = await admin_client.post("/api/admin/notify/channels", json={**body, "bc_target": "../x"})
    assert r.status_code == 422 and _code(r) == "bc_target_invalid"
    r = await admin_client.post("/api/admin/notify/channels", json={**body, "api_key": "kurz"})
    assert r.status_code == 422 and _code(r) == "api_key_invalid"
    r = await admin_client.post("/api/admin/notify/channels", json=body)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["api_key_set"] and out["bc_target"] == "list01" and BC_KEY not in r.text
    assert BC_KEY not in (await admin_client.get("/api/admin/notify/channels")).text
    async with db.session() as s:
        ch = await s.get(NotifyChannel, uuid.UUID(out["id"]))
        assert decrypt_str(ch.secrets["api_key"]) == BC_KEY and BC_KEY not in json.dumps(ch.config)
    # the stored key looks up without being sent back
    threema_api.reset()
    r = await admin_client.post("/api/admin/notify/threema-broadcast/lookup", json={"channel_id": out["id"]})
    assert r.json()["ok"] is True
    src = await _source()
    await _rule(admin_client, "Alles", [out["id"]], severities=[], lang="en")
    await _stories(src, "critical", title="*Gap* @[ANNA1234]")
    assert sum((await _dispatch()).values()) == 1
    post = bcast.requests[-1]
    assert post.method == "POST" and post.url.path == "/api/v1/identities/ident01/distribution_lists/list01/chat"
    sent = json.loads(post.content)
    assert sent["type"] == "text" and set(sent["body"]) == {"en"} and "*Gap*" not in sent["body"]["en"] and "@[ANNA1234]" not in sent["body"]["en"]
    # refused for now: rate_limited with Threema's pause
    bcast.status, bcast.retry_after = 429, "120"
    r = await admin_client.post(f"/api/admin/notify/channels/{out['id']}/test", json={"lang": "de"})
    assert r.json()["ok"] is False and r.json()["error"] == "rate_limited"
    async with db.session() as s:
        blob = json.dumps([[x.detail, x.error] for x in await s.scalars(select(DeliveryLog))], default=str)
    assert BC_KEY not in blob


def test_broadcast_daily_budget_stops_before_threema_does():
    now = datetime(2026, 12, 8, 12, tzinfo=UTC)
    for _ in range(threema_broadcast.DAILY_BUDGET):
        threema_broadcast._spend(BC_KEY, now)
    with pytest.raises(threema_broadcast.BroadcastError) as e:
        threema_broadcast._spend(BC_KEY, now)
    assert e.value.code == "rate_limited" and e.value.retry_after and e.value.retry_after > 11 * 3600
    threema_broadcast._spend(BC_KEY, now + timedelta(days=1))  # the next day: again
    assert BC_KEY not in json.dumps(list(threema_broadcast._spent))


# ---------------------------------------------------------------- the personal way


async def _personal_on():
    """Teams on, the Threema way allowed (and the others, as test_personal's _switch does) – two hours ago."""
    at = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
    async with db.session() as s:
        await settings_store.put(s, "teams", {"enabled": True, "welcome_mail": False, **{f"personal_{w}": True for w in personal.WAYS}, **{f"personal_{w}_since": at for w in personal.WAYS}})
        await s.commit()


async def _link(c, g: FakeGateway, tid: str) -> None:
    if tid not in g.people:
        g.person(tid)
    r = await c.post("/api/me/threema/link", json={"threema_id": tid, "lang": "de"})
    assert r.status_code == 200, r.text
    code = re.search(r"Cobe News: (\d{4} \d{4})", g.texts(tid)[-1]).group(1)
    r = await c.post("/api/me/threema/confirm", json={"code": code})
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "active"


async def test_a_person_links_their_own_id_by_code_and_can_unlink(admin_client, reader_client, gw):
    r = await reader_client.get("/api/me/threema")
    assert r.json()["available"] is False and r.json()["reason"] == "teams_off"
    await _personal_on()
    assert (await reader_client.get("/api/me/threema")).json()["reason"] == "not_set_up"
    await _set_up(admin_client, gw)
    r = await reader_client.post("/api/me/threema/link", json={"threema_id": GW_ID})
    assert r.status_code == 422 and _code(r) == "threema_id_invalid"
    r = await reader_client.post("/api/me/threema/link", json={"threema_id": "NOBODY12"})
    assert r.status_code == 422 and _code(r) == "threema_id_unknown"
    gw.person(ANNA)
    gw.caps[ANNA] = "image"
    r = await reader_client.post("/api/me/threema/link", json={"threema_id": ANNA})
    assert r.status_code == 422 and _code(r) == "threema_no_text"
    gw.caps[ANNA] = "text"
    r = await reader_client.post("/api/me/threema/link", json={"threema_id": ANNA.lower(), "lang": "de"})
    assert r.status_code == 200 and r.json()["state"] == "waiting" and r.json()["threema_id"] == ANNA
    r = await reader_client.post("/api/me/threema/confirm", json={"code": "0000 0000"})
    assert r.status_code == 422 and _code(r) == "threema_code_wrong"
    code = re.search(r"(\d{4} \d{4})", gw.texts(ANNA)[-1]).group(1)
    r = await reader_client.post("/api/me/threema/confirm", json={"code": code})
    assert r.status_code == 200 and r.json()["state"] == "active"
    async with db.session() as s:
        link = await s.get(PersonThreema, reader_client.user.id)
        assert link.public_key == bytes(gw.people[ANNA].public_key).hex() and link.code_hash is None
    # nobody else links the same ID
    other = await add_user("otto")
    async with make_client() as c2:
        await sign_in(c2, other)
        r = await c2.post("/api/me/threema/link", json={"threema_id": ANNA})
        assert r.status_code == 409 and _code(r) == "threema_id_taken"
    # the test message, then unlinked: the way is off as well
    r = await reader_client.post("/api/me/threema/test", json={"lang": "de"})
    assert r.json() == {"ok": True} and "Testnachricht" in gw.texts(ANNA)[-1]
    async with db.session() as s:
        s.add(PersonNotify(user_id=reader_client.user.id, kinds=list(personal.KINDS), min_severity="info", state_email={}, state_desktop={}, state_teams={}, threema_on=True))
        await s.commit()
    r = await reader_client.delete("/api/me/threema")
    assert r.json()["state"] == "none"
    async with db.session() as s:
        assert (await s.get(PersonNotify, reader_client.user.id)).threema_on is False


async def test_link_codes_are_rate_limited_per_person(admin_client, reader_client, gw, monkeypatch):
    await _personal_on()
    await _set_up(admin_client, gw)
    gw.person(ANNA)
    monkeypatch.setattr(threema_link, "LINKS_PER_USER", (2, 3600.0))
    for _ in range(2):
        assert (await reader_client.post("/api/me/threema/link", json={"threema_id": ANNA})).status_code == 200
    r = await reader_client.post("/api/me/threema/link", json={"threema_id": ANNA})
    assert r.status_code == 429 and _code(r) == "too_many_requests"
    assert len(gw.texts(ANNA)) == 2


async def test_the_way_needs_a_link_and_sends_vendor_news_once_to_the_pinned_key(admin_client, reader_client, gw):
    from test_personal import _dispatch as personal_dispatch
    from test_personal import _event, _team

    await _personal_on()
    await _set_up(admin_client, gw)
    me = reader_client.user
    await _team([me])
    body = {"threema_on": True, "kinds": ["vendor_vuln"], "min_severity": "info", "lang": "de"}
    r = await reader_client.put("/api/me/vendor-notify", json=body)
    assert r.status_code == 409 and _code(r) == "threema_link_required"
    await _link(reader_client, gw, ANNA)
    r = await reader_client.put("/api/me/vendor-notify", json=body)
    assert r.status_code == 200, r.text
    out = r.json()["threema"]
    assert out["on"] and out["linked"] and out["threema_id"] == ANNA and r.json()["allowed"]["threema"] is True
    await _event("panos", title="*Lücke* @[BERT5678]")
    await personal_dispatch()
    got = gw.texts(ANNA)
    assert len(got) == 2 and "Lücke" in got[-1] and "*Lücke*" not in got[-1] and "@[BERT5678]" not in got[-1]
    await personal_dispatch()
    assert len(gw.texts(ANNA)) == 2  # exactly once
    # the key changes: nothing goes to the new one, the link ends, the way says why
    gw.person(ANNA)
    threema.reset()
    await _event("panos")
    await personal_dispatch()
    assert len(gw.texts(ANNA)) == 2
    async with db.session() as s:
        link = await s.get(PersonThreema, me.id)
        assert link.status == "ended" and link.ended_reason == "key_changed"
    mine = (await reader_client.get("/api/me/vendor-notify")).json()["threema"]
    assert mine["linked"] is False and mine["state"]["last_error"].startswith("key_changed")
    link_out = (await reader_client.get("/api/me/threema")).json()
    assert link_out["state"] == "ended" and link_out["ended_reason"] == "key_changed"


async def test_the_way_is_there_only_while_allowed_and_the_gateway_is_on(admin_client, reader_client, gw):
    async with db.session() as s:
        assert (await personal.allowed(s))["threema"] is False
    await _personal_on()
    async with db.session() as s:
        assert (await personal.allowed(s))["threema"] is False  # no Gateway yet
    await _set_up(admin_client, gw)
    async with db.session() as s:
        assert (await personal.allowed(s))["threema"] is True
    t = (await admin_client.get("/api/admin/teams/settings")).json()
    assert t["personal_threema"] is True and t["threema_ready"] is True
    r = await admin_client.put("/api/admin/teams/settings", json={"enabled": True, "personal_threema": False, "rev": t["rev"]})
    assert r.status_code == 200 and r.json()["personal_threema"] is False
    async with db.session() as s:
        assert (await personal.allowed(s))["threema"] is False


async def test_security_stories_by_threema_once_and_none_without_a_link(admin_client, reader_client, gw):
    from test_rule_filters import _news

    from app import personal_news

    await _personal_on()
    async with db.session() as s:
        cur = await settings_store.get(s, "teams")
        await settings_store.put(s, "teams", {**cur, "personal_news": True})
        await s.commit()
    await _set_up(admin_client, gw)
    body = {"threema_on": True, "severities": [], "sources": [], "topics": [], "systems": [], "keywords": [], "exclude": [], "lang": "de"}
    r = await reader_client.put("/api/me/news-notify", json=body)
    assert r.status_code == 409 and _code(r) == "threema_link_required"
    await _link(reader_client, gw, ANNA)
    r = await reader_client.put("/api/me/news-notify", json=body)
    assert r.status_code == 200, r.text
    assert r.json()["threema"]["on"] and r.json()["allowed"]["threema"] is True
    src = await _source()
    await _news(src, "*Kritische* Lücke @[BERT5678] in PAN-OS")
    async with db.session() as s:
        assert await personal_news.dispatch(s) == {"sent": 1}
    got = gw.texts(ANNA)
    assert len(got) == 2 and "Lücke" in got[-1] and "*Kritische*" not in got[-1] and "@[BERT5678]" not in got[-1] and "Security-Meldungen" in got[-1]
    # unlinked: the way is off, nothing more goes to the ID
    assert (await reader_client.delete("/api/me/threema")).status_code == 200
    assert (await reader_client.get("/api/me/news-notify")).json()["threema"]["on"] is False
    await _news(src, "Noch eine Lücke")
    async with db.session() as s:
        await personal_news.dispatch(s)
    assert len(gw.texts(ANNA)) == 2


# ---------------------------------------------------------------- the migration


async def test_migration_0050_down_and_up():
    from alembic import command
    from sqlalchemy import inspect

    def shape(conn):  # noqa: ANN001, ANN202
        i = inspect(conn)
        return set(i.get_table_names()), {c["name"] for c in i.get_columns("person_notify")}, {c["name"] for c in i.get_columns("person_news")}

    def down(conn):  # noqa: ANN001, ANN202
        command.downgrade(db.alembic_config(conn), "0049")
        return shape(conn)

    def up(conn):  # noqa: ANN001, ANN202
        command.upgrade(db.alembic_config(conn), "head")
        return shape(conn)

    async with db.session() as s:
        s.add(NotifyChannel(name="T", type="threema", config={}, secrets={}, target="https://msgapi.threema.ch:443"))
        await s.commit()
    async with db.engine().begin() as conn:
        tables, pn, news_cols = await conn.run_sync(down)
    assert "notify_threema_recipients" not in tables and "person_threema" not in tables
    assert "threema_on" not in pn and not any(c.startswith("threema_") for c in news_cols)
    async with db.session() as s:
        assert await s.scalar(select(func.count()).select_from(NotifyChannel)) == 0  # no channel of a type the old app does not know
    async with db.engine().begin() as conn:
        tables, pn, news_cols = await conn.run_sync(up)
    assert {"notify_threema_recipients", "person_threema"} <= tables and "threema_on" in pn and "threema_claim_at" in news_cols


# ---------------------------------------------------------------- review fixes (0.1.61)


async def _check(c) -> dict:
    threema_api.reset()
    r = await c.post("/api/admin/notify/threema/test", json={})
    assert r.status_code == 200, r.text
    return r.json()


async def test_a_confirmed_key_in_use_cannot_be_replaced_and_a_replaced_key_holds_sending(admin_client, gw):
    out = await _set_up(admin_client, gw)
    assert out["key_confirmed"] is False and out["key_replaced"] is False
    assert (await _check(admin_client))["key_match"] is True
    g = (await admin_client.get("/api/admin/notify/threema")).json()
    assert g["key_confirmed"] is True and g["ready"] is True
    # the key of the switched-on Gateway, confirmed at Threema: never replaced – Threema would not take a new one
    other = PrivateKey.generate()
    r = await admin_client.put("/api/admin/notify/threema", json={"enabled": True, "gateway_id": GW_ID, "private_key": bytes(other).hex(), "replace_key": True, "rev": g["rev"]})
    assert r.status_code == 409 and _code(r) == "threema_key_in_use"
    r = await admin_client.post("/api/admin/notify/threema/keypair", json={"replace": True, "rev": g["rev"]})
    assert r.status_code == 409 and _code(r) == "threema_key_in_use"
    # the same key typed again is no replacement
    r = await admin_client.put("/api/admin/notify/threema", json={"enabled": True, "gateway_id": GW_ID, "private_key": bytes(gw.gw_key).hex(), "rev": g["rev"]})
    assert r.status_code == 200 and r.json()["key_confirmed"] is True
    # switched off first, then replaced on purpose: held until "Prüfen" sees the new key at Threema
    r = await admin_client.put("/api/admin/notify/threema", json={"enabled": False, "gateway_id": GW_ID, "rev": r.json()["rev"]})
    r = await admin_client.post("/api/admin/notify/threema/keypair", json={"replace": True, "rev": r.json()["rev"]})
    assert r.status_code == 200 and r.json()["key_replaced"] is True and r.json()["key_confirmed"] is False
    new_priv = r.json()["private_key"]
    r = await admin_client.put("/api/admin/notify/threema", json={"enabled": True, "gateway_id": GW_ID, "rev": r.json()["rev"]})
    assert r.status_code == 200 and r.json()["enabled"] is True and r.json()["ready"] is False
    cid = await _threema_channel(admin_client)
    from app import notify_api

    notify_api._last_test.clear()
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/test", json={"lang": "de"})
    assert r.json()["ok"] is False and r.json()["error"] == "not_configured"
    # Threema still has the old key: still held
    check = await _check(admin_client)
    assert check["key_match"] is False and check["key_replaced"] is True
    assert (await admin_client.get("/api/admin/notify/threema")).json()["ready"] is False
    # the new key registered (a new Gateway ID in real life): "Prüfen" releases it
    gw.gw_key = PrivateKey(threema.parse_private_key(new_priv))
    gw.registered = bytes(gw.gw_key.public_key)
    check = await _check(admin_client)
    assert check["key_match"] is True and check["key_replaced"] is False
    g = (await admin_client.get("/api/admin/notify/threema")).json()
    assert g["ready"] is True and g["key_confirmed"] is True and g["key_replaced"] is False
    async with db.session() as s:
        audit = json.dumps([a.details for a in await s.scalars(select(AuditEntry))], default=str)
    assert new_priv.split(":")[1] not in audit


async def test_a_send_whose_answer_is_lost_is_counted_as_sent_never_sent_twice(admin_client, gw, caplog):
    await _set_up(admin_client, gw)
    cid = await _threema_channel(admin_client)
    await _verified(admin_client, gw, cid, ANNA)
    await _verified(admin_client, gw, cid, BERT)
    src = await _source()
    await _rule(admin_client, "Alles", [cid], severities=[])
    for answer in ("timeout", "garbage"):
        await _stories(src, "high", title=f"Lücke {answer}")
        gw.answer = answer
        await _dispatch()
        gw.answer = None
        ch = next(x for x in (await admin_client.get("/api/admin/notify/channels")).json() if x["id"] == cid)
        assert ch["last_error"] is None and ch["failures"] == 0, answer
        await _unpause()
        await _dispatch()
        assert sum(f"Lücke {answer}" in t for t in gw.texts(ANNA)) == 1, answer  # arrived once – not sent again
        assert sum(f"Lücke {answer}" in t for t in gw.texts(BERT)) == 1, answer
    assert "counted as sent" in caplog.text
    # nothing arrived at all (the connection refused): sent again on the next try
    await _stories(src, "high", title="Lücke refused")
    gw.answer = "refused"
    await _dispatch()
    ch = next(x for x in (await admin_client.get("/api/admin/notify/channels")).json() if x["id"] == cid)
    assert ch["last_error"].startswith("connection") and ch["failures"] == 1
    gw.answer = None
    await _unpause()
    await _dispatch()
    assert sum("Lücke refused" in t for t in gw.texts(ANNA)) == 1 and sum("Lücke refused" in t for t in gw.texts(BERT)) == 1


async def test_a_broadcast_whose_answer_is_unreadable_is_not_posted_to_the_list_again(admin_client, bcast):
    body = {"name": "Threema Liste", "type": "threema_bc", "api_key": BC_KEY, "bc_identity": "ident01", "bc_kind": "group", "bc_target": "grp01"}
    cid = (await admin_client.post("/api/admin/notify/channels", json=body)).json()["id"]
    src = await _source()
    await _rule(admin_client, "Alles", [cid], severities=[])
    await _stories(src, "high")
    bcast.answer = "garbage"
    await _dispatch()
    await _unpause()
    await _dispatch()
    posts = [q for q in bcast.requests if q.method == "POST"]
    assert len(posts) == 1
    ch = next(x for x in (await admin_client.get("/api/admin/notify/channels")).json() if x["id"] == cid)
    assert ch["last_error"] is None


async def test_a_refused_send_neither_pauses_recipients_nor_ends_links(admin_client, reader_client, gw):
    await _set_up(admin_client, gw)
    cid = await _threema_channel(admin_client)
    rid = await _verified(admin_client, gw, cid, ANNA)
    rid_b = await _verified(admin_client, gw, cid, BERT)
    src = await _source()
    await _rule(admin_client, "Alles", [cid], severities=[])
    await _stories(src, "high")
    # the sender is not ready for end-to-end (HTTP 400 for the request) – or for one item: nobody's fault but ours
    gw.bulk_errors[BERT] = 400
    await _dispatch()
    assert (await _recipient(rid)).state == "verified" and (await _recipient(rid_b)).state == "verified"
    assert (await _recipient(rid_b)).last_error == "refused"
    ch = next(x for x in (await admin_client.get("/api/admin/notify/channels")).json() if x["id"] == cid)
    assert ch["last_error"].startswith("http") and ch["failures"] == 1
    gw.bulk_errors.clear()
    gw.status = 400
    await _unpause()
    await _dispatch()
    assert (await _recipient(rid_b)).state == "verified"
    # the personal way: a refused code says so, a refused message does not end the link
    await _personal_on()
    gw.status = None
    await _link(reader_client, gw, "CARL1234")
    gw.status = 400
    r = await reader_client.post("/api/me/threema/test", json={"lang": "de"})
    assert r.json()["ok"] is False and r.json()["error"] == "http"
    async with db.session() as s:
        assert (await s.get(PersonThreema, reader_client.user.id)).status == "active"
    gw.person("DORA1234")
    async with make_client() as c2:
        await sign_in(c2, await add_user("dora"))
        r = await c2.post("/api/me/threema/link", json={"threema_id": "DORA1234"})
        assert r.status_code == 502 and _code(r) == "threema_refused"


async def test_another_gateway_id_ends_waiting_codes(admin_client, gw):
    out = await _set_up(admin_client, gw)
    cid = await _threema_channel(admin_client)
    gw.person(ANNA)
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema", json={"threema_id": ANNA})
    rid = r.json()["items"][0]["id"]
    await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/code", json={"lang": "de"})
    code = re.search(r"ist (\d{6})\.", gw.texts(ANNA)[-1]).group(1)
    r = await admin_client.put("/api/admin/notify/threema", json={"enabled": True, "gateway_id": "*OTHERID", "secret": "another-secret", "rev": out["rev"]})
    assert r.status_code == 200
    rec = await _recipient(rid)
    assert rec.code_hash is None and rec.code_key is None
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/verify", json={"code": code})
    assert r.status_code == 409 and _code(r) == "threema_no_code"


async def test_an_unreadable_gateway_secret_is_a_409_not_a_500(admin_client, reader_client, gw):
    await _set_up(admin_client, gw)
    cid = await _threema_channel(admin_client)
    gw.person(ANNA)
    rid = (await admin_client.post(f"/api/admin/notify/channels/{cid}/threema", json={"threema_id": ANNA})).json()["items"][0]["id"]
    await _personal_on()
    await _link(reader_client, gw, BERT)
    async with db.session() as s:
        cfg = await settings_store.get(s, threema.SECTION)
        await settings_store.put(s, threema.SECTION, {**cfg, "secret_enc": "not-a-ciphertext"})
        await s.commit()
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/code", json={"lang": "de"})
    assert r.status_code == 409 and _code(r) == "threema_not_configured"
    r = await reader_client.post("/api/me/threema/test", json={"lang": "de"})
    assert r.status_code == 409 and _code(r) == "not_configured"


async def test_two_first_link_starts_at_once_do_not_fail(admin_client, reader_client, gw):
    import asyncio

    await _personal_on()
    await _set_up(admin_client, gw)
    gw.person(ANNA)
    a, b = await asyncio.gather(
        reader_client.post("/api/me/threema/link", json={"threema_id": ANNA}),
        reader_client.post("/api/me/threema/link", json={"threema_id": ANNA}),
    )
    assert {a.status_code, b.status_code} <= {200, 409}, (a.text, b.text)
    assert 200 in (a.status_code, b.status_code)
    async with db.session() as s:
        assert (await s.get(PersonThreema, reader_client.user.id)).status == "waiting"


async def test_two_messages_of_one_round_keep_both_marks(admin_client, gw):
    await _set_up(admin_client, gw)
    cid = await _threema_channel(admin_client)
    rid = await _verified(admin_client, gw, cid, ANNA)
    async with db.session() as s:
        t = await notify.prepare(s, await s.get(NotifyChannel, uuid.UUID(cid)))
    for key in ("story:one", "story:two"):
        await threema_channel.send(t, "Hallo", key)
        async with db.session() as s:
            for st in notify.after(t):
                await s.execute(st)
            await s.commit()
        t.outcomes.clear()
    sent = (await _recipient(rid)).sent
    assert threema_channel.mark("story:one") in sent and threema_channel.mark("story:two") in sent


async def test_a_pinned_send_asks_for_the_key_again_within_the_hour(admin_client, gw):
    await _set_up(admin_client, gw)
    gw.person(ANNA)
    async with db.session() as s:
        gate = await threema.gateway(s)
    key = await threema.public_key(gate, ANNA)
    lookups = lambda: sum(1 for q in gw.requests if q.url.path == f"/pubkeys/{ANNA}")  # noqa: E731
    n = lookups()
    assert (await threema.send_text(gate, ANNA, "eins", expected_key=key)).ok and lookups() == n  # cached a moment ago
    # the cached key two hours old: a pinned send asks Threema again (a changed key is noticed within the hour)
    threema._pubkeys[ANNA] = (key, threema._pubkeys[ANNA][1] - 2 * 3600)
    assert (await threema.send_text(gate, ANNA, "zwei", expected_key=key)).ok and lookups() == n + 1


def test_the_broadcast_budget_is_one_for_all_keys():
    now = datetime(2026, 12, 8, 12, tzinfo=UTC)
    for i in range(threema_broadcast.DAILY_BUDGET):
        threema_broadcast._spend(BC_KEY if i % 2 else BC_KEY + "-other", now)
    with pytest.raises(threema_broadcast.BroadcastError):
        threema_broadcast._spend("a-third-testonly-key-123", now)


async def test_after_a_402_the_credits_are_asked_again_soon(admin_client, gw):
    await _set_up(admin_client, gw)
    async with db.session() as s:
        await threema.remember_credits(s, 0)
        await s.commit()
        assert await threema.check_credits(s) is None  # a moment ago
        gw.credits = 500
        assert await threema.check_credits(s, now=datetime.now(UTC) + threema.CREDITS_ZERO_EVERY + timedelta(minutes=1)) == 500
