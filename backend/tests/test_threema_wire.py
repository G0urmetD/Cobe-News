"""Threema Gateway on the wire: the end-to-end container and its encryption checked byte for byte against the public
test vector of Threema's own PHP SDK (threema-msgapi-sdk-php, source/Threema/MsgApi/Tests: Constants.php and
CryptToolTest.php), the exact request formats of send_e2e, send_e2e_bulk and the lookups as the Gateway's API
documentation (https://gateway.threema.ch/en/developer/api) describes them – and the delivery paths whose failures must
neither send a message twice nor lose it. Everything goes to the fake Gateway of test_threema – never to Threema."""

import asyncio
import base64
import json
import uuid
from urllib.parse import parse_qs

import httpx
from test_notify import _dispatch, _rule, _source, _stories
from test_threema import ANNA, BERT, GW_ID, SECRET, _set_up, _threema_channel, _unpause, _verified, gw  # noqa: F401 - gw: the fixture

from app import notify, personal, threema, threema_link
from app import settings as settings_store
from app import db as dbm

# ---------------------------------------------------------------- the SDK's test vector

# threema-msgapi-sdk-php, Tests/Constants.php – keys published for tests (no real identity)
MY_PRIVATE = "private:94af3260fa2a19adc8e82e82be598be15bc6ad6f47c8ee303cb185ef860e16d2"
MY_PUBLIC = "3851ad59c96146a05b32e41c0ccd0fd639dc8cd66bf6e1cbd3c8d67e4e8f5531"
OTHER_PRIVATE = "8318e05220acd38e97ba41a9a6318688214219916075ca060f9339a6d1f7fc29"
OTHER_PUBLIC = "10ac7fd937eafb806f9a05bf9afa340a99387b0063cc9cb0d1ea5505d39cc076"
# Tests/CryptToolTest.php, testDecrypt: a text message from "my" key to "other"'s
NONCE = "0a1ec5b67b4d61a1ef91f55e8ce0471fee96ea5d8596dfd0"
BOX = (
    "45181c7aed95a1c100b1b559116c61b43ce15d04014a805288b7d14bf3a993393264fe554794ce7d6007233e8ef5a0f1ccdd704f34e7c7b77c72c2"
    "39182caf1d061d6fff6ffbbfe8d3b8f3475c2fe352e563aa60290c666b2e627761e32155e62f048b52ef2f39c13ac229f393c67811749467396ecd"
    "09f42d32a4eb419117d0451056ac18fac957c52b0cca67568e2d97e5a3fd829a77f914a1ad403c5909fd510a313033422ea5db71eaf43d48323861"
    "2a54cb1ecfe55259b1de5579e67c6505df7d674d34a737edf721ea69d15b567bc2195ec67e172f3cb8d6842ca88c29138cc33e9351dbc1e4973a82"
    "e1cf428c1c763bb8f3eb57770f914a"
)
TEXT = "Dies ist eine Testnachricht. äöü"


def test_the_sdk_test_vector_opens_and_is_rebuilt_byte_for_byte():
    me = threema.parse_private_key(MY_PRIVATE)  # the "private:" form of Threema's tools
    assert threema.public_of(me).hex() == MY_PUBLIC
    assert threema.public_of(bytes.fromhex(OTHER_PRIVATE)).hex() == OTHER_PUBLIC
    container = threema.decrypt(bytes.fromhex(NONCE), bytes.fromhex(BOX), bytes.fromhex(OTHER_PRIVATE), bytes.fromhex(MY_PUBLIC))
    kind, data = threema.open_container(container)
    assert kind == threema.TYPE_TEXT == 0x01 and data.decode("utf-8") == TEXT
    pad = container[-1]
    assert container[-pad:] == bytes([pad]) * pad and 1 <= pad <= 255  # PKCS#7, 1..255
    # our container with the same padding, encrypted with the same nonce: exactly the SDK's box
    ours = threema.text_container(TEXT, pad=pad)
    assert ours == container
    nonce, box = threema.encrypt(ours, me, bytes.fromhex(OTHER_PUBLIC), nonce=bytes.fromhex(NONCE))
    assert nonce.hex() == NONCE and box.hex() == BOX


def test_padding_follows_the_e2e_rules():
    """https://gateway.threema.ch/en/developer/e2e: a random 1..255; data + padding below 32 – raised to exactly 32."""
    for text, pad, want in (("", 1, 32), ("hi", 5, 30), ("x" * 31, 1, 1), ("x" * 31, 200, 200), ("x" * 40, 1, 1), ("ä" * 15, 1, 2)):
        c = threema.text_container(text, pad=pad)
        assert c[0] == 0x01 and c[-1] == want and c[-want:] == bytes([want]) * want, (text, pad)
        assert len(c) - 1 >= 32
        assert threema.open_container(c) == (0x01, text.encode())
    seen = {threema.text_container("x" * 40)[-1] for _ in range(400)}
    assert min(seen) >= 1 and max(seen) <= 255 and len(seen) > 100  # random, the whole range


def test_ids_are_eight_characters_and_only_a_gateway_id_has_the_asterisk_first():
    assert threema.valid_id(" echoecho ") == "ECHOECHO" and threema.valid_id("*COBENWS") == "*COBENWS"
    for bad in ("ECHO*CHO", "ABCDEFG*", "**ABCDEF", "ECHOECH", "ECHOECHO1", "ECHO-CHO", "ÄCHOECHO", "", None, 12345678):
        assert threema.valid_id(bad) is None, bad
    assert threema.person_id("*COBENWS") is None and threema.person_id("echo1234") == "ECHO1234"
    assert threema.gateway_id_ok("ECHO1234") is None and threema.gateway_id_ok("*cobenws") == "*COBENWS"


# ---------------------------------------------------------------- the requests as the API documentation has them


async def test_send_e2e_and_the_lookups_use_the_documented_parameters(admin_client, gw):
    await _set_up(admin_client, gw)
    gw.person(ANNA)
    g = await _gateway()
    res = await threema.send_text(g, ANNA.lower(), "Hallo")
    assert res.ok and len(res.message_id) == 16
    lookup = next(r for r in gw.requests if r.url.path == f"/pubkeys/{ANNA}")
    assert lookup.method == "GET" and parse_qs(lookup.url.query.decode()) == {"from": [GW_ID], "secret": [SECRET]}
    send = next(r for r in gw.requests if r.url.path == "/send_e2e")
    assert send.method == "POST" and send.headers["content-type"] == "application/x-www-form-urlencoded"
    assert not send.url.query  # the secret in the body, not in the URL
    form = parse_qs(send.content.decode())
    assert set(form) == {"from", "to", "nonce", "box", "secret", "noDeliveryReceipts"}
    assert form["from"] == [GW_ID] and form["to"] == [ANNA] and form["secret"] == [SECRET] and form["noDeliveryReceipts"] == ["1"]
    nonce, box = bytes.fromhex(form["nonce"][0]), bytes.fromhex(form["box"][0])  # both hex
    assert len(nonce) == 24 and len(form["box"][0]) <= 7812
    assert gw.open(ANNA, nonce, box) == "Hallo"


async def test_send_e2e_bulk_is_json_with_base64_and_the_secret_in_the_query(admin_client, gw):
    await _set_up(admin_client, gw)
    gw.person(ANNA)
    gw.person(BERT)
    g = await _gateway()
    out = await threema.send_bulk(g, [(ANNA, "eins"), (BERT, "zwei")])
    assert [r.ok for r in out] == [True, True]
    req = next(r for r in gw.requests if r.url.path == "/send_e2e_bulk")
    assert req.method == "POST" and req.headers["content-type"] == "application/json"
    assert parse_qs(req.url.query.decode()) == {"from": [GW_ID], "secret": [SECRET]}
    items = json.loads(req.content)
    assert [set(i) for i in items] == [{"to", "nonce", "box", "noDeliveryReceipts"}] * 2
    nonces = [base64.b64decode(i["nonce"], validate=True) for i in items]
    assert all(len(n) == 24 for n in nonces) and nonces[0] != nonces[1]  # a fresh nonce per message
    assert [gw.open(i["to"], n, base64.b64decode(i["box"], validate=True)) for i, n in zip(items, nonces, strict=True)] == ["eins", "zwei"]
    assert SECRET not in req.content.decode()


async def test_the_documented_status_codes_of_a_send(admin_client, gw):
    await _set_up(admin_client, gw)
    gw.person(ANNA)
    g = await _gateway()
    want = {400: "refused", 401: "auth", 402: "no_credits", 413: "too_long", 429: "rate_limited", 500: "http"}
    for status, code in want.items():
        gw.status = status
        res = await threema.send_text(g, ANNA, "x")
        assert not res.ok and res.error == code and res.status == status and not res.maybe, status
    gw.status = None


# ---------------------------------------------------------------- a channel round cut off by its deadline


async def test_a_channel_round_cut_off_while_the_bulk_request_is_out_does_not_send_twice(admin_client, gw, monkeypatch):
    """The round's deadline (notify.CHANNEL_DEADLINE) may end a channel while send_e2e_bulk is on its way: the message may
    have arrived. Its recipients count as reached – the next round must not send it to them a second time."""
    await _set_up(admin_client, gw)
    cid = await _threema_channel(admin_client)
    await _verified(admin_client, gw, cid, ANNA)
    await _verified(admin_client, gw, cid, BERT)
    src = await _source()
    await _rule(admin_client, "Alles", [cid], severities=[])
    await _stories(src, "high", title="Lücke langsam")
    slow = {"on": True}

    async def handler(req: httpx.Request) -> httpx.Response:
        resp = gw.handler(req)  # the Gateway takes the message …
        if req.url.path == "/send_e2e_bulk" and slow["on"]:
            await asyncio.sleep(5)  # … and its answer comes too late
        return resp

    monkeypatch.setattr(threema, "transport", httpx.MockTransport(handler))
    monkeypatch.setattr(notify, "CHANNEL_DEADLINE", 0.5)
    monkeypatch.setattr(threema, "START_MARGIN", 0.0)  # started although the deadline is close – cut off while out
    await _dispatch()
    assert sum("Lücke langsam" in t for t in gw.texts(ANNA)) == 1
    slow["on"] = False
    monkeypatch.setattr(notify, "CHANNEL_DEADLINE", 90.0)
    await _unpause()
    await _dispatch()
    assert sum("Lücke langsam" in t for t in gw.texts(ANNA)) == 1  # not a second copy
    assert sum("Lücke langsam" in t for t in gw.texts(BERT)) == 1


# ---------------------------------------------------------------- the personal way: maybe sent, certainly not sent


async def _gateway() -> threema.Gateway:
    async with dbm.session() as s:
        return await threema.gateway(s)


async def test_a_personal_message_whose_answer_is_lost_counts_as_sent(admin_client, gw):
    """threema.py: a send whose answer is missing may have gone out – the callers count it as sent (never again)."""
    await _set_up(admin_client, gw)
    gw.person(ANNA)
    g = await _gateway()
    key = bytes(gw.people[ANNA].public_key).hex()
    for answer in ("timeout", "garbage"):
        gw.answer = answer
        assert await threema_link.send(g, ANNA, key, "x") is None, answer
    gw.answer = "refused"  # nothing reached the Gateway: tried again later (personal.RETRY)
    err = await threema_link.send(g, ANNA, key, "x")
    assert err is not None and err.category in personal.RETRY
    gw.answer = None


async def test_a_personal_message_not_sent_for_lack_of_a_connection_is_tried_again(admin_client, gw, monkeypatch):
    await _set_up(admin_client, gw)
    gw.person(ANNA)
    g = await _gateway()
    key = bytes(gw.people[ANNA].public_key).hex()

    def connect_timeout(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/send_e2e":
            raise httpx.ConnectTimeout("connect timed out")
        return gw.handler(req)

    monkeypatch.setattr(threema, "transport", httpx.MockTransport(connect_timeout))
    err = await threema_link.send(g, ANNA, key, "x")
    assert err is not None and err.category in personal.RETRY


# ---------------------------------------------------------------- the admin's check during a save


async def test_the_gateway_check_does_not_undo_a_save_made_while_it_ran(admin_client, gw, monkeypatch):
    """"Prüfen" asks Threema (seconds) and then notes whether the key matched – on the section as it is then, not on the
    copy read before: an admin's save meanwhile stays, and so does its rev."""
    await _set_up(admin_client, gw)
    real = threema.check

    async def check_while_saved(g):
        out = await real(g)
        cur = (await admin_client.get("/api/admin/notify/threema")).json()
        r = await admin_client.put("/api/admin/notify/threema", json={"enabled": True, "gateway_id": GW_ID, "credit_warn": 42, "use_proxy": False, "rev": cur["rev"]})
        assert r.status_code == 200, r.text
        return out

    monkeypatch.setattr(threema, "check", check_while_saved)
    before = (await admin_client.get("/api/admin/notify/threema")).json()
    r = await admin_client.post("/api/admin/notify/threema/test", json={})
    assert r.json()["ok"] is True and r.json()["key_match"] is True
    after = (await admin_client.get("/api/admin/notify/threema")).json()
    assert after["credit_warn"] == 42 and after["use_proxy"] is False  # the save stays
    assert after["rev"] == before["rev"] + 1 and after["key_confirmed"] is True
    async with dbm.session() as s:
        assert (await settings_store.get(s, threema.SECTION))["rev"] == before["rev"] + 1



# ---------------------------------------------------------------- the sender a person may have to allow


async def test_the_person_sees_which_gateway_id_the_code_comes_from(admin_client, reader_client, gw):
    """An app that blocks unknown senders drops the code silently (Threema answers "sent"): the way names the sender so
    the person can save it as a contact – only while the way is there."""
    from test_threema import _personal_on

    assert (await reader_client.get("/api/me/threema")).json()["sender"] is None
    await _personal_on()
    assert (await reader_client.get("/api/me/threema")).json()["sender"] is None  # the Gateway not set up yet
    await _set_up(admin_client, gw)
    gw.person(ANNA)
    r = await reader_client.post("/api/me/threema/link", json={"threema_id": ANNA, "lang": "de"})
    assert r.status_code == 200 and r.json()["state"] == "waiting" and r.json()["sender"] == GW_ID


async def test_a_bulk_error_code_counts_as_a_number_also_as_a_string(admin_client, gw, monkeypatch):
    """send_e2e_bulk: each element holds `messageId` or `errorCode` (the HTTP status, e.g. 402). An errorCode is a
    certain "not sent" – never mistaken for a lost answer (which would count the message as sent)."""
    await _set_up(admin_client, gw)
    gw.person(ANNA)
    gw.person(BERT)
    g = await _gateway()

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/send_e2e_bulk":
            return httpx.Response(200, json=[{"errorCode": "402"}, {"errorCode": 429}])
        return gw.handler(req)

    monkeypatch.setattr(threema, "transport", httpx.MockTransport(handler))
    out = await threema.send_bulk(g, [(ANNA, "x"), (BERT, "y")])
    assert [(r.ok, r.error, r.maybe) for r in out] == [(False, "no_credits", False), (False, "rate_limited", False)]
    assert g.credits_zero


async def test_a_round_cut_off_in_a_later_chunk_keeps_what_the_first_one_said(admin_client, gw, monkeypatch):
    """Two requests (one recipient each): the first answered with a certain refusal (429 for Anna), the deadline cuts
    the second off while it is out. Anna was certainly not reached – she gets it on the retry; Bert may have it – he is
    counted as reached and gets no second copy."""
    await _set_up(admin_client, gw)
    cid = await _threema_channel(admin_client)
    await _verified(admin_client, gw, cid, ANNA)
    await _verified(admin_client, gw, cid, BERT)
    src = await _source()
    await _rule(admin_client, "Alles", [cid], severities=[])
    await _stories(src, "high", title="Lücke zwei Teile")
    gw.bulk_errors[ANNA] = 429
    slow = {"on": True}

    async def handler(req: httpx.Request) -> httpx.Response:
        resp = gw.handler(req)
        if req.url.path == "/send_e2e_bulk" and slow["on"] and BERT in req.content.decode():
            await asyncio.sleep(5)
        return resp

    monkeypatch.setattr(threema, "transport", httpx.MockTransport(handler))
    monkeypatch.setattr(threema, "BULK_MAX", 1)
    monkeypatch.setattr(threema, "START_MARGIN", 0.0)
    monkeypatch.setattr(notify, "CHANNEL_DEADLINE", 0.5)
    await _dispatch()
    assert sum("Lücke zwei Teile" in t for t in gw.texts(ANNA)) == 0 and sum("Lücke zwei Teile" in t for t in gw.texts(BERT)) == 1
    gw.bulk_errors.clear()
    slow["on"] = False
    monkeypatch.setattr(notify, "CHANNEL_DEADLINE", 90.0)
    await _unpause()
    await _dispatch()
    assert sum("Lücke zwei Teile" in t for t in gw.texts(ANNA)) == 1  # the retry reached her
    assert sum("Lücke zwei Teile" in t for t in gw.texts(BERT)) == 1  # not a second copy


async def test_no_request_is_started_too_close_to_the_deadline(admin_client, gw, monkeypatch):
    """With less than START_MARGIN left nothing is started (cut off while connecting, nothing would leave but all would
    count as sent): not sent, tried again – and then sent once."""
    await _set_up(admin_client, gw)
    cid = await _threema_channel(admin_client)
    await _verified(admin_client, gw, cid, ANNA)
    src = await _source()
    await _rule(admin_client, "Alles", [cid], severities=[])
    await _stories(src, "high", title="Lücke knapp")
    monkeypatch.setattr(notify, "CHANNEL_DEADLINE", threema.START_MARGIN - 1)
    await _dispatch()
    assert not [r for r in gw.requests if r.url.path == "/send_e2e_bulk"]
    ch = next(x for x in (await admin_client.get("/api/admin/notify/channels")).json() if x["id"] == cid)
    assert ch["last_error"].startswith("timeout") and ch["failures"] == 1
    monkeypatch.setattr(notify, "CHANNEL_DEADLINE", 90.0)
    await _unpause()
    await _dispatch()
    assert sum("Lücke knapp" in t for t in gw.texts(ANNA)) == 1


# ---------------------------------------------------------------- a key lookup that times out is no "maybe sent"


async def test_a_lookup_timeout_before_a_personal_message_is_not_sent_and_tried_again(admin_client, gw):
    await _set_up(admin_client, gw)
    gw.person(ANNA)
    g = await _gateway()
    key = bytes(gw.people[ANNA].public_key).hex()
    threema.reset()  # no cached key: the send asks for it first
    gw.lookup_timeout[ANNA] = 0
    res = await threema.send_text(g, ANNA, "x", expected_key=bytes.fromhex(key))
    assert not res.ok and res.error == "timeout" and not res.maybe  # only the lookup: nothing went out
    err = await threema_link.send(g, ANNA, key, "x")
    assert err is not None and err.category in personal.RETRY  # not "sent" – tried again
    assert not [r for r in gw.requests if r.url.path == "/send_e2e"]
    out = await threema.send_bulk(g, [(ANNA, "x")], expected_keys={ANNA: bytes.fromhex(key)})
    assert not out[0].ok and not out[0].maybe


async def test_a_lookup_timeout_while_sending_a_link_code_sends_nothing_and_costs_no_code(admin_client, reader_client, gw, monkeypatch):
    from test_threema import _personal_on

    await _personal_on()
    await _set_up(admin_client, gw)
    gw.person(ANNA)
    monkeypatch.setattr(threema, "PINNED_TTL", 0.0)  # the code's send asks for the key again – and that one times out
    gw.lookup_timeout[ANNA] = 1
    r = await reader_client.post("/api/me/threema/link", json={"threema_id": ANNA, "lang": "de"})
    assert r.status_code == 502 and r.json()["detail"]["code"] == "threema_unreachable"
    assert gw.texts(ANNA) == [] and (await reader_client.get("/api/me/threema")).json()["state"] == "none"
    del gw.lookup_timeout[ANNA]
    for _ in range(threema_link.LINKS_PER_ID[0]):  # the failed one did not count against the ID's hour
        r = await reader_client.post("/api/me/threema/link", json={"threema_id": ANNA, "lang": "de"})
        assert r.status_code == 200, r.text
    assert len(gw.texts(ANNA)) == threema_link.LINKS_PER_ID[0]


async def test_a_lookup_timeout_while_sending_a_recipient_code_sends_nothing_and_costs_no_code(admin_client, gw, monkeypatch):
    from app import threema_channel

    await _set_up(admin_client, gw)
    cid = await _threema_channel(admin_client)
    gw.person(ANNA)
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema", json={"threema_id": ANNA})
    rid = r.json()["items"][0]["id"]
    monkeypatch.setattr(threema, "PINNED_TTL", 0.0)
    gw.lookup_timeout[ANNA] = 1  # send_code's own lookup answers, the send's one times out
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/code", json={"lang": "de"})
    assert r.status_code == 502 and r.json()["detail"]["code"] == "threema_timeout"
    assert gw.texts(ANNA) == []
    item = (await admin_client.get(f"/api/admin/notify/channels/{cid}/threema")).json()["items"][0]
    assert item["status"] == "new" and item["code_expires_at"] is None
    assert not threema_channel._codes.get(uuid.UUID(cid))  # not counted against the channel's hour
    del gw.lookup_timeout[ANNA]
    r = await admin_client.post(f"/api/admin/notify/channels/{cid}/threema/{rid}/code", json={"lang": "de"})  # no wait
    assert r.status_code == 200 and r.json()["items"][0]["status"] == "code_sent" and len(gw.texts(ANNA)) == 1
