"""Passkey sign-in, tested with a small software authenticator that makes
real WebAuthn responses (ES256, "none" attestation), so the library's
verification runs for real."""

import base64
import hashlib
import json
import os
import struct

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from django.core.cache import cache
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from orgs.models import AuditLogEntry

from .models import Account, AccountPasskey, Device, DeviceToken

RP = "clavium.test"
ORIGIN = f"https://{RP}"
CERT = "BF:2F:2B:BB:05:EF:4D:AE:EA:FE:3A:A1:5F:A4:14:53:D0:77:7A:0C:E9:D3:9F:FF:04:60:5E:02:57:C5:23:A1"


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class SoftAuthenticator:
    """One passkey on a pretend device."""

    def __init__(self, rp=RP, origin=ORIGIN):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(16)
        self.count = 0
        self.rp, self.origin = rp, origin
        self.user_handle = None

    def _cose(self):
        n = self.key.public_key().public_numbers()
        return cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})

    def create(self, options_json, uv=True):
        o = json.loads(options_json)
        self.user_handle = unb64u(o["user"]["id"])
        client = json.dumps({"type": "webauthn.create", "challenge": o["challenge"], "origin": self.origin}).encode()
        flags = 0x01 | (0x04 if uv else 0) | 0x40
        att = hashlib.sha256(self.rp.encode()).digest() + bytes([flags]) + struct.pack(">I", self.count)
        att += b"\0" * 16 + struct.pack(">H", len(self.cred_id)) + self.cred_id + self._cose()
        obj = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": att})
        return {
            "id": b64u(self.cred_id), "rawId": b64u(self.cred_id), "type": "public-key",
            "response": {"clientDataJSON": b64u(client), "attestationObject": b64u(obj), "transports": ["internal", "hybrid"]},
        }

    def get(self, options_json, uv=True, count_step=1):
        o = json.loads(options_json)
        self.count += count_step
        client = json.dumps({"type": "webauthn.get", "challenge": o["challenge"], "origin": self.origin}).encode()
        flags = 0x01 | (0x04 if uv else 0)
        auth = hashlib.sha256(self.rp.encode()).digest() + bytes([flags]) + struct.pack(">I", self.count)
        sig = self.key.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {
            "id": b64u(self.cred_id), "rawId": b64u(self.cred_id), "type": "public-key",
            "response": {"clientDataJSON": b64u(client), "authenticatorData": b64u(auth), "signature": b64u(sig), "userHandle": b64u(self.user_handle)},
        }


@override_settings(SECURE_SSL_REDIRECT=False, CLAVIUM_WEBAUTHN_RP_ID=RP, CLAVIUM_ANDROID_CERT_SHA256=[CERT], CLAVIUM_EMAIL_VERIFICATION="off")
class PasskeyBase(TestCase):
    def setUp(self):
        cache.clear()
        self.acct = Account.objects.create_user("me@example.com", "account password 1")
        _, raw = DeviceToken.issue(Device.objects.create(account=self.acct, client_device_id="laptop", name="Laptop"))
        self.me = APIClient()
        self.me.credentials(HTTP_AUTHORIZATION=f"Bearer {raw}")
        self.anon = APIClient()

    def register(self, auth=None, name="Phone"):
        auth = auth or SoftAuthenticator()
        o = self.me.post("/api/accounts/passkeys/register/options/").json()
        r = self.me.post("/api/accounts/passkeys/register/", {"ceremony": o["ceremony"], "credential": auth.create(o["options"]), "name": name}, format="json")
        return auth, r

    def sign_in(self, auth, device="new-phone", **kw):
        o = self.anon.post("/api/accounts/passkeys/login/options/").json()
        return self.anon.post("/api/accounts/passkeys/login/", {
            "ceremony": o["ceremony"], "credential": auth.get(o["options"], **kw), "client_device_id": device, "name": "Pixel", "platform": "android",
        }, format="json")



@override_settings(SECURE_SSL_REDIRECT=False, CLAVIUM_WEBAUTHN_RP_ID=RP, CLAVIUM_ANDROID_CERT_SHA256=[CERT], CLAVIUM_EMAIL_VERIFICATION="off")
class PasskeyTests(PasskeyBase):
    def test_register_then_sign_in_issues_a_device_token(self):
        auth, r = self.register()
        self.assertEqual(r.status_code, 201, r.content)
        self.assertEqual(self.me.get("/api/accounts/passkeys/").json()[0]["name"], "Phone")
        s = self.sign_in(auth)
        self.assertEqual(s.status_code, 201, s.content)
        body = s.json()
        self.assertEqual(body["account"]["email"], "me@example.com")
        self.assertIsNotNone(DeviceToken.authenticate(body["token"]))
        self.assertTrue(Device.objects.filter(account=self.acct, client_device_id="new-phone").exists())
        self.assertIsNotNone(AccountPasskey.objects.get().last_used_at)
        self.assertTrue(AuditLogEntry.objects.filter(action="passkey.signed_in").exists())

    def test_the_options_follow_the_rules(self):
        o = json.loads(self.me.post("/api/accounts/passkeys/register/options/").json()["options"])
        self.assertEqual((o["rp"]["id"], o["authenticatorSelection"]["residentKey"], o["authenticatorSelection"]["userVerification"]), (RP, "required", "required"))
        auth, _ = self.register()
        o = json.loads(self.me.post("/api/accounts/passkeys/register/options/").json()["options"])
        self.assertEqual(len(o["excludeCredentials"]), 1, "the same passkey is not registered twice")

    def test_phishing_site_wrong_rp_and_replay_are_refused(self):
        auth, _ = self.register()
        evil = SoftAuthenticator(origin="https://clavium-login.example")
        evil.key, evil.cred_id, evil.user_handle = auth.key, auth.cred_id, auth.user_handle
        self.assertEqual(self.sign_in(evil).status_code, 401)
        other_rp = SoftAuthenticator(rp="evil.example")
        other_rp.key, other_rp.cred_id, other_rp.user_handle = auth.key, auth.cred_id, auth.user_handle
        self.assertEqual(self.sign_in(other_rp).status_code, 401)
        # A ceremony is single use.
        o = self.anon.post("/api/accounts/passkeys/login/options/").json()
        cred = auth.get(o["options"])
        body = {"ceremony": o["ceremony"], "credential": cred, "client_device_id": "x", "name": "x"}
        self.assertEqual(self.anon.post("/api/accounts/passkeys/login/", body, format="json").status_code, 201)
        self.assertEqual(self.anon.post("/api/accounts/passkeys/login/", body, format="json").status_code, 400)

    def test_user_verification_is_required(self):
        auth = SoftAuthenticator()
        o = self.me.post("/api/accounts/passkeys/register/options/").json()
        r = self.me.post("/api/accounts/passkeys/register/", {"ceremony": o["ceremony"], "credential": auth.create(o["options"], uv=False)}, format="json")
        self.assertEqual(r.status_code, 400)
        auth, _ = self.register()
        self.assertEqual(self.sign_in(auth, uv=False).status_code, 401)

    def test_a_cloned_authenticator_is_caught_by_its_counter(self):
        auth, _ = self.register()
        self.assertEqual(self.sign_in(auth, count_step=5).status_code, 201)
        self.assertEqual(self.sign_in(auth, count_step=-3).status_code, 401)

    def test_android_app_origin_and_assetlinks(self):
        app_hash = b64u(bytes.fromhex(CERT.replace(":", "")))
        phone = SoftAuthenticator(origin=f"android:apk-key-hash:{app_hash}")
        _, r = self.register(phone)
        self.assertEqual(r.status_code, 201, r.content)
        self.assertEqual(self.sign_in(phone).status_code, 201)
        links = self.anon.get("/.well-known/assetlinks.json").json()
        self.assertEqual(links[0]["target"]["package_name"], "com.clavium.app")
        self.assertEqual(links[0]["target"]["sha256_cert_fingerprints"], [CERT])
        self.assertIn("delegate_permission/common.get_login_creds", links[0]["relation"])

    def test_unknown_passkey_revoked_device_and_removal(self):
        stranger = SoftAuthenticator()
        stranger.user_handle = os.urandom(16)
        self.assertEqual(self.sign_in(stranger).status_code, 401)
        auth, _ = self.register()
        pk = AccountPasskey.objects.get()
        self.assertEqual(self.me.delete(f"/api/accounts/passkeys/{pk.id}/").status_code, 204)
        self.assertEqual(self.sign_in(auth).status_code, 401)
        auth2, _ = self.register()
        Device.objects.create(account=self.acct, client_device_id="stolen", name="Old", revoked_at="2026-01-01T00:00:00Z")
        self.assertEqual(self.sign_in(auth2, device="stolen").status_code, 403, "revoked installs stay revoked")

    def test_passkeys_belong_to_their_owner(self):
        _, _ = self.register()
        other = Account.objects.create_user("other@example.com", "account password 1")
        _, raw = DeviceToken.issue(Device.objects.create(account=other, client_device_id="o", name="O"))
        c = APIClient()
        c.credentials(HTTP_AUTHORIZATION=f"Bearer {raw}")
        pk = AccountPasskey.objects.get()
        self.assertEqual(c.delete(f"/api/accounts/passkeys/{pk.id}/").status_code, 404)
        self.assertEqual(c.get("/api/accounts/passkeys/").json(), [])


@override_settings(SECURE_SSL_REDIRECT=False, CLAVIUM_WEBAUTHN_RP_ID=RP, CLAVIUM_ANDROID_CERT_SHA256=[CERT], CLAVIUM_EMAIL_VERIFICATION="off")
class BrowserHandoffTests(PasskeyBase):
    def test_desktop_signs_in_through_the_browser_with_a_one_time_code(self):
        import hashlib as _h

        auth, _ = self.register()
        verifier = b64u(os.urandom(32))
        challenge = b64u(_h.sha256(verifier.encode()).digest())
        o = self.anon.post("/api/accounts/passkeys/login/options/").json()
        r = self.anon.post("/api/accounts/passkeys/login/", {
            "ceremony": o["ceremony"], "credential": auth.get(o["options"]), "handoff_challenge": challenge,
            "client_device_id": "desktop-1", "name": "Clavium Desktop", "platform": "windows",
        }, format="json")
        self.assertEqual(r.status_code, 201, r.content)
        self.assertNotIn("token", r.json(), "the browser never sees the token")
        code = r.json()["handoff_code"]
        self.assertEqual(self.anon.post("/api/accounts/passkeys/handoff/", {"code": code, "verifier": b64u(os.urandom(32))}, format="json").status_code, 400)
        # The failed attempt burned the code: start again.
        o = self.anon.post("/api/accounts/passkeys/login/options/").json()
        code = self.anon.post("/api/accounts/passkeys/login/", {
            "ceremony": o["ceremony"], "credential": auth.get(o["options"]), "handoff_challenge": challenge,
            "client_device_id": "desktop-1", "name": "Clavium Desktop",
        }, format="json").json()["handoff_code"]
        ok = self.anon.post("/api/accounts/passkeys/handoff/", {"code": code, "verifier": verifier}, format="json")
        self.assertEqual(ok.status_code, 201)
        self.assertIsNotNone(DeviceToken.authenticate(ok.json()["token"]))
        self.assertEqual(self.anon.post("/api/accounts/passkeys/handoff/", {"code": code, "verifier": verifier}, format="json").status_code, 400)

    def test_adding_a_passkey_from_the_browser_needs_a_ticket(self):
        ticket = self.me.post("/api/accounts/passkeys/ticket/").json()["ticket"]
        auth = SoftAuthenticator()
        o = self.anon.post("/api/accounts/passkeys/ticket/options/", {"ticket": ticket}, format="json").json()
        r = self.anon.post("/api/accounts/passkeys/ticket/register/", {"ticket": ticket, "ceremony": o["ceremony"], "credential": auth.create(o["options"]), "name": "YubiKey"}, format="json")
        self.assertEqual(r.status_code, 201, r.content)
        self.assertEqual(AccountPasskey.objects.get().name, "YubiKey")
        self.assertEqual(self.anon.post("/api/accounts/passkeys/ticket/options/", {"ticket": ticket}, format="json").status_code, 400, "single use")
        self.assertEqual(self.anon.post("/api/accounts/passkeys/ticket/options/", {"ticket": "guess"}, format="json").status_code, 400)

    def test_the_page_only_returns_to_this_computer(self):
        ok = self.anon.get("/passkey?mode=signin&redirect=http://127.0.0.1:53211/cb")
        self.assertEqual(ok.status_code, 200)
        self.assertIn("script-src 'nonce-", ok["Content-Security-Policy"])
        self.assertEqual(self.anon.get("/passkey?mode=signin&redirect=https://evil.example/cb").status_code, 400)
        self.assertEqual(self.anon.get("/passkey?mode=other").status_code, 400)
