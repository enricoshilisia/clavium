"""Passkey sign-in for Clavium accounts (WebAuthn, via Duo's py_webauthn).

Ceremonies are two calls each: `.../options` returns a challenge (kept
server-side for 5 minutes under a random ceremony id), then the client
sends the authenticator's response, which is verified against that
challenge, Clavium's relying-party id and the allowed origins:

- the website / desktop app: https://<rp id>
- the Android app: android:apk-key-hash:<signing certificate hash>,
  allowed because /.well-known/assetlinks.json on the rp id names the app.
"""

import base64
import hashlib
import hmac
import re
import secrets

from django.conf import settings
from django.core.cache import cache
from django.http import JsonResponse
from django.shortcuts import render
from django.utils import timezone
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.exceptions import InvalidAuthenticationResponse, InvalidRegistrationResponse
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from orgs.models import AuditLogEntry

from . import email_verification
from .models import AccountPasskey
from .serializers import PasskeySignInSerializer
from .views import issue_device_token

CEREMONY_TTL = 300
MAX_PASSKEYS = 20


def rp_id() -> str:
    return settings.CLAVIUM_WEBAUTHN_RP_ID


def expected_origins() -> list:
    origins = [f"https://{rp_id()}", *settings.CLAVIUM_WEBAUTHN_EXTRA_ORIGINS]
    origins += [f"android:apk-key-hash:{h}" for h in android_key_hashes()]
    return origins


def android_cert_fingerprints() -> list:
    """SHA-256 of the Android app's signing certificates, AA:BB:... form."""
    out = []
    for raw in settings.CLAVIUM_ANDROID_CERT_SHA256:
        hexs = raw.replace(":", "").strip().lower()
        if len(hexs) == 64:
            out.append(":".join(hexs[i : i + 2] for i in range(0, 64, 2)).upper())
    return out


def android_key_hashes() -> list:
    return [base64.urlsafe_b64encode(bytes.fromhex(f.replace(":", ""))).decode().rstrip("=") for f in android_cert_fingerprints()]


def _store(purpose: str, challenge: bytes, account_id=None) -> str:
    ceremony = secrets.token_urlsafe(24)
    cache.set(f"webauthn:{ceremony}", {"purpose": purpose, "challenge": challenge, "account": str(account_id) if account_id else None}, CEREMONY_TTL)
    return ceremony


def _take(ceremony: str, purpose: str):
    key = f"webauthn:{ceremony}"
    data = cache.get(key)
    cache.delete(key)  # one attempt per challenge
    if not data or data["purpose"] != purpose:
        return None
    return data


def _row(p: AccountPasskey):
    return {
        "id": str(p.id), "name": p.name, "created_at": p.created_at, "last_used_at": p.last_used_at,
        "synced": p.device_type == "multi_device", "backed_up": p.backed_up,
    }


class PasskeyListView(APIView):
    def get(self, request):
        return Response([_row(p) for p in request.user.passkeys.order_by("-created_at")])


class PasskeyDetailView(APIView):
    def patch(self, request, passkey_id):
        p = request.user.passkeys.filter(id=passkey_id).first()
        if p is None:
            return Response({"detail": "no such passkey"}, status=404)
        name = str(request.data.get("name", "")).strip()[:100]
        if name:
            p.name = name
            p.save(update_fields=["name"])
        return Response(_row(p))

    def delete(self, request, passkey_id):
        p = request.user.passkeys.filter(id=passkey_id).first()
        if p is None:
            return Response({"detail": "no such passkey"}, status=404)
        AuditLogEntry.record(organization=None, actor=request.user, action="passkey.removed", obj=p, name=p.name)
        p.delete()
        return Response(status=204)


class RegisterOptionsView(APIView):
    """Signed in: start adding a passkey to this account."""

    def post(self, request):
        account = request.user
        if account.passkeys.count() >= MAX_PASSKEYS:
            return Response({"detail": f"At most {MAX_PASSKEYS} passkeys per account. Remove an old one first."}, status=409)
        options = generate_registration_options(
            rp_id=rp_id(),
            rp_name=settings.CLAVIUM_WEBAUTHN_RP_NAME,
            user_id=account.id.bytes,
            user_name=account.email,
            user_display_name=account.display_name or account.email,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=bytes(p.credential_id)) for p in account.passkeys.all()],
        )
        ceremony = _store("register", options.challenge, account.id)
        return Response({"ceremony": ceremony, "options": options_to_json(options)})


class RegisterView(APIView):
    def post(self, request):
        data = _take(str(request.data.get("ceremony", "")), "register")
        if data is None or data["account"] != str(request.user.id):
            return Response({"detail": "This request expired. Try again."}, status=400)
        try:
            v = verify_registration_response(
                credential=request.data.get("credential"),
                expected_challenge=data["challenge"],
                expected_rp_id=rp_id(),
                expected_origin=expected_origins(),
                require_user_verification=True,
            )
        except (InvalidRegistrationResponse, Exception) as e:  # noqa: BLE001 - library raises several types
            return Response({"detail": f"The passkey could not be verified: {e}"}, status=400)
        if AccountPasskey.objects.filter(credential_id=v.credential_id).exists():
            return Response({"detail": "That passkey is already registered."}, status=409)
        cred = request.data.get("credential") or {}
        transports = (cred.get("response") or {}).get("transports") or []
        p = AccountPasskey.objects.create(
            account=request.user,
            credential_id=v.credential_id,
            public_key=v.credential_public_key,
            sign_count=v.sign_count,
            transports=[t for t in transports if isinstance(t, str)][:6],
            aaguid=str(v.aaguid),
            name=str(request.data.get("name") or "Passkey").strip()[:100],
            device_type=getattr(v.credential_device_type, "value", str(v.credential_device_type)),
            backed_up=bool(v.credential_backed_up),
        )
        AuditLogEntry.record(organization=None, actor=request.user, action="passkey.added", obj=p, name=p.name, synced=p.device_type == "multi_device")
        return Response(_row(p), status=201)


class LoginOptionsView(APIView):
    """Start a passkey sign-in. Without an email the authenticator offers
    every Clavium passkey it holds (discoverable credentials)."""

    permission_classes = [AllowAny]
    throttle_scope = "auth"

    def post(self, request):
        options = generate_authentication_options(rp_id=rp_id(), user_verification=UserVerificationRequirement.REQUIRED)
        ceremony = _store("login", options.challenge)
        return Response({"ceremony": ceremony, "options": options_to_json(options)})


class LoginView(APIView):
    """Finish a passkey sign-in and register this install as a device,
    exactly like signing in with the account password."""

    permission_classes = [AllowAny]
    throttle_scope = "auth"

    def post(self, request):
        s = PasskeySignInSerializer(data=request.data)
        s.is_valid(raise_exception=True)
        d = s.validated_data
        data = _take(d["ceremony"], "login")
        if data is None:
            return Response({"detail": "This sign-in expired. Try again."}, status=400)
        cred = d["credential"]
        try:
            raw_id = base64url_to_bytes(str(cred.get("rawId") or cred.get("id") or ""))
        except Exception:  # noqa: BLE001
            raw_id = b""
        p = AccountPasskey.objects.select_related("account").filter(credential_id=raw_id).first()
        if p is None or not p.account.is_active:
            return Response({"detail": "This passkey is not registered with Clavium."}, status=401)
        try:
            v = verify_authentication_response(
                credential=cred,
                expected_challenge=data["challenge"],
                expected_rp_id=rp_id(),
                expected_origin=expected_origins(),
                credential_public_key=bytes(p.public_key),
                credential_current_sign_count=p.sign_count,
                require_user_verification=True,
            )
        except (InvalidAuthenticationResponse, Exception) as e:  # noqa: BLE001
            return Response({"detail": f"The passkey could not be verified: {e}"}, status=401)
        # The authenticator must say this is the account it was made for.
        handle = (cred.get("response") or {}).get("userHandle")
        if handle and base64url_to_bytes(handle) != p.account.id.bytes:
            return Response({"detail": "This passkey belongs to a different account."}, status=401)
        p.sign_count = v.new_sign_count
        p.last_used_at = timezone.now()
        p.backed_up = bool(v.credential_backed_up)
        p.save(update_fields=["sign_count", "last_used_at", "backed_up"])
        account = p.account
        if email_verification.blocks_sign_in(account):
            email_verification.send(account, request)
            return Response({"code": "email_not_verified", "detail": f"Verify your email address before signing in. We sent a code to {account.email}."}, status=403)
        AuditLogEntry.record(organization=None, actor=account, action="passkey.signed_in", obj=p, name=p.name)
        response = issue_device_token(account, d)
        challenge = str(request.data.get("handoff_challenge", ""))
        if response.status_code == 201 and challenge:
            # Browser sign-in for a desktop app: the token goes to the app
            # only, in exchange for the code plus the app's secret verifier.
            code = secrets.token_urlsafe(32)
            cache.set(f"passkey-handoff:{code}", {"challenge": challenge, "payload": response.data}, HANDOFF_TTL)
            return Response({"handoff_code": code}, status=201)
        return response


HANDOFF_TTL = 120
LOOPBACK = re.compile(r"^http://(127\.0\.0\.1|localhost|\[::1\]):\d{2,5}/[A-Za-z0-9/_-]*$")


def _s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")


class HandoffView(APIView):
    """The desktop app swaps the one-time code from the browser for its
    device token, proving with its verifier that it started the sign-in."""

    permission_classes = [AllowAny]
    throttle_scope = "auth"

    def post(self, request):
        code = str(request.data.get("code", ""))
        verifier = str(request.data.get("verifier", ""))
        data = cache.get(f"passkey-handoff:{code}") if code else None
        cache.delete(f"passkey-handoff:{code}")
        if not data or len(verifier) < 32 or not hmac.compare_digest(_s256(verifier), data["challenge"]):
            return Response({"detail": "This sign-in expired. Try again."}, status=400)
        return Response(data["payload"], status=201)


class TicketView(APIView):
    """Signed in on the desktop: a 5-minute ticket that lets the browser
    page add a passkey to this account."""

    def post(self, request):
        ticket = secrets.token_urlsafe(32)
        cache.set(f"passkey-ticket:{ticket}", str(request.user.id), CEREMONY_TTL)
        return Response({"ticket": ticket})


def _ticket_account(request):
    from .models import Account

    ticket = str(request.data.get("ticket", ""))
    account_id = cache.get(f"passkey-ticket:{ticket}") if ticket else None
    return Account.objects.filter(id=account_id, is_active=True).first() if account_id else None


class TicketRegisterOptionsView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []
    throttle_scope = "auth"

    def post(self, request):
        account = _ticket_account(request)
        if account is None:
            return Response({"detail": "This link expired. Start again from the Clavium app."}, status=400)
        request.user = account
        return RegisterOptionsView().post(request)


class TicketRegisterView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []
    throttle_scope = "auth"

    def post(self, request):
        account = _ticket_account(request)
        if account is None:
            return Response({"detail": "This link expired. Start again from the Clavium app."}, status=400)
        cache.delete(f"passkey-ticket:{request.data.get('ticket')}")
        request.user = account
        return RegisterView().post(request)


def passkey_page(request):
    """The browser page desktop apps open to use a passkey on Clavium's
    own domain (sign in, or add a passkey)."""
    mode = request.GET.get("mode", "signin")
    redirect = request.GET.get("redirect", "")
    if mode not in ("signin", "add") or (redirect and not LOOPBACK.match(redirect)):
        return render(request, "accounts/passkey.html", {"error": "This link is not valid. Start again from the Clavium app."}, status=400)
    nonce = secrets.token_urlsafe(16)
    resp = render(request, "accounts/passkey.html", {"mode": mode, "nonce": nonce})
    resp["Content-Security-Policy"] = (
        f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )
    resp["Referrer-Policy"] = "no-referrer"
    resp["Cache-Control"] = "no-store"
    return resp


def assetlinks(request):
    """Lets the Android app use passkeys for Clavium's domain."""
    fps = android_cert_fingerprints()
    body = [
        {
            "relation": ["delegate_permission/common.handle_all_urls", "delegate_permission/common.get_login_creds"],
            "target": {"namespace": "android_app", "package_name": settings.CLAVIUM_ANDROID_PACKAGE, "sha256_cert_fingerprints": fps},
        }
    ] if fps else []
    return JsonResponse(body, safe=False)
