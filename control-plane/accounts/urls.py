from django.urls import path

from . import passkeys, views

urlpatterns = [
    path("register/", views.RegisterView.as_view(), name="account-register"),
    path("devices/register/", views.DeviceRegisterView.as_view(), name="device-register"),
    path("devices/", views.DeviceListView.as_view(), name="device-list"),
    path("passkeys/", passkeys.PasskeyListView.as_view(), name="passkey-list"),
    path("passkeys/<uuid:passkey_id>/", passkeys.PasskeyDetailView.as_view(), name="passkey-detail"),
    path("passkeys/register/options/", passkeys.RegisterOptionsView.as_view(), name="passkey-register-options"),
    path("passkeys/register/", passkeys.RegisterView.as_view(), name="passkey-register"),
    path("passkeys/login/options/", passkeys.LoginOptionsView.as_view(), name="passkey-login-options"),
    path("passkeys/login/", passkeys.LoginView.as_view(), name="passkey-login"),
    path("passkeys/handoff/", passkeys.HandoffView.as_view(), name="passkey-handoff"),
    path("passkeys/ticket/", passkeys.TicketView.as_view(), name="passkey-ticket"),
    path("passkeys/ticket/options/", passkeys.TicketRegisterOptionsView.as_view(), name="passkey-ticket-options"),
    path("passkeys/ticket/register/", passkeys.TicketRegisterView.as_view(), name="passkey-ticket-register"),
    path("me/", views.MeView.as_view(), name="account-me"),
    path("email/send/", views.EmailVerificationSendView.as_view(), name="email-verification-send"),
    path("email/verify/", views.EmailVerificationConfirmView.as_view(), name="email-verification-confirm"),
    path("devices/<uuid:device_id>/revoke/", views.DeviceRevokeView.as_view(), name="device-revoke"),
]
