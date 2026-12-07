"""How a person unlocks their vault, read from the synced keyring header.

The header lists key slots (password, strict, passkey/PRF, recovery) but
holds no secret: the server can see *how* a vault opens, never open it.
"""


def summary(account) -> dict:
    from sync.models import SyncVault

    sv = SyncVault.objects.filter(account=account).only("keyring_header").first()
    slots = (sv.keyring_header or {}).get("slots", []) if sv else []
    kinds = [s.get("kind") for s in slots]
    creds = [s.get("credential_id") or "" for s in slots]
    return {
        "synced": sv is not None,
        "strict": "strict" in kinds,
        "recovery_key": "recovery" in kinds,
        "hardware_unlock": any(c.startswith(("device:", "hello:")) for c in creds),
        "passkeys": account.passkeys.count(),
    }


def is_strict(account) -> bool:
    return summary(account)["strict"]
