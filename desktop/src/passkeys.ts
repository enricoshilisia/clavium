// Passkeys and Windows Hello on the desktop.
// - Windows Hello: daily vault unlock (Windows 10 and 11), in Rust.
// - Passkeys for the Clavium account: used in the browser on Clavium's own
//   domain and handed back to the app with a one-time code (see
//   src-tauri/src/browser_passkey.rs).

import { invoke } from "@tauri-apps/api/core";

import { api, getOrCreateClientDeviceId, sessionFromSignIn, type AccountSession } from "./account";
import { controlPlaneUrl } from "./config";
import type { VaultRecord } from "./types";

export interface HelloStatus {
  available: boolean;
  enabled: boolean;
}

export const helloStatus = (path?: string) => invoke<HelloStatus>("hello_status", { path: path ?? null });
export const helloEnable = () => invoke<void>("hello_enable");
export const helloDisable = () => invoke<void>("hello_disable");
export const vaultUnlockHello = (path: string) => invoke<VaultRecord[]>("vault_unlock_hello", { path });

const deviceName = () => `Clavium Desktop (${navigator.platform || "computer"})`;

/** Sign in to the Clavium account with a passkey, through the browser. */
export async function signInWithPasskey(): Promise<AccountSession> {
  const { code, verifier } = await invoke<{ code: string; verifier: string }>("passkey_browser_sign_in", {
    server: controlPlaneUrl(),
    clientDeviceId: getOrCreateClientDeviceId(),
    name: deviceName(),
    platform: navigator.platform || "desktop",
  });
  const r = await fetch(`${controlPlaneUrl()}/api/accounts/passkeys/handoff/`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code, verifier }),
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.detail || `Sign-in failed (HTTP ${r.status})`);
  return sessionFromSignIn(data);
}

export interface PasskeyRow {
  id: string;
  name: string;
  created_at: string;
  last_used_at: string | null;
  synced: boolean;
}

export const listPasskeys = (s: AccountSession): Promise<PasskeyRow[]> => api(s, "GET", "/api/accounts/passkeys/");
export const removePasskey = (s: AccountSession, id: string) => api(s, "DELETE", `/api/accounts/passkeys/${id}/`);

/** Open the browser to create a passkey for this account. */
export async function addPasskeyInBrowser(s: AccountSession) {
  const { ticket } = await api(s, "POST", "/api/accounts/passkeys/ticket/");
  await invoke("passkey_browser_add", { server: controlPlaneUrl(), ticket, name: "Passkey" });
}

// ---- strict mode: master password AND this PC's Windows Hello key ----

export interface StrictStatus {
  strict: boolean;
  helloAvailable: boolean;
}

export const strictStatus = (path?: string) => invoke<StrictStatus>("strict_status", { path: path ?? null });
export const strictEnable = (masterPassword: string) => invoke<void>("strict_enable", { masterPassword });
export const strictDisable = (masterPassword: string) => invoke<void>("strict_disable", { masterPassword });
export const vaultUnlockStrict = (path: string, masterPassword: string) => invoke<VaultRecord[]>("vault_unlock_strict", { path, masterPassword });
