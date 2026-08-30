// IPC layer — typed wrappers around Tauri invoke() calls.
//
// Security rule: the frontend never touches raw keys, passwords are sent
// only to unlock/create commands, and secrets are requested only when
// explicitly needed (get_item). No password or secret is ever stored in
// localStorage, sessionStorage, or any browser-style storage.

import { invoke } from "@tauri-apps/api/core";

// ─── Types ──────────────────────────────────────────────

export interface SessionStatus {
  state: "locked" | "unlocked";
  has_vault_path: boolean;
  record_count: number;
  vault_name: string | null;
  vault_path: string | null;
}

export interface ItemSummary {
  id: string;
  name: string;
  kind: string;
  username: string | null;
  url: string | null;
  created_at: number;
  updated_at: number;
}

export interface ItemDetail extends ItemSummary {
  secret: string;
  notes: string | null;
}

export interface CreateItemInput {
  name: string;
  kind: string;
  username: string | null;
  secret: string;
  url: string | null;
  notes: string | null;
}

export interface GenerateOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  digits: boolean;
  symbols: boolean;
  exclude: string | null;
}

export interface GeneratedPassword {
  password: string;
  entropy_bits: number;
}

export interface AnalysisResult {
  entropy_bits: number;
  strength: string;
  issues: string[];
  recommendations: string[];
}

export interface SecurityPosture {
  overall: string;
  authentication: string;
  vault_protection: string;
  device_protection: string;
  credential_hygiene: string;
  backup_protection: string;
  recommendations: string[];
}

// ─── Auth commands ───────────────────────────────────────

export async function createVault(password: string, path: string): Promise<void> {
  await invoke("create_vault", { password, path });
}

export async function unlockVault(password: string, path: string): Promise<void> {
  await invoke("unlock_vault", { password, path });
}

export async function lockVault(): Promise<void> {
  await invoke("lock_vault");
}

export async function getSessionStatus(): Promise<SessionStatus> {
  return await invoke("get_session_status");
}

export async function suggestVaultPath(vaultName?: string | null): Promise<string> {
  return await invoke("suggest_vault_path", { vaultName: vaultName || null });
}

export async function vaultExists(path: string): Promise<boolean> {
  return await invoke("vault_exists", { path });
}

// ─── Vault commands ──────────────────────────────────────

export async function listItems(): Promise<ItemSummary[]> {
  return await invoke("list_items");
}

export async function getItem(name: string): Promise<ItemDetail> {
  return await invoke("get_item", { name });
}

export async function searchItems(query: string): Promise<ItemSummary[]> {
  return await invoke("search_items", { query });
}

export async function createItem(input: CreateItemInput): Promise<void> {
  await invoke("create_item", { input });
}

export async function deleteItem(name: string): Promise<void> {
  await invoke("delete_item", { name });
}

// ─── Password commands ───────────────────────────────────

export async function generatePassword(opts: GenerateOptions): Promise<GeneratedPassword> {
  return await invoke("generate_password", { opts });
}

export async function analyzePassword(password: string): Promise<AnalysisResult> {
  return await invoke("analyze_password", { passwordValue: password });
}

// ─── Security commands ───────────────────────────────────

export async function getSecurityPosture(): Promise<SecurityPosture> {
  return await invoke("get_security_posture");
}
