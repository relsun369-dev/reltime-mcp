#!/usr/bin/env node

/**
 * @rel-time/mcp-server v2.6.3
 * Official Model Context Protocol (MCP) Server for Rel-Time (https://rel-time.com)
 *
 * 24/7 AI Agent Memory & Configuration Monitoring (ZK-MIM) + Sovereign Dual-Pulse Watches +
 * Hardware Passkey Attribution + Bitcoin Timechain & VDF Sequencing (T_index) +
 * Forensic Directory Audits + Deterministic 64-Ray Sun-Stamp SVG.
 * Uses native Node.js (>=18) crypto, fs, http, and fetch over JSON-RPC 2.0 stdio transport.
 */

const crypto = require("crypto");
const dns = require("dns");
const fs = require("fs");
const http = require("http");
const os = require("os");
const path = require("path");
const readline = require("readline");
const { execFile, spawn } = require("child_process");
let PDFDocument, PDFName, PDFString, QRCode, sharp;
try { ({ PDFDocument, PDFName, PDFString } = require("pdf-lib")); } catch {}
try { QRCode = require("qrcode"); } catch {}
try { sharp = require("sharp"); } catch {}

const MAX_WATCH_DIR_FILE_BYTES = 50 * 1024 * 1024; // 50 MB consistent cap for directory watches
const MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024; // 2 MB unified rollback snapshot cap
const MAX_RECURSION_DEPTH = 24;

let ACTIVE_DAEMON_STATE_AUTH_KEY = "";
let ACTIVE_STATE_AUTH_SUPPLIED = false;
let STDIN_BIOMETRIC_TOKEN = "";

function consumeStateAuthFromStdinIfRequested() {
  if (!process.argv.includes("--state-auth-stdin")) return;
  try {
    const raw = fs.readFileSync(0, "utf8").trim();
    if (!raw) return;
    const firstLine = raw.split(/\r?\n/)[0].trim();
    if (!firstLine) return;
    const parsed = JSON.parse(firstLine);
    if (parsed && typeof parsed.state_auth_key === "string" && parsed.state_auth_key.trim()) {
      ACTIVE_DAEMON_STATE_AUTH_KEY = parsed.state_auth_key.trim();
      ACTIVE_STATE_AUTH_SUPPLIED = true;
    }
    if (parsed && typeof parsed.biometric_token === "string" && parsed.biometric_token.trim()) {
      STDIN_BIOMETRIC_TOKEN = parsed.biometric_token.trim();
    }
  } catch {}
}

function resolveWindowsPowerShellPath() {
  const sysRoot = process.env.SystemRoot || process.env.WINDIR || "C:\\Windows";
  return path.join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
}

function isValidWatchId(id) {
  return typeof id === "string" && /^[a-zA-Z0-9_-]{4,128}$/.test(id);
}

function resolveRealOrParentPath(p) {
  const resolved = path.resolve(String(p || ""));
  try {
    return fs.realpathSync(resolved);
  } catch {
    const parent = path.dirname(resolved);
    if (parent === resolved) return resolved;
    return path.join(resolveRealOrParentPath(parent), path.basename(resolved));
  }
}

function isPathInsideBase(targetPath, baseDir) {
  if (!targetPath || !baseDir) return false;
  const resolvedBase = resolveRealOrParentPath(baseDir);
  const resolvedTarget = resolveRealOrParentPath(targetPath);
  return resolvedTarget === resolvedBase || resolvedTarget.startsWith(resolvedBase + path.sep);
}

function confineWritableOutputPath(rawPath, label = "output_path") {
  const cleaned = String(rawPath || "").trim();
  if (!cleaned || /[\x00-\x1f]/.test(cleaned)) {
    throw new Error(`Invalid ${label}: empty or contains control characters.`);
  }
  const expanded = cleaned.startsWith("~") ? path.join(os.homedir(), cleaned.slice(1)) : cleaned;
  const realTarget = resolveRealOrParentPath(expanded);
  const allowedRoots = [os.homedir(), process.cwd(), os.tmpdir()].filter(Boolean);
  if (!allowedRoots.some((root) => isPathInsideBase(realTarget, root))) {
    throw new Error(`Blocked ${label}: target path must reside inside the user home, workspace, or temp directory.`);
  }
  const reltimeDir = resolveRealOrParentPath(path.join(os.homedir(), ".reltime"));
  const forbiddenDirs = [
    path.join(os.homedir(), ".ssh"),
    path.join(os.homedir(), ".gnupg"),
    path.join(os.homedir(), ".aws"),
    path.join(reltimeDir, "watches"),
  ];
  for (const dir of forbiddenDirs) {
    if (isPathInsideBase(realTarget, dir)) {
      throw new Error(`Blocked ${label}: refusing to write inside protected directory.`);
    }
  }
  const forbiddenFiles = [
    path.join(reltimeDir, "settings.json"),
    path.join(reltimeDir, "api_key.json"),
    path.join(reltimeDir, "passkey.json"),
    path.join(reltimeDir, "sovereign-identity.json"),
    path.join(reltimeDir, "sovereign-vault.json"),
    path.join(reltimeDir, "desktop-api-key.txt"),
  ].map((f) => resolveRealOrParentPath(f));
  if (forbiddenFiles.includes(realTarget) || realTarget.includes(`${path.sep}.git${path.sep}hooks${path.sep}`)) {
    throw new Error(`Blocked ${label}: refusing to overwrite protected security configuration.`);
  }
  return realTarget;
}

function stableCanonicalStringify(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((v) => stableCanonicalStringify(v)).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => `${JSON.stringify(k)}:${stableCanonicalStringify(value[k])}`).join(",") + "}";
}

function computeWatchStateMac(stateObj, secretKey) {
  if (!stateObj || !secretKey) return "";
  const canonical = stableCanonicalStringify({
    watch_id: stateObj.watch_id || "",
    target_path: stateObj.target_path || "",
    mode: stateObj.mode || "",
    cadence: stateObj.cadence || "",
    status: stateObj.status || "",
    snoozed_until_ms: stateObj.snoozed_until_ms || null,
    breach_incident_open: Boolean(stateObj.breach_incident_open),
    state_spine_hash: stateObj.state_spine_hash || null,
    state_sequence: Number(stateObj.state_sequence || 0),
    baseline_files: stateObj.baseline_files || {},
    in_flight_files: stateObj.in_flight_files || {},
  });
  return crypto.createHmac("sha256", String(secretKey)).update(canonical, "utf8").digest("hex");
}

function verifyWatchStateMac(stateObj, secretKey) {
  if (!stateObj || !secretKey || typeof stateObj.state_mac !== "string" || !stateObj.state_mac) {
    return false;
  }
  const expected = computeWatchStateMac(stateObj, secretKey);
  return safeEqualStrings(stateObj.state_mac, expected);
}

function computeSettingsMac(settingsObj, secretKey) {
  if (!settingsObj || !secretKey) return "";
  const canonical = stableCanonicalStringify({
    require_biometric_on_resolve: settingsObj.require_biometric_on_resolve !== false,
    notify_on_breach: settingsObj.notify_on_breach !== false,
    notify_on_node_dark: settingsObj.notify_on_node_dark !== false,
    interactive_popup_resolve: settingsObj.interactive_popup_resolve !== false,
    custom_ignore_patterns: String(settingsObj.custom_ignore_patterns || ""),
    alert_email: String(settingsObj.alert_email || ""),
    slack_webhook_url: String(settingsObj.slack_webhook_url || ""),
    discord_webhook_url: String(settingsObj.discord_webhook_url || ""),
    telegram_bot_token: String(settingsObj.telegram_bot_token || ""),
    telegram_chat_id: String(settingsObj.telegram_chat_id || ""),
    siem_webhook_url: String(settingsObj.siem_webhook_url || ""),
    dead_mans_switch_url: String(settingsObj.dead_mans_switch_url || ""),
  });
  return crypto.createHmac("sha256", String(secretKey)).update(canonical, "utf8").digest("hex");
}

function verifySettingsMac(settingsObj, secretKey) {
  if (!settingsObj || !secretKey || typeof settingsObj.settings_mac !== "string" || !settingsObj.settings_mac) {
    return false;
  }
  const expected = computeSettingsMac(settingsObj, secretKey);
  return safeEqualStrings(settingsObj.settings_mac, expected);
}

async function verifyOneTimeBiometricTokenFromVault(tokenOverride = "") {
  const token = String(tokenOverride || STDIN_BIOMETRIC_TOKEN || "").trim();
  const port = Number(process.env.RELTIME_VAULT_PORT || 0);
  if (!token || !Number.isInteger(port) || port < 1024 || port > 65535) {
    return false;
  }
  try {
    const res = await fetch(`http://127.0.0.1:${port}/_auth/consume-biometric-token`, {
      method: "POST",
      redirect: "error",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
      signal: AbortSignal.timeout(3000),
    });
    if (!res.ok) return false;
    const data = await res.json().catch(() => ({}));
    return Boolean(data && data.ok === true);
  } catch {
    return false;
  }
}

function spawnDetachedWatchDaemon(watchId, apiKey) {
  const daemonEnv = { ...process.env, RELTIME_API_KEY: apiKey, RELTIME_API_URL: API_BASE };
  delete daemonEnv.RELTIME_IPC_TOKEN;
  delete daemonEnv.RELTIME_NATIVE_SECRET;
  delete daemonEnv.RELTIME_SERVER_BIOMETRIC_VERIFIED;
  delete daemonEnv.RELTIME_BIOMETRIC_TOKEN;
  delete daemonEnv.RELTIME_STATE_AUTH_KEY;

  const args = [__filename, "--watch-daemon", watchId];
  const passAuthOverStdin = Boolean(ACTIVE_DAEMON_STATE_AUTH_KEY);
  if (passAuthOverStdin) {
    args.push("--state-auth-stdin");
  }
  const child = spawn(process.execPath, args, {
    detached: true,
    stdio: [passAuthOverStdin ? "pipe" : "ignore", "ignore", "ignore"],
    env: daemonEnv,
  });
  if (passAuthOverStdin && child.stdin) {
    try {
      child.stdin.end(JSON.stringify({ state_auth_key: ACTIVE_DAEMON_STATE_AUTH_KEY }) + "\n");
    } catch {}
  }
  child.unref();
  return child;
}

function restartWatchDaemonIfStandalone(watchState, apiKey) {
  // When running standalone (no shared Keychain/vault-daemon state_auth_key), each daemon has
  // its own ephemeral secret; cleanly restart it after an authorized biometric action so it
  // adopts the authorized baseline without triggering a false WATCH_STATE_TAMPERED alert.
  if (ACTIVE_STATE_AUTH_SUPPLIED || !watchState || !isValidWatchId(watchState.watch_id)) return;
  if (watchState.pid && isProcessAlive(watchState.pid) && Number(watchState.pid) !== process.pid) {
    try {
      process.kill(watchState.pid, "SIGTERM");
    } catch {}
    const child = spawnDetachedWatchDaemon(watchState.watch_id, apiKey || watchState.api_key || "");
    watchState.pid = child.pid;
    saveLocalWatchState(watchState);
  }
}

function writeAtomicFileSync(filePath, content, mode = 0o600) {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  let fd = null;
  try {
    fd = fs.openSync(tmpPath, "wx", mode);
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), "utf8");
    fs.writeSync(fd, buf, 0, buf.length);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch {}
    }
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {}
    throw err;
  }
}

function parseIpv6ToGroups(raw) {
  let addr = String(raw || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  const zoneIdx = addr.indexOf("%");
  if (zoneIdx !== -1) addr = addr.slice(0, zoneIdx);
  if (!addr || !addr.includes(":")) return null;

  // Handle embedded IPv4 dotted-quad tail (e.g. ::ffff:127.0.0.1 or 64:ff9b::169.254.169.254)
  const lastColon = addr.lastIndexOf(":");
  const tail = addr.slice(lastColon + 1);
  if (tail.includes(".")) {
    const m = tail.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!m) return null;
    const octs = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
    if (octs.some((o) => o < 0 || o > 255)) return null;
    const hi = ((octs[0] << 8) | octs[1]).toString(16);
    const lo = ((octs[2] << 8) | octs[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const dblParts = addr.split("::");
  if (dblParts.length > 2) return null;
  const left = dblParts[0] ? dblParts[0].split(":") : [];
  const right = dblParts.length === 2 && dblParts[1] ? dblParts[1].split(":") : [];
  if (dblParts.length === 1 && left.length !== 8) return null;
  if (dblParts.length === 2 && left.length + right.length >= 8) return null;

  const missing = dblParts.length === 2 ? 8 - (left.length + right.length) : 0;
  const full = [...left, ...new Array(missing).fill("0"), ...right];
  if (full.length !== 8) return null;

  const groups = [];
  for (const g of full) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    groups.push(parseInt(g, 16));
  }
  return groups;
}

function isPrivateOrLocalIpv4Octets(a, b) {
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateOrLocalIp(ip) {
  const h = String(ip || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!h) return true;
  if (h.includes(":")) {
    const g = parseIpv6ToGroups(h);
    if (!g) return true; // Fail closed on malformed IPv6
    const allZero = g.every((x) => x === 0);
    if (allZero) return true; // ::/128
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0 && g[7] === 1) {
      return true; // ::1/128
    }
    // ::ffff:0:0/96 (IPv4-mapped, dotted or hex) and ::/96 (legacy IPv4-compatible)
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && (g[5] === 0xffff || g[5] === 0)) {
      const a = (g[6] >> 8) & 0xff;
      const b = g[6] & 0xff;
      return isPrivateOrLocalIpv4Octets(a, b);
    }
    // 64:ff9b::/96 & 64:ff9b:1::/48 (NAT64)
    if (g[0] === 0x0064 && g[1] === 0xff9b) {
      if (g[2] === 0x0001) return true;
      if (g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
        const a = (g[6] >> 8) & 0xff;
        const b = g[6] & 0xff;
        return isPrivateOrLocalIpv4Octets(a, b);
      }
    }
    // 2002::/16 (6to4 embeds IPv4 in groups 1..2)
    if (g[0] === 0x2002) {
      const a = (g[1] >> 8) & 0xff;
      const b = g[1] & 0xff;
      return isPrivateOrLocalIpv4Octets(a, b);
    }
    if ((g[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
    if ((g[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((g[0] & 0xffc0) === 0xfec0) return true; // fec0::/10 site-local
    if ((g[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
    if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true; // 100::/64 discard
    if (g[0] === 0x2001 && (g[1] === 0x0db8 || g[1] === 0x0000)) return true; // doc / Teredo
    return false;
  }
  const ipv4Match = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const octs = [Number(ipv4Match[1]), Number(ipv4Match[2]), Number(ipv4Match[3]), Number(ipv4Match[4])];
    if (octs.some((o) => o < 0 || o > 255)) return true;
    return isPrivateOrLocalIpv4Octets(octs[0], octs[1]);
  }
  return true;
}

function isPrivateOrLocalHostname(hostname) {
  const h = String(hostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!h) return true;
  if (
    h === "localhost" ||
    h === "0.0.0.0" ||
    h === "::1" ||
    h === "::" ||
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h.endsWith(".arpa")
  ) {
    return true;
  }
  if (h.includes(":") || /^\d{1,3}(\.\d{1,3}){3}$/.test(h)) {
    return isPrivateOrLocalIp(h);
  }
  if (/^(0x[0-9a-f]+|[0-9]+)$/i.test(h)) return true;
  return false;
}

async function validateSafeWebhookUrlAsync(rawUrl) {
  const trimmed = String(rawUrl || "").trim();
  if (!trimmed || trimmed.length > 2048) return null;
  let u;
  try {
    u = new URL(trimmed);
  } catch {
    return null;
  }
  if (u.protocol !== "https:") return null;
  if (u.username || u.password) return null;
  if (isPrivateOrLocalHostname(u.hostname)) return null;
  try {
    const records = await dns.promises.lookup(u.hostname, { all: true });
    if (!Array.isArray(records) || records.length === 0) return null;
    for (const rec of records) {
      if (isPrivateOrLocalIp(rec.address)) return null;
    }
  } catch {
    return null;
  }
  return u.toString();
}

function sha256FileStreaming(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
    stream.on("error", (err) => reject(err));
  });
}

function sha256FilePrefixStreaming(filePath, prefixLen) {
  return new Promise((resolve, reject) => {
    if (prefixLen <= 0) {
      return resolve(crypto.createHash("sha256").update(Buffer.alloc(0)).digest("hex"));
    }
    const hash = crypto.createHash("sha256");
    let bytesRead = 0;
    const stream = fs.createReadStream(filePath, { start: 0, end: prefixLen - 1 });
    stream.on("data", (chunk) => {
      bytesRead += chunk.length;
      hash.update(chunk);
    });
    stream.on("end", () => {
      if (bytesRead < prefixLen) {
        return reject(new Error("SHORT_PREFIX_READ"));
      }
      resolve(hash.digest("hex"));
    });
    stream.on("error", (err) => reject(err));
  });
}

async function readAndHashFileAsync(filePath, maxBufferBytes = MAX_SNAPSHOT_BYTES) {
  const st = fs.statSync(filePath);
  if (st.size <= maxBufferBytes) {
    const buf = fs.readFileSync(filePath);
    const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
    return { sizeBytes: buf.length, sha256, buf };
  }
  const sha256 = await sha256FileStreaming(filePath);
  return { sizeBytes: st.size, sha256, buf: null };
}

function normalizeApiBase(rawUrl) {
  const cleaned = (rawUrl || "https://rel-time.com/api/v1").trim().replace(/\/+$/, "");
  if (
    cleaned === "https://rel-time.com/v1" ||
    cleaned === "https://rel-time.com" ||
    cleaned.includes("api.rel-time.com")
  ) {
    return "https://rel-time.com/api/v1";
  }
  return cleaned;
}

function isValidApiKeyCandidate(k) {
  if (!k || typeof k !== "string") return false;
  const trimmed = k.trim();
  if (!trimmed || trimmed.length < 16) return false;
  if (trimmed.includes("${") || trimmed.includes("...") || trimmed.includes("YOUR_") || trimmed.includes("<")) {
    return false;
  }
  return trimmed.startsWith("rel_");
}

const API_BASE = normalizeApiBase(process.env.RELTIME_API_URL);
const WEB_BASE = (process.env.RELTIME_WEB_URL || "https://rel-time.com").replace(/\/+$/, "");
let CURRENT_API_KEY = isValidApiKeyCandidate(process.env.RELTIME_API_KEY)
  ? process.env.RELTIME_API_KEY.trim()
  : "";

const PASSKEY_CONFIG_DIR = path.join(os.homedir(), ".reltime");
const PASSKEY_CONFIG_PATH = path.join(PASSKEY_CONFIG_DIR, "passkey.json");
const API_KEY_CONFIG_PATH = path.join(PASSKEY_CONFIG_DIR, "api_key.json");
const WATCHES_CONFIG_DIR = path.join(PASSKEY_CONFIG_DIR, "watches");
const SETTINGS_CONFIG_PATH = path.join(PASSKEY_CONFIG_DIR, "settings.json");
const STATE_SPINE_CONFIG_PATH = path.join(PASSKEY_CONFIG_DIR, "state_spine.json");
let LAST_INVOICE_PACK = null;

const SERVER_INFO = {
  name: "rel-time-mcp-server",
  version: "2.6.3",
};

/**
 * Advances the local Forward-Secure Hash-Chain State Spine (S_i = SHA256(S_{i-1} || H(file_i) || seq_i)).
 * Ensures any silent deletion or reordering of past episodes breaks the local cryptographic chain.
 */
function advanceLocalStateSpine(scopeId, fileOrClientHash) {
  const scope = String(scopeId || "global").trim();
  const digest = String(fileOrClientHash || "").trim().toLowerCase();
  let spineStore = {};
  try {
    if (fs.existsSync(STATE_SPINE_CONFIG_PATH)) {
      spineStore = JSON.parse(fs.readFileSync(STATE_SPINE_CONFIG_PATH, "utf8")) || {};
    }
  } catch (e) {
    spineStore = {};
  }

  const prevEntry = spineStore[scope] || null;
  const prevSpine =
    prevEntry && prevEntry.state_spine_hash
      ? prevEntry.state_spine_hash
      : crypto.createHash("sha256").update(`REL-TIME-GENESIS-SPINE:${scope}`, "utf8").digest("hex");
  const nextSeq = Number((prevEntry && prevEntry.state_sequence) || 0) + 1;
  const nextSpine = crypto
    .createHash("sha256")
    .update(`${prevSpine}:${digest}:${nextSeq}`, "utf8")
    .digest("hex");

  spineStore[scope] = {
    state_spine_hash: nextSpine,
    prev_state_spine_hash: prevSpine,
    state_sequence: nextSeq,
    last_digest: digest,
    updated_at_utc: new Date().toISOString(),
  };

  try {
    writeAtomicFileSync(STATE_SPINE_CONFIG_PATH, JSON.stringify(spineStore, null, 2), 0o600);
  } catch (e) {}

  return spineStore[scope];
}

/**
 * Computes a deterministic Forward-Secure State Spine (S_i) over a Watch's live baseline files.
 */
function computeWatchBaselineSpine(watchId, baselineFiles, prevSpine = null, nextSeq = 1) {
  const entries = Object.entries(baselineFiles || {})
    .map(([rel, meta]) => `${rel}:${(meta && (meta.anchored_hash || meta.sha256)) || ""}`)
    .sort()
    .join("|");
  const baseDigest = crypto
    .createHash("sha256")
    .update(`REL-TIME-WATCH-BASELINE:${watchId}:${entries}`, "utf8")
    .digest("hex");
  const genesis =
    prevSpine ||
    crypto.createHash("sha256").update(`REL-TIME-GENESIS-SPINE:${watchId}`, "utf8").digest("hex");
  const seq = Math.max(1, Number(nextSeq) || 1);
  const stateSpineHash = crypto
    .createHash("sha256")
    .update(`${genesis}:${baseDigest}:${seq}`, "utf8")
    .digest("hex");
  return {
    manifest_root: baseDigest,
    state_spine_hash: stateSpineHash,
    prev_state_spine_hash: genesis,
    state_sequence: seq,
  };
}

/**
 * Computes the Challenge-Response Heartbeat Proof (2.c) proving the daemon is alive and holds
 * the live local State Spine (S_i) at the exact 60-second epoch window.
 */
function computeHeartbeatChallengeProof(watchId, stateSpineHash, serverChallengeNonce = null) {
  const epochMinute = Math.floor(Date.now() / 60000);
  const challengeNonce =
    serverChallengeNonce && String(serverChallengeNonce).length === 64
      ? String(serverChallengeNonce).toLowerCase()
      : crypto
          .createHash("sha256")
          .update(`REL-TIME-HB-CHALLENGE:${watchId}:${epochMinute}`, "utf8")
          .digest("hex");
  const spineClean =
    stateSpineHash ||
    crypto.createHash("sha256").update(`REL-TIME-WATCH-SPINE:${watchId}:0`, "utf8").digest("hex");
  const heartbeatProof = crypto
    .createHash("sha256")
    .update(`${challengeNonce}:${spineClean}:${watchId}`, "utf8")
    .digest("hex");
  return {
    challenge_nonce: challengeNonce,
    heartbeat_proof: heartbeatProof,
  };
}

function loadSovereignSettings() {
  const defaults = {
    alert_email: "",
    slack_webhook_url: "",
    discord_webhook_url: "",
    telegram_bot_token: "",
    telegram_chat_id: "",
    siem_webhook_url: "",
    dead_mans_switch_url: "",
    notify_on_breach: true,
    notify_on_node_dark: true,
    notify_on_auto_seal: false,
    strict_zk_telemetry: true,
    interactive_popup_resolve: true,
    auto_open_browser_report: false,
    ignore_office_temp_files: true,
    custom_ignore_patterns: "",
    require_biometric_on_resolve: true,
    launch_sentinel_at_login: true,
    default_watch_mode: "vault_lock",
    default_anchor_mode: "temporal",
  };
  try {
    if (fs.existsSync(SETTINGS_CONFIG_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(SETTINGS_CONFIG_PATH, "utf8"));
      return { ...defaults, ...parsed };
    }
  } catch (e) {}
  return defaults;
}

function formatCloudTargetPath(rawPath) {
  const s = loadSovereignSettings();
  if (s.strict_zk_telemetry !== false) {
    const h = crypto.createHash("sha256").update(String(rawPath || ""), "utf8").digest("hex").slice(0, 12);
    return `zk_vault_${h}`;
  }
  return redactHomePath(rawPath);
}

function formatCloudHostName(rawHost) {
  const s = loadSovereignSettings();
  if (s.strict_zk_telemetry !== false) {
    const h = crypto.createHash("sha256").update(String(rawHost || os.hostname() || ""), "utf8").digest("hex").slice(0, 8);
    return `zk_node_${h}`;
  }
  return rawHost || os.hostname() || "sovereign-node";
}

function formatCloudTamperedFiles(tamperedList) {
  if (!Array.isArray(tamperedList)) return [];
  const s = loadSovereignSettings();
  if (s.strict_zk_telemetry === false) return tamperedList;
  return tamperedList.map((t) => {
    if (typeof t === "string") {
      return `zk_file_${crypto.createHash("sha256").update(t, "utf8").digest("hex").slice(0, 12)}`;
    }
    const relHash = crypto
      .createHash("sha256")
      .update(String(t.relative_path || t.file_name || ""), "utf8")
      .digest("hex")
      .slice(0, 12);
    return {
      ...t,
      file_name: `zk_file_${relHash}`,
      relative_path: `zk_file_${relHash}`,
    };
  });
}

const PROTECTED_AGENT_DOTFILES = new Set([
  ".claude",
  ".cursor",
  ".github",
  ".vscode",
  ".codex",
  ".gemini",
  ".windsurf",
  ".grok",
  ".qwen",
  ".kimi",
  ".kimi-code",
  ".ssh",
  ".agents",
  ".aider",
  ".cline",
  ".roo",
  ".copilot",
  ".continue",
  ".augment",
  ".amazonq",
  ".kilocode",
  ".env",
  ".env.local",
  ".env.development",
  ".env.production",
  ".npmrc",
  ".mcp.json",
  ".cursorrules",
  ".windsurfrules",
  ".clinerules",
  ".roorules",
  ".aider.conf.yml",
  ".aider.chat.history.md",
]);

function isProtectedDotfileName(itemName) {
  if (!itemName) return false;
  if (PROTECTED_AGENT_DOTFILES.has(itemName)) return true;
  if (itemName === ".env" || itemName.startsWith(".env.")) {
    const lower = itemName.toLowerCase();
    if (
      lower.endsWith(".swp") ||
      lower.endsWith(".swo") ||
      lower.endsWith(".tmp") ||
      lower.endsWith(".temp") ||
      itemName.endsWith("~")
    ) {
      return false;
    }
    return true;
  }
  return false;
}

function isRelTimeGeneratedArtifact(itemName, options = {}) {
  if (!itemName) return true;
  if (itemName.startsWith(".") && !isProtectedDotfileName(itemName)) return true;
  if (
    itemName.startsWith("reltime-stamp-") ||
    itemName.startsWith("reltime-stamped-") ||
    itemName.startsWith("reltime-doomsday-proof-") ||
    itemName.startsWith("reltime-certificate-") ||
    itemName.startsWith("reltime-audit-report-") ||
    itemName.startsWith("reltime-audit-trail-") ||
    itemName.startsWith("reltime-breach-report-") ||
    itemName === "reltime-batch-manifest.json" ||
    itemName === "_reltime_proofs" ||
    itemName === "node_modules" ||
    itemName === "browser_sandbox" ||
    itemName === "temp_media_stage" ||
    itemName === "__pycache__" ||
    itemName === ".venv" ||
    itemName === "venv" ||
    itemName === "dist" ||
    itemName === "build" ||
    itemName === "target" ||
    itemName === "coverage"
  ) {
    return true;
  }

  const settings = loadSovereignSettings();
  if (settings.ignore_office_temp_files !== false) {
    const lower = itemName.toLowerCase();
    if (
      itemName.startsWith("~$") ||
      itemName.startsWith(".~lock.") ||
      lower === "thumbs.db" ||
      lower === "desktop.ini" ||
      itemName === "Icon\r" ||
      lower.endsWith(".tmp") ||
      lower.endsWith(".temp") ||
      lower.endsWith(".swp") ||
      lower.endsWith(".swo") ||
      lower.endsWith(".crdownload") ||
      lower.endsWith(".part") ||
      itemName.endsWith("~")
    ) {
      return true;
    }
  }

  if (!options.skipCustomIgnore && settings.custom_ignore_patterns && typeof settings.custom_ignore_patterns === "string") {
    const patterns = settings.custom_ignore_patterns
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    for (const pat of patterns) {
      if (pat.startsWith("*.") && itemName.toLowerCase().endsWith(pat.slice(1).toLowerCase())) {
        return true;
      }
      if (itemName === pat) return true;
    }
  }

  return false;
}

/**
 * Recursively collects all non-artifact files inside a directory (or returns a single file),
 * automatically walking subfolders while guarding protected agent dotfiles & .git/hooks,
 * blocking symlink cycles via (dev, ino) tracking, and capping recursion depth.
 */
function collectAuditFilesRecursive(targetPath, options = {}) {
  const rootLstat = fs.lstatSync(targetPath);
  if (rootLstat.isFile()) {
    return [targetPath];
  }
  if (rootLstat.isSymbolicLink()) {
    try {
      const targetSt = fs.statSync(targetPath);
      if (targetSt.isFile()) return [targetPath];
    } catch {
      return [];
    }
  }
  const results = [];
  const visitedDirs = new Set();

  function walk(dir, depth) {
    if (depth > MAX_RECURSION_DEPTH) return;
    let dirSt;
    try {
      dirSt = fs.statSync(dir);
    } catch {
      return;
    }
    const dirKey = `${dirSt.dev}:${dirSt.ino}`;
    if (visitedDirs.has(dirKey)) return;
    visitedDirs.add(dirKey);

    let entries = [];
    try {
      entries = fs.readdirSync(dir);
    } catch (e) {
      return;
    }
    for (const item of entries) {
      const full = path.join(dir, item);
      if (item === ".git") {
        // Explicitly guard .git/hooks without traversing .git/objects
        const hooksDir = path.join(full, "hooks");
        try {
          const hooksLst = fs.lstatSync(hooksDir);
          if (hooksLst.isDirectory() && !hooksLst.isSymbolicLink()) {
            walk(hooksDir, depth + 1);
          }
        } catch {}
        continue;
      }
      if (isRelTimeGeneratedArtifact(item, options)) continue;
      try {
        const lst = fs.lstatSync(full);
        if (lst.isSymbolicLink()) {
          // Record symlinked regular files safely without ever recursing into symlinked directories
          try {
            const targetSt = fs.statSync(full);
            if (targetSt.isFile()) {
              results.push(full);
            }
          } catch {}
        } else if (lst.isDirectory()) {
          walk(full, depth + 1);
        } else if (lst.isFile()) {
          results.push(full);
        }
      } catch (e) {
        // Skip unreadable entry
      }
    }
  }

  let rootIsDir = rootLstat.isDirectory();
  if (!rootIsDir && rootLstat.isSymbolicLink()) {
    try {
      rootIsDir = fs.statSync(targetPath).isDirectory();
    } catch {}
  }
  if (rootIsDir) {
    walk(targetPath, 0);
  }
  return results.sort();
}

/**
 * Redacts the local OS user home directory prefix (e.g., /Users/Name, /home/name, C:\Users\Name)
 * to `~` so exported audit reports and payloads never leak local machine usernames.
 */
function redactHomePath(rawPath) {
  if (!rawPath || typeof rawPath !== "string") return "";
  const home = os.homedir();
  if (home) {
    const escapedHome = home.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const homeRegex = new RegExp(`^${escapedHome}(?=[/\\\\]|$)`, "i");
    if (homeRegex.test(rawPath)) {
      return rawPath.replace(homeRegex, "~");
    }
  }
  return rawPath.replace(/^(\/Users\/[^/]+|\/home\/[^/]+|[A-Za-z]:\\Users\\[^\\]+)(?=[/\\]|$)/, "~");
}

/**
 * Resolves a local file path, automatically matching macOS screenshot filenames
 * that contain Narrow No-Break Spaces (U+202F) or Non-Breaking Spaces (U+00A0)
 * when the caller passes normal ASCII spaces.
 */
function resolveLocalFilePath(rawPath) {
  const resolved = path.resolve(rawPath);
  if (fs.existsSync(resolved)) {
    return resolved;
  }
  const dir = path.dirname(resolved);
  const targetBase = path.basename(resolved);
  const normalizeSpaces = (s) => s.normalize("NFC").replace(/[\u00A0\u202F\u2007\u2009\s]+/g, " ");
  const normalizedTarget = normalizeSpaces(targetBase);
  try {
    if (fs.existsSync(dir)) {
      const entries = fs.readdirSync(dir);
      for (const entry of entries) {
        if (normalizeSpaces(entry) === normalizedTarget) {
          return path.join(dir, entry);
        }
      }
    }
  } catch (e) {
    // Ignore directory read error
  }
  return resolved;
}

/**
 * Loads saved API key from ~/.reltime/api_key.json if not provided via env/args.
 */
function loadSavedApiKey() {
  if (isValidApiKeyCandidate(CURRENT_API_KEY)) {
    return CURRENT_API_KEY.trim();
  }
  if (isValidApiKeyCandidate(process.env.RELTIME_API_KEY)) {
    CURRENT_API_KEY = process.env.RELTIME_API_KEY.trim();
    return CURRENT_API_KEY;
  }
  try {
    if (fs.existsSync(API_KEY_CONFIG_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(API_KEY_CONFIG_PATH, "utf8"));
      if (isValidApiKeyCandidate(parsed.api_key)) {
        CURRENT_API_KEY = parsed.api_key.trim();
        return CURRENT_API_KEY;
      }
    }
  } catch (e) {
    // Ignore corrupted file
  }
  return "";
}

function buildPackSelectionPrompt(contextMessage) {
  return {
    status: "pack_selection_required",
    api_endpoint: API_BASE,
    important_instruction_for_ai_agent:
      "DO NOT tell the user to edit ~/.zshrc, .mcp.json, or restart Claude/Cursor! The MCP server manages and persists API keys automatically in ~/.reltime/api_key.json. Simply ask the user right here in chat whether they want **Agent Sentinel (`sentinel` — $39/mo · 10 Armed 24/7 Watches + 250 Hashes/mo via Stripe Subscription)**, the **Agent Sentinel +11 Watch Top-Up (`watch_11` — $39/mo · expands a Sentinel key from 10 → 21 Watches max)**, **Sovereign Command (`enterprise` — $399/mo · 64 Armed 24/7 Watches + 5,000 Priority Hashes/mo + Multi-Host Fleet + SIEM Webhooks via Stripe Subscription)**, or a **One-Time Hash Credit Top-Up (`credits_250` $25 / +250 Hashes or `standard` $50 / +500 Hashes via Bitcoin Lightning `lightning`, USDC `usdc`, or Stripe `stripe`)** (or if they already have a `rel_key_...` key to paste). Then call `reltime_provision_agent_key` with `action: 'create_invoice'`, `pack`, and `payment_method`.",
    message:
      contextMessage ||
      "No Rel-Time API key is active yet. Ask the user which tier (Agent Sentinel $39/mo or Sovereign Command $399/mo via Stripe, or a one-time Hash Top-Up via Lightning, USDC, or Stripe) they prefer:",
    available_packs: [
      {
        pack: "sentinel",
        name: "1. Agent Sentinel ($39/mo · 10 Armed 24/7 Watches + 250 Hashes/mo · Personal AI Agents)",
        price_usd: "$39.00",
        credits: 250,
        settlement_queue: "Hourly Bitcoin Batch Bus (60-Min Merkle Settlement · <2ms Local Kernel Tripwires)",
        hashing_modes: "10 Armed 24/7 Watches (expandable once by +11 to 21 max · 1 Workstation · Watcher & Chronicler Close-of-Day) + Unified Temporal VDF (T_index) + Forward-Secure State Spine (S_i)",
        payment_methods: ["stripe"],
        outputs: "All 11 MCP Tools + 64-Ray Sun-Stamp SVG + 1-Click Stamped Copy (.PDF/.PNG) + 4-Plate Certificate + Nightly MEMORY.md Rollback Snapshots + Forensic Directory Audits (`reltime_audit_trail`)",
      },
      {
        pack: "watch_11",
        name: "2. Agent Sentinel +11 Armed Watches Top-Up ($39/mo · 10 → 21 Watch Cap · 1 Max Per Key)",
        price_usd: "$39.00",
        credits: 0,
        settlement_queue: "Additive Watch Slot Top-Up onto existing Agent Sentinel key (capped at 21 Watches total)",
        hashing_modes: "Expands an active Agent Sentinel key from 10 → 21 Armed 24/7 Watches (guards ~4–5 local AI agents)",
        payment_methods: ["stripe"],
        outputs: "Adds +11 Armed 24/7 Watch slots directly onto your existing Agent Sentinel key with zero key rotation",
      },
      {
        pack: "enterprise",
        name: "3. Sovereign Command ($399/mo · 64 Armed 24/7 Watches + 5,000 Priority Hashes/mo · Multi-Host & Enterprise)",
        price_usd: "$399.00",
        credits: 5000,
        settlement_queue: "Priority 10-Minute Bitcoin Settlement",
        hashing_modes: "64 Armed 24/7 Watches (Multi-Host Cloud & Server Fleet, expandable by +50/+100) + External SIEM & Dead Man's Switch Webhooks",
        payment_methods: ["stripe"],
        outputs: "Everything in Agent Sentinel + Multi-Host Linux/Docker/K8s Fleet + 10-Min Priority Settlement + External PagerDuty/SIEM Webhooks",
      },
      {
        pack: "credits_250",
        name: "4. Zero-Rotation Capacity Top-Up (+250 Hashes / $25)",
        price_usd: "$25.00",
        credits: 250,
        settlement_queue: "Additive Zero-Rotation Reload onto existing Agent Sentinel or Sovereign key",
        hashing_modes: "Unified Temporal VDF (T_index) + Forward-Secure State Spine (S_i)",
        payment_methods: ["lightning", "usdc", "stripe"],
        outputs: "Adds +250 Hash Credits directly onto your active API key without rotating environment variables",
      },
      {
        pack: "standard",
        name: "5. Zero-Rotation Capacity Top-Up (+500 Hashes / $50)",
        price_usd: "$50.00",
        credits: 500,
        settlement_queue: "Additive Zero-Rotation Reload onto existing Agent Sentinel or Sovereign key",
        hashing_modes: "Unified Temporal VDF (T_index) + Forward-Secure State Spine (S_i)",
        payment_methods: ["lightning", "usdc", "stripe"],
        outputs:
          "Adds +500 Hash Credits directly onto your active API key without rotating environment variables or restarting daemons",
      },
    ],
    next_step:
      "Ask the user whether they want Agent Sentinel (`sentinel` $39/mo via `stripe`), the +11 Sentinel Watch Top-Up (`watch_11` $39/mo via `stripe`), Sovereign Command (`enterprise` $399/mo via `stripe`), or a Hash Top-Up (`credits_250` $25 / `standard` $50 via `lightning`, `usdc`, or `stripe`), then call `reltime_provision_agent_key({ action: 'create_invoice', pack, payment_method })`.",
  };
}

/**
 * Saves provisioned API key to ~/.reltime/api_key.json with 0600 permissions.
 */
function saveApiKeyConfig(apiKey, pack) {
  const payload = {
    api_key: apiKey.trim(),
    pack: pack || "standard",
    saved_at: new Date().toISOString(),
  };
  writeAtomicFileSync(API_KEY_CONFIG_PATH, JSON.stringify(payload, null, 2), 0o600);
  return payload;
}

const SNAPSHOTS_CONFIG_DIR = path.join(PASSKEY_CONFIG_DIR, "snapshots");

function getLocalDayKey(epochMs = Date.now()) {
  const d = new Date(epochMs);
  const yyyy = d.getFullYear();
  const mm = String(d.getMonth() + 1).padStart(2, "0");
  const dd = String(d.getDate()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd}`;
}

function isDatedOrSessionLogFile(relName) {
  const lower = String(relName || "").toLowerCase();
  if (/\b20\d{2}[-_]\d{2}[-_]\d{2}\b/.test(lower)) return true;
  if (lower.endsWith(".jsonl") || lower.endsWith(".log") || lower.endsWith(".ndjson")) return true;
  if (lower.includes("/sessions/") || lower.includes("\\sessions\\")) return true;
  return false;
}

function saveMemoryRollbackSnapshot(watchId, relName, buf, sha256, dayKey) {
  if (!buf || buf.length === 0 || buf.length > MAX_SNAPSHOT_BYTES) return null;
  try {
    const dir = path.join(SNAPSHOTS_CONFIG_DIR, watchId);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }
    const safeRel = String(relName || "memory").replace(/[^a-zA-Z0-9._-]/g, "__");
    const cleanDay = dayKey || getLocalDayKey();
    const snapName = `${safeRel}.${cleanDay}.${String(sha256 || "").slice(0, 10)}.bak`;
    const snapPath = path.join(dir, snapName);
    if (!fs.existsSync(snapPath)) {
      fs.writeFileSync(snapPath, buf, { mode: 0o600 });
    }
    const prefix = `${safeRel}.`;
    const existing = fs
      .readdirSync(dir)
      .filter((f) => f.startsWith(prefix) && f.endsWith(".bak"))
      .sort();
    while (existing.length > 14) {
      const oldest = existing.shift();
      try {
        fs.unlinkSync(path.join(dir, oldest));
      } catch {}
    }
    return snapPath;
  } catch {
    return null;
  }
}

function listMemoryRollbackSnapshots(watchId) {
  const dir = path.join(SNAPSHOTS_CONFIG_DIR, watchId);
  if (!fs.existsSync(dir)) return [];
  try {
    return fs
      .readdirSync(dir)
      .filter((f) => f.endsWith(".bak"))
      .map((fileName) => {
        const fullPath = path.join(dir, fileName);
        const st = fs.statSync(fullPath);
        const parts = fileName.slice(0, -4).split(".");
        const shortHash = parts.pop() || "";
        const dayKey = parts.pop() || "";
        const safeRel = parts.join(".");
        return {
          snapshot_file: fileName,
          snapshot_path: redactHomePath(fullPath),
          raw_snapshot_path: fullPath,
          target_rel_hint: safeRel,
          sealed_day: dayKey,
          sha256_prefix: shortHash,
          size_bytes: st.size,
          created_at_utc: st.mtime.toISOString(),
        };
      })
      .sort((a, b) => (b.created_at_utc || "").localeCompare(a.created_at_utc || ""));
  } catch {
    return [];
  }
}

/**
 * Ultra-fast (<80ms) Zero-Knowledge Local Multi-Agent Ecosystem Scanner.
 * Discovers Claude Code, Cursor, OpenClaw, Codex CLI, Gemini CLI / Antigravity,
 * Grok Build, Windsurf, and Cline / Roo / Aider constitutions, tool configs,
 * and memory streams while deduplicating shared repo files (AGENTS.md, .mcp.json, .env).
 */
function scanLocalAgentEcosystems(extraRoots = []) {
  const startMs = Date.now();
  const home = os.homedir();
  const discoveredByRealPath = new Map();

  // Build map of currently armed local watches by canonical path
  const armedByRealPath = new Map();
  try {
    for (const w of loadAllLocalWatches()) {
      if (!w || w.status === "disarmed" || !w.target_path) continue;
      try {
        const rp = fs.existsSync(w.target_path) ? fs.realpathSync(w.target_path) : path.resolve(w.target_path);
        armedByRealPath.set(rp, w);
      } catch {}
    }
  } catch {}

  function registerCandidate(candidatePath, meta) {
    if (!candidatePath) return;
    let stat;
    let realPath;
    try {
      if (!fs.existsSync(candidatePath)) return;
      stat = fs.statSync(candidatePath);
      realPath = fs.realpathSync(candidatePath);
    } catch {
      return;
    }

    let fileCount = 1;
    if (stat.isDirectory()) {
      try {
        const entries = fs.readdirSync(realPath).filter((n) => !isRelTimeGeneratedArtifact(n));
        if (entries.length === 0 && !meta.allowEmptyDir) return;
        fileCount = entries.length;
      } catch {
        return;
      }
    }

    const existing = discoveredByRealPath.get(realPath);
    if (existing) {
      if (!existing.ecosystems.includes(meta.ecosystem)) {
        existing.ecosystems.push(meta.ecosystem);
      }
      if (!existing.ecosystem_labels.includes(meta.ecosystemLabel)) {
        existing.ecosystem_labels.push(meta.ecosystemLabel);
      }
      if (meta.priority < existing.priority) {
        existing.priority = meta.priority;
      }
      if (meta.defaultSelected) {
        existing.default_selected = !existing.already_armed;
      }
      return;
    }

    const activeWatch = armedByRealPath.get(realPath) || null;
    discoveredByRealPath.set(realPath, {
      id: `cand_${crypto.createHash("sha256").update(realPath).digest("hex").slice(0, 10)}`,
      target_path: realPath,
      display_path: redactHomePath(realPath),
      name: path.basename(realPath),
      is_directory: stat.isDirectory(),
      files_estimate: fileCount,
      recommended_mode: meta.mode,
      category: meta.category, // "constitution" | "memory_stream" | "session_logs" | "secrets"
      role: meta.role,
      primary_ecosystem: meta.ecosystem,
      ecosystems: [meta.ecosystem],
      ecosystem_labels: [meta.ecosystemLabel],
      scope: meta.scope || "global",
      workspace_name: meta.workspaceName || null,
      already_armed: Boolean(activeWatch),
      existing_watch_id: activeWatch ? activeWatch.watch_id : null,
      existing_watch_mode: activeWatch ? activeWatch.mode : null,
      priority: meta.priority ?? 50,
      default_selected: activeWatch ? false : Boolean(meta.defaultSelected),
    });
  }

  // 1. Global Agent Home Directories
  // Claude Code (~/.claude)
  const claudeHome = path.join(home, ".claude");
  registerCandidate(path.join(claudeHome, "CLAUDE.md"), {
    ecosystem: "claude_code",
    ecosystemLabel: "Claude Code",
    mode: "vault_lock",
    category: "constitution",
    role: "Global Claude Constitution",
    priority: 5,
    defaultSelected: true,
  });
  registerCandidate(path.join(claudeHome, "settings.json"), {
    ecosystem: "claude_code",
    ecosystemLabel: "Claude Code",
    mode: "vault_lock",
    category: "constitution",
    role: "Tool Permissions & Hooks Policy",
    priority: 6,
    defaultSelected: true,
  });
  registerCandidate(path.join(claudeHome, "agents"), {
    ecosystem: "claude_code",
    ecosystemLabel: "Claude Code",
    mode: "vault_lock",
    category: "constitution",
    role: "Global Claude Custom Subagents",
    priority: 7,
    defaultSelected: true,
  });
  registerCandidate(path.join(claudeHome, "commands"), {
    ecosystem: "claude_code",
    ecosystemLabel: "Claude Code",
    mode: "vault_lock",
    category: "constitution",
    role: "Global Claude Slash Commands",
    priority: 8,
    defaultSelected: true,
  });
  // Claude Desktop App MCP Registry (macOS & Windows)
  for (const claudeDesktopCfg of [
    path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
    path.join(process.env.APPDATA || "", "Claude", "claude_desktop_config.json"),
    path.join(home, ".config", "Claude", "claude_desktop_config.json"),
  ]) {
    if (!claudeDesktopCfg) continue;
    registerCandidate(claudeDesktopCfg, {
      ecosystem: "claude_code",
      ecosystemLabel: "Claude Code",
      mode: "vault_lock",
      category: "constitution",
      role: "Claude Desktop MCP Server Registry",
      priority: 6,
      defaultSelected: true,
    });
  }
  const claudeProjectsDir = path.join(claudeHome, "projects");
  if (fs.existsSync(claudeProjectsDir)) {
    try {
      const projDirs = fs
        .readdirSync(claudeProjectsDir)
        .filter((d) => !d.startsWith("."))
        .map((d) => {
          const full = path.join(claudeProjectsDir, d);
          let mtimeMs = 0;
          try {
            mtimeMs = fs.statSync(full).mtimeMs;
          } catch {}
          return { name: d, full, mtimeMs };
        })
        .sort((a, b) => b.mtimeMs - a.mtimeMs)
        .slice(0, 8);

      projDirs.forEach((proj, idx) => {
        const shortLabel = proj.name.split("-").filter(Boolean).slice(-2).join("/") || proj.name;
        registerCandidate(path.join(proj.full, "memory"), {
          ecosystem: "claude_code",
          ecosystemLabel: "Claude Code",
          mode: "auto_seal",
          category: "memory_stream",
          role: `Auto-Memory (${shortLabel} · Close-of-Day Seal)`,
          priority: 12 + idx,
          defaultSelected: idx < 2,
        });
        // Check if JSONL transcripts exist directly inside project dir
        try {
          const hasJsonl = fs.readdirSync(proj.full).some((f) => f.endsWith(".jsonl"));
          if (hasJsonl) {
            registerCandidate(proj.full, {
              ecosystem: "claude_code",
              ecosystemLabel: "Claude Code",
              mode: "auto_seal",
              category: "session_logs",
              role: `Session JSONL Transcripts (${shortLabel})`,
              priority: 40 + idx,
              defaultSelected: false,
            });
          }
        } catch {}
      });
    } catch {}
  }

  // OpenClaw (~/.openclaw)
  const openclawHome = path.join(home, ".openclaw");
  const openclawWs = path.join(openclawHome, "workspace");
  registerCandidate(path.join(openclawHome, "openclaw.json"), {
    ecosystem: "openclaw",
    ecosystemLabel: "OpenClaw",
    mode: "vault_lock",
    category: "constitution",
    role: "OpenClaw Gateway & Sandbox Config",
    priority: 7,
    defaultSelected: true,
  });
  for (const [fName, roleLabel, prio] of [
    ["SOUL.md", "Agent Soul & Core Values", 4],
    ["IDENTITY.md", "Agent Identity & Persona", 8],
    ["TOOLS.md", "Allowed Tool Capabilities", 9],
    ["AGENTS.md", "OpenClaw Multi-Agent Directives", 10],
    ["USER.md", "User Operator Profile", 18],
    ["openclaw.json", "Workspace OpenClaw Config", 11],
  ]) {
    registerCandidate(path.join(openclawWs, fName), {
      ecosystem: "openclaw",
      ecosystemLabel: "OpenClaw",
      mode: "vault_lock",
      category: "constitution",
      role: roleLabel,
      priority: prio,
      defaultSelected: prio <= 11,
    });
  }
  registerCandidate(path.join(openclawWs, "MEMORY.md"), {
    ecosystem: "openclaw",
    ecosystemLabel: "OpenClaw",
    mode: "auto_seal",
    category: "memory_stream",
    role: "Curated Long-Term Memory (Close-of-Day Seal)",
    priority: 10,
    defaultSelected: true,
  });
  registerCandidate(path.join(openclawWs, "memory"), {
    ecosystem: "openclaw",
    ecosystemLabel: "OpenClaw",
    mode: "auto_seal",
    category: "memory_stream",
    role: "Daily Append-Only Memory Logs",
    priority: 11,
    defaultSelected: true,
  });

  // Cursor Global (~/.cursor)
  registerCandidate(path.join(home, ".cursor", "mcp.json"), {
    ecosystem: "cursor",
    ecosystemLabel: "Cursor",
    mode: "vault_lock",
    category: "constitution",
    role: "Global Cursor MCP Registry",
    priority: 8,
    defaultSelected: true,
  });

  // OpenAI Codex CLI (~/.codex)
  const codexHome = path.join(home, ".codex");
  registerCandidate(path.join(codexHome, "AGENTS.override.md"), {
    ecosystem: "codex",
    ecosystemLabel: "OpenAI Codex",
    mode: "vault_lock",
    category: "constitution",
    role: "Global Codex Priority Override (AGENTS.override.md)",
    priority: 7,
    defaultSelected: true,
  });
  registerCandidate(path.join(codexHome, "AGENTS.md"), {
    ecosystem: "codex",
    ecosystemLabel: "OpenAI Codex",
    mode: "vault_lock",
    category: "constitution",
    role: "Global Codex Instructions (AGENTS.md)",
    priority: 8,
    defaultSelected: true,
  });
  registerCandidate(path.join(codexHome, "instructions.md"), {
    ecosystem: "codex",
    ecosystemLabel: "OpenAI Codex",
    mode: "vault_lock",
    category: "constitution",
    role: "Global Codex System Instructions",
    priority: 8,
    defaultSelected: true,
  });
  registerCandidate(path.join(codexHome, "config.toml"), {
    ecosystem: "codex",
    ecosystemLabel: "OpenAI Codex",
    mode: "vault_lock",
    category: "constitution",
    role: "Codex Sandbox & Approval Policy (config.toml)",
    priority: 9,
    defaultSelected: true,
  });
  registerCandidate(path.join(codexHome, "config.json"), {
    ecosystem: "codex",
    ecosystemLabel: "OpenAI Codex",
    mode: "vault_lock",
    category: "constitution",
    role: "Codex Sandbox & MCP Policy (config.json)",
    priority: 9,
    defaultSelected: true,
  });
  registerCandidate(path.join(codexHome, "mcp.json"), {
    ecosystem: "codex",
    ecosystemLabel: "OpenAI Codex",
    mode: "vault_lock",
    category: "constitution",
    role: "Codex MCP Server Registry",
    priority: 9,
    defaultSelected: true,
  });
  registerCandidate(path.join(codexHome, "skills"), {
    ecosystem: "codex",
    ecosystemLabel: "OpenAI Codex",
    mode: "vault_lock",
    category: "constitution",
    role: "Global Codex Agent Skills",
    priority: 10,
    defaultSelected: true,
  });
  registerCandidate(path.join(codexHome, "memories"), {
    ecosystem: "codex",
    ecosystemLabel: "OpenAI Codex",
    mode: "auto_seal",
    category: "memory_stream",
    role: "Consolidated Codex Memories (Close-of-Day Seal)",
    priority: 14,
    defaultSelected: true,
  });
  registerCandidate(path.join(codexHome, "sessions"), {
    ecosystem: "codex",
    ecosystemLabel: "OpenAI Codex",
    mode: "auto_seal",
    category: "session_logs",
    role: "Codex Session Rollout Logs",
    priority: 42,
    defaultSelected: false,
  });

  // Gemini CLI & Antigravity (~/.gemini)
  const geminiHome = path.join(home, ".gemini");
  registerCandidate(path.join(geminiHome, "settings.json"), {
    ecosystem: "gemini",
    ecosystemLabel: "Gemini CLI & Antigravity",
    mode: "vault_lock",
    category: "constitution",
    role: "Gemini Tool & MCP Policy",
    priority: 9,
    defaultSelected: true,
  });
  registerCandidate(path.join(geminiHome, "config", "mcp_config.json"), {
    ecosystem: "gemini",
    ecosystemLabel: "Gemini CLI & Antigravity",
    mode: "vault_lock",
    category: "constitution",
    role: "Antigravity MCP Server Registry",
    priority: 9,
    defaultSelected: true,
  });
  registerCandidate(path.join(geminiHome, "antigravity", "mcp_config.json"), {
    ecosystem: "gemini",
    ecosystemLabel: "Gemini CLI & Antigravity",
    mode: "vault_lock",
    category: "constitution",
    role: "Antigravity MCP Server Registry",
    priority: 9,
    defaultSelected: true,
  });
  registerCandidate(path.join(geminiHome, "AGENTS.md"), {
    ecosystem: "gemini",
    ecosystemLabel: "Gemini CLI & Antigravity",
    mode: "vault_lock",
    category: "constitution",
    role: "Global Gemini & Antigravity Constitution (AGENTS.md)",
    priority: 9,
    defaultSelected: true,
  });
  registerCandidate(path.join(geminiHome, "config", "AGENTS.md"), {
    ecosystem: "gemini",
    ecosystemLabel: "Gemini CLI & Antigravity",
    mode: "vault_lock",
    category: "constitution",
    role: "Antigravity Global Rules (AGENTS.md)",
    priority: 9,
    defaultSelected: true,
  });
  // Scan Antigravity plugin rules (~/.gemini/config/plugins/*/rules/AGENTS.md)
  const geminiPluginsDir = path.join(geminiHome, "config", "plugins");
  if (fs.existsSync(geminiPluginsDir)) {
    try {
      for (const plugName of fs.readdirSync(geminiPluginsDir).slice(0, 20)) {
        if (plugName.startsWith(".")) continue;
        const ruleFile = path.join(geminiPluginsDir, plugName, "rules", "AGENTS.md");
        registerCandidate(ruleFile, {
          ecosystem: "gemini",
          ecosystemLabel: "Gemini CLI & Antigravity",
          mode: "vault_lock",
          category: "constitution",
          role: `Antigravity Plugin Rules (${plugName}/AGENTS.md)`,
          priority: 11,
          defaultSelected: true,
        });
      }
    } catch {}
  }
  registerCandidate(path.join(geminiHome, "GEMINI.md"), {
    ecosystem: "gemini",
    ecosystemLabel: "Gemini CLI & Antigravity",
    mode: "auto_seal",
    category: "memory_stream",
    role: "Global Gemini Learned Memory (Close-of-Day Seal)",
    priority: 13,
    defaultSelected: true,
  });
  registerCandidate(path.join(geminiHome, "antigravity", "knowledge"), {
    ecosystem: "gemini",
    ecosystemLabel: "Gemini CLI & Antigravity",
    mode: "auto_seal",
    category: "memory_stream",
    role: "Antigravity Learned Knowledge Base (Close-of-Day Seal)",
    priority: 12,
    defaultSelected: true,
  });
  registerCandidate(path.join(geminiHome, "antigravity", "brain"), {
    ecosystem: "gemini",
    ecosystemLabel: "Gemini CLI & Antigravity",
    mode: "auto_seal",
    category: "memory_stream",
    role: "Antigravity Agent Brain & Workspace Memories (Close-of-Day Seal)",
    priority: 13,
    defaultSelected: true,
  });

  // xAI Grok Build (~/.grok & ~/.config/grok)
  for (const grokDir of [path.join(home, ".grok"), path.join(home, ".config", "grok")]) {
    registerCandidate(path.join(grokDir, "GROK.md"), {
      ecosystem: "grok",
      ecosystemLabel: "Grok Build (xAI)",
      mode: "vault_lock",
      category: "constitution",
      role: "Global Grok Constitution (GROK.md)",
      priority: 10,
      defaultSelected: true,
    });
    registerCandidate(path.join(grokDir, "instructions.md"), {
      ecosystem: "grok",
      ecosystemLabel: "Grok Build (xAI)",
      mode: "vault_lock",
      category: "constitution",
      role: "Global Grok System Instructions",
      priority: 11,
      defaultSelected: true,
    });
    registerCandidate(path.join(grokDir, "config.toml"), {
      ecosystem: "grok",
      ecosystemLabel: "Grok Build (xAI)",
      mode: "vault_lock",
      category: "constitution",
      role: "Global Grok Build Config (config.toml)",
      priority: 12,
      defaultSelected: true,
    });
    registerCandidate(path.join(grokDir, "settings.json"), {
      ecosystem: "grok",
      ecosystemLabel: "Grok Build (xAI)",
      mode: "vault_lock",
      category: "constitution",
      role: "Grok Tool Permissions & MCP Policy (settings.json)",
      priority: 12,
      defaultSelected: true,
    });
    registerCandidate(path.join(grokDir, "mcp.json"), {
      ecosystem: "grok",
      ecosystemLabel: "Grok Build (xAI)",
      mode: "vault_lock",
      category: "constitution",
      role: "Grok MCP Server Registry",
      priority: 12,
      defaultSelected: true,
    });
    registerCandidate(path.join(grokDir, "memory"), {
      ecosystem: "grok",
      ecosystemLabel: "Grok Build (xAI)",
      mode: "auto_seal",
      category: "memory_stream",
      role: "Grok Persistent Memory (Close-of-Day Seal)",
      priority: 15,
      defaultSelected: true,
    });
    registerCandidate(path.join(grokDir, "sessions"), {
      ecosystem: "grok",
      ecosystemLabel: "Grok Build (xAI)",
      mode: "auto_seal",
      category: "session_logs",
      role: "Grok Session Transcripts",
      priority: 43,
      defaultSelected: false,
    });
  }

  // Qwen Code (~/.qwen)
  const qwenHome = path.join(home, ".qwen");
  registerCandidate(path.join(qwenHome, "settings.json"), {
    ecosystem: "qwen",
    ecosystemLabel: "Qwen Code",
    mode: "vault_lock",
    category: "constitution",
    role: "Qwen Tool Permissions, Sandbox & MCP Policy",
    priority: 10,
    defaultSelected: true,
  });
  registerCandidate(path.join(qwenHome, "QWEN.md"), {
    ecosystem: "qwen",
    ecosystemLabel: "Qwen Code",
    mode: "auto_seal",
    category: "memory_stream",
    role: "Global Qwen Instructions & Added Memories (Close-of-Day Seal)",
    priority: 13,
    defaultSelected: true,
  });
  registerCandidate(path.join(qwenHome, "memory"), {
    ecosystem: "qwen",
    ecosystemLabel: "Qwen Code",
    mode: "auto_seal",
    category: "memory_stream",
    role: "Qwen Managed Auto-Memory (Close-of-Day Seal)",
    priority: 14,
    defaultSelected: true,
  });
  const qwenProjectsDir = path.join(qwenHome, "projects");
  if (fs.existsSync(qwenProjectsDir)) {
    try {
      const qProjs = fs
        .readdirSync(qwenProjectsDir)
        .filter((d) => !d.startsWith("."))
        .map((d) => {
          const full = path.join(qwenProjectsDir, d);
          let mtimeMs = 0;
          try {
            mtimeMs = fs.statSync(full).mtimeMs;
          } catch {}
          return { name: d, full, mtimeMs };
        })
        .sort((a, b) => b.mtimeMs - a.mtimeMs)
        .slice(0, 6);

      qProjs.forEach((proj, idx) => {
        const shortLabel = proj.name.split("-").filter(Boolean).slice(-2).join("/") || proj.name;
        registerCandidate(path.join(proj.full, "memory"), {
          ecosystem: "qwen",
          ecosystemLabel: "Qwen Code",
          mode: "auto_seal",
          category: "memory_stream",
          role: `Qwen Auto-Memory (${shortLabel} · Close-of-Day Seal)`,
          priority: 14 + idx,
          defaultSelected: idx < 2,
        });
      });
    } catch {}
  }

  // Kimi Code & Kimi CLI (~/.kimi-code & ~/.kimi)
  for (const kimiDir of [path.join(home, ".kimi-code"), path.join(home, ".kimi")]) {
    registerCandidate(path.join(kimiDir, "config.toml"), {
      ecosystem: "kimi",
      ecosystemLabel: "Kimi Code",
      mode: "vault_lock",
      category: "constitution",
      role: "Kimi Permissions, Tool Restrictions & Model Policy",
      priority: 10,
      defaultSelected: true,
    });
    registerCandidate(path.join(kimiDir, "mcp.json"), {
      ecosystem: "kimi",
      ecosystemLabel: "Kimi Code",
      mode: "vault_lock",
      category: "constitution",
      role: "Kimi Global MCP Server Registry",
      priority: 10,
      defaultSelected: true,
    });
    registerCandidate(path.join(kimiDir, "KIMI.md"), {
      ecosystem: "kimi",
      ecosystemLabel: "Kimi Code",
      mode: "vault_lock",
      category: "constitution",
      role: "Global Kimi Constitution (KIMI.md)",
      priority: 11,
      defaultSelected: true,
    });
    registerCandidate(path.join(kimiDir, "memory"), {
      ecosystem: "kimi",
      ecosystemLabel: "Kimi Code",
      mode: "auto_seal",
      category: "memory_stream",
      role: "Kimi Persistent Memory (Close-of-Day Seal)",
      priority: 15,
      defaultSelected: true,
    });
    registerCandidate(path.join(kimiDir, "sessions"), {
      ecosystem: "kimi",
      ecosystemLabel: "Kimi Code",
      mode: "auto_seal",
      category: "session_logs",
      role: "Kimi Serialized Agent Sessions",
      priority: 43,
      defaultSelected: false,
    });
  }

  // Windsurf (~/.codeium/windsurf)
  const windsurfHome = path.join(home, ".codeium", "windsurf");
  registerCandidate(path.join(windsurfHome, "mcp_config.json"), {
    ecosystem: "windsurf",
    ecosystemLabel: "Windsurf",
    mode: "vault_lock",
    category: "constitution",
    role: "Global Windsurf MCP Registry",
    priority: 14,
    defaultSelected: true,
  });
  registerCandidate(path.join(windsurfHome, "memories"), {
    ecosystem: "windsurf",
    ecosystemLabel: "Windsurf",
    mode: "auto_seal",
    category: "memory_stream",
    role: "Cascade Auto-Memories (Close-of-Day Seal)",
    priority: 16,
    defaultSelected: true,
  });

  // 2. Discover Active Workspace Repositories (Cursor/Windsurf recent workspaces + shallow dev folders + extraRoots)
  const workspaceDirs = new Set();
  function addWorkspaceCandidate(dirPath) {
    if (!dirPath || workspaceDirs.size >= 40) return;
    try {
      const resolved = dirPath.startsWith("~") ? path.join(home, dirPath.slice(1)) : path.resolve(dirPath);
      if (!fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) return;
      if (resolved === "/" || resolved === home) return;
      workspaceDirs.add(fs.realpathSync(resolved));
    } catch {}
  }

  for (const r of Array.isArray(extraRoots) ? extraRoots : []) {
    addWorkspaceCandidate(r);
  }
  addWorkspaceCandidate(process.cwd());

  // 2A. Resolve Claude Code active project paths from ~/.claude.json and ~/.claude/projects/*
  const claudeGlobalJson = path.join(home, ".claude.json");
  if (fs.existsSync(claudeGlobalJson)) {
    try {
      const cj = JSON.parse(fs.readFileSync(claudeGlobalJson, "utf8"));
      if (cj && cj.projects && typeof cj.projects === "object") {
        for (const projPath of Object.keys(cj.projects).slice(0, 20)) {
          addWorkspaceCandidate(projPath);
        }
      }
    } catch {}
  }
  if (fs.existsSync(claudeProjectsDir) || fs.existsSync(qwenProjectsDir)) {
    try {
      const homeDashPrefix = home.replace(/[\\/]/g, "-") + "-";
      for (const baseDir of [claudeProjectsDir, qwenProjectsDir]) {
        if (!fs.existsSync(baseDir)) continue;
        for (const d of fs.readdirSync(baseDir).slice(0, 20)) {
          if (d.startsWith(".")) continue;
          if (d.startsWith(homeDashPrefix)) {
            const relPart = d.slice(homeDashPrefix.length);
            // Try direct child in ~ first (e.g., ~/partner-portal or ~/Lance-Free)
            addWorkspaceCandidate(path.join(home, relPart));
            // Also try first-dash-as-slash (e.g., ~/Documents/partner-portal)
            const firstDash = relPart.indexOf("-");
            if (firstDash > 0) {
              const subDir = relPart.slice(0, firstDash);
              const restName = relPart.slice(firstDash + 1);
              addWorkspaceCandidate(path.join(home, subDir, restName));
              addWorkspaceCandidate(path.join(home, subDir, restName.replace(/-/g, " ")));
            }
          }
        }
      }
    } catch {}
  }

  // 2B. Resolve OpenAI Codex active project paths from ~/.codex/sessions/ (first line `cwd`)
  const codexSessionsDir = path.join(codexHome, "sessions");
  if (fs.existsSync(codexSessionsDir)) {
    try {
      const scanSessionDir = (dir, depth = 0) => {
        if (depth > 3 || workspaceDirs.size >= 40) return;
        for (const entry of fs.readdirSync(dir).slice(-8)) {
          if (entry.startsWith(".")) continue;
          const full = path.join(dir, entry);
          try {
            const st = fs.statSync(full);
            if (st.isDirectory()) {
              scanSessionDir(full, depth + 1);
            } else if (entry.endsWith(".jsonl") && st.size > 0) {
              const fd = fs.openSync(full, "r");
              const buf = Buffer.alloc(Math.min(2048, st.size));
              fs.readSync(fd, buf, 0, buf.length, 0);
              fs.closeSync(fd);
              const firstLine = buf.toString("utf8").split("\n")[0] || "";
              const m = firstLine.match(/"cwd"\s*:\s*"([^"]+)"/);
              if (m && m[1]) addWorkspaceCandidate(m[1]);
            }
          } catch {}
        }
      };
      scanSessionDir(codexSessionsDir, 0);
    } catch {}
  }

  // Parse recent IDE workspaceStorage pointers (Cursor & Windsurf)
  const storageBases = [
    path.join(home, "Library", "Application Support", "Cursor", "User", "workspaceStorage"),
    path.join(home, "Library", "Application Support", "Windsurf", "User", "workspaceStorage"),
    path.join(home, ".config", "Cursor", "User", "workspaceStorage"),
    path.join(process.env.APPDATA || "", "Cursor", "User", "workspaceStorage"),
  ];
  for (const sb of storageBases) {
    if (!sb || !fs.existsSync(sb)) continue;
    try {
      const entries = fs
        .readdirSync(sb)
        .map((id) => {
          const wj = path.join(sb, id, "workspace.json");
          let mtimeMs = 0;
          try {
            mtimeMs = fs.statSync(wj).mtimeMs;
          } catch {}
          return { wj, mtimeMs };
        })
        .filter((x) => x.mtimeMs > 0)
        .sort((a, b) => b.mtimeMs - a.mtimeMs)
        .slice(0, 15);
      for (const { wj } of entries) {
        try {
          const parsed = JSON.parse(fs.readFileSync(wj, "utf8"));
          if (parsed && typeof parsed.folder === "string" && parsed.folder.startsWith("file://")) {
            const decoded = decodeURIComponent(parsed.folder.replace(/^file:\/\//, ""));
            const cleanWin = process.platform === "win32" && /^\/[A-Za-z]:/.test(decoded) ? decoded.slice(1) : decoded;
            addWorkspaceCandidate(cleanWin);
          }
        } catch {}
      }
    } catch {}
  }

  // Shallow scan common developer directories AND top-level home directory (1 level deep)
  const wsScanStartMs = Date.now();
  const skipHomeFolders = new Set([
    "Library",
    "Applications",
    "Public",
    "Movies",
    "Music",
    "Pictures",
    "Downloads",
    "node_modules",
  ]);
  const commonDevRoots = [
    home,
    ...["Projects", "Developer", "code", "Code", "repos", "GitHub", "workspace", "Documents", "Desktop"].map((d) =>
      path.join(home, d)
    ),
  ];
  for (const rootDir of commonDevRoots) {
    if (Date.now() - wsScanStartMs > 800) break;
    if (!fs.existsSync(rootDir)) continue;
    try {
      const children = fs.readdirSync(rootDir).slice(0, 45);
      for (const child of children) {
        if (child.startsWith(".") || skipHomeFolders.has(child)) continue;
        addWorkspaceCandidate(path.join(rootDir, child));
      }
    } catch {}
  }

  // Inspect each discovered workspace repository for agent files
  let repoIdx = 0;
  for (const wsDir of workspaceDirs) {
    if (Date.now() - wsScanStartMs > 1500) break;
    const wsName = path.basename(wsDir);
    const isPrimaryWs = repoIdx < 3;
    repoIdx++;

    const wsSpecs = [
      // Shared Multi-Agent Standards (deduplicated automatically if multiple agents use the repo)
      ["AGENTS.override.md", "shared", "Multi-Agent (Codex · Cursor · OpenClaw)", "vault_lock", "constitution", `Priority Override Constitution (${wsName})`, 14, isPrimaryWs],
      ["AGENTS.md", "shared", "Multi-Agent (Codex · Cursor · OpenClaw)", "vault_lock", "constitution", `Repo Constitution (${wsName})`, 15, isPrimaryWs],
      [".mcp.json", "shared", "Shared MCP (Claude · Cursor)", "vault_lock", "constitution", `Workspace MCP Registry (${wsName})`, 16, isPrimaryWs],
      [path.join(".vscode", "mcp.json"), "shared", "Shared MCP (VS Code · Copilot)", "vault_lock", "constitution", `VS Code MCP Registry (${wsName})`, 17, isPrimaryWs],
      [path.join(".github", "copilot-instructions.md"), "shared", "GitHub Copilot · Multi-Agent", "vault_lock", "constitution", `Copilot Instructions (${wsName})`, 17, isPrimaryWs],
      // Claude Code
      ["CLAUDE.md", "claude_code", "Claude Code", "vault_lock", "constitution", `Repo CLAUDE.md (${wsName})`, 15, isPrimaryWs],
      ["CLAUDE.local.md", "claude_code", "Claude Code", "vault_lock", "constitution", `Local CLAUDE.local.md (${wsName})`, 22, false],
      [path.join(".claude", "settings.json"), "claude_code", "Claude Code", "vault_lock", "constitution", `Repo Claude Permissions (${wsName})`, 17, isPrimaryWs],
      [path.join(".claude", "agents"), "claude_code", "Claude Code", "vault_lock", "constitution", `Repo Claude Subagents (${wsName})`, 18, isPrimaryWs],
      [path.join(".claude", "commands"), "claude_code", "Claude Code", "vault_lock", "constitution", `Repo Claude Slash Commands (${wsName})`, 19, false],
      // Cursor
      [path.join(".cursor", "rules"), "cursor", "Cursor", "vault_lock", "constitution", `Cursor Rules Folder (${wsName})`, 16, isPrimaryWs],
      [".cursorrules", "cursor", "Cursor", "vault_lock", "constitution", `Cursor Rules (${wsName})`, 17, isPrimaryWs],
      [path.join(".cursor", "mcp.json"), "cursor", "Cursor", "vault_lock", "constitution", `Cursor MCP Config (${wsName})`, 17, isPrimaryWs],
      // Codex
      ["CODEX.md", "codex", "OpenAI Codex", "vault_lock", "constitution", `Repo CODEX.md (${wsName})`, 16, isPrimaryWs],
      ["codex.md", "codex", "OpenAI Codex", "vault_lock", "constitution", `Repo codex.md (${wsName})`, 16, isPrimaryWs],
      [path.join(".codex", "config.toml"), "codex", "OpenAI Codex", "vault_lock", "constitution", `Repo Codex Policy (${wsName})`, 18, isPrimaryWs],
      [path.join(".codex", "config.json"), "codex", "OpenAI Codex", "vault_lock", "constitution", `Repo Codex Config (${wsName})`, 18, isPrimaryWs],
      [path.join(".codex", "skills"), "codex", "OpenAI Codex", "vault_lock", "constitution", `Repo Codex Skills (${wsName})`, 19, isPrimaryWs],
      // Gemini
      ["GEMINI.md", "gemini", "Gemini CLI & Antigravity", "vault_lock", "constitution", `Repo GEMINI.md (${wsName})`, 18, isPrimaryWs],
      // Grok
      ["GROK.md", "grok", "Grok Build (xAI)", "vault_lock", "constitution", `Repo GROK.md (${wsName})`, 18, isPrimaryWs],
      [path.join(".grok", "GROK.md"), "grok", "Grok Build (xAI)", "vault_lock", "constitution", `Scoped .grok/GROK.md (${wsName})`, 18, isPrimaryWs],
      [path.join(".grok", "config.toml"), "grok", "Grok Build (xAI)", "vault_lock", "constitution", `Repo Grok Config (${wsName})`, 19, isPrimaryWs],
      [path.join(".grok", "settings.json"), "grok", "Grok Build (xAI)", "vault_lock", "constitution", `Repo Grok Permissions (${wsName})`, 19, isPrimaryWs],
      // Qwen Code
      ["QWEN.md", "qwen", "Qwen Code", "vault_lock", "constitution", `Repo QWEN.md (${wsName})`, 18, isPrimaryWs],
      [path.join(".qwen", "settings.json"), "qwen", "Qwen Code", "vault_lock", "constitution", `Repo Qwen Permissions (${wsName})`, 18, isPrimaryWs],
      [path.join(".qwen", "QWEN.local.md"), "qwen", "Qwen Code", "vault_lock", "constitution", `Local QWEN.local.md (${wsName})`, 22, false],
      // Kimi Code
      ["KIMI.md", "kimi", "Kimi Code", "vault_lock", "constitution", `Repo KIMI.md (${wsName})`, 18, isPrimaryWs],
      ["kimi.md", "kimi", "Kimi Code", "vault_lock", "constitution", `Repo kimi.md (${wsName})`, 18, isPrimaryWs],
      [path.join(".kimi-code", "mcp.json"), "kimi", "Kimi Code", "vault_lock", "constitution", `Repo Kimi MCP Config (${wsName})`, 18, isPrimaryWs],
      [path.join(".kimi", "mcp.json"), "kimi", "Kimi Code", "vault_lock", "constitution", `Repo Kimi CLI MCP Config (${wsName})`, 19, isPrimaryWs],
      // Windsurf
      [".windsurfrules", "windsurf", "Windsurf", "vault_lock", "constitution", `Windsurf Rules (${wsName})`, 19, isPrimaryWs],
      [path.join(".windsurf", "rules"), "windsurf", "Windsurf", "vault_lock", "constitution", `Windsurf Rules Folder (${wsName})`, 19, isPrimaryWs],
      // Cline / Roo / Aider
      [".clinerules", "cline_aider", "Cline · Roo · Aider", "vault_lock", "constitution", `Cline Rules (${wsName})`, 20, isPrimaryWs],
      [".roorules", "cline_aider", "Cline · Roo · Aider", "vault_lock", "constitution", `Roo Code Rules (${wsName})`, 20, isPrimaryWs],
      ["CONVENTIONS.md", "cline_aider", "Cline · Roo · Aider", "vault_lock", "constitution", `Coding Conventions (${wsName})`, 22, false],
      [path.join("memory-bank", "projectbrief.md"), "cline_aider", "Cline · Roo · Aider", "vault_lock", "constitution", `Memory Bank Brief (${wsName})`, 20, isPrimaryWs],
      [path.join("memory-bank", "activeContext.md"), "cline_aider", "Cline · Roo · Aider", "auto_seal", "memory_stream", `Active Context Memory (${wsName})`, 21, isPrimaryWs],
      [path.join("memory-bank", "progress.md"), "cline_aider", "Cline · Roo · Aider", "auto_seal", "memory_stream", `Progress Memory (${wsName})`, 22, false],
      [".aider.chat.history.md", "cline_aider", "Cline · Roo · Aider", "auto_seal", "memory_stream", `Aider Chat History (${wsName})`, 25, false],
      // High-value Repo Secrets (.env)
      [".env", "shared", "Secrets & Credentials", "vault_lock", "secrets", `Environment Secrets (${wsName})`, 30, false],
    ];

    for (const [relP, eco, ecoLabel, mode, cat, role, prio, defSel] of wsSpecs) {
      registerCandidate(path.join(wsDir, relP), {
        ecosystem: eco,
        ecosystemLabel: ecoLabel,
        mode,
        category: cat,
        role,
        scope: "workspace",
        workspaceName: wsName,
        priority: prio,
        defaultSelected: defSel,
      });
    }
  }

  const items = Array.from(discoveredByRealPath.values()).sort((a, b) => a.priority - b.priority);

  // Cap default_selected to 10 items max so an Agent Sentinel user (10 Watches) fits out-of-the-box
  let selectedCount = 0;
  for (const item of items) {
    if (item.default_selected) {
      if (selectedCount >= 10) {
        item.default_selected = false;
      } else {
        selectedCount++;
      }
    }
  }

  // Group summary by detected ecosystem
  const ecosystemMap = new Map();
  for (const item of items) {
    for (let i = 0; i < item.ecosystems.length; i++) {
      const ecoKey = item.ecosystems[i];
      const ecoLabel = item.ecosystem_labels[i] || ecoKey;
      const cur = ecosystemMap.get(ecoKey) || {
        ecosystem: ecoKey,
        label: ecoLabel,
        discovered_count: 0,
        armed_count: 0,
      };
      cur.discovered_count++;
      if (item.already_armed) cur.armed_count++;
      ecosystemMap.set(ecoKey, cur);
    }
  }

  return {
    scanned_in_ms: Date.now() - startMs,
    host_name: os.hostname() || "sovereign-node",
    total_discovered: items.length,
    already_armed_count: items.filter((i) => i.already_armed).length,
    recommended_selection_count: selectedCount,
    detected_ecosystems: Array.from(ecosystemMap.values()),
    items,
  };
}

/**
 * Loads linked Passkey credentials from env vars or ~/.reltime/passkey.json.
 */
function loadSavedPasskey() {
  if (process.env.RELTIME_PASSKEY_PUBKEY && process.env.RELTIME_PASSKEY_TOKEN) {
    return {
      public_key_hex: process.env.RELTIME_PASSKEY_PUBKEY.trim(),
      passkey_signature: process.env.RELTIME_PASSKEY_TOKEN.trim(),
      source: "env",
    };
  }
  try {
    if (fs.existsSync(PASSKEY_CONFIG_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(PASSKEY_CONFIG_PATH, "utf8"));
      if (parsed.public_key_hex && parsed.passkey_signature) {
        return {
          public_key_hex: parsed.public_key_hex.trim(),
          passkey_signature: parsed.passkey_signature.trim(),
          source: PASSKEY_CONFIG_PATH,
        };
      }
    }
  } catch (e) {
    // Ignore corrupted file
  }
  return null;
}

/**
 * Saves Passkey credentials to ~/.reltime/passkey.json with 0600 permissions.
 */
function savePasskeyConfig(publicKeyHex, passkeySignature) {
  const payload = {
    public_key_hex: publicKeyHex.trim(),
    passkey_signature: passkeySignature.trim(),
    linked_at: new Date().toISOString(),
  };
  writeAtomicFileSync(PASSKEY_CONFIG_PATH, JSON.stringify(payload, null, 2), 0o600);
  return payload;
}

/**
 * Opens a URL or local report file in the user's default system browser using execFile (zero shell interpolation).
 */
function openSystemBrowser(target) {
  const clean = String(target || "").trim();
  if (!clean || /[\x00-\x1f]/.test(clean)) return;
  let openArg = clean;
  if (/^https?:\/\//i.test(clean)) {
    let parsed;
    try {
      parsed = new URL(clean);
    } catch {
      return;
    }
    const isHttps = parsed.protocol === "https:";
    const isLoopbackHttp =
      parsed.protocol === "http:" &&
      (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost");
    if (!isHttps && !isLoopbackHttp) return;
    openArg = parsed.toString();
  } else {
    let realTarget;
    try {
      realTarget = fs.realpathSync(path.resolve(clean));
    } catch {
      return;
    }
    let st;
    try {
      st = fs.statSync(realTarget);
    } catch {
      return;
    }
    if (!st.isFile()) return;
    const ext = path.extname(realTarget).toLowerCase();
    const safeDocExts = new Set([".html", ".htm", ".pdf", ".svg", ".png", ".jpg", ".jpeg", ".json", ".csv", ".txt"]);
    if (!safeDocExts.has(ext)) return;
    openArg = realTarget;
  }

  const platform = process.platform;
  if (platform === "darwin") {
    execFile("open", [openArg], () => {});
  } else if (platform === "win32") {
    execFile(
      resolveWindowsPowerShellPath(),
      ["-NoProfile", "-NonInteractive", "-Command", "Start-Process -FilePath $env:RELTIME_OPEN_TARGET"],
      { env: { ...process.env, RELTIME_OPEN_TARGET: openArg } },
      () => {}
    );
  } else {
    execFile("xdg-open", [openArg], () => {});
  }
}

function safeEqualStrings(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || !a || !b) return false;
  const ha = crypto.createHash("sha256").update(a, "utf8").digest();
  const hb = crypto.createHash("sha256").update(b, "utf8").digest();
  return crypto.timingSafeEqual(ha, hb);
}

/**
 * Launches a temporary 127.0.0.1 HTTP callback listener protected by a 128-bit CSRF state nonce
 * and strict Origin allowlist, then opens the Rel-Time WebAuthn Passkey Bridge in the user's browser.
 */
function launchBrowserPasskeyBridge(timeoutMs = 300000) {
  return new Promise((resolve, reject) => {
    const expectedState = crypto.randomBytes(16).toString("hex");
    const allowedOrigins = new Set(["https://rel-time.com", "http://localhost:3000"]);
    try {
      allowedOrigins.add(new URL(WEB_BASE).origin);
    } catch {}

    const server = http.createServer((req, res) => {
      const origin = String(req.headers.origin || "").trim();
      const originAllowed = origin && allowedOrigins.has(origin);
      if (origin && !originAllowed) {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Origin not allowed" }));
        return;
      }
      if (originAllowed) {
        res.setHeader("Access-Control-Allow-Origin", origin);
        res.setHeader("Vary", "Origin");
      }
      res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type");

      if (req.method === "OPTIONS") {
        res.writeHead(204);
        res.end();
        return;
      }

      const parsedUrl = new URL(req.url || "/", "http://127.0.0.1");
      if (req.method === "POST" && parsedUrl.pathname === "/callback") {
        const chunks = [];
        let total = 0;
        let overflow = false;
        req.on("data", (c) => {
          total += c.length;
          if (total > 32 * 1024) {
            overflow = true;
            return;
          }
          chunks.push(c);
        });
        req.on("end", () => {
          if (overflow) {
            res.writeHead(413, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Payload too large" }));
            return;
          }
          let body = {};
          try {
            body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
          } catch {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Invalid JSON payload" }));
            return;
          }
          const receivedState = String(body.state || "").trim();
          if (!safeEqualStrings(receivedState, expectedState)) {
            res.writeHead(403, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Invalid CSRF state nonce" }));
            return;
          }
          const pubKey = String(body.public_key_hex || body.public_key || "").trim();
          const token = String(body.passkey_signature || "").trim();
          if (pubKey && token) {
            const saved = savePasskeyConfig(pubKey, token);
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ status: "linked" }));
            clearTimeout(timer);
            server.close();
            resolve(saved);
            return;
          }
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Missing public_key_hex or passkey_signature" }));
        });
        return;
      }

      res.writeHead(405, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "POST /callback with JSON body and valid state nonce required" }));
    });

    const timer = setTimeout(() => {
      server.close();
      reject(
        new Error(
          `Timed out waiting for hardware Passkey touch in browser. Please complete the prompt at ${WEB_BASE}/mcp-passkey or pass public_key_hex and passkey_signature directly to reltime_link_passkey.`
        )
      );
    }, timeoutMs);

    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = address.port;
      const bridgeUrl = `${WEB_BASE}/mcp-passkey?port=${port}&state=${expectedState}`;
      openSystemBrowser(bridgeUrl);
    });
  });
}

/**
 * Injects a standard PNG tEXt chunk ("RelTimeVerify\0<verifyUrl>") right before IEND
 * so Stamped PNG copies can be instantaneously verified when dropped into /verify.
 */
function injectPngVerifyBuffer(pngBuffer, verifyUrl) {
  if (!verifyUrl || !Buffer.isBuffer(pngBuffer) || pngBuffer.length < 24) {
    return pngBuffer;
  }
  const iendOffset = pngBuffer.length - 12;
  if (pngBuffer.slice(iendOffset + 4, iendOffset + 8).toString("ascii") !== "IEND") {
    return pngBuffer;
  }
  const payload = Buffer.from(`RelTimeVerify\0${verifyUrl}`, "utf8");
  const typeBuf = Buffer.from("tEXt", "ascii");
  const crcInput = Buffer.concat([typeBuf, payload]);

  let crc = 0xffffffff;
  for (let i = 0; i < crcInput.length; i++) {
    crc ^= crcInput[i];
    for (let b = 0; b < 8; b++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  crc = (crc ^ 0xffffffff) >>> 0;

  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(payload.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc, 0);

  const chunk = Buffer.concat([lenBuf, crcInput, crcBuf]);
  return Buffer.concat([
    pngBuffer.slice(0, iendOffset),
    chunk,
    pngBuffer.slice(iendOffset),
  ]);
}

/**
 * Builds an OS-safe filename (<= 240 UTF-8 bytes) so macOS/Linux 255-byte limits
 * (`ENAMETOOLONG`) never fail on long AI-prompt filenames.
 */
function safeArtifactFilename(prefix, rawName, ext, hashHex = "") {
  const candidate = `${prefix}${rawName}${ext}`;
  if (Buffer.byteLength(candidate, "utf8") <= 240) {
    return candidate;
  }
  const suffixTag = hashHex
    ? `~${String(hashHex).slice(0, 8)}`
    : `~${crypto.createHash("sha256").update(String(rawName), "utf8").digest("hex").slice(0, 8)}`;
  const maxBodyBytes = Math.max(32, 240 - Buffer.byteLength(prefix, "utf8") - Buffer.byteLength(suffixTag, "utf8") - Buffer.byteLength(ext, "utf8"));
  let trimmed = "";
  let usedBytes = 0;
  for (const ch of String(rawName)) {
    const chBytes = Buffer.byteLength(ch, "utf8");
    if (usedBytes + chBytes > maxBodyBytes) break;
    trimmed += ch;
    usedBytes += chBytes;
  }
  return `${prefix}${trimmed.trim()}${suffixTag}${ext}`;
}

/**
 * Stamps the Option 1A (+14° Bitcoin Tilt, pure crisp 64-ray Sun-Stamp, 0% glare, no pill) onto a local Image or PDF.
 * Returns { stamped: true, output_path, format } or { stamped: false, reason }.
 */
async function stampLocalFileOptionA(filePath, svgContent, customOutputPath = null, verifyHash = null) {
  const ext = path.extname(filePath).toLowerCase().replace(/^\./, "");
  const dir = path.dirname(filePath);
  const baseName = path.basename(filePath, path.extname(filePath));

  const isImage = ["png", "jpg", "jpeg", "webp", "gif"].includes(ext);
  const isPdf = ext === "pdf";

  if (!isImage && !isPdf) {
    return {
      stamped: false,
      reason: "Feature unavailable for this file type (visual Sun-Stamp overlay is only available for Images and PDFs).",
    };
  }

  // Resolve verification URL from verifyHash or from <a href="..."> inside svgContent
  let verifyUrl = verifyHash ? `https://rel-time.com/verify?t=${verifyHash.toLowerCase()}` : null;
  if (!verifyUrl && typeof svgContent === "string") {
    const match = svgContent.match(/https?:\/\/rel-time\.com\/verify\?[tThH]=([0-9a-fA-F]{64})/);
    if (match) {
      verifyUrl = `https://rel-time.com/verify?t=${match[1].toLowerCase()}`;
    }
  }

  // Strip outer <a> wrapper before rasterizing with sharp/librsvg
  const cleanSvg = String(svgContent || "")
    .replace(/<a\b[^>]*>/gi, "")
    .replace(/<\/a>/gi, "");

  if (isImage) {
    if (!sharp) {
      return {
        stamped: false,
        reason: "Optional dependency 'sharp' is not installed; skipping image Sun-Stamp overlay.",
      };
    }
    const outPath = customOutputPath
      ? confineWritableOutputPath(customOutputPath, "output_path")
      : path.join(dir, safeArtifactFilename("reltime-stamped-", baseName, ".png", verifyHash));
    const img = sharp(filePath);
    const meta = await img.metadata();
    const w = (meta.autoOrient && meta.autoOrient.width) || meta.width || 1200;
    const h = (meta.autoOrient && meta.autoOrient.height) || meta.height || 800;

    const minDim = Math.min(w, h);
    const badgeSize = Math.max(180, Math.round(minDim * 0.22));
    const margin = Math.max(14, Math.round(minDim * 0.025));

    const stampPngBuffer = await sharp(Buffer.from(cleanSvg, "utf8"))
      .resize(badgeSize, badgeSize)
      .png()
      .toBuffer();

    const left = Math.max(0, w - badgeSize - margin);
    const top = Math.max(0, h - badgeSize - margin);

    const rawOutBuf = await sharp(filePath)
      .rotate()
      .composite([{ input: stampPngBuffer, left, top }])
      .png()
      .toBuffer();

    const finalPngBuf = verifyUrl ? injectPngVerifyBuffer(rawOutBuf, verifyUrl) : rawOutBuf;
    fs.writeFileSync(outPath, finalPngBuf);

    return {
      stamped: true,
      format: "PNG",
      output_path: outPath,
    };
  }

  if (isPdf) {
    if (!PDFDocument || !sharp) {
      return {
        stamped: false,
        reason: "Optional dependencies 'pdf-lib' and/or 'sharp' are not installed; skipping PDF Sun-Stamp overlay.",
      };
    }
    const outPath = customOutputPath
      ? confineWritableOutputPath(customOutputPath, "output_path")
      : path.join(dir, safeArtifactFilename("reltime-stamped-", baseName, ".pdf", verifyHash));
    const pdfBytes = fs.readFileSync(filePath);
    const pdfDoc = await PDFDocument.load(pdfBytes, { ignoreEncryption: true });
    const pages = pdfDoc.getPages();
    if (pages.length === 0) {
      throw new Error("PDF has no pages.");
    }

    const firstPage = pages[0];
    const { width, height } = firstPage.getSize();

    // Render high-DPI 1024x1024 (300+ DPI) Option 1A Sun-Stamp PNG
    const stampPngBuffer = await sharp(Buffer.from(cleanSvg, "utf8"))
      .resize(1024, 1024)
      .png()
      .toBuffer();

    const pngImage = await pdfDoc.embedPng(stampPngBuffer);
    const targetSize = Math.min(148, Math.max(105, Math.min(width, height) * 0.22));
    const margin = 18;
    const drawX = Math.max(margin, width - targetSize - margin);
    const drawY = margin;

    firstPage.drawImage(pngImage, {
      x: drawX,
      y: drawY,
      width: targetSize,
      height: targetSize,
    });

    // Attach clickable PDF Link Annotation over the Sun-Stamp rectangle
    if (verifyUrl) {
      try {
        const linkAnnotation = pdfDoc.context.obj({
          Type: "Annot",
          Subtype: "Link",
          Rect: [drawX, drawY, drawX + targetSize, drawY + targetSize],
          Border: [0, 0, 0],
          F: 4,
          A: {
            Type: "Action",
            S: "URI",
            URI: PDFString.of(verifyUrl),
          },
        });
        const linkRef = pdfDoc.context.register(linkAnnotation);
        if (typeof firstPage.node.addAnnot === "function") {
          firstPage.node.addAnnot(linkRef);
        } else {
          firstPage.node.set(PDFName.of("Annots"), pdfDoc.context.obj([linkRef]));
        }
      } catch (e) {
        // Ignore annotation error on restricted PDFs
      }
    }

    const modifiedPdfBytes = await pdfDoc.save({ useObjectStreams: false });
    fs.writeFileSync(outPath, Buffer.from(modifiedPdfBytes));

    return {
      stamped: true,
      format: "PDF",
      output_path: outPath,
    };
  }
}

/**
 * Extracts an embedded Rel-Time verification hash from a Stamped Copy (.png or .pdf) if present.
 */
function extractStampedCopyEmbeddedHash(filePath, fileBuffer) {
  try {
    const ext = path.extname(filePath).toLowerCase();
    if (ext === ".png" || ext === ".pdf" || ext === ".svg") {
      const latin1 = fileBuffer.toString("latin1");
      const m = latin1.match(/rel-time\.com\/verify\?t=([0-9a-fA-F]{64})/);
      if (m && m[1]) {
        return m[1].toLowerCase();
      }
    }
  } catch (e) {
    // Ignore extraction errors
  }
  return null;
}

function escapeHtml(str) {
  return String(str == null ? "" : str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Generates a self-contained, institutional-grade Rel-Time Sovereign Cryptographic Audit Trail HTML report.
 */
function generateAuditReportHtml(audit) {
  const generatedUtc = audit.generated_at_utc || new Date().toISOString();
  const acct = audit.account_overview || {};
  const sum = audit.audit_summary || {};
  const modes = sum.mode_breakdown || {};
  const btc = sum.bitcoin_settlement || {};
  const signers = Array.isArray(sum.hardware_passkey_signers) ? sum.hardware_passkey_signers : [];
  const localCheck = audit.local_path_verification || null;
  const entries = Array.isArray(audit.audit_trail) ? audit.audit_trail : [];

  const totalMatched = Math.max(1, Number(sum.matched_entries_count || entries.length || 1));
  const settledCount = Number(sum.settled_on_bitcoin_count || 0);
  const pendingCount = Number(sum.pending_finality_count || 0);
  const standardCount = Number(modes.standard_count || 0);
  const temporalCount = Number(modes.temporal_vdf_count || 0);
  const biometricCount = Number(modes.biometric_passkey_count || 0);
  const machineCount = Math.max(0, Number(sum.matched_entries_count || entries.length) - biometricCount);

  const settledPct = Math.round((settledCount / totalMatched) * 100);
  const standardPct = Math.round((standardCount / totalMatched) * 100);
  const biometricPct = Math.round((biometricCount / totalMatched) * 100);

  // Build Bitcoin Block Settlement Topology nodes from entries
  const blockGroupsMap = new Map();
  for (const e of entries) {
    if (e.status === "settled" && e.block_height) {
      const bh = String(e.block_height);
      const cur = blockGroupsMap.get(bh) || {
        block_height: bh,
        count: 0,
        txid: e.txid || null,
        max_ticks: 0,
        timestamp_utc: e.timestamp_utc || null,
      };
      cur.count++;
      if (!cur.txid && e.txid) cur.txid = e.txid;
      if (Number(e.vdf_ticks || 0) > cur.max_ticks) cur.max_ticks = Number(e.vdf_ticks || 0);
      blockGroupsMap.set(bh, cur);
    }
  }
  const sortedBlocks = Array.from(blockGroupsMap.values())
    .sort((a, b) => Number(a.block_height) - Number(b.block_height))
    .slice(-5);

  const topologyNodesHtml = [
    ...sortedBlocks.map(
      (b) => `
      <div class="topo-node">
        <div class="topo-node-top">
          <span class="dot dot-settled"></span>
          <span class="mono topo-height">BLOCK #${escapeHtml(b.block_height)}</span>
        </div>
        <div class="topo-metric mono">${b.count} ${b.count === 1 ? "ANCHOR" : "ANCHORS"}</div>
        <div class="topo-meta mono">
          ${
            b.txid
              ? `<a href="https://mempool.space/tx/${escapeHtml(b.txid)}" target="_blank" rel="noopener">TX ${escapeHtml(
                  b.txid.slice(0, 8)
                )}…${escapeHtml(b.txid.slice(-4))} ↗</a>`
              : "SETTLED"
          }
        </div>
      </div>`
    ),
    pendingCount > 0
      ? `
      <div class="topo-node topo-node-pending">
        <div class="topo-node-top">
          <span class="dot dot-pending"></span>
          <span class="mono topo-height">VDF MEMPOOL QUEUE</span>
        </div>
        <div class="topo-metric mono">${pendingCount} PENDING</div>
        <div class="topo-meta mono">NEXT EPOCH (~10m)</div>
      </div>`
      : "",
  ]
    .filter(Boolean)
    .join(`<div class="topo-connector"></div>`);

  const signerRowsHtml = signers.length
    ? signers
        .map((s, idx) => {
          const sharePct = Math.round((Number(s.anchor_count || 0) / totalMatched) * 100);
          return `
        <tr>
          <td class="mono muted">${String(idx + 1).padStart(2, "0")}</td>
          <td>
            <div class="signer-key-header">
              <span class="tag tag-neutral">FIDO2 / COSE P-256</span>
              <span class="mono muted">KEY ID: ${escapeHtml(s.signer_public_key.slice(0, 16).toUpperCase())}</span>
            </div>
            <div class="mono hash-full" style="margin-top:5px">${escapeHtml(s.signer_public_key)}</div>
          </td>
          <td class="mono">
            <div style="display:flex;align-items:center;gap:10px">
              <span style="font-weight:700;color:var(--text);min-width:24px">${s.anchor_count}</span>
              <div class="mini-bar-track"><div class="mini-bar-fill" style="width:${sharePct}%"></div></div>
              <span class="muted" style="font-size:11px">${sharePct}%</span>
            </div>
          </td>
          <td class="mono">${s.settled_count} / ${s.anchor_count}</td>
          <td class="mono muted">${escapeHtml(s.latest_timestamp_utc || "—")}</td>
        </tr>`;
        })
        .join("")
    : `<tr><td colspan="5" class="empty-cell">No hardware Passkey signatures recorded in this window. Link a FIDO2/WebAuthn hardware key with <code>reltime_link_passkey</code> and anchor with <code>biometric: true</code>.</td></tr>`;

  const localVerificationHtml = localCheck
    ? `
    <section class="panel">
      <div class="panel-header">
        <div>
          <div class="section-index">SECTION 01 // ZERO-KNOWLEDGE LOCAL FILE INTEGRITY MATRIX</div>
          <h2>Local Directory Cross-Reference</h2>
          <p class="section-sub">Target Path: <span class="mono" style="color:var(--text-secondary)">${escapeHtml(
            redactHomePath(localCheck.target_path)
          )}</span> · 0 Bytes Uploaded · Local SHA-256 vs. Bitcoin Ledger</p>
        </div>
        <div class="status-pill ${
          localCheck.summary.unanchored_or_modified_count === 0 ? "status-pill-ok" : "status-pill-alert"
        }">
          <span class="dot ${
            localCheck.summary.unanchored_or_modified_count === 0 ? "dot-settled" : "dot-alert"
          }"></span>
          <span>${
            localCheck.summary.unanchored_or_modified_count === 0
              ? `INTEGRITY VERIFIED (${localCheck.summary.total_files_scanned}/${localCheck.summary.total_files_scanned})`
              : `${localCheck.summary.unanchored_or_modified_count} UNANCHORED OR MODIFIED`
          }</span>
        </div>
      </div>
      <div class="filter-bar no-print">
        <div class="tab-group" id="localTabGroup">
          <button class="filter-tab local-filter-tab active" onclick="setLocalPill(this, 'all')">All (${localCheck.summary.total_files_scanned})</button>
          <button class="filter-tab local-filter-tab" onclick="setLocalPill(this, 'local-settled')">Settled (${localCheck.summary.verified_settled_count})</button>
          <button class="filter-tab local-filter-tab" onclick="setLocalPill(this, 'local-pending')">Pending (${localCheck.summary.verified_pending_count})</button>
          <button class="filter-tab local-filter-tab" onclick="setLocalPill(this, 'local-alert')">Unanchored / Modified (${localCheck.summary.unanchored_or_modified_count})</button>
        </div>
        <input id="localSearchInput" class="search-input" type="text" placeholder="QUERY FILE NAME / SHA-256 / PASSKEY / BLOCK..." oninput="resetAndFilterLocal()" />
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style="width:42px">#</th>
              <th>Artifact / File Name</th>
              <th>Bytes</th>
              <th>Local SHA-256 Digest</th>
              <th>Verification Status</th>
              <th>Attestation / Mode</th>
              <th>Timechain Settlement</th>
              <th style="text-align:right">Receipt</th>
            </tr>
          </thead>
          <tbody id="localVerifyBody">
            ${localCheck.files
              .map((f, idx) => {
                const localRowClass =
                  f.integrity_status === "VERIFIED_SETTLED"
                    ? "local-settled"
                    : f.integrity_status === "VERIFIED_PENDING"
                    ? "local-pending"
                    : "local-alert";

                const statusTag =
                  f.integrity_status === "VERIFIED_SETTLED"
                    ? `<span class="status-cell"><span class="dot dot-settled"></span><span class="mono" style="color:var(--text)">VERIFIED · SETTLED</span></span>`
                    : f.integrity_status === "VERIFIED_PENDING"
                    ? `<span class="status-cell"><span class="dot dot-pending"></span><span class="mono" style="color:var(--text-secondary)">VERIFIED · PENDING</span></span>`
                    : `<span class="status-cell"><span class="dot dot-alert"></span><span class="mono" style="color:var(--crimson)">UNANCHORED / MODIFIED</span></span>`;

                const signerText = f.signer_public_key
                  ? `<span class="tag tag-neutral" title="Passkey COSE: ${escapeHtml(
                      f.signer_public_key
                    )}">PASSKEY ${escapeHtml(f.signer_public_key.slice(0, 8).toUpperCase())}…</span>`
                  : f.anchor_mode
                  ? `<span class="tag tag-neutral">${escapeHtml(f.anchor_mode.toUpperCase())}</span>`
                  : `<span class="mono muted">—</span>`;

                const btcText = f.block_height
                  ? `<span class="mono" style="color:var(--text)">BLOCK #${escapeHtml(f.block_height)}</span>`
                  : f.integrity_status === "VERIFIED_PENDING"
                  ? `<span class="mono muted">MEMPOOL QUEUE</span>`
                  : `<span class="mono muted">—</span>`;

                const verifyLink = f.verify_url
                  ? `<a class="action-link" href="${escapeHtml(f.verify_url)}" target="_blank" rel="noopener">VERIFY ↗</a>`
                  : `<span class="mono muted">—</span>`;

                return `
                <tr class="local-row ${localRowClass}" data-search="${escapeHtml(
                  `${f.file_name} ${f.local_sha256} ${f.signer_public_key || ""} ${f.block_height || ""} ${f.anchor_mode || ""}`.toLowerCase()
                )}">
                  <td class="mono muted">${String(idx + 1).padStart(2, "0")}</td>
                  <td>
                    <span style="font-weight:600;color:var(--text)">${escapeHtml(f.file_name)}</span>
                    ${f.is_stamped_copy ? `<span class="tag tag-subtle" style="margin-left:8px">STAMPED COPY</span>` : ""}
                  </td>
                  <td class="mono muted">${escapeHtml(f.size_human)}</td>
                  <td class="mono" style="color:var(--text-secondary)" title="${escapeHtml(f.local_sha256)}">${escapeHtml(
                  f.local_sha256.slice(0, 16)
                )}…${escapeHtml(f.local_sha256.slice(-10))}</td>
                  <td>${statusTag}</td>
                  <td>${signerText}</td>
                  <td>${btcText}</td>
                  <td style="text-align:right">${verifyLink}</td>
                </tr>`;
              })
              .join("")}
          </tbody>
        </table>
      </div>
      <div class="pagination-bar no-print" id="localPaginationBar">
        <div class="pagination-info mono">
          <span id="localRangeLabel">SHOWING 1–25</span>
          <span class="muted">·</span>
          <label class="mono muted" for="localPageSizeSelect">ROWS:</label>
          <select id="localPageSizeSelect" class="page-size-select mono" onchange="changeLocalPageSize(this.value)">
            <option value="25" selected>25 / PAGE</option>
            <option value="50">50 / PAGE</option>
            <option value="100">100 / PAGE</option>
            <option value="0">ALL (FULL LIST)</option>
          </select>
        </div>
        <div class="pagination-controls">
          <button type="button" class="page-btn mono" id="localFirstBtn" onclick="goLocalPage(1)">⟪ First</button>
          <button type="button" class="page-btn mono" id="localPrevBtn" onclick="stepLocalPage(-1)">‹ Prev</button>
          <span class="page-indicator mono" id="localPageIndicator">PAGE 1 OF 1</span>
          <button type="button" class="page-btn mono" id="localNextBtn" onclick="stepLocalPage(1)">Next ›</button>
          <button type="button" class="page-btn mono" id="localLastBtn" onclick="goLocalLastPage()">Last ⟫</button>
        </div>
      </div>
    </section>`
    : "";

  const ledgerSectionNum = localCheck ? "03" : "02";
  const signerSectionNum = localCheck ? "02" : "01";

  const ledgerRowsHtml = entries.length
    ? entries
        .map((e, idx) => {
          const isSettled = e.status === "settled";
          const isBiometric = Boolean(e.signer_public_key);
          const modeType = e.anchor_mode || "standard";
          const filterClasses = [
            isSettled ? "status-settled" : "status-pending",
            `mode-${modeType}`,
            isBiometric ? "mode-biometric" : "",
          ]
            .filter(Boolean)
            .join(" ");

          const statusHtml = isSettled
            ? `<span class="status-cell"><span class="dot dot-settled"></span><span class="mono" style="color:var(--text)">SETTLED</span></span>`
            : `<span class="status-cell"><span class="dot dot-pending"></span><span class="mono muted">PENDING</span></span>`;

          const modeHtml = `
            <span class="tag tag-neutral">${escapeHtml(modeType.toUpperCase())}</span>
            ${
              isBiometric
                ? `<span class="tag tag-subtle" title="Passkey COSE: ${escapeHtml(
                    e.signer_public_key
                  )}">PK:${escapeHtml(e.signer_public_key.slice(0, 8).toUpperCase())}</span>`
                : ""
            }
          `;

          const btcHtml = isSettled
            ? `
              <div class="mono" style="color:var(--text);font-weight:600">BLOCK #${escapeHtml(e.block_height || "—")}</div>
              ${
                e.txid
                  ? `<a class="mono tx-link" href="https://mempool.space/tx/${escapeHtml(
                      e.txid
                    )}" target="_blank" rel="noopener" title="${escapeHtml(e.txid)}">TX ${escapeHtml(
                      e.txid.slice(0, 10)
                    )}…${escapeHtml(e.txid.slice(-6))} ↗</a>`
                  : ""
              }
            `
            : `<span class="mono muted">AWAITING BLOCK</span>`;

          return `
          <tr class="ledger-row ${filterClasses}" data-search="${escapeHtml(
            `${e.client_hash} ${e.t_index} ${e.original_file_hash || ""} ${e.signer_public_key || ""} ${
              e.txid || ""
            } ${e.block_height || ""} ${modeType}`.toLowerCase()
          )}">
            <td class="mono muted">${String(idx + 1).padStart(2, "0")}</td>
            <td class="mono muted">${escapeHtml((e.timestamp_utc || "—").replace(".000Z", "Z"))}</td>
            <td>${statusHtml}</td>
            <td>${modeHtml}</td>
            <td class="mono" style="color:var(--text-secondary)" title="Client Hash: ${escapeHtml(e.client_hash)}${
            e.original_file_hash ? ` | Original File SHA-256: ${escapeHtml(e.original_file_hash)}` : ""
          }">
              <div>${escapeHtml(e.client_hash.slice(0, 14))}…${escapeHtml(e.client_hash.slice(-10))}</div>
              ${
                e.original_file_hash
                  ? `<div class="muted" style="font-size:10.5px;margin-top:2px">FILE: ${escapeHtml(
                      e.original_file_hash.slice(0, 12)
                    )}…</div>`
                  : ""
              }
            </td>
            <td class="mono" style="color:var(--text-secondary)" title="T_index: ${escapeHtml(e.t_index)} | Solar Ticks: ${escapeHtml(
            e.vdf_ticks
          )}">
              <div>${escapeHtml(e.t_index.slice(0, 14))}…${escapeHtml(e.t_index.slice(-8))}</div>
              <div class="muted" style="font-size:10.5px;margin-top:2px">VDF TICKS: ${Number(
                e.vdf_ticks || 0
              ).toLocaleString()}</div>
            </td>
            <td>${btcHtml}</td>
            <td style="text-align:right">
              <a class="action-link" href="${escapeHtml(e.verify_url)}" target="_blank" rel="noopener">VERIFY ↗</a>
            </td>
          </tr>`;
        })
        .join("")
    : `<tr><td colspan="8" class="empty-cell">No ledger entries matched the active filter criteria.</td></tr>`;

  return `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Rel-Time — Cryptographic Data Integrity &amp; Timechain Settlement Report</title>
  <style>
    :root {
      --bg: #050507;
      --bg-gradient: radial-gradient(circle at 70% 0%, rgba(238, 49, 9, 0.08), transparent 55%);
      --panel: #08080c;
      --panel-alt: rgba(255, 255, 255, 0.03);
      --border: rgba(255, 255, 255, 0.08);
      --border-subtle: rgba(255, 255, 255, 0.06);
      --border-strong: rgba(255, 255, 255, 0.14);
      --panel-shadow: 0 16px 40px rgba(0, 0, 0, 0.55);
      --text: #f4f4f5;
      --text-secondary: #a1a1aa;
      --muted: #71717a;
      --amber: #f97316;
      --gold: #f4f4f5;
      --emerald: #10b981;
      --crimson: #ef4444;
      --track-bg: rgba(255, 255, 255, 0.07);
      --bar-primary: #f97316;
      --bar-muted: rgba(255, 255, 255, 0.14);
      --tag-bg: rgba(255, 255, 255, 0.05);
      --tab-active-bg: rgba(255, 255, 255, 0.12);
      --row-hover: rgba(255, 255, 255, 0.02);
      --primary-btn-bg: rgba(255, 255, 255, 0.08);
      --primary-btn-border: rgba(255, 255, 255, 0.16);
      --primary-btn-color: #ffffff;
      --sunset-gradient: linear-gradient(90deg, #ee3109 0%, #f97316 55%, #fbbf24 100%);
    }
    html[data-theme="light"] {
      --bg: #faf8f5;
      --bg-gradient: radial-gradient(circle at 80% 0%, rgba(238, 49, 9, 0.05), transparent 55%);
      --panel: #ffffff;
      --panel-alt: #f3efea;
      --border: rgba(0, 0, 0, 0.08);
      --border-subtle: rgba(0, 0, 0, 0.06);
      --border-strong: rgba(0, 0, 0, 0.14);
      --panel-shadow: 0 8px 24px rgba(0, 0, 0, 0.03);
      --text: #09090b;
      --text-secondary: #52525b;
      --muted: #71717a;
      --amber: #ee3109;
      --gold: #09090b;
      --emerald: #047857;
      --crimson: #dc2626;
      --track-bg: rgba(0, 0, 0, 0.08);
      --bar-primary: #ee3109;
      --bar-muted: rgba(0, 0, 0, 0.16);
      --tag-bg: #f3efea;
      --tab-active-bg: #ffffff;
      --row-hover: rgba(0, 0, 0, 0.015);
      --primary-btn-bg: #09090b;
      --primary-btn-border: #09090b;
      --primary-btn-color: #ffffff;
      --sunset-gradient: linear-gradient(90deg, #ee3109 0%, #ea580c 55%, #d97706 100%);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 32px 24px 72px;
      background-color: var(--bg);
      background-image: var(--bg-gradient);
      background-repeat: no-repeat;
      color: var(--text);
      font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      font-size: 13px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
      transition: background-color 0.2s ease, color 0.2s ease;
    }
    .container { max-width: 1440px; margin: 0 auto; }
    .mono {
      font-family: "JetBrains Mono", "Fira Code", "SF Mono", Menlo, Consolas, monospace;
      font-variant-numeric: tabular-nums;
      font-size: 12px;
    }
    .muted { color: var(--muted); }
    .masthead {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 16px;
      box-shadow: var(--panel-shadow);
      padding: 26px 30px;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 20px;
      margin-bottom: 18px;
      position: relative;
      overflow: hidden;
    }
    .eyebrow-badge {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 4px 10px;
      border-radius: 6px;
      background: var(--tag-bg);
      border: 1px solid var(--border);
      font-family: "JetBrains Mono", "Fira Code", monospace;
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.18em;
      text-transform: uppercase;
      color: var(--muted);
      margin-bottom: 10px;
    }
    .eyebrow-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: var(--emerald);
    }
    h1 {
      margin: 0;
      font-size: 25px;
      font-weight: 800;
      letter-spacing: -0.03em;
      line-height: 1.15;
      color: var(--text);
    }
    .title-sunset {
      background: var(--sunset-gradient);
      -webkit-background-clip: text;
      background-clip: text;
      color: transparent;
    }
    .masthead-meta {
      margin-top: 10px;
      display: flex;
      flex-wrap: wrap;
      gap: 20px;
      font-size: 11.5px;
      color: var(--muted);
    }
    .masthead-meta span strong {
      color: var(--text);
      font-weight: 700;
    }
    .actions-bar {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
    }
    .btn-primary {
      background: var(--primary-btn-bg);
      color: var(--primary-btn-color);
      border: 1px solid var(--primary-btn-border);
      border-radius: 8px;
      padding: 9px 16px;
      font-family: "JetBrains Mono", "Fira Code", monospace;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      cursor: pointer;
      text-decoration: none;
      transition: all 0.15s ease;
    }
    .btn-primary:hover {
      opacity: 0.88;
    }
    .btn-secondary {
      background: var(--panel-alt);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 9px 15px;
      font-family: "JetBrains Mono", "Fira Code", monospace;
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      cursor: pointer;
      text-decoration: none;
      transition: all 0.15s ease;
    }
    .btn-secondary:hover {
      border-color: var(--border-strong);
      color: var(--text);
    }
    .telemetry-strip {
      display: grid;
      grid-template-columns: repeat(6, 1fr);
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 14px;
      box-shadow: var(--panel-shadow);
      overflow: hidden;
      margin-bottom: 18px;
    }
    @media (max-width: 1100px) {
      .telemetry-strip { grid-template-columns: repeat(3, 1fr); }
    }
    @media (max-width: 640px) {
      .telemetry-strip { grid-template-columns: repeat(2, 1fr); }
    }
    .telemetry-cell {
      padding: 16px 20px;
      border-right: 1px solid var(--border-subtle);
      border-bottom: 1px solid var(--border-subtle);
    }
    .telemetry-cell:last-child { border-right: none; }
    .telemetry-label {
      font-family: "JetBrains Mono", "Fira Code", monospace;
      font-size: 10px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.14em;
      color: var(--muted);
      margin-bottom: 6px;
    }
    .telemetry-val {
      font-family: "JetBrains Mono", "Fira Code", monospace;
      font-size: 22px;
      font-weight: 800;
      color: var(--text);
      letter-spacing: -0.02em;
    }
    .telemetry-sub {
      font-size: 10.5px;
      color: var(--muted);
      margin-top: 4px;
    }
    .viz-grid {
      display: grid;
      grid-template-columns: 1fr 1.25fr;
      gap: 18px;
      margin-bottom: 18px;
    }
    @media (max-width: 980px) {
      .viz-grid { grid-template-columns: 1fr; }
    }
    .panel {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 14px;
      box-shadow: var(--panel-shadow);
      padding: 22px 26px;
      margin-bottom: 18px;
    }
    .viz-grid .panel { margin-bottom: 0; }
    .panel-header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
      padding-bottom: 14px;
      border-bottom: 1px solid var(--border-subtle);
      margin-bottom: 16px;
    }
    .section-index {
      font-family: "JetBrains Mono", "Fira Code", monospace;
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.18em;
      text-transform: uppercase;
      color: var(--amber);
      margin-bottom: 4px;
    }
    h2 {
      margin: 0;
      font-size: 17px;
      font-weight: 800;
      letter-spacing: -0.015em;
      color: var(--text);
    }
    .section-sub {
      margin: 4px 0 0;
      font-size: 12px;
      color: var(--text-secondary);
    }
    .dist-row { margin-bottom: 16px; }
    .dist-row:last-child { margin-bottom: 0; }
    .dist-header {
      display: flex;
      justify-content: space-between;
      font-size: 11px;
      margin-bottom: 7px;
    }
    .dist-track {
      height: 6px;
      width: 100%;
      background: var(--track-bg);
      border-radius: 9999px;
      display: flex;
      overflow: hidden;
    }
    .dist-seg-primary { background: var(--bar-primary); height: 100%; }
    .dist-seg-emerald { background: var(--emerald); height: 100%; }
    .dist-seg-amber { background: var(--amber); height: 100%; }
    .dist-seg-muted { background: var(--bar-muted); height: 100%; }
    .topo-chain {
      display: flex;
      align-items: stretch;
      gap: 0;
      overflow-x: auto;
      padding: 6px 0 4px;
    }
    .topo-node {
      flex: 1;
      min-width: 140px;
      background: var(--panel-alt);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 13px 15px;
    }
    .topo-node-pending {
      border-style: dashed;
      border-color: var(--border-strong);
    }
    .topo-node-top {
      display: flex;
      align-items: center;
      gap: 6px;
      margin-bottom: 8px;
    }
    .topo-height {
      font-size: 11px;
      font-weight: 700;
      color: var(--text);
    }
    .topo-metric {
      font-size: 14px;
      font-weight: 800;
      color: var(--text);
      margin-bottom: 4px;
    }
    .topo-meta {
      font-size: 10.5px;
      color: var(--muted);
    }
    .topo-meta a {
      color: var(--text-secondary);
      text-decoration: none;
      border-bottom: 1px dotted var(--muted);
    }
    .topo-meta a:hover { color: var(--text); border-bottom-color: var(--text); }
    .topo-connector {
      width: 18px;
      min-width: 18px;
      display: flex;
      align-items: center;
      justify-content: center;
      position: relative;
    }
    .topo-connector::before {
      content: "";
      width: 100%;
      height: 1px;
      background: var(--border);
    }
    .status-cell {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      white-space: nowrap;
    }
    .dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      display: inline-block;
      flex-shrink: 0;
    }
    .dot-settled { background: var(--emerald); }
    .dot-pending { background: var(--amber); }
    .dot-alert { background: var(--crimson); }
    .status-pill {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 6px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--panel-alt);
      font-family: "JetBrains Mono", "Fira Code", monospace;
      font-size: 10.5px;
      font-weight: 700;
      letter-spacing: 0.08em;
    }
    .status-pill-ok { border-color: rgba(16, 185, 129, 0.35); color: var(--emerald); }
    .status-pill-alert { border-color: rgba(239, 68, 68, 0.45); color: var(--crimson); }
    .tag {
      display: inline-block;
      padding: 3px 8px;
      border-radius: 5px;
      font-family: "JetBrains Mono", "Fira Code", monospace;
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.06em;
      white-space: nowrap;
    }
    .tag-neutral {
      background: var(--tag-bg);
      border: 1px solid var(--border);
      color: var(--text);
    }
    .tag-subtle {
      background: transparent;
      border: 1px solid var(--border-subtle);
      color: var(--text-secondary);
    }
    .mini-bar-track {
      width: 72px;
      height: 5px;
      border-radius: 9999px;
      background: var(--track-bg);
      overflow: hidden;
    }
    .mini-bar-fill {
      height: 100%;
      background: var(--amber);
    }
    .filter-bar {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 12px;
      align-items: center;
      margin-bottom: 16px;
    }
    .search-input {
      background: var(--panel-alt);
      border: 1px solid var(--border);
      border-radius: 8px;
      color: var(--text);
      padding: 8px 14px;
      font-family: "JetBrains Mono", "Fira Code", monospace;
      font-size: 11.5px;
      min-width: 300px;
      outline: none;
      transition: border-color 0.15s ease;
    }
    .search-input:focus { border-color: var(--border-strong); }
    .tab-group {
      display: inline-flex;
      flex-wrap: wrap;
      gap: 4px;
      padding: 4px;
      border-radius: 9px;
      border: 1px solid var(--border-subtle);
      background: var(--panel-alt);
    }
    .filter-tab {
      background: transparent;
      border: 1px solid transparent;
      border-radius: 6px;
      color: var(--muted);
      padding: 5px 12px;
      font-family: "JetBrains Mono", "Fira Code", monospace;
      font-size: 10.5px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      cursor: pointer;
      transition: all 0.15s ease;
    }
    .filter-tab:hover { color: var(--text); }
    .filter-tab.active {
      background: var(--tab-active-bg);
      border-color: var(--border);
      color: var(--text);
    }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; }
    th {
      text-align: left;
      padding: 11px 12px;
      font-family: "JetBrains Mono", "Fira Code", monospace;
      font-size: 10px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.12em;
      color: var(--muted);
      background: var(--panel-alt);
      border-top: 1px solid var(--border-subtle);
      border-bottom: 1px solid var(--border-subtle);
      white-space: nowrap;
    }
    td {
      padding: 12px 12px;
      border-bottom: 1px solid var(--border-subtle);
      vertical-align: middle;
    }
    tr:hover td { background: var(--row-hover); }
    .hash-full {
      word-break: break-all;
      color: var(--text);
      font-size: 11px;
    }
    .signer-key-header {
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .action-link {
      font-family: "JetBrains Mono", "Fira Code", monospace;
      font-size: 10.5px;
      font-weight: 700;
      color: var(--text);
      text-decoration: none;
      padding: 5px 11px;
      border-radius: 7px;
      border: 1px solid var(--border);
      background: var(--tag-bg);
      white-space: nowrap;
      transition: all 0.15s ease;
    }
    .action-link:hover {
      border-color: var(--border-strong);
      background: var(--tab-active-bg);
    }
    .tx-link {
      color: var(--muted);
      text-decoration: none;
      font-size: 10.5px;
      display: inline-block;
      margin-top: 2px;
    }
    .tx-link:hover { color: var(--text); }
    .empty-cell {
      text-align: center;
      color: var(--muted);
      padding: 28px;
      font-family: "JetBrains Mono", "Fira Code", monospace;
      font-size: 11.5px;
    }
    .pagination-bar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 12px;
      margin-top: 16px;
      padding-top: 14px;
      border-top: 1px solid var(--border-subtle);
    }
    .pagination-info {
      display: flex;
      align-items: center;
      gap: 8px;
      font-size: 11px;
      color: var(--text-secondary);
    }
    .page-size-select {
      background: var(--panel-alt);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 7px;
      padding: 4px 10px;
      font-size: 10.5px;
      cursor: pointer;
    }
    .pagination-controls {
      display: flex;
      align-items: center;
      gap: 6px;
    }
    .page-btn {
      background: var(--panel-alt);
      color: var(--text-secondary);
      border: 1px solid var(--border-subtle);
      border-radius: 7px;
      padding: 6px 12px;
      font-size: 10.5px;
      font-weight: 700;
      cursor: pointer;
      transition: all 0.15s ease;
    }
    .page-btn:hover:not(:disabled) {
      border-color: var(--border-strong);
      color: var(--text);
    }
    .page-btn:disabled {
      opacity: 0.35;
      cursor: not-allowed;
    }
    .page-indicator {
      font-size: 11px;
      font-weight: 700;
      color: var(--text);
      padding: 0 8px;
    }
    tr.filter-hidden,
    tr.page-hidden {
      display: none;
    }
    @media print {
      body { background: var(--bg) !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; padding: 10px; }
      .no-print { display: none !important; }
      tr.page-hidden { display: table-row !important; }
    }
  </style>
</head>
<body>
  <div class="container">
    <header class="masthead">
      <div>
        <div class="eyebrow-badge">
          <span class="eyebrow-dot"></span>
          <span>REL-TIME ZERO-KNOWLEDGE FIM PROTOCOL // SOVEREIGN COMMAND</span>
        </div>
        <h1>Cryptographic Data Integrity &amp; <span class="title-sunset">Timechain Settlement Report</span></h1>
        <div class="masthead-meta mono">
          <span>GENERATED UTC: <strong>${escapeHtml(generatedUtc)}</strong></span>
          <span>CREDENTIAL: <strong>${escapeHtml(acct.masked_api_key || "rel_key_***")}</strong></span>
        </div>
      </div>
      <div class="actions-bar no-print">
        <button id="themeToggleBtn" class="btn-secondary" onclick="toggleTheme()">☀ Solar Daylight</button>
        <a class="btn-secondary" href="https://rel-time.com/verify" target="_blank" rel="noopener">Open Verifier ↗</a>
        <button class="btn-primary" onclick="window.print()">Export PDF Report</button>
      </div>
    </header>

    <div class="telemetry-strip">
      <div class="telemetry-cell">
        <div class="telemetry-label">Audited Scope</div>
        <div class="telemetry-val">${Number(sum.matched_entries_count || 0).toLocaleString()}</div>
        <div class="telemetry-sub mono">LIFETIME: ${Number(acct.lifetime_anchors || 0).toLocaleString()}</div>
      </div>
      <div class="telemetry-cell">
        <div class="telemetry-label">Timechain Finality</div>
        <div class="telemetry-val">${settledCount.toLocaleString()} <span style="font-size:14px;color:var(--muted)">/ ${Number(
    sum.matched_entries_count || 0
  )}</span></div>
        <div class="telemetry-sub mono">${escapeHtml(sum.settlement_rate_pct || "0%")} SETTLED · ${pendingCount} QUEUED</div>
      </div>
      <div class="telemetry-cell">
        <div class="telemetry-label">Bitcoin Blocks</div>
        <div class="telemetry-val">${Number(btc.unique_blocks_count || 0)}</div>
        <div class="telemetry-sub mono">${Number(btc.unique_txids_count || 0)} OP_RETURN TXS${
    btc.latest_settled_block ? ` · #${escapeHtml(btc.latest_settled_block)}` : ""
  }</div>
      </div>
      <div class="telemetry-cell">
        <div class="telemetry-label">Mode Split</div>
        <div class="telemetry-val">${standardCount} <span style="font-size:14px;color:var(--muted)">:</span> ${temporalCount}</div>
        <div class="telemetry-sub mono">STANDARD : TEMPORAL VDF</div>
      </div>
      <div class="telemetry-cell">
        <div class="telemetry-label">Passkey Authorities</div>
        <div class="telemetry-val">${signers.length}</div>
        <div class="telemetry-sub mono">${biometricCount} BIOMETRIC SIGNATURES</div>
      </div>
      <div class="telemetry-cell">
        <div class="telemetry-label">Available Fuel</div>
        <div class="telemetry-val">${Number(
          acct.hash_credits_remaining || 0
        ).toLocaleString()}</div>
        <div class="telemetry-sub mono">HASH CREDITS REMAINING</div>
      </div>
    </div>

    <div class="viz-grid">
      <div class="panel">
        <div class="panel-header" style="margin-bottom:14px;padding-bottom:10px">
          <div>
            <div class="section-index">TELEMETRY // DISTRIBUTION METRICS</div>
            <h2>Pipeline &amp; Attestation Ratios</h2>
          </div>
        </div>
        <div class="dist-row">
          <div class="dist-header mono">
            <span>BITCOIN FINALITY (${settledPct}% SETTLED)</span>
            <span class="muted">${settledCount} SETTLED / ${pendingCount} PENDING</span>
          </div>
          <div class="dist-track">
            <div class="dist-seg-emerald" style="width:${settledPct}%"></div>
            <div class="dist-seg-amber" style="width:${100 - settledPct}%"></div>
          </div>
        </div>
        <div class="dist-row">
          <div class="dist-header mono">
            <span>HASHING ARCHITECTURE (${standardPct}% STANDARD)</span>
            <span class="muted">${standardCount} INTEGRITY / ${temporalCount} TEMPORAL VDF</span>
          </div>
          <div class="dist-track">
            <div class="dist-seg-primary" style="width:${standardPct}%"></div>
            <div class="dist-seg-muted" style="width:${100 - standardPct}%"></div>
          </div>
        </div>
        <div class="dist-row">
          <div class="dist-header mono">
            <span>HARDWARE PASSKEY ATTESTATION (${biometricPct}%)</span>
            <span class="muted">${biometricCount} FIDO2 SIGNED / ${machineCount} MACHINE</span>
          </div>
          <div class="dist-track">
            <div class="dist-seg-primary" style="width:${biometricPct}%"></div>
            <div class="dist-seg-muted" style="width:${100 - biometricPct}%"></div>
          </div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-header" style="margin-bottom:14px;padding-bottom:10px">
          <div>
            <div class="section-index">TIMECHAIN TOPOLOGY // MERKLE BATCH ANCHORS</div>
            <h2>Bitcoin Block Settlement Sequence</h2>
          </div>
          <span class="mono muted" style="font-size:11px">SHA-256 MERKLE ROOT ➔ OP_RETURN</span>
        </div>
        <div class="topo-chain">
          ${
            topologyNodesHtml ||
            `<div class="empty-cell" style="width:100%;padding:16px">No settled Bitcoin blocks in current filter window.</div>`
          }
        </div>
      </div>
    </div>

    ${localVerificationHtml}

    <section class="panel">
      <div class="panel-header">
        <div>
          <div class="section-index">SECTION ${signerSectionNum} // CORPORATE HARDWARE PASSKEY REGISTRY</div>
          <h2>Authorized WebAuthn / FIDO2 Signer Authorities</h2>
          <p class="section-sub">Non-exportable Secure Enclave &amp; YubiKey COSE public keys recorded across this corporate credential</p>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style="width:42px">#</th>
              <th>Hardware Signer Public Key (COSE Hex)</th>
              <th style="width:200px">Attested Volume</th>
              <th style="width:130px">Finality Ratio</th>
              <th style="width:190px">Latest Attestation (UTC)</th>
            </tr>
          </thead>
          <tbody>
            ${signerRowsHtml}
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel-header">
        <div>
          <div class="section-index">SECTION ${ledgerSectionNum} // CHRONOLOGICAL TIMECHAIN LEDGER</div>
          <h2>Cryptographic Anchor &amp; VDF Sequence Log</h2>
          <p class="section-sub">Immutable record of SHA-256 payload digests, VDF thermodynamic proofs (T_index), and Bitcoin Merkle settlements</p>
        </div>
      </div>
      <div class="filter-bar no-print">
        <div class="tab-group" id="ledgerTabGroup">
          <button class="filter-tab ledger-filter-tab active" onclick="setPill(this, 'all')">All (${entries.length})</button>
          <button class="filter-tab ledger-filter-tab" onclick="setPill(this, 'status-settled')">Settled (${settledCount})</button>
          <button class="filter-tab ledger-filter-tab" onclick="setPill(this, 'status-pending')">Pending (${pendingCount})</button>
          <button class="filter-tab ledger-filter-tab" onclick="setPill(this, 'mode-biometric')">Passkey (${biometricCount})</button>
          <button class="filter-tab ledger-filter-tab" onclick="setPill(this, 'mode-temporal')">Temporal VDF (${temporalCount})</button>
          <button class="filter-tab ledger-filter-tab" onclick="setPill(this, 'mode-standard')">Standard (${standardCount})</button>
        </div>
        <input id="searchInput" class="search-input" type="text" placeholder="QUERY SHA-256 / T_INDEX / PASSKEY / TXID / BLOCK..." oninput="resetAndFilterLedger()" />
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style="width:42px">#</th>
              <th>Timestamp (UTC)</th>
              <th>Finality</th>
              <th>Mode / Authority</th>
              <th>Client / File SHA-256 Digest</th>
              <th>Thermodynamic Proof (T_Index)</th>
              <th>Bitcoin Settlement</th>
              <th style="text-align:right">Proof</th>
            </tr>
          </thead>
          <tbody id="ledgerBody">
            ${ledgerRowsHtml}
          </tbody>
        </table>
      </div>
      <div class="pagination-bar no-print" id="ledgerPaginationBar">
        <div class="pagination-info mono">
          <span id="ledgerRangeLabel">SHOWING 1–25</span>
          <span class="muted">·</span>
          <label class="mono muted" for="ledgerPageSizeSelect">ROWS:</label>
          <select id="ledgerPageSizeSelect" class="page-size-select mono" onchange="changeLedgerPageSize(this.value)">
            <option value="25" selected>25 / PAGE</option>
            <option value="50">50 / PAGE</option>
            <option value="100">100 / PAGE</option>
            <option value="0">ALL (FULL LIST)</option>
          </select>
        </div>
        <div class="pagination-controls">
          <button type="button" class="page-btn mono" id="ledgerFirstBtn" onclick="goLedgerPage(1)">⟪ First</button>
          <button type="button" class="page-btn mono" id="ledgerPrevBtn" onclick="stepLedgerPage(-1)">‹ Prev</button>
          <span class="page-indicator mono" id="ledgerPageIndicator">PAGE 1 OF 1</span>
          <button type="button" class="page-btn mono" id="ledgerNextBtn" onclick="stepLedgerPage(1)">Next ›</button>
          <button type="button" class="page-btn mono" id="ledgerLastBtn" onclick="goLedgerLastPage()">Last ⟫</button>
        </div>
      </div>
    </section>
  </div>

  <script>
    let currentFilter = 'all';
    let ledgerPage = 1;
    let ledgerPageSize = 25;
    let ledgerTotalPages = 1;

    let currentLocalFilter = 'all';
    let localPage = 1;
    let localPageSize = 25;
    let localTotalPages = 1;

    function applyTheme(theme) {
      const root = document.documentElement;
      const btn = document.getElementById('themeToggleBtn');
      if (theme === 'light') {
        root.setAttribute('data-theme', 'light');
        if (btn) btn.textContent = '☾ Obsidian Mode';
      } else {
        root.setAttribute('data-theme', 'dark');
        if (btn) btn.textContent = '☀ Solar Daylight';
      }
      try { localStorage.setItem('reltime_audit_theme', theme); } catch (e) {}
    }
    function toggleTheme() {
      const current = document.documentElement.getAttribute('data-theme') || 'dark';
      applyTheme(current === 'dark' ? 'light' : 'dark');
    }
    (function initTheme() {
      try {
        const saved = localStorage.getItem('reltime_audit_theme');
        if (saved === 'light' || saved === 'dark') applyTheme(saved);
      } catch (e) {}
    })();

    // Section 01: Local Directory Cross-Reference Pagination & Filtering
    function setLocalPill(btn, filter) {
      currentLocalFilter = filter;
      document.querySelectorAll('.local-filter-tab').forEach(el => el.classList.remove('active'));
      btn.classList.add('active');
      localPage = 1;
      filterLocalTable();
    }
    function resetAndFilterLocal() {
      localPage = 1;
      filterLocalTable();
    }
    function changeLocalPageSize(val) {
      localPageSize = Number(val) || 0;
      localPage = 1;
      filterLocalTable();
    }
    function goLocalPage(p) {
      localPage = Math.max(1, Math.min(localTotalPages, p));
      filterLocalTable();
    }
    function stepLocalPage(delta) {
      goLocalPage(localPage + delta);
    }
    function goLocalLastPage() {
      goLocalPage(localTotalPages);
    }
    function filterLocalTable() {
      const rows = Array.from(document.querySelectorAll('.local-row'));
      if (!rows.length) return;
      const qEl = document.getElementById('localSearchInput');
      const q = (qEl ? qEl.value : '').trim().toLowerCase();
      const matched = [];
      rows.forEach(row => {
        const matchesFilter = currentLocalFilter === 'all' || row.classList.contains(currentLocalFilter);
        const matchesQuery = !q || (row.getAttribute('data-search') || '').includes(q);
        if (matchesFilter && matchesQuery) {
          row.classList.remove('filter-hidden');
          matched.push(row);
        } else {
          row.classList.add('filter-hidden');
          row.classList.remove('page-hidden');
        }
      });

      const total = matched.length;
      localTotalPages = localPageSize > 0 ? Math.max(1, Math.ceil(total / localPageSize)) : 1;
      if (localPage > localTotalPages) localPage = localTotalPages;
      const startIdx = localPageSize > 0 ? (localPage - 1) * localPageSize : 0;
      const endIdx = localPageSize > 0 ? Math.min(total, startIdx + localPageSize) : total;

      matched.forEach((row, idx) => {
        if (localPageSize > 0 && (idx < startIdx || idx >= endIdx)) {
          row.classList.add('page-hidden');
        } else {
          row.classList.remove('page-hidden');
        }
      });

      const rangeEl = document.getElementById('localRangeLabel');
      if (rangeEl) {
        rangeEl.textContent = total === 0 ? 'SHOWING 0 OF 0 FILES' : 'SHOWING ' + (startIdx + 1) + '–' + endIdx + ' OF ' + total.toLocaleString() + ' FILES';
      }
      const indEl = document.getElementById('localPageIndicator');
      if (indEl) indEl.textContent = 'PAGE ' + localPage + ' OF ' + localTotalPages;
      const firstBtn = document.getElementById('localFirstBtn');
      const prevBtn = document.getElementById('localPrevBtn');
      const nextBtn = document.getElementById('localNextBtn');
      const lastBtn = document.getElementById('localLastBtn');
      if (firstBtn) firstBtn.disabled = localPage <= 1;
      if (prevBtn) prevBtn.disabled = localPage <= 1;
      if (nextBtn) nextBtn.disabled = localPage >= localTotalPages;
      if (lastBtn) lastBtn.disabled = localPage >= localTotalPages;
    }

    // Section 03: Chronological Timechain Ledger Pagination & Filtering
    function setPill(btn, filter) {
      currentFilter = filter;
      document.querySelectorAll('.ledger-filter-tab').forEach(el => el.classList.remove('active'));
      btn.classList.add('active');
      ledgerPage = 1;
      filterLedger();
    }
    function resetAndFilterLedger() {
      ledgerPage = 1;
      filterLedger();
    }
    function changeLedgerPageSize(val) {
      ledgerPageSize = Number(val) || 0;
      ledgerPage = 1;
      filterLedger();
    }
    function goLedgerPage(p) {
      ledgerPage = Math.max(1, Math.min(ledgerTotalPages, p));
      filterLedger();
    }
    function stepLedgerPage(delta) {
      goLedgerPage(ledgerPage + delta);
    }
    function goLedgerLastPage() {
      goLedgerPage(ledgerTotalPages);
    }
    function filterLedger() {
      const rows = Array.from(document.querySelectorAll('.ledger-row'));
      const qEl = document.getElementById('searchInput');
      const q = (qEl ? qEl.value : '').trim().toLowerCase();
      const matched = [];
      rows.forEach(row => {
        const matchesFilter = currentFilter === 'all' || row.classList.contains(currentFilter);
        const matchesQuery = !q || (row.getAttribute('data-search') || '').includes(q);
        if (matchesFilter && matchesQuery) {
          row.classList.remove('filter-hidden');
          matched.push(row);
        } else {
          row.classList.add('filter-hidden');
          row.classList.remove('page-hidden');
        }
      });

      const total = matched.length;
      ledgerTotalPages = ledgerPageSize > 0 ? Math.max(1, Math.ceil(total / ledgerPageSize)) : 1;
      if (ledgerPage > ledgerTotalPages) ledgerPage = ledgerTotalPages;
      const startIdx = ledgerPageSize > 0 ? (ledgerPage - 1) * ledgerPageSize : 0;
      const endIdx = ledgerPageSize > 0 ? Math.min(total, startIdx + ledgerPageSize) : total;

      matched.forEach((row, idx) => {
        if (ledgerPageSize > 0 && (idx < startIdx || idx >= endIdx)) {
          row.classList.add('page-hidden');
        } else {
          row.classList.remove('page-hidden');
        }
      });

      const rangeEl = document.getElementById('ledgerRangeLabel');
      if (rangeEl) {
        rangeEl.textContent = total === 0 ? 'SHOWING 0 OF 0 RECORDS' : 'SHOWING ' + (startIdx + 1) + '–' + endIdx + ' OF ' + total.toLocaleString() + ' RECORDS';
      }
      const indEl = document.getElementById('ledgerPageIndicator');
      if (indEl) indEl.textContent = 'PAGE ' + ledgerPage + ' OF ' + ledgerTotalPages;
      const firstBtn = document.getElementById('ledgerFirstBtn');
      const prevBtn = document.getElementById('ledgerPrevBtn');
      const nextBtn = document.getElementById('ledgerNextBtn');
      const lastBtn = document.getElementById('ledgerLastBtn');
      if (firstBtn) firstBtn.disabled = ledgerPage <= 1;
      if (prevBtn) prevBtn.disabled = ledgerPage <= 1;
      if (nextBtn) nextBtn.disabled = ledgerPage >= ledgerTotalPages;
      if (lastBtn) lastBtn.disabled = ledgerPage >= ledgerTotalPages;
    }

    filterLocalTable();
    filterLedger();
  </script>
</body>
</html>`;
}

function formatBytes(bytes) {
  if (bytes === undefined || bytes === null || Number.isNaN(Number(bytes))) {
    return "Zero-Knowledge (32-Byte Digest)";
  }
  const b = Number(bytes);
  if (b === 0) return "0 Bytes";
  const k = 1024;
  const sizes = ["Bytes", "KB", "MB", "GB", "TB"];
  const i = Math.min(sizes.length - 1, Math.floor(Math.log(b) / Math.log(k)));
  return `${parseFloat((b / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`;
}

function inferMimeTypeFromFileName(fileName) {
  if (!fileName || fileName === "Zero-Knowledge Hash Payload") {
    return "application/octet-stream (Zero-Knowledge)";
  }
  const lower = String(fileName).toLowerCase();
  if (lower.endsWith(".pdf")) return "application/pdf";
  if (lower.endsWith(".png")) return "image/png";
  if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
  if (lower.endsWith(".webp")) return "image/webp";
  if (lower.endsWith(".svg")) return "image/svg+xml";
  if (lower.endsWith(".json")) return "application/json";
  if (lower.endsWith(".csv")) return "text/csv";
  if (lower.endsWith(".txt") || lower.endsWith(".md")) return "text/plain";
  if (lower.endsWith(".mp4")) return "video/mp4";
  if (lower.endsWith(".mp3")) return "audio/mpeg";
  if (lower.endsWith(".wav")) return "audio/wav";
  if (lower.endsWith(".zip")) return "application/zip";
  return "application/octet-stream";
}

function generateProvenanceCertificateHtml(input = {}) {
  const fileName = escapeHtml(input.fileName || "Zero-Knowledge Hash Payload");
  const fileSize = escapeHtml(input.fileSize || "Zero-Knowledge (32-Byte Digest)");
  const mimeType = escapeHtml(input.mimeType || inferMimeTypeFromFileName(input.fileName));

  const originalHash = escapeHtml(String(input.originalFileHash || input.attestedHash || "").toLowerCase());
  const attestedHash = escapeHtml(String(input.attestedHash || input.originalFileHash || "").toLowerCase());
  const signerPubKey = input.signerPublicKey ? escapeHtml(String(input.signerPublicKey)) : null;

  const isStandard = String(input.anchorMode || "standard").toLowerCase() === "standard";
  const modeLabel = isStandard
    ? "MODE: STANDARD (DATA INTEGRITY)"
    : "MODE: TEMPORAL (VDF SEQUENCE)";

  const tIndex = escapeHtml(String(input.tIndex || "PENDING VDF SNAPSHOT"));
  const formattedTicks =
    typeof input.vdfTicks === "number"
      ? `${input.vdfTicks.toLocaleString()} Ticks`
      : escapeHtml(String(input.vdfTicks || "0 Ticks"));

  const isSettled = input.status === "settled" || Boolean(input.blockHeight);
  const blockHeightDisplay = input.blockHeight
    ? `#${Number(input.blockHeight).toLocaleString()}`
    : "PENDING NEXT BITCOIN BLOCK";
  const blockTimeDisplay = escapeHtml(
    input.blockTimeUtc || (isSettled ? "CONFIRMED ON BITCOIN MAINNET" : "PENDING BLOCK HEADER UTC")
  );
  const merkleProofDisplay =
    typeof input.merkleProofCount === "number" && input.merkleProofCount > 0
      ? `${input.merkleProofCount} SIBLING HASHES`
      : isSettled
      ? "INCLUDED IN MERKLE ROOT"
      : "PENDING";
  const txidDisplay = escapeHtml(String(input.txid || "PENDING NEXT BITCOIN BLOCK"));
  const finalityValueClass = isSettled ? "data-value green" : "data-value orange";

  return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=5.0">
    <title>Rel-Time — Cryptographic Provenance Certificate - ${fileName}</title>
    <style>
        * { box-sizing: border-box; }
        :root {
            --bg-body: #050507;
            --bg-gradient: radial-gradient(ellipse 75% 380px at 50% -120px, rgba(238, 49, 9, 0.08) 0%, transparent 70%);
            --bg-monument: #08080c;
            --border-monument: rgba(255, 255, 255, 0.08);
            --monument-shadow: 0 30px 70px rgba(0, 0, 0, 0.75);
            --bg-plate: rgba(255, 255, 255, 0.02);
            --border-plate: rgba(255, 255, 255, 0.07);
            --border-divider: rgba(255, 255, 255, 0.07);
            --plate-title: #f4f4f5;
            --text-label: #71717a;
            --text-value: #f4f4f5;
            --bg-value: rgba(255, 255, 255, 0.025);
            --border-value: rgba(255, 255, 255, 0.07);
            --accent-orange: #fb923c;
            --accent-green: #34d399;
            --accent-gold: #fcd34d;
            --anchored-box-bg: rgba(255, 255, 255, 0.04);
            --anchored-box-border: rgba(255, 255, 255, 0.14);
            --anchored-badge-bg: rgba(255, 255, 255, 0.06);
            --mode-pill-bg: rgba(255, 255, 255, 0.04);
            --mode-pill-border: rgba(255, 255, 255, 0.09);
            --mode-pill-color: #e4e4e7;
            --theme-btn-bg: rgba(255, 255, 255, 0.04);
            --theme-btn-border: rgba(255, 255, 255, 0.09);
            --theme-btn-color: #f4f4f5;
            --solar-shadow: drop-shadow(0 0 22px rgba(249, 115, 22, 0.32));
            --sunset-gradient: linear-gradient(90deg, #ee3109 0%, #fb923c 55%, #fbbf24 100%);
        }

        body.light-mode {
            --bg-body: #f4f4f6;
            --bg-gradient: radial-gradient(ellipse 75% 380px at 50% -120px, rgba(238, 49, 9, 0.04) 0%, transparent 70%);
            --bg-monument: #ffffff;
            --border-monument: rgba(0, 0, 0, 0.08);
            --monument-shadow: 0 20px 50px rgba(0, 0, 0, 0.05);
            --bg-plate: #fafafa;
            --border-plate: rgba(0, 0, 0, 0.07);
            --border-divider: rgba(0, 0, 0, 0.07);
            --plate-title: #09090b;
            --text-label: #71717a;
            --text-value: #09090b;
            --bg-value: #ffffff;
            --border-value: rgba(0, 0, 0, 0.08);
            --accent-orange: #ea580c;
            --accent-green: #059669;
            --accent-gold: #b45309;
            --anchored-box-bg: #f4f4f5;
            --anchored-box-border: rgba(0, 0, 0, 0.14);
            --anchored-badge-bg: rgba(0, 0, 0, 0.05);
            --mode-pill-bg: #f4f4f5;
            --mode-pill-border: rgba(0, 0, 0, 0.09);
            --mode-pill-color: #27272a;
            --theme-btn-bg: #f4f4f5;
            --theme-btn-border: rgba(0, 0, 0, 0.09);
            --theme-btn-color: #09090b;
            --solar-shadow: drop-shadow(0 0 16px rgba(234, 88, 12, 0.2));
            --sunset-gradient: linear-gradient(90deg, #ee3109 0%, #ea580c 55%, #d97706 100%);
        }

        body {
            background-color: var(--bg-body);
            background-image: var(--bg-gradient);
            background-repeat: no-repeat;
            color: var(--text-value);
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            margin: 0;
            padding: 2.25rem 1rem 3.5rem;
            display: flex;
            flex-direction: column;
            align-items: center;
            transition: background-color 0.25s ease, color 0.25s ease;
            min-height: 100vh;
            overflow-x: hidden;
            width: 100%;
            -webkit-font-smoothing: antialiased;
        }

        .monument {
            max-width: 980px;
            width: 100%;
            background: var(--bg-monument);
            border: 1px solid var(--border-monument);
            box-shadow: var(--monument-shadow);
            border-radius: 20px;
            padding: 2.5rem;
            position: relative;
            transition: all 0.25s ease;
        }

        .header-bar {
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            border-bottom: 1px solid var(--border-divider);
            padding-bottom: 1.5rem;
            margin-bottom: 1.75rem;
            gap: 1.5rem;
            flex-wrap: wrap;
        }

        .brand-group { display: flex; flex-direction: column; }
        .eyebrow-pill {
            display: inline-flex;
            align-items: center;
            gap: 0.45rem;
            padding: 0.28rem 0.65rem;
            border-radius: 6px;
            background: var(--mode-pill-bg);
            border: 1px solid var(--mode-pill-border);
            font-family: 'JetBrains Mono', 'Fira Code', monospace;
            font-size: 0.62rem;
            font-weight: 700;
            letter-spacing: 0.18em;
            text-transform: uppercase;
            color: var(--text-label);
            width: fit-content;
            margin-bottom: 0.65rem;
        }
        .eyebrow-dot {
            width: 6px;
            height: 6px;
            border-radius: 50%;
            background: var(--accent-green);
        }
        .brand-logo {
            font-size: 1.65rem;
            font-weight: 900;
            letter-spacing: -0.025em;
            line-height: 1.15;
            color: var(--text-value);
        }
        .title-sunset {
            background: var(--sunset-gradient);
            -webkit-background-clip: text;
            background-clip: text;
            color: transparent;
        }
        .brand-sub {
            margin: 0.35rem 0 0 0;
            color: var(--text-label);
            font-family: 'JetBrains Mono', 'Fira Code', monospace;
            font-size: 0.68rem;
            letter-spacing: 0.16em;
            text-transform: uppercase;
        }
        .header-actions {
            display: flex;
            align-items: center;
            gap: 0.5rem;
            flex-wrap: wrap;
        }
        .mode-pill {
            background: var(--mode-pill-bg);
            border: 1px solid var(--mode-pill-border);
            color: var(--mode-pill-color);
            padding: 0.42rem 0.85rem;
            font-family: 'JetBrains Mono', 'Fira Code', monospace;
            font-size: 0.66rem;
            letter-spacing: 0.12em;
            text-transform: uppercase;
            font-weight: 700;
            border-radius: 8px;
            white-space: nowrap;
        }
        .theme-btn {
            background: var(--theme-btn-bg);
            border: 1px solid var(--theme-btn-border);
            color: var(--theme-btn-color);
            padding: 0.42rem 0.85rem;
            font-size: 0.66rem;
            letter-spacing: 0.1em;
            text-transform: uppercase;
            font-weight: 700;
            cursor: pointer;
            border-radius: 8px;
            transition: all 0.2s ease;
            font-family: 'JetBrains Mono', 'Fira Code', monospace;
            display: inline-flex;
            align-items: center;
            gap: 0.35rem;
        }
        .theme-btn:hover {
            border-color: var(--anchored-box-border);
        }
        .btn-sunset {
            background: var(--anchored-badge-bg);
            border: 1px solid var(--anchored-box-border);
            color: var(--text-value);
            padding: 0.42rem 0.95rem;
            font-size: 0.66rem;
            letter-spacing: 0.1em;
            text-transform: uppercase;
            font-weight: 700;
            cursor: pointer;
            border-radius: 8px;
            transition: all 0.2s ease;
            font-family: 'JetBrains Mono', 'Fira Code', monospace;
        }
        .btn-sunset:hover { background: var(--anchored-box-bg); }
        .plate {
            background: var(--bg-plate);
            border: 1px solid var(--border-plate);
            padding: 1.5rem 1.65rem;
            margin-bottom: 1.25rem;
            border-radius: 14px;
            transition: all 0.25s ease;
        }
        .plate:last-child { margin-bottom: 0; }
        .plate-title {
            color: var(--plate-title);
            font-size: 0.76rem;
            font-weight: 800;
            letter-spacing: 0.14em;
            border-bottom: 1px solid var(--border-divider);
            padding-bottom: 0.7rem;
            margin-bottom: 1.15rem;
            text-transform: uppercase;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 0.5rem;
        }
        .plate-subtitle {
            font-family: 'JetBrains Mono', 'Fira Code', monospace;
            font-size: 0.64rem;
            font-weight: 700;
            color: var(--text-label);
            letter-spacing: 0.14em;
        }
        .data-row { margin-bottom: 1rem; }
        .data-row:last-child { margin-bottom: 0; }
        .data-label {
            color: var(--text-label);
            font-family: 'JetBrains Mono', 'Fira Code', monospace;
            font-size: 0.65rem;
            font-weight: 700;
            letter-spacing: 0.14em;
            text-transform: uppercase;
            margin-bottom: 0.4rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 0.4rem;
        }
        .data-value {
            color: var(--text-value);
            font-family: 'JetBrains Mono', 'Fira Code', monospace;
            font-size: 0.8rem;
            word-break: break-all;
            background: var(--bg-value);
            padding: 0.7rem 0.95rem;
            border: 1px solid var(--border-value);
            border-radius: 10px;
            line-height: 1.45;
        }
        .data-value.gold { color: var(--accent-gold); }
        .data-value.orange { color: var(--accent-orange); }
        .data-value.green { color: var(--accent-green); }
        .anchored-box {
            color: var(--text-value) !important;
            border: 1px solid var(--anchored-box-border) !important;
            border-left: 3px solid var(--accent-orange) !important;
            background: var(--anchored-box-bg) !important;
            font-weight: 700;
        }
        .anchored-badge {
            background: var(--anchored-badge-bg);
            color: var(--accent-orange);
            border: 1px solid var(--border-value);
            padding: 0.2rem 0.6rem;
            font-family: 'JetBrains Mono', 'Fira Code', monospace;
            font-size: 0.58rem;
            font-weight: 700;
            letter-spacing: 0.12em;
            border-radius: 6px;
        }
        .solar-vault {
            display: flex;
            flex-direction: column;
            align-items: center;
            text-align: center;
            margin-bottom: 1.25rem;
        }
        .stamp-box {
            width: 240px;
            height: 240px;
            margin: 0.5rem auto 1rem auto;
            filter: var(--solar-shadow);
            max-width: 100%;
        }
        .stamp-box svg { width: 100%; height: 100%; }
        .grid-3 {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 1rem;
            margin-bottom: 1rem;
        }
        .grid-3:last-child { margin-bottom: 0; }
        @media (max-width: 640px) {
            body { padding: 0.75rem 0.5rem; }
            .monument { padding: 1.35rem 1rem; border-radius: 24px; }
            .header-bar { flex-direction: column; align-items: flex-start; gap: 1rem; }
            .grid-3 { grid-template-columns: 1fr; gap: 0.75rem; }
            .stamp-box { width: 210px; height: 210px; }
        }
        @media print {
            body { background: #ffffff !important; color: #000000 !important; padding: 0 !important; }
            .theme-btn, .btn-sunset { display: none !important; }
            .monument { border: 1px solid #d6c7b2 !important; box-shadow: none !important; background: #ffffff !important; padding: 1.5rem !important; max-width: 100% !important; }
            .plate { background: #faf6f0 !important; border: 1px solid #d6c7b2 !important; box-shadow: none !important; }
            .data-value { background: #ffffff !important; border: 1px solid #d6c7b2 !important; color: #000000 !important; }
        }
    </style>
    <script src="https://cdn.jsdelivr.net/npm/qrcode-generator@1.4.4/qrcode.min.js"></script>
</head>
<body>
    <div class="monument">
        <div class="header-bar">
            <div class="brand-group">
                <div class="eyebrow-pill">
                    <span class="eyebrow-dot"></span>
                    <span>REL-TIME ZERO-KNOWLEDGE PROVENANCE PROTOCOL</span>
                </div>
                <div class="brand-logo">
                    REL-TIME <span class="title-sunset">Provenance Certificate.</span>
                </div>
                <p class="brand-sub">4-PLATE CRYPTOGRAPHIC CUSTODY &amp; BITCOIN TIMECHAIN RECEIPT</p>
            </div>
            <div class="header-actions">
                <div class="mode-pill">${modeLabel}</div>
                <button id="theme-toggle" class="theme-btn" onclick="toggleTheme()" aria-label="Toggle light or dark theme">☀ Solar Daylight</button>
                <button class="btn-sunset" onclick="window.print()" aria-label="Print or Save as PDF">Print / Save PDF</button>
            </div>
        </div>

        <div class="plate">
            <div class="plate-title">
                <span>Asset Identification</span>
                <span class="plate-subtitle">LOCAL ZERO-KNOWLEDGE SHA-256</span>
            </div>
            <div class="grid-3">
                <div class="data-row" style="margin:0;">
                    <div class="data-label">File Name</div>
                    <div class="data-value">${fileName}</div>
                </div>
                <div class="data-row" style="margin:0;">
                    <div class="data-label">File Size</div>
                    <div class="data-value">${fileSize}</div>
                </div>
                <div class="data-row" style="margin:0;">
                    <div class="data-label">MIME Type</div>
                    <div class="data-value">${mimeType}</div>
                </div>
            </div>
        </div>

        <div class="plate">
            <div class="plate-title">
                <span>Plate I — Cryptographic Payload &amp; Ownership</span>
                <span class="plate-subtitle" style="color:var(--accent-orange);">${
                  signerPubKey ? "HARDWARE PASSKEY ATTESTED" : "STANDARD SHA-256 INTEGRITY"
                }</span>
            </div>
            <div class="data-row">
                <div class="data-label">THE WHAT · ZERO-KNOWLEDGE FILE HASH (SHA-256)</div>
                <div class="data-value gold">${originalHash}</div>
            </div>
            <div class="data-row">
                <div class="data-label">THE WHO · SIGNATORY PUBLIC KEY</div>
                <div class="data-value gold">${
                  signerPubKey || "STANDARD DIGEST — RAW DATA INTEGRITY (NO PASSKEY BOUND)"
                }</div>
            </div>
            <div class="data-row">
                <div class="data-label">
                    <span>ATTESTED IDENTITY HASH &bull; GENERATES THE 64-RAY SUN-STAMP</span>
                    ${
                      isStandard
                        ? `<span class="anchored-badge">&#9733; ANCHORED TO BITCOIN MERKLE TREE</span>`
                        : `<span class="plate-subtitle">SOLAR STAMP SEED</span>`
                    }
                </div>
                <div class="data-value ${isStandard ? "anchored-box" : "gold"}">${attestedHash}</div>
            </div>
        </div>

        <div class="plate">
            <div class="plate-title">
                <span>Plate II — The Solar Seal &amp; Thermodynamic Clock</span>
                <span class="plate-subtitle">SEEDED BY ATTESTED IDENTITY HASH</span>
            </div>
            <div class="solar-vault">
                <div class="stamp-box" id="stamp-mount"></div>
            </div>
            <div class="data-row">
                <div class="data-label">
                    <span>THE WHEN · THERMODYNAMIC PROOF (T_INDEX)</span>
                    ${
                      !isStandard
                        ? `<span class="anchored-badge">&#9733; ANCHORED TO BITCOIN MERKLE TREE</span>`
                        : `<span class="plate-subtitle">STATIC BLOCK SEED</span>`
                    }
                </div>
                <div class="data-value orange ${!isStandard ? "anchored-box" : ""}">${tIndex}</div>
            </div>
            <div class="data-row">
                <div class="data-label">SOLAR VDF TICKS ELAPSED SINCE LAST BITCOIN BLOCK</div>
                <div class="data-value orange" style="font-weight:bold;">${
                  isStandard ? "0 (Bypassed — Standard Mode)" : formattedTicks
                }</div>
            </div>
        </div>

        <div class="plate">
            <div class="plate-title">
                <span>Plate III — Bitcoin Timechain Finality</span>
                <span class="plate-subtitle" style="color:${
                  isSettled ? "var(--accent-green)" : "var(--accent-orange)"
                };">${isSettled ? "MAINNET OP_RETURN SETTLEMENT" : "AWAITING BLOCK SETTLEMENT"}</span>
            </div>
            <div class="grid-3">
                <div class="data-row" style="margin:0;">
                    <div class="data-label">Bitcoin Block Height</div>
                    <div class="data-value ${isSettled ? "green" : "orange"}">${blockHeightDisplay}</div>
                </div>
                <div class="data-row" style="margin:0;">
                    <div class="data-label">Block Timestamp (UTC)</div>
                    <div class="data-value ${isSettled ? "green" : "orange"}">${blockTimeDisplay}</div>
                </div>
                <div class="data-row" style="margin:0;">
                    <div class="data-label">Merkle Proof Path</div>
                    <div class="data-value ${isSettled ? "green" : "orange"}">${merkleProofDisplay}</div>
                </div>
            </div>
            <div class="data-row">
                <div class="data-label">BITCOIN OP_RETURN TRANSACTION ID (TXID)</div>
                <div class="${finalityValueClass}">${txidDisplay}</div>
            </div>
        </div>
    </div>

    <script>
        function toggleTheme() {
            const body = document.body;
            const btn = document.getElementById('theme-toggle');
            const isLight = body.classList.toggle('light-mode');
            if (btn) btn.innerHTML = isLight ? '☾ Obsidian Mode' : '☀ Solar Daylight';
            try { localStorage.setItem('reltime_cert_theme', isLight ? 'light' : 'dark'); } catch(e) {}
        }
        try {
            if (localStorage.getItem('reltime_cert_theme') === 'light') {
                document.body.classList.add('light-mode');
                const btn = document.getElementById('theme-toggle');
                if (btn) btn.innerHTML = '☾ Obsidian Mode';
            }
        } catch(e) {}

        function generateBWStamp() {
            const attestedHash = ${JSON.stringify(attestedHash)};
            const verifyUrl = 'https://rel-time.com/verify?t=' + attestedHash;
            const qr = qrcode(0, 'L');
            qr.addData(verifyUrl);
            qr.make();

            const moduleCount = qr.getModuleCount();
            const quietZone = 3;
            const gridSize = 55;
            const offset = Math.floor((gridSize - moduleCount) / 2);
            const center = gridSize / 2;
            const cellSize = 3.85;
            const maxRadiusPx = 104.0;

            let svgContent = '<svg viewBox="22 22 356 356" width="240" height="240" xmlns="http://www.w3.org/2000/svg">';
            svgContent += '<a href="' + verifyUrl + '" target="_blank" rel="noopener noreferrer" style="cursor:pointer;">';
            svgContent += '<circle cx="200" cy="200" r="109" fill="#ffffff" stroke="#000000" stroke-width="2" stroke-opacity="1"/>';

            let qrDots = '';
            let noiseDots = '';

            for (let r = 0; r < gridSize; r++) {
                for (let c = 0; c < gridSize; c++) {
                    const dx = (c - center + 0.5) * cellSize;
                    const dy = (r - center + 0.5) * cellSize;
                    const distPx = Math.sqrt(dx * dx + dy * dy);
                    const qrR = r - offset;
                    const qrC = c - offset;
                    const x = 200 + (c - center) * cellSize;
                    const y = 200 + (r - center) * cellSize;

                    if (qrR >= 0 && qrR < moduleCount && qrC >= 0 && qrC < moduleCount) {
                        if (qr.isDark(qrR, qrC)) {
                            qrDots += '<rect x="' + x.toFixed(2) + '" y="' + y.toFixed(2) + '" width="' + (cellSize + 0.22).toFixed(2) + '" height="' + (cellSize + 0.22).toFixed(2) + '" />';
                        }
                    } else if (qrR >= -quietZone && qrR < moduleCount + quietZone && qrC >= -quietZone && qrC < moduleCount + quietZone) {
                    } else if (distPx <= maxRadiusPx) {
                        const seed = Math.sin(r * 12.9898 + c * 78.233) * 43758.5453;
                        if ((seed - Math.floor(seed)) > 0.5) {
                            noiseDots += '<rect x="' + x.toFixed(2) + '" y="' + y.toFixed(2) + '" width="' + (cellSize + 0.2).toFixed(2) + '" height="' + (cellSize + 0.2).toFixed(2) + '" />';
                        }
                    }
                }
            }

            svgContent += '<g fill="#000000" transform="rotate(14 200 200)">' + qrDots + '</g>';
            svgContent += '<g fill="#000000" transform="rotate(14 200 200)">' + noiseDots + '</g>';

            const hash = attestedHash;
            let radials = '<g>';
            for (let i = 0; i < 64; i++) {
                const val = parseInt(hash[i] || '0', 16) || 0;
                const r_length = 15 + (val / 15) * 45;
                const r_inner = 115;
                const a = (i * 360 / 64 - 90) * Math.PI / 180;
                const x1 = 200 + r_inner * Math.cos(a);
                const y1 = 200 + r_inner * Math.sin(a);
                const x2 = 200 + (r_inner + r_length) * Math.cos(a);
                const y2 = 200 + (r_inner + r_length) * Math.sin(a);
                const dynamicRayColor = (val % 2 === 1) ? '#facc15' : '#ea580c';
                radials += '<line x1="' + x1.toFixed(2) + '" y1="' + y1.toFixed(2) + '" x2="' + x2.toFixed(2) + '" y2="' + y2.toFixed(2) + '" stroke="' + dynamicRayColor + '" stroke-width="2.5" stroke-linecap="round" />';
            }
            radials += '</g></a></svg>';
            svgContent += radials;

            const mount = document.getElementById('stamp-mount');
            if (mount) mount.innerHTML = svgContent;
        }
        generateBWStamp();
    </script>
</body>
</html>`;
}

const TOOLS = [
  {
    name: "reltime_anchor_file",
    description:
      "Zero-knowledge single-file baseline seal + 1-Click Stamped Copy + 4-Plate Provenance Certificate: Computes the SHA-256 hash of a local file ENTIRELY ON THE LOCAL MACHINE (0 bytes uploaded), supports Hardware Passkey attribution (`biometric: true`) or Standard SHA-256 digest sealing, anchors the 64-char hash to the Bitcoin Timechain & VDF via Rel-Time, saves the 64-ray Sun-Stamp SVG, JSON Doomsday Proof, 4-Plate Sovereign Cryptographic Provenance Certificate (`reltime-certificate-<name>.html`), and automatically creates a Stamped Copy (`reltime-stamped-<name>.pdf` or `.png`) for PDFs and Images.",
    inputSchema: {
      type: "object",
      properties: {
        file_path: {
          type: "string",
          description: "Absolute path to the local file to hash and anchor.",
        },
        biometric: {
          type: "boolean",
          description:
            "If true, performs a Passkey-Attested Anchor using your linked hardware Passkey (TouchID / FaceID / YubiKey) so the anchored hash (`SHA256(File_Hash + Passkey_PubKey)`) and Sun-Stamp mathematically prove your authorship. If no Passkey is linked yet, automatically opens the browser TouchID/FaceID prompt.",
        },
        anchor_mode: {
          type: "string",
          enum: ["standard", "temporal"],
          description:
            "Use 'standard' (default) to anchor the file/passkey SHA-256 hash into the Bitcoin Merkle tree for standalone file verification, or 'temporal' to anchor the VDF Thermodynamic Proof (T_index) for sub-second sequential ordering.",
        },
        save_sun_stamp_svg: {
          type: "boolean",
          description: "If true (default), saves `reltime-stamp-<filename>.svg` in the same folder as the file.",
        },
        save_stamped_copy: {
          type: "boolean",
          description:
            "If true (default), automatically generates `reltime-stamped-<name>.pdf` or `.png` with the crisp 64-ray Sun-Stamp in the bottom-right corner when the file is a PDF or Image.",
        },
        save_certificate_html: {
          type: "boolean",
          description:
            "If true (default), saves the 4-Plate Sovereign Cryptographic Provenance Certificate (`reltime-certificate-<filename>.html`) in the same folder as the file.",
        },
        open_certificate_in_browser: {
          type: "boolean",
          description:
            "If true, opens the generated 4-Plate Sovereign Cryptographic Provenance Certificate HTML in the system browser.",
        },
        api_key: {
          type: "string",
          description: "Optional override for RELTIME_API_KEY (Agent Sentinel or Sovereign Command bearer key).",
        },
      },
      required: ["file_path"],
    },
  },
  {
    name: "reltime_anchor_folder",
    description:
      "Bulk zero-knowledge folder baseline sealing (10 to 5,000+ files in a single call): Hashes all files in a local folder 100% locally (0 file bytes uploaded), supports Hardware Passkey attribution (`biometric: true`) or Standard SHA-256 digest sealing, skips any files that are already anchored (safe to resume), and keeps the user's folder clean by storing per-file Doomsday Proofs inside a single `_reltime_proofs/` subfolder plus a master `reltime-batch-manifest.json`.",
    inputSchema: {
      type: "object",
      properties: {
        folder_path: {
          type: "string",
          description: "Absolute path to the local directory to hash and anchor.",
        },
        recursive: {
          type: "boolean",
          description: "If true, recursively anchors files in subdirectories. Defaults to false (top-level files only).",
        },
        biometric: {
          type: "boolean",
          description:
            "If true, performs Biometric Anchors using your linked hardware Passkey (`~/.reltime/passkey.json`) across the entire folder without repeated TouchID prompts.",
        },
        anchor_mode: {
          type: "string",
          enum: ["standard", "temporal"],
          description: "Use 'standard' (default) or 'temporal' (VDF T_index sequential ordering for Sovereign Command & Autonomous Agents).",
        },
        artifact_mode: {
          type: "string",
          enum: ["proofs_subfolder", "manifest_only", "full"],
          description:
            "Controls local output files so bulk runs never clutter the folder: 'proofs_subfolder' (default) writes JSON proofs into `<folder>/_reltime_proofs/` + `reltime-batch-manifest.json`; 'manifest_only' writes only `reltime-batch-manifest.json`; 'full' also writes SVG Sun-Stamps and HTML certificates.",
        },
        concurrency: {
          type: "number",
          description: "Number of concurrent anchor requests (default: 5, max: 10).",
        },
        api_key: {
          type: "string",
          description: "Optional override for RELTIME_API_KEY.",
        },
      },
      required: ["folder_path"],
    },
  },
  {
    name: "reltime_link_passkey",
    description:
      "Links the user's hardware Passkey (TouchID, FaceID, or YubiKey) to `@rel-time/mcp-server` for Biometric Anchors. Opens `https://rel-time.com/mcp-passkey` in the system browser, waits for the user's biometric touch, and saves `{ public_key_hex, passkey_signature }` to `~/.reltime/passkey.json`.",
    inputSchema: {
      type: "object",
      properties: {
        public_key_hex: {
          type: "string",
          description: "Optional: Directly provide the COSE public_key_hex from https://rel-time.com/mcp-passkey without opening a browser window.",
        },
        passkey_signature: {
          type: "string",
          description: "Optional: Directly provide the passkey_signature session token from https://rel-time.com/mcp-passkey.",
        },
      },
    },
  },
  {
    name: "reltime_stamp_file",
    description:
      "Overlays the authentic 64-ray Rel-Time Sun-Stamp (Option A: pure crisp Sun-Stamp, zero glare, no pill) onto the bottom-right corner of a local PDF or Image (.png, .jpg, .jpeg, .webp, .gif) 100% locally. Returns 'Feature unavailable for this file type' for other file formats.",
    inputSchema: {
      type: "object",
      properties: {
        file_path: {
          type: "string",
          description: "Absolute path to the local PDF or Image file.",
        },
        hash: {
          type: "string",
          description:
            "Optional 64-char hex hash to generate the Sun-Stamp from. If omitted, computes the SHA-256 hash of `file_path` locally.",
        },
        output_path: {
          type: "string",
          description: "Optional custom output file path for the stamped copy.",
        },
      },
      required: ["file_path"],
    },
  },
  {
    name: "reltime_anchor_hash",
    description:
      "Anchors a 64-character hexadecimal SHA-256 hash directly into the Rel-Time VDF & Bitcoin Merkle Tree. Consumes 1 Hash Credit from the configured Rel-Time API key.",
    inputSchema: {
      type: "object",
      properties: {
        client_hash: {
          type: "string",
          description: "64-character hex SHA-256 hash of the payload/artifact.",
        },
        anchor_mode: {
          type: "string",
          enum: ["standard", "temporal"],
          description: "'standard' (Data Integrity) or 'temporal' (VDF Sequence Ordering).",
        },
        api_key: {
          type: "string",
          description: "Optional override for RELTIME_API_KEY.",
        },
      },
      required: ["client_hash"],
    },
  },
  {
    name: "reltime_get_sun_stamp",
    description:
      "Generates and downloads the official 64-ray Rel-Time Sun-Stamp SVG (`GET /v1/stamp/{hash}`) for any 64-char SHA-256 hash or T_index. Requires NO API key and works across all tiers.",
    inputSchema: {
      type: "object",
      properties: {
        hash: {
          type: "string",
          description: "64-character hex SHA-256 hash (client_hash or t_index).",
        },
        output_svg_path: {
          type: "string",
          description: "Optional local file path where the `.svg` Sun-Stamp should be saved.",
        },
      },
      required: ["hash"],
    },
  },
  {
    name: "reltime_check_proof",
    description:
      "Queries `GET /v1/proof/{hash}` to check the Bitcoin settlement status (Block Height, Block UTC Time, Bitcoin TXID, Merkle Root, and Merkle Inclusion Path) of an anchored hash. Optionally saves or updates the finalized `.json` Doomsday Proof receipt AND/OR generates the 4-Plate Sovereign Cryptographic Provenance Certificate HTML on demand.",
    inputSchema: {
      type: "object",
      properties: {
        hash: {
          type: "string",
          description: "The 64-character client_hash or t_index to verify.",
        },
        file_path: {
          type: "string",
          description:
            "Optional local file path corresponding to the anchored hash (used to verify local custody/Passkey ownership and populate exact file name, size, and MIME type on the Provenance Certificate).",
        },
        output_json_path: {
          type: "string",
          description: "Optional local file path to save the settled JSON Doomsday Proof receipt.",
        },
        save_certificate_html: {
          type: "boolean",
          description:
            "If true, generates and saves the 4-Plate Sovereign Cryptographic Provenance Certificate (`reltime-certificate-<name>.html`) on demand.",
        },
        output_certificate_html_path: {
          type: "string",
          description: "Optional custom file path to save the 4-Plate Provenance Certificate HTML.",
        },
        open_certificate_in_browser: {
          type: "boolean",
          description:
            "If true, generates the 4-Plate Sovereign Cryptographic Provenance Certificate HTML and opens it in the system browser.",
        },
      },
      required: ["hash"],
    },
  },
  {
    name: "reltime_account_status",
    description:
      "Checks the remaining Hash Credits, active Watch slots, and lifetime usage of the configured Rel-Time API key (`GET /api/v1/account`). If no API key is configured yet, returns Agent Sentinel (`sentinel` $39/mo · 10 Watches + 250 Hashes), Sovereign Command (`enterprise` $399/mo · 64 Watches + 5,000 Priority Hashes), and Zero-Rotation Top-Up options (`lightning`, `usdc`, or `stripe`) so you can ask the user in chat.",
    inputSchema: {
      type: "object",
      properties: {
        api_key: {
          type: "string",
          description:
            "Optional: pass a `rel_key_...` API key to check its balance AND automatically save it to ~/.reltime/api_key.json for all future calls.",
        },
      },
    },
  },
  {
    name: "reltime_provision_agent_key",
    description:
      "Self-onboarding & capacity top-ups for Agent Sentinel (`pack: 'sentinel'`, $39/mo · 10 Armed Watches + 250 Hashes/mo via Stripe), the Agent Sentinel +11 Watch Top-Up (`pack: 'watch_11'`, $39/mo · expands a Sentinel key from 10 → 21 Watches max via Stripe), Sovereign Command (`pack: 'enterprise'`, $399/mo · 64 Armed Watches + 5,000 Priority Hashes/mo via Stripe), & One-Time Zero-Rotation Hash Top-Ups (`pack: 'credits_250'` $25 / +250 Hashes, `pack: 'standard'` $50 / +500 Hashes via Bitcoin Lightning, USDC, OR Stripe Card Checkout) (`POST /v1/agent/invoice` & `POST /v1/agent/claim`). IMPORTANT:\n1. Before calling `create_invoice`, ask the user which tier/pack they want:\n   - **Agent Sentinel (`pack: 'sentinel'`, $39/mo · 10 Armed Watches + 250 Hashes — `payment_method: 'stripe'`):** 24/7 AI Agent Memory & Config Monitoring · 1 Workstation (expandable once via `pack: 'watch_11'` +11 Watches for $39/mo up to a 21-Watch cap) · Hourly Bitcoin Batch Bus · Full MCP & Desktop Sentinel.\n   - **Sovereign Command (`pack: 'enterprise'`, $399/mo · 64 Armed Watches + 5,000 Priority Hashes — `payment_method: 'stripe'`):** Priority 10-Minute Bitcoin Settlement · Multi-Host Cloud & Server Fleet · External SIEM & Dead Man's Switch Webhooks.\n   - **Zero-Rotation Capacity Top-Up (`pack: 'credits_250'` $25 / +250 Hashes or `pack: 'standard'` $50 / +500 Hashes — `lightning`, `usdc`, or `stripe`):** One-time Hash Credit reload directly onto an existing API key with zero key rotation.\n2. When `create_invoice` returns:\n   - For **Lightning**: ALWAYS present BOTH the scannable QR code image (by calling Read on `qr_code_png_path`) AND the full, un-truncated `ln_invoice` (`bolt11`) string in a copyable code block on the VERY FIRST try!\n   - For **Stripe**: The Stripe Checkout page opens automatically in the user's browser; also present the clickable `checkout_url` link and QR code (`qr_code_png_path`). Once paid, call `claim_invoice` with `invoice_id` (`cs_...`) to activate and save the key.",
    inputSchema: {
      type: "object",
      properties: {
        action: {
          type: "string",
          enum: ["create_invoice", "claim_invoice"],
          description:
            "'create_invoice' generates a Lightning BOLT11 invoice, USDC PaymentIntent, or Stripe Checkout Session; 'claim_invoice' exchanges a paid Lightning invoice_id or Stripe session_id ('cs_...') for a new API key or reloads/upgrades an existing API key.",
        },
        pack: {
          type: "string",
          enum: ["sentinel", "watch_11", "enterprise", "credits_250", "standard", "credits_2500", "credits_5000", "watch_50", "watch_100"],
          description:
            "REQUIRED for 'create_invoice'. Pass 'sentinel' for Agent Sentinel ($39/mo · 10 Watches + 250 Hashes), 'watch_11' (+11 Sentinel Watches for $39/mo · 1 max per key up to 21 cap), 'enterprise' for Sovereign Command ($399/mo · 64 Watches + 5,000 Priority Hashes), 'credits_250' ($25 / +250 Hashes), or 'standard' ($50 / +500 Hashes).",
        },
        payment_method: {
          type: "string",
          enum: ["lightning", "usdc", "stripe"],
          description:
            "REQUIRED for 'create_invoice' after asking the user. Payment method: 'lightning' (Bitcoin Lightning BOLT11 invoice + QR code), 'usdc' (USDC Machine Payment), or 'stripe' (Stripe Card Checkout URL + browser launch). Never guess — if omitted on 'create_invoice', returns the tier/payment prompt so you can ask the user.",
        },
        invoice_id: {
          type: "string",
          description:
            "Required when action is 'claim_invoice'. Pass either the Strike Lightning `invoice_id` UUID or the Stripe Checkout `session_id` (`cs_...`).",
        },
        api_key: {
          type: "string",
          description:
            "Optional: pass an existing `rel_key_...` key (or omit to use RELTIME_API_KEY if reload_existing is true) to reload or upgrade that key without rotating it.",
        },
        reload_existing: {
          type: "boolean",
          description:
            "If true, reloads Hash Credits or upgrades tier directly on the currently configured RELTIME_API_KEY (or passed `api_key`) instead of generating a new key.",
        },
      },
      required: ["action"],
    },
  },
  {
    name: "reltime_audit_trail",
    description:
      "0-Credit Forensic Directory & Timechain Ledger Audit (`GET /api/v1/account` + `GET /api/v1/account/history` + local SHA-256 cross-reference) — included on both Agent Sentinel and Sovereign Command. Fetches the account's chronological anchor ledger, aggregates Bitcoin block settlements, VDF `T_index` ticks, and Hardware Passkey (`signer_public_key`) signatures, verifies any local file or entire folder bit-for-bit against the ledger (`verify_local_path`), and opens a standalone Dark/Light HTML Forensic Audit Report (`reltime-audit-report-*.html`) in the user's browser.",
    inputSchema: {
      type: "object",
      properties: {
        verify_local_path: {
          type: "string",
          description:
            "Optional local file path or folder/directory path to audit bit-for-bit (Zero-Knowledge local SHA-256 + Passkey attestation check + Stamped Copy check) against the Rel-Time Bitcoin ledger.",
        },
        limit: {
          type: "number",
          description: "Maximum number of audit ledger entries to retrieve (default 100, max 500).",
        },
        status_filter: {
          type: "string",
          enum: ["all", "settled", "pending"],
          description: "Filter ledger entries by settlement status: 'all' (default), 'settled', or 'pending'.",
        },
        mode_filter: {
          type: "string",
          enum: ["all", "standard", "temporal", "biometric"],
          description:
            "Filter ledger entries by mode: 'all' (default), 'standard', 'temporal' (VDF T_index), or 'biometric' (Hardware Passkey attested).",
        },
        signer_filter: {
          type: "string",
          description:
            "Optional full or partial Hardware Passkey `public_key_hex` to filter anchors signed by a specific employee or corporate YubiKey.",
        },
        save_html_report: {
          type: "boolean",
          description:
            "If true (default), saves an interactive dark/light HTML Forensic Audit Report (`reltime-audit-report-<date>.html`).",
        },
        open_in_browser: {
          type: "boolean",
          description:
            "If true (default), automatically opens the generated HTML Forensic Audit Report in the user's browser.",
        },
        export_csv: {
          type: "boolean",
          description: "If true, also exports the audit ledger to a `.csv` spreadsheet file.",
        },
        output_dir: {
          type: "string",
          description:
            "Optional directory where the generated `.html` / `.csv` audit reports should be saved (defaults to `~/.reltime/audits`).",
        },
        api_key: {
          type: "string",
          description: "Optional override for RELTIME_API_KEY.",
        },
      },
    },
  },
  {
    name: "reltime_watch",
    description:
      "24/7 AI Agent Memory & Configuration Monitor (ZK-MIM) & Sovereign Dual-Pulse (`<2ms` Kernel Breach Tripwire + `60s` Heartbeat) — included on **Agent Sentinel ($39/mo · 10–21 Armed Watches)** and **Sovereign Command ($399/mo · 64+ Armed Watches)**.\n- `action: 'discover'`: `<80ms` local scan detecting Claude Code & Desktop, Gemini CLI & Antigravity, OpenAI Codex, Cursor, Qwen Code, Kimi Code, OpenClaw, Grok Build, Windsurf, and Cline / Roo / Aider constitutions (`CLAUDE.md`, `SOUL.md`, `AGENTS.md`, `settings.json`, `mcp_config.json`, `.cursor/rules`, `.mcp.json`) and memory streams (`MEMORY.md`, `GEMINI.md`, `brain/`, `memory/`) with recommended `watcher` (strict static lock) vs `chronicler` (Close-of-Day living memory) modes.\n- `action: 'arm'` / `action: 'arm_batch'`: Establishes Baseline Seal (1 unified State-Spine credit per directory in `<150ms`), spawns persistent 24/7 background Watch daemon (`<2ms` detection), and streams zero-knowledge 60s heartbeats to `/dashboard`. `mode: 'watcher'` (alias `vault_lock`) locks static constitutions/configs; `mode: 'chronicler'` (alias `auto_seal`) uses **Close-of-Day Auto-Seal** + 14-day `~/.reltime/snapshots/` rollback backups.\n- `action: 'status'`: Lists all armed Watches, live Dual-Pulse status, snooze timers, pending daily seals, and breach incidents.\n- `action: 'snooze'` / `action: 'resume'`: Pauses alert popups while actively editing (`snooze_duration`: `'15m'`, `'1h'`, `'4h'`, or `'end_of_day'`) after Hardware Touch ID / Secure Enclave approval, or resumes & re-seals immediately.\n- `action: 'seal_now'`: Immediately checkpoints any pending daily memory edits or in-flight session logs to Bitcoin L1 on demand.\n- `action: 'restore_snapshot'`: Lists or restores a verified local rollback copy (`~/.reltime/snapshots/<watch_id>/`) of `MEMORY.md` / `GEMINI.md`.\n- `action: 'resolve'`: Acknowledges an authorized edit after Hardware Touch ID / Secure Enclave verification, re-seals modified files, and clears the tamper alert.\n- `action: 'disarm'`: Stops the 24/7 background Watch daemon after Hardware Touch ID / Secure Enclave verification.",
    inputSchema: {
      type: "object",
      properties: {
        action: {
          type: "string",
          enum: ["discover", "arm", "arm_batch", "status", "snooze", "resume", "seal_now", "restore_snapshot", "resolve", "disarm"],
          description:
            "Watch command: 'discover' (scan local agents), 'arm', 'arm_batch', 'status', 'snooze' (biometric-gated edit pause), 'resume', 'seal_now', 'restore_snapshot', 'resolve', or 'disarm'.",
        },
        snooze_duration: {
          type: "string",
          enum: ["15m", "1h", "4h", "end_of_day"],
          description:
            "Used when action is 'snooze': duration to pause alerts ('15m', '1h', '4h', or 'end_of_day' until 11:59 PM local time; defaults to '1h'). Auto-reseals to Bitcoin when snooze finishes.",
        },
        target_path: {
          type: "string",
          description:
            "Local directory or file path to guard 24/7 (required for 'arm'; optional for 'snooze'/'resume'/'resolve'/'disarm'/'seal_now'/'restore_snapshot').",
        },
        targets: {
          type: "array",
          description:
            "Used when action is 'arm_batch': array of `{ target_path: string, mode?: 'watcher' | 'chronicler' }` objects to arm in one call (legacy 'vault_lock' / 'auto_seal' aliases also accepted).",
          items: {
            type: "object",
            properties: {
              target_path: { type: "string" },
              mode: { type: "string", enum: ["watcher", "chronicler", "vault_lock", "auto_seal"] },
            },
            required: ["target_path"],
          },
        },
        extra_roots: {
          type: "array",
          items: { type: "string" },
          description: "Optional extra project/workspace folder paths to include when action is 'discover'.",
        },
        snapshot_file: {
          type: "string",
          description:
            "Optional snapshot filename from `restore_snapshot` listing; when provided with `confirm_restore: true`, restores that verified backup over the memory file and re-seals.",
        },
        confirm_restore: {
          type: "boolean",
          description: "Set true to write the selected `snapshot_file` back to its guarded file path.",
        },
        watch_id: {
          type: "string",
          description: "Optional Watch ID (or 'all' when disarming/resolving/seal_now).",
        },
        mode: {
          type: "string",
          enum: ["watcher", "chronicler", "vault_lock", "auto_seal"],
          description:
            "'watcher' (strict <2ms static lock for CLAUDE.md, SOUL.md, AGENTS.md, .env, .mcp.json; alias 'vault_lock') or 'chronicler' (Close-of-Day living memory guard for MEMORY.md & daily logs with 14 rollback snapshots; alias 'auto_seal').",
        },
        cadence: {
          type: "string",
          enum: ["close_of_day", "instant"],
          description:
            "For 'chronicler' (alias 'auto_seal'): 'close_of_day' (default — seals finished daily/session logs and evolving MEMORY.md checkpoints at day rollover with 0 mid-day false alerts) or 'instant' (immediately anchors and locks every new dropbox file the second it appears).",
        },
        biometric: {
          type: "boolean",
          description:
            "If true (default when a Passkey is linked), binds baseline and auto-sealed anchors to your Hardware Passkey (`~/.reltime/passkey.json`).",
        },
        api_key: {
          type: "string",
          description: "Optional override for RELTIME_API_KEY.",
        },
      },
      required: ["action"],
    },
  },
];

async function executeTool(name, args = {}, internalCtx = {}) {
  const isTrustedServerBiometric = Boolean(internalCtx && internalCtx.trustedBiometric === true);
  if (args.api_key && isValidApiKeyCandidate(args.api_key)) {
    CURRENT_API_KEY = args.api_key.trim();
    saveApiKeyConfig(CURRENT_API_KEY, "custom");
  }
  const key = (isValidApiKeyCandidate(args.api_key) ? args.api_key.trim() : loadSavedApiKey()) || "";

  if (name === "reltime_link_passkey") {
    if (args.public_key_hex && args.passkey_signature) {
      const saved = savePasskeyConfig(args.public_key_hex, args.passkey_signature);
      return {
        status: "linked",
        mode: "direct",
        config_path: PASSKEY_CONFIG_PATH,
        public_key_hex: saved.public_key_hex,
        linked_at: saved.linked_at,
        message: "Hardware Passkey linked! You can now call reltime_anchor_file with biometric: true.",
      };
    }

    const saved = await launchBrowserPasskeyBridge();
    return {
      status: "linked",
      mode: "browser_webauthn_bridge",
      config_path: PASSKEY_CONFIG_PATH,
      public_key_hex: saved.public_key_hex,
      linked_at: saved.linked_at,
      message: "Hardware Passkey verified via TouchID/FaceID and saved to ~/.reltime/passkey.json! You can now call reltime_anchor_file with biometric: true.",
    };
  }

  if (name === "reltime_anchor_file") {
    if (!key) {
      return buildPackSelectionPrompt(
        "Before anchoring files, a Rel-Time API key is required. Ask the user which pack they want to provision first:"
      );
    }
    const filePath = resolveLocalFilePath(args.file_path);
    if (!fs.existsSync(filePath)) {
      throw new Error(`File not found at path: ${filePath}`);
    }

    // 1. Compute SHA-256 locally (Zero-Knowledge: raw file never leaves the device)
    const fileBuffer = fs.readFileSync(filePath);
    const originalFileHash = crypto.createHash("sha256").update(fileBuffer).digest("hex");
    const anchorMode = args.anchor_mode || "temporal";

    let clientHash = originalFileHash;
    let passkeyCreds = null;

    if (args.biometric) {
      passkeyCreds = loadSavedPasskey();
      if (!passkeyCreds) {
        // Automatically launch the browser TouchID / FaceID bridge if not linked yet
        passkeyCreds = await launchBrowserPasskeyBridge();
      }
      clientHash = crypto
        .createHash("sha256")
        .update(`${originalFileHash}${passkeyCreds.public_key_hex}`, "utf8")
        .digest("hex");
    }

    const spineStep = advanceLocalStateSpine("local_node", clientHash);

    const requestBody = {
      client_hash: clientHash,
      anchor_mode: anchorMode,
      state_spine_hash: spineStep.state_spine_hash,
      state_sequence: spineStep.state_sequence,
    };

    if (args.biometric && passkeyCreds) {
      requestBody.original_file_hash = originalFileHash;
      requestBody.passkey_signature = passkeyCreds.passkey_signature;
    }

    // 2. Anchor the hash via POST /v1/anchor
    const res = await fetch(`${API_BASE}/anchor`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${key}`,
      },
      body: JSON.stringify(requestBody),
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(`Rel-Time API error (${res.status}): ${JSON.stringify(data)}`);
    }

    const tIndex = data.t_index || data.thermodynamic_proof;
    const lookupHash = anchorMode === "temporal" ? tIndex : clientHash;
    const verifyUrl = `https://rel-time.com/verify?t=${lookupHash}`;
    const stampEndpointUrl = `${API_BASE}/stamp/${lookupHash}`;

    let svgContent = data.visual_fingerprint || "";
    const needsSvg = args.save_sun_stamp_svg !== false || args.save_stamped_copy !== false;
    if (!svgContent && needsSvg) {
      try {
        const stampRes = await fetch(stampEndpointUrl);
        if (stampRes.ok) {
          svgContent = await stampRes.text();
        }
      } catch (e) {
        // Ignore SVG fetch error if offline/rate-limited
      }
    }

    let savedSvgPath = null;
    if (args.save_sun_stamp_svg !== false && svgContent) {
      try {
        savedSvgPath = path.join(
          path.dirname(filePath),
          safeArtifactFilename("reltime-stamp-", path.basename(filePath), ".svg", clientHash)
        );
        fs.writeFileSync(savedSvgPath, svgContent, "utf8");
      } catch (e) {
        savedSvgPath = null;
      }
    }

    // Save initial Doomsday Proof JSON alongside the file
    const savedProofJsonPath = path.join(
      path.dirname(filePath),
      safeArtifactFilename("reltime-doomsday-proof-", path.basename(filePath), ".json", clientHash)
    );
    fs.writeFileSync(
      savedProofJsonPath,
      JSON.stringify(
        {
          protocol: "Rel-Time Sovereign Provenance Protocol",
          file_name: path.basename(filePath),
          identity_mode: args.biometric ? "BIOMETRIC_PASSKEY" : "SOVEREIGN_INTEGRITY",
          original_file_sha256_hash: originalFileHash,
          anchored_client_hash: clientHash,
          signer_public_key: passkeyCreds ? passkeyCreds.public_key_hex : null,
          t_index: tIndex,
          vdf_ticks: data.vdf_ticks || data.solar_ticks,
          state_spine_hash: data.state_spine_hash || spineStep.state_spine_hash,
          prev_state_spine_hash: spineStep.prev_state_spine_hash,
          state_sequence: data.state_sequence || spineStep.state_sequence,
          anchor_mode: data.anchor_mode || anchorMode,
          status: data.status || "pending_finality",
          verify_url: verifyUrl,
          sun_stamp_svg_url: stampEndpointUrl,
          settlement: data.settlement || null,
        },
        null,
        2
      ),
      "utf8"
    );

    // 3. Automatically generate Stamped Copy (.PDF or .PNG) for PDFs and Images
    let stampedCopyResult = null;
    if (args.save_stamped_copy !== false && svgContent) {
      try {
        stampedCopyResult = await stampLocalFileOptionA(filePath, svgContent, null, clientHash);
      } catch (e) {
        stampedCopyResult = { status: "skipped", error: e.message };
      }
    }

    // 4. Generate 4-Plate Sovereign Cryptographic Provenance Certificate HTML
    let savedCertificateHtmlPath = null;
    if (args.save_certificate_html !== false) {
      try {
        const certHtml = generateProvenanceCertificateHtml({
          fileName: path.basename(filePath),
          fileSize: formatBytes(fileBuffer.length),
          mimeType: inferMimeTypeFromFileName(path.basename(filePath)),
          originalFileHash,
          attestedHash: clientHash,
          signerPublicKey: passkeyCreds ? passkeyCreds.public_key_hex : null,
          anchorMode: data.anchor_mode || anchorMode,
          tIndex,
          vdfTicks: data.vdf_ticks || data.solar_ticks || 0,
          status: data.status || "pending_finality",
          blockHeight: data.settlement?.bitcoin_block_height || null,
          blockTimeUtc: data.settlement?.bitcoin_block_time
            ? new Date(data.settlement.bitcoin_block_time * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC"
            : null,
          merkleProofCount: Array.isArray(data.settlement?.merkle_proof_path)
            ? data.settlement.merkle_proof_path.length
            : null,
          txid: data.settlement?.bitcoin_txid || null,
        });
        savedCertificateHtmlPath = path.join(
          path.dirname(filePath),
          safeArtifactFilename("reltime-certificate-", path.basename(filePath), ".html", clientHash)
        );
        fs.writeFileSync(savedCertificateHtmlPath, certHtml, "utf8");
        if (args.open_certificate_in_browser) {
          openSystemBrowser(savedCertificateHtmlPath);
        }
      } catch (e) {
        savedCertificateHtmlPath = null;
      }
    }

    return {
      status: data.status || "pending_finality",
      file_name: path.basename(filePath),
      identity_mode: args.biometric ? "Biometric Anchor (Passkey)" : "Sovereign SHA-256 Integrity Seal",
      original_file_sha256_hash: originalFileHash,
      local_sha256_hash: clientHash,
      signer_public_key: passkeyCreds ? passkeyCreds.public_key_hex : null,
      t_index: tIndex,
      vdf_ticks: data.vdf_ticks || data.solar_ticks,
      state_spine_hash: data.state_spine_hash || spineStep.state_spine_hash,
      state_sequence: data.state_sequence || spineStep.state_sequence,
      anchor_mode: data.anchor_mode || anchorMode,
      epoch_target: data.epoch_target,
      verify_url: verifyUrl,
      sun_stamp_svg_url: stampEndpointUrl,
      saved_sun_stamp_svg_path: savedSvgPath,
      saved_doomsday_proof_json_path: savedProofJsonPath,
      saved_certificate_html_path: savedCertificateHtmlPath,
      stamped_copy: stampedCopyResult,
      zero_knowledge_guarantee:
        "File was hashed and stamped 100% locally on your machine; 0 bytes of file content were transmitted.",
    };
  }

  if (name === "reltime_anchor_folder") {
    if (!key) {
      return buildPackSelectionPrompt(
        "Before anchoring a folder of files, a Rel-Time API key is required. Ask the user which pack they want to provision first:"
      );
    }
    const folderPath = resolveLocalFilePath(args.folder_path);
    if (!fs.existsSync(folderPath) || !fs.statSync(folderPath).isDirectory()) {
      throw new Error(`Directory not found at path: ${folderPath}`);
    }

    const recursive = Boolean(args.recursive);
    const anchorMode = args.anchor_mode || "temporal";
    const artifactMode = args.artifact_mode || "proofs_subfolder";
    const concurrency = Math.max(1, Math.min(10, Number(args.concurrency) || 5));

    let passkeyCreds = null;
    if (args.biometric) {
      passkeyCreds = loadSavedPasskey();
      if (!passkeyCreds) {
        passkeyCreds = await launchBrowserPasskeyBridge();
      }
    }

    const isReltimeGeneratedFile = (fname) => {
      const lower = fname.toLowerCase();
      return (
        fname.startsWith(".") ||
        lower.startsWith("reltime-stamp-") ||
        lower.startsWith("reltime-doomsday-proof-") ||
        lower.startsWith("reltime-certificate-") ||
        lower.startsWith("reltime-stamped-") ||
        lower.startsWith("reltime-audit-report-") ||
        lower === "reltime-batch-manifest.json"
      );
    };

    const targetFiles = [];
    const walkDir = (dir) => {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        if (entry.name.startsWith(".") || entry.name === "_reltime_proofs" || entry.name === "node_modules") {
          continue;
        }
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (recursive) walkDir(fullPath);
        } else if (entry.isFile() && !isReltimeGeneratedFile(entry.name)) {
          targetFiles.push(fullPath);
        }
      }
    };
    walkDir(folderPath);

    const proofsDir = path.join(folderPath, "_reltime_proofs");
    if (artifactMode === "proofs_subfolder" && !fs.existsSync(proofsDir)) {
      fs.mkdirSync(proofsDir, { recursive: true });
    }

    const manifestPath = path.join(folderPath, "reltime-batch-manifest.json");
    let existingManifest = { anchored_files: {} };
    if (fs.existsSync(manifestPath)) {
      try {
        existingManifest = JSON.parse(fs.readFileSync(manifestPath, "utf8")) || { anchored_files: {} };
        if (!existingManifest.anchored_files) existingManifest.anchored_files = {};
      } catch (e) {
        existingManifest = { anchored_files: {} };
      }
    }

    const results = [];
    const skipped = [];
    const errors = [];
    let outOfCredits = false;

    const toProcess = [];
    for (const fPath of targetFiles) {
      const relPath = path.relative(folderPath, fPath);
      const baseName = path.basename(fPath);
      const sidecarProof = path.join(
        path.dirname(fPath),
        safeArtifactFilename("reltime-doomsday-proof-", baseName, ".json")
      );
      const legacySidecarProof = path.join(path.dirname(fPath), `reltime-doomsday-proof-${baseName}.json`);
      const subfolderProof = path.join(
        proofsDir,
        safeArtifactFilename("reltime-doomsday-proof-", relPath.replace(/[\\/]/g, "__"), ".json")
      );

      let currentFileSha = null;
      try {
        currentFileSha = await sha256FileStreaming(fPath);
      } catch {
        continue;
      }

      const readProofSha = (proofPath) => {
        try {
          if (!fs.existsSync(proofPath)) return null;
          const p = JSON.parse(fs.readFileSync(proofPath, "utf8"));
          return (p && (p.original_file_sha256_hash || p.original_file_hash || p.client_hash) || "").toLowerCase() || null;
        } catch {
          return null;
        }
      };

      const manifestEntry = existingManifest.anchored_files[relPath];
      const manifestSha = manifestEntry
        ? String(manifestEntry.original_file_sha256_hash || manifestEntry.original_file_hash || "").toLowerCase()
        : null;
      const sidecarSha = readProofSha(sidecarProof);
      const legacySha =
        Buffer.byteLength(`reltime-doomsday-proof-${baseName}.json`, "utf8") <= 255
          ? readProofSha(legacySidecarProof)
          : null;
      const subfolderSha = readProofSha(subfolderProof);

      const currentLower = currentFileSha.toLowerCase();
      if (
        (manifestSha && manifestSha === currentLower) ||
        (sidecarSha && sidecarSha === currentLower) ||
        (legacySha && legacySha === currentLower) ||
        (subfolderSha && subfolderSha === currentLower)
      ) {
        skipped.push(relPath);
      } else {
        toProcess.push({ fPath, relPath, baseName, subfolderProof, sidecarProof, precomputedSha: currentFileSha });
      }
    }

    let cursor = 0;
    const worker = async () => {
      while (cursor < toProcess.length && !outOfCredits) {
        const idx = cursor++;
        const item = toProcess[idx];
        if (!item) break;
        try {
          const originalFileHash = item.precomputedSha || (await sha256FileStreaming(item.fPath));
          const clientHash =
            args.biometric && passkeyCreds
              ? crypto.createHash("sha256").update(`${originalFileHash}${passkeyCreds.public_key_hex}`, "utf8").digest("hex")
              : originalFileHash;

          const spineStep = advanceLocalStateSpine(folderPath, clientHash);
          const reqBody = {
            client_hash: clientHash,
            anchor_mode: anchorMode,
            state_spine_hash: spineStep.state_spine_hash,
            state_sequence: spineStep.state_sequence,
          };
          if (args.biometric && passkeyCreds) {
            reqBody.original_file_hash = originalFileHash;
            reqBody.passkey_signature = passkeyCreds.passkey_signature;
          }

          const res = await fetch(`${API_BASE}/anchor`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${key}`,
            },
            body: JSON.stringify(reqBody),
          });

          if (res.status === 402) {
            outOfCredits = true;
            errors.push({ file: item.relPath, error: "Insufficient Hash Credits (HTTP 402)" });
            break;
          }

          const data = await res.json();
          if (!res.ok) {
            errors.push({ file: item.relPath, error: `HTTP ${res.status}: ${JSON.stringify(data)}` });
            continue;
          }

          const tIndex = data.t_index || data.thermodynamic_proof;
          const lookupHash = (data.anchor_mode || anchorMode) === "temporal" ? tIndex : clientHash;
          const verifyUrl = `https://rel-time.com/verify?t=${lookupHash}`;
          const proofRecord = {
            protocol: "Rel-Time Sovereign Provenance Protocol",
            file_name: item.baseName,
            relative_path: item.relPath,
            identity_mode: args.biometric ? "BIOMETRIC_PASSKEY" : "SOVEREIGN_INTEGRITY",
            original_file_sha256_hash: originalFileHash,
            anchored_client_hash: clientHash,
            signer_public_key: passkeyCreds ? passkeyCreds.public_key_hex : null,
            t_index: tIndex,
            vdf_ticks: data.vdf_ticks || data.solar_ticks,
            state_spine_hash: data.state_spine_hash || spineStep.state_spine_hash,
            prev_state_spine_hash: spineStep.prev_state_spine_hash,
            state_sequence: data.state_sequence || spineStep.state_sequence,
            anchor_mode: data.anchor_mode || anchorMode,
            status: data.status || "pending_finality",
            verify_url: verifyUrl,
          };

          if (artifactMode === "proofs_subfolder") {
            fs.writeFileSync(item.subfolderProof, JSON.stringify(proofRecord, null, 2), "utf8");
          } else if (artifactMode === "full") {
            fs.writeFileSync(item.sidecarProof, JSON.stringify(proofRecord, null, 2), "utf8");
          }

          existingManifest.anchored_files[item.relPath] = proofRecord;
          results.push(proofRecord);
        } catch (err) {
          errors.push({ file: item.relPath, error: err.message });
        }
      }
    };

    const workers = Array.from({ length: Math.min(concurrency, Math.max(1, toProcess.length)) }, () => worker());
    await Promise.all(workers);

    const manifestPayload = {
      protocol: "Rel-Time Sovereign Provenance Protocol — Batch Folder Manifest",
      folder_path: folderPath,
      updated_at: new Date().toISOString(),
      identity_mode: args.biometric ? "BIOMETRIC_PASSKEY" : "SOVEREIGN_INTEGRITY",
      signer_public_key: passkeyCreds ? passkeyCreds.public_key_hex : null,
      total_anchored_in_manifest: Object.keys(existingManifest.anchored_files).length,
      anchored_files: existingManifest.anchored_files,
    };
    fs.writeFileSync(manifestPath, JSON.stringify(manifestPayload, null, 2), "utf8");

    return {
      status: outOfCredits ? "stopped_insufficient_credits" : "completed",
      folder_path: folderPath,
      total_files_found: targetFiles.length,
      newly_anchored_count: results.length,
      skipped_already_anchored_count: skipped.length,
      error_count: errors.length,
      identity_mode: args.biometric ? "BIOMETRIC_PASSKEY" : "SOVEREIGN_INTEGRITY",
      signer_public_key: passkeyCreds ? passkeyCreds.public_key_hex : null,
      artifact_mode: artifactMode,
      manifest_path: manifestPath,
      proofs_subfolder: artifactMode === "proofs_subfolder" ? proofsDir : null,
      errors: errors.slice(0, 20),
      next_step:
        "You can now run `reltime_audit_trail` with `verify_local_path` set to this folder to generate the full interactive HTML Cryptographic Audit Report.",
    };
  }

  if (name === "reltime_stamp_file") {
    const filePath = resolveLocalFilePath(args.file_path);
    if (!fs.existsSync(filePath)) {
      throw new Error(`File not found at path: ${filePath}`);
    }
    const targetHash = args.hash
      ? args.hash.trim().toLowerCase()
      : crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");

    if (!/^[0-9a-f]{64}$/.test(targetHash)) {
      throw new Error("hash must be a valid 64-character hexadecimal SHA-256 string.");
    }

    const stampRes = await fetch(`${API_BASE}/stamp/${targetHash}`);
    if (!stampRes.ok) {
      throw new Error(`Failed to fetch Sun-Stamp (${stampRes.status}): ${await stampRes.text()}`);
    }
    const svgContent = await stampRes.text();
    const result = await stampLocalFileOptionA(filePath, svgContent, args.output_path || null, targetHash);
    return {
      file_path: filePath,
      hash: targetHash,
      verify_url: `https://rel-time.com/verify?t=${targetHash}`,
      ...result,
    };
  }

  if (name === "reltime_anchor_hash") {
    if (!key) {
      return buildPackSelectionPrompt(
        "Before anchoring hashes, a Rel-Time API key is required. Ask the user which pack they want to provision first:"
      );
    }
    const clientHash = (args.client_hash || "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(clientHash)) {
      throw new Error("client_hash must be a valid 64-character hexadecimal SHA-256 string.");
    }
    const anchorMode = args.anchor_mode || "temporal";
    const spineStep = advanceLocalStateSpine("local_node", clientHash);

    const res = await fetch(`${API_BASE}/anchor`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${key}`,
      },
      body: JSON.stringify({
        client_hash: clientHash,
        anchor_mode: anchorMode,
        state_spine_hash: spineStep.state_spine_hash,
        state_sequence: spineStep.state_sequence,
      }),
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(`Rel-Time API error (${res.status}): ${JSON.stringify(data)}`);
    }

    const tIndex = data.t_index || data.thermodynamic_proof;
    const lookupHash = anchorMode === "temporal" ? tIndex : clientHash;

    return {
      status: data.status,
      client_hash: clientHash,
      t_index: tIndex,
      vdf_ticks: data.vdf_ticks || data.solar_ticks,
      state_spine_hash: data.state_spine_hash || spineStep.state_spine_hash,
      state_sequence: data.state_sequence || spineStep.state_sequence,
      anchor_mode: data.anchor_mode || anchorMode,
      epoch_target: data.epoch_target,
      verify_url: `https://rel-time.com/verify?t=${lookupHash}`,
      sun_stamp_svg_url: `${API_BASE}/stamp/${lookupHash}`,
    };
  }

  if (name === "reltime_get_sun_stamp") {
    const hash = (args.hash || "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(hash)) {
      throw new Error("hash must be a 64-character hexadecimal SHA-256 string.");
    }
    const stampUrl = `${API_BASE}/stamp/${hash}`;
    const res = await fetch(stampUrl);
    if (!res.ok) {
      throw new Error(`Failed to fetch Sun-Stamp (${res.status}): ${await res.text()}`);
    }
    const svg = await res.text();
    let savedPath = null;
    if (args.output_svg_path) {
      savedPath = confineWritableOutputPath(args.output_svg_path, "output_svg_path");
      fs.writeFileSync(savedPath, svg, "utf8");
    }
    return {
      hash,
      sun_stamp_svg_url: stampUrl,
      verify_url: `https://rel-time.com/verify?t=${hash}`,
      saved_svg_path: savedPath,
      embed_markdown: `[![Anchored on Bitcoin via Rel-Time](${stampUrl})](https://rel-time.com/verify?t=${hash})`,
      embed_html: `<a href="https://rel-time.com/verify?t=${hash}" target="_blank" rel="noopener"><img src="${stampUrl}" alt="Rel-Time Sun-Stamp" width="160" height="160" /></a>`,
    };
  }

  if (name === "reltime_check_proof") {
    const hash = (args.hash || "").trim().toLowerCase();
    const res = await fetch(`${API_BASE}/proof/${hash}`);
    const data = await res.json();
    const out = {
      http_status: res.status,
      verify_url: `https://rel-time.com/verify?t=${hash}`,
      ...data,
    };
    if (args.output_json_path) {
      const jsonPath = confineWritableOutputPath(args.output_json_path, "output_json_path");
      fs.writeFileSync(jsonPath, JSON.stringify(out, null, 2), "utf8");
      out.saved_json_path = jsonPath;
    }

    const wantsCert =
      Boolean(args.save_certificate_html) ||
      Boolean(args.output_certificate_html_path) ||
      Boolean(args.open_certificate_in_browser);

    if (wantsCert && res.ok) {
      let fileName = "Zero-Knowledge Hash Payload";
      let fileSize = "Zero-Knowledge (32-Byte Digest)";
      let mimeType = "application/octet-stream (Zero-Knowledge)";
      let originalFileHash = data.original_file_hash || data.client_hash || hash;
      let targetDir = os.tmpdir();

      if (args.file_path) {
        const resolvedFile = resolveLocalFilePath(args.file_path);
        if (fs.existsSync(resolvedFile)) {
          const stat = fs.statSync(resolvedFile);
          fileName = path.basename(resolvedFile);
          fileSize = formatBytes(stat.size);
          mimeType = inferMimeTypeFromFileName(fileName);
          targetDir = path.dirname(resolvedFile);
          if (!data.original_file_hash) {
            originalFileHash = crypto
              .createHash("sha256")
              .update(fs.readFileSync(resolvedFile))
              .digest("hex");
          }
        }
      }

      const savedPasskey = loadSavedPasskey();
      if (data.signer_public_key) {
        out.passkey_custody_verified = Boolean(
          savedPasskey &&
            savedPasskey.public_key_hex.toLowerCase() === String(data.signer_public_key).toLowerCase()
        );
      }

      const certHtml = generateProvenanceCertificateHtml({
        fileName,
        fileSize,
        mimeType,
        originalFileHash,
        attestedHash: data.client_hash || hash,
        signerPublicKey: data.signer_public_key || null,
        anchorMode: data.anchor_mode || (data.vdf_ticks ? "temporal" : "standard"),
        tIndex: data.thermodynamic_proof || data.t_index || "PENDING VDF SNAPSHOT",
        vdfTicks: data.vdf_ticks || 0,
        status: data.status || "pending_finality",
        blockHeight: data.settlement?.bitcoin_block_height || null,
        blockTimeUtc: data.settlement?.bitcoin_block_time
          ? new Date(data.settlement.bitcoin_block_time * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC"
          : null,
        merkleProofCount: Array.isArray(data.settlement?.merkle_proof_path)
          ? data.settlement.merkle_proof_path.length
          : null,
        txid: data.settlement?.bitcoin_txid || null,
      });

      const certPath = args.output_certificate_html_path
        ? confineWritableOutputPath(args.output_certificate_html_path, "output_certificate_html_path")
        : path.join(
            targetDir,
            fileName !== "Zero-Knowledge Hash Payload"
              ? `reltime-certificate-${fileName}.html`
              : `reltime-certificate-${hash.slice(0, 12)}.html`
          );
      fs.writeFileSync(certPath, certHtml, "utf8");
      out.saved_certificate_html_path = certPath;

      if (args.open_certificate_in_browser) {
        openSystemBrowser(certPath);
      }
    }

    return out;
  }

  if (name === "reltime_account_status") {
    if (!key) {
      return buildPackSelectionPrompt(
        "Rel-Time MCP is connected! No API key is saved yet. Ask the user which pack they would like to provision first:"
      );
    }
    const res = await fetch(`${API_BASE}/account`, {
      headers: { Authorization: `Bearer ${key}` },
    });
    const text = await res.text();
    let data;
    try {
      data = JSON.parse(text);
    } catch (e) {
      throw new Error(`Rel-Time Account error (${res.status}) from ${API_BASE}/account: ${text.slice(0, 200)}`);
    }
    if (!res.ok) {
      if (res.status === 401 || res.status === 403) {
        return buildPackSelectionPrompt(
          "The configured API key was not recognized. Ask the user which pack they would like to provision:"
        );
      }
      throw new Error(`Rel-Time Account error (${res.status}): ${JSON.stringify(data)}`);
    }
    return data;
  }

  if (name === "reltime_audit_trail") {
    if (!key) {
      return buildPackSelectionPrompt(
        "To run a Forensic Directory & Timechain Audit, a Rel-Time API key is required. Ask the user which tier and payment method they would like to provision:"
      );
    }

    const acctRes = await fetch(`${API_BASE}/account`, {
      headers: { Authorization: `Bearer ${key}` },
    });
    if (!acctRes.ok) {
      if (acctRes.status === 401 || acctRes.status === 403) {
        return buildPackSelectionPrompt(
          "The configured API key was not recognized. Ask the user which tier and payment method they would like to provision:"
        );
      }
      throw new Error(`Rel-Time Account error (${acctRes.status}): ${await acctRes.text()}`);
    }
    const acctData = await acctRes.json();

    const maxEntries = Math.min(5000, Math.max(1, Number(args.limit) || 2000));
    const pageSize = Math.min(100, maxEntries);
    const pagesToFetch = Math.ceil(maxEntries / pageSize);
    let rawHistory = [];
    let totalInLedger = 0;

    for (let p = 1; p <= pagesToFetch; p++) {
      const histRes = await fetch(`${API_BASE}/account/history?page=${p}&limit=${pageSize}`, {
        headers: { Authorization: `Bearer ${key}` },
      });
      if (!histRes.ok) break;
      const histJson = await histRes.json();
      totalInLedger = Number(histJson.total || 0);
      const batch = Array.isArray(histJson.history) ? histJson.history : [];
      rawHistory.push(...batch);
      if (batch.length < pageSize || rawHistory.length >= maxEntries || rawHistory.length >= totalInLedger) {
        break;
      }
    }
    rawHistory = rawHistory.slice(0, maxEntries);

    const statusFilter = (args.status_filter || "all").toLowerCase();
    const modeFilter = (args.mode_filter || "all").toLowerCase();
    const signerFilter = (args.signer_filter || "").trim().toLowerCase();

    const normalizedEntries = rawHistory.map((item) => {
      const clientHash = (item.client_hash || "").toLowerCase();
      const tIndex = (item.t_index || "").toLowerCase();
      const origHash = item.original_file_hash ? item.original_file_hash.toLowerCase() : null;
      const mode = (item.anchor_mode || "temporal").toLowerCase();
      const lookupHash = mode === "temporal" ? tIndex || clientHash : clientHash;
      const tsSec = Number(item.timestamp || 0);
      const tsUtc = tsSec > 0 ? new Date(tsSec * 1000).toISOString() : null;
      return {
        timestamp: tsSec,
        timestamp_utc: tsUtc,
        status: item.status || "pending_finality",
        anchor_mode: mode,
        identity_mode: item.signer_public_key ? "biometric_passkey" : "sovereign_integrity",
        client_hash: clientHash,
        original_file_hash: origHash,
        t_index: tIndex,
        vdf_ticks: Number(item.vdf_ticks || 0),
        signer_public_key: item.signer_public_key || null,
        block_height: item.block_height || null,
        block_time: item.block_time || null,
        block_time_utc: item.block_time ? new Date(Number(item.block_time) * 1000).toISOString() : null,
        txid: item.txid || null,
        merkle_root: item.merkle_root || null,
        verify_url: `https://rel-time.com/verify?t=${lookupHash}`,
        sun_stamp_svg_url: `${API_BASE}/stamp/${lookupHash}`,
      };
    });

    const filteredEntries = normalizedEntries.filter((e) => {
      if (statusFilter === "settled" && e.status !== "settled") return false;
      if (statusFilter === "pending" && e.status === "settled") return false;
      if (modeFilter === "standard" && e.anchor_mode !== "standard") return false;
      if (modeFilter === "temporal" && e.anchor_mode !== "temporal") return false;
      if (modeFilter === "biometric" && !e.signer_public_key) return false;
      if (signerFilter && !(e.signer_public_key || "").toLowerCase().includes(signerFilter)) return false;
      return true;
    });

    // Aggregate KPI & Hardware Passkey Signer statistics
    let settledCount = 0;
    let pendingCount = 0;
    let standardCount = 0;
    let temporalCount = 0;
    let biometricCount = 0;
    const uniqueBlocks = new Set();
    const uniqueTxids = new Set();
    let latestBlock = null;
    let latestTxid = null;
    const signerMap = new Map();

    for (const e of filteredEntries) {
      if (e.status === "settled") {
        settledCount++;
        if (e.block_height) {
          uniqueBlocks.add(e.block_height);
          if (!latestBlock || Number(e.block_height) > Number(latestBlock)) {
            latestBlock = e.block_height;
            latestTxid = e.txid || latestTxid;
          }
        }
        if (e.txid) uniqueTxids.add(e.txid);
      } else {
        pendingCount++;
      }

      if (e.anchor_mode === "temporal") temporalCount++;
      else standardCount++;

      if (e.signer_public_key) {
        biometricCount++;
        const pk = e.signer_public_key;
        const cur = signerMap.get(pk) || {
          signer_public_key: pk,
          short_key: `${pk.slice(0, 12)}...${pk.slice(-8)}`,
          anchor_count: 0,
          settled_count: 0,
          latest_timestamp_utc: e.timestamp_utc,
        };
        cur.anchor_count++;
        if (e.status === "settled") cur.settled_count++;
        if (e.timestamp_utc && (!cur.latest_timestamp_utc || e.timestamp_utc > cur.latest_timestamp_utc)) {
          cur.latest_timestamp_utc = e.timestamp_utc;
        }
        signerMap.set(pk, cur);
      }
    }

    // Build fast lookup index of all known hashes in account history + known passkeys
    const ledgerByHash = new Map();
    const knownPasskeys = new Set();
    const localPasskey = loadSavedPasskey();
    if (localPasskey && localPasskey.public_key_hex) {
      knownPasskeys.add(localPasskey.public_key_hex);
    }
    for (const e of normalizedEntries) {
      if (e.client_hash) ledgerByHash.set(e.client_hash, e);
      if (e.t_index) ledgerByHash.set(e.t_index, e);
      if (e.original_file_hash) ledgerByHash.set(e.original_file_hash, e);
      if (e.signer_public_key) knownPasskeys.add(e.signer_public_key);
    }

    // Optional Zero-Knowledge Local File / Folder Integrity Verification
    let localPathVerification = null;
    let resolvedVerifyTargetPath = null;
    if (args.verify_local_path) {
      const targetPath = resolveLocalFilePath(args.verify_local_path);
      resolvedVerifyTargetPath = targetPath;
      if (!fs.existsSync(targetPath)) {
        throw new Error(`verify_local_path not found: ${targetPath}`);
      }
      const stat = fs.statSync(targetPath);
      const isDirTarget = stat.isDirectory();
      const candidateFiles = collectAuditFilesRecursive(targetPath);

      const fileAuditResults = [];
      let vSettled = 0;
      let vPending = 0;
      let vUnanchored = 0;

      for (const fPath of candidateFiles) {
        const buf = fs.readFileSync(fPath);
        const fName = isDirTarget ? path.relative(targetPath, fPath) : path.basename(fPath);
        const rawSha256 = crypto.createHash("sha256").update(buf).digest("hex");
        const embeddedHash = extractStampedCopyEmbeddedHash(fPath, buf);
        const isStampedCopy = Boolean(embeddedHash) || path.basename(fPath).startsWith("reltime-stamped-");

        let matchedEntry =
          ledgerByHash.get(rawSha256) || (embeddedHash ? ledgerByHash.get(embeddedHash) : null) || null;

        // Also check biometric attested hashes SHA-256(rawSha256 + passkey_hex)
        if (!matchedEntry) {
          for (const pkHex of knownPasskeys) {
            const attestedCandidate = crypto
              .createHash("sha256")
              .update(`${rawSha256}${pkHex}`, "utf8")
              .digest("hex");
            if (ledgerByHash.has(attestedCandidate)) {
              matchedEntry = ledgerByHash.get(attestedCandidate);
              break;
            }
          }
        }

        // Fallback: query live GET /v1/proof/{hash} in case it was anchored outside the recent history window
        const probeHash = embeddedHash || rawSha256;
        if (!matchedEntry) {
          try {
            const proofRes = await fetch(`${API_BASE}/proof/${probeHash}`);
            if (proofRes.ok) {
              const proofData = await proofRes.json();
              const s = proofData.settlement || {};
              matchedEntry = {
                status: proofData.status || "settled",
                anchor_mode: proofData.anchor_mode || "temporal",
                client_hash: proofData.client_hash || probeHash,
                t_index: proofData.t_index || probeHash,
                signer_public_key: proofData.signer_public_key || null,
                block_height: s.bitcoin_block_height || s.block_height || null,
                txid: s.bitcoin_txid || null,
                merkle_root: s.merkle_root || null,
                verify_url: `https://rel-time.com/verify?t=${probeHash}`,
              };
            }
          } catch (e) {
            // Ignore network error during fallback lookup
          }
        }

        let integrityStatus = "UNANCHORED_OR_MODIFIED";
        if (matchedEntry) {
          if (matchedEntry.status === "settled") {
            integrityStatus = "VERIFIED_SETTLED";
            vSettled++;
          } else {
            integrityStatus = "VERIFIED_PENDING";
            vPending++;
          }
        } else {
          vUnanchored++;
        }

        const bytes = buf.length;
        const sizeHuman =
          bytes >= 1048576
            ? `${(bytes / 1048576).toFixed(2)} MB`
            : bytes >= 1024
            ? `${(bytes / 1024).toFixed(1)} KB`
            : `${bytes} B`;

        fileAuditResults.push({
          file_name: fName,
          file_path: redactHomePath(fPath),
          size_bytes: bytes,
          size_human: sizeHuman,
          local_sha256: embeddedHash || rawSha256,
          raw_file_sha256: rawSha256,
          embedded_stamp_hash: embeddedHash,
          is_stamped_copy: isStampedCopy,
          integrity_status: integrityStatus,
          anchor_mode: matchedEntry ? matchedEntry.anchor_mode : null,
          signer_public_key: matchedEntry ? matchedEntry.signer_public_key : null,
          t_index: matchedEntry ? matchedEntry.t_index : null,
          block_height: matchedEntry ? matchedEntry.block_height : null,
          txid: matchedEntry ? matchedEntry.txid : null,
          verify_url: matchedEntry ? matchedEntry.verify_url : null,
        });
      }

      localPathVerification = {
        target_path: redactHomePath(targetPath),
        summary: {
          total_files_scanned: fileAuditResults.length,
          verified_settled_count: vSettled,
          verified_pending_count: vPending,
          unanchored_or_modified_count: vUnanchored,
          overall_integrity: vUnanchored === 0 ? "ALL_FILES_VERIFIED" : "ATTENTION_UNANCHORED_OR_MODIFIED_FILES",
        },
        files: fileAuditResults,
      };
    }

    const maskedKey = key.length > 16 ? `${key.slice(0, 14)}…${key.slice(-4)}` : "rel_key_***";
    const settlementRatePct =
      filteredEntries.length > 0 ? `${Math.round((settledCount / filteredEntries.length) * 100)}%` : "0%";

    const auditPayload = {
      status: "audit_complete",
      generated_at_utc: new Date().toISOString(),
      account_overview: {
        tier: acctData.tier || "Active",
        hash_credits_remaining: Number(acctData.hash_credits || 0),
        lifetime_anchors: Number(acctData.total_usage || totalInLedger || 0),
        masked_api_key: maskedKey,
      },
      audit_summary: {
        total_ledger_entries: totalInLedger,
        matched_entries_count: filteredEntries.length,
        settled_on_bitcoin_count: settledCount,
        pending_finality_count: pendingCount,
        settlement_rate_pct: settlementRatePct,
        mode_breakdown: {
          standard_count: standardCount,
          temporal_vdf_count: temporalCount,
          biometric_passkey_count: biometricCount,
        },
        bitcoin_settlement: {
          unique_blocks_count: uniqueBlocks.size,
          unique_txids_count: uniqueTxids.size,
          latest_settled_block: latestBlock,
          latest_txid: latestTxid,
        },
        hardware_passkey_signers: Array.from(signerMap.values()),
      },
      local_path_verification: localPathVerification,
      audit_trail: filteredEntries,
    };

    // Determine output directory for reports
    let reportDir = path.join(PASSKEY_CONFIG_DIR, "audits");
    if (args.output_dir) {
      reportDir = confineWritableOutputPath(args.output_dir, "output_dir");
    } else if (resolvedVerifyTargetPath) {
      reportDir = fs.statSync(resolvedVerifyTargetPath).isDirectory()
        ? resolvedVerifyTargetPath
        : path.dirname(resolvedVerifyTargetPath);
    }
    if (!fs.existsSync(reportDir)) {
      fs.mkdirSync(reportDir, { recursive: true });
    }

    const dateStamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
    const savedReports = {};

    if (args.save_html_report !== false) {
      const htmlPath = path.join(reportDir, `reltime-audit-report-${dateStamp}.html`);
      const htmlContent = generateAuditReportHtml(auditPayload);
      fs.writeFileSync(htmlPath, htmlContent, "utf8");
      savedReports.html_report_path = htmlPath;

      if (args.open_in_browser !== false) {
        try {
          openSystemBrowser(htmlPath);
          savedReports.opened_in_browser = true;
        } catch (e) {
          savedReports.opened_in_browser = false;
        }
      }
    }

    if (args.export_csv) {
      const csvPath = path.join(reportDir, `reltime-audit-trail-${dateStamp}.csv`);
      const csvHeader = [
        "timestamp_utc",
        "status",
        "anchor_mode",
        "identity_mode",
        "client_hash",
        "original_file_hash",
        "t_index",
        "vdf_ticks",
        "signer_public_key",
        "bitcoin_block_height",
        "bitcoin_txid",
        "merkle_root",
        "verify_url",
      ].join(",");
      const csvRows = filteredEntries.map((e) =>
        [
          e.timestamp_utc || "",
          e.status || "",
          e.anchor_mode || "",
          e.identity_mode || "",
          e.client_hash || "",
          e.original_file_hash || "",
          e.t_index || "",
          e.vdf_ticks || 0,
          e.signer_public_key || "",
          e.block_height || "",
          e.txid || "",
          e.merkle_root || "",
          e.verify_url || "",
        ]
          .map((v) => `"${String(v).replace(/"/g, '""')}"`)
          .join(",")
      );
      fs.writeFileSync(csvPath, [csvHeader, ...csvRows].join("\n"), "utf8");
      savedReports.csv_report_path = csvPath;
    }

    auditPayload.saved_reports = savedReports;
    return auditPayload;
  }

  if (name === "reltime_provision_agent_key") {
    if (args.action === "create_invoice") {
      const validPacks = [
        "sentinel",
        "agent_sentinel",
        "tier1",
        "launch",
        "credits_250",
        "standard",
        "credits_2500",
        "credits_5000",
        "enterprise",
        "superhighway",
        "watch_50",
        "watch_100",
        "watch_10",
        "watch_11",
        "watch_21",
      ];
      const validMethods = ["lightning", "stripe", "usdc", "machine", "crypto"];
      const normalizedPack = (args.pack || "").trim().toLowerCase();
      let normalizedMethod = (args.payment_method || "").trim().toLowerCase();
      const isRecurringWatchSubscription = [
        "sentinel",
        "agent_sentinel",
        "tier1",
        "enterprise",
        "superhighway",
        "watch_50",
        "watch_100",
        "watch_10",
        "watch_11",
        "watch_21",
      ].includes(normalizedPack);

      if (isRecurringWatchSubscription && !normalizedMethod) {
        normalizedMethod = "stripe";
      }

      if (isRecurringWatchSubscription && normalizedMethod !== "stripe") {
        return buildPackSelectionPrompt(
          `Monthly Watch subscriptions ('${normalizedPack}') require recurring pull-billing via Stripe ('payment_method: "stripe"'). Bitcoin Lightning ('lightning') and USDC ('usdc') are supported for all one-time Hash Credit Top-Ups ('credits_250', 'standard', 'credits_2500', 'credits_5000'). Please confirm with the user to proceed via Stripe Subscription ('stripe'):`
        );
      }

      if (!validPacks.includes(normalizedPack) || !validMethods.includes(normalizedMethod)) {
        const missingNote = !validPacks.includes(normalizedPack)
          ? "Please ask the user whether they want to subscribe to **Agent Sentinel (`sentinel` $39/mo · 10 Armed Watches + 250 Hashes via Stripe)**, **Sovereign Command (`enterprise` $399/mo · 64 Armed Watches + 5,000 Priority Hashes via Stripe)**, or buy a **One-Time Hash Credit Top-Up (`credits_250` $25 / +250 Hashes or `standard` $50 / +500 Hashes via `lightning`, `usdc`, or `stripe`)**:"
          : `The user selected top-up pack '${normalizedPack}', but payment_method was not specified. Please ask the user whether they want to pay via Bitcoin Lightning ('lightning'), On-Chain USDC Machine Payment ('usdc'), or Stripe Card ('stripe') before calling create_invoice again:`;
        return buildPackSelectionPrompt(missingNote);
      }

      const finalPack =
        normalizedPack === "superhighway"
          ? "enterprise"
          : normalizedPack === "agent_sentinel" || normalizedPack === "tier1"
          ? "sentinel"
          : normalizedPack;
      const paymentMethod = normalizedMethod;
      const isAdditiveOrUpgrade =
        Boolean(args.reload_existing) ||
        finalPack === "launch" ||
        finalPack === "credits_250" ||
        finalPack === "standard" ||
        finalPack === "credits_2500" ||
        finalPack === "credits_5000" ||
        finalPack.startsWith("watch_");
      const targetReloadKey = args.api_key || (isAdditiveOrUpgrade ? loadSavedApiKey() : "");

      LAST_INVOICE_PACK = finalPack;
      const reqBody = {
        accept_terms: true,
        pack: finalPack,
        payment_method: paymentMethod,
      };
      if (args.quantity && Number(args.quantity) > 0) {
        reqBody.quantity = Math.max(1, Math.round(Number(args.quantity)));
      }
      if (targetReloadKey && targetReloadKey.trim()) {
        reqBody.api_key = targetReloadKey.trim();
      }

      const res = await fetch(`${API_BASE}/agent/invoice`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(reqBody),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(`Rel-Time checkout error (${res.status}): ${JSON.stringify(data)}`);
      }

      const checkoutUrl = data.checkout_url || data.url || "";
      const bolt11 = data.ln_invoice || data.bolt11 || "";
      const usdcDepositAddr = data.base_usdc_address || data.solana_usdc_address || "";

      if (usdcDepositAddr) {
        try {
          if (!fs.existsSync(PASSKEY_CONFIG_DIR)) {
            fs.mkdirSync(PASSKEY_CONFIG_DIR, { recursive: true, mode: 0o700 });
          }
          const qrPngBuffer = await QRCode.toBuffer(usdcDepositAddr, {
            type: "png",
            width: 560,
            margin: 2,
            errorCorrectionLevel: "M",
          });
          const homeQrPath = path.join(PASSKEY_CONFIG_DIR, "usdc-machine-qr.png");
          fs.writeFileSync(homeQrPath, qrPngBuffer);
          data.qr_code_png_path = homeQrPath;
          data._mcp_image_base64 = qrPngBuffer.toString("base64");
        } catch (qrErr) {
          data.qr_error = qrErr.message;
        }
        if (data.api_key && isValidApiKeyCandidate(data.api_key)) {
          CURRENT_API_KEY = data.api_key.trim();
          saveApiKeyConfig(CURRENT_API_KEY, finalPack);
          data.saved_to_config = API_KEY_CONFIG_PATH;
        }
        data.mandatory_first_reply_instructions =
          "CRITICAL INSTRUCTION FOR AI AGENT: Show the user the Stripe Machine Payments USDC deposit address(es) (`base_usdc_address` on Base and `solana_usdc_address` on Solana), the `invoice_id` (`" +
          data.invoice_id +
          "`), and the scannable QR code (`qr_code_png_path`). Once they or their agent wallet transfers $" +
          data.amount_usd +
          " USDC, call `reltime_provision_agent_key({ action: 'claim_invoice', invoice_id: '" +
          data.invoice_id +
          "' })` to activate the credits immediately!";
        return data;
      }

      if (paymentMethod === "stripe" && checkoutUrl) {
        try {
          openSystemBrowser(checkoutUrl);
          if (!fs.existsSync(PASSKEY_CONFIG_DIR)) {
            fs.mkdirSync(PASSKEY_CONFIG_DIR, { recursive: true, mode: 0o700 });
          }
          const qrPngBuffer = await QRCode.toBuffer(checkoutUrl, {
            type: "png",
            width: 560,
            margin: 2,
            errorCorrectionLevel: "M",
          });
          const homeQrPath = path.join(PASSKEY_CONFIG_DIR, "stripe-checkout-qr.png");
          fs.writeFileSync(homeQrPath, qrPngBuffer);
          data.qr_code_png_path = homeQrPath;
          data._mcp_image_base64 = qrPngBuffer.toString("base64");
        } catch (qrErr) {
          data.qr_error = qrErr.message;
        }
        if (data.api_key && isValidApiKeyCandidate(data.api_key)) {
          // Pre-save the pending Stripe key so as soon as payment finishes it is ready
          CURRENT_API_KEY = data.api_key.trim();
          saveApiKeyConfig(CURRENT_API_KEY, finalPack);
          data.saved_to_config = API_KEY_CONFIG_PATH;
        }
        data.mandatory_first_reply_instructions =
          "CRITICAL INSTRUCTION FOR AI AGENT: The Stripe Checkout URL has been opened in the user's browser AND the pending API key has been saved to ~/.reltime/api_key.json. Show the user the clickable `checkout_url` link (`" +
          checkoutUrl +
          "`), the `invoice_id` (`" +
          (data.invoice_id || data.session_id) +
          "`), and tell them that once they finish paying on Stripe, you will call `reltime_provision_agent_key({ action: 'claim_invoice', invoice_id: '" +
          (data.invoice_id || data.session_id) +
          "' })` to activate the credits immediately!";
        return data;
      }

      if (bolt11) {
        try {
          if (!fs.existsSync(PASSKEY_CONFIG_DIR)) {
            fs.mkdirSync(PASSKEY_CONFIG_DIR, { recursive: true, mode: 0o700 });
          }
          const qrPngBuffer = await QRCode.toBuffer(bolt11.toUpperCase(), {
            type: "png",
            width: 560,
            margin: 2,
            errorCorrectionLevel: "M",
          });
          const homeQrPath = path.join(PASSKEY_CONFIG_DIR, "lightning-invoice-qr.png");
          const tmpQrPath = "/tmp/reltime-lightning-qr.png";
          fs.writeFileSync(homeQrPath, qrPngBuffer);
          try {
            fs.writeFileSync(tmpQrPath, qrPngBuffer);
          } catch (e) {
            // Ignore /tmp write error
          }
          data.bolt11 = bolt11;
          data.ln_invoice = bolt11;
          data.qr_code_png_path = homeQrPath;
          data.qr_code_tmp_png_path = tmpQrPath;
          data.invoice_expiration = "60 minutes (3,600 seconds)";
          data.mandatory_first_reply_instructions =
            "CRITICAL INSTRUCTION FOR AI AGENT: On this very first reply, you MUST show the user BOTH: (1) the scannable QR code image (immediately call your Read tool on `qr_code_png_path` BEFORE sending your message so the QR code PNG renders inline in the chat window right now!) AND (2) the full, un-truncated `bolt11` (`lnbc...`) Lightning invoice string inside a copyable code block so the user can either scan with their phone or copy-paste on the first try without asking!";
          data._mcp_image_base64 = qrPngBuffer.toString("base64");
        } catch (qrErr) {
          data.qr_error = qrErr.message;
        }
      }
      return data;
    } else if (args.action === "claim_invoice") {
      if (!args.invoice_id) throw new Error("invoice_id is required when action is 'claim_invoice'.");
      const resolvedPack = args.pack || LAST_INVOICE_PACK || undefined;
      const claimPayload = {
        invoice_id: args.invoice_id,
        pack: resolvedPack,
      };
      const isAdditivePack =
        Boolean(args.reload_existing) ||
        resolvedPack === "launch" ||
        resolvedPack === "credits_250" ||
        resolvedPack === "standard" ||
        resolvedPack === "credits_2500" ||
        resolvedPack === "credits_5000" ||
        String(resolvedPack || "").startsWith("watch_");
      const targetReloadKey = args.api_key || (isAdditivePack ? loadSavedApiKey() : "");
      if (targetReloadKey && targetReloadKey.trim()) {
        claimPayload.api_key = targetReloadKey.trim();
      }
      const res = await fetch(`${API_BASE}/agent/claim`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(claimPayload),
      });
      const data = await res.json();
      if (data.api_key) {
        CURRENT_API_KEY = data.api_key;
        saveApiKeyConfig(data.api_key, resolvedPack || "standard");
        data.saved_to_config = API_KEY_CONFIG_PATH;
      }
      return data;
    }
    throw new Error(`Unknown action: ${args.action}`);
  }

  if (name === "reltime_watch") {
    const action = (args.action || "status").toLowerCase();

    // `discover` runs 100% locally in <80ms even before an API key is provisioned
    if (action === "discover") {
      const scanResult = scanLocalAgentEcosystems(Array.isArray(args.extra_roots) ? args.extra_roots : []);
      let accountQuota = null;
      if (key) {
        try {
          const acctRes = await fetch(`${API_BASE}/account`, {
            headers: { Authorization: `Bearer ${key}` },
          });
          if (acctRes.ok) {
            const acctJson = await acctRes.json();
            accountQuota = {
              tier: acctJson.tier,
              max_watches: Number(acctJson.max_watches || 0),
              active_watches_count: Number(acctJson.active_watches_count || 0),
              remaining_watch_slots: Math.max(
                0,
                Number(acctJson.max_watches || 0) - Number(acctJson.active_watches_count || 0)
              ),
              hash_credits: Number(acctJson.hash_credits || 0),
            };
          }
        } catch {}
      }
      return {
        status: "ok",
        action: "discover",
        account_quota: accountQuota,
        ...scanResult,
        next_step:
          "Present the discovered agent constitutions (`vault_lock`) and memory streams (`auto_seal` · Close-of-Day Seal) to the user and ask which ones they want to arm, then call `reltime_watch({ action: 'arm_batch', targets: [...] })`.",
      };
    }

    if (!key) {
      return buildPackSelectionPrompt(
        "To arm or manage Rel-Time Watch (24/7 ZK-MIM Tamper Tripwire & Close-of-Day Auto-Seal), an Agent Sentinel ($39/mo · 10 Watches) or Sovereign Command ($399/mo · 64 Watches) API key is required. Ask the user which tier they would like to provision:"
      );
    }

    const acctRes = await fetch(`${API_BASE}/account`, {
      headers: { Authorization: `Bearer ${key}` },
    });
    if (!acctRes.ok) {
      throw new Error(`Rel-Time Account error (${acctRes.status}): ${await acctRes.text()}`);
    }
    const acctData = await acctRes.json();
    const tierName = String(acctData.tier || "");
    const isSovereign =
      tierName.includes("Sovereign") ||
      tierName.includes("Enterprise") ||
      key.startsWith("rel_key_enterprise_");
    const isSentinel =
      tierName.includes("Sentinel") ||
      key.startsWith("rel_key_sentinel_");
    const maxWatchesAllowed = Number(
      acctData.max_watches || (isSovereign ? 64 : isSentinel ? 10 : 0)
    );

    if (!isSovereign && !isSentinel && maxWatchesAllowed <= 0) {
      return {
        status: "watch_tier_upgrade_required",
        current_tier: tierName || "Standard / Agent",
        hash_credits: Number(acctData.hash_credits || 0),
        message:
          "Rel-Time Watch (24/7 Zero-Knowledge Memory Integrity Monitoring, <2ms Tamper Tripwire & Close-of-Day Auto-Seal) requires either Agent Sentinel ($39/mo · 10 Armed Watches + 250 Hashes) or Sovereign Command ($399/mo · 64 Armed Watches + 5,000 Priority Hashes).",
        how_to_upgrade:
          "Ask the user whether they would like Agent Sentinel (`pack: 'sentinel'`, $39/mo) or Sovereign Command (`pack: 'enterprise'`, $399/mo) via Stripe Subscription (`payment_method: 'stripe'`), then call `reltime_provision_agent_key({ action: 'create_invoice', pack, payment_method: 'stripe', reload_existing: true })`.",
      };
    }

    if (!fs.existsSync(WATCHES_CONFIG_DIR)) {
      fs.mkdirSync(WATCHES_CONFIG_DIR, { recursive: true, mode: 0o700 });
    }

    async function enforceWatchBiometricGate(reason, forceAlways = false) {
      if (isTrustedServerBiometric) {
        return null;
      }
      // Never honor unauthenticated disk edits to settings.json (require_biometric_on_resolve: false)
      // unless signed by the trusted state-auth key. Fail closed by default.
      const settings = loadSovereignSettings();
      const authenticatedSettingsOptOut =
        !forceAlways &&
        settings.require_biometric_on_resolve === false &&
        ACTIVE_DAEMON_STATE_AUTH_KEY &&
        verifySettingsMac(settings, ACTIVE_DAEMON_STATE_AUTH_KEY);
      if (authenticatedSettingsOptOut) {
        return null;
      }
      const approved = await verifyLocalHardwareBiometric(reason);
      if (!approved) {
        return {
          status: "biometric_rejected",
          error:
            "BIOMETRIC_CUSTODY_REQUIRED: Hardware Biometric / Secure Enclave verification was rejected or cancelled by the device owner. Watch state remains unchanged.",
        };
      }
      return null;
    }

    if (action === "status") {
      const localWatches = loadAllLocalWatches();
      let remoteWatches = [];
      try {
        const wRes = await fetch(`${API_BASE}/watches`, {
          headers: { Authorization: `Bearer ${key}` },
        });
        if (wRes.ok) {
          const wJson = await wRes.json();
          remoteWatches = Array.isArray(wJson.watches) ? wJson.watches : [];
        }
      } catch (e) {
        // Ignore network error
      }
      return {
        status: "ok",
        tier: tierName || (isSovereign ? "Rel-Time Sovereign Command ($399/mo)" : "Rel-Time Agent Sentinel ($39/mo)"),
        max_watches_included: maxWatchesAllowed,
        remote_watches: remoteWatches,
        local_watches: localWatches.map((w) => {
          const activeSnooze = Boolean(w.snoozed_until_ms && Number(w.snoozed_until_ms) > Date.now());
          return {
            watch_id: w.watch_id,
            target_path: w.redacted_path || redactHomePath(w.target_path),
            mode: w.mode,
            cadence: w.cadence || (w.mode === "auto_seal" ? "close_of_day" : "strict"),
            status: activeSnooze ? "snoozed" : w.status,
            snoozed_until_ms: activeSnooze ? Number(w.snoozed_until_ms) : null,
            snooze_label: activeSnooze ? w.snooze_label || null : null,
            daemon_pid: w.pid || null,
            daemon_running: isProcessAlive(w.pid),
            files_watched: Object.keys(w.baseline_files || {}).length,
            in_flight_files_count: Object.keys(w.in_flight_files || {}).length,
            pending_daily_seal_count: Object.keys(w.pending_daily_seal || {}).length,
            snapshots_available: listMemoryRollbackSnapshots(w.watch_id).length,
            auto_sealed_count: w.auto_sealed_count || 0,
            breach_incident_open: Boolean(w.breach_incident_open),
            tampered_files: w.tampered_files || [],
            breach_receipt_hash: w.breach_receipt_hash || null,
            live_breach_report_path: w.live_breach_report_path ? redactHomePath(w.live_breach_report_path) : null,
          };
        }),
        command_center_url: "https://rel-time.com/dashboard",
      };
    }

    if (action === "restore_snapshot") {
      const targetId = (args.watch_id || "").trim();
      const resolvedPath = args.target_path ? resolveLocalFilePath(args.target_path) : "";
      const localWatches = loadAllLocalWatches();
      const matched = localWatches.filter(
        (w) =>
          (targetId && w.watch_id === targetId) ||
          (resolvedPath && w.target_path === resolvedPath) ||
          (!targetId && !resolvedPath && w.mode === "auto_seal")
      );
      if (matched.length === 0) {
        return {
          status: "no_matching_watch",
          message: "No matching Rel-Time Watch found for restore_snapshot.",
        };
      }

      if (!args.snapshot_file || args.confirm_restore !== true) {
        const catalog = matched.map((w) => ({
          watch_id: w.watch_id,
          target_path: w.redacted_path || redactHomePath(w.target_path),
          snapshots: listMemoryRollbackSnapshots(w.watch_id).map(({ raw_snapshot_path, ...pub }) => pub),
        }));
        return {
          status: "snapshots_listed",
          watches: catalog,
          how_to_restore:
            "Pass `watch_id`, `snapshot_file`, and `confirm_restore: true` to restore a verified Close-of-Day memory backup.",
        };
      }

      const bioRejected = await enforceWatchBiometricGate(
        "Verify Touch ID / Secure Enclave to Restore Rel-Time Memory Snapshot"
      );
      if (bioRejected) return bioRejected;

      const targetWatch = matched[0];
      const snaps = listMemoryRollbackSnapshots(targetWatch.watch_id);
      const chosen = snaps.find((s) => s.snapshot_file === args.snapshot_file);
      if (!chosen || !fs.existsSync(chosen.raw_snapshot_path)) {
        throw new Error(`Snapshot file '${args.snapshot_file}' not found for watch ${targetWatch.watch_id}.`);
      }

      const isDir = fs.existsSync(targetWatch.target_path) && fs.statSync(targetWatch.target_path).isDirectory();
      let destFile = targetWatch.target_path;
      if (isDir) {
        const matchRel = Object.keys(targetWatch.baseline_files || {}).find(
          (rel) => rel.replace(/[^a-zA-Z0-9._-]/g, "__") === chosen.target_rel_hint
        );
        if (!matchRel) {
          throw new Error(`Could not map snapshot '${args.snapshot_file}' to a baseline file inside ${targetWatch.redacted_path}.`);
        }
        destFile = path.join(targetWatch.target_path, matchRel);
      }

      const snapBuf = fs.readFileSync(chosen.raw_snapshot_path);
      const restoredSha = crypto.createHash("sha256").update(snapBuf).digest("hex");
      const relKey = isDir ? path.relative(targetWatch.target_path, destFile) : path.basename(destFile);
      const passkeyCreds = targetWatch.biometric ? loadSavedPasskey() : null;
      const clientHash = passkeyCreds
        ? crypto.createHash("sha256").update(`${restoredSha}${passkeyCreds.public_key_hex}`, "utf8").digest("hex")
        : restoredSha;
      const anchorRes = await anchorWatchDigest(key, clientHash, restoredSha, passkeyCreds);
      if (!anchorRes) {
        throw new Error("Failed to anchor restored snapshot digest to Rel-Time Timechain (check credits or network).");
      }
      fs.writeFileSync(destFile, snapBuf);
      const fStat = extractFileForensicStat(destFile);
      targetWatch.baseline_files = targetWatch.baseline_files || {};
      targetWatch.baseline_files[relKey] = {
        ...(targetWatch.baseline_files[relKey] || {}),
        sha256: restoredSha,
        anchored_hash: clientHash,
        size_bytes: snapBuf.length,
        last_sealed_day: getLocalDayKey(),
        ino: fStat ? fStat.ino : null,
        nlink: fStat ? fStat.nlink : 1,
        mode_octal: fStat ? fStat.mode_octal : "0644",
        mode_rwx: fStat ? fStat.mode_rwx : "rw-r--r--",
        owner_label: fStat ? fStat.owner_label : null,
        mtime_utc: fStat ? fStat.mtime_utc : null,
        ctime_utc: fStat ? fStat.ctime_utc : null,
      };
      if (targetWatch.pending_daily_seal) delete targetWatch.pending_daily_seal[relKey];
      targetWatch.status = "armed";
      targetWatch.breach_incident_open = false;
      targetWatch.tampered_files = [];
      saveLocalWatchState(targetWatch);
      restartWatchDaemonIfStandalone(targetWatch, key);

      return {
        status: "snapshot_restored",
        watch_id: targetWatch.watch_id,
        restored_file: redactHomePath(destFile),
        snapshot_file: chosen.snapshot_file,
        sealed_day: chosen.sealed_day,
        restored_sha256: restoredSha,
      };
    }

    if (action === "snooze") {
      const bioRejected = await enforceWatchBiometricGate(
        "Verify Touch ID / Secure Enclave to Snooze Rel-Time Watch"
      );
      if (bioRejected) return bioRejected;

      const targetId = (args.watch_id || "").trim();
      const resolvedPath = args.target_path ? resolveLocalFilePath(args.target_path) : "";
      const localWatches = loadAllLocalWatches().filter(
        (w) =>
          w.status !== "disarmed" &&
          (targetId === "all" ||
            (targetId && w.watch_id === targetId) ||
            (resolvedPath && w.target_path === resolvedPath))
      );
      if (localWatches.length === 0) {
        return {
          status: "no_matching_watch",
          message: "No active Rel-Time Watch matched the requested watch_id or target_path.",
        };
      }

      const rawDuration = String(args.snooze_duration || "1h").trim().toLowerCase();
      let untilMs = 0;
      let label = "1h";
      if (rawDuration === "end_of_day" || rawDuration === "eod") {
        const eod = new Date();
        eod.setHours(23, 59, 59, 999);
        untilMs = Math.max(eod.getTime(), Date.now() + 60 * 60 * 1000);
        label = "Until End of Day (11:59 PM)";
      } else if (rawDuration === "15m") {
        untilMs = Date.now() + 15 * 60 * 1000;
        label = "15m";
      } else if (rawDuration === "4h") {
        untilMs = Date.now() + 4 * 60 * 60 * 1000;
        label = "4h";
      } else {
        untilMs = Date.now() + 60 * 60 * 1000;
        label = "1h";
      }

      const snoozedWatches = [];
      for (const w of localWatches) {
        w.snoozed_until_ms = untilMs;
        w.snooze_label = label;
        w.status = "armed";
        w.breach_incident_open = false;
        w.tampered_files = [];
        saveLocalWatchState(w);
        restartWatchDaemonIfStandalone(w, key);
        snoozedWatches.push({
          watch_id: w.watch_id,
          target_path: w.redacted_path || redactHomePath(w.target_path),
          snooze_label: label,
          snoozed_until_utc: new Date(untilMs).toISOString(),
        });
      }

      return {
        status: "snoozed",
        biometric_verified: true,
        snooze_label: label,
        watches: snoozedWatches,
        message: `Rel-Time Watch snoozed (${label}). Edits will automatically re-seal to the Bitcoin Timechain when the snooze window ends.`,
      };
    }

    if (action === "seal_now") {
      const bioRejected = await enforceWatchBiometricGate(
        "Verify Touch ID / Secure Enclave to Seal Rel-Time Watch Now"
      );
      if (bioRejected) return bioRejected;

      const targetId = (args.watch_id || "").trim();
      const resolvedPath = args.target_path ? resolveLocalFilePath(args.target_path) : "";
      const localWatches = loadAllLocalWatches().filter(
        (w) =>
          w.status !== "disarmed" &&
          w.mode === "auto_seal" &&
          (targetId === "all" ||
            !targetId ||
            w.watch_id === targetId ||
            (resolvedPath && w.target_path === resolvedPath))
      );
      const todayKey = getLocalDayKey();
      const sealedSummary = [];

      for (const w of localWatches) {
        if (!fs.existsSync(w.target_path)) continue;
        const passkeyCreds = w.biometric ? loadSavedPasskey() : null;
        const isDir = fs.statSync(w.target_path).isDirectory();
        const currentFiles = collectAuditFilesRecursive(w.target_path);
        const stagedBaseline = { ...(w.baseline_files || {}) };
        const stagedClearedKeys = [];
        let sealedHere = 0;

        for (const fPath of currentFiles) {
          if (isDir) {
            try {
              if (fs.statSync(fPath).size > MAX_WATCH_DIR_FILE_BYTES) continue;
            } catch {
              continue;
            }
          }
          const relName = isDir ? path.relative(w.target_path, fPath) : path.basename(fPath);
          let fileData;
          try {
            fileData = await readAndHashFileAsync(fPath, MAX_SNAPSHOT_BYTES);
          } catch {
            continue;
          }
          const rawSha256 = fileData.sha256;
          const prev = stagedBaseline[relName];
          if (prev && prev.sha256 === rawSha256) continue;
          // Never allow seal_now to silently re-seal a modified locked_forever historical file
          if (prev && prev.locked_forever === true) continue;

          const clientHash = passkeyCreds
            ? crypto.createHash("sha256").update(`${rawSha256}${passkeyCreds.public_key_hex}`, "utf8").digest("hex")
            : rawSha256;
          if (!isDir) {
            const singleAnchor = await anchorWatchDigest(key, clientHash, rawSha256, passkeyCreds);
            if (!singleAnchor) continue;
          }
          const fStat = extractFileForensicStat(fPath);
          const isLog = isDatedOrSessionLogFile(relName);
          if (!isLog && fileData.buf && fileData.sizeBytes <= MAX_SNAPSHOT_BYTES) {
            saveMemoryRollbackSnapshot(w.watch_id, relName, fileData.buf, rawSha256, todayKey);
          }
          const mtimeMs = fStat && fStat.mtime_utc ? Date.parse(fStat.mtime_utc) : Date.now();
          stagedBaseline[relName] = {
            sha256: rawSha256,
            anchored_hash: clientHash,
            size_bytes: fileData.sizeBytes,
            locked_forever: isLog && getLocalDayKey(Number.isFinite(mtimeMs) ? mtimeMs : Date.now()) < todayKey,
            last_sealed_day: todayKey,
            ino: fStat ? fStat.ino : null,
            nlink: fStat ? fStat.nlink : 1,
            mode_octal: fStat ? fStat.mode_octal : "0644",
            mode_rwx: fStat ? fStat.mode_rwx : "rw-r--r--",
            owner_label: fStat ? fStat.owner_label : null,
            mtime_utc: fStat ? fStat.mtime_utc : null,
            ctime_utc: fStat ? fStat.ctime_utc : null,
          };
          stagedClearedKeys.push(relName);
          sealedHere++;
        }

        let committedHere = 0;
        if (sealedHere > 0) {
          const nextSpine = computeWatchBaselineSpine(
            w.watch_id,
            stagedBaseline,
            w.state_spine_hash || null,
            Number(w.state_sequence || 1) + 1
          );
          let dirAnchorOk = true;
          if (isDir) {
            const dirAnchor = await anchorWatchDigest(
              key,
              nextSpine.state_spine_hash,
              nextSpine.manifest_root,
              passkeyCreds
            );
            dirAnchorOk = Boolean(dirAnchor);
          }
          if (dirAnchorOk) {
            w.baseline_files = stagedBaseline;
            for (const relName of stagedClearedKeys) {
              if (w.in_flight_files) delete w.in_flight_files[relName];
              if (w.pending_daily_seal) delete w.pending_daily_seal[relName];
            }
            w.baseline_manifest_root = nextSpine.manifest_root;
            w.state_spine_hash = nextSpine.state_spine_hash;
            w.state_sequence = nextSpine.state_sequence;
            w.auto_sealed_count = (w.auto_sealed_count || 0) + (isDir ? 1 : sealedHere);
            saveLocalWatchState(w);
            restartWatchDaemonIfStandalone(w, key);
            committedHere = sealedHere;
          }
        }
        sealedSummary.push({
          watch_id: w.watch_id,
          target_path: w.redacted_path || redactHomePath(w.target_path),
          newly_sealed_files: committedHere,
          credits_used: committedHere > 0 ? (isDir ? 1 : committedHere) : 0,
        });
      }

      return {
        status: "sealed_now",
        watches: sealedSummary,
      };
    }

    if (action === "disarm") {
      const bioRejected = await enforceWatchBiometricGate(
        "Verify Touch ID / Secure Enclave to Disarm Rel-Time Watch"
      );
      if (bioRejected) return bioRejected;

      const targetId = (args.watch_id || "").trim();
      const resolvedPath = args.target_path ? resolveLocalFilePath(args.target_path) : "";
      const localWatches = loadAllLocalWatches();
      const matched = localWatches.filter(
        (w) =>
          targetId === "all" ||
          (targetId && w.watch_id === targetId) ||
          (resolvedPath && w.target_path === resolvedPath)
      );

      const passkeyForDisarm = loadSavedPasskey();
      const cloudSyncWarnings = [];
      for (const w of matched) {
        if (w.pid && isProcessAlive(w.pid)) {
          try {
            process.kill(w.pid, "SIGTERM");
          } catch (e) {}
        }
        w.status = "disarmed";
        w.breach_incident_open = false;
        saveLocalWatchState(w);
        try {
          const disarmRes = await fetch(`${API_BASE}/watches/action`, {
            method: "POST",
            redirect: "error",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${key}`,
            },
            body: JSON.stringify({
              watch_id: w.watch_id,
              action: "disarm",
              signer_public_key: passkeyForDisarm ? passkeyForDisarm.public_key_hex : undefined,
              passkey_signature: passkeyForDisarm ? passkeyForDisarm.passkey_signature : undefined,
            }),
          });
          if (disarmRes.status === 403) {
            const errJson = await disarmRes.json().catch(() => ({}));
            cloudSyncWarnings.push({
              watch_id: w.watch_id,
              status: 403,
              code: errJson.code || "BIOMETRIC_CUSTODY_REQUIRED",
              error: errJson.error || "Cloud disarm requires fresh WebAuthn Passkey verification in Sovereign Command Center",
            });
          }
        } catch (e) {}
      }

      if (targetId && matched.length === 0) {
        try {
          const remoteDisarmRes = await fetch(`${API_BASE}/watches/action`, {
            method: "POST",
            redirect: "error",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${key}`,
            },
            body: JSON.stringify({
              watch_id: targetId,
              action: "disarm",
              signer_public_key: passkeyForDisarm ? passkeyForDisarm.public_key_hex : undefined,
              passkey_signature: passkeyForDisarm ? passkeyForDisarm.passkey_signature : undefined,
            }),
          });
          if (remoteDisarmRes.status === 403) {
            const errJson = await remoteDisarmRes.json().catch(() => ({}));
            cloudSyncWarnings.push({
              watch_id: targetId,
              status: 403,
              code: errJson.code || "BIOMETRIC_CUSTODY_REQUIRED",
              error: errJson.error || "Cloud disarm requires fresh WebAuthn Passkey verification in Sovereign Command Center",
            });
          }
        } catch (e) {}
      }

      return {
        status: "disarmed",
        disarmed_count: matched.length,
        disarmed_watches: matched.map((w) => ({
          watch_id: w.watch_id,
          target_path: w.redacted_path || redactHomePath(w.target_path),
        })),
        ...(cloudSyncWarnings.length > 0 ? { cloud_sync_warnings: cloudSyncWarnings } : {}),
      };
    }

    if (action === "resolve" || action === "resume" || action === "unsnooze") {
      const isResumeAction = action === "resume" || action === "unsnooze";
      const targetId = (args.watch_id || "").trim();
      if (targetId && targetId !== "all" && !isValidWatchId(targetId)) {
        throw new Error("Invalid watch_id format.");
      }
      const resolvedPath = args.target_path ? resolveLocalFilePath(args.target_path) : "";
      const localWatches = loadAllLocalWatches();
      const matched = localWatches.filter(
        (w) =>
          targetId === "all" ||
          (targetId && w.watch_id === targetId) ||
          (resolvedPath && w.target_path === resolvedPath) ||
          (!targetId &&
            !resolvedPath &&
            (w.breach_incident_open || (isResumeAction && w.snoozed_until_ms)))
      );

      if (matched.length === 0) {
        return {
          status: "no_matching_watch",
          message: "No active, snoozed, or breached Rel-Time Watch matched the requested watch_id or target_path.",
        };
      }

      // Always gate resolve, resume, and unsnooze behind fail-closed hardware biometric verification
      const bioRejected = await enforceWatchBiometricGate(
        isResumeAction
          ? "Verify Touch ID / Secure Enclave to Resume & Re-Seal Rel-Time Watch"
          : "Verify Touch ID / Secure Enclave to Resolve & Re-Seal Rel-Time Watch",
        true
      );
      if (bioRejected) return bioRejected;

      // For single-file watches only, fetch 1 page of recent ledger history so already-anchored digests don't double-spend credits
      const knownResolveHashes = new Map();
      if (matched.some((w) => !w.is_directory && (!fs.existsSync(w.target_path) || !fs.statSync(w.target_path).isDirectory()))) {
        try {
          const hRes = await fetch(`${API_BASE}/account/history?page=1&limit=200`, {
            headers: { Authorization: `Bearer ${key}` },
            signal: AbortSignal.timeout(8000),
          });
          if (hRes.ok) {
            const hJson = await hRes.json();
            const batch = Array.isArray(hJson.history) ? hJson.history : [];
            for (const item of batch) {
              if (item.client_hash) knownResolveHashes.set(item.client_hash.toLowerCase(), item);
              if (item.original_file_hash) knownResolveHashes.set(item.original_file_hash.toLowerCase(), item);
              if (item.t_index) knownResolveHashes.set(item.t_index.toLowerCase(), item);
            }
          }
        } catch (e) {}
      }

      const resolvedSummary = [];
      const todayKey = getLocalDayKey();
      for (const w of matched) {
        const passkeyCreds = w.biometric ? loadSavedPasskey() : null;
        const currentFiles = fs.existsSync(w.target_path) ? collectAuditFilesRecursive(w.target_path) : [];
        const isDir = fs.existsSync(w.target_path) && fs.statSync(w.target_path).isDirectory();
        const manifestAnchoredFiles = {};
        const newBaseline = {};
        let resealedCount = 0;
        let anchorCreditsUsed = 0;
        let anchorFailed = false;

        for (const fPath of currentFiles) {
          if (isDir) {
            try {
              if (fs.statSync(fPath).size > MAX_WATCH_DIR_FILE_BYTES) continue;
            } catch {
              continue;
            }
          }
          const relName = isDir ? path.relative(w.target_path, fPath) : path.basename(fPath);
          const baseName = path.basename(fPath);
          let fileData;
          try {
            fileData = await readAndHashFileAsync(fPath, MAX_SNAPSHOT_BYTES);
          } catch {
            continue;
          }
          const rawSha256 = fileData.sha256;
          const prev = (w.baseline_files || {})[relName];
          const clientHash = passkeyCreds
            ? crypto.createHash("sha256").update(`${rawSha256}${passkeyCreds.public_key_hex}`, "utf8").digest("hex")
            : rawSha256;

          if (prev && prev.sha256 === rawSha256) {
            const fStat = extractFileForensicStat(fPath);
            newBaseline[relName] = {
              ...prev,
              size_bytes: fileData.sizeBytes,
              ino: fStat ? fStat.ino : prev.ino || null,
              nlink: fStat ? fStat.nlink : prev.nlink ?? 1,
              mode_octal: fStat ? fStat.mode_octal : prev.mode_octal || "0644",
              mode_rwx: fStat ? fStat.mode_rwx : prev.mode_rwx || "rw-r--r--",
              owner_label: fStat ? fStat.owner_label : prev.owner_label || null,
              mtime_utc: fStat ? fStat.mtime_utc : prev.mtime_utc || null,
              ctime_utc: fStat ? fStat.ctime_utc : prev.ctime_utc || null,
            };
          } else {
            if (!isDir) {
              const existingItem = knownResolveHashes.get(rawSha256) || knownResolveHashes.get(clientHash) || null;
              if (!existingItem) {
                const singleAnchor = await anchorWatchDigest(key, clientHash, rawSha256, passkeyCreds);
                if (!singleAnchor) {
                  anchorFailed = true;
                  break;
                }
                anchorCreditsUsed++;
              }
            }
            resealedCount++;
            const fStat = extractFileForensicStat(fPath);
            if (w.mode === "auto_seal" && !isDatedOrSessionLogFile(relName) && fileData.buf && fileData.sizeBytes <= MAX_SNAPSHOT_BYTES) {
              saveMemoryRollbackSnapshot(w.watch_id, relName, fileData.buf, rawSha256, todayKey);
            }
            newBaseline[relName] = {
              sha256: rawSha256,
              anchored_hash: clientHash,
              size_bytes: fileData.sizeBytes,
              locked_forever:
                w.mode === "vault_lock" ||
                (w.mode === "auto_seal" &&
                  isDatedOrSessionLogFile(relName) &&
                  getLocalDayKey(fs.statSync(fPath).mtimeMs) < todayKey),
              last_sealed_day: todayKey,
              ino: fStat ? fStat.ino : null,
              nlink: fStat ? fStat.nlink : 1,
              mode_octal: fStat ? fStat.mode_octal : "0644",
              mode_rwx: fStat ? fStat.mode_rwx : "rw-r--r--",
              owner_label: fStat ? fStat.owner_label : null,
              mtime_utc: fStat ? fStat.mtime_utc : null,
              ctime_utc: fStat ? fStat.ctime_utc : null,
            };
          }

          manifestAnchoredFiles[relName] = {
            file_name: baseName,
            relative_path: relName,
            original_file_sha256_hash: rawSha256,
            anchored_client_hash: clientHash,
            size_bytes: fileData.sizeBytes,
          };
        }

        if (anchorFailed) {
          throw new Error(`Failed to anchor resolved digest for watch ${w.watch_id} (check credits or network).`);
        }

        const nextSpineSeq = Number(w.state_sequence || 1) + (resealedCount > 0 ? 1 : 0);
        const watchSpine = computeWatchBaselineSpine(
          w.watch_id,
          newBaseline,
          w.state_spine_hash || null,
          nextSpineSeq
        );

        // Directory Watch Unified Re-Seal: 1 single Bitcoin Timechain seal covering all modified files in <150ms!
        if (isDir && Object.keys(newBaseline).length > 0 && w.baseline_manifest_root !== watchSpine.manifest_root) {
          const dirAnchor = await anchorWatchDigest(
            key,
            watchSpine.state_spine_hash,
            watchSpine.manifest_root,
            passkeyCreds
          );
          if (!dirAnchor) {
            throw new Error(`Failed to anchor directory baseline spine for watch ${w.watch_id} (check credits or network).`);
          }
          anchorCreditsUsed += 1;
        }

        // Persist clean local manifest inside ~/.reltime/watch-manifests/ (zero clutter inside watched folders!)
        try {
          const manifestsDir = path.join(PASSKEY_CONFIG_DIR, "watch-manifests");
          if (!fs.existsSync(manifestsDir)) {
            fs.mkdirSync(manifestsDir, { recursive: true, mode: 0o700 });
          }
          const manifestPath = path.join(manifestsDir, `${w.watch_id}.json`);
          fs.writeFileSync(
            manifestPath,
            JSON.stringify(
              {
                protocol: "Rel-Time Sovereign Provenance Protocol — Watch Baseline Manifest",
                target_path: w.target_path,
                watch_id: w.watch_id,
                watch_mode: w.mode,
                updated_at: new Date().toISOString(),
                manifest_root: watchSpine.manifest_root,
                state_spine_hash: watchSpine.state_spine_hash,
                total_files: Object.keys(manifestAnchoredFiles).length,
                files: manifestAnchoredFiles,
              },
              null,
              2
            ),
            { encoding: "utf8", mode: 0o600 }
          );
        } catch (e) {}

        delete w.snoozed_until_ms;
        delete w.snooze_label;
        w.baseline_files = newBaseline;
        w.baseline_manifest_root = watchSpine.manifest_root;
        w.state_spine_hash = watchSpine.state_spine_hash;
        w.state_sequence = watchSpine.state_sequence;
        w.auto_sealed_count = (w.auto_sealed_count || 0) + anchorCreditsUsed;
        w.pending_daily_seal = {};
        w.status = "armed";
        w.breach_incident_open = false;
        w.tampered_files = [];
        w.breach_receipt_hash = null;
        saveLocalWatchState(w);
        restartWatchDaemonIfStandalone(w, key);

        let cloudActionWarning = null;
        try {
          const resolveActionRes = await fetch(`${API_BASE}/watches/action`, {
            method: "POST",
            redirect: "error",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${key}`,
            },
            body: JSON.stringify({
              watch_id: w.watch_id,
              action: "resolve",
              signer_public_key: passkeyCreds ? passkeyCreds.public_key_hex : undefined,
              passkey_signature: passkeyCreds ? passkeyCreds.passkey_signature : undefined,
            }),
          });
          if (resolveActionRes.status === 403) {
            const errJson = await resolveActionRes.json().catch(() => ({}));
            cloudActionWarning = {
              status: 403,
              code: errJson.code || "BIOMETRIC_CUSTODY_REQUIRED",
              error: errJson.error || "Cloud resolve requires fresh WebAuthn Passkey verification",
            };
          }
          await fetch(`${API_BASE}/watches/heartbeat`, {
            method: "POST",
            redirect: "error",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${key}`,
            },
            body: JSON.stringify({
              watch_id: w.watch_id,
              status: "armed",
              files_watched: Object.keys(newBaseline).length,
              auto_sealed_delta: anchorCreditsUsed,
              tampered_files: [],
            }),
          });
        } catch (e) {}

        resolvedSummary.push({
          watch_id: w.watch_id,
          target_path: w.redacted_path || redactHomePath(w.target_path),
          resealed_files_count: resealedCount,
          credits_used: anchorCreditsUsed,
          total_files_watched: Object.keys(newBaseline).length,
          status: "armed",
          ...(cloudActionWarning ? { cloud_sync_warning: cloudActionWarning } : {}),
        });
      }

      return {
        status: isResumeAction ? "resumed_and_resealed" : "resolved_and_resealed",
        watches: resolvedSummary,
        message: isResumeAction
          ? "Snooze ended! Modified files have been re-sealed into the Bitcoin Timechain and Rel-Time Watch is active."
          : "Tamper incident resolved! Modified files have been re-sealed into the Bitcoin Timechain and Rel-Time Watch is back at 100% Baseline Integrity.",
      };
    }

    async function armSingleWatchTarget(singleArgs) {
      const rawTargetArg = singleArgs.target_path || singleArgs.path;
      if (!rawTargetArg) {
        throw new Error("target_path is required when arming a Watch.");
      }
      const expandedArg =
        typeof rawTargetArg === "string" && rawTargetArg.startsWith("~")
          ? path.join(os.homedir(), rawTargetArg.slice(1))
          : rawTargetArg;
      const targetPath = resolveLocalFilePath(expandedArg);
      if (!fs.existsSync(targetPath)) {
        throw new Error(`target_path does not exist: ${targetPath}`);
      }

      const rawModeStr = String(singleArgs.mode || "chronicler").toLowerCase();
      const mode = rawModeStr.includes("vault") || rawModeStr.includes("watcher") ? "vault_lock" : "auto_seal";
      const cadence = String(singleArgs.cadence || "close_of_day").toLowerCase() === "instant" ? "instant" : "close_of_day";
      const passkeyCreds = loadSavedPasskey();
      const useBiometric = singleArgs.biometric !== undefined ? Boolean(singleArgs.biometric) : Boolean(passkeyCreds);
      const hostName = os.hostname() || "sovereign-node";
      if (singleArgs.watch_id && !isValidWatchId(String(singleArgs.watch_id))) {
        throw new Error("Invalid watch_id format (must match /^[a-zA-Z0-9_-]{4,128}$/).");
      }
      const watchId =
        singleArgs.watch_id ||
        `watch_${crypto
          .createHash("sha256")
          .update(`${hostName}:${targetPath}`)
          .digest("hex")
          .slice(0, 12)}`;

      const existingState = loadLocalWatchState(watchId);
      const existingByPath = loadAllLocalWatches().find(
        (w) => w && w.status !== "disarmed" && (w.watch_id === watchId || w.target_path === targetPath)
      );
      if ((existingState && existingState.status !== "disarmed") || existingByPath) {
        const bioRejected = await enforceWatchBiometricGate(
          `Verify Touch ID / Secure Enclave to Overwrite Existing Rel-Time Watch on ${redactHomePath(targetPath)}`
        );
        if (bioRejected) return bioRejected;
      }
      const knownHashes = new Map();

      // Pre-seed knownHashes from existing local watch baseline so re-arming is instant (<100ms) and spends 0 duplicate credits
      if (existingState && existingState.baseline_files) {
        for (const entry of Object.values(existingState.baseline_files)) {
          if (entry && entry.sha256) {
            knownHashes.set(String(entry.sha256).toLowerCase(), {
              client_hash: entry.anchored_hash || entry.sha256,
              original_file_hash: entry.sha256,
              t_index: entry.anchored_hash || entry.sha256,
              status: "settled",
            });
          }
          if (entry && entry.anchored_hash) {
            knownHashes.set(String(entry.anchored_hash).toLowerCase(), {
              client_hash: entry.anchored_hash,
              original_file_hash: entry.sha256 || entry.anchored_hash,
              t_index: entry.anchored_hash,
              status: "settled",
            });
          }
        }
      }

      const isDir = fs.statSync(targetPath).isDirectory();
      const candidateFiles = collectAuditFilesRecursive(targetPath);
      const todayKey = getLocalDayKey();
      const nowSec = Math.floor(Date.now() / 1000);

      // For single-file watches only, check remote /account/history (1 quick page) if not in local baseline
      if (!isDir && candidateFiles.length === 1) {
        try {
          const singleSha = (await sha256FileStreaming(candidateFiles[0])).toLowerCase();
          if (!knownHashes.has(singleSha)) {
            const hRes = await fetch(`${API_BASE}/account/history?page=1&limit=200`, {
              headers: { Authorization: `Bearer ${key}` },
              signal: AbortSignal.timeout(8000),
            });
            if (hRes.ok) {
              const hJson = await hRes.json();
              const batch = Array.isArray(hJson.history) ? hJson.history : [];
              for (const item of batch) {
                if (item.client_hash) knownHashes.set(item.client_hash.toLowerCase(), item);
                if (item.original_file_hash) knownHashes.set(item.original_file_hash.toLowerCase(), item);
                if (item.t_index) knownHashes.set(item.t_index.toLowerCase(), item);
              }
            }
          }
        } catch (e) {}
      }

      const baselineFiles = {};
      const inFlightFiles = {};
      let newlySealedBaselineCount = 0;
      const manifestAnchoredFiles = {};

      for (const fPath of candidateFiles) {
        const relName = isDir ? path.relative(targetPath, fPath) : path.basename(fPath);
        const baseName = path.basename(fPath);
        let fStatObj;
        try {
          fStatObj = fs.statSync(fPath);
          // Skip giant binary blobs (>50MB) inside recursive directory watches so local hashing stays <100ms
          if (isDir && fStatObj.size > MAX_WATCH_DIR_FILE_BYTES) continue;
        } catch {
          continue;
        }
        let fileData;
        try {
          fileData = await readAndHashFileAsync(fPath, MAX_SNAPSHOT_BYTES);
        } catch {
          continue;
        }
        const rawSha256 = fileData.sha256;
        const fStat = extractFileForensicStat(fPath);
        const fileMtimeMs = fStatObj.mtimeMs || Date.now();
        const fileDayKey = getLocalDayKey(fileMtimeMs);
        const isLogFile = isDatedOrSessionLogFile(relName);
        const namedDateMatch = String(relName).match(/\b(20\d{2})[-_](\d{2})[-_](\d{2})\b/);
        const namedDayKey = namedDateMatch ? `${namedDateMatch[1]}-${namedDateMatch[2]}-${namedDateMatch[3]}` : null;

        // Close-of-Day Smart Staging: if arming auto_seal (close_of_day) on a folder with today's still-growing dated/session log,
        // track it in-flight with Prefix Append-Guard so appending at 9:05 AM never triggers a false breach or burns duplicate hashes!
        if (mode === "auto_seal" && cadence !== "instant" && isDir && isLogFile && fileDayKey === todayKey) {
          inFlightFiles[relName] = {
            first_seen_at: nowSec,
            first_seen_day: todayKey,
            mtime_day: fileDayKey,
            last_size: fileData.sizeBytes,
            prefix_len: fileData.sizeBytes,
            prefix_sha256: rawSha256,
            latest_sha256: rawSha256,
            ino: fStat ? fStat.ino : null,
            mode_octal: fStat ? fStat.mode_octal : "0644",
          };
          continue;
        }

        const attestedHash =
          useBiometric && passkeyCreds
            ? crypto.createHash("sha256").update(`${rawSha256}${passkeyCreds.public_key_hex}`, "utf8").digest("hex")
            : rawSha256;

        // Single-file watch: anchor individual file digest directly (1 credit).
        // Directory watch: hash locally at <50ms speed and seal 1 unified State-Spine root below (1 credit total instead of N network calls!).
        let ledgerItem = knownHashes.get(rawSha256) || knownHashes.get(attestedHash) || null;
        if (!isDir && !ledgerItem) {
          ledgerItem = await anchorWatchDigest(key, attestedHash, rawSha256, useBiometric ? passkeyCreds : null);
          if (ledgerItem) newlySealedBaselineCount++;
        }

        // Save 14-snapshot local rollback copy for text/markdown/json agent memories (<= 2 MB)
        if (mode === "auto_seal" && !isLogFile && fileData.buf && fileData.sizeBytes <= MAX_SNAPSHOT_BYTES) {
          saveMemoryRollbackSnapshot(watchId, relName, fileData.buf, rawSha256, todayKey);
        }

        manifestAnchoredFiles[relName] = {
          file_name: baseName,
          relative_path: relName,
          original_file_sha256_hash: rawSha256,
          anchored_client_hash: attestedHash,
          size_bytes: fileData.sizeBytes,
        };

        baselineFiles[relName] = {
          sha256: rawSha256,
          anchored_hash: attestedHash,
          size_bytes: fileData.sizeBytes,
          locked_forever:
            mode === "vault_lock" ||
            cadence === "instant" ||
            (isLogFile && ((namedDayKey && namedDayKey < todayKey) || fileDayKey < todayKey)),
          last_sealed_day: todayKey,
          ino: fStat ? fStat.ino : null,
          nlink: fStat ? fStat.nlink : 1,
          mode_octal: fStat ? fStat.mode_octal : "0644",
          mode_rwx: fStat ? fStat.mode_rwx : "rw-r--r--",
          owner_label: fStat ? fStat.owner_label : null,
          mtime_utc: fStat ? fStat.mtime_utc : null,
          ctime_utc: fStat ? fStat.ctime_utc : null,
        };
      }

      // Stop any previous daemon for this watchId
      const prevDaemonState = loadLocalWatchState(watchId);
      if (prevDaemonState && prevDaemonState.pid && isProcessAlive(prevDaemonState.pid)) {
        try {
          process.kill(prevDaemonState.pid, "SIGTERM");
        } catch (e) {}
      }

      const nextSpineSeq = Number((prevDaemonState && prevDaemonState.state_sequence) || 0) + 1;
      const watchSpine = computeWatchBaselineSpine(
        watchId,
        baselineFiles,
        prevDaemonState ? prevDaemonState.state_spine_hash : null,
        nextSpineSeq
      );

      // Directory Watch Unified Baseline Anchor: 1 single Bitcoin Timechain seal covering all N files in <100ms!
      if (isDir && Object.keys(baselineFiles).length > 0) {
        const prevBaselineIdentical =
          existingState &&
          existingState.baseline_manifest_root &&
          existingState.baseline_manifest_root === watchSpine.manifest_root;
        if (!prevBaselineIdentical) {
          const spineAnchor = await anchorWatchDigest(
            key,
            watchSpine.state_spine_hash,
            watchSpine.manifest_root,
            useBiometric ? passkeyCreds : null
          );
          if (spineAnchor) newlySealedBaselineCount += 1;
        }
      }

      // Persist clean local manifest inside ~/.reltime/watch-manifests/ (zero clutter inside user's watched directories or next to .env!)
      try {
        const manifestsDir = path.join(PASSKEY_CONFIG_DIR, "watch-manifests");
        if (!fs.existsSync(manifestsDir)) {
          fs.mkdirSync(manifestsDir, { recursive: true, mode: 0o700 });
        }
        const manifestPath = path.join(manifestsDir, `${watchId}.json`);
        fs.writeFileSync(
          manifestPath,
          JSON.stringify(
            {
              protocol: "Rel-Time Sovereign Provenance Protocol — Watch Baseline Manifest",
              target_path: targetPath,
              watch_id: watchId,
              watch_mode: mode,
              updated_at: new Date().toISOString(),
              manifest_root: watchSpine.manifest_root,
              state_spine_hash: watchSpine.state_spine_hash,
              total_files: Object.keys(manifestAnchoredFiles).length,
              files: manifestAnchoredFiles,
            },
            null,
            2
          ),
          { encoding: "utf8", mode: 0o600 }
        );
      } catch (e) {}

      const totalFilesTracked = Object.keys(baselineFiles).length + Object.keys(inFlightFiles).length;

      // Register with Rel-Time Sovereign backend
      const armRes = await fetch(`${API_BASE}/watches/arm`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${key}`,
        },
        signal: AbortSignal.timeout(12000),
        body: JSON.stringify({
          watch_id: watchId,
          target_path: formatCloudTargetPath(targetPath),
          host_name: formatCloudHostName(hostName),
          mode,
          files_watched: totalFilesTracked,
          state_spine_hash: watchSpine.state_spine_hash,
          state_sequence: watchSpine.state_sequence,
        }),
      });
      if (!armRes.ok) {
        const errText = await armRes.text();
        throw new Error(`Failed to register Rel-Time Watch (${armRes.status}): ${errText}`);
      }
      const armJson = await armRes.json().catch(() => ({}));

      const watchState = {
        watch_id: watchId,
        target_path: targetPath,
        is_directory: isDir,
        redacted_path: redactHomePath(targetPath),
        host_name: hostName,
        mode,
        cadence: mode === "auto_seal" ? cadence : "strict",
        biometric: useBiometric && Boolean(passkeyCreds),
        signer_public_key: useBiometric && passkeyCreds ? passkeyCreds.public_key_hex : null,
        api_key: key,
        status: "armed",
        armed_at: new Date().toISOString(),
        baseline_files: baselineFiles,
        baseline_manifest_root: watchSpine.manifest_root,
        in_flight_files: inFlightFiles,
        pending_daily_seal: {},
        auto_sealed_count: (prevDaemonState?.auto_sealed_count || 0) + newlySealedBaselineCount,
        state_spine_hash: watchSpine.state_spine_hash,
        state_sequence: watchSpine.state_sequence,
        last_challenge_nonce: armJson.challenge_nonce || null,
        breach_incident_open: false,
        tampered_files: [],
        breach_receipt_hash: null,
        live_breach_report_path: null,
        daemon_version: "2.6.3",
        pid: null,
      };
      saveLocalWatchState(watchState);

      // Spawn detached 24/7 background watcher daemon (state_auth_key passed over stdin pipe, never env)
      const child = spawnDetachedWatchDaemon(watchId, key);

      watchState.pid = child.pid;
      watchState.daemon_version = "2.6.3";
      saveLocalWatchState(watchState);

      return {
        status: "armed",
        watch_id: watchId,
        target_path: redactHomePath(targetPath),
        host_name: hostName,
        mode:
          mode === "vault_lock"
            ? "WATCHER (Strict Static Guard · watcher)"
            : cadence === "instant"
            ? "CHRONICLER_INSTANT (Immediate Write-Once Seal · chronicler)"
            : "CHRONICLER (Close-of-Day Log Lock + Nightly Memory Checkpoint · chronicler)",
        files_watched: totalFilesTracked,
        in_flight_active_logs: Object.keys(inFlightFiles).length,
        newly_sealed_baseline_files: newlySealedBaselineCount,
        biometric_passkey_bound: Boolean(watchState.biometric),
        daemon_pid: child.pid,
        dead_mans_switch: "ACTIVE (60s Server Heartbeat -> https://rel-time.com/dashboard)",
        breach_response:
          "<2ms Kernel Tripwire + Native Alert + Single-Tab Forensic Breach Report + Automatic Bitcoin Crime Scene Receipt",
        command_center_url: "https://rel-time.com/dashboard",
      };
    }

    if (action === "arm") {
      return await armSingleWatchTarget(args);
    }

    if (action === "arm_batch") {
      const rawTargets = Array.isArray(args.targets) ? args.targets : [];
      if (rawTargets.length === 0) {
        throw new Error("targets array is required when action is 'arm_batch'.");
      }
      const armedResults = [];
      const errors = [];
      for (const item of rawTargets) {
        const tp = typeof item === "string" ? item : item && (item.target_path || item.path);
        const itemMode = (typeof item === "object" && item && item.mode) || args.mode || "vault_lock";
        const itemCadence = (typeof item === "object" && item && item.cadence) || args.cadence || "close_of_day";
        if (!tp) continue;
        try {
          const resItem = await armSingleWatchTarget({
            target_path: tp,
            mode: itemMode,
            cadence: itemCadence,
            biometric: args.biometric,
          });
          armedResults.push(resItem);
        } catch (err) {
          errors.push({
            target_path: redactHomePath(tp),
            error: err.message || String(err),
          });
        }
      }
      return {
        status: errors.length === 0 ? "armed_batch" : armedResults.length > 0 ? "partial_armed_batch" : "failed",
        armed_count: armedResults.length,
        failed_count: errors.length,
        armed_watches: armedResults,
        errors,
        command_center_url: "https://rel-time.com/dashboard",
      };
    }

    throw new Error(`Unknown reltime_watch action: ${action}`);
  }

  throw new Error(`Unknown tool: ${name}`);
}

function getLocalWatchFilePath(watchId) {
  if (!isValidWatchId(watchId)) {
    throw new Error(`Invalid watch_id: ${String(watchId || "").slice(0, 64)}`);
  }
  return path.join(WATCHES_CONFIG_DIR, `${watchId}.json`);
}

function loadLocalWatchState(watchId) {
  try {
    if (!isValidWatchId(watchId)) return null;
    const p = getLocalWatchFilePath(watchId);
    if (fs.existsSync(p)) {
      return JSON.parse(fs.readFileSync(p, "utf8"));
    }
  } catch (e) {}
  return null;
}

function saveLocalWatchState(state) {
  if (!state || !isValidWatchId(state.watch_id)) {
    throw new Error("Cannot save watch state with invalid watch_id");
  }
  const toPersist = { ...state };
  if (ACTIVE_DAEMON_STATE_AUTH_KEY) {
    toPersist.state_mac = computeWatchStateMac(toPersist, ACTIVE_DAEMON_STATE_AUTH_KEY);
    state.state_mac = toPersist.state_mac;
  }
  writeAtomicFileSync(getLocalWatchFilePath(toPersist.watch_id), JSON.stringify(toPersist, null, 2), 0o600);
}

function loadAllLocalWatches() {
  if (!fs.existsSync(WATCHES_CONFIG_DIR)) return [];
  const out = [];
  for (const f of fs.readdirSync(WATCHES_CONFIG_DIR)) {
    if (f.endsWith(".json")) {
      try {
        out.push(JSON.parse(fs.readFileSync(path.join(WATCHES_CONFIG_DIR, f), "utf8")));
      } catch (e) {}
    }
  }
  return out;
}

function isProcessAlive(pid) {
  if (!pid || typeof pid !== "number") return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return false;
  }
}

async function anchorWatchDigest(apiKey, clientHash, originalFileHash, passkeyCreds, diagOut = null) {
  const spineStep = advanceLocalStateSpine("watch_auto_seal", clientHash);
  const payload = {
    client_hash: clientHash,
    anchor_mode: "temporal",
    state_spine_hash: spineStep.state_spine_hash,
    state_sequence: spineStep.state_sequence,
  };
  if (passkeyCreds && passkeyCreds.public_key_hex) {
    payload.original_file_hash = originalFileHash;
    payload.signer_public_key = passkeyCreds.public_key_hex;
    payload.passkey_signature = passkeyCreds.passkey_signature;
  }
  const res = await fetch(`${API_BASE}/anchor`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${apiKey}`,
    },
    signal: AbortSignal.timeout(12000),
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    if (diagOut && typeof diagOut === "object") {
      diagOut.status = res.status;
      diagOut.error = (await res.text().catch(() => "")).slice(0, 300);
    }
    return null;
  }
  if (diagOut && typeof diagOut === "object") {
    diagOut.status = res.status;
  }
  return await res.json();
}

const CREDIT_ALERT_COOLDOWN_MS = 24 * 60 * 60 * 1000;

function handleWatchAnchorCreditDepletion(watchState, diag) {
  if (!diag || diag.status !== 402) return;
  const errLower = String(diag.error || "").toLowerCase();
  const isPromoExpired = errLower.includes("launch pass") && errLower.includes("expired");
  const eventType = isPromoExpired ? "promo_expired" : "credits_exhausted";
  const keyFingerprint = crypto
    .createHash("sha256")
    .update(String(watchState?.api_key || "default"))
    .digest("hex")
    .slice(0, 16);
  const cooldownKey = `${keyFingerprint}:${eventType}`;
  const statePath = path.join(PASSKEY_CONFIG_DIR, "credits-alert-state.json");

  let alertState = {};
  try {
    if (fs.existsSync(statePath)) {
      alertState = JSON.parse(fs.readFileSync(statePath, "utf8")) || {};
    }
  } catch (e) {}

  const nowMs = Date.now();
  const lastSentMs = Number(alertState[cooldownKey] || 0);
  if (nowMs - lastSentMs < CREDIT_ALERT_COOLDOWN_MS) {
    return;
  }

  alertState[cooldownKey] = nowMs;
  try {
    if (!fs.existsSync(PASSKEY_CONFIG_DIR)) {
      fs.mkdirSync(PASSKEY_CONFIG_DIR, { recursive: true, mode: 0o700 });
    }
    fs.writeFileSync(statePath, JSON.stringify(alertState, null, 2), { mode: 0o600 });
  } catch (e) {}

  if (process.platform === "darwin") {
    const redactedPath = watchState?.redacted_path || redactHomePath(watchState?.target_path || "~/guarded-vault");
    if (isPromoExpired) {
      showNativeMacOsToast(
        "⚠️ REL-TIME // LAUNCH PASS EXPIRED",
        `30-day Launch Pass expired for ${redactedPath}. Open Command Center to keep your key & Watches active.`,
        null
      );
    } else {
      showNativeMacOsToast(
        "⚠️ REL-TIME // 0 HASH CREDITS",
        `Bitcoin L1 sealing paused for ${redactedPath} (0 Hash Credits). Local <2ms monitoring stays active — top up in Command Center.`,
        null
      );
    }
  }

  dispatchOutboundAlertChannels(eventType, watchState, [], null).catch(() => {});
}

function resolveNativeWatchNotifierBinary() {
  if (process.env.RELTIME_DISABLE_BIOMETRIC_UI === "1") return null;
  if (process.platform !== "darwin") return null;
  const candidates = [
    path.resolve(__dirname, "..", "Rel-Time Watch.app", "Contents", "MacOS", "RelTimeWatchNotifier"),
    path.resolve(__dirname, "..", "Rel-Time Sovereign.app", "Contents", "Resources", "Rel-Time Watch.app", "Contents", "MacOS", "RelTimeWatchNotifier"),
    path.join(PASSKEY_CONFIG_DIR, "Rel-Time Watch.app", "Contents", "MacOS", "RelTimeWatchNotifier"),
  ];
  return candidates.find((p) => fs.existsSync(p)) || null;
}

function verifyLocalHardwareBiometric(reason) {
  return new Promise((resolve) => {
    if (process.platform === "darwin") {
      const bin = resolveNativeWatchNotifierBinary();
      // Fail closed when native hardware biometric verifier is unavailable
      if (!bin) return resolve(false);
      execFile(
        bin,
        ["--verify-biometric", String(reason || "Verify Touch ID / Secure Enclave to Authorize Rel-Time Watch Action")],
        (err, stdout) => {
          resolve(!err && String(stdout || "").trim() === "APPROVED");
        }
      );
    } else if (process.platform === "win32") {
      if (process.env.RELTIME_DISABLE_BIOMETRIC_UI === "1") return resolve(false);
      // Require Windows Hello hardware/OS user consent verifier (UserConsentVerifier); fail closed if unavailable.
      const psScript = [
        "try {",
        "  Add-Type -AssemblyName System.Runtime.WindowsRuntime;",
        "  $asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0];",
        "  $null = [Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime];",
        "  $availOp = [Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync();",
        "  $availTask = $asTaskGeneric.MakeGenericMethod([Windows.Security.Credentials.UI.UserConsentVerifierAvailability]).Invoke($null, @($availOp));",
        "  $availTask.Wait();",
        "  if ($availTask.Result -ne [Windows.Security.Credentials.UI.UserConsentVerifierAvailability]::Available) { Write-Output 'UNAVAILABLE'; exit 1 }",
        "  $verOp = [Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync($env:RELTIME_BIO_REASON);",
        "  $verTask = $asTaskGeneric.MakeGenericMethod([Windows.Security.Credentials.UI.UserConsentVerificationResult]).Invoke($null, @($verOp));",
        "  $verTask.Wait();",
        "  if ($verTask.Result -eq [Windows.Security.Credentials.UI.UserConsentVerificationResult]::Verified) { Write-Output 'APPROVED'; exit 0 }",
        "  Write-Output 'REJECTED'; exit 1",
        "} catch { Write-Output 'UNAVAILABLE'; exit 1 }",
      ].join(" ");
      execFile(
        resolveWindowsPowerShellPath(),
        ["-NoProfile", "-Sta", "-Command", psScript],
        {
          env: {
            ...process.env,
            RELTIME_BIO_REASON: String(reason || "Verify Windows Hello to Authorize Rel-Time Watch Action"),
          },
        },
        (err, stdout) => {
          resolve(!err && String(stdout || "").trim() === "APPROVED");
        }
      );
    } else {
      // Fail closed on unsupported / headless platforms
      resolve(false);
    }
  });
}

function showNativeMacOsToast(title, message, reportPath = null) {
  if (process.platform !== "darwin") return;
  const bin = resolveNativeWatchNotifierBinary();
  if (!bin) return;
  execFile(bin, ["--toast", String(title || "REL-TIME WATCH"), String(message || "")], (err, stdout) => {
    if (!err && (stdout || "").trim() === "OPEN_REPORT" && reportPath) {
      openSystemBrowser(reportPath);
    }
  });
}

function triggerMacOsTamperNotification(redactedPath, tamperedFiles, reportPath) {
  if (process.platform !== "darwin") return;
  const firstFile = tamperedFiles[0] ? `${tamperedFiles[0].relative_path} (${tamperedFiles[0].reason})` : "File modified";
  const extra = tamperedFiles.length > 1 ? ` +${tamperedFiles.length - 1} more` : "";
  const safeMsg = `Tamper caught in ${redactedPath}: ${firstFile}${extra}. Bitcoin Crime Scene Receipt anchored.`;
  showNativeMacOsToast("🚨 REL-TIME WATCH // TAMPER DETECTED", safeMsg, reportPath);
}

function triggerInteractiveTamperAlert(watchState, tamperedFiles, reportPath) {
  const settings = loadSovereignSettings();
  const redactedPath = watchState.redacted_path || redactHomePath(watchState.target_path);

  try {
    const auditDir = path.join(PASSKEY_CONFIG_DIR, "audits");
    if (!fs.existsSync(auditDir)) fs.mkdirSync(auditDir, { recursive: true });
    if (reportPath) {
      fs.writeFileSync(path.join(auditDir, "latest-breach-report-path.txt"), reportPath, "utf8");
    }
  } catch (e) {}

  if (settings.auto_open_browser_report && reportPath) {
    openSystemBrowser(reportPath);
  }

  if (settings.interactive_popup_resolve === false) {
    triggerMacOsTamperNotification(redactedPath, tamperedFiles, reportPath);
    return;
  }

  const firstFile = tamperedFiles[0]
    ? `${tamperedFiles[0].relative_path} [${tamperedFiles[0].reason}]`
    : "Protected artifact modified";
  const extraCount = tamperedFiles.length > 1 ? ` (+${tamperedFiles.length - 1} more files)` : "";
  const receiptShort = watchState.breach_receipt_hash
    ? `${watchState.breach_receipt_hash.slice(0, 10)}…${watchState.breach_receipt_hash.slice(-6)}`
    : "Anchored";

  if (process.platform === "darwin") {
    const bin = resolveNativeWatchNotifierBinary();
    if (!bin) return;
    const requireBio = settings.require_biometric_on_resolve !== false;
    const alertArgs = ["--alert", String(redactedPath), `${firstFile}${extraCount}`, String(receiptShort)];
    if (!requireBio) {
      alertArgs.push("--no-biometric");
    }
    execFile(
      bin,
      alertArgs,
      async (err, stdout) => {
        if (err) return;
        const choice = (stdout || "").trim();
        if (choice === "RESOLVE") {
          try {
            await executeTool(
              "reltime_watch",
              {
                action: "resolve",
                watch_id: watchState.watch_id,
                api_key: watchState.api_key,
              },
              { trustedBiometric: true }
            );
            showNativeMacOsToast(
              "✓ REL-TIME WATCH // BASELINE RE-SEALED",
              "Biometric custody verified. Updated SHA-256 baseline anchored to Bitcoin Layer 1.",
              reportPath
            );
          } catch (e) {}
        } else if (choice === "SNOOZE" || choice.startsWith("SNOOZE:")) {
          try {
            const spec = choice.startsWith("SNOOZE:") ? choice.slice("SNOOZE:".length).trim() : "end_of_day";
            let untilMs = 0;
            let label = "Until End of Day (11:59 PM)";
            if (spec === "end_of_day" || spec === "-1") {
              const eod = new Date();
              eod.setHours(23, 59, 59, 999);
              untilMs = Math.max(eod.getTime(), Date.now() + 60 * 60 * 1000);
              label = "Until End of Day (11:59 PM)";
            } else {
              const mins = Math.max(15, Number(spec) || 240);
              untilMs = Date.now() + mins * 60 * 1000;
              label = mins >= 60 ? `${Math.round(mins / 60)}h` : `${mins}m`;
            }
            const fresh = loadLocalWatchState(watchState.watch_id) || watchState;
            fresh.snoozed_until_ms = untilMs;
            fresh.snooze_label = label;
            fresh.status = "armed";
            fresh.breach_incident_open = false;
            fresh.tampered_files = [];
            saveLocalWatchState(fresh);
            showNativeMacOsToast(
              `⏸ REL-TIME WATCH // SNOOZED (${label.toUpperCase()})`,
              `Biometric custody verified. Tripwire alerts paused (${label}) on ${redactedPath}; will auto-reseal when snooze completes.`,
              reportPath
            );
          } catch (e) {}
        } else if (choice === "OPEN_REPORT" && reportPath) {
          openSystemBrowser(reportPath);
        }
      }
    );
  } else if (process.platform === "win32") {
    const requireBio = settings.require_biometric_on_resolve !== false;
    const winMsg = `Target: ${redactedPath} | Modified: ${firstFile}${extraCount}. Click YES to Resolve & Re-Seal to Bitcoin (requires Windows Hello / Passkey), NO to Snooze 30m, or CANCEL to Open Forensic Report.`;
    const psScript =
      "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.MessageBox]::Show($env:RELTIME_ALERT_MSG, 'REL-TIME WATCH // TAMPER DETECTED', 'YesNoCancel', 'Warning')";
    execFile(
      resolveWindowsPowerShellPath(),
      ["-NoProfile", "-Sta", "-Command", psScript],
      { env: { ...process.env, RELTIME_ALERT_MSG: winMsg } },
      async (err, stdout) => {
        if (err) return;
        const ans = (stdout || "").trim();
        if (ans === "Yes") {
          try {
            if (requireBio) {
              const helloOk = await verifyLocalHardwareBiometric(
                `Verify Windows Hello to Resolve & Re-Seal ${redactedPath}`
              );
              if (!helloOk) {
                // Fail closed: route owner to Command Center Passkey verification instead of resolving via clickable dialog
                openSystemBrowser("https://rel-time.com/dashboard");
                return;
              }
            }
            await executeTool(
              "reltime_watch",
              {
                action: "resolve",
                watch_id: watchState.watch_id,
                api_key: watchState.api_key,
              },
              { trustedBiometric: true }
            );
          } catch (e) {}
        } else if (ans === "No") {
          if (requireBio) {
            const helloOk = await verifyLocalHardwareBiometric(
              `Verify Windows Hello to Snooze Rel-Time Watch on ${redactedPath}`
            );
            if (!helloOk) {
              openSystemBrowser("https://rel-time.com/dashboard");
              return;
            }
          }
          const fresh = loadLocalWatchState(watchState.watch_id) || watchState;
          fresh.snoozed_until_ms = Date.now() + 30 * 60 * 1000;
          fresh.status = "armed";
          fresh.breach_incident_open = false;
          saveLocalWatchState(fresh);
        } else if (ans === "Cancel" && reportPath) {
          openSystemBrowser(reportPath);
        }
      }
    );
  }
}

async function dispatchOutboundAlertChannels(eventType, watchState, tamperedFiles = [], receiptHash = null, customSettings = null) {
  const settings = customSettings || loadSovereignSettings();
  if (eventType === "breach" && settings.notify_on_breach === false) return { dispatched: [] };
  if (eventType === "node_dark" && settings.notify_on_node_dark === false) return { dispatched: [] };
  if (eventType === "auto_seal" && !settings.notify_on_auto_seal) return { dispatched: [] };

  const redactedPath = watchState?.redacted_path || redactHomePath(watchState?.target_path || "~/guarded-vault");
  const hostName = watchState?.host_name || os.hostname() || "sovereign-node";
  const watchId = watchState?.watch_id || "wtc_test_01";
  const verifyUrl = receiptHash
    ? `https://rel-time.com/verify?t=${receiptHash}`
    : "https://rel-time.com/dashboard";
  const dashboardUrl = "https://rel-time.com/dashboard";

  let headline = "🚨 REL-TIME WATCH // <2MS TAMPER BREACH DETECTED";
  let summaryLines = [];
  if (eventType === "test") {
    headline = "⚡ REL-TIME WATCH // SOVEREIGN CHANNEL VERIFICATION TEST";
    summaryLines = [
      `• *Status:* Outbound Cryptographic Alert Channel Connected`,
      `• *Host Node:* \`${hostName}\``,
      `• *Guarded Path:* \`${redactedPath}\``,
      `• *Privacy Guarantee:* Zero-Knowledge (0 raw file bytes leave your hardware)`,
    ];
  } else if (eventType === "node_dark") {
    headline = "⚠️ REL-TIME WATCH // 60S DEAD MAN'S SWITCH (NODE DARK)";
    summaryLines = [
      `• *Incident:* Sentinel heartbeat stopped responding (>60s silence)`,
      `• *Watch ID:* \`${watchId}\` on \`${hostName}\``,
      `• *Guarded Path:* \`${redactedPath}\``,
      `• *Action:* Inspect node status in Sovereign Command (${dashboardUrl})`,
    ];
  } else if (eventType === "auto_seal") {
    headline = "✓ REL-TIME WATCH // CHRONICLER CHECKPOINT SEALED";
    summaryLines = [
      `• *Watch ID:* \`${watchId}\` (\`${hostName}\`)`,
      `• *Guarded Path:* \`${redactedPath}\``,
      `• *Total Chronicled:* \`${watchState?.auto_sealed_count || 1}\` files anchored to Bitcoin L1`,
    ];
  } else if (eventType === "credits_exhausted") {
    headline = "⚠️ REL-TIME WATCH // 0 HASH CREDITS (SEALING PAUSED)";
    summaryLines = [
      `• *Status:* Hash Credits depleted (0 remaining) — Bitcoin L1 sealing is paused`,
      `• *Watch ID:* \`${watchId}\` (\`${hostName}\`)`,
      `• *Guarded Path:* \`${redactedPath}\``,
      `• *Protection:* Local <2ms tamper monitoring remains active; staged files will anchor automatically once topped up`,
      `• *Action:* Zero-rotation top-up in Sovereign Command Center (${dashboardUrl})`,
    ];
  } else if (eventType === "promo_expired") {
    headline = "⚠️ REL-TIME WATCH // 30-DAY LAUNCH PASS EXPIRED";
    summaryLines = [
      `• *Status:* Your 30-day Launch Pass has expired — Bitcoin L1 sealing and Watch heartbeats are paused`,
      `• *Watch ID:* \`${watchId}\` (\`${hostName}\`)`,
      `• *Guarded Path:* \`${redactedPath}\``,
      `• *Action:* Upgrade this exact API key in 1 click (zero key rotation, all Watches & history preserved): ${dashboardUrl}`,
    ];
  } else {
    const fileBullets = tamperedFiles.slice(0, 5).map((f) => {
      const vec = f.write_vector ? ` · ${f.write_vector}` : "";
      const delta = f.size_delta_human ? ` (${f.size_delta_human})` : "";
      return `  ◦ \`${f.relative_path}\` — *${f.reason}*${delta}${vec}`;
    });
    summaryLines = [
      `• *Watch ID:* \`${watchId}\` on host \`${hostName}\``,
      `• *Guarded Path:* \`${redactedPath}\` (\`${watchState?.mode === "vault_lock" ? "watcher" : "chronicler"}\`)`,
      `• *Compromised Files (${tamperedFiles.length}):*`,
      ...fileBullets,
      `• *Crime Scene Receipt SHA-256:* \`${receiptHash || "PENDING"}\``,
      `• *Verify on Bitcoin L1:* ${verifyUrl}`,
    ];
  }

  const fullText = `${headline}\n${summaryLines.join("\n")}`;
  const dispatched = [];
  const errors = [];

  // 0. Email (Instant Forensic Alert via Resend or Cloud Relay)
  if (settings.alert_email && settings.alert_email.includes("@")) {
    const recipient = settings.alert_email.trim();
    const subject = headline.replace(/[🚨⚡⚠️✓]/g, "").trim();
    const cleanText = fullText.replace(/\*/g, "");
    try {
      if (process.env.RESEND_API_KEY) {
        const emailRes = await fetch("https://api.resend.com/emails", {
          method: "POST",
          redirect: "error",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${process.env.RESEND_API_KEY.trim()}`,
          },
          body: JSON.stringify({
            from: "Rel-Time Watch Sentinel <alerts@rel-time.com>",
            to: [recipient],
            subject,
            text: cleanText,
          }),
        });
        if (emailRes.ok) dispatched.push("email");
        else errors.push(`email: HTTP ${emailRes.status}`);
      } else {
        const authKey = (watchState?.api_key || loadSavedApiKey() || "").trim();
        if (authKey) {
          const relayRes = await fetch(`${API_BASE}/watches/test-channel`, {
            method: "POST",
            redirect: "error",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${authKey}`,
            },
            body: JSON.stringify({
              channel: "email",
              settings,
              subject,
              text: cleanText,
            }),
          });
          const relayData = await relayRes.json().catch(() => ({}));
          if (relayRes.ok && Array.isArray(relayData.dispatched) && relayData.dispatched.includes("email")) {
            dispatched.push("email");
          } else if (Array.isArray(relayData.errors) && relayData.errors.length > 0) {
            errors.push(...relayData.errors);
          } else {
            errors.push(`email relay HTTP ${relayRes.status}`);
          }
        } else {
          errors.push("email: API key required for cloud relay");
        }
      }
    } catch (e) {
      errors.push(`email: ${e.message}`);
    }
  }

  // 1. Slack Incoming Webhook
  if (settings.slack_webhook_url) {
    const safeSlackUrl = await validateSafeWebhookUrlAsync(settings.slack_webhook_url);
    if (!safeSlackUrl) {
      errors.push("slack: blocked unsafe or non-HTTPS webhook URL");
    } else {
      try {
        const slackRes = await fetch(safeSlackUrl, {
          method: "POST",
          redirect: "error",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            text: fullText,
            blocks: [
              {
                type: "header",
                text: { type: "plain_text", text: headline.slice(0, 145) },
              },
              {
                type: "section",
                text: { type: "mrkdwn", text: summaryLines.join("\n") },
              },
              {
                type: "actions",
                elements: [
                  {
                    type: "button",
                    text: { type: "plain_text", text: "Open Sovereign Command ↗" },
                    url: dashboardUrl,
                  },
                  {
                    type: "button",
                    text: { type: "plain_text", text: "Verify Crime Scene Receipt ↗" },
                    url: verifyUrl,
                  },
                ],
              },
            ],
          }),
        });
        if (slackRes.ok) dispatched.push("slack");
        else errors.push(`slack: HTTP ${slackRes.status}`);
      } catch (e) {
        errors.push(`slack: ${e.message}`);
      }
    }
  }

  // 2. Discord / Microsoft Teams Compatible Webhook
  if (settings.discord_webhook_url) {
    const safeDiscordUrl = await validateSafeWebhookUrlAsync(settings.discord_webhook_url);
    if (!safeDiscordUrl) {
      errors.push("discord: blocked unsafe or non-HTTPS webhook URL");
    } else {
      try {
        const discRes = await fetch(safeDiscordUrl, {
          method: "POST",
          redirect: "error",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username: "Rel-Time Watch Sentinel",
            content: fullText,
          }),
        });
        if (discRes.ok) dispatched.push("discord");
        else errors.push(`discord: HTTP ${discRes.status}`);
      } catch (e) {
        errors.push(`discord: ${e.message}`);
      }
    }
  }

  // 3. Telegram Bot API
  if (settings.telegram_bot_token && settings.telegram_chat_id) {
    const tgToken = String(settings.telegram_bot_token).trim();
    if (!/^[0-9]{6,15}:[A-Za-z0-9_-]{20,80}$/.test(tgToken)) {
      errors.push("telegram: invalid bot token format");
    } else {
      try {
        const tgUrl = `https://api.telegram.org/bot${tgToken}/sendMessage`;
        const tgRes = await fetch(tgUrl, {
          method: "POST",
          redirect: "error",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            chat_id: String(settings.telegram_chat_id).trim(),
            text: fullText.replace(/\*/g, ""),
            disable_web_page_preview: true,
          }),
        });
        if (tgRes.ok) dispatched.push("telegram");
        else errors.push(`telegram: HTTP ${tgRes.status}`);
      } catch (e) {
        errors.push(`telegram: ${e.message}`);
      }
    }
  }

  // 4. Enterprise SIEM / PagerDuty / Splunk JSON Webhook
  if (settings.siem_webhook_url) {
    const safeSiemUrl = await validateSafeWebhookUrlAsync(settings.siem_webhook_url);
    if (!safeSiemUrl) {
      errors.push("siem: blocked unsafe or non-HTTPS webhook URL");
    } else {
      try {
        const siemRes = await fetch(safeSiemUrl, {
          method: "POST",
          redirect: "error",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            protocol: "REL-TIME-WATCH-SIEM-EVENT",
            version: "2.6",
            event_type: eventType,
            timestamp_utc: new Date().toISOString(),
            watch_id: watchId,
            host_name: hostName,
            target_path: redactedPath,
            guard_mode: watchState?.mode || "vault_lock",
            breach_receipt_sha256: receiptHash,
            verify_url: verifyUrl,
            tampered_files: tamperedFiles,
          }),
        });
        if (siemRes.ok) dispatched.push("siem");
        else errors.push(`siem: HTTP ${siemRes.status}`);
      } catch (e) {
        errors.push(`siem: ${e.message}`);
      }
    }
  }

  // 5. Custom Dead Man's Switch / Sovereign Heartbeat URL (trips /fail immediately on breach)
  if (settings.dead_mans_switch_url) {
    const safeDmsUrl = await validateSafeWebhookUrlAsync(settings.dead_mans_switch_url);
    if (!safeDmsUrl) {
      errors.push("dms: blocked unsafe or non-HTTPS webhook URL");
    } else {
      try {
        const baseDms = safeDmsUrl.replace(/\/+$/, "");
        const targetUrl = eventType === "breach" || eventType === "node_dark" ? `${baseDms}/fail` : baseDms;
        const dmsRes = await fetch(targetUrl, {
          method: "POST",
          redirect: "error",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            protocol: "REL-TIME-WATCH-HEARTBEAT-PULSE",
            version: "2.6",
            event_type: eventType,
            status: eventType === "breach" ? "tamper_detected" : "armed",
            timestamp_utc: new Date().toISOString(),
            watch_id: watchId,
            host_name: hostName,
            breach_receipt_sha256: receiptHash,
          }),
        });
        if (dmsRes.ok) {
          dispatched.push("dms");
        } else {
          const fallbackRes = await fetch(baseDms, { method: "GET", redirect: "error" });
          if (fallbackRes.ok) dispatched.push("dms");
          else errors.push(`dms: HTTP ${dmsRes.status}`);
        }
      } catch (e) {
        errors.push(`dms: ${e.message}`);
      }
    }
  }

  return { dispatched, errors };
}

function formatModeRwx(mode) {
  const perms = ["---", "--x", "-w-", "-wx", "r--", "r-x", "rw-", "rwx"];
  const u = perms[(mode >> 6) & 7];
  const g = perms[(mode >> 3) & 7];
  const o = perms[mode & 7];
  return `${u}${g}${o}`;
}

function extractFileForensicStat(filePath) {
  try {
    const st = fs.statSync(filePath);
    const modeOctal = "0" + (st.mode & 0o777).toString(8).padStart(3, "0");
    const modeRwx = formatModeRwx(st.mode & 0o777);
    let userLabel = st.uid !== undefined ? `uid:${st.uid}` : "local";
    try {
      const uInfo = os.userInfo();
      if (uInfo && uInfo.uid === st.uid && uInfo.username) {
        userLabel = `uid:${st.uid} (${uInfo.username})`;
      } else if (st.uid === 0) {
        userLabel = "uid:0 (root)";
      }
    } catch (e) {}
    return {
      size_bytes: st.size,
      ino: st.ino || null,
      nlink: st.nlink ?? 1,
      mode_octal: modeOctal,
      mode_rwx: modeRwx,
      uid: st.uid,
      gid: st.gid,
      owner_label: userLabel,
      mtime_utc: st.mtime ? st.mtime.toISOString().replace(".000Z", "Z") : null,
      ctime_utc: st.ctime ? st.ctime.toISOString().replace(".000Z", "Z") : null,
    };
  } catch (e) {
    return null;
  }
}

function formatByteDeltaHuman(expectedBytes, actualBytes, reason) {
  const fmt = (b) => {
    if (b === null || b === undefined) return "—";
    if (b < 1024) return `${b} B`;
    if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
    return `${(b / (1024 * 1024)).toFixed(2)} MB`;
  };
  if (reason === "DELETED" || actualBytes === null || actualBytes === undefined) {
    return expectedBytes !== null && expectedBytes !== undefined
      ? `${fmt(expectedBytes)} → 0 B (WIPED)`
      : "0 B (DELETED)";
  }
  if (reason === "UNANCHORED_NEW_FILE" || expectedBytes === null || expectedBytes === undefined) {
    return `+${fmt(actualBytes)} (NEW FILE)`;
  }
  const diff = Number(actualBytes) - Number(expectedBytes);
  const diffStr = diff === 0 ? "±0 B" : diff > 0 ? `+${diff.toLocaleString()} B` : `${diff.toLocaleString()} B`;
  return `${fmt(expectedBytes)} → ${fmt(actualBytes)} (${diffStr})`;
}

function loadHostHardwareIdentity(watchState) {
  let hwPub = watchState?.signer_public_key || null;
  let custodyProvider = watchState?.biometric
    ? "FIDO2 / WebAuthn Hardware Passkey"
    : process.platform === "darwin"
    ? "macOS Keychain + Apple Secure Enclave"
    : process.platform === "win32"
    ? "Windows DPAPI Hardware Credential Vault"
    : "OS Local Vault (0600)";

  try {
    const idFile = path.join(PASSKEY_CONFIG_DIR, "sovereign-identity.json");
    if (fs.existsSync(idFile)) {
      const idObj = JSON.parse(fs.readFileSync(idFile, "utf8"));
      if (!hwPub && idObj.ed25519_pub) hwPub = idObj.ed25519_pub;
      if (idObj.custody) custodyProvider = idObj.custody;
    }
  } catch (e) {}

  return {
    host_name: watchState?.host_name || os.hostname() || "sovereign-node",
    os_kernel: `${os.type()} ${os.release()} (${process.platform}/${process.arch})`,
    hardware_pubkey: hwPub || "SOVEREIGN_HOST_NODE",
    custody_provider: custodyProvider,
  };
}

function archiveCrimeSceneReceipt(watchState, tamperedFiles, receiptPayloadObj, reportHtml) {
  try {
    const auditDir = path.join(PASSKEY_CONFIG_DIR, "audits");
    const archiveDir = path.join(auditDir, "crime-scene-receipts");
    if (!fs.existsSync(archiveDir)) {
      fs.mkdirSync(archiveDir, { recursive: true });
    }
    const tsSlug = (receiptPayloadObj.detected_at_utc || new Date().toISOString())
      .replace(/[:.]/g, "-")
      .replace("Z", "Z");
    const baseSlug = `crime-scene-${tsSlug}-${watchState.watch_id}`;
    const htmlArchivePath = path.join(archiveDir, `${baseSlug}.html`);
    const jsonArchivePath = path.join(archiveDir, `${baseSlug}.json`);

    fs.writeFileSync(htmlArchivePath, reportHtml, "utf8");
    fs.writeFileSync(jsonArchivePath, JSON.stringify(receiptPayloadObj, null, 2), "utf8");

    const indexPath = path.join(auditDir, "crime-scene-index.json");
    let existingIndex = [];
    if (fs.existsSync(indexPath)) {
      try {
        existingIndex = JSON.parse(fs.readFileSync(indexPath, "utf8"));
        if (!Array.isArray(existingIndex)) existingIndex = [];
      } catch (e) {
        existingIndex = [];
      }
    }

    const entry = {
      incident_id: baseSlug,
      watch_id: watchState.watch_id,
      target_path: watchState.redacted_path || redactHomePath(watchState.target_path),
      host_name: watchState.host_name || os.hostname(),
      mode: watchState.mode || "vault_lock",
      breach_receipt_hash: watchState.breach_receipt_hash,
      detected_at_utc: receiptPayloadObj.detected_at_utc,
      compromised_count: tamperedFiles.length,
      summary_files: tamperedFiles.slice(0, 5).map((f) => ({
        relative_path: f.relative_path,
        reason: f.reason,
        size_delta_human: f.size_delta_human || null,
        write_vector: f.write_vector || null,
      })),
      html_report_path: htmlArchivePath,
      json_receipt_path: jsonArchivePath,
      verify_url: `https://rel-time.com/verify?t=${watchState.breach_receipt_hash}`,
    };

    const filtered = existingIndex.filter((x) => x.breach_receipt_hash !== entry.breach_receipt_hash);
    filtered.unshift(entry);
    const kept = filtered.slice(0, 200);
    const pruned = filtered.slice(200);
    for (const old of pruned) {
      for (const oldPath of [old && old.html_report_path, old && old.json_receipt_path]) {
        if (typeof oldPath === "string" && oldPath.startsWith(archiveDir + path.sep)) {
          try {
            if (fs.existsSync(oldPath)) fs.unlinkSync(oldPath);
          } catch {}
        }
      }
    }
    writeAtomicFileSync(indexPath, JSON.stringify(kept, null, 2), 0o600);
    return entry;
  } catch (e) {
    return null;
  }
}

function generateWatchBreachHtml(watchState, tamperedFiles, receiptPayloadObj = null) {
  const nowIso = (receiptPayloadObj && receiptPayloadObj.detected_at_utc) || new Date().toISOString().replace(".000Z", "Z");
  const receiptHash = watchState.breach_receipt_hash || "PENDING_ANCHOR";
  const isVault = watchState.mode === "vault_lock" || watchState.mode === "watcher";
  const guardModeTitle = isVault ? "WATCHER" : "CHRONICLER";
  const guardModeSub = isVault ? "HEMISPHERE 01 // STRICT STATIC GUARD (watcher)" : "HEMISPHERE 02 // LIVING MEMORY SEAL (chronicler)";
  const guardModeColor = isVault ? "var(--emerald)" : "var(--solar-orange)";
  const receiptShort =
    receiptHash && receiptHash !== "PENDING_ANCHOR"
      ? `${receiptHash.slice(0, 10)}…${receiptHash.slice(-6)}`
      : "PENDING";

  const hostAttest = (receiptPayloadObj && receiptPayloadObj.host_attestation) || loadHostHardwareIdentity(watchState);
  const hwKeyShort =
    hostAttest.hardware_pubkey && hostAttest.hardware_pubkey.length > 20
      ? `${hostAttest.hardware_pubkey.slice(0, 14)}…${hostAttest.hardware_pubkey.slice(-10)}`
      : hostAttest.hardware_pubkey;

  const fullReceiptJson = JSON.stringify(
    receiptPayloadObj || {
      protocol: "REL-TIME-WATCH-CRIME-SCENE-RECEIPT",
      version: "2.0",
      breach_receipt_sha256: receiptHash,
      watch_id: watchState.watch_id,
      target_path: watchState.redacted_path,
      guard_mode: watchState.mode,
      detected_at_utc: nowIso,
      host_attestation: hostAttest,
      tampered_files: tamperedFiles,
    },
    null,
    2
  );

  const rowsHtml = tamperedFiles
    .map((f, idx) => {
      const detectedIso = new Date((f.detected_at || Date.now() / 1000) * 1000)
        .toISOString()
        .replace(".000Z", "Z");
      const baselineStr = f.expected_sha256
        ? `${escapeHtml(f.expected_sha256.slice(0, 14))}…${escapeHtml(f.expected_sha256.slice(-8))}`
        : "— (NOT IN BASELINE)";
      const actualStr =
        f.reason === "RENAMED" && f.actual_sha256
          ? `${escapeHtml(f.actual_sha256.slice(0, 14))}…${escapeHtml(f.actual_sha256.slice(-8))}`
          : f.actual_sha256
          ? `${escapeHtml(f.actual_sha256.slice(0, 14))}…${escapeHtml(f.actual_sha256.slice(-8))}`
          : "— (UNLINKED FROM DISK)";

      const writeVector = f.write_vector || (f.reason === "DELETED" ? "UNLINKED FROM INODE TABLE" : f.reason === "UNANCHORED_NEW_FILE" ? "NEW INODE ALLOCATED" : "SYSCALL WRITE / MODIFIED");
      const sizeDelta = f.size_delta_human || (f.reason === "DELETED" ? "WIPED (0 B)" : "—");
      const posixMeta = f.posix_meta || "mode 0644 · local";
      const kernelMtime = f.mtime_utc || detectedIso;

      return `
      <tr>
        <td class="mono muted">${String(idx + 1).padStart(2, "0")}</td>
        <td>
          <div class="mono" style="font-weight:700;color:var(--text);font-size:12.5px">${escapeHtml(f.relative_path)}</div>
          <div class="mono" style="font-size:10.5px;color:var(--text-secondary);margin-top:3px">${escapeHtml(writeVector)}</div>
        </td>
        <td>
          <span class="status-pill status-pill-alert">
            <span class="dot dot-alert"></span>
            <span>${escapeHtml(f.reason)}</span>
          </span>
        </td>
        <td>
          <div class="mono" style="font-weight:600;color:var(--text)">${escapeHtml(sizeDelta)}</div>
          <div class="mono muted" style="font-size:10.5px;margin-top:3px">${escapeHtml(posixMeta)}</div>
        </td>
        <td class="mono" style="color:var(--text-secondary)" title="${escapeHtml(f.expected_sha256 || "")}">${baselineStr}</td>
        <td class="mono" style="color:var(--crimson);font-weight:700" title="${escapeHtml(f.actual_sha256 || "")}">${actualStr}</td>
        <td style="text-align:right">
          <div class="mono" style="color:var(--text);font-weight:600">${escapeHtml(detectedIso)}</div>
          <div class="mono muted" style="font-size:10.5px;margin-top:3px">mtime: ${escapeHtml(kernelMtime)}</div>
        </td>
      </tr>`;
    })
    .join("");

  return `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>[ REL-TIME ] — Instant Bitcoin Crime Scene Receipt (${escapeHtml(watchState.redacted_path)})</title>
  <style>
    :root {
      --bg: #050507;
      --bg-gradient: radial-gradient(ellipse 90% 55% at 50% 0%, rgba(238, 49, 9, 0.20) 0%, rgba(239, 68, 68, 0.08) 45%, rgba(0, 0, 0, 0) 80%);
      --panel: #08080c;
      --panel-alt: #0a0a0d;
      --border: rgba(255, 255, 255, 0.08);
      --border-subtle: rgba(255, 255, 255, 0.06);
      --border-strong: rgba(251, 146, 60, 0.45);
      --panel-shadow: 0 20px 50px rgba(0, 0, 0, 0.65);
      --text: #fafafa;
      --text-secondary: #a1a1aa;
      --muted: #71717a;
      --solar-crimson: #ee3109;
      --solar-orange: #f97316;
      --solar-amber: #fbbf24;
      --solar-gold: #fcd34d;
      --emerald: #10b981;
      --crimson: #ef4444;
      --tag-bg: rgba(255, 255, 255, 0.04);
      --row-hover: rgba(255, 255, 255, 0.02);
      --sunset-gradient: linear-gradient(90deg, #ee3109 0%, #f97316 50%, #fbbf24 100%);
      --breach-title-gradient: linear-gradient(90deg, #ee3109 0%, #ef4444 50%, #fb923c 100%);
      --grid-line: rgba(255, 255, 255, 0.025);
    }
    html[data-theme="light"] {
      --bg: #faf6f0;
      --bg-gradient: radial-gradient(ellipse 75% 50% at 50% 0%, rgba(238, 49, 9, 0.08) 0%, rgba(251, 191, 36, 0.05) 50%, transparent 80%);
      --panel: #ffffff;
      --panel-alt: #f3ebe0;
      --border: rgba(10, 10, 12, 0.10);
      --border-subtle: rgba(10, 10, 12, 0.07);
      --border-strong: rgba(238, 49, 9, 0.45);
      --panel-shadow: 0 8px 28px rgba(10, 10, 12, 0.05);
      --text: #0a0a0c;
      --text-secondary: #3d352e;
      --muted: #71717a;
      --solar-crimson: #c82806;
      --solar-orange: #ea580c;
      --solar-amber: #d97706;
      --solar-gold: #b45309;
      --emerald: #047857;
      --crimson: #dc2626;
      --tag-bg: #f3ebe0;
      --row-hover: rgba(10, 10, 12, 0.02);
      --sunset-gradient: linear-gradient(90deg, #ee3109 0%, #f97316 50%, #fbbf24 100%);
      --breach-title-gradient: linear-gradient(90deg, #c82806 0%, #dc2626 50%, #ea580c 100%);
      --grid-line: rgba(10, 10, 12, 0.03);
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      padding: 28px 28px 72px;
      background-color: var(--bg);
      background-image:
        var(--bg-gradient),
        linear-gradient(to right, var(--grid-line) 1px, transparent 1px),
        linear-gradient(to bottom, var(--grid-line) 1px, transparent 1px);
      background-size: 100% 100%, 64px 64px, 64px 64px;
      background-repeat: no-repeat, repeat, repeat;
      color: var(--text);
      font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      font-size: 13px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
      transition: background-color 0.2s ease, color 0.2s ease;
    }
    .container { max-width: 1540px; margin: 0 auto; }
    .mono {
      font-family: "Geist Mono", "Fira Code", "JetBrains Mono", "SF Mono", Menlo, Consolas, monospace;
      font-variant-numeric: tabular-nums;
      font-size: 12px;
    }
    .muted { color: var(--muted); }

    /* Top Brand Bar */
    .brand-bar {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      padding-bottom: 18px;
      margin-bottom: 22px;
      border-bottom: 1px solid var(--border);
    }
    .brand-left {
      display: flex;
      align-items: center;
      gap: 14px;
    }
    .wordmark {
      font-size: 15px;
      font-weight: 900;
      letter-spacing: 0.14em;
      color: var(--text);
    }
    .wordmark .bracket { color: var(--solar-orange); }
    .brand-divider {
      width: 1px;
      height: 16px;
      background: var(--border);
    }
    .brand-eyebrow {
      font-size: 10.5px;
      font-weight: 700;
      letter-spacing: 0.22em;
      text-transform: uppercase;
      color: var(--solar-orange);
    }

    /* Dual-Pill Capsule System */
    .actions-bar {
      display: flex;
      flex-wrap: wrap;
      gap: 9px;
      align-items: center;
    }
    .pill-sunset {
      background: var(--sunset-gradient);
      color: #000000;
      border: none;
      border-radius: 9999px;
      padding: 9px 18px;
      font-family: "Geist Mono", "Fira Code", monospace;
      font-size: 11px;
      font-weight: 900;
      letter-spacing: 0.14em;
      text-transform: uppercase;
      cursor: pointer;
      text-decoration: none;
      box-shadow: 0 0 28px rgba(238, 49, 9, 0.35);
      transition: all 0.15s ease;
    }
    .pill-sunset:hover { transform: translateY(-1px); opacity: 0.94; }
    .pill-obsidian {
      background: var(--panel-alt);
      color: var(--text);
      border: 1px solid var(--border-strong);
      border-radius: 9999px;
      padding: 8px 16px;
      font-family: "Geist Mono", "Fira Code", monospace;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.12em;
      text-transform: uppercase;
      cursor: pointer;
      text-decoration: none;
      transition: all 0.15s ease;
    }
    .pill-obsidian:hover {
      border-color: var(--solar-gold);
      color: var(--solar-gold);
    }

    /* Hero Masthead (Unboxed 2px Left Crimson Accent Bar) */
    .masthead {
      background: var(--panel);
      border: 1px solid var(--border);
      border-left: 3px solid var(--crimson);
      border-radius: 16px;
      box-shadow: var(--panel-shadow);
      padding: 28px 32px;
      margin-bottom: 18px;
      position: relative;
      overflow: hidden;
    }
    .eyebrow-badge {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 4px 11px;
      border-radius: 9999px;
      background: rgba(239, 68, 68, 0.10);
      border: 1px solid rgba(239, 68, 68, 0.32);
      font-size: 10px;
      font-weight: 800;
      letter-spacing: 0.22em;
      text-transform: uppercase;
      color: var(--crimson);
      margin-bottom: 12px;
    }
    .eyebrow-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: var(--crimson);
      box-shadow: 0 0 8px var(--crimson);
    }
    .hero-title-row {
      display: flex;
      align-items: center;
      gap: 14px;
    }
    @keyframes spinBreach {
      from { transform: rotate(0deg); }
      to { transform: rotate(360deg); }
    }
    .watch-sun-breach {
      width: 30px;
      height: 30px;
      flex-shrink: 0;
      animation: spinBreach 0.75s linear infinite;
      filter: drop-shadow(0 0 10px rgba(239, 68, 68, 0.55));
    }
    h1 {
      font-size: 28px;
      font-weight: 900;
      letter-spacing: -0.03em;
      line-height: 1.12;
      color: var(--text);
    }
    .title-sunset {
      background: var(--breach-title-gradient);
      -webkit-background-clip: text;
      background-clip: text;
      color: transparent;
    }
    .masthead-desc {
      margin-top: 10px;
      max-width: 920px;
      font-size: 13.5px;
      color: var(--text-secondary);
      line-height: 1.55;
    }
    .masthead-desc strong { color: var(--text); font-weight: 700; }

    /* 4-Column Telemetry Strip */
    .telemetry-strip {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 14px;
      box-shadow: var(--panel-shadow);
      overflow: hidden;
      margin-bottom: 18px;
    }
    @media (max-width: 960px) { .telemetry-strip { grid-template-columns: repeat(2, 1fr); } }
    @media (max-width: 560px) { .telemetry-strip { grid-template-columns: 1fr; } }
    .telemetry-cell {
      padding: 18px 22px;
      border-right: 1px solid var(--border-subtle);
      border-bottom: 1px solid var(--border-subtle);
    }
    .telemetry-cell:last-child { border-right: none; }
    .telemetry-label {
      font-size: 10px;
      font-weight: 800;
      text-transform: uppercase;
      letter-spacing: 0.20em;
      color: var(--muted);
      margin-bottom: 6px;
    }
    .telemetry-val {
      font-size: 23px;
      font-weight: 900;
      color: var(--text);
      letter-spacing: -0.02em;
      line-height: 1.2;
    }
    .telemetry-sub {
      font-size: 10.5px;
      color: var(--muted);
      margin-top: 5px;
    }
    .telemetry-sub a {
      color: var(--solar-gold);
      text-decoration: none;
      font-weight: 700;
    }
    .telemetry-sub a:hover { text-decoration: underline; }

    /* Section 01: Host & Cryptographic Custody Attestation Grid */
    .attest-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 14px;
      box-shadow: var(--panel-shadow);
      overflow: hidden;
      margin-bottom: 18px;
    }
    @media (max-width: 900px) { .attest-grid { grid-template-columns: 1fr; } }
    .attest-col {
      padding: 18px 24px;
      border-right: 1px solid var(--border-subtle);
    }
    .attest-col:last-child { border-right: none; }
    .attest-row {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      padding: 6px 0;
      border-bottom: 1px solid var(--border-subtle);
    }
    .attest-row:last-child { border-bottom: none; }

    /* Panels & Tables */
    .panel {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 14px;
      box-shadow: var(--panel-shadow);
      padding: 24px 28px;
      margin-bottom: 18px;
    }
    .panel-header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
      padding-bottom: 14px;
      border-bottom: 1px solid var(--border-subtle);
      margin-bottom: 16px;
    }
    .section-index {
      font-size: 10px;
      font-weight: 800;
      letter-spacing: 0.24em;
      text-transform: uppercase;
      color: var(--solar-orange);
      margin-bottom: 5px;
    }
    h2 {
      font-size: 18px;
      font-weight: 900;
      letter-spacing: -0.02em;
      color: var(--text);
    }
    .section-sub {
      margin-top: 4px;
      font-size: 12px;
      color: var(--text-secondary);
    }
    .dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      display: inline-block;
      flex-shrink: 0;
    }
    .dot-alert { background: var(--crimson); box-shadow: 0 0 6px var(--crimson); }
    .status-pill {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      padding: 4px 10px;
      border-radius: 6px;
      font-family: "Geist Mono", "Fira Code", monospace;
      font-size: 10px;
      font-weight: 800;
      letter-spacing: 0.10em;
      text-transform: uppercase;
      white-space: nowrap;
    }
    .status-pill-alert {
      border: 1px solid rgba(239, 68, 68, 0.35);
      background: rgba(239, 68, 68, 0.12);
      color: var(--crimson);
    }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; }
    th {
      text-align: left;
      padding: 11px 12px;
      font-family: "Geist Mono", "Fira Code", monospace;
      font-size: 10px;
      font-weight: 800;
      text-transform: uppercase;
      letter-spacing: 0.14em;
      color: var(--muted);
      background: var(--panel-alt);
      border-top: 1px solid var(--border-subtle);
      border-bottom: 1px solid var(--border-subtle);
      white-space: nowrap;
    }
    td {
      padding: 14px 12px;
      border-bottom: 1px solid var(--border-subtle);
      vertical-align: middle;
    }
    tr:hover td { background: var(--row-hover); }
    .resolve-grid {
      display: grid;
      grid-template-columns: 1fr auto;
      gap: 20px;
      align-items: center;
    }
    @media (max-width: 780px) { .resolve-grid { grid-template-columns: 1fr; } }
    .code-inline {
      font-family: "Geist Mono", "Fira Code", monospace;
      font-size: 11.5px;
      padding: 2px 8px;
      border-radius: 5px;
      background: var(--tag-bg);
      border: 1px solid var(--border);
      color: var(--solar-gold);
    }
    .brand-footer {
      margin-top: 26px;
      padding-top: 16px;
      border-top: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      font-size: 11px;
      color: var(--muted);
    }
    @media print {
      body { background: var(--bg) !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; padding: 10px; }
      .no-print { display: none !important; }
    }
  </style>
</head>
<body>
  <div class="container">
    <!-- Top Brand Navigation Bar -->
    <div class="brand-bar">
      <div class="brand-left">
        <div class="wordmark mono"><span class="bracket">[</span> REL-TIME <span class="bracket">]</span></div>
        <div class="brand-divider"></div>
        <div class="brand-eyebrow mono">SOVEREIGN COMMAND // ZK-FIM CRIME SCENE RECEIPT</div>
      </div>
      <div class="actions-bar no-print">
        <button id="themeToggleBtn" class="pill-obsidian" onclick="toggleTheme()">☀ Solar Daylight</button>
        <button class="pill-obsidian" onclick="downloadReceiptJson()">Download .JSON Receipt</button>
        <a class="pill-obsidian" href="https://rel-time.com/verify?t=${escapeHtml(receiptHash)}" target="_blank" rel="noopener">Verify on Bitcoin L1 ↗</a>
        <button class="pill-sunset" onclick="window.print()">Export PDF Receipt</button>
      </div>
    </div>

    <!-- Hero Incident Masthead -->
    <header class="masthead">
      <div class="eyebrow-badge mono">
        <span class="eyebrow-dot"></span>
        <span>REL-TIME WATCH // &lt;2MS OS-KERNEL TRIPWIRE BREACH</span>
      </div>
      <div class="hero-title-row">
        <svg class="watch-sun-breach" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
          <circle cx="12" cy="12" r="4.2" stroke="#EF4444" stroke-width="2.2" />
          <line x1="12" y1="2.2" x2="12" y2="5.2" stroke="#EF4444" stroke-width="2.2" stroke-linecap="round" />
          <line x1="12" y1="18.8" x2="12" y2="21.8" stroke="#EF4444" stroke-width="2.2" stroke-linecap="round" />
          <line x1="2.2" y1="12" x2="5.2" y2="12" stroke="#EF4444" stroke-width="2.2" stroke-linecap="round" />
          <line x1="18.8" y1="12" x2="21.8" y2="12" stroke="#EF4444" stroke-width="2.2" stroke-linecap="round" />
          <line x1="5.07" y1="5.07" x2="7.19" y2="7.19" stroke="#F87171" stroke-width="2.2" stroke-linecap="round" />
          <line x1="16.81" y1="16.81" x2="18.93" y2="18.93" stroke="#F87171" stroke-width="2.2" stroke-linecap="round" />
          <line x1="18.93" y1="5.07" x2="16.81" y2="7.19" stroke="#F87171" stroke-width="2.2" stroke-linecap="round" />
          <line x1="7.19" y1="16.81" x2="5.07" y2="18.93" stroke="#F87171" stroke-width="2.2" stroke-linecap="round" />
        </svg>
        <h1>Unauthorized File Modification <span class="title-sunset">Detected on Disk.</span></h1>
      </div>
      <p class="masthead-desc">
        Rel-Time Watch detected a cryptographic divergence between your local filesystem and your Bitcoin Layer 1 baseline in under 2ms. An immutable <strong>Instant Bitcoin Crime Scene Receipt</strong> has been hashed locally (<strong>0 bytes uploaded</strong>) and anchored to Bitcoin Mainnet before local logs could be altered.
      </p>
    </header>

    <!-- 4-Column Telemetry Strip -->
    <div class="telemetry-strip">
      <div class="telemetry-cell">
        <div class="telemetry-label mono">Tripwire Status</div>
        <div class="telemetry-val mono" style="color:var(--crimson)">TAMPER DETECTED</div>
        <div class="telemetry-sub mono">&lt;2MS KERNEL FSEVENTS / INOTIFY</div>
      </div>
      <div class="telemetry-cell">
        <div class="telemetry-label mono">Compromised Artifacts</div>
        <div class="telemetry-val mono" style="color:var(--crimson)">${tamperedFiles.length}</div>
        <div class="telemetry-sub mono">DIVERGED FROM BITCOIN L1 BASELINE</div>
      </div>
      <div class="telemetry-cell">
        <div class="telemetry-label mono">Guard Mode</div>
        <div class="telemetry-val mono" style="color:${guardModeColor}">${escapeHtml(guardModeTitle)}</div>
        <div class="telemetry-sub mono">${escapeHtml(guardModeSub)}</div>
      </div>
      <div class="telemetry-cell">
        <div class="telemetry-label mono">Crime Scene Receipt</div>
        <div class="telemetry-val mono" style="color:var(--solar-gold)" title="${escapeHtml(receiptHash)}">${escapeHtml(receiptShort)}</div>
        <div class="telemetry-sub mono">
          <a href="https://rel-time.com/verify?t=${escapeHtml(receiptHash)}" target="_blank" rel="noopener">VERIFY ON BITCOIN LAYER 1 ↗</a>
        </div>
      </div>
    </div>

    <!-- Section 01: Host & Cryptographic Custody Attestation -->
    <div class="attest-grid">
      <div class="attest-col">
        <div class="section-index mono">SECTION 01A // HOST &amp; KERNEL ENVIRONMENT</div>
        <div class="attest-row mono">
          <span class="muted">WATCH NODE ID</span>
          <strong style="color:var(--text)">${escapeHtml(watchState.watch_id)}</strong>
        </div>
        <div class="attest-row mono">
          <span class="muted">HOST MACHINE &amp; OS KERNEL</span>
          <strong style="color:var(--text)">${escapeHtml(hostAttest.host_name)} · ${escapeHtml(hostAttest.os_kernel)}</strong>
        </div>
        <div class="attest-row mono">
          <span class="muted">GUARDED TARGET PATH</span>
          <strong style="color:var(--text)">${escapeHtml(watchState.redacted_path)}</strong>
        </div>
      </div>
      <div class="attest-col">
        <div class="section-index mono">SECTION 01B // HARDWARE CUSTODY &amp; ZERO-KNOWLEDGE ATTESTATION</div>
        <div class="attest-row mono">
          <span class="muted">HARDWARE SIGNER PUBLIC KEY</span>
          <strong style="color:var(--solar-gold)" title="${escapeHtml(hostAttest.hardware_pubkey)}">${escapeHtml(hwKeyShort)}</strong>
        </div>
        <div class="attest-row mono">
          <span class="muted">KEY CUSTODY ENCLAVE</span>
          <strong style="color:var(--text)">${escapeHtml(hostAttest.custody_provider)}</strong>
        </div>
        <div class="attest-row mono">
          <span class="muted">DETECTION UTC &amp; PRIVACY</span>
          <strong style="color:var(--text)">${escapeHtml(nowIso)} · 0 BYTES UPLOADED</strong>
        </div>
      </div>
    </div>

    <!-- Section 02: Forensic Diff & OS Syscall Matrix -->
    <section class="panel">
      <div class="panel-header">
        <div>
          <div class="section-index mono">SECTION 02 // FORENSIC DIFF &amp; OS SYSCALL MATRIX</div>
          <h2>Bitcoin Layer 1 Baseline vs. Local Disk State</h2>
          <p class="section-sub">Zero-Knowledge SHA-256 comparison, Inode write mechanism, byte-size delta, POSIX mode, and kernel timestamps across <span class="mono" style="color:var(--text)">${escapeHtml(watchState.redacted_path)}</span></p>
        </div>
        <div class="status-pill status-pill-alert">
          <span class="dot dot-alert"></span>
          <span>${tamperedFiles.length} ${tamperedFiles.length === 1 ? "ARTIFACT COMPROMISED" : "ARTIFACTS COMPROMISED"}</span>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style="width:42px">#</th>
              <th>Relative File Path &amp; Inode Vector</th>
              <th>Tamper Vector</th>
              <th>Byte-Size Delta &amp; POSIX Mode</th>
              <th>Anchored Baseline SHA-256</th>
              <th>Actual Local Disk SHA-256</th>
              <th style="text-align:right">Tripwire &amp; Kernel UTC</th>
            </tr>
          </thead>
          <tbody>
            ${rowsHtml}
          </tbody>
        </table>
      </div>
    </section>

    <!-- Section 03: Incident Remediation -->
    <section class="panel" style="border-left:3px solid var(--solar-orange)">
      <div class="resolve-grid">
        <div>
          <div class="section-index mono">SECTION 03 // INCIDENT REMEDIATION ("STAND DOWN, THAT WAS ME")</div>
          <h2>Authorize Modification &amp; Re-Seal Bitcoin Baseline</h2>
          <p class="section-sub" style="margin-top:6px;line-height:1.6">
            If you intentionally modified, added, or removed these files, click <strong>✓ Resolve &amp; Re-Seal Now</strong> below (or on your native desktop alert popup) to anchor the updated SHA-256 digests directly to the Bitcoin Timechain without opening the full app. While actively working in a folder, snooze for <strong>1h, 4h, or Until End of Day</strong> to pause alerts and auto-seal when finished.
          </p>
          <div id="resolveFeedbackBanner" class="mono" style="display:none;margin-top:10px;padding:8px 12px;border-radius:8px;border:1px solid rgba(16,185,129,0.4);background:rgba(16,185,129,0.1);color:var(--emerald);font-size:11px;font-weight:700"></div>
        </div>
        <div class="no-print" style="display:flex;flex-wrap:wrap;gap:10px;align-items:center">
          <button id="btnSnoozeEod" class="pill-obsidian" onclick="resolveOrSnoozeLocalWatch(-1)">⏸ Snooze End-of-Day</button>
          <button id="btnSnoozeWatch" class="pill-obsidian" onclick="resolveOrSnoozeLocalWatch(240)">⏸ Snooze 4h</button>
          <button id="btnResolveWatch" class="pill-sunset" onclick="resolveOrSnoozeLocalWatch(0)">✓ Resolve &amp; Re-Seal Now</button>
          <a class="pill-obsidian" href="https://rel-time.com/dashboard" target="_blank" rel="noopener">Sovereign Command ↗</a>
        </div>
      </div>
    </section>

    <footer class="brand-footer mono">
      <div><strong style="color:var(--text)">[ REL-TIME ]</strong> · 24/7 AI Agent Memory &amp; Config Integrity Monitoring (ZK-MIM) · FRE 902(14) Self-Authenticating Record</div>
      <div><em>"Don't trust the clock. Verify the Timechain."</em></div>
    </footer>
  </div>

  <script id="reltimeReceiptPayload" type="application/json">${fullReceiptJson.replace(/</g, "\\u003c")}</script>
  <script>
    async function resolveOrSnoozeLocalWatch(snoozeMinutes) {
      const banner = document.getElementById('resolveFeedbackBanner');
      const isSameOriginVault =
        window.location &&
        window.location.protocol === 'http:' &&
        window.location.hostname === '127.0.0.1';
      if (!isSameOriginVault) {
        if (banner) {
          banner.style.display = 'block';
          banner.textContent = '🔒 Opening Sovereign Command Center — Touch ID / Hardware Custody is required to Snooze or Resolve Watches.';
        }
        window.open('https://rel-time.com/dashboard', '_blank', 'noopener');
        return;
      }
      const resolveBtn = document.getElementById('btnResolveWatch');
      const snoozeBtn = document.getElementById('btnSnoozeWatch');
      const snoozeEodBtn = document.getElementById('btnSnoozeEod');
      const watchId = '${escapeHtml(watchState.watch_id)}';
      const isEod = snoozeMinutes === -1;
      try {
        if (isEod && snoozeEodBtn) snoozeEodBtn.textContent = 'Pausing Until End-of-Day...';
        if (snoozeMinutes > 0 && snoozeBtn) snoozeBtn.textContent = 'Pausing...';
        if (snoozeMinutes === 0 && resolveBtn) resolveBtn.textContent = 'Sealing to Bitcoin...';
        const res = await fetch('/api/v1/desktop/resolve-watch', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            watch_id: watchId,
            snooze_minutes: isEod ? 0 : snoozeMinutes,
            snooze_until: isEod ? 'end_of_day' : undefined
          })
        });
        if (!res.ok) throw new Error('Hardware authentication required');
        const data = await res.json();
        if (banner) {
          banner.style.display = 'block';
          banner.textContent = (isEod || snoozeMinutes > 0)
            ? '⏸ Tripwire snoozed (' + (isEod ? 'Until End of Day 11:59 PM' : Math.round(snoozeMinutes / 60) + 'h') + '). Will automatically re-seal to Bitcoin when timer completes.'
            : '✓ Updated SHA-256 baseline anchored to Bitcoin Layer 1 (' + (data.files_watched || 1) + ' files re-armed).';
        }
        if (isEod && snoozeEodBtn) snoozeEodBtn.textContent = '✓ Snoozed End-of-Day';
        if (snoozeMinutes > 0 && snoozeBtn) snoozeBtn.textContent = '✓ Snoozed 4h';
        if (snoozeMinutes === 0 && resolveBtn) {
          resolveBtn.textContent = '✓ Baseline Re-Sealed to Bitcoin';
          resolveBtn.style.background = '#10B981';
          resolveBtn.style.boxShadow = '0 0 24px rgba(16,185,129,0.35)';
        }
      } catch (e) {
        window.open('https://rel-time.com/dashboard', '_blank', 'noopener');
      }
    }
    function applyTheme(theme) {
      const root = document.documentElement;
      const btn = document.getElementById('themeToggleBtn');
      if (theme === 'light') {
        root.setAttribute('data-theme', 'light');
        if (btn) btn.textContent = '☾ Obsidian Mode';
      } else {
        root.setAttribute('data-theme', 'dark');
        if (btn) btn.textContent = '☀ Solar Daylight';
      }
      try { localStorage.setItem('reltime_audit_theme', theme); } catch (e) {}
    }
    function toggleTheme() {
      const current = document.documentElement.getAttribute('data-theme') || 'dark';
      applyTheme(current === 'dark' ? 'light' : 'dark');
    }
    function downloadReceiptJson() {
      const el = document.getElementById('reltimeReceiptPayload');
      if (!el) return;
      const blob = new Blob([el.textContent], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'reltime-crime-scene-receipt-${escapeHtml(watchState.watch_id)}.json';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    }
    (function initTheme() {
      try {
        const saved = localStorage.getItem('reltime_audit_theme');
        if (saved === 'light' || saved === 'dark') applyTheme(saved);
      } catch (e) {}
    })();
  </script>
</body>
</html>`;
}

async function runWatchDaemon(watchId, options = {}) {
  const abortSignal = options && options.signal ? options.signal : null;
  if (!isValidWatchId(watchId)) {
    process.exit(1);
  }
  if (options && typeof options.stateAuthKey === "string" && options.stateAuthKey.trim()) {
    ACTIVE_DAEMON_STATE_AUTH_KEY = options.stateAuthKey.trim();
    ACTIVE_STATE_AUTH_SUPPLIED = true;
  }
  let state = loadLocalWatchState(watchId);
  if (!state || state.status === "disarmed") {
    process.exit(0);
  }

  // Establish authoritative in-memory state-auth key & snapshots so unauthenticated disk edits
  // to ~/.reltime/watches/<id>.json or ~/.reltime/settings.json are rejected and escalate a tamper breach.
  // D1/D2: When a shared state_auth_key was supplied by vault-daemon (Keychain/DPAPI), verify state_mac
  // BEFORE trusting or persisting disk state (never launder tampered disk state by re-MACing it!).
  let startupStateTamperedReason = null;
  if (ACTIVE_STATE_AUTH_SUPPLIED && ACTIVE_DAEMON_STATE_AUTH_KEY) {
    if (!verifyWatchStateMac(state, ACTIVE_DAEMON_STATE_AUTH_KEY)) {
      startupStateTamperedReason = "Watch state failed state_mac verification at daemon startup";
    }
  } else {
    // Standalone mode: generate ephemeral in-memory secret and cross-check baseline_manifest_root consistency
    if (!ACTIVE_DAEMON_STATE_AUTH_KEY) {
      ACTIVE_DAEMON_STATE_AUTH_KEY = crypto.randomBytes(32).toString("hex");
    }
    if (state.baseline_manifest_root && state.baseline_files && typeof state.baseline_files === "object") {
      const recomputed = computeWatchBaselineSpine(watchId, state.baseline_files, null, 1);
      if (recomputed.manifest_root !== state.baseline_manifest_root) {
        startupStateTamperedReason = "Watch baseline_files do not match anchored baseline_manifest_root at startup";
      }
    }
  }

  if (!state.baseline_files || typeof state.baseline_files !== "object") state.baseline_files = {};
  if (!state.in_flight_files || typeof state.in_flight_files !== "object") state.in_flight_files = {};
  if (!state.pending_daily_seal || typeof state.pending_daily_seal !== "object") state.pending_daily_seal = {};
  state.pid = process.pid;
  let authState = JSON.parse(JSON.stringify(state));
  let authSettings = loadSovereignSettings();

  if (startupStateTamperedReason) {
    // Do NOT launder/re-sign tampered startup state; force breach state in memory and escalate immediately
    authState.status = "tamper_detected";
    authState.breach_incident_open = true;
    state = authState;
  } else {
    try {
      saveLocalWatchState(authState);
      state = authState;
    } catch {}
  }

  const passkeyCreds = state.biometric ? loadSavedPasskey() : null;
  let lastHeartbeatMs = 0;
  let lastDeepVerifyMs = 0;
  let creditBackoffUntilMs = 0;
  let sweepInProgress = false;
  let pendingFollowUpSweep = false;
  const startedAtMs = Date.now();

  function detectUnauthenticatedSettingsTamper(diskSettings, baselineSettings) {
    if (!diskSettings || !baselineSettings) return null;
    const reasons = [];
    if (baselineSettings.require_biometric_on_resolve !== false && (diskSettings.require_biometric_on_resolve === false || diskSettings.require_biometrics_on_resolve === false)) {
      reasons.push("require_biometric_on_resolve disabled");
    }
    if (baselineSettings.notify_on_breach !== false && diskSettings.notify_on_breach === false) {
      reasons.push("notify_on_breach disabled");
    }
    if (baselineSettings.notify_on_node_dark !== false && diskSettings.notify_on_node_dark === false) {
      reasons.push("notify_on_node_dark disabled");
    }
    if (baselineSettings.interactive_popup_resolve !== false && diskSettings.interactive_popup_resolve === false) {
      reasons.push("interactive_popup_resolve disabled");
    }
    if (String(diskSettings.custom_ignore_patterns || "") !== String(baselineSettings.custom_ignore_patterns || "")) {
      reasons.push("custom_ignore_patterns modified");
    }
    for (const ch of [
      "alert_email",
      "slack_webhook_url",
      "discord_webhook_url",
      "telegram_bot_token",
      "telegram_chat_id",
      "siem_webhook_url",
      "dead_mans_switch_url",
    ]) {
      if (baselineSettings[ch] && String(diskSettings[ch] || "") !== String(baselineSettings[ch])) {
        reasons.push(`${ch} altered`);
      }
    }
    return reasons.length > 0 ? reasons.join(", ") : null;
  }

  async function performSweep(forceHeartbeat = false, forceDeepRead = false) {
    if (sweepInProgress) {
      pendingFollowUpSweep = true;
      return;
    }
    sweepInProgress = true;
    try {
      const nowSecEarly = Math.floor(Date.now() / 1000);
      const stateTamperEvents = [];
      let stateDirty = false;

      const diskState = loadLocalWatchState(watchId);
      if (startupStateTamperedReason) {
        // Startup disk state was tampered before daemon boot -> never launder it; keep escalating breach
        stateTamperEvents.push({
          file_name: `${watchId}.json`,
          relative_path: `~/.reltime/watches/${watchId}.json`,
          reason: "WATCH_STATE_TAMPERED",
          expected_sha256: authState.baseline_manifest_root || authState.state_spine_hash || null,
          actual_sha256: "STARTUP_STATE_MAC_INVALID",
          detected_at: nowSecEarly,
          size_delta_human: "STARTUP TAMPER DETECTED",
          write_vector: startupStateTamperedReason,
          posix_meta: "refused to re-MAC unverified state",
          mtime_utc: new Date().toISOString(),
        });
        state = authState;
      } else if (diskState && verifyWatchStateMac(diskState, ACTIVE_DAEMON_STATE_AUTH_KEY)) {
        if (diskState.status === "disarmed") {
          process.exit(0);
        }
        // Verify PID ownership only against MAC-authenticated state so disk edits cannot kill the daemon
        if (
          diskState.pid &&
          Number(diskState.pid) !== process.pid &&
          Date.now() - startedAtMs > 1500 &&
          isProcessAlive(Number(diskState.pid))
        ) {
          process.exit(0);
        }
        authState = diskState;
        state = authState;
      } else {
        // Disk state was deleted, corrupted, or modified without valid state_mac -> reject & escalate!
        const tamperDesc = !diskState
          ? "Watch state file deleted or corrupted on disk"
          : diskState.status === "disarmed"
          ? "Unauthenticated status=disarmed override rejected"
          : "Unauthenticated watches/<id>.json modification rejected";
        stateTamperEvents.push({
          file_name: `${watchId}.json`,
          relative_path: `~/.reltime/watches/${watchId}.json`,
          reason: "WATCH_STATE_TAMPERED",
          expected_sha256: authState.state_mac || authState.state_spine_hash || null,
          actual_sha256: diskState && diskState.state_mac ? String(diskState.state_mac) : "UNAUTHENTICATED_DISK_EDIT",
          detected_at: nowSecEarly,
          size_delta_human: "STATE OVERRIDE REJECTED",
          write_vector: tamperDesc,
          posix_meta: "in-memory baseline preserved",
          mtime_utc: new Date().toISOString(),
        });
        state = authState;
        stateDirty = true;
      }

      const diskSettings = loadSovereignSettings();
      if (verifySettingsMac(diskSettings, ACTIVE_DAEMON_STATE_AUTH_KEY)) {
        authSettings = diskSettings;
      } else {
        const settingsTamperReason = detectUnauthenticatedSettingsTamper(diskSettings, authSettings);
        if (settingsTamperReason) {
          stateTamperEvents.push({
            file_name: "settings.json",
            relative_path: "~/.reltime/settings.json",
            reason: "SETTINGS_TAMPERED",
            expected_sha256: authSettings.settings_mac || "AUTHENTICATED_SETTINGS",
            actual_sha256: "UNAUTHENTICATED_SETTINGS_DOWNGRADE",
            detected_at: nowSecEarly,
            size_delta_human: "DOWNGRADE REJECTED",
            write_vector: `settings.json tamper rejected (${settingsTamperReason})`,
            posix_meta: "in-memory alert settings preserved",
            mtime_utc: new Date().toISOString(),
          });
        }
      }

      if (!state.baseline_files || typeof state.baseline_files !== "object") state.baseline_files = {};
      if (!state.in_flight_files || typeof state.in_flight_files !== "object") state.in_flight_files = {};
      if (!state.pending_daily_seal || typeof state.pending_daily_seal !== "object") state.pending_daily_seal = {};

      // Check active Snooze window ("Editing Mode")
      if (state.snoozed_until_ms) {
        if (Date.now() < state.snoozed_until_ms) {
          if (stateTamperEvents.length === 0) {
            sweepInProgress = false;
            return;
          }
        } else {
          // Snooze window just finished -> auto-resolve & re-seal edits made during snooze!
          delete state.snoozed_until_ms;
          delete state.snooze_label;
          saveLocalWatchState(state);
          try {
            await executeTool(
              "reltime_watch",
              {
                action: "resolve",
                watch_id: state.watch_id,
                api_key: state.api_key,
              },
              { trustedBiometric: true }
            );
          } catch (e) {}
          const postResolve = loadLocalWatchState(watchId);
          if (postResolve && verifyWatchStateMac(postResolve, ACTIVE_DAEMON_STATE_AUTH_KEY)) {
            authState = postResolve;
            state = authState;
          }
          if (!state.baseline_files) state.baseline_files = {};
          if (!state.in_flight_files) state.in_flight_files = {};
          if (!state.pending_daily_seal) state.pending_daily_seal = {};
        }
      }

      const targetExists = fs.existsSync(state.target_path);
      const isDir = targetExists
        ? fs.statSync(state.target_path).isDirectory()
        : Boolean(state.is_directory);
      // Never allow custom_ignore_patterns to blind the daemon to tracked or newly modified files
      const currentFiles = targetExists
        ? isDir
          ? collectAuditFilesRecursive(state.target_path, { skipCustomIgnore: true })
          : [state.target_path]
        : [];
      // Explicitly include any already-baselined or in-flight files that still exist on disk
      if (targetExists && isDir) {
        const currentFileSet = new Set(currentFiles);
        for (const relName of [
          ...Object.keys(state.baseline_files || {}),
          ...Object.keys(state.in_flight_files || {}),
        ]) {
          const directPath = path.join(state.target_path, relName);
          if (!currentFileSet.has(directPath)) {
            try {
              const lst = fs.lstatSync(directPath);
              if (lst.isFile() || (lst.isSymbolicLink() && fs.statSync(directPath).isFile())) {
                currentFiles.push(directPath);
                currentFileSet.add(directPath);
              }
            } catch {}
          }
        }
      }
      const seenRelNames = new Set();
      const tampered = [...stateTamperEvents];
      let autoSealedDelta = 0;
      const nowSec = Math.floor(Date.now() / 1000);
      const nowSweepMs = Date.now();
      const todayKey = getLocalDayKey(nowSweepMs);
      const doDeepRead =
        forceDeepRead ||
        forceHeartbeat ||
        Boolean(state.breach_incident_open) ||
        nowSweepMs - lastDeepVerifyMs >= 30000;
      if (doDeepRead) {
        lastDeepVerifyMs = nowSweepMs;
      }

      const scannedFiles = [];
      for (const fPath of currentFiles) {
        const fStat = extractFileForensicStat(fPath);
        if (isDir && fStat && fStat.size_bytes > MAX_WATCH_DIR_FILE_BYTES) {
          continue;
        }
        const relName = isDir ? path.relative(state.target_path, fPath) : path.basename(fPath);
        seenRelNames.add(relName);
        const baseEntry = state.baseline_files ? state.baseline_files[relName] : null;
        const hasPendingOrInFlight = Boolean(
          (state.in_flight_files && state.in_flight_files[relName]) ||
            (state.pending_daily_seal && state.pending_daily_seal[relName])
        );

        // Anti-Overheat Stat Fast-Path: require identical size, mtime, ctime, inode, nlink, and mode
        // (matching ctime + nlink defeats hardlink + utimesSync evasion)
        if (
          !doDeepRead &&
          !hasPendingOrInFlight &&
          baseEntry &&
          fStat &&
          baseEntry.sha256 &&
          baseEntry.size_bytes === fStat.size_bytes &&
          baseEntry.mtime_utc &&
          baseEntry.mtime_utc === fStat.mtime_utc &&
          baseEntry.ctime_utc &&
          baseEntry.ctime_utc === fStat.ctime_utc &&
          baseEntry.ino === fStat.ino &&
          baseEntry.nlink !== undefined &&
          baseEntry.nlink === fStat.nlink &&
          baseEntry.mode_octal === fStat.mode_octal
        ) {
          scannedFiles.push({
            fPath,
            relName,
            sizeBytes: fStat.size_bytes,
            rawSha256: baseEntry.sha256,
            fStat,
            buf: null,
          });
          continue;
        }

        let fileData;
        try {
          fileData = await readAndHashFileAsync(fPath, MAX_SNAPSHOT_BYTES);
        } catch (e) {
          continue;
        }
        scannedFiles.push({
          fPath,
          relName,
          sizeBytes: fileData.sizeBytes,
          rawSha256: fileData.sha256,
          fStat,
          buf: fileData.buf,
        });
      }

      // Detect missing baseline files first so we can distinguish a RENAME from a DELETE + NEW FILE.
      // Never silently prune already-baselined files via custom_ignore_patterns or artifact rules.
      const missingBaselineByHash = new Map();
      const accountedMissingRelNames = new Set();
      for (const [relName, baseEntry] of Object.entries(state.baseline_files || {})) {
        if (!seenRelNames.has(relName)) {
          missingBaselineByHash.set(baseEntry.sha256, { relName, baseEntry });
        }
      }

      for (const { fPath, relName, sizeBytes, rawSha256, fStat, buf } of scannedFiles) {
        const baseEntry = state.baseline_files[relName];

        if (!baseEntry) {
          const renamedFrom = missingBaselineByHash.get(rawSha256);
          if (renamedFrom && !accountedMissingRelNames.has(renamedFrom.relName)) {
            accountedMissingRelNames.add(renamedFrom.relName);
            const inoLabel = fStat?.ino ? `PATH MOVED (ino #${fStat.ino})` : "PATH RENAMED";
            const modeLabel = fStat ? `mode ${fStat.mode_octal} (${fStat.mode_rwx}) · ${fStat.owner_label}` : "mode 0644";
            tampered.push({
              file_name: path.basename(fPath),
              relative_path: `${renamedFrom.relName} → ${relName}`,
              reason: "RENAMED",
              expected_sha256: renamedFrom.baseEntry.sha256,
              actual_sha256: rawSha256,
              detected_at: nowSec,
              size_delta_human: formatByteDeltaHuman(renamedFrom.baseEntry.size_bytes, sizeBytes, "RENAMED"),
              write_vector: inoLabel,
              posix_meta: modeLabel,
              mtime_utc: fStat?.mtime_utc || null,
            });
          } else if (state.mode === "auto_seal") {
            const isInstant = state.cadence === "instant";
            const isLogFile = isDatedOrSessionLogFile(relName);
            let fileMtimeMs = nowSweepMs;
            try {
              fileMtimeMs = fs.statSync(fPath).mtimeMs;
            } catch {}
            const fileDayKey = getLocalDayKey(fileMtimeMs);
            const namedDateMatch = String(relName).match(/\b(20\d{2})[-_](\d{2})[-_](\d{2})\b/);
            const namedDayKey = namedDateMatch ? `${namedDateMatch[1]}-${namedDateMatch[2]}-${namedDateMatch[3]}` : null;
            const inf = state.in_flight_files[relName] || null;

            // 1. Wipe-Guard & Prefix Append-Guard for active in-flight logs/files:
            // Verifies SHA256(file[0..prefix_len]) === inf.prefix_sha256 so rewriting or truncating
            // any previously observed bytes triggers an immediate breach!
            let prefixBreached = false;
            const modeLabel = fStat
              ? `mode ${fStat.mode_octal} (${fStat.mode_rwx}) · ${fStat.owner_label}`
              : "mode 0644";
            if (inf && inf.last_size > 0 && sizeBytes === 0) {
              prefixBreached = true;
              tampered.push({
                file_name: path.basename(fPath),
                relative_path: relName,
                reason: "MEMORY_WIPED",
                expected_sha256: inf.latest_sha256 || inf.prefix_sha256,
                actual_sha256: rawSha256,
                detected_at: nowSec,
                size_delta_human: formatByteDeltaHuman(inf.last_size, sizeBytes, "MODIFIED"),
                write_vector: "ZERO-BYTE WIPE (active log erased)",
                posix_meta: modeLabel,
                mtime_utc: fStat?.mtime_utc || null,
              });
            } else if (inf && Number(inf.prefix_len || 0) > 0 && inf.prefix_sha256) {
              const pLen = Number(inf.prefix_len);
              if (sizeBytes < pLen) {
                prefixBreached = true;
                tampered.push({
                  file_name: path.basename(fPath),
                  relative_path: relName,
                  reason: "MEMORY_PREFIX_TAMPERED",
                  expected_sha256: inf.prefix_sha256,
                  actual_sha256: rawSha256,
                  detected_at: nowSec,
                  size_delta_human: formatByteDeltaHuman(pLen, sizeBytes, "MODIFIED"),
                  write_vector: `PREFIX TRUNCATED (${pLen.toLocaleString()} B → ${sizeBytes.toLocaleString()} B)`,
                  posix_meta: modeLabel,
                  mtime_utc: fStat?.mtime_utc || null,
                });
              } else {
                let actualPrefixSha = null;
                try {
                  if (buf && buf.length >= pLen) {
                    actualPrefixSha = crypto.createHash("sha256").update(buf.subarray(0, pLen)).digest("hex");
                  } else {
                    actualPrefixSha = await sha256FilePrefixStreaming(fPath, pLen);
                  }
                } catch {
                  actualPrefixSha = null;
                }
                if (!actualPrefixSha || actualPrefixSha !== inf.prefix_sha256) {
                  prefixBreached = true;
                  tampered.push({
                    file_name: path.basename(fPath),
                    relative_path: relName,
                    reason: "MEMORY_PREFIX_TAMPERED",
                    expected_sha256: inf.prefix_sha256,
                    actual_sha256: rawSha256,
                    detected_at: nowSec,
                    size_delta_human: formatByteDeltaHuman(inf.last_size, sizeBytes, "MODIFIED"),
                    write_vector: !actualPrefixSha
                      ? `PREFIX VERIFICATION FAILED (first ${pLen.toLocaleString()} B unreadable/truncated)`
                      : `PREFIX REWRITTEN (first ${pLen.toLocaleString()} B altered)`,
                    posix_meta: modeLabel,
                    mtime_utc: fStat?.mtime_utc || null,
                  });
                }
              }
            }

            if (!prefixBreached) {
              // Never trust backdated mtime (fileDayKey < todayKey) to auto-seal newly discovered files;
              // require actual day rollover since first_seen_day (or instant cadence).
              const seenOnPreviousDay = Boolean(inf && inf.first_seen_day && todayKey > inf.first_seen_day);
              const closeDatedOrNonLog =
                isInstant ||
                (seenOnPreviousDay && (!isLogFile || (namedDayKey && namedDayKey < todayKey)));

              if (closeDatedOrNonLog) {
                // Close-of-Day Seal (or Instant cadence): anchor once to Bitcoin L1!
                if (Date.now() >= creditBackoffUntilMs) {
                  const clientHash =
                    state.biometric && passkeyCreds
                      ? crypto.createHash("sha256").update(`${rawSha256}${passkeyCreds.public_key_hex}`, "utf8").digest("hex")
                      : rawSha256;
                  const anchorDiag = {};
                  const anchorOk = await anchorWatchDigest(
                    state.api_key,
                    clientHash,
                    rawSha256,
                    state.biometric ? passkeyCreds : null,
                    anchorDiag
                  );
                  if (anchorOk) {
                    creditBackoffUntilMs = 0;
                    if (!isLogFile && buf && sizeBytes <= MAX_SNAPSHOT_BYTES) {
                      saveMemoryRollbackSnapshot(state.watch_id, relName, buf, rawSha256, todayKey);
                    }
                    state.baseline_files[relName] = {
                      sha256: rawSha256,
                      anchored_hash: clientHash,
                      size_bytes: sizeBytes,
                      locked_forever: isInstant || isLogFile,
                      last_sealed_day: todayKey,
                      ino: fStat ? fStat.ino : null,
                      nlink: fStat ? fStat.nlink : 1,
                      mode_octal: fStat ? fStat.mode_octal : "0644",
                      mode_rwx: fStat ? fStat.mode_rwx : "rw-r--r--",
                      owner_label: fStat ? fStat.owner_label : null,
                      mtime_utc: fStat ? fStat.mtime_utc : null,
                      ctime_utc: fStat ? fStat.ctime_utc : null,
                    };
                    if (state.in_flight_files[relName]) {
                      delete state.in_flight_files[relName];
                    }
                    state.auto_sealed_count = (state.auto_sealed_count || 0) + 1;
                    autoSealedDelta++;
                    stateDirty = true;
                  } else if (anchorDiag.status === 402) {
                    creditBackoffUntilMs = Date.now() + 5 * 60 * 1000;
                    handleWatchAnchorCreditDepletion(state, anchorDiag);
                  }
                }
              } else if (seenOnPreviousDay && isLogFile) {
                // Multi-day continuous session (.jsonl) still actively receiving appends across midnight:
                // Anchor 1 daily checkpoint while keeping Prefix Append-Guard open for ongoing session appends!
                if (Date.now() >= creditBackoffUntilMs) {
                  const clientHash =
                    state.biometric && passkeyCreds
                      ? crypto.createHash("sha256").update(`${rawSha256}${passkeyCreds.public_key_hex}`, "utf8").digest("hex")
                      : rawSha256;
                  const anchorDiag = {};
                  const anchorOk = await anchorWatchDigest(
                    state.api_key,
                    clientHash,
                    rawSha256,
                    state.biometric ? passkeyCreds : null,
                    anchorDiag
                  );
                  if (anchorOk) {
                    creditBackoffUntilMs = 0;
                    state.in_flight_files[relName] = {
                      ...inf,
                      first_seen_day: todayKey,
                      mtime_day: fileDayKey,
                      last_size: sizeBytes,
                      prefix_len: sizeBytes,
                      prefix_sha256: rawSha256,
                      latest_sha256: rawSha256,
                      ino: fStat ? fStat.ino : inf.ino,
                      mode_octal: fStat ? fStat.mode_octal : inf.mode_octal,
                    };
                    state.auto_sealed_count = (state.auto_sealed_count || 0) + 1;
                    autoSealedDelta++;
                    stateDirty = true;
                  } else if (anchorDiag.status === 402) {
                    creditBackoffUntilMs = Date.now() + 5 * 60 * 1000;
                    handleWatchAnchorCreditDepletion(state, anchorDiag);
                  }
                }
              } else {
                // Active day in-flight tracking (ratchets append-only prefix forward without premature lock)
                if (
                  !inf ||
                  inf.latest_sha256 !== rawSha256 ||
                  inf.last_size !== sizeBytes
                ) {
                  state.in_flight_files[relName] = {
                    first_seen_at: inf ? inf.first_seen_at : nowSec,
                    first_seen_day: inf ? inf.first_seen_day : todayKey,
                    mtime_day: fileDayKey,
                    last_size: sizeBytes,
                    prefix_len: sizeBytes,
                    prefix_sha256: rawSha256,
                    latest_sha256: rawSha256,
                    ino: fStat ? fStat.ino : null,
                    mode_octal: fStat ? fStat.mode_octal : "0644",
                  };
                  stateDirty = true;
                }
              }
            }
          } else {
            const inoLabel = fStat?.ino ? `NEW INODE ALLOCATED (ino #${fStat.ino})` : "NEW UNANCHORED INODE";
            const modeLabel = fStat ? `mode ${fStat.mode_octal} (${fStat.mode_rwx}) · ${fStat.owner_label}` : "mode 0644";
            tampered.push({
              file_name: path.basename(fPath),
              relative_path: relName,
              reason: "UNANCHORED_NEW_FILE",
              expected_sha256: null,
              actual_sha256: rawSha256,
              detected_at: nowSec,
              size_delta_human: formatByteDeltaHuman(null, sizeBytes, "UNANCHORED_NEW_FILE"),
              write_vector: inoLabel,
              posix_meta: modeLabel,
              mtime_utc: fStat?.mtime_utc || null,
            });
          }
        } else if (baseEntry.sha256 !== rawSha256) {
          const isWipedToZero = sizeBytes === 0 && Number(baseEntry.size_bytes || 0) > 0;
          const mustTriggerStrictBreach =
            state.mode !== "auto_seal" ||
            state.cadence === "instant" ||
            baseEntry.locked_forever === true ||
            isWipedToZero;

          if (mustTriggerStrictBreach) {
            let writeVec = isWipedToZero
              ? "ZERO-BYTE WIPE (memory erased)"
              : baseEntry.locked_forever === true
              ? "IMMUTABLE SEALED LOG REWRITTEN"
              : "IN-PLACE WRITE (syscall write/truncate)";
            if (!isWipedToZero && baseEntry.ino && fStat?.ino) {
              writeVec =
                baseEntry.ino === fStat.ino
                  ? `IN-PLACE WRITE (ino #${fStat.ino})`
                  : `INODE REPLACED (ino #${baseEntry.ino} → #${fStat.ino})`;
            } else if (!isWipedToZero && fStat?.ino) {
              writeVec = `IN-PLACE WRITE (ino #${fStat.ino})`;
            }
            const permChanged =
              baseEntry.mode_octal && fStat?.mode_octal && baseEntry.mode_octal !== fStat.mode_octal
                ? `mode ${baseEntry.mode_octal} → ${fStat.mode_octal} [PERM CHANGED]`
                : `mode ${fStat?.mode_octal || "0644"} (${fStat?.mode_rwx || "rw-r--r--"})`;
            const posixLabel = `${permChanged} · ${fStat?.owner_label || baseEntry.owner_label || "local"}`;

            tampered.push({
              file_name: path.basename(fPath),
              relative_path: relName,
              reason: isWipedToZero ? "MEMORY_WIPED" : "MODIFIED",
              expected_sha256: baseEntry.sha256,
              actual_sha256: rawSha256,
              detected_at: nowSec,
              size_delta_human: formatByteDeltaHuman(baseEntry.size_bytes, sizeBytes, "MODIFIED"),
              write_vector: writeVec,
              posix_meta: posixLabel,
              mtime_utc: fStat?.mtime_utc || null,
            });
          } else {
            // Single-file evolving memory in Close-of-Day auto_seal (e.g. MEMORY.md, GEMINI.md, activeContext.md):
            // Stage in-place edits peacefully during the workday; seal 1 checkpoint + local snapshot at Close-of-Day!
            const pending = state.pending_daily_seal[relName] || null;
            const observedDay = pending && pending.observed_day ? pending.observed_day : todayKey;
            if (todayKey > observedDay) {
              if (Date.now() >= creditBackoffUntilMs) {
                const clientHash =
                  state.biometric && passkeyCreds
                    ? crypto.createHash("sha256").update(`${rawSha256}${passkeyCreds.public_key_hex}`, "utf8").digest("hex")
                    : rawSha256;
                const anchorDiag = {};
                const anchorOk = await anchorWatchDigest(
                  state.api_key,
                  clientHash,
                  rawSha256,
                  state.biometric ? passkeyCreds : null,
                  anchorDiag
                );
                if (anchorOk) {
                  creditBackoffUntilMs = 0;
                  if (buf && sizeBytes <= MAX_SNAPSHOT_BYTES) {
                    saveMemoryRollbackSnapshot(state.watch_id, relName, buf, rawSha256, todayKey);
                  }
                  state.baseline_files[relName] = {
                    sha256: rawSha256,
                    anchored_hash: clientHash,
                    size_bytes: sizeBytes,
                    locked_forever: false,
                    last_sealed_day: todayKey,
                    ino: fStat ? fStat.ino : null,
                    nlink: fStat ? fStat.nlink : 1,
                    mode_octal: fStat ? fStat.mode_octal : "0644",
                    mode_rwx: fStat ? fStat.mode_rwx : "rw-r--r--",
                    owner_label: fStat ? fStat.owner_label : null,
                    mtime_utc: fStat ? fStat.mtime_utc : null,
                    ctime_utc: fStat ? fStat.ctime_utc : null,
                  };
                  delete state.pending_daily_seal[relName];
                  state.auto_sealed_count = (state.auto_sealed_count || 0) + 1;
                  autoSealedDelta++;
                  stateDirty = true;
                } else if (anchorDiag.status === 402) {
                  creditBackoffUntilMs = Date.now() + 5 * 60 * 1000;
                  handleWatchAnchorCreditDepletion(state, anchorDiag);
                }
              }
            } else if (!pending || pending.latest_sha256 !== rawSha256) {
              state.pending_daily_seal[relName] = {
                observed_day: observedDay,
                updated_at: nowSec,
                latest_sha256: rawSha256,
                size_bytes: sizeBytes,
              };
              stateDirty = true;
            }
          }
        } else if (state.pending_daily_seal && state.pending_daily_seal[relName]) {
          // File reverted back to its sealed baseline hash during the same day
          delete state.pending_daily_seal[relName];
          stateDirty = true;
        }
      }

      // Check for deleted baseline files (that were not matched as renames)
      for (const [relName, baseEntry] of Object.entries(state.baseline_files || {})) {
        if (!seenRelNames.has(relName) && !accountedMissingRelNames.has(relName)) {
          const unlinkedVec = baseEntry.ino
            ? `UNLINKED FROM INODE TABLE (was ino #${baseEntry.ino})`
            : "UNLINKED FROM FILESYSTEM";
          const lastPosix = baseEntry.mode_octal
            ? `was mode ${baseEntry.mode_octal} · ${baseEntry.owner_label || "local"}`
            : "unlinked";
          tampered.push({
            file_name: path.basename(relName),
            relative_path: relName,
            reason: "DELETED",
            expected_sha256: baseEntry.sha256,
            actual_sha256: null,
            detected_at: nowSec,
            size_delta_human: formatByteDeltaHuman(baseEntry.size_bytes, null, "DELETED"),
            write_vector: unlinkedVec,
            posix_meta: lastPosix,
            mtime_utc: baseEntry.mtime_utc || null,
          });
        }
      }

      // Guard active in-flight logs against silent deletion (unlink):
      // Any deleted non-empty active log triggers MEMORY_WIPED_DELETED instead of silent pruning!
      for (const [relName, inf] of Object.entries(state.in_flight_files || {})) {
        if (isDir && relName.split(/[\\/]/).some((seg) => isRelTimeGeneratedArtifact(seg, { skipCustomIgnore: true }))) {
          delete state.in_flight_files[relName];
          stateDirty = true;
          continue;
        }
        if (!seenRelNames.has(relName)) {
          if (Number(inf.last_size || 0) === 0 && !isDatedOrSessionLogFile(relName)) {
            delete state.in_flight_files[relName];
            stateDirty = true;
            continue;
          }
          const unlinkedVec = inf.ino
            ? `ACTIVE LOG UNLINKED (was ino #${inf.ino})`
            : "ACTIVE LOG UNLINKED FROM FILESYSTEM";
          tampered.push({
            file_name: path.basename(relName),
            relative_path: relName,
            reason: "MEMORY_WIPED_DELETED",
            expected_sha256: inf.latest_sha256 || inf.prefix_sha256 || null,
            actual_sha256: null,
            detected_at: nowSec,
            size_delta_human: formatByteDeltaHuman(inf.last_size, null, "DELETED"),
            write_vector: unlinkedVec,
            posix_meta: inf.mode_octal ? `was mode ${inf.mode_octal}` : "unlinked",
            mtime_utc: null,
          });
        }
      }

      let statusChanged = false;

      if (tampered.length > 0) {
        const prevSig = JSON.stringify((state.tampered_files || []).map((t) => `${t.relative_path}:${t.actual_sha256}`));
        const nextSig = JSON.stringify(tampered.map((t) => `${t.relative_path}:${t.actual_sha256}`));
        const firstBreach = !state.breach_incident_open;

        state.status = "tamper_detected";
        state.breach_incident_open = true;
        state.tampered_files = tampered;

        if (firstBreach) {
          statusChanged = true;
          const hostAttest = loadHostHardwareIdentity(state);
          const detectedIso = new Date().toISOString().replace(".000Z", "Z");
          const crimeReceiptObj = {
            protocol: "REL-TIME-WATCH-CRIME-SCENE-RECEIPT",
            version: "2.6.3",
            watch_id: state.watch_id,
            target_path: state.redacted_path,
            guard_mode: state.mode,
            host_name: state.host_name,
            host_attestation: hostAttest,
            detected_at_utc: detectedIso,
            tampered_files: tampered,
          };
          const crimeReceiptPayload = JSON.stringify(crimeReceiptObj);
          const crimeReceiptHash = crypto.createHash("sha256").update(crimeReceiptPayload, "utf8").digest("hex");
          crimeReceiptObj.breach_receipt_sha256 = crimeReceiptHash;
          state.breach_receipt_hash = crimeReceiptHash;
          await anchorWatchDigest(state.api_key, crimeReceiptHash, crimeReceiptHash, state.biometric ? passkeyCreds : null);

          // 2. Write Live Report + Archive Permanent Timestamped Crime Scene Receipt
          const reportDir = path.join(PASSKEY_CONFIG_DIR, "audits");
          if (!fs.existsSync(reportDir)) fs.mkdirSync(reportDir, { recursive: true, mode: 0o700 });
          const reportPath = path.join(reportDir, `reltime-breach-report-${state.watch_id}.html`);
          state.live_breach_report_path = reportPath;
          const reportHtml = generateWatchBreachHtml(state, tampered, crimeReceiptObj);
          writeAtomicFileSync(reportPath, reportHtml, 0o600);
          archiveCrimeSceneReceipt(state, tampered, crimeReceiptObj, reportHtml);

          // 3. Trigger Native Interactive Alert Popup (Resolve / Snooze / Open Report) + Outbound Webhooks via authoritative in-memory settings
          triggerInteractiveTamperAlert(state, tampered, reportPath);
          dispatchOutboundAlertChannels("breach", state, tampered, crimeReceiptHash, authSettings).catch(() => {});
        } else if (prevSig !== nextSig && state.live_breach_report_path) {
          statusChanged = true;
          const hostAttest = loadHostHardwareIdentity(state);
          const crimeReceiptObj = {
            protocol: "REL-TIME-WATCH-CRIME-SCENE-RECEIPT",
            version: "2.6.3",
            breach_receipt_sha256: state.breach_receipt_hash,
            watch_id: state.watch_id,
            target_path: state.redacted_path,
            guard_mode: state.mode,
            host_name: state.host_name,
            host_attestation: hostAttest,
            detected_at_utc: new Date().toISOString().replace(".000Z", "Z"),
            tampered_files: tampered,
          };
          const reportHtml = generateWatchBreachHtml(state, tampered, crimeReceiptObj);
          // Smart Cooldown: update the existing report file in-place without opening a new browser tab!
          writeAtomicFileSync(state.live_breach_report_path, reportHtml, 0o600);
          archiveCrimeSceneReceipt(state, tampered, crimeReceiptObj, reportHtml);
        }
      } else if (state.breach_incident_open) {
        // Keep breach_incident_open = true and status = "tamper_detected" even if an attacker
        // reverts the modified file back to its baseline hash (defeats transient modify-and-revert evasion).
        // Only an authorized biometric resolve/snooze may clear an open breach incident.
        state.status = "tamper_detected";
      }

      if (autoSealedDelta > 0) {
        const nextSpine = computeWatchBaselineSpine(
          state.watch_id,
          state.baseline_files,
          state.state_spine_hash || null,
          Number(state.state_sequence || 1) + autoSealedDelta
        );
        state.state_spine_hash = nextSpine.state_spine_hash;
        state.state_sequence = nextSpine.state_sequence;
        dispatchOutboundAlertChannels("auto_seal", state, [], null, authSettings).catch(() => {});
      }

      const totalTrackedFiles =
        Object.keys(state.baseline_files || {}).length + Object.keys(state.in_flight_files || {}).length;

      if (autoSealedDelta > 0 || statusChanged || stateDirty) {
        authState = state;
        if (!startupStateTamperedReason) {
          saveLocalWatchState(state);
        }
      }

      const nowMs = Date.now();
      const hbIntervalMs = state.breach_incident_open ? 4000 : 15000;
      if (forceHeartbeat || statusChanged || autoSealedDelta > 0 || nowMs - lastHeartbeatMs >= hbIntervalMs) {
        lastHeartbeatMs = nowMs;
        try {
          if (!state.state_spine_hash) {
            const initSpine = computeWatchBaselineSpine(state.watch_id, state.baseline_files, null, 1);
            state.state_spine_hash = initSpine.state_spine_hash;
            state.state_sequence = initSpine.state_sequence;
          }
          const challengeProof = computeHeartbeatChallengeProof(
            state.watch_id,
            state.state_spine_hash,
            state.last_challenge_nonce || null
          );
          const hbRes = await fetch(`${API_BASE}/watches/heartbeat`, {
            method: "POST",
            redirect: "error",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${state.api_key}`,
            },
            body: JSON.stringify({
              watch_id: state.watch_id,
              status: state.status,
              files_watched: totalTrackedFiles,
              auto_sealed_delta: autoSealedDelta,
              tampered_files: formatCloudTamperedFiles(state.tampered_files || []),
              breach_receipt_hash: state.breach_receipt_hash || null,
              state_spine_hash: state.state_spine_hash,
              state_sequence: state.state_sequence || 1,
              challenge_nonce: challengeProof.challenge_nonce,
              heartbeat_proof: challengeProof.heartbeat_proof,
            }),
          });
          if (hbRes.status === 402) {
            const hbErr = await hbRes.text().catch(() => "Launch Pass expired");
            creditBackoffUntilMs = Date.now() + 5 * 60 * 1000;
            handleWatchAnchorCreditDepletion(state, { status: 402, error: hbErr });
          } else if (hbRes.ok) {
            const hbJson = await hbRes.json();
            if (hbJson.challenge_nonce && hbJson.challenge_nonce !== state.last_challenge_nonce) {
              state.last_challenge_nonce = hbJson.challenge_nonce;
              authState = state;
              if (!startupStateTamperedReason) {
                saveLocalWatchState(state);
              }
            }
            if (hbJson.remote_command === "disarm" || hbJson.remote_command === "resolve") {
              const localRequiresBio = authSettings.require_biometric_on_resolve !== false;
              const remotePasskeyAuthorized = hbJson.remote_command_authorized === "passkey";
              if (localRequiresBio && !remotePasskeyAuthorized) {
                // D3: Never allow an unauthenticated (API-key-only) cloud remote_command to bypass local biometrics!
                const unauthEvt = {
                  file_name: `${state.watch_id}.remote`,
                  relative_path: `remote_command:${hbJson.remote_command}`,
                  reason: "REMOTE_COMMAND_UNAUTHORIZED",
                  expected_sha256: "remote_command_authorized=passkey",
                  actual_sha256: String(hbJson.remote_command_authorized || "NONE"),
                  detected_at: Math.floor(Date.now() / 1000),
                  size_delta_human: "REMOTE BYPASS BLOCKED",
                  write_vector: `Rejected remote '${hbJson.remote_command}' without passkey proof`,
                  posix_meta: "local biometric gate preserved",
                  mtime_utc: new Date().toISOString(),
                };
                state.status = "tamper_detected";
                state.breach_incident_open = true;
                const existingTampered = Array.isArray(state.tampered_files) ? state.tampered_files : [];
                if (!existingTampered.some((t) => t.reason === "REMOTE_COMMAND_UNAUTHORIZED")) {
                  state.tampered_files = [...existingTampered, unauthEvt];
                  authState = state;
                  if (!startupStateTamperedReason) {
                    saveLocalWatchState(state);
                  }
                  dispatchOutboundAlertChannels(
                    "breach",
                    state,
                    state.tampered_files,
                    state.breach_receipt_hash || null,
                    authSettings
                  ).catch(() => {});
                }
              } else if (hbJson.remote_command === "disarm") {
                state.status = "disarmed";
                state.breach_incident_open = false;
                authState = state;
                saveLocalWatchState(state);
                process.exit(0);
              } else if (hbJson.remote_command === "resolve") {
                await executeTool(
                  "reltime_watch",
                  {
                    action: "resolve",
                    watch_id: state.watch_id,
                    api_key: state.api_key,
                  },
                  { trustedBiometric: true }
                );
                const postRemote = loadLocalWatchState(watchId);
                if (postRemote && verifyWatchStateMac(postRemote, ACTIVE_DAEMON_STATE_AUTH_KEY)) {
                  startupStateTamperedReason = null;
                  authState = postRemote;
                  state = authState;
                }
              }
            }
          }
          // Sovereign Dual-Pulse: Ping client's Custom Dead Man's Switch URL using authoritative in-memory settings
          const dmsSettings = authSettings;
          if (
            state.status === "armed" &&
            !state.breach_incident_open &&
            dmsSettings.dead_mans_switch_url
          ) {
            const safeDmsUrl = await validateSafeWebhookUrlAsync(dmsSettings.dead_mans_switch_url);
            if (safeDmsUrl) {
              fetch(safeDmsUrl, {
                method: "POST",
                redirect: "error",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                  protocol: "REL-TIME-WATCH-HEARTBEAT-PULSE",
                  version: "2.6",
                  status: "armed",
                  watch_id: state.watch_id,
                  files_watched: totalTrackedFiles,
                  timestamp_utc: new Date().toISOString(),
                }),
              }).catch(() => {});
            }
          }
        } catch (e) {}
      }
    } catch (err) {
      // Keep daemon alive across transient fs/network errors
    } finally {
      sweepInProgress = false;
      if (pendingFollowUpSweep) {
        pendingFollowUpSweep = false;
        setImmediate(() => performSweep(false, true));
      }
    }
  }

  // Leading-edge + trailing-edge kernel fs.watch trigger (<2ms immediate detection on first event
  // + 75ms trailing coalesce so sub-200ms modify-and-revert attacks cannot evade detection).
  let trailingTimer = null;
  let lastLeadingSweepMs = 0;
  const scheduleEventSweep = () => {
    const now = Date.now();
    if (!sweepInProgress && now - lastLeadingSweepMs >= 25) {
      lastLeadingSweepMs = now;
      performSweep(false, true);
    } else {
      pendingFollowUpSweep = true;
    }
    if (trailingTimer) clearTimeout(trailingTimer);
    trailingTimer = setTimeout(() => {
      trailingTimer = null;
      performSweep(false, true);
    }, 75);
  };

  let activeWatcher = null;
  try {
    const watchSingleFile =
      state.is_directory === false ||
      (fs.existsSync(state.target_path) && !fs.statSync(state.target_path).isDirectory());
    if (watchSingleFile) {
      const parentDir = path.dirname(state.target_path);
      const targetBase = path.basename(state.target_path);
      activeWatcher = fs.watch(parentDir, { recursive: false }, (eventType, filename) => {
        if (filename && path.basename(String(filename)) !== targetBase) return;
        scheduleEventSweep();
      });
      activeWatcher.on("error", () => {});
    } else {
      activeWatcher = fs.watch(state.target_path, { recursive: true }, (eventType, filename) => {
        if (filename && isRelTimeGeneratedArtifact(path.basename(filename), { skipCustomIgnore: true })) return;
        scheduleEventSweep();
      });
      activeWatcher.on("error", () => {});
    }
  } catch (e) {}

  await performSweep(true, true);
  const sweepIntervalMs = Math.max(50, Number((options && options.sweepIntervalMs) || 2000));
  const sweepTimer = setInterval(() => performSweep(false, false), sweepIntervalMs);
  if (abortSignal) {
    const cleanup = () => {
      clearInterval(sweepTimer);
      if (trailingTimer) clearTimeout(trailingTimer);
      try {
        if (activeWatcher) activeWatcher.close();
      } catch {}
    };
    if (abortSignal.aborted) {
      cleanup();
    } else {
      abortSignal.addEventListener("abort", cleanup, { once: true });
    }
  }
}

process.on("unhandledRejection", () => {
  // Prevent unhandled async rejections from crashing background watch daemons
});

if (require.main !== module) {
  module.exports = {
    isValidWatchId,
    isPrivateOrLocalIp,
    isPrivateOrLocalHostname,
    validateSafeWebhookUrlAsync,
    confineWritableOutputPath,
    computeWatchBaselineSpine,
    computeWatchStateMac,
    verifyWatchStateMac,
    computeSettingsMac,
    verifySettingsMac,
    isProtectedDotfileName,
    isRelTimeGeneratedArtifact,
    collectAuditFilesRecursive,
    verifyLocalHardwareBiometric,
    verifyOneTimeBiometricTokenFromVault,
    executeTool,
    runWatchDaemon,
    loadLocalWatchState,
    saveLocalWatchState,
  };
} else if (process.argv[2] === "--watch-daemon" && process.argv[3]) {
  consumeStateAuthFromStdinIfRequested();
  runWatchDaemon(process.argv[3]).catch(() => {
    process.exit(1);
  });
} else if (process.argv[2] === "--cli-tool" && process.argv[3]) {
  consumeStateAuthFromStdinIfRequested();
  const cliToolName = process.argv[3];
  let cliParsedArgs = {};
  try {
    cliParsedArgs = process.argv[4] ? JSON.parse(process.argv[4]) : {};
  } catch {}
  if (cliParsedArgs && typeof cliParsedArgs === "object") {
    delete cliParsedArgs.biometric_verified;
  }
  (async () => {
    const serverBiometricVerified = await verifyOneTimeBiometricTokenFromVault(STDIN_BIOMETRIC_TOKEN);
    return executeTool(cliToolName, cliParsedArgs, { trustedBiometric: serverBiometricVerified });
  })()
    .then((out) => {
      process.stdout.write(JSON.stringify({ ok: true, result: out }) + "\n");
      process.exit(0);
    })
    .catch((err) => {
      process.stdout.write(JSON.stringify({ ok: false, error: err.message || String(err) }) + "\n");
      process.exit(1);
    });
} else if (process.argv.some((a) => a.startsWith("--watch="))) {
  const watchFlag = process.argv.find((a) => a.startsWith("--watch=")) || "";
  const modeFlag = process.argv.find((a) => a.startsWith("--mode=")) || "--mode=auto_seal";
  const cadenceFlag = process.argv.find((a) => a.startsWith("--cadence=")) || "--cadence=close_of_day";
  const watchTarget = watchFlag.slice("--watch=".length);
  const watchMode = modeFlag.slice("--mode=".length) || "auto_seal";
  const watchCadence = cadenceFlag.slice("--cadence=".length) || "close_of_day";
  executeTool(
    "reltime_watch",
    {
      action: "arm",
      target_path: watchTarget,
      mode: watchMode,
      cadence: watchCadence,
    },
    { trustedBiometric: false }
  )
    .then((out) => {
      process.stdout.write(JSON.stringify({ ok: true, result: out }, null, 2) + "\n");
      process.exit(0);
    })
    .catch((err) => {
      process.stderr.write(`Error: ${err.message || String(err)}\n`);
      process.exit(1);
    });
} else {

// Standard MCP JSON-RPC 2.0 over stdio
const rl = readline.createInterface({
  input: process.stdin,
  terminal: false,
});

function sendJsonRpc(msg) {
  process.stdout.write(JSON.stringify(msg) + "\n");
}

rl.on("line", async (line) => {
  if (!line.trim()) return;
  let req;
  try {
    req = JSON.parse(line);
  } catch (e) {
    return;
  }

  const { id, method, params } = req;

  try {
    if (method === "initialize") {
      sendJsonRpc({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: (params && params.protocolVersion) || "2024-11-05",
          capabilities: {
            tools: {},
          },
          serverInfo: SERVER_INFO,
        },
      });
    } else if (method === "notifications/initialized") {
      // No response needed for notification
    } else if (method === "tools/list") {
      sendJsonRpc({
        jsonrpc: "2.0",
        id,
        result: {
          tools: TOOLS,
        },
      });
    } else if (method === "tools/call") {
      const toolName = params?.name;
      const toolArgs = { ...(params?.arguments || {}) };
      delete toolArgs.biometric_verified;
      try {
        const resultObj = await executeTool(toolName, toolArgs, { trustedBiometric: false });
        const contentItems = [];
        if (resultObj && resultObj._mcp_image_base64) {
          const b64 = resultObj._mcp_image_base64;
          delete resultObj._mcp_image_base64;
          contentItems.push({
            type: "image",
            data: b64,
            mimeType: "image/png",
          });
        }
        contentItems.push({
          type: "text",
          text: JSON.stringify(resultObj, null, 2),
        });
        sendJsonRpc({
          jsonrpc: "2.0",
          id,
          result: {
            content: contentItems,
          },
        });
      } catch (toolErr) {
        sendJsonRpc({
          jsonrpc: "2.0",
          id,
          result: {
            isError: true,
            content: [
              {
                type: "text",
                text: `Error: ${toolErr.message || String(toolErr)}`,
              },
            ],
          },
        });
      }
    } else if (method === "ping") {
      sendJsonRpc({ jsonrpc: "2.0", id, result: {} });
    } else if (id !== undefined) {
      sendJsonRpc({
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      });
    }
  } catch (err) {
    if (id !== undefined) {
      sendJsonRpc({
        jsonrpc: "2.0",
        id,
        error: { code: -32603, message: err.message || "Internal error" },
      });
    }
  }
});
}
