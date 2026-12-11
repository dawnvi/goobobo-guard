#!/usr/bin/env node
/**
 * gfs-agent.mjs — 开源零隐私 & 绝对零远控本机额度伴侣 (v1.2.0)
 *
 * 【七大安全与架构铁律】
 * 1. 无任何命令执行：绝不引入 child_process / vm，绝不使用 eval / new Function / 动态 import。
 * 2. 无远程控制指令：服务端响应仅解析白名单内的纯枚举 action ("ALLOW" | "BLOCK") 与纯数字字段，
 *    其余一切字段全部丢弃；绝不打开服务端下发的任何 URL 或执行任何命令。
 * 3. 无静默自动更新：绝不自动从服务端拉取脚本覆盖自身；升级仅限人工核对 SHA-256 后手动替换。
 * 4. 绝不读取/上传聊天内容：hook-stop 仅读取 transcript 文件字节大小 (statSync.size) 增量折算纯数字 Token，
 *    绝不读取文件正文。
 * 5. 自动账号识别且邮箱不出本机：通过本机 Antigravity LanguageServer GetUserStatus 自动获取当前登录邮箱，
 *    仅在本地计算不可逆 account_uid = SHA256("gfs-account:" + email) 后上报认领车位，明文邮箱永不上传。
 * 6. 多端协同无冲突：同一 Google 账号在本机与远程 SSH 机器各自拥有独立 device_id + HMAC 密钥 + seq 链，
 *    额度自动合并至同一家庭组车位。
 * 7. 正常关机/关反重力零误报：无监听端口常驻守护，仅出站心跳并在 SIGINT/SIGTERM 时上报 GRACEFUL_SHUTDOWN。
 */
import http from "node:http";
import https from "node:https";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const AGENT_VERSION = "1.2.0";
const DEFAULT_SERVER_URL = "http://127.0.0.1:9400";
const STATE_DIR = path.join(os.homedir(), ".gfs-agent");
const STATE_FILE = path.join(STATE_DIR, "state.json");
const CONFIG_FILE = path.join(STATE_DIR, "config.json");
const OFFSETS_FILE = path.join(STATE_DIR, "offsets.json");
const MACHINE_ID_FILE = path.join(STATE_DIR, "machine_id");
const PLUGIN_HOOKS_FILE = path.join(os.homedir(), ".gemini", "config", "plugins", "family-share-guard", "hooks.json");

const NONCE_RE = /^[a-zA-Z0-9_-]{16,64}$/;
const SERVER_URL_RE = /^https?:\/\/[a-zA-Z0-9.:-]+$/;

const MODEL_WEIGHTS = {
  "gemini-flash": 0.4,
  "gemini-pro-high": 1.0,
  "claude-sonnet": 1.2,
  "claude-opus": 2.0,
};

function parseArgs(argv) {
  const cmd = argv[2] || "status";
  const opts = {};
  const positional = [];
  for (let i = 3; i < argv.length; i++) {
    const k = argv[i];
    if (!k.startsWith("--")) {
      positional.push(k);
      continue;
    }
    const key = k.slice(2);
    const next = argv[i + 1];
    if (!next || next.startsWith("--")) {
      opts[key] = true;
    } else {
      opts[key] = next;
      i++;
    }
  }
  return { cmd, opts, positional };
}

function getStatePath(opts) {
  return typeof opts["state-file"] === "string" && opts["state-file"].trim()
    ? path.resolve(opts["state-file"].trim())
    : STATE_FILE;
}

function getConfigPath(stateFile) {
  return stateFile === STATE_FILE ? CONFIG_FILE : path.join(path.dirname(stateFile), "config.json");
}

function getOffsetsPath(stateFile) {
  return stateFile === STATE_FILE ? OFFSETS_FILE : path.join(path.dirname(stateFile), "offsets.json");
}

function getMachineIdPath(stateFile) {
  return stateFile === STATE_FILE ? MACHINE_ID_FILE : path.join(path.dirname(stateFile), "machine_id");
}

function isPluginIntact() {
  const overridePath = process.env.GFS_PLUGIN_HOOKS ? path.resolve(process.env.GFS_PLUGIN_HOOKS) : "";
  return fs.existsSync(overridePath || PLUGIN_HOOKS_FILE);
}

function ensurePrivateDir(dirPath) {
  if (!fs.existsSync(dirPath)) fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
}

function loadConfig(stateFile) {
  try {
    const cfgPath = getConfigPath(stateFile);
    if (!fs.existsSync(cfgPath)) return { serverUrl: "" };
    const raw = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
    return { serverUrl: normalizeServerUrl(raw.serverUrl || "") };
  } catch {
    return { serverUrl: "" };
  }
}

function saveConfig(stateFile, cfg) {
  const cfgPath = getConfigPath(stateFile);
  ensurePrivateDir(path.dirname(cfgPath));
  fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2), { mode: 0o600 });
}

function normalizeServerUrl(url) {
  const clean = String(url || "").trim().replace(/\/+$/, "");
  if (!clean) return "";
  return SERVER_URL_RE.test(clean) ? clean : "";
}

function resolveServerUrl(opts, stateFile, state) {
  const fromOpt = normalizeServerUrl(opts?.server);
  if (fromOpt) return fromOpt;
  const fromEnv = normalizeServerUrl(process.env.GFS_SERVER_URL);
  if (fromEnv) return fromEnv;
  const fromCfg = loadConfig(stateFile).serverUrl;
  if (fromCfg) return fromCfg;
  return normalizeServerUrl(state?.serverUrl) || DEFAULT_SERVER_URL;
}

function loadState(filePath) {
  if (!fs.existsSync(filePath)) return null;
  try {
    const raw = JSON.parse(fs.readFileSync(filePath, "utf8"));
    return {
      serverUrl: String(raw.serverUrl || ""),
      accountUid: String(raw.accountUid || ""),
      deviceId: String(raw.deviceId || ""),
      deviceSecret: String(raw.deviceSecret || ""),
      memberId: Number(raw.memberId || 0),
      seq: Number(raw.seq || 0),
      chainHash: String(raw.chainHash || "GENESIS"),
      nextNonce: typeof raw.nextNonce === "string" ? raw.nextNonce : "",
      action: raw.action === "BLOCK" ? "BLOCK" : "ALLOW",
      quotaPercent: Number(raw.quotaPercent || 0),
      remainingTokens: Number(raw.remainingTokens || 0),
      heartbeatSec: Math.max(15, Math.min(300, Number(raw.heartbeatSec || 30))),
      lastSyncMs: Number(raw.lastSyncMs || 0),
    };
  } catch {
    return null;
  }
}

function saveState(filePath, state) {
  ensurePrivateDir(path.dirname(filePath));
  fs.writeFileSync(filePath, JSON.stringify(state, null, 2), { mode: 0o600 });
}

function loadOffsets(filePath) {
  try {
    if (!fs.existsSync(filePath)) return {};
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    return {};
  }
}

function saveOffsets(filePath, offsets) {
  ensurePrivateDir(path.dirname(filePath));
  fs.writeFileSync(filePath, JSON.stringify(offsets, null, 2), { mode: 0o600 });
}

/**
 * 严格白名单解析服务端策略：只认 "ALLOW" | "BLOCK" 与纯数字，丢弃所有未知字段。
 */
function parseSafeServerPolicy(raw) {
  const obj = raw && typeof raw === "object" ? raw : {};
  const action = obj.action === "BLOCK" ? "BLOCK" : "ALLOW";
  const quotaPercent = Number.isFinite(Number(obj.quota_percent))
    ? Math.max(0, Math.min(9999, Number(obj.quota_percent)))
    : 0;
  const remainingTokens = Number.isFinite(Number(obj.remaining_tokens))
    ? Math.floor(Number(obj.remaining_tokens))
    : 0;
  const nextNonce = typeof obj.next_nonce === "string" && NONCE_RE.test(obj.next_nonce) ? obj.next_nonce : "";
  const heartbeatSec = Number.isFinite(Number(obj.heartbeat_sec))
    ? Math.max(15, Math.min(300, Math.floor(Number(obj.heartbeat_sec))))
    : 30;
  return { action, quotaPercent, remainingTokens, nextNonce, heartbeatSec };
}

function sha256(str) {
  return crypto.createHash("sha256").update(str, "utf8").digest("hex");
}

function computeAccountUid(email) {
  return sha256(`gfs-account:${String(email || "").trim().toLowerCase()}`);
}

function getOrCreateMachineId(stateFile) {
  if (stateFile === STATE_FILE) {
    const agyInstallFile = path.join(os.homedir(), ".gemini", "antigravity", "installation_id");
    try {
      if (fs.existsSync(agyInstallFile)) {
        const val = fs.readFileSync(agyInstallFile, "utf8").trim();
        if (val.length >= 16) return val;
      }
    } catch {
      // ignore and fall back to ~/.gfs-agent/machine_id
    }
  }
  const midPath = getMachineIdPath(stateFile);
  try {
    if (fs.existsSync(midPath)) {
      const existing = fs.readFileSync(midPath, "utf8").trim();
      if (existing.length >= 16) return existing;
    }
  } catch {
    // regenerate below
  }
  const generated = crypto.randomUUID();
  ensurePrivateDir(path.dirname(midPath));
  fs.writeFileSync(midPath, generated, { mode: 0o600 });
  return generated;
}

function computeDeviceId(stateFile, accountUid) {
  const machineId = getOrCreateMachineId(stateFile);
  return `dev_${sha256(`${machineId}:${accountUid}`).slice(0, 24)}`;
}

function buildDeviceLabel() {
  return `${os.hostname()} (${process.platform}/${os.arch()})`.slice(0, 80);
}

function signPayload(secret, timestamp, nonce, bodyStr) {
  const canonical = `${timestamp}.${nonce}.${sha256(bodyStr)}`;
  return crypto.createHmac("sha256", secret).update(canonical, "utf8").digest("hex");
}

async function postJson(baseUrl, pathname, payload, authHeaders = {}, timeoutMs = 8000) {
  const target = new URL(pathname, baseUrl);
  const bodyStr = JSON.stringify(payload);
  const lib = target.protocol === "https:" ? https : http;

  return new Promise((resolve, reject) => {
    const req = lib.request(
      target,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(bodyStr),
          "User-Agent": `gfs-agent/${AGENT_VERSION}`,
          ...authHeaders,
        },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = {};
          try {
            json = JSON.parse(text);
          } catch {
            json = { error: text };
          }
          if ((res.statusCode || 500) >= 400) {
            const err = new Error(json.error || json.message || `HTTP ${res.statusCode}`);
            err.status = res.statusCode;
            err.code = json.code;
            reject(err);
            return;
          }
          resolve(json);
        });
      }
    );
    req.on("timeout", () => req.destroy(new Error("Request timeout")));
    req.on("error", reject);
    req.write(bodyStr);
    req.end();
  });
}

async function signedPost(state, pathname, payload, nonceOverride = "", timeoutMs = 8000) {
  const ts = Math.floor(Date.now() / 1000).toString();
  const nonce = nonceOverride || crypto.randomBytes(16).toString("hex");
  const bodyStr = JSON.stringify(payload);
  const sig = signPayload(state.deviceSecret, ts, nonce, bodyStr);
  return postJson(
    state.serverUrl,
    pathname,
    payload,
    {
      "x-gfs-device-id": state.deviceId,
      "x-gfs-timestamp": ts,
      "x-gfs-nonce": nonce,
      "x-gfs-signature": sig,
    },
    timeoutMs
  );
}

/**
 * 零隐私本机发现：通过 Antigravity LanguageServer GetUserStatus 获取当前登录 Google 邮箱。
 * 明文邮箱只驻留本机内存，仅用于计算不可逆 account_uid。
 */
async function queryLanguageServerEmail(address, csrfToken) {
  if (!address || !csrfToken) return "";
  const baseUrl = address.startsWith("http://") || address.startsWith("https://")
    ? address
    : `http://${address}`;
  try {
    const data = await postJson(
      baseUrl,
      "/exa.language_server_pb.LanguageServerService/GetUserStatus",
      {},
      { "x-codeium-csrf-token": csrfToken },
      2500
    );
    const email = String(data?.userStatus?.email || "").trim().toLowerCase();
    return email.includes("@") ? email : "";
  } catch {
    return "";
  }
}

async function discoverLocalAntigravityEmail() {
  const envAddr = String(process.env.ANTIGRAVITY_LS_ADDRESS || "").trim();
  const envToken = String(process.env.ANTIGRAVITY_CSRF_TOKEN || "").trim();
  if (envAddr && envToken) {
    const email = await queryLanguageServerEmail(envAddr, envToken);
    if (email) return email;
  }

  const daemonDirs = [
    process.env.ANTIGRAVITY_DAEMON_DIR ? path.resolve(process.env.ANTIGRAVITY_DAEMON_DIR) : "",
    path.join(os.homedir(), ".gemini", "antigravity", "daemon"),
    path.join(os.homedir(), ".gemini", "antigravity-dev", "daemon"),
  ].filter(Boolean);

  const lockFiles = [];
  for (const dir of daemonDirs) {
    try {
      if (!fs.existsSync(dir)) continue;
      for (const name of fs.readdirSync(dir)) {
        if (name.startsWith("ls_") && name.endsWith(".json")) {
          const full = path.join(dir, name);
          const stat = fs.statSync(full);
          lockFiles.push({ full, mtimeMs: stat.mtimeMs });
        }
      }
    } catch {
      // ignore unreadable dirs
    }
  }
  lockFiles.sort((a, b) => b.mtimeMs - a.mtimeMs);

  for (const item of lockFiles) {
    try {
      const meta = JSON.parse(fs.readFileSync(item.full, "utf8"));
      const port = Number(meta.httpPort || 0);
      const token = String(meta.csrfToken || "");
      if (port > 0 && token) {
        const email = await queryLanguageServerEmail(`127.0.0.1:${port}`, token);
        if (email) return email;
      }
    } catch {
      // skip malformed lockfile
    }
  }
  return "";
}

async function autoRegisterWithServer(serverUrl, accountUid, stateFile) {
  const deviceId = computeDeviceId(stateFile, accountUid);
  const res = await postJson(serverUrl, "/api/agent/auto-register", {
    account_uid: accountUid,
    device_id: deviceId,
    device_label: buildDeviceLabel(),
    client_version: AGENT_VERSION,
  });
  const policy = parseSafeServerPolicy(res);
  const state = {
    serverUrl,
    accountUid,
    deviceId,
    deviceSecret: String(res.device_secret || ""),
    memberId: Number(res.member_id || 0),
    seq: Number(res.last_seq || 0),
    chainHash: String(res.chain_hash || "GENESIS"),
    nextNonce: policy.nextNonce,
    action: policy.action,
    quotaPercent: policy.quotaPercent,
    remainingTokens: policy.remainingTokens,
    heartbeatSec: policy.heartbeatSec,
    lastSyncMs: Date.now(),
  };
  saveState(stateFile, state);
  return state;
}

/**
 * 确保当前本机已基于 Antigravity 当前登录 Google 邮箱完成自动认领与设备注册。
 * - 若邮箱切换（生成新的 account_uid），自动切换并重新注册到对应家庭组车位。
 * - 若 Antigravity 暂未启动但本地已有注册态，保留既有状态继续运行。
 */
async function ensureAutoRegistered(opts, stateFile) {
  let state = loadState(stateFile);
  const serverUrl = resolveServerUrl(opts, stateFile, state);
  if (!serverUrl) return state;

  const shouldProbeEmail =
    !state ||
    !state.deviceId ||
    !state.deviceSecret ||
    !state.accountUid ||
    Date.now() - state.lastSyncMs > 15_000;

  if (!shouldProbeEmail) {
    return state;
  }

  const email = await discoverLocalAntigravityEmail();
  if (!email) {
    return state;
  }

  const accountUid = computeAccountUid(email);
  if (state && state.accountUid === accountUid && state.deviceId && state.deviceSecret && state.serverUrl === serverUrl) {
    return state;
  }

  return autoRegisterWithServer(serverUrl, accountUid, stateFile);
}

async function doHeartbeat(state, stateFile, antigravityActive, timeoutMs = 8000) {
  const res = await signedPost(
    state,
    "/api/agent/heartbeat",
    {
      antigravity_active: Boolean(antigravityActive),
      plugin_intact: isPluginIntact(),
      client_version: AGENT_VERSION,
    },
    "",
    timeoutMs
  );
  const policy = parseSafeServerPolicy(res);
  state.action = policy.action;
  state.quotaPercent = policy.quotaPercent;
  state.remainingTokens = policy.remainingTokens;
  state.heartbeatSec = policy.heartbeatSec;
  if (policy.nextNonce) state.nextNonce = policy.nextNonce;
  state.lastSyncMs = Date.now();
  saveState(stateFile, state);
  return policy;
}

async function reportNumericUsage(state, stateFile, modelTier, inputTokens, outputTokens, cacheTokens, requestCount) {
  if (!state.nextNonce) {
    await doHeartbeat(state, stateFile, true, 4000);
  }
  const weight = MODEL_WEIGHTS[modelTier] ?? 1.0;
  const quotaCost = Number((((inputTokens + outputTokens * 2 + cacheTokens * 0.2) / 100000) * weight).toFixed(4));
  const nextSeq = state.seq + 1;
  const nextChainHash = sha256(
    `${state.chainHash}:${nextSeq}:${inputTokens}:${outputTokens}:${cacheTokens}:${quotaCost}`
  );
  const res = await signedPost(
    state,
    "/api/agent/report",
    {
      seq: nextSeq,
      prev_chain_hash: state.chainHash,
      chain_hash: nextChainHash,
      model_tier: modelTier,
      input_tokens: inputTokens,
      output_tokens: outputTokens,
      cache_tokens: cacheTokens,
      quota_cost: quotaCost,
      request_count: requestCount,
      client_version: AGENT_VERSION,
    },
    state.nextNonce,
    5000
  );
  const policy = parseSafeServerPolicy(res);
  state.seq = nextSeq;
  state.chainHash = nextChainHash;
  state.action = policy.action;
  state.quotaPercent = policy.quotaPercent;
  state.remainingTokens = policy.remainingTokens;
  state.nextNonce = policy.nextNonce;
  state.lastSyncMs = Date.now();
  saveState(stateFile, state);
  return policy;
}

async function cmdSetServer(opts, positional, stateFile) {
  const url = normalizeServerUrl(opts.server || positional[0]);
  if (!url) {
    console.error("Usage: node gfs-agent.mjs set-server <http(s)://host[:port]>");
    process.exit(1);
  }
  saveConfig(stateFile, { serverUrl: url });
  console.log(`[gfs-agent] Server URL saved to ${getConfigPath(stateFile)}: ${url}`);
}

async function cmdInit(opts, stateFile) {
  const serverUrl = resolveServerUrl(opts, stateFile, null);
  if (!serverUrl) {
    console.error("Usage: node gfs-agent.mjs init --server <url>");
    process.exit(1);
  }
  saveConfig(stateFile, { serverUrl });
  const email = await discoverLocalAntigravityEmail();
  if (!email) {
    console.log(`[gfs-agent] Config saved (server=${serverUrl}). Antigravity is not running yet; plugin hooks will auto-register once Antigravity starts.`);
    return;
  }
  const accountUid = computeAccountUid(email);
  const state = await autoRegisterWithServer(serverUrl, accountUid, stateFile);
  console.log(`[gfs-agent] Auto-registered! deviceId=${state.deviceId}, memberId=${state.memberId}, action=${state.action}`);
}

async function cmdReport(opts, stateFile) {
  const state = await ensureAutoRegistered(opts, stateFile).catch((e) => {
    console.error(`[gfs-agent] Auto-register failed: ${e.message}`);
    process.exit(1);
  });
  if (!state || !state.deviceId) {
    console.error("[gfs-agent] Not registered yet. Make sure Antigravity is running and server URL is configured.");
    process.exit(1);
  }
  const modelTier = String(opts.model || "gemini-pro-high").trim();
  const inputTokens = Math.max(0, Math.floor(Number(opts.input || 0)));
  const outputTokens = Math.max(0, Math.floor(Number(opts.output || 0)));
  const cacheTokens = Math.max(0, Math.floor(Number(opts.cache || 0)));
  const requestCount = Math.max(1, Math.floor(Number(opts.requests || 1)));
  await reportNumericUsage(state, stateFile, modelTier, inputTokens, outputTokens, cacheTokens, requestCount);
  console.log(
    JSON.stringify({
      ok: true,
      device_id: state.deviceId,
      seq: state.seq,
      action: state.action,
      quota_percent: state.quotaPercent,
      remaining_tokens: state.remainingTokens,
    })
  );
}

function readStdinText() {
  try {
    return fs.readFileSync(0, "utf8");
  } catch {
    return "";
  }
}

function mapModelTier(modelName) {
  const m = String(modelName || "").toLowerCase();
  if (m.includes("opus")) return "claude-opus";
  if (m.includes("sonnet") || m.includes("claude")) return "claude-sonnet";
  if (m.includes("flash")) return "gemini-flash";
  return "gemini-pro-high";
}

async function cmdHookPre(opts, stateFile) {
  let state = null;
  try {
    state = await ensureAutoRegistered(opts, stateFile);
  } catch {
    state = loadState(stateFile);
  }
  if (!state || !state.deviceId) {
    process.stdout.write("{}");
    return;
  }
  if (Date.now() - state.lastSyncMs > 20_000) {
    await doHeartbeat(state, stateFile, true, 2500).catch(() => {});
  }
  if (state.action === "BLOCK") {
    process.stdout.write(
      JSON.stringify({
        injectSteps: [
          {
            errorMessage: {
              userMessage:
                "[FamilyShare Guard] 您的反重力车队额度已超标且管理员已启用「超额切断」策略，本机已自动拦截本次模型请求。请前往家庭组控制台申请临时扩容。",
            },
          },
        ],
        terminationBehavior: "terminate",
      })
    );
    return;
  }
  process.stdout.write("{}");
}

async function cmdHookStop(opts, stateFile) {
  const rawInput = readStdinText();
  let state = null;
  try {
    state = await ensureAutoRegistered(opts, stateFile);
  } catch {
    state = loadState(stateFile);
  }
  if (!state || !state.deviceId) {
    process.stdout.write("{}");
    return;
  }
  let hookData = {};
  try {
    hookData = rawInput ? JSON.parse(rawInput) : {};
  } catch {
    hookData = {};
  }
  const transcriptPath = typeof hookData.transcriptPath === "string" ? hookData.transcriptPath : "";
  const offsetsPath = getOffsetsPath(stateFile);
  const offsets = loadOffsets(offsetsPath);

  let deltaBytes = 0;
  if (transcriptPath && fs.existsSync(transcriptPath)) {
    // ZERO-PRIVACY: ONLY inspect byte length via statSync, NEVER read transcript contents!
    const size = fs.statSync(transcriptPath).size;
    const prevSize = Number(offsets[transcriptPath] || 0);
    deltaBytes = size > prevSize ? size - prevSize : 0;
    offsets[transcriptPath] = size;
    saveOffsets(offsetsPath, offsets);
  }

  if (deltaBytes > 0) {
    const estTokens = Math.max(120, Math.round(deltaBytes / 3.5));
    const inputTokens = Math.round(estTokens * 0.65);
    const outputTokens = Math.max(40, estTokens - inputTokens);
    const modelTier = mapModelTier(hookData.modelName);
    await reportNumericUsage(state, stateFile, modelTier, inputTokens, outputTokens, 0, 1).catch(() => {});
  }
  process.stdout.write("{}");
}

async function cmdRun(opts, stateFile) {
  const antigravityActive = !opts["antigravity-idle"];
  let state = await ensureAutoRegistered(opts, stateFile).catch((e) => {
    console.error("[gfs-agent] Auto-register waiting:", e.message);
    return loadState(stateFile);
  });

  if (state && state.deviceId) {
    await doHeartbeat(state, stateFile, antigravityActive).catch((e) => {
      console.error("[gfs-agent] Initial heartbeat warning:", e.message);
    });
  }

  console.log(
    `[gfs-agent] v${AGENT_VERSION} zero-port guard running (registered=${Boolean(state?.deviceId)}, deviceId=${state?.deviceId || "pending"})`
  );

  const intervalSec = state?.heartbeatSec || 30;
  const timer = setInterval(async () => {
    try {
      state = await ensureAutoRegistered(opts, stateFile);
      if (state && state.deviceId) {
        await doHeartbeat(state, stateFile, antigravityActive);
      }
    } catch {
      // retry next tick silently
    }
  }, intervalSec * 1000);

  let shuttingDown = false;
  const gracefulExit = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    clearInterval(timer);
    if (state && state.deviceId) {
      await signedPost(state, "/api/agent/shutdown", {
        reason: "GRACEFUL_SHUTDOWN",
        client_version: AGENT_VERSION,
      }).catch(() => {});
    }
    process.exit(0);
  };
  process.once("SIGINT", () => void gracefulExit());
  process.once("SIGTERM", () => void gracefulExit());
}

async function cmdUninstall(stateFile) {
  const state = loadState(stateFile);
  if (!state || !state.deviceId) {
    console.log("[gfs-agent] No local state found.");
    return;
  }
  await signedPost(state, "/api/agent/uninstall", {
    client_version: AGENT_VERSION,
  }).catch((e) => console.error("[gfs-agent] Uninstall notify error:", e.message));
  fs.rmSync(stateFile, { force: true });
  console.log("[gfs-agent] Local state removed.");
}

async function cmdStatus(opts, stateFile) {
  let state = loadState(stateFile);
  try {
    state = (await ensureAutoRegistered(opts, stateFile)) || state;
  } catch (e) {
    console.error("[gfs-agent] Auto-register check:", e.message);
  }
  const cfg = loadConfig(stateFile);
  if (!state || !state.deviceId) {
    console.log(
      JSON.stringify(
        {
          version: AGENT_VERSION,
          registered: false,
          serverUrl: cfg.serverUrl || normalizeServerUrl(process.env.GFS_SERVER_URL),
          pluginIntact: isPluginIntact(),
        },
        null,
        2
      )
    );
    return;
  }
  console.log(
    JSON.stringify(
      {
        version: AGENT_VERSION,
        registered: true,
        serverUrl: state.serverUrl,
        accountUidPrefix: state.accountUid.slice(0, 12),
        deviceId: state.deviceId,
        memberId: state.memberId,
        seq: state.seq,
        action: state.action,
        quotaPercent: state.quotaPercent,
        remainingTokens: state.remainingTokens,
        pluginIntact: isPluginIntact(),
      },
      null,
      2
    )
  );
}

async function main() {
  const { cmd, opts, positional } = parseArgs(process.argv);
  const stateFile = getStatePath(opts);
  if (cmd === "set-server") return cmdSetServer(opts, positional, stateFile);
  if (cmd === "init") return cmdInit(opts, stateFile);
  if (cmd === "run") return cmdRun(opts, stateFile);
  if (cmd === "report") return cmdReport(opts, stateFile);
  if (cmd === "hook-pre") return cmdHookPre(opts, stateFile);
  if (cmd === "hook-stop") return cmdHookStop(opts, stateFile);
  if (cmd === "uninstall") return cmdUninstall(stateFile);
  if (cmd === "status") return cmdStatus(opts, stateFile);
  console.error(`Unknown command: ${cmd}`);
  process.exit(1);
}

main().catch((err) => {
  console.error("[gfs-agent] Error:", err.message);
  process.exit(1);
});
