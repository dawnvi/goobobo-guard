#!/usr/bin/env node
/**
 * gfs-agent.mjs — 开源零隐私 & 绝对零远控本机额度伴侣 (v1.1.0)
 *
 * 【六大安全铁律（架构级不可绕过）】
 * 1. 无任何命令执行：绝不引入 child_process / vm，绝不使用 eval / new Function / 动态 import。
 * 2. 无远程控制指令：服务端响应仅解析白名单内的纯枚举 action ("ALLOW" | "BLOCK") 与纯数字字段，
 *    其余一切字段全部丢弃；绝不打开服务端下发的任何 URL 或执行任何命令。
 * 3. 无静默自动更新：绝不自动从服务端拉取脚本覆盖自身；升级仅限人工核对 SHA-256 后手动替换。
 * 4. 绝不读取/上传聊天内容：hook-stop 仅读取 transcript 文件字节大小 (statSync.size) 增量折算纯数字 Token，
 *    绝不读取文件正文；本地代理仅做 127.0.0.1 纯 TLS/CONNECT 透传，不安装系统根证书。
 * 5. 正常关机/关反重力零误报：支持 --antigravity-idle 上报待机状态；收到 SIGINT/SIGTERM 退出前
 *    发送 GRACEFUL_SHUTDOWN 信号并保留本地 seq 与 chainHash。
 * 6. 严格本地绑定：本地状态仅存 ~/.gfs-agent/ (0600)，本地服务仅监听 127.0.0.1。
 */
import http from "node:http";
import https from "node:https";
import net from "node:net";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const AGENT_VERSION = "1.1.0";
const STATE_DIR = path.join(os.homedir(), ".gfs-agent");
const STATE_FILE = path.join(STATE_DIR, "state.json");
const OFFSETS_FILE = path.join(STATE_DIR, "offsets.json");
const PLUGIN_HOOKS_FILE = path.join(os.homedir(), ".gemini", "config", "plugins", "family-share-guard", "hooks.json");

const NONCE_RE = /^[a-zA-Z0-9_-]{16,64}$/;
const PAIR_CODE_RE = /^GFS-[0-9A-F]{8}$/;
const SERVER_URL_RE = /^https?:\/\/[a-zA-Z0-9.:-]+$/;

const MODEL_WEIGHTS = {
  "gemini-flash": 0.4,
  "gemini-pro-high": 1.0,
  "claude-sonnet": 1.2,
  "claude-opus": 2.0,
};

const HARDCODED_BLOCKED_TEXT = [
  "HTTP/1.1 429 Too Many Requests",
  "Content-Type: text/plain; charset=utf-8",
  "Connection: close",
  "",
  "[FamilyShare Guard] 本周期反重力额度已超标且车头已启用「超额切断」策略，当前请求已被本机守护拦截。请前往家庭组控制台「我的车位」页面申请临时扩容。",
].join("\r\n");

function parseArgs(argv) {
  const cmd = argv[2] || "status";
  const opts = {};
  for (let i = 3; i < argv.length; i++) {
    const k = argv[i];
    if (!k.startsWith("--")) continue;
    const key = k.slice(2);
    const next = argv[i + 1];
    if (!next || next.startsWith("--")) {
      opts[key] = true;
    } else {
      opts[key] = next;
      i++;
    }
  }
  return { cmd, opts };
}

function getStatePath(opts) {
  return typeof opts["state-file"] === "string" && opts["state-file"].trim()
    ? path.resolve(opts["state-file"].trim())
    : STATE_FILE;
}

function getOffsetsPath(stateFile) {
  return stateFile === STATE_FILE ? OFFSETS_FILE : path.join(path.dirname(stateFile), "offsets.json");
}

function isPluginIntact() {
  return fs.existsSync(PLUGIN_HOOKS_FILE);
}

function loadState(filePath) {
  if (!fs.existsSync(filePath)) return null;
  const raw = JSON.parse(fs.readFileSync(filePath, "utf8"));
  return {
    serverUrl: String(raw.serverUrl || ""),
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
    proxyPort: Math.max(1024, Math.min(65535, Number(raw.proxyPort || 18900))),
    lastSyncMs: Number(raw.lastSyncMs || 0),
  };
}

function saveState(filePath, state) {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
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
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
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

function isProtectedAiEndpoint(hostHeader) {
  const h = String(hostHeader || "").toLowerCase();
  return (
    h.includes("generativelanguage.googleapis.com") ||
    h.includes("aiplatform.googleapis.com") ||
    h.includes("antigravity") ||
    h.includes("daily-cloudcode-pa.googleapis.com") ||
    h.includes("cloudcode-pa.googleapis.com")
  );
}

async function pairWithServer(serverUrl, pairCode, proxyPort, stateFile) {
  const deviceId = `dev-${crypto.randomBytes(8).toString("hex")}`;
  const res = await postJson(serverUrl, "/api/agent/pair", {
    pair_code: pairCode,
    device_id: deviceId,
    client_version: AGENT_VERSION,
  });
  const policy = parseSafeServerPolicy(res);
  const state = {
    serverUrl,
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
    proxyPort,
    lastSyncMs: Date.now(),
  };
  saveState(stateFile, state);
  return state;
}

async function cmdInit(opts, stateFile) {
  const serverUrl = String(opts.server || "").trim().replace(/\/+$/, "");
  const pairCode = String(opts.code || "").trim();
  const proxyPort = Math.max(1024, Math.min(65535, Number(opts.port || 18900)));
  if (!serverUrl || !pairCode) {
    console.error("Usage: node gfs-agent.mjs init --server <url> --code <pair_code> [--port 18900]");
    process.exit(1);
  }
  const state = await pairWithServer(serverUrl, pairCode, proxyPort, stateFile);
  console.log(`[gfs-agent] Paired successfully! deviceId=${state.deviceId}, state=${stateFile}`);
  console.log(`[gfs-agent] Current policy action=${state.action}, quota=${state.quotaPercent}%`);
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

async function cmdReport(opts, stateFile) {
  const state = loadState(stateFile);
  if (!state) {
    console.error("[gfs-agent] Not paired yet. Run `init` first.");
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

async function cmdHookPre(stateFile) {
  const state = loadState(stateFile);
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

async function cmdHookStop(stateFile) {
  const rawInput = readStdinText();
  const state = loadState(stateFile);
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

function sendCorsJson(res, status, data) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
  });
  res.end(JSON.stringify(data));
}

async function cmdRun(opts, stateFile) {
  let state = loadState(stateFile);
  const port = Math.max(1024, Math.min(65535, Number(opts.port || state?.proxyPort || 18900)));
  const antigravityActive = !opts["antigravity-idle"];

  if (state && state.deviceId) {
    await doHeartbeat(state, stateFile, antigravityActive).catch((e) => {
      console.error("[gfs-agent] Initial heartbeat warning:", e.message);
    });
  }

  const proxyServer = http.createServer(async (req, res) => {
    const reqUrl = String(req.url || "/");
    const method = String(req.method || "GET").toUpperCase();

    if (method === "OPTIONS") {
      return sendCorsJson(res, 204, {});
    }

    if (reqUrl === "/local-status" && method === "GET") {
      return sendCorsJson(res, 200, {
        installed: true,
        version: AGENT_VERSION,
        paired: Boolean(state?.deviceId),
        device_id: state?.deviceId || "",
        member_id: state?.memberId || 0,
        action: state?.action || "ALLOW",
        quota_percent: state?.quotaPercent || 0,
        plugin_intact: isPluginIntact(),
      });
    }

    if (reqUrl === "/local-pair" && method === "POST") {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
        const serverUrl = String(body.server_url || "").trim().replace(/\/+$/, "");
        const pairCode = String(body.pair_code || "").trim();
        if (!SERVER_URL_RE.test(serverUrl) || !PAIR_CODE_RE.test(pairCode)) {
          return sendCorsJson(res, 400, { error: "Invalid server_url or pair_code format" });
        }
        state = await pairWithServer(serverUrl, pairCode, port, stateFile);
        return sendCorsJson(res, 200, {
          ok: true,
          paired: true,
          device_id: state.deviceId,
          member_id: state.memberId,
          action: state.action,
        });
      } catch (err) {
        return sendCorsJson(res, 400, { error: err.message });
      }
    }

    const targetHost = req.headers.host || reqUrl;
    if (isProtectedAiEndpoint(targetHost) && state?.action === "BLOCK") {
      res.writeHead(429, { "Content-Type": "text/plain; charset=utf-8" });
      res.end(HARDCODED_BLOCKED_TEXT.split("\r\n\r\n")[1]);
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        gate: "gfs-agent",
        action: state?.action || "ALLOW",
        quota_percent: state?.quotaPercent || 0,
      })
    );
  });

  proxyServer.on("connect", (req, clientSocket, head) => {
    if (isProtectedAiEndpoint(req.url) && state?.action === "BLOCK") {
      clientSocket.end(HARDCODED_BLOCKED_TEXT);
      return;
    }
    const [host, portStr] = String(req.url || "").split(":");
    const targetPort = Number(portStr) || 443;
    const upstream = net.connect(targetPort, host, () => {
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head && head.length) upstream.write(head);
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });
    upstream.on("error", () => clientSocket.destroy());
    clientSocket.on("error", () => upstream.destroy());
  });

  await new Promise((resolve) => proxyServer.listen(port, "127.0.0.1", resolve));
  console.log(`[gfs-agent] Listening on http://127.0.0.1:${port} (paired=${Boolean(state?.deviceId)})`);

  const intervalSec = state?.heartbeatSec || 30;
  const timer = setInterval(() => {
    state = loadState(stateFile);
    if (state && state.deviceId) {
      void doHeartbeat(state, stateFile, antigravityActive).catch(() => {});
    }
  }, intervalSec * 1000);
  timer.unref();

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
    proxyServer.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 1000).unref();
  };
  process.once("SIGINT", () => void gracefulExit());
  process.once("SIGTERM", () => void gracefulExit());
}

async function cmdUninstall(stateFile) {
  const state = loadState(stateFile);
  if (!state) {
    console.log("[gfs-agent] No local state found.");
    return;
  }
  await signedPost(state, "/api/agent/uninstall", {
    client_version: AGENT_VERSION,
  }).catch((e) => console.error("[gfs-agent] Uninstall notify error:", e.message));
  fs.rmSync(stateFile, { force: true });
  console.log("[gfs-agent] Local state removed.");
}

async function main() {
  const { cmd, opts } = parseArgs(process.argv);
  const stateFile = getStatePath(opts);
  if (cmd === "init") return cmdInit(opts, stateFile);
  if (cmd === "run") return cmdRun(opts, stateFile);
  if (cmd === "report") return cmdReport(opts, stateFile);
  if (cmd === "hook-pre") return cmdHookPre(stateFile);
  if (cmd === "hook-stop") return cmdHookStop(stateFile);
  if (cmd === "uninstall") return cmdUninstall(stateFile);
  if (cmd === "status") {
    const state = loadState(stateFile);
    if (!state) {
      console.log("[gfs-agent] Not paired yet.");
      return;
    }
    console.log(
      JSON.stringify(
        {
          version: AGENT_VERSION,
          serverUrl: state.serverUrl,
          deviceId: state.deviceId,
          seq: state.seq,
          action: state.action,
          quotaPercent: state.quotaPercent,
          remainingTokens: state.remainingTokens,
          proxyPort: state.proxyPort,
          pluginIntact: isPluginIntact(),
        },
        null,
        2
      )
    );
    return;
  }
  console.error(`Unknown command: ${cmd}`);
  process.exit(1);
}

main().catch((err) => {
  console.error("[gfs-agent] Error:", err.message);
  process.exit(1);
});
