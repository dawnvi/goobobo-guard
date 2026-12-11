#!/usr/bin/env node
/**
 * Deterministic installer builder for goobobo-guard (v1.2.0).
 * Embeds agent/gfs-agent.mjs + plugin/* into standalone installers in dist/
 * and generates SHA256SUMS.txt.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DIST_DIR = path.join(ROOT, "dist");

fs.mkdirSync(DIST_DIR, { recursive: true });

const agentSrc = fs.readFileSync(path.join(ROOT, "agent", "gfs-agent.mjs"), "utf8");
const pluginJson = fs.readFileSync(path.join(ROOT, "plugin", "plugin.json"), "utf8");
const hooksJson = fs.readFileSync(path.join(ROOT, "plugin", "hooks.json"), "utf8");

const agentB64 = Buffer.from(agentSrc, "utf8").toString("base64");
const pluginJsonB64 = Buffer.from(pluginJson, "utf8").toString("base64");
const hooksJsonB64 = Buffer.from(hooksJson, "utf8").toString("base64");
const winHooksJson = hooksJson.replace(/~\/\.gfs-agent\/gfs-agent\.mjs/g, "%USERPROFILE%\\\\.gfs-agent\\\\gfs-agent.mjs");
const winHooksB64 = Buffer.from(winHooksJson, "utf8").toString("base64");

function buildPosixInstaller(isMac) {
  const lines = [
    "#!/usr/bin/env bash",
    "set -euo pipefail",
    "",
    'echo "[GooBobo Guard v1.2.0] 正在安装零隐私 Antigravity 守护插件..."',
    'if ! command -v node >/dev/null 2>&1; then',
    '  echo "[GooBobo Guard] 未检测到 Node.js，请先安装 Node.js >= 18 后重试。"; exit 1',
    "fi",
    "",
    'AGENT_DIR="$HOME/.gfs-agent"',
    'PLUGIN_DIR="$HOME/.gemini/config/plugins/family-share-guard"',
    'mkdir -p "$AGENT_DIR" "$PLUGIN_DIR"',
    'chmod 700 "$AGENT_DIR"',
    "",
    `node -e 'const fs=require("fs");fs.writeFileSync(process.argv[1],Buffer.from("${agentB64}","base64"),{mode:0o600})' "$AGENT_DIR/gfs-agent.mjs"`,
    `node -e 'const fs=require("fs");fs.writeFileSync(process.argv[1],Buffer.from("${pluginJsonB64}","base64"),{mode:0o644})' "$PLUGIN_DIR/plugin.json"`,
    `node -e 'const fs=require("fs");fs.writeFileSync(process.argv[1],Buffer.from("${hooksJsonB64}","base64"),{mode:0o644})' "$PLUGIN_DIR/hooks.json"`,
    "",
    'SERVER_ARG="${GFS_SERVER_URL:-}"',
    'if [ "${1:-}" = "--server" ] && [ -n "${2:-}" ]; then',
    '  SERVER_ARG="$2"',
    'elif [ -n "${1:-}" ] && [[ "${1:-}" != --* ]]; then',
    '  SERVER_ARG="$1"',
    "fi",
    'if [ -n "$SERVER_ARG" ]; then',
    '  node "$AGENT_DIR/gfs-agent.mjs" set-server "$SERVER_ARG"',
    "fi",
    'node "$AGENT_DIR/gfs-agent.mjs" init >/dev/null 2>&1 || true',
    "",
  ];

  if (isMac) {
    lines.push(
      'PLIST_PATH="$HOME/Library/LaunchAgents/com.familyshare.guard.plist"',
      'mkdir -p "$HOME/Library/LaunchAgents"',
      'NODE_BIN="$(command -v node)"',
      'cat > "$PLIST_PATH" <<EOF',
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
      '<plist version="1.0"><dict>',
      '  <key>Label</key><string>com.familyshare.guard</string>',
      '  <key>ProgramArguments</key><array><string>$NODE_BIN</string><string>$AGENT_DIR/gfs-agent.mjs</string><string>run</string></array>',
      '  <key>RunAtLoad</key><true/>',
      '  <key>KeepAlive</key><true/>',
      '  <key>StandardOutPath</key><string>$AGENT_DIR/guard.log</string>',
      '  <key>StandardErrorPath</key><string>$AGENT_DIR/guard.err.log</string>',
      '</dict></plist>',
      "EOF",
      'launchctl unload "$PLIST_PATH" >/dev/null 2>&1 || true',
      'launchctl load -w "$PLIST_PATH"',
      'echo "[GooBobo Guard] 安装完成并已在后台启动！打开 Antigravity 即可自动识别登录邮箱并认领车位，多台设备额度自动合并。"'
    );
  } else {
    lines.push(
      'if command -v systemctl >/dev/null 2>&1 && systemctl --user status >/dev/null 2>&1; then',
      '  UNIT_DIR="$HOME/.config/systemd/user"',
      '  mkdir -p "$UNIT_DIR"',
      '  NODE_BIN="$(command -v node)"',
      '  cat > "$UNIT_DIR/familyshare-guard.service" <<EOF',
      "[Unit]",
      "Description=GooBobo Zero-Privacy Antigravity Guard",
      "After=network.target",
      "[Service]",
      "ExecStart=$NODE_BIN $AGENT_DIR/gfs-agent.mjs run",
      "Restart=always",
      "RestartSec=5",
      "[Install]",
      "WantedBy=default.target",
      "EOF",
      "  systemctl --user daemon-reload",
      "  systemctl --user enable --now familyshare-guard.service",
      "else",
      '  nohup node "$AGENT_DIR/gfs-agent.mjs" run > "$AGENT_DIR/guard.log" 2>&1 &',
      "fi",
      'echo "[GooBobo Guard] 安装完成并已在后台启动！打开 Antigravity 即可自动识别登录邮箱并认领车位，多台设备额度自动合并。"'
    );
  }
  return lines.join("\n") + "\n";
}

function buildWinInstaller() {
  return (
    [
      "@echo off",
      "setlocal",
      "echo [GooBobo Guard v1.2.0] Installing zero-privacy Antigravity Guard...",
      'set "AGENT_DIR=%USERPROFILE%\\.gfs-agent"',
      'set "PLUGIN_DIR=%USERPROFILE%\\.gemini\\config\\plugins\\family-share-guard"',
      'if not exist "%AGENT_DIR%" mkdir "%AGENT_DIR%"',
      'if not exist "%PLUGIN_DIR%" mkdir "%PLUGIN_DIR%"',
      `powershell -NoProfile -Command "[IO.File]::WriteAllBytes('%AGENT_DIR%\\gfs-agent.mjs', [Convert]::FromBase64String('${agentB64}'))"`,
      `powershell -NoProfile -Command "[IO.File]::WriteAllBytes('%PLUGIN_DIR%\\plugin.json', [Convert]::FromBase64String('${pluginJsonB64}'))"`,
      `powershell -NoProfile -Command "[IO.File]::WriteAllBytes('%PLUGIN_DIR%\\hooks.json', [Convert]::FromBase64String('${winHooksB64}'))"`,
      'set "SERVER_ARG=%~1"',
      'if "%SERVER_ARG%"=="" set "SERVER_ARG=%GFS_SERVER_URL%"',
      'if not "%SERVER_ARG%"=="" node "%AGENT_DIR%\\gfs-agent.mjs" set-server "%SERVER_ARG%"',
      'node "%AGENT_DIR%\\gfs-agent.mjs" init >nul 2>nul',
      'set "VBS_FILE=%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\FamilyShareGuard.vbs"',
      `echo CreateObject("Wscript.Shell").Run "node """ ^& "%AGENT_DIR%\\gfs-agent.mjs" ^& """ run", 0, False > "%VBS_FILE%"`,
      'wscript.exe "%VBS_FILE%"',
      "echo [GooBobo Guard] Installed! Open Antigravity and your seat will be auto-claimed across devices.",
      "pause",
    ].join("\r\n") + "\r\n"
  );
}

const linuxPath = path.join(DIST_DIR, "goobobo-guard-install.sh");
const macPath = path.join(DIST_DIR, "GooBobo-Guard-Install.command");
const winPath = path.join(DIST_DIR, "GooBobo-Guard-Install.cmd");

fs.writeFileSync(linuxPath, buildPosixInstaller(false), { mode: 0o755 });
fs.writeFileSync(macPath, buildPosixInstaller(true), { mode: 0o755 });
fs.writeFileSync(winPath, buildWinInstaller(), { mode: 0o644 });

const filesToHash = [
  "agent/gfs-agent.mjs",
  "plugin/plugin.json",
  "plugin/hooks.json",
  "dist/goobobo-guard-install.sh",
  "dist/GooBobo-Guard-Install.command",
  "dist/GooBobo-Guard-Install.cmd",
];

const sums = filesToHash
  .map((rel) => {
    const hash = crypto.createHash("sha256").update(fs.readFileSync(path.join(ROOT, rel))).digest("hex");
    return `${hash}  ${rel}`;
  })
  .join("\n");

fs.writeFileSync(path.join(ROOT, "SHA256SUMS.txt"), sums + "\n");
console.log("Built dist installers & SHA256SUMS.txt:\n" + sums);
