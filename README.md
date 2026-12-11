# GooBobo Guard (`goobobo-guard` v1.2.0)

开源零隐私 & 绝对零远控的 Antigravity 家庭组额度伴侣客户端。

> **核心安全原则**：业务服务器**不托管、不下发**任何可执行安装脚本。所有客户端源码与三端安装包均独立开源托管于本仓库，由成员透明审计并核对 `SHA256SUMS.txt` 后安装。

---

## 七大安全与无感架构铁律（可在 `agent/gfs-agent.mjs` 逐行审计）

1. **零命令执行**：绝不引入 `child_process` / `vm`，绝不使用 `eval` / `new Function` / 动态 `import()`。
2. **零远控指令**：服务端响应仅读取白名单纯枚举 `action`（`"ALLOW"` 或 `"BLOCK"`）与纯数字指标，其余一切字段丢弃；绝不打开服务端下发的任何网址。
3. **零静默自动更新**：不会从任何服务器拉取新代码覆盖本地文件，彻底切断供应链投毒风险。
4. **零聊天隐私上传**：`hook-stop` 仅通过 `fs.statSync(transcriptPath).size` 获取对话文件字节长度增量折算纯数字 Token，**绝不读取文件正文内容**。
5. **自动识别登录账号且明文邮箱不出本机**：通过本机 Antigravity `LanguageServerService/GetUserStatus` 获取当前登录 Google 邮箱，仅在本地计算不可逆哈希 `account_uid = SHA256("gfs-account:" + email)` 自动认领家庭组车位，明文邮箱永不随插件请求发送。
6. **本机 + 远程 SSH 多端额度合并**：同一 Google 账号在不同电脑或局域网 SSH 远程开发机各自生成独立 `device_id` 与独立 HMAC 密钥 + 单调 `seq` 链，Token 消耗自动叠加至同一车位。
7. **零监听端口 & 正常关机零误报**：常驻守护仅作纯出站心跳（不监听任何本地端口）；仅关闭 Antigravity 切入待机态，正常关机前发送 `GRACEFUL_SHUTDOWN`。

---

## 一键安装（各平台 & 远程 SSH）

可在官网「组队广场 / 我的车位」直接复制带服务器地址的终端安装命令：

```bash
curl -fsSL https://raw.githubusercontent.com/dawnvi/goobobo-guard/v1.2.0/dist/goobobo-guard-install.sh | bash -s -- https://your-server.example
```

或手动下载桌面安装包：
- **Windows**：下载 [`dist/GooBobo-Guard-Install.cmd`](dist/GooBobo-Guard-Install.cmd) 运行（可传参服务器地址）。
- **macOS**：下载 [`dist/GooBobo-Guard-Install.command`](dist/GooBobo-Guard-Install.command) 运行。
- **Linux / SSH**：下载 [`dist/goobobo-guard-install.sh`](dist/goobobo-guard-install.sh) 后执行 `bash goobobo-guard-install.sh <服务器地址>`。

安装后文件仅写入：`~/.gfs-agent/` 与 `~/.gemini/config/plugins/family-share-guard/`。

## 核验校验值

```bash
sha256sum -c SHA256SUMS.txt
```

## 卸载方法

```bash
node ~/.gfs-agent/gfs-agent.mjs uninstall
rm -rf ~/.gfs-agent ~/.gemini/config/plugins/family-share-guard
```
