# GooBobo Guard (`goobobo-guard`)

开源零隐私 & 绝对零远控的 Antigravity 家庭组额度伴侣客户端。

> **核心安全原则**：业务服务器**不托管、不下发**任何可执行安装脚本。所有客户端源码与三端安装包均独立开源托管于本仓库，由成员透明审计并核对 `SHA256SUMS.txt` 后安装。

---

## 六大安全铁律（可直接在 `agent/gfs-agent.mjs` 中逐行审计）

1. **零命令执行**：绝不引入 `child_process` / `vm`，绝不使用 `eval` / `new Function` / 动态 `import()`。
2. **零远控指令**：服务端响应仅读取白名单纯枚举 `action`（`"ALLOW"` 或 `"BLOCK"`）与纯数字指标，其余一切字段丢弃；绝不打开服务端下发的任何网址。
3. **零静默自动更新**：不会从任何服务器拉取新代码覆盖本地文件，彻底切断供应链投毒风险。
4. **零聊天隐私上传**：`hook-stop` 仅通过 `fs.statSync(transcriptPath).size` 获取对话文件字节长度增量折算纯数字 Token，**绝不读取文件正文内容**；本地代理仅监听 `127.0.0.1:18900` 做纯透传断流，不安装系统根证书。
5. **正常关机 / 关软件零误报**：仅关闭 Antigravity 时切入待机态；正常关机/休眠退出前发送 `GRACEFUL_SHUTDOWN` 并保留本地序列号与哈希链。
6. **纯参数无感绑定**：安装完成后，成员在网页点击按钮仅向本机 `http://127.0.0.1:18900/local-pair` 传递 `{ server_url, pair_code }` 完成设备配对。

---

## 一键安装（各平台）

- **Windows**：下载 [`dist/GooBobo-Guard-Install.cmd`](dist/GooBobo-Guard-Install.cmd) 后双击运行。
- **macOS**：下载 [`dist/GooBobo-Guard-Install.command`](dist/GooBobo-Guard-Install.command) 后双击（或终端执行 `bash ~/Downloads/GooBobo-Guard-Install.command`）。
- **Linux**：下载 [`dist/goobobo-guard-install.sh`](dist/goobobo-guard-install.sh) 后执行 `bash ~/Downloads/goobobo-guard-install.sh`。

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
