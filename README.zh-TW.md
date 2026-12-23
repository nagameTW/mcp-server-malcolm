<div align="center">
  <h1>Malcolm MCP Server</h1>
  <p>
    <a href="https://github.com/nagameTW/mcp-server-malcolm/actions/workflows/ci.yml"><img src="https://github.com/nagameTW/mcp-server-malcolm/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
    <a href="https://pypi.org/project/mcp-server-malcolm/"><img src="https://img.shields.io/pypi/v/mcp-server-malcolm" alt="PyPI"></a>
    <a href="https://pypi.org/project/mcp-server-malcolm/"><img src="https://img.shields.io/badge/python-3.11%2B-blue" alt="Python 3.11+"></a>
    <a href="./LICENSE"><img src="https://img.shields.io/github/license/nagameTW/mcp-server-malcolm?style=flat-square&logo=opensourceinitiative&logoColor=white&color=3DA639" alt="License"></a>
    <a href="https://glama.ai/mcp/servers/nagameTW/mcp-server-malcolm"><img src="https://glama.ai/mcp/servers/nagameTW/mcp-server-malcolm/badges/score.svg" alt="Glama score"></a>
  </p>
  <p><a href="README.md">English</a> | <a href="README.zh-TW.md">繁體中文</a></p>
</div>

Malcolm MCP Server 讓 AI agent 查詢 [Malcolm](https://malcolm.fyi) 裡的網路流量。能啟動本機伺服器的 MCP 客戶端都可以使用，例如 Claude Code、Claude Desktop 與 Cursor。會寫入 Malcolm 的工具預設關閉。

<img src="https://raw.githubusercontent.com/nagameTW/mcp-server-malcolm/main/docs/demo.gif" alt="終端機錄影：使用者請 Claude Code 分析 Modbus 流量的 Suricata 告警。Claude Code 呼叫兩次 malcolm_aggregate，再列出告警特徵與主機配對兩張表格，附上數量。">

錄影使用 Malcolm 專案公開的訓練資料。其他可以提出的問題：

- 「列出過去 24 小時跟 192.0.2.15 有關的 Suricata 告警，並查出這個 IP 屬於 NetBox 裡的哪台裝置。」
- 「過去一小時，各協定流量最大的主機是哪些？」
- 「列出 Zeek 從昨天的流量擷取出的執行檔，附上 hash。」

## 選擇理由

- **檢查欄位名稱。**查詢用到未索引的欄位時，Malcolm 會回傳空的結果，不會回報錯誤。搜尋沒有結果時，本伺服器會檢查查詢中的欄位，並回報 Malcolm 使用的名稱。
- **支援兩套名稱。**Arkime 使用 `ip.src` 這類名稱，Malcolm 的其他部分使用 `source.ip` 這類名稱。agent 兩種都能查詢。
- **代價是 context。**工具說明在每個 session 約占 34,000 個 token。[用不到的群組可以關閉](#工具)。

已經知道要開啟哪個畫面時，適合使用 Malcolm 的儀表板或 Arkime viewer。固定的腳本不需要 AI 模型，適合使用 [Python 客戶端](docs/zh-TW/python.md)。

## 需求

- [uv](https://docs.astral.sh/uv/getting-started/installation/)，提供 `uvx` 指令。uv 會下載伺服器，需要時也會下載 Python 3.11 以上的版本。
- 一個可使用 API 的 Malcolm，能以 HTTPS 連線，並有帳號與密碼。伺服器依 Malcolm 26.x 撰寫。
- 一個 MCP 客戶端。以下步驟使用 Claude Code。

已在 Linux 與 macOS 測試，未在 Windows 測試。版本列在[驗證頁](docs/zh-TW/verification.md#這些文件在哪裡測過)。

伺服器只向設定的 Malcolm 送出請求。查詢結果會傳給 MCP 客戶端，再傳給客戶端使用的 AI 模型。

## 快速開始

**1. 下載並檢查伺服器。**這一步不會連線到 Malcolm。

```bash
uvx mcp-server-malcolm@1.2.2 < /dev/null
```

輸出的最後一行是：

```text
[mcp-server-malcolm] write classes: alerting=off arkime-tag=off hunt-job=off pcap-upload=off arkime-view=off
```

**2. 輸入 Malcolm 的密碼。**執行指令後輸入密碼，再按 Enter。畫面不會顯示密碼，shell 歷史也不會記錄密碼。

```bash
read -rs MALCOLM_PASSWORD
```

**3. 把伺服器加入 Claude Code。**使用同一個終端機，並把 URL 與帳號換成實際的值。

```bash
claude mcp add malcolm --scope user \
  -e MALCOLM_URL=https://malcolm.example \
  -e MALCOLM_USERNAME=analyst \
  -e MALCOLM_PASSWORD="$MALCOLM_PASSWORD" \
  -- uvx mcp-server-malcolm@1.2.2
```

Claude Code 會把這些值以明文存在 `~/.claude.json`，密碼也包含在內。

**4. 確認連線。**啟動 `claude`，輸入「呼叫 malcolm_ping」。工具會回傳：

```json
{
  "ping": "pong"
}
```

接著就能詢問流量的問題。範例見[用法頁](docs/zh-TW/usage.md)。

若出現錯誤：

| 訊息包含 | 處理方式 |
| --- | --- |
| `CERTIFICATE_VERIFY_FAILED` | Malcolm 安裝時產生的憑證無法通過驗證。[選擇一種解決方式](docs/zh-TW/troubleshooting.md#certificate_verify_failed)。 |
| `401 Unauthorized` | 更正帳號或密碼。先[移除伺服器](#更新與移除)，再重做步驟 2 與 3。 |
| `ConnectTimeout` 或 `All connection attempts failed` | 檢查 `MALCOLM_URL`，並確認這台電腦能連線到 Malcolm。 |

Claude Desktop、Cursor 等其他客戶端，以及 `pipx` 與 Docker 的做法，見[安裝與註冊](docs/zh-TW/install.md)。由 coding agent 代為安裝時，提供 [docs/agent-install.md](docs/agent-install.md) 給 agent。

## 連線設定

| 變數 | 預設值 | 說明 |
| --- | --- | --- |
| `MALCOLM_URL` | `https://localhost` | Malcolm 的 base URL |
| `MALCOLM_USERNAME` | `admin` | Basic auth 帳號 |
| `MALCOLM_PASSWORD` | `admin` | Basic auth 密碼 |
| `MALCOLM_SSL_VERIFY` | `true` | `true`、`false`，或 CA 憑證檔的路徑 |

所有變數列在[設定頁](docs/zh-TW/configuration.md)。

## 預設唯讀

write 工具分為五個 class，每個 class 有一個旗標。設定旗標之前，伺服器只註冊讀取工具。關閉的 class 不會註冊，他的工具也不會出現在 `tools/list`。

| Class | 旗標 | 工具 |
| --- | --- | --- |
| alerting | `MALCOLM_MCP_ENABLE_ALERTING` | `malcolm_create_alert` |
| arkime-tag | `MALCOLM_MCP_ENABLE_ARKIME_TAGS` | `arkime_add_tags` |
| hunt-job | `MALCOLM_MCP_ENABLE_HUNT_JOBS` | `arkime_create_hunt`、`arkime_cancel_hunt` |
| pcap-upload | `MALCOLM_MCP_ENABLE_PCAP_UPLOAD` | `malcolm_upload_pcap` |
| arkime-view | `MALCOLM_MCP_ENABLE_ARKIME_VIEWS` | `arkime_create_view`、`arkime_create_shortcut` |

旗標的值為 `true` 時才算開啟。每次 write 嘗試都會寫一行稽核紀錄，輸出到 stderr，或寫入 `MALCOLM_MCP_AUDIT_FILE` 指定的檔案。安全模型見[安全頁](docs/zh-TW/security.md)。

## 工具

伺服器有 51 個讀取工具，涵蓋 Malcolm filter 查詢、聚合、欄位查找、Arkime 的 session 與封包、NetBox、Zeek 檔案掃描、儲存物件與告警 monitor。完整清單在[工具頁](docs/zh-TW/tools.md)。

工具 schema 每個 session 約占 34,000 個 token。要節省 token，把 `MALCOLM_MCP_DISABLE_READ_GROUPS` 設為用不到的群組。例如 `netbox,dashboards,detections,arkime-inventory` 會留下 34 個工具。見[精簡讀取工具](docs/zh-TW/tools.md#精簡讀取工具)。

## 不做的事

第 1 版刻意不做以下項目：

- 破壞性的寫入（Arkime session 刪除、移除 tag、使用者管理）。
- 原生 OpenSearch 寫入或原生 NetBox CRUD 的轉送，不論是否有旗標。
- `streamable-http` 傳輸（只支援 stdio）。

## 更新與移除

更新時，先[閱讀變更內容](CHANGELOG.md)並移除伺服器，再以新的版本號重做快速開始。

```bash
claude mcp remove malcolm --scope user
```

若要一併從 uv 的快取刪除伺服器：

```bash
uv cache clean mcp-server-malcolm
```

## 開發

```bash
./scripts/check.sh
```

這個指令會執行 CI 的所有檢查。測試不需要 Malcolm。開 PR 前先閱讀 [CONTRIBUTING.md](CONTRIBUTING.md)。回報漏洞的方式見 [SECURITY.md](SECURITY.md)。

## 授權

[MIT](LICENSE)
