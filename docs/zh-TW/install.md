# 安裝與註冊

Claude Code、Claude Desktop 等 MCP 客戶端會啟動伺服器，並以 stdio 與伺服器溝通。需要告訴客戶端兩件事：啟動伺服器的指令，以及連線到 Malcolm 的方式。

Claude Code 最短的步驟在 [README](../../README.zh-TW.md#快速開始)。本頁說明其他客戶端與其他安裝方式。使用容器時，閱讀[在容器裡執行](container.md)。

## 1. 安裝

選擇一種方式。每一種都需要連線到 PyPI。

| 工具 | 啟動伺服器的指令 | 安裝步驟 |
| --- | --- | --- |
| [uv](https://docs.astral.sh/uv/getting-started/installation/) | `uvx mcp-server-malcolm@1.2.2` | 無。`uvx` 在第一次使用時下載伺服器。 |
| [pipx](https://pipx.pypa.io/) | `mcp-server-malcolm` | `pipx install mcp-server-malcolm==1.2.2` |
| 虛擬環境裡的 pip | `/path/to/.venv/bin/mcp-server-malcolm` | `pip install mcp-server-malcolm==1.2.2` |

`pipx` 與 `pip` 需要 Python 3.11 以上。`uv` 會在需要時下載 Python。在 Debian、Ubuntu 等系統上，若不使用虛擬環境，`pip` 會以 `externally-managed-environment` 錯誤停止。

檢查安裝結果。關閉 stdin，伺服器啟動後就會結束：

```bash
uvx mcp-server-malcolm@1.2.2 < /dev/null
```

```text
[mcp-server-malcolm] write classes: alerting=off arkime-tag=off hunt-job=off pcap-upload=off arkime-view=off
```

伺服器啟動時不會連線到 Malcolm。若 URL 或密碼錯誤，第一次呼叫工具時才會失敗。

## 2. 註冊到客戶端

範例使用 `uvx` 指令。使用其他安裝方式時，改用上表的指令。

### Claude Code

先把密碼讀入變數，shell 歷史就不會記錄密碼。單獨執行這個指令，輸入密碼，再按 Enter：

```bash
read -rs MALCOLM_PASSWORD
```

```bash
claude mcp add malcolm --scope user \
  -e MALCOLM_URL=https://malcolm.example \
  -e MALCOLM_USERNAME=analyst \
  -e MALCOLM_PASSWORD="$MALCOLM_PASSWORD" \
  -- uvx mcp-server-malcolm@1.2.2
```

每個 `-e` 為伺服器設定一個環境變數。`--` 之後是啟動伺服器的指令。

確認 Claude Code 能啟動伺服器。這個指令不會測試與 Malcolm 的連線：

```bash
claude mcp list
```

```text
malcolm: uvx mcp-server-malcolm@1.2.2 - ✔ Connected
```

`--scope` 決定設定的存放位置：

| scope | 存放位置 | 用途 |
| --- | --- | --- |
| `user` | `~/.claude.json`，所有專案都能使用 | 到處都會用到的 Malcolm |
| `local` | `~/.claude.json`，只限目前的專案 | 只屬於一個專案的 Malcolm |
| `project` | 專案資料夾的 `.mcp.json`，會提交到 git | 團隊共用的設定。不可在這裡寫密碼 |

密碼以明文存在 `~/.claude.json`。`claude mcp add` 執行期間，同一台電腦的其他行程能從行程清單讀到密碼。

使用 `project` scope 時，每個人在自己的 shell 設定 `MALCOLM_PASSWORD`。檔案只包含變數名稱：

```json
{
  "mcpServers": {
    "malcolm": {
      "command": "uvx",
      "args": ["mcp-server-malcolm@1.2.2"],
      "env": {
        "MALCOLM_URL": "https://malcolm.example",
        "MALCOLM_USERNAME": "analyst",
        "MALCOLM_PASSWORD": "${MALCOLM_PASSWORD}"
      }
    }
  }
}
```

### 其他 MCP 客戶端

把這個區塊加入客戶端的設定檔。Claude Desktop 使用 `claude_desktop_config.json`。其他客戶端的位置見各自的文件。

```json
{
  "mcpServers": {
    "malcolm": {
      "command": "uvx",
      "args": ["mcp-server-malcolm@1.2.2"],
      "env": {
        "MALCOLM_URL": "https://malcolm.example",
        "MALCOLM_USERNAME": "analyst",
        "MALCOLM_PASSWORD": "your-password"
      }
    }
  }
}
```

若客戶端找不到 `uvx`，改填完整路徑。`command -v uvx` 會印出路徑。修改後重新啟動客戶端。

## 3. 確認連線

請 agent 呼叫 `malcolm_ping`。結果是：

```json
{
  "ping": "pong"
}
```

若呼叫失敗，閱讀[疑難排解](troubleshooting.md)。Malcolm 安裝時產生的憑證無法通過驗證，所以憑證錯誤很常見。

## 執行 checkout 的程式碼

checkout 可能包含尚未發布的變更，但回報的版本號仍是上一次發布的版本。

```bash
git clone https://github.com/nagameTW/mcp-server-malcolm.git
uvx --from ./mcp-server-malcolm mcp-server-malcolm < /dev/null
```

要註冊 checkout 時，使用完整路徑：`uvx --from /path/to/mcp-server-malcolm mcp-server-malcolm`。

## 手動啟動

只在找問題時使用。在終端機啟動伺服器時，伺服器會把 write class 的狀態印到 stderr，再等待 stdin 的 JSON-RPC。畫面不會出現提示字元。按 Ctrl+C 可以停止。

若套件已安裝在目前的 Python 環境，`python -m mcp_server_malcolm` 與 `mcp-server-malcolm` 的作用相同。
