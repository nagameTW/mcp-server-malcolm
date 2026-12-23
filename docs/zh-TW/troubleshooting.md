# 疑難排解

## 第一次呼叫失敗時

在下方找出相同的錯誤訊息。訊息來自 `malcolm_ping`。

### CERTIFICATE_VERIFY_FAILED

```text
Error executing tool malcolm_ping: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate (_ssl.c:1001)
```

伺服器不信任 Malcolm 的憑證。Malcolm 預設使用自簽憑證。訊息的結尾可能不同，例如 `unable to get local issuer certificate` 或 `Hostname mismatch`。

1. 取得憑證檔。使用 Malcolm 的自簽憑證時，從 Malcolm 的安裝資料夾複製 `nginx/certs/cert.pem`。不可複製 `key.pem`。若憑證由組織簽發，使用組織的 CA 憑證。
2. 移除設定：`claude mcp remove malcolm --scope user`。
3. 重新加入伺服器，並多加一個設定。填寫檔案的完整路徑：

```bash
read -rs MALCOLM_PASSWORD
```

```bash
claude mcp add malcolm --scope user \
  -e MALCOLM_URL=https://malcolm.example \
  -e MALCOLM_USERNAME=analyst \
  -e MALCOLM_PASSWORD="$MALCOLM_PASSWORD" \
  -e MALCOLM_SSL_VERIFY=/path/to/malcolm-ca.crt \
  -- uvx mcp-server-malcolm@1.2.1
```

若錯誤仍然出現，代表憑證未包含 `MALCOLM_URL` 的主機名稱。Malcolm 首次啟動時產生的憑證只包含 `localhost`。連線到遠端的 Malcolm 時，要安裝 `subjectAltName` 包含該主機名稱的憑證。

警告：只有在隔離的實驗用電腦才設定 `MALCOLM_SSL_VERIFY=false`。關閉驗證後，網路上的其他電腦可以假冒 Malcolm，並讀取密碼。

### 工具名稱之後沒有文字

```text
Error executing tool malcolm_ping
```

原因之一是 `MALCOLM_SSL_VERIFY` 指向不存在的檔案。更正路徑。

### 401 Unauthorized

```text
Error executing tool malcolm_ping: Client error '401 Unauthorized' for url 'https://malcolm.example/mapi/ping'
```

先檢查訊息中的主機。若主機是 `https://localhost`，而 Malcolm 在另一台電腦，代表客戶端未把 `MALCOLM_URL` 傳給伺服器。若主機正確，更正帳號或密碼。

### ConnectTimeout 或 All connection attempts failed

```text
Error executing tool malcolm_ping: ConnectTimeout for https://192.0.2.99:9999/mapi/ping
```

這台電腦無法連線到 Malcolm。先檢查 `MALCOLM_URL` 的主機名稱、連接埠與 `https://`，再檢查防火牆與 VPN。
