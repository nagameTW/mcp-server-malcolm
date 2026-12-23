# 疑難排解

## 第一次呼叫失敗時

在下方找出相同的錯誤訊息。訊息來自 `malcolm_ping`。

### CERTIFICATE_VERIFY_FAILED

```text
Error executing tool malcolm_ping: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate (_ssl.c:1082)
```

伺服器無法驗證 Malcolm 的憑證。訊息的結尾可能不同，例如 `self-signed certificate` 或 `Hostname mismatch`。

**若 Malcolm 仍使用安裝時產生的憑證，**任何設定都無法通過驗證，因為該憑證不包含主機名稱。選擇一種做法：

- 為 Malcolm 的主機名稱安裝憑證。做法見 Malcolm 文件的 [TLS certificates](https://github.com/idaholab/Malcolm/blob/main/docs/authsetup.md#TLSCerts)。完成後繼續下方的步驟。
- 只有在隔離的實驗用電腦，才設定 `MALCOLM_SSL_VERIFY=false`。警告：關閉驗證後，網路上的其他電腦可以假冒 Malcolm，並讀取密碼。

**若 Malcolm 的憑證包含主機名稱，**指定簽發憑證的 CA：

1. 取得該 CA 的憑證檔。`MALCOLM_URL` 的主機必須是 Malcolm 憑證中的名稱。
2. 移除設定：`claude mcp remove malcolm --scope user`。
3. 重新加入伺服器，並設定 `MALCOLM_SSL_VERIFY`。填寫 CA 檔案的完整路徑：

```bash
read -rs MALCOLM_PASSWORD
```

```bash
claude mcp add malcolm --scope user \
  -e MALCOLM_URL=https://malcolm.example \
  -e MALCOLM_USERNAME=analyst \
  -e MALCOLM_PASSWORD="$MALCOLM_PASSWORD" \
  -e MALCOLM_SSL_VERIFY=/path/to/malcolm-ca.crt \
  -- uvx mcp-server-malcolm@1.2.2
```

### 無法載入 CA 憑證檔

```text
Error executing tool malcolm_ping: MALCOLM_SSL_VERIFY: cannot load the CA certificate file '/path/to/malcolm-ca.crt': No such file or directory
```

`MALCOLM_SSL_VERIFY` 的路徑錯誤，或檔案不是可讀取的 PEM 格式憑證。訊息的結尾寫出原因。更正路徑或檔案。1.2.1 以前的版本只顯示 `Error executing tool malcolm_ping`。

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
