# Troubleshooting

## When the first call fails

Find the text of your error below. The messages come from `malcolm_ping`.

### CERTIFICATE_VERIFY_FAILED

```text
Error executing tool malcolm_ping: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate (_ssl.c:1001)
```

The server does not trust the certificate of your Malcolm. Malcolm uses a self-signed certificate by default. The end of the message can differ, for example `unable to get local issuer certificate` or `Hostname mismatch`.

1. Get the certificate file. With the self-signed certificate of Malcolm, copy `nginx/certs/cert.pem` from the Malcolm installation folder. Do not copy `key.pem`. If your organization signed the certificate, use its CA certificate.
2. Remove the entry: `claude mcp remove malcolm --scope user`.
3. Add the server again, with one more setting. Use the full path of the file:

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

If the error continues, the certificate does not name the host in `MALCOLM_URL`. The certificate that Malcolm creates on its first start names only `localhost`. For a remote Malcolm, install a certificate whose `subjectAltName` contains the host name that you use.

Warning: set `MALCOLM_SSL_VERIFY=false` only on an isolated lab computer. Without verification, another computer on the network can pretend to be Malcolm and read your password.

### No text after the tool name

```text
Error executing tool malcolm_ping
```

One cause is a `MALCOLM_SSL_VERIFY` path that does not exist. Correct the path.

### 401 Unauthorized

```text
Error executing tool malcolm_ping: Client error '401 Unauthorized' for url 'https://malcolm.example/mapi/ping'
```

Read the host in the message first. If it is `https://localhost` but your Malcolm is on another computer, the client did not pass `MALCOLM_URL` to the server. If the host is correct, correct the user name or the password.

### ConnectTimeout, or All connection attempts failed

```text
Error executing tool malcolm_ping: ConnectTimeout for https://192.0.2.99:9999/mapi/ping
```

This computer cannot reach Malcolm. Check the host name, the port and `https://` in `MALCOLM_URL`. Then check the firewall and the VPN.
