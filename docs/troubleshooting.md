# Troubleshooting

## When the first call fails

Find the text of your error below. The messages come from `malcolm_ping`.

### CERTIFICATE_VERIFY_FAILED

```text
Error executing tool malcolm_ping: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate (_ssl.c:1082)
```

The server cannot verify the certificate of your Malcolm. The end of the message can differ, for example `self-signed certificate` or `Hostname mismatch`.

**If Malcolm still has the certificate that its setup created,** no setting can verify it. That certificate does not contain a host name. Do one of these:

- Install a certificate for the host name of your Malcolm. The Malcolm documentation describes this under [TLS certificates](https://github.com/idaholab/Malcolm/blob/main/docs/authsetup.md#TLSCerts). Then continue below.
- On an isolated lab computer only, set `MALCOLM_SSL_VERIFY=false`. Warning: without verification, another computer on the network can pretend to be Malcolm and read your password.

**If Malcolm has a certificate for its host name,** tell the server which CA signed it:

1. Get the certificate file of that CA. The host in `MALCOLM_URL` must be a name in the Malcolm certificate.
2. Remove the entry: `claude mcp remove malcolm --scope user`.
3. Add the server again with `MALCOLM_SSL_VERIFY`. Use the full path of the CA file:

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

### Cannot load the CA certificate file

```text
Error executing tool malcolm_ping: MALCOLM_SSL_VERIFY: cannot load the CA certificate file '/path/to/malcolm-ca.crt': No such file or directory
```

The path in `MALCOLM_SSL_VERIFY` is wrong, or the file is not a readable certificate in PEM format. The end of the message gives the reason. Correct the path or the file. Version 1.2.1 and earlier show only `Error executing tool malcolm_ping`.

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
