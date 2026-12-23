# Configuration

## Connection settings

Defaults below are what `MalcolmClient.from_env` reads (`client.py:327-355`).

| Variable | Default | Notes |
| --- | --- | --- |
| `MALCOLM_URL` | `https://localhost` | Malcolm base URL, e.g. `https://malcolm.example`. When unset, `MALCOLM_BASE_URL` is read before the default |
| `MALCOLM_USERNAME` | `admin` | Basic-auth user |
| `MALCOLM_PASSWORD` | `admin` | Basic-auth password |
| `MALCOLM_SSL_VERIFY` | `true` | `true`, `false`, or a path to a CA bundle (anything that isn't `true`/`false` is passed to httpx as a CA path) |
| `MALCOLM_TIMEOUT` | `30` | HTTP timeout, seconds |
| `MALCOLM_MAX_CONCURRENCY` | `8` | Simultaneous upstream requests |
| `MALCOLM_MAX_REQUESTS_PER_MINUTE` | `600` | Upstream request-rate cap |

These defaults are read from the code (`client.py:340-350`): with all three connection variables unset, the server sends `admin`/`admin` to `https://localhost`. The 30-second timeout is likewise a source read; it was not timed.

Certificate verification is on by default. Malcolm uses a self-signed certificate by default, so set `MALCOLM_SSL_VERIFY` to the path of a certificate file that signs it. The certificate must also name the host in `MALCOLM_URL`. The certificate that Malcolm creates on its first start names only `localhost`. For the steps, read [CERTIFICATE_VERIFY_FAILED](troubleshooting.md#certificate_verify_failed). `false` turns verification off. Use it only on an isolated lab computer: over a network, it sends the password and the query results to a host that nothing has verified.

## Configuration reference

| Variable | Default | Description |
|----------|---------|-------------|
| `MALCOLM_URL` | `https://localhost` | Malcolm base URL. When unset, `MALCOLM_BASE_URL` is read before the default |
| `MALCOLM_USERNAME` | `admin` | Basic auth username |
| `MALCOLM_PASSWORD` | `admin` | Basic auth password |
| `MALCOLM_SSL_VERIFY` | `true` | Verify TLS certs. `true`/`false`, or a CA-bundle path (use the path for self-signed Malcolm) |
| `MALCOLM_TIMEOUT` | `30` | HTTP request timeout (seconds) |
| `MALCOLM_MAX_CONCURRENCY` | `8` | Simultaneous upstream requests |
| `MALCOLM_MAX_REQUESTS_PER_MINUTE` | `600` | Upstream requests allowed per rolling 60s window; past the cap a request is held, not rejected |
| `MALCOLM_MCP_DISABLE_READ_GROUPS` | unset | Comma-separated read groups to leave unregistered; an unknown name aborts startup. See [Trimming the read surface](tools.md#trimming-the-read-surface) |
| `MALCOLM_MCP_DISABLE_TOOLS` | unset | Comma-separated read tools to remove after the groups; a name that is not a registered read tool aborts startup. See [Trimming the read surface](tools.md#trimming-the-read-surface) |
| `MALCOLM_MCP_ENABLE_ALERTING` | `false` | Enable the alerting write class |
| `MALCOLM_MCP_ENABLE_ARKIME_TAGS` | `false` | Enable additive session tagging |
| `MALCOLM_MCP_ENABLE_HUNT_JOBS` | `false` | Enable Arkime hunt create + status |
| `MALCOLM_MCP_ENABLE_PCAP_UPLOAD` | `false` | Enable PCAP upload (also needs `MALCOLM_MCP_UPLOAD_DIR`) |
| `MALCOLM_MCP_ENABLE_ARKIME_VIEWS` | `false` | Enable saved-view + shortcut (value-list) create |
| `MALCOLM_MCP_UPLOAD_DIR` | unset | Staging dir that files must live inside to be uploadable; unset ⇒ uploads refused |
| `MALCOLM_MCP_AUDIT_FILE` | unset | Write-audit file (stderr when unset) |
