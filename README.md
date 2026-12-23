<!-- mcp-name: io.github.nagameTW/mcp-server-malcolm -->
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

Malcolm MCP Server lets an AI agent ask questions about the network traffic in your [Malcolm](https://malcolm.fyi) instance. It works with any MCP client that can start a local server, such as Claude Code, Claude Desktop or Cursor. The tools that write to Malcolm are off by default.

<img src="https://raw.githubusercontent.com/nagameTW/mcp-server-malcolm/main/docs/demo.gif" alt="Terminal recording: Claude Code is asked to break down the Suricata alerts on Modbus traffic. It calls malcolm_aggregate twice, then prints one table of alert signatures and one table of host pairs, with counts.">

The recording uses the public training data of the Malcolm project. More requests that you can make:

- "Show every Suricata alert involving 192.0.2.15 in the last 24 hours, and which NetBox device owns that IP."
- "Who were the top talkers by protocol over the last hour?"
- "List the executables Zeek carved out of yesterday's traffic, with their hashes."

## Why use it

- **It checks field names.** Malcolm returns an empty result, not an error, when a query names a field that it does not index. When a search returns nothing, this server checks the fields in the query and reports the name that Malcolm uses.
- **It covers both sets of names.** Arkime uses names such as `ip.src`. The rest of Malcolm uses names such as `source.ip`. The agent can look up both.
- **The cost is context.** The tool descriptions use about 34,000 tokens in every session. You can [turn off the groups that you do not need](#tools).

Use the dashboards of Malcolm or the Arkime viewer when you already know which view you need. For a fixed script without an AI model, use the [Python client](https://github.com/nagameTW/mcp-server-malcolm/blob/main/docs/python.md).

## Requirements

- [uv](https://docs.astral.sh/uv/getting-started/installation/), which supplies the `uvx` command. It downloads the server and, if necessary, Python 3.11 or newer.
- A Malcolm instance with API access, reachable over HTTPS, and a user name and password for it. The server was written against Malcolm 26.x.
- An MCP client. The steps below use Claude Code.

Tested on Linux and macOS. Not tested on Windows. The [verification page](https://github.com/nagameTW/mcp-server-malcolm/blob/main/docs/verification.md#where-these-docs-were-tested) lists the versions.

The server sends requests only to the Malcolm that you configure. The results go to your MCP client, and from there to the AI model that the client uses.

## Quick start

**1. Download and check the server.** This does not connect to Malcolm.

```bash
uvx mcp-server-malcolm@1.2.2 < /dev/null
```

The last line of the output is:

```text
[mcp-server-malcolm] write classes: alerting=off arkime-tag=off hunt-job=off pcap-upload=off arkime-view=off
```

**2. Enter your Malcolm password.** Type it after you run the command, then press Enter. The terminal does not show it, and it does not go into your shell history.

```bash
read -rs MALCOLM_PASSWORD
```

**3. Add the server to Claude Code.** Use the same terminal. Replace the URL and the user name with your own.

```bash
claude mcp add malcolm --scope user \
  -e MALCOLM_URL=https://malcolm.example \
  -e MALCOLM_USERNAME=analyst \
  -e MALCOLM_PASSWORD="$MALCOLM_PASSWORD" \
  -- uvx mcp-server-malcolm@1.2.2
```

Claude Code stores these values, and the password, as plain text in `~/.claude.json`.

**4. Check the connection.** Start `claude` and ask: "Call malcolm_ping." The tool returns:

```json
{
  "ping": "pong"
}
```

Now ask a question about your traffic. The [usage page](https://github.com/nagameTW/mcp-server-malcolm/blob/main/docs/usage.md) has examples.

If you see an error instead:

| Message contains | What to do |
| --- | --- |
| `CERTIFICATE_VERIFY_FAILED` | The certificate that the setup of Malcolm creates cannot be verified. [Choose one of two solutions](https://github.com/nagameTW/mcp-server-malcolm/blob/main/docs/troubleshooting.md#certificate_verify_failed). |
| `401 Unauthorized` | Correct the user name or the password. [Remove the server](#update-and-uninstall), then do steps 2 and 3 again. |
| `ConnectTimeout` or `All connection attempts failed` | Check `MALCOLM_URL`, and check that this computer can reach Malcolm. |

For Claude Desktop, Cursor and other clients, and for `pipx` and Docker, read [Install and register](https://github.com/nagameTW/mcp-server-malcolm/blob/main/docs/install.md). If a coding agent does the installation, give it [docs/agent-install.md](https://github.com/nagameTW/mcp-server-malcolm/blob/main/docs/agent-install.md).

## Connection settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `MALCOLM_URL` | `https://localhost` | Base URL of Malcolm |
| `MALCOLM_USERNAME` | `admin` | Basic-auth user |
| `MALCOLM_PASSWORD` | `admin` | Basic-auth password |
| `MALCOLM_SSL_VERIFY` | `true` | `true`, `false`, or the path of a CA certificate file |

The [configuration page](https://github.com/nagameTW/mcp-server-malcolm/blob/main/docs/configuration.md) lists every variable.

## Read-only by default

The write tools come in five classes, and each class has one flag. The server registers only read tools until you set a flag. A class that is off is not registered. Its tools do not appear in `tools/list`.

| Class | Flag | Tools |
| --- | --- | --- |
| alerting | `MALCOLM_MCP_ENABLE_ALERTING` | `malcolm_create_alert` |
| arkime-tag | `MALCOLM_MCP_ENABLE_ARKIME_TAGS` | `arkime_add_tags` |
| hunt-job | `MALCOLM_MCP_ENABLE_HUNT_JOBS` | `arkime_create_hunt`, `arkime_cancel_hunt` |
| pcap-upload | `MALCOLM_MCP_ENABLE_PCAP_UPLOAD` | `malcolm_upload_pcap` |
| arkime-view | `MALCOLM_MCP_ENABLE_ARKIME_VIEWS` | `arkime_create_view`, `arkime_create_shortcut` |

A flag is on only when its value is `true`. Every write attempt writes one audit line, to stderr or to the file in `MALCOLM_MCP_AUDIT_FILE`. The [security page](https://github.com/nagameTW/mcp-server-malcolm/blob/main/docs/security.md) describes the model.

## Tools

The server has 51 read tools. They cover Malcolm filter queries, aggregation, field lookup, Arkime sessions and packets, NetBox, Zeek file scans, saved objects and alerting monitors. The [tools page](https://github.com/nagameTW/mcp-server-malcolm/blob/main/docs/tools.md) lists them all.

The tool schemas use about 34,000 tokens in every session. To save tokens, set `MALCOLM_MCP_DISABLE_READ_GROUPS` to the groups you do not need. For example, `netbox,dashboards,detections,arkime-inventory` leaves 34 tools. See [Trimming the read surface](https://github.com/nagameTW/mcp-server-malcolm/blob/main/docs/tools.md#trimming-the-read-surface).

## Non-goals

Version 1 leaves these out on purpose:

- Destructive writes (Arkime session delete, tag removal, user management).
- Raw OpenSearch write or raw NetBox CRUD passthrough, behind a flag or otherwise.
- The `streamable-http` transport (stdio only).

## Update and uninstall

To update, [read the changes](https://github.com/nagameTW/mcp-server-malcolm/blob/main/CHANGELOG.md), remove the server, then do the quick start again with the new version number.

```bash
claude mcp remove malcolm --scope user
```

To also delete the server from the cache of uv:

```bash
uv cache clean mcp-server-malcolm
```

## Development

```bash
./scripts/check.sh
```

This runs every check that CI runs. The tests do not need a Malcolm instance. Read [CONTRIBUTING.md](https://github.com/nagameTW/mcp-server-malcolm/blob/main/CONTRIBUTING.md) before you open a pull request. Report a vulnerability as [SECURITY.md](https://github.com/nagameTW/mcp-server-malcolm/blob/main/SECURITY.md) describes.

## License

[MIT](LICENSE)
