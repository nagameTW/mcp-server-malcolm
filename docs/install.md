# Install and register

An MCP client, such as Claude Code or Claude Desktop, starts the server for you and talks to it over stdio. Tell the client two things: the command that starts the server, and how to connect to Malcolm.

The [README](../README.md#quick-start) has the shortest path for Claude Code. This page covers other clients and other ways to install. For a container, read [Run in a container](container.md).

## 1. Install

Use one of these. Each needs an internet connection to PyPI.

| Tool | Command that starts the server | Install step |
| --- | --- | --- |
| [uv](https://docs.astral.sh/uv/getting-started/installation/) | `uvx mcp-server-malcolm@1.2.1` | None. `uvx` downloads the server on first use. |
| [pipx](https://pipx.pypa.io/) | `mcp-server-malcolm` | `pipx install mcp-server-malcolm==1.2.1` |
| pip, in a virtual environment | `/path/to/.venv/bin/mcp-server-malcolm` | `pip install mcp-server-malcolm==1.2.1` |

`pipx` and `pip` need Python 3.11 or newer. `uv` downloads Python if necessary. Outside a virtual environment, `pip` stops with `externally-managed-environment` on Debian, Ubuntu and similar systems.

Check the installation. Close stdin, so that the server exits after it starts:

```bash
uvx mcp-server-malcolm@1.2.1 < /dev/null
```

```text
[mcp-server-malcolm] write classes: alerting=off arkime-tag=off hunt-job=off pcap-upload=off arkime-view=off
```

The server does not connect to Malcolm when it starts. If the URL or the password is wrong, the first tool call fails.

## 2. Register it with your client

The examples use the `uvx` command. If you installed another way, use the command from the table.

### Claude Code

Read the password into a variable first, so that it does not go into your shell history. Run this command alone, type the password, then press Enter:

```bash
read -rs MALCOLM_PASSWORD
```

```bash
claude mcp add malcolm --scope user \
  -e MALCOLM_URL=https://malcolm.example \
  -e MALCOLM_USERNAME=analyst \
  -e MALCOLM_PASSWORD="$MALCOLM_PASSWORD" \
  -- uvx mcp-server-malcolm@1.2.1
```

Each `-e` sets one environment variable for the server. Everything after `--` is the command that starts it.

Check that Claude Code can start the server. This does not test the connection to Malcolm:

```bash
claude mcp list
```

```text
malcolm: uvx mcp-server-malcolm@1.2.1 - ✔ Connected
```

`--scope` sets where Claude Code stores the entry:

| Scope | Stored in | Use for |
| --- | --- | --- |
| `user` | `~/.claude.json`, for every project | A Malcolm that you use everywhere |
| `local` | `~/.claude.json`, for the current project only | A Malcolm that belongs to one project |
| `project` | `.mcp.json` in the project folder, which you commit to git | A setup that a team shares. Never put a password here |

The password is plain text in `~/.claude.json`. While `claude mcp add` runs, other processes on the same computer can read it from the process list.

For the `project` scope, each person sets `MALCOLM_PASSWORD` in their own shell. The file contains only the name of the variable:

```json
{
  "mcpServers": {
    "malcolm": {
      "command": "uvx",
      "args": ["mcp-server-malcolm@1.2.1"],
      "env": {
        "MALCOLM_URL": "https://malcolm.example",
        "MALCOLM_USERNAME": "analyst",
        "MALCOLM_PASSWORD": "${MALCOLM_PASSWORD}"
      }
    }
  }
}
```

### Other MCP clients

Add this block to the configuration file of the client. Claude Desktop uses `claude_desktop_config.json`. For other clients, read their documentation.

```json
{
  "mcpServers": {
    "malcolm": {
      "command": "uvx",
      "args": ["mcp-server-malcolm@1.2.1"],
      "env": {
        "MALCOLM_URL": "https://malcolm.example",
        "MALCOLM_USERNAME": "analyst",
        "MALCOLM_PASSWORD": "your-password"
      }
    }
  }
}
```

If the client cannot find `uvx`, write its full path. `command -v uvx` prints it. Then restart the client.

## 3. Check the connection

Ask the agent to call `malcolm_ping`. The result is:

```json
{
  "ping": "pong"
}
```

If the call fails, read [Troubleshooting](troubleshooting.md). The certificate that the setup of Malcolm creates cannot be verified, so a certificate error is common.

## Run the code from a checkout

A checkout can contain changes that are not released, but it reports the version of the last release.

```bash
git clone https://github.com/nagameTW/mcp-server-malcolm.git
uvx --from ./mcp-server-malcolm mcp-server-malcolm < /dev/null
```

To register the checkout, use its full path: `uvx --from /path/to/mcp-server-malcolm mcp-server-malcolm`.

## Start it by hand

Use this only to find a problem. When you start the server in a terminal, it prints the write classes to stderr, then waits for JSON-RPC on stdin. It shows no prompt. Press Ctrl+C to stop it.

If the package is installed in the current Python environment, `python -m mcp_server_malcolm` does the same as `mcp-server-malcolm`.
