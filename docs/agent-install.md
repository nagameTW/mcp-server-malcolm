# Install Malcolm MCP Server with a coding agent

You are installing Malcolm MCP Server for your user. It lets an MCP client query a Malcolm network traffic analysis instance. These steps are for Claude Code. For another client, use the JSON block in [install.md](install.md#other-mcp-clients) for step 3.

- Source: <https://github.com/nagameTW/mcp-server-malcolm>, MIT license.
- Version: `1.2.2`, from PyPI.
- It changes only: the `malcolm` entry in `~/.claude.json`, and the cache of `uv`.

## Rules

- Show the user each command that changes the system before you run it.
- Stop and ask before you use credentials, delete or overwrite an existing entry, use `sudo`, or install something globally. Installing `uv` is one of these.
- Do not ask the user to paste the password into the chat. In step 3 the user runs the commands.
- Do not read `~/.claude.json` and do not run `claude mcp get malcolm`. Both can show the password.
- Do not turn on a write class (`MALCOLM_MCP_ENABLE_*`) unless the user asks for it.
- Do not set `MALCOLM_SSL_VERIFY=false` unless the user confirms that Malcolm is on an isolated lab network.
- Keep permission prompts and sandboxing on.
- If a step still fails after one retry, stop. Report the step and the full error text.

## 1. Check the requirements

```bash
uvx --version
claude --version
```

Expected: both commands print a version. If `uvx` is missing, ask the user to install [uv](https://docs.astral.sh/uv/getting-started/installation/).

## 2. Look for an existing entry, and check the server

```bash
claude mcp list
```

If a line starts with `malcolm:` and contains `mcp-server-malcolm@1.2.2`, go to step 4. If it starts with `malcolm:` and shows something else, stop and ask the user. If no line starts with `malcolm:`, continue.

```bash
uvx mcp-server-malcolm@1.2.2 < /dev/null
```

Expected: exit code 0, and this last line:

```text
[mcp-server-malcolm] write classes: alerting=off arkime-tag=off hunt-job=off pcap-upload=off arkime-view=off
```

This downloads the server. It does not connect to Malcolm.

## 3. Register the server

| Name | Value | How to get it |
| --- | --- | --- |
| `MALCOLM_URL` | `https://malcolm.example` | Ask the user |
| `MALCOLM_USERNAME` | `analyst` | Ask the user |
| `MALCOLM_PASSWORD` | Secret | Only the user types it, in their own terminal |

Fill in the URL and the user name. Then ask the user to run these two commands in their own terminal, one at a time. The first command waits for the password and does not show it.

```bash
read -rs MALCOLM_PASSWORD
```

```bash
claude mcp add malcolm --scope user -e MALCOLM_URL=https://malcolm.example -e MALCOLM_USERNAME=analyst -e MALCOLM_PASSWORD="$MALCOLM_PASSWORD" -- uvx mcp-server-malcolm@1.2.2
```

Expected: `Added stdio MCP server malcolm`. If it prints `already exists`, nothing changed.

## 4. Verify

```bash
claude mcp list
```

Expected: this line. It shows that the client can start the server, not that Malcolm answers.

```text
malcolm: uvx mcp-server-malcolm@1.2.2 - ✔ Connected
```

Then ask the user to start a new Claude Code session and to ask for `malcolm_ping`. Expected result:

```json
{
  "ping": "pong"
}
```

If it fails, follow [troubleshooting.md](troubleshooting.md).

## 5. Report

Tell the user the version, the entry that was added, the output of step 4, and what they still need to do. Tell them that the password is plain text in `~/.claude.json`.

## Update

Read [CHANGELOG.md](../CHANGELOG.md) for the new version. Ask the user before you remove the entry. Then do steps 2 to 5 with the new version number.

## Uninstall

Ask the user first. The settings and the password in the entry are deleted.

```bash
claude mcp remove malcolm --scope user
uv cache clean mcp-server-malcolm
```

This removes the entry and the cached copy of the server. The dependencies stay in the cache of `uv`. This changes nothing in Malcolm.
