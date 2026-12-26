# Local read-only MCP server

This fork adds a **read-only, loopback-only MCP (Model Context Protocol) server**
to WQ Files, so an AI client on the same device can inspect the iOS file system
through the app's existing `worse_query` / `hotd0g` access.

## Behaviour

- Binds to `127.0.0.1` only (default port `9271`, changeable in Settings → MCP Server).
- Endpoint: `http://127.0.0.1:9271/mcp` (Streamable HTTP, JSON-RPC 2.0).
- Every request needs `Authorization: Bearer <token>`. The token is generated on
  first use, kept in the keychain (with an NSUserDefaults fallback for signers
  without the keychain entitlement) and can be copied or regenerated in the
  settings screen.
- Read-only: no tool writes, deletes, renames, moves, installs or changes settings.
- Optional **Keep Running in Background** switch: plays silent audio
  (`UIBackgroundModes: audio`) so iOS does not suspend WQ Files while you switch
  to another app on the same iPhone. Turn it off to save battery.

## Tools

| Tool | Purpose |
|---|---|
| `wq_status` | Server state and access route (`worse_query` / `hotd0g`, App Group). |
| `wq_roots` | Known container roots (`App Data`, `App Groups`, `App Bundles`, …). |
| `wq_list_dir` | List a folder with name, type, size, mtime and readability (paged). |
| `wq_stat` | Metadata of a file or folder (`lstat`, does not follow a final symlink). |
| `wq_read_file` | Read a byte range; UTF-8 or Base64 (paged by `offset` / `maxBytes`). |
| `wq_read_plist` | Parse a `.plist` and return JSON. |
| `wq_list_apps` | Apps/containers from LaunchServices: data, bundle or app group. |
| `wq_search` | Case-insensitive name search under a folder (symlinks not followed). |

## Using it from Scripting

1. Install the built IPA and open WQ Files once so the access route passes its check.
2. Settings → MCP Server → turn **Run Server** on; copy the endpoint and the token.
3. In Scripting: Tools → MCP → add an HTTP server with endpoint
   `http://127.0.0.1:9271/mcp`, auth `Bearer`, token from step 2.
4. Switch back to Scripting. With **Keep Running in Background** on, WQ Files
   stays alive and answers requests; otherwise iOS suspends it a few seconds after
   it leaves the foreground.

## Notes

- The IPA still needs to be re-signed with a signing tool that keeps an App Group
  (or with the hotd0g entitlements), exactly as the upstream project describes.
- `UIBackgroundModes: audio` is only used for the keep-alive; turn the switch off
  when the server is not needed.
