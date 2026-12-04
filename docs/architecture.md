# Architecture

Servonaut is a modular TUI application built on the [Textual](https://textual.textualize.io/) framework. The v2.0 rewrite replaced the original CLI script with a structured package-based architecture.

## Package Structure

```
src/servonaut/
├── config/       # Configuration management
├── services/     # Business logic layer
├── screens/      # Textual screens (views)
├── widgets/      # Reusable UI components
├── utils/        # Utility functions
├── app.py        # ServonautApp (main Textual App class)
├── app.css       # All TUI styling (Textual CSS)
└── main.py       # Entry point with arg parsing and logging setup
```

### config/

- **`schema.py`** — Dataclass definitions: `AppConfig`, `ScanRule`, `ConnectionProfile`, `ConnectionRule`. Schema version constant (`CONFIG_VERSION = 2`).
- **`manager.py`** — `ConfigManager` handles JSON load/save/validate at `~/.servonaut/config.json`.
- **`migration.py`** — Automatic v1 → v2 migration (flat bastion settings → nested profiles/rules).

### services/

All services implement abstract interfaces from `interfaces.py`. Services are stateless where possible, taking config or other services as constructor arguments.

| Service | Interface | Responsibility |
|---------|-----------|---------------|
| `AWSService` | `InstanceServiceInterface` | EC2 API calls via boto3, multi-region instance fetching |
| `CacheService` | — | Stale-while-revalidate caching with configurable TTL |
| `SSHService` | `SSHServiceInterface` | Key management, key discovery, SSH command building |
| `ConnectionService` | `ConnectionServiceInterface` | Profile resolution, ProxyJump/ProxyCommand argument building |
| `ScanService` | `ScanServiceInterface` | Keyword scanning via SSH across matching instances |
| `KeywordStore` | `KeywordStoreInterface` | Persistent JSON storage for scan results |
| `SCPService` | `SCPServiceInterface` | SCP upload/download command building and execution |
| `RemoteSession` | — | Resolves the login, key (including vault and Bitwarden keys), host-key and bastion options for one server and runs remote commands |
| `RemoteListing` | — | Directory listing over SSH (sudo retry, symlink resolution, literal paths, refusal classification); used by the Files panes and `RemoteTree` |
| `ServerConnectionPool` / `ControlMaster` | — | One shared SSH connection per open server for Files; falls back to one connection per command where multiplexing is unavailable |
| `TransferManager` | — | App-level transfer queue; progress comes from polling the destination file size (uploads and downloads) or counting the bytes streamed through this computer (copies between servers), so transfers keep running after Files is closed |
| `StreamController` | — | Streaming SSH process, reader thread, queue, flush timer, pause and stop, with demo-mode scrubbing; shared by Run commands and log tabs |
| `TerminalService` | `TerminalServiceInterface` | Terminal emulator detection and SSH session launching |

### screens/

Each screen is a `textual.screen.Screen` (or `ModalScreen`) subclass:

| Screen | Type | Description |
|--------|------|-------------|
| `MainMenuScreen` | Screen | Main menu with 6 options |
| `InstanceListScreen` | Screen | Instance DataTable with search, status bar, progress indicator |
| `ServerActionsScreen` | Screen | Actions menu for selected instance |
| `FilesScreen` | Screen | Two flat panes, each showing this computer or a server, with the transfer queue |
| `ConsoleScreen` | Screen | Run tab with a working folder, plus one tab per followed log |
| `ScanResultsScreen` | Screen | Keyword scan results viewer |
| `SearchScreen` | Screen | Search across instances and scan results |
| `SettingsScreen` | Screen | Configuration editor |
| `KeyManagementScreen` | Screen | SSH key configuration and agent status |
| `HelpScreen` | Screen | Keybinding reference and user manual |

### widgets/

- **`InstanceTable`** — Textual `DataTable` subclass for the instance list
- **`RemoteTree`** — Textual `Tree` subclass for remote filesystem browsing (path pickers, log picker); lists through `RemoteListing`
- **`FilePane`** — one flat file list of the Files screen (local or remote)
- **`StatusBar`** — Bottom bar showing instance count, cache status
- **`ProgressIndicator`** — Togglable progress display for async operations
- **`ConsoleTab`** — output area of a Console tab (Run or a followed log) with filter and copy support

### utils/

- **`match_utils.py`** — `matches_conditions()` function used by both scan rules and connection rules. Supports: `name_contains`, `name_regex`, `region`, `id`, `type_contains`, `has_public_ip`.
- **`formatting.py`** — String formatting helpers
- **`platform_utils.py`** — OS/platform detection
- **`ssh_utils.py`** — SSH-specific utilities

## Service Initialization

All services are created in `ServonautApp._init_services()` during `on_mount`:

```
ConfigManager
├── CacheService(ttl_seconds=config.cache_ttl_seconds)
│     └── AWSService(cache_service)
├── SSHService(config_manager)
├── ConnectionService(config_manager)
├── ScanService(config_manager)
├── KeywordStore(config.keyword_store_path)
├── TerminalService(preferred=config.terminal_emulator)
└── SCPService()
```

Services are stored as attributes on the app instance (`self.config_manager`, `self.aws_service`, etc.). Screens access them via `self.app.<service>`.

## Navigation

Screens use `self.app.push_screen()` and `self.app.pop_screen()` for stack-based navigation. Shared instance data lives in `self.app.instances` — a list of dicts with keys: `id`, `name`, `type`, `state`, `public_ip`, `private_ip`, `region`, `key_name`.

## Async & Threading

- AWS API calls and cache operations are `async def` methods
- Long-running tasks use `self.run_worker()` to avoid blocking the event loop
- Workers notify the UI via `self.notify()` or `self.app.call_from_thread()`
- Console tabs stream through one `StreamController`: a `subprocess.Popen`, a reader thread and a flush timer. Closing a tab or leaving Console stops the process and joins the thread
- Transfers run in background workers owned by the app's `TransferManager`

## Styling

All CSS lives in a single `app.css` file using Textual's CSS-like syntax with design tokens (`$surface`, `$primary`, `$accent`, `$boost`, etc.). Styles are organized into labeled sections per screen/widget. No per-screen CSS files.

## SSH Connection Flow

1. `ConnectionService.resolve_profile(instance)` — finds matching profile via connection rules
2. `ConnectionService.get_target_host(instance, profile)` — returns public IP (direct) or private IP (bastion)
3. `ConnectionService.get_proxy_args(profile)` — builds `-J` or `-o ProxyCommand` args
4. `SSHService.build_ssh_command(host, username, key_path, proxy_args)` — assembles the full SSH command
5. For terminal sessions: `TerminalService.launch_ssh_in_terminal(ssh_cmd)` — wraps in a shell script and launches in detected terminal
6. For Console: `StreamController` runs the command as its own SSH process with streaming I/O
7. For Files: listing, size polling and remote operations share one `ControlMaster` connection per server

## Console Details

- Run keeps a working folder: `cd X` is validated on the server, and every command runs as its own SSH run prefixed with a `cd` to that folder
- Commands are wrapped in `bash -ic` so `.bashrc` is sourced (nvm, rbenv, pyenv work)
- Full-screen programs (`vim`, `htop`, `tmux`, etc.) are not run; the tab offers SSH connect instead
- Each finished command prints its exit code and duration
- Missing connection profiles are detected and warned about on mount
- Ctrl+C stops the running command without leaving Console
- Output keeps the colours and the bold, dim, italic, underline and reverse styles a server sends. Every other escape sequence (cursor moves, screen erase, window titles, links, device control strings such as sixel images) is dropped; a link's text stays. The 16 basic colours follow the theme, so they stay readable on light themes; 256-colour and RGB colours are shown as sent. A colour pair too close to read is dropped (for reversed text, both colours, keeping the reverse)
- The filter, Copy all, Select and Send to AI always use the plain text of each line, the same with colours on or off
- Settings → Console logs → **Show colours from the server** (`console_colours`) turns colours off for every tab
- Command history navigable with Up/Down arrows

## Files Details

- One `ControlMaster` connection per open server, reference counted and closed when the last user releases it; where multiplexing is unsupported (Windows) each action opens its own connection
- Remote write operations (new folder, rename, move, delete) build their commands with the quoting helpers in `utils/remote_shell.py`
- Uploads and downloads show progress as the size of the destination file, polled about once a second (remote through the shared connection, local with `os.stat`)
- Either pane can show this computer or any server. At most one pane is this computer, and the same server can be shown on both sides. F5 (copy) and F6 (move) work in every direction, and the screen title names both ends, for example `Files · db-1 ⇄ web-1`
- A copy between two servers is streamed through this computer with tar (`ssh db-1 tar | ssh web-1 tar`) and nothing is saved on local disk. Each connection uses that server's own key, login user, bastion and vault or CA credential. No agent is forwarded and the servers never connect to each other. Both servers need `tar`, and the receiving server also needs `find`
- The target receives into a hidden `.servonaut-partial-…` folder next to the destination, and entries are moved into place only when the whole stream arrived. The partial folder is readable only by the login user while it fills. Cancelling, a failure or a lost connection removes the partial folder
- Before anything is streamed, a pre-flight check makes the item's partial folder on the target, asks the source server whether it can see that folder beside the source entry or, for a folder, anywhere inside it, and removes the folder again. If it can, both servers reach the same storage and the target is the source's own folder or lies inside it: the item fails and nothing is streamed, moved into place or deleted. The same question is asked again after the stream, and an answer other than a clear "no" (an error, a time-out, an unreadable subfolder) fails the item
- A merge into an existing target folder is refused when an incoming entry has the same name as a link inside that folder, so a merge never writes through a link
- Before a move deletes a folder, the entries of the source tree are counted on the source and the entries that arrived are counted on the target. Different counts (for example a socket that `tar` skipped without an error) or a count that fails keep the original and discard the partial folder. A moved file is checked by its size
- A move deletes the source only after the item has arrived on the target; a cancelled or failed move keeps every source file
- With the same server on both sides, the copy or move runs on the server itself (`cp -a` / `mv`) and nothing crosses this computer
- Progress of a copy between servers counts the bytes passing through this computer against the size of the source; a folder is one bar for its whole tree

## Config Migration

v1 configs (flat `bastion_host`/`bastion_user` at root level) are automatically converted to v2 (nested `connection_profiles` + `connection_rules`). Migration runs on first load when `version` is missing or < 2.
