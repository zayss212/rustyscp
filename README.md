<p align="center">
  <img src="logo.jpeg" alt="RustySCP" width="220">
</p>

<p align="center">
  A fast, native SFTP/FTP client: SSH/SFTP via <a href="https://github.com/Eugeny/russh">russh</a>,
  FTP and FTPS via <a href="https://github.com/veeso/suppaftp">suppaftp</a>.<br>
  One small binary for Windows and Linux. No Electron, no web view, no bundled runtime.
</p>

<p align="center">
  <a href="https://github.com/zayss212/rustyscp/releases/latest"><b>Download the latest release</b></a>
</p>

---

## Features

- **SFTP, FTP and FTPS**: connect to any SSH/SFTP server (`russh` + `russh-sftp`) or plain/explicit-TLS FTP server (`suppaftp`). Protocol and port are chosen per session.
- **WinSCP-style dual-pane interface**: local files on the left, remote files on the right, in resizable panels — the layout every WinSCP user already knows.
- **Session tabs**: open several sessions side by side, duplicate or close tabs, each with its own connection.
- **Real remote browsing**: directory listing, navigation by click, path bar with manual `cd`, parent-directory button, refresh (F5-style) and a loading indicator.
- **Local filesystem integration**: full read/write browsing of the local disk, drive-letter bar on Windows, inline path editing.
- **Console panel**: toggleable bottom console logging every connection and remote operation.
- **Status bar**: current session, protocol and remote path at a glance.
- **Non-blocking network layer**: every connection lives on its own worker thread; the UI polls events and never freezes while a server is slow or unreachable.
- **Cross-platform releases**: one GitHub Actions workflow builds a Windows `.exe` and a Linux binary on every version tag.

## Roadmap

The project is a faithful, from-scratch Rust reimplementation of WinSCP's interface and core features. Planned next:

- File transfer (download/upload) with drag & drop between panes and progress display
- Remote file operations: rename, delete, mkdir, chmod
- SSH private-key and agent authentication, host-key confirmation dialog
- Site manager: saved sessions, folders, import/export of WinSCP sites
- Built-in text editor and remote command console (shell channel)
- Synchronization (local ↔ remote mirror), compare and mask rules
- Bookmarks, custom commands, logging to file
- Session tunnel / port forwarding, SOCKS proxy
- macOS build, installers and code signing

## Performance

RustySCP is a single native binary built with `eframe`/`egui` (immediate-mode GPU UI). There is no Electron, no embedded web view and no scripting runtime — the remote protocol stacks are pure Rust:

| Component | Crate |
|---|---|
| SSH/SFTP client | `russh` 0.66 + `russh-sftp` 4 (crypto backend: `ring`) |
| FTP/FTPS client | `suppaftp` 13 (explicit TLS via `native-tls`) |
| UI toolkit | `eframe` 0.38 / `egui` 0.38 |

Remote I/O never runs on the UI thread: each session owns a dedicated worker thread with command/event channels, so a dead server cannot freeze the window.

## Install

Download the archive for your platform from the [latest release](https://github.com/zayss212/rustyscp/releases/latest):

| Platform | File |
|---|---|
| Windows x86_64 | `rustyscp-windows-x86_64.exe` |
| Linux x86_64 | `rustyscp-linux-x86_64` |

The Windows build is a portable executable — no installer, no admin rights. On Linux, mark it executable (`chmod +x rustyscp-linux-x86_64`) and run it; a GPU driver with OpenGL/Vulkan support and the usual X11/Wayland libraries are required.

**From source** (needs Rust stable + a C toolchain):

```sh
git clone https://github.com/zayss212/rustyscp
cd rustyscp
cargo build --release
./target/release/rustyscp   # or target\release\rustyscp.exe on Windows
```

## Usage

1. Launch RustySCP.
2. **File → New session** (or the toolbar button): pick a protocol (SFTP, FTP or FTPS), enter host, port, user and password.
3. The remote pane connects and lists the server's working directory — click folders to navigate, use the path bar or the ⬆ button for the parent directory.
4. The local pane works like a regular file manager: drives bar, path editing, folder navigation.

## Releases

Pushing a tag `v*` triggers the release workflow, which builds both platforms and attaches the binaries to a GitHub release:

```sh
git tag v0.2.0 && git push origin v0.2.0
```

## Security

- Passwords are only sent to the server you type; nothing is logged or stored.
- FTPS uses explicit TLS (control channel upgraded via `AUTH TLS`) with the system TLS stack (`native-tls` → schannel on Windows, OpenSSL on Linux).
- SSH host keys are currently accepted on first connect; host-key pinning and a verification dialog are on the roadmap.
- No telemetry. The only network traffic is the connections you open yourself.

## License

[GPLv3](LICENSE) — same license as WinSCP, whose interface this project reimplements.
