```markdown
<div align="center">

# ⚡ RUSTSCANNER v3

**Verified-only OSINT username scanner with live profile previews, plus zero-config file transfer — packed into one self-installing Rust file.**

[![Rust](https://img.shields.io/badge/Built%20With-Rust-orange?style=for-the-badge&logo=rust)](https://www.rust-lang.org/)
[![Version](https://img.shields.io/badge/Version-3.0.0-brightgreen?style=for-the-badge)](https://github.com/)
[![OSINT](https://img.shields.io/badge/Focus-Zero%20False%20Positives-blue?style=for-the-badge&logo=target)](https://github.com/)
[![License](https://img.shields.io/badge/Use-Authorized%20OSINT-lightgrey?style=for-the-badge)](#%EF%B8%8F-legal--ethical-use)

<br>

### 🎥 Live Demo & Walkthrough

> **Note:** Replace `assets/demo.mp4` below with your GitHub issue/PR attachment URL (drag-and-drop your `.mp4`/`.gif` into a GitHub README editor to auto-embed a native playable video!).

<video src="assets/demo.mp4" controls width="100%"></video>

</div>

---

## 🚀 What It Does

* 🌐 **Massive Coverage:** Scans a username across **~110 platforms** (Developer, Social, Writing, Creative, Video, Music, Gaming, and **Adult/NSFW**) powered by high-speed async workers.
* 🎯 **Zero False Positives:** Shows **only accounts proven to exist and be active**. Everything else (not found, dead, blocked, unprovable) is hidden unless you pass `--all`.
* 🪪 **Rich Live Profile Previews:** Automatically extracts display name, bio/about, **followers, following, posts**, location, join date, and site-specific extras (karma, rating, company, repos, streak, etc.).
* 📦 **Power-User Friendly:** Exports cleanly to JSON, supports HTTP/HTTPS/SOCKS5 proxies, custom site definitions, and batch multi-username scanning.
* 📡 **Built-in Encrypted File Transfer:** Peer-to-peer and relay file sharing (`send` / `receive` / `host` / `connect`) with automatic **SHA-256** integrity verification.
* 🧹 **Clean Self-Uninstall:** Leaves zero footprint behind with `rustscanner uninstall`.

---

## 🛡️ How "Only Verified Active Accounts" Is Enforced

Most OSINT scanners blindly trust HTTP status codes and flood you with false positives on sites that return `200 OK` for everything. RustScanner eliminates guesswork with a **6-stage control-probe pipeline** for every single site and username:

1. 🔄 **Real Request:** Queries the target handle with configurable retries and backoff.
2. 🚧 **Block Detection:** Catches `403`/`429`/`999`, Cloudflare walls, and captchas → marked `BLOCKED` (never shown as a hit).
3. 🔍 **Multi-Signal Existence Check:** Evaluates site-specific status codes, API JSON keys, required DOM markers, final redirect URLs, or absence of error strings.
4. 🚪 **Strict Verification Gates:** Rejects login/consent/error redirects, off-site redirects, *"not found / suspended / banned"* page titles, and pages where the handle doesn't actually appear.
5. 🧪 **Control Probe (The Secret Sauce):** Sends a **random impossible username** (e.g., `zq8f3k1x9d2m7`) through the *exact same* logic. If the site falsely claims the random string exists, the check is deemed untrustworthy → marked `UNVERIFIABLE` (hidden).
6. 💀 **Dead-Account Filter:** Inspects API account states (`suspended`, `closed`, `banned`, `deactivated`, `login-prohibited`) → marked `DEAD/INACTIVE` (hidden).

> ✅ **Only results that pass all six stages are printed as `VERIFIED`.**

### ⚠️ Honest Limits (Please Read)

* **No tool can scan "every site on the internet" or guarantee 100% visibility:** Platforms like Facebook, X/Twitter, LinkedIn, Threads, and parts of Instagram/TikTok/OnlyFans gate profiles behind login walls or aggressive anti-bot shields. RustScanner handles this by **refusing to guess**—landing them in `BLOCKED`/`UNVERIFIABLE` (visible with `--all`) rather than giving false positives. *A shown result is verified; a missing site is not proof of absence.*
* **Public Metadata Only:** Follower and post counts are pulled from public APIs or page metadata. If a site hides metrics from logged-out visitors, that field is cleanly omitted.
* **GitHub Rate Limits:** GitHub's unauthenticated API allows 60 requests/hour per IP. Set a personal access token for uninterrupted scanning:
  * **Windows:** `setx GITHUB_TOKEN ghp_yourtoken`
  * **Linux/macOS:** `export GITHUB_TOKEN=ghp_yourtoken`

---

## 📦 Installation & Visual Walkthrough

Requires **Rust** (on Windows, the bootstrapper automatically attempts `winget install Rustlang.Rustup` if `rustc` isn't found).

```powershell
rustc rustscanner.rs; .\rustscanner.exe

```

### 1️⃣ Compiling & Bootstrapping

The first run compiles with full **LTO (Link-Time Optimization)**, installs the binary to `%LOCALAPPDATA%\RustScanner\bin` (Linux/macOS: `~/.rustscanner/bin`), and registers it in your system `PATH`. Re-running only rebuilds if the source file changes.

### 2️⃣ Automatic Verification Check

Once installed, RustScanner immediately runs a live self-test scan on `octocat` to confirm everything is wired up properly. Open a **new terminal** afterward to call `rustscanner` from anywhere.

---

## 💻 Usage & CLI Reference

### Quick Examples

```powershell
rustscanner johndoe                         # Verified accounts only, with live previews
rustscanner johndoe janedoe                 # Batch scan multiple usernames
rustscanner johndoe --all                   # Include rejected/blocked sites + failure reasons
rustscanner johndoe --nsfw false            # Exclude adult/NSFW platforms
rustscanner johndoe --category gaming       # Scan a single category
rustscanner johndoe --sites github,reddit   # Target specific platforms
rustscanner johndoe -o report.json          # Export structured JSON report
rustscanner johndoe --proxy socks5://127.0.0.1:9050
rustscanner johndoe -c 50 -t 15 --retries 3 # Tune concurrency, timeout, and retries
rustscanner --list-sites                    # View the full built-in site database

```

### CLI Help Menu Preview

### ⚙️ Flags & Options

| Flag | Short | Default | Description |
| --- | --- | --- | --- |
| `--nsfw <true|false>` |  | `true` | Include adult/NSFW platforms |
| `--all` | `-a` | `off` | Also list non-verified sites with exact rejection reasons |
| `--concurrency <N>` | `-c` | `30` | Number of parallel async workers |
| `--timeout <SEC>` | `-t` | `12` | Per-request timeout in seconds |
| `--retries <N>` |  | `2` | Retries on timeout, `429`, or `5xx` errors |
| `--output <FILE>` | `-o` |  | Save results to a JSON report file |
| `--sites <a,b>` |  |  | Filter to specific sites (substring match) |
| `--category <name>` |  |  | Filter by `Developer`, `Social`, `Writing`, `Creative`, `Video`, `Music`, `Gaming`, `Adult/NSFW` |
| `--proxy <URL>` |  |  | Route traffic through an `http`, `https`, or `socks5` proxy |
| `--custom <FILE>` |  |  | Load a custom sites JSON file |
| `--list-sites` |  |  | Print all supported platforms in the database |

### 📋 Example Verified Output

```text
┌─ ✔ GitHub  [Developer]  [https://github.com/octocat](https://github.com/octocat)
│  Name       : The Octocat
│  Stats      : Followers 20,000   Following 9   Repos 8
│  Bio / About: ...
│  Location   : San Francisco
│  Joined     : 2011-01-25
│  Works at   : @github
└─ proof 184 ms · HTTP 200 · control probe rejected · handle matched in profile

```

---

## 🧩 Adding Custom Sites

Create a `mysites.json` file and run `rustscanner johndoe --custom mysites.json`:

```json
[
  { "name": "MyForum", "category": "Forum", "url": "[https://forum.example.com/u/](https://forum.example.com/u/){}", "detect": "status" },
  { "name": "OtherSite", "url": "[https://other.example/](https://other.example/)@{}", "detect": "message", "markers": ["user not found"] },
  { "name": "AdultSite", "url": "[https://adult.example/](https://adult.example/){}", "detect": "bodyhas", "markers": ["profile-header"], "nsfw": true }
]

```

* **`status`**: HTTP `2xx` indicates the account exists.
* **`message`**: Presence of any error string in `markers` indicates not found.
* **`bodyhas`**: Required DOM/text marker must exist (`{}` expands to the target username).
* **`finalurl`**: Final resolved URL must contain the marker.

*(Control-probe verification is applied automatically to all custom rules!)*

---

## 📡 Built-In File Transfer

Share artifacts, wordlists, or scan reports directly from the CLI with automatic **SHA-256 checksum verification**:

```powershell
# 🌐 Internet Relay Mode
rustscanner send .\backup.zip                       # Uploads to relay & prints a ready-to-run receive command
rustscanner receive <url> --out D:\Downloads\

# ⚡ Direct Peer-to-Peer TCP Mode (LAN / VPN / Port-Forwarded)
rustscanner host .\dataset.tar.gz --port 9876
rustscanner connect 203.0.113.45:9876 --out-dir .\received

```

> **Note:** Relay mode uses a public third-party relay (`transfer.sh`). If the public relay is temporarily unreachable, switch to direct TCP mode (`host` / `connect`).

---

## 🔧 Troubleshooting & Common Error Fixes

| Issue / Error | Cause | Fix |
| --- | --- | --- |
| `'rustscanner' is not recognized` | Your current terminal session hasn't reloaded the updated `PATH`. | Close your terminal and open a **new** PowerShell/Terminal window. |
| `'rustc' is not recognized` | Rust toolchain is not installed or not in `PATH`. | Run `winget install Rustlang.Rustup` (Windows) or `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh` (Linux/macOS), then open a new terminal. |
| High `BLOCKED` or `UNVERIFIABLE` count | Rate-limiting or IP reputation blocks from aggressive concurrency. | Lower concurrency (`-c 8`), increase timeout (`-t 20`), switch networks, or route via `--proxy`. |
| `0 verified` on the post-install `octocat` test | Network/firewall blocked the test probes or GitHub rate-limited your IP. | Check your internet/firewall settings, set `GITHUB_TOKEN`, and run `rustscanner octocat --all` to inspect exact block reasons. |
| LTO compilation feels slow or fails on low-RAM systems | Release + LTO optimization uses extra memory and CPU on first build. | Ensure at least 2 GB of free RAM and close heavy background apps during initial compilation. |
| Upgrading to a newer version | Old binary cached in install directory. | Replace `rustscanner.rs` with the new file and run `rustc rustscanner.rs; .\rustscanner.exe` again. |

---

## 🗑️ Uninstall

```powershell
rustscanner uninstall          # Prompts for confirmation
rustscanner uninstall --yes    # Silent uninstall (no prompt)

```

Removes the installation directory (binary, source, build cache) and cleans up your `PATH` (Windows User `PATH`, or the tagged entry in `.bashrc` / `.zshrc` / `.profile`). On Windows, the folder is cleaned up automatically moments after exit once the `.exe` lock releases. Delete your original `rustscanner.rs` / `.exe` manually if no longer needed.

---

## ⚖️ Legal & Ethical Use

RustScanner is built strictly for **authorized OSINT research, auditing your own digital footprint, brand protection, and legitimate file transfers**. Only publicly accessible data is queried. Do not use this tool to stalk, harass, dox, or target individuals. You are solely responsible for complying with local laws and each platform's Terms of Service.

```

```
