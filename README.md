<div align="center">

# ⚡ RUSTSCANNER v3

**Verified-only OSINT username scanner with live profile previews, plus zero-config file transfer — one self-installing Rust file.**

</div>

---

## What it does

* Scans a username across **~110 platforms** (developer, social, writing, creative, video, music, gaming, **adult/NSFW**) with async workers.
* **Shows only accounts that are proven to exist and be active.** Everything else (not found, dead, blocked, unprovable) is hidden unless you pass `--all`.
* For every verified account it shows a **preview**: display name, bio / what they do, **followers, following, posts**, location, join date, plus site-specific extras (karma, rating, company, repos, streak, etc.).
* Exports to JSON, supports proxies, custom sites, and multiple usernames.
* Built-in file transfer (`send` / `receive` / `host` / `connect`) with SHA-256 verification.
* **Built-in uninstaller:** `rustscanner uninstall`.

## How "only perfectly active accounts" is enforced

Most scanners trust the HTTP status code and give false positives on sites that return `200` for everything. RustScanner uses a **control-probe** pipeline for every site and every username:

1. **Real request** for your username (with retries).
2. **Block detection:** 403/429/999, Cloudflare/captcha pages → `BLOCKED` (never shown as an account).
3. **Existence signal** per site: status code, JSON key (API), required page marker, final URL, or error-string absence.
4. **Gates:** rejects login/consent/error redirects, off-site redirects, "not found / suspended / banned" page titles, and pages where the username doesn't actually appear.
5. **Control probe:** sends a **random impossible username** (e.g. `zq8f3k1x9d2m7`) through the *same* logic. If the site would also say "exists" for it, the site cannot be trusted for this check → `UNVERIFIABLE` (hidden).
6. **Dead-account filter:** API sites expose account state (suspended, closed, banned, deactivated, login-prohibited) → `DEAD/INACTIVE` (hidden).

Only results that pass all six are printed as `VERIFIED`.

### Honest limits (please read)

* **No tool can scan "every site on the internet" or guarantee literal 100% on all of them.** Some platforms (Facebook, X/Twitter, LinkedIn, Threads, parts of Instagram/TikTok/OnlyFans) hide profiles behind logins or aggressive bot shields. RustScanner handles this by *refusing to guess*: those sites land in `BLOCKED`/`UNVERIFIABLE` (visible with `--all`) instead of producing false positives. A shown result is verified; a missing site is not proof of absence.
* **Follower/post counts** come from public APIs or public page metadata. If a site doesn't publish them to logged-out visitors, the card simply omits that field.
* Add any extra site yourself in seconds (see below) and the same verification applies.
* GitHub's unauthenticated API is limited to 60 requests/hour per IP. Set a token for reliability:
  `setx GITHUB_TOKEN ghp_yourtoken` (Windows) / `export GITHUB_TOKEN=...` (Linux/macOS).

## Install

Needs Rust (the bootstrapper tries `winget install Rustlang.Rustup` on Windows).

```powershell
rustc rustscanner.rs; .\rustscanner.exe
```

First run builds with LTO (a few minutes), installs to `%LOCALAPPDATA%\RustScanner\bin` (Linux/macOS: `~/.rustscanner/bin`), adds it to your PATH, and runs a sample scan. Open a **new terminal**, then use `rustscanner` anywhere. Re-running the `.exe` only rebuilds if the source changed.

## Usage

```powershell
rustscanner johndoe                         # verified accounts only, with previews
rustscanner johndoe janedoe                 # several usernames
rustscanner johndoe --all                   # also list rejected sites + reason
rustscanner johndoe --nsfw false            # skip adult sites
rustscanner johndoe --category gaming       # one category
rustscanner johndoe --sites github,reddit   # specific sites
rustscanner johndoe -o report.json          # save JSON
rustscanner johndoe --proxy socks5://127.0.0.1:9050
rustscanner johndoe -c 50 -t 15 --retries 3 # tune speed / reliability
rustscanner --list-sites                    # show the site database
```

| Flag | Short | Default | Description |
| :-- | :-: | :-: | :-- |
| `--nsfw <true\|false>` | | `true` | Include adult platforms |
| `--all` | `-a` | off | Also list non-verified sites with reasons |
| `--concurrency <N>` | `-c` | 30 | Parallel workers |
| `--timeout <SEC>` | `-t` | 12 | Per-request timeout |
| `--retries <N>` | | 2 | Retries on timeout / 429 / 5xx |
| `--output <FILE>` | `-o` | | JSON report |
| `--sites <a,b>` | | | Only these sites (name contains) |
| `--category <name>` | | | Developer, Social, Writing, Creative, Video, Music, Gaming, Adult/NSFW |
| `--proxy <URL>` | | | http / https / socks5 proxy |
| `--custom <FILE>` | | | Extra sites JSON |
| `--list-sites` | | | Print the database |

### Example output

```text
┌─ ✔ GitHub  [Developer]  https://github.com/octocat
│  Name       : The Octocat
│  Stats      : Followers 20,000   Following 9   Repos 8
│  Bio / About: ...
│  Location   : San Francisco
│  Joined     : 2011-01-25
│  Works at   : @github
└─ proof 184 ms · HTTP 200 · control probe rejected · handle matched in profile
```

### Adding your own sites

Create `mysites.json` and run `rustscanner johndoe --custom mysites.json`:

```json
[
  { "name": "MyForum", "category": "Forum", "url": "https://forum.example.com/u/{}", "detect": "status" },
  { "name": "OtherSite", "url": "https://other.example/@{}", "detect": "message", "markers": ["user not found"] },
  { "name": "AdultSite", "url": "https://adult.example/{}", "detect": "bodyhas", "markers": ["profile-header"], "nsfw": true }
]
```

`detect` can be `status` (2xx = exists), `message` (error strings in `markers` mean not found), `bodyhas` (marker must be present; `{}` = username), or `finalurl` (final URL must contain the marker). Control-probe verification is applied automatically.

## File transfer

```powershell
rustscanner send .\backup.zip                       # internet relay, prints a receive command
rustscanner receive <url> --out D:\Downloads\
rustscanner host .\dataset.tar.gz --port 9876       # direct TCP (LAN / VPN / port-forward)
rustscanner connect 203.0.113.45:9876 --out-dir .\received
```

All transfers are checked with SHA-256. The relay uses a public third-party service (`transfer.sh`), whose availability is outside this tool's control; use `host`/`connect` if it is down.

## Uninstall

```powershell
rustscanner uninstall          # asks for confirmation
rustscanner uninstall --yes    # no prompt
```

Removes the install folder (binary, source, build cache) and the PATH entry (Windows User PATH, or the tagged line in `.bashrc` / `.zshrc` / `.profile`). On Windows the folder is deleted a moment after the command exits, because a running `.exe` is locked. Open a new terminal afterwards. The original `rustscanner.rs` / `.exe` you compiled are yours to delete manually.

## Troubleshooting

* **`'rustscanner' is not recognized`:** open a *new* terminal after install.
* **Many `BLOCKED`/`UNVERIFIABLE` with `--all`:** lower `--concurrency` (e.g. 8), use a different network or `--proxy`.
* **Upgrading:** replace `rustscanner.rs` and run `rustc rustscanner.rs; .\rustscanner.exe` again.

## Legal & ethical use

For **authorized OSINT research, auditing your own digital footprint, brand protection, and legitimate file transfers**. Only public data is requested. Do not use it to stalk, harass, dox, or otherwise target people; you are responsible for complying with local law and each platform's Terms of Service.
