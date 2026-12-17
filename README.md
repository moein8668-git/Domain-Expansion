# Domain Expansion

**Cursed subdomain enumeration + dorking + httpx probing** — a single-file Python CLI for authorized security testing and bug-bounty recon. Formerly `00x0`; the main script now ships as `domain-expansion.py`.

> **Only use this tool on domains and targets you are explicitly authorized to test.** You are responsible for following the rules of engagement and applicable laws.

---

## Features

- **Passive enumeration** from 10 built-in sources (8 with no API key required) plus optional local tools.
- **Dorking** with Bing and Google (`--dork`, `--no-google`), with configurable pages and delay.
- **DNS resolution + wildcard filtering** with random-label wildcard probes, strict mode, and IP display.
- **HTTP probing** via ProjectDiscovery `httpx`: status, title, technologies, web server, CDN/WAF, TLS summary, SANs, favicon hash, and bug-bounty-oriented flags.
- **Lightweight fallback probe** built in: status code + page title when PD `httpx` is not installed.
- **Flexible output**: clean host list, host + IP, URL list, JSON Lines, or streaming file output.
- **Interactive dashboard** with the Domain Expansion banner and menu.
- **Pinned tool installer** (`--install-tools`) for reproducible Go-based helper installs.

---

## Requirements

- **Python 3.9+** (tested on Python 3.12 and 3.14)
- **httpx** Python package:
  ```bash
  pip install "httpx[http2]"
  ```
  (`http2` is optional; plain `pip install httpx` is enough.)
- **Optional Go toolchain** (`go`) for external helpers installed with `--install-tools`:
  - `subfinder` `v2.17.0`
  - `assetfinder` `v0.1.1`
  - `amass` `v4.2.0`
  - ProjectDiscovery `httpx` `v1.13.1` (for full probing features)

---

## Installation

### Linux / macOS / WSL

```bash
git clone https://github.com/zet4u/Domain-Expansion.git
cd Domain-Expansion

python3 -m venv .venv
source .venv/bin/activate
pip install "httpx[http2]"

chmod +x domain-expansion.py   # optional, to run it as ./domain-expansion.py
python3 domain-expansion.py --check
```

### Windows

```powershell
git clone https://github.com/zet4u/Domain-Expansion.git
cd Domain-Expansion

py -m venv .venv
.venv\Scripts\Activate.ps1
pip install "httpx[http2]"

python domain-expansion.py --check
```

---

## Quick Start

Run without arguments in an interactive terminal to open the dashboard menu:

```bash
python3 domain-expansion.py
```

From the menu:

| Key | Action |
| --- | --- |
| `0` | Scan a domain |
| `1` | Target options |
| `2` | Sources options |
| `3` | Dorking options |
| `4` | DNS & Probe options |
| `5` | Output options |
| `6` | Tools options |
| `7` | Usage examples |
| `q` | Quit |

In an interactive terminal, use ↑/↓ (or `j`/`k`) to move the highlight, Enter to open, edit, or toggle the highlighted item, and Esc to go back. Every settings screen ends with a `[0] back` row, so pressing `0` always returns to the menu. Pressing a menu number such as `2` still opens that section directly; switches toggle with Enter; other values are entered after pressing Enter. You can also type a flag command at the bottom `cmd ❯` line, such as `-d example.com` or `--dork-pages 5`. The Sources screen lists every source with an on/off switch and lets you set API keys, which are saved to a `.env` file next to the script; the Tools screen can install any missing tool per row. Pressing `i` clears the screen and resets the dashboard without changing settings. Use `0` to scan; `7` shows examples and returns cleanly. Piped/non-interactive use falls back to the numbered prompt. The CLI flags below still work exactly as before for non-interactive use.

Useful direct commands:

```bash
# Enumerate subdomains only
python3 domain-expansion.py -d example.com

# Resolve hosts, filter wildcards, show IPs
python3 domain-expansion.py -d example.com --resolve --show-ips

# Enumerate + probe live hosts
python3 domain-expansion.py -d example.com --probe

# Dork + probe, save results
python3 domain-expansion.py -d example.com --dork --probe -o alive.txt

# Scan a list, quiet output, pipe-friendly
python3 domain-expansion.py -l domains.txt --probe --silent

# JSON Lines from stdin
python3 domain-expansion.py -l - --probe --json < domains.txt

# Custom program header + rate limit
python3 domain-expansion.py -d example.com --probe -H "X-Program-Header: token" -rl 5
```

On Windows, replace `python3 domain-expansion.py` with `python domain-expansion.py`. On Linux/macOS you can also run `./domain-expansion.py` after `chmod +x`.

Replay the animated banner (standalone):

```bash
python3 domain-expansion.py --intro
```

If you are on a narrow terminal, the tool falls back to a compact stacked layout.

---

## Passive Sources

| Source | Built-in | Notes |
| --- | --- | --- |
| `crtsh` | Yes | Certificate transparency logs |
| `crtname` | Yes | Certificate search API |
| `certspotter` | Yes | Optional token via `CERTSPOTTER_API_TOKEN` or `CERTSPOTTER_TOKEN` |
| `wayback` | Yes | Wayback Machine CDX index |
| `hackertarget` | Yes | HackerTarget host search |
| `urlscan` | Yes | URLScan.io search API |
| `anubis` | Yes | AnubisDB subdomains |
| `rapiddns` | Yes | RapidDNS subdomain search |
| `otx` | Yes | Requires `OTX_API_KEY` |
| `shodan` | Yes | Requires `SHODAN_API_KEY` |
| `subfinder` | External tool | Used if installed and on `PATH` / Go bin |
| `assetfinder` | External tool | Used if installed and on `PATH` / Go bin |
| `amass` | External tool | Used if installed and on `PATH` / Go bin |

Select or skip sources with:

```bash
python3 domain-expansion.py -d example.com -s crtsh,wayback,urlscan
python3 domain-expansion.py -d example.com -x hackertarget,rapiddns
python3 domain-expansion.py -d example.com --dork --no-google
```

---

## Environment Variables

| Variable | Used by | Purpose |
| --- | --- | --- |
| `SHODAN_API_KEY` | `shodan` source | Shodan DNS domain API |
| `OTX_API_KEY` | `otx` source | AlienVault OTX passive DNS |
| `CERTSPOTTER_API_TOKEN` / `CERTSPOTTER_TOKEN` | `certspotter` source | Optional API bearer token |
| `NO_COLOR` | UI | Disable ANSI color and animation |

API keys are read from the environment and are never written to config files by the tool.

API keys can also be entered from the interactive Sources screen; they are saved to `.env` next to `domain-expansion.py` and loaded automatically on the next run (existing environment variables take precedence).

---

## DNS, Wildcard Filtering & Probing

- `--resolve` resolves collected subdomains and drops `NXDOMAIN` hosts.
- Wildcard DNS is detected by resolving several random labels; hosts that only match wildcard IPs are marked ambiguous.
  - By default ambiguous hosts are kept and annotated so you can verify them manually.
  - `--strict-wildcard` removes them.
  - DNS timeouts/errors are reported rather than silently treated as "no wildcard".
- `--show-ips` prints resolved IPs next to hosts and implies `--resolve`.
- `--probe` implies `--resolve` and checks live hosts over HTTP/HTTPS.
  - If ProjectDiscovery `httpx` is installed, the tool uses it for technologies, server, CDN/WAF, TLS info, SANs, favicon hash, and flags.
  - Otherwise it falls back to a built-in light probe (status code + title only; no tech detection).
  - `--urls-only` outputs just URLs (requires `--probe`).
  - `--insecure` disables TLS verification (verification is **on** by default).
  - `-H/--header` is repeatable for program-specific headers. When custom headers are set, PD `httpx` redirect-following is disabled to avoid leaking headers cross-origin; opt back in with `--allow-redirect-headers`.
  - `-rl/--rate-limit` caps probe requests per second (set this to respect program limits).
  - `--no-resolve` skips DNS filtering even with `--probe`.

---

## Output

| Option | Effect |
| --- | --- |
| `-o, --output <file>` | Save results in the same clean format as machine stdout (written incrementally) |
| `--force` | Overwrite an existing `-o` file |
| `--json` | JSON Lines output (works with or without `--probe`) |
| `--urls-only` | Probe output as plain URLs only (requires `--probe`) |
| `--show-ips` | Include resolved IPs next to hosts |
| `--silent` | Results only, no logs or animation |
| `--no-banner` | Skip the animated banner |
| `--no-color` | Plain output, no colors or animation |

`--json` and `--urls-only` cannot be combined.

---

## CLI Reference

### Target

| Flag | Description |
| --- | --- |
| `-d, --domain <domain>` | Single target domain |
| `-l, --list <file>` | File with one domain per line, or `-` for stdin |

### Sources & Dorking

| Flag | Default | Description |
| --- | --- | --- |
| `-s, --sources <a,b>` | all usable | Comma-separated source allowlist |
| `-x, --exclude <a,b>` | none | Comma-separated sources to skip |
| `--max-time <sec>` | `90` | Per-phase cut-off for slow sources/dorking |
| `--dork` | off | Enable Bing + Google `site:` dorking (best effort) |
| `--no-google` | off | Dork with Bing only |
| `--dork-pages <n>` | `3` | Pages per search engine |
| `--dork-delay <sec>` | `3` | Delay between dork requests |

### DNS & Probing

| Flag | Default | Description |
| --- | --- | --- |
| `--resolve` | off | DNS resolve + wildcard filtering |
| `--no-resolve` | off | Skip DNS filtering even with `--probe` |
| `--show-ips` | off | Print IPs next to hosts (implies `--resolve`) |
| `--strict-wildcard` | off | Drop hosts whose IPs are covered by wildcard DNS |
| `--probe` | off | Check live hosts with httpx (implies `--resolve`) |
| `--urls-only` | off | Probe output = URLs only (requires `--probe`) |
| `--json` | off | JSON Lines output |
| `--insecure` | off | Disable TLS verification for probing |
| `--verbose` | off | Show per-host probe failure reasons |
| `-H, --header <k: v>` | none | Custom header (repeatable) |
| `-rl, --rate-limit <n>` | `0` | Max probe requests/sec (`0` = unlimited) |
| `-t, --threads <n>` | `50` | Concurrency (1–1000) |
| `--timeout <sec>` | `8` | Network timeout |
| `--probe-timeout <sec>` | `300` | PD httpx probe-stage limit |
| `--allow-redirect-headers` | off | Keep PD httpx redirect-following when custom `-H` headers are set (may leak headers cross-origin) |

### Output & UI

| Flag | Description |
| --- | --- |
| `-o, --output <file>` | Output file |
| `--force` | Overwrite existing output file |
| `--silent` | Results only, no logs |
| `--no-banner` | Skip animated banner |
| `--intro` | Play the Domain Expansion intro animation, then exit |
| `--no-color` | Disable colors/animation |
| `--no-prompt` | Never ask interactive questions |

### Tools & Help

| Flag | Description |
| --- | --- |
| `--check` | Show installed tools / API keys and exit |
| `--install-tools` | Install missing tools (pinned versions) with Go, then exit |
| `--no-tool-check` | Don't ask about missing tools |
| `-h, --help [section]` | Help overview or a specific section |
| `--help-full` | Complete guide: every option, default, env var, menu key and example |

Help sections:

```bash
python3 domain-expansion.py -h target
python3 domain-expansion.py -h sources
python3 domain-expansion.py -h dorking
python3 domain-expansion.py -h dns       # aliases: probe, resolve, dns&probe
python3 domain-expansion.py -h output
python3 domain-expansion.py -h tools
python3 domain-expansion.py -h examples
```

Aliases such as `probe → dns`, `resolve → dns`, `out → output`, `source → sources`, `dork → dorking`, `example → examples` are also accepted.

---

## External Tools & Config

Check what is available:

```bash
python3 domain-expansion.py --check
python3 domain-expansion.py -h tools
```

Install missing pinned tools (requires Go):

```bash
python3 domain-expansion.py --install-tools
```

The installer looks for `go` and uses the GOBIN/GOPATH bin directories (`go env GOBIN`, `go env GOPATH`, plus `~/go/bin`). External tools are auto-discovered from `PATH` and Go bin directories.

Config (currently stores UI preferences such as "don't ask again" for tool prompts):

- **Linux/macOS:** `~/.config/domain-expansion/config.json` (or `$XDG_CONFIG_HOME/domain-expansion/config.json`)
- **Windows:** `%APPDATA%\domain-expansion\config.json`
- Legacy `00x0` config locations are read for migration compatibility.

---

## How It Works

1. **Load targets** from `-d` and/or `-l` (normalizes URLs, ports, wildcard prefixes, IDN, trailing dots).
2. **Enumerate** concurrently from selected passive sources, with per-source timeouts and a per-phase max time; optionally run Bing/Google dorking.
3. **Filter** hosts to the target domain.
4. **Resolve & wildcard-check** (if requested): probe random labels first, classify wildcard state, resolve hosts concurrently, and flag or drop wildcard-overlap hosts.
5. **Probe** (if requested): run ProjectDiscovery `httpx` or fall back to the built-in light probe, then score and summarize results.
6. **Stream output** to stdout / file in the selected format.

---

## Project Layout

```text
domain-expansion.py   Main single-file tool
README.md             Documentation
```

---

## Safety & Legal Notice

Domain Expansion is intended for **authorized security testing, asset discovery on your own domains, and bug-bounty programs whose rules permit it**. Before scanning:

- Confirm the target is in scope.
- Respect program rate limits and custom-header requirements (`-rl`, `-H`, `--timeout`).
- Do not use the tool against systems you do not own or have permission to test.

The authors are not responsible for misuse or damage caused by this tool.
