# sb_cleaner

![Python](https://img.shields.io/badge/python-3.6%2B-blue?logo=python)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey?logo=linux)
![License](https://img.shields.io/badge/license-MIT-green)
![Suite](https://img.shields.io/badge/suite-sb--tools-cyan)
![Version](https://img.shields.io/badge/version-2.0-orange)

**Sensitive data scanner and sanitizer for security professionals.**  
Third tool in the [sb-tools](https://github.com/TU_USUARIO) suite, alongside [`sb_replacer`](https://github.com/TU_USUARIO/sb-replacer) and [`sb_encoder`](https://github.com/TU_USUARIO/sb-encoder).

Unlike `sb_replacer` (where *you* specify what to replace), `sb_cleaner` detects sensitive data **automatically** — no need to know what to look for. Designed for pentesters and security students who want to sanitize writeups, configs, and logs before publishing to GitHub.

---

## Features

- **14 detection categories** — credentials, tokens, API keys, crypto keys, database strings, private IPs, paths, env vars, shell commands, personal data, hashes, debug artifacts, comments, CTF flags
- **Severity levels** — `HIGH`, `MEDIUM`, `LOW` per finding
- **Confidence markers** — `✓` high confidence · `~` medium confidence (review manually)
- **Specific placeholders** — `[PASSWORD]`, `[IP]`, `[TOKEN]`, `[FLAG]`, etc.
- **Four modes** — `--scan`, `--clean`, `--clean --in-place`, `--report`
- **Category filter** — `--only creds tokens network`
- **Severity filter** — `--sev high` · `--sev 3` · `--sev high low`
- **Deduplication** — same match on same line shown only once
- **Inline ignore directive** — `# sb_cleaner: ignore`
- **Path exclusion** — `--exclude tests/ *.example`
- **Stats table** always shown after scan
- **No external dependencies** — pure Python 3 standard library
- **ANSI colors** auto-disabled on pipe/redirect or with `--no-color`
- Never modifies original files without explicit `--in-place`

---

## Installation

```bash
git clone https://github.com/TU_USUARIO/sb-cleaner.git
cd sb-cleaner
chmod +x install.sh
sudo ./install.sh
```

After installation:

```bash
sb_cleaner -f config.txt
```

Without installing:

```bash
python3 sb_cleaner.py -f config.txt
```

Uninstall:

```bash
sudo ./install.sh --uninstall
```

---

## Usage

```
sb_cleaner [MODE] [INPUT] [OPTIONS]
```

### Quick examples

```bash
# Scan a file (default mode)
sb_cleaner -f config.php

# Scan recursively, HIGH only
sb_cleaner -S -d ./project/ -R --sev high

# Only credentials and tokens
sb_cleaner -S --only creds tokens -f .env

# Create a redacted copy (original untouched)
sb_cleaner -C -f writeup.md

# Overwrite original (asks confirmation)
sb_cleaner -C -I -f writeup.md

# Overwrite without prompt
sb_cleaner -C -I -f writeup.md -y

# Generate report + zip
sb_cleaner -S -r -z -d ./writeup/ -R --tag htb_darkvault

# Use in scripts (no banner, no color)
sb_cleaner -S -f config.txt --no-banner --no-color -q
```

---

## Modes

| Flag | Alias | What it does |
|------|-------|-------------|
| `--scan` | `-S` | Detect and report findings. **Default** if no mode specified |
| `--clean` | `-C` | Create a redacted copy. Original is never modified |
| `--clean --in-place` | `-C -I` | Redact the original file directly. Asks confirmation |
| `--report` | `-r` | Export findings to `.txt` and `.json` in a timestamped folder |
| `--zip` | `-z` | Compress the report folder (requires `--report`) |

Modes can be combined: `-S -r` scans and saves the report at the same time.

> **Note:** `-o` only has effect with `--clean` and `--report`. To save scan findings, use `--report`.

---

## Detection categories

| `--only` key | What it detects | Severity |
|---|---|---|
| `creds` | `password=`, `passwd=`, `DB_PASS=`, `secret=` | HIGH |
| `tokens` | Bearer, JWT, API keys, `sk-`, `ghp_`, long strings | HIGH/MEDIUM |
| `crypto` | PEM private keys, certificates | HIGH/MEDIUM |
| `database` | Connection strings, `DB_HOST=`, `DB_USER=` | HIGH/MEDIUM |
| `network` | Private IPs (192.168/10./172.16-31), internal URLs, MACs | MEDIUM |
| `paths` | `/home/user/`, `/root/`, Windows user paths | MEDIUM |
| `envvars` | `SECRET_KEY=`, `FLASK_SECRET=`, `GITHUB_TOKEN=`, AWS credentials | HIGH |
| `commands` | `ssh user@host`, `scp`, `su user`, `sudo -u` | MEDIUM/LOW |
| `personal` | Emails, phone numbers (+prefix), credit/debit card numbers | HIGH/MEDIUM/LOW |
| `hashes` | MD5/SHA1/SHA256 — in context and standalone | MEDIUM/LOW |
| `debug` | `TODO/FIXME` with sensitive keywords, `print(password)` | MEDIUM/LOW |
| `comments` | `#`, `//`, `/* */` comments with credentials or IPs | HIGH/MEDIUM |
| `config` | Secret fields in `.yaml`/`.json`/`.conf` | HIGH/MEDIUM |
| `ctf` | `flag{...}`, `fl4g{...}`, `HTB{...}`, `root.txt`, `user.txt` | HIGH/MEDIUM |

---

## Placeholders (`--clean` mode)

| Original | Replaced with |
|---|---|
| `password=admin123` | `password=[PASSWORD]` |
| `192.168.1.100` | `[IP]` |
| `user@email.com` | `[EMAIL]` |
| `Bearer eyJhbGc...` | `Bearer [TOKEN]` |
| `sk-prod-abc123xyz` | `[TOKEN]` |
| `API_KEY=abc123` | `API_KEY=[API_KEY]` |
| `/home/sera/project/` | `/home/[USER]/[PATH]` |
| `flag{3xample_fl4g}` | `[FLAG]` |
| `mysql://user:pass@host/db` | `[DB_CONNECTION_STRING]` |
| `ssh sera@192.168.1.5` | `ssh [USER]@[HOST]` |
| `4532 0151 1283 0366` | `[CARD_NUMBER]` |

---

## Severity levels

| Level | Flag | Number | Meaning |
|---|---|---|---|
| HIGH | `--sev high` | `--sev 3` | Credentials, tokens, keys, flags — must review |
| MEDIUM | `--sev medium` / `--sev med` | `--sev 2` | IPs, paths, emails, hashes in context |
| LOW | `--sev low` | `--sev 1` | Standalone hashes, phone numbers, `sudo` commands |

Combinable: `--sev high low` · `--sev 3 1`  
Without `--sev`: shows all levels.

---

## Confidence markers

| Marker | Meaning |
|---|---|
| `✓` | High confidence — very likely a real sensitive data leak |
| `~` | Medium confidence — review manually, could be a false positive |

---

## Input flags

| Flag | Description |
|---|---|
| `-f FILE [...]` | One or more files |
| `-d DIR [...]` | One or more directories |
| `-R` | Recursive directory scan |
| `-x / --ext EXT [...]` | Only process files with these extensions (e.g. `.py .txt`) |
| `--exclude PAT [...]` | Exclude paths matching these patterns |

Automatically ignores: `.git/`, `node_modules/`, `__pycache__/`, `venv/`, `.venv/`

---

## Output flags

| Flag | Description |
|---|---|
| `-o PATH` | Output path for `--clean` or `--report` |
| `--tag TAG` | Prefix for auto-named output (clean file tag and report folder name) |
| `-q / --quiet` | Only show final summary |
| `-vv / --verbose` | Also show full original line for each finding |
| `--max-findings N` | Stop showing findings after N per file (0 = unlimited) |
| `--no-color` | Disable ANSI colors |
| `--no-banner` | Suppress ASCII banner (useful in scripts) |
| `-y` | Skip confirmation in `-C -I` mode |

---

## Ignore directive

Add a comment to any line to make sb_cleaner skip it:

```python
API_KEY = "demo_key_not_real"  # sb_cleaner: ignore
```

```bash
password=test123  # sb_cleaner: ignore
```

---

## Exit codes

| Code | Meaning |
|---|---|
| `0` | No findings detected |
| `1` | One or more findings detected |

Useful for scripting:

```bash
sb_cleaner -S -f config.txt --no-banner --no-color -q
if [ $? -eq 1 ]; then
    echo "Sensitive data found — review before publishing"
fi
```

---

## The sb-tools suite

| Tool | What it does |
|---|---|
| [`sb_replacer`](https://github.com/TU_USUARIO/sb-replacer) | Search and replace strings in files and directories |
| [`sb_encoder`](https://github.com/TU_USUARIO/sb-encoder) | Encode/decode strings for CTF and pentesting |
| `sb_cleaner` | Automatically detect and sanitize sensitive data |

---

## Disclaimer

This tool is intended for **educational purposes and authorized security work** only. Use it only on files and systems you own or have explicit permission to analyze. The author is not responsible for any misuse.

---

## License

MIT — see [LICENSE](LICENSE)

---

*SeraByte — 2026*
