#!/usr/bin/env python3
# sb_cleaner — Sensitive data scanner and sanitizer
# Part of the sb-tools suite by SeraByte
# https://github.com/SeraByte25

import argparse
import json
import os
import re
import sys
import zipfile
from datetime import datetime
from pathlib import Path

VERSION = "2.0"
AUTHOR  = "SeraByte"

# ─────────────────────────────────────────────────────────────────────────────
# ANSI COLORS — se evalúan en tiempo de uso, no al importar
# Fix: --no-color ahora funciona correctamente
# ─────────────────────────────────────────────────────────────────────────────

_USE_COLOR = sys.stdout.isatty()

def CY(): return "\033[96m"  if _USE_COLOR else ""
def GR(): return "\033[92m"  if _USE_COLOR else ""
def YE(): return "\033[93m"  if _USE_COLOR else ""
def RE(): return "\033[91m"  if _USE_COLOR else ""
def BO(): return "\033[1m"   if _USE_COLOR else ""
def DI(): return "\033[2m"   if _USE_COLOR else ""
def RS(): return "\033[0m"   if _USE_COLOR else ""
def HI(): return "\033[91m"  if _USE_COLOR else ""   # HIGH   — rojo
def ME(): return "\033[93m"  if _USE_COLOR else ""   # MEDIUM — amarillo
def LO(): return "\033[96m"  if _USE_COLOR else ""   # LOW    — cyan
def SU(): return "\033[92m"  if _USE_COLOR else ""   # SURE   — verde
def MA(): return "\033[93m"  if _USE_COLOR else ""   # MAYBE  — amarillo

def info(msg):  print(f"{CY()}[*]{RS()} {msg}")
def ok(msg):    print(f"{GR()}[+]{RS()} {msg}")
def warn(msg):  print(f"{YE()}[!]{RS()} {msg}")
def err(msg):   print(f"{RE()}[x]{RS()} {msg}")


# ─────────────────────────────────────────────────────────────────────────────
# BANNER
# ─────────────────────────────────────────────────────────────────────────────

def print_banner():
    print(f"""
{CY()}{BO()}
  ███████╗██████╗      ██████╗██╗     ███████╗ █████╗ ███╗   ██╗███████╗██████╗
  ██╔════╝██╔══██╗    ██╔════╝██║     ██╔════╝██╔══██╗████╗  ██║██╔════╝██╔══██╗
  ███████╗██████╔╝    ██║     ██║     █████╗  ███████║██╔██╗ ██║█████╗  ██████╔╝
  ╚════██║██╔══██╗    ██║     ██║     ██╔══╝  ██╔══██║██║╚██╗██║██╔══╝  ██╔══██╗
  ███████║██████╔╝    ╚██████╗███████╗███████╗██║  ██║██║ ╚████║███████╗██║  ██║
  ╚══════╝╚═════╝      ╚═════╝╚══════╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝
{RS()}{DI()}  Sensitive data scanner & sanitizer · sb-tools suite · v{VERSION} · {AUTHOR}{RS()}
""")

def print_banner_short():
    print(
        f"{CY()}{BO()}sb_cleaner{RS()} v{VERSION} — "
        f"sensitive data scanner & sanitizer · {DI()}sb-tools suite by {AUTHOR}{RS()}\n"
        f"Usage: sb_cleaner [--scan|--clean|--report] [-f FILE] [-d DIR] ...\n"
        f"       sb_cleaner --help\n"
    )


# ─────────────────────────────────────────────────────────────────────────────
# DETECTION PATTERNS
# ─────────────────────────────────────────────────────────────────────────────

RAW_PATTERNS = [

    # ── CREDENTIALS ──────────────────────────────────────────────────────────
    {
        "category": "creds", "name": "Password in config",
        "regex": r'(?i)(password|passwd|pass|pwd)\s*[:=]\s*\S+',
        "severity": "HIGH", "confidence": "HIGH",
        "placeholder": r'\1=[PASSWORD]',
    },
    {
        "category": "creds", "name": "Generic credential",
        "regex": r'(?i)(secret|credential|auth_pass|db_pass|db_password|database_password)\s*[:=]\s*\S+',
        "severity": "HIGH", "confidence": "HIGH",
        "placeholder": r'\1=[PASSWORD]',
    },

    # ── TOKENS & API KEYS ─────────────────────────────────────────────────────
    {
        "category": "tokens", "name": "Bearer token",
        "regex": r'Bearer\s+[A-Za-z0-9\-_\.]{20,}',
        "severity": "HIGH", "confidence": "HIGH",
        "placeholder": "Bearer [TOKEN]",
    },
    {
        "category": "tokens", "name": "API key variable",
        "regex": r'(?i)(api[_\-]?key|apikey|api[_\-]?secret|access[_\-]?key|access[_\-]?token)\s*[:=]\s*\S+',
        "severity": "HIGH", "confidence": "HIGH",
        "placeholder": r'\1=[API_KEY]',
    },
    {
        "category": "tokens", "name": "JWT token",
        "regex": r'eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+',
        "severity": "HIGH", "confidence": "HIGH",
        "placeholder": "[JWT_TOKEN]",
    },
    {
        "category": "tokens", "name": "Prefixed API token (sk-, ghp_, xox-, etc.)",
        # cubre: sk-prod-abc123, ghp_ABC123, xoxb-token, Bearer-style con prefijo
        "regex": r'(?i)\b(sk|ghp|ghs|gho|github_pat|xoxb|xoxp|xoxa|xapp|npm_|sl\.|ya29\.|ey)[_\-][A-Za-z0-9_\-]{10,}',
        "severity": "HIGH", "confidence": "HIGH",
        "placeholder": "[TOKEN]",
    },
    {
        "category": "tokens", "name": "Token in quotes or after = (heuristic)",
        # detecta tokens dentro de "", '', o después de = aunque tengan guiones
        "regex": r'(?i)(token|api_?key|secret|key|auth)\s*[=:]\s*["\']?[A-Za-z0-9_\-\.]{20,}["\']?',
        "severity": "MEDIUM", "confidence": "MEDIUM",
        "placeholder": r'\1=[TOKEN]',
    },
    {
        "category": "tokens", "name": "Long alphanumeric key (heuristic)",
        "regex": r'(?<![A-Za-z0-9])[A-Za-z0-9]{40,}(?![A-Za-z0-9])',
        "severity": "MEDIUM", "confidence": "MEDIUM",
        "placeholder": "[TOKEN]",
    },

    # ── CRYPTO KEYS ───────────────────────────────────────────────────────────
    {
        "category": "crypto", "name": "PEM private key header",
        "regex": r'-----BEGIN\s+(RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----',
        "severity": "HIGH", "confidence": "HIGH",
        "placeholder": "-----BEGIN PRIVATE KEY----- [REDACTED]",
    },
    {
        "category": "crypto", "name": "PEM certificate",
        "regex": r'-----BEGIN CERTIFICATE-----',
        "severity": "MEDIUM", "confidence": "HIGH",
        "placeholder": "-----BEGIN CERTIFICATE----- [REDACTED]",
    },

    # ── DATABASE ──────────────────────────────────────────────────────────────
    {
        "category": "database", "name": "Connection string",
        "regex": r'(?i)(mysql|postgresql|postgres|mongodb|redis|sqlite|mssql|oracle)://[^\s\'"]+',
        "severity": "HIGH", "confidence": "HIGH",
        "placeholder": "[DB_CONNECTION_STRING]",
    },
    {
        "category": "database", "name": "DB credentials",
        "regex": r'(?i)(db_host|db_user|db_name|db_port|database_url|db_uri)\s*[:=]\s*\S+',
        "severity": "MEDIUM", "confidence": "HIGH",
        "placeholder": r'\1=[DB_VALUE]',
    },

    # ── NETWORK / INFRASTRUCTURE ──────────────────────────────────────────────
    {
        "category": "network", "name": "Private IP (192.168.x.x)",
        "regex": r'\b192\.168\.\d{1,3}\.\d{1,3}\b',
        "severity": "MEDIUM", "confidence": "HIGH",
        "placeholder": "[IP]",
    },
    {
        "category": "network", "name": "Private IP (10.x.x.x)",
        "regex": r'\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b',
        "severity": "MEDIUM", "confidence": "HIGH",
        "placeholder": "[IP]",
    },
    {
        "category": "network", "name": "Private IP (172.16-31.x.x)",
        "regex": r'\b172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b',
        "severity": "MEDIUM", "confidence": "HIGH",
        "placeholder": "[IP]",
    },
    {
        "category": "network", "name": "Internal URL",
        "regex": r'https?://(192\.168|10\.\d+|172\.(1[6-9]|2\d|3[01]))\.\d+\.\d+[^\s]*',
        "severity": "MEDIUM", "confidence": "HIGH",
        "placeholder": "[INTERNAL_URL]",
    },
    {
        "category": "network", "name": "MAC address",
        "regex": r'\b([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}\b',
        "severity": "LOW", "confidence": "HIGH",
        "placeholder": "[MAC]",
    },

    # ── PATHS & FILESYSTEM ────────────────────────────────────────────────────
    {
        "category": "paths", "name": "Home directory path",
        "regex": r'/home/[A-Za-z0-9_\-\.]+(/[^\s\'"]*)?',
        "severity": "MEDIUM", "confidence": "HIGH",
        "placeholder": "/home/[USER]/[PATH]",
    },
    {
        "category": "paths", "name": "Root path",
        "regex": r'/root(/[^\s\'"]*)?',
        "severity": "MEDIUM", "confidence": "HIGH",
        "placeholder": "/root/[PATH]",
    },
    {
        "category": "paths", "name": "Windows user path",
        "regex": r'C:\\Users\\[A-Za-z0-9_\-\.]+\\[^\s\'"]*',
        "severity": "MEDIUM", "confidence": "HIGH",
        "placeholder": r'C:\\Users\\[USER]\\[PATH]',
    },

    # ── ENV VARIABLES ─────────────────────────────────────────────────────────
    {
        "category": "envvars", "name": "Secret/token env var",
        "regex": r'(?i)(secret[_\-]?key|private[_\-]?key|signing[_\-]?key|encryption[_\-]?key)\s*[:=]\s*\S+',
        "severity": "HIGH", "confidence": "HIGH",
        "placeholder": r'\1=[ENVVAR]',
    },
    {
        "category": "envvars", "name": "Known secret env var",
        "regex": r'(?i)(FLASK_SECRET|DJANGO_SECRET|JWT_SECRET|OAUTH_SECRET|SESSION_SECRET|STRIPE_KEY|TWILIO_TOKEN|SENDGRID_KEY|GITHUB_TOKEN|GITLAB_TOKEN|APP_KEY)\s*[:=]\s*\S+',
        "severity": "HIGH", "confidence": "HIGH",
        "placeholder": r'\1=[ENVVAR]',
    },
    {
        "category": "envvars", "name": "AWS credentials",
        "regex": r'(?i)(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN)\s*[:=]\s*\S+',
        "severity": "HIGH", "confidence": "HIGH",
        "placeholder": r'\1=[AWS_CREDENTIAL]',
    },

    # ── SHELL COMMANDS ────────────────────────────────────────────────────────
    {
        "category": "commands", "name": "SSH command with host",
        "regex": r'\bssh\s+\S+@\S+',
        "severity": "MEDIUM", "confidence": "HIGH",
        "placeholder": "ssh [USER]@[HOST]",
    },
    {
        "category": "commands", "name": "su / sudo -u command",
        "regex": r'\b(su|sudo\s+-u)\s+[A-Za-z0-9_\-]+',
        "severity": "LOW", "confidence": "MEDIUM",
        "placeholder": r'\1 [USER]',
    },
    {
        "category": "commands", "name": "SCP command with host",
        "regex": r'\bscp\s+[^\n]*\S+@\S+[^\n]*',
        "severity": "MEDIUM", "confidence": "HIGH",
        "placeholder": "scp [USER]@[HOST]:[PATH]",
    },

    # ── PERSONAL INFORMATION ──────────────────────────────────────────────────
    {
        "category": "personal", "name": "Email address",
        "regex": r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b',
        "severity": "MEDIUM", "confidence": "HIGH",
        "placeholder": "[EMAIL]",
    },
    {
        # Tarjeta antes que teléfono para evitar que 16 dígitos se detecten como phone
        # Formatos: 1234567890123456 / 1234 5678 9012 3456 / 1234-5678-9012-3456
        "category": "personal", "name": "Credit/debit card number",
        "regex": r'(?<!\d)\d{4}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4,6}(?!\d)',
        "severity": "HIGH", "confidence": "MEDIUM",
        "placeholder": "[CARD_NUMBER]",
    },
    {
        # Teléfono requiere + al inicio para reducir falsos positivos con tarjetas
        "category": "personal", "name": "Phone number (international)",
        "regex": r'(?<!\d)\+\d{1,3}[\s\-]?\(?\d{1,4}\)?[\s\-]?\d{2,4}[\s\-]?\d{2,4}[\s\-]?\d{0,4}(?!\d)',
        "severity": "LOW", "confidence": "MEDIUM",
        "placeholder": "[PHONE]",
    },

    # ── HASHES (con contexto sospechoso) ─────────────────────────────────────
    {
        "category": "hashes", "name": "MD5 hash in sensitive context",
        "regex": r'(?i)(hash|md5|password|passwd|token)\s*[:=\s]\s*[a-fA-F0-9]{32}\b',
        "severity": "MEDIUM", "confidence": "MEDIUM",
        "placeholder": r'\1=[HASH]',
    },
    {
        "category": "hashes", "name": "SHA1 hash in sensitive context",
        "regex": r'(?i)(hash|sha1|token)\s*[:=\s]\s*[a-fA-F0-9]{40}\b',
        "severity": "MEDIUM", "confidence": "MEDIUM",
        "placeholder": r'\1=[HASH]',
    },
    {
        "category": "hashes", "name": "SHA256 hash in sensitive context",
        "regex": r'(?i)(hash|sha256|token)\s*[:=\s]\s*[a-fA-F0-9]{64}\b',
        "severity": "MEDIUM", "confidence": "MEDIUM",
        "placeholder": r'\1=[HASH]',
    },

    # ── HASHES SOLOS (sin contexto) ──────────────────────────────────────────
    {
        "category": "hashes", "name": "Standalone MD5 hash",
        # 32 hex chars solos, no precedidos/seguidos de más hex
        "regex": r'(?<![a-fA-F0-9])\b[a-fA-F0-9]{32}\b(?![a-fA-F0-9])',
        "severity": "LOW", "confidence": "MEDIUM",
        "placeholder": "[MD5_HASH]",
    },
    {
        "category": "hashes", "name": "Standalone SHA1 hash",
        "regex": r'(?<![a-fA-F0-9])\b[a-fA-F0-9]{40}\b(?![a-fA-F0-9])',
        "severity": "LOW", "confidence": "MEDIUM",
        "placeholder": "[SHA1_HASH]",
    },
    {
        "category": "hashes", "name": "Standalone SHA256 hash",
        "regex": r'(?<![a-fA-F0-9])\b[a-fA-F0-9]{64}\b(?![a-fA-F0-9])',
        "severity": "LOW", "confidence": "MEDIUM",
        "placeholder": "[SHA256_HASH]",
    },

    # ── DEBUG / TESTING ───────────────────────────────────────────────────────
    {
        "category": "debug", "name": "TODO/FIXME with sensitive keyword",
        "regex": r'(?i)(#|//)\s*(TODO|FIXME|HACK|XXX)\s*:?\s*.*(password|secret|key|token|credential|api)[^\n]*',
        "severity": "LOW", "confidence": "MEDIUM",
        "placeholder": r'\1 \2 [SENSITIVE_COMMENT]',
    },
    {
        "category": "debug", "name": "print/log with sensitive var",
        "regex": r'(?i)(print|console\.log|var_dump|echo)\s*\(?\s*.*(password|secret|key|token)[^\n]*',
        "severity": "MEDIUM", "confidence": "MEDIUM",
        "placeholder": r'\1([SENSITIVE_DEBUG])',
    },

    # ── COMMENTS WITH SENSITIVE CONTENT ───────────────────────────────────────
    {
        "category": "comments", "name": "Comment with credentials",
        "regex": r'(?i)(//|#|/\*)\s*.*(password|passwd|secret|api.?key|token|credential)\s*[:=]\s*\S+',
        "severity": "HIGH", "confidence": "MEDIUM",
        "placeholder": r'\1 [SENSITIVE_COMMENT]',
    },
    {
        "category": "comments", "name": "Comment with IP",
        "regex": r'(?i)(//|#|/\*)\s*.*(192\.168|10\.\d+\.\d+)\.\d+[^\n]*',
        "severity": "MEDIUM", "confidence": "MEDIUM",
        "placeholder": r'\1 [COMMENT_WITH_IP]',
    },

    # ── CONFIG FILE SECRETS ───────────────────────────────────────────────────
    {
        "category": "config", "name": "YAML/JSON secret field",
        "regex": r'(?i)(secret|password|token|api_key|private_key)\s*:\s*["\']?[^\s\'"}{,\n]+["\']?',
        "severity": "HIGH", "confidence": "MEDIUM",
        "placeholder": r'\1: [REDACTED]',
    },

    # ── CTF FLAGS ─────────────────────────────────────────────────────────────
    {
        "category": "ctf", "name": "Standard CTF flag",
        "regex": r'(?i)(flag|ctf|htb|thm|picoctf)\{[^}]*\}',
        "severity": "HIGH", "confidence": "HIGH",
        "placeholder": "[FLAG]",
    },
    {
        "category": "ctf", "name": "Leet CTF flag variant",
        "regex": r'(?i)(fl[4@]g|f14g|fla9)\{[^}]*\}',
        "severity": "HIGH", "confidence": "HIGH",
        "placeholder": "[FLAG]",
    },
    {
        "category": "ctf", "name": "CTF target file",
        "regex": r'\b(root\.txt|user\.txt|proof\.txt|local\.txt)\b',
        "severity": "HIGH", "confidence": "HIGH",
        "placeholder": "[CTF_FILE]",
    },
    {
        "category": "ctf", "name": "Flag assignment",
        "regex": r'(?i)\b(flag|secret|key)\s*[:=]\s*["\']?[A-Za-z0-9_\-\{\}]{10,}["\']?',
        "severity": "MEDIUM", "confidence": "MEDIUM",
        "placeholder": r'\1=[FLAG]',
    },
]

# Compilar regexes al inicio
PATTERNS = []
for _p in RAW_PATTERNS:
    try:
        _compiled = re.compile(_p["regex"])
        PATTERNS.append({**_p, "compiled": _compiled})
    except re.error:
        pass

CATEGORIES = sorted(set(p["category"] for p in PATTERNS))
SEVERITIES = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}


# ─────────────────────────────────────────────────────────────────────────────
# IGNORE DIRECTIVE
# ─────────────────────────────────────────────────────────────────────────────

IGNORE_DIRECTIVE = re.compile(r'sb_cleaner\s*:\s*ignore', re.IGNORECASE)


# ─────────────────────────────────────────────────────────────────────────────
# CLI ARGUMENTS
# ─────────────────────────────────────────────────────────────────────────────

def parse_arguments():
    p = argparse.ArgumentParser(
        prog="sb_cleaner",
        description="Sensitive data scanner and sanitizer — sb-tools suite",
        formatter_class=argparse.RawTextHelpFormatter,
        add_help=True,
    )

    modes = p.add_argument_group("MODES (what to do — default: --scan)")
    modes.add_argument("--scan",     "-S", action="store_true",
                       help="Detect and report sensitive data (default mode)")
    modes.add_argument("--clean",    "-C", action="store_true",
                       help="Redact file(s). Creates a copy by default\n"
                            "  Add -I to overwrite the original instead")
    modes.add_argument("--in-place", "-I", action="store_true",
                       help="Modifier for --clean: overwrite the original file\n"
                            "  Asks confirmation unless -y is used\n"
                            "  Example: sb_cleaner -C -I -f file.txt")
    modes.add_argument("--report",   "-r", action="store_true",
                       help="Export findings to .txt and .json files")
    modes.add_argument("--zip",      "-z", action="store_true",
                       help="Compress the report folder (requires --report)")

    inp = p.add_argument_group("INPUT")
    inp.add_argument("-f",  dest="files", metavar="FILE", nargs="+",
                     help="One or more files")
    inp.add_argument("-d",  dest="dirs",  metavar="DIR",  nargs="+",
                     help="One or more directories")
    inp.add_argument("-R",  dest="recursive", action="store_true",
                     help="Recursive directory scan")
    inp.add_argument("--ext", "-x", dest="ext", metavar="EXT", nargs="+",
                     help="Filter by extension (e.g. .py .txt)")
    inp.add_argument("--exclude", dest="exclude", metavar="PATTERN", nargs="+",
                     help="Exclude paths matching these patterns (e.g. tests/ *.example)")

    flt = p.add_argument_group("FILTERS")
    flt.add_argument("--only", dest="only", metavar="CAT", nargs="+",
                     help=f"Only scan these categories.\nAvailable: {', '.join(CATEGORIES)}")
    flt.add_argument("--severity", "--sev", dest="severity", metavar="LEVEL", nargs="+",
                     help=(
                         "Show ONLY these severity levels (exact, combinable).\n"
                         "  By name : high / medium (or med) / low\n"
                         "  By number: 3=high  2=medium  1=low\n"
                         "  Examples: --sev high\n"
                         "            --sev 3\n"
                         "            --sev high low   (or --sev 3 1)"
                     ))

    out = p.add_argument_group("OUTPUT")
    out.add_argument("-o", dest="output", metavar="PATH", help=(
        "Output destination (only for --clean / --report / --in-place):\n"
        "  --clean / -I: name.txt  → exact filename for the redacted copy\n"
        "                dir/      → save redacted file inside that directory\n"
        "  --report:     dir/      → save report folder there\n"
        "  Note: -o has no effect with --scan alone. Use --report to save findings."
    ))
    out.add_argument("--tag",      dest="tag",      metavar="TAG",
                     help="Name prefix for auto output (--clean tag, --report folder and file names)")
    out.add_argument("-q", "--quiet",   action="store_true",
                     help="Only show final summary, suppress individual findings")
    out.add_argument("-vv", "--verbose", action="store_true",
                     help="Also show full original line for each finding\n"
                          "(by default only the matched fragment is shown)")
    out.add_argument("--max-findings", dest="max_findings", metavar="N",
                     type=int, default=0,
                     help="Stop showing findings after N per file (0 = unlimited)")
    out.add_argument("--no-color",  dest="no_color",  action="store_true",
                     help="Disable ANSI colors (also auto-disabled on pipe/redirect)")
    out.add_argument("--no-banner", dest="no_banner", action="store_true",
                     help="Suppress the ASCII banner (useful in scripts)")
    out.add_argument("-y", action="store_true",
                     help="Skip confirmation prompt in --in-place mode")
    out.add_argument("-v", "--version", action="version", version=f"sb_cleaner {VERSION}")

    p.epilog = (
        "EXAMPLES\n"
        "  Scan a file (default mode):\n"
        "    sb_cleaner -f config.php\n"
        "\n"
        "  Scan recursively, HIGH severity only:\n"
        "    sb_cleaner -S -d ./project/ -R --sev high\n"
        "\n"
        "  Only look for credentials and tokens:\n"
        "    sb_cleaner -S --only creds tokens -f .env\n"
        "\n"
        "  Create a redacted copy (original untouched):\n"
        "    sb_cleaner -C -f config.php\n"
        "\n"
        "  Redact copy with custom name:\n"
        "    sb_cleaner -C -f config.php -o config-redacted.php\n"
        "\n"
        "  Overwrite original (asks confirmation):\n"
        "    sb_cleaner -C -I -f config.php\n"
        "\n"
        "  Overwrite without prompt:\n"
        "    sb_cleaner -C -I -f config.php -y\n"
        "\n"
        "  Generate report + zip:\n"
        "    sb_cleaner -S -r -z -d ./writeup/ -R --tag htb_darkvault\n"
        "\n"
        "  Scan, limit output, quiet summary:\n"
        "    sb_cleaner -S -f big_log.txt --max-findings 10 -q\n"
        "\n"
        "  Use in scripts (no banner, no color):\n"
        "    sb_cleaner -S -f config.txt --no-banner --no-color -q"
        "\n"
        "  Ignore a line:\n"
        "    API_KEY = 'demo'  # sb_cleaner: ignore\n"
        "\n"
        "EXIT CODES\n"
        "  0 — no findings\n"
        "  1 — one or more findings detected\n"
        "\n"
        "PART OF sb-tools by SeraByte — sb_replacer | sb_encoder | sb_cleaner"
    )

    return p.parse_args()


# ─────────────────────────────────────────────────────────────────────────────
# FILE HELPERS
# ─────────────────────────────────────────────────────────────────────────────

IGNORED_DIRS = {".git", "node_modules", "__pycache__", ".svn", ".hg", "venv", ".venv"}
BINARY_CHECK = 8192


def is_binary(path):
    try:
        with open(path, "rb") as f:
            return b"\x00" in f.read(BINARY_CHECK)
    except OSError:
        return True


def is_excluded(path, patterns):
    if not patterns:
        return False
    p = str(path)
    for pat in patterns:
        if pat.rstrip("/") in p or p.endswith(pat):
            return True
        if pat.startswith("*") and p.endswith(pat[1:]):
            return True
    return False


def gather_files(args):
    targets = []

    for f in (args.files or []):
        fp = Path(f)
        if not fp.exists():
            err(f"File not found: {f}")
            continue
        if not is_excluded(fp, args.exclude):
            targets.append(fp)

    for d in (args.dirs or []):
        dp = Path(d)
        if not dp.is_dir():
            err(f"Directory not found: {d}")
            continue
        if args.recursive:
            for root, dirnames, filenames in os.walk(dp):
                dirnames[:] = [
                    dn for dn in dirnames
                    if dn not in IGNORED_DIRS and not is_excluded(Path(root) / dn, args.exclude)
                ]
                for fn in filenames:
                    fp = Path(root) / fn
                    if not is_excluded(fp, args.exclude):
                        targets.append(fp)
        else:
            for fp in sorted(dp.iterdir()):
                if fp.is_file() and not is_excluded(fp, args.exclude):
                    targets.append(fp)

    if args.ext:
        exts = {e if e.startswith(".") else f".{e}" for e in args.ext}
        explicit = set(Path(f) for f in (args.files or []))
        targets = [fp for fp in targets if fp in explicit or fp.suffix.lower() in exts]

    return [fp for fp in targets if not is_binary(fp)]


# ─────────────────────────────────────────────────────────────────────────────
# ACTIVE PATTERNS
# ─────────────────────────────────────────────────────────────────────────────

def active_patterns(args):
    pats = PATTERNS

    if args.only:
        wanted = {c.lower() for c in args.only}
        invalid = wanted - set(CATEGORIES)
        if invalid:
            for cat in sorted(invalid):
                warn(f"Unknown category: '{cat}'. Available: {', '.join(CATEGORIES)}")
        pats = [p for p in pats if p["category"] in wanted]

    if args.severity:
        # Normaliza: "med"->MEDIUM, "1"->LOW, "2"->MEDIUM, "3"->HIGH
        _num_map  = {"1": "LOW", "2": "MEDIUM", "3": "HIGH"}
        _valid    = {"HIGH", "MEDIUM", "LOW"}
        wanted_sevs = set()
        for s in args.severity:
            sl = s.lower()
            if sl in _num_map:
                wanted_sevs.add(_num_map[sl])
            elif sl == "med":
                wanted_sevs.add("MEDIUM")
            elif sl.upper() in _valid:
                wanted_sevs.add(sl.upper())
            else:
                warn(f"Invalid severity value: '{s}'. Use high/medium/med/low or 1/2/3.")
        pats = [p for p in pats if p["severity"] in wanted_sevs]

    return pats


# ─────────────────────────────────────────────────────────────────────────────
# SCAN
# ─────────────────────────────────────────────────────────────────────────────

def scan_file(filepath, patterns):
    findings = []
    # dedup: evita mostrar el mismo match en la misma línea dos veces
    seen = set()
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            for line_no, line in enumerate(f, start=1):
                if IGNORE_DIRECTIVE.search(line):
                    continue
                raw = line.rstrip("\n")
                for pat in patterns:
                    for m in pat["compiled"].finditer(raw):
                        key = (line_no, m.group(0))
                        if key in seen:
                            continue
                        seen.add(key)
                        findings.append({
                            "file":       str(filepath),
                            "line_no":    line_no,
                            "category":   pat["category"],
                            "name":       pat["name"],
                            "severity":   pat["severity"],
                            "confidence": pat["confidence"],
                            "original":   raw.strip(),
                            "match":      m.group(0),
                        })
    except OSError as e:
        err(f"Cannot read {filepath}: {e}")
    return findings


# ─────────────────────────────────────────────────────────────────────────────
# CLEAN
# ─────────────────────────────────────────────────────────────────────────────

def clean_file(filepath, patterns, output_path):
    """
    Lee filepath, aplica redacción y escribe en output_path.
    Si output_path == filepath → modo in-place (modifica el original).
    """
    changes = []
    cleaned_lines = []
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            for line_no, line in enumerate(f, start=1):
                raw = line.rstrip("\n")
                if IGNORE_DIRECTIVE.search(raw):
                    cleaned_lines.append(line)
                    continue
                new_line = raw
                for pat in patterns:
                    new_line = pat["compiled"].sub(pat["placeholder"], new_line)
                cleaned_lines.append(new_line + "\n")
                if new_line != raw:
                    changes.append((line_no, raw.strip(), new_line.strip()))
    except OSError as e:
        err(f"Cannot read {filepath}: {e}")
        return []

    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.writelines(cleaned_lines)
    except OSError as e:
        err(f"Cannot write {output_path}: {e}")

    return changes


# ─────────────────────────────────────────────────────────────────────────────
# OUTPUT HELPERS
# ─────────────────────────────────────────────────────────────────────────────

SEV_FN  = {"HIGH": HI, "MEDIUM": ME, "LOW": LO}
SEV_ICON = {"HIGH": "[!]", "MEDIUM": "[*]", "LOW": "[*]"}


def print_finding(finding, verbose=False):
    """
    Por defecto muestra el match (el fragmento detectado).
    Con -vv también muestra la línea completa original.
    """
    sev  = finding["severity"]
    conf = finding["confidence"]
    sc   = SEV_FN.get(sev, RS)
    icon = SEV_ICON.get(sev, "[*]")
    conf_mark = f"{MA()}~{RS()}" if conf == "MEDIUM" else f"{SU()}✓{RS()}"

    print(
        f"  {sc()}{icon}{RS()} "
        f"{DI()}[{finding['line_no']}]{RS()} "
        f"{sc()}{sev:<6}{RS()} "
        f"{conf_mark}  "
        f"{DI()}{finding['category']}/{finding['name']}{RS()}"
    )
    # match siempre visible (fix principal)
    print(f"       {YE()}{finding['match']}{RS()}")

    # -vv: línea original completa
    if verbose:
        print(f"       {DI()}line: {finding['original'][:120]}{RS()}")


def print_diff_line(line_no, original, redacted):
    """
    Muestra el antes/después de una línea modificada.
    Uso: sb_cleaner --clean --diff -f file.txt
    """
    print(f"  {DI()}[{line_no}]{RS()}")
    print(f"  {RE()}  - {original[:120]}{RS()}")
    print(f"  {GR()}  + {redacted[:120]}{RS()}")


def print_stats(all_findings, files_scanned):
    from collections import Counter
    cat_counts = Counter(f["category"] for f in all_findings)
    sev_counts = Counter(f["severity"] for f in all_findings)

    print(f"\n{BO()}  {'─'*52}{RS()}")
    print(f"  {BO()}SUMMARY{RS()}")
    print(f"  {'─'*52}")
    print(f"  Files scanned : {CY()}{files_scanned}{RS()}")
    print(f"  Total findings: {YE()}{len(all_findings)}{RS()}  "
          f"({HI()}HIGH:{sev_counts.get('HIGH',0)}{RS()}  "
          f"{ME()}MED:{sev_counts.get('MEDIUM',0)}{RS()}  "
          f"{LO()}LOW:{sev_counts.get('LOW',0)}{RS()})")

    if cat_counts:
        print()
        col_w = max(len(k) for k in cat_counts) + 2
        print(f"  {DI()}{'Category':<{col_w}} {'Findings':>8}   Bar{RS()}")
        print(f"  {'─'*col_w} {'─'*8}   {'─'*20}")
        for cat in sorted(cat_counts):
            n = cat_counts[cat]
            bar = "█" * min(n, 20)
            dom_sev = max(
                (f["severity"] for f in all_findings if f["category"] == cat),
                key=lambda s: SEVERITIES.get(s, 0)
            )
            sc = SEV_FN.get(dom_sev, RS)
            print(f"  {cat:<{col_w}} {n:>8}   {sc()}{bar}{RS()}")

    print(f"  {'─'*52}\n")


# ─────────────────────────────────────────────────────────────────────────────
# REPORT
# ─────────────────────────────────────────────────────────────────────────────

def resolve_report_dir(args):
    date_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    tag = args.tag if args.tag else "report"

    if args.output:
        op = Path(args.output)
        if str(args.output).endswith(("/", "\\")) or op.is_dir():
            return op
        if not op.suffix:
            return op
        return op.parent

    return Path(f"{tag}_{date_str}")


def write_report(report_dir, all_findings, files_scanned, tag=None):
    """
    Genera findings.txt y findings.json.
    Si --tag está activo, los archivos se llaman <tag>.txt y <tag>.json.
    """
    report_dir.mkdir(parents=True, exist_ok=True)
    base = tag if tag else "findings"
    txt_path  = report_dir / f"{base}.txt"
    json_path = report_dir / f"{base}.json"

    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("sb_cleaner — Findings Report\n")
        f.write(f"Generated : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Files     : {files_scanned}\n")
        f.write(f"Total     : {len(all_findings)}\n")
        f.write("=" * 60 + "\n\n")

        current_file = None
        for finding in sorted(all_findings, key=lambda x: (x["file"], x["line_no"])):
            if finding["file"] != current_file:
                current_file = finding["file"]
                f.write(f"\n── {current_file}\n")
            conf_mark = "~" if finding["confidence"] == "MEDIUM" else "✓"
            f.write(
                f"  [{finding['line_no']:>4}] {finding['severity']:<6} {conf_mark}"
                f"  {finding['category']}/{finding['name']}\n"
                f"          match : {finding['match']}\n"
                f"          line  : {finding['original'][:120]}\n"
            )

        f.write("\n" + "=" * 60 + "\n")
        from collections import Counter
        for cat, n in sorted(Counter(fn["category"] for fn in all_findings).items()):
            f.write(f"  {cat:<20} {n}\n")

    payload = {
        "generated":     datetime.now().isoformat(),
        "files_scanned": files_scanned,
        "total":         len(all_findings),
        "findings":      all_findings,
    }
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    return txt_path, json_path


def zip_report(report_dir):
    zip_path = Path(str(report_dir) + ".zip")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for fp in report_dir.rglob("*"):
            zf.write(fp, fp.relative_to(report_dir.parent))
    return zip_path


# ─────────────────────────────────────────────────────────────────────────────
# CLEAN OUTPUT PATH
# ─────────────────────────────────────────────────────────────────────────────

def resolve_clean_output(source_file, args):
    """
    Determina dónde escribir el archivo limpio.
    Sin -o: crea <nombre>-<tag><ext> en el mismo directorio.
    Con -o: respeta la ruta indicada.
    """
    tag = args.tag if args.tag else "clean"

    if args.output:
        op = Path(args.output)
        # termina en / o es directorio existente → guardar dentro
        if str(args.output).endswith(("/", "\\")) or op.is_dir():
            op.mkdir(parents=True, exist_ok=True)
            return op / f"{source_file.stem}-{tag}{source_file.suffix}"
        # tiene extensión → nombre exacto (solo válido con un archivo)
        if op.suffix:
            op.parent.mkdir(parents=True, exist_ok=True)
            return op
        # sin extensión + varios archivos → tratar como directorio
        if args.files and len(args.files) > 1:
            op.mkdir(parents=True, exist_ok=True)
            return op / f"{source_file.stem}-{tag}{source_file.suffix}"
        # sin extensión + un archivo → añadir extensión original
        op.parent.mkdir(parents=True, exist_ok=True)
        return Path(str(op) + source_file.suffix)

    # auto: mismo directorio, nombre con tag
    return source_file.parent / f"{source_file.stem}-{tag}{source_file.suffix}"


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────

def main():
    if len(sys.argv) == 1:
        print_banner_short()
        sys.exit(0)

    args = parse_arguments()

    # Fix --no-color: desactivar ANTES de imprimir cualquier cosa
    global _USE_COLOR
    if args.no_color or not sys.stdout.isatty():
        _USE_COLOR = False

    if not args.no_banner:
        print_banner()
    else:
        # línea mínima de identificación incluso sin banner
        print(f"{CY()}[sb_cleaner v{VERSION}]{RS()}")
        print()

    # ── Validaciones ──────────────────────────────────────────────────────────
    if args.zip and not args.report:
        warn("--zip requires --report. Enabling --report automatically.")
        args.report = True

    # -I sin -C no tiene sentido
    if args.in_place and not args.clean:
        err("-I / --in-place requires -C / --clean.")
        err("  Use: sb_cleaner -C -I -f file.txt")
        sys.exit(1)

    if not args.scan and not args.clean and not args.report:
        args.scan = True

    if not args.files and not args.dirs:
        err("No input specified. Use -f FILE or -d DIR.")
        sys.exit(1)

    # ── Recopilar archivos ────────────────────────────────────────────────────
    files = gather_files(args)
    if not files:
        warn("No files to process after filters.")
        sys.exit(0)

    info(f"Files to process : {CY()}{len(files)}{RS()}")

    pats = active_patterns(args)
    if not pats:
        warn("No patterns match the given --only / --severity filters.")
        sys.exit(0)

    cats_active = sorted(set(p["category"] for p in pats))
    info(f"Categories       : {DI()}{', '.join(cats_active)}{RS()}")

    if args.severity:
        _num_map2 = {"1": "LOW", "2": "MEDIUM", "3": "HIGH"}
        sev_display = []
        for s in args.severity:
            sl = s.lower()
            label = _num_map2.get(sl) or ("MEDIUM" if sl == "med" else sl.upper())
            num   = {"LOW": "1", "MEDIUM": "2", "HIGH": "3"}.get(label, "?")
            sev_display.append(f"{label}({num})")
        info(f"Severity filter  : {DI()}{', '.join(sev_display)}{RS()}")

    if args.max_findings:
        info(f"Max findings/file: {DI()}{args.max_findings}{RS()}")

    # ── Confirmación -C -I ───────────────────────────────────────────────────
    # -C solo  → sin confirmación, crea copia segura
    # -C -I    → pide confirmación, va a sobreescribir el original
    if args.clean and args.in_place and not args.y:
        print()
        warn(f"--in-place will OVERWRITE the original file(s) — this cannot be undone.")
        warn(f"Files affected: {len(files)}")
        try:
            ans = input(f"  {YE()}Overwrite originals? [y/N]{RS()} ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            sys.exit(0)
        if ans not in ("y", "yes"):
            info("Aborted.")
            sys.exit(0)

    print()

    # ─────────────────────────────────────────────────────────────────────────
    # PROCESAR ARCHIVOS
    # ─────────────────────────────────────────────────────────────────────────
    all_findings  = []
    files_cleaned = 0

    for filepath in files:
        if not args.quiet:
            print(f"{BO()}  ── {filepath}{RS()}")

        # ── SCAN siempre (findings se usan para display, report y stats) ────────
        # Se ejecuta UNA sola vez aunque se combinen --scan --clean --report
        findings = scan_file(filepath, pats)
        all_findings.extend(findings)

        # mostrar findings solo si --scan está activo o no hay modo de redacción
        show_findings = args.scan or (not args.clean and not args.in_place)
        if show_findings and not args.quiet:
            if findings:
                limit = args.max_findings if args.max_findings else len(findings)
                for finding in findings[:limit]:
                    print_finding(finding, verbose=args.verbose)
                    print()
                if args.max_findings and len(findings) > args.max_findings:
                    remaining = len(findings) - args.max_findings
                    print(f"  {DI()}  ... {remaining} more finding(s) not shown (--max-findings {args.max_findings}){RS()}")
                    print()
            else:
                print(f"  {GR()}[+]{RS()} {DI()}No findings.{RS()}")
            print()

        # ── CLEAN ─────────────────────────────────────────────────────────────
        # -C solo    → crea copia (archivo-clean.ext o según -o/--tag)
        # -C -I      → sobreescribe el original directamente
        if args.clean:
            if args.in_place:
                out_path = filepath          # sobreescribe el original
            else:
                out_path = resolve_clean_output(filepath, args)

            changes = clean_file(filepath, pats, out_path)
            files_cleaned += 1

            if not args.quiet:
                if changes:
                    if args.in_place:
                        ok(f"Overwritten → {out_path}  ({len(changes)} change(s))")
                    else:
                        ok(f"Cleaned → {out_path}  ({len(changes)} change(s))")
                else:
                    info(f"No changes → {out_path}")
                print()

    # ─────────────────────────────────────────────────────────────────────────
    # STATS SIEMPRE AL FINAL
    # ─────────────────────────────────────────────────────────────────────────
    print_stats(all_findings, len(files))

    if args.clean and not args.quiet:
        mode_label = "overwritten" if args.in_place else "cleaned"
        ok(f"Files {mode_label}: {files_cleaned}")

    # aviso final si hay HIGH
    high_count = sum(1 for f in all_findings if f["severity"] == "HIGH")
    if high_count:
        print(f"  {HI()}[!] {high_count} HIGH severity finding(s) detected — review before publishing{RS()}")
        print()

    # ─────────────────────────────────────────────────────────────────────────
    # REPORT
    # ─────────────────────────────────────────────────────────────────────────
    if args.report:
        report_dir = resolve_report_dir(args)
        txt_path, json_path = write_report(
            report_dir, all_findings, len(files), tag=args.tag
        )
        ok(f"Report saved  → {report_dir}/")
        info(f"  {txt_path.name:<20} {txt_path}")
        info(f"  {json_path.name:<20} {json_path}")

        if args.zip:
            zip_path = zip_report(report_dir)
            ok(f"Compressed    → {zip_path}")

    sys.exit(1 if all_findings else 0)


if __name__ == "__main__":
    main()
