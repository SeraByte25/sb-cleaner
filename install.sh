#!/usr/bin/env bash
# install.sh — Installer and uninstaller for sb_cleaner
# Part of the sb-tools suite by SeraByte
# https://github.com/TU_USUARIO
#
# Usage:
#   sudo ./install.sh             Install
#   sudo ./install.sh --uninstall Uninstall

set -e

TOOL_NAME="sb_cleaner"
TOOL_SRC="sb_cleaner.py"
INSTALL_BIN="/usr/local/bin/${TOOL_NAME}"
MAN_SRC="sb_cleaner.1"
MAN_DEST="/usr/share/man/man1/${TOOL_NAME}.1.gz"

# ── Colors ────────────────────────────────────────────────────────────────────
if [ -t 1 ]; then
    CYAN="\033[96m"; GREEN="\033[92m"; YELLOW="\033[93m"
    RED="\033[91m";  BOLD="\033[1m";   RESET="\033[0m"
else
    CYAN=""; GREEN=""; YELLOW=""; RED=""; BOLD=""; RESET=""
fi

info()  { echo -e "${CYAN}[*]${RESET} $*"; }
ok()    { echo -e "${GREEN}[+]${RESET} $*"; }
warn()  { echo -e "${YELLOW}[!]${RESET} $*"; }
err()   { echo -e "${RED}[x]${RESET} $*"; }

# ── Banner ────────────────────────────────────────────────────────────────────
echo -e "${CYAN}${BOLD}"
echo "  sb_cleaner v2.0 — installer"
echo "  sb-tools suite by SeraByte"
echo -e "${RESET}"

# ── Root check ────────────────────────────────────────────────────────────────
if [ "$EUID" -ne 0 ]; then
    err "This script must be run as root."
    err "  Use: sudo ./install.sh"
    exit 1
fi

# ─────────────────────────────────────────────────────────────────────────────
# UNINSTALL
# ─────────────────────────────────────────────────────────────────────────────
if [ "$1" = "--uninstall" ]; then
    info "Uninstalling ${TOOL_NAME}..."

    if [ -f "${INSTALL_BIN}" ]; then
        rm -f "${INSTALL_BIN}"
        ok "Removed ${INSTALL_BIN}"
    else
        warn "Binary not found at ${INSTALL_BIN} — skipping"
    fi

    if [ -f "${MAN_DEST}" ]; then
        rm -f "${MAN_DEST}"
        ok "Removed man page"
        command -v mandb &>/dev/null && mandb -q
    else
        warn "Man page not found — skipping"
    fi

    ok "Uninstall complete."
    exit 0
fi

# ─────────────────────────────────────────────────────────────────────────────
# INSTALL
# ─────────────────────────────────────────────────────────────────────────────

# ── Python 3 ──────────────────────────────────────────────────────────────────
if ! command -v python3 &>/dev/null; then
    err "python3 is required but not found."
    err "  Install it with: sudo apt install python3"
    exit 1
fi
info "Found: $(python3 --version)"

# ── Source file ───────────────────────────────────────────────────────────────
if [ ! -f "${TOOL_SRC}" ]; then
    err "Source file '${TOOL_SRC}' not found in current directory."
    err "Run this script from the sb-cleaner project folder."
    exit 1
fi

# ── Already installed? ────────────────────────────────────────────────────────
if [ -f "${INSTALL_BIN}" ]; then
    warn "${TOOL_NAME} is already installed at ${INSTALL_BIN}"
    echo -ne "  ${YELLOW}Overwrite? [y/N]${RESET} "
    read -r ans
    if [[ ! "${ans,,}" =~ ^(y|yes)$ ]]; then
        info "Installation cancelled."
        exit 0
    fi
fi

# ── Install binary ────────────────────────────────────────────────────────────
info "Installing to ${INSTALL_BIN}..."
cp "${TOOL_SRC}" "${INSTALL_BIN}"
chmod +x "${INSTALL_BIN}"
sed -i '1s|.*|#!/usr/bin/env python3|' "${INSTALL_BIN}"
ok "Binary installed: ${INSTALL_BIN}"

# ── Install man page ──────────────────────────────────────────────────────────
if [ -f "${MAN_SRC}" ]; then
    info "Installing man page..."
    gzip -k -f "${MAN_SRC}" -c > "${MAN_DEST}"
    chmod 644 "${MAN_DEST}"
    command -v mandb &>/dev/null && mandb -q
    ok "Man page installed: ${MAN_DEST}"
    info "Access with: man ${TOOL_NAME}"
else
    warn "Man page '${MAN_SRC}' not found — skipping"
fi

# ── Verify ────────────────────────────────────────────────────────────────────
if command -v "${TOOL_NAME}" &>/dev/null; then
    ok "${TOOL_NAME} is available in PATH."
else
    warn "${TOOL_NAME} not found in PATH after install."
    warn "Make sure /usr/local/bin is in your PATH:"
    warn "  export PATH=\$PATH:/usr/local/bin"
fi

# ── Done ──────────────────────────────────────────────────────────────────────
echo ""
ok "Installation complete!"
echo ""
info "Quick start:"
echo "    ${TOOL_NAME} -f yourfile.txt"
echo "    ${TOOL_NAME} -S -d ./project/ -R --sev high"
echo "    ${TOOL_NAME} -C -f writeup.md"
echo "    ${TOOL_NAME} -S -r -z -d ./writeup/ -R --tag myreport"
echo "    man ${TOOL_NAME}"
echo ""
