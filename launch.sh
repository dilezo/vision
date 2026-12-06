#!/usr/bin/env sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
VISION_PY="$SCRIPT_DIR/vision.py"

has_python310() {
    command -v python3 >/dev/null 2>&1 || return 1
    python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1
}

if ! has_python310; then
    SUDO=""
    if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
        SUDO="sudo "
    fi

    PKG_MGR=""
    INSTALL_CMD=""
    if command -v apt-get >/dev/null 2>&1; then
        PKG_MGR="apt-get"
        INSTALL_CMD="${SUDO}apt-get update && ${SUDO}apt-get install -y python3"
    elif command -v dnf >/dev/null 2>&1; then
        PKG_MGR="dnf"
        INSTALL_CMD="${SUDO}dnf install -y python3"
    elif command -v pacman >/dev/null 2>&1; then
        PKG_MGR="pacman"
        INSTALL_CMD="${SUDO}pacman -S --noconfirm python"
    elif command -v apk >/dev/null 2>&1; then
        PKG_MGR="apk"
        INSTALL_CMD="${SUDO}apk add python3"
    elif command -v brew >/dev/null 2>&1; then
        PKG_MGR="brew"
        INSTALL_CMD="brew install python3"
    fi

    if [ -z "$PKG_MGR" ]; then
        printf 'Error: Python 3.10+ is required and no supported package manager (apt-get, dnf, pacman, apk, brew) was found.\n' >&2
        printf 'Please install Python 3.10+ manually and re-run this script.\n' >&2
        exit 1
    fi

    if command -v python3 >/dev/null 2>&1; then
        printf 'Python 3.10+ is required (an older python3 was detected).\n'
    fi
    printf 'Install command: %s\n' "$INSTALL_CMD"

    if [ ! -t 0 ]; then
        printf 'Non-interactive terminal: cannot prompt to install Python 3. Run the command above manually.\n' >&2
        exit 1
    fi

    printf 'Python 3 is not installed. Install Python 3 now? [y/N] '
    IFS= read -r REPLY || REPLY=""
    case "$REPLY" in
        y|Y)
            case "$PKG_MGR" in
                apt-get)
                    ${SUDO}apt-get update && ${SUDO}apt-get install -y python3
                    ;;
                dnf)
                    ${SUDO}dnf install -y python3
                    ;;
                pacman)
                    ${SUDO}pacman -S --noconfirm python
                    ;;
                apk)
                    ${SUDO}apk add python3
                    ;;
                brew)
                    brew install python3
                    ;;
            esac
            ;;
        *)
            printf 'Aborted: Python 3 is required to run Vision.\n' >&2
            exit 1
            ;;
    esac

    if ! has_python310; then
        printf 'Error: Python 3.10+ is still not available after installation.\n' >&2
        exit 1
    fi
fi

exec python3 "$VISION_PY" --launch "$@"
