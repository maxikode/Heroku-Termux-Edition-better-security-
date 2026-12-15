#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
REPO_URL="\${HEROKU_REPO_URL:-https://github.com/maxikode/Heroku-Termux-Edition-better-security-.git}"
BRANCH="\${HEROKU_BRANCH:-termux}"
APP_DIR="\${HEROKU_DIR:-$HOME/Heroku-Termux-Edition}"
PYTHON="\${PYTHON:-python}"

if [ -z "\${PREFIX:-}" ] || [ ! -d "$PREFIX" ]; then
  echo "This installer must be run inside Termux." >&2
  exit 1
fi

echo "[1/5] Updating Termux packages..."
pkg update -y
pkg upgrade -y
pkg install -y git python clang make rust libjpeg-turbo libwebp

if [ -d "$APP_DIR/.git" ]; then
  echo "[2/5] Updating existing checkout..."
  git -C "$APP_DIR" fetch origin "$BRANCH"
  git -C "$APP_DIR" checkout "$BRANCH"
  git -C "$APP_DIR" pull --ff-only origin "$BRANCH"
else
  echo "[2/5] Cloning branch $BRANCH..."
  git clone --depth 1 --branch "$BRANCH" "$REPO_URL" "$APP_DIR"
fi

cd "$APP_DIR"
echo "[3/5] Creating virtual environment..."
"$PYTHON" -m venv .venv

echo "[4/5] Installing Python requirements..."
.venv/bin/python -m pip install --upgrade pip setuptools wheel
.venv/bin/python -m pip install --disable-pip-version-check -r requirements.txt

echo "[5/5] Running import checks..."
.venv/bin/python - <<'PY'
import sys
print("Python:", sys.version.split()[0])
import herokutl
print("herokutl:", getattr(herokutl, "__version__", "unknown"))
from security.plugin_audit import audit_source
assert audit_source("x = 1").status == "NO_STATIC_FLAGS"
print("Plugin auditor: OK")
PY

cat <<EOF

Installation files are ready.
To start Heroku:
  cd "$APP_DIR"
  .venv/bin/python -m heroku

Termux compatibility is experimental. If dependency installation or imports fail,
save the complete error output; do not share Telegram API credentials or session files.
EOF
