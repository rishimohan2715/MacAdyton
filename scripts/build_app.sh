#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$(pwd)"

APP="dist/MacAdyton.app"
CONTENTS="$APP/Contents"
MACOS="$CONTENTS/MacOS"
RESOURCES="$CONTENTS/Resources"

echo "=== MacAdyton Build ==="

# 1. Build frontend
echo "[1/5] Building frontend..."
cd frontend
npm run build --silent 2>&1 | tail -3
cd "$ROOT"

# 2. Copy frontend into backend/static
echo "[2/5] Copying frontend → backend/static..."
rm -rf backend/static
cp -r frontend/dist backend/static

# 3. Generate icon if needed
if [ ! -f icon.icns ]; then
    echo "[3/5] Generating icon..."
    python3 scripts/gen_icon.py
else
    echo "[3/5] Icon exists."
fi

# 4. Build .app bundle
echo "[4/5] Assembling .app bundle..."
rm -rf "$APP"
mkdir -p "$MACOS" "$RESOURCES"

# Info.plist
cat > "$CONTENTS/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>MacAdyton</string>
  <key>CFBundleDisplayName</key>
  <string>MacAdyton</string>
  <key>CFBundleIdentifier</key>
  <string>com.macadyton.app</string>
  <key>CFBundleVersion</key>
  <string>0.1.0</string>
  <key>CFBundleShortVersionString</key>
  <string>0.1.0</string>
  <key>CFBundleExecutable</key>
  <string>MacAdyton</string>
  <key>CFBundleIconFile</key>
  <string>icon</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
PLIST

# Icon
cp icon.icns "$RESOURCES/icon.icns"

# Backend (the whole directory minus .venv, __pycache__, scans.db)
rsync -a --exclude='.venv' --exclude='__pycache__' --exclude='scans.db' \
    --exclude='.jwt_secret' --exclude='eval/last_run.json' \
    backend/ "$RESOURCES/backend/"

# Launcher script
cat > "$MACOS/MacAdyton" <<'LAUNCHER'
#!/bin/bash
# MacAdyton launcher — finds or creates a venv, starts the server, opens the browser.

set -euo pipefail

RESOURCES="$(cd "$(dirname "$0")/../Resources" && pwd)"
BACKEND="$RESOURCES/backend"
SUPPORT_DIR="$HOME/Library/Application Support/MacAdyton"
VENV="$SUPPORT_DIR/venv"
LOG="$SUPPORT_DIR/server.log"
PORT="${MACADYTON_PORT:-8001}"

mkdir -p "$SUPPORT_DIR"

# Ensure a working venv exists
if [ ! -f "$VENV/bin/python" ]; then
    python3 -m venv "$VENV"
fi

# Install/upgrade deps
"$VENV/bin/pip" install -q \
    fastapi uvicorn pydantic ollama aiofiles 2>>"$LOG" || true

cleanup() {
    [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null
    wait "$SERVER_PID" 2>/dev/null
}
trap cleanup EXIT INT TERM

# Start uvicorn
cd "$BACKEND"
"$VENV/bin/python" -m uvicorn main:app \
    --host 127.0.0.1 --port "$PORT" >>"$LOG" 2>&1 &
SERVER_PID=$!

# Wait for the server
for i in $(seq 1 60); do
    if curl -s -o /dev/null "http://127.0.0.1:$PORT/" 2>/dev/null; then
        open "http://127.0.0.1:$PORT"
        break
    fi
    sleep 0.5
done

# Keep running until the server exits or the user quits
wait "$SERVER_PID"
LAUNCHER

chmod +x "$MACOS/MacAdyton"

echo "  Built: $APP"

# 5. Create DMG
echo "[5/5] Creating DMG..."
DMG="dist/MacAdyton-0.1.0.dmg"
rm -f "$DMG"
hdiutil create -volname "MacAdyton" \
    -srcfolder "$APP" \
    -ov -format UDZO \
    "$DMG" 2>&1 | tail -3

echo ""
echo "=== Done ==="
echo "  .app → $APP"
echo "  .dmg → $DMG"
echo ""
echo "To run:  open $APP"
