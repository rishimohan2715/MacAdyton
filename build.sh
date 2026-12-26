#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")"

echo "=== MacAdyton Build ==="

# 1. Build frontend
echo "[1/5] Building frontend..."
cd frontend
npm run build
cd ..

# 2. Copy frontend dist into backend/static
echo "[2/5] Copying frontend to backend/static..."
rm -rf backend/static
cp -r frontend/dist backend/static

# 3. Generate icon if missing
if [ ! -f icon.icns ]; then
    echo "[3/5] Generating app icon..."
    python3 scripts/gen_icon.py
else
    echo "[3/5] Icon exists, skipping."
fi

# 4. Install py2app and build
echo "[4/5] Building .app with py2app..."
pip3 install py2app 2>/dev/null || true
python3 setup.py py2app --dist-dir dist 2>&1 | tail -5

# 5. Create DMG
echo "[5/5] Creating DMG..."
APP_NAME="MacAdyton"
DMG_NAME="${APP_NAME}-0.1.0.dmg"
rm -f "dist/${DMG_NAME}"

hdiutil create -volname "$APP_NAME" \
    -srcfolder "dist/${APP_NAME}.app" \
    -ov -format UDZO \
    "dist/${DMG_NAME}"

echo ""
echo "=== Done ==="
echo "  .app: dist/${APP_NAME}.app"
echo "  .dmg: dist/${DMG_NAME}"
echo ""
echo "To run: open dist/${APP_NAME}.app"
