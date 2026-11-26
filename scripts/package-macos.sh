#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
BUILD_DERIVED="$ROOT_DIR/apple/.derivedData"

mkdir -p "$DIST_DIR"

echo "==> [1/4] Building Go core engine (onedot-engine)..."
(
  cd "$ROOT_DIR/core-go"
  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$DIST_DIR/onedot-engine" ./cmd/onedot-engine
)

echo "==> [2/4] Building macOS OneDot.app..."
(
  cd "$ROOT_DIR/apple"
  if command -v xcodegen >/dev/null 2>&1; then
    xcodegen generate --quiet
  fi
  xcodebuild \
    -project OneDot.xcodeproj \
    -scheme OneDotMac \
    -configuration Release \
    -derivedDataPath "$BUILD_DERIVED" \
    CODE_SIGNING_ALLOWED=NO \
    build | tail -n 10
)

BUILT_APP="$BUILD_DERIVED/Build/Products/Release/OneDot.app"
if [ ! -d "$BUILT_APP" ]; then
  BUILT_APP="$BUILD_DERIVED/Build/Products/Release/OneDotMac.app"
fi
OUT_APP="$DIST_DIR/OneDot.app"
rm -rf "$OUT_APP"
cp -R "$BUILT_APP" "$OUT_APP"

echo "==> [3/4] Embedding onedot-engine into OneDot.app/Contents/Helpers..."
mkdir -p "$OUT_APP/Contents/Helpers"
cp "$DIST_DIR/onedot-engine" "$OUT_APP/Contents/Helpers/onedot-engine"
chmod +x "$OUT_APP/Contents/Helpers/onedot-engine"

SIGN_IDENTITY="${SIGN_IDENTITY:--}"
echo "==> [4/4] Codesigning OneDot.app (identity: $SIGN_IDENTITY)..."
codesign --force --sign "$SIGN_IDENTITY" "$OUT_APP/Contents/Helpers/onedot-engine"
if [ -d "$OUT_APP/Contents/Frameworks" ]; then
  find "$OUT_APP/Contents/Frameworks" -name "*.framework" -exec codesign --force --sign "$SIGN_IDENTITY" {} \;
fi
codesign --force --deep --sign "$SIGN_IDENTITY" "$OUT_APP"
codesign --verify --deep --strict "$OUT_APP"

ditto -c -k --sequesterRsrc --keepParent "$OUT_APP" "$DIST_DIR/OneDot-macOS-arm64.zip"
echo "==> Packaged: $OUT_APP and $DIST_DIR/OneDot-macOS-arm64.zip"

if [[ "${1:-}" == "--install" ]]; then
  echo "==> Installing to /Applications/OneDot.app..."
  rm -rf "/Applications/OneDot.app"
  cp -R "$OUT_APP" "/Applications/OneDot.app"
  xattr -cr "/Applications/OneDot.app" || true
  echo "==> Installed /Applications/OneDot.app"
fi
