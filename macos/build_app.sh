#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_NAME="IPPurityBar"
BUILD_DIR="$SCRIPT_DIR/.build/release"
DIST_DIR="$SCRIPT_DIR/dist"
APP_BUNDLE="$DIST_DIR/$APP_NAME.app"
APP_VERSION="$(PYTHONPATH="$SCRIPT_DIR/../src" python3 -c 'import ip_purity_check; print(ip_purity_check.__version__)')"

echo "1/4 编译 $APP_NAME (release)..."
cd "$SCRIPT_DIR"
swift build -c release

echo "2/4 组装 $APP_BUNDLE (内置零依赖 Python 检测模块)..."
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"
cp "$BUILD_DIR/$APP_NAME" "$APP_BUNDLE/Contents/MacOS/$APP_NAME"
chmod +x "$APP_BUNDLE/Contents/MacOS/$APP_NAME"
cp -R "$SCRIPT_DIR/../src/ip_purity_check" "$APP_BUNDLE/Contents/Resources/"
find "$APP_BUNDLE/Contents/Resources" -name '__pycache__' -type d -exec rm -rf {} +
if [ -f "$SCRIPT_DIR/Resources/AppIcon.icns" ]; then
  cp "$SCRIPT_DIR/Resources/AppIcon.icns" "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
fi

cat > "$APP_BUNDLE/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>IPPurityBar</string>
  <key>CFBundleDisplayName</key>
  <string>IP Purity Bar</string>
  <key>CFBundleIdentifier</key>
  <string>local.ip-purity-check.bar</string>
  <key>CFBundleVersion</key>
  <string>${APP_VERSION}</string>
  <key>CFBundleShortVersionString</key>
  <string>${APP_VERSION}</string>
  <key>CFBundleExecutable</key>
  <string>IPPurityBar</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
PLIST

if command -v codesign >/dev/null 2>&1; then
  codesign --force --sign - --identifier "local.ip-purity-check.bar" "$APP_BUNDLE"
fi

echo "3/4 组装 $APP_BUNDLE 完成"

DMG_STAGE="$DIST_DIR/.dmg-stage"
DMG_PATH="$DIST_DIR/$APP_NAME-$APP_VERSION.dmg"

echo "4/4 打包 $DMG_PATH..."
rm -rf "$DMG_STAGE" "$DMG_PATH"
mkdir -p "$DMG_STAGE"
cp -R "$APP_BUNDLE" "$DMG_STAGE/"
ln -s /Applications "$DMG_STAGE/Applications"
if [ -f "$SCRIPT_DIR/Resources/AppIcon.icns" ]; then
  cp "$SCRIPT_DIR/Resources/AppIcon.icns" "$DMG_STAGE/.VolumeIcon.icns"
  if command -v SetFile >/dev/null 2>&1; then
    SetFile -c icnC "$DMG_STAGE/.VolumeIcon.icns" || true
    SetFile -a C "$DMG_STAGE" || true
  fi
fi

hdiutil create \
  -volname "IP Purity Bar" \
  -srcfolder "$DMG_STAGE" \
  -ov \
  -format UDZO \
  "$DMG_PATH"

rm -rf "$DMG_STAGE"

echo "完成："
echo "  App: $APP_BUNDLE"
echo "  DMG: $DMG_PATH"
echo "启动方式：open \"$APP_BUNDLE\""
