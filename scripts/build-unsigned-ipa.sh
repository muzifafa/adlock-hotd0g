#!/usr/bin/env bash
# Build AdLock (Release, iphoneos, unsigned) and package Payload/AdLock.app
# as build/AdLock-unsigned.ipa. Used both locally and by GitHub Actions
# (.github/workflows/build-unsigned-ipa.yml) so there is one build logic.
#
# Environment overrides:
#   XCODE_APP=/Applications/Xcode_27.2.app   pin a specific Xcode
#   ALLOW_OLDER_SDK=1                        allow iOS SDK < 27.1 (local only;
#                                            such a build may not satisfy the
#                                            WQ SDK-stamp >= 27.1 requirement)
set -euo pipefail

APP_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$APP_ROOT"

BUILD_DIR="$APP_ROOT/build"
DERIVED_DATA="$BUILD_DIR/DerivedData"
PAYLOAD_DIR="$BUILD_DIR/Payload"
IPA_PATH="$BUILD_DIR/AdLock-unsigned.ipa"
EXPECTED_BUNDLE_ID="com.muzifafa.adlock"
EXPECTED_APP_GROUP="group.com.muzifafa.adlock"
MIN_SDK_MAJOR=27
MIN_SDK_MINOR=1

# --- Select Xcode -----------------------------------------------------------
# On the GitHub `xcode-27` runner image the default Xcode is 27.1
# (iOS 27.1 SDK), which meets the >= 27.1 SDK-stamp requirement; 27.0 is
# also installed there and would NOT meet it, so pin explicitly instead of
# trusting whatever the image default happens to be.
if [[ -n "${XCODE_APP:-}" ]]; then
  export DEVELOPER_DIR="$XCODE_APP/Contents/Developer"
elif [[ -d /Applications/Xcode_27.1.app ]]; then
  export DEVELOPER_DIR="/Applications/Xcode_27.1.app/Contents/Developer"
fi

echo "== Toolchain =="
sw_vers || true
echo "DEVELOPER_DIR=${DEVELOPER_DIR:-<xcode-select default>}"
xcodebuild -version
SDK_VERSION="$(xcrun --sdk iphoneos --show-sdk-version)"
echo "iPhoneOS SDK version: $SDK_VERSION"
xcrun --sdk iphoneos --show-sdk-path

SDK_MAJOR="${SDK_VERSION%%.*}"
SDK_REST="${SDK_VERSION#*.}"
SDK_MINOR="${SDK_REST%%.*}"
if (( SDK_MAJOR < MIN_SDK_MAJOR || (SDK_MAJOR == MIN_SDK_MAJOR && SDK_MINOR < MIN_SDK_MINOR) )); then
  if [[ "${ALLOW_OLDER_SDK:-}" == "1" ]]; then
    echo "::warning::iOS SDK $SDK_VERSION < $MIN_SDK_MAJOR.$MIN_SDK_MINOR; continuing because ALLOW_OLDER_SDK=1. This build's SDK stamp may be rejected downstream."
  else
    echo "::error::iOS SDK $SDK_VERSION < $MIN_SDK_MAJOR.$MIN_SDK_MINOR. Use the GitHub xcode-27 runner (Xcode 27.1+) or set ALLOW_OLDER_SDK=1 for a local-only build."
    exit 1
  fi
fi

# --- App icon ---------------------------------------------------------------
# The icon PNG cannot travel through the UTF-8 snapshot push, so it is stored
# base64-encoded in assets/AppIcon.png.b64 and decoded here before building.
if [[ -f assets/AppIcon.png.b64 ]]; then
  mkdir -p Sources/Assets.xcassets/AppIcon.appiconset
  python3 -c "import base64;open('Sources/Assets.xcassets/AppIcon.appiconset/AppIcon.png','wb').write(base64.b64decode(open('assets/AppIcon.png.b64').read()))"
  echo "Decoded app icon from assets/AppIcon.png.b64"
fi

# --- Build (unsigned) -------------------------------------------------------
rm -rf "$DERIVED_DATA" "$PAYLOAD_DIR" "$IPA_PATH"
mkdir -p "$BUILD_DIR"

# -scheme (shared scheme in AdLock.xcodeproj/xcshareddata/xcschemes):
# -derivedDataPath is only valid together with -scheme/-testProductsPath/
# -xctestrun; using -target here fails with exit 64.
xcodebuild \
  -project AdLock.xcodeproj \
  -scheme AdLock \
  -configuration Release \
  -sdk iphoneos \
  -destination 'generic/platform=iOS' \
  -derivedDataPath "$DERIVED_DATA" \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  DEVELOPMENT_TEAM="" \
  build

APP_PATH="$DERIVED_DATA/Build/Products/Release-iphoneos/AdLock.app"
if [[ ! -d "$APP_PATH" ]]; then
  echo "::error::Built app not found at $APP_PATH"
  find "$DERIVED_DATA/Build/Products" -maxdepth 3 -print || true
  exit 1
fi

# --- Package ----------------------------------------------------------------
mkdir -p "$PAYLOAD_DIR"
cp -R "$APP_PATH" "$PAYLOAD_DIR/AdLock.app"

# Unsigned builds embed no entitlements. Ship the entitlements plist inside
# the .app so the signing tool (and a human) can see/apply exactly the
# App Group + Siri entitlements this build expects. It is inert until a
# signer applies it.
cp Sources/AdLock.entitlements "$PAYLOAD_DIR/AdLock.app/AdLock.entitlements"

# ditto preserves bundle structure/permissions; --keepParent keeps Payload/.
ditto -c -k --sequesterRsrc --keepParent "$PAYLOAD_DIR" "$IPA_PATH"

# --- Validate ---------------------------------------------------------------
echo "== Validate $IPA_PATH =="
unzip -t "$IPA_PATH" >/dev/null
echo "zip integrity: OK"

LISTING="$(unzip -Z1 "$IPA_PATH")"
grep -qx "Payload/AdLock.app/Info.plist" <<<"$LISTING"
grep -qx "Payload/AdLock.app/AdLock" <<<"$LISTING"
grep -qx "Payload/AdLock.app/AdLock.entitlements" <<<"$LISTING"
echo "Payload layout: OK"

VERIFY_DIR="$(mktemp -d)"
trap 'rm -rf "$VERIFY_DIR"' EXIT
unzip -q "$IPA_PATH" -d "$VERIFY_DIR"
BUILT_INFO="$VERIFY_DIR/Payload/AdLock.app/Info.plist"
BUILT_ENTITLEMENTS="$VERIFY_DIR/Payload/AdLock.app/AdLock.entitlements"

BUNDLE_ID="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$BUILT_INFO")"
echo "CFBundleIdentifier: $BUNDLE_ID"
if [[ "$BUNDLE_ID" != "$EXPECTED_BUNDLE_ID" ]]; then
  echo "::error::Bundle ID $BUNDLE_ID != $EXPECTED_BUNDLE_ID"
  exit 1
fi

DT_SDK_NAME="$(/usr/libexec/PlistBuddy -c 'Print :DTSDKName' "$BUILT_INFO" 2>/dev/null || echo '<missing>')"
echo "DTSDKName: $DT_SDK_NAME"

APP_GROUP="$(/usr/libexec/PlistBuddy -c 'Print :com.apple.security.application-groups:0' "$BUILT_ENTITLEMENTS")"
SIRI="$(/usr/libexec/PlistBuddy -c 'Print :com.apple.developer.siri' "$BUILT_ENTITLEMENTS")"
echo "Entitlements App Group: $APP_GROUP"
echo "Entitlements Siri: $SIRI"
if [[ "$APP_GROUP" != "$EXPECTED_APP_GROUP" || "$SIRI" != "true" ]]; then
  echo "::error::Entitlements mismatch (expected $EXPECTED_APP_GROUP + siri=true)"
  exit 1
fi

ls -lh "$IPA_PATH"
echo "Done: $IPA_PATH"
