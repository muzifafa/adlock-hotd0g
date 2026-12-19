# Build notes

Verified 2026-12-19. Re-verify before changing the runner label;
GitHub rolls runner images roughly weekly.

## Runner label verification (official sources)

- Runner image list (actions/runner-images README):
  https://github.com/actions/runner-images
  Available Images table lists, for Apple platforms:
  - `Xcode 27` (arm64) — labels `xcode-27`, `xcode-27-xlarge`
  - `macOS 26` (x64) — `macos-latest-large`, `macos-26-intel`, `macos-26-large`
  - `macOS 26 Arm64` — `macos-latest`, `macos-26`, `macos-26-xlarge`
  - `macOS 15` / `macOS 15 Arm64` — `macos-15-intel` etc. / `macos-15`, `macos-15-xlarge`
  There is **no `macos-27` label** in the official list. The macOS 27
  based image is selected by the Xcode-major label `xcode-27`.
- GitHub-hosted runners reference (GitHub Docs):
  https://docs.github.com/en/actions/reference/runners/github-hosted-runners
  Standard arm64 macOS labels: `macos-latest`, `macos-15`,
  `macos-26`, `xcode-27` (3-core M1, 7 GB RAM).
- GA announcement (GitHub Changelog, 2026-10-15):
  https://blog.github.com/changelog/2026-10-15-xcode-27-runner-image-generally-available/
  "runs on macOS 27 and includes the Xcode 27 toolchain and Apple
  SDKs"; labels `xcode-27` / `xcode-27-xlarge`; arm64 only.
- Included software for the xcode-27 image:
  https://github.com/actions/runner-images/blob/main/images/macos/xcode-27-arm64-Readme.md
  Image 20261216.0451.1, macOS 27.0.1. Xcode installed:
  27.3 (RC), 27.2, **27.1 (default, /Applications/Xcode_27.1.app,
  also /Applications/Xcode.app)**, 27.0. iOS SDKs: iphoneos27.0 /
  27.1 / 27.2 / 27.3 matching each Xcode.

## Why `xcode-27`, and the SDK stamp >= 27.1 requirement

Downstream (WQ) requires the built app's SDK stamp >= 27.1.

- `xcode-27` default Xcode 27.1 → iOS 27.1 SDK → stamp 27.1. Meets
  the requirement. The build script additionally pins
  `/Applications/Xcode_27.1.app` when present, because the same image
  also carries Xcode 27.0 (stamp 27.0, would fail) and an RC 27.3
  (avoid RC for release builds). If GitHub later moves the default
  to 27.2+, the pin still yields a compliant 27.1 stamp; revisit the
  pin when 27.1 is dropped from the image.
- `macos-26` / `macos-latest` carry only Xcode 26.x → iOS 26 SDK →
  stamp 26.x < 27.1. Risk: downstream rejection or undefined
  behaviour. Do not use as a fallback for release builds.
- Alternatives if `xcode-27` is unavailable/queued: wait/re-run;
  `xcode-27-xlarge` (larger runner, Team/Enterprise billing);
  a local/self-hosted Mac with Xcode 27.1+ running
  `scripts/build-unsigned-ipa.sh`. Building on `macos-26` and
  hand-editing the stamp is not an acceptable alternative.

The script enforces this: it prints `xcodebuild -version` and the
iPhoneOS SDK version, fails if SDK < 27.1 (unless
`ALLOW_OLDER_SDK=1` for local-only checks), and prints the built
app's `DTSDKName` during validation.

## Project file choices

- `PBXFileSystemSynchronizedRootGroup` for `Sources/` (Xcode 16+;
  `objectVersion = 77`, `compatibilityVersion = "Xcode 16.0"`).
  Every `Sources/*.swift`, `HotdogBridge.h/.m` added by other work
  streams is picked up automatically with no pbxproj edit and no
  filename enumeration to drift. `Info.plist`,
  `AdLock.entitlements`, and `AdLock-Bridging-Header.h` are listed
  as membership exceptions so they are not compiled/copied as
  resources; they are wired via `INFOPLIST_FILE`,
  `CODE_SIGN_ENTITLEMENTS`, and `SWIFT_OBJC_BRIDGING_HEADER`.
  Minimum Xcode to open/build: 16.0; CI uses 27.1.
- Single app target `AdLock`, no shared scheme shipped; CI builds
  with `xcodebuild -target AdLock` so no scheme file is required.
- Unsigned by construction: `CODE_SIGNING_ALLOWED=NO`,
  `CODE_SIGNING_REQUIRED=NO`, empty `CODE_SIGN_IDENTITY` /
  `DEVELOPMENT_TEAM`, manual signing style. Entitlements therefore
  are not embedded at build time; the script copies
  `AdLock.entitlements` into the `.app` for the signer to apply and
  for CI validation (App Group `group.com.muzifafa.adlock`,
  `com.apple.developer.siri = true`).
- Deployment target iOS 17.0, `VALID_ARCHS = arm64`,
  `SWIFT_VERSION = 5.0` (conservative; raise only with source
  changes). `GENERATE_INFOPLIST_FILE = NO` with a hand-written
  `Sources/Info.plist` (zh-Hans, document-picker file sharing keys,
  Siri usage description).
- The workflow assumes this `app/` directory is the repository
  root. If the repo root is the parent directory instead, move
  `.github/` to the real root and adjust paths in the workflow and
  script invocation accordingly — GitHub only discovers workflows
  at the repository root.

## Validation performed by CI

1. Toolchain printout (macOS, Xcode apps present, `xcodebuild`,
   SDK version/path) before building, and again inside the script.
2. `unzip -t` on the IPA; Payload layout contains
   `Payload/AdLock.app/{Info.plist, AdLock, AdLock.entitlements}`.
3. `CFBundleIdentifier == com.muzifafa.adlock`.
4. Entitlements App Group and Siri values as above; `DTSDKName`
   printed for the record.
5. Artifact `AdLock-unsigned-ipa` on success;
   `AdLock-build-logs` (build.log + DerivedData logs) on failure.
