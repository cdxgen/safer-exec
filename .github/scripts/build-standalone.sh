#!/usr/bin/env bash
set -euo pipefail

# STANDALONE_RUNTIME=node packs Node.js and the sources of the CLI.
# STANDALONE_RUNTIME=bun packs the CLI compiled ahead of time by the Bun that
# STANDALONE_BUN names (see setup-bun.mjs), and also writes
# $OUTPUT_BINARY-metadata.json. Bun compiles only for the host it runs on.
STANDALONE_RUNTIME="${STANDALONE_RUNTIME:-node}"
SCRIPTS_DIR=".github/scripts"
case "$STANDALONE_RUNTIME" in
  node) ;;
  bun)
    STANDALONE_BUN="$(command -v "${STANDALONE_BUN:-bun}")" || {
      echo "STANDALONE_BUN must name Bun. Get it with $SCRIPTS_DIR/setup-bun.mjs." >&2
      exit 1
    }
    # caxa runs Bun in the staging directory.
    [[ "$STANDALONE_BUN" == /* ]] || STANDALONE_BUN="$PWD/$STANDALONE_BUN"
    BUN_VERSION="$(node -p 'JSON.parse(fs.readFileSync(process.argv[1], "utf-8")).version' "$SCRIPTS_DIR/bun.json")"
    BUN_ACTUAL="$("$STANDALONE_BUN" --version)"
    if [[ "$BUN_ACTUAL" != "$BUN_VERSION" ]]; then
      echo "STANDALONE_RUNTIME=bun needs Bun $BUN_VERSION, but $STANDALONE_BUN is $BUN_ACTUAL. Get it with $SCRIPTS_DIR/setup-bun.mjs." >&2
      exit 1
    fi
    ;;
  *)
    echo "STANDALONE_RUNTIME must be node or bun, not '$STANDALONE_RUNTIME'." >&2
    exit 1
    ;;
esac

# Determine target OS and architecture
TARGET_OS="${TARGET_OS:-$(uname -s | tr '[:upper:]' '[:lower:]')}"
TARGET_ARCH="${TARGET_ARCH:-}"
if [[ -z "$TARGET_ARCH" ]]; then
  ARCH="$(uname -m)"
  if [[ "$ARCH" == "x86_64" ]]; then
    TARGET_ARCH="amd64"
  elif [[ "$ARCH" == "arm64" || "$ARCH" == "aarch64" ]]; then
    TARGET_ARCH="arm64"
  else
    TARGET_ARCH="$ARCH"
  fi
fi

# Map darwin to macos if needed for caxa, but caxa understands darwin / linux
# Determine binary output name
OUTPUT_BINARY="${OUTPUT_BINARY:-safer-exec}"

if [[ -f go/bin/safer-exec-rt ]]; then
  echo "Go engine already compiled at go/bin/safer-exec-rt, skipping build."
else
  echo "Building Go engine for $TARGET_OS/$TARGET_ARCH..."
  # Compile Go binary statically
  (cd go && CGO_ENABLED=0 GOOS="$TARGET_OS" GOARCH="$TARGET_ARCH" go build -trimpath -ldflags="-s -w" -o bin/safer-exec-rt ./cmd/safer-exec/)
fi

# Create staging directory
STAGING_DIR="$(mktemp -d)"
echo "Staging files in $STAGING_DIR..."

mkdir -p "$STAGING_DIR/npm"
cp npm/package.json "$STAGING_DIR/npm/"
cp -R npm/src "$STAGING_DIR/npm/"

# Before 5.0.2, caxa started what another user had put into the default
# directory that a binary unpacks to (GHSA-w95w-rhvj-hvh5).
CAXA_PACKAGE="${CAXA_PACKAGE:-@cdxgen/caxa@^5.0.2}"
caxa_args=(
  --input "$STAGING_DIR"
  --output "$OUTPUT_BINARY"
)

if [[ "$STANDALONE_RUNTIME" == "bun" ]]; then
  # caxa puts the compiled program at app/main, and the CLI looks for the
  # engine beside it.
  mkdir -p "$STAGING_DIR/app/licenses/bun" "$STAGING_DIR/app/licenses/engine"
  cp go/bin/safer-exec-rt LICENSE "$STAGING_DIR/app/"
  cp "$SCRIPTS_DIR/licenses/bun-v$BUN_VERSION.txt" "$STAGING_DIR/app/licenses/bun/LICENSE.txt"
  cp "$SCRIPTS_DIR/licenses/engine.txt" "$STAGING_DIR/app/licenses/engine/LICENSE.txt"
  chmod +x "$STAGING_DIR/app/safer-exec-rt"
  # Bun looks for this file in the parent directories too, which other users
  # may be able to write to.
  echo '{}' > "$STAGING_DIR/tsconfig.json"

  caxa_args+=(
    --metadata-file "$OUTPUT_BINARY-metadata.json"
    --runtime bun
    --bun-mode aot
    --bun "$STANDALONE_BUN"
    --entry npm/src/cli.js
    --bun-build-arg=--root=.
    --bun-build-arg=--asset=npm/package.json
    # The CLI and its package.json are in the compiled program.
    --exclude npm tsconfig.json
  )
else
  mkdir -p "$STAGING_DIR/go/bin" "$STAGING_DIR/licenses/engine"
  cp go/bin/safer-exec-rt "$STAGING_DIR/go/bin/"
  cp LICENSE "$STAGING_DIR/"
  cp "$SCRIPTS_DIR/licenses/engine.txt" "$STAGING_DIR/licenses/engine/LICENSE.txt"

  # Ensure the executable permission is set
  chmod +x "$STAGING_DIR/go/bin/safer-exec-rt"

  if [[ "$TARGET_OS" == "linux" ]]; then
    # On Linux, try to use UPX compression if available
    if command -v upx >/dev/null 2>&1; then
      caxa_args+=(--upx --upx-args '--best' '--lzma')
    fi
  fi

  caxa_args+=(-- "{{caxa}}/node_modules/.bin/node" "{{caxa}}/npm/src/cli.js")
fi

echo "Running caxa to build standalone binary: $OUTPUT_BINARY"
# Run caxa using npx/pnpm
npx --package="$CAXA_PACKAGE" -y caxa "${caxa_args[@]}"

# Cleanup staging directory
rm -rf "$STAGING_DIR"

chmod +x "$OUTPUT_BINARY"
echo "Standalone binary built successfully: $OUTPUT_BINARY"
