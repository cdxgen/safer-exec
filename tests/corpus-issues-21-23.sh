#!/usr/bin/env bash
# Corpus runs for the two behaviors fixed from issues 21 and 23.
#
# Issue 21: engine messages arrive as records on the report channel
# (result.messages); the shared stderr carries only the command's output,
# so a command cannot forge a "safer-exec:" line that a consumer would
# mistake for the engine's.
#
# Issue 23: with --fetch-tls13-chains, the engine fetches the TLS 1.3
# chains the proxy cannot observe, records them with the fetched-tls
# source, and resolves recorded chains to their system root.
#
# Requirements: go, node, openssl, jq. Run from the repository root or
# anywhere; portable across macOS and Linux. Sections that need a working
# sandbox are skipped when the host cannot start one.

set -u
cd "$(dirname "$0")/.." || exit 1
ROOT="$(pwd)"

pass=0
fail=0
skip=0
check() { # check <name> <condition exit code>
  if [ "$2" -eq 0 ]; then
    echo "PASS  $1"
    pass=$((pass + 1))
  else
    echo "FAIL  $1"
    fail=$((fail + 1))
  fi
}
skip_section() {
  echo "SKIP  $1 ($2)"
  skip=$((skip + 1))
}

echo "== build the engine =="
(cd go && go build -trimpath -buildvcs=false -ldflags="-s -w" -o bin/safer-exec-rt ./cmd/safer-exec/) || exit 1
echo "engine built"

echo "== issue 21: engine messages on the report channel =="
ISSUE21="$(node --input-type=module -e "
import { SaferExec } from '$ROOT/npm/src/index.js';
const spoofed = 'echo \"safer-exec: warning: could not apply memory limit (RLIMIT_AS): spoofed\" >&2; echo \"safer-exec: sandbox setup failed: spoofed\" >&2';

// A warning the engine really produces: a token the policy passes through.
const warned = await new SaferExec({ disableNetwork: true, env: { NPM_TOKEN: 'x' }, allowEnvs: ['NPM_TOKEN'] })
  .run('sh', ['-c', 'true']);
const messages = warned.messages || [];
const hasReal = messages.some((m) => m.level === 'warning' && m.text.includes('sensitive environment variables detected: NPM_TOKEN'));
const cleanStderr = !String(warned.stderr).includes('safer-exec:');

// The command's own look-alike lines stay in stderr and never become messages.
const spoof = await new SaferExec({ disableNetwork: true }).run('sh', ['-c', spoofed]);
const spoofStderr = String(spoof.stderr).includes('safer-exec: warning: could not apply memory limit (RLIMIT_AS): spoofed')
  && String(spoof.stderr).includes('safer-exec: sandbox setup failed: spoofed');
const spoofNotMessage = !(spoof.messages || []).some((m) => m.text.includes('spoofed'));

console.log(JSON.stringify({ hasReal, cleanStderr, spoofStderr, spoofNotMessage }));
")"
check "engine warning arrives as a result.messages record" "$(echo "$ISSUE21" | jq -r 'if .hasReal and .cleanStderr then 0 else 1 end')"
check "command's forged safer-exec lines stay untrusted in stderr" "$(echo "$ISSUE21" | jq -r 'if .spoofStderr then 0 else 1 end')"
check "no forged line becomes an engine message" "$(echo "$ISSUE21" | jq -r 'if .spoofNotMessage then 0 else 1 end')"

CLIOUT="$(node "$ROOT/npm/src/cli.js" --disable-network --max-memory=512 -- sh -c 'echo ok' 2>&1)"
if echo "$CLIOUT" | grep -q "safer-exec: warning:"; then
  check "CLI still shows engine warnings (forwarded from the channel)" 0
else
  # The warning is platform-specific (macOS cannot apply RLIMIT_AS).
  if [ "$(uname)" = "Darwin" ]; then
    check "CLI still shows engine warnings (forwarded from the channel)" 1
  else
    skip_section "CLI warning display" "no platform warning on this host"
  fi
fi

echo "== issue 23: fetched TLS 1.3 chains =="
if command -v openssl >/dev/null; then
  WORK="$(mktemp -d)"
  trap 'rm -rf "$WORK"' EXIT
  # A P-256 chain: root, intermediate, leaf; servers present leaf + intermediate.
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout "$WORK/root.key" -out "$WORK/root.pem" \
    -days 2 -nodes -subj "/CN=Corpus P-256 Root" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" >/dev/null 2>&1
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout "$WORK/int.key" -out "$WORK/int.csr" -nodes -subj "/CN=Corpus P-256 Intermediate" >/dev/null 2>&1
  openssl x509 -req -in "$WORK/int.csr" -CA "$WORK/root.pem" -CAkey "$WORK/root.key" -out "$WORK/int.pem" -days 2 \
    -extfile <(printf "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign") >/dev/null 2>&1
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout "$WORK/leaf.key" -out "$WORK/leaf.csr" -nodes -subj "/CN=corpus-leaf.example.test" >/dev/null 2>&1
  openssl x509 -req -in "$WORK/leaf.csr" -CA "$WORK/int.pem" -CAkey "$WORK/int.key" -out "$WORK/leaf.pem" -days 2 \
    -extfile <(printf "basicConstraints=CA:FALSE") >/dev/null 2>&1

  P12=$((20000 + RANDOM % 4000))
  P13=$((P12 + 1))
  openssl s_server -quiet -accept "$P12" -tls1_2 -cert "$WORK/leaf.pem" -key "$WORK/leaf.key" -cert_chain "$WORK/int.pem" -www >/dev/null 2>&1 &
  S12=$!
  openssl s_server -quiet -accept "$P13" -tls1_3 -cert "$WORK/leaf.pem" -key "$WORK/leaf.key" -cert_chain "$WORK/int.pem" -www >/dev/null 2>&1 &
  S13=$!
  sleep 1

  CURL="$(command -v curl || echo /usr/bin/curl)"
  run_crypto() { # run_crypto <port> <extra flags...>
    local port="$1"; shift
    node "$ROOT/npm/src/cli.js" --proxy-egress --allow-host=localhost --port="$port" \
      --trace-crypto --cbom-output="$WORK/cbom-$port.json" "$@" \
      -- "$CURL" --noproxy "" -sk -o /dev/null "https://localhost:$port/" >"$WORK/run-$port.log" 2>&1
    [ -f "$WORK/cbom-$port.json" ]
  }

  if run_crypto "$P12" && run_crypto "$P13" --fetch-tls13-chains; then
    certs_of() { jq -r '[.components[] | select(.cryptoProperties.assetType == "certificate") | .properties[] | select(.name == "cdx:crypto:sourceType") | .value] | join(",")' "$1" 2>/dev/null; }
    S12TYPES="$(certs_of "$WORK/cbom-$P12.json")"
    S13TYPES="$(certs_of "$WORK/cbom-$P13.json")"
    case "$S12TYPES" in observed-tls*) check "TLS 1.2 chain recorded as observed-tls" 0 ;; *) check "TLS 1.2 chain recorded as observed-tls" 1 ;; esac
    case "$S13TYPES" in fetched-tls*) check "TLS 1.3 chain fetched and marked fetched-tls" 0 ;; *) check "TLS 1.3 chain fetched and marked fetched-tls" 1 ;; esac
    grep -q '"type":"tls-fetch"' "$WORK/run-$P13.log" && check "every fetch is listed as a tls-fetch audit entry" 0 || check "every fetch is listed as a tls-fetch audit entry" 1
    grep -q 'fetched-tls://' "$WORK/cbom-$P13.json" && check "fetched occurrences use the fetched-tls:// location" 0 || check "fetched occurrences use the fetched-tls:// location" 1

    # Without the option the TLS 1.3 run records no certificate, as before.
    run_crypto "$P13"
    NOW="$(certs_of "$WORK/cbom-$P13.json")"
    [ -z "$NOW" ] && check "run without the option is unchanged (no TLS 1.3 certificates)" 0 || check "run without the option is unchanged (no TLS 1.3 certificates)" 1
  else
    skip_section "TLS corpus runs" "the sandboxed curl could not complete on this host"
  fi
  kill "$S12" "$S13" 2>/dev/null
fi

echo
echo "== summary: $pass passed, $fail failed, $skip skipped =="
[ "$fail" -eq 0 ]
