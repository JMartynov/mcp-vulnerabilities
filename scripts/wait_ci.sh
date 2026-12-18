#!/usr/bin/env bash
set -uo pipefail

PYPI_PKG=""
PYPI_VERSION=""
RUN_ID=""
SHA=""
TIMEOUT="${WAIT_CI_TIMEOUT:-1200}"
INTERVAL="${WAIT_CI_INTERVAL:-15}"
PYPI_BASE_URL="${PYPI_BASE_URL:-https://pypi.org/pypi}"

usage() {
  cat <<'EOF'
Usage: wait_ci.sh [options]

Options:
  --pypi <pkg> <version>   Also wait until the package version is visible on PyPI.
  --run-id <ID>            Watch a specific GitHub Actions run ID.
  --timeout <seconds>      Overall timeout (default: ${WAIT_CI_TIMEOUT:-1200}).
  --interval <seconds>     Poll interval (default: ${WAIT_CI_INTERVAL:-15}).
  --sha <sha>              Commit SHA to resolve the CI run for (default: HEAD).
  -h, --help               Show this help.

Environment:
  WAIT_CI_TIMEOUT, WAIT_CI_INTERVAL, PYPI_BASE_URL
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pypi)
      if (( $# < 3 )); then
        echo "error: --pypi requires <pkg> <version>" >&2
        exit 1
      fi
      PYPI_PKG="$2"
      PYPI_VERSION="$3"
      shift 3
      ;;
    --run-id)
      if (( $# < 2 )); then
        echo "error: --run-id requires a value" >&2
        exit 1
      fi
      RUN_ID="$2"
      shift 2
      ;;
    --timeout)
      if (( $# < 2 )); then
        echo "error: --timeout requires a value" >&2
        exit 1
      fi
      TIMEOUT="$2"
      shift 2
      ;;
    --interval)
      if (( $# < 2 )); then
        echo "error: --interval requires a value" >&2
        exit 1
      fi
      INTERVAL="$2"
      shift 2
      ;;
    --sha)
      if (( $# < 2 )); then
        echo "error: --sha requires a value" >&2
        exit 1
      fi
      SHA="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if ! [[ "$TIMEOUT" =~ ^[0-9]+$ ]]; then
  echo "error: --timeout must be a non-negative integer" >&2
  exit 1
fi
if ! [[ "$INTERVAL" =~ ^[0-9]+$ ]] || (( INTERVAL <= 0 )); then
  echo "error: --interval must be a positive integer" >&2
  exit 1
fi

GH_TOKEN="${GH_TOKEN:-$(gh auth token --user JMartynov 2>/dev/null || true)}"
if [[ -n "$GH_TOKEN" ]]; then
  export GH_TOKEN
fi

START_TS=$(date +%s)
DEADLINE=$((START_TS + TIMEOUT))

remaining_seconds() {
  local now left
  now=$(date +%s)
  left=$((DEADLINE - now))
  if (( left < 0 )); then
    left=0
  fi
  printf '%s\n' "$left"
}

# 1. Resolve the CI run ID when it was not supplied explicitly.
if [[ -z "$RUN_ID" ]]; then
  HEAD_SHA="$SHA"
  if [[ -z "$HEAD_SHA" ]]; then
    HEAD_SHA=$(git rev-parse HEAD 2>/dev/null || true)
  fi

  while true; do
    left=$(remaining_seconds)
    if (( left <= 0 )); then
      echo "error: timed out waiting for a CI run for commit '${HEAD_SHA}'" >&2
      exit 2
    fi

    RUN_ID=$(gh run list --commit "$HEAD_SHA" --limit 1 --json databaseId --jq '.[0].databaseId // empty' 2>/dev/null || true)
    if [[ -n "$RUN_ID" ]]; then
      break
    fi

    if (( left < INTERVAL )); then
      sleep "$left"
    else
      sleep "$INTERVAL"
    fi
  done
fi

# 2. Watch the CI run.
left=$(remaining_seconds)
if (( left <= 0 )); then
  echo "error: timed out before watching CI run ${RUN_ID}" >&2
  exit 2
fi

WATCH_RC=0
if [[ -x /usr/bin/timeout ]]; then
  /usr/bin/timeout "$left" gh run watch "$RUN_ID" --exit-status --interval "$INTERVAL"
  WATCH_RC=$?
else
  finished_file=$(mktemp "${TMPDIR:-/tmp}/wait_ci_finished.XXXXXX")
  timed_out_file=$(mktemp "${TMPDIR:-/tmp}/wait_ci_timedout.XXXXXX")
  rm -f "$finished_file" "$timed_out_file"

  gh run watch "$RUN_ID" --exit-status --interval "$INTERVAL" &
  watch_pid=$!

  watchdog_end=$(( $(date +%s) + left ))
  (
    while (( $(date +%s) < watchdog_end )); do
      if [[ -f "$finished_file" ]]; then
        exit 0
      fi
      sleep 0.2 2>/dev/null || sleep 1
    done
    if [[ ! -f "$finished_file" ]]; then
      : > "$timed_out_file"
      kill "$watch_pid" 2>/dev/null
    fi
  ) &
  watchdog_pid=$!

  wait "$watch_pid"
  WATCH_RC=$?

  : > "$finished_file"
  kill "$watchdog_pid" 2>/dev/null || true
  wait "$watchdog_pid" 2>/dev/null || true

  if [[ -f "$timed_out_file" ]]; then
    WATCH_RC=124
  fi

  rm -f "$finished_file" "$timed_out_file"
fi

if (( WATCH_RC == 124 )); then
  echo "error: timed out watching CI run ${RUN_ID}" >&2
  exit 2
fi
if (( WATCH_RC != 0 )); then
  echo "error: CI run ${RUN_ID} failed (exit ${WATCH_RC})" >&2
  exit 1
fi

# 3. Optionally wait for the package to appear on PyPI.
if [[ -n "$PYPI_PKG" ]]; then
  PYPI_URL="${PYPI_BASE_URL%/}/${PYPI_PKG}/${PYPI_VERSION}/json"

  while true; do
    left=$(remaining_seconds)
    if (( left <= 0 )); then
      echo "error: timed out waiting for ${PYPI_PKG}==${PYPI_VERSION} on PyPI" >&2
      exit 2
    fi

    status=$(curl -sS -o /dev/null -w '%{http_code}' "$PYPI_URL" 2>/dev/null || true)
    if [[ "$status" == "200" ]]; then
      break
    fi

    if (( left < INTERVAL )); then
      sleep "$left"
    else
      sleep "$INTERVAL"
    fi
  done
fi

exit 0
