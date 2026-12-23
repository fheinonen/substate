#!/usr/bin/env bash
set -euo pipefail

# Unified verification CLI for substate (human + coding-agent entrypoint).
#
# Subcommands:
#   bootstrap        Install pinned Zig 0.17.1 (SHA-256 verified) if missing
#   lint             Run zig fmt, gofmt, go vet, shellcheck, and AWS guardrail checks
#   fast             Run lint + go test -race + zig build test (~15-30s, $0)
#   store-parity     Run ephemeral Postgres 16 TLS/SCRAM E2E + resilience E2E ($0, Docker)
#   hcl-conformance  Run OpenTofu/Terraform differential conformance (scripts/iac-conformance.sh)
#   all              Run fast + store-parity

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ZIG_VERSION="0.17.1"
ZIG_SHA256="3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a"
ZIG_DIR="${SUBSTATE_ZIG_DIR:-${HOME}/.local/zig-${ZIG_VERSION}}"

ensure_zig_on_path() {
  if [[ -x "${ZIG_DIR}/zig" ]]; then
    export PATH="${ZIG_DIR}:${PATH}"
  fi
}

cmd_bootstrap() {
  ensure_zig_on_path
  if command -v zig >/dev/null 2>&1; then
    local current
    current="$(zig version)"
    if [[ "${current}" == "${ZIG_VERSION}" ]]; then
      echo "OK: zig ${current} already available at $(command -v zig)"
      return 0
    fi
  fi

  local arch
  arch="$(uname -m)"
  if [[ "${arch}" != "x86_64" ]]; then
    echo "ERROR: pinned Zig SHA-256 check currently targets x86_64-linux (detected: ${arch})." >&2
    exit 1
  fi

  local tarball
  tarball="$(mktemp "/tmp/zig-x86_64-linux-${ZIG_VERSION}-XXXXXX.tar.xz")"
  trap 'rm -f "${tarball:-}"' RETURN

  echo "==> Downloading Zig ${ZIG_VERSION} (x86_64-linux)..."
  curl -fsSL "https://ziglang.org/download/${ZIG_VERSION}/zig-x86_64-linux-${ZIG_VERSION}.tar.xz" -o "${tarball}"
  echo "${ZIG_SHA256}  ${tarball}" | sha256sum -c -
  mkdir -p "${ZIG_DIR}"
  tar -xJf "${tarball}" -C "${ZIG_DIR}" --strip-components=1
  export PATH="${ZIG_DIR}:${PATH}"
  echo "OK: installed zig $(zig version) at ${ZIG_DIR}/zig"
}

check_aws_guardrails() {
  echo "==> [lint] Checking AWS cost & secret guardrails..."
  local failures=0

  # 1. Reject AWS access keys, real org IDs, or hardcoded --profile flags in tracked files.
  local secret_hits
  secret_hits="$(git -C "${ROOT_DIR}" grep -nE '(AKIA|ASIA)[0-9A-Z]{16}|--profile[[:space:]]+[a-zA-Z0-9._-]+' -- \
    src/ tfshim/ scripts/ ':!scripts/verify.sh' examples/ pkl/ .github/ 2>/dev/null \
    | grep -vE 'scripts/aws-.*\.sh:.*--profile[[:space:]]+"?\$' \
    | grep -vE 'src/engine/observer\.zig:|src/main\.zig:' || true)"
  if [[ -n "${secret_hits}" ]]; then
    echo "ERROR: possible AWS credential or hardcoded --profile detected:" >&2
    echo "${secret_hits}" >&2
    failures=$((failures + 1))
  fi

  # 2. Reject non-synthetic 12-digit AWS account IDs (allow well-known synthetic placeholders only).
  local acct_hits
  acct_hits="$(git -C "${ROOT_DIR}" grep -nE '(^|[^0-9a-fA-F-])[0-9]{12}([^0-9a-fA-F-]|$)' -- \
    src/ tfshim/ scripts/ ':!scripts/verify.sh' examples/ pkl/ 2>/dev/null \
    | grep -vE '000000000000|000000000001|111122223333|222233334444|333344445555|123456789012|999988887777|10000000000[12]|11111111-2222-3333-4444-555555555555|1234567890123' || true)"
  if [[ -n "${acct_hits}" ]]; then
    echo "ERROR: non-synthetic 12-digit numeric ID found (use 111122223333/222233334444/000000000000):" >&2
    echo "${acct_hits}" >&2
    failures=$((failures + 1))
  fi

  # 3. Every live cloud test script (AWS & Azure) must register `trap ... EXIT` so billable resources cannot leak.
  local script
  for script in "${ROOT_DIR}"/scripts/aws-*.sh "${ROOT_DIR}"/scripts/azure-*.sh; do
    [[ -e "${script}" ]] || continue
    if ! grep -qE 'trap[[:space:]].*EXIT' "${script}"; then
      echo "ERROR: ${script} is missing a 'trap cleanup EXIT' handler (AGENTS.md rule 4)." >&2
      failures=$((failures + 1))
    fi
  done

  # 4. Ban CloudTrail Data Events / Insights / AWS Config everywhere, and costly NAT Gateway / RDS in live AWS scripts.
  local banned_aws
  banned_aws="$(git -C "${ROOT_DIR}" grep -nE 'aws_config_configuration_recorder|put-event-selectors|put-insight-selectors' -- \
    scripts/ ':!scripts/verify.sh' examples/ 2>/dev/null || true)"
  local banned_live
  banned_live="$(git -C "${ROOT_DIR}" grep -nE 'aws_nat_gateway|aws_db_instance' -- \
    'scripts/aws-*.sh' ':!scripts/*emulator*.sh' examples/ 2>/dev/null || true)"
  if [[ -n "${banned_aws}" || -n "${banned_live}" ]]; then
    echo "ERROR: banned costly AWS resource/feature detected in scripts/ or examples/:" >&2
    [[ -n "${banned_aws}" ]] && echo "${banned_aws}" >&2
    [[ -n "${banned_live}" ]] && echo "${banned_live}" >&2
    failures=$((failures + 1))
  fi

  if [[ "${failures}" -gt 0 ]]; then
    return 1
  fi
  echo "OK: AWS guardrails clean."
}

cmd_lint() {
  ensure_zig_on_path
  if ! command -v zig >/dev/null 2>&1; then
    echo "ERROR: zig not found. Run './scripts/verify.sh bootstrap' first." >&2
    exit 1
  fi

  echo "==> [lint] zig fmt --check"
  (cd "${ROOT_DIR}" && zig fmt --check build.zig src)

  echo "==> [lint] gofmt -l tfshim/"
  local unformatted
  unformatted="$(cd "${ROOT_DIR}" && gofmt -l tfshim/)"
  if [[ -n "${unformatted}" ]]; then
    echo "ERROR: unformatted Go files (run 'gofmt -w tfshim/'):" >&2
    echo "${unformatted}" >&2
    exit 1
  fi

  echo "==> [lint] go vet ./..."
  (cd "${ROOT_DIR}/tfshim" && go vet ./...)

  echo "==> [lint] shellcheck -S warning scripts/*.sh"
  if command -v shellcheck >/dev/null 2>&1; then
    shellcheck -S warning "${ROOT_DIR}"/scripts/*.sh
  else
    echo "ERROR: shellcheck not found on PATH." >&2
    exit 1
  fi

  check_aws_guardrails
  echo "=== LINT PASSED ==="
}

cmd_fast() {
  ensure_zig_on_path
  cmd_lint
  echo "==> [fast] zig build test --summary all (includes Go -race tests)"
  (cd "${ROOT_DIR}" && zig build test --summary all)
  echo "=== FAST VERIFICATION PASSED ==="
}

cmd_store_parity() {
  ensure_zig_on_path
  if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: docker is required for store-parity (local Postgres 16 container)." >&2
    exit 1
  fi
  echo "==> [store-parity] Running scripts/postgres-e2e.sh..."
  (cd "${ROOT_DIR}" && ./scripts/postgres-e2e.sh)
  echo "==> [store-parity] Running scripts/resilience-e2e.sh..."
  (cd "${ROOT_DIR}" && ./scripts/resilience-e2e.sh)
  echo "=== STORE PARITY & RESILIENCE E2E PASSED ==="
}

cmd_hcl_conformance() {
  ensure_zig_on_path
  (cd "${ROOT_DIR}" && ./scripts/iac-conformance.sh "$@")
}

usage() {
  cat <<'EOF'
Usage: ./scripts/verify.sh <command> [args...]

Commands:
  bootstrap        Install pinned Zig 0.17.1 (SHA-256 verified) if missing
  lint             Run zig fmt, gofmt, go vet, shellcheck, and AWS guardrail checks
  fast             Run lint + full Zig & Go (-race) test suite ($0, ~20s)
  store-parity     Run Postgres 16 TLS/SCRAM contract + resilience E2E ($0, Docker)
  hcl-conformance  Run OpenTofu/Terraform differential conformance suite
  all              Run fast + store-parity
EOF
}

CMD="${1:-}"
shift || true

case "${CMD}" in
  bootstrap)       cmd_bootstrap "$@" ;;
  lint)            cmd_lint "$@" ;;
  fast)            cmd_fast "$@" ;;
  store-parity)    cmd_store_parity "$@" ;;
  hcl-conformance) cmd_hcl_conformance "$@" ;;
  all)
    cmd_fast
    cmd_store_parity
    ;;
  -h|--help|"")
    usage
    [[ -n "${CMD}" ]] && exit 0 || exit 2
    ;;
  *)
    echo "Unknown command: ${CMD}" >&2
    usage >&2
    exit 2
    ;;
esac
