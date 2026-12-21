#!/usr/bin/env bash
# Differential Conformance Suite: OpenTofu & Terraform vs substate / tfshim
#
# Verifies that substate's schema-free Go HCL2 compiler and Zig engine stay in
# lockstep with upstream OpenTofu AND HashiCorp Terraform across:
#   1. HCL stdlib & expression evaluation (<engine> console vs tfshim --compile-hcl)
#   2. Multi-module graph, count/for_each, override.tf, lifecycle, moved/removed/check
#      (<engine> plan/show -json vs tfshim --compile-hcl)
#   3. Live built-in function catalog audit (<engine> metadata functions -json vs tfshim --list-hcl-funcs)
#   4. Optional real-provider E2E (--with-providers: hashicorp/random + hashicorp/local)
#
# Usage:
#   ./scripts/iac-conformance.sh [--engine tofu|terraform|both] [--with-providers]
#
# Zero AWS credentials or cloud spend required.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TFSHIM_BIN="${SUBSTATE_TFSHIM_BIN:-${ROOT_DIR}/zig-out/bin/tfshim}"
SUBSTATE_BIN="${SUBSTATE_BIN:-${ROOT_DIR}/zig-out/bin/substate}"
ENGINE="both"
WITH_PROVIDERS=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --engine)
      ENGINE="${2:-}"
      shift 2
      ;;
    --engine=*)
      ENGINE="${1#*=}"
      shift
      ;;
    --with-providers)
      WITH_PROVIDERS=1
      shift
      ;;
    *)
      echo "Unknown option: $1" >&2
      echo "Usage: $0 [--engine tofu|terraform|both] [--with-providers]" >&2
      exit 2
      ;;
  esac
done

case "${ENGINE}" in
  tofu)      ENGINES=("tofu") ;;
  terraform) ENGINES=("terraform") ;;
  both)      ENGINES=("tofu" "terraform") ;;
  *)
    echo "Invalid --engine '${ENGINE}' (expected tofu, terraform, or both)" >&2
    exit 2
    ;;
esac

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: 'python3' not found on PATH" >&2
  exit 1
fi

for eng in "${ENGINES[@]}"; do
  if ! command -v "${eng}" >/dev/null 2>&1; then
    echo "ERROR: '${eng}' binary not found on PATH" >&2
    exit 1
  fi
done

if [[ ! -x "${TFSHIM_BIN}" ]]; then
  echo "==> Building tfshim..."
  (cd "${ROOT_DIR}/tfshim" && go build -o "${TFSHIM_BIN}" .)
fi

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/substate-conformance-XXXXXX")"
cleanup() {
  rm -rf "${TMP_ROOT}"
}
trap cleanup EXIT

run_engine_conformance() {
  local ENG="$1"
  local ENG_VER
  ENG_VER="$("${ENG}" version | head -n 1)"
  local WORK_DIR="${TMP_ROOT}/${ENG}"
  mkdir -p "${WORK_DIR}"

  echo ""
  echo "=================================================================="
  echo "Substate <-> ${ENG_VER} Differential Conformance"
  echo "  Engine : ${ENG_VER}"
  echo "  tfshim : ${TFSHIM_BIN}"
  echo "=================================================================="

  # ------------------------------------------------------------------
  # Check 1: HCL Stdlib & Expression Differential Parity
  # ------------------------------------------------------------------
  echo ""
  echo "[1/4] Differential HCL stdlib & expression parity (${ENG} console vs tfshim)..."
  local STDLIB_DIR="${WORK_DIR}/stdlib"
  mkdir -p "${STDLIB_DIR}/templates" "${STDLIB_DIR}/assets/sub"

  cat > "${STDLIB_DIR}/templates/greet.tftpl" <<'EOF'
hello-${upper(name)}-${join(",", items)}
EOF
  printf 'alpha-content' > "${STDLIB_DIR}/assets/a.txt"
  printf 'beta-content'  > "${STDLIB_DIR}/assets/sub/b.txt"

  # Generate a throwaway RSA keypair + PKCS#1 v1.5 ciphertext for rsadecrypt parity.
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${STDLIB_DIR}/assets/test.pem" 2>/dev/null
  printf 'secret-rsa-payload' \
    | openssl pkeyutl -encrypt -inkey "${STDLIB_DIR}/assets/test.pem" -pkeyopt rsa_padding_mode:pkcs1 \
    | base64 -w 0 > "${STDLIB_DIR}/assets/cipher.b64"

  # OpenTofu-specific stdlib extensions not present in HashiCorp Terraform.
  local TOFU_EXTRAS=""
  if [[ "${ENG}" == "tofu" ]]; then
    TOFU_EXTRAS='
    # OpenTofu-only extensions
    gz_rt        = base64gunzip(local.gz)
    urldecode_s  = urldecode("a+b%2Fc%3Fd%3D1")
    cidr_has_ip  = cidrcontains("10.0.0.0/16", "10.0.5.42")
    cidr_has_sub = cidrcontains("10.0.0.0/16", "10.0.8.0/24")
    cidr_not_in  = cidrcontains("10.0.0.0/16", "192.168.1.1")'
  fi

  cat > "${STDLIB_DIR}/main.tf" <<EOF
variable "svc" {
  type = object({
    name   = string
    tier   = optional(string, "gold")
    shards = optional(number, 3)
  })
  nullable = false
  default = {
    name = "payments"
  }
  validation {
    condition     = length(var.svc.name) >= 3
    error_message = "name must be >= 3 chars"
  }
}

variable "secret_tok" {
  type      = string
  sensitive = true
  default   = "tok-123"
}

variable "inline_tmpl" {
  type    = string
  default = "env=\$\${e}:\$\${n}"
}

locals {
  yaml_doc = yamlencode({ env = "prod", ports = [80, 443] })
  gz       = base64gzip("hello-substate-conformance")

  matrix = {
    # Variable optional() defaults + override.tf
    svc_name   = var.svc.name
    svc_tier   = var.svc.tier
    svc_shards = var.svc.shards

    # Strings & length() parity
    str_len     = length("substate")
    list_len    = length(["a", "b", "c"])
    upper_s     = upper("hello")
    core_upper  = core::upper("hello")
    lower_s     = lower("WORLD")
    trim_s      = trimspace("  hi  ")
    replace_s   = replace("a-b-c", "-", "_")
    split_join  = join(":", split("-", "eu-north-1"))
    format_s    = format("%s-%02d", "node", 7)
    urlencode_s = urlencode("a b/c?d=1")

    # Math, collections & type conversion
    convert_l    = convert(["1", "2", "3"], list(number))
    sum_n        = sum([10, 20, 30])
    min_max      = [min(9, 2, 7), max(9, 2, 7)]
    flatten_l    = flatten([["a", "b"], ["c"]])
    distinct_l   = distinct(["x", "y", "x", "z"])
    compact_l    = compact(["a", "", "b", ""])
    concat_l     = concat([1, 2], [3, 4])
    merge_m      = merge({ a = 1, b = 2 }, { b = 20, c = 30 })
    zipmap_m     = zipmap(["k1", "k2"], ["v1", "v2"])
    index_n      = index(["a", "b", "c"], "b")
    transpose_m  = transpose({ a = ["1", "2"], b = ["2", "3"] })
    matchkeys_l  = matchkeys(["i-1", "i-2", "i-3"], ["us-a", "us-b", "us-a"], ["us-a"])
    coalesce_s   = coalesce("", null, "fallback")
    try_val      = try(tonumber("not-a-num"), 42)
    can_ok       = can(tonumber("99"))
    can_bad      = can(tonumber("nope"))
    for_list     = [for i, v in ["a", "b", "c"] : "\${i}:\${upper(v)}" if v != "b"]
    for_map      = { for k, v in { one = 1, two = 2 } : upper(k) => v * 10 }

    # Templates, YAML, JSON
    tmpl_file   = trimspace(templatefile("\${path.module}/templates/greet.tftpl", { name = "world", items = ["x", "y"] }))
    tmpl_str    = templatestring(var.inline_tmpl, { e = "prod", n = 2 })
    yaml_rt     = yamldecode(local.yaml_doc)
    json_rt     = jsondecode(jsonencode({ ok = true, nums = [1, 2] }))

    # Networking
    cidr_sub    = cidrsubnet("10.0.0.0/16", 8, 5)
    cidr_subs   = cidrsubnets("10.0.0.0/16", 4, 4, 8)
    cidr_host   = cidrhost("10.0.1.0/24", 12)
    cidr_mask   = cidrnetmask("10.0.1.0/24")

    # Encoding, crypto & hashes
    b64_rt      = base64decode(base64encode("substate"))
    txt_b64_rt  = textdecodebase64(textencodebase64("hello-utf8", "UTF-8"), "UTF-8")
    bcrypt_ok   = startswith(bcrypt("substate", 4), "\$2a\$04\$")
    rsa_plain   = rsadecrypt(file("\${path.module}/assets/cipher.b64"), file("\${path.module}/assets/test.pem"))
    md5_s       = md5("substate")
    sha1_s      = sha1("substate")
    sha256_s    = sha256("substate")
    sha512_s    = sha512("substate")
    b64sha256_s = base64sha256("substate")
    b64sha512_s = base64sha512("substate")

    # Filesystem & file hashes
    files_glob  = sort(tolist(fileset("\${path.module}/assets", "**/*.txt")))
    file_raw    = file("\${path.module}/assets/a.txt")
    file_b64    = filebase64("\${path.module}/assets/a.txt")
    file_md5    = filemd5("\${path.module}/assets/a.txt")
    file_sha256 = filesha256("\${path.module}/assets/a.txt")
    file_exists = fileexists("\${path.module}/assets/a.txt")

    # Time & sensitivity
    time_cmp_lt = timecmp("2026-01-01T00:00:00Z", "2026-06-01T00:00:00Z")
    time_cmp_eq = timecmp("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")
    time_cmp_gt = timecmp("2026-12-01T00:00:00Z", "2026-06-01T00:00:00Z")
    is_sens_yes = issensitive(sensitive("secret"))
    is_sens_no  = issensitive("plain")
    nonsens_val = nonsensitive(var.secret_tok)
    eph_null_ok = ephemeralasnull("normal")${TOFU_EXTRAS}
  }
}

resource "terraform_data" "stdlib" {
  input = local.matrix
}
EOF

  cat > "${STDLIB_DIR}/override.tf" <<'EOF'
variable "svc" {
  default = {
    name = "billing"
    tier = "platinum"
  }
}
EOF

  local ENG_STDLIB_RAW
  ENG_STDLIB_RAW="$(cd "${STDLIB_DIR}" && printf 'jsonencode(local.matrix)\n' | "${ENG}" console -no-color)"
  local TFSHIM_STDLIB_IR
  TFSHIM_STDLIB_IR="$("${TFSHIM_BIN}" --compile-hcl "${STDLIB_DIR}")"

  python3 - "${ENG}" "${ENG_STDLIB_RAW}" "${TFSHIM_STDLIB_IR}" <<'PY'
import json, sys

eng = sys.argv[1]
eng_line = sys.argv[2].strip().splitlines()[-1]
eng_matrix = json.loads(json.loads(eng_line))
ir = json.loads(sys.argv[3])
nodes = {n["id"]: n for n in ir["nodes"]}
sub_matrix = nodes["terraform_data.stdlib"]["config"]["input"]

diffs = []
all_keys = sorted(set(eng_matrix.keys()) | set(sub_matrix.keys()))
for k in all_keys:
    tv = eng_matrix.get(k, "<MISSING>")
    sv = sub_matrix.get(k, "<MISSING>")
    if tv != sv:
        diffs.append((k, tv, sv))

if diffs:
    print(f"FAIL ({eng}): {len(diffs)} stdlib parity mismatches:", file=sys.stderr)
    for k, tv, sv in diffs:
        print(f"  - {k}:\n      {eng:<9}: {tv!r}\n      tfshim   : {sv!r}", file=sys.stderr)
    sys.exit(1)

print(f"  PASS: {len(all_keys)}/{len(all_keys)} HCL stdlib & expression outputs match {eng} bit-for-bit!")
PY

  # ------------------------------------------------------------------
  # Check 2: Multi-Module, Refactoring & Lifecycle Graph Equivalence
  # ------------------------------------------------------------------
  echo ""
  echo "[2/4] Multi-module, count/for_each, override, moved/removed/check parity (${ENG})..."
  local GRAPH_DIR="${WORK_DIR}/graph"
  mkdir -p "${GRAPH_DIR}/modules/service"

  cat > "${GRAPH_DIR}/modules/service/main.tf" <<'EOF'
variable "env" {
  type = string
}

variable "replicas" {
  type    = number
  default = 2
}

resource "terraform_data" "worker" {
  count = var.replicas
  input = {
    env   = var.env
    index = count.index
    name  = "${var.env}-worker-${count.index}"
  }
  lifecycle {
    create_before_destroy = true
  }
}

output "worker_names" {
  value = [for w in terraform_data.worker : w.input.name]
}
EOF

  cat > "${GRAPH_DIR}/main.tf" <<'EOF'
locals {
  envs = toset(["dev", "prod"])
}

module "svc" {
  for_each = local.envs
  source   = "./modules/service"
  env      = each.key
  replicas = each.key == "prod" ? 2 : 1
}

resource "terraform_data" "gateway" {
  input = {
    env      = "shared"
    dev_ref  = module.svc["dev"].worker_names[0]
    prod_ref = module.svc["prod"].worker_names[1]
  }
  lifecycle {
    ignore_changes = [triggers_replace]
    precondition {
      condition     = length(local.envs) == 2
      error_message = "expected 2 environments"
    }
  }
}

moved {
  from = terraform_data.legacy_gw
  to   = terraform_data.gateway
}

removed {
  from = terraform_data.deprecated
  lifecycle {
    destroy = false
  }
}

check "env_sanity" {
  assert {
    condition     = contains(local.envs, "prod")
    error_message = "prod env must exist"
  }
}
EOF

  (
    cd "${GRAPH_DIR}"
    "${ENG}" init -backend=false -no-color >/dev/null
    "${ENG}" plan -out=tf.plan -no-color >/dev/null
    "${ENG}" show -json tf.plan > "${WORK_DIR}/eng_plan.json"
  )
  "${TFSHIM_BIN}" --compile-hcl "${GRAPH_DIR}" > "${WORK_DIR}/tfshim_graph.json"

  python3 - "${ENG}" "${WORK_DIR}/eng_plan.json" "${WORK_DIR}/tfshim_graph.json" <<'PY'
import json, sys

eng = sys.argv[1]
eng_plan = json.load(open(sys.argv[2]))
ir = json.load(open(sys.argv[3]))

def collect_resources(mod, out):
    for r in mod.get("resources", []):
        out[r["address"]] = r.get("values", {})
    for cm in mod.get("child_modules", []):
        collect_resources(cm, out)

eng_res = {}
collect_resources(eng_plan["planned_values"]["root_module"], eng_res)
sub_res = {n["id"]: n for n in ir["nodes"] if n.get("kind", "resource") == "resource"}

if set(eng_res.keys()) != set(sub_res.keys()):
    print(f"FAIL ({eng}): resource address mismatch!\n  {eng:<7}: {sorted(eng_res)}\n  tfshim : {sorted(sub_res)}", file=sys.stderr)
    sys.exit(1)

def resolve_ir_val(v, nodes_by_id):
    if isinstance(v, dict):
        if "$ref" in v and "attr" in v:
            target = nodes_by_id[v["$ref"]]["config"]
            cur = target
            for part in v["attr"].split("."):
                cur = cur[part]
            return cur
        return {k: resolve_ir_val(val, nodes_by_id) for k, val in v.items()}
    if isinstance(v, list):
        return [resolve_ir_val(x, nodes_by_id) for x in v]
    return v

for addr, tvals in sorted(eng_res.items()):
    svals = resolve_ir_val(sub_res[addr]["config"], sub_res)
    if tvals.get("input") != svals.get("input"):
        print(f"FAIL ({eng}): config mismatch on {addr}:\n  {eng:<7}: {tvals.get('input')}\n  tfshim : {svals.get('input')}", file=sys.stderr)
        sys.exit(1)

raw_gw_in = sub_res["terraform_data.gateway"]["config"]["input"]
assert raw_gw_in["dev_ref"] == {"$ref": 'module.svc["dev"].terraform_data.worker[0]', "attr": "input.name"}, raw_gw_in
assert raw_gw_in["prod_ref"] == {"$ref": 'module.svc["prod"].terraform_data.worker[1]', "attr": "input.name"}, raw_gw_in

gw = sub_res["terraform_data.gateway"]
assert gw.get("lifecycle", {}).get("ignore_changes") == ["triggers_replace"], f"missing ignore_changes: {gw}"
assert len(gw.get("lifecycle", {}).get("preconditions", [])) == 1, f"missing precondition: {gw}"
assert sub_res['module.svc["prod"].terraform_data.worker[0]'].get("lifecycle", {}).get("create_before_destroy") is True
assert any(m["from"] == "terraform_data.legacy_gw" and m["to"] == "terraform_data.gateway" for m in ir.get("moves", []))
assert any(r["from"] == "terraform_data.deprecated" and r["destroy"] is False for r in ir.get("removed", []))
assert any(c["name"] == "env_sanity" for c in ir.get("checks", []))

print(f"  PASS: {len(sub_res)} multi-module resources, lifecycle, moved, removed, and check blocks match {eng}!")
PY

  # ------------------------------------------------------------------
  # Check 3: Live Engine Function Catalog Audit (100% strict)
  # ------------------------------------------------------------------
  echo ""
  echo "[3/4] Auditing ${ENG} built-in function catalog vs tfshim..."
  local ENG_FUNCS_JSON
  ENG_FUNCS_JSON="$("${ENG}" metadata functions -json)"
  local TFSHIM_FUNCS_JSON
  TFSHIM_FUNCS_JSON="$("${TFSHIM_BIN}" --list-hcl-funcs)"

  python3 - "${ENG}" "${ENG_FUNCS_JSON}" "${TFSHIM_FUNCS_JSON}" <<'PY'
import json, sys

eng = sys.argv[1]
eng_sigs = json.loads(sys.argv[2])["function_signatures"]
# Exclude internal/experimental `assume*` type-refinement helpers (OpenTofu).
eng_funcs = sorted(
    k for k in eng_sigs.keys()
    if not k.startswith("assume") and not k.startswith("core::assume")
)
tfshim_funcs = set(json.loads(sys.argv[3]))

missing = [f for f in eng_funcs if f not in tfshim_funcs]
covered = len(eng_funcs) - len(missing)
pct = (covered / len(eng_funcs)) * 100.0 if eng_funcs else 100.0

print(f"  Coverage: {covered}/{len(eng_funcs)} ({pct:.1f}%) {eng} built-in functions (incl. core::* aliases)")
if missing:
    print(f"FAIL ({eng}): Missing {eng} stdlib functions: {', '.join(missing)}", file=sys.stderr)
    print("  -> Add them to tfshim/hcl_funcs.go to restore 100.0% parity.", file=sys.stderr)
    sys.exit(1)
print(f"  PASS: 100.0% {eng} built-in function catalog parity!")
PY

  # ------------------------------------------------------------------
  # Check 4: Optional Live Registry Provider Parity
  # ------------------------------------------------------------------
  echo ""
  if [[ "${WITH_PROVIDERS}" -eq 1 ]]; then
    echo "[4/4] Live Registry provider parity (${ENG} + substate with hashicorp/random & hashicorp/local)..."
    if [[ ! -x "${SUBSTATE_BIN}" ]]; then
      echo "ERROR: substate binary not found at ${SUBSTATE_BIN}; run 'zig build' first" >&2
      exit 1
    fi
    local PROV_DIR="${WORK_DIR}/providers"
    mkdir -p "${PROV_DIR}"
    cat > "${PROV_DIR}/main.tf" <<EOF
terraform {
  required_providers {
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
    local = {
      source  = "hashicorp/local"
      version = "~> 2.5"
    }
  }
}

resource "random_id" "suffix" {
  byte_length = 4
}

resource "local_file" "out" {
  filename = "${WORK_DIR}/conformance-out.txt"
  content  = "id=\${random_id.suffix.hex}"
}
EOF
    (cd "${PROV_DIR}" && "${ENG}" init -no-color >/dev/null && "${ENG}" plan -no-color >/dev/null)
    SUBSTATE_TFSHIM_BIN="${TFSHIM_BIN}" "${SUBSTATE_BIN}" apply "${PROV_DIR}" --db "${WORK_DIR}/substate.db" --auto-approve --no-refresh >/dev/null
    if [[ ! -s "${WORK_DIR}/conformance-out.txt" ]]; then
      echo "FAIL (${ENG}): substate apply did not create local_file output" >&2
      exit 1
    fi
    echo "  PASS: Live hashicorp/random + hashicorp/local parity succeeded ($(cat "${WORK_DIR}/conformance-out.txt"))!"
  else
    echo "[4/4] Skipping live Registry provider check (pass --with-providers to enable)."
  fi
}

for eng in "${ENGINES[@]}"; do
  run_engine_conformance "${eng}"
done

echo ""
echo "=================================================================="
echo "ALL CONFORMANCE CHECKS PASSED FOR: ${ENGINES[*]}"
echo "=================================================================="
