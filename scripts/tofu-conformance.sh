#!/usr/bin/env bash
# Differential Conformance Suite: OpenTofu (live binary) vs substate / tfshim
#
# Verifies that substate's schema-free Go HCL2 compiler and Zig engine stay in
# lockstep with upstream OpenTofu across:
#   1. HCL stdlib & expression evaluation (tofu console vs tfshim --compile-hcl)
#   2. Multi-module graph, count/for_each, override.tf, lifecycle, moved/removed/check
#      (tofu plan/show -json vs tfshim --compile-hcl)
#   3. Live built-in function catalog audit (tofu metadata functions -json vs tfshim --list-hcl-funcs)
#   4. Optional real-provider E2E (--with-providers: hashicorp/random + hashicorp/local)
#
# Zero AWS credentials or cloud spend required.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TFSHIM_BIN="${SUBSTATE_TFSHIM_BIN:-${ROOT_DIR}/zig-out/bin/tfshim}"
SUBSTATE_BIN="${SUBSTATE_BIN:-${ROOT_DIR}/zig-out/bin/substate}"
WITH_PROVIDERS=0

for arg in "$@"; do
  case "$arg" in
    --with-providers) WITH_PROVIDERS=1 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

if ! command -v tofu >/dev/null 2>&1; then
  echo "ERROR: 'tofu' binary not found on PATH" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: 'python3' not found on PATH" >&2
  exit 1
fi

if [[ ! -x "${TFSHIM_BIN}" ]]; then
  echo "==> Building tfshim..."
  (cd "${ROOT_DIR}/tfshim" && go build -o "${TFSHIM_BIN}" .)
fi

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/substate-conformance-XXXXXX")"
cleanup() {
  rm -rf "${TMP_ROOT}"
}
trap cleanup EXIT

TOFU_VER="$(tofu version | head -n 1)"
echo "=================================================================="
echo "Substate <-> OpenTofu Differential Conformance Suite"
echo "  OpenTofu : ${TOFU_VER}"
echo "  tfshim   : ${TFSHIM_BIN}"
echo "=================================================================="

# ------------------------------------------------------------------
# Check 1: HCL Stdlib & Expression Differential Parity
# ------------------------------------------------------------------
echo ""
echo "[1/4] Differential HCL stdlib & expression parity (tofu console vs tfshim)..."
STDLIB_DIR="${TMP_ROOT}/stdlib"
mkdir -p "${STDLIB_DIR}/templates" "${STDLIB_DIR}/assets/sub"

cat > "${STDLIB_DIR}/templates/greet.tftpl" <<'EOF'
hello-${upper(name)}-${join(",", items)}
EOF
printf 'alpha-content' > "${STDLIB_DIR}/assets/a.txt"
printf 'beta-content'  > "${STDLIB_DIR}/assets/sub/b.txt"

cat > "${STDLIB_DIR}/main.tf" <<'EOF'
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

    # Math & collections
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
    for_list     = [for i, v in ["a", "b", "c"] : "${i}:${upper(v)}" if v != "b"]
    for_map      = { for k, v in { one = 1, two = 2 } : upper(k) => v * 10 }

    # Templates, YAML, JSON
    tmpl_file   = trimspace(templatefile("${path.module}/templates/greet.tftpl", { name = "world", items = ["x", "y"] }))
    tmpl_str    = templatestring("env=$${e}:$${n}", { e = "prod", n = 2 })
    yaml_rt     = yamldecode(local.yaml_doc)
    json_rt     = jsondecode(jsonencode({ ok = true, nums = [1, 2] }))

    # Networking
    cidr_sub     = cidrsubnet("10.0.0.0/16", 8, 5)
    cidr_subs    = cidrsubnets("10.0.0.0/16", 4, 4, 8)
    cidr_host    = cidrhost("10.0.1.0/24", 12)
    cidr_mask    = cidrnetmask("10.0.1.0/24")
    cidr_has_ip  = cidrcontains("10.0.0.0/16", "10.0.5.42")
    cidr_has_sub = cidrcontains("10.0.0.0/16", "10.0.8.0/24")
    cidr_not_in  = cidrcontains("10.0.0.0/16", "192.168.1.1")

    # Encoding, gzip & hashes
    b64_rt       = base64decode(base64encode("substate"))
    gz_rt        = base64gunzip(local.gz)
    txt_b64_rt   = textdecodebase64(textencodebase64("hello-utf8", "UTF-8"), "UTF-8")
    md5_s        = md5("substate")
    sha1_s       = sha1("substate")
    sha256_s     = sha256("substate")
    sha512_s     = sha512("substate")
    b64sha256_s  = base64sha256("substate")
    b64sha512_s  = base64sha512("substate")

    # Filesystem & file hashes
    files_glob   = sort(tolist(fileset("${path.module}/assets", "**/*.txt")))
    file_raw     = file("${path.module}/assets/a.txt")
    file_b64     = filebase64("${path.module}/assets/a.txt")
    file_md5     = filemd5("${path.module}/assets/a.txt")
    file_sha256  = filesha256("${path.module}/assets/a.txt")
    file_exists  = fileexists("${path.module}/assets/a.txt")

    # Time & sensitivity
    time_cmp_lt  = timecmp("2026-01-01T00:00:00Z", "2026-06-01T00:00:00Z")
    time_cmp_eq  = timecmp("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")
    time_cmp_gt  = timecmp("2026-12-01T00:00:00Z", "2026-06-01T00:00:00Z")
    is_sens_yes  = issensitive(sensitive("secret"))
    is_sens_no   = issensitive("plain")
    nonsens_val  = nonsensitive(var.secret_tok)
    eph_null_ok  = ephemeralasnull("normal")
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

TOFU_STDLIB_RAW="$(cd "${STDLIB_DIR}" && printf 'jsonencode(local.matrix)\n' | tofu console -no-color)"
TFSHIM_STDLIB_IR="$("${TFSHIM_BIN}" --compile-hcl "${STDLIB_DIR}")"

python3 - "${TOFU_STDLIB_RAW}" "${TFSHIM_STDLIB_IR}" <<'PY'
import json, sys

tofu_line = sys.argv[1].strip().splitlines()[-1]
tofu_matrix = json.loads(json.loads(tofu_line))
ir = json.loads(sys.argv[2])
nodes = {n["id"]: n for n in ir["nodes"]}
sub_matrix = nodes["terraform_data.stdlib"]["config"]["input"]

diffs = []
all_keys = sorted(set(tofu_matrix.keys()) | set(sub_matrix.keys()))
for k in all_keys:
    tv = tofu_matrix.get(k, "<MISSING>")
    sv = sub_matrix.get(k, "<MISSING>")
    if tv != sv:
        diffs.append((k, tv, sv))

if diffs:
    print(f"FAIL: {len(diffs)} stdlib parity mismatches:", file=sys.stderr)
    for k, tv, sv in diffs:
        print(f"  - {k}:\n      tofu  : {tv!r}\n      tfshim: {sv!r}", file=sys.stderr)
    sys.exit(1)

print(f"  PASS: {len(all_keys)}/{len(all_keys)} HCL stdlib & expression outputs match OpenTofu bit-for-bit!")
PY

# ------------------------------------------------------------------
# Check 2: Multi-Module, Refactoring & Lifecycle Graph Equivalence
# ------------------------------------------------------------------
echo ""
echo "[2/4] Multi-module, count/for_each, override, moved/removed/check parity..."
GRAPH_DIR="${TMP_ROOT}/graph"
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
  tofu init -backend=false -no-color >/dev/null
  tofu plan -out=tf.plan -no-color >/dev/null
  tofu show -json tf.plan > "${TMP_ROOT}/tofu_plan.json"
)
"${TFSHIM_BIN}" --compile-hcl "${GRAPH_DIR}" > "${TMP_ROOT}/tfshim_graph.json"

python3 - "${TMP_ROOT}/tofu_plan.json" "${TMP_ROOT}/tfshim_graph.json" <<'PY'
import json, sys

tofu_plan = json.load(open(sys.argv[1]))
ir = json.load(open(sys.argv[2]))

def collect_tofu_resources(mod, out):
    for r in mod.get("resources", []):
        out[r["address"]] = r.get("values", {})
    for cm in mod.get("child_modules", []):
        collect_tofu_resources(cm, out)

tofu_res = {}
collect_tofu_resources(tofu_plan["planned_values"]["root_module"], tofu_res)
sub_res = {n["id"]: n for n in ir["nodes"] if n.get("kind", "resource") == "resource"}

if set(tofu_res.keys()) != set(sub_res.keys()):
    print(f"FAIL: resource address mismatch!\n  tofu  : {sorted(tofu_res)}\n  tfshim: {sorted(sub_res)}", file=sys.stderr)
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

for addr, tvals in sorted(tofu_res.items()):
    svals = resolve_ir_val(sub_res[addr]["config"], sub_res)
    if tvals.get("input") != svals.get("input"):
        print(f"FAIL: config mismatch on {addr}:\n  tofu  : {tvals.get('input')}\n  tfshim: {svals.get('input')}", file=sys.stderr)
        sys.exit(1)

# Verify cross-module $ref edge preservation on gateway.
raw_gw_in = sub_res["terraform_data.gateway"]["config"]["input"]
assert raw_gw_in["dev_ref"] == {"$ref": 'module.svc["dev"].terraform_data.worker[0]', "attr": "input.name"}, raw_gw_in
assert raw_gw_in["prod_ref"] == {"$ref": 'module.svc["prod"].terraform_data.worker[1]', "attr": "input.name"}, raw_gw_in

# Verify lifecycle, moved, removed, and check metadata were emitted.
gw = sub_res["terraform_data.gateway"]
assert gw.get("lifecycle", {}).get("ignore_changes") == ["triggers_replace"], f"missing ignore_changes: {gw}"
assert len(gw.get("lifecycle", {}).get("preconditions", [])) == 1, f"missing precondition: {gw}"
assert sub_res['module.svc["prod"].terraform_data.worker[0]'].get("lifecycle", {}).get("create_before_destroy") is True
assert any(m["from"] == "terraform_data.legacy_gw" and m["to"] == "terraform_data.gateway" for m in ir.get("moves", []))
assert any(r["from"] == "terraform_data.deprecated" and r["destroy"] is False for r in ir.get("removed", []))
assert any(c["name"] == "env_sanity" for c in ir.get("checks", []))

print(f"  PASS: {len(sub_res)} multi-module resources, lifecycle, moved, removed, and check blocks match OpenTofu!")
PY

# ------------------------------------------------------------------
# Check 3: Live OpenTofu Function Catalog Audit
# ------------------------------------------------------------------
echo ""
echo "[3/4] Auditing OpenTofu built-in function catalog vs tfshim..."
TOFU_FUNCS_JSON="$(tofu metadata functions -json)"
TFSHIM_FUNCS_JSON="$("${TFSHIM_BIN}" --list-hcl-funcs)"

python3 - "${TOFU_FUNCS_JSON}" "${TFSHIM_FUNCS_JSON}" <<'PY'
import json, sys

tofu_sigs = json.loads(sys.argv[1])["function_signatures"]
# Exclude internal/experimental `assume*` type-refinement helpers.
tofu_funcs = sorted(
    k for k in tofu_sigs.keys()
    if not k.startswith("assume") and not k.startswith("core::assume")
)
tfshim_funcs = set(json.loads(sys.argv[2]))

# Intentionally deferred niche crypto/type-expr helpers.
KNOWN_DEFERRED = {
    "bcrypt", "core::bcrypt",
    "rsadecrypt", "core::rsadecrypt",
    "convert", "core::convert",
}

missing = [f for f in tofu_funcs if f not in tfshim_funcs]
unexpected_missing = [f for f in missing if f not in KNOWN_DEFERRED]
covered = len(tofu_funcs) - len(missing)
pct = (covered / len(tofu_funcs)) * 100.0 if tofu_funcs else 100.0

print(f"  Coverage: {covered}/{len(tofu_funcs)} ({pct:.1f}%) OpenTofu built-in functions (incl. core::* aliases)")
if missing:
    print(f"  Deferred allowlist ({len(missing)}): {', '.join(missing)}")
if unexpected_missing:
    print(f"FAIL: New/untracked OpenTofu stdlib functions detected: {', '.join(unexpected_missing)}", file=sys.stderr)
    print("  -> Add them to tfshim/hcl_funcs.go (or KNOWN_DEFERRED if intentionally out-of-scope).", file=sys.stderr)
    sys.exit(1)
print("  PASS: Zero untracked OpenTofu built-in functions!")
PY

# ------------------------------------------------------------------
# Check 4: Optional Live OpenTofu Registry Provider E2E
# ------------------------------------------------------------------
echo ""
if [[ "${WITH_PROVIDERS}" -eq 1 ]]; then
  echo "[4/4] Live OpenTofu Registry provider parity (hashicorp/random + hashicorp/local)..."
  if [[ ! -x "${SUBSTATE_BIN}" ]]; then
    echo "ERROR: substate binary not found at ${SUBSTATE_BIN}; run 'zig build' first" >&2
    exit 1
  fi
  PROV_DIR="${TMP_ROOT}/providers"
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
  filename = "${TMP_ROOT}/conformance-out.txt"
  content  = "id=\${random_id.suffix.hex}"
}
EOF
  (cd "${PROV_DIR}" && tofu init -no-color >/dev/null && tofu plan -no-color >/dev/null)
  SUBSTATE_TFSHIM_BIN="${TFSHIM_BIN}" "${SUBSTATE_BIN}" apply "${PROV_DIR}" --db "${TMP_ROOT}/substate.db" --auto-approve --no-refresh >/dev/null
  if [[ ! -s "${TMP_ROOT}/conformance-out.txt" ]]; then
    echo "FAIL: substate apply did not create local_file output" >&2
    exit 1
  fi
  echo "  PASS: Live hashicorp/random + hashicorp/local plan/apply succeeded ($(cat "${TMP_ROOT}/conformance-out.txt"))!"
else
  echo "[4/4] Skipping live Registry provider check (pass --with-providers to enable)."
fi

echo ""
echo "ALL CONFORMANCE CHECKS PASSED!"
