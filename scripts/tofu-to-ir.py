#!/usr/bin/env python3
"""
Zero-rewrite HCL / OpenTofu -> substate Graph IR v1 JSON compiler.

Uses `tofu` strictly as a READ-ONLY HCL evaluator (`tofu plan -refresh=false -lock=false`
against an empty ephemeral state file, never modifying `.tfstate` or calling cloud mutations)
to expand existing Terraform/OpenTofu HCL configs — including external/local `module {}`,
`count`, `for_each`, `locals`, and cross-module outputs — into flat `substate` Graph IR v1 JSON
whose node IDs match `substate import-tfstate` addresses 1-to-1.

Usage:
  ./scripts/tofu-to-ir.py <hcl_dir> \
    --provider /path/to/terraform-provider-aws \
    --account 000000000000 \
    --region us-east-1 \
    [--s3-path-style] \
    [--out infra.ir.json]
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile


INDEX_RE = re.compile(r"\[[^\]]+\]")


def strip_indices(addr: str) -> str:
    return INDEX_RE.sub("", addr)


def split_module_and_res(addr: str):
    """Splits 'module.a[0].module.b["x"].aws_subnet.priv["0"]' into (module_addr, res_addr)."""
    parts = addr.split(".")
    i = 0
    mod_parts = []
    while i + 1 < len(parts) and parts[i] == "module":
        mod_parts.append(parts[i])
        mod_parts.append(parts[i + 1])
        i += 2
    mod_addr = ".".join(mod_parts)
    res_addr = ".".join(parts[i:])
    return mod_addr, res_addr


def collect_planned_resources(mod_obj, out_list):
    for res in mod_obj.get("resources", []) or []:
        out_list.append(res)
    for child in mod_obj.get("child_modules", []) or []:
        collect_planned_resources(child, out_list)


def collect_config_modules(cfg_mod, mod_path_key: str, out_modules: dict):
    """Indexes configuration modules by index-stripped module path ('' for root, 'module.net', etc.)."""
    out_modules[mod_path_key] = cfg_mod
    for call_name, call_obj in (cfg_mod.get("module_calls") or {}).items():
        child_key = f"module.{call_name}" if not mod_path_key else f"{mod_path_key}.module.{call_name}"
        if "module" in call_obj and call_obj["module"] is not None:
            collect_config_modules(call_obj["module"], child_key, out_modules)


def build_module_call_exprs(cfg_mod, mod_path_key: str, out_calls: dict):
    """Maps child module stripped path -> (parent_mod_key, call_expressions_dict)."""
    for call_name, call_obj in (cfg_mod.get("module_calls") or {}).items():
        child_key = f"module.{call_name}" if not mod_path_key else f"{mod_path_key}.module.{call_name}"
        out_calls[child_key] = (mod_path_key, call_obj.get("expressions") or {})
        if "module" in call_obj and call_obj["module"] is not None:
            build_module_call_exprs(call_obj["module"], child_key, out_calls)


def resolve_ref_target(
    ref_str: str,
    cur_mod_addr: str,
    cfg_modules: dict,
    mod_calls: dict,
    all_addrs: set,
    addr_by_stripped: dict,
    depth: int = 0,
):
    """
    Resolves a Terraform expression reference string (relative to `cur_mod_addr`) such as:
      - 'aws_vpc.main.id'
      - 'module.net.vpc_id'
      - 'var.vpc_id'
      - 'aws_subnet.priv[0].id'
    into (target_node_id, target_attr) if it resolves cleanly to a managed/data resource attribute.
    """
    if depth > 12 or not ref_str:
        return None

    cur_mod_stripped = strip_indices(cur_mod_addr)

    # Case 1: var.<name> -> trace into parent module's module_call expressions.
    if ref_str.startswith("var."):
        var_name = ref_str.split(".", 2)[1]
        if cur_mod_stripped in mod_calls:
            parent_stripped, call_exprs = mod_calls[cur_mod_stripped]
            expr = call_exprs.get(var_name)
            if isinstance(expr, dict) and expr.get("references"):
                # Parent actual module addr = drop last `.module.<x>` segment from cur_mod_addr.
                parent_addr = drop_last_module_segment(cur_mod_addr)
                for r in expr["references"]:
                    resolved = resolve_ref_target(
                        r, parent_addr, cfg_modules, mod_calls, all_addrs, addr_by_stripped, depth + 1
                    )
                    if resolved:
                        return resolved
        return None

    # Case 2: module.<child>.<output_name> -> trace into child module's outputs.
    if ref_str.startswith("module."):
        parts = ref_str.split(".")
        if len(parts) >= 3:
            child_seg = parts[1]
            out_name = parts[2]
            child_mod_addr = f"module.{child_seg}" if not cur_mod_addr else f"{cur_mod_addr}.module.{child_seg}"
            child_stripped = strip_indices(child_mod_addr)
            child_cfg = cfg_modules.get(child_stripped)
            if child_cfg:
                out_def = (child_cfg.get("outputs") or {}).get(out_name)
                if isinstance(out_def, dict):
                    out_expr = out_def.get("expression") or {}
                    for r in out_expr.get("references") or []:
                        resolved = resolve_ref_target(
                            r, child_mod_addr, cfg_modules, mod_calls, all_addrs, addr_by_stripped, depth + 1
                        )
                        if resolved:
                            return resolved
        return None

    # Case 3: direct resource reference `<type>.<name>.<attr...>` or `data.<type>.<name>.<attr...>`
    if ref_str.startswith(("local.", "path.", "terraform.", "each.", "count.", "self.")):
        return None

    parts = ref_str.split(".")
    if parts[0] == "data":
        if len(parts) < 4:
            return None
        res_rel = ".".join(parts[:3])
        attr_path = ".".join(parts[3:])
    else:
        if len(parts) < 3:
            return None
        res_rel = ".".join(parts[:2])
        attr_path = ".".join(parts[2:])

    full_cand = f"{cur_mod_addr}.{res_rel}" if cur_mod_addr else res_rel
    if full_cand in all_addrs:
        return (full_cand, attr_path)

    # Handle single-instance or indexed lookup when ref didn't carry index or used count/for_each.
    stripped_cand = strip_indices(full_cand)
    matches = addr_by_stripped.get(stripped_cand, [])
    if len(matches) == 1:
        return (matches[0], attr_path)
    return None


def drop_last_module_segment(mod_addr: str) -> str:
    if not mod_addr:
        return ""
    parts = mod_addr.split(".")
    if len(parts) <= 2:
        return ""
    return ".".join(parts[:-2])


def build_attr_value(
    attr_name: str,
    expr_obj,
    planned_val,
    after_unknown_val,
    cur_mod_addr: str,
    cfg_modules: dict,
    mod_calls: dict,
    all_addrs: set,
    addr_by_stripped: dict,
    extra_deps: set,
):
    """
    Reconstructs a `substate` Graph IR JSON value for one configured attribute:
      - Direct single-attribute references (e.g. `vpc_id = aws_vpc.main.id` or `var.vpc_id`)
        become `{"$ref": "<node_id>", "attr": "<attr>"}` so DAG edges & cascading REPLACE work.
      - List of nested block objects recurses element-by-element.
      - Constant / evaluated values use `planned_val`.
    """
    # List of nested block expressions (e.g. `ingress`, `attribute`, `default_action`).
    if isinstance(expr_obj, list):
        if isinstance(planned_val, list):
            out_list = []
            for idx, item_expr in enumerate(expr_obj):
                p_item = planned_val[idx] if idx < len(planned_val) else {}
                u_item = (
                    after_unknown_val[idx]
                    if isinstance(after_unknown_val, list) and idx < len(after_unknown_val)
                    else {}
                )
                if isinstance(item_expr, dict):
                    item_out = {}
                    for k, sub_expr in item_expr.items():
                        pv = p_item.get(k) if isinstance(p_item, dict) else None
                        uv = u_item.get(k) if isinstance(u_item, dict) else False
                        val = build_attr_value(
                            k, sub_expr, pv, uv, cur_mod_addr, cfg_modules, mod_calls,
                            all_addrs, addr_by_stripped, extra_deps,
                        )
                        if val is not None:
                            item_out[k] = val
                    out_list.append(item_out)
                elif p_item is not None:
                    out_list.append(p_item)
            return out_list
        return planned_val

    if isinstance(expr_obj, dict):
        # Single-expression with references.
        refs = expr_obj.get("references") or []
        if refs:
            # First try exact single-ref resolution (most common: vpc_id, subnet_id, role, etc.).
            resolved_targets = []
            for r in refs:
                res = resolve_ref_target(
                    r, cur_mod_addr, cfg_modules, mod_calls, all_addrs, addr_by_stripped
                )
                if res and res not in resolved_targets:
                    resolved_targets.append(res)

            # If this attribute is a list of references (e.g., `subnets = [aws_subnet.a.id, aws_subnet.b.id]`)
            # and unknown or list-typed in planned_val:
            if isinstance(planned_val, list):
                if len(resolved_targets) == len(planned_val) and all(v is None for v in planned_val):
                    return [{"$ref": nid, "attr": attr} for nid, attr in resolved_targets]
                # If known strings, keep known list or substitute exact refs when 1-to-1.
                if len(resolved_targets) == len(planned_val) and all(
                    isinstance(v, (str, type(None))) for v in planned_val
                ):
                    return [{"$ref": nid, "attr": attr} for nid, attr in resolved_targets]
                for nid, _ in resolved_targets:
                    extra_deps.add(nid)
                return planned_val

            # Scalar direct ref: when planned_val is None/unknown OR expression has a single resource ref
            # and no template constant_value (e.g. `vpc_id = module.net.vpc_id`).
            if len(resolved_targets) == 1 and "constant_value" not in expr_obj:
                if after_unknown_val is True or planned_val is None:
                    nid, attr = resolved_targets[0]
                    return {"$ref": nid, "attr": attr}
                # Even if planned_val is known (e.g. from pre-existing state), prefer $ref if it
                # wasn't a string interpolation combining literal text (heuristically check if it's
                # a clean direct attribute ref).
                nid, attr = resolved_targets[0]
                if not isinstance(planned_val, dict):
                    return {"$ref": nid, "attr": attr}

            for nid, _ in resolved_targets:
                extra_deps.add(nid)

        if "constant_value" in expr_obj and planned_val is None:
            return expr_obj["constant_value"]

    return planned_val


def compile_hcl_to_ir(
    hcl_dir: str,
    provider_bin: str,
    account_id: str,
    region: str,
    provider_key: str,
    s3_path_style: bool,
    tofu_bin: str,
):
    hcl_dir = os.path.abspath(hcl_dir)
    if not os.path.isdir(hcl_dir):
        raise RuntimeError(f"HCL directory does not exist: {hcl_dir}")

    with tempfile.TemporaryDirectory(prefix="substate-hcl-") as tmp:
        plan_file = os.path.join(tmp, "compile.tfplan")
        empty_state = os.path.join(tmp, "empty.tfstate")

        if not os.path.isdir(os.path.join(hcl_dir, ".terraform")):
            subprocess.run(
                [tofu_bin, "init", "-input=false", "-no-color"],
                cwd=hcl_dir,
                check=True,
                stdout=sys.stderr,
                stderr=sys.stderr,
            )

        # Read-only compile plan against an empty ephemeral state: never touches real .tfstate
        # and never mutates any cloud resource.
        subprocess.run(
            [
                tofu_bin,
                "plan",
                "-refresh=false",
                "-lock=false",
                "-input=false",
                "-no-color",
                f"-state={empty_state}",
                f"-out={plan_file}",
            ],
            cwd=hcl_dir,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=sys.stderr,
        )

        show_res = subprocess.run(
            [tofu_bin, "show", "-json", plan_file],
            cwd=hcl_dir,
            check=True,
            capture_output=True,
            text=True,
        )
        plan_json = json.loads(show_res.stdout)

    planned_resources = []
    root_planned = (plan_json.get("planned_values") or {}).get("root_module")
    if root_planned:
        collect_planned_resources(root_planned, planned_resources)

    # Index after_unknown from resource_changes by exact address.
    unknown_by_addr = {}
    for rc in plan_json.get("resource_changes") or []:
        addr = rc.get("address")
        chg = rc.get("change") or {}
        if addr:
            unknown_by_addr[addr] = chg.get("after_unknown") or {}

    # Index configuration modules and resource expression definitions.
    cfg_root = (plan_json.get("configuration") or {}).get("root_module") or {}
    cfg_modules = {}
    mod_calls = {}
    collect_config_modules(cfg_root, "", cfg_modules)
    build_module_call_exprs(cfg_root, "", mod_calls)

    cfg_res_index = {}
    for mod_key, mod_cfg in cfg_modules.items():
        for r in mod_cfg.get("resources") or []:
            r_addr = r.get("address") or ""
            full_stripped = f"{mod_key}.{r_addr}" if mod_key else r_addr
            cfg_res_index[full_stripped] = r

    all_addrs = {r["address"] for r in planned_resources if r.get("address")}
    addr_by_stripped = {}
    for a in sorted(all_addrs):
        addr_by_stripped.setdefault(strip_indices(a), []).append(a)

    nodes = []
    for res in planned_resources:
        addr = res["address"]
        mode = res.get("mode", "managed")
        rtype = res["type"]
        values = res.get("values") or {}
        after_unknown = unknown_by_addr.get(addr) or {}

        cur_mod_addr, _ = split_module_and_res(addr)
        stripped_addr = strip_indices(addr)
        cfg_res = cfg_res_index.get(stripped_addr) or {}
        exprs = cfg_res.get("expressions") or {}

        extra_deps = set()
        # Include explicit depends_on from HCL configuration.
        for dep in cfg_res.get("depends_on") or []:
            dep_full = f"{cur_mod_addr}.{dep}" if cur_mod_addr else dep
            if dep_full in all_addrs:
                extra_deps.add(dep_full)
            else:
                for m in addr_by_stripped.get(strip_indices(dep_full), []):
                    extra_deps.add(m)

        node_cfg = {}
        for attr_name, expr_obj in exprs.items():
            p_val = values.get(attr_name)
            u_val = after_unknown.get(attr_name, False) if isinstance(after_unknown, dict) else False
            val = build_attr_value(
                attr_name,
                expr_obj,
                p_val,
                u_val,
                cur_mod_addr,
                cfg_modules,
                mod_calls,
                all_addrs,
                addr_by_stripped,
                extra_deps,
            )
            if val is not None:
                node_cfg[attr_name] = val

        # Remove self-deps if any.
        extra_deps.discard(addr)

        node_obj = {
            "id": addr,
            "account_id": account_id,
            "region": values.get("region") or region,
            "provider_key": provider_key,
            "type": rtype,
            "config": node_cfg,
        }
        if mode == "data":
            node_obj["kind"] = "data"
        if extra_deps:
            node_obj["depends_on"] = sorted(extra_deps)
        nodes.append(node_obj)

    prov_cfg = {"region": region}
    if s3_path_style:
        prov_cfg["s3_use_path_style"] = True

    return {
        "ir_version": 1,
        "providers": {
            provider_key: {
                "binary": provider_bin,
                "config": prov_cfg,
            }
        },
        "nodes": nodes,
    }


def main():
    p = argparse.ArgumentParser(description="Compile existing HCL/OpenTofu directory to substate Graph IR v1 JSON.")
    p.add_argument("hcl_dir", help="Path to Terraform/OpenTofu HCL directory")
    p.add_argument("--provider", required=True, help="Path to terraform-provider binary")
    p.add_argument("--account", default="111122223333", help="AWS account ID")
    p.add_argument("--region", default="us-east-1", help="Default AWS region")
    p.add_argument("--provider-key", default=None, help="Provider key (default: aws:<account>)")
    p.add_argument("--s3-path-style", action="store_true", help="Set s3_use_path_style=true in provider config")
    p.add_argument("--tofu", default="tofu", help="Path to tofu/terraform binary")
    p.add_argument("--out", default=None, help="Output JSON path (default: stdout)")
    args = p.parse_args()

    pkey = args.provider_key or f"aws:{args.account}"
    ir = compile_hcl_to_ir(
        hcl_dir=args.hcl_dir,
        provider_bin=args.provider,
        account_id=args.account,
        region=args.region,
        provider_key=pkey,
        s3_path_style=args.s3_path_style,
        tofu_bin=args.tofu,
    )
    rendered = json.dumps(ir, indent=2) + "\n"
    if args.out:
        with open(args.out, "w") as f:
            f.write(rendered)
        print(f"Compiled {len(ir['nodes'])} HCL nodes to {args.out}", file=sys.stderr)
    else:
        sys.stdout.write(rendered)


if __name__ == "__main__":
    main()
