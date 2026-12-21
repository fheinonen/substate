package main

import (
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/go-uuid"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/tryfunc"
	"github.com/hashicorp/hcl/v2/ext/typeexpr"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"
	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

const sensitiveMark = "sensitive"

// hclStdFunctions returns the standard Terraform/OpenTofu HCL2 function library backed by
// go-cty stdlib + hcl/v2 tryfunc + encoding/template/network/filesystem/crypto helpers.
func hclStdFunctions(baseDir string) map[string]function.Function {
	planTime := time.Now().UTC().Format(time.RFC3339)
	fns := map[string]function.Function{
		// Numeric
		"abs":      stdlib.AbsoluteFunc,
		"ceil":     stdlib.CeilFunc,
		"floor":    stdlib.FloorFunc,
		"int":      stdlib.IntFunc,
		"log":      stdlib.LogFunc,
		"max":      stdlib.MaxFunc,
		"min":      stdlib.MinFunc,
		"parseint": stdlib.ParseIntFunc,
		"pow":      stdlib.PowFunc,
		"signum":   stdlib.SignumFunc,
		"sum":      sumFunc(),

		// String
		"chomp":       stdlib.ChompFunc,
		"format":      stdlib.FormatFunc,
		"formatlist":  stdlib.FormatListFunc,
		"indent":      stdlib.IndentFunc,
		"join":        stdlib.JoinFunc,
		"lower":       stdlib.LowerFunc,
		"regex":       stdlib.RegexFunc,
		"regexall":    stdlib.RegexAllFunc,
		"replace":     stdlib.ReplaceFunc,
		"split":       stdlib.SplitFunc,
		"strrev":      stdlib.ReverseFunc,
		"substr":      stdlib.SubstrFunc,
		"title":       stdlib.TitleFunc,
		"trim":        stdlib.TrimFunc,
		"trimprefix":  stdlib.TrimPrefixFunc,
		"trimsuffix":  stdlib.TrimSuffixFunc,
		"trimspace":   stdlib.TrimSpaceFunc,
		"upper":       stdlib.UpperFunc,
		"startswith":  stringPredFunc(strings.HasPrefix),
		"endswith":    stringPredFunc(strings.HasSuffix),
		"strcontains": stringPredFunc(strings.Contains),

		// Collection
		"chunklist":       stdlib.ChunklistFunc,
		"coalesce":        coalesceFunc(),
		"coalescelist":    stdlib.CoalesceListFunc,
		"compact":         stdlib.CompactFunc,
		"concat":          stdlib.ConcatFunc,
		"contains":        stdlib.ContainsFunc,
		"distinct":        stdlib.DistinctFunc,
		"element":         stdlib.ElementFunc,
		"flatten":         stdlib.FlattenFunc,
		"index":           indexFunc(),
		"keys":            stdlib.KeysFunc,
		"length":          lengthFunc(),
		"lookup":          stdlib.LookupFunc,
		"matchkeys":       matchkeysFunc(),
		"merge":           stdlib.MergeFunc,
		"one":             oneFunc(),
		"range":           stdlib.RangeFunc,
		"reverse":         stdlib.ReverseListFunc,
		"setintersection": stdlib.SetIntersectionFunc,
		"setproduct":      stdlib.SetProductFunc,
		"setsubtract":     stdlib.SetSubtractFunc,
		"setunion":        stdlib.SetUnionFunc,
		"slice":           stdlib.SliceFunc,
		"sort":            stdlib.SortFunc,
		"transpose":       transposeFunc(),
		"values":          stdlib.ValuesFunc,
		"zipmap":          stdlib.ZipmapFunc,
		"alltrue":         boolReduceFunc(true),
		"anytrue":         boolReduceFunc(false),

		// Encoding & Date/Time
		"csvdecode":     stdlib.CSVDecodeFunc,
		"jsondecode":    stdlib.JSONDecodeFunc,
		"jsonencode":    stdlib.JSONEncodeFunc,
		"yamldecode":    yamlDecodeFunc(),
		"yamlencode":    yamlEncodeFunc(),
		"urlencode":     urlEncodeFunc(),
		"urldecode":     urlDecodeFunc(),
		"formatdate":    stdlib.FormatDateFunc,
		"timeadd":       stdlib.TimeAddFunc,
		"timecmp":       timeCmpFunc(),
		"timestamp":     timestampFunc(""),
		"plantimestamp": timestampFunc(planTime),

		// Error handling & sensitivity
		"try":             tryfunc.TryFunc,
		"can":             tryfunc.CanFunc,
		"sensitive":       sensitiveFunc(),
		"nonsensitive":    nonsensitiveFunc(),
		"issensitive":     isSensitiveFunc(),
		"ephemeralasnull": ephemeralAsNullFunc(),

		// Type conversions
		"convert":  typeexpr.ConvertFunc,
		"tostring": typeConvertFunc(cty.String),
		"tonumber": typeConvertFunc(cty.Number),
		"tobool":   typeConvertFunc(cty.Bool),
		"tolist":   collectionConvertFunc("list"),
		"toset":    collectionConvertFunc("set"),
		"tomap":    collectionConvertFunc("map"),

		// Hashing, Crypto, UUID & Base64
		"base64encode":     base64EncodeFunc(),
		"base64decode":     base64DecodeFunc(),
		"base64gzip":       base64GzipFunc(),
		"base64gunzip":     base64GunzipFunc(),
		"textencodebase64": textEncodeBase64Func(),
		"textdecodebase64": textDecodeBase64Func(),
		"base64sha256":     hashFunc("base64sha256"),
		"base64sha512":     hashFunc("base64sha512"),
		"bcrypt":           bcryptFunc(),
		"md5":              hashFunc("md5"),
		"rsadecrypt":       rsaDecryptFunc(),
		"sha1":             hashFunc("sha1"),
		"sha256":           hashFunc("sha256"),
		"sha512":           hashFunc("sha512"),
		"uuid":             uuidFunc(),
		"uuidv5":           uuidV5Func(),

		// Networking
		"cidrsubnet":   cidrSubnetFunc(),
		"cidrsubnets":  cidrSubnetsFunc(),
		"cidrhost":     cidrHostFunc(),
		"cidrnetmask":  cidrNetmaskFunc(),
		"cidrcontains": cidrContainsFunc(),

		// Filesystem (scoped relative to module directory)
		"file":             fileReadFunc(baseDir),
		"filebase64":       fileBase64Func(baseDir),
		"fileexists":       fileExistsFunc(baseDir),
		"fileset":          filesetFunc(baseDir),
		"filemd5":          fileHashFunc(baseDir, "md5"),
		"filesha1":         fileHashFunc(baseDir, "sha1"),
		"filesha256":       fileHashFunc(baseDir, "sha256"),
		"filesha512":       fileHashFunc(baseDir, "sha512"),
		"filebase64sha256": fileHashFunc(baseDir, "base64sha256"),
		"filebase64sha512": fileHashFunc(baseDir, "base64sha512"),
		"abspath":          pathFunc(baseDir, "abspath"),
		"dirname":          pathFunc(baseDir, "dirname"),
		"basename":         pathFunc(baseDir, "basename"),
		"pathexpand":       pathExpandFunc(),
	}
	// Template functions capture `fns` so templates can call all stdlib functions.
	fns["templatefile"] = templateFileFunc(baseDir, fns)
	fns["templatestring"] = templateStringFunc(fns)
	// Register OpenTofu 1.8+ `core::<name>` namespace aliases for every built-in function.
	baseNames := make([]string, 0, len(fns))
	for name := range fns {
		baseNames = append(baseNames, name)
	}
	for _, name := range baseNames {
		fns["core::"+name] = fns[name]
	}
	return fns
}

// ListHCLFunctions returns the sorted names of all registered HCL stdlib functions.
func ListHCLFunctions() []string {
	fns := hclStdFunctions(".")
	names := make([]string, 0, len(fns))
	for k := range fns {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func resolveModulePath(baseDir, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(baseDir, p)
}

func templateFileFunc(baseDir string, fns map[string]function.Function) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{
			{Name: "path", Type: cty.String},
			{Name: "vars", Type: cty.DynamicPseudoType, AllowNull: true},
		},
		Type: function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			p := resolveModulePath(baseDir, args[0].AsString())
			raw, err := os.ReadFile(p)
			if err != nil {
				return cty.NilVal, fmt.Errorf("templatefile %q: %w", p, err)
			}
			return evalHCLTemplate(string(raw), p, args[1], fns)
		},
	})
}

func templateStringFunc(fns map[string]function.Function) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{
			{Name: "template", Type: cty.String},
			{Name: "vars", Type: cty.DynamicPseudoType, AllowNull: true},
		},
		Type: function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			return evalHCLTemplate(args[0].AsString(), "<templatestring>", args[1], fns)
		},
	})
}

func evalHCLTemplate(src, filename string, varsVal cty.Value, fns map[string]function.Function) (cty.Value, error) {
	expr, diags := hclsyntax.ParseTemplate([]byte(src), filename, hcl.Pos{Line: 1, Column: 1})
	if diags.HasErrors() {
		return cty.NilVal, fmt.Errorf("parse template %s: %s", filename, diags.Error())
	}
	vars := make(map[string]cty.Value)
	if !varsVal.IsNull() && varsVal.IsKnown() {
		ty := varsVal.Type()
		if !ty.IsObjectType() && !ty.IsMapType() {
			return cty.NilVal, fmt.Errorf("template vars must be a map or object, got %s", ty.FriendlyName())
		}
		it := varsVal.ElementIterator()
		for it.Next() {
			k, v := it.Element()
			vars[k.AsString()] = v
		}
	}
	// Prevent recursive templatefile inside templates (matches Terraform/OpenTofu).
	tmplFns := make(map[string]function.Function, len(fns))
	for k, fn := range fns {
		if k == "templatefile" {
			continue
		}
		tmplFns[k] = fn
	}
	ctx := &hcl.EvalContext{
		Variables: vars,
		Functions: tmplFns,
	}
	val, diags := expr.Value(ctx)
	if diags.HasErrors() {
		return cty.NilVal, fmt.Errorf("eval template %s: %s", filename, diags.Error())
	}
	if val.Type() != cty.String {
		converted, err := convert.Convert(val, cty.String)
		if err != nil {
			return cty.NilVal, err
		}
		return converted, nil
	}
	return val, nil
}

func yamlDecodeFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "src", Type: cty.String}},
		Type: func(args []cty.Value) (cty.Type, error) {
			if !args[0].IsKnown() || args[0].IsNull() {
				return cty.DynamicPseudoType, nil
			}
			v, err := decodeYAMLToCty(args[0].AsString())
			if err != nil {
				return cty.NilType, err
			}
			return v.Type(), nil
		},
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			return decodeYAMLToCty(args[0].AsString())
		},
	})
}

func decodeYAMLToCty(src string) (cty.Value, error) {
	var raw any
	if err := yaml.Unmarshal([]byte(src), &raw); err != nil {
		return cty.NilVal, fmt.Errorf("yamldecode: %w", err)
	}
	return yamlAnyToCty(raw)
}

func yamlAnyToCty(v any) (cty.Value, error) {
	if v == nil {
		return cty.NullVal(cty.DynamicPseudoType), nil
	}
	switch x := v.(type) {
	case bool:
		return cty.BoolVal(x), nil
	case int:
		return cty.NumberIntVal(int64(x)), nil
	case int64:
		return cty.NumberIntVal(x), nil
	case uint64:
		return cty.NumberUIntVal(x), nil
	case float64:
		return cty.NumberFloatVal(x), nil
	case string:
		return cty.StringVal(x), nil
	case time.Time:
		return cty.StringVal(x.Format(time.RFC3339)), nil
	case []any:
		elems := make([]cty.Value, len(x))
		for i, item := range x {
			cv, err := yamlAnyToCty(item)
			if err != nil {
				return cty.NilVal, err
			}
			elems[i] = cv
		}
		return cty.TupleVal(elems), nil
	case map[string]any:
		m := make(map[string]cty.Value, len(x))
		for k, item := range x {
			cv, err := yamlAnyToCty(item)
			if err != nil {
				return cty.NilVal, err
			}
			m[k] = cv
		}
		return cty.ObjectVal(m), nil
	case map[any]any:
		m := make(map[string]cty.Value, len(x))
		for k, item := range x {
			cv, err := yamlAnyToCty(item)
			if err != nil {
				return cty.NilVal, err
			}
			m[fmt.Sprint(k)] = cv
		}
		return cty.ObjectVal(m), nil
	default:
		return cty.StringVal(fmt.Sprint(x)), nil
	}
}

func yamlEncodeFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "val", Type: cty.DynamicPseudoType, AllowNull: true}},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			unmarked, _ := args[0].UnmarkDeep()
			raw := ctyToPlainGo(unmarked)
			b, err := yaml.Marshal(raw)
			if err != nil {
				return cty.NilVal, fmt.Errorf("yamlencode: %w", err)
			}
			return cty.StringVal(string(b)), nil
		},
	})
}

func ctyToPlainGo(val cty.Value) any {
	if val == cty.NilVal || val.IsNull() || !val.IsKnown() {
		return nil
	}
	ty := val.Type()
	switch {
	case ty == cty.String:
		return val.AsString()
	case ty == cty.Bool:
		return val.True()
	case ty == cty.Number:
		bf := val.AsBigFloat()
		if bf.IsInt() {
			if iv, acc := bf.Int64(); acc == big.Exact {
				return iv
			}
		}
		f, _ := bf.Float64()
		return f
	case ty.IsListType() || ty.IsSetType() || ty.IsTupleType():
		elems := make([]any, 0, val.LengthInt())
		it := val.ElementIterator()
		for it.Next() {
			_, v := it.Element()
			elems = append(elems, ctyToPlainGo(v))
		}
		return elems
	case ty.IsMapType() || ty.IsObjectType():
		m := make(map[string]any, val.LengthInt())
		it := val.ElementIterator()
		for it.Next() {
			k, v := it.Element()
			m[k.AsString()] = ctyToPlainGo(v)
		}
		return m
	default:
		return CtyToJSON(val)
	}
}

func urlEncodeFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "str", Type: cty.String}},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			return cty.StringVal(url.QueryEscape(args[0].AsString())), nil
		},
	})
}

func urlDecodeFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "str", Type: cty.String}},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			s, err := url.QueryUnescape(args[0].AsString())
			if err != nil {
				return cty.NilVal, err
			}
			return cty.StringVal(s), nil
		},
	})
}

func timestampFunc(fixed string) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(_ []cty.Value, _ cty.Type) (cty.Value, error) {
			if fixed != "" {
				return cty.StringVal(fixed), nil
			}
			return cty.StringVal(time.Now().UTC().Format(time.RFC3339)), nil
		},
	})
}

func timeCmpFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{
			{Name: "timestamp_a", Type: cty.String},
			{Name: "timestamp_b", Type: cty.String},
		},
		Type: function.StaticReturnType(cty.Number),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			ta, err := time.Parse(time.RFC3339, args[0].AsString())
			if err != nil {
				return cty.NilVal, err
			}
			tb, err := time.Parse(time.RFC3339, args[1].AsString())
			if err != nil {
				return cty.NilVal, err
			}
			if ta.Before(tb) {
				return cty.NumberIntVal(-1), nil
			}
			if ta.After(tb) {
				return cty.NumberIntVal(1), nil
			}
			return cty.NumberIntVal(0), nil
		},
	})
}

func sensitiveFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "value", Type: cty.DynamicPseudoType, AllowNull: true, AllowMarked: true}},
		Type: func(args []cty.Value) (cty.Type, error) {
			return args[0].Type(), nil
		},
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			return args[0].Mark(sensitiveMark), nil
		},
	})
}

func nonsensitiveFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "value", Type: cty.DynamicPseudoType, AllowNull: true, AllowMarked: true}},
		Type: func(args []cty.Value) (cty.Type, error) {
			return args[0].Type(), nil
		},
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			v, _ := args[0].Unmark()
			return v, nil
		},
	})
}

func isSensitiveFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "value", Type: cty.DynamicPseudoType, AllowNull: true, AllowMarked: true}},
		Type:   function.StaticReturnType(cty.Bool),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			return cty.BoolVal(args[0].HasMark(sensitiveMark)), nil
		},
	})
}

func sumFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "list", Type: cty.DynamicPseudoType}},
		Type:   function.StaticReturnType(cty.Number),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			if args[0].LengthInt() == 0 {
				return cty.NilVal, fmt.Errorf("sum() cannot be called on an empty collection")
			}
			acc := cty.NumberIntVal(0)
			it := args[0].ElementIterator()
			for it.Next() {
				_, v := it.Element()
				nv, err := convert.Convert(v, cty.Number)
				if err != nil {
					return cty.NilVal, err
				}
				acc = acc.Add(nv)
			}
			return acc, nil
		},
	})
}

func lengthFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "value", Type: cty.DynamicPseudoType}},
		Type:   function.StaticReturnType(cty.Number),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			v := args[0]
			if v.Type() == cty.String {
				return stdlib.Strlen(v)
			}
			return stdlib.Length(v)
		},
	})
}

func indexFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{
			{Name: "list", Type: cty.DynamicPseudoType},
			{Name: "value", Type: cty.DynamicPseudoType, AllowNull: true},
		},
		Type: function.StaticReturnType(cty.Number),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			it := args[0].ElementIterator()
			i := int64(0)
			for it.Next() {
				_, v := it.Element()
				eq := v.Equals(args[1])
				if eq.IsKnown() && eq.True() {
					return cty.NumberIntVal(i), nil
				}
				i++
			}
			return cty.NilVal, fmt.Errorf("index(): item not found in list")
		},
	})
}

func transposeFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "values", Type: cty.Map(cty.List(cty.String))}},
		Type:   function.StaticReturnType(cty.Map(cty.List(cty.String))),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			inv := make(map[string][]string)
			it := args[0].ElementIterator()
			for it.Next() {
				k, v := it.Element()
				ks := k.AsString()
				vit := v.ElementIterator()
				for vit.Next() {
					_, elem := vit.Element()
					es := elem.AsString()
					inv[es] = append(inv[es], ks)
				}
			}
			if len(inv) == 0 {
				return cty.MapValEmpty(cty.List(cty.String)), nil
			}
			out := make(map[string]cty.Value, len(inv))
			for k, vals := range inv {
				sort.Strings(vals)
				cv := make([]cty.Value, len(vals))
				for i, s := range vals {
					cv[i] = cty.StringVal(s)
				}
				out[k] = cty.ListVal(cv)
			}
			return cty.MapVal(out), nil
		},
	})
}

func matchkeysFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{
			{Name: "values", Type: cty.List(cty.DynamicPseudoType)},
			{Name: "keys", Type: cty.List(cty.DynamicPseudoType)},
			{Name: "searchset", Type: cty.List(cty.DynamicPseudoType)},
		},
		Type: func(args []cty.Value) (cty.Type, error) {
			return args[0].Type(), nil
		},
		Impl: func(args []cty.Value, retType cty.Type) (cty.Value, error) {
			if args[0].LengthInt() != args[1].LengthInt() {
				return cty.NilVal, fmt.Errorf("matchkeys: values and keys must have the same length")
			}
			vals := args[0].AsValueSlice()
			keys := args[1].AsValueSlice()
			search := args[2].AsValueSlice()
			var matched []cty.Value
			for i, k := range keys {
				for _, s := range search {
					if eq := k.Equals(s); eq.IsKnown() && eq.True() {
						matched = append(matched, vals[i])
						break
					}
				}
			}
			if len(matched) == 0 {
				return cty.ListValEmpty(retType.ElementType()), nil
			}
			return cty.ListVal(matched), nil
		},
	})
}

func typeConvertFunc(target cty.Type) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "v", Type: cty.DynamicPseudoType, AllowNull: true}},
		Type:   function.StaticReturnType(target),
		Impl: func(args []cty.Value, retType cty.Type) (cty.Value, error) {
			return convert.Convert(args[0], target)
		},
	})
}

func collectionConvertFunc(kind string) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "v", Type: cty.DynamicPseudoType, AllowNull: true}},
		Type: func(args []cty.Value) (cty.Type, error) {
			ty := args[0].Type()
			switch kind {
			case "list":
				if ty.IsListType() || ty.IsSetType() {
					return cty.List(ty.ElementType()), nil
				}
				if ty.IsTupleType() {
					etys := ty.TupleElementTypes()
					if len(etys) == 0 {
						return cty.List(cty.DynamicPseudoType), nil
					}
					unified, _ := convert.UnifyUnsafe(etys)
					if unified == cty.NilType {
						unified = cty.DynamicPseudoType
					}
					return cty.List(unified), nil
				}
				return cty.List(cty.DynamicPseudoType), nil
			case "set":
				if ty.IsListType() || ty.IsSetType() {
					return cty.Set(ty.ElementType()), nil
				}
				if ty.IsTupleType() {
					etys := ty.TupleElementTypes()
					if len(etys) == 0 {
						return cty.Set(cty.DynamicPseudoType), nil
					}
					unified, _ := convert.UnifyUnsafe(etys)
					if unified == cty.NilType {
						unified = cty.DynamicPseudoType
					}
					return cty.Set(unified), nil
				}
				return cty.Set(cty.DynamicPseudoType), nil
			case "map":
				if ty.IsMapType() {
					return ty, nil
				}
				if ty.IsObjectType() {
					atys := ty.AttributeTypes()
					if len(atys) == 0 {
						return cty.Map(cty.DynamicPseudoType), nil
					}
					slice := make([]cty.Type, 0, len(atys))
					for _, t := range atys {
						slice = append(slice, t)
					}
					unified, _ := convert.UnifyUnsafe(slice)
					if unified == cty.NilType {
						unified = cty.DynamicPseudoType
					}
					return cty.Map(unified), nil
				}
				return cty.Map(cty.DynamicPseudoType), nil
			}
			return cty.DynamicPseudoType, nil
		},
		Impl: func(args []cty.Value, retType cty.Type) (cty.Value, error) {
			return convert.Convert(args[0], retType)
		},
	})
}

func stringPredFunc(fn func(string, string) bool) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{
			{Name: "str", Type: cty.String},
			{Name: "sub", Type: cty.String},
		},
		Type: function.StaticReturnType(cty.Bool),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			return cty.BoolVal(fn(args[0].AsString(), args[1].AsString())), nil
		},
	})
}

func oneFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "list", Type: cty.DynamicPseudoType, AllowNull: true}},
		Type: func(args []cty.Value) (cty.Type, error) {
			ty := args[0].Type()
			if ty.IsListType() || ty.IsSetType() {
				return ty.ElementType(), nil
			}
			if ty.IsTupleType() && len(ty.TupleElementTypes()) > 0 {
				return ty.TupleElementTypes()[0], nil
			}
			return cty.DynamicPseudoType, nil
		},
		Impl: func(args []cty.Value, retType cty.Type) (cty.Value, error) {
			if args[0].IsNull() || args[0].LengthInt() == 0 {
				return cty.NullVal(retType), nil
			}
			if args[0].LengthInt() > 1 {
				return cty.NilVal, fmt.Errorf("one() requires a collection with at most 1 element, got %d", args[0].LengthInt())
			}
			it := args[0].ElementIterator()
			it.Next()
			_, v := it.Element()
			return v, nil
		},
	})
}

func boolReduceFunc(all bool) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "list", Type: cty.List(cty.Bool)}},
		Type:   function.StaticReturnType(cty.Bool),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			it := args[0].ElementIterator()
			for it.Next() {
				_, v := it.Element()
				if all && !v.True() {
					return cty.False, nil
				}
				if !all && v.True() {
					return cty.True, nil
				}
			}
			return cty.BoolVal(all), nil
		},
	})
}

func base64EncodeFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "str", Type: cty.String}},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			return cty.StringVal(base64.StdEncoding.EncodeToString([]byte(args[0].AsString()))), nil
		},
	})
}

func base64DecodeFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "str", Type: cty.String}},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			b, err := base64.StdEncoding.DecodeString(args[0].AsString())
			if err != nil {
				return cty.NilVal, err
			}
			return cty.StringVal(string(b)), nil
		},
	})
}

func base64GzipFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "str", Type: cty.String}},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			if _, err := zw.Write([]byte(args[0].AsString())); err != nil {
				return cty.NilVal, err
			}
			if err := zw.Close(); err != nil {
				return cty.NilVal, err
			}
			return cty.StringVal(base64.StdEncoding.EncodeToString(buf.Bytes())), nil
		},
	})
}

func computeHash(alg string, data []byte) string {
	switch alg {
	case "md5":
		sum := md5.Sum(data)
		return hex.EncodeToString(sum[:])
	case "sha1":
		sum := sha1.Sum(data)
		return hex.EncodeToString(sum[:])
	case "sha512":
		sum := sha512.Sum512(data)
		return hex.EncodeToString(sum[:])
	case "base64sha256":
		sum := sha256.Sum256(data)
		return base64.StdEncoding.EncodeToString(sum[:])
	case "base64sha512":
		sum := sha512.Sum512(data)
		return base64.StdEncoding.EncodeToString(sum[:])
	default:
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
}

func hashFunc(alg string) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "str", Type: cty.String}},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			return cty.StringVal(computeHash(alg, []byte(args[0].AsString()))), nil
		},
	})
}

func uuidFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(_ []cty.Value, _ cty.Type) (cty.Value, error) {
			u, err := uuid.GenerateUUID()
			if err != nil {
				return cty.NilVal, err
			}
			return cty.StringVal(u), nil
		},
	})
}

func uuidV5Func() function.Function {
	nsMap := map[string]string{
		"dns":  "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
		"url":  "6ba7b811-9dad-11d1-80b4-00c04fd430c8",
		"oid":  "6ba7b812-9dad-11d1-80b4-00c04fd430c8",
		"x500": "6ba7b814-9dad-11d1-80b4-00c04fd430c8",
	}
	return function.New(&function.Spec{
		Params: []function.Parameter{
			{Name: "namespace", Type: cty.String},
			{Name: "name", Type: cty.String},
		},
		Type: function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			nsStr := strings.ToLower(strings.TrimSpace(args[0].AsString()))
			if mapped, ok := nsMap[nsStr]; ok {
				nsStr = mapped
			}
			nsBytes, err := uuid.ParseUUID(nsStr)
			if err != nil {
				return cty.NilVal, fmt.Errorf("uuidv5 invalid namespace %q: %w", args[0].AsString(), err)
			}
			h := sha1.New()
			h.Write(nsBytes)
			h.Write([]byte(args[1].AsString()))
			sum := h.Sum(nil)[:16]
			sum[6] = (sum[6] & 0x0f) | 0x50 // version 5
			sum[8] = (sum[8] & 0x3f) | 0x80 // RFC 4122 variant
			u, err := uuid.FormatUUID(sum)
			if err != nil {
				return cty.NilVal, err
			}
			return cty.StringVal(u), nil
		},
	})
}

func cidrSubnetFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{
			{Name: "prefix", Type: cty.String},
			{Name: "newbits", Type: cty.Number},
			{Name: "netnum", Type: cty.Number},
		},
		Type: function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			_, network, err := net.ParseCIDR(args[0].AsString())
			if err != nil {
				return cty.NilVal, err
			}
			newbits, _ := args[1].AsBigFloat().Int64()
			netnum, _ := args[2].AsBigFloat().Int64()
			ones, bits := network.Mask.Size()
			newOnes := ones + int(newbits)
			if newOnes > bits || newbits < 0 {
				return cty.NilVal, fmt.Errorf("cidrsubnet: invalid newbits %d for /%d", newbits, ones)
			}
			ipInt := new(big.Int).SetBytes(network.IP)
			shift := uint(bits - newOnes)
			offset := new(big.Int).Lsh(big.NewInt(netnum), shift)
			ipInt.Add(ipInt, offset)
			b := ipInt.Bytes()
			full := make([]byte, bits/8)
			if len(b) <= len(full) {
				copy(full[len(full)-len(b):], b)
			}
			return cty.StringVal(fmt.Sprintf("%s/%d", net.IP(full).String(), newOnes)), nil
		},
	})
}

func cidrSubnetsFunc() function.Function {
	return function.New(&function.Spec{
		Params:   []function.Parameter{{Name: "prefix", Type: cty.String}},
		VarParam: &function.Parameter{Name: "newbits", Type: cty.Number},
		Type:     function.StaticReturnType(cty.List(cty.String)),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			_, network, err := net.ParseCIDR(args[0].AsString())
			if err != nil {
				return cty.NilVal, err
			}
			ones, bits := network.Mask.Size()
			cur := new(big.Int).SetBytes(network.IP)
			limit := new(big.Int).Add(cur, new(big.Int).Lsh(big.NewInt(1), uint(bits-ones)))
			results := make([]cty.Value, 0, len(args)-1)
			for _, nbVal := range args[1:] {
				nb, _ := nbVal.AsBigFloat().Int64()
				newOnes := ones + int(nb)
				if nb < 0 || newOnes > bits {
					return cty.NilVal, fmt.Errorf("cidrsubnets: invalid newbits %d for /%d", nb, ones)
				}
				size := new(big.Int).Lsh(big.NewInt(1), uint(bits-newOnes))
				// Align `cur` up to a multiple of `size`.
				rem := new(big.Int).Mod(cur, size)
				if rem.Sign() != 0 {
					cur.Add(cur, new(big.Int).Sub(size, rem))
				}
				next := new(big.Int).Add(cur, size)
				if next.Cmp(limit) > 0 {
					return cty.NilVal, fmt.Errorf("cidrsubnets: not enough address space in %s", args[0].AsString())
				}
				b := cur.Bytes()
				full := make([]byte, bits/8)
				if len(b) <= len(full) {
					copy(full[len(full)-len(b):], b)
				}
				results = append(results, cty.StringVal(fmt.Sprintf("%s/%d", net.IP(full).String(), newOnes)))
				cur = next
			}
			if len(results) == 0 {
				return cty.ListValEmpty(cty.String), nil
			}
			return cty.ListVal(results), nil
		},
	})
}

func cidrHostFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{
			{Name: "prefix", Type: cty.String},
			{Name: "hostnum", Type: cty.Number},
		},
		Type: function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			_, network, err := net.ParseCIDR(args[0].AsString())
			if err != nil {
				return cty.NilVal, err
			}
			hostnum, _ := args[1].AsBigFloat().Int64()
			_, bits := network.Mask.Size()
			ipInt := new(big.Int).SetBytes(network.IP)
			ipInt.Add(ipInt, big.NewInt(hostnum))
			b := ipInt.Bytes()
			full := make([]byte, bits/8)
			if len(b) <= len(full) {
				copy(full[len(full)-len(b):], b)
			}
			return cty.StringVal(net.IP(full).String()), nil
		},
	})
}

func cidrNetmaskFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "prefix", Type: cty.String}},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			_, network, err := net.ParseCIDR(args[0].AsString())
			if err != nil {
				return cty.NilVal, err
			}
			return cty.StringVal(net.IP(network.Mask).String()), nil
		},
	})
}

func fileReadFunc(baseDir string) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "path", Type: cty.String}},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			b, err := os.ReadFile(resolveModulePath(baseDir, args[0].AsString()))
			if err != nil {
				return cty.NilVal, err
			}
			return cty.StringVal(string(b)), nil
		},
	})
}

func fileBase64Func(baseDir string) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "path", Type: cty.String}},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			b, err := os.ReadFile(resolveModulePath(baseDir, args[0].AsString()))
			if err != nil {
				return cty.NilVal, err
			}
			return cty.StringVal(base64.StdEncoding.EncodeToString(b)), nil
		},
	})
}

func fileHashFunc(baseDir, alg string) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "path", Type: cty.String}},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			b, err := os.ReadFile(resolveModulePath(baseDir, args[0].AsString()))
			if err != nil {
				return cty.NilVal, err
			}
			return cty.StringVal(computeHash(alg, b)), nil
		},
	})
}

func fileExistsFunc(baseDir string) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "path", Type: cty.String}},
		Type:   function.StaticReturnType(cty.Bool),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			_, err := os.Stat(resolveModulePath(baseDir, args[0].AsString()))
			return cty.BoolVal(err == nil), nil
		},
	})
}

// globToRegex converts a Terraform fileset glob pattern (supporting `*`, `?`, `**`) to a regexp.
func globToRegex(pattern string) (*regexp.Regexp, error) {
	pattern = filepath.ToSlash(pattern)
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '*':
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				if i+2 < len(pattern) && pattern[i+2] == '/' {
					b.WriteString("(?:.*/)?")
					i += 2
				} else {
					b.WriteString(".*")
					i++
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(pattern[i])))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

func filesetFunc(baseDir string) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{
			{Name: "path", Type: cty.String},
			{Name: "pattern", Type: cty.String},
		},
		Type: function.StaticReturnType(cty.Set(cty.String)),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			root := resolveModulePath(baseDir, args[0].AsString())
			re, err := globToRegex(args[1].AsString())
			if err != nil {
				return cty.NilVal, fmt.Errorf("fileset invalid pattern %q: %w", args[1].AsString(), err)
			}
			var matches []string
			err = filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
				if werr != nil {
					if os.IsNotExist(werr) {
						return nil
					}
					return werr
				}
				if d.IsDir() {
					return nil
				}
				rel, rerr := filepath.Rel(root, p)
				if rerr != nil {
					return nil
				}
				relSlash := path.Clean(filepath.ToSlash(rel))
				if re.MatchString(relSlash) {
					matches = append(matches, relSlash)
				}
				return nil
			})
			if err != nil {
				return cty.NilVal, err
			}
			if len(matches) == 0 {
				return cty.SetValEmpty(cty.String), nil
			}
			sort.Strings(matches)
			vals := make([]cty.Value, len(matches))
			for i, m := range matches {
				vals[i] = cty.StringVal(m)
			}
			return cty.SetVal(vals), nil
		},
	})
}

func pathFunc(baseDir, op string) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "path", Type: cty.String}},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			p := args[0].AsString()
			switch op {
			case "abspath":
				abs, err := filepath.Abs(resolveModulePath(baseDir, p))
				if err != nil {
					return cty.NilVal, err
				}
				return cty.StringVal(abs), nil
			case "dirname":
				return cty.StringVal(filepath.Dir(p)), nil
			case "basename":
				return cty.StringVal(filepath.Base(p)), nil
			}
			return cty.StringVal(p), nil
		},
	})
}

func base64GunzipFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "str", Type: cty.String}},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			raw, err := base64.StdEncoding.DecodeString(args[0].AsString())
			if err != nil {
				return cty.NilVal, fmt.Errorf("base64gunzip decode: %w", err)
			}
			gr, err := gzip.NewReader(bytes.NewReader(raw))
			if err != nil {
				return cty.NilVal, fmt.Errorf("base64gunzip reader: %w", err)
			}
			defer gr.Close()
			out, err := io.ReadAll(gr)
			if err != nil {
				return cty.NilVal, fmt.Errorf("base64gunzip read: %w", err)
			}
			return cty.StringVal(string(out)), nil
		},
	})
}

func textEncodeBase64Func() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{
			{Name: "string", Type: cty.String},
			{Name: "encoding", Type: cty.String},
		},
		Type: function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			enc := strings.ToUpper(strings.TrimSpace(args[1].AsString()))
			s := args[0].AsString()
			switch enc {
			case "UTF-8", "UTF8":
				return cty.StringVal(base64.StdEncoding.EncodeToString([]byte(s))), nil
			case "UTF-16LE":
				var buf bytes.Buffer
				for _, r := range s {
					u := uint16(r)
					buf.WriteByte(byte(u))
					buf.WriteByte(byte(u >> 8))
				}
				return cty.StringVal(base64.StdEncoding.EncodeToString(buf.Bytes())), nil
			default:
				return cty.NilVal, fmt.Errorf("textencodebase64: unsupported encoding %q", args[1].AsString())
			}
		},
	})
}

func textDecodeBase64Func() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{
			{Name: "string", Type: cty.String},
			{Name: "encoding", Type: cty.String},
		},
		Type: function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			raw, err := base64.StdEncoding.DecodeString(args[0].AsString())
			if err != nil {
				return cty.NilVal, err
			}
			enc := strings.ToUpper(strings.TrimSpace(args[1].AsString()))
			switch enc {
			case "UTF-8", "UTF8":
				return cty.StringVal(string(raw)), nil
			case "UTF-16LE":
				if len(raw)%2 != 0 {
					return cty.NilVal, fmt.Errorf("textdecodebase64: odd byte length for UTF-16LE")
				}
				runes := make([]rune, 0, len(raw)/2)
				for i := 0; i < len(raw); i += 2 {
					runes = append(runes, rune(uint16(raw[i])|uint16(raw[i+1])<<8))
				}
				return cty.StringVal(string(runes)), nil
			default:
				return cty.NilVal, fmt.Errorf("textdecodebase64: unsupported encoding %q", args[1].AsString())
			}
		},
	})
}

func cidrContainsFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{
			{Name: "containing_prefix", Type: cty.String},
			{Name: "contained_ip_or_prefix", Type: cty.String},
		},
		Type: function.StaticReturnType(cty.Bool),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			_, outer, err := net.ParseCIDR(args[0].AsString())
			if err != nil {
				return cty.NilVal, fmt.Errorf("cidrcontains invalid outer prefix: %w", err)
			}
			target := args[1].AsString()
			if strings.Contains(target, "/") {
				ip, inner, err := net.ParseCIDR(target)
				if err != nil {
					return cty.NilVal, fmt.Errorf("cidrcontains invalid inner prefix: %w", err)
				}
				outerOnes, outerBits := outer.Mask.Size()
				innerOnes, innerBits := inner.Mask.Size()
				if outerBits != innerBits {
					return cty.False, nil
				}
				return cty.BoolVal(innerOnes >= outerOnes && outer.Contains(ip)), nil
			}
			ip := net.ParseIP(target)
			if ip == nil {
				return cty.NilVal, fmt.Errorf("cidrcontains invalid IP %q", target)
			}
			return cty.BoolVal(outer.Contains(ip)), nil
		},
	})
}

func pathExpandFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "path", Type: cty.String}},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			p := args[0].AsString()
			if p == "~" || strings.HasPrefix(p, "~/") {
				home, err := os.UserHomeDir()
				if err != nil {
					return cty.NilVal, err
				}
				if p == "~" {
					return cty.StringVal(home), nil
				}
				return cty.StringVal(filepath.Join(home, p[2:])), nil
			}
			return cty.StringVal(p), nil
		},
	})
}

func ephemeralAsNullFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "val", Type: cty.DynamicPseudoType, AllowNull: true, AllowMarked: true}},
		Type: func(args []cty.Value) (cty.Type, error) {
			return args[0].Type(), nil
		},
		Impl: func(args []cty.Value, retType cty.Type) (cty.Value, error) {
			v := args[0]
			if v.HasMark("ephemeral") {
				return cty.NullVal(retType), nil
			}
			return v, nil
		},
	})
}

func coalesceFunc() function.Function {
	return function.New(&function.Spec{
		VarParam: &function.Parameter{
			Name:             "vals",
			Type:             cty.DynamicPseudoType,
			AllowNull:        true,
			AllowDynamicType: true,
		},
		Type: func(args []cty.Value) (cty.Type, error) {
			if len(args) == 0 {
				return cty.NilType, fmt.Errorf("coalesce requires at least one argument")
			}
			types := make([]cty.Type, 0, len(args))
			for _, a := range args {
				if a.IsNull() {
					continue
				}
				if a.IsKnown() && a.Type() == cty.String && a.AsString() == "" {
					continue
				}
				types = append(types, a.Type())
			}
			if len(types) == 0 {
				return cty.DynamicPseudoType, nil
			}
			t, _ := convert.UnifyUnsafe(types)
			if t == cty.NilType {
				return cty.DynamicPseudoType, nil
			}
			return t, nil
		},
		Impl: func(args []cty.Value, retType cty.Type) (cty.Value, error) {
			for _, a := range args {
				if !a.IsKnown() {
					return cty.UnknownVal(retType), nil
				}
				if a.IsNull() {
					continue
				}
				if a.Type() == cty.String && a.AsString() == "" {
					continue
				}
				if retType != cty.DynamicPseudoType {
					if conv, err := convert.Convert(a, retType); err == nil {
						return conv, nil
					}
				}
				return a, nil
			}
			return cty.NilVal, fmt.Errorf("coalesce: no non-null, non-empty-string arguments")
		},
	})
}

func bcryptFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{
			{Name: "str", Type: cty.String},
		},
		VarParam: &function.Parameter{
			Name: "cost",
			Type: cty.Number,
		},
		Type: function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			cost := bcrypt.DefaultCost
			if len(args) > 2 {
				return cty.NilVal, fmt.Errorf("bcrypt: expected at most 2 arguments, got %d", len(args))
			}
			if len(args) == 2 {
				c, _ := args[1].AsBigFloat().Int64()
				cost = int(c)
			}
			hash, err := bcrypt.GenerateFromPassword([]byte(args[0].AsString()), cost)
			if err != nil {
				return cty.NilVal, fmt.Errorf("bcrypt: %w", err)
			}
			return cty.StringVal(string(hash)), nil
		},
	})
}

func rsaDecryptFunc() function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{
			{Name: "ciphertext", Type: cty.String},
			{Name: "privatekey", Type: cty.String},
		},
		Type: function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			cipherBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(args[0].AsString()))
			if err != nil {
				return cty.NilVal, fmt.Errorf("rsadecrypt: invalid base64 ciphertext: %w", err)
			}
			block, _ := pem.Decode([]byte(args[1].AsString()))
			if block == nil {
				return cty.NilVal, fmt.Errorf("rsadecrypt: failed to decode PEM private key")
			}
			var privKey *rsa.PrivateKey
			if k, err1 := x509.ParsePKCS1PrivateKey(block.Bytes); err1 == nil {
				privKey = k
			} else if kAny, err2 := x509.ParsePKCS8PrivateKey(block.Bytes); err2 == nil {
				k, ok := kAny.(*rsa.PrivateKey)
				if !ok {
					return cty.NilVal, fmt.Errorf("rsadecrypt: PKCS#8 key is not an RSA private key")
				}
				privKey = k
			} else {
				return cty.NilVal, fmt.Errorf("rsadecrypt: parse RSA private key: %w", err1)
			}
			plain, err := rsa.DecryptPKCS1v15(rand.Reader, privKey, cipherBytes)
			if err != nil {
				return cty.NilVal, fmt.Errorf("rsadecrypt: decrypt failed: %w", err)
			}
			return cty.StringVal(string(plain)), nil
		},
	})
}
