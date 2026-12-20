package main

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/hashicorp/hcl/v2/ext/tryfunc"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"
)

// hclStdFunctions returns the standard Terraform/OpenTofu HCL2 function library backed by
// go-cty stdlib + hcl/v2 tryfunc + core encoding/network/filesystem helpers.
func hclStdFunctions(baseDir string) map[string]function.Function {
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

		// String
		"chomp":      stdlib.ChompFunc,
		"format":     stdlib.FormatFunc,
		"formatlist": stdlib.FormatListFunc,
		"indent":     stdlib.IndentFunc,
		"join":       stdlib.JoinFunc,
		"lower":      stdlib.LowerFunc,
		"regex":      stdlib.RegexFunc,
		"regexall":   stdlib.RegexAllFunc,
		"replace":    stdlib.ReplaceFunc,
		"split":      stdlib.SplitFunc,
		"strrev":     stdlib.ReverseFunc,
		"substr":     stdlib.SubstrFunc,
		"title":      stdlib.TitleFunc,
		"trim":       stdlib.TrimFunc,
		"trimprefix": stdlib.TrimPrefixFunc,
		"trimsuffix": stdlib.TrimSuffixFunc,
		"trimspace":  stdlib.TrimSpaceFunc,
		"upper":      stdlib.UpperFunc,

		// Collection
		"chunklist":       stdlib.ChunklistFunc,
		"coalesce":        stdlib.CoalesceFunc,
		"coalescelist":    stdlib.CoalesceListFunc,
		"compact":         stdlib.CompactFunc,
		"concat":          stdlib.ConcatFunc,
		"contains":        stdlib.ContainsFunc,
		"distinct":        stdlib.DistinctFunc,
		"element":         stdlib.ElementFunc,
		"flatten":         stdlib.FlattenFunc,
		"keys":            stdlib.KeysFunc,
		"length":          stdlib.LengthFunc,
		"lookup":          stdlib.LookupFunc,
		"merge":           stdlib.MergeFunc,
		"range":           stdlib.RangeFunc,
		"reverse":         stdlib.ReverseListFunc,
		"setintersection": stdlib.SetIntersectionFunc,
		"setproduct":      stdlib.SetProductFunc,
		"setsubtract":     stdlib.SetSubtractFunc,
		"setunion":        stdlib.SetUnionFunc,
		"slice":           stdlib.SliceFunc,
		"sort":            stdlib.SortFunc,
		"values":          stdlib.ValuesFunc,
		"zipmap":          stdlib.ZipmapFunc,

		// Encoding & Date/Time
		"csvdecode":  stdlib.CSVDecodeFunc,
		"jsondecode": stdlib.JSONDecodeFunc,
		"jsonencode": stdlib.JSONEncodeFunc,
		"formatdate": stdlib.FormatDateFunc,
		"timeadd":    stdlib.TimeAddFunc,

		// Error handling
		"try": tryfunc.TryFunc,
		"can": tryfunc.CanFunc,

		// Type conversions
		"tostring": typeConvertFunc(cty.String),
		"tonumber": typeConvertFunc(cty.Number),
		"tobool":   typeConvertFunc(cty.Bool),
		"tolist":   collectionConvertFunc("list"),
		"toset":    collectionConvertFunc("set"),
		"tomap":    collectionConvertFunc("map"),

		// Terraform convenience predicates & collection helpers
		"startswith":  stringPredFunc(strings.HasPrefix),
		"endswith":    stringPredFunc(strings.HasSuffix),
		"strcontains": stringPredFunc(strings.Contains),
		"one":         oneFunc(),
		"alltrue":     boolReduceFunc(true),
		"anytrue":     boolReduceFunc(false),

		// Hashing & Base64
		"base64encode": base64EncodeFunc(),
		"base64decode": base64DecodeFunc(),
		"sha256":       hashFunc("sha256"),
		"md5":          hashFunc("md5"),

		// Networking
		"cidrsubnet":  cidrSubnetFunc(),
		"cidrhost":    cidrHostFunc(),
		"cidrnetmask": cidrNetmaskFunc(),

		// Filesystem (scoped relative to module directory)
		"file":       fileReadFunc(baseDir),
		"fileexists": fileExistsFunc(baseDir),
		"abspath":    pathFunc(baseDir, "abspath"),
		"dirname":    pathFunc(baseDir, "dirname"),
		"basename":   pathFunc(baseDir, "basename"),
	}
	return fns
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

func hashFunc(alg string) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "str", Type: cty.String}},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			if alg == "md5" {
				sum := md5.Sum([]byte(args[0].AsString()))
				return cty.StringVal(hex.EncodeToString(sum[:])), nil
			}
			sum := sha256.Sum256([]byte(args[0].AsString()))
			return cty.StringVal(hex.EncodeToString(sum[:])), nil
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
			p := args[0].AsString()
			if !filepath.IsAbs(p) {
				p = filepath.Join(baseDir, p)
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return cty.NilVal, err
			}
			return cty.StringVal(string(b)), nil
		},
	})
}

func fileExistsFunc(baseDir string) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "path", Type: cty.String}},
		Type:   function.StaticReturnType(cty.Bool),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			p := args[0].AsString()
			if !filepath.IsAbs(p) {
				p = filepath.Join(baseDir, p)
			}
			_, err := os.Stat(p)
			return cty.BoolVal(err == nil), nil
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
				if !filepath.IsAbs(p) {
					p = filepath.Join(baseDir, p)
				}
				abs, err := filepath.Abs(p)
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
