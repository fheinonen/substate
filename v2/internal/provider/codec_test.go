package provider

import (
	"testing"

	"github.com/zclconf/go-cty/cty"
	ctymsgpack "github.com/zclconf/go-cty/cty/msgpack"
)

func TestTypedNilMapEncodesAsCtyNullVal(t *testing.T) {
	sc := &unifiedSchema{
		ty: cty.Object(map[string]cty.Type{
			"id":         cty.String,
			"cidr_block": cty.String,
		}),
		block: &unifiedBlock{
			attrs: map[string]*unifiedAttr{
				"id":         {name: "id", ty: cty.String, computed: true},
				"cidr_block": {name: "cidr_block", ty: cty.String, required: true},
			},
			blocks: map[string]*unifiedNestedBlock{},
		},
	}

	// Regression guard: passing a typed nil map[string]any into encodeBlockMsgPack
	// (as happens for PriorState on CREATE or PlannedState/Config on DELETE) MUST
	// produce cty.NullVal, NOT an all-null non-null object.
	var nilMap map[string]any
	mp, err := encodeBlockMsgPack(nilMap, sc)
	if err != nil {
		t.Fatalf("encodeBlockMsgPack(typed nil): %v", err)
	}
	cv, err := ctymsgpack.Unmarshal(mp, sc.ty)
	if err != nil {
		t.Fatalf("unmarshal msgpack: %v", err)
	}
	if !cv.IsNull() {
		t.Fatalf("expected cty.NullVal for typed nil map, got %#v", cv)
	}
}

func TestProposedNewMarksComputedOnlyAsUnknownOnCreate(t *testing.T) {
	sc := &unifiedSchema{
		ty: cty.Object(map[string]cty.Type{
			"id":     cty.String,
			"result": cty.String,
			"length": cty.Number,
		}),
		block: &unifiedBlock{
			attrs: map[string]*unifiedAttr{
				"id":     {name: "id", ty: cty.String, computed: true},
				"result": {name: "result", ty: cty.String, computed: true, sensitive: true},
				"length": {name: "length", ty: cty.Number, required: true},
			},
			blocks: map[string]*unifiedNestedBlock{},
		},
	}

	prop := computeProposedUnified(nil, map[string]any{"length": 24}, sc)
	if !isUnknownSentinel(prop["id"]) || !isUnknownSentinel(prop["result"]) {
		t.Fatalf("expected Computed-only attrs to be Unknown on CREATE, got %#v", prop)
	}

	mp, err := encodeBlockMsgPack(prop, sc)
	if err != nil {
		t.Fatalf("encode proposed: %v", err)
	}
	cv, err := ctymsgpack.Unmarshal(mp, sc.ty)
	if err != nil {
		t.Fatalf("unmarshal proposed: %v", err)
	}
	if cv.GetAttr("result").IsKnown() {
		t.Fatalf("expected cty.UnknownVal for result, got known value %#v", cv.GetAttr("result"))
	}
}
