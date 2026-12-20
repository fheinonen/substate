package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCompileHCLMultiModuleForEachCountDynamicRefs(t *testing.T) {
	root := t.TempDir()
	modDir := filepath.Join(root, "modules", "network")
	if err := os.MkdirAll(modDir, 0o755); err != nil {
		t.Fatal(err)
	}

	modTF := `
variable "region" { type = string }
variable "env"    { type = string }
variable "cidr"   { type = string }
variable "ports"  { default = [80, 443] }

locals {
  slug = "${var.region}-${var.env}"
  common_tags = {
    Env    = var.env
    Region = var.region
  }
}

resource "aws_vpc" "this" {
  region     = var.region
  cidr_block = var.cidr
  tags       = merge(local.common_tags, { Name = "vpc-${local.slug}" })
}

resource "aws_subnet" "pub" {
  count             = 2
  region            = var.region
  vpc_id            = aws_vpc.this.id
  cidr_block        = cidrsubnet(var.cidr, 8, count.index + 1)
  availability_zone = "${var.region}a"
  tags              = merge(local.common_tags, { Name = "sub-${local.slug}-${count.index}" })
}

resource "aws_security_group" "app" {
  region = var.region
  name   = "sg-${local.slug}"
  vpc_id = aws_vpc.this.id

  dynamic "ingress" {
    for_each = var.ports
    content {
      from_port = ingress.value
      to_port   = ingress.value
      protocol  = "tcp"
    }
  }
}

output "vpc_id" {
  value = aws_vpc.this.id
}

output "first_subnet_id" {
  value = aws_subnet.pub[0].id
}
`
	if err := os.WriteFile(filepath.Join(modDir, "main.tf"), []byte(modTF), 0o644); err != nil {
		t.Fatal(err)
	}

	rootTF := `
variable "owner" { default = "platform" }

locals {
  stacks = {
    "eu-north-1/dev"  = { region = "eu-north-1", env = "dev",  cidr = "10.10.0.0/16" }
    "us-east-1/prod"  = { region = "us-east-1",  env = "prod", cidr = "10.20.0.0/16" }
  }
}

module "net" {
  for_each = local.stacks
  source   = "./modules/network"
  region   = each.value.region
  env      = each.value.env
  cidr     = each.value.cidr
}

data "aws_organizations_organization" "main" {}

resource "aws_organizations_organizational_unit" "ou" {
  name      = "workloads-${var.owner}"
  parent_id = data.aws_organizations_organization.main.roots[0].id
  depends_on = [module.net]
}

resource "aws_ssm_parameter" "prod_vpc" {
  region = "us-east-1"
  name   = "/prod/vpc-id"
  type   = "String"
  value  = module.net["us-east-1/prod"].vpc_id
}

resource "aws_iam_role" "worker" {
  name = "worker-${var.owner}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}
`
	if err := os.WriteFile(filepath.Join(root, "main.tf"), []byte(rootTF), 0o644); err != nil {
		t.Fatal(err)
	}

	raw, count, err := CompileHCLDir(CompileHCLParams{
		Dir:         root,
		ProviderBin: "/usr/local/bin/testprovider",
		AccountID:   "111122223333",
		Region:      "eu-north-1",
		Vars:        map[string]string{"owner": "core"},
	})
	if err != nil {
		t.Fatalf("CompileHCLDir failed: %v", err)
	}
	// Expected: 2 stacks * (1 vpc + 2 subnets + 1 sg) = 8 + 1 data + 1 ou + 1 ssm + 1 iam = 12 nodes
	if count != 12 {
		t.Fatalf("expected 12 compiled nodes, got %d\n%s", count, string(raw))
	}

	var doc irDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal IR: %v", err)
	}
	byID := make(map[string]irNode, len(doc.Nodes))
	for _, n := range doc.Nodes {
		byID[n.ID] = n
	}

	// Verify cross-module output $ref propagation!
	ssm, ok := byID["aws_ssm_parameter.prod_vpc"]
	if !ok {
		t.Fatalf("missing aws_ssm_parameter.prod_vpc")
	}
	refObj, ok := ssm.Config["value"].(map[string]any)
	if !ok || refObj["$ref"] != `module.net["us-east-1/prod"].aws_vpc.this` || refObj["attr"] != "id" {
		t.Fatalf("expected cross-module $ref to prod VPC id, got %#v", ssm.Config["value"])
	}

	// Verify cidrsubnet + count index + VPC $ref!
	sub1, ok := byID[`module.net["eu-north-1/dev"].aws_subnet.pub[1]`]
	if !ok {
		t.Fatalf("missing module.net[\"eu-north-1/dev\"].aws_subnet.pub[1]")
	}
	if sub1.Config["cidr_block"] != "10.10.2.0/24" {
		t.Fatalf("expected cidrsubnet 10.10.2.0/24, got %v", sub1.Config["cidr_block"])
	}
	subRef, ok := sub1.Config["vpc_id"].(map[string]any)
	if !ok || subRef["$ref"] != `module.net["eu-north-1/dev"].aws_vpc.this` || subRef["attr"] != "id" {
		t.Fatalf("expected subnet vpc_id $ref, got %#v", sub1.Config["vpc_id"])
	}

	// Verify dynamic block expansion!
	sg := byID[`module.net["us-east-1/prod"].aws_security_group.app`]
	ing, ok := sg.Config["ingress"].([]any)
	if !ok || len(ing) != 2 {
		t.Fatalf("expected 2 dynamic ingress blocks, got %#v", sg.Config["ingress"])
	}

	// Verify deep data source indexed $ref (roots[0].id) + --var override + depends_on = [module.net]!
	ou := byID["aws_organizations_organizational_unit.ou"]
	if ou.Config["name"] != "workloads-core" {
		t.Fatalf("expected --var override workloads-core, got %v", ou.Config["name"])
	}
	ouRef, ok := ou.Config["parent_id"].(map[string]any)
	if !ok || ouRef["$ref"] != "data.aws_organizations_organization.main" || ouRef["attr"] != "roots[0].id" {
		t.Fatalf("expected data roots[0].id $ref, got %#v", ou.Config["parent_id"])
	}
	if len(ou.DependsOn) != 8 {
		t.Fatalf("expected depends_on=[module.net] to expand to 8 child nodes, got %d", len(ou.DependsOn))
	}
}

func TestCompileHCLScale504ResourcesSpeed(t *testing.T) {
	root := t.TempDir()
	modDir := filepath.Join(root, "modules", "regional_env")
	if err := os.MkdirAll(modDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Same 24-resource module × 21 (7 regions × 3 envs) = 504 resources as bench-7region-504res.sh!
	modTF := `
variable "region" { type = string }
variable "env"    { type = string }
variable "octet"  { type = number }

locals {
  slug = "${var.region}-${var.env}"
  tags = { Region = var.region, Env = var.env }
}

resource "aws_vpc" "this" {
  region     = var.region
  cidr_block = "10.${var.octet}.0.0/16"
  tags       = merge(local.tags, { Name = "vpc-${local.slug}" })
}

resource "aws_subnet" "sub" {
  count      = 10
  region     = var.region
  vpc_id     = aws_vpc.this.id
  cidr_block = cidrsubnet("10.${var.octet}.0.0/16", 8, count.index + 1)
  tags       = local.tags
}

resource "aws_route_table" "rt" {
  count  = 3
  region = var.region
  vpc_id = aws_vpc.this.id
  tags   = local.tags
}

resource "aws_route_table_association" "rta" {
  count          = 10
  region         = var.region
  subnet_id      = aws_subnet.sub[count.index].id
  route_table_id = aws_route_table.rt[0].id
}
`
	if err := os.WriteFile(filepath.Join(modDir, "main.tf"), []byte(modTF), 0o644); err != nil {
		t.Fatal(err)
	}
	rootTF := `
locals {
  regions = ["eu-north-1", "eu-west-1", "eu-central-1", "us-east-1", "us-west-2", "ap-southeast-1", "ap-northeast-1"]
  envs    = ["dev", "staging", "prod"]
  matrix  = merge([
    for ri, r in local.regions : {
      for ei, e in local.envs :
        "${r}/${e}" => { region = r, env = e, octet = 10 + ri * 3 + ei }
    }
  ]...)
}

module "stack" {
  for_each = local.matrix
  source   = "./modules/regional_env"
  region   = each.value.region
  env      = each.value.env
  octet    = each.value.octet
}
`
	if err := os.WriteFile(filepath.Join(root, "main.tf"), []byte(rootTF), 0o644); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	_, count, err := CompileHCLDir(CompileHCLParams{
		Dir:         root,
		ProviderBin: "/usr/local/bin/testprovider",
		AccountID:   "111122223333",
		Region:      "eu-north-1",
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("CompileHCLDir 504-res failed: %v", err)
	}
	if count != 504 {
		t.Fatalf("expected 504 resources, got %d", count)
	}
	t.Logf("Native Go HCL2 compiled 504 multi-module resources across 7 regions x 3 envs in %s", elapsed)
	if elapsed > 2*time.Second {
		t.Fatalf("expected native HCL compilation < 2s, took %s", elapsed)
	}
}

func TestCompileHCLInterpolatedRefsAndJsonencode(t *testing.T) {
	root := t.TempDir()
	tf := `
resource "aws_s3_bucket" "app" {
  bucket = "demo-app"
  tags   = { Owner = "platform" }
}

resource "aws_s3_bucket_policy" "app" {
  bucket = aws_s3_bucket.app.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Resource = "${aws_s3_bucket.app.arn}/*"
    }]
  })
}
`
	if err := os.WriteFile(filepath.Join(root, "main.tf"), []byte(tf), 0o644); err != nil {
		t.Fatal(err)
	}

	raw, count, err := CompileHCLDir(CompileHCLParams{
		Dir:         root,
		ProviderBin: "/usr/local/bin/testprovider",
		AccountID:   "111122223333",
		Region:      "eu-north-1",
	})
	if err != nil {
		t.Fatalf("CompileHCLDir failed: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected 2 nodes, got %d", count)
	}

	var doc struct {
		Nodes []struct {
			ID     string         `json:"id"`
			Config map[string]any `json:"config"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var polCfg map[string]any
	for _, n := range doc.Nodes {
		if n.ID == "aws_s3_bucket_policy.app" {
			polCfg = n.Config
		}
	}
	if polCfg == nil {
		t.Fatalf("missing aws_s3_bucket_policy.app node")
	}
	bRef, ok := polCfg["bucket"].(map[string]any)
	if !ok || bRef["$ref"] != "aws_s3_bucket.app" || bRef["attr"] != "id" {
		t.Fatalf("expected direct $ref for bucket, got %#v", polCfg["bucket"])
	}
	pConcat, ok := polCfg["policy"].(map[string]any)
	if !ok {
		t.Fatalf("expected $concat map for policy, got %#v", polCfg["policy"])
	}
	parts, ok := pConcat["$concat"].([]any)
	if !ok || len(parts) != 3 {
		t.Fatalf("expected 3 parts in $concat (prefix, $ref, suffix), got %#v", pConcat["$concat"])
	}
	refPart, ok := parts[1].(map[string]any)
	if !ok || refPart["$ref"] != "aws_s3_bucket.app" || refPart["attr"] != "arn" {
		t.Fatalf("expected middle $concat part to be $ref arn, got %#v", parts[1])
	}
	suffix, ok := parts[2].(string)
	if !ok || !strings.HasPrefix(suffix, "/*") {
		t.Fatalf("expected suffix starting with /*, got %#v", parts[2])
	}
}

func TestCompileHCLMultiProviderAliasesAndModuleRouting(t *testing.T) {
	root := t.TempDir()
	modDir := filepath.Join(root, "modules", "edge")
	if err := os.MkdirAll(modDir, 0o755); err != nil {
		t.Fatal(err)
	}

	modTF := `
variable "bucket_name" { type = string }

resource "aws_s3_bucket" "replica" {
  bucket = var.bucket_name
}

output "bucket_id" {
  value = aws_s3_bucket.replica.id
}
`
	if err := os.WriteFile(filepath.Join(modDir, "main.tf"), []byte(modTF), 0o644); err != nil {
		t.Fatal(err)
	}

	rootTF := `
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "aws" {
  region = "eu-north-1"
}

provider "aws" {
  alias  = "west"
  region = "us-west-2"
}

provider "cloudflare" {
  api_token = "synthetic-token"
}

resource "random_id" "suffix" {
  byte_length = 4
}

resource "aws_vpc" "primary" {
  cidr_block = "10.0.0.0/16"
}

module "west_bucket" {
  source      = "./modules/edge"
  bucket_name = "app-${random_id.suffix.hex}"
  providers = {
    aws = aws.west
  }
}

resource "cloudflare_record" "cdn" {
  zone_id = "zone-123"
  name    = "assets"
  content = "${module.west_bucket.bucket_id}.s3.amazonaws.com"
  type    = "CNAME"
}
`
	if err := os.WriteFile(filepath.Join(root, "main.tf"), []byte(rootTF), 0o644); err != nil {
		t.Fatal(err)
	}

	raw, count, err := CompileHCLDir(CompileHCLParams{
		Dir:          root,
		AccountID:    "111122223333",
		Region:       "eu-north-1",
		S3PathStyle:  true,
		ProviderBins: map[string]string{"random": "/tmp/fake-random"},
	})
	if err != nil {
		t.Fatalf("CompileHCLDir multi-provider failed: %v", err)
	}
	if count != 4 {
		t.Fatalf("expected 4 nodes, got %d", count)
	}

	var doc struct {
		Providers map[string]struct {
			Binary  string         `json:"binary"`
			Source  string         `json:"source"`
			Version string         `json:"version"`
			Config  map[string]any `json:"config"`
		} `json:"providers"`
		Nodes []struct {
			ID          string         `json:"id"`
			Region      string         `json:"region"`
			ProviderKey string         `json:"provider_key"`
			Type        string         `json:"type"`
			Config      map[string]any `json:"config"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if len(doc.Providers) != 4 {
		t.Fatalf("expected 4 providers (aws, aws.west, cloudflare, random), got %d: %#v", len(doc.Providers), doc.Providers)
	}

	cf := doc.Providers["cloudflare:111122223333"]
	if cf.Source != "cloudflare/cloudflare" || cf.Version != "~> 5.0" {
		t.Fatalf("unexpected cloudflare provider metadata: %#v", cf)
	}
	if cf.Config["api_token"] != "synthetic-token" {
		t.Fatalf("expected cloudflare api_token, got %#v", cf.Config)
	}
	if _, leaked := cf.Config["region"]; leaked {
		t.Fatalf("AWS region leaked into cloudflare provider config: %#v", cf.Config)
	}
	if _, leaked := cf.Config["s3_use_path_style"]; leaked {
		t.Fatalf("AWS s3_use_path_style leaked into cloudflare provider config: %#v", cf.Config)
	}

	rnd := doc.Providers["random:111122223333"]
	if rnd.Source != "hashicorp/random" || rnd.Version != "~> 3.6" || rnd.Binary != "/tmp/fake-random" {
		t.Fatalf("unexpected random provider entry: %#v", rnd)
	}
	if len(rnd.Config) != 0 {
		t.Fatalf("expected empty config for random provider, got %#v", rnd.Config)
	}

	awsWest := doc.Providers["aws.west:111122223333"]
	if awsWest.Source != "hashicorp/aws" || awsWest.Config["region"] != "us-west-2" || awsWest.Config["s3_use_path_style"] != true {
		t.Fatalf("unexpected aws.west provider entry: %#v", awsWest)
	}

	byID := make(map[string]struct {
		Region      string
		ProviderKey string
		Config      map[string]any
	})
	for _, n := range doc.Nodes {
		byID[n.ID] = struct {
			Region      string
			ProviderKey string
			Config      map[string]any
		}{n.Region, n.ProviderKey, n.Config}
	}

	if byID["module.west_bucket.aws_s3_bucket.replica"].ProviderKey != "aws.west:111122223333" {
		t.Fatalf("expected child module routed to aws.west, got %s", byID["module.west_bucket.aws_s3_bucket.replica"].ProviderKey)
	}
	if byID["module.west_bucket.aws_s3_bucket.replica"].Region != "us-west-2" {
		t.Fatalf("expected child module region us-west-2 from aliased provider, got %s", byID["module.west_bucket.aws_s3_bucket.replica"].Region)
	}
	if byID["cloudflare_record.cdn"].ProviderKey != "cloudflare:111122223333" {
		t.Fatalf("expected cloudflare_record routed to cloudflare, got %s", byID["cloudflare_record.cdn"].ProviderKey)
	}
	if byID["random_id.suffix"].ProviderKey != "random:111122223333" {
		t.Fatalf("expected random_id routed to random, got %s", byID["random_id.suffix"].ProviderKey)
	}
	// Cross-provider $concat from aliased AWS child module output into Cloudflare record!
	cdnContent, ok := byID["cloudflare_record.cdn"].Config["content"].(map[string]any)
	if !ok {
		t.Fatalf("expected $concat on cloudflare_record.cdn content, got %#v", byID["cloudflare_record.cdn"].Config["content"])
	}
	parts2, ok := cdnContent["$concat"].([]any)
	if !ok || len(parts2) != 2 {
		t.Fatalf("expected 2 $concat parts on cloudflare_record.cdn, got %#v", cdnContent["$concat"])
	}
	ref0, _ := parts2[0].(map[string]any)
	if ref0["$ref"] != "module.west_bucket.aws_s3_bucket.replica" || ref0["attr"] != "id" {
		t.Fatalf("expected cross-provider ref to module.west_bucket.aws_s3_bucket.replica.id, got %#v", ref0)
	}
}


