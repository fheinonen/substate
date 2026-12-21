package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// resolveOrFetchModuleDir resolves a module `source` string (with optional `version` constraint)
// to a local directory path. Supports:
//   - Local relative & absolute paths (`./modules/vpc`, `../shared`, `/abs/path`)
//   - Existing `.terraform/modules/modules.json` cache (if `tofu init` was run)
//   - Git URLs (`git::https://...`, `git::file://...`, `github.com/org/repo`) with optional `?ref=...` and `//subdir`
//   - OpenTofu Registry modules (`namespace/name/system` or `registry.opentofu.org/namespace/name/system`) with optional `//subdir`
//
// Remote modules are cached under `<rootDir>/.substate/modules/<sha256>` (or `$SUBSTATE_MODULE_CACHE`).
func (c *hclCompiler) resolveOrFetchModuleDir(parentDir, manifestKey, source, version string) (string, error) {
	// 1. Local relative/absolute paths.
	if strings.HasPrefix(source, "./") || strings.HasPrefix(source, "../") {
		return filepath.Abs(filepath.Join(parentDir, source))
	}
	if filepath.IsAbs(source) {
		return source, nil
	}
	if strings.HasPrefix(source, "file://") {
		localPath := strings.TrimPrefix(source, "file://")
		return filepath.Abs(localPath)
	}

	// 2. Existing `.terraform/modules/modules.json` manifest (zero network if already initialized).
	if rel, ok := c.manifest[manifestKey]; ok {
		abs, err := filepath.Abs(filepath.Join(c.rootDir, rel))
		if err == nil {
			if _, stErr := os.Stat(abs); stErr == nil {
				return abs, nil
			}
		}
	}

	// 3. Built-in substate remote module cache & auto-fetcher.
	baseSrc, subDir := splitModuleSubdir(source)
	cacheRoot := os.Getenv("SUBSTATE_MODULE_CACHE")
	if cacheRoot == "" {
		cacheRoot = filepath.Join(c.rootDir, ".substate", "modules")
	}
	sum := sha256.Sum256([]byte(baseSrc + "@" + strings.TrimSpace(version)))
	cacheDir := filepath.Join(cacheRoot, hex.EncodeToString(sum[:12]))

	if info, err := os.Stat(cacheDir); err == nil && info.IsDir() {
		target := cacheDir
		if subDir != "" {
			target = filepath.Join(cacheDir, filepath.FromSlash(subDir))
		}
		if _, stErr := os.Stat(target); stErr == nil {
			return filepath.Abs(target)
		}
	}

	if err := os.MkdirAll(cacheRoot, 0o755); err != nil {
		return "", fmt.Errorf("create module cache dir %s: %w", cacheRoot, err)
	}

	if isGitModuleSource(baseSrc) {
		if err := fetchGitModule(baseSrc, cacheDir); err != nil {
			return "", fmt.Errorf("fetch git module %q: %w", source, err)
		}
	} else if isRegistryModuleSource(baseSrc) {
		if err := fetchRegistryModule(baseSrc, version, cacheDir); err != nil {
			return "", fmt.Errorf("fetch registry module %q: %w", source, err)
		}
	} else {
		return "", fmt.Errorf("external module source %q not found in .terraform/modules/modules.json and unrecognized remote source format", source)
	}

	target := cacheDir
	if subDir != "" {
		target = filepath.Join(cacheDir, filepath.FromSlash(subDir))
	}
	return filepath.Abs(target)
}

func splitModuleSubdir(source string) (string, string) {
	// Skip scheme `://` when searching for Terraform's `//subdir` separator.
	searchStart := 0
	if idx := strings.Index(source, "://"); idx >= 0 {
		searchStart = idx + 3
	}
	// Preserve query string (?ref=...) on the base URL if placed after `//subdir`.
	rest := source[searchStart:]
	qIdx := strings.IndexByte(rest, '?')
	query := ""
	pathPart := rest
	if qIdx >= 0 {
		query = rest[qIdx:]
		pathPart = rest[:qIdx]
	}
	if subIdx := strings.Index(pathPart, "//"); subIdx >= 0 {
		base := source[:searchStart+subIdx] + query
		sub := strings.TrimPrefix(pathPart[subIdx+2:], "/")
		return base, sub
	}
	return source, ""
}

func isGitModuleSource(src string) bool {
	return strings.HasPrefix(src, "git::") ||
		strings.HasPrefix(src, "github.com/") ||
		strings.HasPrefix(src, "gitlab.com/") ||
		strings.HasSuffix(src, ".git")
}

func isRegistryModuleSource(src string) bool {
	if strings.Contains(src, "://") {
		return false
	}
	parts := strings.Split(src, "/")
	// `<namespace>/<name>/<system>` (3 parts) or `<host>/<namespace>/<name>/<system>` (4 parts)
	return len(parts) == 3 || len(parts) == 4
}

func fetchGitModule(src, destDir string) error {
	clean := strings.TrimPrefix(src, "git::")
	if strings.HasPrefix(clean, "github.com/") || strings.HasPrefix(clean, "gitlab.com/") {
		clean = "https://" + clean
	}
	ref := ""
	if u, err := url.Parse(clean); err == nil {
		q := u.Query()
		if r := q.Get("ref"); r != "" {
			ref = r
			q.Del("ref")
			u.RawQuery = q.Encode()
			clean = u.String()
		}
	}

	tmpDir := destDir + ".tmp"
	_ = os.RemoveAll(tmpDir)
	args := []string{"clone", "--depth", "1"}
	if ref != "" {
		args = append(args, "--branch", ref)
	}
	args = append(args, clean, tmpDir)
	cmd := exec.Command("git", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		// Retry without --branch (e.g. if `ref` is a commit SHA).
		_ = os.RemoveAll(tmpDir)
		if ref != "" {
			cmd2 := exec.Command("git", "clone", clean, tmpDir)
			if out2, err2 := cmd2.CombinedOutput(); err2 != nil {
				return fmt.Errorf("git clone failed: %v (%s)", err2, strings.TrimSpace(string(out2)))
			}
			cmdCo := exec.Command("git", "-C", tmpDir, "checkout", ref)
			if outCo, errCo := cmdCo.CombinedOutput(); errCo != nil {
				_ = os.RemoveAll(tmpDir)
				return fmt.Errorf("git checkout %q failed: %v (%s)", ref, errCo, strings.TrimSpace(string(outCo)))
			}
		} else {
			return fmt.Errorf("git clone failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	_ = os.RemoveAll(destDir)
	return os.Rename(tmpDir, destDir)
}

func fetchRegistryModule(src, version, destDir string) error {
	parts := strings.Split(src, "/")
	host := "registry.opentofu.org"
	var ns, name, sys string
	if len(parts) == 3 {
		ns, name, sys = parts[0], parts[1], parts[2]
	} else if len(parts) == 4 {
		host, ns, name, sys = parts[0], parts[1], parts[2], parts[3]
	} else {
		return fmt.Errorf("invalid registry module address %q", src)
	}

	client := &http.Client{Timeout: 30 * time.Second}
	resolvedVer := strings.TrimSpace(version)
	if resolvedVer == "" || strings.ContainsAny(resolvedVer, "~>=<!, ") {
		// Fetch versions list and pick the newest matching (or latest) version.
		verURL := fmt.Sprintf("https://%s/v1/modules/%s/%s/%s/versions", host, ns, name, sys)
		resp, err := client.Get(verURL)
		if err != nil {
			return fmt.Errorf("GET %s: %w", verURL, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("GET %s returned HTTP %d", verURL, resp.StatusCode)
		}
		var payload struct {
			Modules []struct {
				Versions []struct {
					Version string `json:"version"`
				} `json:"versions"`
			} `json:"modules"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
			return fmt.Errorf("decode versions JSON: %w", err)
		}
		if len(payload.Modules) == 0 || len(payload.Modules[0].Versions) == 0 {
			return fmt.Errorf("no versions published for %s", src)
		}
		vers := payload.Modules[0].Versions
		resolvedVer = vers[len(vers)-1].Version
	}

	dlURL := fmt.Sprintf("https://%s/v1/modules/%s/%s/%s/%s/download", host, ns, name, sys, resolvedVer)
	resp, err := client.Get(dlURL)
	if err != nil {
		return fmt.Errorf("GET %s: %w", dlURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 204 && resp.StatusCode != 200 {
		return fmt.Errorf("GET %s returned HTTP %d", dlURL, resp.StatusCode)
	}
	targetHeader := strings.TrimSpace(resp.Header.Get("X-Terraform-Get"))
	if targetHeader == "" {
		return fmt.Errorf("registry %s did not return X-Terraform-Get header", dlURL)
	}

	if isGitModuleSource(targetHeader) {
		base, _ := splitModuleSubdir(targetHeader)
		return fetchGitModule(base, destDir)
	}

	// Download archive (.tar.gz / .tgz / .zip) and unpack into destDir.
	archiveURL := strings.TrimPrefix(targetHeader, "https::")
	archiveURL = strings.TrimPrefix(archiveURL, "http::")
	if strings.HasPrefix(archiveURL, "/") {
		archiveURL = "https://" + host + archiveURL
	}
	aResp, err := client.Get(archiveURL)
	if err != nil {
		return fmt.Errorf("download module archive %s: %w", archiveURL, err)
	}
	defer aResp.Body.Close()
	if aResp.StatusCode != 200 {
		return fmt.Errorf("download module archive %s returned HTTP %d", archiveURL, aResp.StatusCode)
	}
	rawBytes, err := io.ReadAll(io.LimitReader(aResp.Body, 128*1024*1024))
	if err != nil {
		return err
	}

	tmpDir := destDir + ".tmp"
	_ = os.RemoveAll(tmpDir)
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return err
	}
	if strings.HasSuffix(strings.ToLower(archiveURL), ".zip") || (len(rawBytes) >= 2 && rawBytes[0] == 'P' && rawBytes[1] == 'K') {
		if err := extractZipBytes(rawBytes, tmpDir); err != nil {
			_ = os.RemoveAll(tmpDir)
			return err
		}
	} else {
		if err := extractTarGzBytes(rawBytes, tmpDir); err != nil {
			_ = os.RemoveAll(tmpDir)
			return err
		}
	}
	unwrapSingleTopDir(tmpDir)
	_ = os.RemoveAll(destDir)
	return os.Rename(tmpDir, destDir)
}

func extractTarGzBytes(data []byte, destDir string) error {
	gr, err := gzip.NewReader(strings.NewReader(string(data)))
	if err != nil {
		return err
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		cleanRel := filepath.Clean(hdr.Name)
		if strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
			continue
		}
		target := filepath.Join(destDir, cleanRel)
		if hdr.Typeflag == tar.TypeDir {
			_ = os.MkdirAll(target, 0o755)
			continue
		}
		if hdr.Typeflag == tar.TypeReg {
			_ = os.MkdirAll(filepath.Dir(target), 0o755)
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				return err
			}
			_, cerr := io.Copy(f, io.LimitReader(tr, 64*1024*1024))
			_ = f.Close()
			if cerr != nil {
				return cerr
			}
		}
	}
	return nil
}

func extractZipBytes(data []byte, destDir string) error {
	zr, err := zip.NewReader(strings.NewReader(string(data)), int64(len(data)))
	if err != nil {
		return err
	}
	for _, f := range zr.File {
		cleanRel := filepath.Clean(f.Name)
		if strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
			continue
		}
		target := filepath.Join(destDir, cleanRel)
		if f.FileInfo().IsDir() {
			_ = os.MkdirAll(target, 0o755)
			continue
		}
		_ = os.MkdirAll(filepath.Dir(target), 0o755)
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			_ = rc.Close()
			return err
		}
		_, cerr := io.Copy(out, io.LimitReader(rc, 64*1024*1024))
		_ = out.Close()
		_ = rc.Close()
		if cerr != nil {
			return cerr
		}
	}
	return nil
}

// unwrapSingleTopDir unwraps GitHub/Registry tarballs that nest everything inside a single top directory.
func unwrapSingleTopDir(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() {
		return
	}
	inner := filepath.Join(dir, entries[0].Name())
	subEntries, err := os.ReadDir(inner)
	if err != nil {
		return
	}
	for _, se := range subEntries {
		_ = os.Rename(filepath.Join(inner, se.Name()), filepath.Join(dir, se.Name()))
	}
	_ = os.Remove(inner)
}
