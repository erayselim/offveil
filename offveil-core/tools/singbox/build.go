//go:build ignore

// Build the pinned upstream sidecar with offveil's reviewed dependency lock
// and patches. This program uses only the standard library and never starts a
// tunnel.
package main

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

const (
	version   = "1.13.14"
	toolchain = "go1.26.12"
	tags      = "with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api"
	module    = "github.com/sagernet/sing-box"
	sourceSum = "h1:p9/eqwilCgzyR/DpKM8hq7ppvzPIq1QMLgZWT3Cbg10="
)

var patches = []string{
	"singbox-tlsfragment-hrr.patch",
	"singbox-split-apps.patch",
}

func main() {
	if err := build(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func build() error {
	if len(os.Args) != 2 {
		return fmt.Errorf("usage: go run build.go <output-directory>")
	}
	if !((runtime.GOOS == "windows" && runtime.GOARCH == "amd64") || (runtime.GOOS == "darwin" && runtime.GOARCH == "arm64")) {
		return fmt.Errorf("unsupported sidecar host: %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	out, err := filepath.Abs(os.Args[1])
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0755); err != nil {
		return err
	}
	os.Setenv("GOTOOLCHAIN", toolchain)
	os.Setenv("CGO_ENABLED", "0")
	os.Setenv("GOOS", runtime.GOOS)
	os.Setenv("GOARCH", runtime.GOARCH)

	cmd := exec.Command("go", "mod", "download", "-json", module+"@v"+version)
	cmd.Stderr = os.Stderr
	data, err := cmd.Output()
	if err != nil {
		return err
	}
	var src struct{ Dir, Zip, Sum string }
	if err := json.Unmarshal(data, &src); err != nil {
		return err
	}
	if src.Sum != sourceSum {
		return fmt.Errorf("sing-box source checksum mismatch: %s", src.Sum)
	}
	if err := runDir("", "go", "mod", "verify"); err != nil {
		return err
	}

	// Stage outside the repository tree so git apply cannot walk into the
	// parent repository and interrupted builds never pollute third_party/.
	stage, err := os.MkdirTemp("", "offveil-singbox-build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)

	srcStage := filepath.Join(stage, "src")
	if err := unzipClean(src.Zip, srcStage); err != nil {
		return fmt.Errorf("extract sing-box source: %w", err)
	}
	patchedSrc := filepath.Join(srcStage, filepath.FromSlash(module+"@v"+version))
	if _, err := os.Stat(filepath.Join(patchedSrc, "go.mod")); err != nil {
		return fmt.Errorf("extracted sing-box module root missing: %w", err)
	}

	patchesDir, err := filepath.Abs(filepath.Join("..", "..", "patches"))
	if err != nil {
		return err
	}
	for _, patchName := range patches {
		patchPath := filepath.Join(patchesDir, patchName)
		if err := runDir(patchedSrc, "git", "apply", "--check", patchPath); err != nil {
			return fmt.Errorf("patch check %s: %w", patchName, err)
		}
		if err := runDir(patchedSrc, "git", "apply", patchPath); err != nil {
			return fmt.Errorf("patch apply %s: %w", patchName, err)
		}
	}

	modStage := filepath.Join(stage, "mod")
	if err := os.MkdirAll(modStage, 0755); err != nil {
		return err
	}
	goMod, err := os.ReadFile("go.mod")
	if err != nil {
		return err
	}
	replaceLine := fmt.Sprintf("\nreplace %s v%s => %s\n", module, version, strconv.Quote(filepath.ToSlash(patchedSrc)))
	if err := os.WriteFile(filepath.Join(modStage, "go.mod"), append(goMod, []byte(replaceLine)...), 0644); err != nil {
		return err
	}
	if err := copyFile("go.sum", filepath.Join(modStage, "go.sum"), 0644); err != nil {
		return err
	}

	if err := runDir(modStage, "go", "run", "golang.org/x/vuln/cmd/govulncheck@v1.1.4", "-tags", tags, module+"/cmd/sing-box"); err != nil {
		return err
	}

	name := "sing-box"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	binary := filepath.Join(stage, name)
	if err := runDir(modStage, "go", "build", "-mod=readonly", "-trimpath", "-tags", tags, "-ldflags", "-s -w -X "+module+"/constant.Version="+version, "-o", binary, module+"/cmd/sing-box"); err != nil {
		return err
	}
	if err := copyFile(filepath.Join(patchedSrc, "LICENSE"), filepath.Join(out, "LICENSE"), 0644); err != nil {
		return err
	}
	// Upstream's Go module archive omits the GPL text; keep the repository's
	// committed COPYING file alongside the original upstream license notice.
	if _, err := os.Stat(filepath.Join(out, "COPYING")); err != nil {
		return err
	}
	// Repack the exact patched source tree for GPLv3 corresponding source.
	sourceArchive := filepath.Join(stage, "sing-box-"+version+"-source.zip")
	if err := zipDir(srcStage, sourceArchive); err != nil {
		return fmt.Errorf("pack patched source archive: %w", err)
	}
	if err := copyFile(sourceArchive, filepath.Join(out, "sing-box-"+version+"-source.zip"), 0644); err != nil {
		return err
	}
	return copyFile(binary, filepath.Join(out, name), 0755)
}

func runDir(dir, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func copyFile(src, dst string, mode os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, mode)
}

func unzipClean(zipPath, dstDir string) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer r.Close()

	cleanDst := filepath.Clean(dstDir) + string(os.PathSeparator)
	for _, f := range r.File {
		target := filepath.Join(dstDir, filepath.FromSlash(f.Name))
		if !strings.HasPrefix(filepath.Clean(target)+string(os.PathSeparator), cleanDst) && filepath.Clean(target) != filepath.Clean(dstDir) {
			return fmt.Errorf("illegal archive path %q", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		in, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if err != nil {
			in.Close()
			return err
		}
		_, copyErr := io.Copy(out, in)
		closeErr := out.Close()
		in.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func zipDir(srcDir, dstZip string) error {
	var files []string
	err := filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(files)

	out, err := os.Create(dstZip)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(out)
	for _, rel := range files {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		data, err := os.ReadFile(full)
		if err != nil {
			zw.Close()
			out.Close()
			return err
		}
		w, err := zw.Create(rel)
		if err != nil {
			zw.Close()
			out.Close()
			return err
		}
		if _, err := w.Write(data); err != nil {
			zw.Close()
			out.Close()
			return err
		}
	}
	if err := zw.Close(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
