package cli

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/apps"
)

func TestRunAppsListAndDoctor(t *testing.T) {
	binDir := t.TempDir()
	goBin := filepath.Join(binDir, "m3tal-review-go")
	if runtime.GOOS == "windows" {
		goBin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", goBin, "../../cmd/m3tal-review-go").CombinedOutput(); err != nil {
		t.Fatalf("build m3tal-review-go: %v\n%s", err, string(out))
	}

	if err := runAppsCommand([]string{"list", "--app-path", binDir, "--format", "json"}); err != nil {
		t.Fatalf("apps list failed: %v", err)
	}
	if err := runAppsCommand([]string{"doctor", "--app-path", binDir, "--format", "json"}); err != nil {
		t.Fatalf("apps doctor failed: %v", err)
	}

	emptyDir := t.TempDir()
	if err := runAppsCommand([]string{"doctor", "--app-path", emptyDir, "--format", "text"}); err == nil {
		t.Fatalf("expected apps doctor to fail when required review-go is missing")
	}
}

func TestRunAppsDoctorFailsOnInjectedDrift(t *testing.T) {
	binDir := t.TempDir()
	goBin := filepath.Join(binDir, "m3tal-review-go")
	if runtime.GOOS == "windows" {
		goBin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", goBin, "../../cmd/m3tal-review-go").CombinedOutput(); err != nil {
		t.Fatalf("build m3tal-review-go: %v\n%s", err, string(out))
	}

	bundled, err := apps.LoadBundledManifests()
	if err != nil {
		t.Fatalf("LoadBundledManifests: %v", err)
	}

	newCfg := func() apps.RunConfig {
		return apps.RunConfig{
			Root:     t.TempDir(),
			AppPaths: []string{binDir},
		}
	}

	t.Run("parity", func(t *testing.T) {
		broken := cloneBundled(bundled)
		for i := range broken {
			if broken[i].Name == "review-go" {
				broken[i].Rules = append(broken[i].Rules, "go/bug/not-in-describe")
			}
		}
		if err := runAppsDoctor(newCfg(), "json", broken); err == nil {
			t.Fatal("expected apps doctor to fail on manifest/Describe drift")
		}
	})

	t.Run("registry", func(t *testing.T) {
		broken := cloneBundled(bundled)
		for i := range broken {
			if broken[i].Name == "review-go" {
				broken[i].Extensions = append(broken[i].Extensions, ".zzz")
			}
		}
		if err := runAppsDoctor(newCfg(), "json", broken); err == nil {
			t.Fatal("expected apps doctor to fail on registry extension drift")
		}
	})

	t.Run("duplicate rule", func(t *testing.T) {
		broken := cloneBundled(bundled)
		for i := range broken {
			if broken[i].Name == "review-ts" {
				broken[i].Rules = append(broken[i].Rules, "go/bug/empty-branch")
			}
		}
		if err := runAppsDoctor(newCfg(), "json", broken); err == nil {
			t.Fatal("expected apps doctor to fail on a duplicate rule ID")
		}
	})
}

func cloneBundled(in []apps.BundledManifest) []apps.BundledManifest {
	out := make([]apps.BundledManifest, len(in))
	for i, m := range in {
		out[i] = m
		out[i].Extensions = append([]string(nil), m.Extensions...)
		out[i].FilePatterns = append([]string(nil), m.FilePatterns...)
		out[i].Rules = append([]string(nil), m.Rules...)
	}
	return out
}
