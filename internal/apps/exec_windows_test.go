//go:build windows

package apps

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

func TestRunProcessTimeoutTerminatesWindowsProcessTree(t *testing.T) {
	cmdPath, err := exec.LookPath("cmd.exe")
	if err != nil {
		t.Skip("cmd.exe unavailable")
	}
	start := time.Now()
	_, _, code, runErr := runProcess(context.Background(), cmdPath,
		[]string{"/c", "start /b cmd.exe /c ping -n 30 127.0.0.1 >nul & ping -n 30 127.0.0.1 >nul"},
		nil, 1024, 100*time.Millisecond)
	if runErr == nil || code != 3 {
		t.Fatalf("timeout = code %d, err %v; want code 3 and a timeout error", code, runErr)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("timeout took %s; process tree was not terminated promptly", elapsed)
	}
}
