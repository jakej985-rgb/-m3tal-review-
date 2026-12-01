//go:build !windows

package apps

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

func TestRunProcessTimeoutTerminatesProcessGroup(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep unavailable")
	}
	start := time.Now()
	_, _, code, runErr := runProcess(context.Background(), sleep, []string{"30"}, nil, 1024, 100*time.Millisecond)
	if runErr == nil || code != 3 {
		t.Fatalf("timeout = code %d, err %v; want code 3 and a timeout error", code, runErr)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("timeout took %s; process tree was not terminated promptly", elapsed)
	}
}
