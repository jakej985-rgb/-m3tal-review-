package cli

import (
	"context"
	"errors"
	"testing"

	gh "github.com/jakej985-rgb/m3tal-review/internal/prreview/github"
)

type partialDownloadClient struct {
	gh.Client
	files map[string][]byte
	errs  map[string]error
}

func (c *partialDownloadClient) GetFileContent(_ context.Context, _, _, path, _ string) ([]byte, error) {
	if err, ok := c.errs[path]; ok {
		return nil, err
	}
	if data, ok := c.files[path]; ok {
		return data, nil
	}
	return nil, errors.New("not found")
}

func TestFetchRemotePRFileContentsPartialFailureMarksIncomplete(t *testing.T) {
	client := &partialDownloadClient{
		files: map[string][]byte{"a.go": []byte("package a\n")},
		errs:  map[string]error{"b.go": errors.New("502 bad gateway")},
	}
	statuses := map[string]string{
		"a.go":   "M",
		"b.go":   "A",
		"old.go": "D",
	}
	contents, incomplete := fetchRemotePRFileContents(
		context.Background(),
		client,
		"owner",
		"repo",
		"deadbeef",
		[]string{"a.go", "b.go", "old.go"},
		statuses,
	)
	if !incomplete {
		t.Fatal("expected incomplete=true when one non-deleted PR-head file fails to download")
	}
	if string(contents["a.go"]) != "package a\n" {
		t.Fatalf("expected downloaded file a.go in contents, got %+v", contents)
	}
	if _, ok := contents["b.go"]; ok {
		t.Fatal("did not expect failed download b.go in contents")
	}

	// All-deleted or all-succeeded should be complete.
	contents2, incomplete2 := fetchRemotePRFileContents(
		context.Background(),
		client,
		"owner",
		"repo",
		"deadbeef",
		[]string{"a.go", "old.go"},
		statuses,
	)
	if incomplete2 || len(contents2) != 1 {
		t.Fatalf("expected complete=true and 1 file, got incomplete=%v len=%d", incomplete2, len(contents2))
	}
}
