package github

import (
	"context"
	"strings"
	"testing"

	"github.com/jakej985-rgb/m3tal-review/internal/prreview"
)

type fakeCommentClient struct {
	Client
	comments []string
}

func (f *fakeCommentClient) CreateComment(_ context.Context, _, _ string, _ int, body string) error {
	f.comments = append(f.comments, body)
	return nil
}

func TestParseBotCommentIgnoreAndFix(t *testing.T) {
	if cmd := ParseBotComment("@m3tal-review fix"); cmd == nil || cmd.Kind != CommandFix {
		t.Fatalf("expected CommandFix, got %+v", cmd)
	}
	if cmd := ParseBotComment("@m3tal-review ignore repo/security/docker-latest-tag"); cmd == nil || cmd.Kind != CommandIgnore || cmd.Argument != "repo/security/docker-latest-tag" {
		t.Fatalf("expected CommandIgnore with arg, got %+v", cmd)
	}

	fc := &fakeCommentClient{}
	if err := HandleBotComment(context.Background(), fc, "o", "r", 1, &BotCommand{Kind: CommandIgnore, Argument: "code-slop"}); err != nil {
		t.Fatalf("HandleBotComment failed: %v", err)
	}
	if len(fc.comments) != 1 || !strings.Contains(fc.comments[0], `"ignore_rules": ["code-slop"]`) {
		t.Fatalf("expected ignore snippet in comment, got %+v", fc.comments)
	}
	_ = prreview.SummaryMarkerTag
}
