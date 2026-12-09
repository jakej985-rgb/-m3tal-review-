package ts

import (
	"regexp"
	"strings"
)

var (
	reScriptOpenTag  = regexp.MustCompile(`(?is)<script\b([^>]*)>`)
	reScriptCloseTag = regexp.MustCompile(`(?is)</script\s*>`)
	reScriptTypeAttr = regexp.MustCompile(`(?is)\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
)

// extractHTMLScripts returns a line-aligned copy of htmlContent containing only
// inline JavaScript bodies from <script> blocks; all non-script bytes and tags
// are replaced with spaces while preserving '\n' so 1-indexed line numbers match.
func extractHTMLScripts(htmlContent string) string {
	var out strings.Builder
	out.Grow(len(htmlContent))

	pos := 0
	n := len(htmlContent)
	for pos < n {
		openLoc := reScriptOpenTag.FindStringSubmatchIndex(htmlContent[pos:])
		if openLoc == nil {
			writePreservingNewlines(&out, htmlContent[pos:])
			break
		}
		tagStart := pos + openLoc[0]
		tagEnd := pos + openLoc[1]
		attrs := htmlContent[pos+openLoc[2] : pos+openLoc[3]]

		// Mask everything up to and including the opening <script ...> tag.
		writePreservingNewlines(&out, htmlContent[pos:tagEnd])

		closeLoc := reScriptCloseTag.FindStringIndex(htmlContent[tagEnd:])
		var bodyEnd, nextPos int
		if closeLoc == nil {
			bodyEnd = n
			nextPos = n
		} else {
			bodyEnd = tagEnd + closeLoc[0]
			nextPos = tagEnd + closeLoc[1]
		}

		body := htmlContent[tagEnd:bodyEnd]
		if isJavaScriptScriptTag(attrs) {
			out.WriteString(body)
		} else {
			writePreservingNewlines(&out, body)
		}

		if nextPos > bodyEnd {
			writePreservingNewlines(&out, htmlContent[bodyEnd:nextPos])
		}
		pos = nextPos
		_ = tagStart
	}

	return out.String()
}

func isJavaScriptScriptTag(attrs string) bool {
	m := reScriptTypeAttr.FindStringSubmatch(attrs)
	if m == nil {
		return true
	}
	scriptType := m[1]
	if scriptType == "" {
		scriptType = m[2]
	}
	if scriptType == "" {
		scriptType = m[3]
	}
	scriptType = strings.ToLower(strings.TrimSpace(strings.Split(scriptType, ";")[0]))
	switch scriptType {
	case "", "text/javascript", "application/javascript", "application/ecmascript", "text/ecmascript", "module":
		return true
	default:
		return false
	}
}

func writePreservingNewlines(out *strings.Builder, s string) {
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out.WriteByte('\n')
		} else {
			out.WriteByte(' ')
		}
	}
}
