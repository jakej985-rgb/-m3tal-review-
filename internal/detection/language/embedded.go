package language

import (
	"fmt"
	"regexp"
	"strings"
)

// maxEmbeddedSourceBytes bounds the content inspected for embedded regions.
// Detection falls back to the scanner header when a file exceeds the bound.
const maxEmbeddedSourceBytes = 1 << 20

var workflowRunLineRE = regexp.MustCompile(`^([ \t]*)(?:-[ \t]+)?run:[ \t]*(.*)$`)

// ValidateEmbeddedRegions checks the range contract for a set of regions:
// registered language IDs, non-empty in-bounds ranges, strictly increasing and
// non-overlapping order, and line/column values that match the byte offsets.
func ValidateEmbeddedRegions(content string, regions []EmbeddedRegion) error {
	prevEnd := 0
	for i, r := range regions {
		if _, ok := CanonicalID(r.LanguageID); !ok {
			return fmt.Errorf("region %d: unregistered language %q", i, r.LanguageID)
		}
		if r.StartByte < 0 || r.EndByte <= r.StartByte {
			return fmt.Errorf("region %d: invalid byte range [%d,%d)", i, r.StartByte, r.EndByte)
		}
		if r.StartByte < prevEnd {
			return fmt.Errorf("region %d: overlapping or out-of-order range starts at %d before %d", i, r.StartByte, prevEnd)
		}
		if r.EndByte > len(content) {
			return fmt.Errorf("region %d: end byte %d exceeds content length %d", i, r.EndByte, len(content))
		}
		startLine, startCol := lineColumn(content, r.StartByte)
		endLine, endCol := lineColumn(content, r.EndByte)
		if r.StartLine != startLine || r.StartColumn != startCol ||
			r.EndLine != endLine || r.EndColumn != endCol {
			return fmt.Errorf("region %d: line/column does not match byte offsets", i)
		}
		prevEnd = r.EndByte
	}
	return nil
}

// lineColumn converts a byte offset into a 1-based line and byte column.
func lineColumn(content string, offset int) (line, column int) {
	if offset < 0 {
		offset = 0
	}
	if offset > len(content) {
		offset = len(content)
	}
	line = 1
	lastNewline := -1
	for i := 0; i < offset; i++ {
		if content[i] == '\n' {
			line++
			lastNewline = i
		}
	}
	return line, offset - lastNewline
}

func newEmbeddedRegion(content string, start, end int, id string, evidence string) EmbeddedRegion {
	startLine, startCol := lineColumn(content, start)
	endLine, endCol := lineColumn(content, end)
	r := EmbeddedRegion{
		LanguageID:  id,
		Language:    displayName(id),
		StartByte:   start,
		EndByte:     end,
		StartLine:   startLine,
		StartColumn: startCol,
		EndLine:     endLine,
		EndColumn:   endCol,
	}
	if evidence != "" {
		r.Evidence = []string{evidence}
	}
	return r
}

// htmlScriptRegions finds inline <script> bodies. Tags with only a src
// attribute have no body and are not regions. The byte range covers the body
// only; the tags are not analyzed as JavaScript.
func htmlScriptRegions(content string) []EmbeddedRegion {
	lower := strings.ToLower(content)
	var regions []EmbeddedRegion
	pos := 0
	for pos < len(content) {
		rel := strings.Index(lower[pos:], "<script")
		if rel < 0 {
			break
		}
		tagStart := pos + rel
		afterName := tagStart + len("<script")
		if afterName < len(content) {
			switch content[afterName] {
			case '>', '/', ' ', '\t', '\n', '\r':
			default:
				pos = afterName
				continue
			}
		}
		relTagEnd := strings.IndexByte(content[afterName:], '>')
		if relTagEnd < 0 {
			break
		}
		bodyStart := afterName + relTagEnd + 1
		relClose := strings.Index(lower[bodyStart:], "</script")
		if relClose < 0 {
			break
		}
		bodyEnd := bodyStart + relClose
		attrs := lower[afterName : afterName+relTagEnd]
		if bodyEnd > bodyStart && isInlineJavaScriptTag(attrs, content[bodyStart:bodyEnd]) {
			regions = append(regions, newEmbeddedRegion(content, bodyStart, bodyEnd, "javascript", "HTML inline script body"))
		}
		relCloseEnd := strings.IndexByte(content[bodyEnd:], '>')
		if relCloseEnd < 0 {
			break
		}
		pos = bodyEnd + relCloseEnd + 1
	}
	return regions
}

func isInlineJavaScriptTag(lowerAttrs, body string) bool {
	if strings.Contains(lowerAttrs, "src=") && strings.TrimSpace(body) == "" {
		return false
	}
	idx := strings.Index(lowerAttrs, "type=")
	if idx < 0 {
		return true
	}
	rest := strings.TrimLeft(lowerAttrs[idx+len("type="):], " \t\r\n")
	if rest == "" {
		return true
	}
	var val string
	if rest[0] == '"' || rest[0] == '\'' {
		q := rest[0]
		end := strings.IndexByte(rest[1:], q)
		if end >= 0 {
			val = rest[1 : 1+end]
		}
	} else {
		end := strings.IndexAny(rest, " \t\r\n/>")
		if end >= 0 {
			val = rest[:end]
		} else {
			val = rest
		}
	}
	val = strings.TrimSpace(strings.SplitN(val, ";", 2)[0])
	switch val {
	case "", "module", "text/javascript", "application/javascript", "text/ecmascript", "application/ecmascript", "javascript":
		return true
	default:
		return false
	}
}

type workflowLine struct {
	start  int
	end    int
	text   string
	indent int
	blank  bool
}

// workflowRunRegions finds inline and block `run:` values in a GitHub Actions
// workflow. The region is the command text, not the YAML key or block marker.
func workflowRunRegions(content string) []EmbeddedRegion {
	lines := splitWorkflowLines(content)
	var regions []EmbeddedRegion
	for i := 0; i < len(lines); i++ {
		m := workflowRunLineRE.FindStringSubmatch(lines[i].text)
		if m == nil {
			continue
		}
		keyRel := strings.Index(lines[i].text, "run:")
		valueStart := lines[i].start + keyRel + len("run:")
		for valueStart < lines[i].end && (content[valueStart] == ' ' || content[valueStart] == '\t') {
			valueStart++
		}
		value := strings.TrimSpace(content[valueStart:lines[i].end])
		if value == "" {
			continue
		}
		if value[0] != '|' && value[0] != '>' {
			regions = append(regions, newEmbeddedRegion(content, valueStart, lines[i].end, "shell", "GitHub Actions run step"))
			continue
		}

		first := i + 1
		for first < len(lines) && lines[first].blank {
			first++
		}
		if first >= len(lines) {
			continue
		}
		endLine := first
		for endLine < len(lines) {
			if lines[endLine].blank {
				endLine++
				continue
			}
			if lines[endLine].indent <= lines[i].indent {
				break
			}
			endLine++
		}
		start := lines[first].start
		end := len(content)
		if endLine < len(lines) {
			end = lines[endLine].start
		}
		for end > start && (content[end-1] == '\n' || content[end-1] == '\r') {
			end--
		}
		if end > start {
			regions = append(regions, newEmbeddedRegion(content, start, end, "shell", "GitHub Actions run step"))
		}
		i = endLine - 1
	}
	return regions
}

func splitWorkflowLines(content string) []workflowLine {
	var lines []workflowLine
	for start := 0; start < len(content); {
		end := strings.IndexByte(content[start:], '\n')
		next := len(content)
		if end < 0 {
			end = len(content)
		} else {
			end += start
			next = end + 1
		}
		text := content[start:end]
		text = strings.TrimSuffix(text, "\r")
		indent := 0
		for indent < len(text) && (text[indent] == ' ' || text[indent] == '\t') {
			indent++
		}
		lines = append(lines, workflowLine{
			start:  start,
			end:    start + len(text),
			text:   text,
			indent: indent,
			blank:  strings.TrimSpace(text) == "",
		})
		start = next
	}
	return lines
}
