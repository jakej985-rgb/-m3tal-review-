package security

import (
	"net"
	"regexp"
	"strings"
)

var awsSecretAssignValRe = regexp.MustCompile(`(?i)aws_secret_access_key\s*[:=]\s*["']?([A-Za-z0-9/+=]{16,})`)

func isSafeSecretMaterialMatch(_, line, match string) bool {
	if strings.Contains(match, "://") && strings.HasSuffix(match, "@") {
		return isSafeEmbeddedCredentialURL(line, match)
	}
	if strings.Contains(strings.ToLower(match), "aws_secret_access_key") {
		if m := awsSecretAssignValRe.FindStringSubmatch(match); len(m) > 1 {
			val := strings.TrimSpace(m[1])
			lower := strings.ToLower(val)
			if lower == "wjalrxutnfemi/k7mdeng/bpxrficyexamplekey" ||
				lower == "wjalrxutnfemi/k7mdeng+bpxrficyexamplekey" ||
				isPlaceholderValue(val) {
				return true
			}
		}
	}
	return false
}

func isSafeEmbeddedCredentialURL(line, match string) bool {
	idx := strings.Index(line, match)
	if idx < 0 {
		return false
	}
	// Scan forward from match start to the end of the full URL token so
	// passwords containing '@' (e.g. user:p@ss@host/db) are parsed accurately.
	end := idx + len(match)
	for end < len(line) {
		switch line[end] {
		case ' ', '\t', '\r', '\n', '"', '\'', '`', '<', '>', ')', ']', ',', ';':
			goto extracted
		}
		end++
	}
extracted:
	fullURL := line[idx:end]
	schemeIdx := strings.Index(fullURL, "://")
	if schemeIdx < 0 {
		return false
	}
	rest := fullURL[schemeIdx+3:]
	authEnd := len(rest)
	for i := 0; i < len(rest); i++ {
		if rest[i] == '/' || rest[i] == '?' || rest[i] == '#' {
			authEnd = i
			break
		}
	}
	authority := rest[:authEnd]
	urlPath := rest[authEnd:]
	if q := strings.IndexAny(urlPath, "?#"); q >= 0 {
		urlPath = urlPath[:q]
	}

	// Split on the LAST '@' in authority so '@' inside passwords stays in userinfo.
	atIdx := strings.LastIndexByte(authority, '@')
	if atIdx < 0 {
		return false
	}
	userinfo := authority[:atIdx]
	hostport := authority[atIdx+1:]

	colonIdx := strings.IndexByte(userinfo, ':')
	if colonIdx < 0 {
		return false
	}
	user := userinfo[:colonIdx]
	pass := userinfo[colonIdx+1:]

	if isURLPlaceholderPassword(pass) {
		return true
	}

	host := extractURLHost(hostport)
	if !isLoopbackHost(host) {
		return false
	}
	if strings.EqualFold(user, pass) {
		return true
	}
	if isLocalDevPassword(pass) {
		return true
	}
	if isLocalTestDBPath(urlPath) && !looksLikeHighEntropySecret(pass) {
		return true
	}
	return false
}

func isURLPlaceholderPassword(pass string) bool {
	lower := strings.ToLower(strings.TrimSpace(pass))
	for _, prefix := range []string{"<", "{{", "${", "$("} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	for _, sub := range []string{"your_", "your-", "changeme", "placeholder"} {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

func extractURLHost(hostport string) string {
	hostport = strings.TrimSpace(hostport)
	if strings.HasPrefix(hostport, "[") {
		if end := strings.IndexByte(hostport, ']'); end > 0 {
			return hostport[1:end]
		}
		return hostport
	}
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

func isLoopbackHost(host string) bool {
	lower := strings.ToLower(strings.TrimSpace(host))
	if lower == "localhost" || lower == "::1" {
		return true
	}
	ip := net.ParseIP(lower)
	return ip != nil && ip.IsLoopback()
}

func isLocalDevPassword(pass string) bool {
	lower := strings.ToLower(strings.TrimSpace(pass))
	switch lower {
	case "postgres", "password", "passwd", "secret", "supabase",
		"docker", "admin", "root", "123456", "12345678":
		return true
	}
	for _, sub := range []string{"test", "dev", "local", "example", "sample", "dummy", "fake", "placeholder", "changeme"} {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

func isLocalTestDBPath(urlPath string) bool {
	lower := strings.ToLower(strings.TrimSpace(urlPath))
	if lower == "" || lower == "/" {
		return false
	}
	for _, seg := range strings.Split(lower, "/") {
		if seg == "" {
			continue
		}
		for _, tok := range []string{"test", "dev", "local", "spec", "sandbox", "fixture"} {
			if seg == tok || strings.HasSuffix(seg, "_"+tok) || strings.HasSuffix(seg, "-"+tok) ||
				strings.HasPrefix(seg, tok+"_") || strings.HasPrefix(seg, tok+"-") {
				return true
			}
		}
	}
	return false
}

func looksLikeHighEntropySecret(pass string) bool {
	if len(pass) < 16 {
		return false
	}
	var hasLower, hasUpper, hasDigit, hasSymbol bool
	for i := 0; i < len(pass); i++ {
		c := pass[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= '0' && c <= '9':
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	classes := 0
	for _, b := range []bool{hasLower, hasUpper, hasDigit, hasSymbol} {
		if b {
			classes++
		}
	}
	return classes >= 3
}
