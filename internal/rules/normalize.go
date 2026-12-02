package rules

import (
	"strings"
	"unicode"
)

// normalizeKey приводит kebab-case и camelCase к единому snake_case.
func normalizeKey(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 4)

	runes := []rune(strings.TrimSpace(s))
	prevSep := true

	for i, r := range runes {
		if r == '-' || r == '.' || r == ' ' || r == '_' {
			if !prevSep {
				b.WriteByte('_')
				prevSep = true
			}
			continue
		}
		if unicode.IsUpper(r) && i > 0 && !prevSep && unicode.IsLower(runes[i-1]) {
			b.WriteByte('_')
		}
		b.WriteRune(unicode.ToLower(r))
		prevSep = false
	}

	return strings.Trim(b.String(), "_")
}

func pathSegments(path string) []string {
	if path == "" {
		return nil
	}
	raw := strings.Split(path, ".")
	segs := make([]string, 0, len(raw))
	for _, part := range raw {
		if idx := strings.IndexByte(part, '['); idx >= 0 {
			part = part[:idx]
		}
		if norm := normalizeKey(part); norm != "" {
			segs = append(segs, norm)
		}
	}
	return segs
}

func parentSegment(path string) string {
	segs := pathSegments(path)
	if len(segs) < 2 {
		return ""
	}
	return segs[len(segs)-2]
}
