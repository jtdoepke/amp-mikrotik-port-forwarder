package filter

import (
	"fmt"
	"regexp"
	"strings"
)

// PatternType indicates whether a pattern is glob or regex.
type PatternType int

const (
	PatternGlob PatternType = iota
	PatternRegex
)

// Pattern represents a compiled pattern for matching strings.
type Pattern struct {
	Original string
	Type     PatternType
	regex    *regexp.Regexp
}

// Compile creates a Pattern from a string.
// Patterns wrapped in /pattern/ are treated as regex.
// All other patterns are treated as globs.
func Compile(pattern string) (*Pattern, error) {
	p := &Pattern{Original: pattern}

	// Check for regex syntax: /pattern/
	if strings.HasPrefix(pattern, "/") && strings.HasSuffix(pattern, "/") && len(pattern) > 2 {
		p.Type = PatternRegex
		regexStr := pattern[1 : len(pattern)-1]
		re, err := regexp.Compile(regexStr)
		if err != nil {
			return nil, fmt.Errorf("invalid regex pattern %q: %w", pattern, err)
		}
		p.regex = re
	} else {
		p.Type = PatternGlob
		// Convert glob to regex for efficient matching
		re, err := globToRegex(pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid glob pattern %q: %w", pattern, err)
		}
		p.regex = re
	}

	return p, nil
}

// Match returns true if the string matches the pattern.
func (p *Pattern) Match(s string) bool {
	return p.regex.MatchString(s)
}

// globToRegex converts a glob pattern to a compiled regex.
func globToRegex(glob string) (*regexp.Regexp, error) {
	var regexStr strings.Builder
	regexStr.WriteString("^")

	for _, ch := range glob {
		switch ch {
		case '*':
			regexStr.WriteString(".*")
		case '?':
			regexStr.WriteString(".")
		case '.', '+', '^', '$', '(', ')', '[', ']', '{', '}', '|', '\\':
			regexStr.WriteRune('\\')
			regexStr.WriteRune(ch)
		default:
			regexStr.WriteRune(ch)
		}
	}

	regexStr.WriteString("$")
	return regexp.Compile(regexStr.String())
}
