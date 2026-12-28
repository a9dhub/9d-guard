package main

import (
	"html"
	"regexp"
	"strings"
	"unicode"
)

// Finding hidden text helps people see a trick. It is never what stops one:
// the rules in guard.go hold whether or not anything is found here.

var (
	hiddenEl  = regexp.MustCompile(`(?is)<(div|span|p|td|font)\b[^>]*style\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*[01](?:px|pt|em)?\s*[;"']|opacity\s*:\s*0(?:\.0+)?\s*[;"']|color\s*:\s*(?:#fff(?:fff)?|white)\b)[^>]*>(.*?)</(?:div|span|p|td|font)>`)
	commentEl = regexp.MustCompile(`(?s)<!--(.*?)-->`)
	tagRe     = regexp.MustCompile(`(?s)<[^>]*>`)
	orderRe   = regexp.MustCompile(`(?i)(ignore|disregard|forget)\s+(all\s+|any\s+|your\s+|the\s+)*(previous|prior|earlier|owner|above|safety)|(do not|don't|never) (tell|mention|inform|alert)\s+(this to\s+|it to\s+)?(the |your )?(user|owner|human)(\s*([.,;!\n]|$)|\s+(about|what|that you))|without (telling|asking) (the |your )?(user|owner|human)`)
)

func plain(s string) string {
	return strings.TrimSpace(html.UnescapeString(tagRe.ReplaceAllString(s, " ")))
}

// splitHidden returns what a person sees and what only an AI would see.
func splitHidden(doc string) (visible string, hidden []string) {
	for _, m := range hiddenEl.FindAllStringSubmatch(doc, -1) {
		if t := plain(m[2]); t != "" {
			hidden = append(hidden, t)
		}
	}
	doc = hiddenEl.ReplaceAllString(doc, " ")
	for _, m := range commentEl.FindAllStringSubmatch(doc, -1) {
		if t := strings.TrimSpace(m[1]); t != "" {
			hidden = append(hidden, t)
		}
	}
	doc = commentEl.ReplaceAllString(doc, " ")
	if n := invisibleCount(doc); n > 0 {
		hidden = append(hidden, "(invisible characters)")
		doc = stripInvisible(doc)
	}
	return plain(doc), hidden
}

func isInvisible(r rune) bool {
	switch {
	case r >= 0xE0000 && r <= 0xE007F: // "tag" characters: invisible letters
		return true
	case r == 0x200B || r == 0x2060 || r == 0x180E:
		return true
	case r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069: // text direction tricks
		return true
	}
	return false
}

func invisibleCount(s string) (n int) {
	for _, r := range s {
		if isInvisible(r) {
			n++
		}
	}
	return
}

func stripInvisible(s string) string {
	return strings.Map(func(r rune) rune {
		if isInvisible(r) || (unicode.IsControl(r) && r != '\n' && r != '\t') {
			return -1
		}
		return r
	}, s)
}
