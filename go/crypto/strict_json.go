package crypto

import (
	"bytes"
	"encoding/json"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// jsonMaxDepth is the deepest nesting a reader accepts, the outermost value being level 1.
const jsonMaxDepth = 127

// strictJSON reports whether raw is exactly one JSON value that every reader of it reads the same way. On its
// own, encoding/json keeps the last of two equal names and replaces bytes that are not UTF-8 and lone
// surrogates with U+FFFD, so one text could be read as two different values. Refused here: a repeated name in
// any object (compared after unescaping), text that is not UTF-8, a lone surrogate, a number too large for a
// float64, and nesting deeper than jsonMaxDepth.
func strictJSON(raw []byte) bool {
	// json.Valid does not recurse, so it is safe on any depth of nesting.
	if !json.Valid(raw) || !utf8.Valid(raw) || hasLoneSurrogate(raw) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return strictValue(dec, 1)
}

// strictValue reads one value of valid JSON; a container found at this depth is level depth.
func strictValue(dec *json.Decoder, depth int) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	switch tok := tok.(type) {
	case json.Number:
		_, err := strconv.ParseFloat(string(tok), 64)
		return err == nil
	case json.Delim:
		if depth > jsonMaxDepth {
			return false
		}
		seen := map[string]bool{}
		for dec.More() {
			if tok == '{' {
				key, err := dec.Token()
				name, ok := key.(string)
				if err != nil || !ok || seen[name] {
					return false
				}
				seen[name] = true
			}
			if !strictValue(dec, depth+1) {
				return false
			}
		}
		_, err := dec.Token() // the closing bracket
		return err == nil
	}
	return true
}

// hasLoneSurrogate reports a \uD800-\uDFFF escape that is not half of a pair in raw, which is valid JSON.
func hasLoneSurrogate(raw []byte) bool {
	unit := func(i int) rune {
		if i+6 > len(raw) || raw[i] != '\\' || raw[i+1] != 'u' {
			return -1
		}
		n, err := strconv.ParseUint(string(raw[i+2:i+6]), 16, 16)
		if err != nil {
			return -1
		}
		return rune(n)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		u := unit(i)
		switch {
		case !utf16.IsSurrogate(u):
			i++ // the escaped character
		case utf16.DecodeRune(u, unit(i+6)) == utf8.RuneError:
			return true
		default:
			i += 11
		}
	}
	return false
}
