// Writes test cases with what Go's regexp finds: pattern, text, error, all matches, groups.
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"regexp"
	"strconv"
	"strings"
)

var r = rand.New(rand.NewSource(1))

func pick(s ...string) string { return s[r.Intn(len(s))] }

func atom(d int) string {
	switch r.Intn(16) {
	case 0, 1, 2, 3:
		return pick("a", "b", "k", "s", "K", "_", "-", "é", " ", `\.`, `\n`, `\x41`, "€", "😀", `\$`, "{", "1")
	case 4, 5:
		return pick("[ab]", "[^a]", "[a-k]", "[^a-z]", `[\w.-]`, `[\s'"]`, `[^\w]`, `[\W\d]`, "[é-ü]", "[^é]", "[[:alpha:]]", "[[:^digit:]b]", `[\]a]`, "[]a]", "[a-]", `[\x{10}-\x{20ac}]`, "[S-k]", `[^\S]`)
	case 6:
		return pick(`\w`, `\d`, `\s`, `\W`, `\S`, `\D`, ".", `\pL`, `\p{Lu}`, `\PN`, `\p{Greek}`, `\p{^L}`)
	case 7:
		return pick(`\b`, `\B`, "^", "$", `\z`, `\A`, "(?m:^)", "(?m:$)", "")
	case 8:
		return pick("abc", "key", "sk-", "=>", `\Qa.b\E`, "")
	case 9, 10, 11:
		if d > 0 {
			return pick("(", "(?:", "(?i:", "(?s:", "(?P<n"+strconv.Itoa(r.Intn(1000000))+">", "(?-i:", "(?U:", "(?m:") + alt(d-1) + ")"
		}
	case 12:
		return pick("(?i)", "(?s)", "(?U)", "(?m)", "(?-s)", "(?i-s)")
	}
	return pick("a", "b", "c", "1", "=")
}

func rep(d int) string {
	a := atom(d)
	switch r.Intn(9) {
	case 0:
		a += pick("*", "+", "?")
	case 1:
		a += pick("*?", "+?", "??")
	case 2:
		a += pick("{2}", "{0,3}", "{1,}", "{2,4}?", "{0,}?", "{0}", "{1}", "{3,5}", "{,2}", "{2")
	}
	if r.Intn(150) == 0 {
		a += pick("*", "+", ")", "(", "[", `\`, "{1001}", "(?", "(?P<a", "(?z)", `\y`, "[z-a]", "[[:foo:]]", `\p{Foo}`, `\8`, "{2}{3}", "(?-)", `\x{`, "[a", "|*", "(*)", `\C`)
	}
	return a
}

func cat(d int) string {
	s := ""
	for n := r.Intn(5); n >= 0; n-- {
		s += rep(d)
	}
	return s
}

func alt(d int) string {
	s := cat(d)
	for r.Intn(4) == 0 {
		s += "|" + pick(cat(d), cat(d), "")
	}
	return s
}

func text(words []string) string {
	s := ""
	for n := r.Intn(14); n > 0; n-- {
		switch r.Intn(12) {
		case 0:
			s += pick("\xff", "\xc3", "\xe2\x82", "\xf0\x9f", "\x80", "\xed\xa0\x80", "\uFFFD", "\xc0\x80", "\xf4\x90\x80\x80")
		case 1:
			s += pick("é", "ü", "€", "😀", "K", "ſ", "İ", "Ω", "ǅ")
		case 2:
			s += pick("\n", "\r\n", " ", "\t", "\n\n", "\v")
		default:
			if len(words) > 0 && r.Intn(3) == 0 {
				s += words[r.Intn(len(words))]
			} else {
				s += pick("a", "b", "c", "k", "s", "S", "A", "aa", "ab", "1", "=", "-", ".", "_", "abc", "key", "KEY", "sk-", "\"", "'", "a.b", "{", "$")
			}
		}
	}
	return s
}

func ints(a []int) string {
	s := make([]string, len(a))
	for i, v := range a {
		s[i] = strconv.Itoa(v)
	}
	return strings.Join(s, ",")
}

func emit(w *bufio.Writer, p, t string) {
	re, err := regexp.Compile(p)
	msg, all, groups := "", "", ""
	if err != nil {
		msg = err.Error()
	} else {
		var flat []int
		for _, m := range re.FindAllStringIndex(t, -1) {
			flat = append(flat, m...)
		}
		all = ints(flat)
		groups = ints(re.FindStringSubmatchIndex(t))
	}
	fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", hex.EncodeToString([]byte(p)), hex.EncodeToString([]byte(t)), hex.EncodeToString([]byte(msg)), all, groups)
}

func main() {
	n, _ := strconv.Atoi(os.Args[1])
	if len(os.Args) > 2 {
		s, _ := strconv.Atoi(os.Args[2])
		r = rand.New(rand.NewSource(int64(s)))
	}
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	for i := 0; i < n; i++ {
		p := alt(3)
		for k := 0; k < 3; k++ {
			emit(w, p, text([]string{"abcabc", "aaaa", "11"}))
		}
	}
}
