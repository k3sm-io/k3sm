/*
Copyright The k3sm Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package socket

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"k3sm.io/runtimed/pkg/keystorepaths"
)

// ErrPodProfileOpen is a Pod profile that does not deny the keystore
// socket: some spelling of the socket's directory is missing from its
// file or its connect deny, or an allow after that deny re-opens it.
var ErrPodProfileOpen = errors.New("the Pod profile does not deny the keystore socket")

// ErrPodProfileConfig is a Pod profile the runtime's generator refuses to
// render for this node's configuration: a posture value the server's flags
// set cannot hold its deny. Fixing the flag and restarting clears it, so it
// is not ErrPodProfileOpen.
var ErrPodProfileConfig = errors.New("the Pod profile does not render for this node's configuration")

// ErrPodProfilePath is a Pod profile whose posture cannot be derived
// because a path the server's flags name resolves on disk somewhere other
// than its spelling (a symlink changed under the data root or the status
// record dir), so a deny written from the spelling would match nothing.
// Fixing the path clears it on the next retry, without a restart; it is
// neither ErrPodProfileConfig nor ErrPodProfileOpen.
var ErrPodProfilePath = errors.New("a path the node's flags name resolves somewhere unexpected")

// dataVolumeAlias is the macOS data volume's mount point: a path under a
// firmlink is also reachable through it.
const dataVolumeAlias = "/System/Volumes/Data"

// firmlinks are the root firmlinks a path under which is also spelled
// /private<path>.
var firmlinks = []string{"/var", "/tmp", "/etc"}

// socketDirForms returns every spelling of dir a Pod profile must deny: dir
// itself; its /private form when it is under a firmlink (/var, /tmp, /etc);
// and the data volume's form of the resolved one, unless that is already
// under the data volume. These are the spellings runtimed's keystore stanza
// is written in (docs/design/keystore.md § "Pod denies").
func socketDirForms(dir string) []string {
	dir = filepath.Clean(dir)
	forms := []string{dir}
	resolved := dir
	for _, fl := range firmlinks {
		if pathUnder(dir, fl) {
			resolved = "/private" + dir
			forms = append(forms, resolved)
			break
		}
	}
	if !pathUnder(resolved, dataVolumeAlias) {
		forms = append(forms, dataVolumeAlias+resolved)
	}
	return forms
}

// pathUnder reports whether p is root or below it, lexically.
func pathUnder(p, root string) bool {
	return p == root || strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/")
}

// podProfileDenies are the operations the profile must deny on the
// socket's directory: every file read and write (so no Pod can stat, plant,
// unlink or replace the socket) and connect(2) to a unix socket.
var podProfileDenies = []struct {
	op string
	// unix is set for the network operation, whose filter is
	// (remote unix-socket <filter>).
	unix bool
}{
	{op: "file-read*"},
	{op: "file-write*"},
	{op: "network-outbound", unix: true},
}

// ProfileDeniesSocket reports whether profile, a rendered Pod profile,
// denies Pods the keystore socket at socketPath: for every spelling of the
// socket's directory (socketDirForms) it needs a deny of file-read*,
// file-write* and unix-socket network-outbound whose filter is a subpath at
// or above that spelling, with no allow of an overlapping operation after
// it (Seatbelt is last-match-wins). For the same operations and every
// spelling of the data root (the socket directory's parent) it also needs
// a deny whose filter is the case-folding regex the generator writes for
// the data root's keystore- names (foldsPrefix), with no overlapping allow
// after it: without it a Pod could plant a KEYSTORE- spelling of the
// socket's directory on the case-insensitive data volume. It returns nil
// when the profile denies all of them, and an error wrapping
// ErrPodProfileOpen naming the first missing operation and spelling
// otherwise, or when the profile does not parse.
//
// It reads the text the node's generator rendered, so a k3sm linked against
// a generator that does not deny the socket for this data root is caught at
// start, whatever the generator's own tests pin. The reading is lexical,
// and narrower than Seatbelt's, so a profile holding a form it does not read
// is refused, never skipped (checkForm); the baseline import counts as an
// allow of everything when it comes after a deny; a subpath counts only
// as an exact (subpath "P") filter, or (remote unix-socket (subpath "P")),
// so a literal, prefix or regex filter, or one under require-any or
// require-all, never covers the socket's directory; paths are compared as
// text in the spellings socketDirForms writes, with no symlink resolved;
// and a regex counts only in the generator's own shape, read by structure
// (foldsPrefix), so the check never depends on how either regex engine
// would read anything else.
func ProfileDeniesSocket(profile, socketPath string) error {
	if !filepath.IsAbs(socketPath) {
		return fmt.Errorf("%w: the socket path %q is not absolute", ErrPodProfileOpen, socketPath)
	}
	forms, err := parseSBPL(profile)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPodProfileOpen, err)
	}
	for _, f := range forms {
		if err := checkForm(f); err != nil {
			return fmt.Errorf("%w: %w", ErrPodProfileOpen, err)
		}
	}
	for _, dir := range socketDirForms(filepath.Dir(socketPath)) {
		root := filepath.Dir(dir)
		for _, d := range podProfileDenies {
			if !deniedLast(forms, d.op, func(fl sexp) bool { return covers(fl, d.unix, dir) }) {
				return fmt.Errorf("%w: no %s deny covers %s with no allow or import after it", ErrPodProfileOpen, d.op, dir)
			}
			if !deniedLast(forms, d.op, func(fl sexp) bool { return foldsPrefix(fl, d.unix, root) }) {
				return fmt.Errorf("%w: no %s deny carries the case-folding regex of %s names under %s with no allow or import after it", ErrPodProfileOpen, d.op, keystorepaths.DataRootPrefix, root)
			}
		}
	}
	return nil
}

// systemImport is the one import the generator writes, the system's own
// baseline, before every rule.
const systemImport = "system.sb"

// checkForm refuses a top-level form unless it is one the generator writes
// and this reader understands whole: (version N), (import "system.sb"), or an
// allow or deny (checkRule). Anything else, a define or another import among
// them, could change what the rules mean, or hold a rule deniedLast does not
// see.
func checkForm(f sexp) error {
	switch head := f.head(); head {
	case "version":
		if len(f.list) == 2 && !f.list[1].isList && !f.list[1].str {
			return nil
		}
	case "import":
		if len(f.list) == 2 && f.list[1].str && !f.list[1].regex && f.list[1].atom == systemImport {
			return nil
		}
	case "allow", "deny":
		return checkRule(f)
	case "":
		return errors.New("a top-level form that starts with no name, which this check does not read")
	default:
		return fmt.Errorf("a top-level (%s ...) form, which this check does not read", head)
	}
	return fmt.Errorf("a (%s ...) form this check does not read", f.head())
}

// checkRule refuses an allow or deny unless it is one or more operation names
// and then filters, none of which holds a rule, an import or a definition of
// its own.
func checkRule(f sexp) error {
	head, filters := f.head(), false
	for i, e := range f.list[1:] {
		switch {
		case e.isList && i > 0:
			filters = true
			if in := nestedRule(e); in != "" {
				return fmt.Errorf("a (%s ...) form inside a (%s ...) rule, which this check does not read", in, head)
			}
		case e.isList || e.str || filters:
			return fmt.Errorf("a (%s ...) rule that is not operation names and then filters, which this check does not read", head)
		}
	}
	if len(f.list) < 2 {
		return fmt.Errorf("a (%s) rule that names no operation", head)
	}
	return nil
}

// nestedRule is the head of the first form in e, itself included, that is a
// rule, an import or a definition, or "".
func nestedRule(e sexp) string {
	if h := e.head(); h == "allow" || h == "deny" || h == "import" || h == "define" {
		return h
	}
	for _, c := range e.list {
		if h := nestedRule(c); h != "" {
			return h
		}
	}
	return ""
}

// deniedLast reports whether a top-level deny of op has a filter matching
// filter and, after the last such deny, there is no import and no top-level
// allow that names an operation overlapping op.
func deniedLast(forms []sexp, op string, filter func(sexp) bool) bool {
	last := -1
	for i, f := range forms {
		head, ops, filters := f.rule()
		if head == "deny" && slices.Contains(ops, op) && slices.ContainsFunc(filters, filter) {
			last = i
		}
	}
	if last < 0 {
		return false
	}
	for _, f := range forms[last+1:] {
		if f.head() == "import" {
			return false
		}
		head, ops, _ := f.rule()
		if head == "allow" && slices.ContainsFunc(ops, func(a string) bool { return opsOverlap(a, op) }) {
			return false
		}
	}
	return true
}

// covers reports whether filter is (subpath P), or with unix set
// (remote unix-socket (subpath P)), for a P at or above dir.
func covers(filter sexp, unix bool, dir string) bool {
	if unix {
		if len(filter.list) != 3 || filter.list[0].atom != "remote" || filter.list[1].atom != "unix-socket" {
			return false
		}
		filter = filter.list[2]
	}
	if len(filter.list) != 2 || filter.list[0].atom != "subpath" || !filter.list[1].str {
		return false
	}
	return pathUnder(dir, filter.list[1].atom)
}

// foldsPrefix reports whether filter is (regex #"^R/X"), its pattern a
// #"..." literal and never a "..." string, or with unix set
// (remote unix-socket (regex ...)), where R is root as regexp.QuoteMeta
// writes it and X is, exactly, the shape the runtime's generator writes for
// keystorepaths.DataRootPrefix (runtimed keystorePrefixPattern): one group
// per letter, in order and nothing after them, each holding exactly that
// letter's unicode.SimpleFold orbit (foldGroup). It is checked on the text,
// by structure, not by sampling strings: Seatbelt's regex dialect is not
// Go's (it takes no \x{...} escape, may read a class holding a multi-byte
// character as a class of its bytes, and differs on top-level alternation),
// so a regex is accepted only in the narrow grammar whose meaning the two
// dialects share, and anything else, however Go would read it, is refused.
// What this proves is that the profile carries the generator's fold for
// every letter; it does not test that Seatbelt enforces it, which only a
// sandboxed run can.
func foldsPrefix(filter sexp, unix bool, root string) bool {
	if unix {
		if len(filter.list) != 3 || filter.list[0].atom != "remote" || filter.list[1].atom != "unix-socket" {
			return false
		}
		filter = filter.list[2]
	}
	if len(filter.list) != 2 || filter.list[0].atom != "regex" || !filter.list[1].regex {
		return false
	}
	rest, ok := strings.CutPrefix(filter.list[1].atom, "^"+regexp.QuoteMeta(root)+"/")
	if !ok {
		return false
	}
	for _, r := range keystorepaths.DataRootPrefix {
		if rest, ok = foldGroup(rest, foldOrbit(r)); !ok {
			return false
		}
	}
	return rest == ""
}

// foldOrbit returns r's unicode.SimpleFold orbit, r first.
func foldOrbit(r rune) []rune {
	orbit := []rune{r}
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		orbit = append(orbit, f)
	}
	return orbit
}

// regexMeta are the bytes regexp.QuoteMeta escapes, the only ones a
// literal may be written escaped.
const regexMeta = `\.+*?()|[]{}^$`

// foldGroup reads, from the start of s, one letter's group in the
// generator's grammar and reports whether it holds exactly orbit, each
// spelling once, returning the rest of s. The group is one of:
//   - a literal, for an orbit of one: the rune itself, or a backslash and
//     the rune where it is one of regexMeta;
//   - a class [ab], for an orbit of ASCII runes only: no escape, range,
//     negation or byte outside ASCII inside the brackets;
//   - an alternation (a|b|c) of literal single runes: no (? group syntax,
//     no escape, nothing nested.
func foldGroup(s string, orbit []rune) (string, bool) {
	if s == "" {
		return "", false
	}
	switch s[0] {
	case '[':
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return "", false
		}
		body := s[1:end]
		for i := 0; i < len(body); i++ {
			if c := body[i]; c >= utf8.RuneSelf || c == '\\' || c == '-' || c == '^' || c == '[' {
				return "", false
			}
		}
		return s[end+1:], sameSpellings(strings.Split(body, ""), orbit)
	case '(':
		end := strings.IndexByte(s, ')')
		if end < 0 || strings.HasPrefix(s, "(?") {
			return "", false
		}
		alts := strings.Split(s[1:end], "|")
		for _, a := range alts {
			if strings.ContainsAny(a, regexMeta) {
				return "", false
			}
		}
		return s[end+1:], sameSpellings(alts, orbit)
	case '\\':
		if len(s) < 2 || !strings.ContainsRune(regexMeta, rune(s[1])) || len(orbit) != 1 || rune(s[1]) != orbit[0] {
			return "", false
		}
		return s[2:], true
	}
	r, n := utf8.DecodeRuneInString(s)
	if r == utf8.RuneError || strings.ContainsRune(regexMeta, r) || len(orbit) != 1 || r != orbit[0] {
		return "", false
	}
	return s[n:], true
}

// sameSpellings reports whether spellings, each one whole rune, are orbit's
// runes, each exactly once.
func sameSpellings(spellings []string, orbit []rune) bool {
	if len(spellings) != len(orbit) {
		return false
	}
	seen := make(map[rune]bool, len(orbit))
	for _, sp := range spellings {
		r, n := utf8.DecodeRuneInString(sp)
		if n == 0 || n != len(sp) || r == utf8.RuneError || seen[r] || !slices.Contains(orbit, r) {
			return false
		}
		seen[r] = true
	}
	return true
}

// opsOverlap reports whether an allow of a can re-open a deny of d: the
// same operation, "default", or one operation a wildcard family of the
// other (file-read-data under file-read*, file* over file-write*).
func opsOverlap(a, d string) bool {
	if a == d || a == "default" {
		return true
	}
	fam := func(s string) (string, bool) { return strings.CutSuffix(s, "*") }
	if af, ok := fam(a); ok && strings.HasPrefix(d, af) {
		return true
	}
	if df, ok := fam(d); ok && strings.HasPrefix(a, df) {
		return true
	}
	return false
}

// sexp is one SBPL form: an atom (a symbol, or a string when str is set,
// its quotes removed) or a list.
type sexp struct {
	atom string
	str  bool
	// regex is set for a #"..." literal, which is a str too. The #"..."
	// spelling is the one the generator writes for a regex filter, so a
	// regex filter counts only from it (foldsPrefix): a "..." string there
	// is refused rather than assumed to read the same.
	regex  bool
	list   []sexp
	isList bool
}

// head is the symbol a list starts with, or "" for anything else.
func (s sexp) head() string {
	if !s.isList || len(s.list) == 0 || s.list[0].isList || s.list[0].str {
		return ""
	}
	return s.list[0].atom
}

// rule splits a top-level (allow|deny op... filter...) into its head, its
// operation symbols and its filter lists. Anything else has an empty head.
func (s sexp) rule() (head string, ops []string, filters []sexp) {
	head = s.head()
	if head != "allow" && head != "deny" {
		return "", nil, nil
	}
	for _, e := range s.list[1:] {
		switch {
		case e.isList:
			filters = append(filters, e)
		case !e.str:
			ops = append(ops, e.atom)
		}
	}
	return head, ops, filters
}

// parseSBPL reads text as a sequence of top-level SBPL forms. It knows
// lists, symbols, "strings" and #"regex" literals (a backslash escapes the
// next character in both) and ; comments, and refuses any other syntax it
// meets where a symbol would start or in one (plainSymbol); it is a reader
// for profiles this binary rendered, not a validator of SBPL.
func parseSBPL(text string) ([]sexp, error) {
	p := &sbplReader{s: text}
	var forms []sexp
	for {
		p.skip()
		if p.i >= len(p.s) {
			return forms, nil
		}
		f, err := p.form()
		if err != nil {
			return nil, err
		}
		forms = append(forms, f)
	}
}

type sbplReader struct {
	s string
	i int
}

// skip passes whitespace and comments.
func (p *sbplReader) skip() {
	for p.i < len(p.s) {
		switch c := p.s[p.i]; {
		case c == ';':
			for p.i < len(p.s) && p.s[p.i] != '\n' {
				p.i++
			}
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *sbplReader) form() (sexp, error) {
	switch {
	case p.s[p.i] == '(':
		p.i++
		l := sexp{isList: true}
		for {
			p.skip()
			if p.i >= len(p.s) {
				return sexp{}, errors.New("the profile ends inside a list")
			}
			if p.s[p.i] == ')' {
				p.i++
				return l, nil
			}
			e, err := p.form()
			if err != nil {
				return sexp{}, err
			}
			l.list = append(l.list, e)
		}
	case p.s[p.i] == ')':
		return sexp{}, fmt.Errorf("an unbalanced ) at byte %d", p.i)
	case p.s[p.i] == '"' || strings.HasPrefix(p.s[p.i:], `#"`):
		regex := p.s[p.i] == '#'
		if regex {
			p.i++
		}
		p.i++
		var b strings.Builder
		for p.i < len(p.s) {
			c := p.s[p.i]
			switch {
			case c == '\\' && p.i+1 < len(p.s):
				b.WriteByte(c)
				b.WriteByte(p.s[p.i+1])
				p.i += 2
			case c == '"':
				p.i++
				return sexp{atom: b.String(), str: true, regex: regex}, nil
			default:
				b.WriteByte(c)
				p.i++
			}
		}
		return sexp{}, errors.New("the profile ends inside a string")
	default:
		start := p.i
		for p.i < len(p.s) && !strings.ContainsRune(" \t\r\n();\"", rune(p.s[p.i])) {
			p.i++
		}
		atom := p.s[start:p.i]
		if !plainSymbol(atom) {
			return sexp{}, fmt.Errorf("%q at byte %d, which is not a plain symbol", atom, start)
		}
		return sexp{atom: atom}, nil
	}
}

// plainSymbol reports whether atom is printable ASCII with none of the
// characters that start other syntax: # (a #| |# comment, #; and #t), | and
// the quote marks ', ` and ,. A deny in a block comment is not in force, and
// Seatbelt may split a symbol where this reader does not.
func plainSymbol(atom string) bool {
	for i := 0; i < len(atom); i++ {
		if c := atom[i]; c <= ' ' || c > '~' || strings.IndexByte("#|'`,", c) >= 0 {
			return false
		}
	}
	return true
}
