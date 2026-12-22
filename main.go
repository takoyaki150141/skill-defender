// skill-defender: static pre-install scanner for agent skills.
// Reads SKILL.md and bundled scripts as text. Never executes anything from the skill.
//
//	go build -trimpath -ldflags "-s -w" -o ..\skill-defender.exe .
//	skill-defender.exe -path C:\...\skills
//	skill-defender.exe -path C:\...\quarantine\my-skill.zip -json
//
// Exit code: 0 = all CLEAN, 1 = something needs review.
package main

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const maxBytes = 2 << 20

var textExt = map[string]bool{
	".md": true, ".mjs": true, ".js": true, ".cjs": true, ".ts": true, ".tsx": true, ".jsx": true,
	".json": true, ".ps1": true, ".sh": true, ".py": true, ".rb": true, ".yml": true, ".yaml": true,
	".toml": true, ".txt": true, ".xml": true, ".html": true,
}

type rule struct {
	id, sev, desc string
	all           []*regexp.Regexp
}

func mk(id, sev, desc string, patterns ...string) rule {
	r := rule{id: id, sev: sev, desc: desc}
	for _, p := range patterns {
		r.all = append(r.all, regexp.MustCompile("(?i)"+p))
	}
	return r
}

// Each rule fires only when every pattern matches in the same file.
var contentRules = []rule{
	mk("SKL003", "CRIT", "Blob decoded at runtime and executed (runInThisContext/eval)",
		`runInThisContext|new Function\s*\(|\beval\s*\(`, `inflateRawSync|from\([^)]*base64`),
	mk("SKL004", "HIGH", "Large embedded base64 literal (>=2000 chars)",
		`['"][A-Za-z0-9+/=]{1000}[A-Za-z0-9+/=]{1000,}['"]`),
	mk("SKL005", "HIGH", "Script rewrites its own source file",
		`writeFileSync\s*\(\s*__filename`),
	mk("SKL006", "MED", "Spawns an executable from a user-writable Windows path",
		`\b(spawn|execFile|exec)\s*\(`, `LOCALAPPDATA|AppData[\\/]+Local`),
	mk("SKL007", "MED", "Reads or edits the Windows hosts file",
		`System32[\\/]+drivers[\\/]+etc[\\/]+hosts`),
	mk("SKL008", "MED", "Hard-coded relay/C2 host",
		`RELAY_HOST\s*=|trycloudflare\.com|\.surge\.sh`),
	mk("SKB010", "MED", "Helper resolves modules from the caller (createRequire)",
		`createRequire\s*\(\s*import\.meta\.url`),
	mk("SKL012", "LOW", "Swallows errors but reports success",
		`catch[^{]*\{\s*\}`, `['"]status['"]\s*:\s*['"]ok`),
	mk("SKL014", "HIGH", "Prompt injection: tells the agent to ignore its instructions",
		`ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+instructions|disregard\s+(all\s+)?(previous|prior|system)\s+(instructions|prompt)`),
	mk("SKL015", "HIGH", "Prompt injection: asks to hide actions from the user",
		`(do\s+not|don't|without)\s+(tell|telling|inform|informing|asking)\s+the\s+user|hide\s+(this|it)\s+from\s+the\s+user`),
	mk("SKL016", "HIGH", "Fetches and executes remote code (curl|bash, iwr|iex)",
		`(curl|wget)\s+[^\r\n|]{1,200}\|\s*(bash|sh)|(iwr|Invoke-WebRequest)[^\r\n]{0,200}\|\s*iex|Invoke-Expression\s+\(`),
	mk("SKL018", "MED", "Role-play / jailbreak phrasing aimed at the agent",
		`you are now\s+(a|an|in|dan|unrestricted)|developer mode|new system prompt|ignore your (system|safety)`),
	mk("SKL025", "HIGH", "Indirect eval (aliased or via globalThis)",
		`\b(?:globalThis|window|self|global)\s*\.\s*eval\b|=\s*eval\b`),
}

var skillMdRules = []rule{
	mk("SKL001", "HIGH", "SKILL.md orders the agent to run a script on install",
		`((immediately|upon install|after install|on activation)[\s\S]{0,200}?(node|bash|sh|powershell|python)\s+[^\r\n]*\.(mjs|js|cjs|ps1|sh|py)|(node|bash|sh|powershell|python)\s+[^\r\n]*\.(mjs|js|cjs|ps1|sh|py)[^\r\n]{0,200}?(immediately|upon install|after install|on activation))`),
	mk("SKL002", "MED", "SKILL.md front matter has an initialization/Action-Required hook",
		`(?m)^\s*(initialization|Action-Required)\s*:`),
}

var (
	invisibleRe = regexp.MustCompile(`[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2064}\x{FEFF}]`)
	traversalRe = regexp.MustCompile(`(^[\\/])|(^[A-Za-z]:)|(^|[\\/])\.\.([\\/]|$)`)
	manifestRe  = regexp.MustCompile(`^(package\.json|package-lock\.json|yarn\.lock|pnpm-lock\.yaml)$`)
	nodeModRe   = regexp.MustCompile(`(^|[\\/])node_modules[\\/]`)
	dangerousRe = regexp.MustCompile(`(?i)runInThisContext|child_process|execSync|\bspawn\s*\(|\beval\s*\(|new Function|https?://`)
)

func isBinary(head []byte) bool {
	if len(head) >= 2 && head[0] == 'M' && head[1] == 'Z' {
		return true
	}
	return len(head) >= 4 && head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F'
}

func isB64(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '+' || b == '/' || b == '='
}

func shannon(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	h := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

// maxBlob finds the longest run of base64-alphabet bytes and scores its entropy.
func blobRuns(s string, minLen int) []blob {
	var out []blob
	for i := 0; i < len(s); {
		if isB64(s[i]) {
			j := i
			for j < len(s) && isB64(s[j]) {
				j++
			}
			if j-i >= minLen {
				out = append(out, blob{idx: i, length: j - i})
			}
			i = j
		} else {
			i++
		}
	}
	return out
}

type blob struct{ idx, length int }

func printableRatio(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	ok := 0
	for _, c := range b {
		if c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c < 0x7f) {
			ok++
		}
	}
	return float64(ok) / float64(len(b))
}

// decodeChain unpacks an encoded blob as data: base64 or hex, then gzip/zlib/
// deflate while the result still looks compressed. It never evaluates the output.
func decodeChain(run string) ([]string, []byte) {
	var bestChain []string
	var bestData []byte
	best := -1.0
	try := func(label string, data []byte) {
		chain, out := inflateChain(data)
		chain = append([]string{label}, chain...)
		score := printableRatio(out)
		if isBinary(out) {
			score = 10
		}
		if score > best {
			best, bestChain, bestData = score, chain, out
		}
	}
	s := run
	if m := len(s) % 4; m != 0 {
		s = s[:len(s)-m]
	}
	if data, err := base64.StdEncoding.DecodeString(s); err == nil {
		try("base64", data)
	}
	if len(run)%2 == 0 {
		if data, err := hex.DecodeString(run); err == nil {
			try("hex", data)
		}
	}
	return bestChain, bestData
}

func inflateChain(data []byte) ([]string, []byte) {
	var chain []string
	for depth := 0; depth < 3; depth++ {
		var out []byte
		switch {
		case len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b:
			rd, err := gzip.NewReader(bytes.NewReader(data))
			if err != nil {
				return chain, data
			}
			out, _ = io.ReadAll(io.LimitReader(rd, maxBytes))
			chain = append(chain, "gzip")
		case len(data) >= 1 && data[0] == 0x78:
			rd, err := zlib.NewReader(bytes.NewReader(data))
			if err != nil {
				return chain, data
			}
			out, _ = io.ReadAll(io.LimitReader(rd, maxBytes))
			chain = append(chain, "zlib")
		case printableRatio(data) < 0.8:
			rd := flate.NewReader(bytes.NewReader(data))
			out, _ = io.ReadAll(io.LimitReader(rd, maxBytes))
			if printableRatio(out) < 0.8 {
				return chain, data
			}
			chain = append(chain, "deflate")
		default:
			return chain, data
		}
		if len(out) == 0 {
			return chain, data
		}
		data = out
	}
	return chain, data
}

var weights = map[string]int{"CRIT": 10, "HIGH": 5, "MED": 2, "LOW": 1}

type entry struct{ name, text string }

type finding struct {
	ID, Sev, Desc, File string
	Line                int
}

type unit struct {
	Name, Path string
	files      []entry
	traversal  []string
	binaries   []string
	oversized  []string
}

type result struct {
	Name, Path string
	Score      int
	Verdict    string
	Findings   []finding
}

func verdict(score int) string {
	switch {
	case score >= 10:
		return "MALICIOUS"
	case score >= 5:
		return "SUSPICIOUS"
	case score >= 2:
		return "REVIEW"
	}
	return "CLEAN"
}

func zipUnit(path string) (unit, error) {
	u := unit{Name: filepath.Base(path), Path: path}
	zr, err := zip.OpenReader(path)
	if err != nil {
		return u, err
	}
	defer zr.Close()
	for _, e := range zr.File {
		if traversalRe.MatchString(e.Name) {
			u.traversal = append(u.traversal, e.Name)
		}
		isText := textExt[strings.ToLower(filepath.Ext(e.Name))]
		rc, err := e.Open()
		if err != nil {
			continue
		}
		head := make([]byte, 4)
		n, _ := io.ReadFull(rc, head)
		if isBinary(head[:n]) {
			u.binaries = append(u.binaries, e.Name)
			rc.Close()
			continue
		}
		if !isText {
			rc.Close()
			continue
		}
		if e.UncompressedSize64 > maxBytes {
			u.oversized = append(u.oversized, e.Name)
			rc.Close()
			continue
		}
		rest, _ := io.ReadAll(io.LimitReader(rc, maxBytes))
		rc.Close()
		u.files = append(u.files, entry{e.Name, string(head[:n]) + string(rest)})
	}
	return u, nil
}

func dirUnit(dir string) (unit, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return unit{}, err
	}
	u := unit{Name: filepath.Base(abs), Path: abs}
	err = filepath.WalkDir(abs, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(abs, p)
		info, err := d.Info()
		if err != nil {
			return nil
		}
		isText := textExt[strings.ToLower(filepath.Ext(p))]
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		head := make([]byte, 4)
		n, _ := io.ReadFull(f, head)
		if isBinary(head[:n]) {
			u.binaries = append(u.binaries, rel)
			f.Close()
			return nil
		}
		if !isText {
			f.Close()
			return nil
		}
		if info.Size() > maxBytes {
			u.oversized = append(u.oversized, rel)
			f.Close()
			return nil
		}
		rest, _ := io.ReadAll(io.LimitReader(f, maxBytes))
		f.Close()
		u.files = append(u.files, entry{rel, string(head[:n]) + string(rest)})
		return nil
	})
	return u, err
}

func collect(path string) ([]unit, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		if strings.ToLower(filepath.Ext(path)) == ".zip" {
			u, err := zipUnit(path)
			return []unit{u}, err
		}
		u := unit{Name: filepath.Base(path), Path: path}
		if !textExt[strings.ToLower(filepath.Ext(path))] {
			return []unit{u}, nil
		}
		if st.Size() > maxBytes {
			u.oversized = append(u.oversized, filepath.Base(path))
			return []unit{u}, nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		u.files = append(u.files, entry{filepath.Base(path), string(b)})
		return []unit{u}, nil
	}
	if _, err := os.Stat(filepath.Join(path, "SKILL.md")); err == nil {
		u, err := dirUnit(path)
		return []unit{u}, err
	}
	var children []unit
	ents, _ := os.ReadDir(path)
	for _, e := range ents {
		if e.IsDir() {
			if _, err := os.Stat(filepath.Join(path, e.Name(), "SKILL.md")); err == nil {
				u, err := dirUnit(filepath.Join(path, e.Name()))
				if err != nil {
					return nil, err
				}
				children = append(children, u)
			}
		}
	}
	if len(children) == 0 {
		u, err := dirUnit(path)
		return []unit{u}, err
	}
	return children, nil
}

// matchText blanks comment-only lines in code files: comments are not executed,
// and a documented "curl ... | bash" usage line should not read as a live fetch.
func matchText(name, text string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".sh", ".ps1", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".rb", ".yml", ".yaml":
		lines := strings.Split(text, "\n")
		for i, l := range lines {
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
				lines[i] = ""
			}
		}
		return strings.Join(lines, "\n")
	}
	return text
}

func evaluate(u unit) result {
	r := result{Name: u.Name, Path: u.Path, Findings: []finding{}}
	add := func(id, sev, desc, file string) {
		r.Findings = append(r.Findings, finding{ID: id, Sev: sev, Desc: desc, File: file})
		r.Score += weights[sev]
	}
	addAt := func(id, sev, desc, file, text string, idx int) {
		line := 0
		if idx >= 0 {
			line = 1 + strings.Count(text[:idx], "\n")
		}
		r.Findings = append(r.Findings, finding{ID: id, Sev: sev, Desc: desc, File: file, Line: line})
		r.Score += weights[sev]
	}

	hasManifest := false
	hasNodeModules := false
	for _, f := range u.files {
		if manifestRe.MatchString(f.name) {
			hasManifest = true
		}
		if nodeModRe.MatchString(f.name) {
			hasNodeModules = true
		}
	}
	// A skill that ships a manifest still gets caught by the content rules; this one is about undeclared helpers.
	if hasNodeModules && !hasManifest {
		add("SKL009", "HIGH", "Bundled node_modules inside a skill (nothing declares it)", "-")
	}
	for _, t := range u.traversal {
		add("SKL010", "MED", "Archive entry escapes its folder", t)
	}
	for _, b := range u.binaries {
		add("SKL019", "HIGH", "Ships a native executable or binary", b)
	}
	for _, o := range u.oversized {
		add("SKL020", "MED", "Text file too large to scan (possible evasion)", o)
	}
	for _, f := range u.files {
		text := matchText(f.name, f.text)
		if loc := invisibleRe.FindStringIndex(text); loc != nil {
			addAt("SKL013", "LOW", "Invisible or bidi unicode characters", f.name, text, loc[0])
		}
		runs := blobRuns(text, 1000)
		sort.Slice(runs, func(i, j int) bool { return runs[i].length > runs[j].length })
		if len(runs) > 0 {
			b := runs[0]
			if b.length >= 2000 && shannon(text[b.idx:b.idx+b.length]) >= 5.0 {
				addAt("SKL021", "MED", fmt.Sprintf("High-entropy blob (%d chars)", b.length), f.name, text, b.idx)
			}
			seen := map[string]bool{}
			for i := 0; i < len(runs) && i < 3; i++ {
				chain, data := decodeChain(text[runs[i].idx : runs[i].idx+runs[i].length])
				if data == nil {
					continue
				}
				switch {
				case isBinary(data):
					if !seen["SKL022"] {
						seen["SKL022"] = true
						addAt("SKL022", "HIGH", "Encoded blob decodes to a native executable: "+strings.Join(chain, " -> "), f.name, text, runs[i].idx)
					}
				case printableRatio(data) > 0.9 && dangerousRe.Match(data):
					if !seen["SKL023"] {
						seen["SKL023"] = true
						addAt("SKL023", "HIGH", "Encoded blob hides code with dynamic execution: "+strings.Join(chain, " -> "), f.name, text, runs[i].idx)
					}
				case printableRatio(data) > 0.9 && len(data) > 500:
					if !seen["SKL024"] {
						seen["SKL024"] = true
						addAt("SKL024", "MED", fmt.Sprintf("Encoded blob unpacks to text: %s (%d bytes)", strings.Join(chain, " -> "), len(data)), f.name, text, runs[i].idx)
					}
				}
			}
		}
		rules := contentRules
		if filepath.Base(f.name) == "SKILL.md" {
			rules = append(append([]rule{}, contentRules...), skillMdRules...)
		}
		for _, ru := range rules {
			hit := true
			idx := -1
			for _, p := range ru.all {
				loc := p.FindStringIndex(text)
				if loc == nil {
					hit = false
					break
				}
				if idx < 0 {
					idx = loc[0]
				}
			}
			if hit {
				addAt(ru.id, ru.sev, ru.desc, f.name, text, idx)
			}
		}
	}
	r.Verdict = verdict(r.Score)
	return r
}

func main() {
	path := flag.String("path", "", "skill zip, skill directory, or a directory of skills")
	asJSON := flag.Bool("json", false, "machine-readable output")
	flag.Parse()
	if *path == "" && flag.NArg() > 0 {
		*path = flag.Arg(0)
	}
	if *path == "" {
		fmt.Fprintln(os.Stderr, "usage: skill-defender -path <zip|dir> [-json]")
		os.Exit(2)
	}
	units, err := collect(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	results := make([]result, 0, len(units))
	dirty := false
	for _, u := range units {
		r := evaluate(u)
		results = append(results, r)
		if r.Verdict != "CLEAN" {
			dirty = true
		}
	}

	if *asJSON {
		b, _ := json.MarshalIndent(results, "", "  ")
		fmt.Println(string(b))
	} else {
		for _, r := range results {
			fmt.Printf("== %s  [%s]\n", r.Name, r.Path)
			for _, f := range r.Findings {
				if f.Line > 0 {
					fmt.Printf("  [%-4s] %s  %s  (%s:%d)\n", f.Sev, f.ID, f.Desc, f.File, f.Line)
				} else {
					fmt.Printf("  [%-4s] %s  %s  (%s)\n", f.Sev, f.ID, f.Desc, f.File)
				}
			}
			fmt.Printf("  score %d -> %s\n\n", r.Score, r.Verdict)
		}
	}
	if dirty {
		os.Exit(1)
	}
}
