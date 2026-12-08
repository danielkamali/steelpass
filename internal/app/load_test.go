package app

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"steelpass/internal/ids"
	"steelpass/internal/ratelimit"
)

// TestLoad measures the server with 50 people (docs/security-review.md,
// "Load test"). It runs only with SP_LOAD=1:
//
//	SP_LOAD=1 go test -count=1 -run '^TestLoad$' -v ./internal/app
//
// Requests go over real HTTP to the real handlers and a real SQLite file.
// The server never sees plaintext, so fake ciphertext of the right shape
// loads it the same way browsers do. Passkeys and Cloudflare Access are the
// test fakes.
func TestLoad(t *testing.T) {
	if os.Getenv("SP_LOAD") == "" {
		t.Skip("set SP_LOAD=1 to run the load test")
	}
	const people = 50
	dur := 30 * time.Second
	if d, err := time.ParseDuration(os.Getenv("SP_LOAD_DURATION")); err == nil {
		dur = d
	}

	h := newHarness(t)
	h.now = time.Now()
	h.a.Now = time.Now // rate limits and sessions on the real clock

	// ---- seed: 50 people, a personal folder each, 5 shared folders ----
	var ps []*person
	for i := 0; i < people; i++ {
		ps = append(ps, h.addPerson(fmt.Sprintf("user%02d@example.org", i), "member"))
	}
	type folderInfo struct {
		id      string
		entries []string
	}
	personal := map[string]*folderInfo{}
	for _, p := range ps {
		f := &folderInfo{id: h.folder(p, "Personal")}
		for j := 0; j < 40; j++ {
			f.entries = append(f.entries, h.putEntry(p, f.id))
		}
		personal[p.ID] = f
	}
	var shared []*folderInfo
	for s := 0; s < 5; s++ {
		owner := ps[s]
		f := &folderInfo{id: h.folder(owner, fmt.Sprintf("Team %d", s))}
		for _, p := range ps {
			if p != owner {
				h.addMember(f.id, p, "editor")
			}
		}
		for j := 0; j < 200; j++ {
			f.entries = append(f.entries, h.putEntry(owner, f.id))
		}
		shared = append(shared, f)
	}

	srv := httptest.NewServer(h.public)
	defer srv.Close()
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 200}, Timeout: 30 * time.Second}
	call := func(p *person, ip, method, path string, body any) (int, map[string]any, time.Duration) {
		var b io.Reader
		if body != nil {
			j, _ := json.Marshal(body)
			b = bytes.NewReader(j)
		}
		r, _ := http.NewRequest(method, srv.URL+path, b)
		r.Host = "vault.example.org"
		r.Header.Set("Origin", "https://vault.example.org")
		r.Header.Set("X-SteelPass", "1")
		r.Header.Set("Cf-Connecting-IP", ip)
		r.Header.Set("Cf-Access-Jwt-Assertion", "ok:"+p.Email)
		if p.pub != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-sp", Value: p.pub})
		}
		start := time.Now()
		res, err := client.Do(r)
		d := time.Since(start)
		if err != nil {
			return 0, nil, d
		}
		defer res.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		for _, c := range res.Cookies() {
			if c.Name == "__Host-sp" {
				p.pub = c.Value
			}
		}
		return res.StatusCode, out, d
	}

	stats := newLatencies()

	// unlock: what the browser fetches after the master password opens the bundle.
	unlock := func(p *person, ip string) bool {
		okAll := true
		for _, path := range []string{"/api/me", "/api/me/keys", "/api/roots", "/api/directory", "/api/folders"} {
			code, _, d := call(p, ip, "GET", path, nil)
			stats.add("unlock "+path, code, d)
			okAll = okAll && code == 200
		}
		for _, f := range append([]*folderInfo{personal[p.ID]}, shared...) {
			code, _, d := call(p, ip, "GET", "/api/folders/"+f.id+"/entries", nil)
			stats.add("unlock list entries", code, d)
			okAll = okAll && code == 200
		}
		return okAll
	}
	signIn := func(p *person, ip string) int {
		p.pub = ""
		code, b, d := call(p, ip, "POST", "/api/auth/login/begin", map[string]any{})
		stats.add("sign-in begin", code, d)
		if code != 200 {
			return code
		}
		opts := b["options"].(map[string]any)
		code, _, d = call(p, ip, "POST", "/api/auth/login/finish", map[string]any{"ceremony": b["ceremony"],
			"credential": map[string]any{"ok": true, "challenge": opts["challenge"], "handle": hex.EncodeToString(p.Handle)}})
		stats.add("sign-in finish", code, d)
		return code
	}
	stepUp := func(p *person, ip string) {
		code, b, d := call(p, ip, "POST", "/api/auth/stepup/begin", map[string]any{})
		stats.add("step-up", code, d)
		if code != 200 {
			return
		}
		opts := b["options"].(map[string]any)
		code, _, d = call(p, ip, "POST", "/api/auth/stepup/finish", map[string]any{"ceremony": b["ceremony"],
			"credential": map[string]any{"ok": true, "challenge": opts["challenge"]}})
		stats.add("step-up", code, d)
	}

	// ---- 1. morning rush: everyone signs in and unlocks within a second ----
	// a) all from one office IP (one NAT address), b) each from their own.
	for _, mode := range []string{"one office IP", "separate IPs"} {
		stats.reset()
		var wg sync.WaitGroup
		var mu sync.Mutex
		refused, failed := 0, 0
		start := time.Now()
		for i, p := range ps {
			ip := "203.0.113.7"
			if mode == "separate IPs" {
				ip = fmt.Sprintf("198.51.100.%d", i+1)
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				time.Sleep(time.Duration(rand.IntN(1000)) * time.Millisecond)
				code := signIn(p, ip)
				ok := code == 200 && unlock(p, ip)
				mu.Lock()
				defer mu.Unlock()
				if code == http.StatusTooManyRequests {
					refused++
				} else if !ok {
					failed++
				}
			}()
		}
		wg.Wait()
		t.Logf("MORNING RUSH (%s): %d people in %v; %d refused by the sign-in rate limit, %d other failures",
			mode, people, time.Since(start).Round(time.Millisecond), refused, failed)
		stats.report(t)
		h.a.authLimit, h.a.authIPLimit = ratelimit.New(10, time.Minute), ratelimit.New(300, time.Minute) // the next round starts fresh (same limits as app.go)
	}

	// Everyone signed in (separate IPs round) and stepped up for reveals.
	for i, p := range ps {
		stepUp(p, fmt.Sprintf("198.51.100.%d", i+1))
	}

	// ---- 2. sustained load: every person busy without pause ----
	stats.reset()
	var memMu sync.Mutex
	var peakHeap uint64
	stop := make(chan struct{})
	go func() {
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(250 * time.Millisecond):
				runtime.ReadMemStats(&m)
				memMu.Lock()
				peakHeap = max(peakHeap, m.HeapInuse)
				memMu.Unlock()
			}
		}
	}()
	deadline := time.Now().Add(dur)
	var wg sync.WaitGroup
	for i, p := range ps {
		ip := fmt.Sprintf("198.51.100.%d", i+1)
		mine := personal[p.ID]
		wg.Add(1)
		go func() {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(uint64(i), 7))
			pick := func() (*folderInfo, string) {
				f := mine
				if rng.IntN(2) == 0 {
					f = shared[rng.IntN(len(shared))]
				}
				return f, f.entries[rng.IntN(len(f.entries))]
			}
			for time.Now().Before(deadline) {
				switch n := rng.IntN(100); {
				case n < 35: // browse a folder
					f, _ := pick()
					code, _, d := call(p, ip, "GET", "/api/folders/"+f.id+"/entries", nil)
					stats.add("list entries", code, d)
				case n < 60: // reveal or copy a password
					f, e := pick()
					purpose := "copy"
					if n < 45 {
						purpose = "reveal"
					}
					code, _, d := call(p, ip, "GET", "/api/folders/"+f.id+"/entries/"+e+"/secret?purpose="+purpose, nil)
					stats.add("reveal/copy secret", code, d)
				case n < 75:
					code, _, d := call(p, ip, "GET", "/api/me", nil)
					stats.add("me", code, d)
				case n < 85: // edit: re-put with the current revision
					f := mine
					e := f.entries[rng.IntN(len(f.entries))]
					code, b, d := call(p, ip, "GET", "/api/folders/"+f.id+"/entries", nil)
					stats.add("list entries", code, d)
					rev := revisionOf(b, e)
					code, _, d = call(p, ip, "PUT", "/api/folders/"+f.id+"/entries/"+e, map[string]any{
						"keyVersion": 1, "expectedRevision": rev, "summary": ct(2), "secret": ct(2)})
					stats.add("edit entry", code, d)
				case n < 90:
					code, _, d := call(p, ip, "PUT", "/api/folders/"+mine.id+"/entries/"+ids.New(), map[string]any{
						"keyVersion": 1, "expectedRevision": 0, "summary": ct(2), "secret": ct(2)})
					stats.add("create entry", code, d)
				case n < 95:
					code, _, d := call(p, ip, "GET", "/api/directory", nil)
					stats.add("directory", code, d)
				default:
					code, _, d := call(p, ip, "GET", "/api/me/activity", nil)
					stats.add("my activity", code, d)
				}
			}
		}()
	}
	wg.Wait()
	close(stop)
	t.Logf("SUSTAINED LOAD: %d people with no pause for %v", people, dur)
	stats.report(t)
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	maxRSS := ru.Maxrss // bytes on macOS, KiB on Linux
	if runtime.GOOS == "linux" {
		maxRSS *= 1024
	}
	fi, _ := os.Stat(filepath.Join(h.a.Cfg.DataDir, "steelpass.db"))
	t.Logf("MEMORY: peak Go heap in use %.1f MB; peak process RSS %.1f MB (includes the load generator)",
		float64(peakHeap)/1e6, float64(maxRSS)/1e6)
	if fi != nil {
		t.Logf("DATABASE: %.1f MB after the run", float64(fi.Size())/1e6)
	}
}

// putEntry creates an entry with realistic sizes (two 64-byte blocks each part).
func (h *harness) putEntry(p *person, folder string) string {
	h.t.Helper()
	id := ids.New()
	r := h.do(req{method: "PUT", path: "/api/folders/" + folder + "/entries/" + id, as: p,
		body: map[string]any{"keyVersion": 1, "expectedRevision": 0, "summary": ct(2), "secret": ct(2)}})
	if r.Code != 200 {
		h.t.Fatalf("put entry: %d %s", r.Code, r.Raw)
	}
	return id
}

func revisionOf(b map[string]any, id string) any {
	list, _ := b["entries"].([]any)
	for _, x := range list {
		if m, ok := x.(map[string]any); ok && m["id"] == id {
			return m["revision"]
		}
	}
	return 0
}

// ---- latency bookkeeping ----

type latencies struct {
	mu    sync.Mutex
	start time.Time
	by    map[string][]time.Duration
	codes map[string]map[int]int
}

func newLatencies() *latencies { l := &latencies{}; l.reset(); return l }

func (l *latencies) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.start, l.by, l.codes = time.Now(), map[string][]time.Duration{}, map[string]map[int]int{}
}

func (l *latencies) add(op string, code int, d time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.by[op] = append(l.by[op], d)
	if l.codes[op] == nil {
		l.codes[op] = map[int]int{}
	}
	l.codes[op][code]++
}

func (l *latencies) report(t *testing.T) {
	l.mu.Lock()
	defer l.mu.Unlock()
	el := time.Since(l.start).Seconds()
	var ops []string
	total := 0
	for k, v := range l.by {
		ops = append(ops, k)
		total += len(v)
	}
	sort.Strings(ops)
	t.Logf("  %-28s %7s %8s %8s %8s %8s  %s", "operation", "count", "p50", "p95", "p99", "max", "status codes")
	for _, op := range ops {
		d := l.by[op]
		sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
		q := func(f float64) string {
			return d[min(len(d)-1, int(f*float64(len(d))))].Round(10 * time.Microsecond).String()
		}
		var cs []string
		for c, n := range l.codes[op] {
			cs = append(cs, fmt.Sprintf("%d×%d", c, n))
		}
		sort.Strings(cs)
		t.Logf("  %-28s %7d %8s %8s %8s %8s  %s", op, len(d), q(.5), q(.95), q(.99), d[len(d)-1].Round(10*time.Microsecond), strings.Join(cs, " "))
	}
	t.Logf("  total %d requests in %.1fs = %.0f requests/s", total, el, float64(total)/el)
}
