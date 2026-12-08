package app

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// static serves the embedded frontend. Known files are served as they are;
// any other non-API path gets index.html, so /vault/123 loads the app and
// the client router takes over. Nothing is cached by the browser: after an
// upgrade everyone gets the new bundle at once.
func (a *App) static(mux *http.ServeMux) {
	if a.Static == nil {
		return
	}
	files := http.FileServerFS(a.Static)
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			notFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name != "" && name != "index.html" {
			if st, err := fs.Stat(a.Static, name); err == nil && !st.IsDir() {
				files.ServeHTTP(w, r)
				return
			}
		}
		b, err := fs.ReadFile(a.Static, "index.html")
		if err != nil {
			notFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(b)
	})
}
