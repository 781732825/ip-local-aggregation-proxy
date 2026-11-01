// Package webui embeds the built console.
//
// The dist directory is committed so `go build` works without Node installed.
// Rebuilding it is a separate step: `cd web && npm run build`.
package webui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var embedded embed.FS

// FS returns the console's file system rooted at dist.
func FS() (fs.FS, error) {
	return fs.Sub(embedded, "dist")
}

// Handler serves the console, falling back to index.html so client-side routes
// work on a hard refresh. API paths are deliberately not handled here: the admin
// mux registers them first and a catch-all would swallow them.
//
// When the build is missing (fresh checkout without running npm), it returns a
// short page explaining how to build it instead of a confusing 404.
func Handler() http.Handler {
	sub, err := FS()
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "前端资源未内嵌，请先执行 cd web && npm run build", http.StatusServiceUnavailable)
		})
	}
	fileServer := http.FileServer(http.FS(sub))

	index, indexErr := fs.ReadFile(sub, "index.html")

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if clean == "" || clean == "." {
			clean = "index.html"
		}

		// A real asset: let the file server handle content type, range and cache.
		if f, err := sub.Open(clean); err == nil {
			_ = f.Close()
			if strings.HasPrefix(clean, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			fileServer.ServeHTTP(w, r)
			return
		}

		if indexErr != nil {
			http.Error(w, "index.html 缺失，请重新构建前端", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(index)
	})
}

// Built reports whether a console build is embedded.
func Built() bool {
	_, err := fs.Stat(embedded, "dist/index.html")
	return err == nil
}

// IsAsset reports whether p names a file that exists in the embedded build.
//
// The admin guard needs this to tell build output apart from a client-side
// route. Without it every unauthenticated path was answered with index.html,
// including /assets/*.js, so the browser refused the module script (wrong MIME
// type) and the panel never mounted -- a blank page with no login form, on the
// one configuration (password set) where a login form is required.
func IsAsset(p string) bool {
	sub, err := FS()
	if err != nil {
		return false
	}
	clean := strings.TrimPrefix(path.Clean("/"+p), "/")
	if clean == "" || clean == "." {
		clean = "index.html"
	}
	info, err := fs.Stat(sub, clean)
	return err == nil && !info.IsDir()
}
