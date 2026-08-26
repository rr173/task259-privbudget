// Package httpapi exposes the RPKI verification service over HTTP. All routes
// are rooted at /api. A tiny path-parameter router (no third-party deps) is
// used so the only external dependency remains the SQLite driver.
package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

type ctxKey int

const paramsKey ctxKey = 0

type route struct {
	method  string
	segs    []string
	handler http.HandlerFunc
}

// Router is a minimal :param router.
type Router struct {
	routes []route
}

// NewRouter constructs an empty router.
func NewRouter() *Router { return &Router{} }

// Handle registers a route. Path segments prefixed with ':' are parameters.
func (r *Router) Handle(method, pattern string, h http.HandlerFunc) {
	segs := strings.Split(strings.Trim(pattern, "/"), "/")
	r.routes = append(r.routes, route{method: method, segs: segs, handler: h})
}

// ServeHTTP dispatches to the first matching route.
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	path := strings.Trim(req.URL.Path, "/")
	parts := strings.Split(path, "/")
	for _, rt := range r.routes {
		if rt.method != req.Method || len(rt.segs) != len(parts) {
			continue
		}
		params := map[string]string{}
		ok := true
		for i, seg := range rt.segs {
			if strings.HasPrefix(seg, ":") {
				params[seg[1:]] = parts[i]
			} else if seg != parts[i] {
				ok = false
				break
			}
		}
		if ok {
			req = req.WithContext(context.WithValue(req.Context(), paramsKey, params))
			rt.handler(w, req)
			return
		}
	}
	http.NotFound(w, req)
}

// Params returns the path parameters for the current request.
func Params(req *http.Request) map[string]string {
	if p, ok := req.Context().Value(paramsKey).(map[string]string); ok {
		return p
	}
	return map[string]string{}
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func readJSON(req *http.Request, v interface{}) error {
	defer req.Body.Close()
	return json.NewDecoder(req.Body).Decode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
