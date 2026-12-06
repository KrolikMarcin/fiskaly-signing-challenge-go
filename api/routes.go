package api

import (
	"context"
	"net/http"
)

// Handler returns the HTTP handler with all routes registered.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v0/health", s.health)
	mux.HandleFunc("POST /api/v0/devices", s.createDevice)
	mux.HandleFunc("GET /api/v0/devices", s.listDevices)
	mux.HandleFunc("GET /api/v0/devices/{id}", s.getDevice)
	mux.HandleFunc("POST /api/v0/devices/{id}/signatures", s.signTransaction)

	return s.withRequestTimeout(mux)
}

// withRequestTimeout cancels each request's context after
// Config.RequestTimeout.
func (s *Server) withRequestTimeout(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), s.config.RequestTimeout)
		defer cancel()

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
