package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/domain"
)

// writeError writes the HTTP status and message for err. Client errors get
// their own message; other errors get a generic message and are logged.
func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var tooLarge *http.MaxBytesError

	switch {
	case errors.As(err, &tooLarge):
		writeErrorResponse(w, http.StatusRequestEntityTooLarge, []string{
			fmt.Sprintf("request body must not exceed %d bytes", tooLarge.Limit),
		})
	case errors.Is(err, domain.ErrInvalidInput), errors.Is(err, domain.ErrUnsupportedAlgorithm):
		writeErrorResponse(w, http.StatusBadRequest, []string{err.Error()})
	case errors.Is(err, domain.ErrDeviceNotFound):
		writeErrorResponse(w, http.StatusNotFound, []string{domain.ErrDeviceNotFound.Error()})
	case errors.Is(err, domain.ErrDeviceExists):
		writeErrorResponse(w, http.StatusConflict, []string{domain.ErrDeviceExists.Error()})
	case errors.Is(err, domain.ErrIdempotencyKeyReused):
		writeErrorResponse(w, http.StatusUnprocessableEntity, []string{domain.ErrIdempotencyKeyReused.Error()})
	case errors.Is(err, context.Canceled):
		s.logger.InfoContext(r.Context(), "request cancelled",
			"method", r.Method, "path", r.URL.Path, "error", err)
		writeErrorResponse(w, http.StatusServiceUnavailable, []string{
			http.StatusText(http.StatusServiceUnavailable),
		})
	case errors.Is(err, context.DeadlineExceeded):
		s.logger.WarnContext(r.Context(), "request timed out",
			"method", r.Method, "path", r.URL.Path, "error", err)
		writeErrorResponse(w, http.StatusServiceUnavailable, []string{
			http.StatusText(http.StatusServiceUnavailable),
		})
	default:
		s.logger.ErrorContext(r.Context(), "request failed",
			"method", r.Method, "path", r.URL.Path, "error", err)
		writeErrorResponse(w, http.StatusInternalServerError, []string{
			http.StatusText(http.StatusInternalServerError),
		})
	}
}
