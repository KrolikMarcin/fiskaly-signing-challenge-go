package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/domain"
)

// response is the generic API response container.
type response struct {
	Data any `json:"data"`
}

// errorResponse is the generic error API response container.
type errorResponse struct {
	Errors []string `json:"errors"`
}

// decodeJSON reads the request body, up to Config.MaxRequestBodyBytes, and decodes a
// single JSON object into dst. Unknown fields and trailing data are rejected.
func (s *Server) decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	// Read the whole body first: json.Decoder does not always expose
	// *http.MaxBytesError.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.config.MaxRequestBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return err
		}
		// The cause, such as a timeout or a reset connection, is logged but
		// kept from the client.
		s.logger.InfoContext(r.Context(), "could not read request body",
			"method", r.Method, "path", r.URL.Path, "error", err)

		return fmt.Errorf("%w: could not read request body", domain.ErrInvalidInput)
	}

	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(dst); err != nil {
		return fmt.Errorf("%w: %s", domain.ErrInvalidInput, describeDecodeError(err))
	}

	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: request body must contain a single JSON object", domain.ErrInvalidInput)
	}

	return nil
}

// describeDecodeError turns a JSON decoding error into a message for the
// client, without Go type names.
func describeDecodeError(err error) string {
	var (
		syntaxErr *json.SyntaxError
		typeErr   *json.UnmarshalTypeError
	)

	switch {
	case errors.Is(err, io.EOF):
		return "request body must not be empty"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "malformed JSON: unexpected end of input"
	case errors.As(err, &syntaxErr):
		return fmt.Sprintf("malformed JSON at offset %d", syntaxErr.Offset)
	case errors.As(err, &typeErr) && typeErr.Field != "":
		return fmt.Sprintf("field %q has the wrong type", typeErr.Field)
	case errors.As(err, &typeErr):
		return "request body must be a JSON object"
	case strings.HasPrefix(err.Error(), "json: unknown field "):
		// encoding/json has no typed error for unknown fields.
		return "request body contains an unknown field"
	default:
		return "malformed request body"
	}
}

// writeAPIResponse takes an HTTP status code and a generic data struct
// and writes those as an HTTP response in a structured format.
func writeAPIResponse(w http.ResponseWriter, code int, data any) {
	writeJSON(w, code, response{Data: data})
}

// writeErrorResponse takes an HTTP status code and a slice of errors
// and writes those as an HTTP error response in a structured format.
func writeErrorResponse(w http.ResponseWriter, code int, errors []string) {
	writeJSON(w, code, errorResponse{Errors: errors})
}

// writeJSON writes body as JSON with the status code, or a 500 if body cannot
// be marshaled. The response types hold only strings and integers, so
// marshaling them does not fail.
func writeJSON(w http.ResponseWriter, code int, body any) {
	bytes, err := json.Marshal(body)
	if err != nil {
		writeInternalError(w)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(bytes)
}

// writeInternalError writes a default internal error message as an HTTP response.
func writeInternalError(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte(http.StatusText(http.StatusInternalServerError)))
}
