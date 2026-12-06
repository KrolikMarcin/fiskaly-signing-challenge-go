package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/domain"
)

type createDeviceRequest struct {
	ID        string `json:"id"`
	Algorithm string `json:"algorithm"`
	Label     string `json:"label"`
}

type deviceResponse struct {
	ID               string `json:"id"`
	Algorithm        string `json:"algorithm"`
	Label            string `json:"label"`
	SignatureCounter uint64 `json:"signature_counter"`
	PublicKey        string `json:"public_key"`
}

type signTransactionRequest struct {
	DataToBeSigned string `json:"data_to_be_signed"`
}

type signatureResponse struct {
	Signature  string `json:"signature"`
	SignedData string `json:"signed_data"`
}

// createDevice handles POST /api/v0/devices.
func (s *Server) createDevice(w http.ResponseWriter, r *http.Request) {
	var request createDeviceRequest
	if err := s.decodeJSON(w, r, &request); err != nil {
		s.writeError(w, r, err)
		return
	}

	id, err := domain.ParseDeviceID(request.ID)
	if err != nil {
		s.writeError(w, r, err)
		return
	}

	device, err := s.devices.CreateDevice(r.Context(), id, domain.Algorithm(request.Algorithm), request.Label)
	if err != nil {
		s.writeError(w, r, err)
		return
	}

	w.Header().Set("Location", "/api/v0/devices/"+device.ID.String())
	writeAPIResponse(w, http.StatusCreated, toDeviceResponse(device))
}

// listDevices handles GET /api/v0/devices.
func (s *Server) listDevices(w http.ResponseWriter, r *http.Request) {
	devices, err := s.devices.ListDevices(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}

	response := make([]deviceResponse, 0, len(devices))
	for _, device := range devices {
		response = append(response, toDeviceResponse(device))
	}
	writeAPIResponse(w, http.StatusOK, response)
}

// getDevice handles GET /api/v0/devices/{id}.
func (s *Server) getDevice(w http.ResponseWriter, r *http.Request) {
	id, err := domain.ParseDeviceID(r.PathValue("id"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}

	device, err := s.devices.GetDevice(r.Context(), id)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeAPIResponse(w, http.StatusOK, toDeviceResponse(device))
}

// signTransaction handles POST /api/v0/devices/{id}/signatures. A request
// with an Idempotency-Key header (a UUID) that repeats an earlier key for the
// device gets the earlier signature.
func (s *Server) signTransaction(w http.ResponseWriter, r *http.Request) {
	var request signTransactionRequest
	if err := s.decodeJSON(w, r, &request); err != nil {
		s.writeError(w, r, err)
		return
	}

	id, err := domain.ParseDeviceID(r.PathValue("id"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	idempotencyKey, err := parseIdempotencyKey(r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}

	signature, err := s.devices.SignTransaction(r.Context(), id, request.DataToBeSigned, idempotencyKey)
	if err != nil {
		s.writeError(w, r, err)
		return
	}

	writeAPIResponse(w, http.StatusOK, signatureResponse{
		Signature:  base64.StdEncoding.EncodeToString(signature.Value),
		SignedData: signature.SignedData,
	})
}

// parseIdempotencyKey returns the request's Idempotency-Key header, or
// uuid.Nil if there is none.
func parseIdempotencyKey(r *http.Request) (uuid.UUID, error) {
	header := r.Header.Get("Idempotency-Key")
	if header == "" {
		return uuid.Nil, nil
	}
	return domain.ParseIdempotencyKey(header)
}

func toDeviceResponse(device domain.DeviceInfo) deviceResponse {
	return deviceResponse{
		ID:               device.ID.String(),
		Algorithm:        string(device.Algorithm),
		Label:            device.Label,
		SignatureCounter: device.SignatureCounter,
		PublicKey:        device.PublicKeyPEM,
	}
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
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError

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
