package api

import (
	"encoding/base64"
	"net/http"

	"github.com/google/uuid"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/domain"
)

// createDeviceRequest is the JSON body of POST /api/v0/devices.
type createDeviceRequest struct {
	ID        string `json:"id"`
	Algorithm string `json:"algorithm"`
	Label     string `json:"label"`
}

// deviceResponse is the JSON representation of a device in responses.
type deviceResponse struct {
	ID               string `json:"id"`
	Algorithm        string `json:"algorithm"`
	Label            string `json:"label"`
	SignatureCounter uint64 `json:"signature_counter"`
	PublicKey        string `json:"public_key"`
}

// signTransactionRequest is the JSON body of
// POST /api/v0/devices/{id}/signatures.
type signTransactionRequest struct {
	DataToBeSigned string `json:"data_to_be_signed"`
}

// signatureResponse is the JSON response to a signed transaction.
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
	// Validate the path and header first, so a failed body read logs only a
	// valid path.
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

	var request signTransactionRequest
	if err := s.decodeJSON(w, r, &request); err != nil {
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

// toDeviceResponse converts a device to its JSON representation.
func toDeviceResponse(device domain.DeviceInfo) deviceResponse {
	return deviceResponse{
		ID:               device.ID.String(),
		Algorithm:        string(device.Algorithm),
		Label:            device.Label,
		SignatureCounter: device.SignatureCounter,
		PublicKey:        device.PublicKeyPEM,
	}
}
