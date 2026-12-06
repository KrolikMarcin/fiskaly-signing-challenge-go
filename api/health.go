package api

import "net/http"

// healthResponse is the JSON response of GET /api/v0/health.
type healthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version"`
}

// health evaluates the health of the service and writes a standardized response.
func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	health := healthResponse{
		Status:  "pass",
		Version: "v0",
	}

	writeAPIResponse(w, http.StatusOK, health)
}
