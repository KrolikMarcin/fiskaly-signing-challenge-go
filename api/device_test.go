package api_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/api"
	"github.com/fiskaly/coding-challenges/signing-service-challenge/crypto"
	"github.com/fiskaly/coding-challenges/signing-service-challenge/domain"
	"github.com/fiskaly/coding-challenges/signing-service-challenge/persistence"
	"github.com/fiskaly/coding-challenges/signing-service-challenge/service"
)

type device struct {
	ID               string `json:"id"`
	Algorithm        string `json:"algorithm"`
	Label            string `json:"label"`
	SignatureCounter uint64 `json:"signature_counter"`
	PublicKey        string `json:"public_key"`
}

type signature struct {
	Signature  string `json:"signature"`
	SignedData string `json:"signed_data"`
}

type health struct {
	Status  string `json:"status"`
	Version string `json:"version"`
}

type envelope[T any] struct {
	Data   T        `json:"data"`
	Errors []string `json:"errors"`
}

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	return newTestServerWith(t, api.DefaultConfig(), slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func newTestServerWith(t *testing.T, config api.Config, logger *slog.Logger) *httptest.Server {
	t.Helper()

	devices := service.New(
		persistence.NewInMemoryDeviceRepository(),
		map[domain.Algorithm]service.KeyFactory{
			"RSA": service.Factory(crypto.RSAKeyFactory{Bits: 1024}.Generate),
			"ECC": service.Factory(crypto.ECCKeyFactory{}.Generate),
		},
		service.DefaultConfig(),
	)
	server := httptest.NewServer(api.NewServer(config, devices, logger).Handler())
	t.Cleanup(server.Close)

	return server
}

// call sends a request and decodes the response envelope into T.
func call[T any](t *testing.T, method, url, body string) (*http.Response, envelope[T]) {
	t.Helper()

	request, err := http.NewRequest(method, url, strings.NewReader(body))
	require.NoError(t, err)

	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)

	defer response.Body.Close()

	var decoded envelope[T]
	if strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") {
		require.NoError(t, json.NewDecoder(response.Body).Decode(&decoded))
	}

	return response, decoded
}

func createDevice(t *testing.T, server *httptest.Server, id, algorithm string) device {
	t.Helper()

	body := fmt.Sprintf(`{"id": %q, "algorithm": %q, "label": "till"}`, id, algorithm)
	response, decoded := call[device](t, http.MethodPost, server.URL+"/api/v0/devices", body)
	require.Equal(t, http.StatusCreated, response.StatusCode, decoded.Errors)

	return decoded.Data
}

// TestSigningFlow walks the API the way a client would and verifies the
// spec end to end: signed data format, base case, chaining, counter, and
// signatures that verify against the public key the API exposes.
func TestSigningFlow(t *testing.T) {
	for _, algorithm := range []string{"RSA", "ECC"} {
		t.Run(algorithm, func(t *testing.T) {
			t.Parallel()
			server := newTestServer(t)
			id := uuid.NewString()

			created := createDevice(t, server, id, algorithm)
			assert.Equal(t, device{
				ID:        id,
				Algorithm: algorithm,
				Label:     "till",
				PublicKey: created.PublicKey,
			}, created)

			response, fetched := call[device](t, http.MethodGet, server.URL+"/api/v0/devices/"+id, "")
			require.Equal(t, http.StatusOK, response.StatusCode)
			require.NotEmpty(t, created.PublicKey)
			assert.Equal(t, fetched.Data.PublicKey, created.PublicKey, "create and get return the same key")
			publicKeyPEM := []byte(fetched.Data.PublicKey)

			previous := base64.StdEncoding.EncodeToString([]byte(id))

			for counter := range 3 {
				data := fmt.Sprintf("transaction %d", counter)
				response, signed := call[signature](t, http.MethodPost,
					server.URL+"/api/v0/devices/"+id+"/signatures",
					fmt.Sprintf(`{"data_to_be_signed": %q}`, data))
				require.Equal(t, http.StatusOK, response.StatusCode, signed.Errors)

				assert.Equal(t, fmt.Sprintf("%d_%s_%s", counter, data, previous), signed.Data.SignedData)
				rawSignature, err := base64.StdEncoding.DecodeString(signed.Data.Signature)
				require.NoError(t, err)
				assert.NoError(t, crypto.Verify(publicKeyPEM, []byte(signed.Data.SignedData), rawSignature))

				previous = signed.Data.Signature
			}

			_, fetched = call[device](t, http.MethodGet, server.URL+"/api/v0/devices/"+id, "")
			assert.Equal(t, uint64(3), fetched.Data.SignatureCounter)
		})
	}
}

// TestSigningConcurrently signs with one device from many clients at once over
// HTTP and checks that the counters form 0..n-1 with no gaps or duplicates and
// that the signatures form one verifiable chain.
func TestSigningConcurrently(t *testing.T) {
	const requests = 100

	for _, algorithm := range []string{"RSA", "ECC"} {
		t.Run(algorithm, func(t *testing.T) {
			t.Parallel()
			server := newTestServer(t)
			id := uuid.NewString()
			created := createDevice(t, server, id, algorithm)
			url := server.URL + "/api/v0/devices/" + id + "/signatures"

			// results[i] is the signature returned to client i; require must not
			// run outside the test goroutine, so clients only assert.
			results := make([]signature, requests)

			var wg sync.WaitGroup
			for i := range requests {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()

					body := fmt.Sprintf(`{"data_to_be_signed": "tx-%d"}`, i)

					response, err := server.Client().Post(url, "application/json", strings.NewReader(body))
					if !assert.NoError(t, err) {
						return
					}
					defer response.Body.Close()

					var decoded envelope[signature]
					assert.NoError(t, json.NewDecoder(response.Body).Decode(&decoded))
					assert.Equal(t, http.StatusOK, response.StatusCode, decoded.Errors)
					results[i] = decoded.Data
				}(i)
			}

			wg.Wait()
			require.False(t, t.Failed(), "a signing request failed")

			// client is the index of the client that got each counter.
			client := make(map[uint64]int, requests)

			for i, result := range results {
				prefix, _, found := strings.Cut(result.SignedData, "_")
				require.True(t, found, "malformed signed data %q", result.SignedData)

				counter, err := strconv.ParseUint(prefix, 10, 64)
				require.NoError(t, err, "malformed signed data %q", result.SignedData)

				_, duplicate := client[counter]
				require.False(t, duplicate, "counter %d used twice", counter)
				client[counter] = i
			}

			previous := base64.StdEncoding.EncodeToString([]byte(id))

			for counter := range uint64(requests) {
				i, ok := client[counter]
				require.True(t, ok, "gap: counter %d missing", counter)

				result := results[i]
				assert.Equal(t, fmt.Sprintf("%d_tx-%d_%s", counter, i, previous), result.SignedData,
					"counter %d: wrong data or chain", counter)
				rawSignature, err := base64.StdEncoding.DecodeString(result.Signature)
				require.NoError(t, err)
				assert.NoError(t, crypto.Verify([]byte(created.PublicKey), []byte(result.SignedData), rawSignature),
					"counter %d", counter)
				previous = result.Signature
			}

			response, fetched := call[device](t, http.MethodGet, server.URL+"/api/v0/devices/"+id, "")
			require.Equal(t, http.StatusOK, response.StatusCode)
			assert.Equal(t, uint64(requests), fetched.Data.SignatureCounter)
		})
	}
}

func TestCreateDeviceResponse(t *testing.T) {
	server := newTestServer(t)
	id := uuid.NewString()

	response, _ := call[device](t, http.MethodPost, server.URL+"/api/v0/devices",
		fmt.Sprintf(`{"id": %q, "algorithm": "ECC"}`, strings.ToUpper(id)))

	require.Equal(t, http.StatusCreated, response.StatusCode)
	assert.Equal(t, "application/json", response.Header.Get("Content-Type"))
	assert.Equal(t, "/api/v0/devices/"+id, response.Header.Get("Location"))

	response, fetched := call[device](t, http.MethodGet, server.URL+"/api/v0/devices/"+strings.ToUpper(id), "")
	require.Equal(t, http.StatusOK, response.StatusCode, "the path ID is case-insensitive")
	assert.Equal(t, id, fetched.Data.ID)
}

func TestCreateDeviceRetry(t *testing.T) {
	server := newTestServer(t)
	id := uuid.NewString()
	created := createDevice(t, server, id, "ECC")

	retried := createDevice(t, server, id, "ECC")
	assert.Equal(t, created, retried, "a repeated create returns the stored device")

	response, _ := call[json.RawMessage](t, http.MethodPost, server.URL+"/api/v0/devices",
		fmt.Sprintf(`{"id": %q, "algorithm": "ECC", "label": "other till"}`, id))
	assert.Equal(t, http.StatusConflict, response.StatusCode, "a create with a different label conflicts")
}

func TestListDevices(t *testing.T) {
	server := newTestServer(t)

	response, empty := call[[]device](t, http.MethodGet, server.URL+"/api/v0/devices", "")
	require.Equal(t, http.StatusOK, response.StatusCode)
	assert.NotNil(t, empty.Data, "an empty list is [], not null")
	assert.Empty(t, empty.Data)

	ids := []string{uuid.NewString(), uuid.NewString()}
	for _, id := range ids {
		createDevice(t, server, id, "ECC")
	}

	_, listed := call[[]device](t, http.MethodGet, server.URL+"/api/v0/devices", "")
	require.Len(t, listed.Data, 2)
	assert.ElementsMatch(t, ids, []string{listed.Data[0].ID, listed.Data[1].ID})
	assert.Less(t, listed.Data[0].ID, listed.Data[1].ID, "devices are ordered by ID")
}

func TestErrorResponses(t *testing.T) {
	server := newTestServer(t)
	existingID := uuid.NewString()
	createDevice(t, server, existingID, "ECC")
	devicesURL := server.URL + "/api/v0/devices"
	signaturesURL := devicesURL + "/" + existingID + "/signatures"

	tests := []struct {
		name       string
		method     string
		url        string
		body       string
		wantStatus int
	}{
		{"malformed JSON", http.MethodPost, devicesURL, `{"id":`, http.StatusBadRequest},
		{
			"unknown field", http.MethodPost, devicesURL,
			fmt.Sprintf(`{"id": %q, "algoritm": "ECC"}`, uuid.NewString()), http.StatusBadRequest,
		},
		{
			"trailing data", http.MethodPost, devicesURL,
			fmt.Sprintf(`{"id": %q, "algorithm": "ECC"} {}`, uuid.NewString()), http.StatusBadRequest,
		},
		{"invalid device ID", http.MethodPost, devicesURL, `{"id": "till-1", "algorithm": "ECC"}`, http.StatusBadRequest},
		{"missing device ID", http.MethodPost, devicesURL, `{"algorithm": "ECC"}`, http.StatusBadRequest},
		{
			"nil device ID", http.MethodPost, devicesURL,
			fmt.Sprintf(`{"id": %q, "algorithm": "ECC"}`, uuid.Nil), http.StatusBadRequest,
		},
		{"get with invalid device ID", http.MethodGet, devicesURL + "/till-1", "", http.StatusBadRequest},
		{
			"sign with invalid device ID", http.MethodPost, devicesURL + "/till-1/signatures",
			`{"data_to_be_signed": "x"}`, http.StatusBadRequest,
		},
		{
			"label too long", http.MethodPost, devicesURL,
			fmt.Sprintf(`{"id": %q, "algorithm": "ECC", "label": %q}`, uuid.NewString(), strings.Repeat("a", domain.MaxLabelBytes+1)),
			http.StatusBadRequest,
		},
		{"wrong field type", http.MethodPost, devicesURL, `{"id": 1, "algorithm": "ECC"}`, http.StatusBadRequest},
		{"body is not an object", http.MethodPost, devicesURL, `[]`, http.StatusBadRequest},
		{"empty body", http.MethodPost, devicesURL, ``, http.StatusBadRequest},
		{
			"unsupported algorithm", http.MethodPost, devicesURL,
			fmt.Sprintf(`{"id": %q, "algorithm": "ecc"}`, uuid.NewString()), http.StatusBadRequest,
		},
		{
			"duplicate device ID", http.MethodPost, devicesURL,
			fmt.Sprintf(`{"id": %q, "algorithm": "RSA"}`, existingID), http.StatusConflict,
		},
		{"unknown device", http.MethodGet, devicesURL + "/" + uuid.NewString(), "", http.StatusNotFound},
		{
			"sign with unknown device", http.MethodPost, devicesURL + "/" + uuid.NewString() + "/signatures",
			`{"data_to_be_signed": "x"}`, http.StatusNotFound,
		},
		{"sign empty data", http.MethodPost, signaturesURL, `{"data_to_be_signed": ""}`, http.StatusBadRequest},
		{
			"sign empty data with unknown device", http.MethodPost, devicesURL + "/" + uuid.NewString() + "/signatures",
			`{"data_to_be_signed": ""}`, http.StatusBadRequest,
		},
		{"sign without data", http.MethodPost, signaturesURL, `{}`, http.StatusBadRequest},
		{
			"data to be signed too large", http.MethodPost, signaturesURL,
			`{"data_to_be_signed": "` + strings.Repeat("a", service.DefaultConfig().MaxDataBytes+1) + `"}`,
			http.StatusBadRequest,
		},
		{
			"request body too large", http.MethodPost, signaturesURL,
			`{"data_to_be_signed": "` + strings.Repeat("a", 1<<20) + `"}`, http.StatusRequestEntityTooLarge,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response, decoded := call[json.RawMessage](t, tt.method, tt.url, tt.body)

			assert.Equal(t, tt.wantStatus, response.StatusCode)
			assert.Equal(t, "application/json", response.Header.Get("Content-Type"))
			assert.NotEmpty(t, decoded.Errors)
		})
	}

	t.Run("failed requests do not advance the counter", func(t *testing.T) {
		_, fetched := call[device](t, http.MethodGet, devicesURL+"/"+existingID, "")
		assert.Zero(t, fetched.Data.SignatureCounter)
	})
}

// TestErrorMessages checks that 400 messages say what is wrong without
// exposing Go type names or echoing client values.
func TestErrorMessages(t *testing.T) {
	server := newTestServer(t)
	devicesURL := server.URL + "/api/v0/devices"

	tests := []struct {
		name        string
		body        string
		contains    string
		notContains []string
	}{
		{
			"wrong field type", `{"id": 1, "algorithm": "ECC"}`, `field "id"`,
			[]string{"createDeviceRequest", "Go struct"},
		},
		{"malformed JSON", `{"id": "x",, }`, "malformed JSON at offset", nil},
		{"truncated JSON", `{"id":`, "malformed JSON", nil},
		{"body is not an object", `[]`, "must be a JSON object", []string{"createDeviceRequest", "Go value"}},
		{
			"unknown field", fmt.Sprintf(`{"id": %q, "algoritm": "ECC"}`, uuid.NewString()), "unknown field",
			[]string{"algoritm"},
		},
		{
			"invalid device ID", `{"id": "till-1-not-a-uuid", "algorithm": "ECC"}`, "not a valid UUID",
			[]string{"till-1-not-a-uuid"},
		},
		{
			"unsupported algorithm", fmt.Sprintf(`{"id": %q, "algorithm": "ecc-unknown"}`, uuid.NewString()),
			"supported algorithms are ECC, RSA",
			[]string{"ecc-unknown"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response, decoded := call[json.RawMessage](t, http.MethodPost, devicesURL, tt.body)

			require.Equal(t, http.StatusBadRequest, response.StatusCode)
			require.Len(t, decoded.Errors, 1)
			assert.Contains(t, decoded.Errors[0], tt.contains)

			for _, unwanted := range tt.notContains {
				assert.NotContains(t, decoded.Errors[0], unwanted)
			}
		})
	}
}

// TestNotFoundAndConflictMessages checks that 404 and 409 messages do not
// echo the device ID.
func TestNotFoundAndConflictMessages(t *testing.T) {
	server := newTestServer(t)
	devicesURL := server.URL + "/api/v0/devices"
	existingID := uuid.NewString()
	createDevice(t, server, existingID, "ECC")

	unknownID := uuid.NewString()

	tests := []struct {
		name       string
		method     string
		url        string
		body       string
		wantStatus int
		id         string
	}{
		{"unknown device", http.MethodGet, devicesURL + "/" + unknownID, "", http.StatusNotFound, unknownID},
		{
			"sign with unknown device", http.MethodPost, devicesURL + "/" + unknownID + "/signatures",
			`{"data_to_be_signed": "x"}`, http.StatusNotFound, unknownID,
		},
		{
			"duplicate device ID", http.MethodPost, devicesURL,
			fmt.Sprintf(`{"id": %q, "algorithm": "RSA"}`, existingID), http.StatusConflict, existingID,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response, decoded := call[json.RawMessage](t, tt.method, tt.url, tt.body)

			require.Equal(t, tt.wantStatus, response.StatusCode)
			require.Len(t, decoded.Errors, 1)
			assert.NotContains(t, decoded.Errors[0], tt.id)
		})
	}
}

// TestTruncatedBody sends fewer bytes than Content-Length announces and then
// closes the connection for writing: a client fault that must get a 400, and
// whose read error, which names network addresses, must not reach the body.
func TestTruncatedBody(t *testing.T) {
	var logs syncBuffer

	server := newTestServerWith(t, api.DefaultConfig(), slog.New(slog.NewJSONHandler(&logs, nil)))
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	require.NoError(t, err)

	defer conn.Close()

	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

	_, err = fmt.Fprint(conn, "POST /api/v0/devices HTTP/1.1\r\nHost: test\r\n"+
		"Content-Type: application/json\r\nContent-Length: 100\r\n\r\n"+`{"id": "`)
	require.NoError(t, err)

	tcpConn, ok := conn.(*net.TCPConn)
	require.True(t, ok)
	require.NoError(t, tcpConn.CloseWrite())

	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)

	defer response.Body.Close()

	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)

	assert.Equal(t, http.StatusBadRequest, response.StatusCode, string(body))
	assert.NotContains(t, string(body), "127.0.0.1")
	assert.Contains(t, logs.String(), "could not read request body", "the cause is logged")
}

// TestSignValidatesThePathBeforeTheBody checks that an invalid device ID is
// rejected before the body is read, so a failed read never logs an arbitrary
// path.
func TestSignValidatesThePathBeforeTheBody(t *testing.T) {
	server := newTestServer(t)

	response, decoded := call[json.RawMessage](t, http.MethodPost,
		server.URL+"/api/v0/devices/"+strings.Repeat("x", 1000)+"/signatures", `{"data_to_be_signed":`)

	require.Equal(t, http.StatusBadRequest, response.StatusCode)
	assert.Equal(t, []string{"invalid input: device id is not a valid UUID"}, decoded.Errors)
}

// TestZeroConfigUsesDefaults checks that a zero Config serves requests with
// the default limits instead of taking zero literally.
func TestZeroConfigUsesDefaults(t *testing.T) {
	server := newTestServerWith(t, api.Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	id := uuid.NewString()

	createDevice(t, server, id, "ECC")
	response, signed := call[signature](t, http.MethodPost, server.URL+"/api/v0/devices/"+id+"/signatures",
		`{"data_to_be_signed": "x"}`)

	assert.Equal(t, http.StatusOK, response.StatusCode, signed.Errors)
}

// TestSignErrorMessages checks the exact 400 messages of the sign endpoint,
// so no wrapping context, such as the device ID, reaches the client.
func TestSignErrorMessages(t *testing.T) {
	server := newTestServer(t)
	id := uuid.NewString()
	createDevice(t, server, id, "ECC")
	signaturesURL := server.URL + "/api/v0/devices/" + id + "/signatures"
	limit := service.DefaultConfig().MaxDataBytes

	tests := []struct {
		name string
		body string
		want string
	}{
		{"empty data", `{"data_to_be_signed": ""}`, "invalid input: data to be signed must not be empty"},
		{"missing data", `{}`, "invalid input: data to be signed must not be empty"},
		{
			"data too large", `{"data_to_be_signed": "` + strings.Repeat("a", limit+1) + `"}`,
			fmt.Sprintf("invalid input: data to be signed must not exceed %d bytes", limit),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response, decoded := call[json.RawMessage](t, http.MethodPost, signaturesURL, tt.body)

			require.Equal(t, http.StatusBadRequest, response.StatusCode)
			assert.Equal(t, []string{tt.want}, decoded.Errors)
		})
	}
}

// TestUnexpectedErrors covers errors that are not the client's fault: their
// text never reaches the response, and they are logged at a level that
// matches their cause.
func TestUnexpectedErrors(t *testing.T) {
	tests := []struct {
		name          string
		err           error
		expected      int
		expectedBody  string
		expectedLevel string
	}{
		{
			"internal error", errors.New("db: secret dsn"),
			http.StatusInternalServerError, "Internal Server Error", "level=ERROR",
		},
		{
			"request cancelled", fmt.Errorf("get device: %w", context.Canceled),
			http.StatusServiceUnavailable, "Service Unavailable", "level=INFO",
		},
		{
			"request timed out", fmt.Errorf("get device: %w", context.DeadlineExceeded),
			http.StatusServiceUnavailable, "Service Unavailable", "level=WARN",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs syncBuffer

			logger := slog.New(slog.NewTextHandler(&logs, nil))
			server := httptest.NewServer(api.NewServer(api.DefaultConfig(), &stubDevices{err: tt.err}, logger).Handler())
			t.Cleanup(server.Close)

			response, decoded := call[json.RawMessage](t, http.MethodGet, server.URL+"/api/v0/devices/"+uuid.NewString(), "")

			assert.Equal(t, tt.expected, response.StatusCode)
			assert.Equal(t, []string{tt.expectedBody}, decoded.Errors)
			assert.Contains(t, logs.String(), tt.expectedLevel)
		})
	}
}

func TestListDevicesUnexpectedError(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server := httptest.NewServer(api.NewServer(api.DefaultConfig(), &stubDevices{err: errors.New("db: secret dsn")}, logger).Handler())
	t.Cleanup(server.Close)

	response, decoded := call[json.RawMessage](t, http.MethodGet, server.URL+"/api/v0/devices", "")

	assert.Equal(t, http.StatusInternalServerError, response.StatusCode)
	assert.Equal(t, []string{"Internal Server Error"}, decoded.Errors)
}

// waitingDevices blocks GetDevice until the request's context is done.
type waitingDevices struct{ stubDevices }

func (*waitingDevices) GetDevice(ctx context.Context, _ uuid.UUID) (domain.DeviceInfo, error) {
	<-ctx.Done()
	return domain.DeviceInfo{}, ctx.Err()
}

func TestRequestTimeout(t *testing.T) {
	config := api.DefaultConfig()
	config.RequestTimeout = 50 * time.Millisecond
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server := httptest.NewServer(api.NewServer(config, &waitingDevices{}, logger).Handler())
	t.Cleanup(server.Close)

	response, decoded := call[json.RawMessage](t, http.MethodGet, server.URL+"/api/v0/devices/"+uuid.NewString(), "")

	assert.Equal(t, http.StatusServiceUnavailable, response.StatusCode)
	assert.Equal(t, []string{"Service Unavailable"}, decoded.Errors)
}

func TestMethodNotAllowed(t *testing.T) {
	server := newTestServer(t)

	response, err := http.Post(server.URL+"/api/v0/health", "application/json", bytes.NewReader(nil))
	require.NoError(t, err)

	defer response.Body.Close()

	assert.Equal(t, http.StatusMethodNotAllowed, response.StatusCode)
}

func TestHealth(t *testing.T) {
	server := newTestServer(t)

	response, decoded := call[health](t, http.MethodGet, server.URL+"/api/v0/health", "")

	assert.Equal(t, http.StatusOK, response.StatusCode)
	assert.Equal(t, health{Status: "pass", Version: "v0"}, decoded.Data)
}

// signWithKey posts a signing request with an Idempotency-Key header.
func signWithKey(t *testing.T, url, key, data string) (*http.Response, envelope[signature]) {
	t.Helper()

	request, err := http.NewRequest(http.MethodPost, url, strings.NewReader(fmt.Sprintf(`{"data_to_be_signed": %q}`, data)))
	require.NoError(t, err)
	request.Header.Set("Idempotency-Key", key)

	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)

	defer response.Body.Close()

	var decoded envelope[signature]
	require.NoError(t, json.NewDecoder(response.Body).Decode(&decoded))

	return response, decoded
}

func TestIdempotencyKey(t *testing.T) {
	server := newTestServer(t)
	id := uuid.NewString()
	createDevice(t, server, id, "ECC")
	deviceURL := server.URL + "/api/v0/devices/" + id
	signaturesURL := deviceURL + "/signatures"

	key := uuid.NewString()

	response, first := signWithKey(t, signaturesURL, key, "coffee")
	require.Equal(t, http.StatusOK, response.StatusCode, first.Errors)

	t.Run("a retry gets the first signature", func(t *testing.T) {
		response, retry := signWithKey(t, signaturesURL, strings.ToUpper(key), "coffee")

		require.Equal(t, http.StatusOK, response.StatusCode, retry.Errors)
		assert.Equal(t, first.Data, retry.Data)
		_, fetched := call[device](t, http.MethodGet, deviceURL, "")
		assert.Equal(t, uint64(1), fetched.Data.SignatureCounter)
	})

	t.Run("a reused key with different data is rejected", func(t *testing.T) {
		response, decoded := signWithKey(t, signaturesURL, key, "tea")

		assert.Equal(t, http.StatusUnprocessableEntity, response.StatusCode)
		require.Len(t, decoded.Errors, 1)
		assert.NotContains(t, decoded.Errors[0], key)
		assert.NotContains(t, decoded.Errors[0], "tea")
	})

	for name, invalid := range map[string]string{"not a UUID": "order-42", "nil UUID": uuid.Nil.String()} {
		t.Run("a key that is "+name+" is rejected without echoing it", func(t *testing.T) {
			response, decoded := signWithKey(t, signaturesURL, invalid, "coffee")

			assert.Equal(t, http.StatusBadRequest, response.StatusCode)
			require.Len(t, decoded.Errors, 1)
			assert.Contains(t, decoded.Errors[0], "idempotency key")
			assert.NotContains(t, decoded.Errors[0], invalid)
		})
	}

	t.Run("rejected requests do not advance the counter", func(t *testing.T) {
		_, fetched := call[device](t, http.MethodGet, deviceURL, "")
		assert.Equal(t, uint64(1), fetched.Data.SignatureCounter)
	})
}
