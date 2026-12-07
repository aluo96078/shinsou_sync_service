package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/aluo96078/shinsou_sync_service/internal/apierr"
)

type errorBody struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Code              string `json:"code"`
	Message           string `json:"message"`
	RetryAfterSeconds int    `json:"retryAfterSeconds,omitempty"`
	extra             map[string]any
}

// MarshalJSON writes the fixed members and then the extra ones (they never override a fixed one).
func (d errorDetail) MarshalJSON() ([]byte, error) {
	m := make(map[string]any, len(d.extra)+3)
	for k, v := range d.extra {
		m[k] = v
	}
	m["code"], m["message"] = d.Code, d.Message
	if d.RetryAfterSeconds > 0 {
		m["retryAfterSeconds"] = d.RetryAfterSeconds
	}
	return json.Marshal(m)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeAPIError(w http.ResponseWriter, e *apierr.Error) {
	if e.RetryAfterSeconds > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(e.RetryAfterSeconds))
	}
	if e.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	writeJSON(w, e.Status, errorBody{Error: errorDetail{Code: e.Code, Message: e.Message, RetryAfterSeconds: e.RetryAfterSeconds, extra: e.Extra}})
}

// fail writes err as an Error response; unexpected errors become a logged 500.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	if e, ok := apierr.As(err); ok {
		writeAPIError(w, e)
		return
	}
	if errors.Is(err, r.Context().Err()) && r.Context().Err() != nil {
		// client went away; nothing useful to send
		writeAPIError(w, apierr.New(499, "bad_request", "request cancelled"))
		return
	}
	s.log.Error("request failed", slog.String("path", r.URL.Path), slog.Any("err", err), slog.String("request_id", requestID(r)))
	writeAPIError(w, apierr.Internal())
}

// decodeJSON reads a size-limited JSON body into dst.
func (s *Server) decodeJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) error {
	body := http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(body)
	if err := dec.Decode(dst); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return apierr.New(http.StatusRequestEntityTooLarge, "payload_too_large", "request body is too large")
		}
		return apierr.BadRequest("request body is not valid JSON of the expected shape")
	}
	// Exactly one JSON value: anything after it (a second value, garbage) is a malformed request.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return apierr.New(http.StatusRequestEntityTooLarge, "payload_too_large", "request body is too large")
		}
		return apierr.BadRequest("request body must hold a single JSON value")
	}
	return nil
}
