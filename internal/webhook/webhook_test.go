package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/LukeEvansTech/external-dns-opnsense-webhook/internal/metrics"

	dto "github.com/prometheus/client_model/go"
	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
)

// fakeProvider implements the external-dns provider.Provider interface for
// testing. Callers populate the fields that the test needs to exercise.
type fakeProvider struct {
	records         []*endpoint.Endpoint
	recordsErr      error
	applyErr        error
	adjustEndpoints []*endpoint.Endpoint
	adjustErr       error
	domainFilter    endpoint.DomainFilterInterface

	gotChanges *plan.Changes
	adjusted   bool
}

func (f *fakeProvider) Records(_ context.Context) ([]*endpoint.Endpoint, error) {
	return f.records, f.recordsErr
}

func (f *fakeProvider) ApplyChanges(_ context.Context, changes *plan.Changes) error {
	f.gotChanges = changes

	return f.applyErr
}

func (f *fakeProvider) AdjustEndpoints(eps []*endpoint.Endpoint) ([]*endpoint.Endpoint, error) {
	f.adjusted = true
	if f.adjustEndpoints != nil {
		return f.adjustEndpoints, f.adjustErr
	}

	return eps, f.adjustErr
}

func (f *fakeProvider) GetDomainFilter() endpoint.DomainFilterInterface {
	if f.domainFilter != nil {
		return f.domainFilter
	}
	df := endpoint.NewDomainFilter([]string{"example.com"})

	return df
}

func newRequest(method, path string, body []byte, headers map[string]string) *http.Request {
	var r *http.Request
	if body == nil {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, bytes.NewReader(body))
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}

	return r
}

func TestRecords_HappyPath(t *testing.T) {
	t.Parallel()
	prov := &fakeProvider{
		records: []*endpoint.Endpoint{
			endpoint.NewEndpoint("a.example.com", "A", "1.2.3.4"),
		},
	}
	wh := New(prov)

	rec := httptest.NewRecorder()
	req := newRequest(http.MethodGet, "/records", nil, map[string]string{
		"Accept": string(mediaTypeVersion1),
	})

	wh.Records(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != string(mediaTypeVersion1) {
		t.Errorf("Content-Type = %q, want %q", got, mediaTypeVersion1)
	}

	var got []*endpoint.Endpoint
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(got) != 1 || got[0].DNSName != "a.example.com" {
		t.Errorf("unexpected records body: %+v", got)
	}
}

func TestRecords_MissingAcceptHeader(t *testing.T) {
	t.Parallel()
	wh := New(&fakeProvider{})

	rec := httptest.NewRecorder()
	wh.Records(rec, newRequest(http.MethodGet, "/records", nil, nil))

	if rec.Code != http.StatusNotAcceptable {
		t.Errorf("status = %d, want 406", rec.Code)
	}
}

func TestRecords_UnsupportedAcceptHeader(t *testing.T) {
	t.Parallel()
	wh := New(&fakeProvider{})

	rec := httptest.NewRecorder()
	wh.Records(rec, newRequest(http.MethodGet, "/records", nil, map[string]string{
		"Accept": "application/json",
	}))

	if rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("status = %d, want 415", rec.Code)
	}
}

func TestRecords_ProviderError(t *testing.T) {
	t.Parallel()
	wh := New(&fakeProvider{recordsErr: errors.New("boom")})

	rec := httptest.NewRecorder()
	wh.Records(rec, newRequest(http.MethodGet, "/records", nil, map[string]string{
		"Accept": string(mediaTypeVersion1),
	}))

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rec.Code)
	}
}

func TestApplyChanges_HappyPath(t *testing.T) {
	t.Parallel()
	prov := &fakeProvider{}
	wh := New(prov)

	changes := &plan.Changes{
		Create: []*endpoint.Endpoint{endpoint.NewEndpoint("a.example.com", "A", "1.2.3.4")},
	}
	body, err := json.Marshal(changes)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	rec := httptest.NewRecorder()
	wh.ApplyChanges(rec, newRequest(http.MethodPost, "/records", body, map[string]string{
		"Content-Type": string(mediaTypeVersion1),
	}))

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204; body=%s", rec.Code, rec.Body.String())
	}
	if prov.gotChanges == nil || len(prov.gotChanges.Create) != 1 {
		t.Errorf("provider did not receive changes: %+v", prov.gotChanges)
	}
}

func TestApplyChanges_BadJSON(t *testing.T) {
	t.Parallel()
	wh := New(&fakeProvider{})

	rec := httptest.NewRecorder()
	wh.ApplyChanges(rec, newRequest(http.MethodPost, "/records", []byte("{not json"), map[string]string{
		"Content-Type": string(mediaTypeVersion1),
	}))

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestApplyChanges_ProviderError(t *testing.T) {
	t.Parallel()
	wh := New(&fakeProvider{applyErr: errors.New("boom")})

	body, _ := json.Marshal(&plan.Changes{})
	rec := httptest.NewRecorder()
	wh.ApplyChanges(rec, newRequest(http.MethodPost, "/records", body, map[string]string{
		"Content-Type": string(mediaTypeVersion1),
	}))

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rec.Code)
	}
	// The body carries the provider's own message: external-dns logs the
	// response, and a bare 500 tells an operator nothing about which phase
	// of the apply failed.
	if !strings.Contains(rec.Body.String(), "boom") {
		t.Errorf("body = %q, want the provider error text", rec.Body.String())
	}
}

func TestAdjustEndpoints_HappyPath(t *testing.T) {
	t.Parallel()
	wh := New(&fakeProvider{})

	in := []*endpoint.Endpoint{endpoint.NewEndpoint("a.example.com", "A", "1.2.3.4")}
	body, _ := json.Marshal(in)

	rec := httptest.NewRecorder()
	wh.AdjustEndpoints(rec, newRequest(http.MethodPost, "/adjustendpoints", body, map[string]string{
		"Content-Type": string(mediaTypeVersion1),
		"Accept":       string(mediaTypeVersion1),
	}))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	var out []*endpoint.Endpoint
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(out) != 1 {
		t.Errorf("expected 1 endpoint, got %d", len(out))
	}
}

func TestAdjustEndpoints_BadJSON(t *testing.T) {
	t.Parallel()
	wh := New(&fakeProvider{})

	rec := httptest.NewRecorder()
	wh.AdjustEndpoints(rec, newRequest(http.MethodPost, "/adjustendpoints", []byte("nope"), map[string]string{
		"Content-Type": string(mediaTypeVersion1),
		"Accept":       string(mediaTypeVersion1),
	}))

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

// droppedForSize reads the endpoints_dropped counter for the size reason.
func droppedForSize(t *testing.T) float64 {
	t.Helper()
	var m dto.Metric
	c := metrics.Get().EndpointsDroppedTotal.WithLabelValues(metrics.ProviderName, metrics.DropReasonSize)
	if err := c.Write(&m); err != nil {
		t.Fatalf("read counter: %v", err)
	}

	return m.GetCounter().GetValue()
}

// TestAdjustEndpoints_EndpointLimits covers the per-endpoint limits: an
// endpoint over one of them is dropped alone, and its neighbours come back.
func TestAdjustEndpoints_EndpointLimits(t *testing.T) {
	// Not parallel: reads a process-wide counter before and after.
	targets := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "192.0.2.1"
		}

		return out
	}
	tests := []struct {
		name string
		e    *endpoint.Endpoint
		kept bool
	}{
		{"at the target limit", endpoint.NewEndpoint("big.example.com", "A", targets(256)...), true},
		{"over the target limit", endpoint.NewEndpoint("big.example.com", "A", targets(257)...), false},
		{"over the size limit", endpoint.NewEndpoint("big.example.com", "TXT", strings.Repeat("x", maxEndpointBytes)), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body, err := json.Marshal([]*endpoint.Endpoint{
				endpoint.NewEndpoint("first.example.com", "A", "192.0.2.2"),
				tt.e,
				endpoint.NewEndpoint("last.example.com", "A", "192.0.2.3"),
			})
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			before := droppedForSize(t)

			rec := httptest.NewRecorder()
			New(&fakeProvider{}).AdjustEndpoints(rec, newRequest(http.MethodPost, "/adjustendpoints", body, map[string]string{
				"Content-Type": string(mediaTypeVersion1),
				"Accept":       string(mediaTypeVersion1),
			}))

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
			}
			var out []*endpoint.Endpoint
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			names := make([]string, 0, len(out))
			for _, e := range out {
				names = append(names, e.DNSName)
			}
			want, wantDropped := "first.example.com last.example.com", 1.0
			if tt.kept {
				want, wantDropped = "first.example.com big.example.com last.example.com", 0
			}
			if got := strings.Join(names, " "); got != want {
				t.Errorf("endpoints = %q, want %q", got, want)
			}
			if got := droppedForSize(t) - before; got != wantDropped {
				t.Errorf("dropped counter moved by %v, want %v", got, wantDropped)
			}
		})
	}
}

func TestEndpointByteLimitExcludesSeparators(t *testing.T) {
	const prefix = "{\"dnsName\":\"app.example.com\",\"labels\":{\"note\":\""
	const suffix = "\"}}"
	value := prefix + strings.Repeat("x", maxEndpointBytes-len(prefix)-len(suffix)) + suffix
	for _, sep := range []string{",", ", \n\t"} {
		body := "[" + value + sep + value + "]"
		req := newRequest(http.MethodPost, "/adjustendpoints", []byte(body), nil)
		out, err := decodeEndpoints(req)
		if err != nil || len(out) != 2 {
			t.Fatalf("separator %q: got %d endpoints, err %v, want both", sep, len(out), err)
		}
	}
}

func TestAdjustEndpoints_BodyShapes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
		want int
	}{
		{"null is an empty set", "null", http.StatusOK},
		{"empty array", "[]", http.StatusOK},
		{"empty body", "", http.StatusBadRequest},
		{"object", "{}", http.StatusBadRequest},
		{"element of the wrong type", `["a.example.com"]`, http.StatusBadRequest},
		{"array cut off", `[{"dnsName":"a.example.com"}`, http.StatusBadRequest},
		{"wrong closing bracket", `[{"dnsName":"a.example.com"}}`, http.StatusBadRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := httptest.NewRecorder()
			New(&fakeProvider{}).AdjustEndpoints(rec, newRequest(http.MethodPost, "/adjustendpoints", []byte(tt.body), map[string]string{
				"Content-Type": string(mediaTypeVersion1),
				"Accept":       string(mediaTypeVersion1),
			}))

			if rec.Code != tt.want {
				t.Errorf("status = %d, want %d; body=%s", rec.Code, tt.want, rec.Body.String())
			}
		})
	}
}

// TestBodyOverLimit pins the status for a body over SERVER_MAX_BODY_BYTES:
// external-dns retries on 500 to 510 and exits on any other failure.
func TestBodyOverLimit(t *testing.T) {
	t.Parallel()
	wh := New(&fakeProvider{})
	eps := []*endpoint.Endpoint{
		endpoint.NewEndpoint("a.example.com", "A", "192.0.2.1"),
		endpoint.NewEndpoint("b.example.com", "A", "192.0.2.2"),
	}
	tests := []struct {
		path    string
		handler http.HandlerFunc
		body    any
	}{
		{"/records", wh.ApplyChanges, &plan.Changes{Create: eps}},
		{"/adjustendpoints", wh.AdjustEndpoints, eps},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			body, err := json.Marshal(tt.body)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			rec := httptest.NewRecorder()
			req := newRequest(http.MethodPost, tt.path, body, map[string]string{
				"Content-Type": string(mediaTypeVersion1),
				"Accept":       string(mediaTypeVersion1),
			})
			req.Body = http.MaxBytesReader(rec, req.Body, int64(len(body)-1))

			tt.handler(rec, req)

			if rec.Code != http.StatusServiceUnavailable {
				t.Errorf("status = %d, want 503; body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestPOSTBodyEnd(t *testing.T) {
	for _, tc := range []struct {
		path string
		body any
		ok   int
	}{
		{"/records", &plan.Changes{}, http.StatusNoContent},
		{"/adjustendpoints", []*endpoint.Endpoint{}, http.StatusOK},
		{"/adjustendpoints", nil, http.StatusOK},
	} {
		var buf bytes.Buffer
		if err := json.NewEncoder(&buf).Encode(tc.body); err != nil {
			t.Fatal(err)
		}
		for _, end := range []struct {
			extra string
			limit int
			want  int
		}{
			{"", buf.Len() - 1, http.StatusServiceUnavailable},
			{"", buf.Len(), tc.ok},
			{"{}", buf.Len() + 2, http.StatusBadRequest},
		} {
			fp := &fakeProvider{}
			wh := New(fp)
			rec := httptest.NewRecorder()
			req := newRequest(http.MethodPost, tc.path, []byte(buf.String()+end.extra), map[string]string{
				"Content-Type": string(mediaTypeVersion1),
				"Accept":       string(mediaTypeVersion1),
			})
			req.Body = http.MaxBytesReader(rec, req.Body, int64(end.limit))
			if tc.path == "/records" {
				wh.ApplyChanges(rec, req)
			} else {
				wh.AdjustEndpoints(rec, req)
			}
			called := fp.gotChanges != nil || fp.adjusted
			if rec.Code != end.want || called != (end.want == tc.ok) {
				t.Errorf("%s %q: limit %d, got %d, called %t, want %d", tc.path, buf.String(), end.limit, rec.Code, called, end.want)
			}
		}
	}
}

func TestNegotiate_ReturnsDomainFilter(t *testing.T) {
	t.Parallel()
	wh := New(&fakeProvider{})

	rec := httptest.NewRecorder()
	wh.Negotiate(rec, newRequest(http.MethodGet, "/", nil, map[string]string{
		"Accept": string(mediaTypeVersion1),
	}))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != string(mediaTypeVersion1) {
		t.Errorf("Content-Type = %q, want %q", got, mediaTypeVersion1)
	}
	if !strings.Contains(rec.Body.String(), "example.com") {
		t.Errorf("response missing expected domain: %s", rec.Body.String())
	}
}

func TestNegotiate_MissingAccept(t *testing.T) {
	t.Parallel()
	wh := New(&fakeProvider{})

	rec := httptest.NewRecorder()
	wh.Negotiate(rec, newRequest(http.MethodGet, "/", nil, nil))

	if rec.Code != http.StatusNotAcceptable {
		t.Errorf("status = %d, want 406", rec.Code)
	}
}

// TestAdjustEndpoints_ProviderError is the #227 regression: a provider error
// from AdjustEndpoints must be logged (matching the Records / ApplyChanges
// handlers), not silently turned into a bare 500.
func TestAdjustEndpoints_ProviderError(t *testing.T) {
	// Not parallel: captures the global slog default.
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError})))
	defer slog.SetDefault(prev)

	wh := New(&fakeProvider{adjustErr: errors.New("boom")})
	body, _ := json.Marshal([]*endpoint.Endpoint{endpoint.NewEndpoint("a.example.com", "A", "1.2.3.4")})

	rec := httptest.NewRecorder()
	wh.AdjustEndpoints(rec, newRequest(http.MethodPost, "/adjustendpoints", body, map[string]string{
		"Content-Type": string(mediaTypeVersion1),
		"Accept":       string(mediaTypeVersion1),
	}))

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rec.Code)
	}
	if !strings.Contains(buf.String(), "adjusting endpoints") {
		t.Errorf("AdjustEndpoints provider error was not logged; log = %q", buf.String())
	}
}

// recordingFailWriter fails every Write and records WriteHeader codes, so a
// test can prove a handler does not attempt a (no-op, superfluous) WriteHeader
// after the response is already committed.
type recordingFailWriter struct {
	header http.Header
	codes  []int
}

func (w *recordingFailWriter) Header() http.Header {
	if w.header == nil {
		w.header = http.Header{}
	}

	return w.header
}
func (w *recordingFailWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }
func (w *recordingFailWriter) WriteHeader(code int)      { w.codes = append(w.codes, code) }

// TestNegotiate_NoSuperfluousWriteHeaderOnEncodeError is the #228 regression:
// once the JSON encoder has started writing (committing a 200), a later
// WriteHeader(500) is a no-op that only logs a "superfluous WriteHeader"
// warning. Negotiate must not make that call.
func TestNegotiate_NoSuperfluousWriteHeaderOnEncodeError(t *testing.T) {
	t.Parallel()
	wh := New(&fakeProvider{})

	w := &recordingFailWriter{}
	wh.Negotiate(w, newRequest(http.MethodGet, "/", nil, map[string]string{
		"Accept": string(mediaTypeVersion1),
	}))

	for _, c := range w.codes {
		if c == http.StatusInternalServerError {
			t.Errorf("Negotiate called WriteHeader(500) after the response was committed (superfluous)")
		}
	}
}
