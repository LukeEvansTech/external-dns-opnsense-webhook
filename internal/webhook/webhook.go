package webhook

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/LukeEvansTech/external-dns-opnsense-webhook/internal/config"
	"github.com/LukeEvansTech/external-dns-opnsense-webhook/internal/metrics"

	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
	externaldnsprovider "sigs.k8s.io/external-dns/provider"
)

const (
	contentTypeHeader    = "Content-Type"
	contentTypePlaintext = "text/plain"
	acceptHeader         = "Accept"
	varyHeader           = "Vary"

	endpointTypeAccept      = "accept"
	endpointTypeContentType = "content-type"

	// Count only the encoded endpoint, excluding array separators.
	maxEndpointBytes = 64 << 10
)

var (
	errMissingHeader    = errors.New("missing required header")
	errNotEndpointArray = errors.New("want a JSON array of endpoints")
)

// Webhook adapts the external-dns provider.Provider interface to the
// HTTP-based ExternalDNS webhook protocol.
type Webhook struct {
	provider externaldnsprovider.Provider
}

// New creates a new instance of the Webhook.
func New(provider externaldnsprovider.Provider) *Webhook {
	return &Webhook{provider: provider}
}

// Records handles GET /records.
func (p *Webhook) Records(w http.ResponseWriter, r *http.Request) {
	if err := p.checkAccept(w, r); err != nil {
		return
	}

	records, err := p.provider.Records(r.Context())
	if err != nil {
		requestLog(r).Error("getting records", "error", err)
		w.Header().Set(contentTypeHeader, contentTypePlaintext)
		w.WriteHeader(http.StatusInternalServerError)

		return
	}

	writeJSON(w, r, records, "records")
}

// ApplyChanges handles POST /records.
func (p *Webhook) ApplyChanges(w http.ResponseWriter, r *http.Request) {
	if err := p.checkContentType(w, r); err != nil {
		return
	}

	changes, ok := decodeBody[plan.Changes](w, r, "/records")
	if !ok {
		return
	}

	requestLog(r).Debug("executing plan changes",
		"create", len(changes.Create),
		"update_old", len(changes.UpdateOld),
		"update_new", len(changes.UpdateNew),
		"delete", len(changes.Delete),
	)

	if err := p.provider.ApplyChanges(r.Context(), &changes); err != nil {
		requestLog(r).Error("applying changes", "error", err)
		// The provider joins every phase failure into one message. Writing it
		// as the body puts the cause in external-dns's own log, which is where
		// an operator looks first; unlike /readyz this endpoint is reached only
		// by the controller, so there is no unauthenticated caller to leak to.
		writePlainError(w, r, http.StatusInternalServerError, err.Error())

		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdjustEndpoints handles POST /adjustendpoints.
func (p *Webhook) AdjustEndpoints(w http.ResponseWriter, r *http.Request) {
	metrics.Get().AdjustEndpointsTotal.WithLabelValues(metrics.ProviderName).Inc()

	if err := p.checkContentType(w, r); err != nil {
		return
	}
	if err := p.checkAccept(w, r); err != nil {
		return
	}

	endpoints, err := decodeEndpoints(r)
	if err != nil {
		writeDecodeError(w, r, "/adjustendpoints", err)

		return
	}

	endpoints, err = p.provider.AdjustEndpoints(endpoints)
	if err != nil {
		requestLog(r).Error("adjusting endpoints", "error", err)
		w.Header().Set(contentTypeHeader, contentTypePlaintext)
		w.WriteHeader(http.StatusInternalServerError)

		return
	}

	writeJSON(w, r, endpoints, "endpoints")
}

// Negotiate handles GET / and returns the provider's domain filter.
func (p *Webhook) Negotiate(w http.ResponseWriter, r *http.Request) {
	m := metrics.Get()
	m.NegotiateTotal.WithLabelValues(metrics.ProviderName).Inc()

	if err := p.checkAccept(w, r); err != nil {
		return
	}

	w.Header().Set(contentTypeHeader, string(mediaTypeVersion1))
	if err := json.NewEncoder(w).Encode(p.provider.GetDomainFilter()); err != nil {
		// The encoder has already written (and implicitly flushed a 200) by the
		// time it can fail, so a WriteHeader(500) here is a no-op that only logs
		// a "superfluous WriteHeader" warning. Just record the cause, matching
		// writeJSON. See #228.
		requestLog(r).Error("encoding negotiate response", "error", err)
	}
}

// checkContentType validates the Content-Type header on incoming requests.
// On failure it writes an error response and returns the validation error.
func (p *Webhook) checkContentType(w http.ResponseWriter, r *http.Request) error {
	return validateMediaHeader(w, r, contentTypeHeader, endpointTypeContentType,
		"client must provide a content type",
		"client must provide a valid versioned media type in the content type")
}

// checkAccept validates the Accept header on incoming requests.
func (p *Webhook) checkAccept(w http.ResponseWriter, r *http.Request) error {
	return validateMediaHeader(w, r, acceptHeader, endpointTypeAccept,
		"client must provide an accept header",
		"client must provide a valid versioned media type in the accept header")
}

func validateMediaHeader(
	w http.ResponseWriter,
	r *http.Request,
	headerName, kind, missingMsg, unsupportedMsg string,
) error {
	m := metrics.Get()
	value := r.Header.Get(headerName)

	if value == "" {
		m.HTTPValidationErrorsTotal.WithLabelValues(metrics.ProviderName, kind).Inc()
		writePlainError(w, r, http.StatusNotAcceptable, missingMsg)

		return fmt.Errorf("%w: %s", errMissingHeader, headerName)
	}

	if _, err := checkAndGetMediaTypeHeaderValue(value); err != nil {
		m.HTTPValidationErrorsTotal.WithLabelValues(metrics.ProviderName, kind).Inc()
		writePlainError(w, r, http.StatusUnsupportedMediaType, fmt.Sprintf("%s: %v", unsupportedMsg, err))

		return err
	}

	return nil
}

// decodeBody decodes the JSON request body into T. On failure it writes the
// error response (see writeDecodeError) and returns ok=false so the caller can
// simply return.
func decodeBody[T any](w http.ResponseWriter, r *http.Request, route string) (T, bool) {
	var v T
	dec := json.NewDecoder(r.Body)
	err := dec.Decode(&v)
	if err == nil {
		err = requireEOF(dec)
	}
	if err != nil {
		writeDecodeError(w, r, route, err)

		return v, false
	}

	return v, true
}

// decodeEndpoints decodes the endpoint array of an /adjustendpoints request one
// element at a time and drops an element over the per-endpoint limits, so that
// one large record set does not cost the rest of the batch.
func decodeEndpoints(r *http.Request) ([]*endpoint.Endpoint, error) {
	dec := json.NewDecoder(r.Body)
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		// external-dns encodes an empty desired set as null.
		return nil, requireEOF(dec)
	}
	if tok != json.Delim('[') {
		return nil, errNotEndpointArray
	}

	out := []*endpoint.Endpoint{}
	var raw json.RawMessage
	for dec.More() {
		// Count just the value, excluding the array separator and whitespace.
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		if len(raw) > maxEndpointBytes {
			// Keep the log useful without expanding a large targets array.
			var info struct {
				DNSName    string `json:"dnsName"`
				RecordType string `json:"recordType"`
			}
			if err := json.Unmarshal(raw, &info); err != nil {
				return nil, err
			}
			logSizeDrop(r, info.DNSName, info.RecordType, "bytes", len(raw))
			continue
		}
		e := &endpoint.Endpoint{}
		if err := json.Unmarshal(raw, e); err != nil {
			return nil, err
		}
		if len(e.Targets) > config.MaxEndpointTargets {
			logSizeDrop(r, e.DNSName, e.RecordType, "targets", len(e.Targets))
			continue
		}
		out = append(out, e)
	}
	// Reports what ended the loop when that was not the closing bracket.
	if _, err := dec.Token(); err != nil {
		return nil, err
	}

	return out, requireEOF(dec)
}

func logSizeDrop(r *http.Request, name, rr, unit string, count int) {
	metrics.Get().EndpointsDroppedTotal.WithLabelValues(metrics.ProviderName, metrics.DropReasonSize).Inc()
	requestLog(r).Warn("dropping endpoint over the per-endpoint limits",
		"name", fmt.Sprintf("%.253s", name), "type", fmt.Sprintf("%.16s", rr),
		"reason", metrics.DropReasonSize, unit, count)
}

// requireEOF reads trailing whitespace through the body limiter before any
// provider call. The protocol accepts exactly one JSON value.
func requireEOF(dec *json.Decoder) error {
	_, err := dec.Token()
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("unexpected data after JSON value")
}

// writeDecodeError answers a request whose body could not be decoded: 503 when
// the configured body-size limit was exceeded, 400 otherwise (counting the JSON
// error against route's endpoint label). external-dns treats 500 to 510 as a
// soft error that it logs and retries on its next pass, and exits on any other
// failure status, so an oversized body must not be answered with 413.
func writeDecodeError(w http.ResponseWriter, r *http.Request, route string, err error) {
	if tooLarge, ok := errors.AsType[*http.MaxBytesError](err); ok {
		requestLog(r).Error("request body exceeds SERVER_MAX_BODY_BYTES", "limit", tooLarge.Limit)
		writePlainError(w, r, http.StatusServiceUnavailable, "request body too large")

		return
	}
	metrics.Get().HTTPJSONErrorsTotal.WithLabelValues(metrics.ProviderName, route).Inc()
	writePlainError(w, r, http.StatusBadRequest, fmt.Sprintf("error decoding request body: %v", err))
}

// writeJSON encodes v as the versioned-media-type response shared by the
// Records and AdjustEndpoints handlers. A failed encode is logged under what,
// which names the payload ("records", "endpoints"), but is not surfaced to the
// client, because the 200 status line is already on the wire by then.
func writeJSON(w http.ResponseWriter, r *http.Request, v any, what string) {
	w.Header().Set(contentTypeHeader, string(mediaTypeVersion1))
	w.Header().Set(varyHeader, contentTypeHeader)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		requestLog(r).Error("encoding "+what+" response", "error", err)
	}
}

// writePlainError writes a plaintext error response. A failed write is logged
// but does not propagate — at that point the client is gone anyway.
func writePlainError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	w.Header().Set(contentTypeHeader, contentTypePlaintext)
	w.WriteHeader(status)
	if _, err := fmt.Fprint(w, msg); err != nil {
		requestLog(r).Error("writing error response", "error", err)
	}
}

func requestLog(r *http.Request) *slog.Logger {
	return slog.With("method", r.Method, "path", r.URL.Path)
}
