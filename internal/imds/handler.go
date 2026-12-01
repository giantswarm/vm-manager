package imds

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/giantswarm/vm-manager/internal/apierr"
)

const (
	textPlain       = "text/plain; charset=utf-8"
	applicationJSON = "application/json"
	octetStream     = "application/octet-stream"

	// maxJSONBody bounds /attest/quote (event logs).
	maxJSONBody = 8 << 20
	// maxChallengeBody bounds /attest/challenge (one public key).
	maxChallengeBody = 16 << 10
	// MaxReportBody bounds one /report upload of a guest. A Kubernetes
	// node's systemd-report passes 1 MiB at boot and grows with its pods.
	// What reaches the metrics is capped by the per-VM series limit and the
	// bounds on each entry (internal/metrics), not by this. A larger upload
	// is refused with 413 and counted (ReportRejecter).
	MaxReportBody = 8 << 20

	// userDataGatedBody is the one-line reason sent with the 503 while
	// /user-data is locked. Ignition discards it; it is for people with curl.
	userDataGatedBody = "user-data is released after the initrd-stage attestation verifies"
	// userDataConsumedBody is the one-line reason sent with the 410 once the
	// VM's first boot consumed its user-data.
	userDataConsumedBody = "user-data was consumed by the VM's first boot and is no longer served"
	// userDataRetryAfter is the Retry-After header of that 503, in seconds.
	// Ignition uses its own backoff (200 ms doubling to 5 s); this is for
	// clients that honour the header.
	userDataRetryAfter = "2"
)

// Deps is what Handler serves from. Resolver, Attestor, Reports and Artifacts
// are required; Handler panics on a nil one, like http.NewServeMux does on a
// bad pattern, because that is a wiring bug, not a runtime condition.
type Deps struct {
	Resolver  Resolver
	Attestor  Attestor
	Reports   ReportSink
	Artifacts ArtifactSource
	// Log is the request logger; nil means slog.Default(). One debug line per
	// request, one info line per attestation outcome.
	Log *slog.Logger
}

type server struct {
	Deps
}

// handlerFunc serves one key for an already resolved VM.
type handlerFunc func(s *server, w http.ResponseWriter, r *http.Request, inst Instance)

// routes maps every Keys entry to its handler; TestKeysRouted keeps them equal.
var routes = map[string]handlerFunc{
	"/hostname":           plain(func(i Instance) string { return cmp.Or(i.Hostname, i.Name) }),
	"/region":             plain(func(i Instance) string { return i.Region }),
	"/zone":               plain(func(i Instance) string { return i.Zone }),
	"/instance-id":        plain(func(i Instance) string { return i.ID }),
	"/kubernetes-version": plain(func(i Instance) string { return i.KubernetesVersion }),
	"/cni-version":        plain(func(i Instance) string { return i.CNIVersion }),
	"/layer-certificates": plain(func(i Instance) string { return strings.Join(i.LayerCertificates, "") }),
	"/public-keys/":       (*server).publicKeyIndex,
	"/public-keys/0":      (*server).publicKey,
	"/metadata/":          (*server).metadata,
	"/user-data":          (*server).userData,
	"/attest/challenge":   (*server).attestChallenge,
	"/attest/quote":       (*server).attestQuote,
	"/report":             (*server).report,
	"/sysupdate/":         (*server).sysupdate,
}

// Handler serves the IMDS contract under BasePath.
func Handler(d Deps) http.Handler {
	for _, dep := range []struct {
		name string
		nil  bool
	}{
		{"Resolver", d.Resolver == nil},
		{"Attestor", d.Attestor == nil},
		{"Reports", d.Reports == nil},
		{"Artifacts", d.Artifacts == nil},
	} {
		if dep.nil {
			panic("imds: Deps." + dep.name + " is nil")
		}
	}
	if d.Log == nil {
		d.Log = slog.Default()
	}
	s := &server{Deps: d}

	mux := http.NewServeMux()
	for _, k := range Keys {
		h, ok := routes[k.Path]
		if !ok {
			panic("imds: no handler for key " + k.Path)
		}
		mux.Handle(k.Method+" "+BasePath+k.pattern(), s.resolved(h))
	}
	return s.logged(mux)
}

// remoteAddr is the caller's address: the net.Conn peer on the in-stack
// listener, IPv4-unmapped. Nothing the request carries (X-Forwarded-For, say)
// is consulted, and nothing replaces the connection as the source.
func remoteAddr(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

type ctxKey struct{}

// logged resolves the caller once per request, rejects unknown addresses with
// 403 before any routing happens, and writes the per-request debug line.
func (s *server) logged(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w}
		inst, ok := s.resolve(r)
		if ok {
			next.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), ctxKey{}, inst)))
		} else {
			writeText(sw, http.StatusForbidden, "forbidden: client address is not a managed VM")
		}
		s.Log.DebugContext(r.Context(), "imds request",
			"method", r.Method, "path", r.URL.Path, "status", sw.status,
			"client", r.RemoteAddr, "vm", inst.ID)
	})
}

func (s *server) resolve(r *http.Request) (Instance, bool) {
	ip, ok := remoteAddr(r)
	if !ok {
		return Instance{}, false
	}
	return s.Resolver.LookupByIP(r.Context(), ip)
}

// resolved hands the Instance stored by logged to a key handler.
func (s *server) resolved(h handlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inst, _ := r.Context().Value(ctxKey{}).(Instance)
		h(s, w, r, inst)
	})
}

// plain serves a fixed-key value; an empty value is an unset key (404).
func plain(get func(Instance) string) handlerFunc {
	return func(_ *server, w http.ResponseWriter, _ *http.Request, inst Instance) {
		v := get(inst)
		if v == "" {
			notFound(w)
			return
		}
		writeText(w, http.StatusOK, v)
	}
}

func (s *server) publicKeyIndex(w http.ResponseWriter, _ *http.Request, inst Instance) {
	lines := make([]string, len(inst.SSHAuthorizedKeys))
	for i := range inst.SSHAuthorizedKeys {
		lines[i] = strconv.Itoa(i)
	}
	writeText(w, http.StatusOK, strings.Join(lines, "\n"))
}

func (s *server) publicKey(w http.ResponseWriter, r *http.Request, inst Instance) {
	n, err := strconv.Atoi(r.PathValue("index"))
	if err != nil || n < 0 || n >= len(inst.SSHAuthorizedKeys) {
		notFound(w)
		return
	}
	writeText(w, http.StatusOK, inst.SSHAuthorizedKeys[n])
}

func (s *server) metadata(w http.ResponseWriter, r *http.Request, inst Instance) {
	v, ok := inst.Metadata[r.PathValue("key")]
	if !ok {
		notFound(w)
		return
	}
	writeText(w, http.StatusOK, v)
}

// userData serves Ignition's config URL (ignition.config.url on the kernel
// command line; the key is not in the hwdb, so systemd-imds --import never
// asks for it). The status codes follow what Ignition v2.27.0 does with them
// (internal/resource/http.go shouldRetryHttp, internal/resource/url.go
// fetchFromHTTP, config/util/config.go GetConfigVersion): every status >= 500
// is retried with 200 ms..5 s backoff until --fetch-timeout, so a gated
// /user-data is 503; a 204 (empty body) parses as ErrEmpty, "no config", and
// the stages run with an empty config, whereas 404 (ErrNotFound) and 403
// (ErrFailed) fail the fetch stage and drop the boot into emergency.target.
// Once consumed, user-data is gone for good: 410, which no boot asks for
// because only the boot that consumed it ran Ignition.
func (s *server) userData(w http.ResponseWriter, _ *http.Request, inst Instance) {
	switch {
	case inst.UserDataConsumed:
		writeText(w, http.StatusGone, userDataConsumedBody)
	case len(inst.UserData) == 0:
		noContent(w)
	case !inst.UserDataReleased:
		w.Header().Set("Retry-After", userDataRetryAfter)
		writeText(w, http.StatusServiceUnavailable, userDataGatedBody)
	default:
		writeText(w, http.StatusOK, string(inst.UserData))
	}
}

// attestChallenge answers 400 with the reason for an attestation key the
// Attestor refuses (apierr.ErrInvalid), so the guest's console names it.
func (s *server) attestChallenge(w http.ResponseWriter, r *http.Request, inst Instance) {
	var req ChallengeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxChallengeBody)).Decode(&req); err != nil {
		writeText(w, http.StatusBadRequest, "malformed challenge request: "+err.Error())
		return
	}
	if len(req.AKPub) == 0 {
		writeText(w, http.StatusBadRequest, "ak_pub is required")
		return
	}
	ch, err := s.Attestor.Challenge(r.Context(), inst.ID, req.AKPub)
	switch {
	case errors.Is(err, apierr.ErrInvalid):
		s.Log.WarnContext(r.Context(), "imds challenge refused", "vm", inst.ID, "err", err)
		writeText(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		s.Log.ErrorContext(r.Context(), "imds challenge", "vm", inst.ID, "err", err)
		writeText(w, statusFor(err), "attestation unavailable")
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

func (s *server) attestQuote(w http.ResponseWriter, r *http.Request, inst Instance) {
	var req QuoteRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBody)).Decode(&req); err != nil {
		writeText(w, http.StatusBadRequest, "malformed quote: "+err.Error())
		return
	}
	if err := req.validate(); err != nil {
		writeText(w, http.StatusBadRequest, err.Error())
		return
	}

	res, err := s.Attestor.SubmitQuote(r.Context(), inst.ID, req)
	if err != nil {
		s.Log.ErrorContext(r.Context(), "imds quote", "vm", inst.ID, "stage", req.Stage, "err", err)
		writeText(w, statusFor(err), "quote not processed")
		return
	}
	res.Stage = req.Stage
	res.UserDataReleased = ReleasesUserData(req.Stage, res.Verified)
	s.Log.InfoContext(r.Context(), "imds attestation",
		"vm", inst.ID, "stage", res.Stage, "verified", res.Verified,
		"user_data_released", res.UserDataReleased, "message", res.Message)

	status := http.StatusOK
	if !res.Verified {
		status = http.StatusForbidden
	}
	writeJSON(w, status, res)
}

func (q QuoteRequest) validate() error {
	switch {
	case !q.Stage.Valid():
		return fmt.Errorf("%w: stage must be %q or %q", apierr.ErrInvalid, StageInitrd, StageReady)
	case q.Nonce == "":
		return fmt.Errorf("%w: nonce is required", apierr.ErrInvalid)
	case len(q.AKPub) == 0 || len(q.Quote) == 0 || len(q.Signature) == 0:
		return fmt.Errorf("%w: ak_pub, quote and signature are required", apierr.ErrInvalid)
	case len(q.PCRs) == 0:
		return fmt.Errorf("%w: pcrs is required", apierr.ErrInvalid)
	}
	return nil
}

func (s *server) report(w http.ResponseWriter, r *http.Request, inst Instance) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxReportBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			s.rejectReport(r.Context(), inst.ID, ReportTooLarge)
			writeText(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("report exceeds %d bytes", MaxReportBody))
			return
		}
		writeText(w, http.StatusBadRequest, "report not read: "+err.Error())
		return
	}
	if !json.Valid(raw) {
		s.rejectReport(r.Context(), inst.ID, ReportInvalid)
		writeText(w, http.StatusBadRequest, "report is not valid JSON")
		return
	}
	if err := s.Reports.StoreReport(r.Context(), inst.ID, raw); err != nil {
		s.Log.ErrorContext(r.Context(), "imds report", "vm", inst.ID, "err", err)
		writeText(w, statusFor(err), "report not stored")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) sysupdate(w http.ResponseWriter, r *http.Request, inst Instance) {
	component, name := r.PathValue("component"), r.PathValue("file")
	f, err := s.Artifacts.Open(component, name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrInvalid) {
			notFound(w)
			return
		}
		s.Log.ErrorContext(r.Context(), "imds artifact", "vm", inst.ID, "component", component, "file", name, "err", err)
		writeText(w, http.StatusInternalServerError, "artifact unavailable")
		return
	}
	defer f.Close() //nolint:errcheck // read-only file

	st, err := f.Stat()
	if err != nil || st.IsDir() {
		notFound(w)
		return
	}
	w.Header().Set("Content-Type", octetStream)
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, f); err != nil {
		s.Log.DebugContext(r.Context(), "imds artifact copy", "vm", inst.ID, "file", name, "err", err)
	}
}

// rejectReport counts a refused upload when the sink counts them.
func (s *server) rejectReport(ctx context.Context, vmID, reason string) {
	if c, ok := s.Reports.(ReportRejecter); ok {
		c.RejectReport(ctx, vmID, reason)
	}
	s.Log.DebugContext(ctx, "imds report refused", "vm", vmID, "reason", reason)
}

// statusFor maps a dependency error to the sentinel table in internal/apierr.
func statusFor(err error) int {
	switch {
	case errors.Is(err, apierr.ErrInvalid):
		return http.StatusBadRequest
	case errors.Is(err, apierr.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, apierr.ErrConflict):
		return http.StatusConflict
	default:
		return http.StatusInternalServerError
	}
}

// notFound answers 404 with an empty body. The body matters: systemd-imdsd
// (261, src/imds/imdsd.c data_write_callback) aborts the transfer as soon as
// a response with status >= 300 delivers body bytes, and that curl write
// error wins over its own 404 handling, so the guest sees a generic
// io.systemd.System error instead of io.systemd.InstanceMetadata.KeyNotFound.
// Only the latter lets `systemd-imds --import` skip an unset hwdb key (an
// empty /zone, say) as "nothing to import"; with a body
// systemd-imds-import.service fails and the guest boots degraded.
func notFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", textPlain)
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusNotFound)
}

// noContent answers 204: the key exists, this VM has nothing for it. Used for
// /user-data, where Ignition needs a success status with an empty body to
// proceed without a config (see userData).
func noContent(w http.ResponseWriter) {
	w.Header().Set("Content-Type", textPlain)
	w.WriteHeader(http.StatusNoContent)
}

// writeText answers with a plain-text body exactly as given: no trailing
// newline is added, so systemd-imdsd gets the value verbatim.
func writeText(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", textPlain)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		writeText(w, http.StatusInternalServerError, "encoding response: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", applicationJSON)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// statusWriter records the status for the request log.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}
