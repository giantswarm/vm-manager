package server

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
)

// MinScrapeTokenBytes is the shortest scrape token accepted: 32 random
// alphanumerics are about 190 bits.
const MinScrapeTokenBytes = 32

// scrapeToken is the bearer GET /metrics accepts besides the OAuth tokens: a
// Prometheus scrapes with a credential of its own, not a person's, and that
// credential opens the exposition and nothing else. The file is read on every
// request, so a rotated Secret, which the kubelet updates in place, takes
// effect without a restart; a file that is gone or too short admits nobody.
type scrapeToken struct {
	path string
	log  *slog.Logger
}

func (t *scrapeToken) read() ([]byte, error) {
	raw, err := os.ReadFile(t.path)
	if err != nil {
		return nil, err
	}
	token := bytes.TrimSpace(raw)
	if len(token) < MinScrapeTokenBytes {
		return nil, fmt.Errorf("%s holds %d bytes, a scrape token needs at least %d", t.path, len(token), MinScrapeTokenBytes)
	}
	return token, nil
}

// admits reports whether r carries the scrape token as its bearer.
func (t *scrapeToken) admits(r *http.Request) bool {
	scheme, bearer, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || bearer == "" {
		return false
	}
	want, err := t.read()
	if err != nil {
		t.log.Warn("metrics scrape token unreadable: GET /metrics admits OAuth tokens only", "err", err)
		return false
	}
	return subtle.ConstantTimeCompare([]byte(bearer), want) == 1
}
