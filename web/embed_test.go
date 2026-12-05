package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmbeddedUIHandlerServesIndex(t *testing.T) {
	h := Handler()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on /, got %d", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "<div id=\"root\"></div>") {
		t.Fatalf("expected embedded React index.html on /, got: %s", body)
	}

	// Non-GET/HEAD rejected
	req = httptest.NewRequest(http.MethodPost, "/", nil)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 Method Not Allowed for POST /, got %d", rr.Code)
	}
}
