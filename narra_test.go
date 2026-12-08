package narra

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LeKovr/go-kit/config"
	"github.com/LeKovr/go-kit/slogger"
	"github.com/google/uuid"
	"gopkg.in/gorilla/securecookie.v1"
	cache "zgo.at/zcache/v2"
)

const (
	testClientID       = "test-client-id"
	testClientKey      = "test-client-key"
	testCookieSignKey  = "0123456789abcdef0123456789abcdef"
	testCookieCryptKey = "0123456789abcdef"
	testTeam           = "dcape"
	testAccessToken    = "test-access-token"
)

func testConfig(host string) *Config {
	// Значения по умолчанию берутся из тегов, как при config.Open.
	cfg, err := config.Defaults(Config{
		Host:           host,
		Team:           testTeam,
		ClientID:       testClientID,
		ClientKey:      testClientKey,
		CookieSignKey:  testCookieSignKey,
		CookieCryptKey: testCookieCryptKey,
	})
	if err != nil {
		panic("config defaults: " + err.Error())
	}

	return &cfg
}

func newSilentRequest(method, target string) *http.Request {
	req := httptest.NewRequest(method, target, http.NoBody)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return req.WithContext(slogger.NewContext(req.Context(), log))
}

func writeJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Errorf("encode json: %v", err)
	}
}

type mockAuthServerOpts struct {
	expectedToken string
	username      string
	userID        string
	orgs          []string
	userStatus    int
	orgsStatus    int
	tokenStatus   int
	orgsPath      string
	teamField     string
}

func newMockAuthServer(t *testing.T, opts mockAuthServerOpts) *httptest.Server {
	t.Helper()
	if opts.username == "" {
		opts.username = "testuser"
	}
	if opts.userID == "" {
		opts.userID = "123"
	}
	if opts.orgsPath == "" {
		opts.orgsPath = "/api/v1/user/orgs"
	}
	if opts.teamField == "" {
		opts.teamField = "username"
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		if opts.tokenStatus != 0 {
			w.WriteHeader(opts.tokenStatus)
			return
		}
		tok := opts.expectedToken
		if tok == "" {
			tok = testAccessToken
		}
		writeJSON(t, w, map[string]any{
			"access_token": tok,
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	})

	checkAuth := func(w http.ResponseWriter, r *http.Request) bool {
		if opts.expectedToken == "" {
			return true
		}
		want := "Bearer " + opts.expectedToken
		if got := r.Header.Get("Authorization"); got != want {
			http.Error(w, "unexpected authorization: "+got, http.StatusUnauthorized)
			return false
		}
		return true
	}

	mux.HandleFunc("/api/v1/user", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		if opts.userStatus != 0 {
			w.WriteHeader(opts.userStatus)
			return
		}
		writeJSON(t, w, map[string]any{
			"username": opts.username,
			"id":       opts.userID,
		})
	})

	mux.HandleFunc(opts.orgsPath, func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		if opts.orgsStatus != 0 {
			w.WriteHeader(opts.orgsStatus)
			return
		}
		items := make([]map[string]any, 0, len(opts.orgs))
		for _, org := range opts.orgs {
			items = append(items, map[string]any{opts.teamField: org})
		}
		writeJSON(t, w, items)
	})

	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

func makeAuthCookie(t *testing.T, srv *Service, ids []string) *http.Cookie {
	t.Helper()
	encoded, err := srv.cookie.Encode(srv.Config.CookieName, &ids)
	if err != nil {
		t.Fatalf("encode auth cookie: %v", err)
	}
	return &http.Cookie{
		Name:  srv.Config.CookieName,
		Value: encoded,
	}
}

func TestNew(t *testing.T) {
	t.Run("default config", func(t *testing.T) {
		cfg := testConfig("http://gitea:8080")
		srv := New(cfg)

		if srv == nil {
			t.Fatal("expected non-nil service")
		}
		if srv.Config != cfg {
			t.Fatal("Config not set")
		}
		if srv.cookie == nil {
			t.Fatal("cookie not initialized")
		}
		if srv.cache == nil {
			t.Fatal("cache not initialized")
		}
		if srv.api.ClientID != testClientID {
			t.Fatalf("expected ClientID %q, got %q", testClientID, srv.api.ClientID)
		}
		if srv.api.ClientSecret != testClientKey {
			t.Fatalf("expected ClientSecret %q, got %q", testClientKey, srv.api.ClientSecret)
		}
		if !slices.Equal(srv.api.Scopes, []string{"narra"}) {
			t.Fatalf("expected Scopes [narra], got %v", srv.api.Scopes)
		}
		if srv.api.Endpoint.AuthURL != "http://gitea:8080/login/oauth/authorize" {
			t.Fatalf("unexpected AuthURL: %q", srv.api.Endpoint.AuthURL)
		}
		if srv.api.Endpoint.TokenURL != "http://gitea:8080/login/oauth/access_token" {
			t.Fatalf("unexpected TokenURL: %q", srv.api.Endpoint.TokenURL)
		}
		if !srv.IsMyURLEmpty() {
			t.Fatal("expected IsMyURLEmpty to be true")
		}
	})

	t.Run("with MyURL", func(t *testing.T) {
		cfg := testConfig("http://gitea:8080")
		cfg.MyURL = "http://myapp.example.com"
		srv := New(cfg)

		if srv.api.RedirectURL != "http://myapp.example.com/login" {
			t.Fatalf("expected RedirectURL 'http://myapp.example.com/login', got %q", srv.api.RedirectURL)
		}
		if srv.IsMyURLEmpty() {
			t.Fatal("expected IsMyURLEmpty to be false")
		}
	})

	t.Run("trims trailing slash from Host", func(t *testing.T) {
		cfg := testConfig("http://gitea:8080/")
		srv := New(cfg)

		if srv.Config.Host != "http://gitea:8080" {
			t.Fatalf("expected Host without trailing slash, got %q", srv.Config.Host)
		}
		if srv.api.Endpoint.AuthURL != "http://gitea:8080/login/oauth/authorize" {
			t.Fatalf("unexpected AuthURL: %q", srv.api.Endpoint.AuthURL)
		}
	})

	t.Run("empty config does not panic", func(t *testing.T) {
		srv := New(&Config{})
		if srv == nil || srv.cookie == nil || srv.cache == nil || srv.api == nil {
			t.Fatal("expected service and its internal fields to be initialized")
		}
	})
}

func TestNewWithOptions(t *testing.T) {
	t.Run("Cache option", func(t *testing.T) {
		customCache := cache.New[string, string](5*time.Minute, 10*time.Minute)
		srv := New(testConfig("http://gitea:8080"), Cache(customCache))

		if srv.cache != customCache {
			t.Fatal("custom cache not set")
		}
	})

	t.Run("Cookie option", func(t *testing.T) {
		customCookie := securecookie.New([]byte(testCookieSignKey), []byte(testCookieCryptKey))
		srv := New(testConfig("http://gitea:8080"), Cookie(customCookie))

		if srv.cookie != customCookie {
			t.Fatal("custom cookie not set")
		}
	})
}

func TestMyURL(t *testing.T) {
	t.Run("SetMyURL updates RedirectURL without mutating Config.MyURL", func(t *testing.T) {
		cfg := testConfig("http://gitea:8080")
		srv := New(cfg)

		if !srv.IsMyURLEmpty() {
			t.Fatal("should be empty initially")
		}

		srv.SetMyURL("https", "myapp.example.com")
		if srv.IsMyURLEmpty() {
			t.Fatal("should not be empty after SetMyURL")
		}
		if srv.api.RedirectURL != "https://myapp.example.com/login" {
			t.Fatalf("unexpected RedirectURL: %q", srv.api.RedirectURL)
		}
		if srv.Config.MyURL != "" {
			t.Fatalf("Config.MyURL should remain unchanged, got %q", srv.Config.MyURL)
		}
	})

	t.Run("concurrent IsMyURLEmpty and SetMyURL", func(t *testing.T) {
		srv := New(testConfig("http://gitea:8080"))
		var wg sync.WaitGroup
		for range 10 {
			wg.Add(2)
			go func() {
				defer wg.Done()
				_ = srv.IsMyURLEmpty()
			}()
			go func() {
				defer wg.Done()
				srv.SetMyURL("https", "concurrent.example.com")
			}()
		}
		wg.Wait()

		if srv.IsMyURLEmpty() {
			t.Fatal("expected MyURL to be set")
		}
	})
}

func TestAuthIsOK(t *testing.T) {
	t.Run("Basic Auth with valid token and team", func(t *testing.T) {
		ts := newMockAuthServer(t, mockAuthServerOpts{
			expectedToken: testAccessToken,
			username:      "testuser",
			orgs:          []string{testTeam},
		})
		srv := New(testConfig(ts.URL))

		req := newSilentRequest(http.MethodGet, "http://app.example.com/protected")
		req.SetBasicAuth("token", testAccessToken)
		w := httptest.NewRecorder()

		if !srv.AuthIsOK(w, req, false) {
			t.Fatalf("expected AuthIsOK to return true, status=%d body=%q", w.Code, w.Body.String())
		}
		if got := req.Header.Get("X-Username"); got != "testuser" {
			t.Fatalf("expected X-Username 'testuser', got %q", got)
		}
		if srv.api.RedirectURL != "http://app.example.com/login" {
			t.Fatalf("expected autodetected RedirectURL 'http://app.example.com/login', got %q", srv.api.RedirectURL)
		}
	})

	t.Run("Basic Auth with TLS autodetects https scheme", func(t *testing.T) {
		ts := newMockAuthServer(t, mockAuthServerOpts{
			expectedToken: testAccessToken,
			username:      "tlsuser",
			orgs:          []string{testTeam},
		})
		srv := New(testConfig(ts.URL))

		req := newSilentRequest(http.MethodGet, "https://secure.example.com/protected")
		req.TLS = &tls.ConnectionState{}
		req.SetBasicAuth("token", testAccessToken)
		w := httptest.NewRecorder()

		if !srv.AuthIsOK(w, req, false) {
			t.Fatalf("expected AuthIsOK to return true, status=%d", w.Code)
		}
		if srv.api.RedirectURL != "https://secure.example.com/login" {
			t.Fatalf("expected RedirectURL 'https://secure.example.com/login', got %q", srv.api.RedirectURL)
		}
	})

	t.Run("Basic Auth with wrong username returns 401", func(t *testing.T) {
		srv := New(testConfig("http://gitea:8080"))

		req := newSilentRequest(http.MethodGet, "/protected")
		req.SetBasicAuth("wronguser", testAccessToken)
		w := httptest.NewRecorder()

		if srv.AuthIsOK(w, req, false) {
			t.Fatal("expected AuthIsOK to return false")
		}
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, w.Code)
		}
		if !strings.Contains(w.Body.String(), ErrBasicTokenExpected.Error()) {
			t.Fatalf("expected error %q in body, got %q", ErrBasicTokenExpected, w.Body.String())
		}
	})

	t.Run("Basic Auth with invalid token rejected by auth server", func(t *testing.T) {
		ts := newMockAuthServer(t, mockAuthServerOpts{
			expectedToken: testAccessToken,
			orgs:          []string{testTeam},
		})
		srv := New(testConfig(ts.URL))

		var logBuf bytes.Buffer
		req := httptest.NewRequest(http.MethodGet, "/protected", http.NoBody)
		req = req.WithContext(slogger.NewContext(req.Context(), slog.New(slog.NewTextHandler(&logBuf, nil))))
		req.SetBasicAuth("token", "wrong-secret-token")
		req.Header.Set("Cookie", "session=super-secret-cookie")
		w := httptest.NewRecorder()

		if srv.AuthIsOK(w, req, false) {
			t.Fatal("expected AuthIsOK to return false")
		}
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, w.Code)
		}
		for _, secret := range []string{"wrong-secret-token", "super-secret-cookie", req.Header.Get("Authorization")} {
			if strings.Contains(logBuf.String(), secret) {
				t.Fatalf("log output leaked sensitive header data %q: %s", secret, logBuf.String())
			}
			if strings.Contains(w.Body.String(), secret) {
				t.Fatalf("response body leaked sensitive header data %q: %s", secret, w.Body.String())
			}
		}
	})

	t.Run("AuthHeader token valid", func(t *testing.T) {
		ts := newMockAuthServer(t, mockAuthServerOpts{
			expectedToken: testAccessToken,
			username:      "headeruser",
			orgs:          []string{testTeam},
		})
		srv := New(testConfig(ts.URL))

		req := newSilentRequest(http.MethodGet, "/protected")
		req.Header.Set("X-narra-token", testAccessToken)
		w := httptest.NewRecorder()

		if !srv.AuthIsOK(w, req, false) {
			t.Fatalf("expected AuthIsOK to return true, status=%d body=%q", w.Code, w.Body.String())
		}
		if got := req.Header["X-Username"]; len(got) != 1 || got[0] != "headeruser" {
			t.Fatalf("expected single X-Username 'headeruser', got %q", got)
		}
	})

	t.Run("client supplied UserHeader is replaced", func(t *testing.T) {
		ts := newMockAuthServer(t, mockAuthServerOpts{
			expectedToken: testAccessToken,
			username:      "headeruser",
			orgs:          []string{testTeam},
		})
		srv := New(testConfig(ts.URL))

		req := newSilentRequest(http.MethodGet, "/protected")
		req.Header.Set("X-narra-token", testAccessToken)
		req.Header.Add("X-Username", "attacker")
		req.Header.Add("X-Username", "attacker2")
		w := httptest.NewRecorder()

		if !srv.AuthIsOK(w, req, false) {
			t.Fatalf("expected AuthIsOK to return true, status=%d body=%q", w.Code, w.Body.String())
		}
		if got := req.Header["X-Username"]; len(got) != 1 || got[0] != "headeruser" {
			t.Fatalf("expected client X-Username values to be replaced with 'headeruser', got %q", got)
		}
	})

	t.Run("empty AuthHeader falls through to cookie check", func(t *testing.T) {
		srv := New(testConfig("http://gitea:8080"))

		req := newSilentRequest(http.MethodGet, "/protected")
		req.Header.Set("X-narra-token", "")
		w := httptest.NewRecorder()

		if srv.AuthIsOK(w, req, false) {
			t.Fatal("expected AuthIsOK to return false")
		}
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, w.Code)
		}
	})

	t.Run("Basic Auth required for matching User-Agent", func(t *testing.T) {
		srv := New(testConfig("http://gitea:8080"))

		req := newSilentRequest(http.MethodGet, "/protected")
		req.Header.Set("User-Agent", "docker/24.0.0")
		w := httptest.NewRecorder()

		if srv.AuthIsOK(w, req, false) {
			t.Fatal("expected AuthIsOK to return false")
		}
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, w.Code)
		}
		if got := w.Header().Get("WWW-Authenticate"); got != `Basic realm="narra"` {
			t.Fatalf("expected WWW-Authenticate %q, got %q", `Basic realm="narra"`, got)
		}
		if !strings.Contains(w.Body.String(), ErrBasicAuthRequired.Error()) {
			t.Fatalf("expected error %q in body, got %q", ErrBasicAuthRequired, w.Body.String())
		}
	})

	t.Run("valid cookie with matching team succeeds", func(t *testing.T) {
		srv := New(testConfig("http://gitea:8080"))

		req := newSilentRequest(http.MethodGet, "/protected")
		req.AddCookie(makeAuthCookie(t, srv, []string{"cookieuser", testTeam}))
		w := httptest.NewRecorder()

		if !srv.AuthIsOK(w, req, false) {
			t.Fatalf("expected AuthIsOK to return true, status=%d body=%q", w.Code, w.Body.String())
		}
		if got := req.Header.Get("X-Username"); got != "cookieuser" {
			t.Fatalf("expected X-Username 'cookieuser', got %q", got)
		}
	})

	t.Run("valid cookie without required team returns 403", func(t *testing.T) {
		srv := New(testConfig("http://gitea:8080"))

		req := newSilentRequest(http.MethodGet, "/protected")
		req.AddCookie(makeAuthCookie(t, srv, []string{"outsider", "other-team"}))
		w := httptest.NewRecorder()

		if srv.AuthIsOK(w, req, false) {
			t.Fatal("expected AuthIsOK to return false")
		}
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected status %d, got %d", http.StatusForbidden, w.Code)
		}
		if !strings.Contains(w.Body.String(), ErrNoTeam.Error()) {
			t.Fatalf("expected %q in body, got %q", ErrNoTeam, w.Body.String())
		}
	})

	t.Run("corrupted cookie returns 401 when Do401=false", func(t *testing.T) {
		srv := New(testConfig("http://gitea:8080"))

		req := newSilentRequest(http.MethodGet, "/protected")
		req.AddCookie(&http.Cookie{Name: "narra_token", Value: "corrupted-value"})
		w := httptest.NewRecorder()

		if srv.AuthIsOK(w, req, false) {
			t.Fatal("expected AuthIsOK to return false")
		}
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, w.Code)
		}
	})

	t.Run("no cookie with Do401=false returns 401", func(t *testing.T) {
		cfg := testConfig("http://gitea:8080")
		cfg.MyURL = "http://myapp.example.com"
		cfg.Do401 = false
		srv := New(cfg)

		req := newSilentRequest(http.MethodGet, "/protected")
		w := httptest.NewRecorder()

		if srv.AuthIsOK(w, req, false) {
			t.Fatal("expected AuthIsOK to return false")
		}
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, w.Code)
		}
	})

	t.Run("no cookie with Do401=true and non-JSON Accept redirects via Stage1", func(t *testing.T) {
		cfg := testConfig("http://gitea:8080")
		cfg.MyURL = "http://myapp.example.com"
		cfg.Do401 = true
		srv := New(cfg)

		req := newSilentRequest(http.MethodGet, "/protected?foo=bar")
		req.Host = "myapp.example.com"
		req.Header.Set("Accept", "text/html")
		w := httptest.NewRecorder()

		if srv.AuthIsOK(w, req, true) {
			t.Fatal("expected AuthIsOK to return false")
		}
		if w.Code != http.StatusFound {
			t.Fatalf("expected status %d, got %d", http.StatusFound, w.Code)
		}
		if req.Header.Get("X-Forwarded-Proto") != "http" {
			t.Fatalf("expected X-Forwarded-Proto 'http', got %q", req.Header.Get("X-Forwarded-Proto"))
		}
		if req.Header.Get("X-Forwarded-Host") != "myapp.example.com" {
			t.Fatalf("expected X-Forwarded-Host 'myapp.example.com', got %q", req.Header.Get("X-Forwarded-Host"))
		}
		if req.Header.Get("X-Forwarded-Uri") != "/protected?foo=bar" {
			t.Fatalf("expected X-Forwarded-Uri '/protected?foo=bar', got %q", req.Header.Get("X-Forwarded-Uri"))
		}

		loc, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatalf("invalid redirect Location: %v", err)
		}
		state := loc.Query().Get("state")
		cachedURL, ok := srv.cache.Get(state)
		if !ok {
			t.Fatalf("expected state %q to be cached", state)
		}
		if cachedURL != "http://myapp.example.com/protected?foo=bar" {
			t.Fatalf("unexpected cached URL: %q", cachedURL)
		}
	})

	t.Run("no cookie with Do401=true and Accept application/json returns 401", func(t *testing.T) {
		cfg := testConfig("http://gitea:8080")
		cfg.MyURL = "http://myapp.example.com"
		cfg.Do401 = true
		srv := New(cfg)

		req := newSilentRequest(http.MethodGet, "/protected")
		req.Header.Set("Accept", "application/json")
		w := httptest.NewRecorder()

		if srv.AuthIsOK(w, req, false) {
			t.Fatal("expected AuthIsOK to return false")
		}
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, w.Code)
		}
	})

	t.Run("token auth without team membership returns 403", func(t *testing.T) {
		ts := newMockAuthServer(t, mockAuthServerOpts{
			expectedToken: testAccessToken,
			username:      "outsider",
			orgs:          []string{"other-team"},
		})
		srv := New(testConfig(ts.URL))

		req := newSilentRequest(http.MethodGet, "/protected")
		req.SetBasicAuth("token", testAccessToken)
		w := httptest.NewRecorder()

		if srv.AuthIsOK(w, req, false) {
			t.Fatal("expected AuthIsOK to return false")
		}
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected status %d, got %d", http.StatusForbidden, w.Code)
		}
	})

	t.Run("empty team allows any authenticated user without querying orgs", func(t *testing.T) {
		orgsCalled := false
		mux := http.NewServeMux()
		mux.HandleFunc("/api/v1/user", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, map[string]any{"username": "anyuser"})
		})
		mux.HandleFunc("/api/v1/user/orgs", func(w http.ResponseWriter, r *http.Request) {
			orgsCalled = true
			w.WriteHeader(http.StatusInternalServerError)
		})
		ts := httptest.NewServer(mux)
		t.Cleanup(ts.Close)

		cfg := testConfig(ts.URL)
		cfg.Team = ""
		srv := New(cfg)

		req := newSilentRequest(http.MethodGet, "/protected")
		req.SetBasicAuth("token", testAccessToken)
		w := httptest.NewRecorder()

		if !srv.AuthIsOK(w, req, false) {
			t.Fatalf("expected AuthIsOK to return true, status=%d", w.Code)
		}
		if orgsCalled {
			t.Fatal("orgs endpoint should not be called when Team is empty")
		}
		if got := req.Header.Get("X-Username"); got != "anyuser" {
			t.Fatalf("expected X-Username 'anyuser', got %q", got)
		}
	})
}

func TestVerify(t *testing.T) {
	t.Run("VerifyToken valid", func(t *testing.T) {
		ts := newMockAuthServer(t, mockAuthServerOpts{
			expectedToken: testAccessToken,
			username:      "verifyuser",
			orgs:          []string{testTeam},
		})
		srv := New(testConfig(ts.URL))

		ids, err := srv.VerifyToken(newSilentRequest(http.MethodGet, "/").Context(), testAccessToken)
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
		if !slices.Contains(*ids, "verifyuser") || !slices.Contains(*ids, testTeam) {
			t.Fatalf("expected ids to contain user and team, got %q", *ids)
		}
	})

	t.Run("VerifyToken invalid", func(t *testing.T) {
		ts := newMockAuthServer(t, mockAuthServerOpts{
			expectedToken: testAccessToken,
			orgs:          []string{testTeam},
		})
		srv := New(testConfig(ts.URL))

		if _, err := srv.VerifyToken(newSilentRequest(http.MethodGet, "/").Context(), "wrong"); err == nil {
			t.Fatal("expected error for invalid token")
		}
	})

	t.Run("VerifyToken canceled context", func(t *testing.T) {
		ts := newMockAuthServer(t, mockAuthServerOpts{
			expectedToken: testAccessToken,
			orgs:          []string{testTeam},
		})
		srv := New(testConfig(ts.URL))

		ctx, cancel := context.WithCancel(newSilentRequest(http.MethodGet, "/").Context())
		cancel()

		if _, err := srv.VerifyToken(ctx, testAccessToken); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})

	t.Run("CheckTeam", func(t *testing.T) {
		srv := New(testConfig("http://gitea:8080"))

		if user, err := srv.CheckTeam(&[]string{"bob", testTeam}); err != nil || user != "bob" {
			t.Fatalf("expected 'bob' for team member, got %q, %v", user, err)
		}
		if _, err := srv.CheckTeam(&[]string{"bob", "other"}); !errors.Is(err, ErrNoTeam) {
			t.Fatalf("expected ErrNoTeam for non-member, got %v", err)
		}
		if _, err := srv.CheckTeam(&[]string{}); !errors.Is(err, ErrNoUser) {
			t.Fatalf("expected ErrNoUser for empty ids, got %v", err)
		}
	})

	t.Run("VerifyCookie valid", func(t *testing.T) {
		srv := New(testConfig("http://gitea:8080"))

		encoded, err := srv.cookie.Encode(srv.Config.CookieName, &[]string{"cookieuser", testTeam})
		if err != nil {
			t.Fatalf("encode cookie: %v", err)
		}
		ids, err := srv.VerifyCookie(encoded)
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
		if len(*ids) != 2 || (*ids)[0] != "cookieuser" {
			t.Fatalf("expected [cookieuser dcape], got %q", *ids)
		}
	})

	t.Run("VerifyCookie invalid", func(t *testing.T) {
		srv := New(testConfig("http://gitea:8080"))

		if _, err := srv.VerifyCookie("not-a-valid-cookie"); err == nil {
			t.Fatal("expected error for invalid cookie")
		}
	})
}

func TestStage1Handler(t *testing.T) {
	cfg := testConfig("https://auth.example.com")
	cfg.MyURL = "https://myapp.example.com"
	cfg.CallBackURL = "/auth/callback"
	srv := New(cfg)

	req := newSilentRequest(http.MethodGet, "/401/")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "myapp.example.com")
	req.Header.Set("X-Forwarded-Uri", "/private/doc")
	w := httptest.NewRecorder()

	srv.Stage1Handler().ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("expected status %d, got %d", http.StatusFound, w.Code)
	}
	if got := w.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("expected Content-Type 'application/json', got %q", got)
	}

	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect Location: %v", err)
	}
	if loc.Scheme != "https" || loc.Host != "auth.example.com" || loc.Path != "/login/oauth/authorize" {
		t.Fatalf("unexpected authorize URL: %q", loc.String())
	}

	q := loc.Query()
	if q.Get("client_id") != testClientID {
		t.Fatalf("expected client_id %q, got %q", testClientID, q.Get("client_id"))
	}
	if q.Get("redirect_uri") != "https://myapp.example.com/auth/callback" {
		t.Fatalf("unexpected redirect_uri: %q", q.Get("redirect_uri"))
	}
	if q.Get("access_type") != "offline" {
		t.Fatalf("expected access_type 'offline', got %q", q.Get("access_type"))
	}

	state := q.Get("state")
	if _, err := uuid.Parse(state); err != nil {
		t.Fatalf("expected valid UUID state, got %q: %v", state, err)
	}
	cachedURL, found := srv.cache.Get(state)
	if !found {
		t.Fatalf("state %q not found in cache", state)
	}
	if cachedURL != "https://myapp.example.com/private/doc" {
		t.Fatalf("unexpected cached URL: %q", cachedURL)
	}
}

func TestStage2Handler(t *testing.T) {
	t.Run("success sets cookie, deletes state, and redirects", func(t *testing.T) {
		ts := newMockAuthServer(t, mockAuthServerOpts{
			expectedToken: testAccessToken,
			username:      "alice",
			orgs:          []string{testTeam, "devs"},
		})
		cfg := testConfig(ts.URL)
		cfg.MyURL = "https://myapp.example.com"
		cfg.CookieDomain = ".example.com"
		srv := New(cfg)

		state := uuid.NewString()
		targetURL := "https://myapp.example.com/protected/page"
		srv.cache.Set(state, targetURL)

		req := newSilentRequest(http.MethodGet, "/login?code=valid-code&state="+state)
		w := httptest.NewRecorder()

		srv.Stage2Handler().ServeHTTP(w, req)

		if w.Code != http.StatusFound {
			t.Fatalf("expected status %d, got %d, body=%q", http.StatusFound, w.Code, w.Body.String())
		}
		if loc := w.Header().Get("Location"); loc != targetURL {
			t.Fatalf("expected redirect to %q, got %q", targetURL, loc)
		}
		if _, stillFound := srv.cache.Get(state); stillFound {
			t.Fatal("expected state to be deleted from cache after use")
		}

		res := w.Result()
		t.Cleanup(func() { _ = res.Body.Close() })
		cookies := res.Cookies()
		if len(cookies) != 1 {
			t.Fatalf("expected 1 cookie, got %d", len(cookies))
		}
		c := cookies[0]
		if c.Name != "narra_token" {
			t.Fatalf("expected cookie name 'narra_token', got %q", c.Name)
		}
		if c.Path != "/" {
			t.Fatalf("expected cookie path '/', got %q", c.Path)
		}
		if c.Domain != "example.com" {
			t.Fatalf("expected cookie domain 'example.com', got %q", c.Domain)
		}
		if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
			t.Fatalf("expected HttpOnly=true, Secure=true, SameSite=Lax; got HttpOnly=%v, Secure=%v, SameSite=%v", c.HttpOnly, c.Secure, c.SameSite)
		}

		var decoded []string
		if err := srv.cookie.Decode(srv.Config.CookieName, c.Value, &decoded); err != nil {
			t.Fatalf("decode cookie: %v", err)
		}
		wantIDs := []string{"alice", testTeam, "devs"}
		if !slices.Equal(decoded, wantIDs) {
			t.Fatalf("expected cookie ids %v, got %v", wantIDs, decoded)
		}
	})

	t.Run("missing code returns 503", func(t *testing.T) {
		srv := New(testConfig("http://gitea:8080"))

		req := newSilentRequest(http.MethodGet, "/login?state=some-state")
		w := httptest.NewRecorder()

		srv.Stage2Handler().ServeHTTP(w, req)

		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected status %d, got %d", http.StatusServiceUnavailable, w.Code)
		}
		if !strings.Contains(w.Body.String(), ErrAuthNotGranted.Error()) {
			t.Fatalf("expected %q in body, got %q", ErrAuthNotGranted, w.Body.String())
		}
	})

	t.Run("missing state returns 503", func(t *testing.T) {
		srv := New(testConfig("http://gitea:8080"))

		req := newSilentRequest(http.MethodGet, "/login?code=some-code")
		w := httptest.NewRecorder()

		srv.Stage2Handler().ServeHTTP(w, req)

		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected status %d, got %d", http.StatusServiceUnavailable, w.Code)
		}
		if !strings.Contains(w.Body.String(), ErrAuthNotGranted.Error()) {
			t.Fatalf("expected %q in body, got %q", ErrAuthNotGranted, w.Body.String())
		}
	})

	t.Run("unknown state returns 503", func(t *testing.T) {
		srv := New(testConfig("http://gitea:8080"))

		req := newSilentRequest(http.MethodGet, "/login?code=test-code&state=unknown-uuid")
		w := httptest.NewRecorder()

		srv.Stage2Handler().ServeHTTP(w, req)

		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected status %d, got %d", http.StatusServiceUnavailable, w.Code)
		}
		if !strings.Contains(w.Body.String(), ErrStateUnknown.Error()) {
			t.Fatalf("expected %q in body, got %q", ErrStateUnknown, w.Body.String())
		}
	})

	t.Run("token exchange failure returns 503", func(t *testing.T) {
		ts := newMockAuthServer(t, mockAuthServerOpts{
			tokenStatus: http.StatusInternalServerError,
		})
		srv := New(testConfig(ts.URL))

		state := uuid.NewString()
		srv.cache.Set(state, "http://myapp.example.com/protected")

		req := newSilentRequest(http.MethodGet, "/login?code=bad-code&state="+state)
		w := httptest.NewRecorder()

		srv.Stage2Handler().ServeHTTP(w, req)

		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected status %d, got %d", http.StatusServiceUnavailable, w.Code)
		}
	})

	t.Run("cookie encode error returns 503", func(t *testing.T) {
		ts := newMockAuthServer(t, mockAuthServerOpts{
			expectedToken: testAccessToken,
			username:      "alice",
			orgs:          []string{testTeam},
		})
		cfg := testConfig(ts.URL)
		cfg.MyURL = "http://myapp.example.com"
		cfg.CookieSignKey = "" // invalid hash key causes securecookie.Encode to fail
		cfg.CookieCryptKey = ""
		srv := New(cfg)

		state := uuid.NewString()
		srv.cache.Set(state, "http://myapp.example.com/protected")

		req := newSilentRequest(http.MethodGet, "/login?code=valid-code&state="+state)
		w := httptest.NewRecorder()

		srv.Stage2Handler().ServeHTTP(w, req)

		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected status %d, got %d", http.StatusServiceUnavailable, w.Code)
		}
	})

	t.Run("disallowed redirect URL returns 400 without setting cookie", func(t *testing.T) {
		ts := newMockAuthServer(t, mockAuthServerOpts{
			expectedToken: testAccessToken,
			username:      "alice",
			orgs:          []string{testTeam},
		})
		cfg := testConfig(ts.URL)
		cfg.MyURL = "https://myapp.example.com"
		srv := New(cfg)

		state := uuid.NewString()
		srv.cache.Set(state, "https://evil.example.org/phish")

		req := newSilentRequest(http.MethodGet, "/login?code=valid-code&state="+state)
		w := httptest.NewRecorder()

		srv.Stage2Handler().ServeHTTP(w, req)

		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected status %d, got %d", http.StatusBadRequest, w.Code)
		}
		if !strings.Contains(w.Body.String(), ErrInvalidRedirect.Error()) {
			t.Fatalf("expected %q in body, got %q", ErrInvalidRedirect, w.Body.String())
		}
		if len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatal("cookie must not be set on invalid redirect URL")
		}
	})
}

func TestValidateRedirectURL(t *testing.T) {
	tests := []struct {
		name         string
		cookieDomain string
		myURL        string
		reqHost      string
		rawURL       string
		wantErr      bool
	}{
		{
			name:         "subdomain allowed by CookieDomain",
			cookieDomain: ".example.com",
			rawURL:       "https://app.example.com/private?a=1",
		},
		{
			name:         "apex domain allowed by CookieDomain",
			cookieDomain: ".example.com",
			rawURL:       "https://example.com/",
		},
		{
			name:         "lookalike domain rejected by CookieDomain",
			cookieDomain: ".example.com",
			rawURL:       "https://notexample.com/",
			wantErr:      true,
		},
		{
			name:   "exact MyURL host allowed",
			myURL:  "https://myapp.example.com",
			rawURL: "https://myapp.example.com/protected",
		},
		{
			name:    "foreign host rejected when MyURL set",
			myURL:   "https://myapp.example.com",
			rawURL:  "https://evil.com/protected",
			wantErr: true,
		},
		{
			name:    "request host allowed when MyURL and CookieDomain empty",
			reqHost: "localhost:8080",
			rawURL:  "http://localhost:8080/protected",
		},
		{
			name:    "javascript scheme rejected",
			myURL:   "https://myapp.example.com",
			rawURL:  "javascript:alert(1)",
			wantErr: true,
		},
		{
			name:    "userinfo in URL rejected",
			myURL:   "https://myapp.example.com",
			rawURL:  "https://myapp.example.com@evil.com/path",
			wantErr: true,
		},
		{
			name:    "protocol-relative URL rejected",
			myURL:   "https://myapp.example.com",
			rawURL:  "//evil.com/path",
			wantErr: true,
		},
		{
			name:    "empty host rejected",
			myURL:   "https://myapp.example.com",
			rawURL:  "https:///path",
			wantErr: true,
		},
		{
			name:    "malformed URL rejected",
			myURL:   "https://myapp.example.com",
			rawURL:  "http://[::1",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig("http://gitea:8080")
			cfg.CookieDomain = tt.cookieDomain
			cfg.MyURL = tt.myURL
			srv := New(cfg)

			req := newSilentRequest(http.MethodGet, "/login")
			req.Host = tt.reqHost

			got, err := srv.validateRedirectURL(tt.rawURL, req)
			if tt.wantErr {
				if !errors.Is(err, ErrInvalidRedirect) {
					t.Fatalf("expected ErrInvalidRedirect, got %v (url=%q)", err, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.rawURL {
				t.Fatalf("expected %q, got %q", tt.rawURL, got)
			}
		})
	}
}

func TestFullOAuth2Flow(t *testing.T) {
	ts := newMockAuthServer(t, mockAuthServerOpts{
		expectedToken: testAccessToken,
		username:      "bob",
		orgs:          []string{testTeam},
	})
	cfg := testConfig(ts.URL)
	cfg.MyURL = "https://app.example.com"
	cfg.Do401 = true
	srv := New(cfg)

	mux := http.NewServeMux()
	srv.SetupRoutes(mux, "/")
	mux.HandleFunc("/private/page", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Got-User", r.Header.Get("X-Username"))
		w.WriteHeader(http.StatusOK)
	})
	handler := srv.ProtectMiddleware(mux, regexp.MustCompile(`^/private/`))

	// Step 1: Unauthenticated request to protected page triggers redirect to auth server.
	req1 := newSilentRequest(http.MethodGet, "/private/page")
	req1.Host = "app.example.com"
	req1.TLS = &tls.ConnectionState{}
	w1 := httptest.NewRecorder()
	handler.ServeHTTP(w1, req1)

	if w1.Code != http.StatusFound {
		t.Fatalf("step 1: expected 302, got %d", w1.Code)
	}
	authLoc, err := url.Parse(w1.Header().Get("Location"))
	if err != nil {
		t.Fatalf("step 1: invalid Location: %v", err)
	}
	state := authLoc.Query().Get("state")

	// Step 2: Callback from auth server exchanges code, sets cookie, redirects to original page.
	req2 := newSilentRequest(http.MethodGet, "/login?code=ok-code&state="+state)
	req2.Host = "app.example.com"
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, req2)

	if w2.Code != http.StatusFound {
		t.Fatalf("step 2: expected 302, got %d, body=%q", w2.Code, w2.Body.String())
	}
	if got := w2.Header().Get("Location"); got != "https://app.example.com/private/page" {
		t.Fatalf("step 2: unexpected redirect Location: %q", got)
	}
	res2 := w2.Result()
	t.Cleanup(func() { _ = res2.Body.Close() })
	cookies := res2.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("step 2: expected 1 cookie, got %d", len(cookies))
	}

	// Step 3: Repeat request with auth cookie succeeds and passes X-Username.
	req3 := newSilentRequest(http.MethodGet, "/private/page")
	req3.Host = "app.example.com"
	req3.AddCookie(cookies[0])
	w3 := httptest.NewRecorder()
	handler.ServeHTTP(w3, req3)

	if w3.Code != http.StatusOK {
		t.Fatalf("step 3: expected 200, got %d", w3.Code)
	}
	if got := w3.Header().Get("X-Got-User"); got != "bob" {
		t.Fatalf("step 3: expected X-Got-User 'bob', got %q", got)
	}
}

func TestLogoutHandler(t *testing.T) {
	t.Run("clears cookie and redirects to root", func(t *testing.T) {
		srv := New(testConfig("http://gitea:8080"))

		req := newSilentRequest(http.MethodGet, "/logout")
		w := httptest.NewRecorder()

		srv.LogoutHandler().ServeHTTP(w, req)

		if w.Code != http.StatusFound {
			t.Fatalf("expected status %d, got %d", http.StatusFound, w.Code)
		}
		if loc := w.Header().Get("Location"); loc != "/" {
			t.Fatalf("expected Location '/', got %q", loc)
		}

		res := w.Result()
		t.Cleanup(func() { _ = res.Body.Close() })
		cookies := res.Cookies()
		if len(cookies) != 1 {
			t.Fatalf("expected 1 cookie, got %d", len(cookies))
		}
		c := cookies[0]
		if c.Name != "narra_token" || c.Value != "" || c.Path != "/" {
			t.Fatalf("unexpected cleared cookie: %+v", c)
		}
		if !c.Expires.Equal(time.Unix(0, 0).UTC()) {
			t.Fatalf("expected Unix epoch Expires, got %v", c.Expires)
		}
		if c.Domain != "" {
			t.Fatalf("expected empty Domain, got %q", c.Domain)
		}
		if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
			t.Fatalf("expected HttpOnly=true, Secure=true, SameSite=Lax; got HttpOnly=%v, Secure=%v, SameSite=%v", c.HttpOnly, c.Secure, c.SameSite)
		}
	})

	t.Run("sets Domain when CookieDomain is configured", func(t *testing.T) {
		cfg := testConfig("http://gitea:8080")
		cfg.CookieDomain = ".example.com"
		srv := New(cfg)

		req := newSilentRequest(http.MethodGet, "/logout")
		w := httptest.NewRecorder()

		srv.LogoutHandler().ServeHTTP(w, req)

		res := w.Result()
		t.Cleanup(func() { _ = res.Body.Close() })
		cookies := res.Cookies()
		if len(cookies) != 1 {
			t.Fatalf("expected 1 cookie, got %d", len(cookies))
		}
		if cookies[0].Domain != "example.com" {
			t.Fatalf("expected domain 'example.com', got %q", cookies[0].Domain)
		}
	})
}

func TestSetupRoutes(t *testing.T) {
	t.Run("Do401=false registers /auth, callback, logout, and /401/", func(t *testing.T) {
		cfg := testConfig("http://gitea:8080")
		cfg.Do401 = false
		srv := New(cfg)

		mux := http.NewServeMux()
		srv.SetupRoutes(mux, "/priv/")

		// /auth without credentials returns 401
		req := newSilentRequest(http.MethodGet, "/auth")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("/auth: expected %d, got %d", http.StatusUnauthorized, w.Code)
		}

		// /login (CallBackURL) without params returns 503 from Stage2Handler
		reqCB := newSilentRequest(http.MethodGet, "/login")
		wCB := httptest.NewRecorder()
		mux.ServeHTTP(wCB, reqCB)
		if wCB.Code != http.StatusServiceUnavailable {
			t.Fatalf("/login: expected %d, got %d", http.StatusServiceUnavailable, wCB.Code)
		}

		// /priv/logout redirects to /
		reqLogout := newSilentRequest(http.MethodGet, "/priv/logout")
		wLogout := httptest.NewRecorder()
		mux.ServeHTTP(wLogout, reqLogout)
		if wLogout.Code != http.StatusFound {
			t.Fatalf("/priv/logout: expected %d, got %d", http.StatusFound, wLogout.Code)
		}

		// /401/ redirects to auth server via Stage1Handler
		req401 := newSilentRequest(http.MethodGet, "/401/something")
		req401.Header.Set("X-Forwarded-Proto", "http")
		req401.Header.Set("X-Forwarded-Host", "example.com")
		req401.Header.Set("X-Forwarded-Uri", "/something")
		w401 := httptest.NewRecorder()
		mux.ServeHTTP(w401, req401)
		if w401.Code != http.StatusFound {
			t.Fatalf("/401/: expected %d, got %d", http.StatusFound, w401.Code)
		}
	})

	t.Run("Do401=true does not register /401/", func(t *testing.T) {
		cfg := testConfig("http://gitea:8080")
		cfg.Do401 = true
		srv := New(cfg)

		mux := http.NewServeMux()
		srv.SetupRoutes(mux, "/priv/")

		req := newSilentRequest(http.MethodGet, "/401/something")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("expected %d, got %d", http.StatusNotFound, w.Code)
		}
	})
}

func TestProtectMiddleware(t *testing.T) {
	ts := newMockAuthServer(t, mockAuthServerOpts{
		expectedToken: testAccessToken,
		username:      "testuser",
		orgs:          []string{testTeam},
	})
	srv := New(testConfig(ts.URL))

	nextCalled := false
	mux := http.NewServeMux()
	mux.HandleFunc("/protected/", func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/public/", func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	})

	protectedMux := srv.ProtectMiddleware(mux, regexp.MustCompile(`^/protected/`))

	t.Run("protected URL with valid auth passes and clears Last-Modified", func(t *testing.T) {
		nextCalled = false
		req := newSilentRequest(http.MethodGet, "/protected/page")
		req.SetBasicAuth("token", testAccessToken)
		w := httptest.NewRecorder()

		protectedMux.ServeHTTP(w, req)

		if !nextCalled {
			t.Fatal("expected next handler to be called")
		}
		if w.Code != http.StatusOK {
			t.Fatalf("expected status %d, got %d", http.StatusOK, w.Code)
		}
		if got := req.Header.Get("X-Username"); got != "testuser" {
			t.Fatalf("expected X-Username 'testuser', got %q", got)
		}
		if _, hasHeader := w.Header()["Last-Modified"]; !hasHeader {
			t.Fatal("expected Last-Modified header key to be set")
		}
		if got := w.Header().Get("Last-Modified"); got != "" {
			t.Fatalf("expected empty Last-Modified value, got %q", got)
		}
	})

	t.Run("protected URL without auth blocks next handler", func(t *testing.T) {
		nextCalled = false
		req := newSilentRequest(http.MethodGet, "/protected/page")
		w := httptest.NewRecorder()

		protectedMux.ServeHTTP(w, req)

		if nextCalled {
			t.Fatal("expected next handler NOT to be called")
		}
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, w.Code)
		}
	})

	var gotUser, gotHeaderUser string
	var userOK bool

	authMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, userOK = UserFromContext(r.Context())
		gotHeaderUser = r.Header.Get("X-Username")
		w.WriteHeader(http.StatusOK)
	})

	t.Run("verified user is available in context", func(t *testing.T) {
		req := newSilentRequest(http.MethodGet, "/protected/page")
		req.Header.Set("X-Username", "attacker")
		req.SetBasicAuth("token", testAccessToken)
		w := httptest.NewRecorder()

		srv.ProtectMiddleware(authMux, regexp.MustCompile(`^/protected/`)).ServeHTTP(w, req)

		if !userOK || gotUser != "testuser" {
			t.Fatalf("expected context user 'testuser', got %q (%v)", gotUser, userOK)
		}
		if gotHeaderUser != "testuser" {
			t.Fatalf("expected header user 'testuser', got %q", gotHeaderUser)
		}
	})

	t.Run("unprotected URL has no user in context", func(t *testing.T) {
		req := newSilentRequest(http.MethodGet, "/public/page")
		req.Header.Set("X-Username", "attacker")
		w := httptest.NewRecorder()

		srv.ProtectMiddleware(authMux, regexp.MustCompile(`^/protected/`)).ServeHTTP(w, req)

		if userOK {
			t.Fatalf("expected no user in context, got %q", gotUser)
		}
	})

	t.Run("unprotected URL bypasses auth", func(t *testing.T) {
		nextCalled = false
		req := newSilentRequest(http.MethodGet, "/public/page")
		w := httptest.NewRecorder()

		protectedMux.ServeHTTP(w, req)

		if !nextCalled {
			t.Fatal("expected next handler to be called")
		}
		if w.Code != http.StatusOK {
			t.Fatalf("expected status %d, got %d", http.StatusOK, w.Code)
		}
	})
}

func TestAuthHandler(t *testing.T) {
	ts := newMockAuthServer(t, mockAuthServerOpts{
		expectedToken: testAccessToken,
		username:      "testuser",
		orgs:          []string{testTeam},
	})
	srv := New(testConfig(ts.URL))
	handler := srv.AuthHandler()

	t.Run("returns 200 on valid auth", func(t *testing.T) {
		req := newSilentRequest(http.MethodGet, "/auth")
		req.SetBasicAuth("token", testAccessToken)
		w := httptest.NewRecorder()

		handler.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected status %d, got %d", http.StatusOK, w.Code)
		}
	})

	t.Run("returns 401 when unauthenticated", func(t *testing.T) {
		req := newSilentRequest(http.MethodGet, "/auth")
		w := httptest.NewRecorder()

		handler.ServeHTTP(w, req)

		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, w.Code)
		}
	})
}

func TestGetMetaAndRequest(t *testing.T) {
	silentCtx := func() context.Context {
		return slogger.NewContext(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	}

	t.Run("mattermost-style Teams endpoint with %s user ID", func(t *testing.T) {
		ts := newMockAuthServer(t, mockAuthServerOpts{
			username:  "mmuser",
			userID:    "u42",
			orgs:      []string{"team-a", testTeam},
			orgsPath:  "/api/v4/users/u42/teams",
			teamField: "name",
		})
		cfg := testConfig(ts.URL)
		cfg.Endpoint.Teams = "/api/v4/users/%s/teams"
		cfg.Endpoint.TeamName = "name"
		srv := New(cfg)

		ids, err := srv.getMeta(silentCtx(), ts.Client())
		if err != nil {
			t.Fatalf("getMeta failed: %v", err)
		}
		want := []string{"mmuser", "team-a", testTeam}
		if !slices.Equal(*ids, want) {
			t.Fatalf("expected %v, got %v", want, *ids)
		}
	})

	t.Run("non-string team name is skipped with warning", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/api/v1/user", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, map[string]any{"username": "alice", "id": "1"})
		})
		mux.HandleFunc("/api/v1/user/orgs", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, []map[string]any{
				{"username": 12345},
				{"username": testTeam},
			})
		})
		ts := httptest.NewServer(mux)
		t.Cleanup(ts.Close)

		srv := New(testConfig(ts.URL))
		ids, err := srv.getMeta(silentCtx(), ts.Client())
		if err != nil {
			t.Fatalf("getMeta failed: %v", err)
		}
		want := []string{"alice", testTeam}
		if !slices.Equal(*ids, want) {
			t.Fatalf("expected %v, got %v", want, *ids)
		}
	})

	t.Run("non-string username returns error", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/api/v1/user", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, map[string]any{"username": 42})
		})
		ts := httptest.NewServer(mux)
		t.Cleanup(ts.Close)

		srv := New(testConfig(ts.URL))
		if _, err := srv.getMeta(silentCtx(), ts.Client()); err == nil {
			t.Fatal("expected error for non-string username")
		}
	})

	t.Run("orgs endpoint error returns error", func(t *testing.T) {
		ts := newMockAuthServer(t, mockAuthServerOpts{
			username:   "alice",
			orgsStatus: http.StatusInternalServerError,
		})
		srv := New(testConfig(ts.URL))

		if _, err := srv.getMeta(silentCtx(), ts.Client()); err == nil {
			t.Fatal("expected error when orgs endpoint fails")
		}
	})

	t.Run("invalid JSON response returns parse error", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/api/v1/user", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{invalid json"))
		})
		ts := httptest.NewServer(mux)
		t.Cleanup(ts.Close)

		srv := New(testConfig(ts.URL))
		_, err := srv.getMeta(silentCtx(), ts.Client())
		if err == nil || !strings.Contains(err.Error(), "parse response error") {
			t.Fatalf("expected parse response error, got %v", err)
		}
	})

	t.Run("invalid host URL returns request create error", func(t *testing.T) {
		srv := New(testConfig("://bad-url"))
		var out map[string]any
		err := srv.request(silentCtx(), http.DefaultClient, "/api/v1/user", &out)
		if err == nil || !strings.Contains(err.Error(), "request create error") {
			t.Fatalf("expected request create error, got %v", err)
		}
	})

	t.Run("transport error returns request error", func(t *testing.T) {
		ctx, cancel := context.WithCancel(silentCtx())
		cancel()

		srv := New(testConfig("http://127.0.0.1:1"))
		var out map[string]any
		err := srv.request(ctx, http.DefaultClient, "/api/v1/user", &out)
		if err == nil || !strings.Contains(err.Error(), "request error") {
			t.Fatalf("expected request error, got %v", err)
		}
	})
}

func TestProcessMeta(t *testing.T) {
	t.Run("no code returns ErrAuthNotGranted", func(t *testing.T) {
		srv := New(testConfig("http://gitea:8080"))
		req := newSilentRequest(http.MethodGet, "/login")

		_, _, err := srv.processMeta(req)
		if !errors.Is(err, ErrAuthNotGranted) {
			t.Fatalf("expected ErrAuthNotGranted, got %v", err)
		}
	})

	t.Run("unknown state returns ErrStateUnknown", func(t *testing.T) {
		srv := New(testConfig("http://gitea:8080"))
		req := newSilentRequest(http.MethodGet, "/login?code=test-code&state=unknown")

		_, _, err := srv.processMeta(req)
		if !errors.Is(err, ErrStateUnknown) {
			t.Fatalf("expected ErrStateUnknown, got %v", err)
		}
	})
}
