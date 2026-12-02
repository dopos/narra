package main

import (
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/LeKovr/go-kit/config"
)

var appEnvVars = []string{
	"CONFIG_GEN",
	"CONFIG_DUMP",
	"LOG_DEBUG",
	"LOG_FORMAT",
	"LOG_TIME_FORMAT",
	"LOG_DEST",
	"AS_DO401",
	"AS_HOST",
	"AS_TEAM",
	"AS_CLIENT_ID",
	"AS_CLIENT_KEY",
	"AS_COOKIE_SIGN_KEY",
	"AS_COOKIE_CRYPT_KEY",
	"AS_USER_HEADER",
}

func getFreeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatalf("close temp listener: %v", err)
	}
	return addr
}

func waitTCPReady(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("server at %s did not start listening in time", addr)
}

func noRedirectClient() *http.Client {
	return &http.Client{
		Timeout: time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func setupRunEnv(t *testing.T, args []string) {
	t.Helper()
	origArgs := os.Args
	origLogger := slog.Default()
	savedEnv := make(map[string]*string, len(appEnvVars))
	for _, k := range appEnvVars {
		if v, ok := os.LookupEnv(k); ok {
			val := v
			savedEnv[k] = &val
		} else {
			savedEnv[k] = nil
		}
		_ = os.Unsetenv(k)
	}

	t.Cleanup(func() {
		os.Args = origArgs
		slog.SetDefault(origLogger)
		for k, v := range savedEnv {
			if v == nil {
				_ = os.Unsetenv(k)
			} else {
				_ = os.Setenv(k, *v)
			}
		}
	})

	os.Args = append([]string{origArgs[0]}, args...)
}

func TestRunErrors(t *testing.T) {
	tests := []struct {
		name string
		code int
		args []string
	}{
		{
			name: "ConfigOpenError",
			code: config.ExitBadArgs,
			args: []string{"--unknown-flag"},
		},
		{
			name: "LoggerSetupError",
			code: config.ExitError,
			args: []string{"--log.dest", filepath.Join(t.TempDir(), "nonexistent", "app.log")},
		},
		{
			name: "ListenError",
			code: config.ExitError,
			args: []string{"--listen", "invalid:port:addr", "--log.dest", os.DevNull},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupRunEnv(t, tt.args)
			var gotCode int
			Run("1.0-test", func(code int) { gotCode = code })
			if gotCode != tt.code {
				t.Fatalf("expected exit code %d, got %d", tt.code, gotCode)
			}
		})
	}
}

func TestRunServerWithoutStatic(t *testing.T) {
	addr := getFreeAddr(t)
	setupRunEnv(t, []string{
		"--listen", addr,
		"--grace", "1s",
		"--log.dest", os.DevNull,
	})

	done := make(chan int, 1)
	go func() {
		var exitCode int
		Run("1.0-test", func(code int) { exitCode = code })
		done <- exitCode
	}()

	waitTCPReady(t, addr)

	resp, err := noRedirectClient().Get("http://" + addr + "/auth")
	if err != nil {
		t.Fatalf("GET /auth: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /auth: expected 401, got %d", resp.StatusCode)
	}

	if err := syscall.Kill(syscall.Getpid(), syscall.SIGINT); err != nil {
		t.Fatalf("send SIGINT: %v", err)
	}

	select {
	case code := <-done:
		if code != config.ExitNormal {
			t.Fatalf("expected exit code %d, got %d", config.ExitNormal, code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit after SIGINT")
	}
}

func TestRunServerWithStaticAndProtect(t *testing.T) {
	staticDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("public ok"), 0o600); err != nil {
		t.Fatalf("write index.html: %v", err)
	}
	privDir := filepath.Join(staticDir, "private")
	if err := os.Mkdir(privDir, 0o700); err != nil {
		t.Fatalf("mkdir private: %v", err)
	}
	if err := os.WriteFile(filepath.Join(privDir, "secret.html"), []byte("secret"), 0o600); err != nil {
		t.Fatalf("write secret.html: %v", err)
	}

	addr := getFreeAddr(t)
	setupRunEnv(t, []string{
		"--listen", addr,
		"--grace", "1s",
		"--fs.path", staticDir,
		"--fs.protect", "^/private/",
		"--log.dest", os.DevNull,
	})

	done := make(chan int, 1)
	go func() {
		var exitCode int
		Run("1.0-test", func(code int) { exitCode = code })
		done <- exitCode
	}()

	waitTCPReady(t, addr)
	client := noRedirectClient()

	respPub, err := client.Get("http://" + addr + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	_ = respPub.Body.Close()
	if respPub.StatusCode != http.StatusOK {
		t.Fatalf("GET /: expected 200, got %d", respPub.StatusCode)
	}

	respPriv, err := client.Get("http://" + addr + "/private/secret.html")
	if err != nil {
		t.Fatalf("GET /private/secret.html: %v", err)
	}
	_ = respPriv.Body.Close()
	if respPriv.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /private/secret.html: expected 401, got %d", respPriv.StatusCode)
	}

	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}

	select {
	case code := <-done:
		if code != config.ExitNormal {
			t.Fatalf("expected exit code %d, got %d", config.ExitNormal, code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit after SIGTERM")
	}
}
