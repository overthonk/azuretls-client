package azuretls_test

import (
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Noooste/azuretls-client"
	tls "github.com/Noooste/utls"
)

func TestSessionPinsThroughProxy(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()

	const host = "127.0.0.1:0"
	var tunnels atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != host {
			http.Error(w, "unexpected proxy request", http.StatusBadRequest)
			return
		}

		upstream, err := net.DialTimeout("tcp", origin.Listener.Addr().String(), 2*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer upstream.Close()

		conn, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		tunnels.Add(1)
		_, _ = buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		if err := buffered.Flush(); err != nil {
			return
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = io.Copy(upstream, buffered)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(conn, upstream)
		_ = conn.Close()
		<-done
	}))
	defer proxy.Close()

	for _, tc := range []struct {
		name      string
		trusted   bool
		wrongPin  bool
		wantError string
		tunnels   int32
	}{
		{name: "bootstrap", trusted: true, tunnels: 2},
		{name: "wrong pin", trusted: true, wrongPin: true, wantError: "pin verification failed", tunnels: 1},
		{name: "untrusted certificate", wantError: "certificate signed by unknown authority", tunnels: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := tunnels.Load()
			session := azuretls.NewSession()
			defer session.Close()
			session.SetTimeout(5 * time.Second)
			session.PinManager = azuretls.NewPinManager()
			if err := session.SetProxy(proxy.URL); err != nil {
				t.Fatal(err)
			}
			if tc.trusted {
				roots := x509.NewCertPool()
				roots.AddCert(origin.Certificate())
				session.ModifyConfig = func(config *tls.Config) error {
					config.RootCAs = roots
					return nil
				}
			}
			if tc.wrongPin {
				session.PinManager.AddPins(host, []string{"wrong pin"})
			}

			response, err := session.Get("https://" + host + "/")
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("expected %q, got %v", tc.wantError, err)
				}
			} else if err != nil {
				t.Fatal(err)
			} else if response.StatusCode != http.StatusOK || string(response.Body) != "ok" {
				t.Fatalf("unexpected response: %d %q", response.StatusCode, response.Body)
			}
			if got := tunnels.Load() - before; got != tc.tunnels {
				t.Fatalf("opened %d proxy tunnels, want %d", got, tc.tunnels)
			}
		})
	}
}
