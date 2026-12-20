package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
)

func TestSessionCookieDefaultsToSecureBrowserAttributes(t *testing.T) {
	t.Setenv("SECURE_COOKIES", "")
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/product/OLJCESPC7Z", nil)
	ensureSessionID(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(recorder, request)

	var session *http.Cookie
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == cookieSessionID {
			session = cookie
			break
		}
	}
	if session == nil {
		t.Fatal("expected a session cookie")
	}
	if session.Path != "/" || !session.HttpOnly || !session.Secure || session.SameSite != http.SameSiteLaxMode {
		t.Fatalf("session cookie has unsafe or inconsistent attributes: %#v", session)
	}
}

func TestSessionCookieAllowsExplicitLocalHttpMode(t *testing.T) {
	t.Setenv("SECURE_COOKIES", "false")
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/product/OLJCESPC7Z", nil)
	ensureSessionID(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(recorder, request)

	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == cookieSessionID {
			if cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode {
				t.Fatalf("local HTTP mode must retain cookie protections except Secure: %#v", cookie)
			}
			return
		}
	}
	t.Fatal("expected a session cookie")
}

func TestLogoutExpiresApplicationCookiesWithMatchingScope(t *testing.T) {
	t.Setenv("SECURE_COOKIES", "")
	request := httptest.NewRequest(http.MethodGet, "/logout", nil)
	request.AddCookie(&http.Cookie{Name: cookieSessionID, Value: "session"})
	request.AddCookie(&http.Cookie{Name: cookieCurrency, Value: "USD"})
	request.AddCookie(&http.Cookie{Name: "unrelated", Value: "leave-alone"})
	request = request.WithContext(context.WithValue(request.Context(), ctxKeyLog{}, logrus.New()))
	recorder := httptest.NewRecorder()
	(&frontendServer{}).logoutHandler(recorder, request)

	cookies := recorder.Result().Cookies()
	if len(cookies) != 2 {
		t.Fatalf("expected only application cookies to be expired, got %#v", cookies)
	}
	for _, cookie := range cookies {
		if cookie.Name != cookieSessionID && cookie.Name != cookieCurrency {
			t.Fatalf("logout expired an unrelated cookie: %#v", cookie)
		}
		if cookie.Path != "/" || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.MaxAge >= 0 {
			t.Fatalf("logout cookie does not match secure application-cookie scope: %#v", cookie)
		}
	}
}

func TestSafeRefererPathNeverRedirectsToAnotherAuthority(t *testing.T) {
	fallback := "/"
	tests := []struct {
		name             string
		referer          string
		allowedAuthority string
		want             string
	}{
		{name: "same site absolute URL", referer: "https://SHOP.example/product/item?from=currency", allowedAuthority: "shop.example", want: "/product/item?from=currency"},
		{name: "local path", referer: "/cart?view=full", allowedAuthority: "shop.example", want: "/cart?view=full"},
		{name: "external authority", referer: "https://attacker.example/login", allowedAuthority: "shop.example", want: fallback},
		{name: "protocol relative authority", referer: "//attacker.example/login", allowedAuthority: "shop.example", want: fallback},
		{name: "same hostname with a different port", referer: "https://shop.example:8443/login", allowedAuthority: "shop.example:443", want: fallback},
		{name: "encoded protocol relative path", referer: "/%2f%2fattacker.example/login", allowedAuthority: "shop.example", want: fallback},
		{name: "encoded backslash path", referer: "/%5c%5cattacker.example/login", allowedAuthority: "shop.example", want: fallback},
		{name: "backslash path", referer: `\\attacker.example\login`, allowedAuthority: "shop.example", want: fallback},
		{name: "unsupported scheme", referer: "javascript:alert(1)", allowedAuthority: "shop.example", want: fallback},
		{name: "missing referer", referer: "", allowedAuthority: "shop.example", want: fallback},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := safeRefererPath(test.referer, fallback, test.allowedAuthority); got != test.want {
				t.Fatalf("safeRefererPath(%q) = %q, want %q", test.referer, got, test.want)
			}
		})
	}
}

func TestShoppingAssistantRejectsOversizedRequestBeforeForwarding(t *testing.T) {
	called := make(chan struct{}, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	frontend := &frontendServer{shoppingAssistantSvcAddr: strings.TrimPrefix(upstream.URL, "http://")}
	request := httptest.NewRequest(
		http.MethodPost,
		"/bot",
		strings.NewReader(strings.Repeat("x", int(shoppingAssistantMaxRequestBytes+1))),
	)
	request = request.WithContext(context.WithValue(request.Context(), ctxKeyLog{}, logrus.New()))
	recorder := httptest.NewRecorder()

	frontend.chatBotHandler(recorder, request)

	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized assistant request status = %d, want %d", recorder.Code, http.StatusRequestEntityTooLarge)
	}
	select {
	case <-called:
		t.Fatal("oversized request was forwarded to the assistant service")
	default:
	}
}

func TestShoppingAssistantBoundsUpstreamResponse(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", int(shoppingAssistantMaxResponseBytes+1))))
	}))
	defer upstream.Close()
	frontend := &frontendServer{shoppingAssistantSvcAddr: strings.TrimPrefix(upstream.URL, "http://")}
	request := httptest.NewRequest(http.MethodPost, "/bot", strings.NewReader(`{"message":"hello"}`))
	request = request.WithContext(context.WithValue(request.Context(), ctxKeyLog{}, logrus.New()))
	recorder := httptest.NewRecorder()

	frontend.chatBotHandler(recorder, request)

	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("oversized assistant response status = %d, want %d", recorder.Code, http.StatusBadGateway)
	}
}

func TestShoppingAssistantDoesNotFollowRedirects(t *testing.T) {
	followed := make(chan struct{}, 1)
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		followed <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer destination.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusTemporaryRedirect)
	}))
	defer upstream.Close()
	frontend := &frontendServer{shoppingAssistantSvcAddr: strings.TrimPrefix(upstream.URL, "http://")}
	request := httptest.NewRequest(http.MethodPost, "/bot", strings.NewReader(`{"message":"hello"}`))
	request = request.WithContext(context.WithValue(request.Context(), ctxKeyLog{}, logrus.New()))
	recorder := httptest.NewRecorder()

	frontend.chatBotHandler(recorder, request)

	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("assistant redirect status = %d, want %d", recorder.Code, http.StatusBadGateway)
	}
	select {
	case <-followed:
		t.Fatal("assistant request body was forwarded after a redirect")
	default:
	}
}

func TestAdServiceEnabledByDefault(t *testing.T) {
	t.Setenv("ENABLE_ADSERVICE", "")
	if err := os.Unsetenv("ENABLE_ADSERVICE"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AD_SERVICE_ADDR", "localhost:9555")
	svc := new(frontendServer)
	svc.mustInitAdService(context.Background())
	if svc.adSvcConn == nil {
		t.Fatal("expected an ad service client when the flag is unset")
	}
	t.Cleanup(func() { svc.adSvcConn.Close() })
}

func TestAdServiceDisabled(t *testing.T) {
	t.Setenv("ENABLE_ADSERVICE", "false")
	t.Setenv("AD_SERVICE_ADDR", "")
	svc := new(frontendServer)
	svc.mustInitAdService(context.Background())
	if svc.adSvcConn != nil || svc.chooseAd(context.Background(), nil, nil) != nil {
		t.Fatal("disabled ads should create no client and render no advertisement")
	}
}

func TestAdServiceInvalidFlag(t *testing.T) {
	t.Setenv("ENABLE_ADSERVICE", "sometimes")
	t.Setenv("AD_SERVICE_ADDR", "localhost:9555")
	defer func() {
		if recover() == nil {
			t.Fatal("invalid ad service flag accepted")
		}
	}()
	new(frontendServer).mustInitAdService(context.Background())
}
