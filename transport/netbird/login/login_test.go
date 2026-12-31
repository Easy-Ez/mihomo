package login

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	testUser     = "user@example.com"
	testPassword = "pa&ss <word>"
	testSecret   = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // the RFC 6238 test key "12345678901234567890"
	testCode     = "one-time-authorization-code"
)

func TestTOTPVectors(t *testing.T) {
	key, err := decodeTOTPSecret(testSecret)
	if err != nil {
		t.Fatal(err)
	}
	// RFC 6238 appendix B, SHA-1, truncated to 6 digits.
	for seconds, want := range map[int64]string{
		59:          "287082",
		1111111109:  "081804",
		1111111111:  "050471",
		1234567890:  "005924",
		2000000000:  "279037",
		20000000000: "353130",
	} {
		if got := totpCode(key, totpStep(time.Unix(seconds, 0))); got != want {
			t.Errorf("code at %d = %s, want %s", seconds, got, want)
		}
	}
}

func TestTOTPSecretFormats(t *testing.T) {
	for _, secret := range []string{"gezd gnbv gy3t qojq", "GEZD-GNBV-GY3T-QOJQ", " GEZDGNBVGY3TQOJQ==== "} {
		if key, err := decodeTOTPSecret(secret); err != nil || string(key) != "1234567890" {
			t.Errorf("decode %q = %q, %v", secret, key, err)
		}
	}
	for _, secret := range []string{"", "  ", "not base32!", "11111111"} {
		_, err := decodeTOTPSecret(secret)
		if err == nil {
			t.Errorf("decode %q: expected an error", secret)
		} else if strings.TrimSpace(secret) != "" && strings.Contains(err.Error(), secret) {
			t.Errorf("error leaks the secret: %v", err)
		}
	}
}

func TestParseLoginPage(t *testing.T) {
	content, err := parsePage(strings.NewReader(loginPage("/auth?session_code=a&amp;execution=b", "")))
	if err != nil {
		t.Fatal(err)
	}
	form := content.formWith("password")
	if form == nil {
		t.Fatal("password form not found")
	}
	if form.action != "/auth?session_code=a&execution=b" || form.method != http.MethodPost || !form.fields["username"] {
		t.Fatalf("unexpected form: %+v", form)
	}
	if _, found := form.values["credentialId"]; !found {
		t.Fatal("hidden field missing")
	}
	if _, found := form.values["rememberMe"]; found {
		t.Fatal("unchecked box must not be submitted")
	}
	if content.formWith("otp") != nil || content.feedback != "" {
		t.Fatal("unexpected OTP form or feedback")
	}
}

func TestParseOTPPageKeepsSelectedCredential(t *testing.T) {
	content, err := parsePage(strings.NewReader(otpPage("/otp", "Invalid authenticator code.")))
	if err != nil {
		t.Fatal(err)
	}
	form := content.formWith("otp")
	if form == nil || form.values.Get("selectedCredentialId") != "phone" {
		t.Fatalf("unexpected form: %+v", form)
	}
	if content.feedback != "Invalid authenticator code." {
		t.Fatalf("feedback = %q", content.feedback)
	}
}

func loginPage(action, feedback string) string {
	return `<html><head><title>Sign in to netbird</title></head><body>
<form id="kc-search" action="/search"><input name="q" type="text"></form>
<form id="kc-form-login" action="` + action + `" method="post">
<input name="username" type="text" autofocus><input name="password" type="password">
<span id="input-error"> ` + feedback + ` </span>
<input type="checkbox" name="rememberMe"><input type="hidden" name="credentialId">
<input type="submit" name="login" value="Sign In"></form><a href="/google">Google</a></body></html>`
}

func otpPage(action, feedback string) string {
	return `<html><head><title>Sign in to netbird</title></head><body>
<form action="` + action + `" method="post">
<input type="radio" name="selectedCredentialId" value="phone" checked><input type="radio" name="selectedCredentialId" value="tablet">
<input name="otp" type="text"><span id="input-error-otp-code">` + feedback + `</span></form></body></html>`
}

type testServer struct {
	*httptest.Server
	t            *testing.T
	callback     *httptest.Server
	callbackCode string
	callbackFail bool

	password     string
	acceptCode   func(code string) bool
	landing      string // replaces the login page
	formAction   string // replaces the form action
	passwordPost int
	codes        []string
}

func newTestServer(t *testing.T) *testServer {
	s := &testServer{t: t, password: testPassword, acceptCode: func(string) bool { return true }}
	s.callback = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.callbackCode = r.URL.Query().Get("code")
		if s.callbackFail {
			http.Error(w, "Authorization failed", http.StatusBadRequest)
		}
	}))
	t.Cleanup(s.callback.Close)
	mux := http.NewServeMux()
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login?client_id="+r.URL.Query().Get("client_id"), http.StatusFound)
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "AUTH_SESSION_ID", Value: "s1", Path: "/", Secure: true, HttpOnly: true})
		if s.landing != "" {
			fmt.Fprint(w, s.landing)
			return
		}
		action := s.formAction
		if action == "" {
			action = "/password?execution=1&amp;tab_id=2"
		}
		fmt.Fprint(w, loginPage(action, ""))
	})
	mux.HandleFunc("/password", func(w http.ResponseWriter, r *http.Request) {
		s.passwordPost++
		s.checkSession(r)
		if r.Method != http.MethodPost || r.URL.Query().Get("tab_id") != "2" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		if r.PostFormValue("username") != testUser || r.PostFormValue("password") != s.password {
			fmt.Fprint(w, loginPage("/password?execution=1&amp;tab_id=2", "Invalid username or password."))
			return
		}
		fmt.Fprint(w, otpPage("/otp", ""))
	})
	mux.HandleFunc("/otp", func(w http.ResponseWriter, r *http.Request) {
		s.checkSession(r)
		code := r.PostFormValue("otp")
		s.codes = append(s.codes, code)
		if !s.acceptCode(code) {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, otpPage("/otp", "Invalid authenticator code."))
			return
		}
		http.Redirect(w, r, s.redirectURI()+"?code="+testCode+"&state=st", http.StatusFound)
	})
	s.Server = httptest.NewTLSServer(mux)
	t.Cleanup(s.Close)
	return s
}

func (s *testServer) checkSession(r *http.Request) {
	if cookie, err := r.Cookie("AUTH_SESSION_ID"); err != nil || cookie.Value != "s1" {
		s.t.Error("session cookie missing")
	}
}

func (s *testServer) redirectURI() string {
	return strings.Replace(s.callback.URL, "127.0.0.1", "localhost", 1) + "/"
}

func (s *testServer) authorizationURL() string {
	return s.URL + "/authorize?client_id=cli&redirect_uri=" + url.QueryEscape(s.redirectURI())
}

func (s *testServer) client(change func(*Options)) *Client {
	s.t.Helper()
	options := Options{
		Username:    testUser,
		Password:    testPassword,
		TOTPSecret:  testSecret,
		TrustedHost: "127.0.0.1",
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != s.Listener.Addr().String() {
				s.t.Errorf("unexpected connection to %s through the outbound dialer", address)
			}
			return new(net.Dialer).DialContext(ctx, network, address)
		},
		TLSConfig: func() *tls.Config { return s.Client().Transport.(*http.Transport).TLSClientConfig.Clone() },
	}
	if change != nil {
		change(&options)
	}
	client, err := NewClient(options)
	if err != nil {
		s.t.Fatal(err)
	}
	// A clock that only moves while the client waits.
	now := time.Unix(1111111111, 0)
	client.now = func() time.Time { return now }
	client.wait = func(_ context.Context, delay time.Duration) error {
		now = now.Add(delay)
		return nil
	}
	return client
}

func checkNoSecrets(t *testing.T, err error) {
	t.Helper()
	for _, secret := range []string{testPassword, url.QueryEscape(testPassword), testSecret, testCode, "050471"} {
		if err != nil && strings.Contains(err.Error(), secret) {
			t.Errorf("error leaks a secret: %v", err)
		}
	}
}

func TestLogin(t *testing.T) {
	server := newTestServer(t)
	client := server.client(nil)
	if err := client.Login(context.Background(), server.authorizationURL()); err != nil {
		t.Fatal(err)
	}
	if server.callbackCode != testCode || server.passwordPost != 1 {
		t.Fatalf("callback code %q, %d password submissions", server.callbackCode, server.passwordPost)
	}
	// A second login within the same period must not reuse the code.
	if err := client.Login(context.Background(), server.authorizationURL()); err != nil {
		t.Fatal(err)
	}
	if len(server.codes) != 2 || server.codes[0] != "050471" || server.codes[0] == server.codes[1] {
		t.Fatalf("submitted codes: %v", server.codes)
	}
}

func TestLoginWrongPasswordIsSubmittedOnce(t *testing.T) {
	server := newTestServer(t)
	server.password = "something else"
	err := server.client(nil).Login(context.Background(), server.authorizationURL())
	if !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "Invalid username or password.") {
		t.Fatal(err)
	}
	checkNoSecrets(t, err)
	if server.passwordPost != 1 {
		t.Fatalf("password submitted %d times", server.passwordPost)
	}
}

func TestLoginRetriesOTPOnceInNextPeriod(t *testing.T) {
	server := newTestServer(t)
	server.acceptCode = func(string) bool { return len(server.codes) == 2 }
	if err := server.client(nil).Login(context.Background(), server.authorizationURL()); err != nil {
		t.Fatal(err)
	}
	if server.codes[0] == server.codes[1] {
		t.Fatal("code reused")
	}

	server = newTestServer(t)
	server.acceptCode = func(string) bool { return false }
	err := server.client(nil).Login(context.Background(), server.authorizationURL())
	if !errors.Is(err, ErrRejected) || len(server.codes) != 2 {
		t.Fatalf("%v after %d codes", err, len(server.codes))
	}
	checkNoSecrets(t, err)
}

func TestLoginWithoutTOTPSecret(t *testing.T) {
	server := newTestServer(t)
	err := server.client(func(options *Options) { options.TOTPSecret = "" }).Login(context.Background(), server.authorizationURL())
	if !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "totp-secret") || len(server.codes) != 0 {
		t.Fatal(err)
	}
}

func TestLoginKeepsCredentialsFromOtherHosts(t *testing.T) {
	received := false
	foreign := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { received = true }))
	defer foreign.Close()
	for name, action := range map[string]string{
		"other host":  strings.Replace(foreign.URL, "127.0.0.1", "localhost", 1) + "/steal",
		"plain text":  "http://127.0.0.1/steal",
		"credentials": "https://127.0.0.1@localhost/steal",
	} {
		server := newTestServer(t)
		server.formAction = action
		err := server.client(nil).Login(context.Background(), server.authorizationURL())
		if !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "untrusted") {
			t.Errorf("%s: %v", name, err)
		}
		checkNoSecrets(t, err)
	}
	if received {
		t.Fatal("credentials left the trusted host")
	}
}

func TestLoginUnexpectedPageIsRetryable(t *testing.T) {
	server := newTestServer(t)
	server.landing = "<title>Maintenance</title>"
	err := server.client(nil).Login(context.Background(), server.authorizationURL())
	if err == nil || errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "Maintenance") {
		t.Fatal(err)
	}
}

func TestLoginCallbackErrors(t *testing.T) {
	server := newTestServer(t)
	server.callbackFail = true
	err := server.client(nil).Login(context.Background(), server.authorizationURL())
	if err == nil || errors.Is(err, ErrRejected) {
		t.Fatal(err)
	}
	checkNoSecrets(t, err)

	server = newTestServer(t)
	authorizationURL := server.authorizationURL()
	server.callback.Close()
	if err = server.client(nil).Login(context.Background(), authorizationURL); err == nil {
		t.Fatal("expected an error")
	}
	checkNoSecrets(t, err)
}

func TestLoginRequiresLoopbackCallback(t *testing.T) {
	server := newTestServer(t)
	err := server.client(nil).Login(context.Background(), server.URL+"/authorize?redirect_uri=https%3A%2F%2Fexample.com%2F")
	if err == nil || server.passwordPost != 0 {
		t.Fatal(err)
	}
}

func TestLoginVerifiesCertificate(t *testing.T) {
	server := newTestServer(t)
	err := server.client(func(options *Options) { options.TLSConfig = func() *tls.Config { return new(tls.Config) } }).Login(context.Background(), server.authorizationURL())
	if err == nil || errors.Is(err, ErrRejected) || server.passwordPost != 0 {
		t.Fatal(err)
	}
}
