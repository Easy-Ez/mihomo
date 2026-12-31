// Package login completes the NetBird browser login without a browser: it walks
// the authorization URL to the Keycloak forms, submits the configured
// credentials, and hands the resulting redirect to the local callback listener.
//
// Errors never contain credentials, one-time codes or URL queries, because the
// callback URL carries the authorization code.
package login

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxSteps = 20
	// maxCodes allows one more code in case the first one expired on the way.
	maxCodes        = 2
	maxPageSize     = 1 << 20
	requestTimeout  = 20 * time.Second
	callbackTimeout = 40 * time.Second
	// minCodeValidity is how long a one-time code must stay valid to be worth submitting.
	minCodeValidity = 3 * time.Second
)

// ErrRejected marks the failures that repeating the login cannot fix. Callers
// must not retry them on their own: the server locks accounts after repeated
// failures.
var ErrRejected = errors.New("login rejected")

type Options struct {
	Username   string
	Password   string
	TOTPSecret string
	// TrustedHost is the only host name the login may visit and send credentials to.
	TrustedHost string
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)
	// TLSConfig is called for every login, because the trusted certificates may
	// change after the client was created.
	TLSConfig func() *tls.Config
}

type Client struct {
	username    string
	password    string
	totpKey     []byte
	trustedHost string
	dialContext func(ctx context.Context, network, address string) (net.Conn, error)
	tlsConfig   func() *tls.Config

	now  func() time.Time
	wait func(ctx context.Context, delay time.Duration) error

	access sync.Mutex
	// lastStep is the time step of the last submitted code. Servers refuse to accept a code twice.
	lastStep int64
}

func NewClient(options Options) (*Client, error) {
	if options.Username == "" || options.Password == "" {
		return nil, errors.New("username and password are both required")
	}
	if options.TrustedHost == "" {
		return nil, errors.New("missing trusted host")
	}
	client := &Client{
		username:    options.Username,
		password:    options.Password,
		trustedHost: options.TrustedHost,
		dialContext: options.DialContext,
		tlsConfig:   options.TLSConfig,
		now:         time.Now,
		wait:        sleep,
	}
	if options.TOTPSecret != "" {
		key, err := decodeTOTPSecret(options.TOTPSecret)
		if err != nil {
			return nil, err
		}
		client.totpKey = key
	}
	return client, nil
}

func sleep(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Login signs in at authorizationURL and delivers the authorization response to
// its redirect_uri. It returns nil once the callback listener accepted it.
func (c *Client) Login(ctx context.Context, authorizationURL string) error {
	c.access.Lock()
	defer c.access.Unlock()

	target, err := url.Parse(authorizationURL)
	if err != nil {
		return errors.New("invalid authorization URL")
	}
	callback, err := url.Parse(target.Query().Get("redirect_uri"))
	if err != nil || callback.Scheme != "http" || !isLoopback(callback.Hostname()) {
		return errors.New("authorization URL does not redirect to this device")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	transport := &http.Transport{
		DialContext:         c.dialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     30 * time.Second,
	}
	if c.tlsConfig != nil {
		transport.TLSClientConfig = c.tlsConfig()
	}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{
		Transport:     transport,
		Jar:           jar,
		Timeout:       requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	var (
		body         url.Values
		sentPassword bool
		sentUsername bool
		sentCodes    int
	)
	for step := 0; step < maxSteps; step++ {
		if err := c.checkTrusted(target); err != nil {
			return err
		}
		next, content, err := request(ctx, httpClient, target, body)
		if err != nil {
			return err
		}
		body = nil
		if next != nil {
			if next.Scheme == callback.Scheme && next.Host == callback.Host && next.Path == callback.Path {
				return deliver(ctx, next)
			}
			target = next
			continue
		}

		var filled *form
		if filled = content.formWith("password"); filled != nil {
			if sentPassword {
				return rejected("the server did not accept the username or password", content)
			}
			sentPassword = true
			if filled.fields["username"] {
				filled.values.Set("username", c.username)
			}
			filled.values.Set("password", c.password)
		} else if filled = content.formWith("otp"); filled != nil {
			if c.totpKey == nil {
				return fmt.Errorf("%w: the server asks for a one-time code but totp-secret is not set", ErrRejected)
			}
			if sentCodes == maxCodes {
				return rejected("the server did not accept the one-time code, check totp-secret and the system clock", content)
			}
			sentCodes++
			code, err := c.nextCode(ctx)
			if err != nil {
				return err
			}
			filled.values.Set("otp", code)
		} else if filled = content.formWith("username"); filled != nil {
			if sentUsername {
				return rejected("the server did not accept the username", content)
			}
			sentUsername = true
			filled.values.Set("username", c.username)
		} else {
			if !sentPassword {
				// Nothing was submitted yet, so trying again later is harmless.
				return fmt.Errorf("unexpected login page %q", content.title)
			}
			return rejected(fmt.Sprintf("unexpected page %q after signing in", content.title), content)
		}

		if filled.method != http.MethodPost {
			return fmt.Errorf("%w: login form does not use POST", ErrRejected)
		}
		action, err := target.Parse(filled.action)
		if err != nil {
			return errors.New("invalid login form action")
		}
		target, body = action, filled.values
	}
	return errors.New("too many steps in the login flow")
}

func rejected(reason string, content *page) error {
	if content.feedback != "" {
		return fmt.Errorf("%w: %s (%s)", ErrRejected, reason, content.feedback)
	}
	return fmt.Errorf("%w: %s", ErrRejected, reason)
}

func (c *Client) checkTrusted(target *url.URL) error {
	if target.Scheme != "https" || !strings.EqualFold(target.Hostname(), c.trustedHost) {
		return fmt.Errorf("%w: login leads to untrusted address %s://%s", ErrRejected, target.Scheme, target.Host)
	}
	return nil
}

// nextCode returns a code that was not submitted before, waiting for the next
// time step if necessary.
func (c *Client) nextCode(ctx context.Context) (string, error) {
	for {
		now := c.now()
		step := totpStep(now)
		remaining := time.Unix((step+1)*int64(totpPeriod/time.Second), 0).Sub(now)
		if step > c.lastStep && remaining >= minCodeValidity {
			c.lastStep = step
			return totpCode(c.totpKey, step), nil
		}
		if err := c.wait(ctx, remaining); err != nil {
			return "", err
		}
	}
}

// request returns either the redirect target or the parsed page.
func request(ctx context.Context, client *http.Client, target *url.URL, body url.Values) (*url.URL, *page, error) {
	method := http.MethodGet
	var reader io.Reader
	if body != nil {
		method = http.MethodPost
		reader = strings.NewReader(body.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), reader)
	if err != nil {
		return nil, nil, errors.New("create login request")
	}
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	req.Header.Set("Accept-Language", "en")
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	response, err := client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("%s %s: %w", method, target.Host, withoutURL(err))
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther:
		location, err := response.Location()
		if err != nil {
			return nil, nil, errors.New("invalid redirect in the login flow")
		}
		return location, nil, nil
	}
	if response.StatusCode >= http.StatusInternalServerError || response.StatusCode == http.StatusTooManyRequests {
		return nil, nil, fmt.Errorf("%s %s: unexpected status %d", method, target.Host, response.StatusCode)
	}
	content, err := parsePage(io.LimitReader(response.Body, maxPageSize))
	if err != nil {
		return nil, nil, fmt.Errorf("read login page: %w", withoutURL(err))
	}
	return nil, content, nil
}

// deliver hands the authorization response to the listener on this device. It
// must not use the outbound dialer, which may be bound to a physical interface.
func deliver(ctx context.Context, callback *url.URL) error {
	transport := &http.Transport{DisableKeepAlives: true, DialContext: dialLoopback}
	client := &http.Client{
		Transport:     transport,
		Timeout:       callbackTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, callback.String(), nil)
	if err != nil {
		return errors.New("create login callback request")
	}
	response, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("deliver login callback: %w", withoutURL(err))
	}
	defer response.Body.Close()
	if response.StatusCode >= http.StatusBadRequest {
		return fmt.Errorf("login callback failed with status %d", response.StatusCode)
	}
	return nil
}

func dialLoopback(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	hosts := []string{host}
	if strings.EqualFold(host, "localhost") {
		hosts = []string{"127.0.0.1", "::1"}
	}
	var (
		dialer  net.Dialer
		lastErr error
	)
	for _, host := range hosts {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// withoutURL drops the URL that net/http puts into its errors.
func withoutURL(err error) error {
	var urlError *url.Error
	if errors.As(err, &urlError) {
		return urlError.Err
	}
	return err
}
