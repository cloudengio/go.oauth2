// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"cloudeng.io/cmdutil/flags"
	"cloudeng.io/cmdutil/subcmd"
	"cloudeng.io/file/localfs"
	"cloudeng.io/logging/ctxlog"
	"cloudeng.io/webapp"
	"cloudeng.io/webapp/webauth/oauth2"
)

// LoginFlags defines flags for the `login` subcommand.
type LoginFlags struct {
	ListenAddr   string        `subcmd:"listen,127.0.0.1:0,local address for the OAuth 2.0 callback listener"`
	CallbackPath string        `subcmd:"callback-path,/callback,HTTP path for the OAuth 2.0 callback"`
	RedirectURL  string        `subcmd:"redirect-url,,explicit OAuth 2.0 redirect URL (overrides provider redirect_url and derives listen/TLS settings)"`
	TLS          bool          `subcmd:"tls,false,serve the local callback listener over HTTPS using a self-signed or configured certificate"`
	TLSCert      string        `subcmd:"tls-cert,,path to PEM-encoded TLS certificate for the callback listener"`
	TLSKey       string        `subcmd:"tls-key,,path to PEM-encoded TLS private key for the callback listener"`
	LandingURL   string        `subcmd:"landing-url,,optional URL to redirect the browser to after a successful callback (defaults to a local http:// page when using TLS)"`
	Scopes       flags.Commas  `subcmd:"scopes,,comma-separated OAuth 2.0 scopes overriding the provider configuration"`
	KeyUser      string        `subcmd:"key-user,,user associated with stored tokens (defaults to $USER)"`
	NoBrowser    bool          `subcmd:"no-browser,false,do not automatically open the authorization URL in a browser"`
	Timeout      time.Duration `subcmd:"timeout,5m,maximum time to wait for the OAuth 2.0 callback"`
}

// LoginCommand implements the `login` subcommand.
type LoginCommand struct {
	Out         io.Writer
	OpenBrowser func(ctx context.Context, authURL string) error
}

// Run executes an interactive CLI OAuth 2.0 login flow for args[0].
func (c LoginCommand) Run(ctx context.Context, values any, args []string) error {
	fl := values.(*LoginFlags)
	provider := args[0]
	if fl.Timeout <= 0 {
		return fmt.Errorf("--timeout must be positive, got %v", fl.Timeout)
	}
	ctx, env, err := newCommandEnv(ctx, fl.KeyUser)
	if err != nil {
		return err
	}
	cfg, user := env.cfg, env.user
	mgr, pcfg, err := newProviderManager(ctx, cfg, user, provider)
	if err != nil {
		return err
	}

	listenAddr, callbackPath, redirectURL, useTLS, err := resolveCallbackListener(ctx, pcfg.RedirectURL, fl)
	if err != nil {
		return err
	}

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("failed to listen on %q: %w", listenAddr, err)
	}
	defer ln.Close()

	if useTLS {
		tlsCfg, err := callbackTLSConfig(ctx, fl, listenAddr)
		if err != nil {
			return err
		}
		ln = tls.NewListener(ln, tlsCfg)
	}

	if redirectURL == "" {
		scheme := "http"
		if useTLS {
			scheme = "https"
		}
		redirectURL = fmt.Sprintf("%s://%s%s", scheme, ln.Addr().String(), callbackPath)
	}
	authOpts := []oauth2.AuthOption{oauth2.WithRedirectURL(redirectURL)}
	if len(fl.Scopes.Values) > 0 {
		authOpts = append(authOpts, oauth2.WithScopes(fl.Scopes.Values...))
	}

	sess, err := mgr.BeginAuth(ctx, provider, authOpts...)
	if err != nil {
		return fmt.Errorf("failed to begin auth for %q: %w", provider, err)
	}

	res, err := c.serveAndWait(ctx, ln, callbackPath, *sess, useTLS, mgr, fl)
	if err != nil {
		return err
	}

	if err := newTokenStore(ctx, cfg).Save(ctx, user, provider, res.Token); err != nil {
		return formatKeychainError(err)
	}

	ctxlog.Info(ctx, "oauth2 login succeeded", "provider", provider, "user", user)
	fmt.Fprintf(orStdout(c.Out), "logged in to %s (user=%s, refresh_token=%t, expiry=%s)\n",
		provider, user, res.Token.RefreshToken != "", formatExpiry(res.Token.Expiry))
	return nil
}

type callbackOutcome struct {
	result *oauth2.Result
	err    error
}

// newCallbackHandler returns the handler for the OAuth 2.0 callback. Requests
// whose state does not match the session's are rejected without ending the
// login, so that stray or forged requests to the local listener cannot abort
// an in-progress login.
func newCallbackHandler(mgr *oauth2.Manager, sess oauth2.AuthSession, doneURL string, outcomeCh chan<- callbackOutcome) http.HandlerFunc {
	provider := sess.Provider
	return func(w http.ResponseWriter, r *http.Request) {
		vals, err := extractCallbackValues(r)
		if err != nil {
			http.Error(w, "invalid form body", http.StatusBadRequest)
			return
		}
		if state := vals.Get("state"); state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(sess.State)) != 1 {
			http.Error(w, "invalid state", http.StatusBadRequest)
			return
		}
		if errCode := vals.Get("error"); errCode != "" {
			http.Error(w, "authorization failed", http.StatusBadRequest)
			sendOutcome(outcomeCh, callbackOutcome{err: fmt.Errorf("authorization failed (%s): %s", errCode, vals.Get("error_description"))})
			return
		}
		res, err := mgr.CompleteAuth(r.Context(), vals.Get("state"), vals.Get("code"), provider)
		if err != nil {
			http.Error(w, "authorization failed", http.StatusBadRequest)
			sendOutcome(outcomeCh, callbackOutcome{err: err})
			return
		}
		if doneURL != "" {
			http.Redirect(w, r, doneURL, http.StatusSeeOther) //nolint:gosec // G710: redirects to local ephemeral http landing page or configured --landing-url
		} else {
			writeSuccessHTML(w)
		}
		sendOutcome(outcomeCh, callbackOutcome{result: res})
	}
}

func writeSuccessHTML(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, "<!doctype html><html><body><h1>Login successful</h1><p>You may close this window and return to the terminal.</p></body></html>\n")
}

func extractCallbackValues(r *http.Request) (url.Values, error) {
	if r.Method != http.MethodPost {
		return r.URL.Query(), nil
	}
	if err := r.ParseForm(); err != nil {
		return nil, fmt.Errorf("invalid callback form: %w", err)
	}
	return r.PostForm, nil
}

func sendOutcome(ch chan<- callbackOutcome, out callbackOutcome) {
	select {
	case ch <- out:
	default:
	}
}

func (c LoginCommand) serveAndWait(ctx context.Context, ln net.Listener, callbackPath string, sess oauth2.AuthSession, useTLS bool, mgr *oauth2.Manager, fl *LoginFlags) (*oauth2.Result, error) {
	provider, authURL := sess.Provider, sess.AuthURL
	doneURL := fl.LandingURL
	var doneCh chan struct{}
	if doneURL == "" && useTLS {
		var cleanup func()
		var err error
		doneURL, doneCh, cleanup, err = startHTTPLandingServer(ctx)
		if err != nil {
			ctxlog.Warn(ctx, "failed to start http landing server", "error", err)
		} else {
			defer cleanup()
		}
	}

	outcomeCh := make(chan callbackOutcome, 1)
	mux := http.NewServeMux()
	mux.HandleFunc(callbackPath, newCallbackHandler(mgr, sess, doneURL, outcomeCh))
	mux.HandleFunc("/favicon.ico", serveBlankFavicon)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	serveErrCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErrCh <- err
		}
		close(serveErrCh)
	}()
	defer shutdownServer(ctx, srv)

	fmt.Fprintf(orStdout(c.Out), "Open the following URL in your browser to authenticate (%s):\n%s\n", provider, authURL)
	if !fl.NoBrowser {
		opener := c.OpenBrowser
		if opener == nil {
			opener = defaultOpenBrowser
		}
		if err := opener(ctx, authURL); err != nil {
			ctxlog.Warn(ctx, "failed to launch browser", "error", err)
		}
	}

	return waitForOutcome(ctx, fl.Timeout, serveErrCh, outcomeCh, doneCh)
}

func waitForOutcome(ctx context.Context, timeout time.Duration, serveErrCh <-chan error, outcomeCh <-chan callbackOutcome, doneCh <-chan struct{}) (*oauth2.Result, error) {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	select {
	case <-waitCtx.Done():
		return nil, fmt.Errorf("timed out or canceled waiting for OAuth 2.0 callback: %w", waitCtx.Err())
	case err := <-serveErrCh:
		if err != nil {
			return nil, fmt.Errorf("callback server failed: %w", err)
		}
		return nil, fmt.Errorf("callback server stopped unexpectedly")
	case out := <-outcomeCh:
		if out.err == nil && doneCh != nil {
			select {
			case <-doneCh:
			case <-time.After(1 * time.Second):
			}
		}
		return out.result, out.err
	}
}

func startHTTPLandingServer(ctx context.Context) (string, chan struct{}, func(), error) {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, nil, err
	}
	doneCh := make(chan struct{})
	var closeOnce sync.Once
	mux := http.NewServeMux()
	mux.HandleFunc("/done", func(w http.ResponseWriter, _ *http.Request) {
		writeSuccessHTML(w)
		closeOnce.Do(func() { close(doneCh) })
	})
	mux.HandleFunc("/favicon.ico", serveBlankFavicon)
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	cleanup := func() {
		shutdownServer(ctx, srv)
		_ = ln.Close()
	}
	return fmt.Sprintf("http://%s/done", ln.Addr().String()), doneCh, cleanup, nil
}

func shutdownServer(ctx context.Context, srv *http.Server) {
	shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
}

// 1x1 transparent GIF.
var blankGIF = []byte{
	0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00,
	0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
	0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00,
	0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44,
	0x01, 0x00, 0x3b,
}

func serveBlankFavicon(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "image/gif")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(blankGIF)
}

func formatExpiry(t time.Time) string {
	if t.IsZero() {
		return "none"
	}
	return t.UTC().Format(time.RFC3339)
}

func resolveCallbackListener(ctx context.Context, configRedirect string, fl *LoginFlags) (listenAddr, callbackPath, redirectURL string, useTLS bool, err error) {
	listenAddr = fl.ListenAddr
	callbackPath = fl.CallbackPath
	useTLS = fl.TLS || fl.TLSCert != "" || fl.TLSKey != ""

	fs := subcmd.FlagSetFromContext(ctx)
	listenSet := fs != nil && fs.IsExplicitlySet("listen")
	pathSet := fs != nil && fs.IsExplicitlySet("callback-path")

	rawRedirect := fl.RedirectURL
	if rawRedirect == "" {
		rawRedirect = configRedirect
	}
	if rawRedirect != "" {
		u, err := url.Parse(rawRedirect)
		if err != nil {
			return "", "", "", false, fmt.Errorf("invalid redirect URL %q: %w", rawRedirect, err)
		}
		if strings.EqualFold(u.Scheme, "https") {
			useTLS = true
		}
		if !listenSet && u.Host != "" {
			if !isLoopbackHost(u.Hostname()) {
				return "", "", "", false, fmt.Errorf("redirect URL %q: host must be a loopback address (localhost, 127.0.0.1 or ::1); use --listen to choose the callback listener address explicitly", rawRedirect)
			}
			listenAddr = hostWithDefaultPort(u, useTLS)
		}
		if !pathSet && u.Path != "" {
			callbackPath = u.Path
		}
		redirectURL = rawRedirect
	}
	if !strings.HasPrefix(callbackPath, "/") {
		callbackPath = "/" + callbackPath
	}
	return listenAddr, callbackPath, redirectURL, useTLS, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func hostWithDefaultPort(u *url.URL, useTLS bool) string {
	if u.Port() != "" {
		return u.Host
	}
	if useTLS {
		return net.JoinHostPort(u.Hostname(), "443")
	}
	return net.JoinHostPort(u.Hostname(), "80")
}

func callbackTLSConfig(ctx context.Context, fl *LoginFlags, listenAddr string) (*tls.Config, error) {
	if fl.TLSCert != "" || fl.TLSKey != "" {
		if fl.TLSCert == "" || fl.TLSKey == "" {
			return nil, fmt.Errorf("both --tls-cert and --tls-key must be specified together")
		}
		cert, err := tls.LoadX509KeyPair(fl.TLSCert, fl.TLSKey)
		if err != nil {
			return nil, fmt.Errorf("failed to load TLS certificate: %w", err)
		}
		return &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}, nil
	}
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil || host == "" {
		host = "127.0.0.1"
	}
	cacheDir, err := os.UserCacheDir()
	if err != nil {
		return nil, fmt.Errorf("failed to determine user cache directory for TLS keypair: %w", err)
	}
	cacheFile := filepath.Join(cacheDir, appDir, "localhost-tls.pem")
	return webapp.TLSConfigUsingSelfSignedCert(ctx, localfs.New(), cacheFile,
		webapp.WithSelfSignedHosts(host, "127.0.0.1", "localhost"))
}

func defaultOpenBrowser(ctx context.Context, rawURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, "open", rawURL) //nolint:gosec // rawURL is generated by oauth2.Manager.BeginAuth
	case "linux":
		cmd = exec.CommandContext(ctx, "xdg-open", rawURL) //nolint:gosec // rawURL is generated by oauth2.Manager.BeginAuth
	case "windows":
		cmd = exec.CommandContext(ctx, "rundll32", "url.dll,FileProtocolHandler", rawURL) //nolint:gosec // rawURL is generated by oauth2.Manager.BeginAuth
	default:
		return fmt.Errorf("unsupported OS %q for opening browser", runtime.GOOS)
	}
	return cmd.Start()
}
