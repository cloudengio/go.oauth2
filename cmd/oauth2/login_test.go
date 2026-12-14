// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cloudeng.io/cmdutil/keys/keyscmd"
	"cloudeng.io/security/keys/keychain/keychaintestutil"
	"cloudeng.io/webapp/webauth/oauth2"
)

type mockOAuth2IDP struct {
	server       *httptest.Server
	refreshCount atomic.Int32
}

func newMockOAuth2IDP(t *testing.T, expectedClientID, expectedSecret string) *mockOAuth2IDP {
	t.Helper()
	idp := &mockOAuth2IDP{}
	mux := http.NewServeMux()
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("client_id") != expectedClientID {
			http.Error(w, "invalid client_id", http.StatusBadRequest)
			return
		}
		redir := q.Get("redirect_uri")
		u, err := url.Parse(redir)
		if err != nil {
			http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
			return
		}
		rq := u.Query()
		rq.Set("code", "auth-code-1")
		rq.Set("state", q.Get("state"))
		u.RawQuery = rq.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound) //nolint:gosec // G710: test mock IdP redirecting to local callback URL
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.PostForm.Get("client_id") != expectedClientID || r.PostForm.Get("client_secret") != expectedSecret {
			http.Error(w, "invalid client credentials", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.PostForm.Get("grant_type") {
		case "authorization_code":
			if r.PostForm.Get("code") != "auth-code-1" {
				http.Error(w, "invalid code", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "access-token-1",
				"token_type":    "Bearer",
				"expires_in":    3600,
				"refresh_token": "refresh-token-1",
			})
		case "refresh_token":
			n := idp.refreshCount.Add(1)
			if r.PostForm.Get("refresh_token") != "refresh-token-1" {
				http.Error(w, "invalid refresh_token", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  fmt.Sprintf("access-token-refreshed-%d", n),
				"token_type":    "Bearer",
				"expires_in":    7200,
				"refresh_token": fmt.Sprintf("refresh-token-rotated-%d", n),
			})
		default:
			http.Error(w, "unsupported grant_type", http.StatusBadRequest)
		}
	})
	idp.server = httptest.NewServer(mux)
	t.Cleanup(idp.server.Close)
	return idp
}

func TestPreconfiguredAndEnvConfig(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)

	envPath := writeTestFile(t, tmp, "oauth.env", "OAUTH_ITEM=env-oauth-items\nOAUTH_KEY_ID=env-google-key\n")
	cfgPath := writeTestFile(t, tmp, "config.yaml", `
keychain:
  backend: file
  items:
    - ${OAUTH_ITEM}
oauth2:
  providers:
    mygoogle:
      provider: google
      client_key:
        key_id: ${OAUTH_KEY_ID}
        user: alice
`)

	out, err := runCLI(context.Background(), t, "--config="+cfgPath+","+envPath, "config", "show")
	if err != nil {
		t.Fatalf("config show failed: %v", err)
	}
	for _, want := range []string{
		"- env-oauth-items",
		"key_id: env-google-key",
		"google:",
		"github:",
		"microsoft:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("config show output missing %q:\n%s", want, out)
		}
	}
}

func TestLoginStatusAndRefresh(t *testing.T) {
	t.Setenv("USER", "testuser")
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)

	idp := newMockOAuth2IDP(t, "cid-1", "csec-1")

	p := keychaintestutil.New()
	memFS := keychaintestutil.NewFS(p, true)
	ctx := keyscmd.ContextWithKeychainFS(context.Background(), memFS, memFS)

	tokenDir := filepath.Join(tmp, "tokens")
	envPath := writeTestFile(t, tmp, "test.env", "TEST_CLIENT_KEY=my-idp-key\n")
	cfgPath := writeTestFile(t, tmp, "config.yaml", fmt.Sprintf(`
keychain:
  items:
    - clients-kc
tokens:
  refresh:
    item: refresh-kc
  access:
    backend: file
    dir: %s
oauth2:
  providers:
    mockidp:
      auth_url: %s/authorize
      token_url: %s/token
      auth_style: params
      pkce: true
      client_key:
        key_id: ${TEST_CLIENT_KEY}
        user: testuser
      scopes: [openid, email]
`, tokenDir, idp.server.URL, idp.server.URL))

	credPath := writeTestFile(t, tmp, "creds.json", `{"key_id":"my-idp-key","client_id":"cid-1","client_secret":"csec-1"}`)
	if _, err := runCLI(ctx, t, "--config="+cfgPath+","+envPath, "credentials", "store", credPath); err != nil {
		t.Fatalf("credentials store failed: %v", err)
	}

	// Simulate interactive browser login by following the authURL printed/opened.
	var loginOut bytes.Buffer
	cli := createCLI(&loginOut)
	cli.Set("login").MustRunner((LoginCommand{
		Out: &loginOut,
		OpenBrowser: func(bctx context.Context, authURL string) error {
			go func() {
				req, err := http.NewRequestWithContext(bctx, http.MethodGet, authURL, nil)
				if err != nil {
					t.Logf("NewRequestWithContext error: %v", err)
					return
				}
				resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
				if err != nil {
					t.Logf("HTTP GET %s error: %v", authURL, err)
					return
				}
				_ = resp.Body.Close()
			}()
			return nil
		},
	}).Run, &LoginFlags{})

	if err := cli.DispatchWithArgs(ctx, "oauth2", "--config="+cfgPath+","+envPath, "login", "--timeout=5s", "mockidp"); err != nil {
		t.Fatalf("login failed: %v", err)
	}
	if !strings.Contains(loginOut.String(), "logged in to mockidp") {
		t.Errorf("unexpected login output: %s", loginOut.String())
	}
	if strings.Contains(loginOut.String(), "access-token-1") || strings.Contains(loginOut.String(), "refresh-token-1") {
		t.Errorf("login output leaked tokens: %s", loginOut.String())
	}

	// Verify refresh token is in the keychain and access token is in the local file.
	ts := newTokenStore(ctx, Config{
		Keychain: KeychainConfig{Items: []string{"clients-kc"}},
		Tokens: oauth2.TokenStorageConfig{
			Refresh: oauth2.RefreshTokenConfig{Item: "refresh-kc"},
			Access:  oauth2.AccessTokenConfig{Backend: oauth2.AccessTokenFile, Dir: tokenDir},
		},
	})
	assertRefreshToken(ctx, t, ts, "testuser", "mockidp", "refresh-token-1")
	accFile, err := ts.AccessTokenFilePath("mockidp", "testuser")
	if err != nil {
		t.Fatalf("AccessTokenFilePath failed: %v", err)
	}
	assertAccessTokenFile(t, accFile, "mockidp", "access-token-1", "refresh-token-1")

	// Verify credentials status (json).
	statusOut, err := runCLI(ctx, t, "--config="+cfgPath+","+envPath, "credentials", "status", "--output=json", "mockidp")
	if err != nil {
		t.Fatalf("credentials status failed: %v", err)
	}
	assertStatusJSON(t, statusOut)

	// Verify credentials refresh rotates refresh token and updates access token file.
	refreshOut, err := runCLI(ctx, t, "--config="+cfgPath+","+envPath, "credentials", "refresh", "mockidp")
	if err != nil {
		t.Fatalf("credentials refresh failed: %v", err)
	}
	if !strings.Contains(refreshOut, "refreshed token for mockidp") {
		t.Errorf("unexpected refresh output: %s", refreshOut)
	}

	assertAccessTokenFile(t, accFile, "mockidp", "access-token-refreshed-1", "refresh-token-1")
	assertRefreshToken(ctx, t, ts, "testuser", "mockidp", "refresh-token-rotated-1")
}

func assertRefreshToken(ctx context.Context, t *testing.T, ts *oauth2.TokenStore, user, provider, want string) {
	t.Helper()
	tok, ok, err := ts.LoadRefreshToken(ctx, user, provider)
	if err != nil || !ok {
		t.Fatalf("LoadRefreshToken(%s) = (%v, %v, %v), want ok=true", provider, tok, ok, err)
	}
	if tok.RefreshToken != want {
		t.Errorf("stored refresh token = %q, want %q", tok.RefreshToken, want)
	}
}

func assertAccessTokenFile(t *testing.T, path, wantProvider, wantAccess, forbid string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read access token file: %v", err)
	}
	if forbid != "" && strings.Contains(string(data), forbid) {
		t.Fatalf("access token file must not contain %q: %s", forbid, string(data))
	}
	var cached oauth2.CachedAccessToken
	if err := json.Unmarshal(data, &cached); err != nil {
		t.Fatalf("failed to parse access token file: %v", err)
	}
	if string(cached.AccessToken) != wantAccess || cached.Provider != wantProvider {
		t.Errorf("unexpected cached access token: %+v", cached)
	}
}

func assertStatusJSON(t *testing.T, out string) {
	t.Helper()
	var statuses []CredentialStatus
	if err := json.Unmarshal([]byte(out), &statuses); err != nil {
		t.Fatalf("failed to unmarshal status JSON: %v\n%s", err, out)
	}
	if len(statuses) != 1 || !statuses[0].HasClientKey || !statuses[0].HasRefreshToken || !statuses[0].HasAccessToken || statuses[0].AccessTokenState != "valid" {
		t.Fatalf("unexpected status: %+v", statuses)
	}
}

func TestPreconfiguredProviderResolution(t *testing.T) {
	t.Setenv("USER", "testuser")
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)

	p := keychaintestutil.New()
	memFS := keychaintestutil.NewFS(p, true)
	ctx := keyscmd.ContextWithKeychainFS(context.Background(), memFS, memFS)

	cfgPath := writeTestFile(t, tmp, "config.yaml", "keychain:\n  items: [clients-kc]\n")
	credPath := writeTestFile(t, tmp, "schwab.json", `{"key_id":"schwab","client_id":"schwab-cid","client_secret":"schwab-csec"}`)
	if _, err := runCLI(ctx, t, "--config="+cfgPath, "credentials", "store", credPath); err != nil {
		t.Fatalf("credentials store failed: %v", err)
	}

	// schwab is preconfigured in preconfigured.yaml, so status works without
	// an explicit oauth2.providers.schwab entry in config.yaml.
	assertProviderStatus(ctx, t, cfgPath, "schwab")

	// schwab configured under oauth2.providers without repeating `provider: schwab`
	// should infer the schwab preset from the map key.
	cfgInferredPath := writeTestFile(t, tmp, "inferred.yaml", "keychain:\n  items: [clients-kc]\noauth2:\n  providers:\n    schwab:\n      client_key:\n        key_id: schwab\n        user: testuser\n      redirect_url: https://127.0.0.1:8443/callback\n")
	assertProviderStatus(ctx, t, cfgInferredPath, "schwab")

	// Multiple items in keychain.items can be read together into the key store.
	cfgMultiPath := writeTestFile(t, tmp, "multi.yaml", "keychain:\n  items:\n    - clients-kc\n    - extra-kc\noauth2:\n  providers:\n    gh:\n      provider: github\n      client_key:\n        key_id: gh-id\n        user: testuser\n")
	ghCredPath := writeTestFile(t, tmp, "gh.json", `{"key_id":"gh-id","client_id":"gh-cid","client_secret":"gh-csec"}`)
	if _, err := runCLI(ctx, t, "--config="+cfgMultiPath, "--keychain-item=extra-kc", "credentials", "store", ghCredPath); err != nil {
		t.Fatalf("credentials store extra-kc failed: %v", err)
	}
	assertProviderStatus(ctx, t, cfgMultiPath, "gh")
}

func assertProviderStatus(ctx context.Context, t *testing.T, cfgPath, provider string) {
	t.Helper()
	out, err := runCLI(ctx, t, "--config="+cfgPath, "credentials", "status", "--output=json", provider)
	if err != nil {
		t.Fatalf("credentials status %s failed: %v", provider, err)
	}
	var statuses []CredentialStatus
	if err := json.Unmarshal([]byte(out), &statuses); err != nil {
		t.Fatalf("failed to unmarshal %s status JSON: %v\n%s", provider, err, out)
	}
	if len(statuses) != 1 || statuses[0].Provider != provider || !statuses[0].HasClientKey {
		t.Fatalf("unexpected %s status: %+v", provider, statuses)
	}
}

func TestLoginHTTPSCallback(t *testing.T) {
	t.Setenv("USER", "testuser")
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CACHE_HOME", tmp)

	idp := newMockOAuth2IDP(t, "cid-tls", "csec-tls")

	p := keychaintestutil.New()
	memFS := keychaintestutil.NewFS(p, true)
	ctx := keyscmd.ContextWithKeychainFS(context.Background(), memFS, memFS)

	tokenDir := filepath.Join(tmp, "tokens")
	cfgPath := writeTestFile(t, tmp, "config.yaml", fmt.Sprintf(`
keychain:
  items: [clients-kc]
tokens:
  refresh:
    item: refresh-kc
  access:
    backend: file
    dir: %s
oauth2:
  providers:
    tlsidp:
      auth_url: %s/authorize
      token_url: %s/token
      auth_style: params
      pkce: true
      client_id: cid-tls
      client_secret: csec-tls
`, tokenDir, idp.server.URL, idp.server.URL))

	var loginOut bytes.Buffer
	finalURLCh := make(chan string, 1)
	cli := createCLI(&loginOut)
	cli.Set("login").MustRunner((LoginCommand{
		Out: &loginOut,
		OpenBrowser: func(bctx context.Context, authURL string) error {
			go func() {
				client := &http.Client{
					Timeout: 5 * time.Second,
					Transport: &http.Transport{
						TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // self-signed test cert
					},
				}
				req, err := http.NewRequestWithContext(bctx, http.MethodGet, authURL, nil)
				if err != nil {
					return
				}
				resp, err := client.Do(req)
				if err == nil {
					finalURLCh <- resp.Request.URL.String()
					_ = resp.Body.Close()
				}
			}()
			return nil
		},
	}).Run, &LoginFlags{})

	if err := cli.DispatchWithArgs(ctx, "oauth2", "--config="+cfgPath, "login", "--tls", "--timeout=5s", "tlsidp"); err != nil {
		t.Fatalf("HTTPS login failed: %v", err)
	}
	if !strings.Contains(loginOut.String(), "redirect_uri=https%3A%2F%2F127.0.0.1%3A") {
		t.Errorf("expected https redirect URL in output:\n%s", loginOut.String())
	}
	finalURL := <-finalURLCh
	if !strings.HasPrefix(finalURL, "http://127.0.0.1:") || !strings.HasSuffix(finalURL, "/done") {
		t.Errorf("expected final landing URL to be http://127.0.0.1:.../done, got %q", finalURL)
	}

	// Verify serveBlankFavicon returns a valid 1x1 GIF.
	rec := httptest.NewRecorder()
	serveBlankFavicon(rec, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/gif" || !bytes.HasPrefix(rec.Body.Bytes(), []byte("GIF89a")) {
		t.Errorf("unexpected favicon response: code=%d type=%q len=%d", rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
	}
}
