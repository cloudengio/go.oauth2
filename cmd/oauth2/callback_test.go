// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"cloudeng.io/webapp/webauth/oauth2"
)

func TestResolveCallbackListenerRequiresLoopback(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		redirect   string
		wantErr    bool
		wantListen string
	}{
		{"http://127.0.0.1:8080/cb", false, "127.0.0.1:8080"},
		{"https://localhost:8443/cb", false, "localhost:8443"},
		{"http://[::1]:9000/cb", false, "[::1]:9000"},
		{"https://example.com/callback", true, ""},
		{"http://0.0.0.0:8080/cb", true, ""},
		{"http://192.168.1.10:8080/cb", true, ""},
	} {
		fl := &LoginFlags{ListenAddr: "127.0.0.1:0", CallbackPath: "/callback"}
		listen, _, _, _, err := resolveCallbackListener(ctx, tc.redirect, fl)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: err = %v, wantErr %v", tc.redirect, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && listen != tc.wantListen {
			t.Errorf("%s: listen = %q, want %q", tc.redirect, listen, tc.wantListen)
		}
	}
}

func TestKeychainWriteItem(t *testing.T) {
	for _, tc := range []struct {
		items []string
		want  string
	}{
		{nil, ""},
		{[]string{" ", ""}, ""},
		{[]string{" a "}, "a"},
		{[]string{"a", "b"}, "a"},
		{[]string{"", "b", "a"}, "b"},
	} {
		if got := (KeychainConfig{Items: tc.items}).writeItem(); got != tc.want {
			t.Errorf("%q: writeItem() = %q, want %q", tc.items, got, tc.want)
		}
	}
}

func TestCallbackHandlerIgnoresMismatchedState(t *testing.T) {
	outcomeCh := make(chan callbackOutcome, 1)
	sess := oauth2.AuthSession{Provider: "p", State: "the-state"}
	// mgr is never reached for requests with a missing or mismatched state.
	h := newCallbackHandler(nil, sess, "", outcomeCh)

	for _, target := range []string{
		"/callback?code=x",
		"/callback?state=wrong&code=x",
		"/callback?state=wrong&error=access_denied",
	} {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want %d", target, rec.Code, http.StatusBadRequest)
		}
		select {
		case out := <-outcomeCh:
			t.Errorf("%s: unexpected outcome: %+v", target, out)
		default:
		}
	}

	// A provider error with the correct state does end the login.
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/callback?state=the-state&error=access_denied", nil))
	select {
	case out := <-outcomeCh:
		if out.err == nil || !strings.Contains(out.err.Error(), "access_denied") {
			t.Errorf("unexpected outcome error: %v", out.err)
		}
	default:
		t.Error("expected an outcome for a provider error with matching state")
	}
}

func TestLandingServerConcurrentDone(t *testing.T) {
	ctx := context.Background()
	doneURL, doneCh, cleanup, err := startHTTPLandingServer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, doneURL, nil)
			if err != nil {
				t.Error(err)
				return
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
		})
	}
	wg.Wait()
	<-doneCh
}
