// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cloudeng.io/aws/awsconfig"
	"cloudeng.io/aws/awssecretsfs"
	awscmdutil "cloudeng.io/aws/cmdutil"
	"cloudeng.io/cmdutil/keys"
	"cloudeng.io/cmdutil/keys/keyscmd"
	"cloudeng.io/file/localfs"
	"cloudeng.io/security/keys/keychain/keychaintestutil"
	"cloudeng.io/webapp/webauth/oauth2"
)

func runCLI(ctx context.Context, t *testing.T, args ...string) (string, error) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	var out bytes.Buffer
	err := createCLI(&out).DispatchWithArgs(ctx, "oauth2", args...)
	return out.String(), err
}

func writeTestFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCredentialsStore_JSONAndYAML(t *testing.T) {
	t.Setenv("USER", "defaultuser")
	tmp := t.TempDir()

	tests := []struct {
		name       string
		file       string
		content    string
		extraFlags []string
		wantSpec   keys.KeySpec
		wantID     string
		wantSecret string
	}{
		{
			name:       "json with client_id and client_secret",
			file:       "google.json",
			content:    `{"client_id": "gid-123", "client_secret": "gsec-456"}`,
			extraFlags: []string{"--key-id=gid-key"},
			wantSpec:   keys.KeySpec{User: "defaultuser", ID: "gid-key"},
			wantID:     "gid-123",
			wantSecret: "gsec-456",
		},
		{
			name:       "yaml with key_id and user flag",
			file:       "github.yaml",
			content:    "key_id: gh-oauth\nclient_id: gh-123\nclient_secret: gh-sec\n",
			extraFlags: []string{"--key-user=alice"},
			wantSpec:   keys.KeySpec{User: "alice", ID: "gh-oauth"},
			wantID:     "gh-123",
			wantSecret: "gh-sec",
		},
		{
			name:       "yml public pkce client without secret",
			file:       "pkce.yml",
			content:    "client_id: pkce-client\n",
			extraFlags: []string{"--key-id=pkce-key", "--key-user=bob"},
			wantSpec:   keys.KeySpec{User: "bob", ID: "pkce-key"},
			wantID:     "pkce-client",
			wantSecret: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := keychaintestutil.New()
			memFS := keychaintestutil.NewFS(p, true)
			ctx := keyscmd.ContextWithReadWriteKeychainFS(context.Background(), memFS)

			credPath := writeTestFile(t, tmp, tc.file, tc.content)
			args := append([]string{"--keychain-item=oauth-creds", "credentials", "store"}, tc.extraFlags...)
			args = append(args, credPath)

			out, err := runCLI(ctx, t, args...)
			if err != nil {
				t.Fatalf("credentials store failed: %v", err)
			}
			if !strings.Contains(out, tc.wantSpec.String()) {
				t.Errorf("output %q does not mention key spec %q", out, tc.wantSpec.String())
			}
			if tc.wantSecret != "" && strings.Contains(out, tc.wantSecret) {
				t.Errorf("output %q leaked client_secret", out)
			}

			kr := keyscmd.NewKeyReader(memFS)
			ki, err := kr.GetKey(ctx, "oauth-creds", tc.wantSpec)
			if err != nil {
				t.Fatalf("GetKey failed: %v", err)
			}
			gotID, gotSecret, err := oauth2.ClientCredentialsFromKeyInfo(ki)
			if err != nil {
				t.Fatalf("ClientCredentialsFromKeyInfo failed: %v", err)
			}
			if gotID != tc.wantID {
				t.Errorf("client_id = %q, want %q", gotID, tc.wantID)
			}
			if string(gotSecret) != tc.wantSecret {
				t.Errorf("client_secret = %q, want %q", string(gotSecret), tc.wantSecret)
			}
		})
	}
}

func TestCredentialsStore_UpdateInPlace(t *testing.T) {
	t.Setenv("USER", "defaultuser")
	tmp := t.TempDir()
	p := keychaintestutil.New()
	memFS := keychaintestutil.NewFS(p, true)
	ctx := keyscmd.ContextWithReadWriteKeychainFS(context.Background(), memFS)

	v1 := writeTestFile(t, tmp, "creds1.json", `{"key_id": "app", "client_id": "id1", "client_secret": "sec1"}`)
	v2 := writeTestFile(t, tmp, "creds2.json", `{"key_id": "app", "client_id": "id1", "client_secret": "sec2"}`)

	if _, err := runCLI(ctx, t, "--keychain-item=kc", "credentials", "store", v1); err != nil {
		t.Fatalf("initial store failed: %v", err)
	}

	_, err := runCLI(ctx, t, "--keychain-item=kc", "credentials", "store", v2)
	if !errors.Is(err, keyscmd.ErrUpdateNotAllowed) {
		t.Fatalf("expected ErrUpdateNotAllowed, got: %v", err)
	}

	if _, err := runCLI(ctx, t, "--keychain-item=kc", "credentials", "store", "--update-in-place", v2); err != nil {
		t.Fatalf("update-in-place failed: %v", err)
	}

	kr := keyscmd.NewKeyReader(memFS)
	ki, err := kr.GetKey(ctx, "kc", keys.KeySpec{User: "defaultuser", ID: "app"})
	if err != nil {
		t.Fatalf("GetKey failed: %v", err)
	}
	_, sec, err := oauth2.ClientCredentialsFromKeyInfo(ki)
	if err != nil {
		t.Fatalf("ClientCredentialsFromKeyInfo failed: %v", err)
	}
	if string(sec) != "sec2" {
		t.Errorf("updated client_secret = %q, want sec2", string(sec))
	}
}

func TestCredentialsStore_ValidationErrors(t *testing.T) {
	tmp := t.TempDir()
	t.Chdir(tmp)
	p := keychaintestutil.New()
	memFS := keychaintestutil.NewFS(p, true)
	ctx := keyscmd.ContextWithReadWriteKeychainFS(context.Background(), memFS)

	tests := []struct {
		name    string
		args    []string
		file    string
		content string
		wantErr string
	}{
		{
			name:    "unsupported extension txt",
			args:    []string{"--keychain-item=kc", "credentials", "store"},
			file:    "creds.txt",
			content: `{"client_id": "a", "client_secret": "b"}`,
			wantErr: "must be a .json, .yaml, or .yml file",
		},
		{
			name:    "stdin dash rejected",
			args:    []string{"--keychain-item=kc", "credentials", "store", "-"},
			wantErr: "must be a .json, .yaml, or .yml file",
		},
		{
			name:    "unknown json field rejected",
			args:    []string{"--keychain-item=kc", "credentials", "store"},
			file:    "bad.json",
			content: `{"client_id": "a", "unknown": "b"}`,
			wantErr: "unknown field",
		},
		{
			name:    "unknown yaml field rejected",
			args:    []string{"--keychain-item=kc", "credentials", "store"},
			file:    "bad.yaml",
			content: "client_id: a\nunknown: b\n",
			wantErr: "not found in type",
		},
		{
			name:    "missing client_id rejected",
			args:    []string{"--keychain-item=kc", "credentials", "store", "--key-id=k"},
			file:    "empty_id.json",
			content: `{"client_secret": "only-secret"}`,
			wantErr: "client_id is required",
		},
		{
			name:    "missing key_id rejected",
			args:    []string{"--keychain-item=kc", "credentials", "store"},
			file:    "missing_key_id.json",
			content: `{"client_id": "a", "client_secret": "b"}`,
			wantErr: "key_id is required",
		},
		{
			name:    "missing keychain item rejected",
			args:    []string{"credentials", "store", "--key-id=k"},
			file:    "valid.json",
			content: `{"client_id": "a", "client_secret": "b"}`,
			wantErr: "no keychain item specified",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{}, tc.args...)
			if tc.file != "" {
				args = append(args, writeTestFile(t, tmp, tc.file, tc.content))
			}
			_, err := runCLI(ctx, t, args...)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestConfigAndFileBackendEndToEnd(t *testing.T) {
	t.Setenv("USER", "defaultuser")
	tmp := t.TempDir()
	t.Chdir(tmp)
	storeDir := filepath.Join(tmp, "keystore")
	cfgPath := writeTestFile(t, tmp, "myconfig.yaml",
		"keychain:\n  backend: file\n  items: [my-oauth.yaml]\n  file:\n    dir: "+storeDir+"\n")
	credPath := writeTestFile(t, tmp, "client.yaml",
		"key_id: cfg-key\nclient_id: cfg-client\nclient_secret: cfg-secret\n")

	ctx := context.Background()

	// config show should display the loaded configuration.
	showOut, err := runCLI(ctx, t, "--config="+cfgPath, "config", "show")
	if err != nil {
		t.Fatalf("config show failed: %v", err)
	}
	if !strings.Contains(showOut, "backend: file") || !strings.Contains(showOut, "my-oauth.yaml") {
		t.Errorf("unexpected config show output:\n%s", showOut)
	}

	// config describe should work even when --config points to a missing file.
	descOut, err := runCLI(ctx, t, "--config="+filepath.Join(tmp, "nonexistent.yaml"), "config", "describe")
	if err != nil {
		t.Fatalf("config describe failed: %v", err)
	}
	if !strings.Contains(descOut, "keychain") {
		t.Errorf("unexpected config describe output:\n%s", descOut)
	}

	// Store credentials using the file backend configured via config.yaml.
	if _, err := runCLI(ctx, t, "--config="+cfgPath, "credentials", "store", credPath); err != nil {
		t.Fatalf("credentials store with file backend failed: %v", err)
	}

	// Verify the file was written under storeDir/my-oauth.yaml and can be read back.
	kr := keyscmd.NewKeyReader(localfs.New())
	ki, err := kr.GetKey(ctx, filepath.Join(storeDir, "my-oauth.yaml"), keys.KeySpec{User: "defaultuser", ID: "cfg-key"})
	if err != nil {
		t.Fatalf("GetKey from file backend failed: %v", err)
	}
	cid, csec, err := oauth2.ClientCredentialsFromKeyInfo(ki)
	if err != nil {
		t.Fatalf("ClientCredentialsFromKeyInfo failed: %v", err)
	}
	if cid != "cfg-client" || string(csec) != "cfg-secret" {
		t.Errorf("got (%q, %q), want (cfg-client, cfg-secret)", cid, string(csec))
	}

	// JSON config files are ignored when ParseOrder is "yaml".
	jsonCfgPath := writeTestFile(t, tmp, "config.json",
		`{"keychain":{"backend":"file","item":"ignored.yaml"}}`)
	jsonShowOut, err := runCLI(ctx, t, "--config="+jsonCfgPath, "config", "show")
	if err != nil {
		t.Fatalf("config show with json config failed: %v", err)
	}
	if !strings.Contains(jsonShowOut, "# Configuration file: none") {
		t.Errorf("expected no configuration file to be parsed for JSON config, got:\n%s", jsonShowOut)
	}
}

func TestAWSSecretsConfigAndRegistry(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := writeTestFile(t, tmp, "aws.yaml",
		"keychain:\n  backend: aws-secrets\n  items: [my/oauth/secret]\n  aws:\n    aws_region: us-west-2\n")

	ctx := context.Background()
	showOut, err := runCLI(ctx, t, "--config="+cfgPath, "config", "show")
	if err != nil {
		t.Fatalf("config show failed: %v", err)
	}
	if !strings.Contains(showOut, "backend: aws-secrets") || !strings.Contains(showOut, "aws_region: us-west-2") {
		t.Errorf("unexpected config show output:\n%s", showOut)
	}

	t.Setenv("HOME", tmp)
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(tmp, "nonexistent-aws-config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(tmp, "nonexistent-aws-creds"))

	reg := newKeychainRegistry()
	fn := reg.Get(awscmdutil.KeychainName)
	if fn == nil {
		t.Fatal("expected aws-secrets factory to be registered")
	}
	fs, err := fn(ctx, awsconfig.AWSConfig{AWSRegion: "us-west-2"}, awssecretsfs.WithAllowCreation(true))
	if err != nil {
		t.Fatalf("aws-secrets factory failed: %v", err)
	}
	if fs == nil {
		t.Fatal("expected non-nil awssecretsfs")
	}
}
