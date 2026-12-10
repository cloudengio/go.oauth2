// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"cloudeng.io/file/localfs"
)

func nativeBackend() KeychainBackend {
	switch runtime.GOOS {
	case "darwin":
		return KeychainMacOS
	case "linux":
		return KeychainLinux
	default:
		return KeychainFile
	}
}

func TestResolveBackend(t *testing.T) {
	for _, tc := range []struct {
		in, want KeychainBackend
	}{
		{KeychainAuto, nativeBackend()},
		{KeychainMacOS, KeychainMacOS},
		{KeychainLinux, KeychainLinux},
		{KeychainAWSSecrets, KeychainAWSSecrets},
		{KeychainFile, KeychainFile},
	} {
		if got := resolveBackend(tc.in); got != tc.want {
			t.Errorf("resolveBackend(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestKeychainConfigValidate(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cfg     KeychainConfig
		wantErr bool
	}{
		{"no dir, auto", KeychainConfig{Backend: KeychainAuto}, false},
		{"dir, file", KeychainConfig{Backend: KeychainFile, File: FileKeychainConfig{Dir: "/tmp"}}, false},
		{"dir, macos", KeychainConfig{Backend: KeychainMacOS, File: FileKeychainConfig{Dir: "/tmp"}}, true},
		{"dir, aws", KeychainConfig{Backend: KeychainAWSSecrets, File: FileKeychainConfig{Dir: "/tmp"}}, true},
		// auto only accepts a dir when it resolves to the file backend.
		{"dir, auto", KeychainConfig{Backend: KeychainAuto, File: FileKeychainConfig{Dir: "/tmp"}}, nativeBackend() != KeychainFile},
		{"blank dir, macos", KeychainConfig{Backend: KeychainMacOS, File: FileKeychainConfig{Dir: "  "}}, false},
	} {
		err := tc.cfg.Validate()
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: Validate() = %v, wantErr %v", tc.name, err, tc.wantErr)
		}
	}
}

func TestKeychainHookValidatesFlagOverrides(t *testing.T) {
	if nativeBackend() == KeychainFile {
		t.Skip("auto resolves to the file backend on this platform")
	}
	t.Setenv("USER", "defaultuser")
	tmp := t.TempDir()
	cfgPath := writeTestFile(t, tmp, "config.yaml",
		"keychain:\n  backend: file\n  items: [x.yaml]\n  file:\n    dir: "+tmp+"\n")
	credPath := writeTestFile(t, tmp, "client.json", `{"client_id": "c"}`)
	_, err := runCLI(context.Background(), t, "--config="+cfgPath, "--keychain-backend=auto", "credentials", "store", "--key-id=c", credPath)
	if err == nil || !strings.Contains(err.Error(), "keychain.file.dir is only valid") {
		t.Fatalf("expected file.dir validation error, got %v", err)
	}
}

func TestDirFS(t *testing.T) {
	ctx := context.Background()
	base := filepath.Join(t.TempDir(), "store")
	d := dirFS{ReadWriteFileFS: localfs.New(), dir: base}

	if err := d.WriteFileCtx(ctx, filepath.Join("sub", "rel.yaml"), []byte("rel"), 0600); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(base, "sub", "rel.yaml")); err != nil || string(data) != "rel" {
		t.Fatalf("relative write: got (%q, %v)", data, err)
	}
	if data, err := d.ReadFile(filepath.Join("sub", "rel.yaml")); err != nil || string(data) != "rel" {
		t.Fatalf("relative read: got (%q, %v)", data, err)
	}

	abs := filepath.Join(t.TempDir(), "abs.yaml")
	if err := d.WriteFile(abs, []byte("abs"), 0600); err != nil {
		t.Fatal(err)
	}
	if data, err := d.ReadFileCtx(ctx, abs); err != nil || string(data) != "abs" {
		t.Fatalf("absolute read: got (%q, %v)", data, err)
	}

	escape := filepath.Join("..", "escape.yaml")
	if err := d.WriteFile(escape, []byte("x"), 0600); err == nil {
		t.Fatal("expected error for a relative path escaping the base directory")
	}
	if _, err := d.ReadFile(escape); err == nil {
		t.Fatal("expected error for a relative path escaping the base directory")
	}
}

func TestDefaultUser(t *testing.T) {
	t.Setenv("USER", "unixuser")
	t.Setenv("USERNAME", "winuser")
	if u, err := defaultUser(); err != nil || u != "unixuser" {
		t.Errorf("defaultUser() = (%q, %v), want unixuser", u, err)
	}
	t.Setenv("USER", "")
	if u, err := defaultUser(); err != nil || u != "winuser" {
		t.Errorf("defaultUser() = (%q, %v), want winuser", u, err)
	}
	t.Setenv("USERNAME", "")
	if u, err := defaultUser(); err != nil || u == "" {
		t.Errorf("defaultUser() = (%q, %v), want OS user", u, err)
	}
}
