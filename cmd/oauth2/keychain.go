// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package main

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	awscmdutil "cloudeng.io/aws/cmdutil"
	"cloudeng.io/cmdutil/keys/keyscmd"
	"cloudeng.io/cmdutil/registry"
	"cloudeng.io/file"
	"cloudeng.io/file/localfs"
	"cloudeng.io/macos/keychain/plugin"
)

func newKeychainRegistry() *keyscmd.KeychainRegistry {
	reg := keyscmd.DefaultKeychainRegistry()
	reg.Register("macos", plugin.NewKeychainFS)
	reg.Register("linux", linuxKeychainFactory)
	reg.Register(awscmdutil.KeychainName, awscmdutil.KeychainFactory)
	reg.Register("file", fileKeychainFactory)
	return reg
}

func resolveBackend(b KeychainBackend) KeychainBackend {
	if b != KeychainAuto {
		return b
	}
	switch runtime.GOOS {
	case "darwin":
		return KeychainMacOS
	case "linux":
		return KeychainLinux
	default:
		return KeychainFile
	}
}

func withKeychainFS(ctx context.Context, reg *keyscmd.KeychainRegistry, cfg KeychainConfig) (context.Context, error) {
	backend := resolveBackend(cfg.Backend)
	switch backend {
	case KeychainMacOS:
		return withMacOSKeychainFS(ctx, cfg.MacOS)
	case KeychainLinux:
		fs, err := keyscmd.NewKeychainFromRegistry(ctx, reg, backend.String())
		if err != nil {
			return ctx, err
		}
		return keyscmd.ContextWithKeychainFS(ctx, fs, fs), nil
	case KeychainAWSSecrets:
		return awscmdutil.WithKeychainFS(ctx, cfg.AWS)
	case KeychainFile:
		fs, err := keyscmd.NewKeychainFromRegistry(ctx, reg, backend.String(), cfg.File)
		if err != nil {
			return ctx, err
		}
		return keyscmd.ContextWithKeychainFS(ctx, fs, fs), nil
	default:
		return ctx, fmt.Errorf("unsupported keychain backend %q", backend)
	}
}

func fileKeychainFactory(_ context.Context, args ...any) (file.ReadWriteFileFS, error) {
	var cfg FileKeychainConfig
	if cfgs := registry.ConvertAnyArgs[FileKeychainConfig](args...); len(cfgs) > 0 {
		cfg = cfgs[0]
	}
	lfs := localfs.New()
	if cfg.Dir == "" {
		return lfs, nil
	}
	return dirFS{ReadWriteFileFS: lfs, dir: cfg.Dir}, nil
}

type dirFS struct {
	file.ReadWriteFileFS
	dir string
}

// resolve returns name unchanged if it is absolute, otherwise it joins
// it to d.dir. Relative names must remain within d.dir.
func (d dirFS) resolve(name string) (string, error) {
	if filepath.IsAbs(name) {
		return name, nil
	}
	if !filepath.IsLocal(name) {
		return "", fmt.Errorf("keychain item %q: relative paths must not escape %q", name, d.dir)
	}
	return filepath.Join(d.dir, name), nil
}

func (d dirFS) ReadFile(name string) ([]byte, error) {
	return d.ReadFileCtx(context.Background(), name)
}

func (d dirFS) ReadFileCtx(ctx context.Context, name string) ([]byte, error) {
	p, err := d.resolve(name)
	if err != nil {
		return nil, err
	}
	return d.ReadWriteFileFS.ReadFileCtx(ctx, p)
}

func (d dirFS) WriteFile(name string, data []byte, perm fs.FileMode) error {
	return d.WriteFileCtx(context.Background(), name, data, perm)
}

func (d dirFS) WriteFileCtx(ctx context.Context, name string, data []byte, perm fs.FileMode) error {
	p, err := d.resolve(name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	return d.ReadWriteFileFS.WriteFileCtx(ctx, p, data, perm)
}
