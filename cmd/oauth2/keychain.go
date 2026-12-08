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

	"cloudeng.io/aws/awsconfig"
	"cloudeng.io/aws/awssecretsfs"
	"cloudeng.io/cmdutil/keys/keyscmd"
	"cloudeng.io/cmdutil/registry"
	"cloudeng.io/file"
	"cloudeng.io/file/localfs"
	"cloudeng.io/macos/cmdutils"
	"cloudeng.io/macos/keychain/plugin"
)

func newKeychainRegistry() *keyscmd.KeychainRegistry {
	reg := keyscmd.DefaultKeychainRegistry()
	reg.Register("macos", plugin.NewKeychainFS)
	reg.Register("linux", linuxKeychainFactory)
	reg.Register("aws-secrets", awsSecretsKeychainFactory)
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
		ctx = cmdutils.ContextWithReadOnlyKeychainFS(ctx, fs)
		return cmdutils.ContextWithReadWriteKeychainFS(ctx, fs), nil
	case KeychainAWSSecrets:
		roFS, err := keyscmd.NewKeychainFromRegistry(ctx, reg, backend.String(), cfg.AWS)
		if err != nil {
			return ctx, err
		}
		rwFS, err := keyscmd.NewKeychainFromRegistry(ctx, reg, backend.String(), cfg.AWS,
			awssecretsfs.WithAllowCreation(true),
			awssecretsfs.WithAllowUpdates(true))
		if err != nil {
			return ctx, err
		}
		ctx = cmdutils.ContextWithReadOnlyKeychainFS(ctx, roFS)
		return cmdutils.ContextWithReadWriteKeychainFS(ctx, rwFS), nil
	case KeychainFile:
		fs, err := keyscmd.NewKeychainFromRegistry(ctx, reg, backend.String(), cfg.File)
		if err != nil {
			return ctx, err
		}
		ctx = cmdutils.ContextWithReadOnlyKeychainFS(ctx, fs)
		return cmdutils.ContextWithReadWriteKeychainFS(ctx, fs), nil
	default:
		return ctx, fmt.Errorf("unsupported keychain backend %q", cfg.Backend)
	}
}

func awsSecretsKeychainFactory(ctx context.Context, args ...any) (file.ReadWriteFileFS, error) {
	var cfg awsconfig.AWSConfig
	if cfgs := registry.ConvertAnyArgs[awsconfig.AWSConfig](args...); len(cfgs) > 0 {
		cfg = cfgs[0]
	}
	cfg.AWS = true
	awscfg, err := cfg.Load(ctx)
	if err != nil {
		return nil, err
	}
	opts := registry.ConvertAnyArgs[awssecretsfs.Option](args...)
	return awssecretsfs.New(awscfg, opts...), nil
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

func (d dirFS) resolve(name string) string {
	if filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(d.dir, name)
}

func (d dirFS) ReadFile(name string) ([]byte, error) {
	return d.ReadWriteFileFS.ReadFile(d.resolve(name))
}

func (d dirFS) ReadFileCtx(ctx context.Context, name string) ([]byte, error) {
	return d.ReadWriteFileFS.ReadFileCtx(ctx, d.resolve(name))
}

func (d dirFS) WriteFile(name string, data []byte, perm fs.FileMode) error {
	p := d.resolve(name)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	return d.ReadWriteFileFS.WriteFile(p, data, perm)
}

func (d dirFS) WriteFileCtx(ctx context.Context, name string, data []byte, perm fs.FileMode) error {
	p := d.resolve(name)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	return d.ReadWriteFileFS.WriteFileCtx(ctx, p, data, perm)
}
