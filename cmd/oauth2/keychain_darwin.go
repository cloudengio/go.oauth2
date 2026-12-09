// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"cloudeng.io/file"
	"cloudeng.io/macos/cmdutils"
	"cloudeng.io/macos/keychain/plugin"
	"cloudeng.io/security/keys/keychain/plugins"
)

func withMacOSKeychainFS(ctx context.Context, cfg plugin.Config) (context.Context, error) {
	cfg.UpdateInPlace = true
	return cmdutils.WithKeychainFS(ctx, cfg)
}

func linuxKeychainFactory(_ context.Context, _ ...any) (file.ReadWriteFileFS, error) {
	return nil, fmt.Errorf("linux kernel keyring is not supported on darwin")
}

func formatKeychainError(err error) error {
	if err == nil {
		return nil
	}
	if pluginErr := plugins.AsError(err); pluginErr != nil {
		name := filepath.Base(os.Args[0])
		fmt.Fprintf(os.Stderr, "%s: keychain plugin error: %s: %s\n", name, pluginErr.Message, pluginErr.Detail)
		if pluginErr.Stderr != "" {
			fmt.Fprintf(os.Stderr, "%s: keychain plugin stderr: %s\n", name, pluginErr.Stderr)
		}
	}
	return err
}
