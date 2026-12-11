// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build darwin

package main

import (
	"context"
	"fmt"

	"cloudeng.io/file"
	macoscmdutil "cloudeng.io/macos/cmdutil"
	"cloudeng.io/macos/keychain/plugin"
	"cloudeng.io/security/keys/keychain/plugins"
)

func withMacOSKeychainFS(ctx context.Context, cfg plugin.Config) (context.Context, error) {
	// Saving credentials and refreshed tokens rewrites an existing keychain
	// item, which requires update-in-place; any configured
	// keychain.macos.update_in_place value is therefore overridden.
	// Whether an individual key_info entry within the item may be replaced
	// is controlled separately (eg. credentials store --update-in-place).
	cfg.UpdateInPlace = true
	return macoscmdutil.WithKeychainFS(ctx, cfg)
}

func linuxKeychainFactory(_ context.Context, _ ...any) (file.ReadWriteFileFS, error) {
	return nil, fmt.Errorf("linux kernel keyring is not supported on darwin")
}

// formatKeychainError appends the plugin's stderr output, if any, to err
// rather than printing it, so that the error is reported exactly once by
// the caller. The plugin's Message and Detail are already part of
// err.Error().
func formatKeychainError(err error) error {
	pluginErr := plugins.AsError(err)
	if pluginErr == nil || pluginErr.Stderr == "" {
		return err
	}
	return fmt.Errorf("%w\nkeychain plugin stderr: %s", err, pluginErr.Stderr)
}
