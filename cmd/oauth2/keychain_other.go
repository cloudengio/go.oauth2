// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build !darwin && !linux

package main

import (
	"context"
	"fmt"
	"runtime"

	"cloudeng.io/file"
	"cloudeng.io/macos/keychain/plugin"
)

func withMacOSKeychainFS(ctx context.Context, _ plugin.Config) (context.Context, error) {
	return ctx, fmt.Errorf("macOS keychain is not supported on %s", runtime.GOOS)
}

func linuxKeychainFactory(_ context.Context, _ ...any) (file.ReadWriteFileFS, error) {
	return nil, fmt.Errorf("linux kernel keyring is not supported on %s", runtime.GOOS)
}

func formatKeychainError(err error) error {
	return err
}
