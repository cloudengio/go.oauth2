// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build linux

package main

import (
	"context"
	"fmt"

	"cloudeng.io/file"
	"cloudeng.io/linux/keyrings"
	"cloudeng.io/macos/keychain/plugin"
)

func withMacOSKeychainFS(ctx context.Context, _ plugin.Config) (context.Context, error) {
	return ctx, fmt.Errorf("macOS keychain is not supported on linux")
}

func linuxKeychainFactory(_ context.Context, _ ...any) (file.ReadWriteFileFS, error) {
	return keyrings.New()
}

func formatKeychainError(err error) error {
	return err
}
