// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

//go:build !darwin

package main

// formatKeychainError returns err unchanged; only the macOS keychain plugin
// provides additional diagnostic output.
func formatKeychainError(err error) error {
	return err
}
