// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package main

import (
	"context"
	"flag"
	"fmt"

	"cloudeng.io/cmdutil"
	"cloudeng.io/cmdutil/keys/keyscmd"
	"cloudeng.io/cmdutil/subcmd"
	"cloudeng.io/file"
)

func newLoggerHook(globals *globalFlags) subcmd.PreHook {
	return subcmd.LoggerHook("oauth2-logger", func(ctx context.Context, fs *flag.FlagSet) (*cmdutil.Logger, error) {
		cfg, ok := cmdutil.ContextValue[Config](ctx)
		if !ok {
			cfg = Config{}
		}
		return cfg.Logging.WithFlagOverrides(fs, globals.LoggingFlags).NewLogger()
	})
}

func newKeychainHook(globals *globalFlags) subcmd.PreHook {
	return func(ctx context.Context) (context.Context, string, subcmd.PostHook, error) {
		const id = "withKeychainPrehook"
		postHook := func(context.Context) (string, error) { return id, nil }

		cfg, ok := cmdutil.ContextValue[Config](ctx)
		if !ok {
			cfg = Config{}
		}
		if gfs := subcmd.GlobalFlagSetFromContext(ctx); gfs != nil {
			if gfs.IsExplicitlySet("keychain-backend") {
				cfg.Keychain.Backend = globals.KeychainBackend.Value
			}
			if gfs.IsExplicitlySet("keychain-item") {
				cfg.Keychain.Items = []string{globals.KeychainItem}
			}
		}
		// Re-validate now that flag overrides have been applied; the
		// config hook only sees the values from the configuration files.
		if err := cfg.Validate(); err != nil {
			return ctx, id, postHook, err
		}
		if err := cfg.Validate(); err != nil {
			return ctx, id, postHook, err
		}
		ctx = cmdutil.ContextWithValue(ctx, cfg)

		if _, ok := keyscmd.ReadWriteKeychainFSFromContext(ctx); ok {
			return ctx, id, postHook, nil
		}
		if fs, ok := file.ReadWriteFSFromContext(ctx); ok {
			ctx = keyscmd.ContextWithKeychainFS(ctx, fs, fs)
			return ctx, id, postHook, nil
		}

		ctx, err := withKeychainFS(ctx, newKeychainRegistry(), cfg.Keychain)
		if err != nil {
			return ctx, id, postHook, fmt.Errorf("failed to open %s keychain: %w", resolveBackend(cfg.Keychain.Backend), err)
		}
		return ctx, id, postHook, nil
	}
}
