// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"

	"cloudeng.io/cmdutil/keys"
	"cloudeng.io/cmdutil/keys/keyscmd"
	"cloudeng.io/os/userid"
	"cloudeng.io/webapp/webauth/oauth2"
)

// defaultUser returns the current user as reported by userid.GetCurrentUser,
// falling back to the operating system's notion of the current user.
func defaultUser() (string, error) {
	if u := userid.GetCurrentUser(); u != "" {
		return u, nil
	}
	cur, err := user.Current()
	if err != nil {
		return "", fmt.Errorf("cannot determine default user: %w", err)
	}
	return cur.Username, nil
}

func resolveUser(flagUser string) (string, error) {
	if flagUser != "" {
		return flagUser, nil
	}
	return defaultUser()
}

func newTokenStore(ctx context.Context, cfg Config) oauth2.TokenStore {
	roFS, _ := keyscmd.ReadOnlyKeychainFSFromContext(ctx)
	rwFS, _ := keyscmd.ReadWriteKeychainFSFromContext(ctx)
	return oauth2.TokenStore{
		Config:       cfg.Tokens,
		KeychainItem: cfg.Keychain.writeItem(),
		AppDir:       appDir,
		RO:           roFS,
		RW:           rwFS,
	}
}

func loadClientKeyStore(ctx context.Context, cfg Config) (context.Context, error) {
	items := cfg.Keychain.readItems()
	if len(items) == 0 {
		return ctx, nil
	}
	roFS, ok := keyscmd.ReadOnlyKeychainFSFromContext(ctx)
	if !ok {
		return ctx, fmt.Errorf("no read-only keychain filesystem in context")
	}
	ims := keys.NewInMemoryKeyStore()
	for _, item := range items {
		if err := ims.ReadYAML(ctx, roFS, item); err != nil && !errors.Is(err, os.ErrNotExist) {
			return ctx, formatKeychainError(fmt.Errorf("failed to read keychain item %q: %w", item, err))
		}
	}
	return keys.ContextWithKeyStore(ctx, ims), nil
}

func resolveProviderConfig(ctx context.Context, cfg Config, user, provider string) (oauth2.ProviderConfig, bool) {
	pcfg, ok := cfg.OAuth2.Providers[provider]
	if !ok {
		pcfg, ok = cfg.OAuth2.Presets[provider]
	}
	if !ok {
		pcfg, ok = oauth2.LookupPreset(provider)
	}
	if !ok {
		return oauth2.ProviderConfig{}, false
	}
	if pcfg.ClientID == "" && pcfg.ClientKey == nil && pcfg.ClientSecretJWT == nil {
		if ki, ok := keys.KeyInfoFromContext(ctx, user, provider); ok {
			spec := ki.KeySpec()
			pcfg.ClientKey = &spec
		} else if ki, ok := keys.KeyInfoFromContext(ctx, "", provider); ok {
			spec := ki.KeySpec()
			pcfg.ClientKey = &spec
		}
	}
	return pcfg, true
}

// newProviderManager returns an oauth2.Manager configured for provider alone,
// along with the resolved provider configuration.
func newProviderManager(ctx context.Context, cfg Config, user, provider string) (*oauth2.Manager, oauth2.ProviderConfig, error) {
	pcfg, ok := resolveProviderConfig(ctx, cfg, user, provider)
	if !ok {
		return nil, oauth2.ProviderConfig{}, fmt.Errorf("provider %q is not configured or preconfigured", provider)
	}
	singleCfg := cfg.OAuth2
	singleCfg.Providers = map[string]oauth2.ProviderConfig{
		provider: pcfg,
	}
	mgr, err := oauth2.NewManager(ctx, singleCfg)
	return mgr, pcfg, err
}

// commandEnv holds the state shared by the subcommands that access OAuth 2.0
// providers and tokens.
type commandEnv struct {
	cfg  Config
	user string
}

// newCommandEnv resolves the user that tokens are stored for, obtains the
// configuration from ctx and loads the client key store from the configured
// keychain items. The returned context carries the client key store.
func newCommandEnv(ctx context.Context, flagUser string) (context.Context, commandEnv, error) {
	user, err := resolveUser(flagUser)
	if err != nil {
		return ctx, commandEnv{}, err
	}
	cfg := configFromContext(ctx)
	ctx, err = loadClientKeyStore(ctx, cfg)
	if err != nil {
		return ctx, commandEnv{}, err
	}
	return ctx, commandEnv{cfg: cfg, user: user}, nil
}
