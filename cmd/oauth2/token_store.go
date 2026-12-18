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

	"cloudeng.io/cmdutil"
	"cloudeng.io/cmdutil/keys"
	"cloudeng.io/cmdutil/keys/keyscmd"
	"cloudeng.io/file/objstore"
	"cloudeng.io/webapp/webauth/oauth2"
)

func defaultUser() (string, error) {
	if u := os.Getenv("USER"); u != "" {
		return u, nil
	}
	if u := os.Getenv("USERNAME"); u != "" {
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

func newTokenStore(ctx context.Context, cfg Config) *oauth2.TokenStore {
	roFS, _ := keyscmd.ReadOnlyKeychainFSFromContext(ctx)
	rwFS, _ := keyscmd.ReadWriteKeychainFSFromContext(ctx)
	ts := &oauth2.TokenStore{
		Config:       cfg.Tokens,
		KeychainItem: cfg.Keychain.writeItem(),
		AppDir:       appDir,
	}
	if roFS != nil || rwFS != nil {
		ts.RefreshStore = objstore.FromObjectFS(keys.NewObjectFS(ts.RefreshItem(), roFS, rwFS))
	}
	return ts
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

type commandEnv struct {
	cfg  Config
	user string
}

func newCommandEnv(ctx context.Context, flagUser string) (context.Context, commandEnv, error) {
	user, err := resolveUser(flagUser)
	if err != nil {
		return ctx, commandEnv{}, err
	}
	cfg, ok := cmdutil.ContextValue[Config](ctx)
	if !ok {
		cfg = Config{}
	}
	ctx, err = loadClientKeyStore(ctx, cfg)
	if err != nil {
		return ctx, commandEnv{}, err
	}
	return ctx, commandEnv{cfg: cfg, user: user}, nil
}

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
	if err != nil {
		return nil, oauth2.ProviderConfig{}, err
	}
	return mgr, pcfg, nil
}
