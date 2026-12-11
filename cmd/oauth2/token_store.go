// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"slices"
	"strings"
	"sync"

	"cloudeng.io/cmdutil"
	"cloudeng.io/cmdutil/keys"
	"cloudeng.io/cmdutil/keys/keyscmd"
	"cloudeng.io/file"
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
		ts.RefreshStore = objstore.FromObjectFS(&keychainObjFS{
			item: ts.RefreshItem(),
			ro:   roFS,
			rw:   rwFS,
		})
	}
	return ts
}

// keychainObjFS adapts a keychain ReadFileFS/ReadWriteFileFS into an
// objstore.ObjectFS backed by a single InMemoryKeyStore YAML item.
type keychainObjFS struct {
	mu   sync.Mutex
	item string
	ro   file.ReadFileFS
	rw   file.ReadWriteFileFS
}

func (k *keychainObjFS) readIMS(ctx context.Context) (*keys.InMemoryKeyStore, error) {
	ims := keys.NewInMemoryKeyStore()
	rfs := k.ro
	if rfs == nil {
		rfs = k.rw
	}
	if rfs == nil {
		return nil, fmt.Errorf("no read-only keychain filesystem in context")
	}
	if err := ims.ReadYAML(ctx, rfs, k.item); err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, fs.ErrNotExist) {
			return ims, nil
		}
		return nil, err
	}
	return ims, nil
}

func (k *keychainObjFS) writeIMS(ctx context.Context, ims *keys.InMemoryKeyStore) error {
	if k.rw == nil {
		return fmt.Errorf("no read/write keychain filesystem in context")
	}
	return ims.WriteYAML(ctx, k.rw, k.item, 0600)
}

func (k *keychainObjFS) Get(ctx context.Context, path string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	ims, err := k.readIMS(ctx)
	if err != nil {
		return nil, err
	}
	ki, ok := ims.GetOwned("", path)
	if !ok {
		return nil, fs.ErrNotExist
	}
	tok := ki.Token()
	defer tok.Clear()
	return bytes.Clone(tok.Value()), nil
}

func (k *keychainObjFS) Put(ctx context.Context, path string, _ fs.FileMode, data []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	ims, err := k.readIMS(ctx)
	if err != nil {
		return err
	}
	ki := keys.NewInfo("", path, slices.Clone(data))
	defer ki.Token().Clear()
	ims.Add(ki)
	return k.writeIMS(ctx, ims)
}

func (k *keychainObjFS) EnsurePrefix(_ context.Context, _ string, _ fs.FileMode) error {
	return nil
}

func (k *keychainObjFS) Delete(ctx context.Context, path string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	ims, err := k.readIMS(ctx)
	if err != nil {
		return err
	}
	if _, ok := ims.GetOwned("", path); !ok {
		return fs.ErrNotExist
	}
	ims.Delete("", path)
	return k.writeIMS(ctx, ims)
}

func (k *keychainObjFS) DeleteAll(ctx context.Context, prefix string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	ims, err := k.readIMS(ctx)
	if err != nil {
		return err
	}
	for _, ki := range ims.Keys() {
		if ki.User == "" && strings.HasPrefix(ki.ID, prefix) {
			ims.Delete("", ki.ID)
		}
		ki.Token().Clear()
	}
	return k.writeIMS(ctx, ims)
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
