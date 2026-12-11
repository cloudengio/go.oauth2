// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"cloudeng.io/cmdutil/flags"
	"cloudeng.io/cmdutil/keys"
	"cloudeng.io/cmdutil/keys/keyscmd"
	"cloudeng.io/file/localfs"
	"cloudeng.io/logging/ctxlog"
	"cloudeng.io/webapp/webauth/oauth2"
	"gopkg.in/yaml.v3"
)

// StoreCredentialsFlags defines the flags for the `credentials store` subcommand.
type StoreCredentialsFlags struct {
	keyscmd.KeySpecFlags
	UpdateInPlace bool `subcmd:"update-in-place,false,overwrite an existing key_info entry with the same user and key_id"`
}

// OutputFormat selects the output format for `credentials status`.
type OutputFormat int

const (
	OutputPlain OutputFormat = iota
	OutputJSON
)

// EnumValues satisfies flags.EnumType[OutputFormat].
func (OutputFormat) EnumValues() map[string]OutputFormat {
	return map[string]OutputFormat{
		"plain": OutputPlain,
		"json":  OutputJSON,
	}
}

func (o OutputFormat) String() string {
	return flags.Enum[OutputFormat]{Value: o}.String()
}

// StatusCredentialsFlags defines the flags for the `credentials status` subcommand.
type StatusCredentialsFlags struct {
	KeyUser string                   `subcmd:"key-user,,user associated with stored tokens (defaults to $USER)"`
	Output  flags.Enum[OutputFormat] `subcmd:"output,plain,'output format: plain or json'"`
}

// RefreshCredentialsFlags defines the flags for the `credentials refresh` subcommand.
type RefreshCredentialsFlags struct {
	KeyUser string `subcmd:"key-user,,user associated with stored tokens (defaults to $USER)"`
}

// CredentialStatus describes the state of a configured provider's credentials
// and cached tokens without exposing secrets.
type CredentialStatus struct {
	Provider         string    `json:"provider"`
	User             string    `json:"user,omitempty"`
	HasClientKey     bool      `json:"has_client_key"`
	HasRefreshToken  bool      `json:"has_refresh_token"`
	HasAccessToken   bool      `json:"has_access_token"`
	AccessTokenState string    `json:"access_token_state"`
	AccessExpiry     time.Time `json:"access_expiry,omitzero"`
}

// CredentialsCommand implements the `credentials` subcommands.
type CredentialsCommand struct {
	Out io.Writer
}

// Store reads OAuth2 client credentials from a JSON or YAML file and stores
// them as a keys.Info entry in the configured keychain.
func (c CredentialsCommand) Store(ctx context.Context, values any, args []string) error {
	fl := values.(*StoreCredentialsFlags)
	filename := args[0]

	creds, err := readClientCredentialsFile(ctx, filename)
	if err != nil {
		return err
	}
	defer creds.Clear()
	defer creds.Clear()

	user, err := resolveUser(fl.User)
	if err != nil {
		return err
	}
	keyID := strings.TrimSpace(fl.ID)
	if keyID == "" {
		keyID = strings.TrimSpace(creds.KeyID)
	}
	if keyID == "" {
		return fmt.Errorf("key_id is required; specify key_id in the input file or pass --key-id")
	}
	ki, err := creds.KeyInfoWithID(user, keyID)
	if err != nil {
		return err
	}
	defer ki.Token().Clear()

	fs, ok := keyscmd.ReadWriteKeychainFSFromContext(ctx)
	if !ok {
		return fmt.Errorf("no keychain filesystem in context")
	}

	item := keychainItemFromContext(ctx)
	if item == "" {
		return fmt.Errorf("no keychain item to write to; use --keychain-item or set keychain.items in config")
	}

	kw := keyscmd.NewKeyWriter(fs)
	if err := kw.SetKeys(ctx, item, fl.UpdateInPlace, ki); err != nil {
		return formatKeychainError(fmt.Errorf("failed to store credentials in keychain item %q: %w", item, err))
	}

	ctxlog.Info(ctx, "stored oauth2 client credentials", "key_spec", ki.KeySpec().String(), "keychain_item", item)
	fmt.Fprintf(orStdout(c.Out), "stored credentials for %s in %s\n", ki.KeySpec(), item)
	return nil
}

// Status displays the state of configured OAuth2 providers, their client
// credentials, refresh tokens, and access tokens.
func (c CredentialsCommand) Status(ctx context.Context, values any, args []string) error {
	fl := values.(*StatusCredentialsFlags)
	ctx, env, err := newCommandEnv(ctx, fl.KeyUser)
	if err != nil {
		return err
	}

	var providers []string
	if len(args) > 0 {
		providers = []string{args[0]}
	} else {
		providers = slices.Sorted(maps.Keys(env.cfg.OAuth2.Providers))
	}

	store := newTokenStore(ctx, env.cfg)
	now := time.Now().UTC()
	statuses := make([]CredentialStatus, 0, len(providers))
	for _, p := range providers {
		pcfg, ok := resolveProviderConfig(ctx, env.cfg, env.user, p)
		if !ok {
			return fmt.Errorf("provider %q is not configured or preconfigured", p)
		}
		st, err := providerStatus(ctx, store, pcfg, env.user, p, now)
		if err != nil {
			return err
		}
		statuses = append(statuses, st)
	}

	if fl.Output.Value == OutputJSON {
		enc := json.NewEncoder(orStdout(c.Out))
		enc.SetIndent("", "  ")
		return enc.Encode(statuses)
	}

	if len(statuses) == 0 {
		fmt.Fprintln(orStdout(c.Out), "no OAuth 2.0 providers configured")
		return nil
	}
	for _, st := range statuses {
		fmt.Fprintf(orStdout(c.Out), "%s: client_key=%t refresh_token=%t access_token=%s (expiry=%s)\n",
			st.Provider, st.HasClientKey, st.HasRefreshToken, st.AccessTokenState, formatExpiry(st.AccessExpiry))
	}
	return nil
}

func providerStatus(ctx context.Context, store *oauth2.TokenStore, pcfg oauth2.ProviderConfig, user, provider string, now time.Time) (CredentialStatus, error) {
	st := CredentialStatus{
		Provider:         provider,
		User:             user,
		HasClientKey:     hasProviderClientCredentials(ctx, pcfg),
		AccessTokenState: "missing",
	}
	_, hasRef, err := store.LoadRefreshToken(ctx, user, provider)
	if err != nil {
		return CredentialStatus{}, formatKeychainError(err)
	}
	st.HasRefreshToken = hasRef

	cached, hasAcc, err := store.LoadAccessToken(ctx, user, provider)
	if err != nil {
		return CredentialStatus{}, formatKeychainError(err)
	}
	if hasAcc {
		st.HasAccessToken = true
		st.AccessExpiry = cached.Expiry
		if !cached.Expiry.IsZero() && cached.Expiry.Before(now) {
			st.AccessTokenState = "expired"
		} else {
			st.AccessTokenState = "valid"
		}
	}
	return st, nil
}

// Refresh exchanges the stored refresh token for a new access token and
// updates the configured token stores.
func (c CredentialsCommand) Refresh(ctx context.Context, values any, args []string) error {
	fl := values.(*RefreshCredentialsFlags)
	provider := args[0]
	ctx, env, err := newCommandEnv(ctx, fl.KeyUser)
	if err != nil {
		return err
	}
	user := env.user
	mgr, _, err := newProviderManager(ctx, env.cfg, user, provider)
	if err != nil {
		return err
	}

	refreshed, err := newTokenStore(ctx, env.cfg).Refresh(ctx, mgr, user, provider)
	if err != nil {
		return formatKeychainError(err)
	}

	ctxlog.Info(ctx, "refreshed oauth2 token", "provider", provider, "user", user)
	fmt.Fprintf(orStdout(c.Out), "refreshed token for %s (user=%s, expiry=%s)\n", provider, user, formatExpiry(refreshed.Expiry))
	return nil
}

func hasProviderClientCredentials(ctx context.Context, pcfg oauth2.ProviderConfig) bool {
	if pcfg.ClientKey != nil {
		_, ok := keys.KeyInfoFromContext(ctx, pcfg.ClientKey.User, pcfg.ClientKey.ID)
		return ok
	}
	if pcfg.ClientSecretKey != nil {
		_, ok := keys.KeyInfoFromContext(ctx, pcfg.ClientSecretKey.User, pcfg.ClientSecretKey.ID)
		return ok && pcfg.ClientID != ""
	}
	if pcfg.ClientSecretJWT != nil {
		_, ok := keys.KeyInfoFromContext(ctx, pcfg.ClientSecretJWT.Key.User, pcfg.ClientSecretJWT.Key.ID)
		return ok && pcfg.ClientID != ""
	}
	return pcfg.ClientID != ""
}

func keychainItemFromContext(ctx context.Context) string {
	return configFromContext(ctx).Keychain.writeItem()
}

func readClientCredentialsFile(ctx context.Context, filename string) (oauth2.ClientCredentialsConfig, error) {
	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".json", ".yaml", ".yml":
	default:
		return oauth2.ClientCredentialsConfig{}, fmt.Errorf("unsupported credentials file %q: must be a .json, .yaml, or .yml file", filename)
	}

	data, err := localfs.New().ReadFileCtx(ctx, filename)
	if err != nil {
		return oauth2.ClientCredentialsConfig{}, fmt.Errorf("failed to read credentials file %q: %w", filename, err)
	}

	var creds oauth2.ClientCredentialsConfig
	switch ext {
	case ".json":
		if err := decodeStrictJSON(data, &creds); err != nil {
			return oauth2.ClientCredentialsConfig{}, fmt.Errorf("failed to parse JSON credentials file %q: %w", filename, err)
		}
	case ".yaml", ".yml":
		if err := decodeStrictYAML(data, &creds); err != nil {
			return oauth2.ClientCredentialsConfig{}, fmt.Errorf("failed to parse YAML credentials file %q: %w", filename, err)
		}
	}

	if err := creds.Validate(); err != nil {
		return oauth2.ClientCredentialsConfig{}, fmt.Errorf("invalid credentials in %q: %w", filename, err)
	}
	return creds, nil
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("unexpected trailing JSON data")
	}
	return nil
}

func decodeStrictYAML(data []byte, dst any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("unexpected multiple YAML documents")
	}
	return nil
}
