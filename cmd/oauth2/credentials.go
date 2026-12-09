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
	"os"
	osuser "os/user"
	"path/filepath"
	"strings"

	"cloudeng.io/cmdutil"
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

// CredentialsCommand implements the `credentials` subcommands.
type CredentialsCommand struct {
	Out io.Writer
}

func (c CredentialsCommand) output() io.Writer {
	if c.Out != nil {
		return c.Out
	}
	return os.Stdout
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

	user := fl.User
	if user == "" {
		if user, err = defaultUser(); err != nil {
			return err
		}
	}
	keyID := fl.ID
	if keyID == "" {
		keyID = creds.KeyID
	}
	ki, err := creds.KeyInfoWithID(user, keyID)
	if err != nil {
		return err
	}
	// Only the cloned token held by ki is zeroed; creds.ClientSecret is an
	// immutable string that remains in memory until the process exits,
	// which is acceptable for this short-lived command.
	defer ki.Token().Clear()

	fs, ok := keyscmd.ReadWriteKeychainFSFromContext(ctx)
	if !ok {
		return fmt.Errorf("no keychain filesystem in context")
	}

	item := keychainItemFromContext(ctx)
	if item == "" {
		return fmt.Errorf("no keychain item specified; use --keychain-item or set keychain.item in config")
	}

	kw := keyscmd.NewKeyWriter(fs)
	if err := kw.SetKeys(ctx, item, fl.UpdateInPlace, ki); err != nil {
		return formatKeychainError(fmt.Errorf("failed to store credentials in keychain item %q: %w", item, err))
	}

	ctxlog.Info(ctx, "stored oauth2 client credentials", "key_spec", ki.KeySpec().String(), "keychain_item", item)
	fmt.Fprintf(c.output(), "stored credentials for %s in %s\n", ki.KeySpec(), item)
	return nil
}

// defaultUser returns the user to associate with stored credentials when
// --user is not specified: $USER (unix), $USERNAME (windows), or the
// current OS user.
func defaultUser() (string, error) {
	for _, env := range []string{"USER", "USERNAME"} {
		if u := strings.TrimSpace(os.Getenv(env)); u != "" {
			return u, nil
		}
	}
	u, err := osuser.Current()
	if err != nil {
		return "", fmt.Errorf("cannot determine the current user, use --user: %w", err)
	}
	return u.Username, nil
}

func keychainItemFromContext(ctx context.Context) string {
	cfg, ok := cmdutil.ContextValue[Config](ctx)
	if !ok {
		return ""
	}
	return strings.TrimSpace(cfg.Keychain.Item)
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
		if err != nil {
			return fmt.Errorf("unexpected trailing JSON data: %w", err)
		}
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
		if err != nil {
			return fmt.Errorf("unexpected multiple YAML documents: %w", err)
		}
		return fmt.Errorf("unexpected multiple YAML documents")
	}
	return nil
}
