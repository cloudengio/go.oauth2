// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package main

import (
	"context"
	_ "embed"
	"fmt"
	"io"
	"os"
	"strings"

	"cloudeng.io/aws/awsconfig"
	"cloudeng.io/cmdutil"
	"cloudeng.io/cmdutil/cmdyaml"
	"cloudeng.io/cmdutil/flags"
	"cloudeng.io/macos/keychain/plugin"
	"cloudeng.io/webapp/webauth/oauth2"
)

const (
	appDir            = "oauth2"
	defaultConfigFile = "config.yaml"
)

//go:embed preconfigured.yaml
var preconfiguredYAML []byte

func loadPreconfiguredConfig() Config {
	var cfg Config
	p := cmdyaml.NewParser(cmdyaml.WithStrictFields(true))
	if err := p.Parse(&cfg, preconfiguredYAML); err != nil {
		panic(fmt.Errorf("invalid embedded preconfigured.yaml: %w", err))
	}
	return cfg
}

// KeychainBackend selects which keychain implementation to use.
type KeychainBackend int

const (
	// KeychainAuto selects the native keychain for the current OS
	// (macos on darwin, linux on linux, file elsewhere).
	KeychainAuto KeychainBackend = iota
	// KeychainMacOS selects the macOS keychain (via plugin or direct access).
	KeychainMacOS
	// KeychainLinux selects the Linux kernel keyring.
	KeychainLinux
	// KeychainAWSSecrets selects AWS Secrets Manager.
	KeychainAWSSecrets
	// KeychainFile selects a local filesystem store (unsafekeystore/localfs).
	KeychainFile
)

// EnumValues satisfies flags.EnumType[KeychainBackend].
func (KeychainBackend) EnumValues() map[string]KeychainBackend {
	return map[string]KeychainBackend{
		"auto":        KeychainAuto,
		"macos":       KeychainMacOS,
		"linux":       KeychainLinux,
		"aws-secrets": KeychainAWSSecrets,
		"file":        KeychainFile,
	}
}

func (b KeychainBackend) String() string {
	return flags.Enum[KeychainBackend]{Value: b}.String()
}

// UnmarshalYAML parses a KeychainBackend from YAML.
func (b *KeychainBackend) UnmarshalYAML(unmarshal func(any) error) error {
	var s string
	if err := unmarshal(&s); err != nil {
		return err
	}
	var e flags.Enum[KeychainBackend]
	if err := e.Set(s); err != nil {
		return err
	}
	*b = e.Value
	return nil
}

// MarshalYAML formats a KeychainBackend as a YAML string.
func (b KeychainBackend) MarshalYAML() (any, error) {
	return b.String(), nil
}

// Config represents the configuration for the oauth2 CLI.
type Config struct {
	Logging  cmdutil.LoggingConfig     `yaml:"logging,omitempty" json:"logging,omitempty" doc:"logging configuration"`
	Keychain KeychainConfig            `yaml:"keychain,omitempty" json:"keychain,omitempty" doc:"keychain storage configuration"`
	Tokens   oauth2.TokenStorageConfig `yaml:"tokens,omitempty" json:"tokens,omitempty" doc:"refresh and access token storage configuration"`
	OAuth2   oauth2.Config             `yaml:"oauth2,omitempty" json:"oauth2,omitempty" doc:"OAuth 2.0 provider and flow configuration"`
}

// Validate validates the configuration.
func (c Config) Validate() error {
	if err := c.Keychain.Validate(); err != nil {
		return err
	}
	return c.Tokens.Validate()
}

// KeychainConfig configures where OAuth2 credentials and tokens are stored.
type KeychainConfig struct {
	Backend KeychainBackend     `yaml:"backend,omitempty" json:"backend,omitempty" doc:"keychain backend: auto, macos, linux, aws-secrets, or file"`
	Items   []string            `yaml:"items,omitempty" json:"items,omitempty" doc:"keychain item names, secret ARNs, or file paths for key info"`
	MacOS   plugin.Config       `yaml:"macos,omitempty" json:"macos,omitempty" doc:"macOS keychain settings"`
	AWS     awsconfig.AWSConfig `yaml:"aws,omitempty" json:"aws,omitempty" doc:"AWS Secrets Manager settings"`
	File    FileKeychainConfig  `yaml:"file,omitempty" json:"file,omitempty" doc:"local file keychain settings"`
}

func (k KeychainConfig) readItems() []string {
	seen := make(map[string]bool)
	var items []string
	for _, s := range k.Items {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			items = append(items, s)
		}
	}
	return items
}

// writeItem returns the keychain item that credentials and, by default,
// refresh tokens are written to: the first of the configured items.
func (k KeychainConfig) writeItem() string {
	if items := k.readItems(); len(items) > 0 {
		return items[0]
	}
	return ""
}

// configFromContext returns the Config stored in ctx, or the zero Config
// if there is none.
func configFromContext(ctx context.Context) Config {
	cfg, _ := cmdutil.ContextValue[Config](ctx)
	return cfg
}

// orStdout returns w, or os.Stdout if w is nil.
func orStdout(w io.Writer) io.Writer {
	if w != nil {
		return w
	}
	return os.Stdout
}

// Validate validates the keychain configuration.
func (k KeychainConfig) Validate() error {
	if strings.TrimSpace(k.File.Dir) != "" && resolveBackend(k.Backend) != KeychainFile {
		return fmt.Errorf("keychain.file.dir is only valid with keychain.backend=file (or auto on platforms that resolve to file)")
	}
	return nil
}

// FileKeychainConfig configures the local file-based keychain backend.
type FileKeychainConfig struct {
	Dir string `yaml:"dir,omitempty" json:"dir,omitempty" doc:"base directory for relative keychain item paths when using the file backend"`
}
