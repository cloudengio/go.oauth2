// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package main

import (
	"fmt"
	"strings"

	"cloudeng.io/aws/awsconfig"
	"cloudeng.io/cmdutil"
	"cloudeng.io/cmdutil/flags"
	"cloudeng.io/macos/keychain/plugin"
	"gopkg.in/yaml.v3"
)

const (
	appDir            = "oauth2"
	defaultConfigFile = "config.yaml"
)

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
func (b *KeychainBackend) UnmarshalYAML(node *yaml.Node) error {
	var s string
	if err := node.Decode(&s); err != nil {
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
	Logging  cmdutil.LoggingConfig `yaml:"logging,omitempty" json:"logging,omitempty" doc:"logging configuration"`
	Keychain KeychainConfig        `yaml:"keychain,omitempty" json:"keychain,omitempty" doc:"keychain storage configuration"`
}

// Validate validates the configuration.
func (c Config) Validate() error {
	return c.Keychain.Validate()
}

// KeychainConfig configures where OAuth2 credentials and tokens are stored.
type KeychainConfig struct {
	Backend KeychainBackend     `yaml:"backend,omitempty" json:"backend,omitempty" doc:"keychain backend: auto, macos, linux, aws-secrets, or file"`
	Item    string              `yaml:"item,omitempty" json:"item,omitempty" doc:"default keychain item name, secret ARN, or file path for storing key info"`
	MacOS   plugin.Config       `yaml:"macos,omitempty" json:"macos,omitempty" doc:"macOS keychain settings"`
	AWS     awsconfig.AWSConfig `yaml:"aws,omitempty" json:"aws,omitempty" doc:"AWS Secrets Manager settings"`
	File    FileKeychainConfig  `yaml:"file,omitempty" json:"file,omitempty" doc:"local file keychain settings"`
}

// Validate validates the keychain configuration against the backend
// that will actually be used, ie. with KeychainAuto resolved for the
// current operating system.
func (k KeychainConfig) Validate() error {
	if backend := resolveBackend(k.Backend); strings.TrimSpace(k.File.Dir) != "" && backend != KeychainFile {
		return fmt.Errorf("keychain.file.dir is only valid with the file backend (resolved backend: %s)", backend)
	}
	return nil
}

// FileKeychainConfig configures the local file-based keychain backend.
type FileKeychainConfig struct {
	Dir string `yaml:"dir,omitempty" json:"dir,omitempty" doc:"base directory for relative keychain item paths when using the file backend"`
}
