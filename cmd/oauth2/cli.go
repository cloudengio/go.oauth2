// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package main

import (
	"fmt"
	"io"

	"cloudeng.io/cmdutil"
	"cloudeng.io/cmdutil/cmdconfig"
	"cloudeng.io/cmdutil/flags"
	"cloudeng.io/cmdutil/subcmd"
)

const cmdSpec = `name: oauth2
summary: manage OAuth 2.0 client credentials and tokens
commands:
  - name: credentials
    summary: manage OAuth 2.0 client credentials in a keychain
    commands:
      - name: store
        summary: store OAuth 2.0 client credentials from a JSON or YAML file as a key_info entry in a keychain
        arguments:
          - <filename> - JSON (.json) or YAML (.yaml/.yml) file containing client_id and client_secret
  {{range subcmdExtension "config"}}{{.}}
  {{end}}
`

type globalFlags struct {
	Config cmdconfig.FilesFlag `subcmd:"config,config.yaml,'YAML configuration files as a comma-separated list; names without a directory are searched on the configuration search path'"`
	cmdutil.LoggingFlags
	KeychainBackend flags.Enum[KeychainBackend] `subcmd:"keychain-backend,auto,'keychain backend to use: auto, macos, linux, aws-secrets, or file'"`
	KeychainItem    string                      `subcmd:"keychain-item,,keychain item name or file path for storing key info"`
}

func createCLI(out io.Writer) *subcmd.CommandSetYAML {
	var globals globalFlags
	cfgHook := cmdconfig.ConfigHook[Config]{
		Files:          &globals.Config,
		Spec:           cmdconfig.Spec{Path: cmdconfig.SearchPath(appDir)},
		ParseOrder:     "yaml",
		ValidateFields: true,
	}
	cfgExt := cmdconfig.ConfigExtension(cmdconfig.ConfigCommands[Config]{
		Summary: "Configuration for the oauth2 CLI.",
		Output:  out,
	})

	cmd := subcmd.MustFromYAMLTemplate(cmdSpec, cfgExt)
	cmd.WithGlobalFlags(subcmd.NewFlagSet().MustRegisterFlagStruct(&globals, nil, nil))
	if err := cmd.AddExtensions(); err != nil {
		panic(fmt.Errorf("failed to add extensions: %w", err))
	}

	credsCmd := CredentialsCommand{Out: out}
	cmd.Set("credentials", "store").MustRunner(credsCmd.Store, &StoreCredentialsFlags{})

	logHook := newLoggerHook(&globals)
	kcHook := newKeychainHook(&globals)

	cmd.Set("config", "show").MustAppendPreHooks(cfgHook.Run, logHook)
	cmd.Set("credentials").MustAppendPreHooks(cfgHook.Run, logHook, kcHook)

	return cmd
}
