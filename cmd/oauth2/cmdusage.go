// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

// Usage of oauth2
//
//	manage OAuth 2.0 client credentials and tokens
//
//	      login - perform an interactive CLI OAuth 2.0 login for a configured provider
//	credentials - manage OAuth 2.0 client credentials and tokens
//	     config - show the configuration, and its documentation.
//
// global flags: [--config=config.yaml --keychain-backend=auto --keychain-item= --log-file= --log-format=json --log-level=0 --log-source-code=false --log-tempfile=]
//
//	-config value
//	  YAML and .env configuration files as a comma-separated list; names without
//	  a directory are searched on the configuration search path (default
//	  config.yaml)
//	-keychain-backend value
//	  keychain backend to use: auto, macos, linux, aws-secrets, or file
//	-keychain-item string
//	  keychain item name or file path for storing key info
//	-log-file string
//	  log file path. If not specified logs are written to stderr, if set to -
//	  logs are written to stdout
//	-log-format string
//	  log format: text or json (default "json")
//	-log-level int
//	  logging level: 0=error, 1=warn, 2=info, 3=debug
//	-log-source-code
//	  include source code file and line number in logs
//	-log-tempfile string
//	  create a unique log file from this mktemp pattern, eg. myapp-XXXXXX.log,
//	  in the temporary directory unless the pattern includes a directory, which
//	  is created if needed. Mutually exclusive with log-file
package main
