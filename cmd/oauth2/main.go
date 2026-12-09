// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"syscall"

	"cloudeng.io/cmdutil"
)

func run() int {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	cmdutil.HandleSignals(func() { cancel(cmdutil.ErrInterrupt) }, os.Interrupt, syscall.SIGTERM)

	err := createCLI(os.Stdout).Dispatch(ctx)
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if errors.Is(err, cmdutil.ErrInterrupt) || errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 130
	}
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	return 1
}

func main() {
	if code := run(); code != 0 {
		os.Exit(code)
	}
}
