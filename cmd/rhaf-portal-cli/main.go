// Copyright 2026 The RHAF Portal Operator Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/spf13/pflag"
	"k8s.io/client-go/transport"

	"github.com/rhaf-ai/rhaf-portal-operator/internal/rhaf"
)

const (
	exitFailure = 1
	exitUsage   = 2
	exitAbsent  = 3
)

const help = `Test the Portal Core forward API.

Usage:
  rhaf-portal-cli list --core-url URL
  rhaf-portal-cli get NAME --core-url URL
  rhaf-portal-cli create NAME --core-url URL --address URL --namespace-base BASE
  rhaf-portal-cli replace NAME --core-url URL --address URL --namespace-base BASE

--core-url selects the Core management listener.
--insecure skips HTTPS certificate verification for disposable Core.
--address is an MCP endpoint reachable from Core.
--namespace-base is required for writes. Keep the same base when replacing.
Place flags before or after the command or forward name.

Examples:
  rhaf-portal-cli --core-url http://127.0.0.1:18080 list
  rhaf-portal-cli get demo --core-url http://127.0.0.1:18080
  rhaf-portal-cli create demo --core-url http://127.0.0.1:18080 --address http://mcp-fixture:8080/mcp --namespace-base demo
  rhaf-portal-cli replace demo --core-url http://127.0.0.1:18080 --address http://mcp-fixture-v2:8080/mcp --namespace-base demo

Exit codes: 0 success, 1 request or output failure, 2 invalid usage, 3 forward confirmed absent.
`

var errForwardAbsent = errors.New("forward is absent")

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return printHelp(stdout, stderr)
	}

	options, err := parseArgs(args)
	if errors.Is(err, pflag.ErrHelp) {
		return printHelp(stdout, stderr)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "rhaf-portal-cli: %v. Run rhaf-portal-cli --help for usage.\n", err)

		return exitUsage
	}

	command := options.command
	client, err := newClient(options)
	if err != nil {
		return reportFailure(stderr, command, err)
	}
	desired := options.forward
	if command == "get" {
		forward, err := client.Get(ctx, desired.Name)
		if err != nil {
			return reportFailure(stderr, command, err)
		}
		if forward == nil {
			return reportAbsent(stderr, desired.Name)
		}

		_, err = fmt.Fprintf(stdout, "Name: %q\nState: %s\nAddress: %q\nNamespace base: %q\n",
			forward.Name, forward.State, forward.Address, forward.NamespaceBase)

		return reportFailure(stderr, command, err)
	}

	switch command {
	case "list":
		err = list(ctx, stdout, client)
	case "create":
		err = client.Create(ctx, desired)
	case "replace":
		err = replace(ctx, client, desired)
		if errors.Is(err, errForwardAbsent) {
			return reportAbsent(stderr, desired.Name)
		}
	}
	if err == nil && command != "list" {
		_, err = fmt.Fprintf(stdout, "%s %q: %s\n", command, desired.Name, rhaf.StateActive)
	}

	return reportFailure(stderr, command, err)
}

func printHelp(stdout, stderr io.Writer) int {
	if _, err := io.WriteString(stdout, help); err != nil {
		_, _ = fmt.Fprintf(stderr, "rhaf-portal-cli: could not write help: %v. Check stdout or its redirection.\n", err)

		return exitFailure
	}

	return 0
}

func replace(ctx context.Context, client *rhaf.Client, desired rhaf.ForwardRequest) error {
	current, err := client.Get(ctx, desired.Name)
	if err != nil {
		return err
	}
	if current == nil {
		return errForwardAbsent
	}
	// Core already omits its lifecycle labels from the read response.
	desired.Labels = current.Labels
	desired.CredentialBindings = current.CredentialBindings

	err = client.Replace(ctx, desired)
	var status *rhaf.StatusError
	if !errors.As(err, &status) || status.Code != http.StatusNotFound {
		return err
	}
	// The forward can disappear after the first read. An item 404 alone
	// can also come from a missing route, so use Get's absence check again.
	current, readErr := client.Get(ctx, desired.Name)
	if readErr != nil {
		return fmt.Errorf("%w; could not verify absence: %w", err, readErr)
	}
	if current == nil {
		return errForwardAbsent
	}

	return err
}

func reportAbsent(stderr io.Writer, name string) int {
	_, _ = fmt.Fprintf(stderr, "rhaf-portal-cli: forward %q is absent. Use list to see existing forwards.\n", name)

	return exitAbsent
}

type commandOptions struct {
	command  string
	coreURL  string
	insecure bool
	forward  rhaf.ForwardRequest
}

func parseArgs(args []string) (commandOptions, error) {
	var options commandOptions
	desired := &options.forward
	flags := pflag.NewFlagSet("rhaf-portal-cli", pflag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&options.coreURL, "core-url", "", "Core management base URL")
	flags.BoolVar(&options.insecure, "insecure", false, "skip HTTPS certificate verification")
	flags.StringVar(&desired.Address, "address", "", "MCP endpoint address")
	flags.StringVar(&desired.NamespaceBase, "namespace-base", "", "namespace base")
	if err := flags.Parse(args); err != nil {
		return options, err
	}
	options.command = flags.Arg(0)
	switch options.command {
	case "":
		return options, errors.New("specify a command")
	case "help":
		return options, pflag.ErrHelp
	case "create", "replace":
		if strings.TrimSpace(desired.Address) == "" || strings.TrimSpace(desired.NamespaceBase) == "" {
			return options, errors.New("specify both --address and --namespace-base")
		}
	case "list", "get":
		if flags.Changed("address") || flags.Changed("namespace-base") {
			return options, errors.New("--address and --namespace-base are only valid for create and replace")
		}
	default:
		return options, fmt.Errorf("unknown command %q", options.command)
	}

	switch {
	case options.command == "list" && flags.NArg() != 1:
		return options, errors.New("list takes no forward name")
	case options.command != "list" && (flags.NArg() != 2 || flags.Arg(1) == ""):
		return options, errors.New("specify one forward name")
	}
	desired.Name = flags.Arg(1)

	return options, options.validateCoreURL()
}

func (options commandOptions) validateCoreURL() error {
	parsed, err := url.Parse(options.coreURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.Hostname() == "" || parsed.User != nil || strings.ContainsAny(options.coreURL, "?#") {
		return errors.New("set --core-url to an HTTP(S) management base URL without credentials, query, or fragment")
	}
	if options.insecure && parsed.Scheme != "https" {
		return errors.New("--insecure requires an HTTPS --core-url")
	}

	return nil
}

func newClient(options commandOptions) (*rhaf.Client, error) {
	if !options.insecure {
		return rhaf.New(options.coreURL, nil), nil
	}
	httpTransport, err := transport.New(&transport.Config{TLS: transport.TLSConfig{Insecure: true}})
	if err != nil {
		return nil, fmt.Errorf("configure HTTPS transport: %w", err)
	}

	return rhaf.New(options.coreURL, &http.Client{Transport: httpTransport}), nil
}

func list(ctx context.Context, stdout io.Writer, client *rhaf.Client) error {
	forwards, err := client.List(ctx)
	if err != nil {
		return err
	}
	if len(forwards) == 0 {
		_, err := fmt.Fprintln(stdout, "No forwards.")

		return err
	}
	slices.SortFunc(forwards, func(a, b rhaf.ForwardSummary) int {
		return strings.Compare(a.Name, b.Name)
	})
	const columnPadding = 2
	table := tabwriter.NewWriter(stdout, 0, 0, columnPadding, ' ', 0)
	_, _ = fmt.Fprintln(table, "NAME\tSTATE")
	for _, forward := range forwards {
		if _, err := fmt.Fprintf(table, "%q\t%s\n", forward.Name, forward.State); err != nil {
			return err
		}
	}

	return table.Flush()
}

func reportFailure(stderr io.Writer, command string, err error) int {
	if err == nil {
		return 0
	}
	hint := "Check --core-url and confirm the Core management listener serves the forward API."
	var status *rhaf.StatusError
	if (command == "create" || command == "replace") && errors.As(err, &status) {
		switch status.Code {
		case http.StatusBadRequest:
			hint = "Check the forward name, --address, and --namespace-base."
		case http.StatusAccepted, http.StatusConflict, http.StatusNotFound:
			hint = "Use list and get to inspect the forward state before retrying."
		case http.StatusBadGateway:
			if command == "replace" && status.Method == http.MethodPut {
				hint = "Check that Core can reach the MCP endpoint in --address and complete discovery."
			}
		}
	}
	_, _ = fmt.Fprintf(stderr, "rhaf-portal-cli: %s failed: %v. %s\n", command, err, hint)

	return exitFailure
}
