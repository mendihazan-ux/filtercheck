// filtercheck is the local checking tool. In this first version it only
// performs a check when you run it by hand. It has no background mode, no
// server connection and sends nothing anywhere except the request to the
// address you gave (and, with -control, one DNS query to a public resolver).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/mendihazan-ux/filtercheck/internal/check"
	"github.com/mendihazan-ux/filtercheck/internal/rules"
)

const version = "0.1.0-dev"

const usage = `FilterCheck local tool

Usage:
  filtercheck check [flags] <domain-or-address>
  filtercheck version

Flags for check:
  -json            print the result as JSON (exactly what a future station would report)
  -control         also ask a public DNS-over-HTTPS resolver whether the domain exists
                   (sends the domain to that resolver; off by default)
  -rules <file>    provider fingerprint rules (default: built-in, currently empty)
  -timeout <dur>   overall timeout (default 15s)
  -v               also show the raw error text on this screen (never part of the JSON)

Only http/https, ports 80/443 and domain names are accepted. Only the domain is
checked: any path in the address is ignored.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		fmt.Println(version)
	case "check":
		os.Exit(runCheck(os.Args[2:]))
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

func runCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "")
	control := fs.Bool("control", false, "")
	rulesPath := fs.String("rules", "", "")
	timeout := fs.Duration("timeout", 15*time.Second, "")
	verbose := fs.Bool("v", false, "")
	// Go's flag package stops at the first non-flag; allow flags after the address too.
	var addr string
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		if addr != "" {
			fmt.Fprintln(os.Stderr, "only one address at a time")
			return 2
		}
		addr = fs.Arg(0)
		rest = fs.Args()[1:]
	}
	if addr == "" {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}

	set := rules.Default()
	if *rulesPath != "" {
		s, err := rules.Load(*rulesPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "cannot load rules:", err)
			return 2
		}
		set = s
	}

	res, err := check.Run(context.Background(), addr, check.Options{Timeout: *timeout, Control: *control, Rules: set})
	if err != nil {
		fmt.Fprintln(os.Stderr, "address not allowed:", err)
		return 2
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return 0
	}
	fmt.Printf("domain:     %s\n", res.Domain)
	fmt.Printf("verdict:    %s (confidence: %s)\n", res.Verdict, res.Confidence)
	fmt.Printf("reason:     %s\n", res.Reason)
	for i, h := range res.Hops {
		fmt.Printf("hop %d:      %s -> %s (stage: %s", i, h.Host, h.Outcome, h.Stage)
		if h.HTTPStatus != 0 {
			fmt.Printf(", HTTP %d", h.HTTPStatus)
		}
		fmt.Println(")")
		if h.TLSIssuer != "" {
			fmt.Printf("            certificate issuer: %s\n", h.TLSIssuer)
		}
		if *verbose && h.LocalError() != "" {
			fmt.Printf("            raw error: %s\n", h.LocalError())
		}
		if *verbose && h.LocalDetail() != "" {
			fmt.Printf("            page: %s\n", h.LocalDetail())
		}
	}
	if res.RuleID != "" {
		fmt.Printf("fingerprint: %s (%s)\n", res.RuleID, res.Provider)
	}
	if res.Control.Used {
		fmt.Printf("control:    available=%v\n", res.Control.Available)
	}
	return 0
}
