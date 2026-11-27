package admin

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/service"
)

const usage = `usage: arcanum admin [-socket PATH] <command>

  status
  keys status
  release status
  release pause   [--caller C] --actor A --reason R
  release resume  [--caller C] --actor A --reason R
  connections revoke <id>      --actor A --reason R
  sync run                     --actor A --reason R

--actor is who acts and --reason a ticket or a sentence; both go to the audit log.`

// usageError is the help text as an error: it is printed as it is, not as a sentence.
type usageError struct{}

func (usageError) Error() string { return usage }

var errUsage error = usageError{}

// RunCLI runs one `arcanum admin` command and writes its result to out. No
// output carries a token: the service has no path that returns one.
func RunCLI(ctx context.Context, args []string, out io.Writer) error {
	global := flag.NewFlagSet("admin", flag.ContinueOnError)
	global.SetOutput(io.Discard)
	socket := global.String("socket", DefaultSocket, "admin socket")
	if err := global.Parse(args); err != nil {
		return errUsage
	}
	rest := global.Args()
	// The command words come first, then the flags.
	words := 0
	for words < len(rest) && !strings.HasPrefix(rest[words], "-") {
		words++
	}
	cmd, flags := rest[:words], rest[words:]
	fs := flag.NewFlagSet(strings.Join(cmd, " "), flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	actor := fs.String("actor", "", "who acts")
	reason := fs.String("reason", "", "ticket or sentence")
	caller := fs.String("caller", "", "one caller instead of the whole instance")
	if err := fs.Parse(flags); err != nil || fs.NArg() > 0 {
		return errUsage
	}
	c := Client{Socket: *socket}
	needsOperator := func() error {
		if *actor == "" || *reason == "" {
			return errors.New("--actor and --reason are required")
		}
		return nil
	}
	switch strings.Join(cmd, " ") {
	case "status":
		s, err := c.Status(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "version %s\nissuer %s\nactive master key v%d\nmaster key versions %v\n", s.Version, s.Issuer, s.ActiveMasterKey, s.MasterKeys)
	case "keys status":
		k, err := c.Keys(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "active master key v%d; loaded versions %v\n", k.Active, k.Loaded)
		for _, v := range k.Versions {
			fmt.Fprintf(out, "  v%d: %d row(s)\n", v.Version, v.Rows)
		}
		if k.Pending == 0 {
			fmt.Fprintln(out, "re-wrap: nothing left; a version with no rows can be retired")
		} else {
			fmt.Fprintf(out, "re-wrap: %d row(s) still to move to v%d\n", k.Pending, k.Active)
		}
	case "release status":
		p, err := c.Release(ctx)
		if err != nil {
			return err
		}
		printPauses(out, p)
	case "release pause", "release resume":
		if err := needsOperator(); err != nil {
			return err
		}
		var r *PauseResult
		var err error
		verb := "paused"
		if cmd[1] == "pause" {
			r, err = c.Pause(ctx, *caller, *actor, *reason)
		} else {
			r, err = c.Resume(ctx, *caller, *actor, *reason)
			verb = "resumed"
		}
		if err != nil {
			return err
		}
		scope := "the whole instance"
		if *caller != "" {
			scope = "caller " + *caller
		}
		if r.Changed {
			fmt.Fprintf(out, "release %s for %s\n", verb, scope)
		} else {
			fmt.Fprintf(out, "nothing changed: release for %s was already %s\n", scope, map[string]string{"paused": "paused", "resumed": "running"}[verb])
		}
		printPauses(out, r.Pauses)
	case "sync run":
		if err := needsOperator(); err != nil {
			return err
		}
		r, err := c.SyncRun(ctx, *actor, *reason)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "sync done\nlast one-minute check %s\nlast per-owner check %s\n", r.LastDisabledCheck.Format(time.RFC3339), r.LastFullCheck.Format(time.RFC3339))
	default:
		if len(cmd) == 3 && cmd[0] == "connections" && cmd[1] == "revoke" {
			if err := needsOperator(); err != nil {
				return err
			}
			if err := c.Revoke(ctx, cmd[2], *actor, *reason); err != nil {
				return err
			}
			fmt.Fprintf(out, "connection %s revoked at the provider and deleted\n", cmd[2])
			return nil
		}
		return errUsage
	}
	return nil
}

func printPauses(out io.Writer, p []service.PauseView) {
	if len(p) == 0 {
		fmt.Fprintln(out, "no release pause: tokens are released")
		return
	}
	for _, x := range p {
		fmt.Fprintf(out, "paused: %s since %s by %s (%s)\n", x.Scope, x.Since.Format(time.RFC3339), x.Actor, x.Reason)
	}
}
