package cmd

import (
	"context"
	"log/slog"
	"os"
	"os/exec"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"github.com/giantswarm/vm-manager/internal/runtime/proc"
)

const filteredExec = "exec-filtered"

// A transient service inherits its manager's filters. Start it through the
// same filter installation as serve, then exec the VM process in place so
// its PID, unit and credentials belong to the recorded process.
type filteredUnits struct {
	proc.Attacher
	binary string
}

func (u filteredUnits) Start(ctx context.Context, c proc.Cmd) (proc.Process, error) {
	path, err := exec.LookPath(c.Path)
	if err != nil {
		return nil, err
	}
	c.Path = u.binary
	c.Args = append([]string{filteredExec, "--", path}, c.Args...)
	return u.Attacher.Start(ctx, c)
}

func newFilteredExecCmd() *cobra.Command {
	return &cobra.Command{
		Use:    filteredExec + " PROGRAM [ARG...]",
		Hidden: true,
		Args:   cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := installSeccompFilter(slog.Default()); err != nil {
				return err
			}
			return unix.Exec(args[0], args, os.Environ()) // #nosec G204 -- the launcher's resolved executable and argv
		},
	}
}
