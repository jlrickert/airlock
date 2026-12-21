package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/vault"
	"github.com/jlrickert/airlock/internal/wire"
)

// serveBackup streams a consistent snapshot of the state file.
func (a admin) serveBackup(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/octet-stream")
	// The length is known up front, so a cut stream is an error for the
	// client, not a short file. A client that stops reading is given up
	// on, so it cannot hold the read transaction (and with it the store's
	// writes) forever.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(backupStall))
	pw := &deadlineWriter{w: w, rc: rc}
	if _, err := a.st.Backup(pw, func(n int64) {
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	}); err != nil {
		a.log.Error("backup failed", "err", err)
		panic(http.ErrAbortHandler)
	}
	a.log.Info("backup taken over the admin socket")
}

// backupStall is how long a backup stream may go without the client
// taking any of it.
const backupStall = time.Minute

// deadlineWriter moves the write deadline on after every write.
type deadlineWriter struct {
	w  io.Writer
	rc *http.ResponseController
}

func (d *deadlineWriter) Write(p []byte) (int, error) {
	n, err := d.w.Write(p)
	_ = d.rc.SetWriteDeadline(time.Now().Add(backupStall))
	return n, err
}

// writeBackup takes a backup into out: from the running daemon if there
// is one, else from the state file directly. It writes out.tmp, checks
// it, then renames it into place, so out is complete or absent.
func writeBackup(ctx context.Context, cfg *Config, out string, force bool) (int64, string, error) {
	if _, err := os.Stat(out); err == nil && !force {
		return 0, "", usagef("%s exists; use --force to replace it", out)
	}
	tmp := out + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- operator's path
	if err != nil {
		return 0, "", fmt.Errorf("%w (a leftover from an interrupted backup? remove it)", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	h := sha256.New()
	w := io.MultiWriter(f, h)
	c, err := DialAdmin(cfg.SocketPath())
	switch {
	case err == nil:
		err = c.Stream(ctx, "/backup", w)
	case errors.Is(err, ErrNotRunning):
		var st *store.Store
		if st, err = store.OpenReadOnly(cfg.DBPath()); err == nil {
			_, err = st.Backup(w, nil)
			_ = st.Close()
		}
	}
	if err != nil {
		return 0, "", err
	}
	if err := f.Sync(); err != nil {
		return 0, "", err
	}
	fi, err := f.Stat()
	if err != nil {
		return 0, "", err
	}
	if err := f.Close(); err != nil {
		return 0, "", err
	}
	if _, err := checkBackup(tmp); err != nil {
		return 0, "", fmt.Errorf("the backup does not check out: %w", err)
	}
	if err := os.Rename(tmp, out); err != nil {
		return 0, "", err
	}
	ok = true
	if d, err := os.Open(filepath.Dir(out)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return fi.Size(), hex.EncodeToString(h.Sum(nil)), nil
}

// checkBackup opens a backup read-only, checks it and counts what it holds.
func checkBackup(path string) (wire.Status, error) {
	st, err := store.OpenReadOnly(path)
	if err != nil {
		return wire.Status{}, err
	}
	defer st.Close()
	if err := st.Check(); err != nil {
		return wire.Status{}, err
	}
	return (&owner.Service{Store: st, Vault: &vault.State{}}).Status()
}

func backupCmd(loadCfg func() (*Config, error), stdio IO) *cobra.Command {
	c := &cobra.Command{Use: "backup", Short: "Back up the state file", Args: cobra.NoArgs}

	var out string
	var force bool
	create := &cobra.Command{
		Use:   "create",
		Short: "Write a consistent copy of the state file",
		Long: "Writes a copy of the state file as of one moment, from the running daemon over its admin socket " +
			"or, when none runs, from the file itself. Secrets in it stay encrypted under the vault key: keep the " +
			"key apart from the backups. The copy is checked before it is put in place.\n\n" +
			"To restore: stop airlockd, copy the backup to STATE_DIR/airlock.db with mode 0600 and owner " +
			"airlockd runs as, and start it again with the same vault key.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadCfg()
			if err != nil {
				return err
			}
			n, sum, err := writeBackup(cmd.Context(), cfg, out, force)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdio.Out, "%s  %s\n", sum, out)
			fmt.Fprintf(stdio.Err, "backup written: %s (%d bytes)\n", out, n)
			return nil
		},
	}
	create.Flags().StringVar(&out, "out", "", "file to write (required)")
	create.Flags().BoolVar(&force, "force", false, "replace the file if it exists")
	_ = create.MarkFlagRequired("out")
	c.AddCommand(create)

	var in string
	check := &cobra.Command{
		Use:   "check",
		Short: "Check that a backup is a complete state file",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			st, err := checkBackup(in)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdio.Out, "backup ok: %d scripts, %d connections, %d credentials, %d tokens; vault %s\n",
				st.Scripts, st.Connections, st.Credentials, st.Tokens, st.Vault.KDF)
			return nil
		},
	}
	check.Flags().StringVar(&in, "in", "", "backup file (required)")
	_ = check.MarkFlagRequired("in")
	c.AddCommand(check)
	return c
}
