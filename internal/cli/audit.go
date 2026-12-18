package cli

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/api"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/client"
)

func auditCmd(a *App) *cobra.Command {
	c := &cobra.Command{Use: "audit", Short: "Recent tool calls", Args: cobra.NoArgs}
	var conn, tool string
	var limit int
	var follow bool
	tail := &cobra.Command{
		Use:   "tail",
		Short: "Show recent tool calls; --follow keeps printing new ones",
		Long: "Shows the gateway's most recent audit records (it keeps the last 2000 in memory; the audit " +
			"log file is the full record). --json prints one JSON record per line.",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if limit < 1 || limit > api.AuditMaxLimit {
				return usagef("--limit must be between 1 and %d", api.AuditMaxLimit)
			}
			q := url.Values{}
			if conn != "" {
				q.Set("connection", conn)
			}
			if tool != "" {
				q.Set("tool", tool)
			}
			q.Set("limit", strconv.Itoa(limit))
			var page api.AuditPage
			if err := a.call(cmd.Context(), "GET", client.Path("audit")+"?"+q.Encode(), nil, &page); err != nil {
				return err
			}
			if !a.jsonOut {
				fmt.Fprintf(a.Out, auditFormat, "TIME", "TOKEN", "TOOL", "TARGET", "OK", "MS", "ERROR")
			}
			if err := a.printAudit(page.Records); err != nil {
				return err
			}
			if !follow {
				return nil
			}
			q.Set("limit", strconv.Itoa(api.AuditMaxLimit))
			q.Set("wait", "30s")
			for {
				q.Set("after", strconv.FormatUint(page.Next, 10))
				if err := a.call(cmd.Context(), "GET", client.Path("audit")+"?"+q.Encode(), nil, &page); err != nil {
					if cmd.Context().Err() != nil {
						return nil
					}
					return err
				}
				if err := a.printAudit(page.Records); err != nil {
					return err
				}
			}
		},
	}
	f := tail.Flags()
	f.StringVar(&conn, "connection", "", "only calls on this connection")
	f.StringVar(&tool, "tool", "", "only calls of this tool")
	f.IntVar(&limit, "limit", 50, "how many recent records to show first")
	f.BoolVar(&follow, "follow", false, "keep printing new records until interrupted")
	c.AddCommand(tail)
	return c
}

const auditFormat = "%-19s  %-16s  %-20s  %-16s  %-3s  %6s  %s\n"

func (a *App) printAudit(recs []audit.Record) error {
	for _, r := range recs {
		if a.jsonOut {
			b, err := json.Marshal(r)
			if err != nil {
				return err
			}
			fmt.Fprintln(a.Out, string(b))
			continue
		}
		ok := "no"
		if v, _ := r.Attrs["ok"].(bool); v {
			ok = "yes"
		}
		ms := "-"
		if v, isNum := r.Attrs["duration_ms"].(float64); isNum {
			ms = strconv.FormatInt(int64(v), 10)
		}
		fmt.Fprintf(a.Out, auditFormat, r.Time.Local().Format(time.DateTime), orDash(r.Str("token")),
			orDash(r.Str("tool")), orDash(r.Str("target")), ok, ms, r.Str("error"))
	}
	return nil
}
