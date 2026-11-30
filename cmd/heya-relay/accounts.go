package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"heya-relay/cloud"
)

// accountsCmd: `heya-relay accounts [-dir DIR] [-json]` prints every cloud
// account, its sign-in methods and devices. Read only; safe next to the
// running server.
func accountsCmd(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("accounts", flag.ContinueOnError)
	dir := fs.String("dir", env("HEYA_CLOUD_DIR", "cloud"), "cloud data directory (ops.jsonl)")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rep, err := cloud.ReadReport(*dir)
	if err != nil {
		return err
	}
	if *asJSON {
		e := json.NewEncoder(out)
		e.SetIndent("", "  ")
		return e.Encode(rep)
	}
	bj := time.FixedZone("北京", 8*3600)
	at := func(t time.Time) string { return t.In(bj).Format("2006-01-02 15:04") }
	live := 0
	for _, a := range rep.Accounts {
		for _, d := range a.Devices {
			if d.Revoked == nil {
				live++
			}
		}
	}
	fmt.Fprintf(out, "%d 个账号，%d 台在用设备（%d 条记录，时间为北京时间）\n", len(rep.Accounts), live, rep.Ops)
	for _, a := range rep.Accounts {
		fmt.Fprintf(out, "\n%s  注册于 %s（%s 节点）\n", a.ID, at(a.Created), a.Region)
		for _, m := range a.Merged {
			fmt.Fprintf(out, "  并入账号  %s\n", m)
		}
		for _, i := range a.Identities {
			fmt.Fprintf(out, "  登录方式  %s\n", i)
		}
		for _, d := range a.Devices {
			what := d.Platform
			if d.Kind == cloud.KindHost {
				what = "pal"
			} else if what == "" {
				what = "客户端"
			}
			state := "在用"
			if d.Revoked != nil {
				state = "已移除 " + at(*d.Revoked)
			}
			last := "最近在线 未记录"
			if d.LastSeen != nil {
				last = "最近在线 " + at(*d.LastSeen)
			}
			fmt.Fprintf(out, "  设备  %-6s %s  加入 %s  %s  %s\n", what, d.Name, at(d.Added), state, last)
		}
	}
	return nil
}
