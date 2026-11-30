// heya-relay-probe opens one session to a host through the relay and sends one
// request, printing the status and body. It checks the path end to end without
// Heya: the host is pal, so an unsigned request comes back 401 from pal itself.
//
//	heya-relay-probe -info relay-info.json [-method GET] [-path /api/me]
//
// relay-info.json is what GET /api/relay returns: {url, account, host, key, token}.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"heya-relay/e2e"
)

func main() {
	infoPath := flag.String("info", "", "relay info JSON file")
	method := flag.String("method", "GET", "HTTP method")
	path := flag.String("path", "/api/me", "request path")
	list := flag.Bool("hosts", false, "only list the account's online hosts")
	flag.Parse()
	raw, err := os.ReadFile(*infoPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	var info struct{ URL, Account, Host, Key, Token string }
	if err := json.Unmarshal(raw, &info); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	key, err := base64.StdEncoding.DecodeString(info.Key)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bad key")
		os.Exit(2)
	}
	cfg := e2e.Config{URL: info.URL, Account: info.Account, Token: info.Token, Host: info.Host, HostKey: key}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if *list {
		hosts, err := e2e.ListHosts(ctx, cfg, nil)
		if err != nil {
			fmt.Fprintln(os.Stderr, "hosts:", err)
			os.Exit(1)
		}
		fmt.Printf("hosts online: %v\n", hosts)
		return
	}
	start := time.Now()
	conn, err := e2e.Dial(ctx, cfg, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dial:", err)
		os.Exit(1)
	}
	defer conn.Close()
	fmt.Printf("session up in %v, hosts online: %v\n", time.Since(start).Round(time.Millisecond), conn.Hosts)
	req, _ := http.NewRequestWithContext(ctx, *method, "https://pal"+*path, nil)
	t := time.Now()
	resp, err := conn.RoundTrip(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "request:", err)
		os.Exit(1)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	fmt.Printf("%d in %v: %s\n", resp.StatusCode, time.Since(t).Round(time.Millisecond), body)
}
