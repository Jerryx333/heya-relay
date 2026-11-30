// heya-relay is the Heya relay server (docs/protocol.md「中转端」).
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"heya-relay/cloud"
	"heya-relay/relay"
)

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func main() {
	logger := log.New(os.Stderr, "", 0)
	if len(os.Args) > 1 && os.Args[1] == "accounts" {
		if err := accountsCmd(os.Args[2:], os.Stdout); err != nil {
			logger.Fatal(err)
		}
		return
	}
	s := &relay.Server{Accounts: &relay.Accounts{Path: env("HEYA_RELAY_ACCOUNTS", "accounts.json")}, Log: logger}
	if path := os.Getenv("HEYA_RELAY_DUMP"); path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			logger.Fatalf("dump: %v", err)
		}
		defer f.Close()
		s.Dump = f
		logger.Printf("dumping frame heads to %s", path)
	}
	if dir := os.Getenv("HEYA_RELAY_REPORTS"); dir != "" {
		s.Reports = &relay.Reports{Dir: dir, Log: logger}
		logger.Printf("keeping reports in %s", dir)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var api *cloud.API
	var seen *cloud.LastSeen
	if node := os.Getenv("HEYA_NODE"); node != "" {
		api, seen = startCloud(ctx, logger, cloud.NodeID(node), s)
	}
	handler := s.Handler()
	if api != nil {
		mux := http.NewServeMux()
		api.Register(mux)
		go api.Circle.RunPull(ctx, 5*time.Second) // pushing node only (HEYA_PEER_PUSH)
		go api.Circle.RunHere(ctx, time.Minute, logger.Printf)
		mux.Handle("/", handler)
		handler = mux
	}
	addr := env("HEYA_RELAY_LISTEN", "127.0.0.1:18790")
	srv := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	shut := make(chan struct{})
	go func() {
		defer close(shut)
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	logger.Printf("heya-relay listening on %s", addr)
	err := srv.ListenAndServe()
	if err == http.ErrServerClosed {
		<-shut // let in-flight requests finish (and touch) before the last flush
	}
	if ferr := seen.Flush(); ferr != nil {
		logger.Printf("lastseen: %v", ferr)
	}
	if api != nil {
		if ferr := api.Circle.FlushHere(); ferr != nil {
			logger.Printf("circle here: %v", ferr)
		}
	}
	if err != nil && err != http.ErrServerClosed {
		logger.Fatal(err)
	}
}

// secret reads a 0600 file named by an environment variable; empty when the
// variable is unset.
func secret(logger *log.Logger, name string) string {
	path := os.Getenv(name)
	if path == "" {
		return ""
	}
	st, err := os.Stat(path)
	if err != nil {
		logger.Fatalf("%s: %v", name, err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		logger.Fatalf("%s: %s must not be readable by others (chmod 600)", name, path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		logger.Fatalf("%s: %v", name, err)
	}
	return strings.TrimSpace(string(b))
}

// startCloud turns on the cloud account layer: the store, sign-in providers that are configured, the peer and v2.
func startCloud(ctx context.Context, logger *log.Logger, node cloud.NodeID, s *relay.Server) (*cloud.API, *cloud.LastSeen) {
	dir := env("HEYA_CLOUD_DIR", "cloud")
	store, err := cloud.Open(dir, node)
	if err != nil {
		logger.Fatal(err)
	}
	if store.Rebuilding() && os.Getenv("HEYA_CLOUD_REBUILD") != "1" {
		logger.Fatal("cloud: a rebuild from the peer did not finish; start again with HEYA_CLOUD_REBUILD=1")
	}
	cluster := secret(logger, "HEYA_CLUSTER_KEY_FILE")
	if len(cluster) < 32 {
		logger.Fatal("HEYA_CLUSTER_KEY_FILE: need a key of at least 32 characters, the same on both nodes")
	}
	auth := &cloud.Auth{Store: store, Node: node, ClusterKey: []byte(cluster), PublicURL: os.Getenv("HEYA_PUBLIC_URL"),
		StartGuard: time.Minute, Codes: map[string]cloud.CodeSender{}, OAuth: map[string]cloud.OAuthProvider{}}
	if from := os.Getenv("HEYA_RESEND_FROM"); from != "" {
		auth.Codes["email"] = &cloud.Resend{Key: secret(logger, "HEYA_RESEND_KEY_FILE"), From: from}
	}
	if n, _ := strconv.Atoi(os.Getenv("HEYA_DAILY_CODES")); n > 0 {
		auth.DailyCodes = n
	}
	if host := os.Getenv("HEYA_SMTP_HOST"); host != "" {
		port, _ := strconv.Atoi(env("HEYA_SMTP_PORT", "465"))
		auth.Codes["email"] = &cloud.SMTP{Host: host, Port: port, User: os.Getenv("HEYA_SMTP_USER"),
			Password: secret(logger, "HEYA_SMTP_PASSWORD_FILE"), From: os.Getenv("HEYA_SMTP_FROM")}
	}
	if id := os.Getenv("HEYA_GITHUB_CLIENT_ID"); id != "" {
		auth.OAuth["github"] = &cloud.GitHub{ClientID: id, ClientSecret: secret(logger, "HEYA_GITHUB_SECRET_FILE")}
	}
	if id := os.Getenv("HEYA_GOOGLE_CLIENT_ID"); id != "" {
		auth.OAuth["google"] = &cloud.Google{ClientID: id, ClientSecret: secret(logger, "HEYA_GOOGLE_SECRET_FILE")}
	}
	if len(auth.OAuth) > 0 && auth.PublicURL == "" {
		logger.Fatal("HEYA_PUBLIC_URL is needed for OAuth callbacks")
	}
	seen := cloud.LoadLastSeen(filepath.Join(dir, "lastseen.json"))
	seen.Live = s.LiveV2
	auth.Seen, s.Seen = seen, seen
	go seen.Run(ctx, time.Minute, logger.Printf)
	auth.Start()
	// HEYA_INVITES=required makes a new account need an invite code;
	// HEYA_ADMINS names the accounts (comma separated) that make invites and switch accounts off.
	auth.Invites = os.Getenv("HEYA_INVITES") == "required"
	// Apple's TestFlight reviewer signs in with a fixed code kept in a 0600 file.
	if email := os.Getenv("HEYA_REVIEW_EMAIL"); email != "" {
		subject, _, err := cloud.Normalize("email", email)
		code := strings.TrimSpace(secret(logger, "HEYA_REVIEW_CODE_FILE"))
		if err != nil || len(code) < cloud.ReviewCodeLen {
			logger.Fatalf("HEYA_REVIEW_EMAIL needs a valid email and HEYA_REVIEW_CODE_FILE a code of at least cloud.ReviewCodeLen (12) characters")
		}
		auth.ReviewEmail, auth.ReviewCode = subject, code
	}
	api := &cloud.API{Courses: &cloud.Courses{Dir: os.Getenv("HEYA_RELAY_COURSES"), LogDir: filepath.Join(dir, "course-downloads")}, Auth: auth, Online: s.Online, Log: logger.Printf, Admins: map[cloud.AccountID]bool{}, CircleHere: filepath.Join(dir, "circle-here.json")}
	for _, id := range strings.Split(os.Getenv("HEYA_ADMINS"), ",") {
		if id = strings.TrimSpace(id); id != "" {
			api.Admins[cloud.AccountID(id)] = true
		}
	}
	if path := os.Getenv("HEYA_NODES_FILE"); path != "" {
		if api.Nodes, err = os.ReadFile(path); err != nil {
			logger.Fatal(err)
		}
	}
	if url := os.Getenv("HEYA_PEER_URL"); url != "" {
		other := cloud.NodeID("intl")
		if node == "intl" {
			other = "cn"
		}
		peer := &cloud.Peer{Self: node, Other: other, URL: strings.TrimRight(url, "/"), Secret: []byte(secret(logger, "HEYA_PEER_SECRET_FILE")),
			Store: store, Push: os.Getenv("HEYA_PEER_PUSH") == "1", Log: logger.Printf}
		if len(peer.Secret) < 32 {
			logger.Fatal("HEYA_PEER_SECRET_FILE: need a secret of at least 32 characters")
		}
		if os.Getenv("HEYA_CLOUD_REBUILD") == "1" {
			ops, err := peer.FetchAll(ctx)
			if err == nil {
				err = store.Rebuild(ops)
			}
			if err != nil {
				logger.Fatalf("rebuild from %s: %v", url, err)
			}
			logger.Printf("rebuilt from %s: %d ops, epoch %d", url, len(ops), store.Epoch())
		}
		api.Peer = peer
		go peer.Run(ctx)
	}
	s.Cloud, s.Node = store, string(node)
	logger.Printf("cloud node %s: sign-in %v", node, auth.Methods())
	return api, seen
}
