// Command testidp runs the OpenID provider of internal/testidp for scripts
// and local development: a `vm-manager serve` started with the flags it
// prints trusts the id_tokens it writes. It is a test fixture, never part of
// an installation: the platform's identity provider is Dex.
//
//	go run ./hack/testidp -dir <dir> [-ip <address>] [-email <email>] [-ttl <duration>]
//
// <dir> receives ca.crt, token (an id_token for -email) and flags (the serve
// flags without --oauth-base-url, one per line). It serves until SIGINT or
// SIGTERM.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/giantswarm/vm-manager/internal/testidp"
)

func main() {
	dir := flag.String("dir", "", "directory for ca.crt, token and flags (required)")
	ip := flag.String("ip", "", "RFC 1918 address to listen on; empty picks one of this machine's")
	email := flag.String("email", "admin@vm-manager.test", "the signed-in person the token names")
	ttl := flag.Duration("ttl", 2*time.Hour, "how long the token is valid")
	flag.Parse()
	if *dir == "" {
		log.Fatal("-dir is required")
	}
	var addr net.IP
	if *ip != "" {
		if addr = net.ParseIP(*ip); addr == nil {
			log.Fatalf("-ip: %q is not an address", *ip)
		}
	}
	p, err := testidp.Start(addr, *dir)
	if err != nil {
		log.Fatal(err)
	}
	token, err := p.Token(*email, *ttl)
	if err != nil {
		log.Fatal(err)
	}
	for name, content := range map[string]string{"token": token, "flags": strings.Join(p.Flags(p.CAFile), "\n")} {
		if err := os.WriteFile(filepath.Join(*dir, name), []byte(content+"\n"), 0o600); err != nil {
			log.Fatal(err)
		}
	}
	fmt.Printf("issuer %s, client %s; token and flags in %s\n", p.Issuer, testidp.ClientID, *dir)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	_ = p.Close()
}
