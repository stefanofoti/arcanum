// Command provider-mock runs the Google-compatible provider mock for the
// prototype. Clients are given as id:secret-file:redirect-uri[,redirect-uri...].
//
//	provider-mock -listen :8090 -issuer https://google-mock.proto.localhost \
//	  -client google-app1:/run/secrets/google_app1:https://arcanum.proto.localhost/v1/oauth/callback
package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/providermock"
)

type clientFlags []string

func (c *clientFlags) String() string     { return strings.Join(*c, ",") }
func (c *clientFlags) Set(v string) error { *c = append(*c, v); return nil }

func main() {
	listen := flag.String("listen", ":8090", "listen address")
	issuer := flag.String("issuer", "https://google-mock.proto.localhost", "issuer in ID tokens")
	var clients clientFlags
	flag.Var(&clients, "client", "client id:secret-file:redirect-uri[,redirect-uri...] (repeatable)")
	flag.Parse()

	var cs []providermock.Client
	for _, c := range clients {
		parts := strings.SplitN(c, ":", 3)
		if len(parts) != 3 {
			log.Fatalf("bad -client %q", c)
		}
		secret, err := os.ReadFile(parts[1])
		if err != nil {
			log.Fatal(err)
		}
		cs = append(cs, providermock.Client{ID: parts[0], Secret: strings.TrimSpace(string(secret)),
			RedirectURIs: strings.Split(parts[2], ",")})
	}
	m := providermock.New(*issuer, cs...)
	srv := &http.Server{Addr: *listen, Handler: m.Handler(), ReadHeaderTimeout: 5 * time.Second}
	log.Printf("provider mock listening on %s with %d clients", *listen, len(cs))
	log.Fatal(srv.ListenAndServe())
}
