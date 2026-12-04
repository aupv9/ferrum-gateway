// Package main serves fixed HTTP/1.1 benchmark responses.
package main

import (
	"bytes"
	"flag"
	"log"
	"net/http"
	"path"
	"strconv"
	"time"
)

func main() {
	address := flag.String("listen", "127.0.0.1:9000", "HTTP listen address")
	delay := flag.Duration("delay", 0, "delay before sending a response")
	flag.Parse()
	if *delay < 0 {
		log.Fatal("response delay must be nonnegative")
	}

	bodies := map[string][]byte{
		"1k": bytes.Repeat([]byte("f"), 1<<10),
		"1m": bytes.Repeat([]byte("f"), 1<<20),
	}
	server := &http.Server{
		Addr:              *address,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			body, found := bodies[path.Base(request.URL.Path)]
			if request.Method != http.MethodGet || !found {
				http.NotFound(writer, request)
				return
			}

			if *delay > 0 {
				timer := time.NewTimer(*delay)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-request.Context().Done():
					return
				}
			}
			writer.Header().Set("Content-Type", "application/octet-stream")
			writer.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, _ = writer.Write(body)
		}),
	}
	log.Printf("benchmark upstream listening on %s", *address)
	log.Fatal(server.ListenAndServe())
}
