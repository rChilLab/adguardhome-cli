// fakedoh plays Quad9 or AGH in the integration tests: it answers every DoH query
// with 192.0.2.<octet> and logs the header and the message.
// Usage: fakedoh <octet> <address> [<certificate> <key>]
package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
)

func main() {
	last, err := strconv.Atoi(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	http.HandleFunc("POST /dns-query", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		i := 12
		name := ""
		for b[i] != 0 {
			name += string(b[i+1:i+1+int(b[i])]) + "."
			i += int(b[i]) + 1
		}
		fmt.Printf("%s %s realip=%q hdr=%v %x\n", name, r.Proto, r.Header.Get("X-Real-IP"), r.Header, b)
		b = append(b[:i+5:i+5], 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, byte(last))
		b[2], b[3], b[7], b[11] = 0x81, 0x80, 1, 0
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(b)
	})
	if len(os.Args) > 3 {
		log.Fatal(http.ListenAndServeTLS(os.Args[2], os.Args[3], os.Args[4], nil))
	}
	log.Fatal(http.ListenAndServe(os.Args[2], nil))
}
