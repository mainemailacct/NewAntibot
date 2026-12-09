// Command qlib sends one HTTP/3 request with the quic-go client to a qcapture endpoint
// (used to capture the quic-go library profile; see edge/README.md).
//
//	qlib https://localhost:PORT/
package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/quic-go/quic-go/http3"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: qlib URL")
		os.Exit(2)
	}
	rt := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // loopback test endpoint only
	defer rt.Close()
	resp, err := (&http3Client{rt}).get(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "qlib:", err)
		os.Exit(1)
	}
	fmt.Println(resp)
}

type http3Client struct{ rt *http3.Transport }

func (c *http3Client) get(url string) (string, error) {
	resp, err := c.rt.RoundTrip(mustReq(url))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.Proto + " " + string(b), nil
}

func mustReq(url string) *http.Request {
	r, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		panic(err)
	}
	return r
}
