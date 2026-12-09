// Command harnessclient is a tiny Go net/http client used by the harness.
// Usage: harnessclient <url> <headers-json>   (prints one JSON line; no redirects; TLS verify off)
package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

type result struct {
	Status   int    `json:"status,omitempty"`
	Location string `json:"location,omitempty"`
	Debug    string `json:"debug,omitempty"`
	BodyHead string `json:"bodyHead,omitempty"`
	Error    string `json:"error,omitempty"`
}

func emit(r result) {
	b, _ := json.Marshal(r)
	fmt.Println(string(b))
}

func main() {
	if len(os.Args) < 3 {
		emit(result{Error: "usage: harnessclient <url> <headers-json>"})
		return
	}
	headers := map[string]string{}
	if err := json.Unmarshal([]byte(os.Args[2]), &headers); err != nil {
		emit(result{Error: "bad headers json"})
		return
	}
	c := &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // dev certs
	}
	req, err := http.NewRequest(http.MethodGet, os.Args[1], nil)
	if err != nil {
		emit(result{Error: err.Error()})
		return
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		emit(result{Error: err.Error()})
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	emit(result{Status: resp.StatusCode, Location: resp.Header.Get("Location"), Debug: resp.Header.Get("X-AB-Debug"), BodyHead: string(body)})
}
