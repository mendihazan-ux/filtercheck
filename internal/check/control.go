package check

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"time"
)

// queryControl asks a public DNS-over-HTTPS resolver whether host exists.
// It is only called when the user opted in with Options.Control. If the
// resolver cannot be reached (for example because a filter blocks it), the
// control is reported as unavailable and nothing is concluded from it.
func queryControl(ctx context.Context, host string, o *Options) Control {
	c := Control{Used: true}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	q := url.Values{"name": {host}, "type": {"A"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.controlURL+"?"+q.Encode(), nil)
	if err != nil {
		return c
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return c
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return c
	}
	var body struct {
		Status int `json:"Status"`
		Answer []struct {
			Type int `json:"type"`
		} `json:"Answer"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body) != nil {
		return c
	}
	c.Available = true
	var exists bool
	switch {
	case body.Status == 3: // NXDOMAIN
		exists = false
	case body.Status == 0 && len(body.Answer) > 0:
		exists = true
	default:
		c.Available = false // SERVFAIL, empty answer: say nothing
		return c
	}
	c.Exists = &exists
	return c
}
