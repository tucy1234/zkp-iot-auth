package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"
)

// maxBody limits the size of a message, so that nobody can fill the memory.
const maxBody = 4 << 20

// Decision is the final message of a session.
type Decision struct {
	Accepted  bool   `json:"accepted"`
	DecidedBy string `json:"decided_by"` // for the experiment only
}

type request struct {
	ID string `json:"id"`
}

// Handler offers the gateway over HTTP.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /challenge", func(w http.ResponseWriter, r *http.Request) {
		var req request
		if !receive(w, r, &req) {
			return
		}
		ch, err := g.NewChallenge(req.ID)
		if err != nil {
			code := http.StatusInternalServerError
			if errors.Is(err, ErrSession) {
				code = http.StatusNotFound
			}
			http.Error(w, err.Error(), code)
			return
		}
		log.Printf("%s: nonce %x...", req.ID, ch.Nonce[:4])
		send(w, ch)
	})
	mux.HandleFunc("POST /response", func(w http.ResponseWriter, r *http.Request) {
		var resp Response
		if !receive(w, r, &resp) {
			return
		}
		start := time.Now()
		err := g.Handle(resp)
		took := time.Since(start).Round(10 * time.Microsecond)
		if err != nil {
			log.Printf("%q: REJECT by %s (%v)", resp.ID, Component(err), took)
		} else {
			log.Printf("%q: ACCEPT (%v)", resp.ID, took)
		}
		send(w, Decision{Accepted: err == nil, DecidedBy: Component(err)})
	})
	return mux
}

func receive(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(v); err != nil {
		http.Error(w, "malformed message", http.StatusBadRequest)
		return false
	}
	return true
}

func send(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("send: %v", err)
	}
}

// Client is the network side of the device.
type Client struct {
	URL  string
	HTTP http.Client
}

// Challenge asks the gateway for a nonce.
func (c *Client) Challenge(id string) (ch Challenge, err error) {
	return ch, c.post("/challenge", request{ID: id}, &ch)
}

// Send delivers an answer and returns the decision.
func (c *Client) Send(r Response) (d Decision, err error) {
	return d, c.post("/response", r, &d)
}

func (c *Client) post(path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	resp, err := c.HTTP.Post(c.URL+path, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return fmt.Errorf("gateway: %s: %s", resp.Status, bytes.TrimSpace(msg))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
