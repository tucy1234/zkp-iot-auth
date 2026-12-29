package session

import ps "zkpauth/proofsystem"

// Device holds the secret of one IoT device.
type Device struct {
	ID     string
	C      []byte // public registered value
	secret []byte // never sent
	prover ps.Prover
}

// NewDevice draws a new secret and computes the value for the registration.
func NewDevice(id string, p ps.Prover) (*Device, error) {
	k, err := p.NewSecret()
	if err != nil {
		return nil, err
	}
	return LoadDevice(id, k, p)
}

// LoadDevice creates a device with an existing secret.
func LoadDevice(id string, secret []byte, p ps.Prover) (*Device, error) {
	c, err := p.Commit(secret)
	if err != nil {
		return nil, err
	}
	return &Device{ID: id, C: c, secret: secret, prover: p}, nil
}

// Secret returns k so that the device can store it in its own memory.
func (d *Device) Secret() []byte { return d.secret }

// Answer computes t and the proof for a challenge.
func (d *Device) Answer(ch Challenge) (Response, error) {
	a, err := ps.Respond(d.prover, d.secret, d.C, ch.Nonce)
	if err != nil {
		return Response{}, err
	}
	return Response{ID: d.ID, Session: ch.Session, T: a.T, Proof: a.Proof}, nil
}
