/*
Copyright The k3sm Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"crypto/tls"
	"errors"
	"log/slog"
	"testing"
	"time"

	"k3sm.io/k3sm/pkg/certs"
)

// TestRenewedCert walks a certificate through its life: it is replaced at two thirds of
// it, kept when it cannot be, and not shown once it has expired.
func TestRenewedCert(t *testing.T) {
	start := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	now := start
	clock := func() time.Time { return now }
	ca, err := certs.NewCAWithClock("test", clock)
	if err != nil {
		t.Fatal(err)
	}
	var failing error
	issued := 0
	c, err := newRenewedCert(func() (tls.Certificate, error) {
		if failing != nil {
			return tls.Certificate{}, failing
		}
		issued++
		certPEM, keyPEM, err := ca.IssueClient("test", nil, 89*time.Hour) // 90 with the hour before
		if err != nil {
			return tls.Certificate{}, err
		}
		return tls.X509KeyPair(certPEM, keyPEM)
	}, clock, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	broken := errors.New("broken")
	for _, step := range []struct {
		name   string
		at     time.Duration // after start
		fail   error
		issued int
		err    error
	}{
		{"fresh", 0, nil, 1, nil},
		{"just before two thirds", 59*time.Hour - time.Second, nil, 1, nil},
		{"at two thirds", 59 * time.Hour, nil, 2, nil},
		{"the new one is fresh", 60 * time.Hour, nil, 2, nil},
		{"the next cannot be issued", 120 * time.Hour, broken, 2, nil},
		{"and the last has expired", 149 * time.Hour, broken, 2, broken},
		{"it can again", 150 * time.Hour, nil, 3, nil},
	} {
		now, failing = start.Add(step.at), step.fail
		got, err := c.get()
		if !errors.Is(err, step.err) || (err == nil) != (got != nil) {
			t.Errorf("%s: get = %v, %v, want error %v", step.name, got != nil, err, step.err)
		}
		if issued != step.issued {
			t.Errorf("%s: %d certificates were issued, want %d", step.name, issued, step.issued)
		}
	}
}

// TestRenewedCertNeedsTheFirst holds that there is none without a first certificate.
func TestRenewedCertNeedsTheFirst(t *testing.T) {
	broken := errors.New("broken")
	for _, fail := range []error{broken, nil} {
		_, err := newRenewedCert(func() (tls.Certificate, error) { return tls.Certificate{}, fail }, time.Now, slog.New(slog.DiscardHandler))
		if err == nil || !errors.Is(err, fail) && fail != nil {
			t.Errorf("issuing with %v gave %v, want an error", fail, err)
		}
	}
}
