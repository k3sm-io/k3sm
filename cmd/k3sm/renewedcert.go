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
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// renewedCert is a certificate of a process that may outlive it. It is issued anew at
// two thirds of its lifetime, when it is next asked for, and is safe for concurrent use.
type renewedCert struct {
	issue func() (tls.Certificate, error)
	now   func() time.Time
	log   *slog.Logger

	mu   sync.Mutex // guards cert and leaf
	cert *tls.Certificate
	leaf *x509.Certificate
}

// newRenewedCert issues the first certificate, and fails when that does.
func newRenewedCert(issue func() (tls.Certificate, error), now func() time.Time, log *slog.Logger) (*renewedCert, error) {
	c := &renewedCert{issue: issue, now: now, log: log}
	if err := c.renew(); err != nil {
		return nil, err
	}
	return c, nil
}

// renew replaces the certificate. The caller holds mu, or nobody else has c yet.
func (c *renewedCert) renew() error {
	cert, err := c.issue()
	if err != nil {
		return err
	}
	if len(cert.Certificate) == 0 {
		return errors.New("no certificate was issued")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse the issued certificate: %w", err)
	}
	c.cert, c.leaf = &cert, leaf
	return nil
}

// get returns the certificate to show now. One that cannot be replaced is shown until it
// expires, and each call tries again.
func (c *renewedCert) get() (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if now.Before(renewAt(c.leaf)) {
		return c.cert, nil
	}
	if err := c.renew(); err != nil {
		if now.After(c.leaf.NotAfter) {
			return nil, fmt.Errorf("renew the expired certificate of %s: %w", c.leaf.Subject.CommonName, err)
		}
		c.log.Error("a certificate is not renewed; the old one is used until it expires", "cn", c.leaf.Subject.CommonName, "not_after", c.leaf.NotAfter, "err", err)
	}
	return c.cert, nil
}

// renewAt is two thirds into the lifetime of leaf.
func renewAt(leaf *x509.Certificate) time.Time {
	return leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 3 * 2)
}
