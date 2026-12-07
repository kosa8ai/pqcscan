package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
)

func main() {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, _ = rsa.EncryptOAEP(nil, rand.Reader, &k.PublicKey, nil, nil)
	e, _ := ecdsa.GenerateKey(nil, rand.Reader)
	_, _, _ = ed25519.GenerateKey(rand.Reader)
	_, _ = ecdh.X25519().GenerateKey(rand.Reader)
	cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}}
	dk, _ := mlkem.GenerateKey768()
	_, _, _ = e, cfg, dk
}
