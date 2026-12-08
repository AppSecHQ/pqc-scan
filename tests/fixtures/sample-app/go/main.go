package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
)

func main() {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	legacy := sha1.Sum([]byte("legacy"))
	digest := sha256.Sum256([]byte("current"))
	cfg := &tls.Config{MaxVersion: tls.VersionTLS12}
	fmt.Println(rsaKey.N, ecKey.X, legacy, digest, cfg.MaxVersion)
}
