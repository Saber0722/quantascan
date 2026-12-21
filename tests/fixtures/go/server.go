package main

import (
	"crypto"
	"crypto/des"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	ed "crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/ssh"
)

// rsa.GenerateKey(rand.Reader, 1024) in a comment is not reported.
const doc = "ecdsa.GenerateKey is only mentioned in this string"

func keys() {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)                // expect: rsa-keygen
	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)  // expect: ecdsa-signature
	_, sk, _ := ed.GenerateKey(rand.Reader)                    // expect: eddsa-signature
	xk, _ := ecdh.X25519().GenerateKey(rand.Reader)            // expect: xdh-key-agreement
	pk, _ := ecdh.P256().GenerateKey(rand.Reader)              // expect: ecdh-key-agreement
	var params dsa.Parameters
	_ = dsa.GenerateParameters(&params, rand.Reader, dsa.L2048N256) // expect: dsa-signature
	out, _ := curve25519.X25519(make([]byte, 32), curve25519.Basepoint) // expect: xdh-key-agreement
	_, _, _, _, _, _ = rk, ek, sk, xk, pk, out
}

func ops(k *rsa.PrivateKey, digest []byte) {
	_, _ = rsa.SignPSS(rand.Reader, k, crypto.SHA256, digest, nil)          // expect: rsa-signature
	_, _ = rsa.EncryptOAEP(sha256.New(), rand.Reader, &k.PublicKey, digest, nil) // expect: rsa-encryption
	_ = md5.Sum(digest)  // expect: weak-hash
	_ = sha1.New()       // expect: weak-hash
	_ = sha256.Sum256(digest)
	_, _ = des.NewTripleDESCipher(make([]byte, 24)) // expect: weak-symmetric
	_, _ = rc4.NewCipher(make([]byte, 16))          // expect: weak-symmetric
}

func token() *jwt.Token {
	_ = jwt.SigningMethodHS256
	return jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{}) // expect: jwt-classical-alg
}

func sshAlgos() []string {
	return []string{ssh.KeyAlgoRSA, ssh.KeyAlgoED25519} // expect: ssh-classical, ssh-classical
}

func tlsConfig() *tls.Config {
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS10,                              // expect: tls-legacy-version
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}, // expect: tls-classical-kex
		CipherSuites:     []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}, // expect: tls-classical-kex
	}
	return cfg
}

func describe(id tls.CurveID) string {
	if id == tls.CurveP384 {
		return "P-384"
	}
	return "other"
}
