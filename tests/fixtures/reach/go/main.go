package main

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
)

func newKey() *rsa.PrivateKey {
	k, _ := rsa.GenerateKey(rand.Reader, 2048) // expect: rsa-keygen  reach: handler
	return k
}

func legacy(d []byte) [16]byte {
	return md5.Sum(d) // expect: weak-hash  reach: unreachable
}

func signHandler(w http.ResponseWriter, r *http.Request) {
	_ = newKey()
}

func main() {
	http.HandleFunc("/sign", signHandler)
}
