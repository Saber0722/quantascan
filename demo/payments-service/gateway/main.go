package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"net/http"
)

func deviceKey() *ecdsa.PrivateKey {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return k
}

func enroll(w http.ResponseWriter, r *http.Request) {
	_ = deviceKey()
	w.WriteHeader(http.StatusCreated)
}

func main() {
	srv := &http.Server{
		Addr: ":8443",
		TLSConfig: &tls.Config{
			MinVersion:       tls.VersionTLS10,
			CurvePreferences: []tls.CurveID{tls.CurveP256},
		},
	}
	http.HandleFunc("/enroll", enroll)
	_ = srv.ListenAndServeTLS("certs/gateway.crt", "certs/gateway.key")
}
