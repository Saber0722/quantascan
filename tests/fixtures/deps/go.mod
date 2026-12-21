module example.com/payments

go 1.22   // expect: tls-classical-kex

require (
	github.com/golang-jwt/jwt/v5 v5.2.1   // expect: crypto-dependency
	golang.org/x/crypto v0.31.0   // expect: crypto-dependency
	github.com/google/uuid v1.6.0
)
