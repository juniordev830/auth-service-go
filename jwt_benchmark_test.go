package main

import "testing"

func BenchmarkVerifyJWT(b *testing.B) {
	token, err := GenerateJWT("synthetic-user", "user", middlewareTestSecret)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		claim, err := VerifyJWT(token, middlewareTestSecret)
		if err != nil || claim.UserID != "synthetic-user" {
			b.Fatal("verification failed")
		}
	}
}
