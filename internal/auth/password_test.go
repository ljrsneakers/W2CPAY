package auth

import (
	"errors"
	"strings"
	"testing"
)

func TestHashAndVerifyPassword(t *testing.T) {
	password := []byte("a-long-random-admin-password")
	hash, err := HashPasswordWithParams(password, Argon2Params{
		Memory:      19 * 1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(hash, string(password)) {
		t.Fatal("hash contains plaintext password")
	}
	ok, err := VerifyPassword(password, hash)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword() = %v, %v", ok, err)
	}
	ok, err = VerifyPassword([]byte("incorrect-password"), hash)
	if err != nil || ok {
		t.Fatalf("wrong password VerifyPassword() = %v, %v", ok, err)
	}
}

func TestPasswordPolicyAndHashBounds(t *testing.T) {
	if _, err := HashPassword([]byte("short")); err == nil {
		t.Fatal("expected short password error")
	}
	malicious := "$argon2id$v=19$m=4294967295,t=3,p=2$c2FsdHNhbHRzYWx0c2FsdA$a2V5a2V5a2V5a2V5a2V5aw"
	if _, err := VerifyPassword([]byte("some-password"), malicious); err == nil {
		t.Fatal("expected parameter bounds error")
	}

	for _, maliciousEnvelope := range []string{
		"$argon2id$v=19$m=131073,t=3,p=2$c2FsdHNhbHRzYWx0c2FsdA$a2V5a2V5a2V5a2V5a2V5aw",
		"$argon2id$v=19$m=65536,t=7,p=2$c2FsdHNhbHRzYWx0c2FsdA$a2V5a2V5a2V5a2V5a2V5aw",
		"$argon2id$v=19$m=65536,t=3,p=5$c2FsdHNhbHRzYWx0c2FsdA$a2V5a2V5a2V5a2V5a2V5aw",
	} {
		if _, err := VerifyPassword(
			[]byte("some-password"),
			maliciousEnvelope,
		); !errors.Is(err, ErrInvalidHash) {
			t.Fatalf("unsafe PHC envelope error = %v", err)
		}
	}
}
