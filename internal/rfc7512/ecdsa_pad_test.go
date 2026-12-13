package rfc7512

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"io"
	"testing"
)

// recordingSigner stands in for a PKCS #11 ECDSA key: it records the digest it
// was asked to sign and signs it the way an HSM applying raw CKM_ECDSA would
// (the leftmost N bits of the input are used, per FIPS 186-4 / SEC 1).
type recordingSigner struct {
	key *ecdsa.PrivateKey
	got []byte
}

func (s *recordingSigner) Public() crypto.PublicKey { return s.key.Public() }

func (s *recordingSigner) Sign(r io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	s.got = append([]byte(nil), digest...)
	return ecdsa.SignASN1(r, s.key, digest)
}

func TestECDSADigestPadding(t *testing.T) {
	msg := []byte("gokeyless pkcs11 ecdsa digest padding")
	d256 := sha256.Sum256(msg)
	d384 := sha512.Sum384(msg)
	d512 := sha512.Sum512(msg)

	digests := []struct {
		name   string
		digest []byte
		hash   crypto.Hash
	}{
		{"SHA256", d256[:], crypto.SHA256},
		{"SHA384", d384[:], crypto.SHA384},
		{"SHA512", d512[:], crypto.SHA512},
	}

	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		curveBytes := (curve.Params().BitSize + 7) / 8
		for _, d := range digests {
			t.Run(curve.Params().Name+"/"+d.name, func(t *testing.T) {
				key, err := ecdsa.GenerateKey(curve, rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				inner := &recordingSigner{key: key}
				signer := wrapECDSADigestPadding(inner)

				sig, err := signer.Sign(rand.Reader, d.digest, d.hash)
				if err != nil {
					t.Fatalf("Sign: %v", err)
				}

				// The token must never be handed a digest shorter than the curve
				// order's byte length (CloudHSM rejects it with CKR_FUNCTION_FAILED).
				wantLen := len(d.digest)
				if wantLen < curveBytes {
					wantLen = curveBytes
				}
				if len(inner.got) != wantLen {
					t.Fatalf("digest passed to token: got %d bytes, want %d", len(inner.got), wantLen)
				}

				// The signature must still verify against the ORIGINAL digest, i.e.
				// padding must not change the integer ECDSA derives from the hash.
				if !ecdsa.VerifyASN1(&key.PublicKey, d.digest, sig) {
					t.Fatal("signature does not verify against the original digest")
				}
			})
		}
	}
}

func TestECDSADigestPaddingLeavesOtherKeysAlone(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if got := wrapECDSADigestPadding(key); got != crypto.Signer(key) {
		t.Fatal("non-ECDSA signer should be returned unwrapped")
	}
}
