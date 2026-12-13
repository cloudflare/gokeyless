package rfc7512

import (
	"crypto"
	"crypto/ecdsa"
	"io"
	"math/big"
)

// ecdsaDigestPadder wraps a PKCS #11 ECDSA signer so that the token is never
// handed a digest shorter than the curve order's byte length.
//
// Some tokens (AWS CloudHSM, for example) reject a raw CKM_ECDSA sign request
// whose input is shorter than the key size, e.g. a 32-byte SHA-256 digest with
// a P-384 key, failing with CKR_FUNCTION_FAILED. In TLS 1.2 the peer may pick
// any hash with ECDSA, so with such tokens every ecdsa_sha256 handshake fails
// for P-384 (and P-521) keys.
//
// ECDSA only uses the leftmost N bits of its input (N = bit length of the
// curve order), so the input can be widened to the curve's byte length without
// changing the integer the signature is computed over: the digest's value is
// shifted left by the number of spare bits and left-padded with zeros. The
// resulting signature is identical in meaning to one over the original digest.
type ecdsaDigestPadder struct {
	crypto.Signer
	orderBits  int
	curveBytes int
}

// wrapECDSADigestPadding returns signer unchanged unless it holds an ECDSA key,
// in which case short digests are padded before reaching the token.
func wrapECDSADigestPadding(signer crypto.Signer) crypto.Signer {
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok {
		return signer
	}
	orderBits := pub.Curve.Params().N.BitLen()
	return &ecdsaDigestPadder{
		Signer:     signer,
		orderBits:  orderBits,
		curveBytes: (orderBits + 7) / 8,
	}
}

func (p *ecdsaDigestPadder) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if len(digest) >= p.curveBytes {
		return p.Signer.Sign(rand, digest, opts)
	}
	// The token takes the leftmost orderBits of a curveBytes-long input. Shift the
	// digest left by the spare bits so those leftmost bits equal the digest value.
	e := new(big.Int).SetBytes(digest)
	e.Lsh(e, uint(8*p.curveBytes-p.orderBits))
	return p.Signer.Sign(rand, e.FillBytes(make([]byte, p.curveBytes)), opts)
}
