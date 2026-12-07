package cloudkms

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	kmspb "cloud.google.com/go/kms/apiv1/kmspb"
)

var mldsaAlgorithms = []struct {
	name       string
	algorithm  kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
	params     mldsa.Parameters
	externalMu bool
}{
	{"ML_DSA_44", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44, mldsa.MLDSA44(), false},
	{"ML_DSA_65", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65, mldsa.MLDSA65(), false},
	{"ML_DSA_87", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87, mldsa.MLDSA87(), false},
	{"ML_DSA_44_EXTERNAL_MU", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU, mldsa.MLDSA44(), true},
	{"ML_DSA_65_EXTERNAL_MU", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU, mldsa.MLDSA65(), true},
	{"ML_DSA_87_EXTERNAL_MU", kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87_EXTERNAL_MU, mldsa.MLDSA87(), true},
}

// newMLDSAFake returns a fake KMS backed by a real ML-DSA key. Like KMS, it
// accepts only Data for plain ML-DSA keys and only ExternalMu for external-μ keys.
func newMLDSAFake(t *testing.T, alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm, params mldsa.Parameters, externalMu bool) (*fakeKMSClient, *mldsa.PrivateKey) {
	t.Helper()
	sk, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(sk.PublicKey())
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	fake := &fakeKMSClient{
		pubKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		algorithm: alg,
	}
	fake.signFunc = func(req *kmspb.AsymmetricSignRequest) ([]byte, error) {
		if externalMu {
			mu := req.GetDigest().GetExternalMu()
			if len(mu) != 64 || req.Data != nil {
				return nil, errors.New("external-μ key requires a 64-byte external_mu digest")
			}
			return sk.Sign(nil, mu, crypto.MLDSAMu)
		}
		if req.Digest != nil {
			return nil, errors.New("ML-DSA key requires data")
		}
		return sk.Sign(nil, req.Data, nil)
	}
	return fake, sk
}

func TestMLDSA_NewSignerReturnsMLDSAPublicKey(t *testing.T) {
	for _, tt := range mldsaAlgorithms {
		t.Run(tt.name, func(t *testing.T) {
			fake, sk := newMLDSAFake(t, tt.algorithm, tt.params, tt.externalMu)
			s, err := newSigner(fake, "key")
			if err != nil {
				t.Fatalf("newSigner: %v", err)
			}
			if !sk.PublicKey().Equal(s.Public()) {
				t.Errorf("Public() = %T, want the KMS ML-DSA public key", s.Public())
			}
		})
	}
}

func TestMLDSA_NewSignerRejectsMismatchedParameters(t *testing.T) {
	fake, _ := newMLDSAFake(t, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65, mldsa.MLDSA44(), false)
	if _, err := newSigner(fake, "key"); err == nil {
		t.Fatal("newSigner succeeded with an ML-DSA-44 key reported as ML-DSA-65")
	}
}

func TestMLDSA_SignatureVerifies(t *testing.T) {
	msg := []byte("hello, world")
	for _, tt := range mldsaAlgorithms {
		t.Run(tt.name, func(t *testing.T) {
			fake, sk := newMLDSAFake(t, tt.algorithm, tt.params, tt.externalMu)
			s, err := newSigner(fake, "key")
			if err != nil {
				t.Fatalf("newSigner: %v", err)
			}

			for _, opts := range []crypto.SignerOpts{nil, crypto.Hash(0), &mldsa.Options{}} {
				sig, err := s.Sign(rand.Reader, msg, opts)
				if err != nil {
					t.Fatalf("Sign(opts=%#v): %v", opts, err)
				}
				if err := mldsa.Verify(sk.PublicKey(), msg, sig, nil); err != nil {
					t.Errorf("Verify(opts=%#v): %v", opts, err)
				}
			}
		})
	}
}

func TestMLDSA_ExternalMuSignatureWithContextVerifies(t *testing.T) {
	msg := []byte("hello, world")
	opts := &mldsa.Options{Context: "cloudkms-test"}
	for _, tt := range mldsaAlgorithms {
		if !tt.externalMu {
			continue
		}
		t.Run(tt.name, func(t *testing.T) {
			fake, sk := newMLDSAFake(t, tt.algorithm, tt.params, tt.externalMu)
			s, err := newSigner(fake, "key")
			if err != nil {
				t.Fatalf("newSigner: %v", err)
			}
			sig, err := s.Sign(rand.Reader, msg, opts)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if err := mldsa.Verify(sk.PublicKey(), msg, sig, opts); err != nil {
				t.Errorf("Verify with context: %v", err)
			}
			if err := mldsa.Verify(sk.PublicKey(), msg, sig, nil); err == nil {
				t.Error("signature verified without the context it was signed with")
			}
		})
	}
}

func TestMLDSA_ExternalMuPassesPrehashedMuThrough(t *testing.T) {
	fake, _ := newMLDSAFake(t, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU, mldsa.MLDSA65(), true)
	s, err := newSigner(fake, "key")
	if err != nil {
		t.Fatalf("newSigner: %v", err)
	}
	mu := bytes.Repeat([]byte{0xab}, 64)
	if _, err := s.Sign(rand.Reader, mu, crypto.MLDSAMu); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if got := fake.lastSignReq.GetDigest().GetExternalMu(); !bytes.Equal(got, mu) {
		t.Errorf("ExternalMu = %x, want %x", got, mu)
	}
}

func TestMLDSA_PlainKeyRejectsUnsupportedOpts(t *testing.T) {
	fake, _ := newMLDSAFake(t, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65, mldsa.MLDSA65(), false)
	s, err := newSigner(fake, "key")
	if err != nil {
		t.Fatalf("newSigner: %v", err)
	}
	tests := []struct {
		name string
		msg  []byte
		opts crypto.SignerOpts
	}{
		{"context", []byte("hello"), &mldsa.Options{Context: "ctx"}},
		{"MLDSAMu", make([]byte, 64), crypto.MLDSAMu},
		{"SHA256", make([]byte, 32), crypto.SHA256},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake.lastSignReq = nil
			if _, err := s.Sign(rand.Reader, tt.msg, tt.opts); err == nil {
				t.Error("Sign succeeded, want error")
			}
			if fake.lastSignReq != nil {
				t.Error("AsymmetricSign was called")
			}
		})
	}
}

func TestMLDSA_CreateCertificate(t *testing.T) {
	for _, tt := range mldsaAlgorithms {
		t.Run(tt.name, func(t *testing.T) {
			fake, _ := newMLDSAFake(t, tt.algorithm, tt.params, tt.externalMu)
			s, err := newSigner(fake, "key")
			if err != nil {
				t.Fatalf("newSigner: %v", err)
			}
			tmpl := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "test"},
				NotBefore:             time.Now(),
				NotAfter:              time.Now().Add(time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, s.Public(), s)
			if err != nil {
				t.Fatalf("CreateCertificate: %v", err)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatalf("ParseCertificate: %v", err)
			}
			if err := cert.CheckSignatureFrom(cert); err != nil {
				t.Errorf("CheckSignatureFrom: %v", err)
			}
		})
	}
}
