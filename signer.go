package cloudkms

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/sha3"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"time"

	kms "cloud.google.com/go/kms/apiv1"
	kmspb "cloud.google.com/go/kms/apiv1/kmspb"
	gax "github.com/googleapis/gax-go/v2"
)

// kmsClient is the subset of kms.KeyManagementClient used by Signer.
type kmsClient interface {
	GetPublicKey(ctx context.Context, req *kmspb.GetPublicKeyRequest, opts ...gax.CallOption) (*kmspb.PublicKey, error)
	AsymmetricSign(ctx context.Context, req *kmspb.AsymmetricSignRequest, opts ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error)
}

// Signer implements crypto.Signer interface.
type Signer struct {
	keyPath     string
	client      kmsClient
	signTimeout time.Duration

	algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm

	pubKey crypto.PublicKey
}

func NewSigner(client *kms.KeyManagementClient, keyPath string) (*Signer, error) {
	return newSigner(client, keyPath)
}

func newSigner(client kmsClient, keyPath string) (*Signer, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// The format must be set explicitly: KMS rejects GetPublicKey for PQC
	// algorithms (e.g. ML-DSA) when it is unspecified.
	pubKeypb, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{
		Name:            keyPath,
		PublicKeyFormat: kmspb.PublicKey_PEM,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to get public key: %w", err)
	}

	pemBytes := pubKeypb.GetPublicKey().GetData()
	if len(pemBytes) == 0 {
		pemBytes = []byte(pubKeypb.GetPem())
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block from public key response")
	}
	pubKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	if params, ok := mldsaParameters(pubKeypb.Algorithm); ok {
		pk, ok := pubKey.(*mldsa.PublicKey)
		if !ok || pk.Parameters() != params {
			return nil, fmt.Errorf("public key does not match algorithm %s", pubKeypb.Algorithm)
		}
	}

	return &Signer{
		keyPath:     keyPath,
		client:      client,
		signTimeout: 15 * time.Second,
		algorithm:   pubKeypb.Algorithm,
		pubKey:      pubKey,
	}, nil
}

func (s *Signer) Public() crypto.PublicKey {
	return s.pubKey
}

// digestKind classifies the signing algorithm by how the digest/data should be prepared.
type digestKind int

const (
	digestKindSHA256 digestKind = iota
	digestKindSHA384
	digestKindSHA512
	digestKindRaw        // no pre-hashing; pass raw data to KMS
	digestKindMLDSA      // ML-DSA; pass raw data to KMS
	digestKindExternalMu // ML-DSA external-μ; pass μ to KMS
	digestKindUnknown
)

func (s *Signer) getDigestKind() digestKind {
	switch s.algorithm {
	case kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256,
		kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_3072_SHA256,
		kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_4096_SHA256,
		kmspb.CryptoKeyVersion_RSA_SIGN_PSS_2048_SHA256,
		kmspb.CryptoKeyVersion_RSA_SIGN_PSS_3072_SHA256,
		kmspb.CryptoKeyVersion_RSA_SIGN_PSS_4096_SHA256,
		kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256,
		kmspb.CryptoKeyVersion_EC_SIGN_SECP256K1_SHA256:
		return digestKindSHA256
	case kmspb.CryptoKeyVersion_EC_SIGN_P384_SHA384:
		return digestKindSHA384
	case kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_4096_SHA512,
		kmspb.CryptoKeyVersion_RSA_SIGN_PSS_4096_SHA512:
		return digestKindSHA512
	case kmspb.CryptoKeyVersion_EC_SIGN_ED25519,
		kmspb.CryptoKeyVersion_RSA_SIGN_RAW_PKCS1_2048,
		kmspb.CryptoKeyVersion_RSA_SIGN_RAW_PKCS1_3072,
		kmspb.CryptoKeyVersion_RSA_SIGN_RAW_PKCS1_4096,
		kmspb.CryptoKeyVersion_PQ_SIGN_SLH_DSA_SHA2_128S:
		return digestKindRaw
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87:
		return digestKindMLDSA
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87_EXTERNAL_MU:
		return digestKindExternalMu
	default:
		return digestKindUnknown
	}
}

func (s *Signer) HashFunc() crypto.Hash {
	switch s.getDigestKind() {
	case digestKindSHA256:
		return crypto.SHA256
	case digestKindSHA384:
		return crypto.SHA384
	case digestKindSHA512:
		return crypto.SHA512
	case digestKindRaw, digestKindMLDSA, digestKindExternalMu:
		// These algorithms handle hashing internally or use raw data; no pre-hashing required.
		// crypto.MLDSAMu is not returned for external-μ keys because it has no
		// hash implementation; Sign computes μ from the raw message instead.
		return crypto.Hash(0)
	default:
		return 0
	}
}

// Sign signs digest with the KMS key.
//
// For ML-DSA keys, digest is the raw message and opts follows the same
// conventions as [mldsa.PrivateKey.Sign]: opts may be nil, an
// [*mldsa.Options], or a [crypto.SignerOpts] whose HashFunc returns
// [crypto.MLDSAMu] to pass a pre-hashed μ. Context strings and pre-hashed μ
// are supported only by the *_EXTERNAL_MU algorithms.
func (s *Signer) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.signTimeout)
	defer cancel()

	var req *kmspb.AsymmetricSignRequest

	kind := s.getDigestKind()
	if kind == digestKindMLDSA || kind == digestKindExternalMu {
		if opts != nil {
			if h := opts.HashFunc(); h != 0 && h != crypto.MLDSAMu {
				return nil, fmt.Errorf("unsupported hash for ML-DSA: %v", h)
			}
		}
	}

	switch kind {
	case digestKindSHA256:
		req = &kmspb.AsymmetricSignRequest{
			Name:   s.keyPath,
			Digest: &kmspb.Digest{Digest: &kmspb.Digest_Sha256{Sha256: digest}},
		}
	case digestKindSHA384:
		req = &kmspb.AsymmetricSignRequest{
			Name:   s.keyPath,
			Digest: &kmspb.Digest{Digest: &kmspb.Digest_Sha384{Sha384: digest}},
		}
	case digestKindSHA512:
		req = &kmspb.AsymmetricSignRequest{
			Name:   s.keyPath,
			Digest: &kmspb.Digest{Digest: &kmspb.Digest_Sha512{Sha512: digest}},
		}
	case digestKindRaw:
		req = &kmspb.AsymmetricSignRequest{
			Name: s.keyPath,
			Data: digest,
		}
	case digestKindMLDSA:
		// AsymmetricSignRequest has no context field, so a context cannot
		// be honored without an external-μ key.
		if isMLDSAMu(opts) {
			return nil, errors.New("pre-hashed μ requires an *_EXTERNAL_MU key")
		}
		if mldsaContext(opts) != "" {
			return nil, errors.New("ML-DSA context requires an *_EXTERNAL_MU key")
		}
		req = &kmspb.AsymmetricSignRequest{
			Name: s.keyPath,
			Data: digest,
		}
	case digestKindExternalMu:
		mu := digest
		if isMLDSAMu(opts) {
			if len(mu) != 64 {
				return nil, fmt.Errorf("pre-hashed μ must be 64 bytes, got %d", len(mu))
			}
		} else {
			pk, ok := s.pubKey.(*mldsa.PublicKey)
			if !ok {
				return nil, fmt.Errorf("unexpected public key type %T", s.pubKey)
			}
			mu, err = computeMu(pk, digest, mldsaContext(opts))
			if err != nil {
				return nil, err
			}
		}
		req = &kmspb.AsymmetricSignRequest{
			Name:   s.keyPath,
			Digest: &kmspb.Digest{Digest: &kmspb.Digest_ExternalMu{ExternalMu: mu}},
		}
	default:
		return nil, fmt.Errorf("not implemented yet: %s", s.algorithm.String())
	}

	res, err := s.client.AsymmetricSign(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to sign: %w", err)
	}

	return res.GetSignature(), nil
}

func mldsaParameters(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) (mldsa.Parameters, bool) {
	switch alg {
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU:
		return mldsa.MLDSA44(), true
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU:
		return mldsa.MLDSA65(), true
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87_EXTERNAL_MU:
		return mldsa.MLDSA87(), true
	default:
		return mldsa.Parameters{}, false
	}
}

func isMLDSAMu(opts crypto.SignerOpts) bool {
	return opts != nil && opts.HashFunc() == crypto.MLDSAMu
}

func mldsaContext(opts crypto.SignerOpts) string {
	if o, ok := opts.(*mldsa.Options); ok && o != nil {
		return o.Context
	}
	return ""
}

// computeMu computes the ML-DSA message representative μ as defined in
// FIPS 204, Algorithm 2 and Algorithm 7, line 6.
func computeMu(pk *mldsa.PublicKey, msg []byte, context string) ([]byte, error) {
	if len(context) > 255 {
		return nil, errors.New("ML-DSA context too long")
	}
	tr := sha3.SumSHAKE256(pk.Bytes(), 64)

	h := sha3.NewSHAKE256()
	h.Write(tr)
	h.Write([]byte{0, byte(len(context))})
	h.Write([]byte(context))
	h.Write(msg)
	mu := make([]byte, 64)
	h.Read(mu)
	return mu, nil
}
