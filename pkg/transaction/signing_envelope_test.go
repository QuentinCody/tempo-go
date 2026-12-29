package transaction

import (
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tempoxyz/tempo-go/pkg/signer"
)

type stubEnvelopeSigner struct {
	addr     common.Address
	keyType  uint8
	envelope []byte
}

func (s stubEnvelopeSigner) Address() common.Address                    { return s.addr }
func (s stubEnvelopeSigner) KeyType() uint8                             { return s.keyType }
func (s stubEnvelopeSigner) SignEnvelope(_ common.Hash) ([]byte, error) { return s.envelope, nil }

func newSignWithTestTx() *Tx {
	return &Tx{
		ChainID:              big.NewInt(42424),
		MaxPriorityFeePerGas: big.NewInt(1_000_000),
		MaxFeePerGas:         big.NewInt(2_000_000),
		Gas:                  21_000,
		Calls: []Call{
			{
				To:    addrPtr(common.HexToAddress("0x1234567890123456789012345678901234567890")),
				Value: big.NewInt(1),
				Data:  []byte{},
			},
		},
		NonceKey: big.NewInt(0),
		Nonce:    1,
	}
}

func TestSignTransactionWith_RejectsEmptyEnvelopes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		keyType uint8
	}{
		{name: "secp256k1", keyType: signer.KeyTypeSecp256k1},
		{name: "p256", keyType: signer.KeyTypeP256},
		{name: "webauthn", keyType: signer.KeyTypeWebAuthn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := newSignWithTestTx()
			stub := stubEnvelopeSigner{
				addr:     common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
				keyType:  tc.keyType,
				envelope: nil,
			}
			err := SignTransactionWith(tx, stub)
			require.Error(t, err, "expected SignTransactionWith to reject empty %s envelope without panicking", tc.name)
			assert.False(t, strings.Contains(err.Error(), "<nil>"), "error should not format <nil>: %v", err)
			assert.Nil(t, tx.Signature)
			assert.Equal(t, common.Address{}, tx.From)
		})
	}
}

func TestSignTransactionWith_RejectsMismatchedEnvelopes(t *testing.T) {
	secp, err := signer.NewSigner(testSenderKey)
	require.NoError(t, err)
	validSecpEnv, err := secp.SignEnvelope(common.Hash{1})
	require.NoError(t, err)
	require.Len(t, validSecpEnv, 65)

	// 65-byte secp256k1 envelopes whose first r byte equals 0x00, 0x01 (P256), or 0x02 (WebAuthn).
	secpWithP256LeadByte := append([]byte(nil), validSecpEnv...)
	secpWithP256LeadByte[0] = signer.SignatureTypeP256
	secpWithWebAuthnLeadByte := append([]byte(nil), validSecpEnv...)
	secpWithWebAuthnLeadByte[0] = signer.SignatureTypeWebAuthn
	secpWithZeroLeadByte := append([]byte(nil), validSecpEnv...)
	secpWithZeroLeadByte[0] = 0x00

	p256Env := make([]byte, 1+signer.P256SignatureLength)
	p256Env[0] = signer.SignatureTypeP256

	webAuthnEnv := make([]byte, 1+128)
	webAuthnEnv[0] = signer.SignatureTypeWebAuthn

	keychainEnv := make([]byte, 21+65)
	keychainEnv[0] = signer.SignatureTypeKeychainV2
	copy(keychainEnv[21:], validSecpEnv)

	cases := []struct {
		name          string
		keyType       uint8
		envelope      []byte
		wantErrSubstr string
	}{
		{
			name:     "secp256k1 signer returns p256 envelope",
			keyType:  signer.KeyTypeSecp256k1,
			envelope: p256Env,
		},
		{
			name:          "secp256k1 signer returns malformed envelope",
			keyType:       signer.KeyTypeSecp256k1,
			envelope:      []byte{0x99},
			wantErrSubstr: "unknown signature type prefix",
		},
		{
			name:     "p256 signer returns secp256k1 envelope",
			keyType:  signer.KeyTypeP256,
			envelope: validSecpEnv,
		},
		{
			name:     "p256 signer returns secp256k1 envelope starting with 0x01",
			keyType:  signer.KeyTypeP256,
			envelope: secpWithP256LeadByte,
		},
		{
			name:     "p256 signer returns secp256k1 envelope starting with 0x00",
			keyType:  signer.KeyTypeP256,
			envelope: secpWithZeroLeadByte,
		},
		{
			name:     "p256 signer returns webauthn envelope",
			keyType:  signer.KeyTypeP256,
			envelope: webAuthnEnv,
		},
		{
			name:     "p256 signer returns keychain envelope",
			keyType:  signer.KeyTypeP256,
			envelope: keychainEnv,
		},
		{
			name:     "webauthn signer returns secp256k1 envelope",
			keyType:  signer.KeyTypeWebAuthn,
			envelope: validSecpEnv,
		},
		{
			name:     "webauthn signer returns secp256k1 envelope starting with 0x02",
			keyType:  signer.KeyTypeWebAuthn,
			envelope: secpWithWebAuthnLeadByte,
		},
		{
			name:     "webauthn signer returns p256 envelope",
			keyType:  signer.KeyTypeWebAuthn,
			envelope: p256Env,
		},
	}

	// Valid envelopes matching each signer key type must still be accepted.
	for _, valid := range []struct {
		name     string
		keyType  uint8
		envelope []byte
		wantType string
	}{
		{name: "valid secp256k1", keyType: signer.KeyTypeSecp256k1, envelope: validSecpEnv, wantType: SignatureTypeSecp256k1},
		{name: "valid p256", keyType: signer.KeyTypeP256, envelope: p256Env, wantType: SignatureTypeP256},
		{name: "valid webauthn", keyType: signer.KeyTypeWebAuthn, envelope: webAuthnEnv, wantType: SignatureTypeWebAuthn},
	} {
		t.Run(valid.name, func(t *testing.T) {
			tx := newSignWithTestTx()
			addr := common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
			err := SignTransactionWith(tx, stubEnvelopeSigner{addr: addr, keyType: valid.keyType, envelope: valid.envelope})
			require.NoError(t, err)
			require.NotNil(t, tx.Signature)
			assert.Equal(t, valid.wantType, tx.Signature.Type)
			assert.Equal(t, addr, tx.From)
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx := newSignWithTestTx()
			stub := stubEnvelopeSigner{
				addr:     common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
				keyType:  tc.keyType,
				envelope: tc.envelope,
			}
			err := SignTransactionWith(tx, stub)
			require.Error(t, err, "expected SignTransactionWith to reject mismatched/empty envelope")
			if tc.wantErrSubstr != "" {
				assert.ErrorContains(t, err, tc.wantErrSubstr)
			}
			assert.False(t, strings.Contains(err.Error(), "<nil>"), "error should not format <nil>: %v", err)
			assert.Nil(t, tx.Signature, "tx.Signature must remain nil on error")
			assert.Equal(t, common.Address{}, tx.From, "tx.From must remain zero on error")
		})
	}
}
