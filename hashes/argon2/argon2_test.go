package argon2_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/ColtonProvias/gopasslib/hashes/argon2"
	pb "github.com/ColtonProvias/gopasslib/proto"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"
)

func TestProtoSerialization(t *testing.T) {
	for _, test := range []struct {
		name string
		msg  *pb.PasswordArgon2
	}{
		{
			name: "variant id",
			msg: &pb.PasswordArgon2{
				Hash:      []byte("abc123"),
				Salt:      []byte("1234"),
				Threads:   1,
				MemoryKib: 2,
				Time:      3,
				Variant:   pb.PasswordArgon2_VARIANT_ID,
				Version:   0x13,
			},
		},
		{
			name: "variant i",
			msg: &pb.PasswordArgon2{
				Hash:      []byte("abc123"),
				Salt:      []byte("1234"),
				Threads:   1,
				MemoryKib: 2,
				Time:      3,
				Variant:   pb.PasswordArgon2_VARIANT_I,
				Version:   0x13,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			h, err := argon2.New(argon2.Params{})
			if err != nil {
				t.Fatalf("argon2.New() failed: %v", err)
			}

			loaded, err := h.FromMessage(test.msg)
			if err != nil {
				t.Fatalf("FromMessage() failed: %v", err)
			}

			got := loaded.ProtoMessage()
			if diff := cmp.Diff(test.msg, got, protocmp.Transform()); diff != "" {
				t.Errorf("ProtoMessage() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestProtoValidation(t *testing.T) {
	for _, test := range []struct {
		name    string
		in      *pb.PasswordArgon2
		wantErr error
	}{
		{
			name: "default",
			in: &pb.PasswordArgon2{
				Variant:   pb.PasswordArgon2_VARIANT_ID,
				MemoryKib: 64 * 1024,
				Time:      1,
				Threads:   4,
				Hash:      []byte("0123456789"),
				Salt:      []byte("1234"),
				Version:   0x13,
			},
			wantErr: nil,
		},
		{
			name: "bad variant",
			in: &pb.PasswordArgon2{
				Variant:   pb.PasswordArgon2_VARIANT_UNDEFINED,
				MemoryKib: 64 * 1024,
				Time:      1,
				Threads:   4,
				Hash:      []byte("0123456789"),
				Salt:      []byte("1234"),
				Version:   0x13,
			},
			wantErr: argon2.ErrInvalid,
		},
		{
			name: "unknown variant",
			in: &pb.PasswordArgon2{
				Variant:   pb.PasswordArgon2_Variant(99),
				MemoryKib: 64 * 1024,
				Time:      1,
				Threads:   4,
				Hash:      []byte("0123456789"),
				Salt:      []byte("1234"),
				Version:   0x13,
			},
			wantErr: argon2.ErrInvalid,
		},
		{
			name: "threads overflow",
			in: &pb.PasswordArgon2{
				Variant:   pb.PasswordArgon2_VARIANT_ID,
				MemoryKib: 64 * 1024,
				Time:      1,
				Threads:   256,
				Hash:      []byte("0123456789"),
				Salt:      []byte("1234"),
				Version:   0x13,
			},
			wantErr: argon2.ErrInvalid,
		},
		{
			name: "bad memory",
			in: &pb.PasswordArgon2{
				Variant:   pb.PasswordArgon2_VARIANT_ID,
				MemoryKib: 0,
				Time:      1,
				Threads:   4,
				Hash:      []byte("0123456789"),
				Salt:      []byte("1234"),
				Version:   0x13,
			},
			wantErr: argon2.ErrInvalid,
		},
		{
			name: "bad threads",
			in: &pb.PasswordArgon2{
				Variant:   pb.PasswordArgon2_VARIANT_ID,
				MemoryKib: 64 * 1024,
				Time:      1,
				Threads:   0,
				Hash:      []byte("0123456789"),
				Salt:      []byte("1234"),
				Version:   0x13,
			},
			wantErr: argon2.ErrInvalid,
		},
		{
			name: "bad time",
			in: &pb.PasswordArgon2{
				Variant:   pb.PasswordArgon2_VARIANT_ID,
				MemoryKib: 64 * 1024,
				Time:      0,
				Threads:   4,
				Hash:      []byte("0123456789"),
				Salt:      []byte("1234"),
				Version:   0x13,
			},
			wantErr: argon2.ErrInvalid,
		},
		{
			name: "bad hash",
			in: &pb.PasswordArgon2{
				Variant:   pb.PasswordArgon2_VARIANT_ID,
				MemoryKib: 64 * 1024,
				Time:      1,
				Threads:   4,
				Hash:      nil,
				Salt:      []byte("1234"),
				Version:   0x13,
			},
			wantErr: argon2.ErrInvalid,
		},
		{
			name: "bad salt",
			in: &pb.PasswordArgon2{
				Variant:   pb.PasswordArgon2_VARIANT_ID,
				MemoryKib: 64 * 1024,
				Time:      1,
				Threads:   4,
				Hash:      []byte("0123456789"),
				Salt:      nil,
				Version:   0x13,
			},
			wantErr: argon2.ErrInvalid,
		},
		{
			name: "bad version",
			in: &pb.PasswordArgon2{
				Variant:   pb.PasswordArgon2_VARIANT_ID,
				MemoryKib: 64 * 1024,
				Time:      1,
				Threads:   4,
				Hash:      []byte("0123456789"),
				Salt:      []byte("1234"),
				Version:   0x12,
			},
			wantErr: argon2.ErrInvalid,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			h, err := argon2.New(argon2.Params{})
			if err != nil {
				t.Fatalf("argon2.New() failed: %v", err)
			}
			_, err = h.FromMessage(test.in)
			if !errors.Is(err, test.wantErr) {
				t.Errorf("h.FromMessage() err = %v, want %v", err, test.wantErr)
			}
		})
	}
}
func TestHashAndVerify(t *testing.T) {
	for _, test := range []struct {
		name    string
		variant argon2.Variant
	}{
		{
			name:    "variant i",
			variant: argon2.VariantI,
		},
		{
			name:    "variant id",
			variant: argon2.VariantID,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			password := []byte("test-password")

			h, err := argon2.New(argon2.Params{
				Variant:    test.variant,
				HashLength: 32,
				SaltLength: 16,
				Time:       2,
				MemoryKiB:  64,
				Threads:    2,
			})
			if err != nil {
				t.Fatalf("argon2.New() failed: %v", err)
			}

			hashed, err := h.Hash(ctx, password)
			if err != nil {
				t.Fatalf("Hash() failed: %v", err)
			}

			if err := hashed.Verify(ctx, password); err != nil {
				t.Errorf("Verify() with correct password failed: %v", err)
			}

			err = hashed.Verify(ctx, []byte("incorrect-password"))
			if !errors.Is(err, argon2.ErrPasswordMismatch) {
				t.Errorf("Verify() err = %v, want %v", err, argon2.ErrPasswordMismatch)
			}

			msg := hashed.ProtoMessage()

			if got := len(msg.GetHash()); got != 32 {
				t.Errorf("hash length = %d, want 32", got)
			}

			if got := len(msg.GetSalt()); got != 16 {
				t.Errorf("salt length = %d, want 16", got)
			}
		})
	}
}
func TestRandomSalt(t *testing.T) {
	ctx := context.Background()
	password := []byte("test-password")

	h, err := argon2.New(argon2.Params{
		Variant:    argon2.VariantID,
		HashLength: 32,
		SaltLength: 16,
		Time:       1,
		MemoryKiB:  64,
		Threads:    2,
	})
	if err != nil {
		t.Fatalf("argon2.New() failed: %v", err)
	}

	first, err := h.Hash(ctx, password)
	if err != nil {
		t.Fatalf("first Hash() failed: %v", err)
	}

	second, err := h.Hash(ctx, password)
	if err != nil {
		t.Fatalf("second Hash() failed: %v", err)
	}

	firstMsg := first.ProtoMessage()
	secondMsg := second.ProtoMessage()

	if bytes.Equal(firstMsg.GetSalt(), secondMsg.GetSalt()) {
		t.Error("Hash() generated identical salts")
	}

	if bytes.Equal(firstMsg.GetHash(), secondMsg.GetHash()) {
		t.Error("Hash() generated identical hashes")
	}

	if err := first.Verify(ctx, password); err != nil {
		t.Errorf("first Verify() failed: %v", err)
	}

	if err := second.Verify(ctx, password); err != nil {
		t.Errorf("second Verify() failed: %v", err)
	}
}
func TestVerifyWithDifferentHasher(t *testing.T) {
	ctx := context.Background()
	password := []byte("test-password")

	original, err := argon2.New(argon2.Params{
		Variant:    argon2.VariantI,
		HashLength: 32,
		SaltLength: 16,
		Time:       1,
		MemoryKiB:  64,
		Threads:    1,
	})
	if err != nil {
		t.Fatalf("original argon2.New() failed: %v", err)
	}

	hashed, err := original.Hash(ctx, password)
	if err != nil {
		t.Fatalf("Hash() failed: %v", err)
	}

	msg := hashed.ProtoMessage()

	updated, err := argon2.New(argon2.Params{
		Variant:    argon2.VariantID,
		HashLength: 64,
		SaltLength: 32,
		Time:       3,
		MemoryKiB:  128,
		Threads:    2,
	})
	if err != nil {
		t.Fatalf("updated argon2.New() failed: %v", err)
	}

	loaded, err := updated.FromMessage(msg)
	if err != nil {
		t.Fatalf("FromMessage() failed: %v", err)
	}

	if err := loaded.Verify(ctx, password); err != nil {
		t.Errorf("Verify() with correct password failed: %v", err)
	}

	err = loaded.Verify(ctx, []byte("incorrect-password"))
	if !errors.Is(err, argon2.ErrPasswordMismatch) {
		t.Errorf("Verify() err = %v, want %v", err, argon2.ErrPasswordMismatch)
	}

	if diff := cmp.Diff(msg, loaded.ProtoMessage(), protocmp.Transform()); diff != "" {
		t.Errorf("ProtoMessage() mismatch (-want +got):\n%s", diff)
	}
}
func TestNewValidation(t *testing.T) {
	for _, test := range []struct {
		name    string
		params  argon2.Params
		wantErr error
	}{
		{
			name:    "default parameters",
			params:  argon2.Params{},
			wantErr: nil,
		},
		{
			name: "unsupported variant",
			params: argon2.Params{
				Variant: argon2.Variant(99),
			},
			wantErr: argon2.ErrInvalid,
		},
		{
			name: "excessive threads",
			params: argon2.Params{
				Threads: 256,
			},
			wantErr: argon2.ErrInvalid,
		},
		{
			name: "insufficient memory",
			params: argon2.Params{
				MemoryKiB: 16,
				Threads:   4,
			},
			wantErr: argon2.ErrInvalid,
		},
		{
			name: "minimum valid memory",
			params: argon2.Params{
				MemoryKiB: 32,
				Threads:   4,
			},
			wantErr: nil,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			h, err := argon2.New(test.params)

			if !errors.Is(err, test.wantErr) {
				t.Fatalf("argon2.New() err = %v, want %v", err, test.wantErr)
			}

			if test.wantErr != nil && h != nil {
				t.Error("argon2.New() returned a hasher for invalid parameters")
			}

			if test.wantErr == nil && h == nil {
				t.Error("argon2.New() returned a nil hasher for valid parameters")
			}
		})
	}
}
func TestNewOverflowValidation(t *testing.T) {
	maxUint32 := uint64(1<<32 - 1)

	if uint64(^uint(0)) <= maxUint32 {
		t.Skip("uint32 overflow tests require a 64-bit architecture")
	}

	overflow := uint(maxUint32 + 1)

	for _, test := range []struct {
		name   string
		params argon2.Params
	}{
		{
			name: "time overflow",
			params: argon2.Params{
				Time: overflow,
			},
		},
		{
			name: "memory overflow",
			params: argon2.Params{
				MemoryKiB: overflow,
			},
		},
		{
			name: "hash length overflow",
			params: argon2.Params{
				HashLength: overflow,
			},
		},
		{
			name: "salt length overflow",
			params: argon2.Params{
				SaltLength: overflow,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			h, err := argon2.New(test.params)

			if !errors.Is(err, argon2.ErrInvalid) {
				t.Errorf("argon2.New() err = %v, want %v", err, argon2.ErrInvalid)
			}

			if h != nil {
				t.Error("argon2.New() returned a hasher for invalid parameters")
			}
		})
	}
}
func TestContextCancellation(t *testing.T) {
	h, err := argon2.New(argon2.Params{
		Variant:    argon2.VariantID,
		HashLength: 32,
		SaltLength: 16,
		Time:       1,
		MemoryKiB:  64,
		Threads:    2,
	})
	if err != nil {
		t.Fatalf("argon2.New() failed: %v", err)
	}

	password := []byte("test-password")

	parentCtx := context.Background()
	ctx, cancel := context.WithCancel(parentCtx)
	cancel()

	t.Run("hash cancelled", func(t *testing.T) {
		hashed, err := h.Hash(ctx, password)

		if !errors.Is(err, context.Canceled) {
			t.Errorf("Hash() err = %v, want %v", err, context.Canceled)
		}

		if hashed != nil {
			t.Error("Hash() returned a hash for a cancelled context")
		}
	})

	t.Run("verify cancelled", func(t *testing.T) {
		hashed, err := h.Hash(parentCtx, password)
		if err != nil {
			t.Fatalf("Hash() failed: %v", err)
		}

		err = hashed.Verify(ctx, password)

		if !errors.Is(err, context.Canceled) {
			t.Errorf("Verify() err = %v, want %v", err, context.Canceled)
		}
	})
}
func TestByteSliceOwnership(t *testing.T) {
	ctx := context.Background()
	password := []byte("test-password")

	h, err := argon2.New(argon2.Params{
		Variant:    argon2.VariantID,
		HashLength: 32,
		SaltLength: 16,
		Time:       1,
		MemoryKiB:  64,
		Threads:    2,
	})
	if err != nil {
		t.Fatalf("argon2.New() failed: %v", err)
	}

	hashed, err := h.Hash(ctx, password)
	if err != nil {
		t.Fatalf("Hash() failed: %v", err)
	}

	t.Run("FromMessage owns its slices", func(t *testing.T) {
		msg := hashed.ProtoMessage()

		loaded, err := h.FromMessage(msg)
		if err != nil {
			t.Fatalf("FromMessage() failed: %v", err)
		}

		msg.Hash[0] ^= 0xff
		msg.Salt[0] ^= 0xff

		if err := loaded.Verify(ctx, password); err != nil {
			t.Errorf("Verify() failed after input message mutation: %v", err)
		}
	})

	t.Run("ProtoMessage returns independent slices", func(t *testing.T) {
		msg := hashed.ProtoMessage()

		msg.Hash[0] ^= 0xff
		msg.Salt[0] ^= 0xff

		if err := hashed.Verify(ctx, password); err != nil {
			t.Errorf("Verify() failed after output message mutation: %v", err)
		}

		fresh := hashed.ProtoMessage()

		if bytes.Equal(msg.GetHash(), fresh.GetHash()) {
			t.Error("ProtoMessage() shares hash memory")
		}

		if bytes.Equal(msg.GetSalt(), fresh.GetSalt()) {
			t.Error("ProtoMessage() shares salt memory")
		}
	})
}
func TestKnownAnswerVectors(t *testing.T) {
	ctx := context.Background()
	password := []byte("password")
	salt := []byte("somesalt")

	h, err := argon2.New(argon2.Params{})
	if err != nil {
		t.Fatalf("argon2.New() failed: %v", err)
	}

	// Test vectors from golang.org/x/crypto/argon2,
	// generated using the reference Argon2 CLI.
	for _, test := range []struct {
		name    string
		variant pb.PasswordArgon2_Variant
		time    uint32
		memory  uint32
		threads uint32
		hash    string
	}{
		{
			name:    "argon2i single thread",
			variant: pb.PasswordArgon2_VARIANT_I,
			time:    1,
			memory:  64,
			threads: 1,
			hash:    "b9c401d1844a67d50eae3967dc28870b22e508092e861a37",
		},
		{
			name:    "argon2id single thread",
			variant: pb.PasswordArgon2_VARIANT_ID,
			time:    1,
			memory:  64,
			threads: 1,
			hash:    "655ad15eac652dc59f7170a7332bf49b8469be1fdb9c28bb",
		},
		{
			name:    "argon2i multiple threads",
			variant: pb.PasswordArgon2_VARIANT_I,
			time:    3,
			memory:  256,
			threads: 2,
			hash:    "f5bbf5d4c3836af13193053155b73ec7476a6a2eb93fd5e6",
		},
		{
			name:    "argon2id multiple threads",
			variant: pb.PasswordArgon2_VARIANT_ID,
			time:    3,
			memory:  256,
			threads: 2,
			hash:    "4668d30ac4187e6878eedeacf0fd83c5a0a30db2cc16ef0b",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			expectedHash, err := hex.DecodeString(test.hash)
			if err != nil {
				t.Fatalf("failed to decode test vector: %v", err)
			}

			msg := &pb.PasswordArgon2{
				Variant:   test.variant,
				Version:   0x13,
				Hash:      expectedHash,
				Salt:      salt,
				Time:      test.time,
				MemoryKib: test.memory,
				Threads:   test.threads,
			}

			hashed, err := h.FromMessage(msg)
			if err != nil {
				t.Fatalf("FromMessage() failed: %v", err)
			}

			if err := hashed.Verify(ctx, password); err != nil {
				t.Errorf("Verify() failed for known-answer vector: %v", err)
			}

			err = hashed.Verify(ctx, []byte("incorrect-password"))
			if !errors.Is(err, argon2.ErrPasswordMismatch) {
				t.Errorf("Verify() err = %v, want %v", err, argon2.ErrPasswordMismatch)
			}
		})
	}
}
func TestVerifyInvalidStoredParameters(t *testing.T) {
	h, err := argon2.New(argon2.Params{})
	if err != nil {
		t.Fatalf("argon2.New() failed: %v", err)
	}

	msg := &pb.PasswordArgon2{
		Variant:   pb.PasswordArgon2_VARIANT_ID,
		Version:   0x13,
		Hash:      make([]byte, 32),
		Salt:      []byte("test-salt"),
		Time:      1,
		MemoryKib: 16,
		Threads:   4,
	}

	hashed, err := h.FromMessage(msg)
	if err != nil {
		t.Fatalf("FromMessage() failed: %v", err)
	}

	err = hashed.Verify(context.Background(), []byte("test-password"))

	if !errors.Is(err, argon2.ErrInvalid) {
		t.Errorf("Verify() err = %v, want %v", err, argon2.ErrInvalid)
	}
}
