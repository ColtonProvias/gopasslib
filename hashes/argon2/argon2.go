// Package argon2 implements the interface for the argon2 password hashing
// algorithm.
package argon2

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"math"

	pb "github.com/ColtonProvias/gopasslib/proto"
	"golang.org/x/crypto/argon2"
)

// Temporary error sentinel for use during development.
// TODO: Remove once this module has been completed.
var errUnimplemented = errors.New("unimplemented")

// ErrInvalid denotes invalid Argon2 parameters or a serialized hash.
var ErrInvalid = errors.New("invalid")

// ErrPasswordMismatch denotes a password that does not match the stored hash.
var ErrPasswordMismatch = errors.New("password mismatch")

// Variant defines the argon2 variant to use. The default should be VariantID.
type Variant int

// Argon2 variants. VariantID is recommended if uncertain of which to use.
const (
	variantUndefined Variant = iota
	// VariantI specifies the Argon2i algorithm variant.
	VariantI
	// VariantID specifies the Argon2id algorithm variant.
	VariantID
)

const version = 0x13

const (
	defaultVariant    = VariantID
	defaultHashLength = 32
	defaultSaltLength = 16
	defaultTime       = 1
	defaultMemory     = 64 * 1024
	defaultThreads    = 4
)

func variantToProto(v Variant) pb.PasswordArgon2_Variant {
	switch v {
	case VariantI:
		return pb.PasswordArgon2_VARIANT_I
	case VariantID:
		return pb.PasswordArgon2_VARIANT_ID
	default:
		return pb.PasswordArgon2_VARIANT_UNDEFINED
	}
}

func protoToVariant(enum pb.PasswordArgon2_Variant) Variant {
	switch enum {
	case pb.PasswordArgon2_VARIANT_I:
		return VariantI
	case pb.PasswordArgon2_VARIANT_ID:
		return VariantID
	default:
		return variantUndefined
	}
}

// Params configures parameters to be used during Argon2 hashing.
type Params struct {
	HashLength uint
	SaltLength uint
	Time       uint
	MemoryKiB  uint
	Threads    uint
	Variant    Variant
}

func (p *Params) applyDefaults() {
	if p.Variant == variantUndefined {
		p.Variant = defaultVariant
	}

	if p.HashLength == 0 {
		p.HashLength = defaultHashLength
	}

	if p.SaltLength == 0 {
		p.SaltLength = defaultSaltLength
	}

	if p.Time == 0 {
		p.Time = defaultTime
	}

	if p.MemoryKiB == 0 {
		p.MemoryKiB = defaultMemory
	}

	if p.Threads == 0 {
		p.Threads = defaultThreads
	}
}

// Hasher is used to work with Argon2 passwords.
type Hasher struct {
	hashLength uint
	saltLength uint
	time       uint
	memoryKiB  uint
	threads    uint
	variant    Variant
}

// HashedPassword contains a hashed Argon2 password.
type HashedPassword struct {
	hasher  *Hasher
	variant Variant
	hash    []byte
	salt    []byte
	time    uint32
	memory  uint32
	threads uint32
}

// New constructs a new Argon2 hasher instance.
func New(params Params) (*Hasher, error) {
	params.applyDefaults()

	if params.Variant != VariantI && params.Variant != VariantID {
		return nil, fmt.Errorf("unsupported variant: %w", ErrInvalid)
	}

	if params.Threads > math.MaxUint8 {
		return nil, fmt.Errorf("threads exceed maximum value: %w", ErrInvalid)
	}

	if params.Time > math.MaxUint32 {
		return nil, fmt.Errorf("time exceeds maximum value: %w", ErrInvalid)
	}

	if params.MemoryKiB > math.MaxUint32 ||
		uint64(params.MemoryKiB) > uint64(math.MaxInt)/1024 {
		return nil, fmt.Errorf("memory exceeds maximum value: %w", ErrInvalid)
	}

	if params.HashLength > math.MaxUint32 || params.HashLength > uint(math.MaxInt) {
		return nil, fmt.Errorf("hash length exceeds maximum value: %w", ErrInvalid)
	}

	if params.SaltLength > math.MaxUint32 || params.SaltLength > uint(math.MaxInt) {
		return nil, fmt.Errorf("salt length exceeds maximum value: %w", ErrInvalid)
	}

	if params.MemoryKiB < 8*params.Threads {
		return nil, fmt.Errorf("memory must be at least 8 KiB per thread: %w", ErrInvalid)
	}

	return &Hasher{
		hashLength: params.HashLength,
		saltLength: params.SaltLength,
		time:       params.Time,
		threads:    params.Threads,
		memoryKiB:  params.MemoryKiB,
		variant:    params.Variant,
	}, nil
}

func deriveKey(
	variant Variant,
	input, salt []byte,
	time, memory uint32,
	threads uint8,
	hashLength uint32,
) ([]byte, error) {
	if uint64(len(input)) > math.MaxUint32 {
		return nil, fmt.Errorf("password length exceeds maximum value: %w", ErrInvalid)
	}

	if len(salt) == 0 || uint64(len(salt)) > math.MaxUint32 {
		return nil, fmt.Errorf("invalid salt length: %w", ErrInvalid)
	}

	if threads == 0 {
		return nil, fmt.Errorf("threads must be greater than 0: %w", ErrInvalid)
	}

	if time == 0 {
		return nil, fmt.Errorf("time must be greater than 0: %w", ErrInvalid)
	}

	if memory < 8*uint32(threads) {
		return nil, fmt.Errorf("memory must be at least 8 KiB per thread: %w", ErrInvalid)
	}

	if uint64(memory) > uint64(math.MaxInt)/1024 {
		return nil, fmt.Errorf("memory exceeds maximum value: %w", ErrInvalid)
	}

	if hashLength == 0 || uint64(hashLength) > uint64(math.MaxInt) {
		return nil, fmt.Errorf("invalid hash length: %w", ErrInvalid)
	}

	switch variant {
	case VariantI:
		return argon2.Key(
			input, salt, time, memory, threads, hashLength,
		), nil
	case VariantID:
		return argon2.IDKey(
			input, salt, time, memory, threads, hashLength,
		), nil
	default:
		return nil, fmt.Errorf("unsupported variant: %w", ErrInvalid)
	}
}

// Hash runs the Argon2 algorithm on the provided password.
// Context cancellation is checked before and after key derivation.
// An Argon2 computation already in progress cannot be interrupted.
func (h *Hasher) Hash(ctx context.Context, input []byte) (*HashedPassword, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	if h.saltLength == 0 ||
		h.saltLength > math.MaxUint32 ||
		h.saltLength > uint(math.MaxInt) {
		return nil, fmt.Errorf("invalid salt length: %w", ErrInvalid)
	}

	salt := make([]byte, int(h.saltLength))
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}

	hash, err := deriveKey(
		h.variant,
		input,
		salt,
		uint32(h.time),
		uint32(h.memoryKiB),
		uint8(h.threads),
		uint32(h.hashLength),
	)
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		clear(hash)
		return nil, fmt.Errorf("hash password: %w", err)
	}

	return &HashedPassword{
		hasher:  h,
		variant: h.variant,
		hash:    hash,
		salt:    salt,
		time:    uint32(h.time),
		memory:  uint32(h.memoryKiB),
		threads: uint32(h.threads),
	}, nil
}

func (h *Hasher) validateMessage(msg *pb.PasswordArgon2) error {
	var errs []error

	if protoToVariant(msg.GetVariant()) == variantUndefined {
		errs = append(errs, fmt.Errorf("unsupported variant: %w", ErrInvalid))
	}

	if len(msg.GetHash()) == 0 {
		errs = append(errs, fmt.Errorf("empty hash: %w", ErrInvalid))
	}

	if len(msg.GetSalt()) == 0 {
		errs = append(errs, fmt.Errorf("empty salt: %w", ErrInvalid))
	}

	if msg.GetThreads() == 0 {
		errs = append(errs, fmt.Errorf("threads must be greater than 0: %w", ErrInvalid))
	} else if msg.GetThreads() > math.MaxUint8 {
		errs = append(errs, fmt.Errorf("threads exceed maximum value: %w", ErrInvalid))
	}

	if msg.GetTime() == 0 {
		errs = append(errs, fmt.Errorf("time must be greater than 0: %w", ErrInvalid))
	}

	if msg.GetMemoryKib() == 0 {
		errs = append(errs, fmt.Errorf("memory must be greater than 0: %w", ErrInvalid))
	}

	if msg.GetVersion() != version {
		errs = append(errs, fmt.Errorf("only version 0x13 is supported, got 0x%x: %w", msg.GetVersion(), ErrInvalid))
	}

	return errors.Join(errs...)
}

// FromMessage converts the Argon2 proto message into a HashedPassword instance.
// Callers must ensure that serialized hashing parameters come from a trusted
// source or enforce appropriate resource limits before verification.
// Structural validation does not impose practical memory or CPU limits.
func (h *Hasher) FromMessage(msg *pb.PasswordArgon2) (*HashedPassword, error) {
	if err := h.validateMessage(msg); err != nil {
		return nil, fmt.Errorf("invalid proto message: %w", err)
	}

	hashed := &HashedPassword{
		hasher:  h,
		variant: protoToVariant(msg.GetVariant()),
		hash:    bytes.Clone(msg.GetHash()),
		salt:    bytes.Clone(msg.GetSalt()),
		memory:  msg.GetMemoryKib(),
		time:    msg.GetTime(),
		threads: msg.GetThreads(),
	}

	return hashed, nil
}

// FromString converts an Argon2 password from PHC format into a HashedPassword
// instance.
func (h *Hasher) FromString(_ string) (*HashedPassword, error) {
	return nil, errUnimplemented
}

// Verify compares a given password against the stored password.
// Context cancellation is checked before and after key derivation.
// An Argon2 computation already in progress cannot be interrupted.
func (hp *HashedPassword) Verify(ctx context.Context, input []byte) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("verify password: %w", err)
	}

	if hp.threads > math.MaxUint8 {
		return fmt.Errorf("threads exceed maximum value: %w", ErrInvalid)
	}

	if uint64(len(hp.hash)) > math.MaxUint32 {
		return fmt.Errorf("hash length exceeds maximum value: %w", ErrInvalid)
	}

	hash, err := deriveKey(
		hp.variant,
		input,
		hp.salt,
		hp.time,
		hp.memory,
		uint8(hp.threads),
		uint32(len(hp.hash)),
	)
	if err != nil {
		return err
	}

	defer clear(hash)

	if err := ctx.Err(); err != nil {
		return fmt.Errorf("verify password: %w", err)
	}

	if subtle.ConstantTimeCompare(hash, hp.hash) != 1 {
		return ErrPasswordMismatch
	}

	return nil
}

// ProtoMessage dumps the hashed password to a proto message for serialization.
func (hp *HashedPassword) ProtoMessage() *pb.PasswordArgon2 {
	return &pb.PasswordArgon2{
		Variant:   variantToProto(hp.variant),
		Version:   version,
		Hash:      bytes.Clone(hp.hash),
		Salt:      bytes.Clone(hp.salt),
		Time:      hp.time,
		Threads:   hp.threads,
		MemoryKib: hp.memory,
	}
}

// String dumps the hashed password to a PHC formatted string.
func (hp *HashedPassword) String() string {
	return ""
}
