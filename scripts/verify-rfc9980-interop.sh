#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${WORK_DIR:-/tmp/objectivepgp-rfc9980-interop}"
mkdir -p "$WORK/go-peer" "$WORK/cases"

cd "$WORK/go-peer"
if [ ! -f go.mod ]; then
    go mod init example.com/pqcinterop >/dev/null
fi
go get github.com/ProtonMail/gopenpgp/v3@v3.5.2 >/dev/null
echo "Resolved Go modules:"
go list -m all | grep -E "gopenpgp|go-crypto"

cat > "$WORK/go-peer/main.go" <<'GOEOF'
package main

import (
	"fmt"
	"os"
	"strconv"

	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/ProtonMail/gopenpgp/v3/profile"
	"github.com/ProtonMail/gopenpgp/v3/constants"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func die(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "go-peer error:", err)
		os.Exit(1)
	}
}

func readFile(p string) []byte {
	b, err := os.ReadFile(p)
	die(err)
	return b
}

func writeFile(p string, b []byte) {
	die(os.WriteFile(p, b, 0600))
}

func loadKey(p string) *crypto.Key {
	k, err := crypto.NewKey(readFile(p))
	die(err)
	return k
}

func loadKeyMaybeUnlock(p, pass string) *crypto.Key {
	k := loadKey(p)
	if pass != "" {
		locked, err := k.IsLocked()
		if err == nil && locked {
			uk, err := k.Unlock([]byte(pass))
			die(err)
			return uk
		}
	}
	return k
}

func pqcHandle() *crypto.PGPHandle {
	return crypto.PGPWithProfile(profile.PQC())
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "missing subcommand")
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "gen-v6":
		outPub, outSec, email := args[0], args[1], args[2]
		pass := ""
		if len(args) > 3 {
			pass = args[3]
		}
		pgp := pqcHandle()
		key, err := pgp.KeyGeneration().AddUserId("GoPQC", email).New().GenerateKey()
		die(err)
		if key.GetVersion() != 6 {
			die(fmt.Errorf("expected v6 PQC key, got version %d", key.GetVersion()))
		}
		pubBytes, err := key.GetPublicKey()
		die(err)
		writeFile(outPub, pubBytes)
		secToWrite := key
		if pass != "" {
			lk, err := pgp.LockKey(key, []byte(pass))
			die(err)
			secToWrite = lk
		}
		secBytes, err := secToWrite.Serialize()
		die(err)
		writeFile(outSec, secBytes)

	case "gen-v6-high":
		outPub, outSec, email := args[0], args[1], args[2]
		pgp := pqcHandle()
		key, err := pgp.KeyGeneration().AddUserId("GoPQC87", email).New().GenerateKeyWithSecurity(constants.HighSecurity)
		die(err)
		if key.GetVersion() != 6 {
			die(fmt.Errorf("expected v6 PQC high key, got version %d", key.GetVersion()))
		}
		pubBytes, err := key.GetPublicKey()
		die(err)
		writeFile(outPub, pubBytes)
		secBytes, err := key.Serialize()
		die(err)
		writeFile(outSec, secBytes)

	case "gen-v6-slh":
		outPub, outSec, email := args[0], args[1], args[2]
		algNum, err := strconv.Atoi(args[3])
		die(err)
		prof := profile.PQC()
		prof.SetKeyAlgorithm = func(cfg *packet.Config, securityLevel int8) {
			cfg.Algorithm = packet.PublicKeyAlgorithm(algNum)
		}
		pgp := crypto.PGPWithProfile(prof)
		key, err := pgp.KeyGeneration().AddUserId("GoSLH", email).New().GenerateKey()
		die(err)
		pubBytes, err := key.GetPublicKey()
		die(err)
		writeFile(outPub, pubBytes)
		secBytes, err := key.Serialize()
		die(err)
		writeFile(outSec, secBytes)

	case "import-check":
		k := loadKey(args[0])
		ok, err := k.Check()
		die(err)
		if !ok {
			die(fmt.Errorf("GopenPGP key.Check() returned false"))
		}
		fmt.Println("import-check OK")

	case "encrypt":
		in, out := args[0], args[1]
		eb := pqcHandle().Encryption()
		for _, pubPath := range args[2:] {
			eb = eb.Recipient(loadKey(pubPath))
		}
		h, err := eb.New()
		die(err)
		msg, err := h.Encrypt(readFile(in))
		die(err)
		writeFile(out, msg.Bytes())

	case "encrypt-sign":
		in, out, senderSec, senderPass, recPub := args[0], args[1], args[2], args[3], args[4]
		sender := loadKeyMaybeUnlock(senderSec, senderPass)
		h, err := pqcHandle().Encryption().Recipient(loadKey(recPub)).SigningKey(sender).New()
		die(err)
		msg, err := h.Encrypt(readFile(in))
		die(err)
		writeFile(out, msg.Bytes())

	case "decrypt":
		in, out, decSec, pass := args[0], args[1], args[2], args[3]
		decKey := loadKeyMaybeUnlock(decSec, pass)
		d, err := pqcHandle().Decryption().DecryptionKey(decKey).DisableAutomaticTextSanitize().New()
		die(err)
		res, err := d.Decrypt(readFile(in), crypto.Auto)
		die(err)
		writeFile(out, res.Bytes())

	case "decrypt-verify":
		in, out, decSec, verPub, pass := args[0], args[1], args[2], args[3], args[4]
		decKey := loadKeyMaybeUnlock(decSec, pass)
		d, err := pqcHandle().Decryption().DecryptionKey(decKey).VerificationKey(loadKey(verPub)).DisableAutomaticTextSanitize().New()
		die(err)
		res, err := d.Decrypt(readFile(in), crypto.Auto)
		die(err)
		if res.SignatureError() != nil {
			die(res.SignatureError())
		}
		writeFile(out, res.Bytes())

	case "sign-detached":
		in, outSig, secKey, pass := args[0], args[1], args[2], args[3]
		k := loadKeyMaybeUnlock(secKey, pass)
		s, err := pqcHandle().Sign().SigningKey(k).Detached().New()
		die(err)
		sig, err := s.Sign(readFile(in), crypto.Bytes)
		die(err)
		writeFile(outSig, sig)

	case "verify-detached":
		in, sigPath, pubPath := args[0], args[1], args[2]
		v, err := pqcHandle().Verify().VerificationKey(loadKey(pubPath)).New()
		die(err)
		vr, err := v.VerifyDetached(readFile(in), readFile(sigPath), crypto.Auto)
		die(err)
		if vr.SignatureError() != nil {
			die(vr.SignatureError())
		}
		fmt.Println("go verify-detached OK")

	case "unlock-check":
		secPath, pass := args[0], args[1]
		k := loadKey(secPath)
		uk, err := k.Unlock([]byte(pass))
		die(err)
		ok, err := uk.Check()
		die(err)
		if !ok {
			die(fmt.Errorf("unlocked key check failed"))
		}
		fmt.Println("go unlock-check OK")
	default:
		die(fmt.Errorf("unknown command %s", cmd))
	}
}
GOEOF

(cd "$WORK/go-peer" && go mod tidy >/dev/null && go build -o "$WORK/go-peer-bin" ./main.go)
GO_BIN="$WORK/go-peer-bin"

(cd "$ROOT" && xcodebuild build -project ObjectivePGP.xcodeproj -scheme ObjectivePGP -configuration Debug -sdk macosx CODE_SIGNING_ALLOWED=NO >/dev/null)
BPD="$(cd "$ROOT" && xcodebuild build -project ObjectivePGP.xcodeproj -scheme ObjectivePGP -configuration Debug -sdk macosx -showBuildSettings CODE_SIGNING_ALLOWED=NO 2>/dev/null | awk '/ TARGET_BUILD_DIR = / {print $3; exit}')"
FW_BIN="$BPD/ObjectivePGP.framework/Versions/A/ObjectivePGP"
if [ ! -f "$FW_BIN" ]; then
    FW_BIN="$BPD/ObjectivePGP.framework/ObjectivePGP"
fi
if [ ! -f "$FW_BIN" ]; then
    echo "ObjectivePGP.framework binary not found in $BPD" >&2
    exit 1
fi

cat > "$WORK/main.m" <<'MOBJCEOF'
#import <Foundation/Foundation.h>
#import <ObjectivePGP/ObjectivePGP.h>

static void fail(NSString *msg) {
    fprintf(stderr, "%s\n", (msg ?: @"unknown error").UTF8String);
    exit(1);
}

static NSData *readData(NSString *path) {
    NSData *d = [NSData dataWithContentsOfFile:path];
    if (!d) { fail([NSString stringWithFormat:@"missing file: %@", path]); }
    return d;
}

static void writeData(NSData *d, NSString *path) {
    if (!d || ![d writeToFile:path atomically:YES]) { fail([NSString stringWithFormat:@"write failed: %@", path]); }
}

static PGPKey *firstKey(NSData *data) {
    NSError *err = nil;
    PGPKey *k = [ObjectivePGP readKeysFromData:data error:&err].firstObject;
    if (!k) { fail([@"readKeys failed: " stringByAppendingFormat:@"%@", err]); }
    return k;
}

static PGPKey *combinedKey(NSString *pubPath, NSString *secPath) {
    PGPKey *pubK = pubPath.length ? firstKey(readData(pubPath)) : nil;
    PGPKey *secK = secPath.length ? firstKey(readData(secPath)) : nil;
    PGPPartialKey *secPart = secK.secretKey ?: pubK.secretKey;
    PGPPartialKey *pubPart = pubK.publicKey ?: secK.publicKey;
    return [[PGPKey alloc] initWithSecretKey:secPart publicKey:pubPart];
}

static void writeExported(PGPKey *key, PGPKeyType type, NSString *path) {
    NSError *err = nil;
    NSData *d = [key export:type error:&err];
    if (!d || err) { fail([@"key export failed: " stringByAppendingFormat:@"%@", err]); }
    writeData(d, path);
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 2) { return 2; }
        NSString *cmd = @(argv[1]);
        NSMutableArray<NSString *> *args = [NSMutableArray array];
        for (int i = 2; i < argc; i++) { [args addObject:@(argv[i])]; }

        if ([cmd isEqualToString:@"gen-v6"]) {
            NSString *pass = args.count > 3 ? args[3] : nil;
            NSError *err = nil;
            PGPKey *k = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:args[2] hashAlgorithm:PGPHashSHA256 passphrase:pass error:&err];
            if (!k || err) { fail([@"gen-v6 failed: " stringByAppendingFormat:@"%@", err]); }
            writeExported(k, PGPKeyTypePublic, args[0]);
            writeExported(k, PGPKeyTypeSecret, args[1]);
        } else if ([cmd isEqualToString:@"gen-v6-custom"]) {
            PGPPublicKeyAlgorithm primAlg = (PGPPublicKeyAlgorithm)[args[3] integerValue];
            PGPPublicKeyAlgorithm kemAlg = (PGPPublicKeyAlgorithm)[args[4] integerValue];
            PGPHashAlgorithm hashAlg = (PGPHashAlgorithm)[args[5] integerValue];
            NSError *err = nil;
            PGPKey *k = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:primAlg mlKemAlgorithm:kemAlg userID:args[2] hashAlgorithm:hashAlg passphrase:nil error:&err];
            if (!k || err) { fail([@"gen-v6-custom failed: " stringByAppendingFormat:@"%@", err]); }
            writeExported(k, PGPKeyTypePublic, args[0]);
            writeExported(k, PGPKeyTypeSecret, args[1]);
        } else if ([cmd isEqualToString:@"gen-v4-mlkem"]) {
            NSError *err = nil;
            PGPKey *k = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:args[2] mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
            if (!k || err) { fail([@"gen-v4-mlkem failed: " stringByAppendingFormat:@"%@", err]); }
            writeExported(k, PGPKeyTypePublic, args[0]);
            writeExported(k, PGPKeyTypeSecret, args[1]);
        } else if ([cmd isEqualToString:@"encrypt"]) {
            NSString *in = args[0], *out = args[1];
            NSMutableArray *keys = [NSMutableArray array];
            for (NSUInteger i = 2; i < args.count; i++) { [keys addObject:firstKey(readData(args[i]))]; }
            NSError *err = nil;
            NSData *ct = [ObjectivePGP encrypt:readData(in) addSignature:NO usingKeys:keys passphraseForKey:nil error:&err];
            if (!ct || err) { fail([@"encrypt failed: " stringByAppendingFormat:@"%@", err]); }
            writeData(ct, out);
        } else if ([cmd isEqualToString:@"encrypt-sign"]) {
            NSString *in = args[0], *out = args[1];
            PGPKey *sender = combinedKey(args[2], args[3]);
            PGPKey *recPub = firstKey(readData(args[4]));
            NSString *pass = args.count > 5 ? args[5] : nil;
            NSError *err = nil;
            NSData *ct = [ObjectivePGP encrypt:readData(in) addSignature:YES usingKeys:@[sender, recPub] passphraseForKey:^NSString *(PGPKey *k) { return pass; } error:&err];
            if (!ct || err) { fail([@"encrypt-sign failed: " stringByAppendingFormat:@"%@", err]); }
            writeData(ct, out);
        } else if ([cmd isEqualToString:@"decrypt"]) {
            NSString *in = args[0], *out = args[1];
            PGPKey *decK = combinedKey(args[2], args[3]);
            NSString *pass = args.count > 4 ? args[4] : nil;
            NSError *err = nil;
            NSData *pt = [ObjectivePGP decrypt:readData(in) andVerifySignature:NO usingKeys:@[decK] passphraseForKey:^NSString *(PGPKey *k) { return pass; } error:&err];
            if (!pt || err) { fail([@"decrypt failed: " stringByAppendingFormat:@"%@", err]); }
            writeData(pt, out);
        } else if ([cmd isEqualToString:@"decrypt-verify"]) {
            NSString *in = args[0], *out = args[1];
            PGPKey *decK = combinedKey(args[2], args[3]);
            PGPKey *verK = firstKey(readData(args[4]));
            NSString *pass = args.count > 5 ? args[5] : nil;
            NSError *err = nil;
            PGPVerification *ver = nil;
            NSData *pt = [ObjectivePGP decrypt:readData(in) verify:&ver usingDecryptionKeys:@[decK] verificationKeys:@[verK] passphraseForKey:^NSString *(PGPKey *k) { return pass; } decryptionError:&err];
            if (!pt || err) { fail([@"decrypt-verify failed: " stringByAppendingFormat:@"%@", err]); }
            if (!ver || ver.verificationCode != PGPErrorNone) {
                fail([NSString stringWithFormat:@"signature verification code %ld (%@)", (long)ver.verificationCode, ver.verificationError]);
            }
            writeData(pt, out);
        } else if ([cmd isEqualToString:@"sign-detached"]) {
            NSString *in = args[0], *outSig = args[1];
            PGPKey *signer = combinedKey(args[2], args[3]);
            NSString *pass = args.count > 4 ? args[4] : nil;
            NSError *err = nil;
            NSData *sig = [ObjectivePGP sign:readData(in) detached:YES usingKeys:@[signer] passphraseForKey:^NSString *(PGPKey *k) { return pass; } error:&err];
            if (!sig || err) { fail([@"sign-detached failed: " stringByAppendingFormat:@"%@", err]); }
            writeData(sig, outSig);
        } else if ([cmd isEqualToString:@"verify-detached"]) {
            PGPKey *pubK = firstKey(readData(args[2]));
            NSError *err = nil;
            BOOL ok = [ObjectivePGP verify:readData(args[0]) withSignature:readData(args[1]) usingKeys:@[pubK] passphraseForKey:nil error:&err];
            if (!ok) { fail([@"verify-detached failed: " stringByAppendingFormat:@"%@", err]); }
        } else if ([cmd isEqualToString:@"unlock-key"]) {
            PGPKey *secK = firstKey(readData(args[0]));
            NSError *err = nil;
            PGPKey *un = [secK decryptedWithPassphrase:args[1] error:&err];
            if (!un || err) { fail([@"unlock-key failed: " stringByAppendingFormat:@"%@", err]); }
        } else {
            fail([NSString stringWithFormat:@"unknown cmd: %@", cmd]);
        }
    }
    return 0;
}
MOBJCEOF

clang -fobjc-arc -fmodules -I"$ROOT/ObjectivePGP" -F"$BPD" "$WORK/main.m" -framework ObjectivePGP -framework Foundation -framework Security -Wl,-rpath,"$BPD" -o "$WORK/objc-cli"
OBJC_BIN="$WORK/objc-cli"
export DYLD_FRAMEWORK_PATH="$BPD"

CASES="$WORK/cases"
python3 -c "import pathlib; pathlib.Path('$CASES/plain.txt').write_bytes(b'The quick brown fox jumps over the lazy PQC dog.\nLine two with NUL: \x00\xff\x01\n' + bytes(range(256))*3)"
python3 -c "import pathlib,sys; b=bytearray(pathlib.Path('$CASES/plain.txt').read_bytes()); b[10]^=0xff; pathlib.Path('$CASES/tampered.txt').write_bytes(bytes(b))"

PASS_COUNT=0
FAIL_COUNT=0
FAILED_NAMES=""

run_case() {
    local name="$1"
    shift
    if "$@" >"$CASES/last.log" 2>&1; then
        PASS_COUNT=$((PASS_COUNT+1))
        echo "PASS  $name"
    else
        FAIL_COUNT=$((FAIL_COUNT+1))
        FAILED_NAMES="$FAILED_NAMES $name"
        echo "FAIL  $name"
        tail -n 6 "$CASES/last.log" | sed 's/^/      /'
    fi
}

expect_files_equal() {
    cmp -s "$1" "$2"
}

expect_rejects() {
    if "$@" >"$CASES/expect_reject.log" 2>&1; then
        echo "unexpected success: $*" >&2
        return 1
    fi
    return 0
}

# Keypairs
run_case "ObjC gen-v6 PQC keypair A" "$OBJC_BIN" gen-v6 "$CASES/a_pub.pgp" "$CASES/a_sec.pgp" "ObjC Alice <a@pqc.example>"
run_case "ObjC gen-v6 PQC keypair B (locked)" "$OBJC_BIN" gen-v6 "$CASES/b_pub.pgp" "$CASES/b_sec.pgp" "ObjC Bob <b@pqc.example>" "objcpass123"
run_case "Go gen-v6 PQC keypair G" "$GO_BIN" gen-v6 "$CASES/g_pub.pgp" "$CASES/g_sec.pgp" "g@pqc.example"
run_case "Go gen-v6 PQC keypair G2 (locked)" "$GO_BIN" gen-v6 "$CASES/g2_pub.pgp" "$CASES/g2_sec.pgp" "g2@pqc.example" "gopass456"

run_case "Go unlocks ObjC S2K253+Argon2 locked key" "$GO_BIN" unlock-check "$CASES/b_sec.pgp" "objcpass123"
run_case "ObjC unlocks Go S2K253+Argon2 locked key" "$OBJC_BIN" unlock-key "$CASES/g2_sec.pgp" "gopass456"

# Go -> ObjC v6
run_case "Go encrypts to ObjC A pub" "$GO_BIN" encrypt "$CASES/plain.txt" "$CASES/go_to_a.msg" "$CASES/a_pub.pgp"
run_case "ObjC decrypts Go->A" "$OBJC_BIN" decrypt "$CASES/go_to_a.msg" "$CASES/go_to_a.dec" "$CASES/a_pub.pgp" "$CASES/a_sec.pgp" ""
run_case "Go->ObjC A plaintext byte match" expect_files_equal "$CASES/plain.txt" "$CASES/go_to_a.dec"

run_case "Go encrypt-sign G to ObjC A" "$GO_BIN" encrypt-sign "$CASES/plain.txt" "$CASES/go_g_to_a.msg" "$CASES/g_sec.pgp" "" "$CASES/a_pub.pgp"
run_case "ObjC decrypts G->A and verifies Go ML-DSA sig" "$OBJC_BIN" decrypt-verify "$CASES/go_g_to_a.msg" "$CASES/go_g_to_a.dec" "$CASES/a_pub.pgp" "$CASES/a_sec.pgp" "$CASES/g_pub.pgp" ""
run_case "Go G->ObjC A plaintext byte match" expect_files_equal "$CASES/plain.txt" "$CASES/go_g_to_a.dec"

# ObjC -> Go v6
run_case "ObjC encrypts to Go G pub" "$OBJC_BIN" encrypt "$CASES/plain.txt" "$CASES/objc_to_g.msg" "$CASES/g_pub.pgp"
run_case "Go decrypts ObjC->G" "$GO_BIN" decrypt "$CASES/objc_to_g.msg" "$CASES/objc_to_g.dec" "$CASES/g_sec.pgp" ""
run_case "ObjC->Go G plaintext byte match" expect_files_equal "$CASES/plain.txt" "$CASES/objc_to_g.dec"

run_case "ObjC encrypt-sign A to Go G" "$OBJC_BIN" encrypt-sign "$CASES/plain.txt" "$CASES/objc_a_to_g.msg" "$CASES/a_pub.pgp" "$CASES/a_sec.pgp" "$CASES/g_pub.pgp"
run_case "Go decrypts A->G and verifies ObjC ML-DSA sig" "$GO_BIN" decrypt-verify "$CASES/objc_a_to_g.msg" "$CASES/objc_a_to_g.dec" "$CASES/g_sec.pgp" "$CASES/a_pub.pgp" ""
run_case "ObjC A->Go G plaintext byte match" expect_files_equal "$CASES/plain.txt" "$CASES/objc_a_to_g.dec"

# Passphrase-protected keys on both sides in live signed+encrypted flow
run_case "ObjC encrypt-sign with locked B to Go G" "$OBJC_BIN" encrypt-sign "$CASES/plain.txt" "$CASES/objc_b_to_g.msg" "$CASES/b_pub.pgp" "$CASES/b_sec.pgp" "$CASES/g_pub.pgp" "objcpass123"
run_case "Go decrypts locked B->G and verifies ML-DSA sig" "$GO_BIN" decrypt-verify "$CASES/objc_b_to_g.msg" "$CASES/objc_b_to_g.dec" "$CASES/g_sec.pgp" "$CASES/b_pub.pgp" ""
run_case "Locked ObjC B->Go G plaintext byte match" expect_files_equal "$CASES/plain.txt" "$CASES/objc_b_to_g.dec"

run_case "Go encrypt-sign with locked G2 to ObjC B" "$GO_BIN" encrypt-sign "$CASES/plain.txt" "$CASES/go_g2_to_b.msg" "$CASES/g2_sec.pgp" "gopass456" "$CASES/b_pub.pgp"
run_case "ObjC decrypts G2->B with pass and verifies Go ML-DSA sig" "$OBJC_BIN" decrypt-verify "$CASES/go_g2_to_b.msg" "$CASES/go_g2_to_b.dec" "$CASES/b_pub.pgp" "$CASES/b_sec.pgp" "$CASES/g2_pub.pgp" "objcpass123"
run_case "Go locked G2->ObjC B plaintext byte match" expect_files_equal "$CASES/plain.txt" "$CASES/go_g2_to_b.dec"

# Detached signatures both directions + tamper negatives
run_case "ObjC sign-detached (A)" "$OBJC_BIN" sign-detached "$CASES/plain.txt" "$CASES/objc_a.sig" "$CASES/a_pub.pgp" "$CASES/a_sec.pgp"
run_case "Go verifies ObjC A detached ML-DSA sig" "$GO_BIN" verify-detached "$CASES/plain.txt" "$CASES/objc_a.sig" "$CASES/a_pub.pgp"
run_case "Go sign-detached (G)" "$GO_BIN" sign-detached "$CASES/plain.txt" "$CASES/go_g.sig" "$CASES/g_sec.pgp" ""
run_case "ObjC verifies Go G detached ML-DSA sig" "$OBJC_BIN" verify-detached "$CASES/plain.txt" "$CASES/go_g.sig" "$CASES/g_pub.pgp"
run_case "Go rejects tampered message for ObjC sig" expect_rejects "$GO_BIN" verify-detached "$CASES/tampered.txt" "$CASES/objc_a.sig" "$CASES/a_pub.pgp"
run_case "ObjC rejects tampered message for Go sig" expect_rejects "$OBJC_BIN" verify-detached "$CASES/tampered.txt" "$CASES/go_g.sig" "$CASES/g_pub.pgp"

# Unrelated recipient cannot decrypt PQC message
run_case "Unrelated key (ObjC A) cannot decrypt ObjC->G message" expect_rejects "$OBJC_BIN" decrypt "$CASES/objc_to_g.msg" "$CASES/wrong.dec" "$CASES/a_pub.pgp" "$CASES/a_sec.pgp" ""

# v4 ML-KEM cross-library
run_case "ObjC gen-v4 with ML-KEM subkey" "$OBJC_BIN" gen-v4-mlkem "$CASES/v4_pub.pgp" "$CASES/v4_sec.pgp" "V4 MLKEM <v4@pqc.example>"
run_case "Go encrypts to ObjC v4 ML-KEM subkey" "$GO_BIN" encrypt "$CASES/plain.txt" "$CASES/go_to_v4.msg" "$CASES/v4_pub.pgp"
run_case "ObjC decrypts Go->v4 ML-KEM message" "$OBJC_BIN" decrypt "$CASES/go_to_v4.msg" "$CASES/go_to_v4.dec" "$CASES/v4_pub.pgp" "$CASES/v4_sec.pgp" ""
run_case "Go->ObjC v4 ML-KEM byte match" expect_files_equal "$CASES/plain.txt" "$CASES/go_to_v4.dec"
run_case "ObjC encrypts to v4 ML-KEM pub" "$OBJC_BIN" encrypt "$CASES/plain.txt" "$CASES/objc_to_v4.msg" "$CASES/v4_pub.pgp"
run_case "Go decrypts ObjC v4 ML-KEM message" "$GO_BIN" decrypt "$CASES/objc_to_v4.msg" "$CASES/objc_to_v4.dec" "$CASES/v4_sec.pgp" ""
run_case "ObjC->Go v4 ML-KEM byte match" expect_files_equal "$CASES/plain.txt" "$CASES/objc_to_v4.dec"

# SHOULD algorithms ML-DSA-87+Ed448 (31) and ML-KEM-1024+X448 (36) cross-library
run_case "ObjC gen-v6-custom (31+36, SHA3-512)" "$OBJC_BIN" gen-v6-custom "$CASES/a87_pub.pgp" "$CASES/a87_sec.pgp" "ObjC87 <m87@pqc.example>" 31 36 14
run_case "GopenPGP imports & checks ObjC 31/36 self-certs" "$GO_BIN" import-check "$CASES/a87_pub.pgp"
run_case "Go encrypts to ObjC ML-KEM-1024 subkey" "$GO_BIN" encrypt "$CASES/plain.txt" "$CASES/go_to_36.msg" "$CASES/a87_pub.pgp"
run_case "ObjC decrypts Go->ML-KEM-1024 message" "$OBJC_BIN" decrypt "$CASES/go_to_36.msg" "$CASES/go_to_36.dec" "$CASES/a87_pub.pgp" "$CASES/a87_sec.pgp" ""
run_case "Go->ObjC ML-KEM-1024 byte match" expect_files_equal "$CASES/plain.txt" "$CASES/go_to_36.dec"

run_case "Go gen-v6-high (ML-DSA-87 primary)" "$GO_BIN" gen-v6-high "$CASES/g87_pub.pgp" "$CASES/g87_sec.pgp" "g87@pqc.example"
run_case "ObjC encrypts to Go high-sec PQC pub" "$OBJC_BIN" encrypt "$CASES/plain.txt" "$CASES/objc_to_g87.msg" "$CASES/g87_pub.pgp"
run_case "Go decrypts ObjC->Go-high message" "$GO_BIN" decrypt "$CASES/objc_to_g87.msg" "$CASES/objc_to_g87.dec" "$CASES/g87_sec.pgp" ""
run_case "ObjC->Go-high plaintext byte match" expect_files_equal "$CASES/plain.txt" "$CASES/objc_to_g87.dec"

run_case "ObjC sign-detached with ML-DSA-87+Ed448 key" "$OBJC_BIN" sign-detached "$CASES/plain.txt" "$CASES/objc87.sig" "$CASES/a87_pub.pgp" "$CASES/a87_sec.pgp"
run_case "Go verifies ObjC ML-DSA-87+Ed448 detached sig" "$GO_BIN" verify-detached "$CASES/plain.txt" "$CASES/objc87.sig" "$CASES/a87_pub.pgp"
run_case "Go sign-detached with Go ML-DSA-87+Ed448 key" "$GO_BIN" sign-detached "$CASES/plain.txt" "$CASES/go87.sig" "$CASES/g87_sec.pgp" ""
run_case "ObjC verifies Go ML-DSA-87+Ed448 detached sig" "$OBJC_BIN" verify-detached "$CASES/plain.txt" "$CASES/go87.sig" "$CASES/g87_pub.pgp"

# MAY algorithms SLH-DSA-SHAKE (32, 33, 34) cross-library with GopenPGP
run_case "ObjC gen-v6-custom SLH-128s (32)" "$OBJC_BIN" gen-v6-custom "$CASES/s32_pub.pgp" "$CASES/s32_sec.pgp" "SLH32 <s32@pqc.example>" 32 35 8
run_case "GopenPGP imports & checks ObjC SLH-128s cert" "$GO_BIN" import-check "$CASES/s32_pub.pgp"
run_case "ObjC sign-detached with SLH-128s (32)" "$OBJC_BIN" sign-detached "$CASES/plain.txt" "$CASES/s32.sig" "$CASES/s32_pub.pgp" "$CASES/s32_sec.pgp"
run_case "Go verifies ObjC SLH-128s detached sig" "$GO_BIN" verify-detached "$CASES/plain.txt" "$CASES/s32.sig" "$CASES/s32_pub.pgp"

run_case "ObjC gen-v6-custom SLH-128f (33)" "$OBJC_BIN" gen-v6-custom "$CASES/s33_pub.pgp" "$CASES/s33_sec.pgp" "SLH33 <s33@pqc.example>" 33 35 8
run_case "GopenPGP imports & checks ObjC SLH-128f cert" "$GO_BIN" import-check "$CASES/s33_pub.pgp"
run_case "ObjC sign-detached with SLH-128f (33)" "$OBJC_BIN" sign-detached "$CASES/plain.txt" "$CASES/s33.sig" "$CASES/s33_pub.pgp" "$CASES/s33_sec.pgp"
run_case "Go verifies ObjC SLH-128f detached sig" "$GO_BIN" verify-detached "$CASES/plain.txt" "$CASES/s33.sig" "$CASES/s33_pub.pgp"

run_case "ObjC gen-v6-custom SLH-256s (34)" "$OBJC_BIN" gen-v6-custom "$CASES/s34_pub.pgp" "$CASES/s34_sec.pgp" "SLH34 <s34@pqc.example>" 34 35 8
run_case "GopenPGP imports & checks ObjC SLH-256s cert" "$GO_BIN" import-check "$CASES/s34_pub.pgp"
run_case "ObjC sign-detached with SLH-256s (34)" "$OBJC_BIN" sign-detached "$CASES/plain.txt" "$CASES/s34.sig" "$CASES/s34_pub.pgp" "$CASES/s34_sec.pgp"
run_case "Go verifies ObjC SLH-256s detached sig" "$GO_BIN" verify-detached "$CASES/plain.txt" "$CASES/s34.sig" "$CASES/s34_pub.pgp"

run_case "Go generates SLH-128f (33) v6 key" "$GO_BIN" gen-v6-slh "$CASES/gslh_pub.pgp" "$CASES/gslh_sec.pgp" "g@slh.example" 33
run_case "Go sign-detached with Go SLH key" "$GO_BIN" sign-detached "$CASES/plain.txt" "$CASES/go_slh.sig" "$CASES/gslh_sec.pgp" ""
run_case "ObjC verifies Go SLH-128f detached sig" "$OBJC_BIN" verify-detached "$CASES/plain.txt" "$CASES/go_slh.sig" "$CASES/gslh_pub.pgp"
run_case "ObjC sign-detached using Go SLH secret key" "$OBJC_BIN" sign-detached "$CASES/plain.txt" "$CASES/objc_with_go_slh.sig" "$CASES/gslh_pub.pgp" "$CASES/gslh_sec.pgp"
run_case "Go verifies ObjC-made sig with Go SLH key" "$GO_BIN" verify-detached "$CASES/plain.txt" "$CASES/objc_with_go_slh.sig" "$CASES/gslh_pub.pgp"

echo "=================================="
echo "Interop results: $PASS_COUNT passed, $FAIL_COUNT failed"
if [ "$FAIL_COUNT" -gt 0 ]; then
    echo "Failed cases:$FAILED_NAMES"
    exit 1
fi
exit 0
