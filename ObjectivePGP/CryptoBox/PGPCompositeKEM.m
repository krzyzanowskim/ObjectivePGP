//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPCompositeKEM.h"
#import "PGPCryptoUtils.h"
#import "NSData+PGPUtils.h"

#import <openssl/evp.h>
#import <openssl/core_names.h>
#import <openssl/params.h>
#import <openssl/crypto.h>

typedef struct {
    const char *mlkemName;
    int ecKeyType;
    NSUInteger ecLength;
    NSUInteger mlkemPublicLength;
    NSUInteger mlkemCiphertextLength;
} PGPCompositeKEMSpec;

static BOOL pgpCompositeKEMSpecForAlgorithm(PGPPublicKeyAlgorithm alg, PGPCompositeKEMSpec *outSpec) {
    if (alg == PGPPublicKeyAlgorithmMLKEM768_X25519) {
        *outSpec = (PGPCompositeKEMSpec){ "ML-KEM-768", EVP_PKEY_X25519, 32, 1184, 1088 };
        return YES;
    }
    if (alg == PGPPublicKeyAlgorithmMLKEM1024_X448) {
        *outSpec = (PGPCompositeKEMSpec){ "ML-KEM-1024", EVP_PKEY_X448, 56, 1568, 1568 };
        return YES;
    }
    return NO;
}

static BOOL pgpIsAllowedMLKEMAES(PGPSymmetricAlgorithm symAlg) {
    return symAlg == PGPSymmetricAES128 || symAlg == PGPSymmetricAES192 || symAlg == PGPSymmetricAES256;
}

static BOOL pgpIsAllZeroBytes(const uint8_t *bytes, NSUInteger length) {
    uint8_t acc = 0;
    for (NSUInteger i = 0; i < length; i++) {
        acc |= bytes[i];
    }
    return acc == 0;
}

static NSError *pgpKEMError(PGPErrorCode code, NSString *message) {
    return [NSError errorWithDomain:PGPErrorDomain code:code userInfo:@{NSLocalizedDescriptionKey: message}];
}

static EVP_PKEY * _Nullable pgpGenerateRawECKey(int ecKeyType) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(ecKeyType, NULL);
    if (!ctx) {
        return NULL;
    }
    EVP_PKEY *key = NULL;
    if (EVP_PKEY_keygen_init(ctx) != 1 || EVP_PKEY_keygen(ctx, &key) != 1) {
        if (key) {
            EVP_PKEY_free(key);
            key = NULL;
        }
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static BOOL pgpDeriveRawECDH(EVP_PKEY *privateKey, int ecKeyType, const uint8_t *peerPubBytes, NSUInteger ecLen, uint8_t *outShared) {
    EVP_PKEY *peerPub = EVP_PKEY_new_raw_public_key(ecKeyType, NULL, peerPubBytes, ecLen);
    EVP_PKEY_CTX *ctx = peerPub ? EVP_PKEY_CTX_new(privateKey, NULL) : NULL;
    size_t sharedLen = ecLen;
    BOOL ok = peerPub && ctx &&
              EVP_PKEY_derive_init(ctx) == 1 &&
              EVP_PKEY_derive_set_peer(ctx, peerPub) == 1 &&
              EVP_PKEY_derive(ctx, outShared, &sharedLen) == 1 &&
              sharedLen == ecLen &&
              !pgpIsAllZeroBytes(outShared, ecLen);
    if (ctx) { EVP_PKEY_CTX_free(ctx); }
    if (peerPub) { EVP_PKEY_free(peerPub); }
    return ok;
}

static EVP_PKEY * _Nullable pgpImportMLKEM(const char *mlkemName, const char *paramName, const uint8_t *data, size_t length, int selection) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, mlkemName, NULL);
    if (!ctx) {
        return NULL;
    }
    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_fromdata_init(ctx) == 1) {
        OSSL_PARAM params[2] = {
            OSSL_PARAM_construct_octet_string((char *)paramName, (void *)data, length),
            OSSL_PARAM_construct_end()
        };
        if (EVP_PKEY_fromdata(ctx, &pkey, selection, params) != 1) {
            if (pkey) {
                EVP_PKEY_free(pkey);
                pkey = NULL;
            }
        }
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static BOOL pgpMLKEMEncapsulate(const PGPCompositeKEMSpec *spec, const uint8_t *pubBytes, uint8_t *outCT, uint8_t *outShare) {
    EVP_PKEY *mlPub = pgpImportMLKEM(spec->mlkemName, OSSL_PKEY_PARAM_PUB_KEY, pubBytes, spec->mlkemPublicLength, EVP_PKEY_PUBLIC_KEY);
    if (!mlPub) {
        return NO;
    }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(mlPub, NULL);
    EVP_PKEY_free(mlPub);
    size_t ctLen = spec->mlkemCiphertextLength;
    size_t shareLen = 32;
    BOOL ok = ctx &&
              EVP_PKEY_encapsulate_init(ctx, NULL) == 1 &&
              EVP_PKEY_encapsulate(ctx, outCT, &ctLen, outShare, &shareLen) == 1 &&
              ctLen == spec->mlkemCiphertextLength &&
              shareLen == 32;
    if (ctx) { EVP_PKEY_CTX_free(ctx); }
    return ok;
}

static BOOL pgpMLKEMDecapsulate(const PGPCompositeKEMSpec *spec, const uint8_t *seedBytes, const uint8_t *ctBytes, uint8_t *outShare) {
    EVP_PKEY *mlSec = pgpImportMLKEM(spec->mlkemName, OSSL_PKEY_PARAM_ML_KEM_SEED, seedBytes, 64, EVP_PKEY_PRIVATE_KEY);
    if (!mlSec) {
        return NO;
    }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(mlSec, NULL);
    EVP_PKEY_free(mlSec);
    size_t shareLen = 32;
    BOOL ok = ctx &&
              EVP_PKEY_decapsulate_init(ctx, NULL) == 1 &&
              EVP_PKEY_decapsulate(ctx, outShare, &shareLen, ctBytes, spec->mlkemCiphertextLength) == 1 &&
              shareLen == 32;
    if (ctx) { EVP_PKEY_CTX_free(ctx); }
    return ok;
}

static NSData * _Nullable pgpAES256KeyWrap(NSData *kek, NSData *input, BOOL unwrap, NSError **error) {
    BOOL validInput = unwrap
        ? (input.length >= 16 && (input.length % 8) == 0)
        : (input.length >= 8 && (input.length % 8) == 0);
    if (kek.length != 32 || !validInput) {
        if (error) {
            *error = pgpKEMError(unwrap ? PGPErrorInvalidMessage : PGPErrorGeneral,
                                 unwrap ? @"Invalid wrapped key length" : @"Invalid AES key wrap input");
        }
        return nil;
    }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        if (error) {
            *error = pgpKEMError(PGPErrorGeneral, @"Failed to allocate AES key wrap context");
        }
        return nil;
    }

    NSMutableData *out = [NSMutableData dataWithLength:input.length + 32];
    int outLen = 0;
    int finalLen = 0;
    BOOL ok = NO;
    if (unwrap) {
        ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_wrap(), NULL, NULL, NULL) == 1 &&
             EVP_DecryptInit_ex(ctx, NULL, NULL, kek.bytes, NULL) == 1 &&
             EVP_DecryptUpdate(ctx, out.mutableBytes, &outLen, input.bytes, (int)input.length) == 1 &&
             EVP_DecryptFinal_ex(ctx, (uint8_t *)out.mutableBytes + outLen, &finalLen) == 1 &&
             (outLen + finalLen) > 0;
    } else {
        ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_wrap(), NULL, NULL, NULL) == 1 &&
             EVP_EncryptInit_ex(ctx, NULL, NULL, kek.bytes, NULL) == 1 &&
             EVP_EncryptUpdate(ctx, out.mutableBytes, &outLen, input.bytes, (int)input.length) == 1 &&
             EVP_EncryptFinal_ex(ctx, (uint8_t *)out.mutableBytes + outLen, &finalLen) == 1;
    }
    EVP_CIPHER_CTX_free(ctx);

    if (!ok) {
        OPENSSL_cleanse(out.mutableBytes, out.length);
        if (error) {
            *error = pgpKEMError(unwrap ? PGPErrorInvalidMessage : PGPErrorGeneral,
                                 unwrap ? @"Key unwrap integrity check failed" : @"AES-256 key wrap failed");
        }
        return nil;
    }
    NSData *result = [out subdataWithRange:NSMakeRange(0, (NSUInteger)(outLen + finalLen))];
    OPENSSL_cleanse(out.mutableBytes, out.length);
    return result;
}

static BOOL pgpCombineKEKIntoBuffer(NSData *mlkemShare, NSData *ecdhShare, NSData *ecdhCT, NSData *ecdhPub, UInt8 algID, uint8_t outKEK[32]) {
    static const char domSep[] = "OpenPGPCompositeKDFv1";
    const size_t domLen = sizeof(domSep) - 1;
    const uint8_t domLenByte = (uint8_t)domLen;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        return NO;
    }
    unsigned int outLen = 0;
    BOOL ok = EVP_DigestInit_ex(ctx, EVP_sha3_256(), NULL) == 1 &&
              EVP_DigestUpdate(ctx, mlkemShare.bytes, mlkemShare.length) == 1 &&
              EVP_DigestUpdate(ctx, ecdhShare.bytes, ecdhShare.length) == 1 &&
              EVP_DigestUpdate(ctx, ecdhCT.bytes, ecdhCT.length) == 1 &&
              EVP_DigestUpdate(ctx, ecdhPub.bytes, ecdhPub.length) == 1 &&
              EVP_DigestUpdate(ctx, &algID, 1) == 1 &&
              EVP_DigestUpdate(ctx, domSep, domLen) == 1 &&
              EVP_DigestUpdate(ctx, &domLenByte, 1) == 1 &&
              EVP_DigestFinal_ex(ctx, outKEK, &outLen) == 1 &&
              outLen == 32;
    EVP_MD_CTX_free(ctx);
    if (!ok) {
        OPENSSL_cleanse(outKEK, 32);
    }
    return ok;
}

@implementation PGPCompositeKEM

+ (nullable NSData *)generatePublicKeyForAlgorithm:(PGPPublicKeyAlgorithm)alg secretKeyData:(NSData * _Nullable __autoreleasing * _Nullable)secretOut error:(NSError * __autoreleasing _Nullable * _Nullable)error {
    PGPCompositeKEMSpec spec;
    if (!pgpCompositeKEMSpecForAlgorithm(alg, &spec)) {
        if (error) { *error = pgpKEMError(PGPErrorGeneral, @"Unsupported composite KEM algorithm"); }
        return nil;
    }

    // 1. Generate ECDH component (X25519 or X448).
    EVP_PKEY *ecKey = pgpGenerateRawECKey(spec.ecKeyType);
    if (!ecKey) {
        if (error) { *error = pgpKEMError(PGPErrorGeneral, @"ECDH key generation failed"); }
        return nil;
    }
    uint8_t ecSecBuf[64] = {0};
    uint8_t ecPubBuf[64] = {0};
    size_t ecSecLen = sizeof(ecSecBuf);
    size_t ecPubLen = sizeof(ecPubBuf);
    BOOL ecOk = EVP_PKEY_get_raw_private_key(ecKey, ecSecBuf, &ecSecLen) == 1 &&
                EVP_PKEY_get_raw_public_key(ecKey, ecPubBuf, &ecPubLen) == 1 &&
                ecSecLen == spec.ecLength && ecPubLen == spec.ecLength;
    EVP_PKEY_free(ecKey);
    if (!ecOk) {
        OPENSSL_cleanse(ecSecBuf, sizeof(ecSecBuf));
        if (error) { *error = pgpKEMError(PGPErrorGeneral, @"ECDH raw key export failed"); }
        return nil;
    }

    // 2. Generate ML-KEM component (768 or 1024) and export its 64-byte seed + public key.
    EVP_PKEY *mlKey = EVP_PKEY_Q_keygen(NULL, NULL, spec.mlkemName);
    if (!mlKey) {
        OPENSSL_cleanse(ecSecBuf, sizeof(ecSecBuf));
        if (error) { *error = pgpKEMError(PGPErrorGeneral, @"ML-KEM key generation failed"); }
        return nil;
    }
    uint8_t mlSeedBuf[64] = {0};
    uint8_t mlPubBuf[1568];
    size_t mlSeedLen = sizeof(mlSeedBuf);
    size_t mlPubLen = sizeof(mlPubBuf);
    BOOL mlOk = EVP_PKEY_get_octet_string_param(mlKey, OSSL_PKEY_PARAM_ML_KEM_SEED, mlSeedBuf, sizeof(mlSeedBuf), &mlSeedLen) == 1 &&
                EVP_PKEY_get_octet_string_param(mlKey, OSSL_PKEY_PARAM_PUB_KEY, mlPubBuf, sizeof(mlPubBuf), &mlPubLen) == 1 &&
                mlSeedLen == 64 && mlPubLen == spec.mlkemPublicLength;
    EVP_PKEY_free(mlKey);
    if (!mlOk) {
        OPENSSL_cleanse(ecSecBuf, sizeof(ecSecBuf));
        OPENSSL_cleanse(mlSeedBuf, sizeof(mlSeedBuf));
        if (error) { *error = pgpKEMError(PGPErrorGeneral, @"ML-KEM key export failed"); }
        return nil;
    }

    // 3. Concatenate EC || ML-KEM components per RFC 9980.
    if (secretOut) {
        NSMutableData *secretData = [NSMutableData dataWithBytes:ecSecBuf length:spec.ecLength];
        [secretData appendBytes:mlSeedBuf length:64];
        *secretOut = secretData;
    }
    OPENSSL_cleanse(ecSecBuf, sizeof(ecSecBuf));
    OPENSSL_cleanse(mlSeedBuf, sizeof(mlSeedBuf));
    NSMutableData *pubData = [NSMutableData dataWithBytes:ecPubBuf length:spec.ecLength];
    [pubData appendBytes:mlPubBuf length:spec.mlkemPublicLength];
    return pubData;
}

+ (nullable NSData *)combineKEKWithMLKEMShare:(NSData *)mlkemShare ecdhShare:(NSData *)ecdhShare ecdhCipherText:(NSData *)ecdhCT ecdhPublicKey:(NSData *)ecdhPub algorithmID:(UInt8)algID {
    uint8_t kekBuf[32] = {0};
    if (!pgpCombineKEKIntoBuffer(mlkemShare, ecdhShare, ecdhCT, ecdhPub, algID, kekBuf)) {
        return nil;
    }
    NSData *kek = [NSData dataWithBytes:kekBuf length:sizeof(kekBuf)];
    OPENSSL_cleanse(kekBuf, sizeof(kekBuf));
    return kek;
}

+ (nullable NSData *)encryptSessionKey:(NSData *)sessionKey publicKeyData:(NSData *)publicKeyData algorithm:(PGPPublicKeyAlgorithm)alg pkESKVersion:(UInt8)pkESKVersion symmetricAlgorithm:(PGPSymmetricAlgorithm)symAlg error:(NSError * __autoreleasing _Nullable * _Nullable)error {
    PGPCompositeKEMSpec spec;
    if (!pgpCompositeKEMSpecForAlgorithm(alg, &spec)) {
        if (error) { *error = pgpKEMError(PGPErrorGeneral, @"Unsupported composite KEM algorithm"); }
        return nil;
    }
    if (pkESKVersion != 3 && pkESKVersion != 6) {
        if (error) { *error = pgpKEMError(PGPErrorGeneral, @"Invalid PKESK version for ML-KEM"); }
        return nil;
    }
    if (!pgpIsAllowedMLKEMAES(symAlg)) {
        if (error) { *error = pgpKEMError(PGPErrorGeneral, @"ML-KEM PKESK requires AES-128, AES-192, or AES-256"); }
        return nil;
    }
    if (sessionKey.length != [PGPCryptoUtils keySizeOfSymmetricAlgorithm:symAlg]) {
        if (error) { *error = pgpKEMError(PGPErrorGeneral, @"Session key length mismatch with symmetric algorithm"); }
        return nil;
    }
    if (publicKeyData.length != spec.ecLength + spec.mlkemPublicLength) {
        if (error) { *error = pgpKEMError(PGPErrorInvalidMessage, @"Invalid composite ML-KEM public key length"); }
        return nil;
    }

    const uint8_t *pkBytes = (const uint8_t *)publicKeyData.bytes;
    NSData *ecdhPubData = [NSData dataWithBytes:pkBytes length:spec.ecLength];

    // 1. Ephemeral ECDH encapsulation.
    EVP_PKEY *ephemeralPriv = pgpGenerateRawECKey(spec.ecKeyType);
    if (!ephemeralPriv) {
        if (error) { *error = pgpKEMError(PGPErrorGeneral, @"Ephemeral ECDH key generation failed"); }
        return nil;
    }
    uint8_t ecdhCtBuf[64] = {0};
    uint8_t ecdhShareBuf[64] = {0};
    size_t ecdhCtLen = sizeof(ecdhCtBuf);
    BOOL ecdhOk = EVP_PKEY_get_raw_public_key(ephemeralPriv, ecdhCtBuf, &ecdhCtLen) == 1 &&
                  ecdhCtLen == spec.ecLength &&
                  pgpDeriveRawECDH(ephemeralPriv, spec.ecKeyType, pkBytes, spec.ecLength, ecdhShareBuf);
    EVP_PKEY_free(ephemeralPriv);
    if (!ecdhOk) {
        OPENSSL_cleanse(ecdhShareBuf, sizeof(ecdhShareBuf));
        if (error) { *error = pgpKEMError(PGPErrorGeneral, @"ECDH KEM encapsulation failed"); }
        return nil;
    }

    // 2. ML-KEM encapsulation.
    uint8_t mlCtBuf[1568] = {0};
    uint8_t mlShareBuf[32] = {0};
    if (!pgpMLKEMEncapsulate(&spec, pkBytes + spec.ecLength, mlCtBuf, mlShareBuf)) {
        OPENSSL_cleanse(mlShareBuf, sizeof(mlShareBuf));
        OPENSSL_cleanse(ecdhShareBuf, sizeof(ecdhShareBuf));
        if (error) { *error = pgpKEMError(PGPErrorGeneral, @"ML-KEM encapsulation failed"); }
        return nil;
    }

    // 3. Combine KEK and wrap session key with AES-256-KW.
    uint8_t kekBuf[32] = {0};
    BOOL kekOK = pgpCombineKEKIntoBuffer([NSData dataWithBytesNoCopy:mlShareBuf length:32 freeWhenDone:NO],
                                         [NSData dataWithBytesNoCopy:ecdhShareBuf length:spec.ecLength freeWhenDone:NO],
                                         [NSData dataWithBytesNoCopy:ecdhCtBuf length:spec.ecLength freeWhenDone:NO],
                                         ecdhPubData,
                                         (UInt8)alg,
                                         kekBuf);
    OPENSSL_cleanse(mlShareBuf, sizeof(mlShareBuf));
    OPENSSL_cleanse(ecdhShareBuf, sizeof(ecdhShareBuf));
    if (!kekOK) {
        if (error) { *error = pgpKEMError(PGPErrorGeneral, @"Composite KEM KDF failed"); }
        return nil;
    }
    NSData *wrapped = pgpAES256KeyWrap([NSData dataWithBytesNoCopy:kekBuf length:sizeof(kekBuf) freeWhenDone:NO], sessionKey, NO, error);
    OPENSSL_cleanse(kekBuf, sizeof(kekBuf));
    if (!wrapped || wrapped.length != sessionKey.length + 8) {
        return nil;
    }

    // 4. Serialize PKESK algorithm-specific fields.
    NSMutableData *out = [NSMutableData dataWithCapacity:spec.ecLength + spec.mlkemCiphertextLength + 2 + wrapped.length];
    [out appendBytes:ecdhCtBuf length:spec.ecLength];
    [out appendBytes:mlCtBuf length:spec.mlkemCiphertextLength];
    uint8_t lenOct = (uint8_t)((pkESKVersion == 3 ? 1 : 0) + wrapped.length);
    [out appendBytes:&lenOct length:1];
    if (pkESKVersion == 3) {
        uint8_t sym = (uint8_t)symAlg;
        [out appendBytes:&sym length:1];
    }
    [out appendData:wrapped];
    return out;
}

+ (nullable NSData *)decryptSessionKeyData:(NSData *)algoData publicKeyData:(NSData *)publicKeyData secretKeyData:(NSData *)secretKeyData algorithm:(PGPPublicKeyAlgorithm)alg pkESKVersion:(UInt8)pkESKVersion sessionKeyAlgorithmOut:(PGPSymmetricAlgorithm * _Nullable)outSymAlg error:(NSError * __autoreleasing _Nullable * _Nullable)error {
    PGPCompositeKEMSpec spec;
    if (!pgpCompositeKEMSpecForAlgorithm(alg, &spec) || (pkESKVersion != 3 && pkESKVersion != 6)) {
        if (error) { *error = pgpKEMError(PGPErrorInvalidMessage, @"Unsupported composite KEM parameters"); }
        return nil;
    }
    NSUInteger fixedPrefixLen = spec.ecLength + spec.mlkemCiphertextLength;
    if (publicKeyData.length != spec.ecLength + spec.mlkemPublicLength ||
        secretKeyData.length != spec.ecLength + 64 ||
        algoData.length < fixedPrefixLen + 1) {
        if (error) { *error = pgpKEMError(PGPErrorInvalidMessage, @"Invalid composite key or PKESK data length"); }
        return nil;
    }

    // 1. Parse wrapped key slice (and v3 symmetric cipher octet).
    const uint8_t *bytes = (const uint8_t *)algoData.bytes;
    NSUInteger available = algoData.length - fixedPrefixLen - 1;
    if (bytes[fixedPrefixLen] != available) {
        if (error) { *error = pgpKEMError(PGPErrorInvalidMessage, @"PKESK wrapped key length field mismatch"); }
        return nil;
    }

    PGPSymmetricAlgorithm symAlg = PGPSymmetricAES256;
    NSData *wrappedKey = nil;
    if (pkESKVersion == 3) {
        if (available < 1) {
            if (error) { *error = pgpKEMError(PGPErrorInvalidMessage, @"Missing v3 PKESK symmetric algorithm octet"); }
            return nil;
        }
        symAlg = (PGPSymmetricAlgorithm)bytes[fixedPrefixLen + 1];
        if (!pgpIsAllowedMLKEMAES(symAlg)) {
            if (error) { *error = pgpKEMError(PGPErrorInvalidMessage, @"Disallowed symmetric algorithm in ML-KEM v3 PKESK"); }
            return nil;
        }
        wrappedKey = [algoData subdataWithRange:NSMakeRange(fixedPrefixLen + 2, available - 1)];
    } else {
        wrappedKey = [algoData subdataWithRange:NSMakeRange(fixedPrefixLen + 1, available)];
    }

    const uint8_t *secBytes = (const uint8_t *)secretKeyData.bytes;
    const uint8_t *pubBytes = (const uint8_t *)publicKeyData.bytes;

    // 2. ML-KEM decapsulation.
    uint8_t mlShareBuf[32] = {0};
    if (!pgpMLKEMDecapsulate(&spec, secBytes + spec.ecLength, bytes + spec.ecLength, mlShareBuf)) {
        OPENSSL_cleanse(mlShareBuf, sizeof(mlShareBuf));
        if (error) { *error = pgpKEMError(PGPErrorInvalidMessage, @"ML-KEM decapsulation failed"); }
        return nil;
    }

    // 3. ECDH decapsulation + public-key consistency check.
    EVP_PKEY *ecSec = EVP_PKEY_new_raw_private_key(spec.ecKeyType, NULL, secBytes, spec.ecLength);
    uint8_t ecdhShareBuf[64] = {0};
    uint8_t derivedPubBuf[64] = {0};
    size_t derivedPubLen = sizeof(derivedPubBuf);
    BOOL ecOk = ecSec &&
                EVP_PKEY_get_raw_public_key(ecSec, derivedPubBuf, &derivedPubLen) == 1 &&
                derivedPubLen == spec.ecLength &&
                memcmp(derivedPubBuf, pubBytes, spec.ecLength) == 0 &&
                pgpDeriveRawECDH(ecSec, spec.ecKeyType, bytes, spec.ecLength, ecdhShareBuf);
    if (ecSec) { EVP_PKEY_free(ecSec); }
    if (!ecOk) {
        OPENSSL_cleanse(mlShareBuf, sizeof(mlShareBuf));
        OPENSSL_cleanse(ecdhShareBuf, sizeof(ecdhShareBuf));
        if (error) { *error = pgpKEMError(PGPErrorInvalidMessage, @"ECDH decapsulation or key consistency check failed"); }
        return nil;
    }

    // 4. Derive KEK and unwrap session key.
    uint8_t kekBuf[32] = {0};
    BOOL kekOK = pgpCombineKEKIntoBuffer([NSData dataWithBytesNoCopy:mlShareBuf length:32 freeWhenDone:NO],
                                         [NSData dataWithBytesNoCopy:ecdhShareBuf length:spec.ecLength freeWhenDone:NO],
                                         [NSData dataWithBytesNoCopy:(void *)bytes length:spec.ecLength freeWhenDone:NO],
                                         [NSData dataWithBytesNoCopy:(void *)pubBytes length:spec.ecLength freeWhenDone:NO],
                                         (UInt8)alg,
                                         kekBuf);
    OPENSSL_cleanse(mlShareBuf, sizeof(mlShareBuf));
    OPENSSL_cleanse(ecdhShareBuf, sizeof(ecdhShareBuf));
    if (!kekOK) {
        if (error) { *error = pgpKEMError(PGPErrorInvalidMessage, @"Composite KEM KDF failed"); }
        return nil;
    }
    NSData *sessionKey = pgpAES256KeyWrap([NSData dataWithBytesNoCopy:kekBuf length:sizeof(kekBuf) freeWhenDone:NO], wrappedKey, YES, error);
    OPENSSL_cleanse(kekBuf, sizeof(kekBuf));
    if (!sessionKey) {
        return nil;
    }

    // 5. Validate unwrapped session key length and resolve cipher algorithm.
    if (pkESKVersion == 3) {
        if (sessionKey.length != [PGPCryptoUtils keySizeOfSymmetricAlgorithm:symAlg]) {
            if (error) { *error = pgpKEMError(PGPErrorInvalidMessage, @"Unwrapped session key length does not match symmetric algorithm"); }
            return nil;
        }
        if (outSymAlg) { *outSymAlg = symAlg; }
    } else {
        PGPSymmetricAlgorithm resolvedAlg = [PGPCryptoUtils aesAlgorithmForKeyLength:sessionKey.length];
        if (resolvedAlg == PGPSymmetricPlaintext) {
            if (error) { *error = pgpKEMError(PGPErrorInvalidMessage, @"Unwrapped v6 session key has invalid AES length"); }
            return nil;
        }
        if (outSymAlg) { *outSymAlg = resolvedAlg; }
    }
    return sessionKey;
}

@end
