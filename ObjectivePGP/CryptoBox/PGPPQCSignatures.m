//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPPQCSignatures.h"

#import <openssl/core_names.h>
#import <openssl/crypto.h>
#import <openssl/evp.h>
#import <openssl/params.h>

static NSError *sigMakeError(NSString *message) {
    return [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: message}];
}

typedef struct {
    const char *name;
    int edType;
    size_t edPubLen;
    size_t edSecLen;
    size_t edSigLen;
    size_t mlPubLen;
    size_t mlSigLen;
    size_t pubLen;
    size_t secLen;
    size_t sigLen;
} PGPMlDsaCompositeSpec;

static BOOL mlDsaCompositeSpecForAlg(PGPPublicKeyAlgorithm alg, PGPMlDsaCompositeSpec *out) {
    PGPMlDsaCompositeSpec s;
    switch (alg) {
        case PGPPublicKeyAlgorithmMLDSA65_Ed25519:
            s = (PGPMlDsaCompositeSpec){"ML-DSA-65", EVP_PKEY_ED25519, 32, 32, 64, 1952, 3309, 1984, 64, 3373};
            break;
        case PGPPublicKeyAlgorithmMLDSA87_Ed448:
            s = (PGPMlDsaCompositeSpec){"ML-DSA-87", EVP_PKEY_ED448, 57, 57, 114, 2592, 4627, 2649, 89, 4741};
            break;
        default:
            return NO;
    }
    if (out) {
        *out = s;
    }
    return YES;
}

static NSData *edRawKeygen(int pkeyType, NSUInteger secLen, NSUInteger pubLen, NSData **secOut, NSError **error) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(pkeyType, NULL);
    EVP_PKEY *key = NULL;
    BOOL ok = ctx && EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_keygen(ctx, &key) == 1 && key != NULL;
    if (ctx) {
        EVP_PKEY_CTX_free(ctx);
    }
    if (!ok) {
        if (key) {
            EVP_PKEY_free(key);
        }
        if (error) {
            *error = sigMakeError(@"EdDSA key generation failed");
        }
        return nil;
    }
    uint8_t *sec = (uint8_t *)calloc(secLen, 1);
    uint8_t *pub = (uint8_t *)calloc(pubLen, 1);
    size_t secLenOut = secLen;
    size_t pubLenOut = pubLen;
    BOOL expOk = sec && pub && EVP_PKEY_get_raw_private_key(key, sec, &secLenOut) == 1 &&
                 EVP_PKEY_get_raw_public_key(key, pub, &pubLenOut) == 1 &&
                 secLenOut == secLen && pubLenOut == pubLen;
    NSData *pubData = expOk ? [NSData dataWithBytes:pub length:pubLen] : nil;
    if (expOk && secOut) {
        *secOut = [NSMutableData dataWithBytes:sec length:secLen];
    }
    if (sec) {
        OPENSSL_cleanse(sec, secLen);
        free(sec);
    }
    free(pub);
    EVP_PKEY_free(key);
    if (!pubData && error) {
        *error = sigMakeError(@"EdDSA raw key export failed");
    }
    return pubData;
}

static NSData *edRawSign(NSData *message, NSData *secretKeyData, int pkeyType, size_t secLen, size_t sigLen, NSError **error) {
    if (secretKeyData.length != secLen) {
        if (error) {
            *error = sigMakeError(@"Invalid EdDSA secret key length");
        }
        return nil;
    }
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(pkeyType, NULL, (const uint8_t *)secretKeyData.bytes, secLen);
    if (!key) {
        if (error) {
            *error = sigMakeError(@"EdDSA private key import failed");
        }
        return nil;
    }
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    uint8_t *sigBuf = (uint8_t *)calloc(sigLen, 1);
    size_t outSigLen = sigLen;
    BOOL ok = mctx && sigBuf && EVP_DigestSignInit(mctx, NULL, NULL, NULL, key) == 1 &&
              EVP_DigestSign(mctx, sigBuf, &outSigLen, (const uint8_t *)message.bytes, message.length) == 1 &&
              outSigLen == sigLen;
    NSData *result = ok ? [NSData dataWithBytes:sigBuf length:sigLen] : nil;
    free(sigBuf);
    if (mctx) {
        EVP_MD_CTX_free(mctx);
    }
    EVP_PKEY_free(key);
    if (!result && error) {
        *error = sigMakeError(@"EdDSA signature failed");
    }
    return result;
}

static BOOL edRawVerify(NSData *message, NSData *sig, NSData *pubData, int pkeyType, size_t pubLen, size_t sigLen) {
    if (sig.length != sigLen || pubData.length != pubLen) {
        return NO;
    }
    EVP_PKEY *key = EVP_PKEY_new_raw_public_key(pkeyType, NULL, (const uint8_t *)pubData.bytes, pubLen);
    if (!key) {
        return NO;
    }
    EVP_MD_CTX *vctx = EVP_MD_CTX_new();
    BOOL ok = vctx && EVP_DigestVerifyInit(vctx, NULL, NULL, NULL, key) == 1 &&
              EVP_DigestVerify(vctx, (const uint8_t *)sig.bytes, sig.length, (const uint8_t *)message.bytes, message.length) == 1;
    if (vctx) {
        EVP_MD_CTX_free(vctx);
    }
    EVP_PKEY_free(key);
    return ok;
}

static EVP_PKEY *evpPKeyFromOctetParam(const char *name, const char *paramKey, NSData *data, int selection) {
    if (!name || !paramKey || !data.length) {
        return NULL;
    }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    if (!ctx) {
        return NULL;
    }
    EVP_PKEY *key = NULL;
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(paramKey, (void *)data.bytes, data.length);
    params[1] = OSSL_PARAM_construct_end();
    BOOL ok = EVP_PKEY_fromdata_init(ctx) == 1 && EVP_PKEY_fromdata(ctx, &key, selection, params) == 1 && key != NULL;
    EVP_PKEY_CTX_free(ctx);
    if (!ok && key) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    return key;
}

static NSData *evpContextSignDigest(NSData *dataDigest, NSData *keyBytes, const char *algName, const char *paramKey, int selection, size_t sigLen, NSError **error) {
    EVP_PKEY *key = evpPKeyFromOctetParam(algName, paramKey, keyBytes, selection);
    if (!key) {
        if (error) { *error = sigMakeError(@"PQC signing key import failed"); }
        return nil;
    }
    OSSL_PARAM signParams[2];
    signParams[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)"", 0);
    signParams[1] = OSSL_PARAM_construct_end();

    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    uint8_t *sigBuf = (uint8_t *)calloc(sigLen, 1);
    size_t outLen = sigLen;
    BOOL ok = mctx && sigBuf &&
              EVP_DigestSignInit_ex(mctx, NULL, NULL, NULL, NULL, key, signParams) == 1 &&
              EVP_DigestSign(mctx, sigBuf, &outLen, (const uint8_t *)dataDigest.bytes, dataDigest.length) == 1 &&
              outLen == sigLen;
    NSData *out = ok ? [NSData dataWithBytes:sigBuf length:sigLen] : nil;
    free(sigBuf);
    if (mctx) { EVP_MD_CTX_free(mctx); }
    EVP_PKEY_free(key);
    if (!out && error) { *error = sigMakeError(@"PQC signature failed"); }
    return out;
}

static BOOL evpContextVerifyDigest(NSData *dataDigest, NSData *sigData, NSData *pubData, const char *algName) {
    if (sigData.length == 0 || pubData.length == 0) {
        return NO;
    }
    EVP_PKEY *key = evpPKeyFromOctetParam(algName, OSSL_PKEY_PARAM_PUB_KEY, pubData, EVP_PKEY_PUBLIC_KEY);
    if (!key) {
        return NO;
    }
    OSSL_PARAM verifyParams[2];
    verifyParams[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)"", 0);
    verifyParams[1] = OSSL_PARAM_construct_end();

    EVP_MD_CTX *vctx = EVP_MD_CTX_new();
    BOOL ok = vctx &&
              EVP_DigestVerifyInit_ex(vctx, NULL, NULL, NULL, NULL, key, verifyParams) == 1 &&
              EVP_DigestVerify(vctx, (const uint8_t *)sigData.bytes, sigData.length, (const uint8_t *)dataDigest.bytes, dataDigest.length) == 1;
    if (vctx) { EVP_MD_CTX_free(vctx); }
    EVP_PKEY_free(key);
    return ok;
}

static NSData *mlDsaRawKeygen(const char *name, NSUInteger pubLen, NSData **seedOut, NSError **error) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    EVP_PKEY *key = NULL;
    BOOL ok = ctx && EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_keygen(ctx, &key) == 1 && key != NULL;
    if (ctx) {
        EVP_PKEY_CTX_free(ctx);
    }
    if (!ok) {
        if (key) { EVP_PKEY_free(key); }
        if (error) { *error = sigMakeError(@"ML-DSA key generation failed"); }
        return nil;
    }
    uint8_t pub[2624] = {0};
    uint8_t seed[32] = {0};
    size_t pubLenOut = sizeof(pub);
    size_t seedLenOut = sizeof(seed);
    BOOL expOk = EVP_PKEY_get_raw_public_key(key, pub, &pubLenOut) == 1 && pubLenOut == pubLen &&
                 EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_ML_DSA_SEED, seed, sizeof(seed), &seedLenOut) == 1 && seedLenOut == 32;
    EVP_PKEY_free(key);
    if (!expOk) {
        OPENSSL_cleanse(seed, sizeof(seed));
        if (error) { *error = sigMakeError(@"ML-DSA key export failed"); }
        return nil;
    }
    if (seedOut) {
        *seedOut = [NSMutableData dataWithBytes:seed length:32];
    }
    OPENSSL_cleanse(seed, sizeof(seed));
    return [NSData dataWithBytes:pub length:pubLen];
}

typedef struct {
    const char *name;
    size_t pubLen;
    size_t secLen;
    size_t sigLen;
} PGPSLHSpec;

static BOOL slhSpecForAlg(PGPPublicKeyAlgorithm alg, PGPSLHSpec *out) {
    PGPSLHSpec s;
    switch (alg) {
        case PGPPublicKeyAlgorithmSLHDSA128s:
            s = (PGPSLHSpec){"SLH-DSA-SHAKE-128s", 32, 64, 7856};
            break;
        case PGPPublicKeyAlgorithmSLHDSA128f:
            s = (PGPSLHSpec){"SLH-DSA-SHAKE-128f", 32, 64, 17088};
            break;
        case PGPPublicKeyAlgorithmSLHDSA256s:
            s = (PGPSLHSpec){"SLH-DSA-SHAKE-256s", 64, 128, 29792};
            break;
        default:
            return NO;
    }
    if (out) {
        *out = s;
    }
    return YES;
}

static NSData *slhRawKeygen(const PGPSLHSpec *spec, NSData **secOut, NSError **error) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, spec->name, NULL);
    EVP_PKEY *key = NULL;
    BOOL ok = ctx && EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_keygen(ctx, &key) == 1 && key != NULL;
    if (ctx) {
        EVP_PKEY_CTX_free(ctx);
    }
    if (!ok) {
        if (key) { EVP_PKEY_free(key); }
        if (error) { *error = sigMakeError(@"SLH-DSA key generation failed"); }
        return nil;
    }
    size_t pubLenOut = 0, secLenOut = 0;
    BOOL expOk = EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &pubLenOut) == 1 &&
                 EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0, &secLenOut) == 1 &&
                 pubLenOut == spec->pubLen && secLenOut == spec->secLen;
    uint8_t *pubBuf = expOk ? (uint8_t *)calloc(spec->pubLen, 1) : NULL;
    uint8_t *secBuf = expOk ? (uint8_t *)calloc(spec->secLen, 1) : NULL;
    if (expOk && pubBuf && secBuf) {
        size_t pubFinal = spec->pubLen, secFinal = spec->secLen;
        expOk = EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, pubBuf, spec->pubLen, &pubFinal) == 1 &&
                EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PRIV_KEY, secBuf, spec->secLen, &secFinal) == 1 &&
                pubFinal == spec->pubLen && secFinal == spec->secLen;
    } else {
        expOk = NO;
    }
    NSData *pubData = expOk ? [NSData dataWithBytes:pubBuf length:spec->pubLen] : nil;
    if (expOk && secOut) {
        *secOut = [NSData dataWithBytes:secBuf length:spec->secLen];
    }
    free(pubBuf);
    if (secBuf) {
        OPENSSL_cleanse(secBuf, spec->secLen);
        free(secBuf);
    }
    EVP_PKEY_free(key);
    if (pubData) {
        return pubData;
    }
    if (error) { *error = sigMakeError(@"SLH-DSA key export failed"); }
    return nil;
}

@implementation PGPPQCSignatures

+ (BOOL)supportsAlgorithm:(PGPPublicKeyAlgorithm)alg {
    return alg == PGPPublicKeyAlgorithmEd25519 || alg == PGPPublicKeyAlgorithmEd448 || alg == PGPPublicKeyAlgorithmMLDSA65_Ed25519 || alg == PGPPublicKeyAlgorithmMLDSA87_Ed448 || slhSpecForAlg(alg, NULL);
}

+ (nullable NSData *)generatePublicKeyForAlgorithm:(PGPPublicKeyAlgorithm)alg secretKeyData:(NSData * _Nullable __autoreleasing * _Nullable)secretOut error:(NSError * __autoreleasing _Nullable * _Nullable)error {
    if (alg == PGPPublicKeyAlgorithmEd25519) {
        return edRawKeygen(EVP_PKEY_ED25519, 32, 32, secretOut, error);
    }
    if (alg == PGPPublicKeyAlgorithmEd448) {
        return edRawKeygen(EVP_PKEY_ED448, 57, 57, secretOut, error);
    }
    PGPMlDsaCompositeSpec spec;
    if (mlDsaCompositeSpecForAlg(alg, &spec)) {
        NSData *edSec = nil;
        NSData *edPub = edRawKeygen(spec.edType, spec.edSecLen, spec.edPubLen, secretOut ? &edSec : NULL, error);
        if (!edPub || (secretOut && !edSec)) {
            return nil;
        }
        NSData *mlSeed = nil;
        NSData *mlPub = mlDsaRawKeygen(spec.name, spec.mlPubLen, secretOut ? &mlSeed : NULL, error);
        if (!mlPub || (secretOut && !mlSeed)) {
            if ([edSec isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)edSec).mutableBytes, edSec.length); }
            return nil;
        }
        NSMutableData *pub = [NSMutableData dataWithData:edPub];
        [pub appendData:mlPub];
        if (pub.length != spec.pubLen) {
            if ([edSec isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)edSec).mutableBytes, edSec.length); }
            if ([mlSeed isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)mlSeed).mutableBytes, mlSeed.length); }
            if (error) { *error = sigMakeError(@"Composite key assembly size mismatch"); }
            return nil;
        }
        if (secretOut) {
            NSMutableData *sec = [NSMutableData dataWithData:edSec];
            [sec appendData:mlSeed];
            if ([edSec isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)edSec).mutableBytes, edSec.length); }
            if ([mlSeed isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)mlSeed).mutableBytes, mlSeed.length); }
            if (sec.length != spec.secLen) {
                OPENSSL_cleanse(sec.mutableBytes, sec.length);
                if (error) { *error = sigMakeError(@"Composite key assembly size mismatch"); }
                return nil;
            }
            *secretOut = sec;
        }
        return pub;
    }
    PGPSLHSpec slhSpec;
    if (slhSpecForAlg(alg, &slhSpec)) {
        return slhRawKeygen(&slhSpec, secretOut, error);
    }
    if (error) {
        *error = sigMakeError(@"Unsupported PQC signature algorithm for keygen");
    }
    return nil;
}

+ (nullable NSData *)signDataDigest:(NSData *)dataDigest secretKeyData:(NSData *)secretKeyData algorithm:(PGPPublicKeyAlgorithm)alg error:(NSError * __autoreleasing _Nullable * _Nullable)error {
    if (alg == PGPPublicKeyAlgorithmEd25519) {
        if (dataDigest.length == 0) {
            if (error) { *error = sigMakeError(@"Invalid empty digest for Ed25519 signature"); }
            return nil;
        }
        return edRawSign(dataDigest, secretKeyData, EVP_PKEY_ED25519, 32, 64, error);
    }
    if (alg == PGPPublicKeyAlgorithmEd448) {
        if (dataDigest.length == 0) {
            if (error) { *error = sigMakeError(@"Invalid empty digest for Ed448 signature"); }
            return nil;
        }
        return edRawSign(dataDigest, secretKeyData, EVP_PKEY_ED448, 57, 114, error);
    }
    PGPMlDsaCompositeSpec spec;
    if (mlDsaCompositeSpecForAlg(alg, &spec)) {
        if (secretKeyData.length != spec.secLen || dataDigest.length == 0) {
            if (error) { *error = sigMakeError(@"Invalid composite ML-DSA secret key or digest length"); }
            return nil;
        }
        const uint8_t *secBytes = (const uint8_t *)secretKeyData.bytes;
        NSData *edSeed = [NSData dataWithBytesNoCopy:(void *)secBytes length:spec.edSecLen freeWhenDone:NO];
        NSData *mlSeed = [NSData dataWithBytesNoCopy:(void *)(secBytes + spec.edSecLen) length:32 freeWhenDone:NO];
        NSData *edSig = edRawSign(dataDigest, edSeed, spec.edType, spec.edSecLen, spec.edSigLen, error);
        if (!edSig) {
            return nil;
        }
        NSData *mlSig = evpContextSignDigest(dataDigest, mlSeed, spec.name, OSSL_PKEY_PARAM_ML_DSA_SEED, EVP_PKEY_KEYPAIR, spec.mlSigLen, error);
        if (!mlSig) {
            return nil;
        }
        NSMutableData *out = [NSMutableData dataWithData:edSig];
        [out appendData:mlSig];
        return out;
    }
    PGPSLHSpec slhSpec;
    if (slhSpecForAlg(alg, &slhSpec)) {
        if (secretKeyData.length != slhSpec.secLen || dataDigest.length == 0) {
            if (error) { *error = sigMakeError(@"Invalid SLH-DSA secret key or digest length"); }
            return nil;
        }
        return evpContextSignDigest(dataDigest, secretKeyData, slhSpec.name, OSSL_PKEY_PARAM_PRIV_KEY, EVP_PKEY_PRIVATE_KEY, slhSpec.sigLen, error);
    }
    if (error) {
        *error = sigMakeError(@"Unsupported PQC signature algorithm for signing");
    }
    return nil;
}

+ (BOOL)verifyDataDigest:(NSData *)dataDigest signatureData:(NSData *)signatureData publicKeyData:(NSData *)publicKeyData algorithm:(PGPPublicKeyAlgorithm)alg {
    if (alg == PGPPublicKeyAlgorithmEd25519) {
        if (dataDigest.length == 0) {
            return NO;
        }
        return edRawVerify(dataDigest, signatureData, publicKeyData, EVP_PKEY_ED25519, 32, 64);
    }
    if (alg == PGPPublicKeyAlgorithmEd448) {
        if (dataDigest.length == 0) {
            return NO;
        }
        return edRawVerify(dataDigest, signatureData, publicKeyData, EVP_PKEY_ED448, 57, 114);
    }
    PGPMlDsaCompositeSpec spec;
    if (mlDsaCompositeSpecForAlg(alg, &spec)) {
        if (publicKeyData.length != spec.pubLen || signatureData.length != spec.sigLen || dataDigest.length == 0) {
            return NO;
        }
        NSData *edPub = [publicKeyData subdataWithRange:NSMakeRange(0, spec.edPubLen)];
        NSData *mlPub = [publicKeyData subdataWithRange:NSMakeRange(spec.edPubLen, spec.mlPubLen)];
        NSData *edSig = [signatureData subdataWithRange:NSMakeRange(0, spec.edSigLen)];
        NSData *mlSig = [signatureData subdataWithRange:NSMakeRange(spec.edSigLen, spec.mlSigLen)];
        BOOL edOk = edRawVerify(dataDigest, edSig, edPub, spec.edType, spec.edPubLen, spec.edSigLen);
        BOOL mlOk = evpContextVerifyDigest(dataDigest, mlSig, mlPub, spec.name);
        return edOk && mlOk;
    }
    PGPSLHSpec slhSpec;
    if (slhSpecForAlg(alg, &slhSpec)) {
        if (publicKeyData.length != slhSpec.pubLen || signatureData.length != slhSpec.sigLen || dataDigest.length == 0) {
            return NO;
        }
        return evpContextVerifyDigest(dataDigest, signatureData, publicKeyData, slhSpec.name);
    }
    return NO;
}

@end
