//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPCryptoHash.h"

#import "PGPLogging.h"
#import "PGPMacros+Private.h"

#import <CommonCrypto/CommonCrypto.h>
#import <Foundation/Foundation.h>
#import <openssl/ripemd.h>
#import <openssl/evp.h>
#import <openssl/crypto.h>

NS_ASSUME_NONNULL_BEGIN

NSData *_Nullable PGPCalculateHash(PGPHashAlgorithm algorithm, NS_NOESCAPE PGPUpdateBlock update) {
    switch (algorithm) {
        case PGPHashMD5:
            return PGPmd5(update);
        case PGPHashSHA1:
            return PGPsha1(update);
        case PGPHashSHA224:
            return PGPsha224(update);
        case PGPHashSHA256:
            return PGPsha256(update);
        case PGPHashSHA384:
            return PGPsha384(update);
        case PGPHashSHA512:
            return PGPsha512(update);
        case PGPHashRIPEMD160:
            return PGPripemd160(update);
        case PGPHashSHA3_256:
            return PGPsha3_256(update);
        case PGPHashSHA3_512:
            return PGPsha3_512(update);
        default:
            PGPLogWarning(@"Hash algorithm code %@ is not supported.", @(algorithm));
    }
    return nil;
}

#define commonHashImpl(name, INITfn, UPDATEfn, FINALfn, CTX, DIGEST_LENGTH) \
    NSData *_Nullable PGP##name(NS_NOESCAPE PGPUpdateBlock update) {       \
        let ctx = calloc(1, sizeof(CTX));                                   \
        if (!ctx) {                                                         \
            return nil;                                                     \
        }                                                                   \
                                                                            \
        INITfn(ctx);                                                        \
                                                                            \
        if (update) {                                                       \
            update(^(const void *data, int lenght) {                        \
                UPDATEfn(ctx, data, (CC_LONG)lenght);                       \
            });                                                             \
        }                                                                   \
                                                                            \
        UInt8 *outbuf = calloc(DIGEST_LENGTH, sizeof(UInt8));               \
        if (!outbuf) {                                                      \
            free(ctx);                                                      \
            return nil;                                                     \
        }                                                                   \
        FINALfn(outbuf, ctx);                                               \
                                                                            \
        let outData = [NSData dataWithBytes:outbuf length:DIGEST_LENGTH];   \
                                                                            \
        free(outbuf);                                                       \
        free(ctx);                                                          \
                                                                            \
        return outData;                                                     \
    }

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
commonHashImpl(md5, CC_MD5_Init, CC_MD5_Update, CC_MD5_Final, CC_MD5_CTX, CC_MD5_DIGEST_LENGTH);
commonHashImpl(sha1, CC_SHA1_Init, CC_SHA1_Update, CC_SHA1_Final, CC_SHA1_CTX, CC_SHA1_DIGEST_LENGTH);
#pragma clang diagnostic pop
commonHashImpl(sha224, CC_SHA224_Init, CC_SHA224_Update, CC_SHA224_Final, CC_SHA256_CTX, CC_SHA224_DIGEST_LENGTH);;
commonHashImpl(sha256, CC_SHA256_Init, CC_SHA256_Update, CC_SHA256_Final, CC_SHA256_CTX, CC_SHA256_DIGEST_LENGTH);
commonHashImpl(sha384, CC_SHA384_Init, CC_SHA384_Update, CC_SHA384_Final, CC_SHA512_CTX, CC_SHA384_DIGEST_LENGTH);
commonHashImpl(sha512, CC_SHA512_Init, CC_SHA512_Update, CC_SHA512_Final, CC_SHA512_CTX, CC_SHA512_DIGEST_LENGTH);
commonHashImpl(ripemd160, RIPEMD160_Init, RIPEMD160_Update, RIPEMD160_Final, RIPEMD160_CTX, RIPEMD160_DIGEST_LENGTH);

#define evpHashImpl(name, EVPfn, DIGEST_LENGTH)                              \
    NSData *_Nullable PGP##name(NS_NOESCAPE PGPUpdateBlock update) {          \
        EVP_MD_CTX *ctx = EVP_MD_CTX_new();                                 \
        if (!ctx) {                                                         \
            return nil;                                                     \
        }                                                                   \
        if (EVP_DigestInit_ex(ctx, EVPfn(), NULL) != 1) {                   \
            EVP_MD_CTX_free(ctx);                                           \
            return nil;                                                     \
        }                                                                   \
        __block BOOL updateOK = YES;                                        \
        if (update) {                                                       \
            update(^(const void *data, int lenght) {                        \
                if (!updateOK) {                                            \
                    return;                                                 \
                }                                                           \
                if (lenght < 0 || (lenght > 0 && !data)) {                  \
                    updateOK = NO;                                          \
                    return;                                                 \
                }                                                           \
                if (lenght > 0 && EVP_DigestUpdate(ctx, data, (size_t)lenght) != 1) { \
                    updateOK = NO;                                          \
                }                                                           \
            });                                                             \
        }                                                                   \
        UInt8 outbuf[DIGEST_LENGTH];                                        \
        unsigned int outLen = 0;                                            \
        int ok = updateOK ? EVP_DigestFinal_ex(ctx, outbuf, &outLen) : 0;   \
        EVP_MD_CTX_free(ctx);                                               \
        if (ok != 1 || outLen != DIGEST_LENGTH) {                           \
            OPENSSL_cleanse(outbuf, sizeof(outbuf));                        \
            return nil;                                                     \
        }                                                                   \
        NSData *res = [NSData dataWithBytes:outbuf length:DIGEST_LENGTH];   \
        OPENSSL_cleanse(outbuf, sizeof(outbuf));                            \
        return res;                                                         \
    }

evpHashImpl(sha3_256, EVP_sha3_256, 32)
evpHashImpl(sha3_512, EVP_sha3_512, 64)

NS_ASSUME_NONNULL_END
