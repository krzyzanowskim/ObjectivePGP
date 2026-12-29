//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPAEAD.h"

#import <openssl/evp.h>
#import <openssl/core_names.h>
#import <openssl/crypto.h>
#import <openssl/params.h>
#import <openssl/kdf.h>
#import <limits.h>

static NSUInteger pgpAEADKeySize(PGPSymmetricAlgorithm alg) {
    switch (alg) {
        case PGPSymmetricAES128: return 16;
        case PGPSymmetricAES192: return 24;
        case PGPSymmetricAES256: return 32;
        default: return 0;
    }
}

static const EVP_CIPHER * _Nullable pgpAESAEADCipher(NSUInteger keyLength, BOOL isGCM) {
    switch (keyLength) {
        case 16: return isGCM ? EVP_aes_128_gcm() : EVP_aes_128_ocb();
        case 24: return isGCM ? EVP_aes_192_gcm() : EVP_aes_192_ocb();
        case 32: return isGCM ? EVP_aes_256_gcm() : EVP_aes_256_ocb();
        default: return NULL;
    }
}

static NSError *pgpAEADError(NSString *msg) {
    return [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: msg}];
}

static NSData *pgpNonceWithIndex(NSData *ivPrefix, uint64_t chunkIndex) {
    NSMutableData *nonce = [NSMutableData dataWithCapacity:ivPrefix.length + 8];
    [nonce appendData:ivPrefix];
    uint64_t be = CFSwapInt64HostToBig(chunkIndex);
    [nonce appendBytes:&be length:8];
    return nonce;
}

static NSData *pgpSEIPDv2FinalAAD(NSData *info, uint64_t totalPlaintextLength) {
    NSMutableData *finalAAD = [NSMutableData dataWithData:info];
    uint64_t totalBE = CFSwapInt64HostToBig(totalPlaintextLength);
    [finalAAD appendBytes:&totalBE length:8];
    return finalAAD;
}

static NSUInteger pgpSEIPDv2IVPrefixLength(UInt8 aeadAlg) {
    switch (aeadAlg) {
        case 2: return 7; // OCB: 15-byte nonce - 8-byte chunk index
        case 3: return 4; // GCM: 12-byte nonce - 8-byte chunk index
        default: return 0;
    }
}

static NSData * _Nullable pgpAEADEncrypt(NSData *plaintext,
                                         NSData *key,
                                         NSData *nonce,
                                         NSData * _Nullable aad,
                                         BOOL isGCM,
                                         NSError * __autoreleasing _Nullable * _Nullable error) {
    const EVP_CIPHER *cipher = pgpAESAEADCipher(key.length, isGCM);
    NSUInteger maxNonceLen = isGCM ? (NSUInteger)INT_MAX : 15;
    if (!cipher || nonce.length == 0 || nonce.length > maxNonceLen || plaintext == nil || plaintext.length > INT_MAX || aad.length > INT_MAX) {
        if (error) {
            *error = pgpAEADError(isGCM ? @"Invalid AES-GCM key, nonce, or plaintext parameters" : @"Invalid OCB key, nonce, or plaintext parameters");
        }
        return nil;
    }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        if (error) {
            *error = pgpAEADError(isGCM ? @"Failed to allocate AES-GCM cipher context" : @"Failed to allocate OCB cipher context");
        }
        return nil;
    }

    NSMutableData *out = [NSMutableData dataWithLength:plaintext.length + 32];
    uint8_t tag[16] = {0};
    int aadOut = 0, outLen = 0, finalLen = 0;
    uint8_t *outPtr = (uint8_t *)out.mutableBytes;
    const uint8_t *inPtr = plaintext.length > 0 ? (const uint8_t *)plaintext.bytes : (const uint8_t *)"";

    BOOL ok = EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)nonce.length, NULL) == 1 &&
              EVP_EncryptInit_ex(ctx, NULL, NULL, (const uint8_t *)key.bytes, (const uint8_t *)nonce.bytes) == 1;
    if (ok && aad.length > 0) {
        ok = EVP_EncryptUpdate(ctx, NULL, &aadOut, (const uint8_t *)aad.bytes, (int)aad.length) == 1;
    }
    if (ok) {
        ok = EVP_EncryptUpdate(ctx, outPtr, &outLen, inPtr, (int)plaintext.length) == 1;
    }
    if (ok) {
        ok = EVP_EncryptFinal_ex(ctx, outPtr + outLen, &finalLen) == 1;
    }
    if (ok) {
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1;
    }
    EVP_CIPHER_CTX_free(ctx);

    if (!ok) {
        OPENSSL_cleanse(outPtr, out.length);
        if (error) {
            *error = pgpAEADError(isGCM ? @"AES-GCM encryption failed" : @"OCB encryption failed");
        }
        return nil;
    }
    [out setLength:(NSUInteger)(outLen + finalLen)];
    [out appendBytes:tag length:16];
    return out;
}

static NSData * _Nullable pgpAEADDecrypt(NSData *ciphertextWithTag,
                                         NSData *key,
                                         NSData *nonce,
                                         NSData * _Nullable aad,
                                         BOOL isGCM,
                                         NSError * __autoreleasing _Nullable * _Nullable error) {
    const EVP_CIPHER *cipher = pgpAESAEADCipher(key.length, isGCM);
    NSUInteger maxNonceLen = isGCM ? (NSUInteger)INT_MAX : 15;
    if (!cipher || nonce.length == 0 || nonce.length > maxNonceLen ||
        ciphertextWithTag.length < 16 || (ciphertextWithTag.length - 16) > INT_MAX || aad.length > INT_MAX) {
        if (error) {
            *error = pgpAEADError(isGCM ? @"Invalid AES-GCM key, nonce, or ciphertext length" : @"Invalid OCB key, nonce, or ciphertext length");
        }
        return nil;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        if (error) {
            *error = pgpAEADError(isGCM ? @"Failed to allocate AES-GCM cipher context" : @"Failed to allocate OCB cipher context");
        }
        return nil;
    }

    NSUInteger ctLen = ciphertextWithTag.length - 16;
    const uint8_t *inBytes = (const uint8_t *)ciphertextWithTag.bytes;
    uint8_t tagCopy[16] = {0};
    memcpy(tagCopy, inBytes + ctLen, 16);

    NSMutableData *out = [NSMutableData dataWithLength:ctLen + 32];
    uint8_t *outPtr = (uint8_t *)out.mutableBytes;
    const uint8_t *ctPtr = ctLen > 0 ? inBytes : (const uint8_t *)"";
    int aadOut = 0, outLen = 0, finalLen = 0;

    BOOL ok = EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)nonce.length, NULL) == 1 &&
              EVP_DecryptInit_ex(ctx, NULL, NULL, (const uint8_t *)key.bytes, (const uint8_t *)nonce.bytes) == 1;
    if (ok && aad.length > 0) {
        ok = EVP_DecryptUpdate(ctx, NULL, &aadOut, (const uint8_t *)aad.bytes, (int)aad.length) == 1;
    }
    if (ok && isGCM) {
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tagCopy) == 1;
    }
    if (ok) {
        ok = EVP_DecryptUpdate(ctx, outPtr, &outLen, ctPtr, (int)ctLen) == 1;
    }
    if (ok && !isGCM) {
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tagCopy) == 1;
    }
    if (ok) {
        ok = EVP_DecryptFinal_ex(ctx, outPtr + outLen, &finalLen) == 1;
    }
    EVP_CIPHER_CTX_free(ctx);

    if (!ok) {
        OPENSSL_cleanse(outPtr, out.length);
        if (error) {
            *error = pgpAEADError(isGCM ? @"AES-GCM authentication failed" : @"OCB authentication tag verification failed");
        }
        return nil;
    }
    NSData *result = [NSData dataWithBytes:outPtr length:(NSUInteger)(outLen + finalLen)];
    OPENSSL_cleanse(outPtr, out.length);
    return result;
}

@implementation PGPAEAD

+ (nullable NSData *)hkdfSHA256WithIKM:(NSData *)ikm salt:(nullable NSData *)salt info:(NSData *)info outputLength:(NSUInteger)outLen {
    if (!ikm || ikm.length == 0 || outLen == 0) {
        return nil;
    }
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *kctx = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    if (!kctx) {
        if (kdf) { EVP_KDF_free(kdf); }
        return nil;
    }
    OSSL_PARAM params[5];
    int n = 0;
    params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0);
    params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm.bytes, ikm.length);
    if (salt.length > 0) {
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt.bytes, salt.length);
    }
    if (info.length > 0) {
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info.bytes, info.length);
    }
    params[n] = OSSL_PARAM_construct_end();

    NSMutableData *out = [NSMutableData dataWithLength:outLen];
    int ok = EVP_KDF_derive(kctx, out.mutableBytes, outLen, params);
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    if (ok != 1) {
        OPENSSL_cleanse(out.mutableBytes, out.length);
        return nil;
    }
    return out;
}

+ (BOOL)deriveSEIPDv2Key:(uint8_t[32])keyBufOut
                ivPrefix:(NSData * _Nullable __autoreleasing *)ivPrefixOut
          fromSessionKey:(NSData *)sessionKey
                    salt:(NSData *)salt
                    info:(NSData *)info
                 keySize:(NSUInteger)keySize
             ivPrefixLen:(NSUInteger)ivPrefixLen {
    NSData *okm = [self hkdfSHA256WithIKM:sessionKey salt:salt info:info outputLength:keySize + ivPrefixLen];
    if (!okm || okm.length != keySize + ivPrefixLen) {
        return NO;
    }
    memcpy(keyBufOut, okm.bytes, keySize);
    *ivPrefixOut = [okm subdataWithRange:NSMakeRange(keySize, ivPrefixLen)];
    if ([okm isKindOfClass:NSMutableData.class]) {
        NSMutableData *mutOkm = (NSMutableData *)okm;
        OPENSSL_cleanse(mutOkm.mutableBytes, mutOkm.length);
    }
    return YES;
}

+ (nullable NSData *)ocbEncrypt:(NSData *)plaintext key:(NSData *)key nonce:(NSData *)nonce aad:(nullable NSData *)aad error:(NSError * __autoreleasing _Nullable * _Nullable)error {
    return pgpAEADEncrypt(plaintext, key, nonce, aad, NO, error);
}

+ (nullable NSData *)ocbDecrypt:(NSData *)ciphertextWithTag key:(NSData *)key nonce:(NSData *)nonce aad:(nullable NSData *)aad error:(NSError * __autoreleasing _Nullable * _Nullable)error {
    return pgpAEADDecrypt(ciphertextWithTag, key, nonce, aad, NO, error);
}

+ (nullable NSData *)gcmEncrypt:(NSData *)plaintext key:(NSData *)key nonce:(NSData *)nonce aad:(nullable NSData *)aad error:(NSError * __autoreleasing _Nullable * _Nullable)error {
    return pgpAEADEncrypt(plaintext, key, nonce, aad, YES, error);
}

+ (nullable NSData *)gcmDecrypt:(NSData *)ciphertextWithTag key:(NSData *)key nonce:(NSData *)nonce aad:(nullable NSData *)aad error:(NSError * __autoreleasing _Nullable * _Nullable)error {
    return pgpAEADDecrypt(ciphertextWithTag, key, nonce, aad, YES, error);
}

+ (nullable NSData *)seipdV2EncryptBodyForPlaintext:(NSData *)plaintext cipherAlgorithm:(PGPSymmetricAlgorithm)cipherAlg aeadAlgorithm:(UInt8)aeadAlg chunkSizeOctet:(UInt8)chunkOctet salt:(NSData *)salt sessionKey:(NSData *)sessionKey error:(NSError * __autoreleasing _Nullable * _Nullable)error {
    NSUInteger keySize = pgpAEADKeySize(cipherAlg);
    NSUInteger ivPrefixLen = pgpSEIPDv2IVPrefixLength(aeadAlg);
    if (!plaintext || ivPrefixLen == 0 || chunkOctet > 16 || keySize == 0 || salt.length != 32 || sessionKey.length != keySize) {
        if (error) {
            *error = pgpAEADError(@"Invalid SEIPDv2 encryption parameters");
        }
        return nil;
    }

    BOOL isGCM = (aeadAlg == 3);
    uint8_t infoBytes[5] = {0xD2, 0x02, (uint8_t)cipherAlg, aeadAlg, chunkOctet};
    NSData *info = [NSData dataWithBytes:infoBytes length:5];
    uint8_t keyBuf[32] = {0};
    NSData *ivPrefix = nil;
    if (![self deriveSEIPDv2Key:keyBuf ivPrefix:&ivPrefix fromSessionKey:sessionKey salt:salt info:info keySize:keySize ivPrefixLen:ivPrefixLen]) {
        if (error) { *error = pgpAEADError(@"HKDF key derivation failed for SEIPDv2"); }
        return nil;
    }
    NSData *keyData = [NSData dataWithBytesNoCopy:keyBuf length:keySize freeWhenDone:NO];

    NSMutableData *body = [NSMutableData dataWithCapacity:plaintext.length + 64];
    uint8_t hdr[4] = {2, (uint8_t)cipherAlg, aeadAlg, chunkOctet};
    [body appendBytes:hdr length:4];
    [body appendData:salt];

    uint64_t chunkSize = (uint64_t)1 << ((uint64_t)chunkOctet + 6);
    uint64_t chunkIndex = 0;
    NSUInteger offset = 0;
    NSError *loopErr = nil;
    while (offset < plaintext.length) {
        NSUInteger sliceLen = (NSUInteger)MIN((uint64_t)(plaintext.length - offset), chunkSize);
        BOOL chunkOK = NO;
        @autoreleasepool {
            NSData *chunkPlain = [plaintext subdataWithRange:NSMakeRange(offset, sliceLen)];
            NSData *ctWithTag = pgpAEADEncrypt(chunkPlain, keyData, pgpNonceWithIndex(ivPrefix, chunkIndex), info, isGCM, &loopErr);
            if (ctWithTag) {
                [body appendData:ctWithTag];
                chunkOK = YES;
            }
        }
        if (!chunkOK) {
            OPENSSL_cleanse(keyBuf, sizeof(keyBuf));
            if (error) { *error = loopErr; }
            return nil;
        }
        offset += sliceLen;
        chunkIndex++;
    }

    NSData *finalTag = pgpAEADEncrypt([NSData data], keyData, pgpNonceWithIndex(ivPrefix, chunkIndex), pgpSEIPDv2FinalAAD(info, (uint64_t)plaintext.length), isGCM, error);
    OPENSSL_cleanse(keyBuf, sizeof(keyBuf));
    if (!finalTag || finalTag.length != 16) {
        if (error && !*error) {
            *error = pgpAEADError(@"SEIPDv2 final tag generation failed");
        }
        return nil;
    }
    [body appendData:finalTag];
    return body;
}

+ (nullable NSData *)seipdV2DecryptBody:(NSData *)seipdBody sessionKey:(NSData *)sessionKey error:(NSError * __autoreleasing _Nullable * _Nullable)error {
    if (!seipdBody || seipdBody.length < 52) {
        if (error) { *error = pgpAEADError(@"SEIPDv2 packet too short"); }
        return nil;
    }
    const uint8_t *b = (const uint8_t *)seipdBody.bytes;
    if (b[0] != 2) {
        if (error) { *error = pgpAEADError(@"Unsupported SEIPDv2 version or AEAD mode"); }
        return nil;
    }
    NSUInteger ivPrefixLen = pgpSEIPDv2IVPrefixLength(b[2]);
    if (ivPrefixLen == 0) {
        if (error) { *error = pgpAEADError(@"Unsupported AEAD mode for SEIPDv2 (OCB and GCM supported)"); }
        return nil;
    }
    BOOL isGCM = (b[2] == 3);
    NSUInteger keySize = pgpAEADKeySize((PGPSymmetricAlgorithm)b[1]);
    UInt8 chunkOctet = b[3];
    if (keySize == 0 || chunkOctet > 16) {
        if (error) { *error = pgpAEADError(@"Invalid or unsupported SEIPDv2 cipher or chunk size octet"); }
        return nil;
    }
    if (sessionKey.length != keySize) {
        if (error) { *error = pgpAEADError(@"Session key length does not match SEIPDv2 cipher"); }
        return nil;
    }

    NSData *salt = [seipdBody subdataWithRange:NSMakeRange(4, 32)];
    NSData *info = [NSData dataWithBytes:(const uint8_t[]){0xD2, 0x02, b[1], b[2], b[3]} length:5];
    uint8_t keyBuf[32] = {0};
    NSData *ivPrefix = nil;
    if (![self deriveSEIPDv2Key:keyBuf ivPrefix:&ivPrefix fromSessionKey:sessionKey salt:salt info:info keySize:keySize ivPrefixLen:ivPrefixLen]) {
        if (error) { *error = pgpAEADError(@"HKDF derivation failed on SEIPDv2 decrypt"); }
        return nil;
    }
    NSData *keyData = [NSData dataWithBytesNoCopy:keyBuf length:keySize freeWhenDone:NO];

    NSData *encryptedData = [seipdBody subdataWithRange:NSMakeRange(36, seipdBody.length - 36)];
    uint64_t fullChunkSpan = ((uint64_t)1 << ((uint64_t)chunkOctet + 6)) + 16;
    NSMutableData *plainOut = [NSMutableData dataWithCapacity:encryptedData.length];
    NSUInteger pos = 0;
    uint64_t chunkIndex = 0;

    while (encryptedData.length - pos > 16) {
        uint64_t remainingBeforeFinalTag = (uint64_t)(encryptedData.length - pos - 16);
        uint64_t span = (remainingBeforeFinalTag > fullChunkSpan) ? fullChunkSpan : remainingBeforeFinalTag;
        if (span <= 16) {
            OPENSSL_cleanse(keyBuf, sizeof(keyBuf));
            OPENSSL_cleanse(plainOut.mutableBytes, plainOut.length);
            if (error) { *error = pgpAEADError(@"Invalid or empty SEIPDv2 chunk"); }
            return nil;
        }

        NSError *decErr = nil;
        BOOL chunkOK = NO;
        @autoreleasepool {
            NSData *chunkWithTag = [encryptedData subdataWithRange:NSMakeRange(pos, (NSUInteger)span)];
            NSData *chunkPlain = pgpAEADDecrypt(chunkWithTag, keyData, pgpNonceWithIndex(ivPrefix, chunkIndex), info, isGCM, &decErr);
            if (chunkPlain) {
                [plainOut appendData:chunkPlain];
                chunkOK = YES;
            }
        }
        if (!chunkOK) {
            OPENSSL_cleanse(keyBuf, sizeof(keyBuf));
            OPENSSL_cleanse(plainOut.mutableBytes, plainOut.length);
            if (error) { *error = decErr ?: pgpAEADError(@"SEIPDv2 chunk authentication failed"); }
            return nil;
        }
        pos += (NSUInteger)span;
        chunkIndex++;
    }

    if (encryptedData.length - pos != 16) {
        OPENSSL_cleanse(keyBuf, sizeof(keyBuf));
        OPENSSL_cleanse(plainOut.mutableBytes, plainOut.length);
        if (error) { *error = pgpAEADError(@"SEIPDv2 trailing bytes count invalid before final tag"); }
        return nil;
    }

    NSData *finalTag = [encryptedData subdataWithRange:NSMakeRange(pos, 16)];
    NSData *finalCheck = pgpAEADDecrypt(finalTag, keyData, pgpNonceWithIndex(ivPrefix, chunkIndex), pgpSEIPDv2FinalAAD(info, (uint64_t)plainOut.length), isGCM, nil);
    OPENSSL_cleanse(keyBuf, sizeof(keyBuf));
    if (!finalCheck || finalCheck.length != 0) {
        OPENSSL_cleanse(plainOut.mutableBytes, plainOut.length);
        if (error) { *error = pgpAEADError(@"SEIPDv2 final summary tag verification failed"); }
        return nil;
    }

    NSData *result = [NSData dataWithData:plainOut];
    OPENSSL_cleanse(plainOut.mutableBytes, plainOut.length);
    return result;
}

@end
