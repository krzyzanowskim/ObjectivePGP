//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPCryptoUtils.h"
#import "PGPRSA.h"
#import "PGPDSA.h"
#import "PGPElgamal.h"
#import "NSArray+PGPUtils.h"
#import "PGPPublicKeyPacket+Private.h"
#import "PGPSecretKeyPacket.h"
#import "PGPMacros+Private.h"
#import "PGPBigNum+Private.h"
#import "PGPLogging.h"

#import <CommonCrypto/CommonCrypto.h>
#import <Security/Security.h>

#import <openssl/aes.h>
#import <openssl/blowfish.h>
#import <openssl/camellia.h>
#import <openssl/cast.h>
#import <openssl/des.h>
#import <openssl/idea.h>
#import <openssl/ripemd.h>

NS_ASSUME_NONNULL_BEGIN

@implementation PGPCryptoUtils

// Block size (octets)
+ (NSUInteger)blockSizeOfSymmetricAlhorithm:(PGPSymmetricAlgorithm)symmetricAlgorithm {
    switch (symmetricAlgorithm) {
        case PGPSymmetricPlaintext:
            break;
        case PGPSymmetricIDEA:
            return IDEA_BLOCK;
        case PGPSymmetricTripleDES:
            return kCCBlockSize3DES;
        case PGPSymmetricCAST5:
            return kCCBlockSizeCAST;
        case PGPSymmetricBlowfish:
            return kCCBlockSizeBlowfish; // 64bit
        case PGPSymmetricAES128:
        case PGPSymmetricAES192:
        case PGPSymmetricAES256:
            return kCCBlockSizeAES128;
        case PGPSymmetricTwofish256:
            return 16; // 128bit
        case PGPSymmetricMax:
            break;
    }
    return NSNotFound;
}

// Key size (octets)
+ (NSUInteger)keySizeOfSymmetricAlgorithm:(PGPSymmetricAlgorithm)symmetricAlgorithm {
    switch (symmetricAlgorithm) {
        case PGPSymmetricIDEA:
            return IDEA_KEY_LENGTH;
        case PGPSymmetricTripleDES:
            return kCCKeySize3DES; // 24 or 8 ?
        case PGPSymmetricCAST5:
            return kCCKeySizeMaxCAST;
        case PGPSymmetricBlowfish:
            return kCCKeySizeMaxBlowfish; // 16 bit (?)
        case PGPSymmetricAES128:
            return kCCKeySizeAES128;
        case PGPSymmetricAES192:
            return kCCKeySizeAES192;
        case PGPSymmetricAES256:
            return kCCKeySizeAES256;
        case PGPSymmetricTwofish256:
            return 32;
        default:
            break;
    }
    return NSNotFound;
}

+ (NSUInteger)hashSizeOfHashAlhorithm:(PGPHashAlgorithm)hashAlgorithm {
    switch (hashAlgorithm) {
        case PGPHashMD5:
            return CC_MD5_DIGEST_LENGTH;
        case PGPHashSHA1:
            return CC_SHA1_DIGEST_LENGTH;
        case PGPHashSHA224:
            return CC_SHA224_DIGEST_LENGTH;
        case PGPHashSHA256:
            return CC_SHA256_DIGEST_LENGTH;
        case PGPHashSHA384:
            return CC_SHA384_DIGEST_LENGTH;
        case PGPHashSHA512:
            return CC_SHA512_DIGEST_LENGTH;
        case PGPHashRIPEMD160:
            return RIPEMD160_DIGEST_LENGTH; // confirm RIPE/MD 160 value
        case PGPHashSHA3_256:
            return 32;
        case PGPHashSHA3_512:
            return 64;
        default:
            break;
    }
    return NSNotFound;
}

+ (NSUInteger)v6SaltSizeOfHashAlgorithm:(PGPHashAlgorithm)hashAlgorithm {
    switch (hashAlgorithm) {
        case PGPHashSHA224:
        case PGPHashSHA256:
        case PGPHashSHA3_256:
            return 16;
        case PGPHashSHA384:
            return 24;
        case PGPHashSHA512:
        case PGPHashSHA3_512:
            return 32;
        default:
            return 0;
    }
}

+ (PGPSymmetricAlgorithm)aesAlgorithmForKeyLength:(NSUInteger)keyLength {
    switch (keyLength) {
        case 16: return PGPSymmetricAES128;
        case 24: return PGPSymmetricAES192;
        case 32: return PGPSymmetricAES256;
        default: return PGPSymmetricPlaintext;
    }
}

+ (NSData *)randomData:(NSUInteger)length {
    let data = [NSMutableData dataWithLength:length];
    int status = SecRandomCopyBytes(kSecRandomDefault, length, data.mutableBytes);
    NSAssert(status == errSecSuccess, @"Failed to generate secure random bytes");
    return data;
}

@end

NS_ASSUME_NONNULL_END
