//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//
//  A string to key (S2K) specifier encodes a mechanism for producing a key to be used with a symmetric block cipher from a string of octets.
//

#import "PGPS2K.h"

#import "PGPLogging.h"
#import "PGPMacros+Private.h"

#import <CommonCrypto/CommonCrypto.h>
#import <CommonCrypto/CommonDigest.h>
#import <openssl/core_names.h>
#import <openssl/crypto.h>
#import <openssl/evp.h>
#import <openssl/kdf.h>
#import <openssl/params.h>

#import "NSData+PGPUtils.h"
#import "NSMutableData+PGPUtils.h"
#import "PGPCryptoHash.h"
#import "PGPCryptoUtils.h"
#import "PGPFoundation.h"

NS_ASSUME_NONNULL_BEGIN

static const unsigned int PGP_SALT_SIZE = 8;
static const unsigned int PGP_DEFAULT_ITERATIONS_COUNT = 215;

@interface PGPS2K ()

@property (nonatomic, copy, readwrite) NSData *salt;
@property (nonatomic) UInt8 argon2Iterations;
@property (nonatomic) UInt8 argon2Parallelism;
@property (nonatomic) UInt8 argon2EncodedMemory;

@end

static NSData * _Nullable PGPArgon2idDeriveKey(NSData *passphrase, NSData *salt, UInt8 iterations, UInt8 parallelism, UInt8 encodedM, NSUInteger keyLength) {
    if (salt.length != 16 || iterations == 0 || iterations > 64 || parallelism == 0 || parallelism > 64 || keyLength == 0) {
        return nil;
    }
    if (encodedM < 3 || encodedM > 31) {
        return nil;
    }
    uint64_t memKiB = (uint64_t)1 << encodedM;
    if (memKiB < (uint64_t)8 * parallelism || memKiB > (2ULL * 1024ULL * 1024ULL)) {
        return nil;
    }
    if (memKiB * (uint64_t)iterations > (8ULL * 1024ULL * 1024ULL)) {
        return nil;
    }

    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
    EVP_KDF_CTX *kctx = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    if (!kctx) {
        if (kdf) { EVP_KDF_free(kdf); }
        return nil;
    }

    unsigned int iter = iterations;
    unsigned int lanes = parallelism;
    unsigned int threads = 1;
    uint32_t memcost = (uint32_t)memKiB;
    unsigned int version = 0x13;
    OSSL_PARAM params[8];
    int n = 0;
    const void *passBytes = passphrase.length > 0 ? passphrase.bytes : "";
    params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, (void *)passBytes, passphrase.length);
    params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt.bytes, salt.length);
    params[n++] = OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &iter);
    params[n++] = OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ARGON2_LANES, &lanes);
    params[n++] = OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_THREADS, &threads);
    params[n++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memcost);
    params[n++] = OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ARGON2_VERSION, &version);
    params[n] = OSSL_PARAM_construct_end();

    NSMutableData *out = [NSMutableData dataWithLength:keyLength];
    int ok = EVP_KDF_derive(kctx, out.mutableBytes, keyLength, params);
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    if (ok != 1) {
        OPENSSL_cleanse(out.mutableBytes, out.length);
        return nil;
    }
    return out;
}

@implementation PGPS2K

- (instancetype)initWithSpecifier:(PGPS2KSpecifier)specifier hashAlgorithm:(PGPHashAlgorithm)hashAlgorithm {
    if ((self = [super init])) {
        _specifier = specifier;
        _hashAlgorithm = hashAlgorithm;
        _salt = [PGPCryptoUtils randomData:specifier == PGPS2KSpecifierArgon2 ? 16 : PGP_SALT_SIZE];
        _iterationsCount = PGP_DEFAULT_ITERATIONS_COUNT;
        _argon2Iterations = 3;
        _argon2Parallelism = 4;
        _argon2EncodedMemory = 16;
    }
    return self;
}

+ (PGPS2K *)S2KFromData:(NSData *)data atPosition:(NSUInteger)position length:(nullable NSUInteger *)length {
    PGPAssertClass(data, NSData);

    PGPS2K *s2k = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierSimple hashAlgorithm:PGPHashSHA1]; // just default values, overriden in next line
    NSUInteger positionAfter = [s2k parseS2K:data atPosition:position];
    if (length) {
        *length = MAX(positionAfter - position, (NSUInteger)0);
    }
    return s2k;
}

- (NSUInteger)parseS2K:(NSData *)data atPosition:(NSUInteger)startingPosition {
    // S2K

    // string-to-key specifier is being given
    NSUInteger position = startingPosition;
    if (startingPosition > data.length || data.length - startingPosition < 2) {
        return startingPosition;
    }
    PGPS2KSpecifier parsedSpecifier = PGPS2KSpecifierSimple;
    [data getBytes:&parsedSpecifier range:(NSRange){position, 1}];
    position = position + 1;

    if (parsedSpecifier == PGPS2KSpecifierArgon2) {
        if (data.length - position < 19) {
            return startingPosition;
        }
        _specifier = parsedSpecifier;
        self.salt = [data subdataWithRange:NSMakeRange(position, 16)];
        position = position + 16;
        [data getBytes:&_argon2Iterations range:(NSRange){position, 1}];
        position = position + 1;
        [data getBytes:&_argon2Parallelism range:(NSRange){position, 1}];
        position = position + 1;
        [data getBytes:&_argon2EncodedMemory range:(NSRange){position, 1}];
        position = position + 1;
        return position;
    }

    // Octet  1:        hash algorithm
    PGPHashAlgorithm parsedHash = PGPHashUnknown;
    [data getBytes:&parsedHash range:(NSRange){position, 1}];
    position = position + 1;

    if (parsedSpecifier == PGPS2KSpecifierSimple) {
        _specifier = parsedSpecifier;
        _hashAlgorithm = parsedHash;
        return position;
    }

    // Octets 2-9:      8-octet salt value
    if (parsedSpecifier == PGPS2KSpecifierSalted || parsedSpecifier == PGPS2KSpecifierIteratedAndSalted) {
        NSUInteger needed = PGP_SALT_SIZE + (parsedSpecifier == PGPS2KSpecifierIteratedAndSalted ? 1 : 0);
        if (data.length - position < needed) {
            return startingPosition;
        }
        _specifier = parsedSpecifier;
        _hashAlgorithm = parsedHash;
        self.salt = [data subdataWithRange:(NSRange){position, PGP_SALT_SIZE}];
        position = position + self.salt.length;
        if (parsedSpecifier == PGPS2KSpecifierIteratedAndSalted) {
            UInt8 countByte = 0;
            [data getBytes:&countByte range:(NSRange){position, 1}];
            self->_iterationsCount = countByte;
            position = position + 1;
        }
        return position;
    }

    if (parsedSpecifier == PGPS2KSpecifierGnuDummy || parsedSpecifier == PGPS2KSpecifierDivertToCard) {
        // read 3 bytes, and check if it's "GNU" followed by 0x01 || 0x02
        const NSUInteger gnuMarkerSize = 4;
        if (data.length - position < gnuMarkerSize) {
            return startingPosition;
        }
        let gnuString = [[NSString alloc] initWithData:[data subdataWithRange:(NSRange){position, gnuMarkerSize - 1}] encoding:NSASCIIStringEncoding];
        if (PGPEqualObjects(gnuString, @"GNU")) {
            _specifier = parsedSpecifier;
            _hashAlgorithm = parsedHash;
            position = position + gnuMarkerSize;
            return position;
        }
        PGPLogWarning(@"Unknown S2K");
        return startingPosition;
    }

    PGPLogWarning(@"Unsupported S2K specifier %@", @(parsedSpecifier));
    return startingPosition;
}

- (UInt32)codedIterationsCount {
    UInt8 c = (UInt8)MIN(self.iterationsCount, (UInt32)255);
    return ((UInt32)16 + (c & 15)) << ((c >> 4) + 6);
}

- (nullable NSData *)buildKeyDataForPassphrase:(NSData *)passphrase prefix:(nullable NSData *)prefix salt:(NSData *)salt codedCount:(UInt32)codedCount {
    NSMutableData *secretBuf = nil;
    PGPUpdateBlock updateBlock = nil;
    switch (self.specifier) {
        case PGPS2KSpecifierGnuDummy:
            // no secret key
            break;
        case PGPS2KSpecifierSimple: {
            secretBuf = [NSMutableData dataWithData:prefix ?: [NSData data]];
            [secretBuf pgp_appendData:passphrase];
            updateBlock = ^(NS_NOESCAPE void (^update)(const void *data, int length)) {
                update(secretBuf.bytes, (int)secretBuf.length);
            };
        } break;
        case PGPS2KSpecifierSalted: {
            secretBuf = [NSMutableData dataWithData:prefix ?: [NSData data]];
            [secretBuf appendData:salt];
            [secretBuf pgp_appendData:passphrase];
            updateBlock = ^(NS_NOESCAPE void (^update)(const void *data, int length)) {
                update(secretBuf.bytes, (int)secretBuf.length);
            };
        } break;
        case PGPS2KSpecifierIteratedAndSalted: {
            secretBuf = [NSMutableData dataWithData:salt];
            [secretBuf pgp_appendData:passphrase];
            updateBlock = ^(NS_NOESCAPE void (^update)(const void *data, int length)) {
                if (prefix.length > 0) {
                    update(prefix.bytes, (int)prefix.length);
                }
                // RFC 9580 §3.7.1.3: if count <= (salt + passphrase).length, hash full (salt + passphrase) once
                if (secretBuf.length == 0) {
                    return;
                }
                if (codedCount <= secretBuf.length) {
                    update(secretBuf.bytes, (int)secretBuf.length);
                } else {
                    NSUInteger remaining = codedCount;
                    while (remaining > 0) {
                        NSUInteger chunkLen = MIN(remaining, secretBuf.length);
                        update(secretBuf.bytes, (int)chunkLen);
                        remaining -= chunkLen;
                    }
                }
            };
        } break;
        default:
            break;
    }

    NSData *result = updateBlock ? PGPCalculateHash(self.hashAlgorithm, updateBlock) : nil;
    if (secretBuf) {
        OPENSSL_cleanse(secretBuf.mutableBytes, secretBuf.length);
    }
    return result;
}

/**
 *  Calculate key for given passphrase
 *  An S2K specifier can be stored in the secret keyring to specify how
 *  to convert the passphrase to a key that unlocks the secret data.
 *  Simple S2K hashes the passphrase to produce the session key.
 *
 *  @param passphrase Passphrase
 *  @param symmetricAlgorithm    Cipher algorithm
 *
 *  @return NSData with key
 */
- (nullable NSData *)produceSessionKeyWithPassphrase:(NSString *)passphrase symmetricAlgorithm:(PGPSymmetricAlgorithm)symmetricAlgorithm {
    PGPAssertClass(passphrase, NSString);

    let passphraseData = [passphrase dataUsingEncoding:NSUTF8StringEncoding];
    NSUInteger keySize = [PGPCryptoUtils keySizeOfSymmetricAlgorithm:symmetricAlgorithm];
    if (keySize == 0 || keySize == NSNotFound || keySize > 32) {
        return nil;
    }
    if (self.specifier == PGPS2KSpecifierArgon2) {
        return PGPArgon2idDeriveKey(passphraseData, self.salt, self.argon2Iterations, self.argon2Parallelism, self.argon2EncodedMemory, keySize);
    }
    var hashData = [self buildKeyDataForPassphrase:passphraseData prefix:nil salt:self.salt codedCount:self.codedIterationsCount];
    if (!hashData) {
        return nil;
    }


    /*
     If the hash size is less than the key size, multiple instances of the
     hash context are created -- enough to produce the required key data.
     These instances are preloaded with 0, 1, 2, ... octets of zeros (that
     is to say, the first instance has no preloading, the second gets
     preloaded with 1 octet of zero, the third is preloaded with two
     octets of zeros, and so forth).
     */
    if (hashData.length < keySize) {
        Byte zero = 0;
        let prefix = [NSMutableData data];
        let expandedHashData = [NSMutableData dataWithData:hashData];
        while (expandedHashData.length < keySize) {
            [prefix appendBytes:&zero length:1];

            let prefixedHashData = [self buildKeyDataForPassphrase:passphraseData prefix:prefix salt:self.salt codedCount:self.codedIterationsCount];
            [expandedHashData appendData:prefixedHashData];
        }
        hashData = expandedHashData;
    }

    // the high-order (leftmost) octets of the hash are used as the key.
    return [hashData subdataWithRange:(NSRange){0, MIN(hashData.length, keySize)}];
}

#pragma mark - PGPExportable

- (nullable NSData *)export:(NSError * __autoreleasing _Nullable *)error {
    NSMutableData *data = [NSMutableData data];
    [data appendBytes:&_specifier length:1];
    if (self.specifier == PGPS2KSpecifierArgon2) {
        if (self.salt.length != 16) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Argon2 S2K requires a 16-octet salt" }];
            }
            return nil;
        }
        [data appendData:self.salt];
        [data appendBytes:&self->_argon2Iterations length:1];
        [data appendBytes:&self->_argon2Parallelism length:1];
        [data appendBytes:&self->_argon2EncodedMemory length:1];
        return data;
    }
    [data appendBytes:&_hashAlgorithm length:1];

    if (self.specifier == PGPS2KSpecifierSalted || self.specifier == PGPS2KSpecifierIteratedAndSalted) {
        [data appendData:self.salt];
    }

    if (self.specifier == PGPS2KSpecifierIteratedAndSalted) {
        if (self.iterationsCount > 255) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:0 userInfo:@{ NSLocalizedDescriptionKey: @"Invalid S2K count octet" }];
            }
            return nil;
        }
        uint8_t countOctet = (uint8_t)self->_iterationsCount;
        [data appendBytes:&countOctet length:1];
    }

    return data;
}

#pragma mark - isEqual

- (BOOL)isEqual:(id)other {
    if (self == other) { return YES; }
    if (![other isKindOfClass:self.class]) { return NO; }
    PGPS2K *s2k = (PGPS2K *)other;
    if (self.specifier != s2k.specifier) { return NO; }
    if (self.specifier == PGPS2KSpecifierArgon2) {
        return PGPEqualObjects(self.salt, s2k.salt) &&
               self.argon2Iterations == s2k.argon2Iterations &&
               self.argon2Parallelism == s2k.argon2Parallelism &&
               self.argon2EncodedMemory == s2k.argon2EncodedMemory;
    }
    if (self.hashAlgorithm != s2k.hashAlgorithm) { return NO; }
    if (self.specifier == PGPS2KSpecifierSalted || self.specifier == PGPS2KSpecifierIteratedAndSalted) {
        if (!PGPEqualObjects(self.salt, s2k.salt)) { return NO; }
    }
    if (self.specifier == PGPS2KSpecifierIteratedAndSalted) {
        return self.iterationsCount == s2k.iterationsCount;
    }
    return YES;
}

- (NSUInteger)hash {
    NSUInteger prime = 31;
    NSUInteger result = 1;
    result = prime * result + self.specifier;
    if (self.specifier == PGPS2KSpecifierArgon2) {
        result = prime * result + self.salt.hash;
        result = prime * result + self.argon2Iterations;
        result = prime * result + self.argon2Parallelism;
        result = prime * result + self.argon2EncodedMemory;
    } else {
        result = prime * result + self.hashAlgorithm;
        if (self.specifier == PGPS2KSpecifierSalted || self.specifier == PGPS2KSpecifierIteratedAndSalted) {
            result = prime * result + self.salt.hash;
        }
        if (self.specifier == PGPS2KSpecifierIteratedAndSalted) {
            result = prime * result + self.iterationsCount;
        }
    }
    return result;
}

#pragma mark - NSCopying

- (id)copyWithZone:(nullable NSZone *)zone {
    let duplicate = PGPCast([[self.class allocWithZone:zone] initWithSpecifier:self.specifier hashAlgorithm:self.hashAlgorithm], PGPS2K);
    duplicate.salt = [self.salt copyWithZone:zone];
    duplicate.iterationsCount = self.iterationsCount;
    duplicate.argon2Iterations = self.argon2Iterations;
    duplicate.argon2Parallelism = self.argon2Parallelism;
    duplicate.argon2EncodedMemory = self.argon2EncodedMemory;
    return duplicate;
}

@end

NS_ASSUME_NONNULL_END
