//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//
//  A Secret-Key packet contains all the information that is found in a
//  Public-Key packet, including the public-key material, but also
//  includes the secret-key material after all the public-key fields.

#import <openssl/crypto.h>
#import "PGPSecretKeyPacket.h"
#import "PGPSecretKeyPacket+Private.h"
#import "PGPPacket+Private.h"
#import "PGPMPI.h"
#import "PGPS2K.h"
#import "PGPTypes.h"
#import "NSMutableData+PGPUtils.h"

#import "PGPLogging.h"
#import "PGPMacros+Private.h"
#import "PGPFoundation.h"

#import "NSData+PGPUtils.h"
#import "PGPCryptoCFB.h"
#import "PGPAEAD.h"
#import "PGPCryptoUtils.h"
#import "PGPRSA.h"

NS_ASSUME_NONNULL_BEGIN

static BOOL PGPV6DisallowedS2KHash(PGPS2K *s2k) {
    if (!s2k || s2k.specifier == PGPS2KSpecifierArgon2) { return NO; }
    PGPHashAlgorithm h = s2k.hashAlgorithm;
    return h == PGPHashMD5 || h == PGPHashSHA1 || h == PGPHashRIPEMD160;
}

@interface PGPSecretKeyPacket ()

- (BOOL)parseRawSecretMPIsFromData:(NSData *)data error:(NSError * __autoreleasing _Nullable *)error;

@property (nonatomic) BOOL wasDecrypted; // is decrypted

@end

@implementation PGPSecretKeyPacket

- (PGPPacketTag)tag {
    return PGPSecretKeyPacketTag;
}

- (NSString *)description {
    return [NSString stringWithFormat:@"%@ isEncryptedWithPassphrase: %@", super.description, @(self.isEncryptedWithPassphrase)];
}

// Don't really know if key is passphrase protected.
// Check the S2K settings and assume if the passphrase is set.
- (BOOL)isEncryptedWithPassphrase {
    if (self.wasDecrypted) {
        return NO;
    }

    return self.s2kUsage != PGPS2KUsageNonEncrypted;
}

- (nullable PGPMPI *)secretMPI:(NSString *)identifier {
    for (PGPMPI *mpi in self.secretMPIs) {
        if (PGPEqualObjects(mpi.identifier, identifier)) {
            return mpi;
        }
    }

    return nil;
}

- (PGPFingerprint *)fingerprint {
    return [super fingerprint];
}

- (NSUInteger)parsePacketBody:(NSData *)packetBody error:(NSError * __autoreleasing _Nullable *)error {
    PGPAssertClass(packetBody, NSData);

    NSUInteger position = [super parsePacketBody:packetBody error:error];
    if (error && *error) {
        return packetBody.length;
    }
    if (self.version != 0x04 && self.version != 0x03 && self.version != 0x06) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Unsupported secret key version" }];
        }
        return packetBody.length;
    }
    if (position + 1 > packetBody.length) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Missing S2K usage octet" }];
        }
        return packetBody.length;
    }

    [packetBody getBytes:&_s2kUsage range:(NSRange){position, 1}];
    position = position + 1;

    NSUInteger fixedSecLen = [PGPPublicKeyPacket fixedSecretKeyLengthForAlgorithm:self.publicKeyAlgorithm];

    if (self.version == 0x06) {
        if (_s2kUsage == PGPS2KUsageNonEncrypted) {
            if (fixedSecLen > 0) {
                if (position + fixedSecLen != packetBody.length) {
                    if (error) {
                        *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Invalid unencrypted v6 secret key length" }];
                    }
                    return packetBody.length;
                }
                self.rawSecretKeyData = [packetBody subdataWithRange:NSMakeRange(position, fixedSecLen)];
                self.secretMPIs = @[];
            } else {
                NSData *plainSecrets = [packetBody subdataWithRange:NSMakeRange(position, packetBody.length - position)];
                if (![self parseRawSecretMPIsFromData:plainSecrets error:error]) {
                    return packetBody.length;
                }
                self.rawSecretKeyData = nil;
            }
            return packetBody.length;
        }
        if (_s2kUsage == PGPS2KUsageAEAD || _s2kUsage == PGPS2KUsageEncryptedAndHashed) {
            if (position + 1 > packetBody.length) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Missing v6 S2K parameter length" }];
                }
                return packetBody.length;
            }
            uint8_t paramsCount = 0;
            [packetBody getBytes:&paramsCount range:(NSRange){position, 1}];
            position = position + 1;
            if (position + paramsCount > packetBody.length || paramsCount < 3) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Invalid v6 S2K parameter block length" }];
                }
                return packetBody.length;
            }
            self.v6S2KParamsData = [packetBody subdataWithRange:NSMakeRange(position, paramsCount)];
            const uint8_t *pBytes = (const uint8_t *)self.v6S2KParamsData.bytes;
            self.symmetricAlgorithm = (PGPSymmetricAlgorithm)pBytes[0];
            NSUInteger symKeyLen = [PGPCryptoUtils keySizeOfSymmetricAlgorithm:self.symmetricAlgorithm];
            if (symKeyLen == 0 || symKeyLen == NSNotFound || (_s2kUsage == PGPS2KUsageAEAD && self.symmetricAlgorithm != PGPSymmetricAES128 && self.symmetricAlgorithm != PGPSymmetricAES192 && self.symmetricAlgorithm != PGPSymmetricAES256)) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Invalid symmetric cipher for v6 S2K secret key" }];
                }
                return packetBody.length;
            }
            NSUInteger aeadExtra = 0;
            if (_s2kUsage == PGPS2KUsageAEAD) {
                self.aeadAlgorithm = paramsCount >= 2 ? pBytes[1] : 0;
                aeadExtra = 1;
            }
            self.ivData = nil;
            NSUInteger nonceLen = (_s2kUsage == PGPS2KUsageAEAD) ? (self.aeadAlgorithm == 2 ? 15 : (self.aeadAlgorithm == 3 ? 12 : 0)) : (NSUInteger)[PGPCryptoUtils blockSizeOfSymmetricAlhorithm:self.symmetricAlgorithm];
            NSUInteger s2kHeaderLen = 1 + aeadExtra + 1;
            if (nonceLen == 0 || nonceLen == NSNotFound || nonceLen > 16 || self.v6S2KParamsData.length <= s2kHeaderLen + nonceLen) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Invalid v6 S2K parameter block sizes" }];
                }
                return packetBody.length;
            }
            uint8_t s2kOctetCount = pBytes[s2kHeaderLen - 1];
            if ((NSUInteger)s2kHeaderLen + s2kOctetCount + nonceLen != self.v6S2KParamsData.length || s2kOctetCount == 0) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"v6 inner S2K length mismatch" }];
                }
                return packetBody.length;
            }
            NSData *s2kData = [self.v6S2KParamsData subdataWithRange:NSMakeRange(s2kHeaderLen, s2kOctetCount)];
            NSUInteger parsedS2KLen = 0;
            self.s2k = [PGPS2K S2KFromData:s2kData atPosition:0 length:&parsedS2KLen];
            if (!self.s2k || parsedS2KLen != s2kOctetCount) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Invalid v6 S2K specifier" }];
                }
                return packetBody.length;
            }
            if (self.s2k.specifier == PGPS2KSpecifierArgon2 && _s2kUsage != PGPS2KUsageAEAD) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Argon2 S2K is only allowed with AEAD usage (253)" }];
                }
                return packetBody.length;
            }
            if (self.s2k.specifier != PGPS2KSpecifierArgon2 && self.s2k.specifier != PGPS2KSpecifierIteratedAndSalted && self.s2k.specifier != PGPS2KSpecifierSalted) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Disallowed S2K specifier for v6 key" }];
                }
                return packetBody.length;
            }
            if (PGPV6DisallowedS2KHash(self.s2k)) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Disallowed weak S2K hash for v6 secret key (RFC 9580 9.5)" }];
                }
                return packetBody.length;
            }
            NSUInteger nonceOff = self.v6S2KParamsData.length - nonceLen;
            self.ivData = [self.v6S2KParamsData subdataWithRange:NSMakeRange(nonceOff, nonceLen)];
            position = position + paramsCount;
            self.encryptedMPIPartData = [packetBody subdataWithRange:NSMakeRange(position, packetBody.length - position)];
            if (self.encryptedMPIPartData.length < ((_s2kUsage == PGPS2KUsageAEAD) ? 16 : 20) ||
                (fixedSecLen > 0 && _s2kUsage == PGPS2KUsageAEAD && self.encryptedMPIPartData.length != fixedSecLen + 16) ||
                (fixedSecLen > 0 && _s2kUsage == PGPS2KUsageEncryptedAndHashed && self.encryptedMPIPartData.length != fixedSecLen + 20)) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Invalid v6 encrypted secret key data length" }];
                }
                return packetBody.length;
            }
            self.secretMPIs = @[];
            return packetBody.length;
        }
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Disallowed S2K usage for v6 secret key" }];
        }
        return packetBody.length;
    }

    if (fixedSecLen > 0 && _s2kUsage == PGPS2KUsageNonEncrypted) {
        if (position + fixedSecLen + 2 != packetBody.length) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Invalid unencrypted v4 raw secret key length" }];
            }
            return packetBody.length;
        }
        NSData *secSlice = [packetBody subdataWithRange:NSMakeRange(position, fixedSecLen)];
        UInt16 expectedChecksum = 0;
        [packetBody getBytes:&expectedChecksum range:(NSRange){position + fixedSecLen, 2}];
        expectedChecksum = CFSwapInt16BigToHost(expectedChecksum);
        if (secSlice.pgp_Checksum != expectedChecksum) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Secret key checksum mismatch" }];
            }
            return packetBody.length;
        }
        self.rawSecretKeyData = secSlice;
        self.secretMPIs = @[];
        return position + fixedSecLen + 2;
    }

    if (self.s2kUsage != PGPS2KUsageEncrypted && self.s2kUsage != PGPS2KUsageEncryptedAndHashed &&
        self.s2kUsage != PGPS2KUsageAEAD && self.s2kUsage != PGPS2KUsageNonEncrypted) {
        self.symmetricAlgorithm = (PGPSymmetricAlgorithm)self.s2kUsage;
        self.s2k = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierSimple hashAlgorithm:PGPHashMD5];
    }

    NSData *encryptedData = [packetBody subdataWithRange:(NSRange){position, packetBody.length - position}];
    NSUInteger length = 0;
    if (self.isEncryptedWithPassphrase) {
        if (![self parseEncryptedPart:encryptedData length:&length error:error]) {
            if (error && !*error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Invalid encrypted secret key part" }];
            }
            return packetBody.length;
        }
        position = position + length;
    } else if ([self parseUnencryptedPart:encryptedData length:&length error:error]) {
        position = position + length;
    }

    return position;
}

- (BOOL)parseEncryptedPart:(NSData *)data length:(NSUInteger *)length error:(NSError * __autoreleasing _Nullable *)error {
    NSUInteger position = 0;

    if (self.s2kUsage == PGPS2KUsageEncrypted || self.s2kUsage == PGPS2KUsageEncryptedAndHashed || self.s2kUsage == PGPS2KUsageAEAD) {
        // S2K usage 253, 254, or 255: one-octet symmetric encryption algorithm.
        if (position + 1 > data.length) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated secret key S2K cipher"}]; }
            return NO;
        }
        [data getBytes:&_symmetricAlgorithm range:(NSRange){position, 1}];
        position = position + 1;

        if (self.s2kUsage == PGPS2KUsageAEAD) {
            if (position + 1 > data.length) {
                if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated AEAD mode octet"}]; }
                return NO;
            }
            [data getBytes:&_aeadAlgorithm range:(NSRange){position, 1}];
            position = position + 1;
            BOOL isAES = (self.symmetricAlgorithm == PGPSymmetricAES128 || self.symmetricAlgorithm == PGPSymmetricAES192 || self.symmetricAlgorithm == PGPSymmetricAES256);
            if ((self.aeadAlgorithm != 2 && self.aeadAlgorithm != 3) || !isAES) {
                if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Unsupported AEAD mode or cipher for S2K 253"}]; }
                return NO;
            }
        }

        // S2K
        NSUInteger s2kParsedLength = 0;
        self.s2k = [PGPS2K S2KFromData:data atPosition:position length:&s2kParsedLength];
        if (s2kParsedLength == 0 || position + s2kParsedLength > data.length) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated secret key S2K specifier"}]; }
            return NO;
        }
        position = position + s2kParsedLength;
    }
    if (self.s2kUsage == PGPS2KUsageAEAD && self.s2k.specifier != PGPS2KSpecifierArgon2 && self.s2k.specifier != PGPS2KSpecifierIteratedAndSalted && self.s2k.specifier != PGPS2KSpecifierSalted) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Disallowed S2K specifier for AEAD usage 253"}]; }
        return NO;
    }
    if (self.s2k.specifier == PGPS2KSpecifierArgon2 && self.s2kUsage != PGPS2KUsageAEAD) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Argon2 S2K is only allowed with AEAD usage (253)"}]; }
        return NO;
    }

    if (self.s2k.specifier == PGPS2KSpecifierGnuDummy) {
        self.ivData = nil;
    } else if (self.s2k.specifier == PGPS2KSpecifierDivertToCard) {
        self.ivData = NSData.data;
    } else if (self.s2kUsage != PGPS2KUsageNonEncrypted) {
        // Initial Vector (IV) of the same length as the cipher's block size
        NSUInteger blockSize = (self.s2kUsage == PGPS2KUsageAEAD) ? (self.aeadAlgorithm == 2 ? 15 : (self.aeadAlgorithm == 3 ? 12 : 0)) : (NSUInteger)[PGPCryptoUtils blockSizeOfSymmetricAlhorithm:self.symmetricAlgorithm];
        if (blockSize == 0 || blockSize > 16 || position + blockSize > data.length) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid secret key IV block size or truncated IV"}]; }
            return NO;
        }
        self.ivData = [data subdataWithRange:(NSRange){position, blockSize}];
        position = position + blockSize;
    } else if (error) {
        *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Cannot export packet. Unsupported S2K setup."}];
        *length = data.length;
        return NO;
    }

    // encrypted MPIArray
    // checksum or hash is encrypted together with the algorithm-specific fields (mpis) (if string-to-key usage octet is not zero).
    self.encryptedMPIPartData = [data subdataWithRange:(NSRange){position, data.length - position}];
    NSUInteger fixedSecLen = [PGPPublicKeyPacket fixedSecretKeyLengthForAlgorithm:self.publicKeyAlgorithm];
    if (self.s2kUsage == PGPS2KUsageAEAD) {
        if (self.encryptedMPIPartData.length < 16 || (fixedSecLen > 0 && self.encryptedMPIPartData.length != fixedSecLen + 16)) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid AEAD secret key ciphertext length"}]; }
            return NO;
        }
    } else if (self.s2k.specifier != PGPS2KSpecifierGnuDummy && self.s2k.specifier != PGPS2KSpecifierDivertToCard) {
        NSUInteger minLen = (self.s2kUsage == PGPS2KUsageEncryptedAndHashed) ? 20 : 2;
        if (self.encryptedMPIPartData.length < minLen ||
            (fixedSecLen > 0 && self.s2kUsage == PGPS2KUsageEncryptedAndHashed && self.encryptedMPIPartData.length != fixedSecLen + 20)) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid encrypted secret key ciphertext length"}]; }
            return NO;
        }
    }

    *length = data.length;
    return YES;
}

/**
 *  Cleartext part, parse cleartext or unencrypted data
 *  Store decrypted values in secretMPI array
 *
 *  @param data packet data
 *  @param error error
 *
 *  @return length
 */
- (BOOL)parseRawSecretMPIsFromData:(NSData *)data error:(NSError * __autoreleasing _Nullable *)error {
    __block NSUInteger pos = 0;
    __block BOOL ok = YES;
    PGPMPI *(^readMPI)(NSString *) = ^PGPMPI *(NSString *identifier) {
        if (!ok || pos + 2 > data.length) { ok = NO; return nil; }
        UInt16 bitsBE = 0;
        [data getBytes:&bitsBE range:NSMakeRange(pos, 2)];
        NSUInteger n = (NSUInteger)(CFSwapInt16BigToHost(bitsBE) + 7) / 8;
        if (pos + 2 + n > data.length) { ok = NO; return nil; }
        PGPMPI *m = [[PGPMPI alloc] initWithMPIData:data identifier:identifier atPosition:pos];
        pos += 2 + n;
        return m;
    };
    NSArray<PGPMPI *> *mpis = nil;
    switch (self.publicKeyAlgorithm) {
        case PGPPublicKeyAlgorithmRSA:
        case PGPPublicKeyAlgorithmRSAEncryptOnly:
        case PGPPublicKeyAlgorithmRSASignOnly: {
            PGPMPI *mD = readMPI(PGPMPIdentifierD);
            PGPMPI *mP = readMPI(PGPMPIdentifierP);
            PGPMPI *mQ = readMPI(PGPMPIdentifierQ);
            PGPMPI *mU = readMPI(PGPMPIdentifierU);
            if (mD && mP && mQ && mU) { mpis = @[mD, mP, mQ, mU]; }
        } break;
        case PGPPublicKeyAlgorithmDSA:
        case PGPPublicKeyAlgorithmElgamal: {
            PGPMPI *mX = readMPI(PGPMPIdentifierX);
            if (mX) { mpis = @[mX]; }
        } break;
        case PGPPublicKeyAlgorithmECDSA:
        case PGPPublicKeyAlgorithmECDH: {
            PGPMPI *mD = readMPI(PGPMPIdentifierD);
            if (mD) { mpis = @[mD]; }
        } break;
        case PGPPublicKeyAlgorithmEdDSA: {
            PGPMPI *mD = readMPI(PGPMPIdentifierD);
            if (mD) { mpis = @[mD]; }
        } break;
        default:
            break;
    }
    if (!ok || !mpis || pos != data.length) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Invalid secret key MPI data alignment" }];
        }
        return NO;
    }
    self.secretMPIs = mpis;
    return YES;
}

- (BOOL)parseUnencryptedPart:(NSData *)data length:(nullable NSUInteger *)length error:(NSError * __autoreleasing _Nullable *)error {
    NSUInteger position = 0;
    if (self.s2kUsage == PGPS2KUsageEncryptedAndHashed && data.length < 20) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseInvalid userInfo:@{ NSLocalizedDescriptionKey: @"Decrypted hash mismatch, invalid passphrase." }]; }
        if (length) { *length = data.length; }
        return NO;
    }
    if (self.s2kUsage != PGPS2KUsageEncryptedAndHashed && data.length < 2) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseInvalid userInfo:@{ NSLocalizedDescriptionKey: @"Decrypted checksum mismatch, invalid passphrase." }]; }
        if (length) { *length = data.length; }
        return NO;
    }

    // check hash before read actual data
    // hash is physically located at the end of dataBody
    switch (self.s2kUsage) {
        case PGPS2KUsageEncryptedAndHashed: {
            // a 20-octet SHA-1 hash of the plaintext of the algorithm-specific portion.
            NSUInteger hashSize = [PGPCryptoUtils hashSizeOfHashAlhorithm:PGPHashSHA1];
            if (hashSize == NSNotFound) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseInvalid userInfo:@{ NSLocalizedDescriptionKey: @"Decrypted hash mismatch, invalid passphrase." }];
                }
                if (length) {
                    *length = data.length;
                }
                return NO;
            }

            let clearTextData = [data subdataWithRange:(NSRange){0, data.length - hashSize}];
            let hashData = [data subdataWithRange:(NSRange){data.length - hashSize, hashSize}];
            let calculatedHashData = clearTextData.pgp_SHA1;

            if (!PGPEqualObjects(hashData,calculatedHashData)) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseInvalid userInfo:@{ NSLocalizedDescriptionKey: @"Decrypted hash mismatch, invalid passphrase." }];
                }
                if (length) {
                    *length = data.length;
                }
                return NO;
            }

        } break;
        default: {
            // a two-octet checksum of the plaintext of the algorithm-specific portion
            NSUInteger checksumLength = 2;
            let clearTextData = [data subdataWithRange:(NSRange){0, data.length - checksumLength}];
            let checksumData = [data subdataWithRange:(NSRange){data.length - checksumLength, checksumLength}];
            NSUInteger calculatedChecksum = clearTextData.pgp_Checksum;

            UInt16 checksum = 0;
            [checksumData getBytes:&checksum length:checksumLength];
            checksum = CFSwapInt16BigToHost(checksum);

            if (checksum != calculatedChecksum) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Decrypted hash mismatch, check passphrase." }];
                }

                if (length) {
                    *length = data.length;
                }
                return NO;
            }
        } break;
    }

    // now read the actual data
    switch (self.publicKeyAlgorithm) {
        case PGPPublicKeyAlgorithmRSA:
        case PGPPublicKeyAlgorithmRSAEncryptOnly:
        case PGPPublicKeyAlgorithmRSASignOnly: {
            // multiprecision integer (MPI) of RSA secret exponent d.
            let mpiD = [[PGPMPI alloc] initWithMPIData:data identifier:PGPMPIdentifierD atPosition:position];
            position = position + mpiD.packetLength;

            // MPI of RSA secret prime value p.
            let mpiP = [[PGPMPI alloc] initWithMPIData:data identifier:PGPMPIdentifierP atPosition:position];
            position = position + mpiP.packetLength;

            // MPI of RSA secret prime value q (p < q).
            let mpiQ = [[PGPMPI alloc] initWithMPIData:data identifier:PGPMPIdentifierQ atPosition:position];
            position = position + mpiQ.packetLength;

            // MPI of u, the multiplicative inverse of p, mod q.
            let mpiU = [[PGPMPI alloc] initWithMPIData:data identifier:PGPMPIdentifierU atPosition:position];
            position = position + mpiU.packetLength;

            self.secretMPIs = @[mpiD, mpiP, mpiQ, mpiU];
        } break;
        case PGPPublicKeyAlgorithmDSA:
        case PGPPublicKeyAlgorithmElgamal: {
            // MPI of DSA secret exponent x.
            // MPI of Elgamal secret exponent x.
            let mpiX = [[PGPMPI alloc] initWithMPIData:data identifier:PGPMPIdentifierX atPosition:position];
            position = position + mpiX.packetLength;

            self.secretMPIs = @[mpiX];
        } break;
        case PGPPublicKeyAlgorithmECDSA:
        case PGPPublicKeyAlgorithmECDH: {
            let mpiEC_D = [[PGPMPI alloc] initWithMPIData:data identifier:PGPMPIdentifierD atPosition:position];
            position = position + mpiEC_D.packetLength;

            self.secretMPIs = @[mpiEC_D];
        } break;
        case PGPPublicKeyAlgorithmEdDSA: {
            let mpiEC_SEED = [[PGPMPI alloc] initWithMPIData:data identifier:PGPMPIdentifierD atPosition:position];
            position = position + mpiEC_SEED.packetLength;

            self.secretMPIs = @[mpiEC_SEED];
        } break;
        case PGPPublicKeyAlgorithmElgamalEncryptorSign:
        case PGPPublicKeyAlgorithmDiffieHellman:
        case PGPPublicKeyAlgorithmX25519:
        case PGPPublicKeyAlgorithmX448:
        case PGPPublicKeyAlgorithmEd25519:
        case PGPPublicKeyAlgorithmEd448:
        case PGPPublicKeyAlgorithmMLDSA65_Ed25519:
        case PGPPublicKeyAlgorithmMLDSA87_Ed448:
        case PGPPublicKeyAlgorithmSLHDSA128s:
        case PGPPublicKeyAlgorithmSLHDSA128f:
        case PGPPublicKeyAlgorithmSLHDSA256s:
        case PGPPublicKeyAlgorithmMLKEM768_X25519:
        case PGPPublicKeyAlgorithmMLKEM1024_X448:
        case PGPPublicKeyAlgorithmPrivate1:
        case PGPPublicKeyAlgorithmPrivate2:
        case PGPPublicKeyAlgorithmPrivate3:
        case PGPPublicKeyAlgorithmPrivate4:
        case PGPPublicKeyAlgorithmPrivate5:
        case PGPPublicKeyAlgorithmPrivate6:
        case PGPPublicKeyAlgorithmPrivate7:
        case PGPPublicKeyAlgorithmPrivate8:
        case PGPPublicKeyAlgorithmPrivate9:
        case PGPPublicKeyAlgorithmPrivate10:
        case PGPPublicKeyAlgorithmPrivate11:
            // noop
            position = position + data.length;
        break;
    }

    if (length) {
        *length = data.length;
    }
    return YES;
}

#pragma mark - Decrypt

/**
 *  Decrypt parsed encrypted packet
 *  Decrypt packet and store decrypted data on instance
 *  TODO: V3 support - partially supported, need testing.
 *  NOTE: Decrypted packet data should be released/forget after use
 */
- (BOOL)applyDecryptedSecretMaterial:(NSData *)plain fixedLength:(NSUInteger)fixedSec error:(NSError * __autoreleasing _Nullable *)error {
    if (fixedSec > 0) {
        if (plain.length != fixedSec) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseInvalid userInfo:@{ NSLocalizedDescriptionKey: @"Secret key decryption failed, check passphrase" }];
            }
            return NO;
        }
        self.rawSecretKeyData = plain;
        self.secretMPIs = @[];
    } else {
        NSError *mpiErr = nil;
        if (![self parseRawSecretMPIsFromData:plain error:&mpiErr]) {
            if (error) {
                *error = mpiErr ?: [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Invalid decrypted secret MPI data" }];
            }
            return NO;
        }
        self.rawSecretKeyData = nil;
    }
    self.wasDecrypted = YES;
    return YES;
}

- (nullable NSData *)deriveAEADKEKFromSessionKey:(NSData *)sessionKey cipher:(PGPSymmetricAlgorithm)cipher aeadMode:(UInt8)aeadMode keyLength:(NSUInteger)keyLen {
    uint8_t infoBytes[4] = {(uint8_t)(0xC0 | (uint8_t)self.tag), (uint8_t)self.version, (uint8_t)cipher, aeadMode};
    return [PGPAEAD hkdfSHA256WithIKM:sessionKey salt:nil info:[NSData dataWithBytes:infoBytes length:4] outputLength:keyLen];
}

- (NSData *)buildAEADAAD {
    uint8_t typeOctet = (uint8_t)(0xC0 | (uint8_t)self.tag);
    NSMutableData *aad = [NSMutableData dataWithBytes:&typeOctet length:1];
    [aad appendData:[self buildKeyBodyDataAndForceV4:NO]];
    return aad;
}

- (nullable PGPSecretKeyPacket *)decryptAEADWithPassphrase:(NSString *)passphrase intoPacket:(PGPSecretKeyPacket *)decryptedKeyPacket error:(NSError * __autoreleasing _Nullable *)error {
    if (self.version == 0x06 && PGPV6DisallowedS2KHash(self.s2k)) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Disallowed weak S2K hash for v6 secret key (RFC 9580 9.5)" }]; }
        return nil;
    }
    if (self.aeadAlgorithm != 2 && self.aeadAlgorithm != 3) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Unsupported AEAD algorithm for secret key" }]; }
        return nil;
    }
    if (self.symmetricAlgorithm != PGPSymmetricAES128 && self.symmetricAlgorithm != PGPSymmetricAES192 && self.symmetricAlgorithm != PGPSymmetricAES256) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Unsupported symmetric cipher for AEAD secret key" }]; }
        return nil;
    }
    NSData *sessionKey = [self.s2k produceSessionKeyWithPassphrase:passphrase symmetricAlgorithm:self.symmetricAlgorithm];
    if (!sessionKey) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseInvalid userInfo:@{NSLocalizedDescriptionKey: @"Failed to derive S2K key"}]; }
        return nil;
    }
    NSUInteger keyLen = [PGPCryptoUtils keySizeOfSymmetricAlgorithm:self.symmetricAlgorithm];
    if (keyLen == 0 || keyLen == NSNotFound) {
        if ([sessionKey isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)sessionKey).mutableBytes, sessionKey.length); }
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Invalid symmetric cipher key length" }]; }
        return nil;
    }
    NSData *kek = [self deriveAEADKEKFromSessionKey:sessionKey cipher:self.symmetricAlgorithm aeadMode:self.aeadAlgorithm keyLength:keyLen];
    if ([sessionKey isKindOfClass:NSMutableData.class]) {
        OPENSSL_cleanse(((NSMutableData *)sessionKey).mutableBytes, sessionKey.length);
    }
    if (!kek) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"HKDF KEK derivation failed" }]; }
        return nil;
    }
    NSData *aad = [self buildAEADAAD];
    NSData *plain = (self.aeadAlgorithm == 3)
        ? [PGPAEAD gcmDecrypt:self.encryptedMPIPartData key:kek nonce:self.ivData aad:aad error:error]
        : [PGPAEAD ocbDecrypt:self.encryptedMPIPartData key:kek nonce:self.ivData aad:aad error:error];
    if ([kek isKindOfClass:NSMutableData.class]) {
        NSMutableData *mutKek = (NSMutableData *)kek;
        OPENSSL_cleanse(mutKek.mutableBytes, mutKek.length);
    }
    if (!plain) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseInvalid userInfo:@{ NSLocalizedDescriptionKey: @"Secret key AEAD decryption failed, check passphrase" }];
        }
        return nil;
    }
    NSUInteger fixedSec = [PGPPublicKeyPacket fixedSecretKeyLengthForAlgorithm:self.publicKeyAlgorithm];
    return [decryptedKeyPacket applyDecryptedSecretMaterial:plain fixedLength:fixedSec error:error] ? decryptedKeyPacket : nil;
}

- (nullable PGPSecretKeyPacket *)decryptV6CFBWithPassphrase:(NSString *)passphrase intoPacket:(PGPSecretKeyPacket *)decryptedKeyPacket error:(NSError * __autoreleasing _Nullable *)error {
    if (PGPV6DisallowedS2KHash(self.s2k)) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Disallowed weak S2K hash for v6 secret key (RFC 9580 9.5)" }]; }
        return nil;
    }
    if (self.s2kUsage != PGPS2KUsageEncryptedAndHashed) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Unsupported v6 secret key S2K usage" }]; }
        return nil;
    }
    NSData *sessionKey = [self.s2k produceSessionKeyWithPassphrase:passphrase symmetricAlgorithm:self.symmetricAlgorithm];
    if (!sessionKey) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseInvalid userInfo:@{ NSLocalizedDescriptionKey: @"Failed to derive v6 S2K key" }]; }
        return nil;
    }
    NSUInteger fixedSec = [PGPPublicKeyPacket fixedSecretKeyLengthForAlgorithm:self.publicKeyAlgorithm];
    NSData *plainCFB = [PGPCryptoCFB decryptData:self.encryptedMPIPartData sessionKeyData:sessionKey symmetricAlgorithm:self.symmetricAlgorithm iv:self.ivData syncCFB:NO];
    if ([sessionKey isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)sessionKey).mutableBytes, sessionKey.length); }
    if (!plainCFB || plainCFB.length < 20 || (fixedSec > 0 && plainCFB.length != fixedSec + 20)) {
        if ([plainCFB isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)plainCFB).mutableBytes, plainCFB.length); }
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseInvalid userInfo:@{ NSLocalizedDescriptionKey: @"Decrypted secret key length mismatch, check passphrase" }]; }
        return nil;
    }
    NSUInteger plainLen = plainCFB.length - 20;
    NSData *candidate = [plainCFB subdataWithRange:NSMakeRange(0, plainLen)];
    BOOL hashMatch = PGPEqualObjects(candidate.pgp_SHA1, [plainCFB subdataWithRange:NSMakeRange(plainLen, 20)]);
    if ([plainCFB isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)plainCFB).mutableBytes, plainCFB.length); }
    if (!hashMatch) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseInvalid userInfo:@{ NSLocalizedDescriptionKey: @"Decrypted hash mismatch, invalid passphrase" }]; }
        return nil;
    }
    return [decryptedKeyPacket applyDecryptedSecretMaterial:candidate fixedLength:fixedSec error:error] ? decryptedKeyPacket : nil;
}

- (nullable PGPSecretKeyPacket *)decryptedWithPassphrase:(nullable NSString *)passphrase error:(NSError * __autoreleasing _Nullable *)error {
    // gnu-dummy is encrypted but we can't decrypt it since the secret material is not available.
    if (!self.isEncryptedWithPassphrase || self.s2k.specifier == PGPS2KSpecifierGnuDummy) {
        PGPLogDebug(@"No need to decrypt key.");
        return self;
    }
    if (!passphrase) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseRequired userInfo:@{NSLocalizedDescriptionKey: @"Passphrase is required"}]; }
        return nil;
    }
    if (!self.ivData) {
        PGPLogError(@"IV is missing...");
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"IV is missing" }]; }
        return nil;
    }

    PGPSecretKeyPacket *decryptedKeyPacket = self.copy;
    if (self.s2kUsage == PGPS2KUsageAEAD) {
        return [self decryptAEADWithPassphrase:passphrase intoPacket:decryptedKeyPacket error:error];
    }
    if (self.version == 0x06) {
        return [self decryptV6CFBWithPassphrase:passphrase intoPacket:decryptedKeyPacket error:error];
    }

    let encryptionSymmetricAlgorithm = decryptedKeyPacket.symmetricAlgorithm;
    let sessionKeyData = [decryptedKeyPacket.s2k produceSessionKeyWithPassphrase:passphrase symmetricAlgorithm:encryptionSymmetricAlgorithm];
    if (!sessionKeyData) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Can't build session key." }];
        }
        return nil;
    }

    let decryptedData = [PGPCryptoCFB decryptData:decryptedKeyPacket.encryptedMPIPartData sessionKeyData:sessionKeyData symmetricAlgorithm:encryptionSymmetricAlgorithm iv:decryptedKeyPacket.ivData syncCFB:NO];
    if ([sessionKeyData isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)sessionKeyData).mutableBytes, sessionKeyData.length); }
    if (!decryptedData) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseInvalid userInfo:@{NSLocalizedDescriptionKey: @"Failed to decrypt secret key data"}];
        }
        return nil;
    }

    NSUInteger fixedSecLen = [PGPPublicKeyPacket fixedSecretKeyLengthForAlgorithm:self.publicKeyAlgorithm];
    if (fixedSecLen > 0) {
        if (self.s2kUsage != PGPS2KUsageEncryptedAndHashed) {
            if ([decryptedData isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)decryptedData).mutableBytes, decryptedData.length); }
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Unsupported raw secret key encryption mode"}]; }
            return nil;
        }
        if (decryptedData.length != fixedSecLen + 20) {
            if ([decryptedData isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)decryptedData).mutableBytes, decryptedData.length); }
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseInvalid userInfo:@{NSLocalizedDescriptionKey: @"Decrypted secret key length mismatch, check passphrase"}]; }
            return nil;
        }
        NSData *candidate = [decryptedData subdataWithRange:NSMakeRange(0, fixedSecLen)];
        BOOL hashMatch = PGPEqualObjects(candidate.pgp_SHA1, [decryptedData subdataWithRange:NSMakeRange(fixedSecLen, 20)]);
        if ([decryptedData isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)decryptedData).mutableBytes, decryptedData.length); }
        if (!hashMatch) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseInvalid userInfo:@{NSLocalizedDescriptionKey: @"Decrypted hash mismatch, invalid passphrase"}]; }
            return nil;
        }
        return [decryptedKeyPacket applyDecryptedSecretMaterial:candidate fixedLength:fixedSecLen error:error] ? decryptedKeyPacket : nil;
    }

    BOOL parsedOK = [decryptedKeyPacket parseUnencryptedPart:decryptedData length:nil error:error];
    if ([decryptedData isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)decryptedData).mutableBytes, decryptedData.length); }
    if (!parsedOK || (error && *error)) {
        return nil;
    }
    decryptedKeyPacket.wasDecrypted = YES;
    return decryptedKeyPacket;
}

- (BOOL)encryptRawSecretWithPassphrase:(NSString *)passphrase argon2EncodedMemory:(UInt8)argon2EncodedMemory error:(NSError * __autoreleasing _Nullable * _Nullable)error {
    if (self.version != 0x06 || !self.rawSecretKeyData || passphrase.length == 0 || argon2EncodedMemory < 5 || argon2EncodedMemory > 21) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Invalid parameters for v6 AEAD secret encryption" }]; }
        return NO;
    }
    PGPS2K *s2k = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierArgon2 hashAlgorithm:PGPHashSHA512];
    [s2k setValue:@(argon2EncodedMemory) forKey:@"argon2EncodedMemory"];
    NSData *sessionKey = [s2k produceSessionKeyWithPassphrase:passphrase symmetricAlgorithm:PGPSymmetricAES256];
    if (!sessionKey) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Argon2id S2K derivation failed" }]; }
        return NO;
    }
    NSData *kek = [self deriveAEADKEKFromSessionKey:sessionKey cipher:PGPSymmetricAES256 aeadMode:2 keyLength:32];
    if ([sessionKey isKindOfClass:NSMutableData.class]) {
        OPENSSL_cleanse(((NSMutableData *)sessionKey).mutableBytes, sessionKey.length);
    }
    if (!kek) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"HKDF KEK derivation failed" }]; }
        return NO;
    }
    NSData *nonce = [PGPCryptoUtils randomData:15];
    NSData *ctWithTag = [PGPAEAD ocbEncrypt:self.rawSecretKeyData key:kek nonce:nonce aad:[self buildAEADAAD] error:error];
    if ([kek isKindOfClass:NSMutableData.class]) {
        NSMutableData *mutKek = (NSMutableData *)kek;
        OPENSSL_cleanse(mutKek.mutableBytes, mutKek.length);
    }
    if (!ctWithTag) {
        return NO;
    }
    NSData *s2kExport = [s2k export:error];
    if (!s2kExport || s2kExport.length > 255) {
        if (error && !*error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"S2K specifier export exceeds maximum v6 length" }]; }
        return NO;
    }
    NSMutableData *params = [NSMutableData data];
    uint8_t sym = (uint8_t)PGPSymmetricAES256;
    uint8_t aead = 2;
    uint8_t s2kLen = (uint8_t)s2kExport.length;
    [params appendBytes:&sym length:1];
    [params appendBytes:&aead length:1];
    [params appendBytes:&s2kLen length:1];
    [params appendData:s2kExport];
    [params appendData:nonce];
    if (params.length > 255) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"v6 S2K parameter block exceeds maximum length" }]; }
        return NO;
    }

    self.s2k = s2k;
    self.s2kUsage = PGPS2KUsageAEAD;
    self.symmetricAlgorithm = PGPSymmetricAES256;
    self.aeadAlgorithm = aead;
    self.ivData = nonce;
    self.v6S2KParamsData = params;
    self.encryptedMPIPartData = ctWithTag;
    self.secretMPIs = @[];
    self.rawSecretKeyData = nil;
    self.wasDecrypted = NO;
    return YES;
}

#pragma mark - Private

- (nullable NSData *)buildRawSecretKeyDataBody {
    NSMutableData *data = [NSMutableData data];
    UInt8 usage = (UInt8)self.s2kUsage;
    if (self.s2kUsage == PGPS2KUsageNonEncrypted) {
        [data appendBytes:&usage length:1];
        if (self.rawSecretKeyData) {
            [data pgp_appendData:self.rawSecretKeyData];
        } else {
            for (PGPMPI *mpi in self.secretMPIs) {
                [data pgp_appendData:[mpi exportMPI]];
            }
        }
        if (self.version != 0x06 && self.rawSecretKeyData) {
            UInt16 checksumBE = CFSwapInt16HostToBig(self.rawSecretKeyData.pgp_Checksum);
            [data appendBytes:&checksumBE length:2];
        }
        return data;
    }
    if (self.v6S2KParamsData != nil && (self.s2kUsage == PGPS2KUsageAEAD || self.s2kUsage == PGPS2KUsageEncryptedAndHashed)) {
        [data appendBytes:&usage length:1];
        uint8_t count = (uint8_t)self.v6S2KParamsData.length;
        [data appendBytes:&count length:1];
        [data pgp_appendData:self.v6S2KParamsData];
        [data pgp_appendData:self.encryptedMPIPartData];
        return data;
    }
    if (self.version == 0x06) {
        return nil;
    }
    [data appendBytes:&usage length:1];
    if (self.s2kUsage == PGPS2KUsageAEAD) {
        UInt8 sym = (UInt8)self.symmetricAlgorithm;
        UInt8 aead = self.aeadAlgorithm;
        [data appendBytes:&sym length:1];
        [data appendBytes:&aead length:1];
        [data pgp_appendData:[self.s2k export:nil]];
        [data pgp_appendData:self.ivData];
    } else if (self.s2kUsage == PGPS2KUsageEncrypted || self.s2kUsage == PGPS2KUsageEncryptedAndHashed) {
        UInt8 sym = (UInt8)self.symmetricAlgorithm;
        [data appendBytes:&sym length:1];
        [data pgp_appendData:[self.s2k export:nil]];
        [data pgp_appendData:self.ivData];
    } else if (self.s2kUsage != PGPS2KUsageNonEncrypted) {
        [data pgp_appendData:self.ivData];
    }
    [data pgp_appendData:self.encryptedMPIPartData];
    return data;
}

- (NSData *)buildSecretKeyDataAndForceV4:(BOOL)forceV4 {
    if (self.version == 0x06 || self.rawPublicKeyData != nil || self.v6S2KParamsData != nil) {
        return [self buildRawSecretKeyDataBody] ?: [NSData data];
    }
    NSAssert(forceV4 == YES, @"Only V4 is supported");

    let data = [NSMutableData data];
    [data appendBytes:&self->_s2kUsage length:1];

    if (self.s2kUsage == PGPS2KUsageEncrypted || self.s2kUsage == PGPS2KUsageEncryptedAndHashed || self.s2kUsage == PGPS2KUsageAEAD) {
        // S2K usage 253, 254, or 255: one-octet symmetric encryption algorithm.
        [data appendBytes:&self->_symmetricAlgorithm length:1];
        if (self.s2kUsage == PGPS2KUsageAEAD) {
            UInt8 aead = self.aeadAlgorithm;
            [data appendBytes:&aead length:1];
        }

        // S2K specifier.
        NSError *exportError = nil;
        let exportS2K = [self.s2k export:&exportError];
        [data pgp_appendData:exportS2K];
        NSAssert(!exportError, @"export failed");
    }

    if (self.s2kUsage != PGPS2KUsageNonEncrypted) {
        NSAssert(self.ivData, @"Require IV");
        // If secret data is encrypted (string-to-key usage octet not zero), an Initial Vector (IV) of the same length as the cipher's block size.
        // Initial Vector (IV) of the same length as the cipher's block size
        [data pgp_appendData:self.ivData];
    }

    if (self.s2kUsage == PGPS2KUsageNonEncrypted) {
        for (PGPMPI *mpi in self.secretMPIs) {
            let exportMPI = [mpi exportMPI];
            [data pgp_appendData:exportMPI];
        }

        // append hash
        UInt16 checksum = CFSwapInt16HostToBig(data.pgp_Checksum);
        [data appendBytes:&checksum length:2];
    } else if (self.encryptedMPIPartData) {
        // encrypted MPIArray with encrypted hash
        // hash is part of encryptedMPIPartData
        [data pgp_appendData:self.encryptedMPIPartData];
    } else {
        PGPLogWarning(@"Cannot build secret key data. Missing secret MPIs....");
    }
    return data;
}

#pragma mark - PGPExportable

- (nullable NSData *)export:(NSError * __autoreleasing _Nullable *)error {
    NSData *secretBody = (self.version == 0x06 || self.rawPublicKeyData != nil || self.v6S2KParamsData != nil)
        ? [self buildRawSecretKeyDataBody]
        : [self buildSecretKeyDataAndForceV4:YES];
    if (!secretBody) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Cannot export secret key packet with incomplete encryption metadata" }];
        }
        return nil;
    }
    return [PGPPacket buildPacketOfType:self.tag withBody:^NSData * {
        let secretKeyPacketData = [NSMutableData data];
        [secretKeyPacketData appendData:[self buildKeyBodyDataAndForceV4:self.version == 0x06 ? NO : YES]];
        [secretKeyPacketData appendData:secretBody];
        return secretKeyPacketData;
    }];
}

#pragma mark - isEqual

- (BOOL)isEqual:(id)other {
    if (self == other) { return YES; }
    if ([super isEqual:other] && [other isKindOfClass:self.class]) {
        return [self isEqualToKeyPacket:other];
    }
    return NO;
}

- (BOOL)isEqualToKeyPacket:(PGPSecretKeyPacket *)packet {
    return self.s2kUsage == packet.s2kUsage &&
        self.symmetricAlgorithm == packet.symmetricAlgorithm &&
        self.aeadAlgorithm == packet.aeadAlgorithm &&
        PGPEqualObjects(self.s2k, packet.s2k) &&
        PGPEqualObjects(self.ivData, packet.ivData) &&
        PGPEqualObjects(self.secretMPIs, packet.secretMPIs) &&
        PGPEqualObjects(self.encryptedMPIPartData, packet.encryptedMPIPartData) &&
        PGPEqualObjects(self.rawSecretKeyData, packet.rawSecretKeyData) &&
        PGPEqualObjects(self.v6S2KParamsData, packet.v6S2KParamsData);
}

- (NSUInteger)hash __attribute__((no_sanitize("unsigned-integer-overflow"))) {
    NSUInteger prime = 31;
    NSUInteger result = [super hash];
    result = prime * result + self.s2kUsage;
    result = prime * result + self.symmetricAlgorithm;
    result = prime * result + self.aeadAlgorithm;
    result = prime * result + self.s2k.hash;
    result = prime * result + self.ivData.hash;
    result = prime * result + self.secretMPIs.hash;
    result = prime * result + self.encryptedMPIPartData.hash;
    result = prime * result + self.rawSecretKeyData.hash;
    result = prime * result + self.v6S2KParamsData.hash;
    return result;
}

#pragma mark - NSCopying

- (id)copyWithZone:(nullable NSZone *)zone {
    let duplicate = PGPCast([super copyWithZone:zone], PGPSecretKeyPacket);
    duplicate.version = self.version;
    duplicate.s2kUsage = self.s2kUsage;
    duplicate.s2k = self.s2k;
    duplicate.symmetricAlgorithm = self.symmetricAlgorithm;
    duplicate.ivData = self.ivData;
    duplicate.secretMPIs = [[NSArray alloc] initWithArray:self.secretMPIs ?: @[] copyItems:YES];
    duplicate.rawSecretKeyData = self.rawSecretKeyData;
    duplicate.v6S2KParamsData = self.v6S2KParamsData;
    duplicate.aeadAlgorithm = self.aeadAlgorithm;
    duplicate.encryptedMPIPartData = self.encryptedMPIPartData;
    duplicate.wasDecrypted = self.wasDecrypted;
    return duplicate;
}

@end

NS_ASSUME_NONNULL_END
