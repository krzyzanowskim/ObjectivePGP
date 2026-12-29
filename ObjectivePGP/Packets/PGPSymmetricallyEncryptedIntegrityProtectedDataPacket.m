//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPSymmetricallyEncryptedIntegrityProtectedDataPacket.h"
#import "NSData+PGPUtils.h"
#import "PGPPacket+Private.h"
#import "PGPCompressedPacket.h"
#import "PGPCryptoCFB.h"
#import "PGPAEAD.h"
#import "PGPCryptoUtils.h"
#import "PGPLiteralPacket.h"
#import "PGPModificationDetectionCodePacket.h"
#import "PGPOnePassSignaturePacket.h"
#import "PGPPartialKey.h"
#import "PGPRSA.h"
#import "PGPSecretKeyPacket.h"
#import "PGPMacros+Private.h"
#import "PGPFoundation.h"

#import <CommonCrypto/CommonCrypto.h>
#import <CommonCrypto/CommonCryptor.h>
#import <CommonCrypto/CommonDigest.h>

#import <openssl/aes.h>
#import <openssl/crypto.h>
#import <openssl/blowfish.h>
#import <openssl/camellia.h>
#import <openssl/cast.h>
#import <openssl/des.h>
#import <openssl/idea.h>
#import <openssl/sha.h>

NS_ASSUME_NONNULL_BEGIN

@interface PGPSymmetricallyEncryptedIntegrityProtectedDataPacket ()

@property (nonatomic, readwrite) NSUInteger version;
@property (nonatomic, copy, nullable) NSData *v2BodyData;

@end


@implementation PGPSymmetricallyEncryptedIntegrityProtectedDataPacket

- (instancetype)init {
    if (self = [super init]) {
        _version = 1;
    }
    return self;
}

- (PGPPacketTag)tag {
    return PGPSymmetricallyEncryptedIntegrityProtectedDataPacketTag; // 18
}

- (NSArray<PGPPacket *> *)readPacketsFromData:(NSData *)data offset:(NSUInteger)offsetPosition mdcLength:(nullable NSUInteger *)mdcLength {
    return [self readPacketsFromData:data offset:offsetPosition mdcLength:mdcLength depth:0];
}

- (NSArray<PGPPacket *> *)readPacketsFromData:(NSData *)data offset:(NSUInteger)offsetPosition mdcLength:(nullable NSUInteger *)mdcLength depth:(NSUInteger)depth {
    static const NSUInteger kMaxCompressionNestingDepth = 16;
    let accumulatedPackets = [NSMutableArray<PGPPacket *> array];
    if (mdcLength) { *mdcLength = 0; }
    if (depth > kMaxCompressionNestingDepth) {
        return accumulatedPackets;
    }
    NSInteger offset = offsetPosition;
    NSUInteger consumedBytes = 0;
    NSUInteger loopCount = 0;
    while (offset < (NSInteger)data.length) {
        if (++loopCount > (NSUInteger)data.length + 64) {
            break;
        }
        let packet = [PGPPacketFactory packetWithData:data offset:offset consumedBytes:&consumedBytes];
        if (packet) {
            [accumulatedPackets addObject:packet];
            if (packet.tag != PGPModificationDetectionCodePacketTag) {
                if (mdcLength) {
                    *mdcLength += consumedBytes;
                }
            }

            // A compressed Packet contains more packets (bounded nesting depth prevents stack overflow).
            let _Nullable compressedPacket = PGPCast(packet, PGPCompressedPacket);
            if (compressedPacket && depth < kMaxCompressionNestingDepth) {
                // TODO: Compression should be moved outside, be more generic to handle compressed packet from anywhere
                let uncompressedPackets = [self readPacketsFromData:compressedPacket.decompressedData offset:0 mdcLength:nil depth:depth + 1];
                [accumulatedPackets addObjectsFromArray:uncompressedPackets ?: @[]];
            }

            if (mdcLength != nil && packet.indeterminateLength && accumulatedPackets.count > 0 && PGPCast(accumulatedPackets.firstObject, PGPCompressedPacket) && consumedBytes >= 22) {
                consumedBytes -= 22;
                if (*mdcLength >= 22) {
                    *mdcLength -= 22;
                }
            }
        } else if (consumedBytes > 0 && mdcLength && ((const uint8_t *)data.bytes)[offset] == (0xC0 | PGPPaddingPacketTag)) {
            // RFC 9580 §5.14: Ignored Padding packets inside SEIPDv1 are still covered by MDC.
            *mdcLength += consumedBytes;
        }

        // corrupted data. Move by one byte in hope we find some packet there, or EOF.
        if (consumedBytes == 0) {
            offset++;
        }

        offset += consumedBytes;
    }
    return accumulatedPackets;
}

- (NSUInteger)parsePacketBody:(NSData *)packetBody error:(NSError * __autoreleasing _Nullable *)error {
    NSUInteger position = 0;
    if (packetBody.length < 1) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Empty SEIPD packet body"}];
        }
        return 0;
    }
    UInt8 versionByte = 0;
    [packetBody getBytes:&versionByte range:(NSRange){position, 1}];
    self.version = versionByte;
    position = position + 1;

    if (_version == 1) {
        self.encryptedData = [packetBody subdataWithRange:(NSRange){position, packetBody.length - position}];
        position = position + self.encryptedData.length;
        return position;
    }
    if (_version == 2) {
        if (packetBody.length < 52) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"SEIPD v2 packet too short"}];
            }
            return packetBody.length;
        }
        self.v2BodyData = [packetBody subdataWithRange:NSMakeRange(1, packetBody.length - 1)];
        self.encryptedData = [packetBody subdataWithRange:NSMakeRange(36, packetBody.length - 36)];
        return packetBody.length;
    }
    if (error) {
        *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Unsupported SEIPD packet version"}];
    }
    return packetBody.length;
}

- (nullable NSData *)export:(NSError * __autoreleasing _Nullable *)error {
    if (self.version == 2) {
        if (!self.v2BodyData || self.v2BodyData.length < 51) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"SEIPD v2 export requires valid v2 body data"}];
            }
            return nil;
        }
        NSData *v2Body = self.v2BodyData;
        return [PGPPacket buildPacketOfType:self.tag withBody:^NSData * {
            NSMutableData *bodyData = [NSMutableData data];
            uint8_t ver = 2;
            [bodyData appendBytes:&ver length:1];
            [bodyData appendData:v2Body];
            return bodyData;
        }];
    }
    if (!self.encryptedData || self.version != 1) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"SEIPD v1 export requires encrypted data and version 1"}];
        }
        return nil;
    }

    let bodyData = [NSMutableData data];
    // A one-octet version number.
    uint8_t ver = (uint8_t)self.version;
    [bodyData appendBytes:&ver length:1];
    // Encrypted data
    [bodyData appendData:self.encryptedData];

    return [PGPPacket buildPacketOfType:self.tag withBody:^NSData * {
        return bodyData;
    }];
}

- (PGPSymmetricAlgorithm)v2SymmetricAlgorithm {
    if (self.version == 2 && self.v2BodyData.length >= 1) {
        return (PGPSymmetricAlgorithm)((const uint8_t *)self.v2BodyData.bytes)[0];
    }
    return PGPSymmetricPlaintext;
}

// return array of packets
- (NSArray<PGPPacket *> *)decryptWithSessionKeyAlgorithm:(PGPSymmetricAlgorithm)sessionKeyAlgorithm sessionKeyData:(NSData *)sessionKeyData error:(NSError * __autoreleasing _Nullable *)error {
    if (self.version == 2) {
        const UInt8 ver = 0x02;
        NSMutableData *fullBody = [NSMutableData dataWithCapacity:1 + self.v2BodyData.length];
        [fullBody appendBytes:&ver length:1];
        if (self.v2BodyData) {
            [fullBody appendData:self.v2BodyData];
        }
        NSError *decErr = nil;
        NSData *plain = [PGPAEAD seipdV2DecryptBody:fullBody sessionKey:sessionKeyData error:&decErr];
        if (!plain) {
            if (error) {
                *error = decErr ?: [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"SEIPD v2 decryption failed"}];
            }
            return @[];
        }
        return [self readPacketsFromData:plain offset:0 mdcLength:nil];
    }

    if (!self.encryptedData) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Missing encrypted data to decrypt"}];
        }
        return @[];
    }

    NSUInteger blockSize = [PGPCryptoUtils blockSizeOfSymmetricAlhorithm:sessionKeyAlgorithm];
    if (blockSize == NSNotFound || blockSize < 2 || blockSize > 32) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Unsupported symmetric cipher block size." }];
        }
        return @[];
    }

    // The Initial Vector (IV) is specified as all zeros.
    let ivData = [NSMutableData dataWithLength:blockSize];

    NSUInteger position = 0;
    // preamble + data + mdc
    let decryptedData = [PGPCryptoCFB decryptData:self.encryptedData sessionKeyData:sessionKeyData symmetricAlgorithm:sessionKeyAlgorithm iv:ivData syncCFB:NO];
    if (!decryptedData || decryptedData.length < blockSize + 2) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Unable to decrypt. Truncated encrypted payload." }];
        }
        return @[];
    }
    // full prefix blockSize + 2
    let prefixRandomFullData = [decryptedData subdataWithRange:(NSRange){position, blockSize + 2}];
    position = position + blockSize + 2;

    // check if suffix match
    if (!PGPEqualObjects([prefixRandomFullData subdataWithRange:(NSRange){blockSize + 2 - 4, 2}] ,[prefixRandomFullData subdataWithRange:(NSRange){blockSize + 2 - 2, 2}])) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:0 userInfo:@{ NSLocalizedDescriptionKey: @"Unable to decrypt. Validation failed. Random suffix mismatch." }];
        }
        return @[];
    }

    NSUInteger mdcLength = 0;
    let packets = [self readPacketsFromData:decryptedData offset:position mdcLength:&mdcLength];

    let _Nullable lastPacket = PGPCast(packets.lastObject, PGPPacket);
    if (!lastPacket || lastPacket.tag != PGPModificationDetectionCodePacketTag) {
        // No Integrity Protected found, can't verify. Guess it's modified.
        // if (checkIsContentModified) { *checkIsContentModified = YES; }
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:0 userInfo:@{ NSLocalizedDescriptionKey: @"Unable to decrypt. Content modification detected." }];
        }
        return @[];
    }

    let _Nullable mdcPacket = PGPCast(lastPacket, PGPModificationDetectionCodePacket);
    if (!mdcPacket) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:0 userInfo:@{ NSLocalizedDescriptionKey: @"Unable to decrypt. Unexpected sequence of data (missing MDC)." }];
        }
        return @[];
    }

    if (position > decryptedData.length || mdcLength > decryptedData.length - position) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Unable to decrypt. Invalid MDC slice length." }];
        }
        return @[];
    }
    let toMDCData = [[NSMutableData alloc] init];
    // preamble
    [toMDCData appendData:prefixRandomFullData];
    // validation: calculate MDC hash to check if literal data is modified
    [toMDCData appendData:[decryptedData subdataWithRange:(NSRange){position, mdcLength}]];

    // and then also includes two octets of values 0xD3, 0x14 (sha length)
    UInt8 mdc_suffix[2] = {0xD3, 0x14};
    [toMDCData appendBytes:&mdc_suffix length:2];

    let mdcHash = [toMDCData pgp_SHA1];
    if (!mdcPacket || !PGPEqualObjects(mdcHash,mdcPacket.hashData)) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:0 userInfo:@{ NSLocalizedDescriptionKey: @"Unable to decrypt. Validation failed. Content modification detected." }];
        }
        return @[];
    }

    return [packets subarrayWithRange:(NSRange){0, packets.count - 1}];
}

- (BOOL)encryptV2WithData:(NSData *)data symmetricAlgorithm:(PGPSymmetricAlgorithm)symmetricAlgorithm sessionKeyData:(NSData *)sessionKeyData error:(NSError * __autoreleasing _Nullable *)error {
    return [self encryptV2WithData:data symmetricAlgorithm:symmetricAlgorithm aeadAlgorithm:2 sessionKeyData:sessionKeyData error:error];
}

- (BOOL)encryptV2WithData:(NSData *)data symmetricAlgorithm:(PGPSymmetricAlgorithm)symmetricAlgorithm aeadAlgorithm:(UInt8)aeadAlgorithm sessionKeyData:(NSData *)sessionKeyData error:(NSError * __autoreleasing _Nullable *)error {
    NSData *body = [PGPAEAD seipdV2EncryptBodyForPlaintext:data cipherAlgorithm:symmetricAlgorithm aeadAlgorithm:aeadAlgorithm chunkSizeOctet:10 salt:[PGPCryptoUtils randomData:32] sessionKey:sessionKeyData error:error];
    if (!body || body.length < 52) {
        return NO;
    }
    self.version = 2;
    self.v2BodyData = [body subdataWithRange:NSMakeRange(1, body.length - 1)];
    self.encryptedData = [body subdataWithRange:NSMakeRange(36, body.length - 36)];
    return YES;
}

- (BOOL)encrypt:(NSData *)literalPacketData symmetricAlgorithm:(PGPSymmetricAlgorithm)sessionKeyAlgorithm sessionKeyData:(NSData *)sessionKeyData error:(NSError * __autoreleasing _Nullable *)error {
    if (self.version == 2) {
        return [self encryptV2WithData:literalPacketData symmetricAlgorithm:sessionKeyAlgorithm sessionKeyData:sessionKeyData error:error];
    }
    NSError *localError = nil;
    BOOL success = NO;
    @autoreleasepool {
        // OpenPGP does symmetric encryption using a variant of Cipher Feedback mode (CFB mode).
        NSUInteger blockSize = [PGPCryptoUtils blockSizeOfSymmetricAlhorithm:sessionKeyAlgorithm];
        if (blockSize == NSNotFound || blockSize < 2 || blockSize > 32) {
            localError = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Unsupported symmetric algorithm for SEIPDv1 encryption."}];
        } else {
            // The Initial Vector (IV) is specified as all zeros.
            let ivData = [NSMutableData dataWithLength:blockSize];

            // Prepare preamble
            // Instead of using an IV, OpenPGP prefixes a string of length equal to the block size of the cipher plus two to the data before it is encrypted.
            // The first block-size octets (for example, 8 octets for a 64-bit block length) are random,
            uint8_t buf[32] = {0};
            if (SecRandomCopyBytes(kSecRandomDefault, blockSize, buf) == -1) {
                localError = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Encryption failed. Cannot prepare random data."}];
            } else {
                let prefixRandomData = [NSMutableData dataWithBytes:buf length:blockSize];
                OPENSSL_cleanse(buf, sizeof(buf));

                // and the following two octets are copies of the last two octets of the IV.
                let prefixRandomFullData = [NSMutableData dataWithData:prefixRandomData];
                [prefixRandomFullData appendData:[prefixRandomData subdataWithRange:(NSRange){prefixRandomData.length - 2, 2}]];

                // Prepare MDC Packet
                let toMDCData = [[NSMutableData alloc] init];
                // preamble
                [toMDCData appendData:prefixRandomFullData];
                // plaintext
                [toMDCData appendData:literalPacketData];
                // and then also includes two octets of values 0xD3, 0x14 (sha length)
                UInt8 mdc_suffix[2] = {0xD3, 0x14};
                [toMDCData appendBytes:&mdc_suffix length:2];

                let mdcPacket = [[PGPModificationDetectionCodePacket alloc] initWithData:toMDCData];
                let _Nullable mdcPacketData = [mdcPacket export:&localError];
                if (mdcPacketData && !localError) {
                    // Finally build encrypted packet data
                    // Encrypt at once (the same encrypt key) preamble + data + mdc
                    let toEncrypt = [NSMutableData data];
                    [toEncrypt appendData:prefixRandomFullData];
                    [toEncrypt appendData:literalPacketData];
                    [toEncrypt appendData:mdcPacketData];
                    let encrypted = [PGPCryptoCFB encryptData:toEncrypt sessionKeyData:sessionKeyData symmetricAlgorithm:sessionKeyAlgorithm iv:ivData syncCFB:NO];
                    if (encrypted) {
                        self.encryptedData = encrypted;
                        success = YES;
                    } else {
                        localError = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"SEIPDv1 symmetric encryption failed."}];
                    }
                }
            }
        }
    }
    if (!success && error && localError) {
        *error = localError;
    }
    return success;
}

#pragma mark - isEqual

- (BOOL)isEqual:(id)other {
    if (self == other) { return YES; }
    if ([super isEqual:other] && [other isKindOfClass:self.class]) {
        return [self isEqualToPGPSymmetricallyEncryptedIntegrityProtectedDataPacket:other];
    }
    return NO;
}

- (BOOL)isEqualToPGPSymmetricallyEncryptedIntegrityProtectedDataPacket:(PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *)packet {
    return self.version == packet.version && PGPEqualObjects(self.v2BodyData, packet.v2BodyData);
}

- (NSUInteger)hash {
    NSUInteger prime = 31;
    NSUInteger result = [super hash];
    result = prime * result + self.version;
    result = prime * result + self.v2BodyData.hash;
    return result;
}

#pragma mark - NSCopying

- (id)copyWithZone:(nullable NSZone *)zone {
    let _Nullable duplicate = PGPCast([super copyWithZone:zone], PGPSymmetricallyEncryptedIntegrityProtectedDataPacket);
    if (!duplicate) {
        return nil;
    }

    duplicate.version = self.version;
    duplicate.v2BodyData = self.v2BodyData;
    duplicate.encryptedData = self.encryptedData;
    return duplicate;
}

@end

NS_ASSUME_NONNULL_END
