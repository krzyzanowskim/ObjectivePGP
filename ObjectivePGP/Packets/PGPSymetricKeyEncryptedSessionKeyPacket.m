//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

// 5.3.  Symmetric-Key Encrypted Session Key Packets (Tag 3)

#import "PGPSymetricKeyEncryptedSessionKeyPacket.h"
#import "NSData+PGPUtils.h"
#import "NSMutableData+PGPUtils.h"
#import "PGPCryptoUtils.h"
#import "PGPAEAD.h"
#import "PGPCryptoCFB.h"
#import "PGPS2K.h"
#import "PGPMacros+Private.h"
#import "PGPFoundation.h"

#import <openssl/crypto.h>

NS_ASSUME_NONNULL_BEGIN

static BOOL PGPIsAllowedV4SKESKS2K(PGPS2K *s2k) {
    return s2k.specifier != PGPS2KSpecifierArgon2 &&
           s2k.specifier != PGPS2KSpecifierGnuDummy &&
           s2k.specifier != PGPS2KSpecifierDivertToCard;
}

static BOOL PGPValidateV6SKESKS2K(PGPS2K *s2k, NSError * __autoreleasing _Nullable * _Nullable error) {
    if (s2k.specifier != PGPS2KSpecifierArgon2 &&
        s2k.specifier != PGPS2KSpecifierIteratedAndSalted &&
        s2k.specifier != PGPS2KSpecifierSalted) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Disallowed S2K specifier for v6 SKESK"}];
        }
        return NO;
    }
    if (s2k.specifier != PGPS2KSpecifierArgon2 &&
        (s2k.hashAlgorithm == PGPHashMD5 || s2k.hashAlgorithm == PGPHashSHA1 || s2k.hashAlgorithm == PGPHashRIPEMD160)) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Disallowed weak S2K hash for v6 SKESK (RFC 9580 9.5)"}];
        }
        return NO;
    }
    return YES;
}

static BOOL PGPIsAllowedV6AEADCipher(PGPSymmetricAlgorithm sym) {
    return sym == PGPSymmetricAES128 || sym == PGPSymmetricAES192 || sym == PGPSymmetricAES256;
}

static NSUInteger PGPV6AEADIVLength(UInt8 aeadMode) {
    switch (aeadMode) {
        case 2: return 15; // OCB
        case 3: return 12; // GCM
        default: return 0;
    }
}

@interface PGPSymetricKeyEncryptedSessionKeyPacket ()
@property (nonatomic) UInt8 v6AEADAlgorithm;
@property (nonatomic, copy, nullable) NSData *v6IVData;
@end

@implementation PGPSymetricKeyEncryptedSessionKeyPacket

- (instancetype)init {
    if (self = [super init]) {
        _version = 4;
        _symmetricAlgorithm = PGPSymmetricPlaintext;
    }
    return self;
}

- (PGPPacketTag)tag {
    return PGPSymetricKeyEncryptedSessionKeyPacketTag; // 3
}

#pragma mark - Parse

- (NSUInteger)parseV4PacketBody:(NSData *)packetBody fromPosition:(NSUInteger)position error:(NSError * __autoreleasing _Nullable *)error {
    [packetBody getBytes:&_symmetricAlgorithm range:(NSRange){position, 1}];
    position += 1;

    NSUInteger s2kParsedLength = 0;
    PGPS2K *s2k = [PGPS2K S2KFromData:packetBody atPosition:position length:&s2kParsedLength];
    if (!s2k || s2kParsedLength == 0 || position + s2kParsedLength > packetBody.length) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid SKESK S2K specifier"}]; }
        return packetBody.length;
    }
    if (!PGPIsAllowedV4SKESKS2K(s2k)) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Disallowed S2K specifier for v4 SKESK (RFC 9580 §3.7.1.4)"}]; }
        return packetBody.length;
    }

    self.s2k = s2k;
    position += s2kParsedLength;
    if (packetBody.length > position) {
        self.encryptedSessionKey = [packetBody subdataWithRange:NSMakeRange(position, packetBody.length - position)];
        position = packetBody.length;
    }
    return position;
}

- (NSUInteger)parseV6PacketBody:(NSData *)packetBody error:(NSError * __autoreleasing _Nullable *)error {
    if (packetBody.length < 5) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated v6 SKESK header"}]; }
        return packetBody.length;
    }
    const uint8_t *bytes = (const uint8_t *)packetBody.bytes;
    uint8_t fieldsCount = bytes[1];
    PGPSymmetricAlgorithm sym = (PGPSymmetricAlgorithm)bytes[2];
    uint8_t aead = bytes[3];
    uint8_t s2kCount = bytes[4];

    NSUInteger ivLen = PGPV6AEADIVLength(aead);
    if (ivLen == 0 || !PGPIsAllowedV6AEADCipher(sym)) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Unsupported v6 SKESK cipher or AEAD mode"}]; }
        return packetBody.length;
    }
    if (s2kCount == 0 || (NSUInteger)fieldsCount != 3 + (NSUInteger)s2kCount + ivLen || (NSUInteger)2 + (NSUInteger)fieldsCount > packetBody.length) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 SKESK fields length"}]; }
        return packetBody.length;
    }
    NSUInteger ctOffset = 2 + fieldsCount;
    if (ctOffset + 16 >= packetBody.length) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated v6 SKESK encrypted session key"}]; }
        return packetBody.length;
    }

    NSUInteger parsedS2KLen = 0;
    NSData *s2kSlice = [packetBody subdataWithRange:NSMakeRange(5, s2kCount)];
    PGPS2K *s2k = [PGPS2K S2KFromData:s2kSlice atPosition:0 length:&parsedS2KLen];
    if (!s2k || parsedS2KLen != s2kCount) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 SKESK S2K specifier"}]; }
        return packetBody.length;
    }
    if (!PGPValidateV6SKESKS2K(s2k, error)) {
        return packetBody.length;
    }

    self.symmetricAlgorithm = sym;
    self.v6AEADAlgorithm = aead;
    self.s2k = s2k;
    self.v6IVData = [packetBody subdataWithRange:NSMakeRange(5 + s2kCount, ivLen)];
    self.encryptedSessionKey = [packetBody subdataWithRange:NSMakeRange(ctOffset, packetBody.length - ctOffset)];
    return packetBody.length;
}

- (NSUInteger)parsePacketBody:(NSData *)packetBody error:(NSError * __autoreleasing _Nullable *)error {
    NSUInteger position = [super parsePacketBody:packetBody error:error];
    if (packetBody.length < 2) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated SKESK packet"}]; }
        return packetBody.length;
    }

    [packetBody getBytes:&_version range:(NSRange){position, 1}];
    position += 1;

    if (_version == 4) {
        return [self parseV4PacketBody:packetBody fromPosition:position error:error];
    }
    if (_version == 6) {
        return [self parseV6PacketBody:packetBody error:error];
    }

    if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Unsupported SKESK version"}]; }
    return packetBody.length;
}

#pragma mark - PGPExportable

- (nullable NSData *)exportV6Packet:(NSError * __autoreleasing _Nullable *)error {
    NSData *s2kData = [self.s2k export:error];
    if (!s2kData || s2kData.length == 0 || self.v6IVData.length == 0 || self.encryptedSessionKey.length == 0) {
        if (error && !*error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Incomplete v6 SKESK export fields"}]; }
        return nil;
    }
    NSUInteger fieldsLen = 3 + s2kData.length + self.v6IVData.length;
    if (s2kData.length > 255 || self.v6IVData.length > 255 || fieldsLen > 255) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"v6 SKESK header field exceeds maximum length"}]; }
        return nil;
    }

    uint8_t header[5] = { 6, (uint8_t)fieldsLen, (uint8_t)self.symmetricAlgorithm, self.v6AEADAlgorithm, (uint8_t)s2kData.length };
    NSMutableData *bodyData = [NSMutableData dataWithCapacity:5 + s2kData.length + self.v6IVData.length + self.encryptedSessionKey.length];
    [bodyData appendBytes:header length:sizeof(header)];
    [bodyData appendData:s2kData];
    [bodyData appendData:self.v6IVData];
    [bodyData appendData:self.encryptedSessionKey];
    return [PGPPacket buildPacketOfType:self.tag withBody:^{ return bodyData; }];
}

- (nullable NSData *)export:(NSError * __autoreleasing _Nullable *)error {
    if (self.version == 6) {
        return [self exportV6Packet:error];
    }
    if (self.version != 4) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Unsupported SKESK version for export"}]; }
        return nil;
    }

    NSData *s2kData = [self.s2k export:error];
    if (!s2kData) {
        if (error && !*error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Failed to export SKESK S2K specifier"}]; }
        return nil;
    }
    let bodyData = [NSMutableData data];
    [bodyData appendBytes:&_version length:1];
    [bodyData appendBytes:&_symmetricAlgorithm length:1];
    [bodyData pgp_appendData:s2kData];
    [bodyData pgp_appendData:self.encryptedSessionKey];
    return [PGPPacket buildPacketOfType:self.tag withBody:^NSData * {
        return bodyData;
    }];
}

#pragma mark - Decrypt

- (nullable NSData *)decryptV4SessionKeyWithS2KKey:(NSData *)s2kKey algorithmOut:(PGPSymmetricAlgorithm * _Nullable)outAlgorithm error:(NSError * __autoreleasing _Nullable *)error {
    if (!self.encryptedSessionKey || self.encryptedSessionKey.length == 0) {
        if (outAlgorithm) { *outAlgorithm = self.symmetricAlgorithm; }
        return s2kKey;
    }
    NSUInteger blockSize = [PGPCryptoUtils blockSizeOfSymmetricAlhorithm:self.symmetricAlgorithm];
    if (blockSize == 0 || blockSize == NSNotFound) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Unsupported SKESK symmetric algorithm"}]; }
        return nil;
    }
    NSData *plain = [PGPCryptoCFB decryptData:self.encryptedSessionKey sessionKeyData:s2kKey symmetricAlgorithm:self.symmetricAlgorithm iv:[NSMutableData dataWithLength:blockSize] syncCFB:NO];
    if (!plain || plain.length < 1) {
        if ([plain isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)plain).mutableBytes, plain.length); }
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseInvalid userInfo:@{NSLocalizedDescriptionKey: @"SKESK decryption failed, check passphrase"}]; }
        return nil;
    }
    PGPSymmetricAlgorithm innerAlg = PGPSymmetricPlaintext;
    [plain getBytes:&innerAlg range:NSMakeRange(0, 1)];
    NSUInteger innerSize = [PGPCryptoUtils keySizeOfSymmetricAlgorithm:innerAlg];
    if (innerSize == NSNotFound || innerSize == 0 || plain.length - 1 != innerSize) {
        if ([plain isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)plain).mutableBytes, plain.length); }
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseInvalid userInfo:@{NSLocalizedDescriptionKey: @"SKESK decrypted session key invalid, check passphrase"}]; }
        return nil;
    }
    NSData *result = [plain subdataWithRange:NSMakeRange(1, innerSize)];
    if ([plain isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)plain).mutableBytes, plain.length); }
    if (outAlgorithm) { *outAlgorithm = innerAlg; }
    return result;
}

- (nullable NSData *)decryptV6SessionKeyWithS2KKey:(NSData *)s2kKey algorithmOut:(PGPSymmetricAlgorithm * _Nullable)outAlgorithm error:(NSError * __autoreleasing _Nullable *)error {
    uint8_t infoBytes[4] = { 0xC3, 0x06, (uint8_t)self.symmetricAlgorithm, self.v6AEADAlgorithm };
    NSData *info = [NSData dataWithBytes:infoBytes length:sizeof(infoBytes)];
    NSUInteger kekLen = [PGPCryptoUtils keySizeOfSymmetricAlgorithm:self.symmetricAlgorithm];
    NSData *kek = [PGPAEAD hkdfSHA256WithIKM:s2kKey salt:nil info:info outputLength:kekLen];
    if (!kek || !self.v6IVData) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"v6 SKESK KEK derivation or IV missing"}]; }
        return nil;
    }

    NSError *aeadErr = nil;
    NSData *plain = (self.v6AEADAlgorithm == 3)
        ? [PGPAEAD gcmDecrypt:self.encryptedSessionKey key:kek nonce:self.v6IVData aad:info error:&aeadErr]
        : [PGPAEAD ocbDecrypt:self.encryptedSessionKey key:kek nonce:self.v6IVData aad:info error:&aeadErr];
    if ([kek isKindOfClass:NSMutableData.class]) {
        NSMutableData *mutKek = (NSMutableData *)kek;
        OPENSSL_cleanse(mutKek.mutableBytes, mutKek.length);
    }
    if (!plain) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseInvalid userInfo:@{NSLocalizedDescriptionKey: aeadErr.localizedDescription ?: @"v6 SKESK decryption failed, check passphrase"}]; }
        return nil;
    }

    PGPSymmetricAlgorithm resolvedAlg = [PGPCryptoUtils aesAlgorithmForKeyLength:plain.length];
    if (resolvedAlg == PGPSymmetricPlaintext) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Unwrapped v6 SKESK session key has invalid AES length"}]; }
        return nil;
    }
    if (outAlgorithm) { *outAlgorithm = resolvedAlg; }
    return plain;
}

- (nullable NSData *)decryptSessionKeyWithPassphrase:(NSString *)passphrase sessionKeyAlgorithm:(PGPSymmetricAlgorithm * _Nullable)outAlgorithm error:(NSError * __autoreleasing _Nullable *)error {
    if (!passphrase) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseRequired userInfo:@{NSLocalizedDescriptionKey: @"Passphrase is required"}]; }
        return nil;
    }
    if (self.version == 4 && !PGPIsAllowedV4SKESKS2K(self.s2k)) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Disallowed S2K specifier for v4 SKESK (RFC 9580 §3.7.1.4)"}]; }
        return nil;
    }
    if (self.version == 6) {
        if (!PGPIsAllowedV6AEADCipher(self.symmetricAlgorithm)) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Unsupported symmetric cipher for v6 SKESK"}]; }
            return nil;
        }
        if (PGPV6AEADIVLength(self.v6AEADAlgorithm) == 0) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Unsupported AEAD algorithm for v6 SKESK"}]; }
            return nil;
        }
        if (!PGPValidateV6SKESKS2K(self.s2k, error)) {
            return nil;
        }
    } else if (self.version != 4) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Unsupported SKESK version"}]; }
        return nil;
    }

    NSData *s2kKey = [self.s2k produceSessionKeyWithPassphrase:passphrase symmetricAlgorithm:self.symmetricAlgorithm];
    if (!s2kKey) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"S2K key derivation failed"}]; }
        return nil;
    }

    NSData *result = (self.version == 4)
        ? [self decryptV4SessionKeyWithS2KKey:s2kKey algorithmOut:outAlgorithm error:error]
        : [self decryptV6SessionKeyWithS2KKey:s2kKey algorithmOut:outAlgorithm error:error];
    if (result != s2kKey && [s2kKey isKindOfClass:NSMutableData.class]) {
        OPENSSL_cleanse(((NSMutableData *)s2kKey).mutableBytes, s2kKey.length);
    }
    return result;
}

#pragma mark - isEqual

- (BOOL)isEqual:(id)other {
    if (self == other) { return YES; }
    if ([super isEqual:other] && [other isKindOfClass:self.class]) {
        return [self isEqualToSessionKeyPacket:other];
    }
    return NO;
}

- (BOOL)isEqualToSessionKeyPacket:(PGPSymetricKeyEncryptedSessionKeyPacket *)packet {
    return self.version == packet.version &&
           self.symmetricAlgorithm == packet.symmetricAlgorithm &&
           self.v6AEADAlgorithm == packet.v6AEADAlgorithm &&
           PGPEqualObjects(self.s2k, packet.s2k) &&
           PGPEqualObjects(self.v6IVData, packet.v6IVData) &&
           PGPEqualObjects(self.encryptedSessionKey, packet.encryptedSessionKey);
}

- (NSUInteger)hash {
    NSUInteger prime = 31;
    NSUInteger result = [super hash];
    result = prime * result + self.version;
    result = prime * result + self.symmetricAlgorithm;
    result = prime * result + self.v6AEADAlgorithm;
    result = prime * result + self.s2k.hash;
    result = prime * result + self.v6IVData.hash;
    result = prime * result + self.encryptedSessionKey.hash;
    return result;
}

#pragma mark - NSCopying

- (instancetype)copyWithZone:(nullable NSZone *)zone {
    let duplicate = PGPCast([super copyWithZone:zone], PGPSymetricKeyEncryptedSessionKeyPacket);
    PGPAssertClass(duplicate, PGPSymetricKeyEncryptedSessionKeyPacket);
    duplicate.version = self.version;
    duplicate.symmetricAlgorithm = self.symmetricAlgorithm;
    duplicate.s2k = self.s2k;
    duplicate.encryptedSessionKey = self.encryptedSessionKey;
    duplicate.v6AEADAlgorithm = self.v6AEADAlgorithm;
    duplicate.v6IVData = self.v6IVData;
    return duplicate;
}

@end

NS_ASSUME_NONNULL_END
