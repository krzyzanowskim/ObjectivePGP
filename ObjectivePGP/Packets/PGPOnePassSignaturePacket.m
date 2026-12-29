//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPOnePassSignaturePacket.h"
#import "PGPCryptoUtils.h"
#import "PGPKeyID.h"
#import "PGPMacros.h"
#import "PGPMacros+Private.h"
#import "PGPFoundation.h"
#import "NSMutableData+PGPUtils.h"

NS_ASSUME_NONNULL_BEGIN

@implementation PGPOnePassSignaturePacket

- (id)init {
    if (self = [super init]) {
        _version = 0x03;
    }
    return self;
}

- (PGPPacketTag)tag {
    return PGPOnePassSignaturePacketTag;
}

- (NSUInteger)parsePacketBody:(NSData *)packetBody error:(NSError * __autoreleasing _Nullable *)error {
    NSUInteger position = [super parsePacketBody:packetBody error:error];
    if (packetBody.length < 4) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated one-pass signature packet"}]; }
        return packetBody.length;
    }

    [packetBody getBytes:&_version range:(NSRange){position, 1}];
    position = position + 1;

    [packetBody getBytes:&_signatureType range:(NSRange){position, 1}];
    position = position + 1;

    [packetBody getBytes:&_hashAlgorithm range:(NSRange){position, 1}];
    position = position + 1;

    [packetBody getBytes:&_publicKeyAlgorithm range:(NSRange){position, 1}];
    position = position + 1;

    if (_version == 6) {
        if (position + 1 > packetBody.length) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated v6 one-pass signature packet"}]; }
            return packetBody.length;
        }
        uint8_t saltSize = 0;
        [packetBody getBytes:&saltSize range:(NSRange){position, 1}];
        position = position + 1;
        NSUInteger expectedSalt = [PGPCryptoUtils v6SaltSizeOfHashAlgorithm:_hashAlgorithm];
        if (expectedSalt == 0 || saltSize != expectedSalt || position + (NSUInteger)saltSize + 32 + 1 != packetBody.length) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 one-pass salt size or body length"}]; }
            return packetBody.length;
        }
        self.salt = [packetBody subdataWithRange:NSMakeRange(position, saltSize)];
        position = position + saltSize;
        self.keyFingerprint = [packetBody subdataWithRange:NSMakeRange(position, 32)];
        position = position + 32;
        UInt8 nestedByte = 0;
        [packetBody getBytes:&nestedByte range:(NSRange){position, 1}];
        _isNested = (nestedByte == 0);
        position = position + 1;
        self.keyID = nil;
        return position;
    }

    if (_version != 3) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Unsupported one-pass signature packet version"}]; }
        return packetBody.length;
    }

    if (position + 9 != packetBody.length) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v3 one-pass signature packet length"}]; }
        return packetBody.length;
    }
    self.keyID = [[PGPKeyID alloc] initWithLongKey:[packetBody subdataWithRange:(NSRange){position, 8}]];
    position = position + 8;

    UInt8 nestedValue = 0;
    [packetBody getBytes:&nestedValue range:(NSRange){position, 1}];
    _isNested = (nestedValue == 0);
    position = position + 1;
    self.salt = nil;
    self.keyFingerprint = nil;

    return position;
}

#pragma mark - isEqual

- (BOOL)isEqual:(id)other {
    if (self == other) { return YES; }
    if ([super isEqual:other] && [other isKindOfClass:self.class]) {
        return [self isEqualToOnePassSignaturePacket:other];
    }
    return NO;
}

- (BOOL)isEqualToOnePassSignaturePacket:(PGPOnePassSignaturePacket *)packet {
    return self.version == packet.version &&
           self.signatureType == packet.signatureType &&
           self.hashAlgorithm == packet.hashAlgorithm &&
           self.publicKeyAlgorithm == packet.publicKeyAlgorithm &&
           PGPEqualObjects(self.keyID, packet.keyID) &&
           PGPEqualObjects(self.salt, packet.salt) &&
           PGPEqualObjects(self.keyFingerprint, packet.keyFingerprint) &&
           self.isNested == packet.isNested;
}

- (NSUInteger)hash {
    NSUInteger prime = 31;
    NSUInteger result = [super hash];
    result = prime * result + self.version;
    result = prime * result + self.signatureType;
    result = prime * result + self.hashAlgorithm;
    result = prime * result + self.publicKeyAlgorithm;
    result = prime * result + self.keyID.hash;
    result = prime * result + self.salt.hash;
    result = prime * result + self.keyFingerprint.hash;
    result = prime * result + self.isNested;
    return result;
}

#pragma mark - NSCopying

- (instancetype)copyWithZone:(nullable NSZone *)zone {
    let _Nullable duplicate = PGPCast([super copyWithZone:zone], PGPOnePassSignaturePacket);
    if (!duplicate) {
        return nil;
    }

    duplicate.version = self.version;
    duplicate.signatureType = self.signatureType;
    duplicate.hashAlgorithm = self.hashAlgorithm;
    duplicate.publicKeyAlgorithm = self.publicKeyAlgorithm;
    duplicate.keyID = self.keyID;
    duplicate.salt = self.salt;
    duplicate.keyFingerprint = self.keyFingerprint;
    duplicate.isNested = self.isNested;
    return duplicate;
}

#pragma mark - PGPExportable

- (nullable NSData *)export:(NSError * __autoreleasing _Nullable *)error {
    if (_version == 6) {
        NSUInteger expectedSaltLen = [PGPCryptoUtils v6SaltSizeOfHashAlgorithm:self.hashAlgorithm];
        if (!self.keyFingerprint || self.keyFingerprint.length != 32 || !self.salt || expectedSaltLen == 0 || self.salt.length != expectedSaltLen) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"v6 one-pass signature has invalid salt or fingerprint"}]; }
            return nil;
        }
        pgpweakify(self);
        return [PGPPacket buildPacketOfType:self.tag withBody:^NSData * {
            pgpstrongify(self)
            let bodyData = [NSMutableData data];
            [bodyData appendBytes:&self->_version length:1];
            [bodyData appendBytes:&self->_signatureType length:1];
            [bodyData appendBytes:&self->_hashAlgorithm length:1];
            [bodyData appendBytes:&self->_publicKeyAlgorithm length:1];
            uint8_t saltLen = (uint8_t)self.salt.length;
            [bodyData appendBytes:&saltLen length:1];
            [bodyData appendData:self.salt];
            [bodyData appendData:self.keyFingerprint];
            uint8_t nestedFlag = self->_isNested ? 0 : 1;
            [bodyData appendBytes:&nestedFlag length:1];
            return bodyData;
        }];
    }
    if (_version != 3) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Unsupported one-pass signature version"}]; }
        return nil;
    }
    if (!self.keyID) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"v3 one-pass signature missing keyID"}]; }
        return nil;
    }
    NSData *keyIDData = [self.keyID export:error];
    if (!keyIDData) {
        return nil;
    }

    pgpweakify(self);
    return [PGPPacket buildPacketOfType:self.tag withBody:^NSData * {
        pgpstrongify(self)
        let bodyData = [NSMutableData data];

        [bodyData appendBytes:&self->_version length:1];
        [bodyData appendBytes:&self->_signatureType length:1];
        [bodyData appendBytes:&self->_hashAlgorithm length:1];
        [bodyData appendBytes:&self->_publicKeyAlgorithm length:1];
        [bodyData pgp_appendData:keyIDData];

        uint8_t nestedFlag = self->_isNested ? 0 : 1;
        [bodyData appendBytes:&nestedFlag length:1];

        return bodyData;
    }];
}

@end

NS_ASSUME_NONNULL_END
