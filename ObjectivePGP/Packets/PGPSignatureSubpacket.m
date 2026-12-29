//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPSignatureSubpacket.h"
#import "PGPSignatureSubpacket+Private.h"
#import "PGPSignatureSubpacketCreationTime.h"
#import "PGPSignatureSubpacketEmbeddedSignature.h"
#import "PGPSignatureSubpacketHeader.h"
#import "PGPCompressedPacket.h"
#import "PGPPacketHeader.h"
#import "PGPSignaturePacket.h"
#import "PGPKeyID.h"
#import "PGPPacket.h"
#import "PGPPacket+Private.h"
#import "PGPFoundation.h"
#import "NSMutableData+PGPUtils.h"

#import "PGPLogging.h"
#import "PGPMacros+Private.h"

NS_ASSUME_NONNULL_BEGIN

@interface PGPSignatureSubpacket ()

@property (nonatomic, readwrite) NSUInteger length;
@end

@implementation PGPSignatureSubpacket

@synthesize value = _value;

- (nullable id<NSObject, NSCopying>)value {
    return _value;
}

- (void)setValue:(nullable id<NSObject, NSCopying>)value {
    _value = [value copyWithZone:nil];
    _parsedBodyData = nil;
}

- (instancetype)initWithType:(PGPSignatureSubpacketType)type andValue:(nullable id<NSObject, NSCopying>)value {
    if ((self = [super init])) {
        _type = type;
        _value = [value copyWithZone:nil];
    }
    return self;
}

- (nullable instancetype)initWithHeader:(PGPSignatureSubpacketHeader *)header body:(NSData *)subPacketBodyData {
    if (self = [self initWithType:header.type andValue:nil]) {
        _length = header.headerLength + header.bodyLength;
        [self parseSubpacketBody:subPacketBodyData];
        _parsedBodyData = [subPacketBodyData copy];
    }
    return self;
}

- (NSString *)description {
    return [NSString stringWithFormat:@"%@ type: %@ value: %@", [super description], @(self.type), self.value ?: @"nil"];
}

// Bit 7 of the subpacket type is the "critical" bit.
- (BOOL)isCritical {
    return ((1 << 7) & self.type) ? YES : NO;
}

+ (BOOL)isSupportedCriticalSubpacketType:(PGPSignatureSubpacketType)type {
    switch (type & 0x7F) {
        case PGPSignatureSubpacketTypeSignatureCreationTime:
        case PGPSignatureSubpacketTypeSignatureExpirationTime:
        case PGPSignatureSubpacketTypeExportableCertification:
        case PGPSignatureSubpacketTypeKeyExpirationTime:
        case PGPSignatureSubpacketTypePreferredSymetricAlgorithm:
        case PGPSignatureSubpacketTypeIssuerKeyID:
        case PGPSignatureSubpacketTypePreferredHashAlgorithm:
        case PGPSignatureSubpacketTypePreferredCompressionAlgorithm:
        case PGPSignatureSubpacketTypeKeyServerPreference:
        case PGPSignatureSubpacketTypePreferredKeyServer:
        case PGPSignatureSubpacketTypePrimaryUserID:
        case PGPSignatureSubpacketTypePolicyURI:
        case PGPSignatureSubpacketTypeKeyFlags:
        case PGPSignatureSubpacketTypeSignerUserID:
        case PGPSignatureSubpacketTypeReasonForRevocation:
        case PGPSignatureSubpacketTypeFeatures:
        case PGPSignatureSubpacketTypeEmbeddedSignature:
        case PGPSignatureSubpacketTypeIssuerFingerprint:
        case PGPSignatureSubpacketTypePreferredAEADCiphersuites:
            return YES;
        default:
            return NO;
    }
}

+ (BOOL)isKnownSubpacketType:(PGPSignatureSubpacketType)type {
    return [self isSupportedCriticalSubpacketType:type];
}

/**
 *  5.2.3.1.  Signature Subpacket Specification
 *
 *  @param packetBodyData A single subpacket body data.
 */
- (void)parseSubpacketBody:(NSData *)packetBodyData {
    switch (self.type & 0x7F) {
        case PGPSignatureSubpacketTypeSignatureCreationTime: // NSDate
        {
            //  5.2.3.4.  Signature Creation Time
            //  Signature Creation Time MUST be present in the hashed area.
            if (packetBodyData.length == 4) {
                self.value = [PGPSignatureSubpacketCreationTime packetWithData:packetBodyData].value;
            } else {
                self.value = nil;
            }
        } break;
        case PGPSignatureSubpacketTypeEmbeddedSignature: {
            //  5.2.3.26.  Embedded Signature
            // TODO: such a mess with subpackets. Needs refactor: specific subpacket inherit from the PGPSignatureSubpacket and implements import/export
            if (packetBodyData.length == 0) {
                self.value = nil;
                break;
            }
            @try {
                self.value = [PGPSignatureSubpacketEmbeddedSignature packetWithData:packetBodyData];
            } @catch (NSException *ignored) {
                self.value = nil;
            }
        } break;
        case PGPSignatureSubpacketTypeSignatureExpirationTime: // NSNumber
        case PGPSignatureSubpacketTypeKeyExpirationTime: {
            //  5.2.3.10. Signature Expiration Time
            //  5.2.3.6.  Key Expiration Time
            //   The validity period of the signature or key
            if (packetBodyData.length != 4) {
                self.value = nil;
                break;
            }
            UInt32 validityPeriodTime = 0;
            [packetBodyData getBytes:&validityPeriodTime length:4];
            validityPeriodTime = CFSwapInt32BigToHost(validityPeriodTime);
            self.value = @(validityPeriodTime);
        } break;
        case PGPSignatureSubpacketTypeTrustSignature: {
            // (1 octet "level" (depth), 1 octet of trust amount)
            // TODO trust subpacket
        } break;
        case PGPSignatureSubpacketTypeIssuerKeyID: // PGPKeyID
        {
            //  5.2.3.5.  Issuer

            let keyID = [[PGPKeyID alloc] initWithLongKey:packetBodyData];
            self.value = keyID; //[packetBody subdataWithRange:(NSRange){0,8}];
        } break;
        case PGPSignatureSubpacketTypeExportableCertification: // NSNumber BOOL
        {
            // 5.2.3.11.  Exportable Certification
            if (packetBodyData.length < 1) {
                self.value = nil;
                break;
            }
            UInt8 exportableValue = 0;
            [packetBodyData getBytes:&exportableValue length:1];
            self.value = @(exportableValue);
        } break;
        case PGPSignatureSubpacketTypePrimaryUserID: // NSNumber BOOL
        {
            // 5.2.3.19.  Primary User ID
            if (packetBodyData.length < 1) {
                self.value = nil;
                break;
            }
            UInt8 primaryUserIDValue = 0;
            [packetBodyData getBytes:&primaryUserIDValue length:1];
            self.value = @(primaryUserIDValue);
        } break;
        case PGPSignatureSubpacketTypeSignerUserID: // NSString
        // side note: This subpacket is not appropriate to use to refer to a User Attribute packet.
        case PGPSignatureSubpacketTypePreferredKeyServer: // NSString
        case PGPSignatureSubpacketTypePolicyURI: // NSString
        {
            self.value = [[NSString alloc] initWithData:packetBodyData encoding:NSUTF8StringEncoding];
        } break;
        case PGPSignatureSubpacketTypeReasonForRevocation: // NSNumber
        {
            if (packetBodyData.length < 1) {
                self.value = nil;
                break;
            }
            UInt8 revocationCode = 0;
            [packetBodyData getBytes:&revocationCode length:1];
            self.value = @(revocationCode);
        } break;
        case PGPSignatureSubpacketTypeKeyFlags: // NSArray of NSNumber
        {
            //  5.2.3.21.  Key Flags
            //  (N octets of flags) ???
            //  This implementation supports max 8 octets (64bit)
            UInt64 flagByte = 0;
            [packetBodyData getBytes:&flagByte length:MIN((NSUInteger)8, packetBodyData.length)];
            NSMutableArray *flagsArray = [NSMutableArray array];

            if (flagByte & PGPSignatureFlagAllowCertifyOtherKeys) {
                [flagsArray addObject:@(PGPSignatureFlagAllowCertifyOtherKeys)];
            }
            if (flagByte & PGPSignatureFlagAllowSignData) {
                [flagsArray addObject:@(PGPSignatureFlagAllowSignData)];
            }
            if (flagByte & PGPSignatureFlagAllowEncryptCommunications) {
                [flagsArray addObject:@(PGPSignatureFlagAllowEncryptCommunications)];
            }
            if (flagByte & PGPSignatureFlagAllowEncryptStorage) {
                [flagsArray addObject:@(PGPSignatureFlagAllowEncryptStorage)];
            }
            if (flagByte & PGPSignatureFlagSecretComponentMayBeSplit) {
                [flagsArray addObject:@(PGPSignatureFlagSecretComponentMayBeSplit)];
            }
            if (flagByte & PGPSignatureFlagAllowAuthentication) {
                [flagsArray addObject:@(PGPSignatureFlagAllowAuthentication)];
            }
            if (flagByte & PGPSignatureFlagPrivateKeyMayBeInThePossesionOfManyPersons) {
                [flagsArray addObject:@(PGPSignatureFlagPrivateKeyMayBeInThePossesionOfManyPersons)];
            }

            self.value = flagsArray;
        } break;
        case PGPSignatureSubpacketTypePreferredSymetricAlgorithm: // NSArray of NSNumber(PGPSymmetricAlgorithm)
        {
            // 5.2.3.7.  Preferred Symmetric Algorithms
            let algorithmsArray = [NSMutableArray array];

            for (NSUInteger i = 0; i < packetBodyData.length; i++) {
                PGPSymmetricAlgorithm algorithm = PGPSymmetricPlaintext;
                [packetBodyData getBytes:&algorithm range:(NSRange){i, 1}];
                [algorithmsArray addObject:@(algorithm)];
            }

            self.value = algorithmsArray;
        } break;
        case PGPSignatureSubpacketTypePreferredHashAlgorithm: // NSArray of NSNumber(PGPHashAlgorithm)
        {
            // 5.2.3.8.  Preferred Hash Algorithms
            let algorithmsArray = [NSMutableArray<NSNumber *> array];

            for (NSUInteger i = 0; i < packetBodyData.length; i++) {
                PGPHashAlgorithm algorithm = PGPHashUnknown;
                [packetBodyData getBytes:&algorithm range:(NSRange){i, 1}];
                [algorithmsArray addObject:@(algorithm)];
            }

            self.value = algorithmsArray;
        } break;
        case PGPSignatureSubpacketTypePreferredCompressionAlgorithm: // NSArray of NSNumber(PGPCompressionAlgorithm)
        {
            // 5.2.3.9.  Preferred Compression Algorithms
            // If this subpacket is not included, ZIP is preferred.
            NSMutableArray *algorithmsArray = [NSMutableArray array];

            for (NSUInteger i = 0; i < packetBodyData.length; i++) {
                PGPCompressionAlgorithm algorithm = PGPCompressionUncompressed;
                [packetBodyData getBytes:&algorithm range:(NSRange){i, 1}];
                [algorithmsArray addObject:@(algorithm)];
            }

            self.value = algorithmsArray;
        } break;
        case PGPSignatureSubpacketTypeKeyServerPreference: // NSArray of NSNumber(PGPKeyServerPreferenceFlags)
        {
            // 5.2.3.17.  Key Server Preferences
            PGPKeyServerPreferenceFlags flag = PGPKeyServerPreferenceUnknown;
            if (packetBodyData.length > 0) {
                [packetBodyData getBytes:&flag length:sizeof(flag)];
            }

            NSMutableArray *flagsArray = [NSMutableArray array];
            if (flag & PGPKeyServerPreferenceNoModify) {
                [flagsArray addObject:@(PGPKeyServerPreferenceNoModify)];
            }
            self.value = flagsArray;
        } break;
        case PGPSignatureSubpacketTypeFeatures: // NSArray of NSNumber(PGPFeature)
        {
            // 5.2.3.24.  Features
            NSMutableArray *featuresArray = [NSMutableArray array];

            for (NSUInteger i = 0; i < packetBodyData.length; i++) {
                PGPFeature feature = PGPFeatureModificationUnknown;
                [packetBodyData getBytes:&feature range:(NSRange){i, 1}];
                [featuresArray addObject:@(feature)];
            }

            self.value = featuresArray;
        } break;
        case PGPSignatureSubpacketTypeIssuerFingerprint:
        {
            self.value = packetBodyData;
        } break;
        default:
            if (![PGPSignatureSubpacket isKnownSubpacketType:self.type]) {
                if (self.type & 0x80) {
                    PGPLogWarning(@"Unsupported critical subpacket type %d", self.type);
                } else {
                    PGPLogDebug(@"Unsupported subpacket type %d", self.type);
                }
            }
            self.value = packetBodyData;
            break;
    }
}

+ (nullable PGPSignatureSubpacketHeader *)subpacketHeaderFromData:(NSData *)headerData {
    if (headerData.length < 2) {
        return nil;
    }
    NSUInteger position = 0;

    UInt8 lengthOctets = 0;
    NSUInteger subpacketLength = 0;

    // The length includes the type octet but not this length.  Its format
    // is similar to the "new" format packet header lengths, but cannot have Partial Body Lengths.
    [PGPPacketHeader getLengthFromNewFormatOctets:headerData bodyLength:&subpacketLength bytesCount:&lengthOctets isPartial:nil];
    if (lengthOctets == 0 || subpacketLength == 0 || subpacketLength == NSNotFound || (NSUInteger)lengthOctets >= headerData.length) {
        return nil;
    }
    position = position + lengthOctets;

    // Bit 7 of the subpacket type is the "critical" bit.
    PGPSignatureSubpacketType subpacketType = PGPSignatureSubpacketTypeUnknown;
    [headerData getBytes:&subpacketType range:(NSRange){position, 1}];
    lengthOctets += 1;

    subpacketLength = subpacketLength - 1;

    let subpacketHeader = [[PGPSignatureSubpacketHeader alloc] init];
    subpacketHeader.type = subpacketType;
    subpacketHeader.headerLength = lengthOctets;
    subpacketHeader.bodyLength = subpacketLength;

    return subpacketHeader;
}

#pragma mark - PGPExportable

- (nullable NSData *)export:(NSError * __autoreleasing _Nullable *)error {
    if (self.parsedBodyData) {
        NSMutableData *rawBody = [NSMutableData data];
        PGPSignatureSubpacketType rawType = self.type;
        [rawBody appendBytes:&rawType length:1];
        [rawBody appendData:self.parsedBodyData];
        NSMutableData *out = [NSMutableData data];
        [out appendData:[PGPPacketHeader buildNewFormatLengthDataForData:rawBody]];
        [out appendData:rawBody];
        return out;
    }
    NSMutableData *data = [NSMutableData data];

    // subpacket type
    PGPSignatureSubpacketType type = self.type;
    [data appendBytes:&type length:1];

    switch (self.type & 0x7F) {
        case PGPSignatureSubpacketTypeSignatureCreationTime: // NSDate
        {
            let date = PGPCast(self.value, NSDate);
            let signatureCreationTimestamp = CFSwapInt32HostToBig((UInt32)[date timeIntervalSince1970]);
            [data appendBytes:&signatureCreationTimestamp length:4];
        } break;
        case PGPSignatureSubpacketTypeEmbeddedSignature: // PGPSignature
        {
            let subpacketEmbeddedSignature = PGPCast(self.value, PGPSignatureSubpacketEmbeddedSignature);
            return [subpacketEmbeddedSignature exportWithType:self.type error:error];
        } break;
        case PGPSignatureSubpacketTypeSignatureExpirationTime: // NSNumber
        case PGPSignatureSubpacketTypeKeyExpirationTime: {
            let validityPeriod = PGPCast(self.value, NSNumber);
            let validityPeriodInt = CFSwapInt32HostToBig((UInt32)validityPeriod.unsignedIntegerValue);
            [data appendBytes:&validityPeriodInt length:4];
        } break;
        case PGPSignatureSubpacketTypeIssuerKeyID: // PGPKeyID
        {
            let _Nullable keyID = PGPCast(self.value, PGPKeyID);
            [data pgp_appendData:[keyID export:nil]];
        } break;
        case PGPSignatureSubpacketTypeExportableCertification: // NSNumber BOOL
        case PGPSignatureSubpacketTypePrimaryUserID: // NSNumber BOOL
        {
            var boolValue = PGPCast(self.value, NSNumber).boolValue;
            [data appendBytes:&boolValue length:1];
        } break;
        case PGPSignatureSubpacketTypeSignerUserID: // NSString
        case PGPSignatureSubpacketTypePreferredKeyServer: // NSString
        case PGPSignatureSubpacketTypePolicyURI: // NSString
        {
            let stringValue = PGPCast(self.value, NSString);
            let _Nullable stringData = [stringValue dataUsingEncoding:NSUTF8StringEncoding];
            [data pgp_appendData:stringData];
        } break;
        case PGPSignatureSubpacketTypeReasonForRevocation: {
            // 5.2.3.23.  Reason for Revocation
            let revocationCode = PGPCast(self.value, NSNumber);
            UInt8 revocationCodeByte = [revocationCode unsignedCharValue];
            [data appendBytes:&revocationCodeByte length:1];
        } break;
        case PGPSignatureSubpacketTypeKeyFlags: // NSArray of NSNumber PGPSignatureFlags
        {
            // TODO: actually it can be more than one byte (documented)
            //      so I should calculate how many bytes do I need here
            let flagsArray = PGPCast(self.value, NSArray);
            if (!flagsArray) {
                break;
            }
            PGPSignatureFlags flagByte = PGPSignatureFlagUnknown;
            for (NSNumber *flagByteNumber in flagsArray) {
                flagByte = flagByte | ((UInt8)[flagByteNumber unsignedIntValue]);
            }
            [data appendBytes:&flagByte length:sizeof(PGPSignatureFlags)];
        } break;
        case PGPSignatureSubpacketTypePreferredSymetricAlgorithm: // NSArray of NSNumber(PGPSymmetricAlgorithm)
        {
            let algorithmsArray = PGPCast(self.value, NSArray);
            if (!algorithmsArray) {
                break;
            }
            for (NSNumber *val in algorithmsArray) {
                PGPSymmetricAlgorithm symmetricAlgorithm = (UInt8)val.unsignedIntValue;
                [data appendBytes:&symmetricAlgorithm length:sizeof(PGPSymmetricAlgorithm)];
            }
        } break;
        case PGPSignatureSubpacketTypePreferredHashAlgorithm: // NSArray of NSNumber(PGPHashAlgorithm)
        {
            let algorithmsArray = PGPCast(self.value, NSArray);
            if (!algorithmsArray) {
                break;
            }

            for (NSNumber *val in algorithmsArray) {
                PGPHashAlgorithm hashAlgorithm = (UInt8)val.unsignedIntValue;
                [data appendBytes:&hashAlgorithm length:sizeof(PGPHashAlgorithm)];
            }
        } break;
        case PGPSignatureSubpacketTypePreferredCompressionAlgorithm: // NSArray of NSNumber(PGPCompressionAlgorithm)
        {
            let algorithmsArray = PGPCast(self.value, NSArray);
            if (!algorithmsArray) {
                break;
            }

            for (NSNumber *val in algorithmsArray) {
                PGPCompressionAlgorithm hashAlgorithm = (UInt8)val.unsignedIntValue;
                [data appendBytes:&hashAlgorithm length:sizeof(PGPCompressionAlgorithm)];
            }
        } break;
        case PGPSignatureSubpacketTypeKeyServerPreference: // NSArray of NSNumber PGPKeyServerPreferenceFlags
        {
            // TODO: actually it can be more than one byte (documented)
            //      so I should calculate how many bytes do I need here
            PGPKeyServerPreferenceFlags allFlags = PGPKeyServerPreferenceUnknown;
            let flagsArray = PGPCast(self.value, NSArray);
            if (!flagsArray) {
                break;
            }
            for (NSNumber *flagNumber in flagsArray) {
                PGPKeyServerPreferenceFlags flag = (PGPKeyServerPreferenceFlags)flagNumber.unsignedIntValue;
                allFlags = allFlags | flag;
            }
            [data appendBytes:&allFlags length:sizeof(PGPKeyServerPreferenceFlags)];
        } break;
        case PGPSignatureSubpacketTypeFeatures: // NSArray of NSNumber PGPFeature
        {
            // TODO: actually it can be more than one byte (documented)
            //      so I should calculate how many bytes do I need here
            let flagsArray = PGPCast(self.value, NSArray);
            if (!flagsArray) {
                break;
            }
            PGPFeature flagByte = PGPFeatureModificationUnknown;
            for (NSNumber *flagByteNumber in flagsArray) {
                flagByte = flagByte | ((UInt8)[flagByteNumber unsignedIntValue]);
            }
            [data appendBytes:&flagByte length:sizeof(PGPSignatureFlags)];
        } break;
        case PGPSignatureSubpacketTypeIssuerFingerprint:
        {
            let fpData = PGPCast(self.value, NSData);
            if (!fpData) {
                break;
            }
            [data appendData:fpData];
        } break;
        default:
            if (![PGPSignatureSubpacket isKnownSubpacketType:self.type]) {
                if (self.type & 0x80) {
                    PGPLogDebug(@"Unsupported critical subpacket type %d", self.type);
                } else {
                    PGPLogDebug(@"Unsupported subpacket type %d", self.type);
                }
            }
            let unsupportedValueData = PGPCast(self.value, NSData);
            if (unsupportedValueData) {
                [data appendData:unsupportedValueData];
            }
            break;
    }

    // subpacket = length + tag(type) + body
    NSMutableData *subpacketData = [NSMutableData data];
    // the subpacket length (1, 2, or 5 octets),
    let subpacketLengthData = [PGPPacketHeader buildNewFormatLengthDataForData:data];
    [subpacketData pgp_appendData:subpacketLengthData]; // data with tag
    [subpacketData pgp_appendData:data];
    return subpacketData;
}

#pragma mark - isEqual

- (BOOL)isEqual:(id)other {
    if (self == other) { return YES; }
    if ([other isKindOfClass:self.class]) {
        return [self isEqualToSignatureSubpacket:other];
    }
    return NO;
}

- (BOOL)isEqualToSignatureSubpacket:(PGPSignatureSubpacket *)packet {
    return  self.type == packet.type &&
            self.length == packet.length &&
            PGPEqualObjects(self.value, packet.value) &&
            PGPEqualObjects(self.parsedBodyData, packet.parsedBodyData);
}

- (NSUInteger)hash {
    NSUInteger prime = 31;
    NSUInteger result = 1;
    result = prime * result + self.type;
    result = prime * result + self.length;
    result = prime * result + self.value.hash;
    result = prime * result + self.parsedBodyData.hash;
    return result;
}

#pragma mark - NSCopying

- (instancetype)copyWithZone:(nullable NSZone * __unused)zone {
    PGPSignatureSubpacket *c = [[PGPSignatureSubpacket alloc] initWithType:self.type andValue:self.value];
    c.parsedBodyData = self.parsedBodyData;
    c.length = self.length;
    return c;
}

@end

NS_ASSUME_NONNULL_END
