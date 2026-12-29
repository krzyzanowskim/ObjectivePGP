//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPCompressedPacket.h"
#import "NSData+compression.h"
#import "NSMutableData+PGPUtils.h"
#import "PGPMacros+Private.h"
#import "PGPFoundation.h"
#import "PGPLogging.h"

NS_ASSUME_NONNULL_BEGIN

@interface PGPCompressedPacket ()

@property (nonatomic, readwrite) PGPCompressionAlgorithm compressionType;
@property (nonatomic, copy, readwrite) NSData *decompressedData;

@end

@implementation PGPCompressedPacket

- (instancetype)initWithData:(NSData *)data type:(PGPCompressionAlgorithm)type {
    if (self = [self init]) {
        _decompressedData = [data copy];
        _compressionType = type;
    }
    return self;
}

- (PGPPacketTag)tag {
    return PGPCompressedDataPacketTag;
}

- (NSUInteger)parsePacketBody:(NSData *)packetBody error:(NSError * __autoreleasing _Nullable *)error {
    NSUInteger position = [super parsePacketBody:packetBody error:error];

    // - One octet that gives the algorithm used to compress the packet.
    if (packetBody.length < 1) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Missing compression algorithm octet" }];
        }
        return packetBody.length;
    }
    [packetBody getBytes:&_compressionType length:sizeof(_compressionType)];
    position = position + 1;

    // - Compressed data, which makes up the remainder of the packet.
    let compressedData = [packetBody subdataWithRange:(NSRange){position, packetBody.length - position}];
    position = position + compressedData.length;

    switch (self.compressionType) {
        case PGPCompressionUncompressed:
            self.decompressedData = compressedData;
            break;
        case PGPCompressionZIP:
            self.decompressedData = [compressedData zipDecompressed:error];
            break;
        case PGPCompressionZLIB:
            self.decompressedData = [compressedData zlibDecompressed:error];
            break;
        case PGPCompressionBZIP2:
            self.decompressedData = [compressedData bzip2Decompressed:error];
            break;

        default:
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:0 userInfo:@{ NSLocalizedDescriptionKey: @"This type of compression is not supported" }];
            }
            break;
    }

    if (!self.decompressedData) {
        if (error && !*error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Decompression failed" }];
        }
    }

    return position;
}

- (nullable NSData *)export:(NSError * __autoreleasing _Nullable *)error {
    NSError *localError = nil;
    NSData *result = nil;
    @autoreleasepool {
        let bodyData = [NSMutableData data];

        // - One octet that gives the algorithm used to compress the packet.
        [bodyData appendBytes:&_compressionType length:sizeof(_compressionType)];

        // - Compressed data, which makes up the remainder of the packet.
        NSData * _Nullable compressedData = nil;
        switch (self.compressionType) {
            case PGPCompressionUncompressed:
                compressedData = self.decompressedData;
                break;
            case PGPCompressionZIP:
                compressedData = [self.decompressedData zipCompressed:&localError];
                break;
            case PGPCompressionZLIB:
                compressedData = [self.decompressedData zlibCompressed:&localError];
                break;
            case PGPCompressionBZIP2:
                compressedData = [self.decompressedData bzip2Compressed:&localError];
                break;
            default:
                localError = [NSError errorWithDomain:PGPErrorDomain code:0 userInfo:@{ NSLocalizedDescriptionKey: @"This type of compression is not supported" }];
                break;
        }

        if (!compressedData || localError) {
            if (!localError) {
                localError = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Missing compressed packet data" }];
            }
            PGPLogDebug(@"Compression failed: %@", localError.localizedDescription);
        } else {
            [bodyData pgp_appendData:compressedData];
            result = [PGPPacket buildPacketOfType:self.tag withBody:^NSData * {
                return bodyData;
            }];
        }
    }
    if (!result && error && localError) {
        *error = localError;
    }
    return result;
}

#pragma mark - isEqual

- (BOOL)isEqual:(id)other {
    if (self == other) { return YES; }
    if ([super isEqual:other] && [other isKindOfClass:self.class]) {
        return [self isEqualToCompressedPacket:other];
    }
    return NO;
}

- (BOOL)isEqualToCompressedPacket:(PGPCompressedPacket *)packet {
    return  self.compressionType == packet.compressionType &&
            PGPEqualObjects(self.decompressedData, packet.decompressedData);
}

- (NSUInteger)hash {
    NSUInteger prime = 31;
    NSUInteger result = [super hash];
    result = prime * result + self.compressionType;
    result = prime * result + self.decompressedData.hash;
    return result;
}

#pragma mark - NSCopying

- (instancetype)copyWithZone:(nullable NSZone *)zone {
    let duplicate = PGPCast([super copyWithZone:zone], PGPCompressedPacket);
    PGPAssertClass(duplicate, PGPCompressedPacket)
    duplicate.compressionType = self.compressionType;
    duplicate.decompressedData = self.decompressedData;
    return duplicate;
}

@end

NS_ASSUME_NONNULL_END
