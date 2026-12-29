//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPPKCSEme.h"
#import "NSData+PGPUtils.h"
#import "PGPCryptoUtils.h"
#import "PGPTypes.h"
#import "PGPMacros+Private.h"

@implementation PGPPKCSEme

+ (NSData *)encodeMessage:(NSData *)m keyModulusLength:(NSUInteger)k error:(NSError * __autoreleasing *)error {
    if (k < 11 || m.length > k - 11) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:0 userInfo:@{ NSLocalizedDescriptionKey: @"Message to long" }];
        }
        return nil;
    }

    // Generate an octet string PS of length k - mLen - 3 consisting of
    // pseudo-randomly generated nonzero octets.  The length of PS will
    // be at least eight octets.
    let psLen = MAX((k - m.length) - 3, (NSUInteger)8);
    NSMutableData *psData = [NSMutableData data];
    for (NSUInteger i = 0; i < psLen; i++) {
        UInt8 b = (UInt8)arc4random_uniform(254) + 1;
        [psData appendBytes:&b length:1];
    }

    NSMutableData *emData = [NSMutableData data];
    UInt8 emPrefix[] = {0x00, 0x02};
    UInt8 emSuffix[] = {0x00};
    [emData appendBytes:emPrefix length:sizeof(emPrefix)];
    [emData appendData:psData];
    [emData appendBytes:emSuffix length:sizeof(emSuffix)];
    [emData appendData:m];
    return emData;
}

+ (NSData *)decodeMessage:(NSData *)m error:(NSError * __autoreleasing *)error {
    if (!m || m.length < 3) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Invalid EME-PKCS1-v1_5 encoded message length" }];
        }
        return nil;
    }
    const uint8_t *bytes = (const uint8_t *)m.bytes;
    NSUInteger position = 2;

    // Scan PS until separator octet 0x00.
    while (position < m.length && bytes[position] != 0x00) {
        position++;
    }
    if (position >= m.length) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Missing EME-PKCS1-v1_5 separator byte" }];
        }
        return nil;
    }
    // Skip separator 0x00; position is now at start of M.
    position++;
    return [m subdataWithRange:NSMakeRange(position, m.length - position)];
}

@end
