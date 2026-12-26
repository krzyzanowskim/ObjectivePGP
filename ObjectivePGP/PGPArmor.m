//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPArmor.h"
#import "PGPPacket.h"

#import "NSData+PGPUtils.h"
#import "NSArray+PGPUtils.h"

#import "PGPFoundation.h"
#import "PGPMacros+Private.h"

#include <string.h>

NS_ASSUME_NONNULL_BEGIN

static NSUInteger PGPFindBytes(NSData *data, const void *needle, NSUInteger needleLength, NSUInteger start) {
    if (needleLength == 0 || start >= data.length || data.length - start < needleLength) {
        return NSNotFound;
    }
    const uint8_t *base = (const uint8_t *)data.bytes;
    void *found = memmem(base + start, data.length - start, needle, needleLength);
    return found ? (NSUInteger)((uint8_t *)found - base) : NSNotFound;
}

static BOOL PGPNextLine(NSData *data, NSUInteger *position, NSRange *lineRange) {
    NSUInteger loc = *position;
    if (loc >= data.length) {
        return NO;
    }
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    NSUInteger end = loc;
    while (end < data.length && bytes[end] != '\r' && bytes[end] != '\n') {
        end++;
    }
    NSUInteger next = end;
    if (next < data.length && bytes[next] == '\r') {
        next++;
    }
    if (next < data.length && bytes[next] == '\n') {
        next++;
    }
    *lineRange = NSMakeRange(loc, end - loc);
    *position = next;
    return YES;
}

static BOOL PGPIsBlankLine(NSData *data, NSRange lineRange) {
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    for (NSUInteger i = 0; i < lineRange.length; i++) {
        uint8_t b = bytes[lineRange.location + i];
        if (b != ' ' && b != '\t') {
            return NO;
        }
    }
    return YES;
}

static BOOL PGPIsValidArmorKind(NSString *kind) {
    if (!kind) {
        return NO;
    }
    if (PGPEqualObjects(kind, @"PGP MESSAGE") ||
        PGPEqualObjects(kind, @"PGP PUBLIC KEY BLOCK") ||
        PGPEqualObjects(kind, @"PGP PRIVATE KEY BLOCK") ||
        PGPEqualObjects(kind, @"PGP SECRET KEY BLOCK") ||
        PGPEqualObjects(kind, @"PGP SIGNATURE")) {
        return YES;
    }

    NSString *prefix = @"PGP MESSAGE, PART ";
    if (![kind hasPrefix:prefix]) {
        return NO;
    }
    NSString *numbers = [kind substringFromIndex:prefix.length];
    NSCharacterSet *nonDigits = [[NSCharacterSet decimalDigitCharacterSet] invertedSet];
    NSArray<NSString *> *parts = [numbers componentsSeparatedByString:@"/"];
    if (parts.count < 1 || parts.count > 2) {
        return NO;
    }
    for (NSString *part in parts) {
        if (part.length == 0 || [part rangeOfCharacterFromSet:nonDigits].location != NSNotFound) {
            return NO;
        }
    }
    return YES;
}

@implementation PGPArmor

+ (BOOL)isArmoredData:(NSData *)data {
    PGPAssertClass(data, NSData);

    // detect if armored, check for string -----BEGIN PGP
    NSString *str = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    if (!str) {
        return NO;
    }
    NSString *stringValue;
    let scanner = [NSScanner scannerWithString:str];
    scanner.charactersToBeSkipped = nil;
    if ([scanner scanUpToString:@"-----BEGIN PGP" intoString:&stringValue] && scanner.atEnd) {
        return NO;
    }
    return YES;
}

+ (NSString *)armored:(NSData *)data as:(PGPArmorType)type {
    return [[self class] armored:data as:type part:NSUIntegerMax of:NSUIntegerMax];
}

+ (NSString *)armored:(NSData *)data as:(PGPArmorType)type part:(NSUInteger)part of:(NSUInteger)ofParts {
    NSMutableDictionary *headers = [@{ @"Version": @"ObjectivePGP", @"Comment": @"https://objectivepgp.com", @"Charset": @"UTF-8" } mutableCopy];

    let headerString = [NSMutableString string];
    let footerString = [NSMutableString string];
    switch (type) {
        case PGPArmorPublicKey:
            [headerString appendString:@"-----BEGIN PGP PUBLIC KEY BLOCK-----\n"];
            [footerString appendString:@"-----END PGP PUBLIC KEY BLOCK-----\n"];
            break;
        case PGPArmorSecretKey:
            [headerString appendString:@"-----BEGIN PGP PRIVATE KEY BLOCK-----\n"];
            [footerString appendString:@"-----END PGP PRIVATE KEY BLOCK-----\n"];
            break;
        case PGPArmorSignature:
            [headerString appendString:@"-----BEGIN PGP SIGNATURE-----\n"];
            [footerString appendString:@"-----END PGP SIGNATURE-----\n"];
            break;
        case PGPArmorMessage:
            [headerString appendString:@"-----BEGIN PGP MESSAGE-----\n"];
            [footerString appendString:@"-----END PGP MESSAGE-----\n"];
            break;
        case PGPArmorMultipartMessagePartX:
            [headerString appendFormat:@"-----BEGIN PGP MESSAGE, PART %@-----\n", @(part)];
            [footerString appendFormat:@"-----END PGP MESSAGE, PART %@-----\n", @(part)];
            break;
        case PGPArmorMultipartMessagePartXOfY:
            [headerString appendFormat:@"-----BEGIN PGP MESSAGE, PART %@/%@-----\n", @(part), @(ofParts)];
            [footerString appendFormat:@"-----END PGP MESSAGE, PART %@/%@-----\n", @(part), @(ofParts)];
            break;
        default:
            NSAssert(true, @"Message type not supported");
            return @"";
    }

    NSMutableString *armoredMessage = [NSMutableString string];
    // - An Armor Header Line, appropriate for the type of data
    [armoredMessage appendString:headerString];

    // - Armor Headers
    for (NSString *key in headers.allKeys) {
        [armoredMessage appendFormat:@"%@: %@\n", key, headers[key]];
    }

    // - A blank (zero-length, or containing only whitespace) line
    [armoredMessage appendString:@"\n"];

    // - The ASCII-Armored data
    NSString *radix64 = [data base64EncodedStringWithOptions:NSDataBase64Encoding76CharacterLineLength | NSDataBase64EncodingEndLineWithLineFeed];
    [armoredMessage appendString:radix64];
    [armoredMessage appendString:@"\n"];

    // - An Armor Checksum
    UInt32 checksum = [data pgp_CRC24];
    UInt8 c[3]; // 24 bit
    c[0] = (UInt8)(checksum >> 16);
    c[1] = (UInt8)(checksum >> 8);
    c[2] = (UInt8)checksum;

    NSData *checksumData = [NSData dataWithBytes:&c length:sizeof(c)];
    [armoredMessage appendString:@"="];
    [armoredMessage appendString:[checksumData base64EncodedStringWithOptions:NSDataBase64Encoding76CharacterLineLength | NSDataBase64EncodingEndLineWithLineFeed]];
    [armoredMessage appendString:@"\n"];

    // - The Armor Tail, which depends on the Armor Header Line
    [armoredMessage appendString:footerString];
    return armoredMessage;
};

/// Read Checksum and strip it from the input Base64 string
+ (nullable NSString *)readChecksum:(NSMutableString *)base64String {
    // 1. Find checksum at the last non-empty line
    NSString * _Nullable checksumString = nil;

    let lines = [base64String componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]];
    // 2. Find checksum line
    let output = [[NSMutableString alloc] init];
    for (NSString *line in [[lines reverseObjectEnumerator] allObjects]) {
        if ([line hasPrefix:@"="]) {
            checksumString = [line substringFromIndex:1];
        } else {
            // 3. re-build base64 string without checksum line
            if ([line length] > 0) {
                [output insertString:[NSString stringWithFormat:@"%@\n", line] atIndex:0];
            }
        }
    }
    [base64String setString:output];
    return checksumString;
}

+ (nullable NSData *)readArmored:(NSString *)string error:(NSError * __autoreleasing _Nullable *)error {
    PGPAssertClass(string, NSString);

    let scanner = [[NSScanner alloc] initWithString:string];
    scanner.charactersToBeSkipped = nil;
    
    NSCharacterSet *newlineSet = [NSCharacterSet newlineCharacterSet];
    NSCharacterSet *notNewlineSet = [[NSCharacterSet newlineCharacterSet] invertedSet];

    // check header line
    NSString *headerLine = nil;
    [scanner scanUpToCharactersFromSet:[NSCharacterSet newlineCharacterSet] intoString:&headerLine];
    if (!PGPEqualObjects(headerLine, @"-----BEGIN PGP MESSAGE-----") &&
        !PGPEqualObjects(headerLine, @"-----BEGIN PGP PUBLIC KEY BLOCK-----") &&
        !PGPEqualObjects(headerLine, @"-----BEGIN PGP PRIVATE KEY BLOCK-----") &&
        !PGPEqualObjects(headerLine, @"-----BEGIN PGP SECRET KEY BLOCK-----") && // PGP 2.x generates the header "BEGIN PGP SECRET KEY BLOCK" instead of "BEGIN PGP PRIVATE KEY BLOCK"
        !PGPEqualObjects(headerLine, @"-----BEGIN PGP SIGNATURE-----") &&
        ![headerLine hasPrefix:@"-----BEGIN PGP MESSAGE, PART"])
    {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Invalid header" }];
        }
        return nil;
    }

    // consume newline
    [scanner scanString:@"\r" intoString:nil];
    [scanner scanString:@"\n" intoString:nil];

    NSString *line = nil;

    if (![scanner scanCharactersFromSet:newlineSet intoString:nil]) {
        // Scan headers (Optional)
        [scanner scanUpToCharactersFromSet:notNewlineSet intoString:nil];
        while ([scanner scanCharactersFromSet:notNewlineSet intoString:&line]) {
            // consume newline
            [scanner scanString:@"\r" intoString:nil];
            [scanner scanString:@"\n" intoString:nil];
        }
    }

    // skip blank line
    [scanner scanCharactersFromSet:newlineSet intoString:nil];
    // consume till footer
    [scanner scanUpToString:@"-----" intoString:&line];
    
    // parse checksum + base64
    let base64String = [NSMutableString stringWithString:line];
    NSString *checksumString = nil;
    @autoreleasepool {
        [base64String replaceOccurrencesOfString:@"\r\n" withString:@"\n" options:0 range:NSMakeRange(0, base64String.length)];
        checksumString = [self readChecksum:base64String];
        [base64String replaceOccurrencesOfString:@"\n" withString:@"" options:0 range:NSMakeRange(0, base64String.length)];
    }

    // read footer
    BOOL footerMatchHeader = NO;
    [scanner scanUpToCharactersFromSet:newlineSet intoString:&line];
    // consume newline
    [scanner scanString:@"\r" intoString:nil];
    [scanner scanString:@"\n" intoString:nil];

    if ([line isEqualToString:[NSString stringWithFormat:@"-----END %@",[headerLine substringFromIndex:11]]]) {
        footerMatchHeader = YES;
    }

    if (!footerMatchHeader) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Footer don't match to header" }];
        }
        return nil;
    }

    // binary data from base64 part
    let binaryData = [[NSData alloc] initWithBase64EncodedString:base64String options:0];

    // The checksum with its leading equal sign MAY appear on the first line after the base64 encoded data.
    // validate checksum
    if (checksumString) {
        let readChecksumData = [[NSData alloc] initWithBase64EncodedString:checksumString options:0];

        UInt32 calculatedCRC24 = [binaryData pgp_CRC24];
        calculatedCRC24 = CFSwapInt32HostToBig(calculatedCRC24);
        calculatedCRC24 = calculatedCRC24 >> 8;
        let calculatedCRC24Data = [NSData dataWithBytes:&calculatedCRC24 length:3];
        if (!PGPEqualObjects(calculatedCRC24Data, readChecksumData)) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Checksum mismatch" }];
            }
            return nil;
        }
    }
    return binaryData;
}

+ (NSError *)invalidArmorError:(NSString *)description {
    return [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: description }];
}

+ (nullable NSData *)readArmoredData:(NSData *)data error:(NSError * __autoreleasing _Nullable *)error {
    PGPAssertClass(data, NSData);
    if (error) {
        *error = nil;
    }
    return [self readArmoredData:data atOffset:0 nextOffset:nil error:error];
}

+ (nullable NSData *)readArmoredData:(NSData *)data atOffset:(NSUInteger)offset nextOffset:(NSUInteger * _Nullable)nextOffset error:(NSError * __autoreleasing _Nullable *)error {
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    NSUInteger pos = offset;
    NSRange lineRange;
    if (!PGPNextLine(data, &pos, &lineRange)) {
        if (error) {
            *error = [self invalidArmorError:@"Malformed armor header"];
        }
        return nil;
    }

    NSString *headerLine = [[NSString alloc] initWithData:[data subdataWithRange:lineRange] encoding:NSASCIIStringEncoding];
    NSString *kind = nil;
    if (headerLine.length >= 16 && [headerLine hasPrefix:@"-----BEGIN "] && [headerLine hasSuffix:@"-----"]) {
        kind = [headerLine substringWithRange:NSMakeRange(11, headerLine.length - 16)];
    }
    if (!PGPIsValidArmorKind(kind)) {
        if (error) {
            *error = [self invalidArmorError:@"Invalid header"];
        }
        return nil;
    }

    BOOL blankLine = NO;
    while (PGPNextLine(data, &pos, &lineRange)) {
        if (PGPIsBlankLine(data, lineRange)) {
            blankLine = YES;
            break;
        }
    }
    if (!blankLine) {
        if (error) {
            *error = [self invalidArmorError:@"Malformed armor header"];
        }
        return nil;
    }

    NSData *footerData = [[NSString stringWithFormat:@"-----END %@-----", kind] dataUsingEncoding:NSASCIIStringEncoding];
    NSUInteger footerLength = footerData.length;
    NSUInteger bodyStart = pos;
    NSUInteger bodyEnd = NSNotFound;
    while (PGPNextLine(data, &pos, &lineRange)) {
        if (lineRange.length == footerLength && memcmp(bytes + lineRange.location, footerData.bytes, footerLength) == 0) {
            bodyEnd = lineRange.location;
            break;
        }
        if (lineRange.length >= 11 && memcmp(bytes + lineRange.location, "-----BEGIN ", 11) == 0) {
            break;
        }
    }
    if (bodyEnd == NSNotFound) {
        if (error) {
            *error = [self invalidArmorError:@"Footer don't match to header"];
        }
        return nil;
    }

    NSUInteger contentEnd = bodyEnd;
    while (contentEnd > bodyStart && (bytes[contentEnd - 1] == '\r' || bytes[contentEnd - 1] == '\n')) {
        contentEnd--;
    }
    NSUInteger lastLineStart = contentEnd;
    while (lastLineStart > bodyStart && bytes[lastLineStart - 1] != '\r' && bytes[lastLineStart - 1] != '\n') {
        lastLineStart--;
    }

    NSData *checksum = nil;
    NSUInteger base64End = contentEnd;
    if (lastLineStart < contentEnd && bytes[lastLineStart] == '=') {
        NSData *checksumStringData = [data subdataWithRange:NSMakeRange(lastLineStart + 1, contentEnd - lastLineStart - 1)];
        checksum = [[NSData alloc] initWithBase64EncodedData:checksumStringData options:0];
        if (checksum.length != 3) {
            if (error) {
                *error = [self invalidArmorError:@"Invalid checksum"];
            }
            return nil;
        }
        base64End = lastLineStart;
        while (base64End > bodyStart && (bytes[base64End - 1] == '\r' || bytes[base64End - 1] == '\n')) {
            base64End--;
        }
    }

    NSUInteger bodyLength = base64End - bodyStart;
    uint8_t *cleanBytes = (uint8_t *)malloc(bodyLength > 0 ? bodyLength : 1);
    if (!cleanBytes) {
        if (error) {
            *error = [self invalidArmorError:@"Out of memory"];
        }
        return nil;
    }
    NSUInteger cleanLength = 0;
    for (NSUInteger i = bodyStart; i < base64End; i++) {
        if (bytes[i] != '\r' && bytes[i] != '\n') {
            cleanBytes[cleanLength++] = bytes[i];
        }
    }
    NSData *base64Data = [[NSData alloc] initWithBytesNoCopy:cleanBytes length:cleanLength freeWhenDone:YES];
    NSData *binaryData = [[NSData alloc] initWithBase64EncodedData:base64Data options:0];
    if (!binaryData) {
        if (error) {
            *error = [self invalidArmorError:@"Invalid base64 data"];
        }
        return nil;
    }

    if (checksum) {
        UInt32 calculatedCRC24 = [binaryData pgp_CRC24];
        calculatedCRC24 = CFSwapInt32HostToBig(calculatedCRC24) >> 8;
        NSData *calculatedCRC24Data = [NSData dataWithBytes:&calculatedCRC24 length:3];
        if (![calculatedCRC24Data isEqualToData:checksum]) {
            if (error) {
                *error = [self invalidArmorError:@"Checksum mismatch"];
            }
            return nil;
        }
    }

    if (nextOffset) {
        *nextOffset = pos;
    }
    return binaryData;
}

+ (nullable NSArray<NSData *> *)convertArmoredMessage2BinaryBlocksWhenNecessary:(NSData *)binOrArmorData error:(NSError * __autoreleasing _Nullable *)error {
    return [self convertArmoredData2BinaryBlocksWhenNecessary:binOrArmorData error:error];
}

+ (nullable NSArray<NSData *> *)convertArmoredData2BinaryBlocksWhenNecessary:(NSData *)binOrArmorData error:(NSError * __autoreleasing _Nullable *)error {
    PGPAssertClass(binOrArmorData, NSData);
    if (error) {
        *error = nil;
    }

    const uint8_t *bytes = (const uint8_t *)binOrArmorData.bytes;
    const char beginMarker[] = "-----BEGIN PGP";
    const NSUInteger beginMarkerLength = sizeof(beginMarker) - 1;
    const char cleartextHeaderLine[] = "-----BEGIN PGP SIGNED MESSAGE-----";
    const NSUInteger cleartextHeaderLength = sizeof(cleartextHeaderLine) - 1;

    NSUInteger cursor = 0;
    NSMutableArray<NSData *> *extractedData = [NSMutableArray array];
    NSRange lineRange;
    while (YES) {
        NSUInteger beginLoc = PGPFindBytes(binOrArmorData, beginMarker, beginMarkerLength, cursor);
        if (beginLoc == NSNotFound) {
            break;
        }
        if (beginLoc > 0 && bytes[beginLoc - 1] != '\n' && bytes[beginLoc - 1] != '\r') {
            cursor = beginLoc + beginMarkerLength;
            continue;
        }

        NSUInteger afterHeader = beginLoc;
        if (!PGPNextLine(binOrArmorData, &afterHeader, &lineRange)) {
            break;
        }
        if (lineRange.length == cleartextHeaderLength && memcmp(bytes + lineRange.location, cleartextHeaderLine, cleartextHeaderLength) == 0) {
            cursor = afterHeader;
            continue;
        }

        NSUInteger nextOffset = beginLoc;
        NSError *armorError = nil;
        NSData *binaryData = [self readArmoredData:binOrArmorData atOffset:beginLoc nextOffset:&nextOffset error:&armorError];
        if (!binaryData) {
            if (error) {
                *error = armorError ?: [self invalidArmorError:@"Invalid armored data"];
            }
            return nil;
        }
        [extractedData addObject:binaryData];
        cursor = nextOffset;
    }

    return extractedData.count > 0 ? extractedData : @[binOrArmorData];
}
@end

NS_ASSUME_NONNULL_END
