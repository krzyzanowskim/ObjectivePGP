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

static BOOL PGPIsValidArmorKind(NSString * _Nullable kind) {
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

// Lightweight header-only framing scanner so PGPArmorShouldOmitCRC24 inspects only
// packet tags, spans, and first body bytes without copying or decompressing payloads.
static BOOL PGPArmorScanPacketHeader(const uint8_t *bytes,
                                     NSUInteger totalLen,
                                     NSUInteger offset,
                                     PGPPacketTag *tagOut,
                                     uint8_t *firstBodyByteOut,
                                     BOOL *hasBodyByteOut,
                                     NSUInteger *consumedOut) {
    if (offset >= totalLen) {
        return NO;
    }
    uint8_t tagByte = bytes[offset];
    if ((tagByte & 0x80) == 0) {
        return NO;
    }

    NSUInteger pos = offset + 1;
    NSUInteger firstBodyOffset = NSNotFound;
    NSUInteger endOffset = 0;

    if (tagByte & 0x40) {
        // New-format packet header (RFC 9580 §4.2.1.2), including partial-body lengths.
        *tagOut = (PGPPacketTag)(tagByte & 0x3F);
        while (YES) {
            if (pos >= totalLen) { return NO; }
            uint8_t l = bytes[pos++];
            NSUInteger chunkLen = 0;
            BOOL isPartial = NO;
            if (l < 192) {
                chunkLen = l;
            } else if (l < 224) {
                if (pos >= totalLen) { return NO; }
                chunkLen = ((NSUInteger)(l - 192) << 8) + (NSUInteger)bytes[pos++] + 192;
            } else if (l == 255) {
                if (pos + 4 > totalLen) { return NO; }
                uint32_t lenBE = 0;
                memcpy(&lenBE, bytes + pos, 4);
                pos += 4;
                chunkLen = CFSwapInt32BigToHost(lenBE);
            } else {
                isPartial = YES;
                uint32_t shift = (uint32_t)(l & 0x1F);
                if (shift > 30) { return NO; }
                chunkLen = (NSUInteger)1 << shift;
            }
            if (chunkLen > totalLen - pos) {
                return NO;
            }
            if (firstBodyOffset == NSNotFound && chunkLen > 0) {
                firstBodyOffset = pos;
            }
            pos += chunkLen;
            if (!isPartial) {
                endOffset = pos;
                break;
            }
        }
    } else {
        // Old-format packet header (RFC 9580 §4.2.1.1).
        *tagOut = (PGPPacketTag)((tagByte >> 2) & 0x0F);
        uint8_t lenType = tagByte & 0x03;
        NSUInteger bodyLen = 0;
        if (lenType == 0) {
            if (pos >= totalLen) { return NO; }
            bodyLen = bytes[pos++];
        } else if (lenType == 1) {
            if (pos + 2 > totalLen) { return NO; }
            bodyLen = ((NSUInteger)bytes[pos] << 8) | (NSUInteger)bytes[pos + 1];
            pos += 2;
        } else if (lenType == 2) {
            if (pos + 4 > totalLen) { return NO; }
            uint32_t lenBE = 0;
            memcpy(&lenBE, bytes + pos, 4);
            pos += 4;
            bodyLen = CFSwapInt32BigToHost(lenBE);
        } else {
            bodyLen = totalLen - pos;
        }
        if (bodyLen > totalLen - pos) {
            return NO;
        }
        if (bodyLen > 0) {
            firstBodyOffset = pos;
        }
        endOffset = pos + bodyLen;
    }

    *hasBodyByteOut = (firstBodyOffset != NSNotFound);
    *firstBodyByteOut = (firstBodyOffset != NSNotFound) ? bytes[firstBodyOffset] : 0;
    *consumedOut = endOffset - offset;
    return *consumedOut > 0;
}

static BOOL PGPArmorShouldOmitCRC24(NSData *data, PGPArmorType type) {
    if (!data.length || type == PGPArmorMultipartMessagePartX || type == PGPArmorMultipartMessagePartXOfY) {
        return NO;
    }
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    NSUInteger offset = 0;
    NSUInteger packetCount = 0;
    BOOL allV6Signatures = YES;
    BOOL allKeysV6 = YES;
    BOOL hasV6PrimaryKey = NO;
    BOOL hasV6SecretKey = NO;
    BOOL hasV6MessageSig = NO;
    BOOL hasNonV6MessagePacket = NO;
    PGPPacketTag lastTag = 0;
    uint8_t lastFirstByte = 0;
    BOOL lastHasBody = NO;

    while (offset < data.length) {
        PGPPacketTag tag = 0;
        uint8_t firstByte = 0;
        BOOL hasBody = NO;
        NSUInteger consumed = 0;
        if (!PGPArmorScanPacketHeader(bytes, data.length, offset, &tag, &firstByte, &hasBody, &consumed)) {
            return NO;
        }
        offset += consumed;
        if (tag == PGPPaddingPacketTag) {
            continue;
        }
        packetCount++;
        lastTag = tag;
        lastFirstByte = firstByte;
        lastHasBody = hasBody;

        if (tag != PGPSignaturePacketTag || !hasBody || firstByte != 0x06) {
            allV6Signatures = NO;
        }
        if (tag == PGPSignaturePacketTag || tag == PGPOnePassSignaturePacketTag) {
            if (hasBody && firstByte == 0x06) {
                hasV6MessageSig = YES;
            } else {
                hasNonV6MessagePacket = YES;
            }
        } else if (tag == PGPSymmetricallyEncryptedDataPacketTag ||
                   (tag == PGPSymmetricallyEncryptedIntegrityProtectedDataPacketTag && (!hasBody || firstByte != 2))) {
            hasNonV6MessagePacket = YES;
        }
        if (tag == PGPPublicKeyPacketTag || tag == PGPPublicSubkeyPacketTag ||
            tag == PGPSecretKeyPacketTag || tag == PGPSecretSubkeyPacketTag) {
            if (!hasBody || firstByte != 0x06) {
                allKeysV6 = NO;
            } else {
                if (tag == PGPPublicKeyPacketTag || tag == PGPSecretKeyPacketTag) {
                    hasV6PrimaryKey = YES;
                }
                if (tag == PGPSecretKeyPacketTag) {
                    hasV6SecretKey = YES;
                }
            }
        }
    }

    if (packetCount == 0) {
        return NO;
    }

    switch (type) {
        case PGPArmorSignature:
            return allV6Signatures;
        case PGPArmorPublicKey:
            return allKeysV6 && hasV6PrimaryKey;
        case PGPArmorSecretKey:
            return allKeysV6 && hasV6SecretKey;
        case PGPArmorMessage:
            if (lastTag == PGPSymmetricallyEncryptedIntegrityProtectedDataPacketTag && lastHasBody && lastFirstByte == 2) {
                return YES;
            }
            return hasV6MessageSig && !hasNonV6MessagePacket;
        default:
            return NO;
    }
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

+ (NSDictionary<NSString *, NSString *> *)defaultArmorHeaders {
    return @{ @"Version": @"ObjectivePGP", @"Comment": @"https://objectivepgp.com", @"Charset": @"UTF-8" };
}

+ (NSString *)armored:(NSData *)data as:(PGPArmorType)type {
    return [[self class] armored:data as:type part:NSUIntegerMax of:NSUIntegerMax headers:[self defaultArmorHeaders] options:PGPArmorOptionDefault];
}

+ (NSString *)armored:(NSData *)data as:(PGPArmorType)type part:(NSUInteger)part of:(NSUInteger)ofParts {
    return [[self class] armored:data as:type part:part of:ofParts headers:[self defaultArmorHeaders] options:PGPArmorOptionDefault];
}

+ (NSString *)armored:(NSData *)data as:(PGPArmorType)type options:(PGPArmorOptions)options {
    NSDictionary<NSString *, NSString *> * _Nullable headers = (options & PGPArmorOptionOmitHeaders) ? nil : [self defaultArmorHeaders];
    return [[self class] armored:data as:type part:NSUIntegerMax of:NSUIntegerMax headers:headers options:options];
}

+ (NSString *)armored:(NSData *)data
                   as:(PGPArmorType)type
                 part:(NSUInteger)part
                   of:(NSUInteger)ofParts
              headers:(nullable NSDictionary<NSString *, NSString *> *)headers
              options:(PGPArmorOptions)options {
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
            return @"";
    }

    NSMutableString *armoredMessage = [NSMutableString string];
    // - An Armor Header Line, appropriate for the type of data
    [armoredMessage appendString:headerString];

    // - Armor Headers (omitted when PGPArmorOptionOmitHeaders is set or headers is nil/empty)
    if (!(options & PGPArmorOptionOmitHeaders) && headers.count > 0) {
        NSCharacterSet *lineBreaks = [NSCharacterSet newlineCharacterSet];
        NSCharacterSet *whitespace = [NSCharacterSet whitespaceAndNewlineCharacterSet];
        NSArray<NSString *> *sortedKeys = [headers.allKeys sortedArrayUsingSelector:@selector(compare:)];
        for (NSString *key in sortedKeys) {
            NSString *value = headers[key];
            NSString *trimmedKey = [key stringByTrimmingCharactersInSet:whitespace];
            if (trimmedKey.length == 0 || ![trimmedKey isEqualToString:key] || !value ||
                [key rangeOfCharacterFromSet:lineBreaks].location != NSNotFound ||
                [key rangeOfString:@":"].location != NSNotFound ||
                [value rangeOfCharacterFromSet:lineBreaks].location != NSNotFound) {
                continue;
            }
            [armoredMessage appendFormat:@"%@: %@\n", key, value];
        }
    }

    // - A blank (zero-length, or containing only whitespace) line
    [armoredMessage appendString:@"\n"];

    // - The ASCII-Armored data
    NSString *radix64 = [data base64EncodedStringWithOptions:NSDataBase64Encoding76CharacterLineLength | NSDataBase64EncodingEndLineWithLineFeed];
    if (radix64.length > 0) {
        [armoredMessage appendString:radix64];
        [armoredMessage appendString:@"\n"];
    }

    // RFC 9580 §6.1: CRC24 MUST NOT be emitted on v6 objects;
    // PGPArmorOptionOmitChecksum suppresses CRC24 on v4/legacy objects as well.
    BOOL mustOmitCRC24 = PGPArmorShouldOmitCRC24(data, type);
    BOOL shouldEmitCRC24 = !mustOmitCRC24 && !(options & PGPArmorOptionOmitChecksum);
    if (shouldEmitCRC24) {
        UInt32 checksum = [data pgp_CRC24];
        UInt8 c[3];
        c[0] = (UInt8)(checksum >> 16);
        c[1] = (UInt8)(checksum >> 8);
        c[2] = (UInt8)checksum;

        NSData *checksumData = [NSData dataWithBytes:&c length:sizeof(c)];
        [armoredMessage appendString:@"="];
        [armoredMessage appendString:[checksumData base64EncodedStringWithOptions:NSDataBase64Encoding76CharacterLineLength | NSDataBase64EncodingEndLineWithLineFeed]];
        [armoredMessage appendString:@"\n"];
    }

    // - The Armor Tail, which depends on the Armor Header Line
    [armoredMessage appendString:footerString];
    return armoredMessage;
}

+ (nullable NSData *)readArmored:(NSString *)string error:(NSError * __autoreleasing _Nullable *)error {
    PGPAssertClass(string, NSString);
    NSData *data = [string dataUsingEncoding:NSUTF8StringEncoding];
    if (!data) {
        if (error) {
            *error = [self invalidArmorError:@"Invalid header"];
        }
        return nil;
    }
    return [self readArmoredData:data error:error];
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

    // RFC 9580 §6.1: Strip optional CRC24 footer line if present, but MUST NOT reject
    // when the CRC24 footer is missing, malformed, or disagrees with the computed sum.
    // Preserve a wrapped pure Base64 padding tail ("=" or "==") when needed to complete a 4-char quantum.
    NSUInteger base64End = contentEnd;
    if (lastLineStart < contentEnd && bytes[lastLineStart] == '=') {
        NSUInteger lastLineLen = contentEnd - lastLineStart;
        BOOL isPurePad = (lastLineLen == 1 || (lastLineLen == 2 && bytes[lastLineStart + 1] == '='));
        NSUInteger priorBase64Len = 0;
        if (isPurePad) {
            for (NSUInteger i = bodyStart; i < lastLineStart; i++) {
                if (bytes[i] != '\r' && bytes[i] != '\n') {
                    priorBase64Len++;
                }
            }
        }
        BOOL completesBase64Quantum = isPurePad && priorBase64Len > 0 && ((priorBase64Len + lastLineLen) % 4 == 0);
        if (!completesBase64Quantum) {
            base64End = lastLineStart;
            while (base64End > bodyStart && (bytes[base64End - 1] == '\r' || bytes[base64End - 1] == '\n')) {
                base64End--;
            }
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
