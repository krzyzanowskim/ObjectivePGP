//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import <ObjectivePGP/ObjectivePGP.h>
#import "PGPMacros+Private.h"
#import "PGPTestUtils.h"
#import <XCTest/XCTest.h>

@interface ObjectivePGPTestArmor : XCTestCase
@property (nonatomic) NSString *workingDirectory;
@property (nonatomic) ObjectivePGP *pgp;
@end

@implementation ObjectivePGPTestArmor

- (void)setUp {
    [super setUp];
    self.pgp = [[ObjectivePGP alloc] init];

    NSString *newDir = [@"ObjectivePGPTests" stringByAppendingPathComponent:[[NSUUID UUID] UUIDString]];
    NSString *tmpDirectoryPath = [NSTemporaryDirectory() stringByAppendingPathComponent:newDir];
    [[NSFileManager defaultManager] createDirectoryAtPath:tmpDirectoryPath withIntermediateDirectories:YES attributes:nil error:nil];
    if (![[NSFileManager defaultManager] fileExistsAtPath:tmpDirectoryPath]) {
        XCTFail(@"couldn't create tmpDirectoryPath");
    }
    self.workingDirectory = tmpDirectoryPath;
}

- (void)tearDown {
    [super tearDown];
    [[NSFileManager defaultManager] removeItemAtPath:self.workingDirectory error:nil];
    self.pgp = nil;
}

- (void)testMultipleKeys {
    let keyring = [[PGPKeyring alloc] init];
    let keys = [PGPTestUtils readKeysFromPath:@"multiple-keys.asc"];
    [keyring importKeys:keys];
    XCTAssertEqual(keys.count, (NSUInteger)3);
    XCTAssertEqual(keyring.keys.count, (NSUInteger)3);
}

- (void)testArmorPublicKey {
    let keyring = [[PGPKeyring alloc] init];
    let keys = [PGPTestUtils readKeysFromPath:@"pubring-test-plaintext.gpg"];
    [keyring importKeys:keys];

    PGPKey *key = keyring.keys.firstObject;

    NSError *exportError = nil;
    NSData *keyData = [key.publicKey export:&exportError];
    XCTAssertNil(exportError);
    XCTAssertNotNil(keyData);

    var armoredString = [PGPArmor armored:keyData as:PGPArmorPublicKey];
    XCTAssertNotNil(armoredString);

    BOOL status = [[armoredString dataUsingEncoding:NSUTF8StringEncoding] writeToFile:[self.workingDirectory stringByAppendingPathComponent:@"pubkey.asc"] atomically:YES];
    XCTAssertTrue(status);

    NSError *loadError = nil;
    armoredString = [NSString stringWithContentsOfFile:[self.workingDirectory stringByAppendingPathComponent:@"pubkey.asc"] encoding:NSASCIIStringEncoding error:&loadError];
    XCTAssertNil(loadError);
    XCTAssertNotNil(armoredString);

    NSError *readArmoredError = nil;
    NSData *decodedData = [PGPArmor readArmored:armoredString error:&readArmoredError];
    XCTAssertNil(readArmoredError);
    XCTAssertNotNil(decodedData);

    XCTAssertEqualObjects(decodedData, keyData);
}

//- (void) testEmbededArmoredData
//{
//    [keyring importKeysfromPath:self.pubKeyringPath];
//
//    PGPKey *key = self.pgp.keys[0];
//
//    NSError *exportError = nil;
//    NSData *keyData = [key export:&exportError];
//    XCTAssertNil(exportError);
//    XCTAssertNotNil(keyData);
//
//    NSData *armoredData = [PGPArmor armoredData:keyData as:PGPArmorPublicKey];
//    XCTAssertNotNil(armoredData);
//
//    NSFileHandle *fileHandle = [NSFileHandle fileHandleForWritingAtPath:[self.workingDirectory stringByAppendingPathComponent:@"pubkey.asc"]];
//    [fileHandle seekToEndOfFile];
//    [fileHandle writeData:[@"some buzzzzzzzz\n" dataUsingEncoding:NSUTF8StringEncoding]];
//    [fileHandle writeData:armoredData];
//    [fileHandle writeData:[@"\nmore buzzz\n" dataUsingEncoding:NSUTF8StringEncoding]];
//    [fileHandle closeFile];
//
//    NSError *loadError = nil;
//    NSString *armoredString = [NSString stringWithContentsOfFile:[self.workingDirectory stringByAppendingPathComponent:@"pubkey.asc"] encoding:NSASCIIStringEncoding error:&loadError];
//    XCTAssertNil(loadError);
//    XCTAssertNotNil(armoredString);
//
//    NSError *readArmoredError = nil;
//    NSData *decodedData = [PGPArmor readArmoredData:armoredString error:&readArmoredError];
//    XCTAssertNil(readArmoredError);
//    XCTAssertNotNil(decodedData);
//}


- (void)testReadArmoredDataLargeAndLineEndings {
    NSData *emptyPayload = [NSData data];
    NSData *emptyArmored = [[PGPArmor armored:emptyPayload as:PGPArmorMessage] dataUsingEncoding:NSASCIIStringEncoding];
    NSError *emptyError = nil;
    XCTAssertEqualObjects([PGPArmor readArmoredData:emptyArmored error:&emptyError], emptyPayload);
    XCTAssertNil(emptyError);

    NSMutableData *payload = [NSMutableData dataWithLength:262144];
    uint64_t state = 12345;
    uint8_t *bytes = payload.mutableBytes;
    for (NSUInteger i = 0; i < payload.length; i++) {
        state = (state * 1664525ULL + 1013904223ULL) & 0xFFFFFFFFULL;
        bytes[i] = (uint8_t)(state >> 24);
    }

    for (NSNumber *typeNum in @[@(PGPArmorMessage), @(PGPArmorPublicKey), @(PGPArmorSecretKey), @(PGPArmorSignature)]) {
        NSString *armored = [PGPArmor armored:payload as:(PGPArmorType)typeNum.unsignedIntegerValue];
        NSData *lfData = [armored dataUsingEncoding:NSASCIIStringEncoding];

        NSError *stringError = nil;
        NSData *expected = [PGPArmor readArmored:armored error:&stringError];
        XCTAssertEqualObjects(expected, payload);

        NSString *crlfString = [armored stringByReplacingOccurrencesOfString:@"\n" withString:@"\r\n"];
        NSString *crString = [armored stringByReplacingOccurrencesOfString:@"\n" withString:@"\r"];
        for (NSString *variant in @[armored, crlfString, crString]) {
            NSData *variantData = [variant dataUsingEncoding:NSASCIIStringEncoding];
            NSError *dataError = nil;
            NSData *decoded = [PGPArmor readArmoredData:variantData error:&dataError];
            XCTAssertEqualObjects(decoded, payload);
            XCTAssertNil(dataError);
        }

        NSString *tamperedString = [armored stringByReplacingOccurrencesOfString:@"Charset: UTF-8" withString:@"Charset: UTF-9"];
        NSData *tamperedData = [tamperedString dataUsingEncoding:NSASCIIStringEncoding];
        NSData *unchanged = [PGPArmor readArmoredData:tamperedData error:nil];
        XCTAssertEqualObjects(unchanged, payload);

        // RFC 9580 §6.1: An implementation MUST NOT reject an OpenPGP object when the CRC24 footer
        // disagrees with the computed CRC24 sum.
        NSUInteger bodyOffset = [lfData rangeOfData:[@"\n\n" dataUsingEncoding:NSASCIIStringEncoding] options:0 range:NSMakeRange(0, lfData.length)].location + 2;
        NSMutableData *badCRC = [lfData mutableCopy];
        ((uint8_t *)badCRC.mutableBytes)[bodyOffset] = ((uint8_t *)badCRC.bytes)[bodyOffset] == 'A' ? 'B' : 'A';
        NSError *crcError = nil;
        NSData *decodedBadCRC = [PGPArmor readArmoredData:badCRC error:&crcError];
        XCTAssertNotNil(decodedBadCRC);
        XCTAssertNil(crcError);
        XCTAssertNotEqualObjects(decodedBadCRC, payload);
    }

    NSData *mpPayload = [@"mp" dataUsingEncoding:NSUTF8StringEncoding];
    NSString *multipart = [PGPArmor armored:mpPayload as:PGPArmorMultipartMessagePartXOfY part:2 of:3];
    NSError *multipartError = nil;
    XCTAssertEqualObjects([PGPArmor readArmoredData:[multipart dataUsingEncoding:NSASCIIStringEncoding] error:&multipartError], mpPayload);
    NSString *partOnly = [PGPArmor armored:mpPayload as:PGPArmorMultipartMessagePartX part:2 of:0];
    XCTAssertEqualObjects([PGPArmor readArmoredData:[partOnly dataUsingEncoding:NSASCIIStringEncoding] error:nil], mpPayload);
    XCTAssertNil(multipartError);
}

- (void)testConvertArmoredDataBlocksAndBinaryPassthrough {
    NSMutableData *expectedBinary = [NSMutableData dataWithLength:4096];
    arc4random_buf(expectedBinary.mutableBytes, expectedBinary.length);
    NSData *armoredKey = [[PGPArmor armored:expectedBinary as:PGPArmorPublicKey] dataUsingEncoding:NSASCIIStringEncoding];
    XCTAssertNotNil(armoredKey);
    NSError *readError = nil;
    XCTAssertEqualObjects([PGPArmor readArmoredData:armoredKey error:&readError], expectedBinary);
    XCTAssertNil(readError);

    NSMutableData *combined = [armoredKey mutableCopy];
    [combined appendData:[@"\n  \nSome text between blocks\n\n" dataUsingEncoding:NSUTF8StringEncoding]];
    [combined appendData:armoredKey];
    [combined appendData:[@"  \n" dataUsingEncoding:NSUTF8StringEncoding]];

    for (NSArray<NSData *> *blocks in @[[PGPArmor convertArmoredData2BinaryBlocksWhenNecessary:combined error:&readError],
                                        [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:combined error:&readError]]) {
        XCTAssertEqual(blocks.count, 2);
        XCTAssertEqualObjects(blocks.firstObject, expectedBinary);
        XCTAssertEqualObjects(blocks.lastObject, expectedBinary);
    }
    XCTAssertNil(readError);

    uint8_t rawBytes[] = {0x99, 0x02, 0x00, 0x01, 0xFF};
    NSData *raw = [NSData dataWithBytes:rawBytes length:sizeof(rawBytes)];
    NSArray *passthrough = [PGPArmor convertArmoredData2BinaryBlocksWhenNecessary:raw error:&readError];
    XCTAssertEqualObjects(passthrough, @[raw]);
    XCTAssertNil(readError);

    NSData *cleartextSigned = [NSData dataWithContentsOfFile:[PGPTestUtils pathToBundledFile:@"verification-test1-signature.asc"]];
    NSArray *cleartextBlocks = [PGPArmor convertArmoredData2BinaryBlocksWhenNecessary:cleartextSigned error:&readError];
    XCTAssertEqual(cleartextBlocks.count, 1);
    XCTAssertNil(readError);
    NSData *cleartextBytes = cleartextSigned;
    NSRange sigRange = [cleartextBytes rangeOfData:[@"-----BEGIN PGP SIGNATURE-----" dataUsingEncoding:NSASCIIStringEncoding] options:0 range:NSMakeRange(0, cleartextBytes.length)];
    XCTAssertNotEqual(sigRange.location, NSNotFound);
    NSString *sigArmored = [[NSString alloc] initWithData:[cleartextBytes subdataWithRange:NSMakeRange(sigRange.location, cleartextBytes.length - sigRange.location)] encoding:NSASCIIStringEncoding];
    XCTAssertEqualObjects(cleartextBlocks.firstObject, [PGPArmor readArmored:sigArmored error:nil]);
}

- (void)testArmorMalformedInputsReturnErrorsWithoutExceptions {
    NSArray<NSString *> *badStrings = @[
        @"-----XXXX-----\r\n\r\nAAAA\r\n-----END XXXX-----\r\n",
        @"-----BEGIN PGP GARBAGE-----\r\n\r\nAAAA\r\n-----END PGP GARBAGE-----\r\n",
        @"-----BEGIN PGP MESSAGE-----\r\n",
        @"-----BEGIN PGP MESSAGE-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----\n",
        @"-----BEGIN -----\n\nAAAA\n-----END -----\n"
    ];
    for (NSString *bad in badStrings) {
        NSError *error = nil;
        NSData *decoded = [PGPArmor readArmoredData:[bad dataUsingEncoding:NSUTF8StringEncoding] error:&error];
        XCTAssertNil(decoded, @"%@", bad);
        XCTAssertNotNil(error);
    }
    // RFC 9580 §6.1: Malformed CRC24 footer must not cause rejection of valid base64 body.
    NSError *malformedCrcErr = nil;
    NSString *malformedCrcArmor = @"-----BEGIN PGP MESSAGE-----\n\nYWJj\n=bad!\n-----END PGP MESSAGE-----\n";
    NSData *malformedCrcDecoded = [PGPArmor readArmoredData:[malformedCrcArmor dataUsingEncoding:NSASCIIStringEncoding] error:&malformedCrcErr];
    XCTAssertEqualObjects(malformedCrcDecoded, [@"abc" dataUsingEncoding:NSUTF8StringEncoding]);
    XCTAssertNil(malformedCrcErr);

    NSError *error = nil;
    NSData *sample = [NSData dataWithBytes:"test payload" length:12];
    NSString *armoredNoChecksum = [PGPArmor armored:sample as:PGPArmorMessage];
    NSMutableString *noChecksum = [armoredNoChecksum mutableCopy];
    NSRange eqRange = [noChecksum rangeOfString:@"=" options:NSBackwardsSearch];
    XCTAssertNotEqual(eqRange.location, NSNotFound);
    NSUInteger lineEnd = eqRange.location + eqRange.length;
    while (lineEnd < noChecksum.length && [noChecksum characterAtIndex:lineEnd] != '\n') lineEnd++;
    [noChecksum replaceCharactersInRange:NSMakeRange(eqRange.location, lineEnd - eqRange.location) withString:@""];
    NSRange blank = [noChecksum rangeOfString:@"\n\n"];
    XCTAssertNotEqual(blank.location, NSNotFound);
    [noChecksum insertString:@"!" atIndex:blank.location + 2];
    error = nil;
    XCTAssertNil([PGPArmor readArmoredData:[noChecksum dataUsingEncoding:NSASCIIStringEncoding] error:&error]);
    XCTAssertNotNil(error);

    NSData *payload = [@"abc" dataUsingEncoding:NSUTF8StringEncoding];
    NSMutableString *spaceBlankSource = [[PGPArmor armored:payload as:PGPArmorMessage] mutableCopy];
    NSRange sepRange = [spaceBlankSource rangeOfString:@"\n\n"];
    XCTAssertNotEqual(sepRange.location, NSNotFound);
    [spaceBlankSource replaceCharactersInRange:NSMakeRange(sepRange.location + 1, 0) withString:@"   "];
    NSString *spaceBlank = spaceBlankSource;
    XCTAssertEqualObjects([PGPArmor readArmoredData:[spaceBlank dataUsingEncoding:NSASCIIStringEncoding] error:nil], payload);

    NSString *partHeader = @"-----BEGIN PGP MESSAGE, PART nope-----\n\nYWJj\n-----END PGP MESSAGE, PART nope-----\n";
    NSError *partError = nil;
    XCTAssertNil([PGPArmor readArmoredData:[partHeader dataUsingEncoding:NSASCIIStringEncoding] error:&partError]);
    XCTAssertNotNil(partError);

    NSData *badKind = [badStrings[1] dataUsingEncoding:NSUTF8StringEncoding];
    XCTAssertNil([PGPArmor convertArmoredData2BinaryBlocksWhenNecessary:badKind error:&error]);
    XCTAssertNotNil(error);

    const uint8_t nonASCIIHeader[] = { '-', '-', '-', '-', '-', 'B', 'E', 'G', 'I', 'N', ' ', 'P', 'G', 'P', ' ', 0xC3, 0x28, '-', '-', '-', '-', '\n' };
    NSData *nonASCII = [NSData dataWithBytes:nonASCIIHeader length:sizeof(nonASCIIHeader)];
    XCTAssertNil([PGPArmor readArmoredData:nonASCII error:&error]);
    XCTAssertNotNil(error);
}

- (void)testArmorOptionsAndHeaders {
    NSData *payload = [@"RFC 9580 minimal armor payload" dataUsingEncoding:NSUTF8StringEncoding];

    // 1. PGPArmorOptionOmitHeaders | PGPArmorOptionOmitChecksum emits no headers and no CRC24,
    // including for an empty payload (readArmored: must not crash on empty body).
    NSString *minimalEmpty = [PGPArmor armored:[NSData data] as:PGPArmorMessage options:(PGPArmorOptionOmitHeaders | PGPArmorOptionOmitChecksum)];
    XCTAssertTrue([minimalEmpty hasPrefix:@"-----BEGIN PGP MESSAGE-----\n\n"]);
    NSError *err = nil;
    XCTAssertEqualObjects([PGPArmor readArmored:minimalEmpty error:&err], [NSData data]);
    XCTAssertNil(err);
    XCTAssertEqualObjects([PGPArmor readArmoredData:[minimalEmpty dataUsingEncoding:NSASCIIStringEncoding] error:&err], [NSData data]);
    XCTAssertNil(err);

    NSString *minimal = [PGPArmor armored:payload as:PGPArmorMessage options:(PGPArmorOptionOmitHeaders | PGPArmorOptionOmitChecksum)];
    XCTAssertTrue([minimal hasPrefix:@"-----BEGIN PGP MESSAGE-----\n\n"]);
    XCTAssertFalse([minimal containsString:@"Version:"]);
    XCTAssertFalse([minimal containsString:@"Comment:"]);
    XCTAssertFalse([minimal containsString:@"Charset:"]);
    XCTAssertEqual([minimal rangeOfString:@"\n="].location, NSNotFound);
    XCTAssertEqualObjects([PGPArmor readArmored:minimal error:&err], payload);
    XCTAssertNil(err);
    XCTAssertEqualObjects([PGPArmor readArmoredData:[minimal dataUsingEncoding:NSASCIIStringEncoding] error:&err], payload);
    XCTAssertNil(err);

    // 2. Custom headers are sorted deterministically and reject newline, colon, and whitespace-only keys.
    NSString *custom = [PGPArmor armored:payload
                                      as:PGPArmorMessage
                                    part:NSUIntegerMax
                                      of:NSUIntegerMax
                                 headers:@{ @"Comment": @"hello", @"Bad\nKey": @"x", @"Colon:Key": @"y", @"   ": @"z", @"Author": @"alice" }
                                 options:PGPArmorOptionOmitChecksum];
    NSRange authorPos = [custom rangeOfString:@"Author: alice\n"];
    NSRange commentPos = [custom rangeOfString:@"Comment: hello\n"];
    XCTAssertNotEqual(authorPos.location, NSNotFound);
    XCTAssertNotEqual(commentPos.location, NSNotFound);
    XCTAssertLessThan(authorPos.location, commentPos.location);
    XCTAssertEqual([custom rangeOfString:@"Bad"].location, NSNotFound);
    XCTAssertEqual([custom rangeOfString:@"Colon"].location, NSNotFound);
    XCTAssertEqual([custom rangeOfString:@"   :"].location, NSNotFound);
    XCTAssertEqualObjects([PGPArmor readArmored:custom error:&err], payload);

    // 3. RFC 9580 §6.1 MUST NOT: v6 object omits CRC24 under PGPArmorOptionDefault and PGPArmorOptionOmitHeaders.
    PGPKey *v6Key = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519
                                                        mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519
                                                                userID:@"ArmorV6 <v6@example.com>"
                                                         hashAlgorithm:PGPHashSHA256
                                                            passphrase:nil
                                                                 error:&err];
    XCTAssertNotNil(v6Key);
    NSData *v6PubData = [v6Key export:PGPKeyTypePublic error:&err];
    XCTAssertNotNil(v6PubData);
    NSString *v6Armored = [PGPArmor armored:v6PubData as:PGPArmorPublicKey options:PGPArmorOptionOmitHeaders];
    XCTAssertTrue([v6Armored hasPrefix:@"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n"]);
    XCTAssertEqual([v6Armored rangeOfString:@"\n="].location, NSNotFound, @"v6 key armor MUST NOT emit CRC24");
    XCTAssertEqualObjects([PGPArmor readArmored:v6Armored error:&err], v6PubData);

    // 4. Inline signed message with only v6 OPS + Literal + v6 Signature also omits CRC24.
    NSData *v6SignedMsg = [ObjectivePGP sign:payload detached:NO usingKeys:@[v6Key] passphraseForKey:nil error:&err];
    XCTAssertNotNil(v6SignedMsg);
    NSString *v6SignedArmor = [PGPArmor armored:v6SignedMsg as:PGPArmorMessage options:PGPArmorOptionOmitHeaders];
    XCTAssertEqual([v6SignedArmor rangeOfString:@"\n="].location, NSNotFound, @"v6-only inline signed message should omit CRC24");
    XCTAssertTrue([ObjectivePGP verify:[v6SignedArmor dataUsingEncoding:NSASCIIStringEncoding] withSignature:nil usingKeys:@[v6Key] passphraseForKey:nil error:&err]);

    // 5. v4 / generic payload emits CRC24 under PGPArmorOptionDefault and omits it under PGPArmorOptionOmitChecksum.
    NSString *v4Default = [PGPArmor armored:payload as:PGPArmorMessage options:PGPArmorOptionDefault];
    XCTAssertNotEqual([v4Default rangeOfString:@"\n="].location, NSNotFound, @"v4/default armor emits CRC24 for legacy interop");
    XCTAssertTrue([v4Default containsString:@"Version: ObjectivePGP\n"]);
    NSString *v4NoCrc = [PGPArmor armored:payload as:PGPArmorMessage options:PGPArmorOptionOmitChecksum];
    XCTAssertEqual([v4NoCrc rangeOfString:@"\n="].location, NSNotFound, @"PGPArmorOptionOmitChecksum suppresses CRC24 on v4");
    XCTAssertEqualObjects([PGPArmor readArmored:v4NoCrc error:&err], payload);

    // 6. PGPArmorOptionDefault keeps default headers while still omitting CRC24 on v6 detached sig and SEIPDv2 message.
    NSData *v6DetachedSig = [ObjectivePGP sign:payload detached:YES usingKeys:@[v6Key] passphraseForKey:nil error:&err];
    XCTAssertNotNil(v6DetachedSig);
    NSString *v6SigArmor = [PGPArmor armored:v6DetachedSig as:PGPArmorSignature options:PGPArmorOptionDefault];
    XCTAssertTrue([v6SigArmor containsString:@"Version: ObjectivePGP\n"]);
    XCTAssertEqual([v6SigArmor rangeOfString:@"\n="].location, NSNotFound, @"v6 detached sig must omit CRC24 under PGPArmorOptionDefault");

    NSData *v6EncMsg = [ObjectivePGP encrypt:payload addSignature:NO usingKeys:@[v6Key] passphraseForKey:nil error:&err];
    XCTAssertNotNil(v6EncMsg);
    NSString *v6EncArmor = [PGPArmor armored:v6EncMsg as:PGPArmorMessage options:PGPArmorOptionDefault];
    XCTAssertTrue([v6EncArmor containsString:@"Version: ObjectivePGP\n"]);
    XCTAssertEqual([v6EncArmor rangeOfString:@"\n="].location, NSNotFound, @"SEIPDv2 message must omit CRC24 under PGPArmorOptionDefault");

    // 7. Mixed v4+v6 key block emits CRC24 under PGPArmorOptionDefault (RFC 9580 §6.1: omit only for exclusively v6 objects) and omits it under PGPArmorOptionOmitChecksum.
    PGPKeyGenerator *v4Gen = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    PGPKey *v4Key = [v4Gen generateFor:@"ArmorV4 <v4@example.com>" passphrase:nil];
    XCTAssertNotNil(v4Key);
    NSData *v4PubData = [v4Key export:PGPKeyTypePublic error:&err];
    XCTAssertNotNil(v4PubData);
    NSMutableData *mixedPubData = [NSMutableData dataWithData:v4PubData];
    [mixedPubData appendData:v6PubData];
    NSString *mixedDefault = [PGPArmor armored:mixedPubData as:PGPArmorPublicKey options:PGPArmorOptionDefault];
    XCTAssertNotEqual([mixedDefault rangeOfString:@"\n="].location, NSNotFound, @"mixed v4+v6 key block emits CRC24 under PGPArmorOptionDefault");
    XCTAssertEqualObjects([PGPArmor readArmored:mixedDefault error:&err], mixedPubData);
    NSString *mixedNoCrc = [PGPArmor armored:mixedPubData as:PGPArmorPublicKey options:PGPArmorOptionOmitChecksum];
    XCTAssertEqual([mixedNoCrc rangeOfString:@"\n="].location, NSNotFound, @"mixed v4+v6 key block omits CRC24 under PGPArmorOptionOmitChecksum");
    XCTAssertEqualObjects([PGPArmor readArmored:mixedNoCrc error:&err], mixedPubData);
}

@end
