#import <XCTest/XCTest.h>
#import <ObjectivePGP/ObjectivePGP.h>
#import "NSData+PGPUtils.h"
#import "PGPCryptoUtils.h"
#import "PGPCryptoHash.h"
#import "PGPTestUtils.h"
#import "PGPCompositeKEM.h"
#import "PGPPQCSignatures.h"
#import "PGPAEAD.h"
#import "PGPTestRFC9980Vectors.h"
#import "PGPPublicKeyPacket.h"
#import "PGPSecretKeyPacket.h"
#import "PGPSignaturePacket.h"
#import "PGPPacket.h"
#import "PGPPublicKeyEncryptedSessionKeyPacket.h"
#import "PGPSignatureSubpacket.h"
#import "PGPPacketFactory.h"
#import "PGPSymmetricallyEncryptedIntegrityProtectedDataPacket.h"
#import "PGPLiteralPacket.h"
#import "PGPArmor.h"
#import "PGPKey.h"
#import "PGPPartialKey.h"
#import "PGPPartialSubKey.h"
#import "PGPPublicSubKeyPacket.h"
#import "PGPVerification.h"
#import "PGPKeyGenerator.h"
#import "PGPOnePassSignaturePacket.h"
#import "PGPUser.h"
#import "PGPS2K.h"
#import "PGPFingerprint.h"
#import "PGPPublicKeyPacket+Private.h"
#import "PGPSecretKeyPacket+Private.h"
#import "PGPSignaturePacket+Private.h"
#import "PGPPartialKey+Private.h"
#import "PGPPartialSubKey+Private.h"
#import "PGPUser+Private.h"

@interface PGPPublicKeyPacket (RFC9980TestAccess)
- (NSData *)buildKeyBodyDataAndForceV4:(BOOL)forceV4;
@end

@interface PGPS2K (RFC9980TestAccess)
@property (nonatomic) UInt8 argon2Iterations;
@property (nonatomic) UInt8 argon2Parallelism;
@property (nonatomic) UInt8 argon2EncodedMemory;
@end

@interface PGPSecretKeyPacket (RFC9980TestAccess)
- (NSUInteger)parsePacketBody:(NSData *)packetBody error:(NSError * __autoreleasing _Nullable *)error;
@end

@interface PGPSignaturePacket (RFC9980TestAccess)
@property (nonatomic) UInt8 version;
@property (nonatomic) PGPHashAlgorithm hashAlgoritm;
@property (nonatomic) PGPPublicKeyAlgorithm publicKeyAlgorithm;
@property (nonatomic, copy) NSData *signedHashValueData;
@end

@interface PGPPartialKey (RFC9980TestAccess)
- (nullable PGPPacket *)encryptionKeyPacket:(NSError * _Nullable *)error;
@end

@interface ObjectivePGP (RFC9980TestAccess)
+ (NSArray<PGPPacket *> *)readPacketsFromData:(NSData *)data;
@end

@interface PGPTestRFC9980 : XCTestCase
@end

@implementation PGPTestRFC9980

- (NSString *)hex:(NSData *)data {
    const uint8_t *bytes = data.bytes;
    NSMutableString *out = [NSMutableString stringWithCapacity:data.length * 2];
    for (NSUInteger i = 0; i < data.length; i++) {
        [out appendFormat:@"%02x", (unsigned int)bytes[i]];
    }
    return out;
}

- (NSData *)dataFromHex:(NSString *)hex {
    NSMutableData *data = [NSMutableData data];
    for (NSUInteger i = 0; i + 1 < hex.length; i += 2) {
        unsigned int v = 0;
        NSScanner *scanner = [NSScanner scannerWithString:[hex substringWithRange:NSMakeRange(i, 2)]];
        [scanner scanHexInt:&v];
        uint8_t byte = (uint8_t)v;
        [data appendBytes:&byte length:1];
    }
    return data;
}

- (void)testSHA3HashDigests {
    NSData *empty = [NSData data];
    NSData *abc = [@"abc" dataUsingEncoding:NSUTF8StringEncoding];
    XCTAssertEqualObjects([self hex:[empty pgp_HashedWithAlgorithm:PGPHashSHA3_256]], @"a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
    XCTAssertEqualObjects([self hex:[abc pgp_HashedWithAlgorithm:PGPHashSHA3_256]], @"3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    XCTAssertEqualObjects([self hex:[abc pgp_HashedWithAlgorithm:PGPHashSHA3_512]], @"b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0");
    XCTAssertEqual([PGPCryptoUtils hashSizeOfHashAlhorithm:PGPHashSHA3_256], (NSUInteger)32);
    XCTAssertEqual([PGPCryptoUtils hashSizeOfHashAlhorithm:PGPHashSHA3_512], (NSUInteger)64);
}

- (void)testSHA3MultiChunkUpdateBlock {
    NSData *expected = [[@"abc" dataUsingEncoding:NSUTF8StringEncoding] pgp_HashedWithAlgorithm:PGPHashSHA3_256];
    NSData *chunked = PGPCalculateHash(PGPHashSHA3_256, ^(void (^update)(const void *, int)) {
        update("a", 1);
        update("bc", 2);
    });
    XCTAssertNotNil(chunked);
    XCTAssertEqualObjects(chunked, expected);
}

- (void)testCompositeKEMCombinerMatchesRFC9980Vectors {
    NSArray<NSDictionary *> *vectors = PGPRFC9980KEMVectors();
    XCTAssertEqual(vectors.count, (NSUInteger)6);
    for (NSDictionary *v in vectors) {
        NSData *kek = [PGPCompositeKEM combineKEKWithMLKEMShare:[self dataFromHex:v[@"mlkemShare"]]
                                                       ecdhShare:[self dataFromHex:v[@"ecdhShare"]]
                                                   ecdhCipherText:[self dataFromHex:v[@"ecdhCT"]]
                                                     ecdhPublicKey:[self dataFromHex:v[@"ecdhPub"]]
                                                         algorithmID:[v[@"algID"] unsignedCharValue]];
        XCTAssertEqualObjects([self hex:kek], v[@"kek"], @"KEK mismatch for %@", v[@"name"]);
    }
}

- (void)testCompositeKEMRoundTripV3AndV6 {
    for (int is768 = 1; is768 >= 0; is768--) {
        PGPPublicKeyAlgorithm alg = is768 ? PGPPublicKeyAlgorithmMLKEM768_X25519 : PGPPublicKeyAlgorithmMLKEM1024_X448;
        NSError *err = nil;
        NSData *sec = nil;
        NSData *pub = [PGPCompositeKEM generatePublicKeyForAlgorithm:alg secretKeyData:&sec error:&err];
        XCTAssertNotNil(pub, @"keygen failed alg %d: %@", alg, err);
        XCTAssertEqual(pub.length, (NSUInteger)(is768 ? 1216 : 1624));
        XCTAssertEqual(sec.length, (NSUInteger)(is768 ? 96 : 120));

        for (NSNumber *pkvNum in @[@3, @6]) {
            UInt8 pkv = (UInt8)[pkvNum unsignedIntValue];
            NSData *sessionKey = [PGPCryptoUtils randomData:32];
            NSData *algoData = [PGPCompositeKEM encryptSessionKey:sessionKey publicKeyData:pub algorithm:alg pkESKVersion:pkv symmetricAlgorithm:PGPSymmetricAES256 error:&err];
            XCTAssertNotNil(algoData, @"encrypt failed alg %d pkv %d: %@", alg, pkv, err);
            NSUInteger ecLen = is768 ? 32 : 56;
            NSUInteger mlCtLen = is768 ? 1088 : 1568;
            NSUInteger expectedAlgoLen = ecLen + mlCtLen + 1 + (pkv == 3 ? 41 : 40);
            XCTAssertEqual(algoData.length, expectedAlgoLen);

            PGPSymmetricAlgorithm outSym = PGPSymmetricPlaintext;
            NSData *dec = [PGPCompositeKEM decryptSessionKeyData:algoData publicKeyData:pub secretKeyData:sec algorithm:alg pkESKVersion:pkv sessionKeyAlgorithmOut:&outSym error:&err];
            XCTAssertEqualObjects(dec, sessionKey, @"decrypt mismatch alg %d pkv %d", alg, pkv);
            if (pkv == 3) {
                XCTAssertEqual(outSym, PGPSymmetricAES256);
            }
        }

        NSData *sessionKey128 = [PGPCryptoUtils randomData:16];
        NSData *algoData128 = [PGPCompositeKEM encryptSessionKey:sessionKey128 publicKeyData:pub algorithm:alg pkESKVersion:3 symmetricAlgorithm:PGPSymmetricAES128 error:&err];
        XCTAssertNotNil(algoData128);
        PGPSymmetricAlgorithm outSym128 = PGPSymmetricPlaintext;
        NSData *dec128 = [PGPCompositeKEM decryptSessionKeyData:algoData128 publicKeyData:pub secretKeyData:sec algorithm:alg pkESKVersion:3 sessionKeyAlgorithmOut:&outSym128 error:&err];
        XCTAssertEqualObjects(dec128, sessionKey128);
        XCTAssertEqual(outSym128, PGPSymmetricAES128);

        NSError *badSymErr = nil;
        XCTAssertNil([PGPCompositeKEM encryptSessionKey:sessionKey128 publicKeyData:pub algorithm:alg pkESKVersion:3 symmetricAlgorithm:PGPSymmetricTripleDES error:&badSymErr]);
        XCTAssertNotNil(badSymErr);
    }
}

- (void)testCompositeKEMRejectsMalformedLengths {
    PGPPublicKeyAlgorithm alg = PGPPublicKeyAlgorithmMLKEM768_X25519;
    NSError *err = nil;
    NSData *sec = nil;
    NSData *pub = [PGPCompositeKEM generatePublicKeyForAlgorithm:alg secretKeyData:&sec error:&err];
    XCTAssertNotNil(pub);
    NSData *sessionKey = [PGPCryptoUtils randomData:32];
    NSData *valid = [PGPCompositeKEM encryptSessionKey:sessionKey publicKeyData:pub algorithm:alg pkESKVersion:3 symmetricAlgorithm:PGPSymmetricAES256 error:&err];
    XCTAssertNotNil(valid);

    NSMutableArray<NSData *> *badInputs = [NSMutableArray array];
    [badInputs addObject:[valid subdataWithRange:NSMakeRange(0, valid.length - 1)]];

    NSMutableData *appended = [valid mutableCopy];
    uint8_t zero = 0;
    [appended appendBytes:&zero length:1];
    [badInputs addObject:appended];

    for (int delta = -1; delta <= 1; delta += 2) {
        NSMutableData *m = [valid mutableCopy];
        NSUInteger lenIdx = 32 + 1088;
        UInt8 v = ((const UInt8 *)m.bytes)[lenIdx];
        UInt8 nv = (UInt8)((int)v + delta);
        ((UInt8 *)m.mutableBytes)[lenIdx] = nv;
        [badInputs addObject:m];
    }

    NSMutableData *badSym = [valid mutableCopy];
    ((UInt8 *)badSym.mutableBytes)[32 + 1088 + 1] = 3;
    [badInputs addObject:badSym];

    NSMutableData *tamperedWrap = [valid mutableCopy];
    ((UInt8 *)tamperedWrap.mutableBytes)[tamperedWrap.length - 1] ^= 1;
    [badInputs addObject:tamperedWrap];

    NSMutableData *tamperedCT = [valid mutableCopy];
    ((UInt8 *)tamperedCT.mutableBytes)[40] ^= 1;
    [badInputs addObject:tamperedCT];

    [badInputs addObject:[NSData data]];
    [badInputs addObject:[NSMutableData dataWithLength:20]];

    for (NSUInteger i = 0; i < badInputs.count; i++) {
        NSError *decErr = nil;
        NSData *out = [PGPCompositeKEM decryptSessionKeyData:badInputs[i] publicKeyData:pub secretKeyData:sec algorithm:alg pkESKVersion:3 sessionKeyAlgorithmOut:nil error:&decErr];
        XCTAssertNil(out, @"expected rejection for bad input index %lu", (unsigned long)i);
        XCTAssertNotNil(decErr, @"expected error for bad input index %lu", (unsigned long)i);
    }

    NSError *pubLenErr = nil;
    XCTAssertNil([PGPCompositeKEM decryptSessionKeyData:valid publicKeyData:[pub subdataWithRange:NSMakeRange(0, 10)] secretKeyData:sec algorithm:alg pkESKVersion:3 sessionKeyAlgorithmOut:nil error:&pubLenErr]);
    XCTAssertNotNil(pubLenErr);
    NSError *secLenErr = nil;
    XCTAssertNil([PGPCompositeKEM decryptSessionKeyData:valid publicKeyData:pub secretKeyData:[sec subdataWithRange:NSMakeRange(0, 10)] algorithm:alg pkESKVersion:3 sessionKeyAlgorithmOut:nil error:&secLenErr]);
    XCTAssertNotNil(secLenErr);

    NSError *encSymErr = nil;
    XCTAssertNil([PGPCompositeKEM encryptSessionKey:sessionKey publicKeyData:pub algorithm:alg pkESKVersion:3 symmetricAlgorithm:PGPSymmetricTripleDES error:&encSymErr]);
    XCTAssertNotNil(encSymErr);
}

- (NSData *)fixtureData:(NSString *)fileName {
    NSBundle *bundle = [PGPTestUtils filesBundle];
    NSString *path = [bundle pathForResource:fileName.stringByDeletingPathExtension ofType:fileName.pathExtension inDirectory:@"rfc9980"];
    XCTAssertNotNil(path, @"fixture not found: %@", fileName);
    return [NSData dataWithContentsOfFile:path];
}

- (PGPKey *)fixtureKey:(NSString *)fileName {
    NSError *err = nil;
    NSArray<PGPKey *> *keys = [ObjectivePGP readKeysFromData:[self fixtureData:fileName] error:&err];
    XCTAssertNotNil(keys, @"failed reading %@: %@", fileName, err);
    XCTAssertEqual(keys.count, (NSUInteger)1, @"expected 1 key in %@", fileName);
    return keys.firstObject;
}

- (NSData *)firstPacketBodyOfArmorFixture:(NSString *)fileName {
    NSData *bin = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:[self fixtureData:fileName] error:nil].firstObject;
    XCTAssertNotNil(bin);
    const uint8_t *b = (const uint8_t *)bin.bytes;
    XCTAssertTrue((b[0] & 0x80) && (b[0] & 0x40));
    uint8_t l1 = b[1];
    if (l1 < 192) {
        return [bin subdataWithRange:NSMakeRange(2, l1)];
    }
    if (l1 < 224) {
        NSUInteger len = ((NSUInteger)(l1 - 192) << 8) + b[2] + 192;
        return [bin subdataWithRange:NSMakeRange(3, len)];
    }
    uint32_t len = 0;
    memcpy(&len, b + 2, 4);
    len = CFSwapInt32BigToHost(len);
    return [bin subdataWithRange:NSMakeRange(6, len)];
}

- (void)testAllRFC9980SamplePublicKeyFingerprints {
    NSArray<NSArray *> *expected = @[
        @[@"a1_public_key.asc", @"c789e17d9dbdca7b3c833a3c063feb0353f80ad911fe27868fb0645df803e947", @"dafe0eebb2675ecfcdc20a23fe89ca5d12e83f527dfa354b6dcf662131a48b9d", @(35)],
        @[@"a2_public_key.asc", @"342e5db2de345215cb2c944f7102ffed3b9cf12d", @"e51dbfea51936988b5428fffa4f95f985ed61a51", @(35)],
        @[@"a3_public_key.asc", @"a3e2e14b6a493ff930fb27321f125e9a6880338be9fb7da3ae065ea65793242f", @"7dae8fbce23022607167af72a002e774e0ca379a2d7ae072384e1e8fde3265e4", @(35)],
        @[@"a4_public_key.asc", @"0d7a8be1410cd68eed4845ab487b4b4cfaecd8ebad1a1166a84230499200ee20", @"65090e147a8116ab7f62ab4ec7aae59d9e6532feb2af230c73cdc869fbc60c8f", @(36)],
        @[@"a5_public_key.asc", @"eed4d13fc36c78e48276a93233339c4dd230fd5f6f5c5b82c63d5c0b5e361d92", @"3e8745a4bb488779e0f32480fa23f8d0bfd8c2f49d7f74e957e1c2ffc2ef4bfc", @(35)],
        @[@"a6_public_key.asc", @"d54e0307021169f7b88beb2b76e3aad0e114be1a8f982d74dba9ca51d03537f4", @"d8875664256c382dd7f3a5ce05021088922811f5d0b1a1f8c7769944a51b7002", @(35)],
        @[@"a7_public_key.asc", @"72fff84863aeba67f0d1d7691173247dd427533b9d7ee76011c6f77f2ce9fa7a", @"570a5bbab93169876a8240da35a1ada7ba8a640aabe3ab467c797214844df15f", @(36)],
    ];
    for (NSArray *row in expected) {
        NSString *name = row[0];
        PGPKey *key = [self fixtureKey:name];
        PGPPublicKeyPacket *primary = (PGPPublicKeyPacket *)key.publicKey.primaryKeyPacket;
        XCTAssertEqualObjects([self hex:primary.fingerprint.hashedData], row[1], @"primary fp %@", name);
        BOOL foundSub = NO;
        for (PGPPartialKey *sub in key.publicKey.subKeys) {
            PGPPublicKeyPacket *subPk = (PGPPublicKeyPacket *)sub.primaryKeyPacket;
            if ([[self hex:subPk.fingerprint.hashedData] isEqualToString:row[2]]) {
                foundSub = YES;
                XCTAssertEqual(subPk.publicKeyAlgorithm, (PGPPublicKeyAlgorithm)[row[3] unsignedIntValue]);
            }
        }
        XCTAssertTrue(foundSub, @"expected subkey fingerprint not found in %@", name);

        NSError *pubErr = nil;
        NSData *expPub = [key export:PGPKeyTypePublic error:&pubErr];
        XCTAssertNotNil(expPub, @"export pub failed %@: %@", name, pubErr);
        NSArray<PGPKey *> *rePub = [ObjectivePGP readKeysFromData:expPub error:&pubErr];
        XCTAssertNotNil(rePub, @"reimport pub failed %@: %@", name, pubErr);
        PGPPublicKeyPacket *rePrimPk = (PGPPublicKeyPacket *)rePub.firstObject.publicKey.primaryKeyPacket;
        XCTAssertEqualObjects([self hex:rePrimPk.fingerprint.hashedData], row[1], @"reimported pub fp %@", name);

        NSData *fpBytes = primary.fingerprint.hashedData;
        NSUInteger keyVer = primary.version;
        NSRange kidRange = keyVer == 6 ? NSMakeRange(0, 8) : NSMakeRange(fpBytes.length - 8, 8);
        PGPKeyID *expectedKeyID = [[PGPKeyID alloc] initWithLongKey:[fpBytes subdataWithRange:kidRange]];
        XCTAssertEqualObjects(primary.keyID, expectedKeyID, @"keyID rule mismatch for %@", name);
    }
}

- (void)testAllRFC9980SampleSecretKeysImportAndRoundTrip {
    NSArray<NSArray *> *expectedSecLens = @[
        @[@"a1_secret_key.asc", @(32), @(96)],
        @[@"a2_secret_key.asc", @(32), @(96)],
        @[@"a3_secret_key.asc", @(64), @(96)],
        @[@"a4_secret_key.asc", @(89), @(120)],
        @[@"a5_secret_key.asc", @(64), @(96)],
        @[@"a6_secret_key.asc", @(64), @(96)],
        @[@"a7_secret_key.asc", @(128), @(120)],
    ];
    for (NSArray *row in expectedSecLens) {
        PGPKey *key = [self fixtureKey:row[0]];
        XCTAssertNotNil(key.secretKey);
        XCTAssertFalse(key.isEncryptedWithPassword, @"expected unencrypted %@", row[0]);
        PGPSecretKeyPacket *primSec = (PGPSecretKeyPacket *)key.secretKey.primaryKeyPacket;
        XCTAssertEqual(primSec.rawSecretKeyData.length, [row[1] unsignedIntegerValue], @"prim sec len %@", row[0]);

        NSError *err = nil;

        NSData *expSec = [key export:PGPKeyTypeSecret error:&err];
        XCTAssertNotNil(expSec, @"export sec failed %@: %@", row[0], err);
        NSArray<PGPKey *> *reSec = [ObjectivePGP readKeysFromData:expSec error:&err];
        XCTAssertNotNil(reSec, @"reimport sec failed %@: %@", row[0], err);
        PGPPublicKeyPacket *rePrimSec = (PGPPublicKeyPacket *)reSec.firstObject.secretKey.primaryKeyPacket;
        XCTAssertEqualObjects([self hex:rePrimSec.fingerprint.hashedData], [self hex:primSec.fingerprint.hashedData]);
    }
}

- (void)testRFC9580KeyVectorsImport {
    PGPKey *pubA3 = [self fixtureKey:@"rfc9580_a3_public_key.asc"];
    PGPPublicKeyPacket *a3Pk = (PGPPublicKeyPacket *)pubA3.publicKey.primaryKeyPacket;
    XCTAssertEqual(a3Pk.version, (UInt8)6);
    XCTAssertEqual(a3Pk.publicKeyAlgorithm, PGPPublicKeyAlgorithmEd25519);
    XCTAssertEqual(a3Pk.fingerprint.hashedData.length, (NSUInteger)32);

    PGPKey *secA4 = [self fixtureKey:@"rfc9580_a4_v6_secret_key.asc"];
    PGPSecretKeyPacket *a4Prim = (PGPSecretKeyPacket *)secA4.secretKey.primaryKeyPacket;
    XCTAssertEqual(a4Prim.s2kUsage, (PGPS2KUsage)0);
    XCTAssertEqual(a4Prim.rawSecretKeyData.length, (NSUInteger)32);

    PGPKey *secA5 = [self fixtureKey:@"rfc9580_a5_v6_locked_secret_key.asc"];
    PGPSecretKeyPacket *a5Prim = (PGPSecretKeyPacket *)secA5.secretKey.primaryKeyPacket;
    XCTAssertTrue(a5Prim.isEncryptedWithPassphrase, @"expected A.5 primary locked");
    NSError *err = nil;
    NSData *exp = [secA5 export:PGPKeyTypeSecret error:&err];
    XCTAssertNotNil(exp, @"export A.5 failed: %@", err);
    NSArray<PGPKey *> *re = [ObjectivePGP readKeysFromData:exp error:&err];
    XCTAssertNotNil(re, @"reimport A.5 failed: %@", err);
    PGPSecretKeyPacket *rePrim = (PGPSecretKeyPacket *)re.firstObject.secretKey.primaryKeyPacket;
    XCTAssertTrue(rePrim.isEncryptedWithPassphrase, @"reimported A.5 should still be locked");
}

- (void)testTruncatedV6AndCompositeKeysNeverThrow {
    NSArray<NSString *> *fixtures = @[@"a3_public_key.asc", @"a2_public_key.asc", @"a3_secret_key.asc"];
    for (NSString *name in fixtures) {
        NSData *body = [self firstPacketBodyOfArmorFixture:name];
        for (NSUInteger n = 0; n <= MIN((NSUInteger)200, body.length); n++) {
            @try {
                NSError *err = nil;
                if ([name containsString:@"secret"]) {
                    PGPSecretKeyPacket *p = [[PGPSecretKeyPacket alloc] init];
                    [p parsePacketBody:[body subdataWithRange:NSMakeRange(0, n)] error:&err];
                } else {
                    PGPPublicKeyPacket *p = [[PGPPublicKeyPacket alloc] init];
                    [p parsePacketBody:[body subdataWithRange:NSMakeRange(0, n)] error:&err];
                }
            } @catch (NSException *ex) {
                XCTFail(@"Exception %@ on %@ truncated body length %lu", ex, name, (unsigned long)n);
                break;
            }
        }
    }
}

- (void)testPGPSignaturesEd25519UnitRoundTrip {
    NSError *err = nil;
    NSData *sec = nil;
    NSData *pub = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmEd25519 secretKeyData:&sec error:&err];
    XCTAssertNotNil(pub, @"keygen failed: %@", err);
    XCTAssertEqual(pub.length, (NSUInteger)32);
    XCTAssertEqual(sec.length, (NSUInteger)32);

    NSData *digest = [self dataFromHex:@"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"];
    NSData *sig = [PGPPQCSignatures signDataDigest:digest secretKeyData:sec algorithm:PGPPublicKeyAlgorithmEd25519 error:&err];
    XCTAssertNotNil(sig, @"sign failed: %@", err);
    XCTAssertEqual(sig.length, (NSUInteger)64);
    XCTAssertTrue([PGPPQCSignatures verifyDataDigest:digest signatureData:sig publicKeyData:pub algorithm:PGPPublicKeyAlgorithmEd25519]);

    NSMutableData *badSig = [sig mutableCopy];
    ((UInt8 *)badSig.mutableBytes)[0] ^= 1;
    XCTAssertFalse([PGPPQCSignatures verifyDataDigest:digest signatureData:badSig publicKeyData:pub algorithm:PGPPublicKeyAlgorithmEd25519]);
    XCTAssertFalse([PGPPQCSignatures verifyDataDigest:digest signatureData:[sig subdataWithRange:NSMakeRange(0, 63)] publicKeyData:pub algorithm:PGPPublicKeyAlgorithmEd25519]);
    XCTAssertFalse([PGPPQCSignatures verifyDataDigest:[@"different" dataUsingEncoding:NSUTF8StringEncoding] signatureData:sig publicKeyData:pub algorithm:PGPPublicKeyAlgorithmEd25519]);
}

- (void)testEd25519KeyID27V4SignAndVerifyDetached {
    PGPKey *secKey = [self fixtureKey:@"a2_secret_key.asc"];
    PGPKey *pubKey = [self fixtureKey:@"a2_public_key.asc"];
    NSData *msg = [@"Hello v4 pqc\n" dataUsingEncoding:NSUTF8StringEncoding];
    NSError *err = nil;
    NSData *sig = [ObjectivePGP sign:msg detached:YES usingKeys:@[secKey] passphraseForKey:nil error:&err];
    XCTAssertNotNil(sig, @"sign failed: %@", err);
    NSData *binSig = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:sig error:nil].firstObject ?: sig;
    PGPSignaturePacket *sp = (PGPSignaturePacket *)[PGPPacketFactory packetWithData:binSig offset:0 consumedBytes:nil];
    XCTAssertEqual(sp.version, (UInt8)4);
    XCTAssertEqual(sp.publicKeyAlgorithm, PGPPublicKeyAlgorithmEd25519);
    XCTAssertEqual(sp.rawSignatureData.length, (NSUInteger)64);

    BOOL ok = [ObjectivePGP verify:msg withSignature:sig usingKeys:@[pubKey] passphraseForKey:nil error:&err];
    XCTAssertTrue(ok, @"verify failed: %@", err);
    XCTAssertFalse([ObjectivePGP verify:[@"tampered\n" dataUsingEncoding:NSUTF8StringEncoding] withSignature:sig usingKeys:@[pubKey] passphraseForKey:nil error:nil]);
}

- (void)testEd25519KeyID27V6SignAndVerifyDetached {
    PGPKey *secKey = [self fixtureKey:@"a1_secret_key.asc"];
    PGPKey *pubKey = [self fixtureKey:@"a1_public_key.asc"];
    NSData *msg = [@"Hello v6 pqc\n" dataUsingEncoding:NSUTF8StringEncoding];
    NSError *err = nil;
    NSData *sig = [ObjectivePGP sign:msg detached:YES usingKeys:@[secKey] passphraseForKey:nil error:&err];
    XCTAssertNotNil(sig, @"sign failed: %@", err);
    NSData *binSig = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:sig error:nil].firstObject ?: sig;
    PGPSignaturePacket *sp = (PGPSignaturePacket *)[PGPPacketFactory packetWithData:binSig offset:0 consumedBytes:nil];
    XCTAssertEqual(sp.version, (UInt8)6);
    XCTAssertEqual(sp.publicKeyAlgorithm, PGPPublicKeyAlgorithmEd25519);
    XCTAssertEqual(sp.rawSignatureData.length, (NSUInteger)64);
    XCTAssertEqual(sp.saltData.length, (NSUInteger)32);
    XCTAssertNotNil(sp.issuerKeyID, @"v6 issuerKeyID should fall back to Issuer Fingerprint 33");

    BOOL ok = [ObjectivePGP verify:msg withSignature:sig usingKeys:@[pubKey] passphraseForKey:nil error:&err];
    XCTAssertTrue(ok, @"verify failed: %@", err);
    XCTAssertFalse([ObjectivePGP verify:[@"tampered\n" dataUsingEncoding:NSUTF8StringEncoding] withSignature:sig usingKeys:@[pubKey] passphraseForKey:nil error:nil]);
}

- (void)testIssuerKeyIDFallsBackToIssuerFingerprint {
    NSData *fpRaw = [self dataFromHex:@"c789e17d9dbdca7b3c833a3c063feb0353f80ad911fe27868fb0645df803e947"];
    NSMutableData *subVal = [NSMutableData dataWithBytes:(const UInt8[]){0x06} length:1];
    [subVal appendData:fpRaw];
    PGPKeyID *expected = [[PGPKeyID alloc] initWithLongKey:[fpRaw subdataWithRange:NSMakeRange(0, 8)]];

    // RFC 9580 §5.2.3.35: v6 Issuer Fingerprint MUST be in hashedSubpackets.
    PGPSignaturePacket *spHashed = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    spHashed.version = 6;
    spHashed.hashedSubpackets = @[ [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:subVal] ];
    XCTAssertEqualObjects(spHashed.issuerKeyID, expected);

    PGPSignaturePacket *spUnhashed = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    spUnhashed.version = 6;
    spUnhashed.unhashedSubpackets = @[ [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:subVal] ];
    XCTAssertNil(spUnhashed.issuerKeyID, @"v6 issuerKeyID must not fall back to unhashed Issuer Fingerprint");
}

- (void)testA2V3PKESKMessageDecryptsAndVerifies {
    PGPKey *secKey = [self fixtureKey:@"a2_secret_key.asc"];
    PGPKey *pubKey = [self fixtureKey:@"a2_public_key.asc"];
    NSData *msg = [self fixtureData:@"a2_message_seipd_v1.asc"];
    NSError *err = nil;
    PGPVerification *ver = nil;
    NSData *pt = [ObjectivePGP decrypt:msg verify:&ver usingDecryptionKeys:@[secKey] verificationKeys:@[pubKey] passphraseForKey:nil decryptionError:&err];
    XCTAssertNotNil(pt, @"decrypt failed: %@", err);
    XCTAssertNil(err);
    XCTAssertEqualObjects(pt, [@"Testing\n" dataUsingEncoding:NSUTF8StringEncoding]);
    XCTAssertNotNil(ver, @"verification result missing (error=%@)", err);
    XCTAssertEqual(ver.verificationCode, PGPErrorNone, @"verify error: %@", ver.verificationError);
}

- (void)testV4MLKEMGeneratedKeyRoundTripEncryptDecrypt {
    for (id passObj in @[[NSNull null], @"pw123"]) {
        NSString *pass = passObj == [NSNull null] ? nil : (NSString *)passObj;
        NSError *err = nil;
        PGPKey *key = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"Alice <alice@example.com>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:pass error:&err];
        XCTAssertNotNil(key, @"gen v4 mlkem failed: %@", err);
        PGPPublicKeyPacket *prim = (PGPPublicKeyPacket *)key.publicKey.primaryKeyPacket;
        XCTAssertEqual(prim.version, (UInt8)4);
        XCTAssertEqual(prim.publicKeyAlgorithm, PGPPublicKeyAlgorithmEd25519);

        NSData *expPub = [key export:PGPKeyTypePublic error:&err];
        NSData *expSec = [key export:PGPKeyTypeSecret error:&err];
        XCTAssertNotNil(expPub);
        XCTAssertNotNil(expSec);
        if (!expPub || !expSec) { continue; }
        NSArray<PGPKey *> *pubKeys = [ObjectivePGP readKeysFromData:expPub error:&err];
        NSArray<PGPKey *> *secKeys = [ObjectivePGP readKeysFromData:expSec error:&err];
        XCTAssertEqual(pubKeys.count, (NSUInteger)1, @"reimport pub: %@", err);
        XCTAssertEqual(secKeys.count, (NSUInteger)1, @"reimport sec: %@", err);
        PGPKey *rePub = pubKeys.firstObject;
        PGPKey *reSec = secKeys.firstObject;

        PGPPublicKeyPacket *encPacket = (PGPPublicKeyPacket *)[rePub.publicKey encryptionKeyPacket:&err];
        XCTAssertEqual(encPacket.publicKeyAlgorithm, PGPPublicKeyAlgorithmMLKEM768_X25519, @"should select ML-KEM subkey for encrypt: %@", err);

        NSData *payload = [@"v4 mlkem roundtrip payload" dataUsingEncoding:NSUTF8StringEncoding];
        NSData *encrypted = [ObjectivePGP encrypt:payload addSignature:NO usingKeys:@[rePub] passphraseForKey:nil error:&err];
        XCTAssertNotNil(encrypted, @"encrypt failed: %@", err);
        NSData *msgBin = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:encrypted error:nil].firstObject;
        NSArray<PGPPacket *> *packets = [ObjectivePGP readPacketsFromData:msgBin];
        PGPPublicKeyEncryptedSessionKeyPacket *esk = nil;
        for (PGPPacket *p in packets) {
            if (p.tag == PGPPublicKeyEncryptedSessionKeyPacketTag) {
                esk = (PGPPublicKeyEncryptedSessionKeyPacket *)p;
                break;
            }
        }
        XCTAssertNotNil(esk, @"message has no PKESK");
        XCTAssertEqual(esk.version, (UInt8)3, @"v4 ML-KEM subkey should use v3 PKESK");
        XCTAssertEqual(esk.publicKeyAlgorithm, PGPPublicKeyAlgorithmMLKEM768_X25519);

        NSData *decrypted = [ObjectivePGP decrypt:encrypted andVerifySignature:NO usingKeys:@[reSec] passphraseForKey:^NSString *(PGPKey *k) { return pass; } error:&err];
        XCTAssertNotNil(decrypted, @"decrypt failed: %@", err);
        XCTAssertEqualObjects(decrypted, payload);

        if (pass != nil) {
            NSError *wrongErr = nil;
            NSData *wrong = [ObjectivePGP decrypt:encrypted andVerifySignature:NO usingKeys:@[reSec] passphraseForKey:^NSString *(PGPKey *k) { return @"wrong-pass"; } error:&wrongErr];
            XCTAssertNil(wrong, @"wrong passphrase should not decrypt");
        }
    }
}

- (void)testEncryptionPrefersMLKEMSubkeyOverECDH {
    PGPKey *a2Pub = [self fixtureKey:@"a2_public_key.asc"];
    PGPPublicKeyPacket *a2Primary = (PGPPublicKeyPacket *)a2Pub.publicKey.primaryKeyPacket;
    PGPPartialSubKey *mlkemSub = a2Pub.publicKey.subKeys.firstObject;
    XCTAssertEqual(((PGPPublicKeyPacket *)mlkemSub.primaryKeyPacket).publicKeyAlgorithm, PGPPublicKeyAlgorithmMLKEM768_X25519);

    PGPPublicSubKeyPacket *ecdhPk = [[PGPPublicSubKeyPacket alloc] init];
    ecdhPk.publicKeyAlgorithm = PGPPublicKeyAlgorithmECDH;
    ecdhPk.version = 4;
    ecdhPk.createDate = a2Primary.createDate;
    PGPSignaturePacket *ecdhBind = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyBinding hashAlgorithm:PGPHashSHA256];
    ecdhBind.publicKeyAlgorithm = PGPPublicKeyAlgorithmECDH;
    PGPSignatureSubpacket *flagsSub = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowEncryptStorage)]];
    ecdhBind.hashedSubpackets = @[flagsSub];
    PGPPartialSubKey *dummyEcdhSub = [[PGPPartialSubKey alloc] initWithPacket:ecdhPk];
    dummyEcdhSub.bindingSignature = ecdhBind;

    PGPPartialKey *partial = [[PGPPartialKey alloc] initWithPackets:@[a2Primary]];
    partial.subKeys = @[dummyEcdhSub, mlkemSub];
    NSError *err = nil;
    PGPPublicKeyPacket *selected = (PGPPublicKeyPacket *)[partial encryptionKeyPacket:&err];
    XCTAssertNotNil(selected);
    XCTAssertEqual(selected.publicKeyAlgorithm, PGPPublicKeyAlgorithmMLKEM768_X25519, @"ML-KEM must be preferred over earlier ECDH subkey");
}

- (void)testPQCSubkeyWithBadBindingNotSelected {
    PGPKey *a2Pub = [self fixtureKey:@"a2_public_key.asc"];
    PGPPublicKeyPacket *a2Primary = (PGPPublicKeyPacket *)a2Pub.publicKey.primaryKeyPacket;
    PGPPartialSubKey *mlkemSub = a2Pub.publicKey.subKeys.firstObject;
    PGPPublicKeyPacket *mlkemPk = (PGPPublicKeyPacket *)mlkemSub.primaryKeyPacket;

    XCTAssertTrue([mlkemSub.bindingSignature verifyKeyBindingSignatureWithPrimaryKeyPacket:a2Primary subKeyPacket:mlkemPk], @"A.2 real binding signature should verify");

    PGPSignaturePacket *tampered = [mlkemSub.bindingSignature copy];
    NSMutableData *badRaw = [tampered.rawSignatureData mutableCopy];
    ((UInt8 *)badRaw.mutableBytes)[0] ^= 1;
    tampered.rawSignatureData = badRaw;
    XCTAssertFalse([tampered verifyKeyBindingSignatureWithPrimaryKeyPacket:a2Primary subKeyPacket:mlkemPk]);

    PGPPartialSubKey *badSub = [[PGPPartialSubKey alloc] initWithPacket:mlkemPk];
    badSub.bindingSignature = tampered;

    PGPPartialKey *partial = [[PGPPartialKey alloc] initWithPackets:@[a2Primary]];
    partial.subKeys = @[badSub];

    NSError *err = nil;
    PGPPublicKeyPacket *selected = (PGPPublicKeyPacket *)[partial encryptionKeyPacket:&err];
    XCTAssertFalse(selected == mlkemPk || [selected.fingerprint.hashedData isEqualToData:mlkemPk.fingerprint.hashedData], @"tampered PQC subkey must not be selected via loops or fallbacks");

    PGPSignaturePacket *sha1Bind = [mlkemSub.bindingSignature copy];
    sha1Bind.hashAlgoritm = PGPHashSHA1;
    XCTAssertFalse([sha1Bind isValidPQCSubkeyBindingHash]);
}

- (void)testPGPAEADMatchesRFC9580A8Vector {
    NSData *sessionKey = [self dataFromHex:@"dd708f6fa1ed65114d68d2343e7c2f1d"];
    NSData *body = [self dataFromHex:@"02070206616416535be0b0716d60e052a56c4c407f9eb36b0efafe9ad0a0df9b033c69a21ba9ebd2c0ec95bf569d25c999ee4a3de17058f40dfa8b4c682be3fbbbd7b27eb0f59bb5005f80c7c6f40388c30ad406ab0513dcd6f9fd737656286e1177d00f888adb31c4"];
    XCTAssertEqual(body.length, (NSUInteger)105);
    NSData *salt = [body subdataWithRange:NSMakeRange(4, 32)];
    NSData *info = [self dataFromHex:@"d202070206"];
    NSData *okm = [PGPAEAD hkdfSHA256WithIKM:sessionKey salt:salt info:info outputLength:23];
    XCTAssertEqualObjects([self hex:okm], @"4512f7149d863341527c6567d5bffc425faf3250212ff9");

    NSError *err = nil;
    NSData *dec = [PGPAEAD seipdV2DecryptBody:body sessionKey:sessionKey error:&err];
    XCTAssertNotNil(dec, @"A.8.3 decrypt failed: %@", err);
    NSString *expectedPlain = @"cb1362000000000048656c6c6f2c20776f726c6421d50ec5a293072991628147d72c8f86b7";
    XCTAssertEqualObjects([self hex:dec], expectedPlain);

    NSData *enc = [PGPAEAD seipdV2EncryptBodyForPlaintext:dec cipherAlgorithm:PGPSymmetricAES128 aeadAlgorithm:2 chunkSizeOctet:6 salt:salt sessionKey:sessionKey error:&err];
    XCTAssertNotNil(enc, @"A.8.3 encrypt failed: %@", err);
    XCTAssertEqualObjects(enc, body, @"deterministic re-encrypt must match RFC 9580 A.8.3 body byte-for-byte");
}

- (void)testPGPAEADEHandlesMultipleChunksAndBoundaries {
    NSData *key32 = [self dataFromHex:@"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"];
    NSData *salt = [self dataFromHex:@"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"];
    for (int chunkOctet = 0; chunkOctet <= 2; chunkOctet++) {
        for (NSNumber *lenObj in @[@0, @1, @63, @64, @65, @200, @1000]) {
            NSUInteger len = lenObj.unsignedIntegerValue;
            NSData *plain = [PGPCryptoUtils randomData:len];
            NSError *err = nil;
            NSData *body = [PGPAEAD seipdV2EncryptBodyForPlaintext:plain cipherAlgorithm:PGPSymmetricAES256 aeadAlgorithm:2 chunkSizeOctet:(UInt8)chunkOctet salt:salt sessionKey:key32 error:&err];
            XCTAssertNotNil(body, @"encrypt len %lu failed: %@", (unsigned long)len, err);
            NSData *dec = [PGPAEAD seipdV2DecryptBody:body sessionKey:key32 error:&err];
            XCTAssertNotNil(dec);
            XCTAssertEqualObjects(dec, plain, @"roundtrip mismatch chunkOctet %d len %lu", chunkOctet, (unsigned long)len);
        }
    }
    NSData *tiny = [@"tiny" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *body16 = [PGPAEAD seipdV2EncryptBodyForPlaintext:tiny cipherAlgorithm:PGPSymmetricAES256 aeadAlgorithm:2 chunkSizeOctet:16 salt:salt sessionKey:key32 error:nil];
    XCTAssertNotNil(body16);
    XCTAssertEqualObjects([PGPAEAD seipdV2DecryptBody:body16 sessionKey:key32 error:nil], tiny);
}

- (void)testPGPAEADRejectsInvalidChunkSizeAndTamperedFinalTag {
    NSData *sessionKey = [self dataFromHex:@"dd708f6fa1ed65114d68d2343e7c2f1d"];
    NSData *body = [self dataFromHex:@"02070206616416535be0b0716d60e052a56c4c407f9eb36b0efafe9ad0a0df9b033c69a21ba9ebd2c0ec95bf569d25c999ee4a3de17058f40dfa8b4c682be3fbbbd7b27eb0f59bb5005f80c7c6f40388c30ad406ab0513dcd6f9fd737656286e1177d00f888adb31c4"];

    NSMutableData *m = [body mutableCopy];
    ((UInt8 *)m.mutableBytes)[3] = 17;
    NSError *err = nil;
    XCTAssertNil([PGPAEAD seipdV2DecryptBody:m sessionKey:sessionKey error:&err]);
    XCTAssertNotNil(err);

    for (NSNumber *byteIdxObj in @[@1, @2]) {
        int byteIdx = byteIdxObj.intValue;
        NSMutableData *bm = [body mutableCopy];
        ((UInt8 *)bm.mutableBytes)[byteIdx] = (byteIdx == 1 ? 2 : 1);
        XCTAssertNil([PGPAEAD seipdV2DecryptBody:bm sessionKey:sessionKey error:nil]);
    }

    NSMutableData *badTag = [body mutableCopy];
    ((UInt8 *)badTag.mutableBytes)[badTag.length - 1] ^= 1;
    XCTAssertNil([PGPAEAD seipdV2DecryptBody:badTag sessionKey:sessionKey error:nil]);

    NSMutableData *badCt = [body mutableCopy];
    ((UInt8 *)badCt.mutableBytes)[40] ^= 1;
    XCTAssertNil([PGPAEAD seipdV2DecryptBody:badCt sessionKey:sessionKey error:nil]);

    XCTAssertNil([PGPAEAD seipdV2DecryptBody:[body subdataWithRange:NSMakeRange(0, body.length - 1)] sessionKey:sessionKey error:nil]);
    NSMutableData *appended = [body mutableCopy];
    uint8_t z = 0;
    [appended appendBytes:&z length:1];
    XCTAssertNil([PGPAEAD seipdV2DecryptBody:appended sessionKey:sessionKey error:nil]);

    NSData *key32 = [self dataFromHex:@"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"];
    NSData *salt = [self dataFromHex:@"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"];
    NSData *longPlain = [PGPCryptoUtils randomData:500];
    NSData *longBody = [PGPAEAD seipdV2EncryptBodyForPlaintext:longPlain cipherAlgorithm:PGPSymmetricAES256 aeadAlgorithm:2 chunkSizeOctet:0 salt:salt sessionKey:key32 error:nil];
    XCTAssertNotNil(longBody);
    NSRange cutRange = NSMakeRange(longBody.length - 16 - 80, 80);
    NSMutableData *truncatedChunkBody = [NSMutableData data];
    [truncatedChunkBody appendData:[longBody subdataWithRange:NSMakeRange(0, cutRange.location)]];
    [truncatedChunkBody appendData:[longBody subdataWithRange:NSMakeRange(NSMaxRange(cutRange), longBody.length - NSMaxRange(cutRange))]];
    XCTAssertNil([PGPAEAD seipdV2DecryptBody:truncatedChunkBody sessionKey:key32 error:nil], @"removing a middle chunk must fail final tag verification");
}

- (void)testSEIPDPacketV2RoundTripAndRFCVector {
    NSData *key32 = [self dataFromHex:@"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"];
    NSData *payload = [@"SEIPD v2 OCB roundtrip message" dataUsingEncoding:NSUTF8StringEncoding];
    PGPLiteralPacket *lit = [PGPLiteralPacket literalPacket:PGPLiteralPacketBinary withData:payload];
    NSData *litData = [lit export:nil];

    PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *encPkt = [[PGPSymmetricallyEncryptedIntegrityProtectedDataPacket alloc] init];
    NSError *err = nil;
    XCTAssertTrue([encPkt encryptV2WithData:litData symmetricAlgorithm:PGPSymmetricAES256 sessionKeyData:key32 error:&err], @"v2 encrypt failed: %@", err);
    NSData *exported = [encPkt export:&err];
    XCTAssertNotNil(exported);
    if (!exported) { return; }

    PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *parsed = (PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *)[PGPPacketFactory packetWithData:exported offset:0 consumedBytes:nil];
    XCTAssertNotNil(parsed);
    if (!parsed) { return; }
    XCTAssertEqual(parsed.version, (NSUInteger)2);
    NSArray<PGPPacket *> *decPackets = [parsed decryptWithSessionKeyAlgorithm:PGPSymmetricAES256 sessionKeyData:key32 error:&err];
    PGPLiteralPacket *foundLit = nil;
    for (PGPPacket *pkt in decPackets) {
        if (pkt.tag == PGPLiteralDataPacketTag) {
            foundLit = (PGPLiteralPacket *)pkt;
        }
    }
    XCTAssertNotNil(foundLit, @"decrypted packets missing literal");
    XCTAssertEqualObjects(foundLit.literalRawData, payload);

    NSArray<PGPPacket *> *wrongDec = [parsed decryptWithSessionKeyAlgorithm:PGPSymmetricAES256 sessionKeyData:[PGPCryptoUtils randomData:32] error:&err];
    XCTAssertEqual(wrongDec.count, (NSUInteger)0);
    XCTAssertNotNil(err);

    NSData *rfcBody = [self dataFromHex:@"02070206616416535be0b0716d60e052a56c4c407f9eb36b0efafe9ad0a0df9b033c69a21ba9ebd2c0ec95bf569d25c999ee4a3de17058f40dfa8b4c682be3fbbbd7b27eb0f59bb5005f80c7c6f40388c30ad406ab0513dcd6f9fd737656286e1177d00f888adb31c4"];
    PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *rfcPkt = [[PGPSymmetricallyEncryptedIntegrityProtectedDataPacket alloc] init];
    err = nil;
    NSUInteger posUsed = [rfcPkt parsePacketBody:rfcBody error:&err];
    XCTAssertEqual(posUsed, rfcBody.length);
    XCTAssertNil(err);
    XCTAssertEqual(rfcPkt.version, (NSUInteger)2);
    NSData *a8Key = [self dataFromHex:@"dd708f6fa1ed65114d68d2343e7c2f1d"];
    err = nil;
    NSArray<PGPPacket *> *rfcDec = [rfcPkt decryptWithSessionKeyAlgorithm:PGPSymmetricAES128 sessionKeyData:a8Key error:&err];
    XCTAssertNil(err);
    PGPLiteralPacket *rfcLit = nil;
    for (PGPPacket *pkt in rfcDec) {
        if (pkt.tag == PGPLiteralDataPacketTag) {
            rfcLit = (PGPLiteralPacket *)pkt;
        }
    }
    XCTAssertNotNil(rfcLit, @"RFC A.8.3 decrypted packets missing literal (count=%lu)", (unsigned long)rfcDec.count);
    XCTAssertEqualObjects([[NSString alloc] initWithData:rfcLit.literalRawData encoding:NSUTF8StringEncoding], @"Hello, world!");
}

- (NSUInteger)headerByteLengthOfFirstPacket:(NSData *)bin {
    uint8_t l1 = ((const uint8_t *)bin.bytes)[1];
    if (l1 < 192 || l1 >= 224) {
        if (l1 < 192) { return 2; }
        return 6;
    }
    return 3;
}

- (NSData *)bytesAfterFirstPacketOfFixture:(NSString *)name {
    NSData *bin = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:[self fixtureData:name] error:nil].firstObject;
    const uint8_t *b = (const uint8_t *)bin.bytes;
    uint8_t l1 = b[1];
    NSUInteger total = 0;
    if (l1 < 192) { total = 2 + l1; }
    else if (l1 < 224) { NSUInteger ln = ((NSUInteger)(l1 - 192) << 8) + b[2] + 192; total = 3 + ln; }
    else if (l1 == 255) { uint32_t ln = 0; memcpy(&ln, b + 2, 4); ln = CFSwapInt32BigToHost(ln); total = 6 + ln; }
    XCTAssertTrue(total < bin.length, @"could not slice after first packet for %@", name);
    return [bin subdataWithRange:NSMakeRange(total, bin.length - total)];
}

- (void)testV6PKESKSessionKeyMatchesRFCVectors {
    PGPKey *a1Sec = [self fixtureKey:@"a1_secret_key.asc"];
    PGPSecretKeyPacket *a1SubSec = nil;
    for (PGPPartialSubKey *sub in a1Sec.secretKey.subKeys) {
        PGPSecretKeyPacket *sp = (PGPSecretKeyPacket *)sub.primaryKeyPacket;
        if (sp.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM768_X25519) { a1SubSec = sp; }
    }
    XCTAssertNotNil(a1SubSec);

    NSData *pkeskBodyA1 = [self firstPacketBodyOfArmorFixture:@"a1_message.asc"];
    PGPPublicKeyEncryptedSessionKeyPacket *eskA1 = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    NSError *err = nil;
    [eskA1 parsePacketBody:pkeskBodyA1 error:&err];
    XCTAssertNil(err);
    XCTAssertEqual(eskA1.version, (UInt8)6);
    XCTAssertEqual(eskA1.recipientKeyVersion, (UInt8)6);
    XCTAssertEqual(eskA1.recipientFingerprintData.length, (NSUInteger)32);
    PGPSymmetricAlgorithm symA1 = PGPSymmetricPlaintext;
    NSData *skA1 = [eskA1 decryptSessionKeyData:a1SubSec sessionKeyAlgorithm:&symA1 error:&err];
    XCTAssertEqualObjects([self hex:skA1], @"94a3b8c9784463bb96b682cddf549adb23579b75bcb646f989d7cfe3e6e14435", @"A.1.3 session key mismatch: %@", err);
    NSData *reExportA1 = [eskA1 export:&err];
    XCTAssertNotNil(reExportA1);
    PGPPublicKeyEncryptedSessionKeyPacket *reA1 = (PGPPublicKeyEncryptedSessionKeyPacket *)[PGPPacketFactory packetWithData:reExportA1 offset:0 consumedBytes:nil];
    XCTAssertNotNil(reA1, @"re-exported v6 PKESK failed to parse: %@", err);

    PGPKey *a2Sec = [self fixtureKey:@"a2_secret_key.asc"];
    PGPSecretKeyPacket *a2SubSec = nil;
    for (PGPPartialSubKey *sub in a2Sec.secretKey.subKeys) {
        PGPSecretKeyPacket *sp = (PGPSecretKeyPacket *)sub.primaryKeyPacket;
        if (sp.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM768_X25519) { a2SubSec = sp; }
    }
    NSData *pkeskBodyA2 = [self firstPacketBodyOfArmorFixture:@"a2_message_seipd_v2.asc"];
    PGPPublicKeyEncryptedSessionKeyPacket *eskA2 = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    [eskA2 parsePacketBody:pkeskBodyA2 error:&err];
    XCTAssertNil(err);
    XCTAssertEqual(eskA2.recipientKeyVersion, (UInt8)4);
    XCTAssertEqualObjects([self hex:eskA2.recipientFingerprintData], @"e51dbfea51936988b5428fffa4f95f985ed61a51");
    PGPSymmetricAlgorithm symA2 = PGPSymmetricPlaintext;
    NSData *skA2 = [eskA2 decryptSessionKeyData:a2SubSec sessionKeyAlgorithm:&symA2 error:&err];
    XCTAssertEqualObjects([self hex:skA2], @"160867d96032b640208c1c92174d0270bb89189d72320711acd221bbea2a26b6", @"A.2.4 session key mismatch: %@", err);
}

- (void)testA1AndA2SEIPDv2MessagesDecryptPlaintext {
    for (NSString *name in @[@"a1_message.asc", @"a2_message_seipd_v2.asc"]) {
        NSString *keyName = [name hasPrefix:@"a1"] ? @"a1_secret_key.asc" : @"a2_secret_key.asc";
        PGPKey *secKey = [self fixtureKey:keyName];
        NSError *err = nil;
        NSData *pt = [ObjectivePGP decrypt:[self fixtureData:name] andVerifySignature:NO usingKeys:@[secKey] passphraseForKey:nil error:&err];
        XCTAssertNotNil(pt, @"decrypt %@ failed: %@", name, err);
        XCTAssertEqualObjects(pt, [@"Testing\n" dataUsingEncoding:NSUTF8StringEncoding], @"plaintext mismatch for %@", name);
    }
}

- (void)testAnonymousV6PKESKDecryptsToCorrectRecipient {
    NSData *pkeskBody = [self firstPacketBodyOfArmorFixture:@"a1_message.asc"];
    const uint8_t *b = (const uint8_t *)pkeskBody.bytes;
    uint8_t sizeOct = b[1];
    NSUInteger algoStart = 3 + sizeOct;
    NSData *algoBytes = [pkeskBody subdataWithRange:NSMakeRange(algoStart, pkeskBody.length - algoStart)];

    NSMutableData *anonBody = [NSMutableData dataWithBytes:(const UInt8[]){0x06, 0x00, (UInt8)b[algoStart - 1]} length:3];
    [anonBody appendData:algoBytes];
    NSData *anonPkt = [PGPPacket buildPacketOfType:PGPPublicKeyEncryptedSessionKeyPacketTag withBody:^NSData *{ return anonBody; }];
    NSData *seipdPart = [self bytesAfterFirstPacketOfFixture:@"a1_message.asc"];
    NSMutableData *msg = [NSMutableData dataWithData:anonPkt];
    [msg appendData:seipdPart];

    PGPKey *wrongKey = [self fixtureKey:@"a2_secret_key.asc"];
    PGPKey *rightKey = [self fixtureKey:@"a1_secret_key.asc"];
    NSError *err = nil;
    NSData *pt = [ObjectivePGP decrypt:msg andVerifySignature:NO usingKeys:@[wrongKey, rightKey] passphraseForKey:nil error:&err];
    XCTAssertNotNil(pt, @"anonymous v6 PKESK decrypt failed: %@", err);
    XCTAssertEqualObjects(pt, [@"Testing\n" dataUsingEncoding:NSUTF8StringEncoding]);
}

- (void)testV6PKESKWithSEIPDv1Rejected {
    NSData *binA1 = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:[self fixtureData:@"a1_message.asc"] error:nil].firstObject;
    NSData *v6pkeskOnly = [binA1 subdataWithRange:NSMakeRange(0, [self headerByteLengthOfFirstPacket:binA1] + [self firstPacketBodyOfArmorFixture:@"a1_message.asc"].length)];
    NSMutableData *badMsg = [NSMutableData dataWithData:v6pkeskOnly];
    [badMsg appendData:[self bytesAfterFirstPacketOfFixture:@"a2_message_seipd_v1.asc"]];

    PGPKey *a1Sec = [self fixtureKey:@"a1_secret_key.asc"];
    NSError *err = nil;
    NSData *out = [ObjectivePGP decrypt:badMsg andVerifySignature:NO usingKeys:@[a1Sec] passphraseForKey:nil error:&err];
    XCTAssertNil(out, @"v6 PKESK + SEIPDv1 must be rejected");
}

- (void)testV6PKESKRejectsBadSizeField {
    NSMutableData *badBody = [NSMutableData dataWithLength:20];
    ((UInt8 *)badBody.mutableBytes)[0] = 6;
    ((UInt8 *)badBody.mutableBytes)[1] = 250;
    PGPPublicKeyEncryptedSessionKeyPacket *p = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    NSError *err = nil;
    @try {
        [p parsePacketBody:badBody error:&err];
    } @catch (NSException *ex) {
        XCTFail(@"parsePacketBody threw %@ on bad sizeOctet", ex);
    }
    XCTAssertNotNil(err);
}

- (void)testMLKEMWithSEDTag9Rejected {
    NSData *pkeskPktBin = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:[self fixtureData:@"a2_message_seipd_v1.asc"] error:nil].firstObject;
    NSUInteger firstTotal = [self headerByteLengthOfFirstPacket:pkeskPktBin] + [self firstPacketBodyOfArmorFixture:@"a2_message_seipd_v1.asc"].length;
    NSData *v3PKESKPart = [pkeskPktBin subdataWithRange:NSMakeRange(0, firstTotal)];
    NSData *sedDummy = [PGPPacket buildPacketOfType:PGPSymmetricallyEncryptedDataPacketTag withBody:^NSData *{ return [NSData dataWithBytes:(const UInt8[]){0,1,2,3} length:4]; }];
    NSMutableData *msg = [NSMutableData dataWithData:v3PKESKPart];
    [msg appendData:sedDummy];
    PGPKey *a2Sec = [self fixtureKey:@"a2_secret_key.asc"];
    NSError *err = nil;
    NSData *out = [ObjectivePGP decrypt:msg andVerifySignature:NO usingKeys:@[a2Sec] passphraseForKey:nil error:&err];
    XCTAssertNil(out, @"ML-KEM PKESK with SED tag 9 must be rejected");
    XCTAssertNotNil(err);
}

- (void)testOfficialV6MessagesSignaturesVerify {
    NSArray<NSArray *> *cases = @[
        @[@"a1_message.asc", @"a1_secret_key.asc", @"a1_public_key.asc"],
        @[@"a2_message_seipd_v1.asc", @"a2_secret_key.asc", @"a2_public_key.asc"],
        @[@"a2_message_seipd_v2.asc", @"a2_secret_key.asc", @"a2_public_key.asc"],
    ];
    for (NSArray *row in cases) {
        PGPKey *secKey = [self fixtureKey:row[1]];
        PGPKey *pubKey = [self fixtureKey:row[2]];
        NSError *err = nil;
        PGPVerification *ver = nil;
        NSData *pt = [ObjectivePGP decrypt:[self fixtureData:row[0]] verify:&ver usingDecryptionKeys:@[secKey] verificationKeys:@[pubKey] passphraseForKey:nil decryptionError:&err];
        XCTAssertNotNil(pt, @"decrypt %@ failed: %@", row[0], err);
        XCTAssertEqualObjects(pt, [@"Testing\n" dataUsingEncoding:NSUTF8StringEncoding]);
        XCTAssertNotNil(ver);
        XCTAssertEqual(ver.verificationCode, PGPErrorNone, @"signature verify failed for %@: %@ (code %ld)", row[0], ver.verificationError, (long)ver.verificationCode);
    }
}

- (void)testV6Ed25519InlineSignVerifyWithV6OnePassPacket {
    PGPKey *secKey = [self fixtureKey:@"a1_secret_key.asc"];
    PGPKey *pubKey = [self fixtureKey:@"a1_public_key.asc"];
    NSData *msg = [@"Inline v6 signed message body" dataUsingEncoding:NSUTF8StringEncoding];
    NSError *err = nil;
    NSData *inlineSigned = [ObjectivePGP sign:msg detached:NO usingKeys:@[secKey] passphraseForKey:nil error:&err];
    XCTAssertNotNil(inlineSigned, @"inline v6 sign failed: %@", err);

    NSData *bin = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:inlineSigned error:nil].firstObject ?: inlineSigned;
    NSArray<PGPPacket *> *pkts = [ObjectivePGP readPacketsFromData:bin];
    PGPOnePassSignaturePacket *ops = nil;
    PGPSignaturePacket *sig = nil;
    for (PGPPacket *p in pkts) {
        if (p.tag == PGPOnePassSignaturePacketTag) { ops = (PGPOnePassSignaturePacket *)p; }
        if (p.tag == PGPSignaturePacketTag) { sig = (PGPSignaturePacket *)p; }
    }
    XCTAssertNotNil(ops, @"no OPS packet in inline signed message");
    XCTAssertNotNil(sig, @"no signature packet in inline signed message");
    XCTAssertEqual(sig.version, (UInt8)6);
    XCTAssertEqual(ops.version, (UInt8)6, @"v6 signature must have v6 one-pass signature packet (RFC 9580 §5.4)");
    XCTAssertEqual(ops.keyFingerprint.length, (NSUInteger)32);
    XCTAssertEqualObjects(ops.salt, sig.saltData);

    BOOL ok = [ObjectivePGP verify:inlineSigned withSignature:nil usingKeys:@[pubKey] passphraseForKey:nil error:&err];
    XCTAssertTrue(ok, @"inline v6 verify failed: %@", err);
}

- (void)testVerifySignatureWithoutIssuerKeyIDSubpacket {
    PGPKey *secKey = [self fixtureKey:@"a1_secret_key.asc"];
    PGPKey *pubKey = [self fixtureKey:@"a1_public_key.asc"];
    NSData *msg = [@"message without issuer subpackets" dataUsingEncoding:NSUTF8StringEncoding];

    PGPSignaturePacket *sig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    sig.version = 6;
    sig.publicKeyAlgorithm = PGPPublicKeyAlgorithmEd25519;
    sig.saltData = [PGPCryptoUtils randomData:16];
    sig.hashedSubpackets = @[ [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]] ];
    sig.unhashedSubpackets = @[];

    NSData *dataToSign = [sig buildPGCDataToSignForType:PGPSignatureBinaryDocument inputData:msg primaryKeyPacket:nil subKeyPacket:nil userID:nil error:nil];
    NSData *digest = [sig computePGCDigestForDataToSign:dataToSign];
    NSData *rawSig = [PGPPQCSignatures signDataDigest:digest secretKeyData:((PGPSecretKeyPacket *)secKey.secretKey.primaryKeyPacket).rawSecretKeyData algorithm:PGPPublicKeyAlgorithmEd25519 error:nil];
    sig.rawSignatureData = rawSig;
    sig.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];

    XCTAssertNil(sig.issuerKeyID, @"test setup requires issuerKeyID to be nil");

    NSError *expErr = nil;
    NSData *sigExport = [sig export:&expErr];
    XCTAssertNotNil(sigExport, @"export failed: %@", expErr);
    NSData *binMsg = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:sigExport error:nil].firstObject ?: sigExport;

    NSError *err = nil;
    BOOL ok = [ObjectivePGP verify:msg withSignature:binMsg usingKeys:@[pubKey] passphraseForKey:nil error:&err];
    XCTAssertTrue(ok, @"verify without issuer subpacket failed: %@", err);
}

- (void)testV6KeyPreferencesComeFromDirectKeySignature {
    for (NSString *name in @[@"a1_public_key.asc", @"a3_public_key.asc", @"a4_public_key.asc"]) {
        PGPKey *key = [self fixtureKey:name];
        XCTAssertEqual(key.publicKey.preferredSymmetricAlgorithm, PGPSymmetricAES256, @"preferredSymmetricAlgorithm failed for %@", name);
        XCTAssertEqual([PGPPartialKey preferredSymmetricAlgorithmForKeys:@[key.publicKey]], PGPSymmetricAES256);
        PGPSignaturePacket *meta = [key.publicKey keyMetadataSignature];
        XCTAssertNotNil(meta);
        XCTAssertEqual(meta.type, PGPSignatureDirectlyOnKey, @"expected v6 key metadata from 0x1F direct-key signature in %@", name);
    }
}

- (void)testV6DirectKeyAndUserIDSelfSignatureVerification {
    for (NSString *name in @[@"a1_public_key.asc", @"a2_public_key.asc"]) {
        PGPKey *key = [self fixtureKey:name];
        PGPPublicKeyPacket *prim = (PGPPublicKeyPacket *)key.publicKey.primaryKeyPacket;
        for (PGPSignaturePacket *sig in key.publicKey.directSignatures) {
            if (sig.type == PGPSignatureDirectlyOnKey) {
                XCTAssertTrue([sig verifyDirectKeySignatureWithPrimaryKeyPacket:prim], @"direct-key sig failed to verify for %@", name);
            }
        }
        XCTAssertGreaterThan(key.publicKey.users.count, (NSUInteger)0);
        PGPUser *user = key.publicKey.primaryUser;
        XCTAssertNotNil(user, @"primaryUser missing for %@", name);
        XCTAssertGreaterThan(user.selfCertifications.count, (NSUInteger)0, @"selfCertifications empty for %@ (grouping by issuerKeyID?)", name);
        for (PGPSignaturePacket *cert in user.selfCertifications) {
            XCTAssertTrue([cert verifyUserIDCertificationWithPrimaryKeyPacket:prim userID:user.userID], @"self cert failed verify for %@", name);
            XCTAssertFalse([cert verifyUserIDCertificationWithPrimaryKeyPacket:prim userID:@"wrong@example.com"], @"self cert should reject wrong userID");
        }
    }
}

- (void)testArgon2S2KParseExportAndDerivationMatchRFC9580A5 {
    PGPKey *key = [self fixtureKey:@"rfc9580_a5_v6_locked_secret_key.asc"];
    PGPSecretKeyPacket *sec = (PGPSecretKeyPacket *)key.secretKey.primaryKeyPacket;
    XCTAssertNotNil(sec.s2k, @"v6 253 parser must populate s2k object");
    XCTAssertEqual(sec.s2k.specifier, PGPS2KSpecifierArgon2);
    XCTAssertEqual(sec.s2k.salt.length, (NSUInteger)16);
    XCTAssertEqual(sec.s2k.argon2Iterations, (UInt8)1);
    XCTAssertEqual(sec.s2k.argon2Parallelism, (UInt8)4);
    XCTAssertEqual(sec.s2k.argon2EncodedMemory, (UInt8)21);
    XCTAssertEqualObjects([self hex:[sec.s2k export:nil]], @"045d6fd71c9e096d1eb6917b6e6e1eecae010415");

    NSData *s2kKey = [sec.s2k produceSessionKeyWithPassphrase:@"correct horse battery staple" symmetricAlgorithm:PGPSymmetricAES256];
    XCTAssertEqualObjects([self hex:s2kKey], @"832bd2662a5c2b251ee3fc82aec349a766ca539015880133002e5a21960b3bcf", @"A.5.1 S2K-derived key mismatch");

    const uint8_t infoBytes[4] = {0xC5, 0x06, 0x09, 0x02};
    NSData *kek = [PGPAEAD hkdfSHA256WithIKM:s2kKey salt:nil info:[NSData dataWithBytes:infoBytes length:4] outputLength:32];
    XCTAssertEqualObjects([self hex:kek], @"9e37cb26787f37e18db172795c4c297550d39ac82511d9af4c8706db6a77fd51", @"A.5.1 HKDF KEK mismatch");
}

- (void)testRFC9580A5LockedKeyDecryptsToA4SecretKeyAndSigns {
    PGPKey *locked = [self fixtureKey:@"rfc9580_a5_v6_locked_secret_key.asc"];
    PGPKey *ref = [self fixtureKey:@"rfc9580_a4_v6_secret_key.asc"];

    NSError *badErr = nil;
    PGPKey *bad = [locked decryptedWithPassphrase:@"wrong passphrase" error:&badErr];
    XCTAssertNil(bad, @"wrong passphrase must fail");
    XCTAssertNotNil(badErr, @"wrong passphrase must populate error");

    NSError *err = nil;
    PGPKey *dec = [locked decryptedWithPassphrase:@"correct horse battery staple" error:&err];
    XCTAssertNotNil(dec, @"unlock A.5 failed: %@", err);
    if (!dec) { return; }
    PGPSecretKeyPacket *decPrim = (PGPSecretKeyPacket *)dec.secretKey.primaryKeyPacket;
    PGPSecretKeyPacket *refPrim = (PGPSecretKeyPacket *)ref.secretKey.primaryKeyPacket;
    XCTAssertEqualObjects(decPrim.rawSecretKeyData, refPrim.rawSecretKeyData, @"unlocked primary secret bytes differ from A.4");

    NSArray *decSubs = dec.secretKey.subKeys;
    NSArray *refSubs = ref.secretKey.subKeys;
    XCTAssertGreaterThan(decSubs.count, (NSUInteger)0);
    XCTAssertEqual(decSubs.count, refSubs.count);
    if (decSubs.count > 0 && refSubs.count > 0) {
        PGPSecretKeyPacket *ds = (PGPSecretKeyPacket *)[decSubs.firstObject primaryKeyPacket];
        PGPSecretKeyPacket *rs = (PGPSecretKeyPacket *)[refSubs.firstObject primaryKeyPacket];
        XCTAssertEqualObjects(ds.rawSecretKeyData, rs.rawSecretKeyData, @"unlocked subkey secret bytes differ from A.4");
    }

    NSData *msg = [@"unlocked A.5 signing test" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *sig = [ObjectivePGP sign:msg detached:YES usingKeys:@[dec] passphraseForKey:nil error:&err];
    XCTAssertNotNil(sig, @"sign with unlocked A.5 failed: %@", err);
    PGPKey *a3pub = [self fixtureKey:@"rfc9580_a3_public_key.asc"];
    BOOL ok = sig ? [ObjectivePGP verify:msg withSignature:sig usingKeys:@[a3pub] passphraseForKey:nil error:&err] : NO;
    XCTAssertTrue(ok, @"signature from unlocked A.5 failed verification against A.4 public key: %@", err);
}

- (void)testMLDSA65RoundTrip {
    NSError *err = nil;
    NSData *secA = nil;
    NSData *pubA = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 secretKeyData:&secA error:&err];
    NSData *secB = nil;
    NSData *pubB = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 secretKeyData:&secB error:&err];
    XCTAssertNotNil(pubA);
    XCTAssertNotNil(secA);
    XCTAssertNotNil(pubB);
    if (!pubA || !secA || !pubB) { return; }
    XCTAssertEqual(pubA.length, (NSUInteger)1984);
    XCTAssertEqual(secA.length, (NSUInteger)64);

    for (NSData *digest in @[[PGPCryptoUtils randomData:32], [PGPCryptoUtils randomData:64]]) {
        NSData *sig = [PGPPQCSignatures signDataDigest:digest secretKeyData:secA algorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 error:&err];
        XCTAssertNotNil(sig);
        XCTAssertEqual(sig.length, (NSUInteger)3373);
        XCTAssertTrue([PGPPQCSignatures verifyDataDigest:digest signatureData:sig publicKeyData:pubA algorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519]);
        XCTAssertFalse([PGPPQCSignatures verifyDataDigest:digest signatureData:sig publicKeyData:pubB algorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519]);
        XCTAssertFalse([PGPPQCSignatures verifyDataDigest:digest signatureData:sig publicKeyData:pubA algorithm:PGPPublicKeyAlgorithmEd25519]);
    }
}

- (void)testMLDSACompositeRejectsEitherHalfTampered {
    NSError *err = nil;
    NSData *sec = nil;
    NSData *pub = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 secretKeyData:&sec error:&err];
    NSData *digest = [PGPCryptoUtils randomData:32];
    NSData *sig = [PGPPQCSignatures signDataDigest:digest secretKeyData:sec algorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 error:&err];
    XCTAssertNotNil(sig);
    if (!sig || !pub) { return; }

    for (NSNumber *offNum in @[@0, @63, @64, @3300, @3372]) {
        NSUInteger flipOffset = offNum.unsignedIntegerValue;
        NSMutableData *m = [sig mutableCopy];
        uint8_t *bytes = (uint8_t *)m.mutableBytes;
        bytes[flipOffset] ^= 0x01;
        XCTAssertFalse([PGPPQCSignatures verifyDataDigest:digest signatureData:m publicKeyData:pub algorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519], @"tamper at %lu not rejected", (unsigned long)flipOffset);
    }

    NSData *truncated = [sig subdataWithRange:NSMakeRange(0, sig.length - 1)];
    XCTAssertFalse([PGPPQCSignatures verifyDataDigest:digest signatureData:truncated publicKeyData:pub algorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519]);

    NSMutableData *extended = [sig mutableCopy];
    uint8_t extra = 0;
    [extended appendBytes:&extra length:1];
    XCTAssertFalse([PGPPQCSignatures verifyDataDigest:digest signatureData:extended publicKeyData:pub algorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519]);

    NSData *shortPub = [pub subdataWithRange:NSMakeRange(0, pub.length - 1)];
    XCTAssertFalse([PGPPQCSignatures verifyDataDigest:digest signatureData:sig publicKeyData:shortPub algorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519]);

    NSData *wrongDigest = [PGPCryptoUtils randomData:32];
    XCTAssertFalse([PGPPQCSignatures verifyDataDigest:wrongDigest signatureData:sig publicKeyData:pub algorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519]);
}

- (void)testPQCRejectWeakHashDigest {
    NSError *err = nil;
    NSData *secRaw = nil;
    NSData *pubRaw = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 secretKeyData:&secRaw error:&err];
    XCTAssertNotNil(pubRaw);
    if (!pubRaw || !secRaw) { return; }

    PGPSecretKeyPacket *secP = [[PGPSecretKeyPacket alloc] init];
    secP.version = 6;
    secP.createDate = [NSDate date];
    secP.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLDSA65_Ed25519;
    secP.rawPublicKeyData = pubRaw;
    secP.rawSecretKeyData = secRaw;
    secP.s2kUsage = PGPS2KUsageNonEncrypted;

    PGPPublicKeyPacket *pubP = [[PGPPublicKeyPacket alloc] init];
    pubP.version = 6;
    pubP.createDate = secP.createDate;
    pubP.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLDSA65_Ed25519;
    pubP.rawPublicKeyData = pubRaw;

    PGPPartialKey *pubPartial = [[PGPPartialKey alloc] initWithPackets:@[pubP]];
    PGPPartialKey *secPartial = [[PGPPartialKey alloc] initWithPackets:@[secP]];
    PGPKey *pubKey = [[PGPKey alloc] initWithSecretKey:nil publicKey:pubPartial];
    PGPKey *secKey = [[PGPKey alloc] initWithSecretKey:secPartial publicKey:pubPartial];

    NSData *msg = [@"weak hash test" dataUsingEncoding:NSUTF8StringEncoding];
    PGPSignaturePacket *sig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA1];
    sig.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLDSA65_Ed25519;
    BOOL signedOK = [sig signData:msg withKey:secKey subKey:nil passphrase:nil userID:nil error:&err];
    XCTAssertFalse(signedOK, @"weak SHA-1 must be rejected for ML-DSA composite signing");
    XCTAssertNotNil(err);

    NSData *goodSigData = [ObjectivePGP sign:msg detached:YES usingKeys:@[secKey] passphraseForKey:nil error:&err];
    XCTAssertNotNil(goodSigData);
    if (goodSigData) {
        PGPSignaturePacket *parsed = (PGPSignaturePacket *)[ObjectivePGP readPacketsFromData:goodSigData].firstObject;
        XCTAssertNotNil(parsed);
        if (parsed) {
            [parsed setValue:@(PGPHashSHA1) forKey:@"hashAlgoritm"];
            XCTAssertFalse([parsed verifyData:msg publicKey:pubKey error:nil], @"verifyData must reject weak SHA-1 for composite PQC");
        }
    }
}

- (void)testA3DetachedSignatureAndKeySignaturesVerify {
    PGPKey *a3Pub = [self fixtureKey:@"a3_public_key.asc"];
    PGPKey *a3Sec = [self fixtureKey:@"a3_secret_key.asc"];
    NSData *msg = [@"Testing\n" dataUsingEncoding:NSUTF8StringEncoding];

    NSError *err = nil;
    NSData *sigData = [self fixtureData:@"a3_detached_sig.asc"];
    NSData *sigBin = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:sigData error:&err].firstObject;
    XCTAssertNotNil(sigBin);
    BOOL ok = [ObjectivePGP verify:msg withSignature:sigBin usingKeys:@[a3Pub] passphraseForKey:nil error:&err];
    XCTAssertTrue(ok, @"A.3.4 official detached ML-DSA-65+Ed25519 signature failed verification: %@", err);

    NSData *tamperedMsg = [@"Testing!\n" dataUsingEncoding:NSUTF8StringEncoding];
    XCTAssertFalse([ObjectivePGP verify:tamperedMsg withSignature:sigBin usingKeys:@[a3Pub] passphraseForKey:nil error:nil], @"tampered message must not verify against A.3.4 sig");
    NSData *noNewline = [@"Testing" dataUsingEncoding:NSUTF8StringEncoding];
    XCTAssertFalse([ObjectivePGP verify:noNewline withSignature:sigBin usingKeys:@[a3Pub] passphraseForKey:nil error:nil], @"message without newline must not verify");

    NSArray<PGPPacket *> *sigPkts = [ObjectivePGP readPacketsFromData:sigBin];
    PGPSignaturePacket *sp = nil;
    for (PGPPacket *p in sigPkts) {
        if (p.tag == PGPSignaturePacketTag) { sp = (PGPSignaturePacket *)p; break; }
    }
    XCTAssertNotNil(sp);
    if (sp) {
        XCTAssertEqual(sp.version, (UInt8)6);
        XCTAssertEqual(sp.publicKeyAlgorithm, PGPPublicKeyAlgorithmMLDSA65_Ed25519);
        XCTAssertEqual(sp.rawSignatureData.length, (NSUInteger)3373);
    }

    for (PGPPartialSubKey *sub in a3Pub.publicKey.subKeys) {
        PGPPublicKeyPacket *prim = (PGPPublicKeyPacket *)a3Pub.publicKey.primaryKeyPacket;
        PGPPublicKeyPacket *subPk = (PGPPublicKeyPacket *)sub.primaryKeyPacket;
        XCTAssertTrue([sub.bindingSignature verifyKeyBindingSignatureWithPrimaryKeyPacket:prim subKeyPacket:subPk], @"A.3 subkey binding sig (signer alg 30) failed to verify");
    }

    NSData *ourDetached = [ObjectivePGP sign:msg detached:YES usingKeys:@[a3Sec] passphraseForKey:nil error:&err];
    XCTAssertNotNil(ourDetached, @"signing with A.3 ML-DSA secret key failed: %@", err);
    if (ourDetached) {
        BOOL ourOK = [ObjectivePGP verify:msg withSignature:ourDetached usingKeys:@[a3Pub] passphraseForKey:nil error:&err];
        XCTAssertTrue(ourOK, @"A.3 secret key sign → A.3 public key verify failed: %@", err);
    }
}

- (void)testA3EncryptedSignedMessageDecryptsAndVerifies {
    PGPKey *secKey = [self fixtureKey:@"a3_secret_key.asc"];
    PGPKey *pubKey = [self fixtureKey:@"a3_public_key.asc"];
    NSError *err = nil;
    PGPVerification *ver = nil;
    NSData *pt = [ObjectivePGP decrypt:[self fixtureData:@"a3_message.asc"] verify:&ver usingDecryptionKeys:@[secKey] verificationKeys:@[pubKey] passphraseForKey:nil decryptionError:&err];
    XCTAssertNotNil(pt, @"A.3.3 decrypt failed: %@", err);
    XCTAssertEqualObjects(pt, [@"Testing\n" dataUsingEncoding:NSUTF8StringEncoding]);
    XCTAssertNotNil(ver);
    XCTAssertEqual(ver.verificationCode, PGPErrorNone, @"A.3.3 inner ML-DSA signature verify failed: code %ld err %@", (long)ver.verificationCode, ver.verificationError);
}

- (void)testGeneratedV6PQCKeyRoundTripUnencryptedAndPassphraseProtected {
    for (id passObj in @[[NSNull null], @"pqc-pass-phrase"]) {
        NSString *pass = passObj == [NSNull null] ? nil : (NSString *)passObj;
        NSError *err = nil;
        PGPKey *key = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"PQC Alice <alice@pqc.example>" hashAlgorithm:PGPHashSHA256 passphrase:pass error:&err];
        XCTAssertNotNil(key, @"keygen failed (pass=%@): %@", pass ?: @"nil", err);
        if (!key) { continue; }

        PGPPublicKeyPacket *pubPrim = (PGPPublicKeyPacket *)key.publicKey.primaryKeyPacket;
        XCTAssertEqual(pubPrim.version, (UInt8)6);
        XCTAssertEqual(pubPrim.publicKeyAlgorithm, PGPPublicKeyAlgorithmMLDSA65_Ed25519);
        XCTAssertEqual(key.publicKey.subKeys.count, (NSUInteger)1);
        PGPPublicKeyPacket *pubSub = (PGPPublicKeyPacket *)[key.publicKey.subKeys.firstObject primaryKeyPacket];
        XCTAssertEqual(pubSub.publicKeyAlgorithm, PGPPublicKeyAlgorithmMLKEM768_X25519);

        BOOL foundDirect = NO;
        for (PGPSignaturePacket *ds in key.publicKey.directSignatures) {
            if (ds.type == PGPSignatureDirectlyOnKey) {
                foundDirect = YES;
                XCTAssertTrue([ds verifyDirectKeySignatureWithPrimaryKeyPacket:pubPrim], @"generated 0x1F self-sig failed verify");
            }
        }
        XCTAssertTrue(foundDirect, @"missing 0x1F direct-key signature");

        PGPUser *user = key.publicKey.primaryUser;
        XCTAssertNotNil(user);
        for (PGPSignaturePacket *cs in user.selfCertifications) {
            XCTAssertTrue([cs verifyUserIDCertificationWithPrimaryKeyPacket:pubPrim userID:user.userID], @"generated UserID cert failed verify");
        }

        PGPPacket *bind = key.publicKey.subKeys.firstObject.bindingSignature;
        PGPSignaturePacket *bindSig = [bind isKindOfClass:[PGPSignaturePacket class]] ? (PGPSignaturePacket *)bind : nil;
        XCTAssertNotNil(bindSig);
        XCTAssertTrue([bindSig verifyKeyBindingSignatureWithPrimaryKeyPacket:pubPrim subKeyPacket:pubSub], @"generated subkey binding failed verify");

        NSData *pubExport = [key export:PGPKeyTypePublic error:&err];
        NSData *secExport = [key export:PGPKeyTypeSecret error:&err];
        XCTAssertNotNil(pubExport);
        XCTAssertNotNil(secExport);

        PGPKey *rePub = [ObjectivePGP readKeysFromData:pubExport error:&err].firstObject;
        PGPKey *reSec = [ObjectivePGP readKeysFromData:secExport error:&err].firstObject;
        XCTAssertNotNil(rePub);
        XCTAssertNotNil(reSec);
        XCTAssertEqualObjects(((PGPPublicKeyPacket *)rePub.publicKey.primaryKeyPacket).fingerprint.hashedData, pubPrim.fingerprint.hashedData);

        if (pass.length > 0) {
            PGPSecretKeyPacket *reSecPrim = (PGPSecretKeyPacket *)reSec.secretKey.primaryKeyPacket;
            XCTAssertTrue(reSecPrim.isEncryptedWithPassphrase, @"passphrase-protected exported key must reimport locked");
            PGPSecretKeyPacket *origSecPrim = (PGPSecretKeyPacket *)key.secretKey.primaryKeyPacket;
            PGPKey *unlocked = [reSec decryptedWithPassphrase:pass error:&err];
            XCTAssertNotNil(unlocked, @"decryptedWithPassphrase failed on our locked v6 key: %@", err);
            if (unlocked) {
                XCTAssertNil(origSecPrim.rawSecretKeyData, @"locked key packet must not retain plaintext secret key in memory");
                XCTAssertEqual(((PGPSecretKeyPacket *)unlocked.secretKey.primaryKeyPacket).rawSecretKeyData.length, (NSUInteger)64);
            }
        }

        PGPKey *combined = [[PGPKey alloc] initWithSecretKey:reSec.secretKey publicKey:rePub.publicKey];
        NSData *payload = [@"RFC 9980 MUST v6 self round-trip payload\n" dataUsingEncoding:NSUTF8StringEncoding];
        NSData *encrypted = [ObjectivePGP encrypt:payload addSignature:YES usingKeys:@[combined] passphraseForKey:^NSString *(PGPKey *k) { return pass; } error:&err];
        XCTAssertNotNil(encrypted, @"encrypt failed: %@", err);
        if (!encrypted) { continue; }

        NSArray<PGPPacket *> *outerPkts = [ObjectivePGP readPacketsFromData:encrypted];
        PGPPublicKeyEncryptedSessionKeyPacket *v6pkesk = nil;
        PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *seipd2 = nil;
        for (PGPPacket *p in outerPkts) {
            if (p.tag == PGPPublicKeyEncryptedSessionKeyPacketTag && !v6pkesk) { v6pkesk = (PGPPublicKeyEncryptedSessionKeyPacket *)p; }
            if (p.tag == PGPSymmetricallyEncryptedIntegrityProtectedDataPacketTag && !seipd2) { seipd2 = (PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *)p; }
        }
        XCTAssertNotNil(v6pkesk);
        XCTAssertNotNil(seipd2);
        if (v6pkesk) {
            XCTAssertEqual(v6pkesk.version, (UInt8)6, @"expected v6 PKESK for v6 ML-KEM recipient");
            XCTAssertEqual(v6pkesk.publicKeyAlgorithm, PGPPublicKeyAlgorithmMLKEM768_X25519);
        }
        if (seipd2) {
            XCTAssertEqual(seipd2.version, (NSUInteger)2, @"expected SEIPDv2 packet for v6 ML-KEM recipient");
        }

        PGPVerification *ver = nil;
        NSData *decrypted = [ObjectivePGP decrypt:encrypted verify:&ver usingDecryptionKeys:@[combined] verificationKeys:@[rePub] passphraseForKey:^NSString *(PGPKey *k) { return pass; } decryptionError:&err];
        XCTAssertEqualObjects(decrypted, payload, @"self decrypt mismatch: %@", err);
        XCTAssertEqual(ver.verificationCode, PGPErrorNone, @"self decrypt verify failed: code %ld err %@ decErr %@", (long)ver.verificationCode, ver.verificationError, err);

        NSData *det = [ObjectivePGP sign:payload detached:YES usingKeys:@[combined] passphraseForKey:^NSString *(PGPKey *k) { return pass; } error:&err];
        XCTAssertNotNil(det);
        if (det) {
            XCTAssertTrue([ObjectivePGP verify:payload withSignature:det usingKeys:@[rePub] passphraseForKey:nil error:&err]);
        }

        if (!pass) {
            PGPKey *bob = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"Bob <bob@pqc.example>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
            XCTAssertNotNil(bob);
            if (bob) {
                NSData *bobPubExport = [bob export:PGPKeyTypePublic error:&err];
                PGPKey *bobPubRe = [ObjectivePGP readKeysFromData:bobPubExport error:&err].firstObject;
                NSData *crossMsg = [@"Alice to Bob PQC" dataUsingEncoding:NSUTF8StringEncoding];
                NSData *crossEnc = [ObjectivePGP encrypt:crossMsg addSignature:YES usingKeys:@[combined, bobPubRe] passphraseForKey:nil error:&err];
                XCTAssertNotNil(crossEnc, @"Alice encrypt to Bob failed: %@", err);
                PGPVerification *bobVer = nil;
                NSData *bobDec = crossEnc ? [ObjectivePGP decrypt:crossEnc verify:&bobVer usingDecryptionKeys:@[bob] verificationKeys:@[rePub] passphraseForKey:nil decryptionError:&err] : nil;
                XCTAssertEqualObjects(bobDec, crossMsg, @"Bob decrypt failed: %@", err);
                XCTAssertEqual(bobVer.verificationCode, PGPErrorNone, @"Bob verify Alice sig failed: code %ld err %@", (long)bobVer.verificationCode, bobVer.verificationError);
            }
        }
    }
}

- (void)testGopenPGPGCMProtectedV6KeyUnlocksAndSigns {
    PGPKey *locked = [self fixtureKey:@"gopenpgp_gcm_locked_v6_tsk.pgp"];
    PGPKey *pubK = [self fixtureKey:@"gopenpgp_gcm_locked_v6_tpk.pgp"];
    PGPSecretKeyPacket *secPrim = (PGPSecretKeyPacket *)locked.secretKey.primaryKeyPacket;
    XCTAssertEqual(secPrim.s2kUsage, (PGPS2KUsage)PGPS2KUsageAEAD);
    XCTAssertTrue(secPrim.isEncryptedWithPassphrase);

    NSError *badErr = nil;
    XCTAssertNil([locked decryptedWithPassphrase:@"wrong" error:&badErr]);

    NSError *err = nil;
    PGPKey *unlocked = [locked decryptedWithPassphrase:@"gopass456" error:&err];
    XCTAssertNotNil(unlocked, @"failed to unlock GopenPGP AES-GCM AEAD-253 key: %@", err);
    if (!unlocked) { return; }
    XCTAssertEqual(((PGPSecretKeyPacket *)unlocked.secretKey.primaryKeyPacket).rawSecretKeyData.length, (NSUInteger)64);

    PGPKey *combined = [[PGPKey alloc] initWithSecretKey:unlocked.secretKey publicKey:pubK.publicKey];
    NSData *msg = [@"unlocked GopenPGP GCM-locked key proof" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *sig = [ObjectivePGP sign:msg detached:YES usingKeys:@[combined] passphraseForKey:nil error:&err];
    XCTAssertNotNil(sig, @"sign with GCM-unlocked key failed: %@", err);
    if (sig) {
        XCTAssertTrue([ObjectivePGP verify:msg withSignature:sig usingKeys:@[pubK] passphraseForKey:nil error:&err]);
    }

    NSData *key32 = [self dataFromHex:@"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"];
    NSData *nonce12 = [self dataFromHex:@"0102030405060708090a0b0c"];
    NSData *aadData = [@"rfc9980-test-aad" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *expectedPT = [@"unlocked GCM vector proof" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *ct = [self dataFromHex:@"db40c0f2530046894ffabb68c38c58467d3180072607be5d33f02f7bc53d0e03ccd48df89e4001c134"];
    NSData *pt = [PGPAEAD gcmDecrypt:ct key:key32 nonce:nonce12 aad:aadData error:&err];
    XCTAssertEqualObjects(pt, expectedPT, @"AES-256-GCM known-answer decrypt failed: %@", err);
    NSMutableData *tamper = [ct mutableCopy];
    ((uint8_t *)tamper.mutableBytes)[0] ^= 0x01;
    XCTAssertNil([PGPAEAD gcmDecrypt:tamper key:key32 nonce:nonce12 aad:aadData error:nil]);
}

- (void)testMLDSA87RoundTrip {
    NSError *err = nil;
    NSData *secA = nil;
    NSData *pubA = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmMLDSA87_Ed448 secretKeyData:&secA error:&err];
    NSData *secB = nil;
    NSData *pubB = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmMLDSA87_Ed448 secretKeyData:&secB error:&err];
    XCTAssertNotNil(pubA);
    XCTAssertNotNil(secA);
    XCTAssertNotNil(pubB);
    if (!pubA || !secA || !pubB) { return; }
    XCTAssertEqual(pubA.length, (NSUInteger)2649);
    XCTAssertEqual(secA.length, (NSUInteger)89);

    NSData *digest = [PGPCryptoUtils randomData:64];
    NSData *sig = [PGPPQCSignatures signDataDigest:digest secretKeyData:secA algorithm:PGPPublicKeyAlgorithmMLDSA87_Ed448 error:&err];
    XCTAssertNotNil(sig);
    XCTAssertEqual(sig.length, (NSUInteger)4741);
    if (!sig) { return; }
    XCTAssertTrue([PGPPQCSignatures verifyDataDigest:digest signatureData:sig publicKeyData:pubA algorithm:PGPPublicKeyAlgorithmMLDSA87_Ed448]);
    XCTAssertFalse([PGPPQCSignatures verifyDataDigest:digest signatureData:sig publicKeyData:pubB algorithm:PGPPublicKeyAlgorithmMLDSA87_Ed448]);

    for (NSNumber *offNum in @[@0, @113, @114, @4740]) {
        NSMutableData *m = [sig mutableCopy];
        ((uint8_t *)m.mutableBytes)[offNum.unsignedIntegerValue] ^= 0x40;
        XCTAssertFalse([PGPPQCSignatures verifyDataDigest:digest signatureData:m publicKeyData:pubA algorithm:PGPPublicKeyAlgorithmMLDSA87_Ed448]);
    }
    NSData *truncated = [sig subdataWithRange:NSMakeRange(0, sig.length - 1)];
    XCTAssertFalse([PGPPQCSignatures verifyDataDigest:digest signatureData:truncated publicKeyData:pubA algorithm:PGPPublicKeyAlgorithmMLDSA87_Ed448]);
}

- (void)testA4DetachedSignatureAndMessageDecryptVerify {
    PGPKey *a4Pub = [self fixtureKey:@"a4_public_key.asc"];
    PGPKey *a4Sec = [self fixtureKey:@"a4_secret_key.asc"];
    NSData *msg = [@"Testing\n" dataUsingEncoding:NSUTF8StringEncoding];

    NSError *err = nil;
    NSData *sigData = [self fixtureData:@"a4_detached_sig.asc"];
    NSData *sigBin = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:sigData error:&err].firstObject;
    XCTAssertNotNil(sigBin);
    BOOL ok = [ObjectivePGP verify:msg withSignature:sigBin usingKeys:@[a4Pub] passphraseForKey:nil error:&err];
    XCTAssertTrue(ok, @"A.4.4 official ML-DSA-87+Ed448 detached signature failed verification: %@", err);
    XCTAssertFalse([ObjectivePGP verify:[@"Testing!\n" dataUsingEncoding:NSUTF8StringEncoding] withSignature:sigBin usingKeys:@[a4Pub] passphraseForKey:nil error:nil]);

    NSArray<PGPPacket *> *sigPkts = [ObjectivePGP readPacketsFromData:sigBin];
    for (PGPPacket *p in sigPkts) {
        if (p.tag == PGPSignaturePacketTag) {
            PGPSignaturePacket *sp = (PGPSignaturePacket *)p;
            XCTAssertEqual(sp.publicKeyAlgorithm, PGPPublicKeyAlgorithmMLDSA87_Ed448);
            XCTAssertEqual(sp.rawSignatureData.length, (NSUInteger)4741);
        }
    }

    NSError *decErr = nil;
    PGPVerification *ver = nil;
    NSData *pt = [ObjectivePGP decrypt:[self fixtureData:@"a4_message.asc"] verify:&ver usingDecryptionKeys:@[a4Sec] verificationKeys:@[a4Pub] passphraseForKey:nil decryptionError:&decErr];
    XCTAssertNotNil(pt, @"A.4.3 ML-KEM-1024 message decrypt failed: %@", decErr);
    XCTAssertEqualObjects(pt, msg);
    XCTAssertEqual(ver.verificationCode, PGPErrorNone, @"A.4.3 inner signature verify failed: %@ (code %ld)", ver.verificationError, (long)ver.verificationCode);

    for (PGPPartialSubKey *sub in a4Sec.secretKey.subKeys) {
        PGPSecretKeyPacket *subSec = (PGPSecretKeyPacket *)sub.primaryKeyPacket;
        if (subSec.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM1024_X448) {
            XCTAssertEqual(subSec.rawPublicKeyData.length, (NSUInteger)1624);
            XCTAssertEqual(subSec.rawSecretKeyData.length, (NSUInteger)120);
        }
    }
}

- (void)testGeneratedV6PQCKeyMLDSA87AndMLKEM1024RoundTrip {
    NSError *err = nil;
    PGPKey *rejectSHA1Key = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA87_Ed448 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM1024_X448 userID:@"WeakHash <w@example.com>" hashAlgorithm:PGPHashSHA1 passphrase:nil error:&err];
    XCTAssertNil(rejectSHA1Key, @"ML-DSA-87 keygen with SHA-1 (<256 bits, RFC 9980 §5.3.1) must be rejected");
    err = nil;

    for (NSNumber *hNum in @[ @(PGPHashSHA256), @(PGPHashSHA3_512), @(PGPHashSHA512) ]) {
        PGPHashAlgorithm hashAlg = (PGPHashAlgorithm)hNum.unsignedIntegerValue;
        PGPKey *key = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA87_Ed448 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM1024_X448 userID:@"MLDSA87 <m87@pqc.example>" hashAlgorithm:hashAlg passphrase:nil error:&err];
        XCTAssertNotNil(key, @"ML-DSA-87 keygen failed for hash %lu: %@", (unsigned long)hashAlg, err);
        if (!key) { continue; }
        PGPPublicKeyPacket *pubPrim = (PGPPublicKeyPacket *)key.publicKey.primaryKeyPacket;
        PGPPublicKeyPacket *pubSub = (PGPPublicKeyPacket *)key.publicKey.subKeys.firstObject.primaryKeyPacket;
        XCTAssertEqual(pubPrim.publicKeyAlgorithm, PGPPublicKeyAlgorithmMLDSA87_Ed448);
        XCTAssertEqual(pubPrim.rawPublicKeyData.length, (NSUInteger)2649);
        XCTAssertEqual(pubSub.publicKeyAlgorithm, PGPPublicKeyAlgorithmMLKEM1024_X448);
        XCTAssertEqual(pubSub.rawPublicKeyData.length, (NSUInteger)1624);

        NSData *pubExp = [key export:PGPKeyTypePublic error:&err];
        NSData *secExp = [key export:PGPKeyTypeSecret error:&err];
        XCTAssertNotNil(pubExp, @"public export failed: %@", err);
        XCTAssertNotNil(secExp, @"secret export failed: %@", err);
        if (!pubExp || !secExp) { continue; }
        PGPKey *rePub = [ObjectivePGP readKeysFromData:pubExp error:&err].firstObject;
        PGPKey *reSec = [ObjectivePGP readKeysFromData:secExp error:&err].firstObject;
        XCTAssertNotNil(rePub);
        XCTAssertNotNil(reSec);
        PGPKey *combined = [[PGPKey alloc] initWithSecretKey:reSec.secretKey publicKey:rePub.publicKey];

        NSData *msg = [@"ML-DSA-87 + ML-KEM-1024 round trip" dataUsingEncoding:NSUTF8StringEncoding];
        NSData *enc = [ObjectivePGP encrypt:msg addSignature:YES usingKeys:@[combined] passphraseForKey:nil error:&err];
        XCTAssertNotNil(enc, @"encrypt to ML-KEM-1024 failed: %@", err);
        PGPVerification *ver = nil;
        NSData *dec = enc ? [ObjectivePGP decrypt:enc verify:&ver usingDecryptionKeys:@[combined] verificationKeys:@[rePub] passphraseForKey:nil decryptionError:&err] : nil;
        XCTAssertEqualObjects(dec, msg, @"ML-KEM-1024 round-trip decrypt failed: %@", err);
        XCTAssertEqual(ver.verificationCode, PGPErrorNone, @"ML-DSA-87 round-trip verify failed: code %ld err %@", (long)ver.verificationCode, ver.verificationError);

        PGPSignaturePacket *weakSig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA1];
        weakSig.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLDSA87_Ed448;
        XCTAssertFalse([weakSig signData:msg withKey:combined subKey:nil passphrase:nil userID:nil error:nil], @"signData with SHA-1 (<256 bits) must reject for ML-DSA-87+Ed448");
    }
}

- (void)testSLHDSAStandaloneSignVerifyUnit {
    struct { PGPPublicKeyAlgorithm alg; NSUInteger pubLen, secLen, sigLen; } cases[] = {
        {PGPPublicKeyAlgorithmSLHDSA128s, 32, 64, 7856},
        {PGPPublicKeyAlgorithmSLHDSA128f, 32, 64, 17088},
        {PGPPublicKeyAlgorithmSLHDSA256s, 64, 128, 29792},
    };
    NSData *digest = [PGPCryptoUtils randomData:32];
    for (int i = 0; i < 3; i++) {
        NSError *err = nil;
        NSData *sec = nil;
        NSData *pub = [PGPPQCSignatures generatePublicKeyForAlgorithm:cases[i].alg secretKeyData:&sec error:&err];
        XCTAssertNotNil(pub, @"SLH keygen failed for alg %d: %@", cases[i].alg, err);
        XCTAssertEqual(pub.length, cases[i].pubLen);
        XCTAssertEqual(sec.length, cases[i].secLen);
        if (!pub || !sec) { continue; }
        NSData *sig = [PGPPQCSignatures signDataDigest:digest secretKeyData:sec algorithm:cases[i].alg error:&err];
        XCTAssertNotNil(sig, @"SLH sign failed for alg %d: %@", cases[i].alg, err);
        XCTAssertEqual(sig.length, cases[i].sigLen);
        if (!sig) { continue; }
        XCTAssertTrue([PGPPQCSignatures verifyDataDigest:digest signatureData:sig publicKeyData:pub algorithm:cases[i].alg]);

        NSMutableData *m = [sig mutableCopy];
        ((uint8_t *)m.mutableBytes)[sig.length / 2] ^= 0x20;
        XCTAssertFalse([PGPPQCSignatures verifyDataDigest:digest signatureData:m publicKeyData:pub algorithm:cases[i].alg]);
        NSData *truncated = [sig subdataWithRange:NSMakeRange(0, sig.length - 16)];
        XCTAssertFalse([PGPPQCSignatures verifyDataDigest:digest signatureData:truncated publicKeyData:pub algorithm:cases[i].alg]);
        XCTAssertFalse([PGPPQCSignatures verifyDataDigest:[PGPCryptoUtils randomData:32] signatureData:sig publicKeyData:pub algorithm:cases[i].alg]);
    }
}

- (void)testSLHDSADetachedVectorsVerify {
    NSArray<NSArray *> *cases = @[
        @[@"a5_public_key.asc", @"a5_detached_sig.asc"],
        @[@"a6_public_key.asc", @"a6_detached_sig.asc"],
        @[@"a7_public_key.asc", @"a7_detached_sig.asc"],
    ];
    NSData *msg = [@"Testing\n" dataUsingEncoding:NSUTF8StringEncoding];
    for (NSArray *row in cases) {
        PGPKey *pubKey = [self fixtureKey:row[0]];
        NSData *sigData = [self fixtureData:row[1]];
        NSError *err = nil;
        NSData *sigBin = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:sigData error:&err].firstObject;
        XCTAssertNotNil(sigBin);
        BOOL ok = [ObjectivePGP verify:msg withSignature:sigBin usingKeys:@[pubKey] passphraseForKey:nil error:&err];
        XCTAssertTrue(ok, @"%@ SLH-DSA detached vector failed verify: %@", row[1], err);
        XCTAssertFalse([ObjectivePGP verify:[@"Testing!" dataUsingEncoding:NSUTF8StringEncoding] withSignature:sigBin usingKeys:@[pubKey] passphraseForKey:nil error:nil], @"tampered msg must fail for %@", row[1]);
        NSArray<PGPPacket *> *pkts = [ObjectivePGP readPacketsFromData:sigBin];
        for (PGPPacket *p in pkts) {
            if (p.tag == PGPSignaturePacketTag) {
                PGPSignaturePacket *sp = (PGPSignaturePacket *)p;
                XCTAssertEqual(sp.version, (UInt8)6);
                XCTAssertTrue(sp.rawSignatureData.length > 7000);
            }
        }
    }
}

- (void)testSLHDSAKeyRoundTripAndA5Message {
    PGPKey *a5Sec = [self fixtureKey:@"a5_secret_key.asc"];
    PGPKey *a5Pub = [self fixtureKey:@"a5_public_key.asc"];
    NSError *err = nil;
    PGPVerification *ver = nil;
    NSData *pt = [ObjectivePGP decrypt:[self fixtureData:@"a5_message.asc"] verify:&ver usingDecryptionKeys:@[a5Sec] verificationKeys:@[a5Pub] passphraseForKey:nil decryptionError:&err];
    XCTAssertNotNil(pt, @"A.5.3 message decrypt failed: %@", err);
    XCTAssertEqualObjects(pt, [@"Testing\n" dataUsingEncoding:NSUTF8StringEncoding]);
    XCTAssertEqual(ver.verificationCode, PGPErrorNone, @"A.5.3 SLH-DSA-128s inner signature verify failed: %@", ver.verificationError);

    NSData *a5Msg = [@"SLH-DSA official secret key format check" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *a5Sig = [ObjectivePGP sign:a5Msg detached:YES usingKeys:@[a5Sec] passphraseForKey:nil error:&err];
    XCTAssertNotNil(a5Sig, @"sign with official A.5 SLH secret key failed: %@", err);
    if (a5Sig) {
        XCTAssertTrue([ObjectivePGP verify:a5Msg withSignature:a5Sig usingKeys:@[a5Pub] passphraseForKey:nil error:&err], @"official A.5 sec→pub sign/verify failed: %@", err);
    }

    for (NSNumber *algNum in @[@(PGPPublicKeyAlgorithmSLHDSA128f), @(PGPPublicKeyAlgorithmSLHDSA128s), @(PGPPublicKeyAlgorithmSLHDSA256s)]) {
        PGPPublicKeyAlgorithm alg = (PGPPublicKeyAlgorithm)algNum.unsignedIntegerValue;
        PGPKey *key = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:alg mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"SLH <slh@example.com>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
        XCTAssertNotNil(key, @"generated SLH keygen failed for %lu: %@", (unsigned long)alg, err);
        if (!key) { continue; }
        NSData *pubExp = [key export:PGPKeyTypePublic error:&err];
        NSData *secExp = [key export:PGPKeyTypeSecret error:&err];
        XCTAssertNotNil(pubExp);
        XCTAssertNotNil(secExp);
        if (!pubExp || !secExp) { continue; }
        PGPKey *rePub = [ObjectivePGP readKeysFromData:pubExp error:&err].firstObject;
        PGPKey *reSec = [ObjectivePGP readKeysFromData:secExp error:&err].firstObject;
        PGPKey *combined = [[PGPKey alloc] initWithSecretKey:reSec.secretKey publicKey:rePub.publicKey];
        if (alg == PGPPublicKeyAlgorithmSLHDSA128f) {
            NSData *msg2 = [@"hello slh generated key" dataUsingEncoding:NSUTF8StringEncoding];
            NSData *sig = [ObjectivePGP sign:msg2 detached:YES usingKeys:@[combined] passphraseForKey:nil error:&err];
            XCTAssertNotNil(sig, @"sign with generated SLH key failed: %@", err);
            if (sig) {
                XCTAssertTrue([ObjectivePGP verify:msg2 withSignature:sig usingKeys:@[rePub] passphraseForKey:nil error:&err]);
            }
            NSData *enc = [ObjectivePGP encrypt:msg2 addSignature:NO usingKeys:@[rePub] passphraseForKey:nil error:&err];
            XCTAssertNotNil(enc);
        }
    }
}

- (void)testSLHDSARejectsWeakHashAndWrongLength {
    NSError *err = nil;
    NSData *sec32 = nil;
    NSData *pub32 = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmSLHDSA128s secretKeyData:&sec32 error:&err];
    XCTAssertNotNil(pub32);
    if (!pub32 || !sec32) { return; }
    NSData *digest = [PGPCryptoUtils randomData:32];
    NSData *sig32 = [PGPPQCSignatures signDataDigest:digest secretKeyData:sec32 algorithm:PGPPublicKeyAlgorithmSLHDSA128s error:&err];
    XCTAssertNotNil(sig32);

    NSMutableData *wrongLen = [sig32 mutableCopy];
    uint8_t b = 0;
    [wrongLen appendBytes:&b length:1];
    XCTAssertFalse([PGPPQCSignatures verifyDataDigest:digest signatureData:wrongLen publicKeyData:pub32 algorithm:PGPPublicKeyAlgorithmSLHDSA128s]);

    XCTAssertFalse([PGPPQCSignatures verifyDataDigest:digest signatureData:sig32 publicKeyData:pub32 algorithm:PGPPublicKeyAlgorithmSLHDSA128f], @"ID 32 signature must not verify as ID 33");

    PGPSignaturePacket *pkt = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA1];
    pkt.version = 6;
    pkt.publicKeyAlgorithm = PGPPublicKeyAlgorithmSLHDSA128s;
    pkt.saltData = [PGPCryptoUtils randomData:16];
    pkt.rawSignatureData = sig32;
    NSData *dataToSign = [pkt buildPGCDataToSignForType:PGPSignatureBinaryDocument inputData:digest primaryKeyPacket:nil subKeyPacket:nil userID:nil error:nil];
    XCTAssertNotNil(dataToSign);
    PGPPublicKeyPacket *pubP = [[PGPPublicKeyPacket alloc] init];
    pubP.version = 6;
    pubP.createDate = [NSDate date];
    pubP.publicKeyAlgorithm = PGPPublicKeyAlgorithmSLHDSA128s;
    pubP.rawPublicKeyData = pub32;
    PGPKey *pubK = [[PGPKey alloc] initWithSecretKey:nil publicKey:[[PGPPartialKey alloc] initWithPackets:@[pubP]]];
    XCTAssertFalse([pkt verifyData:digest publicKey:pubK error:nil], @"verifyData must reject SHA-1 for SLH-DSA");
}

- (void)testFuzzLiteTruncationOfKeysAndMessagesNeverThrows {
    NSArray *keyFixtures = @[@"a3_secret_key.asc", @"a3_public_key.asc", @"a2_secret_key.asc", @"a5_secret_key.asc", @"a5_public_key.asc", @"a7_secret_key.asc"];
    NSError *err = nil;
    PGPKey *decKey = [self fixtureKey:@"a2_secret_key.asc"];
    NSArray *msgFixtures = @[@"a1_message.asc", @"a3_message.asc", @"a2_message_seipd_v1.asc"];

    NSMutableArray<NSData *> *keyBins = [NSMutableArray array];
    for (NSString *name in keyFixtures) {
        NSData *bin = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:[self fixtureData:name] error:nil].firstObject;
        XCTAssertNotNil(bin);
        [keyBins addObject:bin ?: [NSData data]];
    }
    PGPKey *genLocked = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"Fuzz <f@pqc.example>" hashAlgorithm:PGPHashSHA256 passphrase:@"pw" error:nil];
    NSData *genLockedSec = [genLocked export:PGPKeyTypeSecret error:nil];
    if (genLockedSec) { [keyBins addObject:genLockedSec]; }

    NSUInteger exceptionCount = 0;
    for (NSUInteger kIdx = 0; kIdx < keyBins.count; kIdx++) {
        NSData *bin = keyBins[kIdx];
        NSMutableSet<NSNumber *> *cuts = [NSMutableSet set];
        for (NSUInteger n = 0; n <= MIN((NSUInteger)160, bin.length); n++) { [cuts addObject:@(n)]; }
        NSUInteger stride = MAX((NSUInteger)1, bin.length / 80);
        for (NSUInteger n = 0; n <= bin.length; n += stride) { [cuts addObject:@(n)]; }
        if (bin.length > 0) { [cuts addObject:@(bin.length - 1)]; }
        for (NSNumber *cutNum in cuts) {
            NSUInteger n = cutNum.unsignedIntegerValue;
            NSData *cut = [bin subdataWithRange:NSMakeRange(0, MIN(n, bin.length))];
            @try {
                (void)[ObjectivePGP readKeysFromData:cut error:&err];
            } @catch (NSException *e) {
                exceptionCount++;
                XCTFail(@"Exception %@ on key cut %lu (fixture idx %lu) of %lu", e.name, (unsigned long)n, (unsigned long)kIdx, (unsigned long)bin.length);
            }
        }
    }

    for (NSString *name in msgFixtures) {
        NSData *bin = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:[self fixtureData:name] error:nil].firstObject;
        if (!bin) { continue; }
        NSMutableSet<NSNumber *> *cuts = [NSMutableSet set];
        for (NSUInteger n = 0; n <= MIN((NSUInteger)160, bin.length); n++) { [cuts addObject:@(n)]; }
        NSUInteger stride = MAX((NSUInteger)1, bin.length / 80);
        for (NSUInteger n = 0; n <= bin.length; n += stride) { [cuts addObject:@(n)]; }
        [cuts addObject:@(bin.length - 1)];
        for (NSNumber *cutNum in cuts) {
            NSUInteger n = cutNum.unsignedIntegerValue;
            NSData *cut = [bin subdataWithRange:NSMakeRange(0, MIN(n, bin.length))];
            @try {
                (void)[ObjectivePGP decrypt:cut andVerifySignature:NO usingKeys:@[decKey] passphraseForKey:nil error:&err];
            } @catch (NSException *e) {
                exceptionCount++;
                XCTFail(@"Exception %@ on message cut %lu of %@ (len %lu)", e.name, (unsigned long)n, name, (unsigned long)bin.length);
            }
        }
    }
    XCTAssertEqual(exceptionCount, (NSUInteger)0, @"Truncation sweep encountered %lu exceptions", (unsigned long)exceptionCount);
}

- (void)testDeterministicByteCorruptionOfPKESKNeverCrashesOrReturnsGarbage {
    NSArray *msgNames = @[@"a2_message_seipd_v1.asc", @"a1_message.asc"];
    NSData *expected = [@"Testing\n" dataUsingEncoding:NSUTF8StringEncoding];
    for (NSString *name in msgNames) {
        PGPKey *decKey = [self fixtureKey:([name isEqualToString:@"a1_message.asc"] ? @"a1_secret_key.asc" : @"a2_secret_key.asc")];
        NSData *bin = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:[self fixtureData:name] error:nil].firstObject;
        XCTAssertNotNil(bin);
        NSMutableSet<NSNumber *> *offsets = [NSMutableSet set];
        for (NSUInteger o = 2; o < MIN((NSUInteger)42, bin.length); o += 2) { [offsets addObject:@(o)]; }
        NSUInteger stride = bin.length > 80 ? (bin.length - 2) / 40 : 1;
        for (NSUInteger o = 2; o < bin.length; o += MAX((NSUInteger)1, stride)) {
            [offsets addObject:@(o)];
            if ([offsets count] >= 120) { break; }
        }
        NSUInteger totalRun = 0;
        for (NSNumber *offNum in offsets) {
            NSUInteger off = offNum.unsignedIntegerValue;
            if (off >= bin.length) { continue; }
            NSMutableData *m = [bin mutableCopy];
            ((uint8_t *)m.mutableBytes)[off] ^= 0x80;
            totalRun++;
            @try {
                NSError *err = nil;
                NSData *dec = [ObjectivePGP decrypt:m andVerifySignature:NO usingKeys:@[decKey] passphraseForKey:nil error:&err];
                if (dec != nil) {
                    XCTAssertEqualObjects(dec, expected, @"unauthenticated/corrupted plaintext returned for %@ at offset %lu", name, (unsigned long)off);
                }
            } @catch (NSException *e) {
                XCTFail(@"Exception %@ on corruption of %@ at offset %lu", e.name, name, (unsigned long)off);
            }
        }
        XCTAssertGreaterThan(totalRun, (NSUInteger)0);
    }
}

- (void)testV6RejectsForbiddenS2KAndMalleableUsage {
    PGPKey *refKey = [self fixtureKey:@"rfc9580_a4_v6_secret_key.asc"];
    NSData *pubBody = [(PGPSecretKeyPacket *)refKey.secretKey.primaryKeyPacket buildKeyBodyDataAndForceV4:NO];

    NSData *argon2Spec = [self dataFromHex:@"045d6fd71c9e096d1eb6917b6e6e1eecae010415"];
    XCTAssertEqual(argon2Spec.length, (NSUInteger)20);

    NSMutableData *p1 = [NSMutableData dataWithData:pubBody];
    uint8_t u255 = 255, cnt1 = 2, sym = 9, b20 = 20;
    [p1 appendBytes:&u255 length:1];
    [p1 appendBytes:&cnt1 length:1];
    [p1 appendBytes:&sym length:1];
    [p1 appendBytes:&b20 length:1];
    [p1 appendData:argon2Spec];

    NSMutableData *p2 = [NSMutableData dataWithData:pubBody];
    uint8_t u254 = 254, cnt2 = (uint8_t)(2 + 20 + 16), inner20 = 20;
    uint8_t iv16[16] = {0};
    [p2 appendBytes:&u254 length:1];
    [p2 appendBytes:&cnt2 length:1];
    [p2 appendBytes:&sym length:1];
    [p2 appendBytes:&inner20 length:1];
    [p2 appendData:argon2Spec];
    [p2 appendBytes:iv16 length:16];
    [p2 appendData:[NSMutableData dataWithLength:48]];

    NSMutableData *p3 = [NSMutableData dataWithData:pubBody];
    uint8_t u253 = 253, aead2 = 2, simpleLen = 2, spec0 = 0, hash8 = 8, cnt3 = (uint8_t)(3 + 2 + 15);
    [p3 appendBytes:&u253 length:1];
    [p3 appendBytes:&cnt3 length:1];
    [p3 appendBytes:&sym length:1];
    [p3 appendBytes:&aead2 length:1];
    [p3 appendBytes:&simpleLen length:1];
    [p3 appendBytes:&spec0 length:1];
    [p3 appendBytes:&hash8 length:1];
    uint8_t nonce15[15] = {0};
    [p3 appendBytes:nonce15 length:15];
    [p3 appendData:[NSMutableData dataWithLength:48]];

    for (NSData *body in @[p1, p2, p3]) {
        NSError *err = nil;
        PGPSecretKeyPacket *sec = [[PGPSecretKeyPacket alloc] init];
        (void)[sec parsePacketBody:body error:&err];
        XCTAssertNotNil(err, @"forbidden v6 S2K body must be rejected with NSError");
    }

    NSError *decErr = nil;
    PGPKey *a5 = [self fixtureKey:@"rfc9580_a5_v6_locked_secret_key.asc"];
    XCTAssertNil([a5 decryptedWithPassphrase:@"wrong" error:&decErr]);
    XCTAssertNotNil(decErr);
}

@end
