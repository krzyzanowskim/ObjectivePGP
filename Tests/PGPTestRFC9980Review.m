#import <XCTest/XCTest.h>
#import <CommonCrypto/CommonSymmetricKeywrap.h>

#import <ObjectivePGP/ObjectivePGP.h>
#import <ObjectivePGP/PGPPacket.h>
#import <ObjectivePGP/PGPPacketFactory.h>
#import <ObjectivePGP/PGPSecretSubKeyPacket.h>
#import <ObjectivePGP/PGPPublicSubKeyPacket.h>
#import <ObjectivePGP/PGPSymmetricallyEncryptedIntegrityProtectedDataPacket.h>
#import <ObjectivePGP/PGPPublicKeyEncryptedSessionKeyPacket.h>
#import <ObjectivePGP/PGPSymetricKeyEncryptedSessionKeyPacket.h>
#import <ObjectivePGP/PGPOnePassSignaturePacket.h>
#import <ObjectivePGP/PGPUser.h>
#import <ObjectivePGP/PGPS2K.h>
#import <ObjectivePGP/PGPPKCSEmsa.h>
#import "PGPPKCSEme.h"
#import "PGPPacketHeader.h"
#import <ObjectivePGP/PGPMPI.h>
#import "PGPUserIDPacket.h"
#import "PGPCryptoHash.h"
#import "PGPCompositeKEM.h"
#import "PGPPQCSignatures.h"
#import "PGPAEAD.h"
#import "PGPCryptoCFB.h"
#import "NSData+PGPUtils.h"
#import "NSData+compression.h"
#import "PGPCompressedPacket.h"
#import "PGPCryptoUtils.h"
#import "PGPTestUtils.h"
#import "PGPSignaturePacket+Private.h"
#import "PGPSignatureSubpacketEmbeddedSignature.h"
#import "PGPSignatureSubpacketHeader.h"
#import "PGPSignatureSubpacket+Private.h"
#import "PGPPublicKeyPacket+Private.h"
#import "PGPSecretKeyPacket+Private.h"
#import "PGPPartialKey+Private.h"
#import "PGPPartialSubKey+Private.h"
#import "PGPLiteralPacket.h"
#import "PGPUser+Private.h"
#import "PGPEC.h"
#import "PGPRSA.h"

@interface PGPS2K (ReviewTestAccess)
- (UInt32)codedIterationsCount;
@end

@interface PGPPublicKeyPacket (ReviewTestAccess)
- (nullable PGPMPI *)publicMPI:(NSString *)identifier;
- (NSUInteger)parsePacketBody:(NSData *)packetBody error:(NSError * __autoreleasing _Nullable *)error;
- (NSData *)buildKeyBodyDataAndForceV4:(BOOL)forceV4;
@end

@interface PGPSymetricKeyEncryptedSessionKeyPacket (ReviewTestAccess)
@property (nonatomic) UInt8 v6AEADAlgorithm;
@property (nonatomic, copy, nullable) NSData *v6IVData;
@end

@interface PGPSecretKeyPacket (ReviewTestAccess)
- (nullable PGPMPI *)secretMPI:(NSString *)identifier;
- (NSUInteger)parsePacketBody:(NSData *)packetBody error:(NSError * __autoreleasing _Nullable *)error;
@end

@interface PGPSignaturePacket (ReviewTestAccess)
@property (nonatomic) UInt8 version;
@property (nonatomic) PGPHashAlgorithm hashAlgoritm;
@property (nonatomic) PGPPublicKeyAlgorithm publicKeyAlgorithm;
@property (nonatomic, copy, nullable) NSData *signedHashValueData;
- (NSUInteger)parsePacketBody:(NSData *)packetBody error:(NSError * __autoreleasing _Nullable *)error;
- (NSTimeInterval)keyExpirationTimeInterval;
@end

@interface PGPSignatureSubpacket (ReviewTestAccess)
@property (nonatomic, copy, nullable) NSData *parsedBodyData;
@end

@interface PGPPartialKey (ReviewTestAccess)
- (nullable PGPPartialKey *)decryptedWithPassphrase:(nullable NSString *)passphrase error:(NSError * __autoreleasing _Nullable *)error;
- (nullable PGPPacket *)encryptionKeyPacket:(NSError * _Nullable *)error;
@end

@interface PGPSymmetricallyEncryptedIntegrityProtectedDataPacket (ReviewTestAccess)
- (NSArray<PGPPacket *> *)readPacketsFromData:(NSData *)data offset:(NSUInteger)offsetPosition mdcLength:(nullable NSUInteger *)mdcLength;
@end

@interface ObjectivePGP (ReviewTestAccess)
+ (NSArray<PGPPacket *> *)readPacketsFromData:(NSData *)data;
@end

@interface PGPMPI (ReviewTestAccess)
- (instancetype)initWithData:(NSData *)data identifier:(PGPMPIdentifier)identifier;
@end

@interface PGPTestRFC9980Review : XCTestCase
@end



static int R4BigCmp(const uint8_t *a, NSUInteger alen, const uint8_t *b, NSUInteger blen) {
    while (alen > 0 && *a == 0) { a++; alen--; }
    while (blen > 0 && *b == 0) { b++; blen--; }
    if (alen != blen) { return alen < blen ? -1 : 1; }
    return memcmp(a, b, alen);
}

static void R4BigSub(uint8_t *a, NSUInteger alen, const uint8_t *b, NSUInteger blen) {
    NSInteger i = (NSInteger)alen - 1, j = (NSInteger)blen - 1;
    int borrow = 0;
    while (i >= 0) {
        int bv = j >= 0 ? b[j] : 0;
        int d = (int)a[i] - bv - borrow;
        if (d < 0) { d += 256; borrow = 1; } else { borrow = 0; }
        a[i] = (uint8_t)d;
        i--; j--;
    }
}

static NSData *R4ModuloData(NSData *x, NSData *mod) {
    NSUInteger ml = mod.length;
    uint8_t *rem = (uint8_t *)calloc(ml + 1, 1);
    NSUInteger rlen = ml + 1;
    const uint8_t *xb = x.bytes;
    for (NSUInteger byteIdx = 0; byteIdx < x.length; byteIdx++) {
        uint8_t byteVal = xb[byteIdx];
        for (int bit = 7; bit >= 0; bit--) {
            uint8_t carry = (uint8_t)((byteVal >> bit) & 1);
            for (NSInteger k = (NSInteger)rlen - 1; k >= 1; k--) {
                uint8_t nextCarry = (uint8_t)(rem[k] >> 7);
                rem[k] = (uint8_t)((rem[k] << 1) | carry);
                carry = nextCarry;
            }
            rem[0] = carry;
            if (rem[0] || R4BigCmp(rem, rlen, mod.bytes, ml) >= 0) {
                R4BigSub(rem, rlen, mod.bytes, ml);
            }
        }
    }
    NSUInteger start = 0;
    while (start + 1 < rlen && rem[start] == 0) { start++; }
    NSData *out = [NSData dataWithBytes:rem + start length:rlen - start];
    free(rem);
    return out;
}

static NSData *R4DsaMPIFromBig(NSData *big) {
    NSUInteger len = big.length;
    NSUInteger firstBitCount = 0;
    if (len > 0) {
        uint8_t top = ((const uint8_t *)big.bytes)[0];
        for (int b = 7; b >= 0; b--) {
            if (top & (1 << b)) { firstBitCount = (NSUInteger)b + 1; break; }
        }
        firstBitCount += (len - 1) * 8;
    }
    NSMutableData *out = [NSMutableData data];
    uint16_t bitsBE = CFSwapInt16HostToBig((uint16_t)firstBitCount);
    [out appendBytes:&bitsBE length:2];
    [out appendData:big];
    return out;
}

@interface NSObject (R3MPIExportDecl)
- (NSData *)exportMPI;
- (NSData *)bodyData;
@end

typedef struct {int tag; NSUInteger start, hdr, len;} R3PacketInfo;

static void R3BE(NSMutableData *d, uint32_t v, int n) {
    for (int i = n - 1; i >= 0; i--) {
        uint8_t c = (uint8_t)(v >> (8 * i));
        [d appendBytes:&c length:1];
    }
}

static R3PacketInfo R3ReadPacket(NSData *d, NSUInteger p) {
    R3PacketInfo k = {0, p, 0, 0};
    const uint8_t *b = d.bytes;
    uint8_t t = b[p];
    if (t & 0x40) {
        k.tag = t & 63;
        uint8_t l = b[p+1];
        if (l < 192) { k.hdr = 2; k.len = l; }
        else if (l < 224) { k.hdr = 3; k.len = ((l - 192) << 8) + b[p+2] + 192; }
        else { k.hdr = 6; k.len = ((NSUInteger)b[p+2] << 24) | ((NSUInteger)b[p+3] << 16) | ((NSUInteger)b[p+4] << 8) | b[p+5]; }
    } else {
        k.tag = (t >> 2) & 15;
        int n = t & 3;
        if (n == 0) { k.hdr = 2; k.len = b[p+1]; }
        else if (n == 1) { k.hdr = 3; k.len = (b[p+1] << 8) | b[p+2]; }
        else { k.hdr = 5; k.len = ((NSUInteger)b[p+1] << 24) | ((NSUInteger)b[p+2] << 16) | ((NSUInteger)b[p+3] << 8) | b[p+4]; }
    }
    return k;
}

static NSData *R3PacketBody(NSData *c, R3PacketInfo k) {
    return [c subdataWithRange:NSMakeRange(k.start + k.hdr, k.len)];
}

static NSData *R3Packet(int tag, NSData *bodyData) {
    NSMutableData *o = [NSMutableData data];
    uint8_t h[2] = {(uint8_t)(0xC0 | tag), 0xFF};
    [o appendBytes:h length:2];
    R3BE(o, (uint32_t)bodyData.length, 4);
    [o appendData:bodyData];
    return o;
}

static NSData *R3TwoOctetFlagsArea(NSData *h, BOOL two) {
    if (!two) { return h; }
    NSMutableData *o = [NSMutableData data];
    const uint8_t *b = h.bytes;
    NSUInteger p = 0;
    while (p < h.length) {
        NSUInteger l = b[p];
        if (l < 2 || p + l >= h.length + 1) { break; }
        if ((b[p+1] & 127) == 27) {
            uint8_t x[4] = {(uint8_t)(l + 1), b[p+1], b[p+2], 0};
            [o appendBytes:x length:4];
        } else {
            [o appendBytes:b + p length:l + 1];
        }
        p += l + 1;
    }
    return o;
}

static NSData *R3Sha256(NSData *d) {
    return PGPCalculateHash(PGPHashSHA256, ^(void (^update)(const void *data, int length)) {
        update(d.bytes, (int)d.length);
    });
}

@implementation PGPTestRFC9980Review

- (NSData *)fixtureData:(NSString *)fileName {
    NSBundle *bundle = [PGPTestUtils filesBundle];
    NSString *path = [bundle pathForResource:fileName.stringByDeletingPathExtension ofType:fileName.pathExtension inDirectory:@"rfc9980"];
    XCTAssertNotNil(path, @"fixture missing: %@", fileName);
    return [NSData dataWithContentsOfFile:path];
}

- (PGPKey *)fixtureKey:(NSString *)fileName {
    NSError *err = nil;
    PGPKey *k = [ObjectivePGP readKeysFromData:[self fixtureData:fileName] error:&err].firstObject;
    XCTAssertNotNil(k, @"key fixture failed %@: %@", fileName, err);
    return k;
}

- (NSData *)hexData:(NSString *)hex {
    NSMutableData *d = [NSMutableData data];
    for (NSUInteger i = 0; i + 1 < hex.length; i += 2) {
        uint8_t b = (uint8_t)strtoul([[hex substringWithRange:NSMakeRange(i, 2)] UTF8String], NULL, 16);
        [d appendBytes:&b length:1];
    }
    return d;
}

- (void)testReviewFixMixedV6AndV4EncryptionRecipientsRejectedCleanly {
    NSError *err = nil;
    PGPKey *v6key = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"V6 <v6@pqc.example>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    PGPKey *v4seipd2Pub = [self fixtureKey:@"a2_public_key.asc"];
    PGPKey *v4seipd2Sec = [self fixtureKey:@"a2_secret_key.asc"];
    PGPKey *v4legacyOnly = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"V4Legacy <v4l@pqc.example>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(v6key);
    XCTAssertNotNil(v4legacyOnly);
    NSData *v6PubExp = [v6key export:PGPKeyTypePublic error:&err];
    PGPKey *v6pubOnly = [ObjectivePGP readKeysFromData:v6PubExp error:&err].firstObject;
    XCTAssertNotNil(v6pubOnly);

    NSData *msg = [@"mixed recipients payload" dataUsingEncoding:NSUTF8StringEncoding];
    // 1. Mixed v6 + v4 WITHOUT SEIPDv2 feature flag MUST be rejected cleanly.
    NSUInteger exceptions = 0;
    NSData *encRejected = nil;
    NSError *encErr = nil;
    @try {
        encRejected = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[v6pubOnly, v4legacyOnly] passphraseForKey:nil error:&encErr];
    } @catch (NSException *e) {
        exceptions++;
    }
    XCTAssertEqual(exceptions, (NSUInteger)0);
    XCTAssertNil(encRejected, @"mixed v6 + non-SEIPDv2 v4 recipients must be rejected cleanly");
    XCTAssertNotNil(encErr, @"mixed recipient rejection must return NSError");

    // 2. Mixed v6 + v4 WITH SEIPDv2 support (RFC 9580 §5.1.2 & RFC 9980 A.2.4) uses all v6 PKESKs + SEIPDv2.
    err = nil;
    NSData *encMixedV2 = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[v6pubOnly, v4seipd2Pub] passphraseForKey:nil error:&err];
    XCTAssertNotNil(encMixedV2, @"mixed v6 + SEIPDv2-capable v4 recipients should encrypt via v6 PKESK + SEIPDv2: %@", err);
    NSData *decByV6 = [ObjectivePGP decrypt:encMixedV2 andVerifySignature:NO usingKeys:@[v6key] passphraseForKey:nil error:&err];
    XCTAssertEqualObjects(decByV6, msg, @"v6 recipient failed to decrypt mixed SEIPDv2 message: %@", err);
    NSData *decByV4 = [ObjectivePGP decrypt:encMixedV2 andVerifySignature:NO usingKeys:@[v4seipd2Sec] passphraseForKey:nil error:&err];
    XCTAssertEqualObjects(decByV4, msg, @"v4 SEIPDv2-capable recipient failed to decrypt mixed SEIPDv2 message: %@", err);
}

- (void)testReviewFixUnboundAndForgedBindingSubkeySignaturesRejected {
    PGPKey *alicePub = [self fixtureKey:@"a3_public_key.asc"];
    PGPPublicKeyPacket *pubPrim = (PGPPublicKeyPacket *)alicePub.publicKey.primaryKeyPacket;
    NSData *msg = [@"attacker forged subkey signature message" dataUsingEncoding:NSUTF8StringEncoding];

    NSData *attSecRaw = nil;
    NSData *attPubRaw = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmEd25519 secretKeyData:&attSecRaw error:nil];
    PGPPublicSubKeyPacket *attSubPub = [[PGPPublicSubKeyPacket alloc] init];
    attSubPub.version = 6;
    attSubPub.createDate = pubPrim.createDate;
    attSubPub.publicKeyAlgorithm = PGPPublicKeyAlgorithmEd25519;
    attSubPub.rawPublicKeyData = attPubRaw;

    PGPSecretKeyPacket *attSubSec = [[PGPSecretKeyPacket alloc] init];
    attSubSec.version = 6;
    attSubSec.createDate = pubPrim.createDate;
    attSubSec.publicKeyAlgorithm = PGPPublicKeyAlgorithmEd25519;
    attSubSec.rawPublicKeyData = attPubRaw;
    attSubSec.rawSecretKeyData = attSecRaw;
    attSubSec.s2kUsage = PGPS2KUsageNonEncrypted;

    PGPKey *attackerSigner = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[attSubSec]] publicKey:[[PGPPartialKey alloc] initWithPackets:@[attSubPub]]];
    NSError *err = nil;
    NSData *attSig = [ObjectivePGP sign:msg detached:YES usingKeys:@[attackerSigner] passphraseForKey:nil error:&err];
    XCTAssertNotNil(attSig, @"attacker sign failed: %@", err);

    PGPPartialSubKey *subNoBind = [[PGPPartialSubKey alloc] initWithPacket:attSubPub];
    PGPPartialKey *pubPartA = [[PGPPartialKey alloc] initWithPackets:@[pubPrim, attSubPub]];
    pubPartA.subKeys = @[subNoBind];
    PGPKey *aliceWithUnbound = [[PGPKey alloc] initWithSecretKey:nil publicKey:pubPartA];

    PGPSignaturePacket *forgedBind = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyBinding hashAlgorithm:PGPHashSHA256];
    forgedBind.version = 6;
    forgedBind.publicKeyAlgorithm = PGPPublicKeyAlgorithmEd25519;
    forgedBind.saltData = [PGPCryptoUtils randomData:16];
    forgedBind.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowSignData)]]
    ];
    forgedBind.unhashedSubpackets = @[];
    NSData *toSign = [forgedBind buildPGCDataToSignForType:PGPSignatureSubkeyBinding inputData:nil primaryKeyPacket:pubPrim subKeyPacket:attSubPub userID:nil error:nil];
    NSData *digest = [forgedBind computePGCDigestForDataToSign:toSign];
    forgedBind.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:attSecRaw algorithm:PGPPublicKeyAlgorithmEd25519 error:nil];
    forgedBind.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];
    XCTAssertEqual(forgedBind.rawSignatureData.length, (NSUInteger)64);

    PGPPartialSubKey *subForgedBind = [[PGPPartialSubKey alloc] initWithPacket:attSubPub];
    subForgedBind.bindingSignature = forgedBind;
    PGPPartialKey *pubPartB = [[PGPPartialKey alloc] initWithPackets:@[pubPrim, attSubPub]];
    pubPartB.subKeys = @[subForgedBind];
    PGPKey *aliceWithForged = [[PGPKey alloc] initWithSecretKey:nil publicKey:pubPartB];

    BOOL okA = YES, okB = YES, legitOK = NO;
    @try {
        okA = [ObjectivePGP verify:msg withSignature:attSig usingKeys:@[aliceWithUnbound] passphraseForKey:nil error:nil];
        okB = [ObjectivePGP verify:msg withSignature:attSig usingKeys:@[aliceWithForged] passphraseForKey:nil error:nil];
        NSData *legitMsg = [@"Testing\n" dataUsingEncoding:NSUTF8StringEncoding];
        legitOK = [ObjectivePGP verify:legitMsg withSignature:[self fixtureData:@"a3_detached_sig.asc"] usingKeys:@[alicePub] passphraseForKey:nil error:nil];
    } @catch (NSException *e) {
        XCTFail(@"exception during subkey authorization checks: %@", e);
    }
    XCTAssertFalse(okA, @"signature from unbound injected subkey must NOT verify");
    XCTAssertFalse(okB, @"signature from subkey with attacker-signed binding must NOT verify");
    XCTAssertTrue(legitOK, @"control: Alice primary signature still verifies");
}

- (void)testReviewFixUnsupportedPKESKEncryptReturnsErrorNotCrash {
    PGPKey *x25519Cert = [self fixtureKey:@"rfc9580_a3_public_key.asc"];
    for (PGPPartialSubKey *sub in x25519Cert.publicKey.subKeys) {
        ((PGPPublicKeyPacket *)sub.primaryKeyPacket).publicKeyAlgorithm = PGPPublicKeyAlgorithmX448;
    }
    NSData *msg = [@"x25519 encrypt target" dataUsingEncoding:NSUTF8StringEncoding];
    NSUInteger excCount = 0;
    NSData *out = nil;
    NSError *err = nil;
    @try {
        out = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[x25519Cert] passphraseForKey:nil error:&err];
    } @catch (NSException *e) {
        excCount++;
        XCTFail(@"PKESK exception: %@", e);
    }
    XCTAssertEqual(excCount, (NSUInteger)0, @"encrypt to X25519-only key must not raise NSAssert");
    XCTAssertNil(out);
    XCTAssertNotNil(err, @"unsupported encryption target must return NSError");

    PGPPublicKeyPacket *xSub = (PGPPublicKeyPacket *)x25519Cert.publicKey.subKeys.firstObject.primaryKeyPacket;
    PGPPublicKeyEncryptedSessionKeyPacket *pk = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    pk.publicKeyAlgorithm = PGPPublicKeyAlgorithmX448;
    NSUInteger exc2 = 0;
    BOOL directOK = NO;
    NSError *pkErr = nil;
    @try {
        directOK = [pk encrypt:xSub sessionKeyData:[PGPCryptoUtils randomData:32] sessionKeyAlgorithm:PGPSymmetricAES256 error:&pkErr];
    } @catch (NSException *e) {
        exc2++;
    }
    XCTAssertEqual(exc2, (NSUInteger)0, @"direct PKESK encrypt with alg 25 must not hit NSAssert(NO)");
    XCTAssertFalse(directOK);
    XCTAssertNotNil(pkErr);
}

- (void)testReviewFixMLKEMBindingUnderClassicEdDSAPrimary {
    PGPKey *legacySec = [ObjectivePGP readKeysFromData:[NSData dataWithContentsOfFile:[[PGPTestUtils filesBundle] pathForResource:@"ecc-curve25519-sec1" ofType:@"asc"]] error:nil].firstObject;
    PGPKey *legacyPub = [ObjectivePGP readKeysFromData:[NSData dataWithContentsOfFile:[[PGPTestUtils filesBundle] pathForResource:@"ecc-curve25519-pub1" ofType:@"asc"]] error:nil].firstObject;
    XCTAssertNotNil(legacySec);
    XCTAssertNotNil(legacyPub);
    XCTAssertEqual(((PGPPublicKeyPacket *)legacySec.secretKey.primaryKeyPacket).publicKeyAlgorithm, PGPPublicKeyAlgorithmEdDSA);

    NSData *subSecRaw = nil;
    NSData *subPubRaw = [PGPCompositeKEM generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 secretKeyData:&subSecRaw error:nil];
    XCTAssertNotNil(subPubRaw);

    PGPPublicSubKeyPacket *pubSub = [[PGPPublicSubKeyPacket alloc] init];
    pubSub.version = 4;
    pubSub.createDate = [NSDate date];
    pubSub.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLKEM768_X25519;
    pubSub.rawPublicKeyData = subPubRaw;

    PGPKey *signerKey = [[PGPKey alloc] initWithSecretKey:legacySec.secretKey publicKey:legacyPub.publicKey];

    PGPSignaturePacket *bind = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyBinding hashAlgorithm:PGPHashSHA256];
    bind.version = 4;
    bind.publicKeyAlgorithm = PGPPublicKeyAlgorithmEdDSA;
    bind.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowEncryptStorage), @(PGPSignatureFlagAllowEncryptCommunications)]]
    ];
    bind.unhashedSubpackets = @[];

    PGPPartialKey *subPubPartial = [[PGPPartialKey alloc] initWithPackets:@[pubSub]];
    [subPubPartial setValue:pubSub forKey:@"primaryKeyPacket"];
    PGPKey *subKeyWrapper = [[PGPKey alloc] initWithSecretKey:nil publicKey:subPubPartial];
    NSError *err = nil;
    BOOL signOK = [bind signData:nil withKey:signerKey subKey:subKeyWrapper passphrase:nil userID:nil error:&err];
    XCTAssertTrue(signOK, @"classic EdDSA primary signing ML-KEM binding failed: %@", err);

    BOOL verifyOK = [bind verifyKeyBindingSignatureWithPrimaryKeyPacket:(PGPPublicKeyPacket *)legacyPub.publicKey.primaryKeyPacket subKeyPacket:pubSub];
    XCTAssertTrue(verifyOK, @"ML-KEM subkey binding signed by classic EdDSA(22) primary must verify (currently gated on rawSignatureData)");
}

- (void)testReviewFixLockedKeysRequirePassphraseBeforeReimport {
    NSData *msg = [@"locked key signing gate" dataUsingEncoding:NSUTF8StringEncoding];
    NSError *err = nil;

    PGPKey *v6locked = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"LockedV6 <lv@pqc.example>" hashAlgorithm:PGPHashSHA256 passphrase:@"secret-pw" error:&err];
    XCTAssertNotNil(v6locked);
    PGPKey *v4locked = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"LockedV4 <lv4@pqc.example>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:@"secret-pw" error:&err];
    XCTAssertNotNil(v4locked);

    for (PGPKey *k in @[v6locked, v4locked]) {
        if (!k) { continue; }
        NSError *nilPassErr = nil, *wrongPassErr = nil, *goodPassErr = nil, *expErr = nil, *unErr = nil;
        NSData *nilPassSig = nil, *wrongPassSig = nil, *goodSig = nil;
        @try {
            nilPassSig = [ObjectivePGP sign:msg detached:YES usingKeys:@[k] passphraseForKey:nil error:&nilPassErr];
            wrongPassSig = [ObjectivePGP sign:msg detached:YES usingKeys:@[k] passphraseForKey:^NSString *(PGPKey *key) { return @"wrong-pass"; } error:&wrongPassErr];
            goodSig = [ObjectivePGP sign:msg detached:YES usingKeys:@[k] passphraseForKey:^NSString *(PGPKey *key) { return @"secret-pw"; } error:&goodPassErr];
        } @catch (NSException *e) {
            XCTFail(@"exception during locked key sign attempts: %@", e);
        }
        XCTAssertNil(nilPassSig, @"freshly generated passphrase-locked key must NOT sign with nil passphrase");
        XCTAssertNil(wrongPassSig, @"freshly generated passphrase-locked key must NOT sign with wrong passphrase");
        XCTAssertNotNil(goodSig, @"locked key must sign with correct passphrase: %@", goodPassErr);

        NSData *secExp = [k export:PGPKeyTypeSecret error:&expErr];
        XCTAssertNotNil(secExp, @"locked secret export failed after clearing plaintext: %@", expErr);
        PGPKey *reSec = secExp ? [ObjectivePGP readKeysFromData:secExp error:&expErr].firstObject : nil;
        XCTAssertNotNil(reSec, @"reimport locked secret failed: %@", expErr);
        PGPKey *unlocked = reSec ? [reSec decryptedWithPassphrase:@"secret-pw" error:&unErr] : nil;
        XCTAssertNotNil(unlocked, @"unlock reimported locked key failed: %@", unErr);
        XCTAssertNotNil(k.publicKey);
        NSData *pubExp = [k export:PGPKeyTypePublic error:nil];
        PGPKey *pubOnly = pubExp ? [ObjectivePGP readKeysFromData:pubExp error:nil].firstObject : nil;
        if (goodSig && pubOnly) {
            XCTAssertTrue([ObjectivePGP verify:msg withSignature:goodSig usingKeys:@[pubOnly] passphraseForKey:nil error:nil], @"good-passphrase signature failed verify");
        }
    }
}

- (void)testReviewFixArgon2ResourceBoundsAndS2KUnknownCipher {
    PGPS2K *s2k = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierArgon2 hashAlgorithm:PGPHashSHA512];
    [s2k setValue:@12 forKey:@"argon2EncodedMemory"];
    [s2k setValue:@255 forKey:@"argon2Iterations"];
    NSData *k = [s2k produceSessionKeyWithPassphrase:@"pw" symmetricAlgorithm:PGPSymmetricAES256];
    XCTAssertNil(k, @"Argon2 with t=255 must be rejected by resource bounds");

    PGPS2K *iterS2K = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierIteratedAndSalted hashAlgorithm:PGPHashSHA256];
    NSUInteger exc = 0;
    NSData *badKey = nil;
    @try {
        badKey = [iterS2K produceSessionKeyWithPassphrase:@"pw" symmetricAlgorithm:(PGPSymmetricAlgorithm)99];
    } @catch (NSException *e) {
        exc++;
    }
    XCTAssertEqual(exc, (NSUInteger)0, @"unknown cipher in S2K must not NSAssert");
    XCTAssertNil(badKey);
}

- (void)testReviewFixSEIPDv2IndeterminateCompressedNoInfiniteLoop {
    NSMutableData *d = [NSMutableData data];
    uint8_t hdr = 0xAF;
    [d appendBytes:&hdr length:1];
    uint8_t body[20] = {0};
    body[0] = 0;
    [d appendBytes:body length:sizeof(body)];

    PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *pkt = [[PGPSymmetricallyEncryptedIntegrityProtectedDataPacket alloc] init];
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSUInteger count = 0;
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        count = [[pkt readPacketsFromData:d offset:0 mdcLength:nil] count];
        dispatch_semaphore_signal(sem);
    });
    long res = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)));
    XCTAssertEqual(res, 0L, @"readPacketsFromData on v2/indeterminate compressed packet timed out (infinite loop)");
    (void)count;
}

- (void)testReviewFixV4PQCVersionAndRoleRestrictions {
    NSMutableData *v4Alg30Key = [NSMutableData data];
    uint8_t hdr[6] = {4, 0, 0, 0, 0, 30};
    [v4Alg30Key appendBytes:hdr length:6];
    [v4Alg30Key appendData:[NSMutableData dataWithLength:1984]];
    NSError *err = nil;
    PGPPublicKeyPacket *pubP = [[PGPPublicKeyPacket alloc] init];
    (void)[pubP parsePacketBody:v4Alg30Key error:&err];
    XCTAssertNotNil(err, @"v4 public key with alg 30 must be rejected at parse");

    NSMutableData *v4PrimaryAlg35 = [NSMutableData data];
    uint8_t hdr35[6] = {4, 0, 0, 0, 0, 35};
    [v4PrimaryAlg35 appendBytes:hdr35 length:6];
    [v4PrimaryAlg35 appendData:[NSMutableData dataWithLength:1216]];
    err = nil;
    PGPPublicKeyPacket *primP = [[PGPPublicKeyPacket alloc] init];
    (void)[primP parsePacketBody:v4PrimaryAlg35 error:&err];
    XCTAssertNotNil(err, @"ID 35 on v4 primary (tag 6) key packet must be rejected");

    err = nil;
    PGPPublicSubKeyPacket *subP = [[PGPPublicSubKeyPacket alloc] init];
    (void)[subP parsePacketBody:v4PrimaryAlg35 error:&err];
    XCTAssertNil(err, @"ID 35 on v4 subkey packet (tag 14) must be accepted");

    NSMutableData *v4Sig30 = [NSMutableData data];
    uint8_t sigHdr[12] = {4, 0, 30, 8, 0, 0, 0, 0, 0, 0, 0, 0};
    [v4Sig30 appendBytes:sigHdr length:12];
    [v4Sig30 appendData:[NSMutableData dataWithLength:3373]];
    err = nil;
    PGPSignaturePacket *sigP = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    (void)[sigP parsePacketBody:v4Sig30 error:&err];
    XCTAssertNotNil(err, @"v4 signature with PQC composite alg 30 must be rejected at parse");
}

- (void)testReviewFixArgon2UnderUsage254OnV4Rejected {
    NSMutableData *body = [NSMutableData data];
    uint8_t hdr[6] = {4, 0, 0, 0, 0, 35};
    [body appendBytes:hdr length:6];
    [body appendData:[NSMutableData dataWithLength:1216]];
    uint8_t usage254 = 254, sym = 9;
    [body appendBytes:&usage254 length:1];
    [body appendBytes:&sym length:1];
    NSData *argon2Spec = [self hexData:@"045d6fd71c9e096d1eb6917b6e6e1eecae010415"];
    [body appendData:argon2Spec];
    [body appendData:[NSMutableData dataWithLength:16]];
    [body appendData:[NSMutableData dataWithLength:32]];

    NSError *err = nil;
    PGPSecretKeyPacket *sec = [[PGPSecretKeyPacket alloc] init];
    (void)[sec parsePacketBody:body error:&err];
    XCTAssertNotNil(err, @"Argon2 S2K with usage 254 on v4 key must be rejected");
}

- (void)testReviewFixMalformedV6CipherAndSKESKOrderRegression {

    NSMutableData *pubBody = [NSMutableData data];
    uint8_t b[10] = {6, 0, 0, 0, 0, 27, 0, 0, 0, 32};
    [pubBody appendBytes:b length:10];
    [pubBody appendData:[NSMutableData dataWithLength:32]];

    NSData *argon2Spec = [self hexData:@"045d6fd71c9e096d1eb6917b6e6e1eecae010415"];
    NSMutableData *m1 = [NSMutableData dataWithData:pubBody];
    uint8_t u253 = 253, pc1 = 38, sym99 = 99, aead2 = 2, s2kLen = 20;
    uint8_t nonce15[15] = {0};
    [m1 appendBytes:&u253 length:1];
    [m1 appendBytes:&pc1 length:1];
    [m1 appendBytes:&sym99 length:1];
    [m1 appendBytes:&aead2 length:1];
    [m1 appendBytes:&s2kLen length:1];
    [m1 appendData:argon2Spec];
    [m1 appendBytes:nonce15 length:15];
    [m1 appendData:[NSMutableData dataWithLength:48]];

    NSError *e1 = nil;
    PGPSecretKeyPacket *sec1 = [[PGPSecretKeyPacket alloc] init];
    (void)[sec1 parsePacketBody:m1 error:&e1];
    XCTAssertNotNil(e1, @"v6 S2K 253 with unknown cipher 99 must be rejected at parse");
    NSUInteger exc1 = 0;
    @try {
        (void)[sec1 decryptedWithPassphrase:@"pw" error:nil];
    } @catch (NSException *e) {
        exc1++;
    }
    XCTAssertEqual(exc1, (NSUInteger)0, @"decrypting malformed v6 key must not throw NSRangeException");

    NSMutableData *m2 = [NSMutableData dataWithData:pubBody];
    uint8_t u254 = 254, iterLen = 11, spec3 = 3, cnt = 96, sym9 = 9;
    uint8_t salt8[8] = {1,2,3,4,5,6,7,8};
    uint8_t iv16[16] = {0};
    uint8_t pc2 = (uint8_t)(2 + 11 + 16);
    [m2 appendBytes:&u254 length:1];
    [m2 appendBytes:&pc2 length:1];
    [m2 appendBytes:&sym9 length:1];
    [m2 appendBytes:&iterLen length:1];
    [m2 appendBytes:&spec3 length:1];
    uint8_t hash8 = 8;
    [m2 appendBytes:&hash8 length:1];
    [m2 appendBytes:salt8 length:8];
    [m2 appendBytes:&cnt length:1];
    [m2 appendBytes:iv16 length:16];
    NSError *e2 = nil;
    PGPSecretKeyPacket *sec2 = [[PGPSecretKeyPacket alloc] init];
    (void)[sec2 parsePacketBody:m2 error:&e2];
    XCTAssertNotNil(e2, @"v6 usage 254 with zero ciphertext bytes must be rejected at parse");

    NSData *symFixture = [NSData dataWithContentsOfFile:[[PGPTestUtils filesBundle] pathForResource:@"symmetric-message1" ofType:@"gpg"]];
    NSData *symBin = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:symFixture error:nil].firstObject ?: symFixture;
    PGPPacket *skesk = nil;
    for (PGPPacket *p in [ObjectivePGP readPacketsFromData:symBin]) {
        if (p.tag == PGPSymetricKeyEncryptedSessionKeyPacketTag) { skesk = p; break; }
    }
    XCTAssertNotNil(skesk, @"expected SKESK packet in symmetric-message1.gpg");

    PGPKey *a2Sec = [self fixtureKey:@"a2_secret_key.asc"];
    PGPKey *a2Pub = [self fixtureKey:@"a2_public_key.asc"];
    PGPPublicKeyPacket *mlkemEnc = (PGPPublicKeyPacket *)[a2Pub.publicKey encryptionKeyPacket:nil];
    XCTAssertNotNil(mlkemEnc);

    NSData *payload = [@"SKESK before PKESK recovery payload" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *sessionKey = [PGPCryptoUtils randomData:32];
    PGPPublicKeyEncryptedSessionKeyPacket *pkESK = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    NSError *pkErr = nil;
    BOOL pkOK = [pkESK encrypt:mlkemEnc sessionKeyData:sessionKey sessionKeyAlgorithm:PGPSymmetricAES256 error:&pkErr];
    XCTAssertTrue(pkOK, @"PKESK encrypt failed: %@", pkErr);

    PGPLiteralPacket *lit = [PGPLiteralPacket literalPacket:PGPLiteralPacketBinary withData:payload];
    NSData *seipdPlain = [lit export:nil];
    PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *seipd = [[PGPSymmetricallyEncryptedIntegrityProtectedDataPacket alloc] init];
    BOOL sOK = [seipd encrypt:seipdPlain symmetricAlgorithm:PGPSymmetricAES256 sessionKeyData:sessionKey error:&pkErr];
    XCTAssertTrue(sOK);

    NSMutableData *combined = [NSMutableData data];
    [combined appendData:[skesk export:nil]];
    [combined appendData:[pkESK export:nil]];
    [combined appendData:[seipd export:nil]];

    NSError *decErr = nil;
    NSData *dec = [ObjectivePGP decrypt:combined andVerifySignature:NO usingKeys:@[a2Sec] passphraseForKey:^NSString *(PGPKey *k) { return @"wrong-skesk-password"; } error:&decErr];
    XCTAssertEqualObjects(dec, payload, @"PKESK after SKESK must still decrypt message (SKESK bad password must not block PKESK): %@", decErr);
}

- (PGPSignaturePacket *)makeSignedV6KeySignatureOfType:(PGPSignatureType)type hashAlg:(PGPHashAlgorithm)hashAlg pubAlg:(PGPPublicKeyAlgorithm)pubAlg signerSecRaw:(NSData *)signerSec primaryPacket:(PGPPublicKeyPacket *)primary subPacket:(nullable PGPPublicKeyPacket *)sub userID:(nullable NSString *)userID hashed:(NSArray<PGPSignatureSubpacket *> *)hashed {
    PGPSignaturePacket *s = [PGPSignaturePacket signaturePacket:type hashAlgorithm:hashAlg];
    s.version = 6;
    s.publicKeyAlgorithm = pubAlg;
    NSUInteger saltLen = (NSUInteger)[PGPCryptoUtils hashSizeOfHashAlhorithm:hashAlg] / 2;
    s.saltData = [PGPCryptoUtils randomData:saltLen];
    s.hashedSubpackets = hashed;
    s.unhashedSubpackets = @[];
    NSError *err = nil;
    NSData *toSign = [s buildPGCDataToSignForType:type inputData:nil primaryKeyPacket:primary subKeyPacket:sub userID:userID error:&err];
    NSData *digest = [s computePGCDigestForDataToSign:toSign];
    s.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:signerSec algorithm:pubAlg error:&err];
    s.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];
    XCTAssertNotNil(s.rawSignatureData, @"test key-sig sign failed: %@", err);
    return s;
}

- (void)testR1SigningSubkeyRequiresEmbeddedPrimaryKeyBinding {
    PGPKey *aliceSec = [self fixtureKey:@"a3_secret_key.asc"];
    PGPKey *alicePub = [self fixtureKey:@"a3_public_key.asc"];
    PGPPublicKeyPacket *alicePubPrim = (PGPPublicKeyPacket *)alicePub.publicKey.primaryKeyPacket;
    PGPSecretKeyPacket *aliceSecPrim = (PGPSecretKeyPacket *)aliceSec.secretKey.primaryKeyPacket;

    NSError *err = nil;
    NSData *victimSecRaw = nil;
    NSData *victimPubRaw = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmEd25519 secretKeyData:&victimSecRaw error:&err];
    XCTAssertNotNil(victimPubRaw);

    PGPPublicSubKeyPacket *subPub = [[PGPPublicSubKeyPacket alloc] init];
    subPub.version = 6;
    subPub.createDate = alicePubPrim.createDate;
    subPub.publicKeyAlgorithm = PGPPublicKeyAlgorithmEd25519;
    subPub.rawPublicKeyData = victimPubRaw;

    PGPSecretKeyPacket *subSec = [[PGPSecretKeyPacket alloc] init];
    subSec.version = 6;
    subSec.createDate = subPub.createDate;
    subSec.publicKeyAlgorithm = PGPPublicKeyAlgorithmEd25519;
    subSec.rawPublicKeyData = victimPubRaw;
    subSec.rawSecretKeyData = victimSecRaw;
    subSec.s2kUsage = PGPS2KUsageNonEncrypted;

    PGPKey *victimSigner = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[subSec]] publicKey:[[PGPPartialKey alloc] initWithPackets:@[subPub]]];
    NSData *msg = [@"victim subkey signed message" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *victimSig = [ObjectivePGP sign:msg detached:YES usingKeys:@[victimSigner] passphraseForKey:nil error:&err];
    XCTAssertNotNil(victimSig, @"victim sign failed: %@", err);

    PGPSignatureSubpacket *creationSub = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]];
    PGPSignatureSubpacket *signFlags = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowSignData)]];

    PGPSignaturePacket *inner19 = [self makeSignedV6KeySignatureOfType:PGPSignaturePrimaryKeyBinding hashAlg:PGPHashSHA256 pubAlg:PGPPublicKeyAlgorithmEd25519 signerSecRaw:victimSecRaw primaryPacket:alicePubPrim subPacket:subPub userID:nil hashed:@[creationSub]];
    XCTAssertEqual(inner19.type, PGPSignaturePrimaryKeyBinding);
    PGPSignatureSubpacketEmbeddedSignature *embVal = [[PGPSignatureSubpacketEmbeddedSignature alloc] initWithSignature:inner19];
    PGPSignatureSubpacket *embSub = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeEmbeddedSignature andValue:embVal];

    PGPSignaturePacket *goodOuter = [self makeSignedV6KeySignatureOfType:PGPSignatureSubkeyBinding hashAlg:PGPHashSHA256 pubAlg:aliceSecPrim.publicKeyAlgorithm signerSecRaw:aliceSecPrim.rawSecretKeyData primaryPacket:alicePubPrim subPacket:subPub userID:nil hashed:@[creationSub, signFlags, embSub]];

    NSMutableData *legitCertData = [[alicePub export:PGPKeyTypePublic error:nil] mutableCopy];
    [legitCertData appendData:[subPub export:&err]];
    [legitCertData appendData:[goodOuter export:&err]];
    PGPKey *legitKey = [ObjectivePGP readKeysFromData:legitCertData error:&err].firstObject;
    XCTAssertNotNil(legitKey, @"legit cert import failed: %@", err);
    BOOL legitOK = [ObjectivePGP verify:msg withSignature:victimSig usingKeys:@[legitKey] passphraseForKey:nil error:nil];
    XCTAssertTrue(legitOK, @"positive control failed: valid 0x18 with hashed embedded 0x19 must verify victim signature");

    PGPSignaturePacket *noEmbOuter = [self makeSignedV6KeySignatureOfType:PGPSignatureSubkeyBinding hashAlg:PGPHashSHA256 pubAlg:aliceSecPrim.publicKeyAlgorithm signerSecRaw:aliceSecPrim.rawSecretKeyData primaryPacket:alicePubPrim subPacket:subPub userID:nil hashed:@[creationSub, signFlags]];
    NSMutableData *noEmbCert = [[alicePub export:PGPKeyTypePublic error:nil] mutableCopy];
    [noEmbCert appendData:[subPub export:&err]];
    [noEmbCert appendData:[noEmbOuter export:&err]];
    PGPKey *noEmbKey = [ObjectivePGP readKeysFromData:noEmbCert error:nil].firstObject;

    PGPSignaturePacket *unhashedEmbOuter = [self makeSignedV6KeySignatureOfType:PGPSignatureSubkeyBinding hashAlg:PGPHashSHA256 pubAlg:aliceSecPrim.publicKeyAlgorithm signerSecRaw:aliceSecPrim.rawSecretKeyData primaryPacket:alicePubPrim subPacket:subPub userID:nil hashed:@[creationSub, signFlags]];
    unhashedEmbOuter.unhashedSubpackets = @[embSub];
    NSMutableData *unhashedCert = [[alicePub export:PGPKeyTypePublic error:nil] mutableCopy];
    [unhashedCert appendData:[subPub export:&err]];
    [unhashedCert appendData:[unhashedEmbOuter export:&err]];
    PGPKey *unhashedEmbKey = [ObjectivePGP readKeysFromData:unhashedCert error:nil].firstObject;

    PGPSignaturePacket *badInner = [self makeSignedV6KeySignatureOfType:PGPSignaturePrimaryKeyBinding hashAlg:PGPHashSHA256 pubAlg:PGPPublicKeyAlgorithmEd25519 signerSecRaw:victimSecRaw primaryPacket:alicePubPrim subPacket:subPub userID:nil hashed:@[creationSub]];
    badInner.rawSignatureData = [PGPPQCSignatures signDataDigest:[badInner computePGCDigestForDataToSign:[badInner buildPGCDataToSignForType:PGPSignaturePrimaryKeyBinding inputData:nil primaryKeyPacket:alicePubPrim subKeyPacket:subPub userID:nil error:nil]] secretKeyData:[aliceSecPrim.rawSecretKeyData subdataWithRange:NSMakeRange(0, 32)] algorithm:PGPPublicKeyAlgorithmEd25519 error:nil];
    PGPSignatureSubpacket *badEmbSub = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeEmbeddedSignature andValue:[[PGPSignatureSubpacketEmbeddedSignature alloc] initWithSignature:badInner]];
    PGPSignaturePacket *badEmbOuter = [self makeSignedV6KeySignatureOfType:PGPSignatureSubkeyBinding hashAlg:PGPHashSHA256 pubAlg:aliceSecPrim.publicKeyAlgorithm signerSecRaw:aliceSecPrim.rawSecretKeyData primaryPacket:alicePubPrim subPacket:subPub userID:nil hashed:@[creationSub, signFlags, badEmbSub]];
    NSMutableData *badInnerCert = [[alicePub export:PGPKeyTypePublic error:nil] mutableCopy];
    [badInnerCert appendData:[subPub export:&err]];
    [badInnerCert appendData:[badEmbOuter export:&err]];
    PGPKey *badInnerKey = [ObjectivePGP readKeysFromData:badInnerCert error:nil].firstObject;

    PGPKey *attackerKey = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"Attacker <att@example.com>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:nil];
    PGPSecretKeyPacket *attSecPrim = (PGPSecretKeyPacket *)attackerKey.secretKey.primaryKeyPacket;
    PGPPublicKeyPacket *attPubPrim = (PGPPublicKeyPacket *)attackerKey.publicKey.primaryKeyPacket;
    PGPSignaturePacket *replayEmbOuter = [self makeSignedV6KeySignatureOfType:PGPSignatureSubkeyBinding hashAlg:PGPHashSHA256 pubAlg:attSecPrim.publicKeyAlgorithm signerSecRaw:attSecPrim.rawSecretKeyData primaryPacket:attPubPrim subPacket:subPub userID:nil hashed:@[creationSub, signFlags, embSub]];
    NSMutableData *adoptCertData = [[attackerKey export:PGPKeyTypePublic error:nil] mutableCopy];
    [adoptCertData appendData:[subPub export:&err]];
    [adoptCertData appendData:[replayEmbOuter export:&err]];
    PGPKey *adoptKey = [ObjectivePGP readKeysFromData:adoptCertData error:nil].firstObject;

    XCTAssertNotNil(noEmbKey);
    XCTAssertNotNil(unhashedEmbKey);
    XCTAssertNotNil(badInnerKey);
    XCTAssertNotNil(adoptKey);
    XCTAssertFalse([ObjectivePGP verify:msg withSignature:victimSig usingKeys:@[noEmbKey] passphraseForKey:nil error:nil], @"missing embedded 0x19 on signing subkey must be rejected");
    XCTAssertTrue([ObjectivePGP verify:msg withSignature:victimSig usingKeys:@[unhashedEmbKey] passphraseForKey:nil error:nil], @"RFC 9580 §5.2.3.27 permits valid self-authenticating 0x19 back-signature in unhashed subpackets");
    XCTAssertFalse([ObjectivePGP verify:msg withSignature:victimSig usingKeys:@[badInnerKey] passphraseForKey:nil error:nil], @"0x19 not signed by subkey must be rejected");
    XCTAssertFalse([ObjectivePGP verify:msg withSignature:victimSig usingKeys:@[adoptKey] passphraseForKey:nil error:nil], @"attacker-adopted subkey with replayed 0x19 bound to another primary must be rejected");
}

- (void)testR1PrimaryWithoutSignFlagDoesNotVerifyDataSignature {
    PGPKey *secA = [self fixtureKey:@"a1_secret_key.asc"];
    PGPKey *pubA = [self fixtureKey:@"a1_public_key.asc"];
    NSData *msg = [@"certify-only primary must not verify data" dataUsingEncoding:NSUTF8StringEncoding];
    NSError *err = nil;
    NSData *sigData = [ObjectivePGP sign:msg detached:YES usingKeys:@[secA] passphraseForKey:nil error:&err];
    XCTAssertNotNil(sigData);
    XCTAssertTrue([ObjectivePGP verify:msg withSignature:sigData usingKeys:@[pubA] passphraseForKey:nil error:nil], @"control signature should verify initially");

    PGPKey *modPub = [ObjectivePGP readKeysFromData:[pubA export:PGPKeyTypePublic error:nil] error:nil].firstObject;
    PGPSignaturePacket *ds = nil;
    for (PGPSignaturePacket *s in modPub.publicKey.directSignatures) {
        if (s.type == PGPSignatureDirectlyOnKey) { ds = s; break; }
    }
    XCTAssertNotNil(ds);
    for (PGPSignatureSubpacket *sp in ds.hashedSubpackets) {
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeKeyFlags) {
            sp.value = @[@(PGPSignatureFlagAllowCertifyOtherKeys)];
        }
    }

    NSData *toSign = [ds buildPGCDataToSignForType:PGPSignatureDirectlyOnKey inputData:nil primaryKeyPacket:(PGPPublicKeyPacket *)modPub.publicKey.primaryKeyPacket subKeyPacket:nil userID:nil error:nil];
    NSData *digest = [ds computePGCDigestForDataToSign:toSign];
    NSData *primRawSec = ((PGPSecretKeyPacket *)secA.secretKey.primaryKeyPacket).rawSecretKeyData;
    ds.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:primRawSec algorithm:PGPPublicKeyAlgorithmEd25519 error:nil];
    ds.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];

    NSData *modExport = [modPub export:PGPKeyTypePublic error:nil];
    PGPKey *modReimport = [ObjectivePGP readKeysFromData:modExport error:nil].firstObject;
    XCTAssertNotNil(modReimport);
    PGPSignaturePacket *reMeta = [modReimport.publicKey keyMetadataSignature];
    XCTAssertNotNil(reMeta);
    XCTAssertFalse(reMeta.canBeUsedToSign, @"modified direct-key self-sig must set canBeUsedToSign=NO");
    XCTAssertFalse([ObjectivePGP verify:msg withSignature:sigData usingKeys:@[modReimport] passphraseForKey:nil error:nil], @"certify-only primary data signature must NOT verify");
}

- (void)testR1MisalignedESKAndSEIPDVersionsDiscarded {
    PGPKey *a2Sec = [self fixtureKey:@"a2_secret_key.asc"];
    PGPKey *a2Pub = [self fixtureKey:@"a2_public_key.asc"];
    PGPPublicKeyPacket *mlkemV4 = (PGPPublicKeyPacket *)[a2Pub.publicKey encryptionKeyPacket:nil];
    XCTAssertNotNil(mlkemV4);

    NSData *sessionKey = [PGPCryptoUtils randomData:32];
    PGPPublicKeyEncryptedSessionKeyPacket *pk3 = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    NSError *err = nil;
    XCTAssertTrue([pk3 encrypt:mlkemV4 sessionKeyData:sessionKey sessionKeyAlgorithm:PGPSymmetricAES256 error:&err]);
    XCTAssertEqual(pk3.version, (UInt8)3);

    NSData *payload = [@"misaligned ESK payload" dataUsingEncoding:NSUTF8StringEncoding];
    PGPLiteralPacket *lit = [PGPLiteralPacket literalPacket:PGPLiteralPacketBinary withData:payload];
    NSData *litData = [lit export:nil];

    PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *se2 = [[PGPSymmetricallyEncryptedIntegrityProtectedDataPacket alloc] init];
    XCTAssertTrue([se2 encryptV2WithData:litData symmetricAlgorithm:PGPSymmetricAES256 sessionKeyData:sessionKey error:&err]);

    NSMutableData *m1 = [[pk3 export:nil] mutableCopy];
    [m1 appendData:[se2 export:nil]];
    NSData *d1 = [ObjectivePGP decrypt:m1 andVerifySignature:NO usingKeys:@[a2Sec] passphraseForKey:nil error:&err];
    XCTAssertNil(d1, @"v3 PKESK before SEIPDv2 must be discarded (RFC 9580 §10.3.2.1), not decrypted");

    uint8_t skb[6] = {0xC3, 4, 4, 9, 0, 8};
    PGPS2K *simpleS2K = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierSimple hashAlgorithm:PGPHashSHA256];
    NSData *psk = [simpleS2K produceSessionKeyWithPassphrase:@"pw" symmetricAlgorithm:PGPSymmetricAES256];
    PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *se2psk = [[PGPSymmetricallyEncryptedIntegrityProtectedDataPacket alloc] init];
    XCTAssertTrue([se2psk encryptV2WithData:litData symmetricAlgorithm:PGPSymmetricAES256 sessionKeyData:psk error:&err]);
    NSMutableData *m2 = [NSMutableData dataWithBytes:skb length:6];
    [m2 appendData:[se2psk export:nil]];
    NSData *d2 = [ObjectivePGP decrypt:m2 andVerifySignature:NO usingKeys:@[] passphraseForKey:^NSString *(PGPKey *k) { return @"pw"; } error:&err];
    XCTAssertNil(d2, @"v4 SKESK before SEIPDv2 must be discarded (RFC 9580 §10.3.2.1), not decrypted");

    PGPKey *a1Sec = [self fixtureKey:@"a1_secret_key.asc"];
    PGPKey *a1Pub = [self fixtureKey:@"a1_public_key.asc"];
    PGPPublicKeyPacket *mlkemV6 = (PGPPublicKeyPacket *)[a1Pub.publicKey encryptionKeyPacket:nil];
    XCTAssertEqual(mlkemV6.version, (UInt8)6);
    PGPPublicKeyEncryptedSessionKeyPacket *pk6 = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    XCTAssertTrue([pk6 encrypt:mlkemV6 sessionKeyData:sessionKey sessionKeyAlgorithm:PGPSymmetricAES256 error:&err]);
    PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *se2v6 = [[PGPSymmetricallyEncryptedIntegrityProtectedDataPacket alloc] init];
    XCTAssertTrue([se2v6 encryptV2WithData:litData symmetricAlgorithm:PGPSymmetricAES256 sessionKeyData:sessionKey error:&err]);

    NSMutableData *m3 = [NSMutableData dataWithBytes:skb length:6];
    [m3 appendData:[pk6 export:nil]];
    [m3 appendData:[se2v6 export:nil]];
    NSError *m3Err = nil;
    NSData *d3 = [ObjectivePGP decrypt:m3 andVerifySignature:NO usingKeys:@[a1Sec] passphraseForKey:^NSString *(PGPKey *k) { return k == nil ? @"pw" : nil; } error:&m3Err];
    XCTAssertEqualObjects(d3, payload, @"aligned v6 PKESK must still work while misaligned v4 SKESK is discarded: %@", m3Err);
}

- (void)testR1EncryptionDoesNotSilentlyDropUnencryptableRecipients {
    NSError *err = nil;
    PGPKey *v6key = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"GoodV6 <g@pqc.example>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    PGPKey *goodV6Pub = [ObjectivePGP readKeysFromData:[v6key export:PGPKeyTypePublic error:nil] error:nil].firstObject;
    PGPKey *badV4Pub = [ObjectivePGP readKeysFromData:[self fixtureData:@"a2_public_key.asc"] error:nil].firstObject;
    PGPKey *xOnlyPub = [self fixtureKey:@"rfc9580_a3_public_key.asc"];
    for (PGPPartialSubKey *sub in xOnlyPub.publicKey.subKeys) {
        ((PGPPublicKeyPacket *)sub.primaryKeyPacket).publicKeyAlgorithm = PGPPublicKeyAlgorithmX448;
    }
    NSData *msg = [@"never drop recipient silently" dataUsingEncoding:NSUTF8StringEncoding];

    XCTAssertTrue([ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[goodV6Pub] passphraseForKey:nil error:nil].length > 0, @"single valid recipient control failed");

    PGPSignaturePacket *bSig = badV4Pub.publicKey.subKeys.firstObject.bindingSignature;
    bSig.signedHashValueData = [NSMutableData dataWithLength:2];
    err = nil;
    NSData *out1 = nil;
    @try { out1 = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[goodV6Pub, badV4Pub] passphraseForKey:nil error:&err]; } @catch (NSException *e) { XCTFail(@"exception %@", e); }
    XCTAssertNil(out1, @"recipient with invalid ML-KEM binding must not be silently dropped");
    XCTAssertNotNil(err);

    err = nil;
    NSData *out2 = nil;
    @try { out2 = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[goodV6Pub, xOnlyPub] passphraseForKey:nil error:&err]; } @catch (NSException *e) { XCTFail(@"exception %@", e); }
    XCTAssertNil(out2, @"X25519-only recipient must not be silently dropped from multi-recipient encryption");
    XCTAssertNotNil(err);
}

- (void)testR1V4MLKEMNonAESFirstCipherPreferenceStillEncrypts {
    for (NSArray *pref in @[@[@10, @9], @[@3, @9], @[@2, @9]]) {
        PGPKey *secKey = [self fixtureKey:@"a2_secret_key.asc"];
        PGPKey *pubCopy = [ObjectivePGP readKeysFromData:[self fixtureData:@"a2_public_key.asc"] error:nil].firstObject;
        PGPSignaturePacket *cert = pubCopy.publicKey.primaryUserSelfCertificate;
        BOOL had = NO;
        for (PGPSignatureSubpacket *sp in cert.hashedSubpackets) {
            if ((sp.type & 0x7F) == PGPSignatureSubpacketTypePreferredSymetricAlgorithm) {
                had = YES;
                sp.value = pref;
            }
        }
        if (!had) {
            cert.hashedSubpackets = [cert.hashedSubpackets arrayByAddingObject:[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePreferredSymetricAlgorithm andValue:pref]];
        }

        PGPKey *signerPair = [[PGPKey alloc] initWithSecretKey:secKey.secretKey publicKey:pubCopy.publicKey];
        BOOL reSigned = [cert signData:nil withKey:signerPair subKey:nil passphrase:nil userID:pubCopy.publicKey.primaryUser.userID error:nil];
        XCTAssertTrue(reSigned, @"re-sign modified preference cert failed");

        NSData *msg = [@"cipher preference AES filter test" dataUsingEncoding:NSUTF8StringEncoding];
        NSError *err = nil;
        NSData *enc = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[pubCopy] passphraseForKey:nil error:&err];
        XCTAssertNotNil(enc, @"encrypt failed for prefs %@: %@", pref, err);
        if (enc) {
            NSData *dec = [ObjectivePGP decrypt:enc andVerifySignature:NO usingKeys:@[secKey] passphraseForKey:nil error:&err];
            XCTAssertEqualObjects(dec, msg, @"round-trip decrypt failed for prefs %@: %@", pref, err);
        }
    }
}

- (void)testR1MLDSA87Verifies256BitHashesAndRejectsSHA1 {
    PGPKey *pubA4 = [self fixtureKey:@"a4_public_key.asc"];
    PGPSecretKeyPacket *secPrim = (PGPSecretKeyPacket *)[self fixtureKey:@"a4_secret_key.asc"].secretKey.primaryKeyPacket;
    NSData *msg = [@"ML-DSA-87 256-bit hash test" dataUsingEncoding:NSUTF8StringEncoding];

    struct { PGPHashAlgorithm h; NSUInteger saltLen; } cases[] = {
        {PGPHashSHA256, 16},
        {PGPHashSHA384, 24},
        {PGPHashSHA3_256, 16},
    };
    for (int i = 0; i < 3; i++) {
        PGPSignaturePacket *s = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:cases[i].h];
        s.version = 6;
        s.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLDSA87_Ed448;
        s.saltData = [PGPCryptoUtils randomData:cases[i].saltLen];
        s.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]]];
        s.unhashedSubpackets = @[];
        NSData *toSign = [s buildPGCDataToSignForType:PGPSignatureBinaryDocument inputData:msg primaryKeyPacket:nil subKeyPacket:nil userID:nil error:nil];
        NSData *digest = [s computePGCDigestForDataToSign:toSign];
        s.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:secPrim.rawSecretKeyData algorithm:PGPPublicKeyAlgorithmMLDSA87_Ed448 error:nil];
        s.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];
        NSData *rawSig = [s export:nil];
        NSData *toVerifyBin = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:rawSig error:nil].firstObject ?: rawSig;
        NSError *err = nil;
        BOOL ok = [ObjectivePGP verify:msg withSignature:toVerifyBin usingKeys:@[pubA4] passphraseForKey:nil error:&err];
        XCTAssertTrue(ok, @"ML-DSA-87 signature with hash %lu (>=256 bits per RFC 9980 §5.3.1) must verify: %@", (unsigned long)cases[i].h, err);
    }

    PGPSignaturePacket *sha1Sig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA1];
    sha1Sig.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLDSA87_Ed448;
    PGPKey *a4Sec = [self fixtureKey:@"a4_secret_key.asc"];
    XCTAssertFalse([sha1Sig signData:msg withKey:a4Sec subKey:nil passphrase:nil userID:nil error:nil], @"SHA-1 (<256 bits) must still be rejected on sign");
}

- (void)testR1V6ArmorOmitsCRC24FooterAndRoundTrips {
    PGPKey *v6Pub = [self fixtureKey:@"a1_public_key.asc"];
    PGPKey *v4Pub = [self fixtureKey:@"a2_public_key.asc"];

    NSString *v6Armor = [PGPArmor armored:[v6Pub export:PGPKeyTypePublic error:nil] as:PGPArmorPublicKey];
    XCTAssertEqual([v6Armor rangeOfString:@"\n="].location, NSNotFound, @"v6 public key armor must not have CRC24 footer (RFC 9580 §6.1): %@", v6Armor);
    PGPKey *reV6 = [ObjectivePGP readKeysFromData:[v6Armor dataUsingEncoding:NSUTF8StringEncoding] error:nil].firstObject;
    XCTAssertNotNil(reV6, @"own reader must parse v6 no-CRC armor");
    XCTAssertEqualObjects(reV6.keyID.longIdentifier, v6Pub.keyID.longIdentifier);

    NSString *v4Armor = [PGPArmor armored:[v4Pub export:PGPKeyTypePublic error:nil] as:PGPArmorPublicKey];
    XCTAssertNotEqual([v4Armor rangeOfString:@"\n="].location, NSNotFound, @"v4 key armor keeps CRC24 footer");

    NSData *msg = [@"Testing\n" dataUsingEncoding:NSUTF8StringEncoding];
    NSError *err = nil;
    NSData *sig = [ObjectivePGP sign:msg detached:YES usingKeys:@[[self fixtureKey:@"a1_secret_key.asc"]] passphraseForKey:nil error:&err];
    XCTAssertNotNil(sig);
    NSData *sigBin = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:sig error:nil].firstObject ?: sig;
    NSString *sigArmor = [PGPArmor armored:sigBin as:PGPArmorSignature];
    XCTAssertEqual([sigArmor rangeOfString:@"\n="].location, NSNotFound, @"v6 signature armor must omit CRC24");
    XCTAssertTrue([ObjectivePGP verify:msg withSignature:[sigArmor dataUsingEncoding:NSUTF8StringEncoding] usingKeys:@[v6Pub] passphraseForKey:nil error:nil], @"v6 armored sig without CRC failed verify");

    PGPKey *a1Sec = [self fixtureKey:@"a1_secret_key.asc"];
    NSData *enc = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[v6Pub] passphraseForKey:nil error:&err];
    XCTAssertNotNil(enc);
    NSString *encArmor = [PGPArmor armored:enc as:PGPArmorMessage];
    XCTAssertEqual([encArmor rangeOfString:@"\n="].location, NSNotFound, @"message ending in SEIPDv2 must omit CRC24");
    NSData *dec = [ObjectivePGP decrypt:[encArmor dataUsingEncoding:NSUTF8StringEncoding] andVerifySignature:NO usingKeys:@[a1Sec] passphraseForKey:nil error:&err];
    XCTAssertEqualObjects(dec, msg, @"no-CRC armored SEIPDv2 message failed decrypt: %@", err);
}

- (void)testR1V4SubkeyUnderV6PrimaryRejected {
    PGPKey *v6Pub = [self fixtureKey:@"a1_public_key.asc"];
    PGPKey *v4Pub = [self fixtureKey:@"a2_public_key.asc"];
    PGPPacket *v6Prim = v6Pub.publicKey.primaryKeyPacket;
    PGPPacket *v4Sub = v4Pub.publicKey.subKeys.firstObject.primaryKeyPacket;
    NSError *err = nil;

    NSMutableData *certData = [[v6Prim export:&err] mutableCopy];
    [certData appendData:[v4Sub export:&err]];
    PGPKey *malformed = [ObjectivePGP readKeysFromData:certData error:nil].firstObject;
    XCTAssertNotNil(malformed, @"readKeys returned nil entirely");
    if (!malformed) { return; }

    for (PGPPartialSubKey *sub in malformed.publicKey.subKeys) {
        PGPPublicKeyPacket *sp = (PGPPublicKeyPacket *)sub.primaryKeyPacket;
        XCTAssertEqual(sp.version, (UInt8)6, @"v6 primary must not carry v4 subkey (RFC 9580 §10.1.1)");
    }

    NSData *msg = [@"v6 primary with v4 subkey" dataUsingEncoding:NSUTF8StringEncoding];
    NSError *encErr = nil;
    NSData *enc = nil;
    @try {
        enc = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[malformed] passphraseForKey:nil error:&encErr];
    } @catch (NSException *e) {
        XCTFail(@"encrypt threw exception: %@", e);
    }
    XCTAssertNil(enc, @"must not encrypt using v4 subkey attached to v6 primary");
    XCTAssertNotNil(encErr);
}

- (void)testR2DocumentVerifyRejectsNonDocumentSignatureTypes {
    PGPKey *pubA3 = [self fixtureKey:@"a3_public_key.asc"];
    PGPSignaturePacket *directSig = nil;
    for (PGPSignaturePacket *s in pubA3.publicKey.directSignatures) {
        if (s.type == PGPSignatureDirectlyOnKey) { directSig = s; break; }
    }
    XCTAssertNotNil(directSig, @"no 0x1F on A.3 public key");
    NSData *dsExported = [directSig export:nil];
    NSData *dsBin = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:dsExported error:nil].firstObject ?: dsExported;

    NSData *forged1 = [@"attacker arbitrary message one" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *forged2 = [@"attacker totally different message two" dataUsingEncoding:NSUTF8StringEncoding];
    BOOL det1 = [ObjectivePGP verify:forged1 withSignature:dsBin usingKeys:@[pubA3] passphraseForKey:nil error:nil];
    BOOL det2 = [ObjectivePGP verify:forged2 withSignature:dsBin usingKeys:@[pubA3] passphraseForKey:nil error:nil];
    XCTAssertFalse(det1, @"public 0x1F key signature must NOT verify as detached document signature (forgery)");
    XCTAssertFalse(det2, @"public 0x1F key signature must NOT verify over arbitrary message 2");

    PGPLiteralPacket *lit = [PGPLiteralPacket literalPacket:PGPLiteralPacketBinary withData:forged1];
    NSMutableData *inlineForged = [[lit export:nil] mutableCopy];
    [inlineForged appendData:dsBin];
    BOOL inl = [ObjectivePGP verify:inlineForged withSignature:nil usingKeys:@[pubA3] passphraseForKey:nil error:nil];
    XCTAssertFalse(inl, @"public 0x1F signature appended to literal data must NOT verify inline");

    PGPSecretKeyPacket *secPrim = (PGPSecretKeyPacket *)[self fixtureKey:@"a3_secret_key.asc"].secretKey.primaryKeyPacket;
    PGPPublicKeyPacket *pubPrim = (PGPPublicKeyPacket *)pubA3.publicKey.primaryKeyPacket;
    PGPSignaturePacket *t20 = [PGPSignaturePacket signaturePacket:(PGPSignatureType)0x20 hashAlgorithm:PGPHashSHA256];
    t20.version = 6;
    t20.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLDSA65_Ed25519;
    t20.saltData = [PGPCryptoUtils randomData:16];
    t20.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]]];
    t20.unhashedSubpackets = @[];
    NSData *toSign20 = [t20 buildPGCDataToSignForType:(PGPSignatureType)0x20 inputData:nil primaryKeyPacket:pubPrim subKeyPacket:nil userID:nil error:nil];
    NSData *dig20 = [t20 computePGCDigestForDataToSign:toSign20];
    t20.rawSignatureData = [PGPPQCSignatures signDataDigest:dig20 secretKeyData:secPrim.rawSecretKeyData algorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 error:nil];
    t20.signedHashValueData = [dig20 subdataWithRange:NSMakeRange(0, 2)];
    NSData *t20Exported = [t20 export:nil];
    XCTAssertNotNil(t20Exported);
    NSData *t20Bin = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:t20Exported error:nil].firstObject;
    XCTAssertFalse([ObjectivePGP verify:forged1 withSignature:t20Bin usingKeys:@[pubA3] passphraseForKey:nil error:nil], @"type 0x20 revocation signature must not verify as document signature");

    NSData *normalMsg = [@"Testing\n" dataUsingEncoding:NSUTF8StringEncoding];
    XCTAssertTrue([ObjectivePGP verify:normalMsg withSignature:[self fixtureData:@"a3_detached_sig.asc"] usingKeys:@[pubA3] passphraseForKey:nil error:nil], @"control normal doc signature still verifies");
}

- (void)testR2RSAPKCSHashNeverThrowsOnSHA3OrUnknown {
    NSData *msg = [@"EMSA hash padding test" dataUsingEncoding:NSUTF8StringEncoding];
    NSUInteger exc = 0;
    NSData *e256 = nil, *e512 = nil, *unknown = nil;
    NSError *err = nil;
    @try {
        e256 = [PGPPKCSEmsa encode:PGPHashSHA3_256 message:msg encodedMessageLength:128 error:&err];
        e512 = [PGPPKCSEmsa encode:PGPHashSHA3_512 message:msg encodedMessageLength:128 error:&err];
        unknown = [PGPPKCSEmsa encode:(PGPHashAlgorithm)99 message:msg encodedMessageLength:128 error:&err];
    } @catch (NSException *e) {
        exc++;
        XCTFail(@"PGPPKCSEmsa exception: %@", e);
    }
    XCTAssertEqual(exc, (NSUInteger)0, @"PGPPKCSEmsa must never throw NSAssert on unsupported/SHA3 hash algorithms");
    XCTAssertNotNil(e256, @"SHA3-256 EMSA-PKCS1 should be supported or return cleanly; if supported non-nil expected");
    XCTAssertNotNil(e512);
    XCTAssertNil(unknown, @"unknown hash must return nil with error");
    XCTAssertNotNil(err);
    XCTAssertEqual(e256.length, (NSUInteger)128);
    XCTAssertEqual(e512.length, (NSUInteger)128);
}

- (void)testR2V6KeyRequiresValidDirectKeySelfSignature {
    NSError *err = nil;
    PGPKey *key = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"Needs1F <kf@pqc.example>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(key);
    NSData *msg = [@"stripped 1f test message" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *sig = [ObjectivePGP sign:msg detached:YES usingKeys:@[key] passphraseForKey:nil error:nil];
    XCTAssertNotNil(sig);

    NSArray<PGPPacket *> *pkts = [ObjectivePGP readPacketsFromData:[key export:PGPKeyTypePublic error:nil]];
    NSMutableData *no1fData = [NSMutableData data];
    PGPSignaturePacket *validDS = nil;
    for (PGPPacket *p in pkts) {
        if (p.tag == PGPSignaturePacketTag) {
            PGPSignaturePacket *sp = (PGPSignaturePacket *)p;
            if (sp.type == PGPSignatureDirectlyOnKey) {
                validDS = sp;
                continue;
            }
        }
        [no1fData appendData:[p export:nil]];
    }
    XCTAssertNotNil(validDS);
    PGPKey *strippedKey = [ObjectivePGP readKeysFromData:no1fData error:nil].firstObject;
    XCTAssertNotNil(strippedKey, @"stripped key should still import for testing");
    XCTAssertNil([strippedKey.publicKey keyMetadataSignature], @"v6 key without valid 0x1F must have no metadata signature (no fallback to UserID cert)");

    NSData *encStripped = nil;
    NSError *encErr = nil;
    @try {
        encStripped = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[strippedKey] passphraseForKey:nil error:&encErr];
    } @catch (NSException *e) {
        XCTFail(@"encrypt threw on stripped 0x1F key: %@", e);
    }
    XCTAssertNil(encStripped, @"v6 key without valid Direct Key signature must not be used for encryption (RFC 9580 §5.2.3.10)");
    XCTAssertNotNil(encErr);
    BOOL verStripped = [ObjectivePGP verify:msg withSignature:sig usingKeys:@[strippedKey] passphraseForKey:nil error:nil];
    XCTAssertFalse(verStripped, @"v6 key without valid Direct Key signature must not verify signatures");

    PGPSignaturePacket *invalidNewer = [validDS copy];
    invalidNewer.rawSignatureData = [NSMutableData dataWithLength:invalidNewer.rawSignatureData.length];
    NSMutableArray *h = [NSMutableArray arrayWithArray:invalidNewer.hashedSubpackets];
    for (NSUInteger i = 0; i < h.count; i++) {
        PGPSignatureSubpacket *sp = h[i];
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeSignatureCreationTime) {
            h[i] = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate dateWithTimeIntervalSinceNow:3600]];
        }
    }
    invalidNewer.hashedSubpackets = h;

    NSMutableData *withBadDS = [[key export:PGPKeyTypePublic error:nil] mutableCopy];
    [withBadDS appendData:[invalidNewer export:nil]];
    PGPKey *withBadKey = [ObjectivePGP readKeysFromData:withBadDS error:nil].firstObject;
    PGPSignaturePacket *meta = [withBadKey.publicKey keyMetadataSignature];
    XCTAssertNotNil(meta, @"newest valid 0x1F should still be selected when a newer invalid 0x1F is appended");
    XCTAssertEqual(meta.type, PGPSignatureDirectlyOnKey);
    XCTAssertTrue([meta verifyDirectKeySignatureWithPrimaryKeyPacket:(PGPPublicKeyPacket *)withBadKey.publicKey.primaryKeyPacket]);
}

- (void)testR2V6ExpirationDateFromDirectKeySignature {
    PGPKey *pubA1 = [self fixtureKey:@"a1_public_key.asc"];
    PGPKey *secA1 = [self fixtureKey:@"a1_secret_key.asc"];
    PGPKey *mod = [ObjectivePGP readKeysFromData:[pubA1 export:PGPKeyTypePublic error:nil] error:nil].firstObject;
    PGPSignaturePacket *ds = [mod.publicKey keyMetadataSignature];
    XCTAssertNotNil(ds);
    PGPSignatureSubpacket *expSub = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyExpirationTime andValue:@(7200)];
    ds.hashedSubpackets = [ds.hashedSubpackets arrayByAddingObject:expSub];

    NSData *toSign = [ds buildPGCDataToSignForType:PGPSignatureDirectlyOnKey inputData:nil primaryKeyPacket:(PGPPublicKeyPacket *)mod.publicKey.primaryKeyPacket subKeyPacket:nil userID:nil error:nil];
    NSData *digest = [ds computePGCDigestForDataToSign:toSign];
    NSData *rawSec = ((PGPSecretKeyPacket *)secA1.secretKey.primaryKeyPacket).rawSecretKeyData;
    ds.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:rawSec algorithm:PGPPublicKeyAlgorithmEd25519 error:nil];
    ds.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];

    PGPKey *re = [ObjectivePGP readKeysFromData:[mod export:PGPKeyTypePublic error:nil] error:nil].firstObject;
    NSDate *expectedExp = [[(PGPPublicKeyPacket *)re.publicKey.primaryKeyPacket createDate] dateByAddingTimeInterval:7200];
    XCTAssertEqualWithAccuracy([re.expirationDate timeIntervalSince1970], [expectedExp timeIntervalSince1970], 1.0, @"v6 key expirationDate must come from 0x1F direct-key signature");
    (void)re;
}

- (void)testR2AddUserIdOnV6WritesValidV6Certification {
    NSError *err = nil;
    PGPKey *key = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"First <one@pqc.example>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(key);
    NSString *newUID = @"Second User <two@pqc.example>";
    [key addUserId:newUID passphraseForKey:^NSString *(PGPKey *k) { return nil; }];

    PGPUser *found = nil;
    for (PGPUser *u in key.publicKey.users) {
        if ([u.userID isEqualToString:newUID]) { found = u; break; }
    }
    XCTAssertNotNil(found, @"addUserId did not add new user on v6 public partial");
    PGPSignaturePacket *cert = found.selfCertifications.firstObject;
    XCTAssertNotNil(cert, @"new user has no self-certification");
    if (!cert) { return; }

    XCTAssertEqual(cert.version, (UInt8)6, @"v6 key certification must be v6 signature");
    NSArray *fpSubs = [cert subpacketsOfType:PGPSignatureSubpacketTypeIssuerFingerprint];
    PGPSignatureSubpacket *fpSub = fpSubs.firstObject;
    NSData *fpVal = [fpSub.value isKindOfClass:[NSData class]] ? (NSData *)fpSub.value : nil;
    XCTAssertEqual(fpVal.length, (NSUInteger)33, @"v6 Issuer Fingerprint must be 1-byte version 0x06 + 32-byte fingerprint");
    const uint8_t *bytes = fpVal.bytes;
    XCTAssertEqual(bytes[0], (uint8_t)0x06, @"Issuer Fingerprint version octet must be 0x06");
    XCTAssertEqual([cert subpacketsOfType:PGPSignatureSubpacketTypeIssuerKeyID].count, (NSUInteger)0, @"v6 signature should not add Issuer Key ID subpacket");

    PGPPublicKeyPacket *pubPrim = (PGPPublicKeyPacket *)key.publicKey.primaryKeyPacket;
    XCTAssertTrue([cert verifyUserIDCertificationWithPrimaryKeyPacket:pubPrim userID:newUID], @"addUserId v6 self-cert must verify cryptographically");

    NSData *pubExp = [key export:PGPKeyTypePublic error:nil];
    PGPKey *re = [ObjectivePGP readKeysFromData:pubExp error:nil].firstObject;
    XCTAssertGreaterThanOrEqual(re.publicKey.users.count, (NSUInteger)2);
}

- (void)testR2UnlockedPQCKeyExportRemainsEncryptedOnDisk {
    NSError *err = nil;
    PGPKey *v6locked = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"Disk <d@pqc.example>" hashAlgorithm:PGPHashSHA256 passphrase:@"disk-secret" error:&err];
    PGPKey *v4locked = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"Disk4 <d4@pqc.example>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:@"disk-secret" error:&err];
    XCTAssertNotNil(v6locked);
    XCTAssertNotNil(v4locked);

    for (PGPKey *locked in @[v6locked, v4locked]) {
        if (!locked) { continue; }
        NSData *origSec = [locked export:PGPKeyTypeSecret error:&err];
        PGPKey *reLocked = [ObjectivePGP readKeysFromData:origSec error:nil].firstObject;
        XCTAssertNotNil(reLocked);
        NSData *origSecClean = [reLocked export:PGPKeyTypeSecret error:nil];

        PGPKey *unlocked = [reLocked decryptedWithPassphrase:@"disk-secret" error:&err];
        XCTAssertNotNil(unlocked, @"unlock failed: %@", err);
        if (!unlocked) { continue; }

        NSData *msg = [@"unlocked in-memory sign" dataUsingEncoding:NSUTF8StringEncoding];
        NSData *sig = [ObjectivePGP sign:msg detached:YES usingKeys:@[unlocked] passphraseForKey:nil error:&err];
        XCTAssertNotNil(sig, @"unlocked in-memory key should sign without passphrase block: %@", err);

        NSData *reExported = [unlocked export:PGPKeyTypeSecret error:nil];
        XCTAssertEqualObjects(reExported, origSecClean, @"exporting an unlocked key must write encrypted secret packets, not plaintext");
        PGPKey *roundTrip = [ObjectivePGP readKeysFromData:reExported error:nil].firstObject;
        PGPSecretKeyPacket *rtPrim = (PGPSecretKeyPacket *)roundTrip.secretKey.primaryKeyPacket;
        XCTAssertTrue(rtPrim.isEncryptedWithPassphrase, @"reimported exported secret key must still require passphrase");
        NSError *rtErr = nil;
        XCTAssertNotNil([roundTrip decryptedWithPassphrase:@"disk-secret" error:&rtErr]);
    }
}

- (void)testR2V4SignatureFromV6KeyRejected {
    PGPKey *pubA3 = [self fixtureKey:@"a1_public_key.asc"];
    PGPSecretKeyPacket *secA3 = (PGPSecretKeyPacket *)[self fixtureKey:@"a1_secret_key.asc"].secretKey.primaryKeyPacket;
    NSData *msg = [@"v4 sig from v6 key test" dataUsingEncoding:NSUTF8StringEncoding];

    PGPSignaturePacket *s = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    s.version = 4;
    s.publicKeyAlgorithm = PGPPublicKeyAlgorithmEd25519;
    s.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]]];
    s.unhashedSubpackets = @[];
    NSData *toSign = [s buildPGCDataToSignForType:PGPSignatureBinaryDocument inputData:msg primaryKeyPacket:nil subKeyPacket:nil userID:nil error:nil];
    NSData *digest = [s computePGCDigestForDataToSign:toSign];
    s.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:secA3.rawSecretKeyData algorithm:PGPPublicKeyAlgorithmEd25519 error:nil];
    s.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];

    NSData *rawExport = [s export:nil];
    NSData *bin = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:rawExport error:nil].firstObject ?: rawExport;
    BOOL ok = [ObjectivePGP verify:msg withSignature:bin usingKeys:@[pubA3] passphraseForKey:nil error:nil];
    XCTAssertFalse(ok, @"v4 signature made by v6 key must be rejected (RFC 9580 §10.3.2.2)");

    NSData *goodSig = [ObjectivePGP sign:msg detached:YES usingKeys:@[[self fixtureKey:@"a1_secret_key.asc"]] passphraseForKey:nil error:nil];
    XCTAssertTrue([ObjectivePGP verify:msg withSignature:goodSig usingKeys:@[pubA3] passphraseForKey:nil error:nil], @"control v6 signature by v6 key still verifies");
}

- (void)testR2MultiOctetKeyFlagsV6SignatureVerifies {
    PGPKey *pubA1 = [self fixtureKey:@"a1_public_key.asc"];
    NSData *rawSec = ((PGPSecretKeyPacket *)[self fixtureKey:@"a1_secret_key.asc"].secretKey.primaryKeyPacket).rawSecretKeyData;
    NSData *msg = [@"multi-octet flags body" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *salt = [PGPCryptoUtils randomData:16];

    uint8_t rawSubpkt[] = {0x05, 0x02, 0x65, 0x53, 0xF1, 0x00, 0x03, 0x1B, 0x02, 0x01};
    NSMutableData *hashedArea = [NSMutableData data];
    uint8_t hlen[4] = {0, 0, 0, sizeof(rawSubpkt)};
    [hashedArea appendBytes:hlen length:4];
    [hashedArea appendBytes:rawSubpkt length:sizeof(rawSubpkt)];

    NSMutableData *signedPart = [NSMutableData data];
    uint8_t spHead[4] = {6, 0, 27, 8};
    [signedPart appendBytes:spHead length:4];
    [signedPart appendData:hashedArea];

    uint32_t spLenBE = CFSwapInt32HostToBig((uint32_t)signedPart.length);
    uint8_t trailerHead[2] = {6, 0xFF};

    NSMutableData *hashInput = [NSMutableData dataWithData:salt];
    [hashInput appendData:msg];
    [hashInput appendData:signedPart];
    [hashInput appendBytes:trailerHead length:2];
    [hashInput appendBytes:&spLenBE length:4];
    NSData *digest = PGPCalculateHash(PGPHashSHA256, ^(void (^update)(const void *data, int length)) {
        update(hashInput.bytes, (int)hashInput.length);
    });
    NSData *rawSig = [PGPPQCSignatures signDataDigest:digest secretKeyData:rawSec algorithm:PGPPublicKeyAlgorithmEd25519 error:nil];
    XCTAssertEqual(rawSig.length, (NSUInteger)64);

    NSMutableData *body = [signedPart mutableCopy];
    uint8_t unhashedLen[4] = {0, 0, 0, 0};
    [body appendBytes:unhashedLen length:4];
    [body appendData:[digest subdataWithRange:NSMakeRange(0, 2)]];
    uint8_t saltLenByte = 16;
    [body appendBytes:&saltLenByte length:1];
    [body appendData:salt];
    [body appendData:rawSig];

    NSMutableData *fullPacket = [NSMutableData data];
    uint8_t hdr[2] = {0xC2, (uint8_t)body.length};
    XCTAssertLessThan(body.length, (NSUInteger)192);
    [fullPacket appendBytes:hdr length:2];
    [fullPacket appendData:body];

    NSError *err = nil;
    BOOL ok = [ObjectivePGP verify:msg withSignature:fullPacket usingKeys:@[pubA1] passphraseForKey:nil error:&err];
    XCTAssertTrue(ok, @"v6 signature with 2-octet key-flags subpacket must verify using exact hashed bytes: %@", err);
}

- (void)testR3SignOnlySignerInEncryptAndSignUsingKeys {
    NSError *err = nil;
    PGPKeyGenerator *g = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    PGPKey *recipient = [g generateFor:@"R3Rec <r3r@example.com>" passphrase:nil];
    PGPKey *signer = [g generateFor:@"R3Sign <r3s@example.com>" passphrase:nil];
    XCTAssertNotNil(recipient);
    XCTAssertNotNil(signer);
    if (!recipient || !signer) { return; }

    signer.publicKey.subKeys = @[];
    signer.secretKey.subKeys = @[];
    for (PGPSignatureSubpacket *sp in signer.publicKey.primaryUserSelfCertificate.hashedSubpackets) {
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeKeyFlags) { sp.value = @[@(PGPSignatureFlagAllowSignData), @(PGPSignatureFlagAllowCertifyOtherKeys)]; }
    }
    for (PGPSignatureSubpacket *sp in signer.secretKey.primaryUserSelfCertificate.hashedSubpackets) {
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeKeyFlags) { sp.value = @[@(PGPSignatureFlagAllowSignData), @(PGPSignatureFlagAllowCertifyOtherKeys)]; }
    }
    XCTAssertNil([signer.publicKey encryptionKeyPacket:nil], @"precondition: signer has no encryption key");
    NSData *det = [ObjectivePGP sign:[@"hello r3" dataUsingEncoding:NSUTF8StringEncoding] detached:YES usingKeys:@[signer] passphraseForKey:nil error:nil];
    XCTAssertNotNil(det, @"precondition: signer can sign");

    NSData *msg = [@"encrypt and sign with sign-only sender" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *ct = [ObjectivePGP encrypt:msg addSignature:YES usingKeys:@[recipient, signer] passphraseForKey:nil error:&err];
    XCTAssertNotNil(ct, @"encrypt+sign with signing-only sender in usingKeys must succeed (HEAD behavior): %@", err);
    PGPVerification *ver = nil;
    PGPKey *signerPubOnly = [ObjectivePGP readKeysFromData:[signer export:PGPKeyTypePublic error:nil] error:nil].firstObject;
    XCTAssertNotNil(signerPubOnly);
    PGPKey *recipientPubOnly = [ObjectivePGP readKeysFromData:[recipient export:PGPKeyTypePublic error:nil] error:nil].firstObject;
    XCTAssertNotNil(recipientPubOnly);
    NSData *pt = ct ? [ObjectivePGP decrypt:ct verify:&ver usingDecryptionKeys:@[recipient] verificationKeys:@[signerPubOnly, recipientPubOnly] passphraseForKey:nil decryptionError:&err] : nil;
    XCTAssertEqualObjects(pt, msg);
    XCTAssertEqual(ver.verificationCode, PGPErrorNone, @"signer signature must verify: %@", ver.verificationError);

    PGPKey *badPubOnly = [ObjectivePGP readKeysFromData:[self fixtureData:@"a2_public_key.asc"] error:nil].firstObject;
    badPubOnly.publicKey.subKeys.firstObject.bindingSignature.signedHashValueData = [NSMutableData dataWithLength:2];
    NSData *ct2 = [ObjectivePGP encrypt:msg addSignature:YES usingKeys:@[recipient, badPubOnly] passphraseForKey:nil error:&err];
    XCTAssertNil(ct2, @"public-only unencryptable recipient must still fail closed when addSignature=YES");
    XCTAssertNotNil(err);
}

- (void)testR3TwoOctetDirectKeyFlagsSurviveExportReimport {
    NSError *err = nil;
    PGPKey *k = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"a <a@example.test>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(k);
    NSData *c = [k export:PGPKeyTypePublic error:&err];
    NSMutableData *n = [NSMutableData data];
    NSData *pub = nil;
    BOOL replaced = NO;
    for (NSUInteger p = 0; p < c.length;) {
        R3PacketInfo q = R3ReadPacket(c, p);
        NSData *b = R3PacketBody(c, q);
        const uint8_t *x = b.bytes;
        if (!pub) { pub = b; }
        if (q.tag == 2 && !replaced && x[1] == 0x1F) {
            replaced = YES;
            uint32_t hl = ((uint32_t)x[4] << 24) | ((uint32_t)x[5] << 16) | ((uint32_t)x[6] << 8) | x[7];
            NSData *h = R3TwoOctetFlagsArea([b subdataWithRange:NSMakeRange(8, hl)], YES);
            NSUInteger u = 8 + hl;
            uint32_t ul = ((uint32_t)x[u] << 24) | ((uint32_t)x[u+1] << 16) | ((uint32_t)x[u+2] << 8) | x[u+3];
            NSData *un = [b subdataWithRange:NSMakeRange(u, 4 + ul)];
            NSUInteger s = u + 4 + ul + 2;
            NSData *salt = [b subdataWithRange:NSMakeRange(s + 1, x[s])];

            NSMutableData *sp = [NSMutableData dataWithBytes:x length:4];
            R3BE(sp, (uint32_t)h.length, 4);
            [sp appendData:h];

            NSMutableData *t = [salt mutableCopy];
            uint8_t marker = 0x9B;
            [t appendBytes:&marker length:1];
            R3BE(t, (uint32_t)pub.length, 4);
            [t appendData:pub];
            [t appendData:sp];
            uint8_t tr[2] = {6, 0xFF};
            [t appendBytes:tr length:2];
            R3BE(t, (uint32_t)sp.length, 4);

            NSData *dg = R3Sha256(t);
            PGPSecretKeyPacket *secP = (PGPSecretKeyPacket *)k.secretKey.primaryKeyPacket;
            NSData *sg = [PGPPQCSignatures signDataDigest:dg secretKeyData:secP.rawSecretKeyData algorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 error:&err];
            XCTAssertNotNil(sg);
            [sp appendData:un];
            [sp appendData:[dg subdataWithRange:NSMakeRange(0, 2)]];
            uint8_t sl = (uint8_t)salt.length;
            [sp appendBytes:&sl length:1];
            [sp appendData:salt];
            [sp appendData:sg];
            [n appendData:R3Packet(2, sp)];
        } else {
            [n appendData:R3Packet(q.tag, b)];
        }
        p += q.hdr + q.len;
    }
    XCTAssertTrue(replaced);
    NSData *msg = [@"two octet flags round trip" dataUsingEncoding:NSUTF8StringEncoding];
    PGPKey *k1 = [ObjectivePGP readKeysFromData:n error:&err].firstObject;
    XCTAssertNotNil(k1);
    NSData *enc1 = k1 ? [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[k1] passphraseForKey:nil error:&err] : nil;
    XCTAssertNotNil(enc1, @"first import with 2-octet flags must encrypt: %@", err);

    NSData *exported = [k1 export:PGPKeyTypePublic error:&err];
    PGPKey *k2 = [ObjectivePGP readKeysFromData:exported error:&err].firstObject;
    NSData *enc2 = k2 ? [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[k2] passphraseForKey:nil error:&err] : nil;
    XCTAssertNotNil(enc2, @"v6 cert with 2-octet 0x1F flags broke after export+reimport: %@", err);
}

- (void)testR3TwoOctetBindingFlagsUnderClassicEdDSAVerify {
    NSError *err = nil;
    PGPKeyGenerator *g = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmEdDSA keyBitsLength:256 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    g.curveKind = PGPCurveEd25519;
    PGPKey *k = nil;
    for (int attempt = 0; attempt < 4 && !k; attempt++) {
        k = [g generateFor:@"b <b@example.test>" passphrase:nil];
    }
    PGPKey *kem = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"c" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(k);
    XCTAssertNotNil(kem);
    if (!k || !kem) { return; }

    NSData *kc = [kem export:PGPKeyTypePublic error:&err];
    NSData *c = [k export:PGPKeyTypePublic error:&err];
    NSData *sub = nil;
    for (NSUInteger p = 0; p < kc.length;) {
        R3PacketInfo q = R3ReadPacket(kc, p);
        if (q.tag == 14) { sub = R3PacketBody(kc, q); break; }
        p += q.hdr + q.len;
    }
    XCTAssertNotNil(sub);

    NSMutableData *n = [NSMutableData data];
    NSData *pub = nil;
    for (NSUInteger p = 0; p < c.length;) {
        R3PacketInfo q = R3ReadPacket(c, p);
        if (q.tag == 14) { break; }
        if (!pub) { pub = R3PacketBody(c, q); }
        [n appendData:R3Packet(q.tag, R3PacketBody(c, q))];
        p += q.hdr + q.len;
    }
    [n appendData:R3Packet(14, sub)];

    NSMutableData *h = [NSMutableData data];
    uint8_t ct[2] = {5, 2};
    [h appendBytes:ct length:2];
    R3BE(h, (uint32_t)time(0), 4);
    uint8_t kf[3] = {2, 27, 0x0C};
    [h appendBytes:kf length:3];
    NSData *h2 = R3TwoOctetFlagsArea(h, YES);

    uint8_t hd[4] = {4, 0x18, 22, 8};
    NSMutableData *sp = [NSMutableData dataWithBytes:hd length:4];
    uint16_t hlen16 = CFSwapInt16HostToBig((uint16_t)h2.length);
    [sp appendBytes:&hlen16 length:2];
    [sp appendData:h2];

    NSMutableData *t = [NSMutableData data];
    for (NSData *part in @[pub, sub]) {
        uint8_t pfx = 0x99;
        [t appendBytes:&pfx length:1];
        uint16_t plen16 = CFSwapInt16HostToBig((uint16_t)part.length);
        [t appendBytes:&plen16 length:2];
        [t appendData:part];
    }
    [t appendData:sp];
    uint8_t tr[2] = {4, 0xFF};
    [t appendBytes:tr length:2];
    uint32_t splenBE = CFSwapInt32HostToBig((uint32_t)sp.length);
    [t appendBytes:&splenBE length:4];

    NSArray *m = [PGPEC sign:t key:k withHashAlgorithm:PGPHashSHA256];
    XCTAssertNotNil(m);
    NSData *dg = R3Sha256(t);
    uint8_t zero16[2] = {0, 0};
    [sp appendBytes:zero16 length:2];
    [sp appendData:[dg subdataWithRange:NSMakeRange(0, 2)]];
    for (id x in m) { [sp appendData:[x exportMPI]]; }
    [n appendData:R3Packet(2, sp)];

    PGPKey *k2 = [ObjectivePGP readKeysFromData:n error:&err].firstObject;
    XCTAssertNotNil(k2);
    PGPPublicKeyPacket *ep = (PGPPublicKeyPacket *)[k2.publicKey encryptionKeyPacket:&err];
    XCTAssertEqual(ep.publicKeyAlgorithm, PGPPublicKeyAlgorithmMLKEM768_X25519, @"2-octet binding flags under classic EdDSA(22) primary must verify: %@", err);
    NSData *enc = ep ? [ObjectivePGP encrypt:[@"x" dataUsingEncoding:NSUTF8StringEncoding] addSignature:NO usingKeys:@[k2] passphraseForKey:nil error:&err] : nil;
    XCTAssertNotNil(enc, @"encrypt failed with 2-octet binding flags under classic EdDSA: %@", err);
}

- (void)testR3X25519SubkeyBeforeECDHSubkeyStillSelectsECDH {
    PGPKeyGenerator *g = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmEdDSA keyBitsLength:256 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    g.curveKind = PGPCurveEd25519;
    PGPKey *k = nil;
    for (int attempt = 0; attempt < 4 && !k; attempt++) {
        k = [g generateFor:@"ecc <ecc@example.test>" passphrase:nil];
    }
    XCTAssertNotNil(k);
    if (!k) { return; }
    NSError *err = nil;
    NSData *c = [k export:PGPKeyTypePublic error:&err];

    NSMutableData *sub = [NSMutableData data];
    R3BE(sub, 4, 1);
    R3BE(sub, (uint32_t)time(0), 4);
    R3BE(sub, 26, 1);
    uint8_t r[56];
    arc4random_buf(r, 56);
    [sub appendBytes:r length:56];

    NSMutableData *n = [NSMutableData data];
    NSData *pub = nil;
    BOOL inserted = NO;
    for (NSUInteger p = 0; p < c.length;) {
        R3PacketInfo q = R3ReadPacket(c, p);
        NSData *b = R3PacketBody(c, q);
        if (!pub) { pub = b; }
        if (q.tag == 14 && !inserted) {
            inserted = YES;
            [n appendData:R3Packet(14, sub)];
            NSMutableData *h = [NSMutableData data];
            uint8_t ct[2] = {5, 2};
            [h appendBytes:ct length:2];
            R3BE(h, (uint32_t)time(0), 4);
            uint8_t kf[3] = {2, 27, 0x0C};
            [h appendBytes:kf length:3];
            uint8_t hd[4] = {4, 0x18, 22, 8};
            NSMutableData *sp = [NSMutableData dataWithBytes:hd length:4];
            uint16_t hl = CFSwapInt16HostToBig((uint16_t)h.length);
            [sp appendBytes:&hl length:2];
            [sp appendData:h];
            NSMutableData *t = [NSMutableData data];
            for (NSData *part in @[pub, sub]) {
                uint8_t pfx = 0x99;
                [t appendBytes:&pfx length:1];
                uint16_t pl = CFSwapInt16HostToBig((uint16_t)part.length);
                [t appendBytes:&pl length:2];
                [t appendData:part];
            }
            [t appendData:sp];
            uint8_t tr[2] = {4, 0xFF};
            [t appendBytes:tr length:2];
            uint32_t sl = CFSwapInt32HostToBig((uint32_t)sp.length);
            [t appendBytes:&sl length:4];
            NSArray *m = [PGPEC sign:t key:k withHashAlgorithm:PGPHashSHA256];
            NSData *dg = R3Sha256(t);
            uint8_t z[2] = {0, 0};
            [sp appendBytes:z length:2];
            [sp appendData:[dg subdataWithRange:NSMakeRange(0, 2)]];
            for (id x in m) { [sp appendData:[x exportMPI]]; }
            [n appendData:R3Packet(2, sp)];
        }
        [n appendData:R3Packet(q.tag, b)];
        p += q.hdr + q.len;
    }
    PGPKey *kk = [ObjectivePGP readKeysFromData:n error:&err].firstObject;
    XCTAssertNotNil(kk);
    PGPPublicKeyPacket *ep = kk ? (PGPPublicKeyPacket *)[kk.publicKey encryptionKeyPacket:&err] : nil;
    XCTAssertEqual(ep.publicKeyAlgorithm, PGPPublicKeyAlgorithmECDH, @"should skip unencryptable X25519(25) subkey and select ECDH subkey: got alg %d", (int)ep.publicKeyAlgorithm);
    NSData *msg = [@"x25519 vs ecdh" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *ct = ep ? [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[kk] passphraseForKey:nil error:&err] : nil;
    XCTAssertNotNil(ct, @"encrypt to ECDH subkey failed: %@", err);
    NSData *pt = ct ? [ObjectivePGP decrypt:ct andVerifySignature:NO usingKeys:@[k] passphraseForKey:nil error:&err] : nil;
    XCTAssertEqualObjects(pt, msg, @"ECDH owner failed to decrypt: %@", err);
}

- (void)testR4ForgedV3SignaturesNeverVerify {
    NSError *err = nil;
    PGPKeyGenerator *g = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    PGPKey *full = [g generateFor:@"Victim <v@example.com>" passphrase:nil];
    NSData *pubBin = [full export:PGPKeyTypePublic error:nil];
    PGPKey *pubOnly = [ObjectivePGP readKeysFromData:pubBin error:nil].firstObject;
    XCTAssertNotNil(pubOnly);
    NSData *kid = [pubOnly.keyID export:nil];
    NSData *msg = [@"attacker chosen text" dataUsingEncoding:NSUTF8StringEncoding];

    int hashes[] = {8, 99, 0, 4};
    NSUInteger excCount = 0, validCount = 0;
    for (int hIdx = 0; hIdx < 4; hIdx++) {
        for (NSUInteger mpiLen = 256; mpiLen <= 400; mpiLen += 128) {
            NSMutableData *b = [NSMutableData data];
            uint8_t a[] = {3, 5, 0, 0x60, 0, 0, 0};
            [b appendBytes:a length:7];
            [b appendData:kid];
            uint8_t c[] = {(uint8_t)1, (uint8_t)hashes[hIdx], 0xAA, 0xBB};
            [b appendBytes:c length:4];
            uint16_t bitsBE = CFSwapInt16HostToBig((uint16_t)(mpiLen * 8));
            [b appendBytes:&bitsBE length:2];
            NSMutableData *m = [NSMutableData dataWithLength:mpiLen];
            memset(m.mutableBytes, 0xFF, mpiLen);
            [b appendData:m];

            NSMutableData *pkt = [NSMutableData data];
            uint8_t hdr[6] = {0xC2, 0xFF, (uint8_t)(b.length >> 24), (uint8_t)(b.length >> 16), (uint8_t)(b.length >> 8), (uint8_t)b.length};
            [pkt appendBytes:hdr length:6];
            [pkt appendData:b];

            @try {
                BOOL ok = [ObjectivePGP verify:msg withSignature:pkt usingKeys:@[pubOnly] passphraseForKey:nil error:&err];
                if (ok) { validCount++; }
            } @catch (NSException *e) {
                excCount++;
            }
        }
    }
    XCTAssertEqual(excCount, (NSUInteger)0, @"forged v3 RSA verify threw exceptions");
    XCTAssertEqual(validCount, (NSUInteger)0, @"%lu forged v3 RSA signatures verified as valid", (unsigned long)validCount);

    NSData *good = [ObjectivePGP sign:msg detached:YES usingKeys:@[full] passphraseForKey:nil error:nil];
    XCTAssertTrue([ObjectivePGP verify:msg withSignature:good usingKeys:@[pubOnly] passphraseForKey:nil error:nil], @"control genuine RSA signature still verifies");
}

- (void)testR4ForgedV3DSANeverVerifies {
    NSError *err = nil;
    NSString *dir = [[PGPTestUtils filesBundle] resourcePath];
    PGPKey *dsaPub = nil;
    NSArray *paths = [[NSFileManager defaultManager] subpathsAtPath:dir];
    for (NSString *rel in paths) {
        if (dsaPub) { break; }
        if (![rel.pathExtension isEqualToString:@"asc"] && ![rel.pathExtension isEqualToString:@"gpg"]) { continue; }
        NSArray *ks = nil;
        @try { ks = [ObjectivePGP readKeysFromPath:[dir stringByAppendingPathComponent:rel] error:nil]; } @catch (NSException *e) { continue; }
        for (PGPKey *k in ks) {
            PGPPublicKeyPacket *p = (PGPPublicKeyPacket *)k.publicKey.primaryKeyPacket;
            if (p && p.publicKeyAlgorithm == 17) {
                dsaPub = [ObjectivePGP readKeysFromData:[k export:PGPKeyTypePublic error:nil] error:nil].firstObject;
                break;
            }
        }
    }
    XCTAssertNotNil(dsaPub, @"need a DSA public key fixture");
    if (!dsaPub) { return; }

    PGPPublicKeyPacket *p = (PGPPublicKeyPacket *)dsaPub.publicKey.primaryKeyPacket;
    NSData *y = [[p publicMPI:@"Y"] bodyData];
    NSData *pmod = [[p publicMPI:@"P"] bodyData];
    NSData *qmod = [[p publicMPI:@"Q"] bodyData];
    NSData *r = R4ModuloData(R4ModuloData(y, pmod), qmod);
    NSData *mpiR = R4DsaMPIFromBig(r);
    NSData *kid = [dsaPub.keyID export:nil];
    XCTAssertTrue(r.length > 0);

    NSMutableData *body = [NSMutableData data];
    uint8_t head[] = {3, 5, 0, 0x60, 0, 0, 0};
    [body appendBytes:head length:7];
    [body appendData:kid];
    uint8_t tail[] = {17, 99, 1, 2};
    [body appendBytes:tail length:4];
    [body appendData:mpiR];
    [body appendData:mpiR];

    NSMutableData *pkt = [NSMutableData data];
    uint8_t hdr[6] = {0xC2, 0xFF, (uint8_t)(body.length >> 24), (uint8_t)(body.length >> 16), (uint8_t)(body.length >> 8), (uint8_t)body.length};
    [pkt appendBytes:hdr length:6];
    [pkt appendData:body];

    NSUInteger exc = 0;
    BOOL ok = NO;
    @try {
        ok = [ObjectivePGP verify:[@"forged" dataUsingEncoding:NSUTF8StringEncoding] withSignature:pkt usingKeys:@[dsaPub] passphraseForKey:nil error:&err];
    } @catch (NSException *e) {
        exc++;
    }
    XCTAssertEqual(exc, (NSUInteger)0);
    XCTAssertFalse(ok, @"forged v3 DSA signature with hash 99 must NOT verify");
}

- (void)testR4UnhashedMetadataDoesNotAffectV6DirectKeySelection {
    NSError *err = nil;
    PGPKey *k = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"V <v@e.com>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(k);
    PGPSecretKeyPacket *sec = (PGPSecretKeyPacket *)k.secretKey.primaryKeyPacket;
    PGPPublicKeyPacket *pub = (PGPPublicKeyPacket *)k.publicKey.primaryKeyPacket;

    NSArray<PGPPacket *> *psOrig = [ObjectivePGP readPacketsFromData:[k export:PGPKeyTypePublic error:nil]];
    NSMutableArray<PGPPacket *> *ps = [psOrig mutableCopy];
    NSUInteger di = NSNotFound;
    for (NSUInteger i = 0; i < ps.count; i++) {
        PGPPacket *p = ps[i];
        if (p.tag == PGPSignaturePacketTag && ((PGPSignaturePacket *)p).type == PGPSignatureDirectlyOnKey) { di = i; break; }
    }
    XCTAssertTrue(di != NSNotFound);
    PGPSignaturePacket *cur = (PGPSignaturePacket *)ps[di];

    NSDate *now = [NSDate date];
    NSMutableArray *nh = [NSMutableArray array], *oh = [NSMutableArray array];
    for (PGPSignatureSubpacket *s in cur.hashedSubpackets) {
        if ((s.type & 0x7F) == PGPSignatureSubpacketTypeSignatureCreationTime) {
            [nh addObject:[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:now]];
            [oh addObject:[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[now dateByAddingTimeInterval:-86400 * 30]]];
        } else {
            [nh addObject:s];
            [oh addObject:s];
        }
    }

    PGPSignaturePacket *newer = [PGPSignaturePacket signaturePacket:PGPSignatureDirectlyOnKey hashAlgorithm:PGPHashSHA256];
    newer.version = 6; newer.publicKeyAlgorithm = sec.publicKeyAlgorithm;
    newer.saltData = [PGPCryptoUtils randomData:16];
    newer.hashedSubpackets = [nh arrayByAddingObject:[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyExpirationTime andValue:@(3600)]];
    newer.unhashedSubpackets = @[];

    PGPSignaturePacket *older = [PGPSignaturePacket signaturePacket:PGPSignatureDirectlyOnKey hashAlgorithm:PGPHashSHA256];
    older.version = 6; older.publicKeyAlgorithm = sec.publicKeyAlgorithm;
    older.saltData = [PGPCryptoUtils randomData:16];
    older.hashedSubpackets = oh;
    older.unhashedSubpackets = @[];

    for (PGPSignaturePacket *s in @[newer, older]) {
        NSData *ts = [s buildPGCDataToSignForType:PGPSignatureDirectlyOnKey inputData:nil primaryKeyPacket:pub subKeyPacket:nil userID:nil error:nil];
        NSData *dg = [s computePGCDigestForDataToSign:ts];
        s.rawSignatureData = [PGPPQCSignatures signDataDigest:dg secretKeyData:sec.rawSecretKeyData algorithm:sec.publicKeyAlgorithm error:nil];
        s.signedHashValueData = [dg subdataWithRange:NSMakeRange(0, 2)];
    }

    older.unhashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[now dateByAddingTimeInterval:86400 * 30]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyExpirationTime andValue:@(999999)]
    ];

    NSMutableArray *packets = [ps mutableCopy];
    [packets replaceObjectsInRange:NSMakeRange(di, 1) withObjectsFromArray:@[older, newer]];
    NSMutableData *joined = [NSMutableData data];
    for (PGPPacket *p in packets) { [joined appendData:[p export:nil]]; }

    PGPKey *kk = [ObjectivePGP readKeysFromData:joined error:nil].firstObject;
    XCTAssertNotNil(kk);
    PGPSignaturePacket *sel = [kk.publicKey keyMetadataSignature];
    XCTAssertNotNil(sel);
    XCTAssertTrue([sel.rawSignatureData isEqualToData:newer.rawSignatureData], @"unhashed future creationDate on OLD 0x1F must not make it beat genuinely newer 0x1F");
    NSDate *expectedExp = [pub.createDate dateByAddingTimeInterval:3600];
    XCTAssertEqualWithAccuracy([kk.expirationDate timeIntervalSince1970], [expectedExp timeIntervalSince1970], 1.0, @"key expiration must come from hashed 0x1F, ignoring unhashed expiry subpackets");

    PGPKey *origSole = [ObjectivePGP readKeysFromData:[k export:PGPKeyTypePublic error:nil] error:nil].firstObject;
    for (PGPSignaturePacket *s in origSole.publicKey.directSignatures) {
        if (s.type == PGPSignatureDirectlyOnKey) {
            s.unhashedSubpackets = [s.unhashedSubpackets arrayByAddingObject:[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyExpirationTime andValue:@(1)]] ?: @[];
        }
    }
    PGPKey *soleRe = [ObjectivePGP readKeysFromData:[origSole export:PGPKeyTypePublic error:nil] error:nil].firstObject;
    XCTAssertNil(soleRe.expirationDate, @"unhashed KeyExpirationTime subpacket must not change key expirationDate");
}

- (void)testR4EmptySubpacketInV6SignatureVerifies {
    PGPKey *pub = [self fixtureKey:@"a3_public_key.asc"];
    PGPSecretKeyPacket *sec = (PGPSecretKeyPacket *)[self fixtureKey:@"a3_secret_key.asc"].secretKey.primaryKeyPacket;
    NSData *msg = [@"empty subpacket message" dataUsingEncoding:NSUTF8StringEncoding];

    PGPSignatureSubpacket *emptyComp = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePreferredCompressionAlgorithm andValue:@[]];
    NSData *fpVal = [pub.publicKey.fingerprint exportFingerprintSubpacketData];
    NSArray *hashed = @[
        emptyComp,
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:fpVal]
    ];

    PGPSignaturePacket *s = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    s.version = 6; s.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLDSA65_Ed25519;
    s.saltData = [PGPCryptoUtils randomData:16];
    s.hashedSubpackets = hashed;
    s.unhashedSubpackets = @[];
    NSData *toSign = [s buildPGCDataToSignForType:PGPSignatureBinaryDocument inputData:msg primaryKeyPacket:nil subKeyPacket:nil userID:nil error:nil];
    NSData *dg = [s computePGCDigestForDataToSign:toSign];
    s.rawSignatureData = [PGPPQCSignatures signDataDigest:dg secretKeyData:sec.rawSecretKeyData algorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 error:nil];
    s.signedHashValueData = [dg subdataWithRange:NSMakeRange(0, 2)];

    NSData *rawExport = [s export:nil];
    NSData *bin = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:rawExport error:nil].firstObject ?: rawExport;
    NSArray<PGPPacket *> *parsed = [ObjectivePGP readPacketsFromData:bin];
    PGPSignaturePacket *r = nil;
    for (PGPPacket *p in parsed) { if (p.tag == PGPSignaturePacketTag) { r = (PGPSignaturePacket *)p; break; } }
    XCTAssertNotNil(r);
    if (r) {
        XCTAssertEqual(r.hashedSubpackets.count, hashed.count, @"empty subpacket or following subpackets were dropped by parser");
    }
    NSError *err = nil;
    BOOL ok = [ObjectivePGP verify:msg withSignature:bin usingKeys:@[pub] passphraseForKey:nil error:&err];
    XCTAssertTrue(ok, @"v6 signature with empty Preferred Compression subpacket must verify: %@", err);
}

- (void)testR4OnePassPacketMismatchStillVerifiesInlineV6 {
    PGPKey *pubA1 = [self fixtureKey:@"a1_public_key.asc"];
    PGPKey *secA1 = [self fixtureKey:@"a1_secret_key.asc"];
    NSData *msg = [@"OPS alignment check message" dataUsingEncoding:NSUTF8StringEncoding];
    NSError *err = nil;
    NSData *inl = [ObjectivePGP sign:msg detached:NO usingKeys:@[secA1] passphraseForKey:nil error:&err];
    XCTAssertNotNil(inl);
    BOOL controlOK = [ObjectivePGP verify:inl withSignature:nil usingKeys:@[pubA1] passphraseForKey:nil error:nil];
    XCTAssertTrue(controlOK, @"control inline v6 signature must verify");

    PGPOnePassSignaturePacket *ops = nil;
    PGPSignaturePacket *sig = nil;
    for (PGPPacket *p in [ObjectivePGP readPacketsFromData:inl]) {
        if (p.tag == PGPOnePassSignaturePacketTag) { ops = (PGPOnePassSignaturePacket *)p; }
        if (p.tag == PGPSignaturePacketTag) { sig = (PGPSignaturePacket *)p; }
    }
    XCTAssertNotNil(ops);
    XCTAssertNotNil(sig);

    NSMutableData *tamperedSalt = [inl mutableCopy];
    NSData *opsExport = [ops export:nil];
    NSRange saltR = [opsExport rangeOfData:ops.salt options:0 range:NSMakeRange(0, opsExport.length)];
    XCTAssertNotEqual(saltR.location, NSNotFound);
    NSRange inPacketLoc = [inl rangeOfData:opsExport options:0 range:NSMakeRange(0, inl.length)];
    XCTAssertNotEqual(inPacketLoc.location, NSNotFound);
    NSUInteger absSaltPos = inPacketLoc.location + saltR.location;
    ((uint8_t *)tamperedSalt.mutableBytes)[absSaltPos] ^= 0xFF;
    BOOL tamperOK = [ObjectivePGP verify:tamperedSalt withSignature:nil usingKeys:@[pubA1] passphraseForKey:nil error:nil];
    XCTAssertFalse(tamperOK, @"RFC 9580 §5.4: mismatched OPS salt MUST NOT verify as valid");

    PGPOnePassSignaturePacket *v3ops = [[PGPOnePassSignaturePacket alloc] init];
    v3ops.version = 3;
    v3ops.signatureType = sig.type;
    v3ops.hashAlgorithm = sig.hashAlgoritm;
    v3ops.publicKeyAlgorithm = sig.publicKeyAlgorithm;
    v3ops.keyID = pubA1.keyID;
    v3ops.isNested = NO;
    NSData *v3opsData = [v3ops export:nil];
    XCTAssertNotNil(v3opsData);
    NSMutableData *mixed = [inl mutableCopy];
    [mixed replaceBytesInRange:inPacketLoc withBytes:v3opsData.bytes length:v3opsData.length];
    BOOL v3opsOK = [ObjectivePGP verify:mixed withSignature:nil usingKeys:@[pubA1] passphraseForKey:nil error:nil];
    XCTAssertFalse(v3opsOK, @"RFC 9580 §5.4/§5.2.5: mismatched OPS version pairing MUST NOT verify as valid");
}

- (void)testR4DifferentLockedSecretPacketsAreNotEqual {
    PGPKey *a = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"a" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:@"x" error:nil];
    PGPKey *b = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"a" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:@"x" error:nil];
    XCTAssertNotNil(a); XCTAssertNotNil(b);
    if (!a || !b) { return; }
    PGPSecretKeyPacket *pa = (PGPSecretKeyPacket *)a.secretKey.primaryKeyPacket;
    PGPSecretKeyPacket *pb = (PGPSecretKeyPacket *)b.secretKey.primaryKeyPacket;
    XCTAssertFalse([pa isEqual:pb], @"two distinct locked secret key packets must not compare equal");
}

- (void)r6SetPreferredSymAlg:(NSArray<NSNumber *> *)prefs onKey:(PGPKey *)key {
    for (PGPPartialKey *pk in @[key.publicKey, key.secretKey]) {
        for (PGPUser *u in pk.users) {
            for (PGPSignaturePacket *c in u.selfCertifications) {
                for (PGPSignatureSubpacket *sp in c.hashedSubpackets) {
                    if ((sp.type & 0x7F) == PGPSignatureSubpacketTypePreferredSymetricAlgorithm) {
                        sp.value = prefs;
                    }
                }
            }
        }
    }
}

- (void)testR5UIDLessV6CertificationPathsReturnErrorWithoutThrowing {
    NSError *err = nil;
    PGPKey *secret = [self fixtureKey:@"rfc9580_a4_v6_secret_key.asc"];
    PGPKey *pubA3 = [self fixtureKey:@"rfc9580_a3_public_key.asc"];
    XCTAssertNotNil(secret);
    XCTAssertNotNil(pubA3);
    if (!secret || !pubA3) { return; }
    XCTAssertEqual(pubA3.publicKey.users.count, (NSUInteger)0, @"fixture expected to omit User IDs");

    NSData *msg = [@"hello" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *inlineMsg = [ObjectivePGP sign:msg detached:NO usingKeys:@[secret] passphraseForKey:nil error:&err];
    XCTAssertNotNil(inlineMsg);
    XCTAssertTrue([ObjectivePGP verify:inlineMsg withSignature:nil usingKeys:@[pubA3] passphraseForKey:nil error:&err], @"plain inline verify should pass: %@", err);

    __block BOOL certifyOK = YES;
    err = nil;
    XCTAssertNoThrow((certifyOK = [ObjectivePGP verify:inlineMsg withSignature:nil usingKeys:@[pubA3] certifyWithRootKey:YES passphraseForKey:nil error:&err]));
    XCTAssertFalse(certifyOK);
    XCTAssertEqual(err.code, (NSInteger)PGPErrorMissingPublicKeySignature, @"expected missing-signature error, got %@", err);

    PGPKey *recipient = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"a <a@a>" hashAlgorithm:PGPHashSHA512 passphrase:nil error:&err];
    XCTAssertNotNil(recipient);
    NSData *encrypted = [ObjectivePGP encrypt:msg addSignature:YES usingKeys:@[recipient, secret] passphraseForKey:nil error:&err];
    XCTAssertNotNil(encrypted);
    __block NSData *decrypted = nil;
    int verified = -1;
    NSError *decErr = nil, *verErr = nil;
    XCTAssertNoThrow((decrypted = [ObjectivePGP decrypt:encrypted verified:&verified usingKeys:@[recipient, pubA3] passphraseForKey:nil decryptionError:&decErr verificationError:&verErr]));
    (void)decrypted;
}

- (void)testR5RSASignOnlyPrimaryStillEncryptsToEncryptionSubkey {
    NSError *err = nil;
    PGPKeyGenerator *gen = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    PGPKey *k = [gen generateFor:@"r <r@r>" passphrase:nil];
    XCTAssertNotNil(k);
    if (!k) { return; }

    NSData *pubExp = [k export:PGPKeyTypePublic error:&err];
    NSMutableData *d = [pubExp mutableCopy];
    uint8_t *b = d.mutableBytes;
    NSUInteger p = 0;
    while (p < d.length) {
        int tag = 0; NSUInteger h = 0, l = 0; uint8_t t = b[p];
        if (t & 0x40) {
            tag = t & 63; uint8_t x = b[p+1];
            if (x < 192) { h = 2; l = x; }
            else if (x < 224) { h = 3; l = ((x-192)<<8)+b[p+2]+192; }
            else { h = 6; l = ((NSUInteger)b[p+2]<<24)|((NSUInteger)b[p+3]<<16)|(b[p+4]<<8)|b[p+5]; }
        } else {
            tag = (t >> 2) & 15; int n = t & 3;
            if (n == 0) { h = 2; l = b[p+1]; }
            else if (n == 1) { h = 3; l = (b[p+1]<<8)|b[p+2]; }
            else { h = 5; l = ((NSUInteger)b[p+1]<<24)|(b[p+2]<<16)|(b[p+3]<<8)|b[p+4]; }
        }
        if (tag == 6 || tag == 5) { b[p+h+5] = 3; }
        if (tag == 2) { b[p+h+2] = 3; }
        p += h + l;
    }

    PGPKey *q = [ObjectivePGP readKeysFromData:d error:&err].firstObject;
    XCTAssertNotNil(q, @"read patched key failed: %@", err);
    if (!q) { return; }
    PGPPartialKey *pub = q.publicKey;
    PGPPublicKeyPacket *prim = (PGPPublicKeyPacket *)pub.primaryKeyPacket;
    NSMutableString *diag = [NSMutableString stringWithFormat:@"subkeys=%lu primVer=%u primAlg=%u metaSig=%p metaCanEnc=%d", (unsigned long)pub.subKeys.count, prim.version, (unsigned)prim.publicKeyAlgorithm, pub.keyMetadataSignature, (int)pub.keyMetadataSignature.canBeUsedToEncrypt];
    for (PGPPartialSubKey *sk in pub.subKeys) {
        PGPPublicKeyPacket *pk = (PGPPublicKeyPacket *)sk.primaryKeyPacket;
        [diag appendFormat:@" [subAlg=%u ver=%u bindCanEnc=%d bindAlg=%u flags=%@]", (unsigned)pk.publicKeyAlgorithm, pk.version, (int)sk.bindingSignature.canBeUsedToEncrypt, (unsigned)sk.bindingSignature.publicKeyAlgorithm, [[sk.bindingSignature subpacketsOfType:PGPSignatureSubpacketTypeKeyFlags] valueForKey:@"value"]];
    }
    err = nil;
    NSData *enc = [ObjectivePGP encrypt:[@"hello" dataUsingEncoding:NSUTF8StringEncoding] addSignature:NO usingKeys:@[q] passphraseForKey:nil error:&err];
    XCTAssertNotNil(enc, @"RSA sign-only primary cert failed to encrypt (%@) err=%@", diag, err);
}

- (void)testR5MixedMLKEMRecipientHonoursAES128OnlyPreference {
    NSError *err = nil;
    PGPKeyGenerator *gen = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES128 hashAlgorithm:PGPHashSHA256];
    PGPKey *r = [gen generateFor:@"r <r@r>" passphrase:nil];
    PGPKey *m = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"m <m@m>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(r);
    XCTAssertNotNil(m);
    if (!r || !m) { return; }

    [self r6SetPreferredSymAlg:@[@7] onKey:r];
    [self r6SetPreferredSymAlg:@[@9] onKey:m];

    NSData *msg = [@"hello pref" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *encrypted = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[r, m] passphraseForKey:nil error:&err];
    XCTAssertNotNil(encrypted, @"encrypt failed: %@", err);
    if (!encrypted) { return; }

    NSUInteger rsaPKESKCount = 0;
    for (id pkt in [ObjectivePGP readPacketsFromData:encrypted]) {
        if ([pkt isKindOfClass:PGPPublicKeyEncryptedSessionKeyPacket.class]) {
            PGPPublicKeyEncryptedSessionKeyPacket *pkESK = pkt;
            if (pkESK.publicKeyAlgorithm == PGPPublicKeyAlgorithmRSA) {
                rsaPKESKCount++;
                PGPSymmetricAlgorithm alg = 0;
                NSData *sk = [pkESK decryptSessionKeyData:(id)[r.secretKey decryptionPacketForKeyID:pkESK.keyID error:nil] sessionKeyAlgorithm:&alg error:&err];
                XCTAssertNotNil(sk);
                XCTAssertEqual(alg, PGPSymmetricAES128, @"AES-128-only recipient received session key alg %u", (unsigned)alg);
            }
        }
    }
    XCTAssertEqual(rsaPKESKCount, (NSUInteger)1, @"expected one RSA PKESK");

    NSData *decRSA = [ObjectivePGP decrypt:encrypted andVerifySignature:NO usingKeys:@[r] passphraseForKey:nil error:&err];
    XCTAssertEqualObjects(decRSA, msg, @"RSA recipient failed to decrypt: %@", err);
    NSData *decMLKEM = [ObjectivePGP decrypt:encrypted andVerifySignature:NO usingKeys:@[m] passphraseForKey:nil error:&err];
    XCTAssertEqualObjects(decMLKEM, msg, @"ML-KEM recipient failed to decrypt: %@", err);
}

- (void)testR5VerifyCertificateSignatureSupportsV6PQCRoot {
    NSError *err = nil;
    PGPKey *root = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"root" hashAlgorithm:PGPHashSHA512 passphrase:nil error:&err];
    PGPKey *u = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"user" hashAlgorithm:PGPHashSHA512 passphrase:nil error:&err];
    XCTAssertNotNil(root);
    XCTAssertNotNil(u);
    if (!root || !u) { return; }

    PGPSignaturePacket *s = [PGPSignaturePacket signaturePacket:PGPSignatureGenericCertificationUserIDandPublicKey hashAlgorithm:PGPHashSHA512];
    PGPSecretKeyPacket *rootSec = (PGPSecretKeyPacket *)root.secretKey.primaryKeyPacket;
    s.version = 0x06;
    s.publicKeyAlgorithm = rootSec.publicKeyAlgorithm;
    s.saltData = [PGPCryptoUtils randomData:16];
    s.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]]];
    NSData *toSign = [s buildPGCDataToSignForType:PGPSignatureGenericCertificationUserIDandPublicKey inputData:nil primaryKeyPacket:(PGPPublicKeyPacket *)u.publicKey.primaryKeyPacket subKeyPacket:nil userID:@"user" error:&err];
    XCTAssertNotNil(toSign);
    NSData *digest = [s computePGCDigestForDataToSign:toSign];
    XCTAssertNotNil(digest);
    s.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];
    s.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:rootSec.rawSecretKeyData algorithm:rootSec.publicKeyAlgorithm error:&err];
    XCTAssertNotNil(s.rawSignatureData, @"sign failed: %@", err);
    XCTAssertTrue([PGPPQCSignatures verifyDataDigest:digest signatureData:s.rawSignatureData publicKeyData:((PGPPublicKeyPacket *)root.publicKey.primaryKeyPacket).rawPublicKeyData algorithm:rootSec.publicKeyAlgorithm], @"sanity selfcheck must pass");

    err = nil;
    XCTAssertTrue([s verifyCertificateSignature:u rootCert:root userID:@"user" error:&err], @"v6/PQC root certification verify should succeed, got error: %@", err);
    err = nil;
    XCTAssertFalse([s verifyCertificateSignature:u rootCert:root userID:@"wrong" error:&err], @"wrong userID must not verify");
}

- (void)testR5CanonicalTextCRLFConversionNearCombiningMarks {
    PGPSignaturePacket *s = [PGPSignaturePacket signaturePacket:PGPSignatureCanonicalTextDocument hashAlgorithm:PGPHashSHA512];
    const uint8_t expectedComb[] = {0x61, 0x0d, 0x0a, 0xcc, 0x81, 0x62};
    NSData *expected = [NSData dataWithBytes:expectedComb length:sizeof(expectedComb)];

    NSData *in1 = [@"a\n\u0301b" dataUsingEncoding:NSUTF8StringEncoding];
    XCTAssertEqualObjects([s buildPGCDataToSignForType:PGPSignatureCanonicalTextDocument inputData:in1 primaryKeyPacket:nil subKeyPacket:nil userID:nil error:nil], expected);

    NSData *in2 = [@"a\r\n\u0301b" dataUsingEncoding:NSUTF8StringEncoding];
    XCTAssertEqualObjects([s buildPGCDataToSignForType:PGPSignatureCanonicalTextDocument inputData:in2 primaryKeyPacket:nil subKeyPacket:nil userID:nil error:nil], expected);

    const uint8_t expectedBareCR[] = {0x61, 0x0d, 0x0a, 0x62};
    NSData *expectedCR = [NSData dataWithBytes:expectedBareCR length:sizeof(expectedBareCR)];
    NSData *in3 = [@"a\rb" dataUsingEncoding:NSUTF8StringEncoding];
    XCTAssertEqualObjects([s buildPGCDataToSignForType:PGPSignatureCanonicalTextDocument inputData:in3 primaryKeyPacket:nil subKeyPacket:nil userID:nil error:nil], expectedCR);

    const uint8_t invalidUTF8[] = {0x61, 0x0a, 0xff, 0xfe, 0x62};
    NSData *bad = [NSData dataWithBytes:invalidUTF8 length:sizeof(invalidUTF8)];
    NSError *err = nil;
    XCTAssertNil([s buildPGCDataToSignForType:PGPSignatureCanonicalTextDocument inputData:bad primaryKeyPacket:nil subKeyPacket:nil userID:nil error:&err]);
}

- (void)testR5OrphanBindingAfterRejectedSubkeyDoesNotOverwritePriorBinding {
    NSError *err = nil;
    PGPKey *m = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"m <m@m>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    PGPKey *o = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"o <o@o>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(m);
    XCTAssertNotNil(o);
    if (!m || !o) { return; }

    PGPSignaturePacket *origBinding = m.publicKey.subKeys[0].bindingSignature;
    NSData *origRawSig = origBinding.rawSignatureData;
    XCTAssertGreaterThan(origRawSig.length, (NSUInteger)0);

    NSMutableData *d = [[m export:PGPKeyTypePublic error:&err] mutableCopy];
    NSMutableData *badBody = [[NSData dataWithBytes:(const uint8_t[]){0x04, 0x65, 0x00, 0x00, 0x00, 0x24} length:6] mutableCopy];
    [badBody increaseLengthBy:1624];
    [d appendData:R3Packet(14, badBody)];
    PGPSignaturePacket *otherBinding = o.publicKey.subKeys[0].bindingSignature;
    [d appendData:[otherBinding export:&err]];

    PGPKey *k = [ObjectivePGP readKeysFromData:d error:&err].firstObject;
    XCTAssertNotNil(k);
    if (!k) { return; }
    XCTAssertEqual(k.publicKey.subKeys.count, (NSUInteger)1, @"invalid v4 ML-KEM-1024 subkey must be rejected");
    PGPSignaturePacket *loadedBind = k.publicKey.subKeys.firstObject.bindingSignature;
    XCTAssertEqualObjects(loadedBind.rawSignatureData, origRawSig, @"orphan 0x18 binding overwrote previous subkey's binding");
    err = nil;
    XCTAssertNotNil([k.publicKey encryptionKeyPacket:&err], @"original ML-KEM encryption subkey became unusable: %@", err);
}

- (NSData *)r7RawV5PrimaryAndRestFromKeyExport:(NSData *)pubExport subdata:(NSRange *)restRange {
    UInt32 headerLength = 0;
    NSUInteger consumed = 0;
    PGPPacketTag tag = 0;
    NSData *body = [PGPPacket readPacketBody:pubExport headerLength:&headerLength consumedBytes:&consumed packetTag:&tag indeterminateLength:nil];
    XCTAssertEqual(tag, PGPPublicKeyPacketTag);
    XCTAssertGreaterThan(consumed, (NSUInteger)0);
    if (!body || consumed == 0 || consumed > pubExport.length) { return nil; }
    NSMutableData *v5Body = [body mutableCopy];
    ((uint8_t *)v5Body.mutableBytes)[0] = 0x05;
    if (restRange) {
        *restRange = NSMakeRange(consumed, pubExport.length - consumed);
    }
    return R3Packet(PGPPublicKeyPacketTag, v5Body);
}

- (void)testR6RejectedV5PrimaryDoesNotMergeIntoAdjacentKey {
    NSError *err = nil;
    PGPKey *alice = [[[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256] generateFor:@"alice <alice@x>" passphrase:nil];
    PGPKey *bob = [[[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256] generateFor:@"bob <bob@x>" passphrase:nil];
    XCTAssertNotNil(alice);
    XCTAssertNotNil(bob);
    if (!alice || !bob) { return; }
    NSString *aliceUID = alice.publicKey.users.firstObject.userID;
    NSString *bobUID = bob.publicKey.users.firstObject.userID;
    XCTAssertNotNil(aliceUID);
    XCTAssertNotNil(bobUID);

    NSData *aliceExp = [alice export:PGPKeyTypePublic error:&err];
    NSData *bobExp = [bob export:PGPKeyTypePublic error:&err];
    NSRange bobRestRange = NSMakeRange(0, 0);
    NSData *bobV5Prim = [self r7RawV5PrimaryAndRestFromKeyExport:bobExp subdata:&bobRestRange];
    XCTAssertNotNil(bobV5Prim);
    NSData *bobRest = [bobExp subdataWithRange:bobRestRange];

    NSMutableData *seq1 = [aliceExp mutableCopy];
    [seq1 appendData:bobV5Prim];
    [seq1 appendData:bobRest];
    NSMutableData *seq2 = [bobV5Prim mutableCopy];
    [seq2 appendData:bobRest];
    [seq2 appendData:aliceExp];

    for (NSData *seq in @[seq1, seq2]) {
        err = nil;
        NSArray<PGPKey *> *keys = [ObjectivePGP readKeysFromData:seq error:&err];
        XCTAssertEqual(keys.count, (NSUInteger)1, @"expected only Alice key, got %lu", (unsigned long)keys.count);
        PGPKey *only = keys.firstObject;
        XCTAssertEqualObjects(only.publicKey.keyID.longIdentifier, alice.publicKey.keyID.longIdentifier, @"surviving key must be Alice");
        NSMutableArray<NSString *> *uids = [NSMutableArray array];
        for (PGPUser *u in only.publicKey.users) { [uids addObject:u.userID]; }
        XCTAssertFalse([uids containsObject:bobUID], @"Bob's User ID attached to another key: %@", uids);
        XCTAssertEqualObjects(uids, @[aliceUID], @"unexpected merged User IDs: %@", uids);
        XCTAssertEqual(only.publicKey.subKeys.count, alice.publicKey.subKeys.count, @"Bob's subkeys attached to Alice");
    }
}

- (void)testR6RenewedSubkeyKeepsNewestBindingAcrossReExport {
    NSError *err = nil;
    PGPKey *k = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"renew <r@x>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(k);
    if (!k) { return; }
    PGPSignaturePacket *oldBinding = k.publicKey.subKeys[0].bindingSignature;
    PGPSignaturePacket *newBinding = [oldBinding copy];
    NSMutableArray<PGPSignatureSubpacket *> *subs = [newBinding.hashedSubpackets mutableCopy];
    NSTimeInterval newTime = floor([oldBinding.creationDate timeIntervalSince1970]) + 86400.0;
    for (NSUInteger i = 0; i < subs.count; i++) {
        PGPSignatureSubpacket *sp = subs[i];
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeSignatureCreationTime) {
            subs[i] = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate dateWithTimeIntervalSince1970:newTime]];
        }
    }
    newBinding.hashedSubpackets = subs;
    XCTAssertTrue([newBinding.creationDate timeIntervalSinceDate:oldBinding.creationDate] > 0, @"new binding must be newer");
    PGPPublicKeyPacket *renewPrimPk = (PGPPublicKeyPacket *)k.publicKey.primaryKeyPacket;
    PGPPublicKeyPacket *renewSubPk = (PGPPublicKeyPacket *)k.publicKey.subKeys[0].primaryKeyPacket;
    NSData *renewToSign = [newBinding buildPGCDataToSignForType:PGPSignatureSubkeyBinding inputData:nil primaryKeyPacket:renewPrimPk subKeyPacket:renewSubPk userID:nil error:&err];
    NSData *renewDigest = [newBinding computePGCDigestForDataToSign:renewToSign];
    newBinding.signedHashValueData = [renewDigest subdataWithRange:NSMakeRange(0, 2)];
    newBinding.rawSignatureData = [PGPPQCSignatures signDataDigest:renewDigest secretKeyData:((PGPSecretKeyPacket *)k.secretKey.primaryKeyPacket).rawSecretKeyData algorithm:renewPrimPk.publicKeyAlgorithm error:&err];
    XCTAssertNotNil(newBinding.rawSignatureData, @"re-sign renewed binding failed: %@", err);

    NSData *primData = [k.publicKey.primaryKeyPacket export:&err];
    NSData *subData = [k.publicKey.subKeys[0].primaryKeyPacket export:&err];
    NSData *oldData = [oldBinding export:&err];
    NSData *newData = [newBinding export:&err];
    XCTAssertNotNil(primData); XCTAssertNotNil(subData); XCTAssertNotNil(oldData); XCTAssertNotNil(newData);

    NSMutableData *wire = [primData mutableCopy];
    [wire appendData:subData];
    [wire appendData:oldData];
    [wire appendData:newData];

    PGPKey *reloaded = [ObjectivePGP readKeysFromData:wire error:&err].firstObject;
    XCTAssertNotNil(reloaded);
    PGPSignaturePacket *kept = reloaded.publicKey.subKeys[0].bindingSignature;
    XCTAssertEqualWithAccuracy([kept.creationDate timeIntervalSince1970], [newBinding.creationDate timeIntervalSince1970], 0.5, @"loader must keep newest subkey binding");

    NSData *reExported = [reloaded export:PGPKeyTypePublic error:&err];
    PGPKey *re2 = [ObjectivePGP readKeysFromData:reExported error:&err].firstObject;
    PGPSignaturePacket *kept2 = re2.publicKey.subKeys[0].bindingSignature;
    XCTAssertEqualWithAccuracy([kept2.creationDate timeIntervalSince1970], [newBinding.creationDate timeIntervalSince1970], 0.5, @"re-export must preserve renewed binding");
}

- (void)testR6SubkeyRevocationBeforeBindingSurvivesPacketRoundTrip {
    NSError *err = nil;
    PGPKey *k = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"rev <r@x>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(k);
    if (!k) { return; }
    PGPPacket *prim = k.publicKey.primaryKeyPacket;
    PGPPacket *sub = k.publicKey.subKeys[0].primaryKeyPacket;
    PGPSignaturePacket *bind = k.publicKey.subKeys[0].bindingSignature;

    PGPSignaturePacket *rev = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyRevocation hashAlgorithm:PGPHashSHA256];
    rev.version = 4;

    PGPPartialKey *loaded = [[PGPPartialKey alloc] initWithPackets:@[prim, sub, rev, bind]];
    PGPPartialSubKey *subKey = loaded.subKeys.firstObject;
    XCTAssertNotNil(subKey.bindingSignature, @"0x18 binding after 0x28 revocation must not be dropped");
    XCTAssertNotNil(subKey.revocationSignature, @"0x28 revocation must attach to subkey");

    NSArray<PGPPacket *> *partialAll = [[NSArray<PGPPacket *> arrayWithObject:prim] arrayByAddingObjectsFromArray:[subKey allPackets]];
    PGPPartialKey *reloaded = [[PGPPartialKey alloc] initWithPackets:partialAll];
    PGPPartialSubKey *sub2 = reloaded.subKeys.firstObject;
    XCTAssertNotNil(sub2.bindingSignature, @"round-trip allPackets order (revocation before binding) lost binding");
    XCTAssertNotNil(sub2.revocationSignature, @"round-trip lost revocation");
}

- (void)testR6RecipientWithoutCipherPreferencesWorksWithMLKEM {
    NSError *err = nil;
    PGPKeyGenerator *gen = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES128 hashAlgorithm:PGPHashSHA256];
    PGPKey *carol = [gen generateFor:@"carol <c@x>" passphrase:nil];
    PGPKey *m = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"m <m@x>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(carol);
    XCTAssertNotNil(m);
    if (!carol || !m) { return; }

    for (PGPPartialKey *pk in @[carol.publicKey, carol.secretKey]) {
        for (PGPUser *u in pk.users) {
            for (PGPSignaturePacket *c in u.selfCertifications) {
                NSMutableArray<PGPSignatureSubpacket *> *keptSubs = [NSMutableArray array];
                for (PGPSignatureSubpacket *sp in c.hashedSubpackets) {
                    if ((sp.type & 0x7F) != PGPSignatureSubpacketTypePreferredSymetricAlgorithm) { [keptSubs addObject:sp]; }
                }
                c.hashedSubpackets = keptSubs;
            }
        }
    }

    NSData *msg = [@"hello carol" dataUsingEncoding:NSUTF8StringEncoding];
    err = nil;
    NSData *encrypted = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[m, carol] passphraseForKey:nil error:&err];
    XCTAssertNotNil(encrypted, @"ML-KEM + AES-128-implicit recipient must not fail: %@", err);
    if (!encrypted) { return; }

    for (id pkt in [ObjectivePGP readPacketsFromData:encrypted]) {
        if ([pkt isKindOfClass:PGPPublicKeyEncryptedSessionKeyPacket.class]) {
            PGPPublicKeyEncryptedSessionKeyPacket *pkESK = pkt;
            if (pkESK.publicKeyAlgorithm == PGPPublicKeyAlgorithmRSA) {
                PGPSymmetricAlgorithm alg = 0;
                NSData *sk = [pkESK decryptSessionKeyData:(id)[carol.secretKey decryptionPacketForKeyID:pkESK.keyID error:nil] sessionKeyAlgorithm:&alg error:&err];
                XCTAssertNotNil(sk);
                XCTAssertEqual(alg, PGPSymmetricAES128);
            }
        }
    }
    NSData *dec = [ObjectivePGP decrypt:encrypted andVerifySignature:NO usingKeys:@[carol] passphraseForKey:nil error:&err];
    XCTAssertEqualObjects(dec, msg, @"carol failed to decrypt: %@", err);
}

- (PGPSignaturePacket *)r7BuildSignedV6CertOverKey:(PGPKey *)subject userID:(NSString *)uid signerSec:(NSData *)signerSec signerAlg:(PGPPublicKeyAlgorithm)signerAlg issuerPacket:(PGPPublicKeyPacket *)issuerPacket err:(NSError * __autoreleasing * _Nullable)err {
    PGPSignaturePacket *s = [PGPSignaturePacket signaturePacket:PGPSignatureGenericCertificationUserIDandPublicKey hashAlgorithm:PGPHashSHA512];
    s.version = 0x06;
    s.publicKeyAlgorithm = signerAlg;
    s.saltData = [PGPCryptoUtils randomData:16];
    s.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerKeyID andValue:issuerPacket.keyID]];
    NSData *toSign = [s buildPGCDataToSignForType:PGPSignatureGenericCertificationUserIDandPublicKey inputData:nil primaryKeyPacket:(PGPPublicKeyPacket *)subject.publicKey.primaryKeyPacket subKeyPacket:nil userID:uid error:err];
    NSData *digest = [s computePGCDigestForDataToSign:toSign];
    s.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];
    s.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:signerSec algorithm:signerAlg error:err];
    return s;
}

- (void)testR7SignOnlySubkeyCannotCertifyOtherKeys {
    NSError *err = nil;
    PGPKey *root = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"root" hashAlgorithm:PGPHashSHA512 passphrase:nil error:&err];
    PGPKey *u = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"user" hashAlgorithm:PGPHashSHA512 passphrase:nil error:&err];
    XCTAssertNotNil(root); XCTAssertNotNil(u);
    if (!root || !u) { return; }

    NSData *subSec = nil;
    NSData *subPub = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 secretKeyData:&subSec error:&err];
    XCTAssertNotNil(subPub); XCTAssertNotNil(subSec);

    PGPPublicSubKeyPacket *subPkRaw = [[PGPPublicSubKeyPacket alloc] init];
    subPkRaw.version = 0x06;
    subPkRaw.createDate = [NSDate date];
    subPkRaw.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLDSA65_Ed25519;
    subPkRaw.rawPublicKeyData = subPub;
    PGPPublicSubKeyPacket *subPk = (PGPPublicSubKeyPacket *)[PGPPacketFactory packetWithData:[subPkRaw export:&err] offset:0 consumedBytes:nil];
    XCTAssertNotNil(subPk);

    PGPSignaturePacket *bind = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyBinding hashAlgorithm:PGPHashSHA512];
    bind.version = 0x06;
    bind.publicKeyAlgorithm = ((PGPPublicKeyPacket *)root.publicKey.primaryKeyPacket).publicKeyAlgorithm;
    bind.saltData = [PGPCryptoUtils randomData:16];
    bind.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowSignData)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerKeyID andValue:((PGPPublicKeyPacket *)root.publicKey.primaryKeyPacket).keyID]
    ];
    NSData *bToSign = [bind buildPGCDataToSignForType:PGPSignatureSubkeyBinding inputData:nil primaryKeyPacket:(PGPPublicKeyPacket *)root.publicKey.primaryKeyPacket subKeyPacket:subPk userID:nil error:&err];
    NSData *bDigest = [bind computePGCDigestForDataToSign:bToSign];
    bind.signedHashValueData = [bDigest subdataWithRange:NSMakeRange(0, 2)];
    PGPSecretKeyPacket *rootSec = (PGPSecretKeyPacket *)root.secretKey.primaryKeyPacket;
    bind.rawSignatureData = [PGPPQCSignatures signDataDigest:bDigest secretKeyData:rootSec.rawSecretKeyData algorithm:rootSec.publicKeyAlgorithm error:&err];
    PGPSignaturePacket *parsedBind = bind;
    XCTAssertNotNil(parsedBind);
    XCTAssertTrue([parsedBind verifyKeyBindingSignatureWithPrimaryKeyPacket:(PGPPublicKeyPacket *)root.publicKey.primaryKeyPacket subKeyPacket:subPk], @"sanity binding must verify");

    PGPPartialSubKey *fakeSub = [[PGPPartialSubKey alloc] initWithPacket:subPk];
    fakeSub.bindingSignature = parsedBind;
    root.publicKey.subKeys = @[fakeSub];

    PGPSignaturePacket *s = [self r7BuildSignedV6CertOverKey:u userID:@"cert me" signerSec:subSec signerAlg:PGPPublicKeyAlgorithmMLDSA65_Ed25519 issuerPacket:subPk err:&err];
    NSData *sToSign = [s buildPGCDataToSignForType:PGPSignatureGenericCertificationUserIDandPublicKey inputData:nil primaryKeyPacket:(PGPPublicKeyPacket *)u.publicKey.primaryKeyPacket subKeyPacket:nil userID:@"cert me" error:&err];
    NSData *sDigest = [s computePGCDigestForDataToSign:sToSign];
    XCTAssertTrue([PGPPQCSignatures verifyDataDigest:sDigest signatureData:s.rawSignatureData publicKeyData:subPub algorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519], @"sanity subkey signature must be cryptographically valid");

    err = nil;
    XCTAssertFalse([s verifyCertificateSignature:u rootCert:root userID:@"cert me" error:&err], @"sign-only subkey without certify flag/back-sig must not certify keys");
}

- (void)testR7PrimaryWithoutCertifyFlagCannotCertify {
    NSError *err = nil;
    PGPKey *root = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"root" hashAlgorithm:PGPHashSHA512 passphrase:nil error:&err];
    PGPKey *u = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"user" hashAlgorithm:PGPHashSHA512 passphrase:nil error:&err];
    XCTAssertNotNil(root); XCTAssertNotNil(u);
    if (!root || !u) { return; }

    PGPKey *modPub = [ObjectivePGP readKeysFromData:[root export:PGPKeyTypePublic error:nil] error:nil].firstObject;
    PGPSignaturePacket *ds = nil;
    for (PGPSignaturePacket *s in modPub.publicKey.directSignatures) {
        if (s.type == PGPSignatureDirectlyOnKey) { ds = s; break; }
    }
    XCTAssertNotNil(ds);
    for (PGPSignatureSubpacket *sp in ds.hashedSubpackets) {
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeKeyFlags) {
            sp.value = @[@(PGPSignatureFlagAllowSignData)];
        }
    }
    NSData *toSign = [ds buildPGCDataToSignForType:PGPSignatureDirectlyOnKey inputData:nil primaryKeyPacket:(PGPPublicKeyPacket *)modPub.publicKey.primaryKeyPacket subKeyPacket:nil userID:nil error:nil];
    NSData *digest = [ds computePGCDigestForDataToSign:toSign];
    ds.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:((PGPSecretKeyPacket *)root.secretKey.primaryKeyPacket).rawSecretKeyData algorithm:((PGPSecretKeyPacket *)root.secretKey.primaryKeyPacket).publicKeyAlgorithm error:nil];
    ds.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];
    PGPKey *modReimport = [ObjectivePGP readKeysFromData:[modPub export:PGPKeyTypePublic error:nil] error:nil].firstObject;
    XCTAssertNotNil([modReimport.publicKey keyMetadataSignature], @"modified 0x1F must cryptographically verify");

    PGPSignaturePacket *s = [self r7BuildSignedV6CertOverKey:u userID:@"cert me" signerSec:((PGPSecretKeyPacket *)root.secretKey.primaryKeyPacket).rawSecretKeyData signerAlg:((PGPSecretKeyPacket *)root.secretKey.primaryKeyPacket).publicKeyAlgorithm issuerPacket:(PGPPublicKeyPacket *)modReimport.publicKey.primaryKeyPacket err:&err];
    err = nil;
    XCTAssertFalse([s verifyCertificateSignature:u rootCert:modReimport userID:@"cert me" error:&err], @"root without 0x01 certify flag must not certify");
}

- (void)testR7V6RootWithoutDirectKeySigCannotCertify {
    NSError *err = nil;
    PGPKey *root = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"root" hashAlgorithm:PGPHashSHA512 passphrase:nil error:&err];
    PGPKey *u = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"user" hashAlgorithm:PGPHashSHA512 passphrase:nil error:&err];
    XCTAssertNotNil(root); XCTAssertNotNil(u);
    if (!root || !u) { return; }

    NSMutableData *no1fData = [NSMutableData data];
    for (PGPPacket *p in [ObjectivePGP readPacketsFromData:[root export:PGPKeyTypePublic error:nil]]) {
        if (p.tag == PGPSignaturePacketTag && ((PGPSignaturePacket *)p).type == PGPSignatureDirectlyOnKey) { continue; }
        [no1fData appendData:[p export:nil]];
    }
    PGPKey *strippedRoot = [ObjectivePGP readKeysFromData:no1fData error:nil].firstObject;
    XCTAssertNil([strippedRoot.publicKey keyMetadataSignature]);

    PGPSignaturePacket *s = [self r7BuildSignedV6CertOverKey:u userID:@"cert me" signerSec:((PGPSecretKeyPacket *)root.secretKey.primaryKeyPacket).rawSecretKeyData signerAlg:((PGPSecretKeyPacket *)root.secretKey.primaryKeyPacket).publicKeyAlgorithm issuerPacket:(PGPPublicKeyPacket *)strippedRoot.publicKey.primaryKeyPacket err:&err];
    err = nil;
    XCTAssertFalse([s verifyCertificateSignature:u rootCert:strippedRoot userID:@"cert me" error:&err], @"v6 root without valid 0x1F must not certify");
}

- (void)testR7UnrelatedNewerBindingCannotDisableMLKEMSubkey {
    NSError *err = nil;
    PGPKey *m = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"m <m@x>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    PGPKey *evil = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"e <e@x>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(m); XCTAssertNotNil(evil);
    if (!m || !evil) { return; }

    PGPSignaturePacket *validBind = m.publicKey.subKeys[0].bindingSignature;
    NSData *junkBindData = nil;
    NSArray<PGPPacket *> *evilPackets = [ObjectivePGP readPacketsFromData:[evil export:PGPKeyTypePublic error:nil]];
    for (PGPPacket *p in evilPackets) {
        if (p.tag == PGPSignaturePacketTag && ((PGPSignaturePacket *)p).type == PGPSignatureSubkeyBinding) {
            junkBindData = [p export:&err];
            break;
        }
    }
    XCTAssertNotNil(junkBindData);

    NSMutableData *wire = [[m export:PGPKeyTypePublic error:nil] mutableCopy];
    [wire appendData:junkBindData];
    PGPKey *loaded = [ObjectivePGP readKeysFromData:wire error:&err].firstObject;
    XCTAssertNotNil(loaded);
    PGPSignaturePacket *kept = loaded.publicKey.subKeys[0].bindingSignature;
    XCTAssertEqualObjects(kept.rawSignatureData, validBind.rawSignatureData, @"unrelated junk 0x18 must not replace verified binding");

    NSData *ct = [ObjectivePGP encrypt:[@"m" dataUsingEncoding:NSUTF8StringEncoding] addSignature:NO usingKeys:@[loaded] passphraseForKey:nil error:&err];
    XCTAssertNotNil(ct, @"ML-KEM subkey must remain usable: %@", err);
    if (!ct) { return; }
    BOOL sawMLKEMPKESK = NO;
    for (id p in [ObjectivePGP readPacketsFromData:ct]) {
        if ([p isKindOfClass:PGPPublicKeyEncryptedSessionKeyPacket.class] && ((PGPPublicKeyEncryptedSessionKeyPacket *)p).publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM768_X25519) {
            sawMLKEMPKESK = YES;
        }
    }
    XCTAssertTrue(sawMLKEMPKESK, @"expected ML-KEM PKESK algorithm 35");
}

- (void)testR7Issue93FixtureKeyEncrypts {
    NSString *path = [[PGPTestUtils filesBundle] pathForResource:@"issue93-keys2" ofType:@"asc"];
    XCTAssertNotNil(path);
    NSError *err = nil;
    NSArray<PGPKey *> *keys = [ObjectivePGP readKeysFromPath:path error:&err];
    XCTAssertGreaterThan(keys.count, (NSUInteger)0);
    PGPKey *key = keys.firstObject;
    err = nil;
    NSData *enc = [ObjectivePGP encrypt:[@"issue93" dataUsingEncoding:NSUTF8StringEncoding] addSignature:NO usingKeys:@[key] passphraseForKey:nil error:&err];
    XCTAssertNotNil(enc, @"issue93-keys2 fixture must encrypt like HEAD: %@", err);
}

- (void)testR7V6AEADWrongPassphraseReturnsPassphraseInvalid {
    NSError *err = nil;
    PGPKey *k = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"l <l@x>" hashAlgorithm:PGPHashSHA256 passphrase:@"right" error:&err];
    XCTAssertNotNil(k);
    if (!k) { return; }
    err = nil;
    XCTAssertNil([k decryptedWithPassphrase:@"wrong" error:&err]);
    XCTAssertEqual(err.code, (NSInteger)PGPErrorPassphraseInvalid, @"unlock wrong pass error code = %ld (%@)", (long)err.code, err);

    NSData *msg = [@"secret msg" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *ct = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[k] passphraseForKey:nil error:&err];
    XCTAssertNotNil(ct);
    err = nil;
    NSData *dec = [ObjectivePGP decrypt:ct andVerifySignature:NO usingKeys:@[k] passphraseForKey:^NSString *(PGPKey *key) { return @"wrong"; } error:&err];
    XCTAssertNil(dec);
    XCTAssertEqual(err.code, (NSInteger)PGPErrorPassphraseInvalid, @"decrypt wrong pass error code = %ld (%@)", (long)err.code, err);
}

- (void)testR7ImplicitAES128TacitForExplicitCipherListWithoutAES128 {
    NSError *err = nil;
    PGPKeyGenerator *gen = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES128 hashAlgorithm:PGPHashSHA256];
    PGPKey *r = [gen generateFor:@"r <r@x>" passphrase:nil];
    PGPKey *m = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"m <m@x>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(r); XCTAssertNotNil(m);
    if (!r || !m) { return; }
    [self r6SetPreferredSymAlg:@[@(PGPSymmetricAES192), @(PGPSymmetricCAST5)] onKey:r];
    [self r6SetPreferredSymAlg:@[@(PGPSymmetricAES256)] onKey:m];

    NSData *msg = [@"tacit aes128" dataUsingEncoding:NSUTF8StringEncoding];
    err = nil;
    NSData *encrypted = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[r, m] passphraseForKey:nil error:&err];
    XCTAssertNotNil(encrypted, @"AES-128 tacit at end of preference list must yield common AES-128: %@", err);
    if (!encrypted) { return; }
    NSData *decR = [ObjectivePGP decrypt:encrypted andVerifySignature:NO usingKeys:@[r] passphraseForKey:nil error:&err];
    XCTAssertEqualObjects(decR, msg, @"RSA recipient failed to decrypt: %@", err);
}

- (void)testR8CommonAES256PreferredEvenWhenAES128ListedFirst {
    NSError *err = nil;
    PGPKeyGenerator *gen = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES128 hashAlgorithm:PGPHashSHA256];
    PGPKey *r = [gen generateFor:@"r <r@x>" passphrase:nil];
    PGPKey *m = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"m <m@x>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(r); XCTAssertNotNil(m);
    if (!r || !m) { return; }
    [self r6SetPreferredSymAlg:@[@(PGPSymmetricAES128), @(PGPSymmetricAES256)] onKey:r];
    [self r6SetPreferredSymAlg:@[@(PGPSymmetricAES128), @(PGPSymmetricAES256)] onKey:m];

    NSData *msg = [@"aes256 preferred" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *encrypted = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[r, m] passphraseForKey:nil error:&err];
    XCTAssertNotNil(encrypted);
    if (!encrypted) { return; }
    for (id pkt in [ObjectivePGP readPacketsFromData:encrypted]) {
        if ([pkt isKindOfClass:PGPPublicKeyEncryptedSessionKeyPacket.class] && ((PGPPublicKeyEncryptedSessionKeyPacket *)pkt).publicKeyAlgorithm == PGPPublicKeyAlgorithmRSA) {
            PGPPublicKeyEncryptedSessionKeyPacket *pkESK = pkt;
            PGPSymmetricAlgorithm alg = 0;
            NSData *sk = [pkESK decryptSessionKeyData:(id)[r.secretKey decryptionPacketForKeyID:pkESK.keyID error:nil] sessionKeyAlgorithm:&alg error:&err];
            XCTAssertNotNil(sk);
            XCTAssertEqual(alg, PGPSymmetricAES256, @"AES-256 should be preferred when all recipients support it (RFC 9980 §7.1)");
        }
    }
    NSData *dec = [ObjectivePGP decrypt:encrypted andVerifySignature:NO usingKeys:@[r] passphraseForKey:nil error:&err];
    XCTAssertEqualObjects(dec, msg);
}

- (NSData *)r9ManualFramingWithMarker:(uint8_t)marker body:(NSData *)body uidData:(NSData *)uidData {
    NSMutableData *out = [NSMutableData data];
    if (marker == 0x9B) {
        uint32_t bodyLenBE = CFSwapInt32HostToBig((uint32_t)body.length);
        [out appendBytes:&marker length:1];
        [out appendBytes:&bodyLenBE length:4];
    } else {
        uint8_t hdr[3] = {marker, (uint8_t)(body.length >> 8), (uint8_t)(body.length & 0xFF)};
        [out appendBytes:hdr length:3];
    }
    [out appendData:body];
    uint8_t b4 = 0xB4;
    uint32_t uidLenBE = CFSwapInt32HostToBig((uint32_t)uidData.length);
    [out appendBytes:&b4 length:1];
    [out appendBytes:&uidLenBE length:4];
    [out appendData:uidData];
    return out;
}

- (void)testR9V6CertOverV4KeyUses0x9BFraming {
    NSError *err = nil;
    PGPKey *root = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"root" hashAlgorithm:PGPHashSHA512 passphrase:nil error:&err];
    PGPKey *u = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"v4contact" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(root); XCTAssertNotNil(u);
    if (!root || !u) { return; }
    NSString *uid = @"v4contact";
    PGPPublicKeyPacket *subjPrim = (PGPPublicKeyPacket *)u.publicKey.primaryKeyPacket;
    NSData *body = [subjPrim exportKeyPacketOldStyle];
    body = [body subdataWithRange:NSMakeRange(3, body.length - 3)];
    NSData *uidBytes = [uid dataUsingEncoding:NSUTF8StringEncoding];
    NSData *specFraming = [self r9ManualFramingWithMarker:0x9B body:body uidData:uidBytes];
    NSData *wrongFraming = [self r9ManualFramingWithMarker:0x99 body:body uidData:uidBytes];

    PGPPublicKeyPacket *rootPrim = (PGPPublicKeyPacket *)root.publicKey.primaryKeyPacket;
    PGPSecretKeyPacket *rootSec = (PGPSecretKeyPacket *)root.secretKey.primaryKeyPacket;

    PGPSignaturePacket *sSpec = [PGPSignaturePacket signaturePacket:PGPSignatureGenericCertificationUserIDandPublicKey hashAlgorithm:PGPHashSHA512];
    sSpec.version = 0x06;
    sSpec.publicKeyAlgorithm = rootPrim.publicKeyAlgorithm;
    sSpec.saltData = [PGPCryptoUtils randomData:16];
    sSpec.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]], [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerKeyID andValue:rootPrim.keyID]];
    NSData *built = [sSpec buildPGCDataToSignForType:PGPSignatureGenericCertificationUserIDandPublicKey inputData:nil primaryKeyPacket:subjPrim subKeyPacket:nil userID:uid error:&err];
    XCTAssertEqualObjects(built, specFraming, @"v6 signature over v4 key must frame key as 0x9B + uint32 per RFC 9580 §5.2.4");

    NSData *dSpec = [sSpec computePGCDigestForDataToSign:specFraming];
    sSpec.signedHashValueData = [dSpec subdataWithRange:NSMakeRange(0, 2)];
    sSpec.rawSignatureData = [PGPPQCSignatures signDataDigest:dSpec secretKeyData:rootSec.rawSecretKeyData algorithm:rootSec.publicKeyAlgorithm error:&err];
    XCTAssertNotNil(sSpec.rawSignatureData);
    XCTAssertTrue([PGPPQCSignatures verifyDataDigest:dSpec signatureData:sSpec.rawSignatureData publicKeyData:rootPrim.rawPublicKeyData algorithm:rootPrim.publicKeyAlgorithm]);
    XCTAssertTrue([sSpec verifyCertificateSignature:u rootCert:root userID:uid error:&err], @"spec 0x9B-framed v6 cert over v4 key must verify: %@", err);

    PGPSignaturePacket *sWrong = [PGPSignaturePacket signaturePacket:PGPSignatureGenericCertificationUserIDandPublicKey hashAlgorithm:PGPHashSHA512];
    sWrong.version = 0x06;
    sWrong.publicKeyAlgorithm = sSpec.publicKeyAlgorithm;
    sWrong.saltData = sSpec.saltData;
    sWrong.hashedSubpackets = sSpec.hashedSubpackets;
    NSData *dWrong = [sWrong computePGCDigestForDataToSign:wrongFraming];
    sWrong.signedHashValueData = [dWrong subdataWithRange:NSMakeRange(0, 2)];
    sWrong.rawSignatureData = [PGPPQCSignatures signDataDigest:dWrong secretKeyData:rootSec.rawSecretKeyData algorithm:rootSec.publicKeyAlgorithm error:&err];
    XCTAssertFalse([sWrong verifyCertificateSignature:u rootCert:root userID:uid error:&err], @"0x99-framed v6 cert over v4 key must be rejected");
}

- (void)testR9EdDSASignatureWithLeadingZeroRSVerifies {
    __block PGPKey *key = nil;
    XCTAssertNoThrow(key = [[[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmEdDSA keyBitsLength:0 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA512] generateFor:@"ed <ed@x>" passphrase:nil]);
    XCTAssertNotNil(key);
    if (!key) { return; }
    PGPPublicKeyPacket *signerPub = (PGPPublicKeyPacket *)key.publicKey.primaryKeyPacket;

    NSUInteger foundShort = 0;
    BOOL controlOK = NO;
    for (uint32_t i = 0; i < 8000 && foundShort < 6; i++) {
        NSData *msg = [NSData dataWithBytes:&i length:sizeof(i)];
        NSArray<PGPMPI *> *mpis = [PGPEC sign:msg key:key withHashAlgorithm:PGPHashSHA512];
        if (mpis.count != 2) { continue; }
        NSData *rBytes = [(PGPMPI *)mpis[0] bodyData];
        NSData *sBytes = [(PGPMPI *)mpis[1] bodyData];
        BOOL hasShort = (rBytes.length < 32 || sBytes.length < 32);
        if (!hasShort && !controlOK) {
            PGPSignaturePacket *sig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA512];
            sig.signatureMPIs = mpis;
            controlOK = [PGPEC verify:msg signature:sig withPublicKeyPacket:signerPub withHashAlgorithm:PGPHashSHA512];
        }
        if (hasShort) {
            PGPSignaturePacket *sig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA512];
            sig.signatureMPIs = mpis;
            foundShort++;
            XCTAssertTrue([PGPEC verify:msg signature:sig withPublicKeyPacket:signerPub withHashAlgorithm:PGPHashSHA512], @"valid EdDSA signature with stripped leading-zero R/S must verify");
        }
    }
    XCTAssertTrue(controlOK, @"control full-length EdDSA signature verify must pass");
    XCTAssertGreaterThan(foundShort, (NSUInteger)0, @"expected at least one leading-zero R/S signature in 8000 trials");
}

- (void)testR9MismatchedIssuerFingerprintVersionRejected {
    NSError *err = nil;
    PGPKey *k = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"k <k@x>" hashAlgorithm:PGPHashSHA512 passphrase:nil error:&err];
    XCTAssertNotNil(k);
    if (!k) { return; }
    NSData *msg = [@"fingerprint version mismatch test" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *sigData = [ObjectivePGP sign:msg detached:YES usingKeys:@[k] passphraseForKey:nil error:&err];
    XCTAssertNotNil(sigData);
    PGPSignaturePacket *s = nil;
    for (PGPPacket *p in [ObjectivePGP readPacketsFromData:sigData]) {
        if ([p isKindOfClass:PGPSignaturePacket.class]) { s = (PGPSignaturePacket *)p; break; }
    }
    XCTAssertNotNil(s);
    if (!s) { return; }

    PGPPublicKeyPacket *prim = (PGPPublicKeyPacket *)k.publicKey.primaryKeyPacket;
    NSMutableData *badFp = [NSMutableData dataWithCapacity:33];
    uint8_t wrongVer = 0x04;
    [badFp appendBytes:&wrongVer length:1];
    NSData *fpHashed = [prim fingerprint].hashedData;
    [badFp appendData:[fpHashed subdataWithRange:NSMakeRange(fpHashed.length - 32, 32)]];

    NSMutableArray<PGPSignatureSubpacket *> *newSubs = [NSMutableArray array];
    BOOL replacedFp = NO;
    for (PGPSignatureSubpacket *sp in s.hashedSubpackets) {
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeIssuerFingerprint) {
            [newSubs addObject:[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:badFp]];
            replacedFp = YES;
        } else {
            [newSubs addObject:sp];
        }
    }
    if (!replacedFp) { [newSubs addObject:[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:badFp]]; }
    [newSubs addObject:[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerKeyID andValue:prim.keyID]];
    s.hashedSubpackets = newSubs;

    NSData *toSign = [s buildPGCDataToSignForType:s.type inputData:msg primaryKeyPacket:nil subKeyPacket:nil userID:nil error:&err];
    NSData *digest = [s computePGCDigestForDataToSign:toSign];
    s.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];
    PGPSecretKeyPacket *sec = (PGPSecretKeyPacket *)k.secretKey.primaryKeyPacket;
    s.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:sec.rawSecretKeyData algorithm:s.publicKeyAlgorithm error:&err];
    XCTAssertNotNil(s.rawSignatureData);
    XCTAssertTrue([PGPPQCSignatures verifyDataDigest:digest signatureData:s.rawSignatureData publicKeyData:prim.rawPublicKeyData algorithm:s.publicKeyAlgorithm], @"sanity signature must be cryptographically valid");

    XCTAssertFalse([s verifyData:msg publicKey:k error:&err], @"v6 signature with v4 Issuer Fingerprint version octet must be treated malformed (RFC 9580 §5.2.3.35)");
}

- (void)testR11Issue84EmptyEmbeddedSubpacketKeepsBindingAndSubkey {
    NSString *path = [[PGPTestUtils filesBundle] pathForResource:@"issue84-key" ofType:@"asc"];
    XCTAssertNotNil(path);
    NSData *armored = [NSData dataWithContentsOfFile:path];
    NSData *binaryOrig = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:armored error:nil].firstObject;
    XCTAssertNotNil(binaryOrig);

    NSError *err = nil;
    PGPKey *k = [ObjectivePGP readKeysFromData:armored error:&err].firstObject;
    XCTAssertNotNil(k);
    if (!k) { return; }
    XCTAssertEqual(k.publicKey.subKeys.count, (NSUInteger)1);
    PGPPartialSubKey *sub = k.publicKey.subKeys.firstObject;
    XCTAssertNotNil(sub.bindingSignature, @"issue84 binding signature with empty Embedded Signature subpacket must not be discarded");

    PGPPacket *encKey = [k.publicKey encryptionKeyPacket:&err];
    XCTAssertNotNil(encKey, @"issue84 encryption key must be selectable: %@", err);
    XCTAssertEqualObjects(((PGPPublicKeyPacket *)encKey).keyID.longIdentifier, sub.keyID.longIdentifier, @"encryption must go to subkey, not primary");

    NSData *msg = [@"issue84 msg" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *ct = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[k] passphraseForKey:nil error:&err];
    XCTAssertNotNil(ct);
    BOOL encToSubkey = NO;
    for (id p in [ObjectivePGP readPacketsFromData:ct]) {
        if ([p isKindOfClass:PGPPublicKeyEncryptedSessionKeyPacket.class]) {
            PGPKeyID *pkid = ((PGPPublicKeyEncryptedSessionKeyPacket *)p).keyID;
            if ([pkid.longIdentifier isEqualToString:sub.keyID.longIdentifier]) { encToSubkey = YES; }
        }
    }
    XCTAssertTrue(encToSubkey, @"PKESK recipient must be the encryption subkey");

    NSData *reExp = [k export:PGPKeyTypePublic error:&err];
    XCTAssertEqual(reExp.length, binaryOrig.length, @"public export packet bodies must keep exact total length (header format may be canonicalized)");
    PGPKey *reImported = [ObjectivePGP readKeysFromData:reExp error:&err].firstObject;
    XCTAssertNotNil(reImported);
    XCTAssertEqual(reImported.publicKey.subKeys.count, (NSUInteger)1);
    XCTAssertNotNil(reImported.publicKey.subKeys.firstObject.bindingSignature, @"re-imported binding signature must still be present");
    NSData *reExp2 = [reImported export:PGPKeyTypePublic error:&err];
    XCTAssertEqualObjects(reExp2, reExp, @"canonical re-export must be stable with binding and empty subpacket preserved");

    const uint8_t emptyHdrBytes[2] = {0x01, 0x20};
    PGPSignatureSubpacketHeader *hdr = [PGPSignatureSubpacket subpacketHeaderFromData:[NSData dataWithBytes:emptyHdrBytes length:2]];
    XCTAssertNotNil(hdr);
    __block PGPSignatureSubpacket *emptySub = nil;
    XCTAssertNoThrow((emptySub = [[PGPSignatureSubpacket alloc] initWithHeader:hdr body:[NSData data]]));
    XCTAssertNotNil(emptySub);
    XCTAssertNil(emptySub.value);
}

- (void)testR11ExpiredDirectKeySignatureNotSelected {
    NSError *err = nil;
    PGPKey *k = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"exp <e@x>" hashAlgorithm:PGPHashSHA512 passphrase:nil error:&err];
    XCTAssertNotNil(k);
    if (!k) { return; }

    PGPKey *signer = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[k.secretKey.primaryKeyPacket]] publicKey:[[PGPPartialKey alloc] initWithPackets:@[k.publicKey.primaryKeyPacket]]];
    PGPPublicKeyPacket *prim = (PGPPublicKeyPacket *)k.publicKey.primaryKeyPacket;

    PGPSignaturePacket *(^makeDS)(NSTimeInterval, NSNumber *) = ^PGPSignaturePacket *(NSTimeInterval offset, NSNumber *expiry) {
        PGPSignaturePacket *ds = [PGPSignaturePacket signaturePacket:PGPSignatureDirectlyOnKey hashAlgorithm:PGPHashSHA256];
        NSMutableArray<PGPSignatureSubpacket *> *subs = [NSMutableArray arrayWithObjects:
            [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate dateWithTimeIntervalSinceNow:offset]],
            [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowCertifyOtherKeys), @(PGPSignatureFlagAllowSignData)]],
            nil];
        if (expiry) { [subs addObject:[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureExpirationTime andValue:expiry]]; }
        ds.hashedSubpackets = subs;
        NSError *blockErr = nil;
        BOOL ok = [ds signData:nil withKey:signer subKey:nil passphrase:nil userID:nil error:&blockErr];
        XCTAssertTrue(ok, @"sign 0x1F failed: %@", blockErr);
        return ds;
    };

    PGPSignaturePacket *olderGood = makeDS(-500, nil);
    PGPSignaturePacket *expiredNewer = makeDS(-20, @10);
    XCTAssertTrue([olderGood verifyDirectKeySignatureWithPrimaryKeyPacket:prim], @"older good 0x1F must verify");
    XCTAssertTrue([expiredNewer verifyDirectKeySignatureWithPrimaryKeyPacket:prim], @"expired 0x1F must still be cryptographically valid");
    XCTAssertFalse(olderGood.isExpired);
    XCTAssertTrue(expiredNewer.isExpired);

    PGPPartialKey *onlyExpiredPub = [k.publicKey copy];
    onlyExpiredPub.directSignatures = @[expiredNewer];
    XCTAssertNil([onlyExpiredPub keyMetadataSignature], @"expired-only 0x1F must not serve as key metadata");

    PGPKey *expiredOnlyKey = [[PGPKey alloc] initWithSecretKey:nil publicKey:onlyExpiredPub];
    NSData *msg = [@"expired meta test" dataUsingEncoding:NSUTF8StringEncoding];
    err = nil;
    XCTAssertNil([ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[expiredOnlyKey] passphraseForKey:nil error:&err], @"v6 key whose only 0x1F expired must not encrypt");
    XCTAssertNotNil(err);

    PGPPartialKey *bothPub = [k.publicKey copy];
    bothPub.directSignatures = @[olderGood, expiredNewer];
    XCTAssertEqual([bothPub keyMetadataSignature], olderGood, @"unexpired older 0x1F must be chosen over newer expired 0x1F");
    PGPKey *bothKey = [[PGPKey alloc] initWithSecretKey:nil publicKey:bothPub];
    NSData *ct = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[bothKey] passphraseForKey:nil error:&err];
    XCTAssertNotNil(ct, @"key with valid unexpired 0x1F alongside expired one must encrypt: %@", err);
}

- (PGPSignatureSubpacket *)r12SubpacketWithWireType:(uint8_t)wireType bodyByte:(uint8_t)b {
    const uint8_t hdrBytes[2] = {0x02, wireType};
    PGPSignatureSubpacketHeader *hdr = [PGPSignatureSubpacket subpacketHeaderFromData:[NSData dataWithBytes:hdrBytes length:2]];
    return [[PGPSignatureSubpacket alloc] initWithHeader:hdr body:[NSData dataWithBytes:&b length:1]];
}

- (PGPSignaturePacket *)r12DirectKeySigOnKey:(PGPKey *)k extraHashed:(PGPSignatureSubpacket *)extra {
    NSError *err = nil;
    PGPPublicKeyPacket *prim = (PGPPublicKeyPacket *)k.publicKey.primaryKeyPacket;
    PGPSignaturePacket *ds = [PGPSignaturePacket signaturePacket:PGPSignatureDirectlyOnKey hashAlgorithm:PGPHashSHA512];
    ds.version = 0x06;
    ds.publicKeyAlgorithm = prim.publicKeyAlgorithm;
    ds.saltData = [PGPCryptoUtils randomData:16];
    NSMutableArray *subs = [NSMutableArray arrayWithObjects:
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowCertifyOtherKeys), @(PGPSignatureFlagAllowSignData)]],
        nil];
    if (extra) { [subs addObject:extra]; }
    ds.hashedSubpackets = subs;
    NSData *toSign = [ds buildPGCDataToSignForType:PGPSignatureDirectlyOnKey inputData:nil primaryKeyPacket:prim subKeyPacket:nil userID:nil error:&err];
    NSData *digest = [ds computePGCDigestForDataToSign:toSign];
    ds.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];
    ds.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:((PGPSecretKeyPacket *)k.secretKey.primaryKeyPacket).rawSecretKeyData algorithm:ds.publicKeyAlgorithm error:&err];
    return ds;
}

- (void)testR12UnknownCriticalHashedSubpacketRejectedNonCriticalAccepted {
    NSError *err = nil;
    PGPKey *k = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"crit <c@x>" hashAlgorithm:PGPHashSHA512 passphrase:nil error:&err];
    XCTAssertNotNil(k);
    if (!k) { return; }

    NSData *msg = [@"unknown critical subpacket test" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *sigData = [ObjectivePGP sign:msg detached:YES usingKeys:@[k] passphraseForKey:nil error:&err];
    PGPSignaturePacket *baseSig = nil;
    for (PGPPacket *p in [ObjectivePGP readPacketsFromData:sigData]) {
        if ([p isKindOfClass:PGPSignaturePacket.class]) { baseSig = (PGPSignaturePacket *)p; break; }
    }
    XCTAssertNotNil(baseSig);
    if (!baseSig) { return; }

    PGPSignatureSubpacket *critSub = [self r12SubpacketWithWireType:(uint8_t)(99 | 0x80) bodyByte:0x2A];
    XCTAssertTrue(critSub.isCritical);
    XCTAssertEqual((critSub.type & 0x7F), 99);

    PGPSignatureSubpacket *nonCritSub = [self r12SubpacketWithWireType:99 bodyByte:0x2B];
    XCTAssertFalse(nonCritSub.isCritical);

    PGPSignaturePacket *sCrit = [baseSig copy];
    sCrit.hashedSubpackets = [baseSig.hashedSubpackets arrayByAddingObject:critSub];
    NSData *toSignC = [sCrit buildPGCDataToSignForType:sCrit.type inputData:msg primaryKeyPacket:nil subKeyPacket:nil userID:nil error:&err];
    NSData *dC = [sCrit computePGCDigestForDataToSign:toSignC];
    sCrit.signedHashValueData = [dC subdataWithRange:NSMakeRange(0, 2)];
    PGPSecretKeyPacket *sec = (PGPSecretKeyPacket *)k.secretKey.primaryKeyPacket;
    sCrit.rawSignatureData = [PGPPQCSignatures signDataDigest:dC secretKeyData:sec.rawSecretKeyData algorithm:sCrit.publicKeyAlgorithm error:&err];
    XCTAssertTrue([PGPPQCSignatures verifyDataDigest:dC signatureData:sCrit.rawSignatureData publicKeyData:((PGPPublicKeyPacket *)k.publicKey.primaryKeyPacket).rawPublicKeyData algorithm:sCrit.publicKeyAlgorithm], @"sanity crit sig cryptographically valid");
    XCTAssertFalse([sCrit verifyData:msg publicKey:k error:&err], @"unknown critical hashed subpacket must cause signature to be ignored (RFC 9580 §5.2.5)");

    PGPSignaturePacket *sNonCrit = [baseSig copy];
    sNonCrit.hashedSubpackets = [baseSig.hashedSubpackets arrayByAddingObject:nonCritSub];
    NSData *toSignN = [sNonCrit buildPGCDataToSignForType:sNonCrit.type inputData:msg primaryKeyPacket:nil subKeyPacket:nil userID:nil error:&err];
    NSData *dN = [sNonCrit computePGCDigestForDataToSign:toSignN];
    sNonCrit.signedHashValueData = [dN subdataWithRange:NSMakeRange(0, 2)];
    sNonCrit.rawSignatureData = [PGPPQCSignatures signDataDigest:dN secretKeyData:sec.rawSecretKeyData algorithm:sNonCrit.publicKeyAlgorithm error:&err];
    XCTAssertTrue([sNonCrit verifyData:msg publicKey:k error:&err], @"unknown non-critical hashed subpacket must still verify: %@", err);

    PGPPublicKeyPacket *prim = (PGPPublicKeyPacket *)k.publicKey.primaryKeyPacket;
    PGPSignaturePacket *dsClean = [self r12DirectKeySigOnKey:k extraHashed:nil];
    XCTAssertTrue([dsClean verifyDirectKeySignatureWithPrimaryKeyPacket:prim], @"control 0x1F verify must pass");
    PGPSignaturePacket *dsCrit = [self r12DirectKeySigOnKey:k extraHashed:critSub];
    XCTAssertFalse([dsCrit verifyDirectKeySignatureWithPrimaryKeyPacket:prim], @"0x1F with unknown critical hashed subpacket must fail verify");
}

- (void)testR12UnhashedFlagsAndExpiryIgnoredForV6KeyMetadata {
    NSError *err = nil;
    PGPKey *k = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"u <u@x>" hashAlgorithm:PGPHashSHA512 passphrase:nil error:&err];
    XCTAssertNotNil(k);
    if (!k) { return; }
    PGPPublicKeyPacket *prim = (PGPPublicKeyPacket *)k.publicKey.primaryKeyPacket;

    PGPSignaturePacket *dsCertOnly = [self r12DirectKeySigOnKey:k extraHashed:nil];
    NSMutableArray *certOnlySubs = [NSMutableArray array];
    for (PGPSignatureSubpacket *sp in dsCertOnly.hashedSubpackets) {
        if ((sp.type & 0x7F) != PGPSignatureSubpacketTypeKeyFlags) { [certOnlySubs addObject:sp]; continue; }
        [certOnlySubs addObject:[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowCertifyOtherKeys)]]];
    }
    dsCertOnly.hashedSubpackets = certOnlySubs;
    NSData *d1 = [dsCertOnly computePGCDigestForDataToSign:[dsCertOnly buildPGCDataToSignForType:PGPSignatureDirectlyOnKey inputData:nil primaryKeyPacket:prim subKeyPacket:nil userID:nil error:&err]];
    dsCertOnly.signedHashValueData = [d1 subdataWithRange:NSMakeRange(0, 2)];
    dsCertOnly.rawSignatureData = [PGPPQCSignatures signDataDigest:d1 secretKeyData:((PGPSecretKeyPacket *)k.secretKey.primaryKeyPacket).rawSecretKeyData algorithm:dsCertOnly.publicKeyAlgorithm error:&err];
    XCTAssertTrue([dsCertOnly verifyDirectKeySignatureWithPrimaryKeyPacket:prim]);
    XCTAssertFalse(dsCertOnly.canBeUsedToSign);

    dsCertOnly.unhashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowSignData)]]];
    XCTAssertTrue([dsCertOnly verifyDirectKeySignatureWithPrimaryKeyPacket:prim], @"unhashed change must not affect signature crypto validity");
    XCTAssertFalse(dsCertOnly.canBeUsedToSign, @"unhashed KeyFlags must not grant sign capability on v6 0x1F");

    PGPSignaturePacket *dsNoFlags = [self r12DirectKeySigOnKey:k extraHashed:nil];
    NSMutableArray *nfSubs = [NSMutableArray array];
    for (PGPSignatureSubpacket *sp in dsNoFlags.hashedSubpackets) {
        if ((sp.type & 0x7F) != PGPSignatureSubpacketTypeKeyFlags) { [nfSubs addObject:sp]; }
    }
    dsNoFlags.hashedSubpackets = nfSubs;
    NSData *d2 = [dsNoFlags computePGCDigestForDataToSign:[dsNoFlags buildPGCDataToSignForType:PGPSignatureDirectlyOnKey inputData:nil primaryKeyPacket:prim subKeyPacket:nil userID:nil error:&err]];
    dsNoFlags.signedHashValueData = [d2 subdataWithRange:NSMakeRange(0, 2)];
    dsNoFlags.rawSignatureData = [PGPPQCSignatures signDataDigest:d2 secretKeyData:((PGPSecretKeyPacket *)k.secretKey.primaryKeyPacket).rawSecretKeyData algorithm:dsNoFlags.publicKeyAlgorithm error:&err];
    dsNoFlags.unhashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowSignData)]]];
    XCTAssertFalse(dsNoFlags.canBeUsedToSign, @"unhashed KeyFlags must not supply flags when hashed has none on v6");

    PGPSignaturePacket *dsOld = [self r12DirectKeySigOnKey:k extraHashed:nil];
    NSMutableArray *oldSubs = [NSMutableArray array];
    for (PGPSignatureSubpacket *sp in dsOld.hashedSubpackets) {
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeSignatureCreationTime) {
            [oldSubs addObject:[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate dateWithTimeIntervalSinceNow:-500]]];
        } else {
            [oldSubs addObject:sp];
        }
    }
    dsOld.hashedSubpackets = oldSubs;
    NSData *d3 = [dsOld computePGCDigestForDataToSign:[dsOld buildPGCDataToSignForType:PGPSignatureDirectlyOnKey inputData:nil primaryKeyPacket:prim subKeyPacket:nil userID:nil error:&err]];
    dsOld.signedHashValueData = [d3 subdataWithRange:NSMakeRange(0, 2)];
    dsOld.rawSignatureData = [PGPPQCSignatures signDataDigest:d3 secretKeyData:((PGPSecretKeyPacket *)k.secretKey.primaryKeyPacket).rawSecretKeyData algorithm:dsOld.publicKeyAlgorithm error:&err];
    dsOld.unhashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureExpirationTime andValue:@1]];
    XCTAssertTrue([dsOld verifyDirectKeySignatureWithPrimaryKeyPacket:prim]);
    XCTAssertFalse(dsOld.isExpired, @"unhashed Signature Expiration Time must not expire v6 0x1F");
}

- (PGPSignatureSubpacket *)r13WireSubpacketWithType:(uint8_t)wireType body:(NSData *)body {
    NSMutableData *hdrBytes = [NSMutableData dataWithCapacity:3];
    uint8_t lenOctet = (uint8_t)(body.length + 1);
    [hdrBytes appendBytes:&lenOctet length:1];
    [hdrBytes appendBytes:&wireType length:1];
    PGPSignatureSubpacketHeader *hdr = [PGPSignatureSubpacket subpacketHeaderFromData:hdrBytes];
    XCTAssertNotNil(hdr);
    return [[PGPSignatureSubpacket alloc] initWithHeader:hdr body:body];
}

- (void)testR12KnownCriticalTypes35_39_20Accepted {
    NSError *err = nil;
    PGPKey *k = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"k35 <k@x>" hashAlgorithm:PGPHashSHA512 passphrase:nil error:&err];
    XCTAssertNotNil(k);
    if (!k) { return; }
    NSData *msg = [@"signed encrypted recipient fp test" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *sigData = [ObjectivePGP sign:msg detached:YES usingKeys:@[k] passphraseForKey:nil error:&err];
    PGPSignaturePacket *baseSig = nil;
    for (PGPPacket *p in [ObjectivePGP readPacketsFromData:sigData]) {
        if ([p isKindOfClass:PGPSignaturePacket.class]) { baseSig = (PGPSignaturePacket *)p; break; }
    }
    XCTAssertNotNil(baseSig);
    if (!baseSig) { return; }
    PGPPublicKeyPacket *prim = (PGPPublicKeyPacket *)k.publicKey.primaryKeyPacket;
    PGPSecretKeyPacket *sec = (PGPSecretKeyPacket *)k.secretKey.primaryKeyPacket;

    NSMutableData *fp35Body = [NSMutableData dataWithBytes:(uint8_t[]){0x06} length:1];
    NSData *fpHash = [prim fingerprint].hashedData;
    [fp35Body appendData:[fpHash subdataWithRange:NSMakeRange(fpHash.length - 32, 32)]];

    NSArray<PGPSignatureSubpacket *> *cases = @[
        [self r13WireSubpacketWithType:(uint8_t)(PGPSignatureSubpacketTypeIntendedRecipientFingerprint | 0x80) body:fp35Body],
        [self r13WireSubpacketWithType:(uint8_t)(PGPSignatureSubpacketTypePreferredAEADCiphersuites | 0x80) body:[NSData dataWithBytes:(const uint8_t[]){9, 8, 7} length:3]],
        [self r13WireSubpacketWithType:(uint8_t)(PGPSignatureSubpacketTypeNotationData | 0x80) body:[NSData dataWithBytes:(const uint8_t[]){0x10, 0x00, 'x', '=', '1'} length:5]]
    ];

    for (PGPSignatureSubpacket *extra in cases) {
        PGPSignaturePacket *s = [baseSig copy];
        s.hashedSubpackets = [baseSig.hashedSubpackets arrayByAddingObject:extra];
        NSData *toSign = [s buildPGCDataToSignForType:s.type inputData:msg primaryKeyPacket:nil subKeyPacket:nil userID:nil error:&err];
        NSData *digest = [s computePGCDigestForDataToSign:toSign];
        s.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];
        s.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:sec.rawSecretKeyData algorithm:s.publicKeyAlgorithm error:&err];
        XCTAssertTrue([PGPPQCSignatures verifyDataDigest:digest signatureData:s.rawSignatureData publicKeyData:prim.rawPublicKeyData algorithm:s.publicKeyAlgorithm], @"sanity signature must verify crypto for subpacket type %u", extra.type & 0x7F);
        PGPSignatureSubpacketType baseType = (PGPSignatureSubpacketType)(extra.type & 0x7F);
        if (baseType == PGPSignatureSubpacketTypePreferredAEADCiphersuites) {
            XCTAssertTrue([s verifyData:msg publicKey:k error:&err], @"supported critical subpacket type 39 must be accepted: %@", err);
        } else {
            // RFC 9580 §5.2.3.7 & §5.2.3.24: unenforced critical subpackets (e.g. NotationData 20, IntendedRecipientFingerprint 35) MUST be rejected.
            XCTAssertFalse([s verifyData:msg publicKey:k error:&err], @"unenforced critical subpacket type %u must be rejected", (unsigned)baseType);
        }
    }
}

- (PGPSignatureSubpacket *)r14LargeSubpacketType:(uint8_t)wireType body:(NSData *)body {
    NSUInteger lenField = body.length + 1;
    NSMutableData *hdrBytes = [NSMutableData data];
    if (lenField < 192) {
        uint8_t b0 = (uint8_t)lenField;
        [hdrBytes appendBytes:&b0 length:1];
    } else {
        NSUInteger n = lenField - 192;
        uint8_t b2[2] = {(uint8_t)((n >> 8) + 192), (uint8_t)(n & 0xFF)};
        [hdrBytes appendBytes:b2 length:2];
    }
    [hdrBytes appendBytes:&wireType length:1];
    PGPSignatureSubpacketHeader *hdr = [PGPSignatureSubpacket subpacketHeaderFromData:hdrBytes];
    XCTAssertNotNil(hdr);
    return [[PGPSignatureSubpacket alloc] initWithHeader:hdr body:body];
}

- (void)testR13KeyServerPreference8ByteSubpacketParsesFirstByteOnly {
    uint8_t bytes[8] = {PGPKeyServerPreferenceNoModify, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11};
    PGPSignatureSubpacket *sp = [self r14LargeSubpacketType:PGPSignatureSubpacketTypeKeyServerPreference body:[NSData dataWithBytes:bytes length:8]];
    XCTAssertNotNil(sp);
    NSArray *flags = (NSArray *)sp.value;
    XCTAssertEqualObjects(flags, @[@(PGPKeyServerPreferenceNoModify)]);
}

- (void)testR13Compression256ByteSubpacketParsesAll256 {
    NSMutableData *body = [NSMutableData dataWithLength:256];
    memset(body.mutableBytes, 1, 256);
    PGPSignatureSubpacket *sp = [self r14LargeSubpacketType:PGPSignatureSubpacketTypePreferredCompressionAlgorithm body:body];
    NSArray *algs = (NSArray *)sp.value;
    XCTAssertEqual(algs.count, (NSUInteger)256);
}

- (void)testR13RevokedMLKEMSubkeyNotSelectedForEncryption {
    NSError *err = nil;
    PGPKey *m = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"rev-ml <r@x>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(m);
    if (!m) { return; }
    PGPPublicKeyPacket *prim = (PGPPublicKeyPacket *)m.publicKey.primaryKeyPacket;
    PGPPublicKeyPacket *mlSub = (PGPPublicKeyPacket *)m.publicKey.subKeys[0].primaryKeyPacket;
    PGPSignaturePacket *mlBind = m.publicKey.subKeys[0].bindingSignature;

    PGPSignaturePacket *rev = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyRevocation hashAlgorithm:PGPHashSHA256];
    rev.version = 4;
    rev.type = PGPSignatureSubkeyRevocation;
    rev.publicKeyAlgorithm = prim.publicKeyAlgorithm;
    rev.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerKeyID andValue:prim.keyID]
    ];
    NSMutableData *manual = [NSMutableData dataWithData:[prim keyHashDataForSignatureVersion:4]];
    [manual appendData:[mlSub keyHashDataForSignatureVersion:4]];
    NSData *digest = [rev computePGCDigestForDataToSign:manual];
    rev.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];
    PGPSecretKeyPacket *primSec = (PGPSecretKeyPacket *)m.secretKey.primaryKeyPacket;
    rev.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:primSec.rawSecretKeyData algorithm:prim.publicKeyAlgorithm error:&err];
    XCTAssertNotNil(rev.rawSignatureData, @"sign revocation failed: %@", err);
    XCTAssertTrue([PGPPQCSignatures verifyDataDigest:digest signatureData:rev.rawSignatureData publicKeyData:prim.rawPublicKeyData algorithm:prim.publicKeyAlgorithm], @"sanity revocation must be cryptographically valid");

    PGPPartialKey *onlyRevokedPart = [[PGPPartialKey alloc] initWithPackets:@[prim, mlSub, mlBind, rev]];
    XCTAssertNotNil(onlyRevokedPart.subKeys.firstObject.revocationSignature, @"0x28 revocation must attach to subkey");
    PGPKey *onlyRevokedKey = [[PGPKey alloc] initWithSecretKey:nil publicKey:onlyRevokedPart];
    err = nil;
    NSData *ctRevOnly = [ObjectivePGP encrypt:[@"x" dataUsingEncoding:NSUTF8StringEncoding] addSignature:NO usingKeys:@[onlyRevokedKey] passphraseForKey:nil error:&err];
    XCTAssertNil(ctRevOnly, @"must not encrypt to revoked ML-KEM subkey");

    PGPKeyGenerator *g = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmEdDSA keyBitsLength:256 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    g.curveKind = PGPCurveEd25519;
    PGPKey *ec = nil;
    for (int attempt = 0; attempt < 5 && !ec; attempt++) {
        @try { ec = [g generateFor:@"ec <ec@x>" passphrase:nil]; } @catch (NSException *ex) { ec = nil; }
    }
    XCTAssertNotNil(ec);
    if (!ec) { return; }
    PGPPartialSubKey *ecdhPartial = nil;
    for (PGPPartialSubKey *sk in ec.publicKey.subKeys) {
        if (((PGPPublicKeyPacket *)sk.primaryKeyPacket).publicKeyAlgorithm == PGPPublicKeyAlgorithmECDH) { ecdhPartial = sk; break; }
    }
    XCTAssertNotNil(ecdhPartial);
    if (!ecdhPartial) { return; }

    PGPPartialKey *bothPart = [[PGPPartialKey alloc] initWithPackets:@[prim, mlSub, mlBind, rev, ecdhPartial.primaryKeyPacket, ecdhPartial.bindingSignature]];
    PGPKey *bothKey = [[PGPKey alloc] initWithSecretKey:nil publicKey:bothPart];
    err = nil;
    NSData *ctBoth = [ObjectivePGP encrypt:[@"x" dataUsingEncoding:NSUTF8StringEncoding] addSignature:NO usingKeys:@[bothKey] passphraseForKey:nil error:&err];
    XCTAssertNotNil(ctBoth, @"must fall back to unrevoked ECDH subkey: %@", err);
    if (!ctBoth) { return; }
    BOOL sawECDH = NO, sawMLKEM = NO;
    for (id p in [ObjectivePGP readPacketsFromData:ctBoth]) {
        if ([p isKindOfClass:PGPPublicKeyEncryptedSessionKeyPacket.class]) {
            PGPPublicKeyAlgorithm alg = ((PGPPublicKeyEncryptedSessionKeyPacket *)p).publicKeyAlgorithm;
            if (alg == PGPPublicKeyAlgorithmECDH) { sawECDH = YES; }
            if (alg == PGPPublicKeyAlgorithmMLKEM768_X25519) { sawMLKEM = YES; }
        }
    }
    XCTAssertTrue(sawECDH && !sawMLKEM, @"expected PKESK alg 18 (ECDH), no alg 35: sawECDH=%d sawMLKEM=%d", sawECDH, sawMLKEM);
}

- (void)testR14EmptyQEdDSAKeyringImportDoesNotThrow {
    NSString *b64 = @"xv8AAAASBGVT8QAWCSsGAQQB2kcPAQAAzf8AAAAHeCA8eEB4Ps7/AAAAjQRlU/EAAQQAwVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVUAEQEAAcL/AAAAYQQYFggACQUCZVPxAAIbDAAKCRBzojj6gexvIMUXAP0REREREREREREREREREREREREREREREREREREREREREQD5AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    NSData *bytes = [[NSData alloc] initWithBase64EncodedString:b64 options:0];
    XCTAssertEqual(bytes.length, (NSUInteger)287);
    NSError *err = nil;
    __block NSArray<PGPKey *> *keys = nil;
    XCTAssertNoThrow((keys = [ObjectivePGP readKeysFromData:bytes error:&err]));
    XCTAssertEqual(keys.count, (NSUInteger)1, @"malformed EdDSA binding must not crash or drop the key import like HEAD: %@", err);
}

- (void)testR14LaterInvalidRevocationDoesNotHideVerifiedRevocation {
    NSError *err = nil;
    PGPKey *m = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"rev2 <r@x>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(m);
    if (!m) { return; }
    PGPPublicKeyPacket *prim = (PGPPublicKeyPacket *)m.publicKey.primaryKeyPacket;
    PGPPublicKeyPacket *mlSub = (PGPPublicKeyPacket *)m.publicKey.subKeys[0].primaryKeyPacket;
    PGPSignaturePacket *mlBind = m.publicKey.subKeys[0].bindingSignature;

    PGPSignaturePacket *rev = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyRevocation hashAlgorithm:PGPHashSHA256];
    rev.version = 4;
    rev.type = PGPSignatureSubkeyRevocation;
    rev.publicKeyAlgorithm = prim.publicKeyAlgorithm;
    rev.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate dateWithTimeIntervalSinceNow:-100]]
    ];
    NSMutableData *manual = [NSMutableData dataWithData:[prim keyHashDataForSignatureVersion:4]];
    [manual appendData:[mlSub keyHashDataForSignatureVersion:4]];
    NSData *digest = [rev computePGCDigestForDataToSign:manual];
    rev.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];
    rev.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:((PGPSecretKeyPacket *)m.secretKey.primaryKeyPacket).rawSecretKeyData algorithm:prim.publicKeyAlgorithm error:&err];
    XCTAssertNotNil(rev.rawSignatureData);

    PGPSignaturePacket *badRev = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyRevocation hashAlgorithm:PGPHashSHA256];
    badRev.version = 4;
    badRev.type = PGPSignatureSubkeyRevocation;
    badRev.publicKeyAlgorithm = prim.publicKeyAlgorithm;
    badRev.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]]
    ];
    badRev.signedHashValueData = [NSData dataWithBytes:(const uint8_t[]){1, 2} length:2];
    badRev.rawSignatureData = [NSData dataWithBytes:(const uint8_t[64]){0xAA} length:64];

    PGPPartialKey *loaded = [[PGPPartialKey alloc] initWithPackets:@[prim, mlSub, mlBind, rev, badRev]];
    PGPSignaturePacket *keptRev = loaded.subKeys.firstObject.revocationSignature;
    XCTAssertEqualObjects(keptRev.rawSignatureData, rev.rawSignatureData, @"later unverified 0x28 must not replace a verified revocation");

    PGPKey *pubOnly = [[PGPKey alloc] initWithSecretKey:nil publicKey:loaded];
    NSData *ct = [ObjectivePGP encrypt:[@"x" dataUsingEncoding:NSUTF8StringEncoding] addSignature:NO usingKeys:@[pubOnly] passphraseForKey:nil error:&err];
    XCTAssertNil(ct, @"subkey must stay unusable for encryption despite appended bogus 0x28");
}

- (void)testR16V6CreationTimeRequiredInHashedArea {
    NSError *err = nil;
    PGPKey *k = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"ct <c@x>" hashAlgorithm:PGPHashSHA512 passphrase:nil error:&err];
    XCTAssertNotNil(k);
    if (!k) { return; }
    NSData *msg = [@"creation time must test" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *sigData = [ObjectivePGP sign:msg detached:YES usingKeys:@[k] passphraseForKey:nil error:&err];
    PGPSignaturePacket *baseSig = nil;
    for (PGPPacket *p in [ObjectivePGP readPacketsFromData:sigData]) {
        if ([p isKindOfClass:PGPSignaturePacket.class]) { baseSig = (PGPSignaturePacket *)p; break; }
    }
    XCTAssertNotNil(baseSig);
    if (!baseSig) { return; }
    XCTAssertTrue([baseSig verifyData:msg publicKey:k error:&err], @"control sig with Creation Time must verify");

    NSMutableArray *noCtHashed = [NSMutableArray array];
    NSMutableArray *ctOnly = [NSMutableArray array];
    for (PGPSignatureSubpacket *sp in baseSig.hashedSubpackets) {
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeSignatureCreationTime) { [ctOnly addObject:sp]; } else { [noCtHashed addObject:sp]; }
    }

    PGPSignaturePacket *sNoCt = [baseSig copy];
    sNoCt.hashedSubpackets = noCtHashed;
    NSData *toSign1 = [sNoCt buildPGCDataToSignForType:sNoCt.type inputData:msg primaryKeyPacket:nil subKeyPacket:nil userID:nil error:&err];
    NSData *d1 = [sNoCt computePGCDigestForDataToSign:toSign1];
    sNoCt.signedHashValueData = [d1 subdataWithRange:NSMakeRange(0, 2)];
    PGPSecretKeyPacket *sec = (PGPSecretKeyPacket *)k.secretKey.primaryKeyPacket;
    sNoCt.rawSignatureData = [PGPPQCSignatures signDataDigest:d1 secretKeyData:sec.rawSecretKeyData algorithm:sNoCt.publicKeyAlgorithm error:&err];
    XCTAssertTrue([PGPPQCSignatures verifyDataDigest:d1 signatureData:sNoCt.rawSignatureData publicKeyData:((PGPPublicKeyPacket *)k.publicKey.primaryKeyPacket).rawPublicKeyData algorithm:sNoCt.publicKeyAlgorithm]);
    XCTAssertFalse([sNoCt verifyData:msg publicKey:k error:&err], @"v6 signature without hashed Creation Time must fail verify (RFC 9580 §5.2.3.11)");

    PGPSignaturePacket *sUnhashedCt = [baseSig copy];
    sUnhashedCt.hashedSubpackets = noCtHashed;
    sUnhashedCt.unhashedSubpackets = ctOnly;
    NSData *d2 = [sUnhashedCt computePGCDigestForDataToSign:toSign1];
    sUnhashedCt.signedHashValueData = [d2 subdataWithRange:NSMakeRange(0, 2)];
    sUnhashedCt.rawSignatureData = [PGPPQCSignatures signDataDigest:d2 secretKeyData:sec.rawSecretKeyData algorithm:sUnhashedCt.publicKeyAlgorithm error:&err];
    XCTAssertFalse([sUnhashedCt verifyData:msg publicKey:k error:&err], @"v6 Creation Time only in unhashed area must not satisfy hashed-area MUST");
}

- (void)testR16V6SecretAndKeyringArmorOmitCRC24AndRoundTrip {
    NSError *err = nil;
    PGPKey *k = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"arm <a@x>" hashAlgorithm:PGPHashSHA512 passphrase:nil error:&err];
    XCTAssertNotNil(k);
    if (!k) { return; }

    NSData *secBin = [k export:PGPKeyTypeSecret error:&err];
    NSString *secArm = [PGPArmor armored:secBin as:PGPArmorSecretKey];
    XCTAssertNotNil(secArm);
    NSArray<NSString *> *lines = [secArm componentsSeparatedByString:@"\n"];
    BOOL hasCRC = NO;
    for (NSString *l in lines) { if ([l hasPrefix:@"="]) { hasCRC = YES; } }
    XCTAssertFalse(hasCRC, @"v6 secret key armor must not include CRC24 footer");

    NSArray<PGPKey *> *fromSec = [ObjectivePGP readKeysFromData:[secArm dataUsingEncoding:NSUTF8StringEncoding] error:&err];
    XCTAssertEqual(fromSec.count, (NSUInteger)1, @"no-CRC v6 secret armor must re-import: %@", err);

    PGPKeyring *kr = [[PGPKeyring alloc] init];
    NSData *keyringData = [kr exportKey:k armored:YES];
    XCTAssertNotNil(keyringData);
    NSString *krArm = [[NSString alloc] initWithData:keyringData encoding:NSUTF8StringEncoding];
    BOOL krHasCRC = NO;
    for (NSString *l in [krArm componentsSeparatedByString:@"\n"]) { if ([l hasPrefix:@"="]) { krHasCRC = YES; } }
    XCTAssertFalse(krHasCRC, @"v6-only keyring export must not contain CRC24 footer per RFC 9580 §6.1");
}

- (void)testR17SKESKAlongsidePKESKPreservesPassphraseErrors {
    NSError *err = nil;
    PGPKey *k = [[[PGPKeyGenerator alloc] init] generateFor:@"r <r@e>" passphrase:@"right"];
    XCTAssertNotNil(k);
    if (!k) { return; }
    NSData *msg = [@"secret text" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *enc = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[k] passphraseForKey:nil error:&err];
    XCTAssertNotNil(enc);
    if (!enc) { return; }

    PGPS2K *s = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierIteratedAndSalted hashAlgorithm:PGPHashSHA256];
    NSMutableData *b = [NSMutableData dataWithBytes:(const UInt8[]){4, 9} length:2];
    [b appendData:[s export:nil]];
    UInt8 esk[33]; arc4random_buf(esk, sizeof(esk));
    [b appendBytes:esk length:sizeof(esk)];
    NSMutableData *skeskBytes = [NSMutableData data];
    uint8_t hdr[2] = {0xC3, (uint8_t)b.length};
    [skeskBytes appendBytes:hdr length:2];
    [skeskBytes appendData:b];

    UInt32 hdrLen = 0;
    NSUInteger firstSpan = 0;
    PGPPacketTag tag = 0;
    [PGPPacket readPacketBody:enc headerLength:&hdrLen consumedBytes:&firstSpan packetTag:&tag indeterminateLength:nil];
    XCTAssertGreaterThan(firstSpan, (NSUInteger)0);
    NSData *firstPart = [enc subdataWithRange:NSMakeRange(0, firstSpan)];
    NSData *restPart = [enc subdataWithRange:NSMakeRange(firstSpan, enc.length - firstSpan)];

    NSMutableData *ord0 = [skeskBytes mutableCopy];
    [ord0 appendData:enc];
    NSMutableData *ord1 = [firstPart mutableCopy];
    [ord1 appendData:skeskBytes];
    [ord1 appendData:restPart];

    for (NSData *m in @[ord0, ord1]) {
        NSError *dErr = nil;
        NSData *outNil = [ObjectivePGP decrypt:m andVerifySignature:NO usingKeys:@[k] passphraseForKey:nil error:&dErr];
        XCTAssertNil(outNil);
        XCTAssertEqual(dErr.code, (NSInteger)PGPErrorPassphraseRequired, @"expected PassphraseRequired (5), got %ld (%@)", (long)dErr.code, dErr);

        dErr = nil;
        NSData *outWrong = [ObjectivePGP decrypt:m andVerifySignature:NO usingKeys:@[k] passphraseForKey:^NSString *(PGPKey *key) { return key ? @"wrong" : nil; } error:&dErr];
        XCTAssertNil(outWrong);
        XCTAssertEqual(dErr.code, (NSInteger)PGPErrorPassphraseInvalid, @"expected PassphraseInvalid (6), got %ld (%@)", (long)dErr.code, dErr);

        dErr = nil;
        NSData *outRight = [ObjectivePGP decrypt:m andVerifySignature:NO usingKeys:@[k] passphraseForKey:^NSString *(PGPKey *key) { return key ? @"right" : nil; } error:&dErr];
        XCTAssertEqualObjects(outRight, msg, @"correct passphrase must decrypt with SKESK packet present: %@", dErr);
    }
}

- (void)testR17AuthOnlyMLKEMSubkeyNotUsedByFallback {
    NSError *err = nil;
    NSArray<PGPKey *> *keys = @[
        [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"a4 <a@x>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err],
        [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"a6 <a@x>" hashAlgorithm:PGPHashSHA512 passphrase:nil error:&err]
    ];
    for (PGPKey *m in keys) {
        XCTAssertNotNil(m);
        if (!m) { continue; }
        PGPPublicKeyPacket *prim = (PGPPublicKeyPacket *)m.publicKey.primaryKeyPacket;
        PGPPublicKeyPacket *subPk = (PGPPublicKeyPacket *)m.publicKey.subKeys[0].primaryKeyPacket;
        PGPSignaturePacket *origBind = m.publicKey.subKeys[0].bindingSignature;

        PGPSignaturePacket *authBind = [origBind copy];
        NSMutableArray *subs = [NSMutableArray array];
        BOOL replaced = NO;
        for (PGPSignatureSubpacket *sp in authBind.hashedSubpackets) {
            if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeKeyFlags) {
                [subs addObject:[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowSignData)]]];
                replaced = YES;
            } else {
                [subs addObject:sp];
            }
        }
        if (!replaced) { [subs addObject:[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowSignData)]]]; }
        authBind.hashedSubpackets = subs;
        NSData *toSign = [authBind buildPGCDataToSignForType:PGPSignatureSubkeyBinding inputData:nil primaryKeyPacket:prim subKeyPacket:subPk userID:nil error:&err];
        NSData *digest = [authBind computePGCDigestForDataToSign:toSign];
        authBind.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];
        authBind.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:((PGPSecretKeyPacket *)m.secretKey.primaryKeyPacket).rawSecretKeyData algorithm:prim.publicKeyAlgorithm error:&err];
        XCTAssertTrue([authBind verifyKeyBindingSignatureWithPrimaryKeyPacket:prim subKeyPacket:subPk], @"modified auth-only binding must verify crypto");
        XCTAssertFalse(authBind.canBeUsedToEncrypt);

        NSMutableArray<PGPPacket *> *pkts = [NSMutableArray arrayWithObject:prim];
        for (PGPSignaturePacket *ds in m.publicKey.directSignatures) { [pkts addObject:ds]; }
        [pkts addObject:subPk];
        [pkts addObject:authBind];
        PGPPartialKey *part = [[PGPPartialKey alloc] initWithPackets:pkts];
        PGPKey *pubOnly = [[PGPKey alloc] initWithSecretKey:nil publicKey:part];
        err = nil;
        NSData *ct = [ObjectivePGP encrypt:[@"x" dataUsingEncoding:NSUTF8StringEncoding] addSignature:NO usingKeys:@[pubOnly] passphraseForKey:nil error:&err];
        XCTAssertNil(ct, @"auth-only ML-KEM subkey (alg version %u) must not be encrypted to via flag-blind fallback", prim.version);
    }
}

- (void)testPiR1Argon2AcceptsCheapValidT11AndP32Boundaries {
    PGPS2K *s2k = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierArgon2 hashAlgorithm:PGPHashSHA512];
    [s2k setValue:[NSData dataWithBytes:(const uint8_t[16]){1,2,3,4} length:16] forKey:@"salt"];
    [s2k setValue:@10 forKey:@"argon2EncodedMemory"];
    [s2k setValue:@11 forKey:@"argon2Iterations"];
    [s2k setValue:@4 forKey:@"argon2Parallelism"];
    NSData *k1 = [s2k produceSessionKeyWithPassphrase:@"pw" symmetricAlgorithm:PGPSymmetricAES256];
    XCTAssertEqual(k1.length, (NSUInteger)32, @"RFC-valid cheap Argon2 t=11, p=4, encoded_m=10 must derive a key");

    PGPS2K *s2kP = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierArgon2 hashAlgorithm:PGPHashSHA512];
    [s2kP setValue:[NSData dataWithBytes:(const uint8_t[16]){5,6,7,8} length:16] forKey:@"salt"];
    [s2kP setValue:@8 forKey:@"argon2EncodedMemory"];
    [s2kP setValue:@3 forKey:@"argon2Iterations"];
    [s2kP setValue:@32 forKey:@"argon2Parallelism"];
    NSData *k2 = [s2kP produceSessionKeyWithPassphrase:@"pw" symmetricAlgorithm:PGPSymmetricAES256];
    XCTAssertEqual(k2.length, (NSUInteger)32, @"RFC-valid Argon2 boundary p=32, m=8*p=256 KiB must derive a key");

    PGPS2K *s2kBadP = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierArgon2 hashAlgorithm:PGPHashSHA512];
    [s2kBadP setValue:[NSData dataWithBytes:(const uint8_t[16]){5,6,7,8} length:16] forKey:@"salt"];
    [s2kBadP setValue:@12 forKey:@"argon2EncodedMemory"];
    [s2kBadP setValue:@3 forKey:@"argon2Iterations"];
    [s2kBadP setValue:@200 forKey:@"argon2Parallelism"];
    XCTAssertNil([s2kBadP produceSessionKeyWithPassphrase:@"pw" symmetricAlgorithm:PGPSymmetricAES256], @"extreme parallelism p=200 stays resource-bounded");
}

- (void)testPiR1RSASignOnlySubkeyNotSelectedAndRoundTrips {
    NSError *err = nil;
    PGPKeyGenerator *gen = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    PGPKey *base = [gen generateFor:@"R <r@x>" passphrase:nil];
    PGPKey *base2 = [gen generateFor:@"R2 <r2@x>" passphrase:nil];
    XCTAssertNotNil(base); XCTAssertNotNil(base2);
    if (!base || !base2) { return; }
    PGPPublicKeyPacket *pubPrim = (PGPPublicKeyPacket *)base.publicKey.primaryKeyPacket;
    PGPSecretKeyPacket *secPrim = (PGPSecretKeyPacket *)base.secretKey.primaryKeyPacket;

    PGPPublicSubKeyPacket *pubSub = [[PGPPublicSubKeyPacket alloc] init];
    pubSub.version = 4; pubSub.createDate = [NSDate date]; pubSub.publicKeyAlgorithm = PGPPublicKeyAlgorithmRSASignOnly;
    pubSub.publicMPIs = pubPrim.publicMPIs;
    PGPSecretSubKeyPacket *secSub = [[PGPSecretSubKeyPacket alloc] init];
    secSub.version = 4; secSub.createDate = pubSub.createDate; secSub.publicKeyAlgorithm = PGPPublicKeyAlgorithmRSASignOnly;
    secSub.publicMPIs = pubSub.publicMPIs; secSub.secretMPIs = secPrim.secretMPIs; secSub.s2kUsage = PGPS2KUsageNonEncrypted;

    PGPSignaturePacket *bind = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyBinding hashAlgorithm:PGPHashSHA256];
    bind.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowEncryptCommunications)]]
    ];
    PGPKey *subKeyObj1 = [[PGPKey alloc] initWithSecretKey:nil publicKey:[[PGPPartialSubKey alloc] initWithPacket:pubSub]];
    [bind signData:nil withKey:base subKey:subKeyObj1 passphrase:nil userID:nil error:&err];

    PGPPublicSubKeyPacket *pubSub2 = [[PGPPublicSubKeyPacket alloc] init];
    pubSub2.version = 4; pubSub2.createDate = pubSub.createDate; pubSub2.publicKeyAlgorithm = PGPPublicKeyAlgorithmRSA;
    pubSub2.publicMPIs = ((PGPPublicKeyPacket *)base2.publicKey.primaryKeyPacket).publicMPIs;
    PGPSecretSubKeyPacket *secSub2 = [[PGPSecretSubKeyPacket alloc] init];
    secSub2.version = 4; secSub2.createDate = pubSub.createDate; secSub2.publicKeyAlgorithm = PGPPublicKeyAlgorithmRSA;
    secSub2.publicMPIs = pubSub2.publicMPIs; secSub2.secretMPIs = ((PGPSecretKeyPacket *)base2.secretKey.primaryKeyPacket).secretMPIs; secSub2.s2kUsage = PGPS2KUsageNonEncrypted;
    PGPSignaturePacket *bind2 = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyBinding hashAlgorithm:PGPHashSHA256];
    bind2.hashedSubpackets = bind.hashedSubpackets;
    PGPKey *subKeyObj2 = [[PGPKey alloc] initWithSecretKey:nil publicKey:[[PGPPartialSubKey alloc] initWithPacket:pubSub2]];
    [bind2 signData:nil withKey:base subKey:subKeyObj2 passphrase:nil userID:nil error:&err];

    NSArray *pubPkts = @[pubPrim, pubSub, bind, pubSub2, bind2];
    NSArray *secPkts = @[secPrim, secSub, bind, secSub2, bind2];
    PGPKey *pubK = [[PGPKey alloc] initWithSecretKey:nil publicKey:[[PGPPartialKey alloc] initWithPackets:pubPkts]];
    PGPKey *secK = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:secPkts] publicKey:[[PGPPartialKey alloc] initWithPackets:pubPkts]];

    PGPPublicKeyPacket *chosen = (PGPPublicKeyPacket *)[pubK.publicKey encryptionKeyPacket:&err];
    XCTAssertEqual(chosen.publicKeyAlgorithm, PGPPublicKeyAlgorithmRSA, @"must skip RSASignOnly(3) subkey and select RSA(1) encryption subkey");

    NSData *msg = [@"test rsasignonly" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *ct = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[pubK] passphraseForKey:nil error:&err];
    XCTAssertNotNil(ct);
    NSData *pt = ct ? [ObjectivePGP decrypt:ct andVerifySignature:NO usingKeys:@[secK] passphraseForKey:nil error:&err] : nil;
    XCTAssertEqualObjects(pt, msg, @"decrypt must succeed: %@", err);

    PGPPublicKeyEncryptedSessionKeyPacket *pkESK = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    pkESK.publicKeyAlgorithm = PGPPublicKeyAlgorithmRSASignOnly;
    err = nil;
    XCTAssertFalse([pkESK encrypt:pubSub sessionKeyData:[PGPCryptoUtils randomData:32] sessionKeyAlgorithm:PGPSymmetricAES256 error:&err], @"PKESK encrypt must reject RSASignOnly(3) since parser cannot read alg 3 PKESKs");
    XCTAssertNotNil(err);
}

- (void)testPiR1FreshInMemoryRSABindingVerifiesAndRoundTrips {
    NSError *err = nil;
    PGPKey *base = [[[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256] generateFor:@"P <p@x>" passphrase:nil];
    XCTAssertNotNil(base);
    if (!base) { return; }
    PGPPublicKeyPacket *pubPrim = (PGPPublicKeyPacket *)base.publicKey.primaryKeyPacket;
    PGPSecretKeyPacket *secPrim = (PGPSecretKeyPacket *)base.secretKey.primaryKeyPacket;

    PGPKey *kML = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"ml <m@x>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(kML);
    if (!kML) { return; }
    PGPPublicSubKeyPacket *pubSub = (PGPPublicSubKeyPacket *)kML.publicKey.subKeys[0].primaryKeyPacket;
    PGPSecretSubKeyPacket *secSub = (PGPSecretSubKeyPacket *)kML.secretKey.subKeys[0].primaryKeyPacket;
    PGPKey *subPair = [[PGPKey alloc] initWithSecretKey:nil publicKey:[[PGPPartialSubKey alloc] initWithPacket:pubSub]];
    PGPSignaturePacket *bind = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyBinding hashAlgorithm:PGPHashSHA256];
    bind.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowEncryptCommunications)]]
    ];
    BOOL sok = [bind signData:nil withKey:base subKey:subPair passphrase:nil userID:nil error:&err];
    XCTAssertTrue(sok, @"sign binding failed: %@", err);
    XCTAssertTrue([bind verifyKeyBindingSignatureWithPrimaryKeyPacket:pubPrim subKeyPacket:pubSub], @"fresh in-memory RSA binding must verify without re-import");

    PGPPartialKey *pubPart = [[PGPPartialKey alloc] initWithPackets:@[pubPrim, pubSub, bind]];
    PGPPartialKey *secPart = [[PGPPartialKey alloc] initWithPackets:@[secPrim, secSub, bind]];
    PGPKey *pubKey = [[PGPKey alloc] initWithSecretKey:nil publicKey:pubPart];
    PGPKey *secKey = [[PGPKey alloc] initWithSecretKey:secPart publicKey:pubPart];
    PGPPublicKeyPacket *sel = (PGPPublicKeyPacket *)[pubPart encryptionKeyPacket:&err];
    XCTAssertEqual(sel.publicKeyAlgorithm, PGPPublicKeyAlgorithmMLKEM768_X25519, @"fresh in-memory binding must select ML-KEM subkey");
    NSData *msg = [@"cross primary" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *ct = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[pubKey] passphraseForKey:nil error:&err];
    NSData *pt = ct ? [ObjectivePGP decrypt:ct andVerifySignature:NO usingKeys:@[secKey] passphraseForKey:nil error:&err] : nil;
    XCTAssertEqualObjects(pt, msg, @"in-memory RSA-bound ML-KEM round-trip must succeed: %@", err);
}

- (PGPSignaturePacket *)rPi2MakeSigType:(PGPSignatureType)type hashAlg:(PGPHashAlgorithm)hashAlg pubAlg:(PGPPublicKeyAlgorithm)pubAlg signerSec:(NSData *)signerSec primary:(PGPPublicKeyPacket *)primary sub:(PGPPublicKeyPacket *)sub userID:(NSString *)userID input:(NSData *)input hashed:(NSArray *)hashed {
    PGPSignaturePacket *s = [PGPSignaturePacket signaturePacket:type hashAlgorithm:hashAlg];
    s.version = 6;
    s.publicKeyAlgorithm = pubAlg;
    s.saltData = [PGPCryptoUtils randomData:(NSUInteger)[PGPCryptoUtils hashSizeOfHashAlhorithm:hashAlg] / 2];
    s.hashedSubpackets = hashed;
    s.unhashedSubpackets = @[];
    NSData *toSign = [s buildPGCDataToSignForType:type inputData:input primaryKeyPacket:primary subKeyPacket:sub userID:userID error:nil];
    NSData *digest = toSign ? [s computePGCDigestForDataToSign:toSign] : nil;
    if (digest) {
        s.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:signerSec algorithm:pubAlg error:nil];
        s.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];
    }
    return s;
}

- (void)testPiR2V4SecretAEAD253Argon2OCBParsesAndUnlocks {
    NSError *err = nil;
    PGPKey *v4 = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"V4 <v4@x>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(v4);
    if (!v4) { return; }
    PGPSecretKeyPacket *secSub = (PGPSecretKeyPacket *)v4.secretKey.subKeys[0].primaryKeyPacket;
    PGPS2K *s2k = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierArgon2 hashAlgorithm:PGPHashSHA256];
    NSData *s2kExp = [s2k export:&err];
    NSData *s2kKey = [s2k produceSessionKeyWithPassphrase:@"pw" symmetricAlgorithm:PGPSymmetricAES256];
    NSData *kek = [PGPAEAD hkdfSHA256WithIKM:s2kKey salt:nil info:[NSData dataWithBytes:(const uint8_t[]){0xC7, 0x04, 9, 2} length:4] outputLength:32];
    NSMutableData *aad = [NSMutableData dataWithBytes:(const uint8_t[]){0xC7} length:1];
    NSData *keyBody = [secSub buildKeyBodyDataAndForceV4:NO];
    [aad appendData:keyBody];
    NSData *nonce = [PGPCryptoUtils randomData:15];
    NSData *ct = [PGPAEAD ocbEncrypt:secSub.rawSecretKeyData key:kek nonce:nonce aad:aad error:&err];
    XCTAssertNotNil(ct);
    NSMutableData *body = [keyBody mutableCopy];
    [body appendBytes:(const uint8_t[]){253, 9, 2} length:3];
    [body appendData:s2kExp];
    [body appendData:nonce];
    [body appendData:ct];
    NSData *pktData = [PGPPacket buildPacketOfType:7 withBody:^{ return body; }];
    PGPPacket *parsed = [PGPPacketFactory packetWithData:pktData offset:0 consumedBytes:nil];
    XCTAssertNotNil(parsed);
    if (!parsed || ![parsed isKindOfClass:PGPSecretKeyPacket.class]) { return; }
    PGPSecretKeyPacket *sk = (PGPSecretKeyPacket *)parsed;
    XCTAssertEqual(sk.s2kUsage, PGPS2KUsageAEAD, @"v4 usage octet 253 must remain AEAD usage");
    XCTAssertEqual(sk.symmetricAlgorithm, PGPSymmetricAES256);
    PGPSecretKeyPacket *dec = [sk decryptedWithPassphrase:@"pw" error:&err];
    XCTAssertEqualObjects(dec.rawSecretKeyData, secSub.rawSecretKeyData, @"v4 usage 253 unlock must recover exact raw secret: %@", err);

    err = nil;
    PGPSecretKeyPacket *bad = [sk decryptedWithPassphrase:@"bad" error:&err];
    XCTAssertNil(bad);
    XCTAssertEqual(err.code, (NSInteger)PGPErrorPassphraseInvalid);
}

- (void)testPiR2PQCSubkeyRevocationBlocksSigningAndExpiredSigFails {
    NSError *err = nil;
    PGPKey *base = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"B <b@x>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(base);
    if (!base) { return; }
    PGPPublicKeyPacket *pubPrim = (PGPPublicKeyPacket *)base.publicKey.primaryKeyPacket;
    PGPSecretKeyPacket *secPrim = (PGPSecretKeyPacket *)base.secretKey.primaryKeyPacket;

    NSData *victimSecRaw = nil;
    NSData *victimPubRaw = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmEd25519 secretKeyData:&victimSecRaw error:&err];
    PGPPublicSubKeyPacket *subPub = [[PGPPublicSubKeyPacket alloc] init];
    subPub.version = 6; subPub.createDate = pubPrim.createDate; subPub.publicKeyAlgorithm = PGPPublicKeyAlgorithmEd25519; subPub.rawPublicKeyData = victimPubRaw;
    PGPSecretKeyPacket *subSec = [[PGPSecretKeyPacket alloc] init];
    subSec.version = 6; subSec.createDate = subPub.createDate; subSec.publicKeyAlgorithm = PGPPublicKeyAlgorithmEd25519; subSec.rawPublicKeyData = victimPubRaw; subSec.rawSecretKeyData = victimSecRaw; subSec.s2kUsage = 0;
    PGPKey *victimSigner = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[subSec]] publicKey:[[PGPPartialKey alloc] initWithPackets:@[subPub]]];
    NSData *msg = [@"subkey signed message" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *victimSig = [ObjectivePGP sign:msg detached:YES usingKeys:@[victimSigner] passphraseForKey:nil error:&err];
    XCTAssertNotNil(victimSig);

    PGPSignatureSubpacket *creationSub = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]];
    PGPSignatureSubpacket *signFlags = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowSignData)]];
    PGPSignaturePacket *inner19 = [self rPi2MakeSigType:PGPSignaturePrimaryKeyBinding hashAlg:PGPHashSHA256 pubAlg:PGPPublicKeyAlgorithmEd25519 signerSec:victimSecRaw primary:pubPrim sub:subPub userID:nil input:nil hashed:@[creationSub]];
    PGPSignatureSubpacket *embSub = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeEmbeddedSignature andValue:[[PGPSignatureSubpacketEmbeddedSignature alloc] initWithSignature:inner19]];
    PGPSignaturePacket *bind = [self rPi2MakeSigType:PGPSignatureSubkeyBinding hashAlg:PGPHashSHA256 pubAlg:pubPrim.publicKeyAlgorithm signerSec:secPrim.rawSecretKeyData primary:pubPrim sub:subPub userID:nil input:nil hashed:@[creationSub, signFlags, embSub]];

    NSMutableData *certData = [NSMutableData dataWithData:[base export:PGPKeyTypePublic error:nil]];
    [certData appendData:[subPub export:&err]];
    [certData appendData:[bind export:&err]];
    PGPKey *certBefore = [ObjectivePGP readKeysFromData:certData error:&err].firstObject;
    XCTAssertTrue([ObjectivePGP verify:msg withSignature:victimSig usingKeys:@[certBefore] passphraseForKey:nil error:&err], @"control before revocation must verify: %@", err);

    PGPSignaturePacket *rev = [self rPi2MakeSigType:PGPSignatureSubkeyRevocation hashAlg:PGPHashSHA256 pubAlg:pubPrim.publicKeyAlgorithm signerSec:secPrim.rawSecretKeyData primary:pubPrim sub:subPub userID:nil input:nil hashed:@[creationSub]];
    NSMutableData *certRevData = [certData mutableCopy];
    [certRevData appendData:[rev export:&err]];
    PGPKey *certRev = [ObjectivePGP readKeysFromData:certRevData error:&err].firstObject;
    err = nil;
    XCTAssertFalse([ObjectivePGP verify:msg withSignature:victimSig usingKeys:@[certRev] passphraseForKey:nil error:&err], @"PQC verify must reject revoked signing subkey");

    NSDate *oldTime = [NSDate dateWithTimeIntervalSinceNow:-3600];
    PGPSignaturePacket *expSig = [self rPi2MakeSigType:PGPSignatureBinaryDocument hashAlg:PGPHashSHA256 pubAlg:pubPrim.publicKeyAlgorithm signerSec:secPrim.rawSecretKeyData primary:nil sub:nil userID:nil input:msg hashed:@[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:oldTime],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureExpirationTime andValue:@1]
    ]];
    XCTAssertTrue(expSig.isExpired);
    err = nil;
    XCTAssertFalse([expSig verifyData:msg publicKey:base error:&err], @"expired PQC document signature must not verify");
}

- (void)testPiR2PrimaryKey020RevocationEnforcedOnV6 {
    NSError *err = nil;
    PGPKey *base = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"B <b@x>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(base);
    if (!base) { return; }
    PGPPublicKeyPacket *pubPrim = (PGPPublicKeyPacket *)base.publicKey.primaryKeyPacket;
    PGPSecretKeyPacket *secPrim = (PGPSecretKeyPacket *)base.secretKey.primaryKeyPacket;
    NSData *bMsg = [@"primary msg" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *bSig = [ObjectivePGP sign:bMsg detached:YES usingKeys:@[base] passphraseForKey:nil error:&err];
    XCTAssertNotNil(bSig);

    PGPSignatureSubpacket *creationSub = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]];
    PGPSignaturePacket *primRev = [self rPi2MakeSigType:PGPSignatureKeyRevocation hashAlg:PGPHashSHA256 pubAlg:pubPrim.publicKeyAlgorithm signerSec:secPrim.rawSecretKeyData primary:pubPrim sub:nil userID:nil input:nil hashed:@[creationSub]];
    XCTAssertNotNil(primRev.rawSignatureData, @"0x20 builder must produce data per RFC 9580 §5.2.4 (hash key only)");
    if (!primRev.rawSignatureData) { return; }

    NSMutableData *prCert = [NSMutableData dataWithData:[base export:PGPKeyTypePublic error:nil]];
    [prCert appendData:[primRev export:&err]];
    PGPKey *prKey = [ObjectivePGP readKeysFromData:prCert error:&err].firstObject;
    XCTAssertNotNil(prKey.publicKey.revocationSignature);

    err = nil;
    XCTAssertFalse([ObjectivePGP verify:bMsg withSignature:bSig usingKeys:@[prKey] passphraseForKey:nil error:&err], @"revoked primary key signature must not verify on v6");
    err = nil;
    NSData *ctPr = [ObjectivePGP encrypt:bMsg addSignature:NO usingKeys:@[prKey] passphraseForKey:nil error:&err];
    XCTAssertNil(ctPr, @"must not encrypt to revoked v6 primary");

    PGPSignaturePacket *bogus = [PGPSignaturePacket signaturePacket:PGPSignatureKeyRevocation hashAlgorithm:PGPHashSHA256];
    bogus.version = 6; bogus.publicKeyAlgorithm = primRev.publicKeyAlgorithm; bogus.saltData = [PGPCryptoUtils randomData:16]; bogus.hashedSubpackets = @[creationSub];
    bogus.signedHashValueData = [NSData dataWithBytes:(const uint8_t[]){1,2} length:2];
    NSMutableData *badRaw = [NSMutableData dataWithLength:primRev.rawSignatureData.length];
    memset(badRaw.mutableBytes, 0xAB, badRaw.length);
    bogus.rawSignatureData = badRaw;
    [prCert appendData:[bogus export:&err]];
    PGPKey *prKey2 = [ObjectivePGP readKeysFromData:prCert error:&err].firstObject;
    err = nil;
    XCTAssertNil([ObjectivePGP encrypt:bMsg addSignature:NO usingKeys:@[prKey2] passphraseForKey:nil error:&err], @"appending bogus 0x20 must not un-revoke key");
}

- (void)testPiR2V6RSAPublicKeyParsesMPIs {
    PGPKey *base = [[[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256] generateFor:@"R <r@x>" passphrase:nil];
    XCTAssertNotNil(base);
    if (!base) { return; }
    PGPPublicKeyPacket *pubPrim = (PGPPublicKeyPacket *)base.publicKey.primaryKeyPacket;
    NSData *mpiNData = [[pubPrim publicMPI:@"N"] exportMPI];
    NSData *mpiEData = [[pubPrim publicMPI:@"E"] exportMPI];
    NSMutableData *mpiBytes = [mpiNData mutableCopy];
    [mpiBytes appendData:mpiEData];
    uint32_t countBE = CFSwapInt32HostToBig((uint32_t)mpiBytes.length);

    NSMutableData *body = [NSMutableData dataWithBytes:(const uint8_t[]){0x06} length:1];
    uint32_t tsBE = CFSwapInt32HostToBig(1700000000U);
    [body appendBytes:&tsBE length:4];
    [body appendBytes:(const uint8_t[]){1} length:1];
    [body appendBytes:&countBE length:4];
    [body appendData:mpiBytes];

    NSData *pkt = [PGPPacket buildPacketOfType:PGPPublicKeyPacketTag withBody:^{ return body; }];
    PGPPublicKeyPacket *pk = (PGPPublicKeyPacket *)[PGPPacketFactory packetWithData:pkt offset:0 consumedBytes:nil];
    XCTAssertNotNil(pk);
    if (!pk) { return; }
    XCTAssertEqual(pk.publicMPIs.count, (NSUInteger)2, @"v6 RSA public key MPIs must be populated (n and e)");
    PGPMPI *nMpi = [pk publicMPI:@"N"];
    XCTAssertGreaterThan(nMpi.bodyData.length, (NSUInteger)0);
}

- (void)testPiR3Argon2WorkBudgetRejectsHeavyCombinationBeforeKDF {
    PGPS2K *s2k = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierArgon2 hashAlgorithm:PGPHashSHA512];
    [s2k setValue:[NSData dataWithBytes:(const uint8_t[16]){1,2,3,4} length:16] forKey:@"salt"];
    [s2k setValue:@18 forKey:@"argon2EncodedMemory"];
    [s2k setValue:@33 forKey:@"argon2Iterations"];
    [s2k setValue:@1 forKey:@"argon2Parallelism"];
    NSData *k = [s2k produceSessionKeyWithPassphrase:@"pw" symmetricAlgorithm:PGPSymmetricAES256];
    XCTAssertNil(k, @"t=33, m=256 MiB exceeds combined Argon2 work budget and must be rejected before KDF");
}

- (void)testPiR3NonPQCV6SignAndVerifyFailClosedWithClearError {
    NSError *err = nil;
    PGPKey *rsa = [[[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256] generateFor:@"R <r@x>" passphrase:nil];
    XCTAssertNotNil(rsa);
    if (!rsa) { return; }
    NSData *msg = [@"classic v6 not emitted" dataUsingEncoding:NSUTF8StringEncoding];

    for (id saltObj in @[[NSNull null], [PGPCryptoUtils randomData:16]]) {
        PGPSignaturePacket *s = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
        s.version = 0x06;
        if ([saltObj isKindOfClass:NSData.class]) { s.saltData = (NSData *)saltObj; }
        err = nil;
        BOOL ok = [s signData:msg withKey:rsa subKey:nil passphrase:nil userID:nil error:&err];
        XCTAssertFalse(ok, @"non-PQC v6 sign must fail closed rather than emit invalid v6 packets");
        XCTAssertNotNil(err);
    }

    PGPSignaturePacket *s2 = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    s2.version = 0x06;
    s2.publicKeyAlgorithm = PGPPublicKeyAlgorithmRSA;
    s2.saltData = [PGPCryptoUtils randomData:16];
    s2.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]]];
    s2.signedHashValueData = [NSData dataWithBytes:(const uint8_t[]){0x12, 0x34} length:2];
    s2.signatureMPIs = @[[[PGPMPI alloc] initWithData:[PGPCryptoUtils randomData:256] identifier:@"N"]];
    err = nil;
    XCTAssertFalse([s2 verifyData:msg publicKey:rsa signingKeyPacket:(PGPPublicKeyPacket *)rsa.publicKey.primaryKeyPacket userID:nil error:&err]);
    XCTAssertNotNil(err, @"bogus v6 RSA signature must fail closed with an explicit error");
}

- (void)testPiR5TruncatedV3KeyBodiesDoNotThrow {
    for (NSUInteger len = 6; len <= 10; len++) {
        NSMutableData *body = [NSMutableData dataWithLength:len];
        ((uint8_t *)body.mutableBytes)[0] = 0x03;
        NSError *err = nil;
        __block NSUInteger consumed = 0;
        XCTAssertNoThrow((consumed = [[[PGPPublicKeyPacket alloc] init] parsePacketBody:body error:&err]));
        if (len == 6) { XCTAssertNotNil(err, @"header-truncated v3 body must set NSError"); }
    }
}

- (void)testPiR5SubkeyRevocationNotAcceptedAsBindingVerify {
    NSError *err = nil;
    PGPKey *m = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"nb <n@x>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(m);
    if (!m) { return; }
    PGPPublicKeyPacket *prim = (PGPPublicKeyPacket *)m.publicKey.primaryKeyPacket;
    PGPPublicKeyPacket *sub = (PGPPublicKeyPacket *)m.publicKey.subKeys[0].primaryKeyPacket;

    PGPSignaturePacket *rev = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyRevocation hashAlgorithm:PGPHashSHA256];
    rev.version = 4;
    rev.type = PGPSignatureSubkeyRevocation;
    rev.publicKeyAlgorithm = prim.publicKeyAlgorithm;
    rev.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]]];
    NSMutableData *toSign = [NSMutableData dataWithData:[prim keyHashDataForSignatureVersion:4]];
    [toSign appendData:[sub keyHashDataForSignatureVersion:4]];
    NSData *digest = [rev computePGCDigestForDataToSign:toSign];
    rev.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];
    rev.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:((PGPSecretKeyPacket *)m.secretKey.primaryKeyPacket).rawSecretKeyData algorithm:prim.publicKeyAlgorithm error:&err];
    XCTAssertTrue([rev verifySubkeyRevocationSignatureWithPrimaryKeyPacket:prim subKeyPacket:sub], @"control 0x28 revocation verify must pass");
    XCTAssertFalse([rev verifyKeyBindingSignatureWithPrimaryKeyPacket:prim subKeyPacket:sub], @"0x28 revocation must not verify via 0x18 binding helper");
}


- (void)testStep1V6SignatureMalleabilityRejected {
    NSError *err = nil;
    NSData *pubAsc = [self fixtureData:@"a3_public_key.asc"];
    NSData *secAsc = [self fixtureData:@"a3_secret_key.asc"];
    NSArray<PGPKey *> *pubKeys = [ObjectivePGP readKeysFromData:pubAsc error:&err];
    NSArray<PGPKey *> *secKeys = [ObjectivePGP readKeysFromData:secAsc error:&err];
    XCTAssertNotNil(pubKeys.firstObject);
    XCTAssertNotNil(secKeys.firstObject);
    if (!pubKeys.count || !secKeys.count) { return; }
    NSData *data = [@"Hello RFC 9980 malleability test" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *sigBin = [ObjectivePGP sign:data detached:YES usingKeys:secKeys passphraseForKey:^NSString *(PGPKey *k) { return nil; } error:&err];
    XCTAssertNotNil(sigBin);
    XCTAssertTrue([ObjectivePGP verify:data withSignature:sigBin usingKeys:pubKeys passphraseForKey:nil error:&err]);

    const uint8_t *raw = sigBin.bytes;
    XCTAssertTrue(raw[0] & 0x40);
    NSUInteger pos = 1;
    uint8_t l = raw[pos++];
    NSUInteger blen = 0;
    if (l < 192) { blen = l; }
    else if (l < 224) { blen = ((l - 192) << 8) + raw[pos++] + 192; }
    else { blen = 0; }
    NSData *body = [sigBin subdataWithRange:NSMakeRange(pos, blen)];
    const uint8_t *b = body.bytes;
    uint32_t hBE = 0;
    memcpy(&hBE, b + 4, 4);
    uint32_t hc = CFSwapInt32BigToHost(hBE);

    NSMutableData *b1 = [NSMutableData data];
    [b1 appendData:[body subdataWithRange:NSMakeRange(0, 4)]];
    uint32_t hc2BE = CFSwapInt32BigToHost(hc + 4);
    [b1 appendBytes:&hc2BE length:4];
    [b1 appendData:[body subdataWithRange:NSMakeRange(8, hc)]];
    uint8_t junk[4] = {0xFF, 0xFF, 0xFF, 0xFF};
    [b1 appendBytes:junk length:4];
    [b1 appendData:[body subdataWithRange:NSMakeRange(8 + hc, body.length - (8 + hc))]];
    NSData *mutSigA = [PGPPacket buildPacketOfType:PGPSignaturePacketTag withBody:^{ return b1; }];
    NSError *eA = nil;
    BOOL okA = [ObjectivePGP verify:data withSignature:mutSigA usingKeys:pubKeys passphraseForKey:nil error:&eA];
    XCTAssertFalse(okA, @"appended garbage inside hashed area must invalidate v6 signature");
    XCTAssertNotNil(eA);

    uint8_t firstSubLen = b[8];
    XCTAssertTrue(firstSubLen > 0 && firstSubLen < 192);
    if (firstSubLen > 0 && firstSubLen < 192) {
        NSMutableData *b2 = [NSMutableData data];
        [b2 appendData:[body subdataWithRange:NSMakeRange(0, 4)]];
        uint32_t hc3BE = CFSwapInt32BigToHost(hc + 4);
        [b2 appendBytes:&hc3BE length:4];
        uint8_t mark = 0xFF;
        uint32_t lBE = CFSwapInt32BigToHost(firstSubLen);
        [b2 appendBytes:&mark length:1];
        [b2 appendBytes:&lBE length:4];
        [b2 appendData:[body subdataWithRange:NSMakeRange(8 + 1, body.length - (8 + 1))]];
        NSData *mutSigB = [PGPPacket buildPacketOfType:PGPSignaturePacketTag withBody:^{ return b2; }];
        NSError *eB = nil;
        BOOL okB = [ObjectivePGP verify:data withSignature:mutSigB usingKeys:pubKeys passphraseForKey:nil error:&eB];
        XCTAssertFalse(okB, @"non-minimal subpacket length encoding inside hashed area must fail");
    }
}

- (void)testStep1MPIAead253AndV6UnencryptedSecretUnlock {
    PGPKeyGenerator *g = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    PGPKey *k = [g generateFor:@"Mpi253 <mpi253@example.com>" passphrase:nil];
    XCTAssertNotNil(k);
    PGPSecretKeyPacket *sec = (PGPSecretKeyPacket *)k.secretKey.primaryKeyPacket;
    XCTAssertNotNil(sec);
    XCTAssertEqual(sec.secretMPIs.count, (NSUInteger)4, @"unlocked RSA secret MPIs expected");

    NSMutableData *rawMPIs = [NSMutableData data];
    for (PGPMPI *m in sec.secretMPIs) {
        [rawMPIs appendData:[m exportMPI]];
    }
    XCTAssertGreaterThan(rawMPIs.length, (NSUInteger)0);

    // Build v4 AEAD-256 + OCB S2K 253 RSA secret packet over raw secret MPIs (no checksum per RFC 9580 5.5.3)
    PGPS2K *s2k = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierArgon2 hashAlgorithm:PGPHashSHA512];
    [s2k setValue:@(10) forKey:@"argon2EncodedMemory"];
    NSData *sessionKey = [s2k produceSessionKeyWithPassphrase:@"pw253" symmetricAlgorithm:PGPSymmetricAES256];
    XCTAssertNotNil(sessionKey);
    uint8_t infoBytes[4] = {0xC5, 0x04, (uint8_t)PGPSymmetricAES256, 2};
    NSData *kek = [PGPAEAD hkdfSHA256WithIKM:sessionKey salt:nil info:[NSData dataWithBytes:infoBytes length:4] outputLength:32];
    NSData *nonce = [PGPCryptoUtils randomData:15];
    NSData *pubBody4 = [sec buildKeyBodyDataAndForceV4:YES];
    XCTAssertNotNil(pubBody4);
    NSMutableData *aad = [NSMutableData dataWithBytes:(uint8_t[]){0xC5} length:1];
    [aad appendData:pubBody4];
    NSError *encErr = nil;
    NSData *ct = [PGPAEAD ocbEncrypt:rawMPIs key:kek nonce:nonce aad:aad error:&encErr];
    XCTAssertNotNil(ct);
    NSData *s2kExport = [s2k export:nil];

    NSMutableData *b4 = [NSMutableData dataWithData:pubBody4];
    uint8_t hdr[3] = {253, (uint8_t)PGPSymmetricAES256, 2};
    [b4 appendBytes:hdr length:3];
    [b4 appendData:s2kExport];
    [b4 appendData:nonce];
    [b4 appendData:ct];
    NSData *pkt4 = [PGPPacket buildPacketOfType:PGPSecretKeyPacketTag withBody:^{ return b4; }];
    NSError *pErr = nil;
    PGPSecretKeyPacket *sk253 = (PGPSecretKeyPacket *)[PGPPacketFactory packetWithData:pkt4 offset:0 consumedBytes:nil];
    XCTAssertNotNil(sk253, @"parse err=%@", pErr);

    __block PGPSecretKeyPacket *unlocked253 = nil;
    XCTAssertNoThrow(unlocked253 = [sk253 decryptedWithPassphrase:@"pw253" error:nil]);
    XCTAssertNotNil(unlocked253, @"MPI-based S2K 253 unlock must succeed");
    XCTAssertEqual(unlocked253.secretMPIs.count, (NSUInteger)4);
    __block PGPSecretKeyPacket *wrong253 = nil;
    __block NSError *wrongErr = nil;
    XCTAssertNoThrow(wrong253 = [sk253 decryptedWithPassphrase:@"wrong" error:&wrongErr]);
    XCTAssertNil(wrong253);
    XCTAssertEqual(wrongErr.code, (NSInteger)PGPErrorPassphraseInvalid);

    // v6 unencrypted RSA secret MPIs: no checksum per RFC 9580 5.5.3
    sec.version = 0x06;
    NSData *pubBody6 = [sec buildKeyBodyDataAndForceV4:NO];
    NSMutableData *b6 = [NSMutableData dataWithData:pubBody6];
    uint8_t zeroUsage = 0;
    [b6 appendBytes:&zeroUsage length:1];
    [b6 appendData:rawMPIs];
    NSData *pkt6 = [PGPPacket buildPacketOfType:PGPSecretKeyPacketTag withBody:^{ return b6; }];
    NSError *p6Err = nil;
    PGPSecretKeyPacket *skV6 = (PGPSecretKeyPacket *)[PGPPacketFactory packetWithData:pkt6 offset:0 consumedBytes:nil];
    XCTAssertNotNil(skV6, @"v6 RSA unencrypted secret parse failed: %@", p6Err);
    XCTAssertEqual(skV6.secretMPIs.count, (NSUInteger)4, @"v6 unencrypted MPI secrets must populate secretMPIs (pErr=%@)", p6Err);

    // v6 CFB 254 RSA secret MPIs roundtrip via SHA-1 + CFB encrypt
    PGPS2K *s2k254 = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierIteratedAndSalted hashAlgorithm:PGPHashSHA256];
    NSData *k254 = [s2k254 produceSessionKeyWithPassphrase:@"pw254" symmetricAlgorithm:PGPSymmetricAES256];
    NSData *s2k254Export = [s2k254 export:nil];
    NSMutableData *withHash = [NSMutableData dataWithData:rawMPIs];
    NSData *h = rawMPIs.pgp_SHA1;
    [withHash appendData:h];
    NSData *iv16 = [PGPCryptoUtils randomData:16];
    NSData *ct254 = [PGPCryptoCFB encryptData:withHash sessionKeyData:k254 symmetricAlgorithm:PGPSymmetricAES256 iv:iv16 syncCFB:NO];
    NSMutableData *v6Params = [NSMutableData dataWithBytes:(uint8_t[]){(uint8_t)PGPSymmetricAES256} length:1];
    uint8_t s2kLen = (uint8_t)s2k254Export.length;
    [v6Params appendBytes:&s2kLen length:1];
    [v6Params appendData:s2k254Export];
    [v6Params appendData:iv16];
    NSMutableData *b6c = [NSMutableData dataWithData:pubBody6];
    uint8_t u254 = 254, pc = (uint8_t)v6Params.length;
    [b6c appendBytes:&u254 length:1];
    [b6c appendBytes:&pc length:1];
    [b6c appendData:v6Params];
    [b6c appendData:ct254];
    NSData *pkt6c = [PGPPacket buildPacketOfType:PGPSecretKeyPacketTag withBody:^{ return b6c; }];
    PGPSecretKeyPacket *sk6c = (PGPSecretKeyPacket *)[PGPPacketFactory packetWithData:pkt6c offset:0 consumedBytes:nil];
    XCTAssertNotNil(sk6c, @"v6 254 RSA secret parse failed");
    __block PGPSecretKeyPacket *u6c = nil;
    __block NSError *err6c = nil;
    XCTAssertNoThrow(u6c = [sk6c decryptedWithPassphrase:@"pw254" error:&err6c]);
    XCTAssertNotNil(u6c, @"v6 254 RSA MPI unlock failed: %@", err6c);
    XCTAssertEqual(u6c.secretMPIs.count, (NSUInteger)4);
}


- (void)testStep2DecompressionBombAndCorruptStreamFailCleanly {
    NSMutableData *bombRaw = [NSMutableData dataWithLength:(80 * 1024 * 1024)];
    memset(bombRaw.mutableBytes, 0x41, bombRaw.length);
    NSData *zlibBomb = [bombRaw zlibCompressed:nil];
    XCTAssertNotNil(zlibBomb);
    NSError *zErr = nil;
    NSDate *t0 = [NSDate date];
    NSData *decBomb = [zlibBomb zlibDecompressed:&zErr];
    NSTimeInterval dt = [[NSDate date] timeIntervalSinceDate:t0];
    XCTAssertNil(decBomb, @"80MB decompression bomb must exceed safety cap");
    XCTAssertNotNil(zErr);
    XCTAssertEqual(zErr.code, (NSInteger)PGPErrorInvalidMessage, @"bomb must fail with size-limit error, not Z_BUF_ERROR: %@", zErr);
    XCTAssertLessThan(dt, 10.0);

    NSData *small = [NSMutableData dataWithData:[@"ObjectivePGP compression roundtrip payload. " dataUsingEncoding:NSUTF8StringEncoding]];
    NSMutableData *pattern = [NSMutableData data];
    for (int i = 0; i < 4000; i++) { [pattern appendData:small]; }
    XCTAssertGreaterThan(pattern.length, (NSUInteger)65536, @"must exceed 64 KiB inflate chunk size");
    NSData *comp = [pattern zlibCompressed:nil];
    XCTAssertNotNil(comp);
    zErr = nil;
    NSData *roundtrip = [comp zlibDecompressed:&zErr];
    XCTAssertEqualObjects(roundtrip, pattern, @"compLen=%lu zErr=%@", (unsigned long)comp.length, zErr);
    NSData *zipComp = [pattern zipCompressed:nil];
    XCTAssertNotNil(zipComp);
    zErr = nil;
    XCTAssertEqualObjects([zipComp zipDecompressed:&zErr], pattern, @"zip >64KiB roundtrip failed: %@", zErr);

    NSData *truncated = [comp subdataWithRange:NSMakeRange(0, comp.length - 3)];
    NSError *tErr = nil;
    NSData *decTrunc = [truncated zlibDecompressed:&tErr];
    XCTAssertNil(decTrunc, @"truncated zlib stream must fail cleanly without hanging");
    XCTAssertNotNil(tErr);

    NSData *bzComp = [pattern bzip2Compressed:nil];
    XCTAssertNotNil(bzComp);
    XCTAssertEqualObjects([bzComp bzip2Decompressed:nil], pattern);
    NSData *bzTrunc = [bzComp subdataWithRange:NSMakeRange(0, bzComp.length - 6)];
    NSError *bzErr = nil;
    XCTAssertNil([bzTrunc bzip2Decompressed:&bzErr], @"truncated bzip2 stream must fail cleanly without hanging");
    XCTAssertNotNil(bzErr);

    NSData *bzBomb = [bombRaw bzip2Compressed:nil];
    XCTAssertNotNil(bzBomb);
    NSError *bzBombErr = nil;
    XCTAssertNil([bzBomb bzip2Decompressed:&bzBombErr], @"80MB bzip2 decompression bomb must exceed safety cap");
    XCTAssertEqual(bzBombErr.code, (NSInteger)PGPErrorInvalidMessage);

    // Empty compressed packet body must not throw NSRangeException
    NSData *emptyCompBody = [NSData data];
    __block PGPPacket *emptyCompPkt = nil;
    XCTAssertNoThrow(emptyCompPkt = [PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPCompressedDataPacketTag withBody:^{ return emptyCompBody; }] offset:0 consumedBytes:nil]);
    XCTAssertNil(emptyCompPkt);
}

- (void)testStep2PacketFactoryConsumesFullPacketSpanOnException {
    NSMutableData *badBody = [NSMutableData dataWithBytes:(uint8_t[]){4, 0, 1, 8, 0x01, 0xF4} length:6];
    uint8_t filler[16] = {0};
    [badBody appendBytes:filler length:16];
    NSData *badPkt = [PGPPacket buildPacketOfType:PGPSignaturePacketTag withBody:^{ return badBody; }];

    uint8_t litPrefix[7] = {0x62, 1, 'x', 0, 0, 0, 0};
    NSMutableData *litBody = [NSMutableData dataWithBytes:litPrefix length:7];
    [litBody appendData:[@"OK" dataUsingEncoding:NSUTF8StringEncoding]];
    NSData *litPkt = [PGPPacket buildPacketOfType:PGPLiteralDataPacketTag withBody:^{ return litBody; }];

    NSMutableData *stream = [NSMutableData dataWithData:badPkt];
    [stream appendData:litPkt];

    NSUInteger consumed = 0;
    PGPPacket *first = [PGPPacketFactory packetWithData:stream offset:0 consumedBytes:&consumed];
    XCTAssertNil(first);
    XCTAssertEqual(consumed, badPkt.length, @"exception path must report exact packet span so callers skip O(n) not O(n^2)");

    NSArray<PGPPacket *> *all = [ObjectivePGP readPacketsFromData:stream];
    BOOL foundLiteral = NO;
    for (PGPPacket *p in all) {
        if ([p isKindOfClass:PGPLiteralPacket.class] && [((PGPLiteralPacket *)p).literalRawData isEqualToData:[@"OK" dataUsingEncoding:NSUTF8StringEncoding]]) {
            foundLiteral = YES;
        }
    }
    XCTAssertTrue(foundLiteral);
}

- (void)testStep2AnonymousV6PKESKPromptsOncePerKey {
    NSError *err = nil;
    PGPKey *recipient = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"AnonPrompt <ap@pqc.example>" hashAlgorithm:PGPHashSHA256 passphrase:@"pw" error:&err];
    XCTAssertNotNil(recipient);
    if (!recipient) { return; }
    PGPKey *reSec = [ObjectivePGP readKeysFromData:[recipient export:PGPKeyTypeSecret error:nil] error:nil].firstObject;
    XCTAssertNotNil(reSec);
    PGPKey *pubOnly = [ObjectivePGP readKeysFromData:[recipient export:PGPKeyTypePublic error:nil] error:nil].firstObject;
    NSData *msg = [@"anonymous pk Esk prompt test" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *encrypted = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[pubOnly] passphraseForKey:nil error:&err];
    XCTAssertNotNil(encrypted);
    XCTAssertEqualObjects([ObjectivePGP decrypt:encrypted andVerifySignature:NO usingKeys:@[reSec] passphraseForKey:^NSString *(PGPKey *k){ return @"pw"; } error:&err], msg);

    NSUInteger offset = 0;
    NSData *anonPKESKPacketData = nil;
    NSData *restData = nil;
    while (offset < encrypted.length) {
        NSUInteger consumed = 0;
        PGPPacket *p = [PGPPacketFactory packetWithData:encrypted offset:offset consumedBytes:&consumed];
        if ([p isKindOfClass:PGPPublicKeyEncryptedSessionKeyPacket.class]) {
            PGPPublicKeyEncryptedSessionKeyPacket *pk = (PGPPublicKeyEncryptedSessionKeyPacket *)p;
            [pk setValue:nil forKey:@"recipientFingerprintData"];
            anonPKESKPacketData = [pk export:&err];
        } else if (p) {
            break;
        }
        if (consumed == 0) { break; }
        offset += consumed;
    }
    if (offset < encrypted.length) {
        restData = [encrypted subdataWithRange:NSMakeRange(offset, encrypted.length - offset)];
    }
    XCTAssertNotNil(anonPKESKPacketData);
    XCTAssertNotNil(restData);
    if (!anonPKESKPacketData || !restData) { return; }
    NSMutableData *anonStream = [NSMutableData dataWithData:anonPKESKPacketData];
    [anonStream appendData:restData];

    __block NSUInteger promptCount = 0;
    NSError *decErr = nil;
    NSData *dec = [ObjectivePGP decrypt:anonStream andVerifySignature:NO usingKeys:@[reSec] passphraseForKey:^NSString *(PGPKey *k) {
        promptCount++;
        return @"pw";
    } error:&decErr];
    XCTAssertEqualObjects(dec, msg, @"anonymous v6 PKESK decrypt failed: %@", decErr);
    XCTAssertEqual(promptCount, (NSUInteger)1, @"passphrase callback must be cached per candidate key, got %lu prompts", (unsigned long)promptCount);
}

- (void)testStep2PartialKeyDecryptWithNilErrorDoesNotCrash {
    NSError *err = nil;
    PGPKey *k = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"nilerr <n@e.com>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:@"pw" error:&err];
    XCTAssertNotNil(k);
    __block PGPPartialKey *dec = nil;
    XCTAssertNoThrow(dec = [k.secretKey decryptedWithPassphrase:@"pw" error:nil]);
    XCTAssertNotNil(dec);
    __block PGPPartialKey *bad = nil;
    XCTAssertNoThrow(bad = [k.secretKey decryptedWithPassphrase:@"wrong" error:nil]);
    XCTAssertNil(bad);
}


- (NSData *)q4SealSEIPDv2WithSessionKey:(NSData *)sessionKey message:(NSData *)msg {
    PGPLiteralPacket *lit = [PGPLiteralPacket literalPacket:PGPLiteralPacketBinary withData:msg];
    lit.filename = nil;
    lit.timestamp = [NSDate dateWithTimeIntervalSince1970:1700000000];
    NSData *litData = [lit export:nil];
    NSData *salt = [PGPCryptoUtils randomData:32];
    NSError *err = nil;
    NSData *seipdBody = [PGPAEAD seipdV2EncryptBodyForPlaintext:litData cipherAlgorithm:PGPSymmetricAES256 aeadAlgorithm:2 chunkSizeOctet:10 salt:salt sessionKey:sessionKey error:&err];
    if (!seipdBody) { return nil; }
    return [PGPPacket buildPacketOfType:PGPSymmetricallyEncryptedIntegrityProtectedDataPacketTag withBody:^{ return seipdBody; }];
}

- (void)testQ4V6RSASignaturesAndDirectKeyCert {
    NSError *err = nil;
    PGPKeyGenerator *g = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    PGPKey *k = [g generateFor:@"V6RSA <r6@example.test>" passphrase:nil];
    XCTAssertNotNil(k);
    if (!k) { return; }
    PGPSecretKeyPacket *secPrim = (PGPSecretKeyPacket *)k.secretKey.primaryKeyPacket;
    PGPPublicKeyPacket *pubPrim = (PGPPublicKeyPacket *)k.publicKey.primaryKeyPacket;
    secPrim.version = 0x06;
    pubPrim.version = 0x06;
    k.secretKey.subKeys = @[];
    k.publicKey.subKeys = @[];
    for (PGPUser *u in k.publicKey.users) { u.selfCertifications = @[]; }

    PGPSignaturePacket *cert1F = [PGPSignaturePacket signaturePacket:PGPSignatureDirectlyOnKey hashAlgorithm:PGPHashSHA256];
    cert1F.version = 0x06;
    cert1F.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowSignData)]]];
    BOOL s1f = [cert1F signData:nil withKey:k subKey:nil passphrase:nil userID:nil error:&err];
    XCTAssertTrue(s1f, @"v6 RSA 0x1F sign failed: %@", err);
    XCTAssertTrue([cert1F verifyDirectKeySignatureWithPrimaryKeyPacket:pubPrim]);
    k.secretKey.directSignatures = @[cert1F];
    k.publicKey.directSignatures = @[cert1F];
    NSData *certExport = [cert1F export:&err];
    XCTAssertNotNil(certExport);
    PGPSignaturePacket *reparsedCert = (PGPSignaturePacket *)[PGPPacketFactory packetWithData:certExport offset:0 consumedBytes:nil];
    XCTAssertNotNil(reparsedCert);
    XCTAssertTrue([reparsedCert verifyDirectKeySignatureWithPrimaryKeyPacket:pubPrim], @"re-parsed v6 RSA 0x1F must verify");

    PGPSignaturePacket *bind18 = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyBinding hashAlgorithm:PGPHashSHA256];
    bind18.version = 0x06;
    PGPKeyGenerator *gSub = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    PGPKey *subK = [gSub generateFor:@"Sub <s@e>" passphrase:nil];
    PGPSecretKeyPacket *subSec = (PGPSecretKeyPacket *)subK.secretKey.primaryKeyPacket;
    PGPPublicKeyPacket *subPub = (PGPPublicKeyPacket *)subK.publicKey.primaryKeyPacket;
    subSec.version = 0x06; subPub.version = 0x06;
    PGPKey *subWrap = [[PGPKey alloc] initWithSecretKey:subK.secretKey publicKey:subK.publicKey];
    BOOL s18 = [bind18 signData:nil withKey:k subKey:subWrap passphrase:nil userID:nil error:&err];
    XCTAssertTrue(s18, @"v6 RSA 0x18 sign failed: %@", err);
    NSData *bind18Data = [bind18 export:&err];
    PGPSignaturePacket *reBind18 = (PGPSignaturePacket *)[PGPPacketFactory packetWithData:bind18Data offset:0 consumedBytes:nil];
    XCTAssertNotNil(reBind18);
    XCTAssertTrue([reBind18 verifyKeyBindingSignatureWithPrimaryKeyPacket:pubPrim subKeyPacket:subPub], @"re-parsed v6 RSA 0x18 binding must verify");

    NSData *msg = [@"v6 RSA detached and inline" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *pubPrimData = [pubPrim export:&err];
    XCTAssertNotNil(pubPrimData);
    PGPPacket *rePubPrim = [PGPPacketFactory packetWithData:pubPrimData offset:0 consumedBytes:nil];
    PGPPacket *reCert = [PGPPacketFactory packetWithData:certExport offset:0 consumedBytes:nil];
    XCTAssertNotNil(rePubPrim);
    XCTAssertNotNil(reCert);
    PGPPartialKey *pubPart = [[PGPPartialKey alloc] initWithPackets:@[rePubPrim, reCert]];
    PGPKey *pubKey = [[PGPKey alloc] initWithSecretKey:nil publicKey:pubPart];
    if (!rePubPrim || !reCert) { return; }

    NSData *detached = [ObjectivePGP sign:msg detached:YES usingKeys:@[k] passphraseForKey:nil error:&err];
    XCTAssertNotNil(detached, @"public detached v6 RSA sign failed: %@", err);
    err = nil; BOOL vok = [ObjectivePGP verify:msg withSignature:detached usingKeys:@[pubKey] certifyWithRootKey:NO passphraseForKey:nil error:&err];
    XCTAssertTrue(vok, @"detached verify err=%@", err);
    XCTAssertFalse([ObjectivePGP verify:[@"different" dataUsingEncoding:NSUTF8StringEncoding] withSignature:detached usingKeys:@[pubKey] passphraseForKey:nil error:nil]);

    NSData *inlineSigned = [ObjectivePGP sign:msg detached:NO usingKeys:@[k] passphraseForKey:nil error:&err];
    XCTAssertNotNil(inlineSigned, @"public inline v6 RSA sign failed: %@", err);
    err = nil; BOOL vinline = [ObjectivePGP verify:inlineSigned withSignature:nil usingKeys:@[pubKey] certifyWithRootKey:NO passphraseForKey:nil error:&err];
    XCTAssertTrue(vinline, @"inline v6 RSA verify failed (incl. v6 OPS): %@", err);
}

- (void)testQ4V6X25519PKESKAndMessageDecrypt {
    NSData *alicePriv = [self hexData:@"77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"];
    NSData *alicePub = [self hexData:@"8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"];
    NSMutableData *pubBody = [NSMutableData dataWithBytes:(uint8_t[]){0x06, 0x65, 0, 0, 0, 25} length:6];
    uint32_t countBE = CFSwapInt32HostToBig(32);
    [pubBody appendBytes:&countBE length:4];
    [pubBody appendData:alicePub];
    NSMutableData *secBody = [NSMutableData dataWithData:pubBody];
    uint8_t usage0 = 0;
    [secBody appendBytes:&usage0 length:1];
    [secBody appendData:alicePriv];

    NSData *secPktData = [PGPPacket buildPacketOfType:PGPSecretKeyPacketTag withBody:^{ return secBody; }];
    NSData *pubPktData = [PGPPacket buildPacketOfType:PGPPublicKeyPacketTag withBody:^{ return pubBody; }];
    PGPSecretKeyPacket *secPk = (PGPSecretKeyPacket *)[PGPPacketFactory packetWithData:secPktData offset:0 consumedBytes:nil];
    PGPPublicKeyPacket *pubPk = (PGPPublicKeyPacket *)[PGPPacketFactory packetWithData:pubPktData offset:0 consumedBytes:nil];
    XCTAssertNotNil(secPk);
    XCTAssertNotNil(pubPk);
    if (!secPk || !pubPk) { return; }

    NSData *sessionKey = [PGPCryptoUtils randomData:32];
    PGPPublicKeyEncryptedSessionKeyPacket *pk = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    pk.publicKeyAlgorithm = PGPPublicKeyAlgorithmX25519;
    NSError *err = nil;
    BOOL encOK = [pk encrypt:pubPk sessionKeyData:sessionKey sessionKeyAlgorithm:PGPSymmetricAES256 error:&err];
    XCTAssertTrue(encOK, @"v6 X25519 PKESK encrypt failed: %@", err);
    NSData *pkData = [pk export:&err];
    XCTAssertNotNil(pkData);
    PGPPublicKeyEncryptedSessionKeyPacket *pkParsed = (PGPPublicKeyEncryptedSessionKeyPacket *)[PGPPacketFactory packetWithData:pkData offset:0 consumedBytes:nil];
    XCTAssertNotNil(pkParsed);
    if (!pkParsed) { return; }
    PGPSymmetricAlgorithm outAlg = PGPSymmetricAES256;
    NSError *decPkErr = nil;
    NSData *unwrapped = [pkParsed decryptSessionKeyData:secPk sessionKeyAlgorithm:&outAlg error:&decPkErr];
    XCTAssertEqualObjects(unwrapped, sessionKey, @"v6 X25519 PKESK unwrap failed: %@", decPkErr);
    XCTAssertEqual(outAlg, PGPSymmetricAES256);

    // Full message decrypt via ObjectivePGP
    NSData *seipdData = [self q4SealSEIPDv2WithSessionKey:sessionKey message:[@"x25519 v6 message" dataUsingEncoding:NSUTF8StringEncoding]];
    XCTAssertNotNil(seipdData);
    NSMutableData *stream = [NSMutableData dataWithData:pkData];
    [stream appendData:seipdData];
    PGPPartialKey *secretPart = [[PGPPartialKey alloc] initWithPackets:@[secPk]];
    PGPPartialKey *publicPart = [[PGPPartialKey alloc] initWithPackets:@[pubPk]];
    PGPKey *secKeyObj = [[PGPKey alloc] initWithSecretKey:secretPart publicKey:publicPart];
    NSError *fullErr = nil;
    NSData *dec = [ObjectivePGP decrypt:stream andVerifySignature:NO usingKeys:@[secKeyObj] passphraseForKey:nil error:&fullErr];
    XCTAssertEqualObjects(dec, [@"x25519 v6 message" dataUsingEncoding:NSUTF8StringEncoding], @"full v6 X25519 PKESK + SEIPD v2 decrypt failed: %@", fullErr);
}

- (void)testQ4V6ECDHPKESKAndMessageDecrypt {
    NSData *priv32 = [self hexData:@"7ca82115b4f2924b94bf80f964a5215185564bb8c570e2a62612d8115331fbc6"];
    NSData *pubPoint = [self hexData:@"044447f1b7c1453fba538f3d21483dfc643047e2d56596242d0bc63162089c471ec29ecb02f418bd8c37b6abe94cef2f5aca26ab36a4f269d4f6b7f33b84e364dc"];
    NSData *oidExp = [[[PGPCurveOID alloc] initWithCurveKind:PGPCurveP256] export:nil];
    NSData *kdfExp = [[[PGPCurveKDFParameters alloc] initWithHashAlgorithm:PGPHashSHA256 symmetricAlgorithm:PGPSymmetricAES128] export:nil];
    PGPMPI *qMPI = [[PGPMPI alloc] initWithData:pubPoint identifier:@"Q"];
    PGPMPI *dMPI = [[PGPMPI alloc] initWithData:priv32 identifier:@"D"];

    NSMutableData *keyMat = [NSMutableData data];
    [keyMat appendData:oidExp];
    [keyMat appendData:[qMPI exportMPI]];
    [keyMat appendData:kdfExp];
    NSMutableData *pubBody = [NSMutableData dataWithBytes:(uint8_t[]){0x06, 0x65, 0, 0, 0, (uint8_t)PGPPublicKeyAlgorithmECDH} length:6];
    uint32_t countBE = CFSwapInt32HostToBig((uint32_t)keyMat.length);
    [pubBody appendBytes:&countBE length:4];
    [pubBody appendData:keyMat];
    NSMutableData *secBody = [NSMutableData dataWithData:pubBody];
    uint8_t u0 = 0;
    [secBody appendBytes:&u0 length:1];
    [secBody appendData:[dMPI exportMPI]];

    NSData *secPktData = [PGPPacket buildPacketOfType:PGPSecretKeyPacketTag withBody:^{ return secBody; }];
    NSData *pubPktData = [PGPPacket buildPacketOfType:PGPPublicKeyPacketTag withBody:^{ return pubBody; }];
    PGPSecretKeyPacket *secPk = (PGPSecretKeyPacket *)[PGPPacketFactory packetWithData:secPktData offset:0 consumedBytes:nil];
    PGPPublicKeyPacket *pubPk = (PGPPublicKeyPacket *)[PGPPacketFactory packetWithData:pubPktData offset:0 consumedBytes:nil];
    XCTAssertNotNil(secPk);
    XCTAssertNotNil(pubPk);
    if (!secPk || !pubPk) { return; }
    XCTAssertEqual(pubPk.curveOID.curveKind, PGPCurveP256, @"v6 ECDH curve OID must be parsed from keyMat");
    XCTAssertNotNil([pubPk publicMPI:@"Q"]);
    XCTAssertNotNil([secPk secretMPI:@"D"]);

    NSData *sessionKey = [PGPCryptoUtils randomData:32];
    PGPPublicKeyEncryptedSessionKeyPacket *pk = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    pk.publicKeyAlgorithm = PGPPublicKeyAlgorithmECDH;
    NSError *err = nil;
    BOOL encOK = [pk encrypt:pubPk sessionKeyData:sessionKey sessionKeyAlgorithm:PGPSymmetricAES256 error:&err];
    XCTAssertTrue(encOK, @"v6 ECDH PKESK encrypt failed: %@", err);
    NSData *pkData = [pk export:&err];
    XCTAssertNotNil(pkData);
    PGPPublicKeyEncryptedSessionKeyPacket *pkParsed = (PGPPublicKeyEncryptedSessionKeyPacket *)[PGPPacketFactory packetWithData:pkData offset:0 consumedBytes:nil];
    XCTAssertNotNil(pkParsed, @"v6 ECDH PKESK parse failed");
    if (!pkParsed) { return; }
    PGPSymmetricAlgorithm outAlg = PGPSymmetricAES256;
    NSError *decPkErr = nil;
    NSData *unwrapped = [pkParsed decryptSessionKeyData:secPk sessionKeyAlgorithm:&outAlg error:&decPkErr];
    XCTAssertEqualObjects(unwrapped, sessionKey, @"v6 ECDH PKESK unwrap failed: %@", decPkErr);

    NSData *seipdData = [self q4SealSEIPDv2WithSessionKey:sessionKey message:[@"ecdh v6 message" dataUsingEncoding:NSUTF8StringEncoding]];
    NSMutableData *stream = [NSMutableData dataWithData:pkData];
    [stream appendData:seipdData];
    PGPPartialKey *secretPart = [[PGPPartialKey alloc] initWithPackets:@[secPk]];
    PGPPartialKey *publicPart = [[PGPPartialKey alloc] initWithPackets:@[pubPk]];
    PGPKey *secKeyObj = [[PGPKey alloc] initWithSecretKey:secretPart publicKey:publicPart];
    NSError *fullErr = nil;
    NSData *dec = [ObjectivePGP decrypt:stream andVerifySignature:NO usingKeys:@[secKeyObj] passphraseForKey:nil error:&fullErr];
    XCTAssertEqualObjects(dec, [@"ecdh v6 message" dataUsingEncoding:NSUTF8StringEncoding], @"full v6 ECDH PKESK + SEIPD v2 decrypt failed: %@", fullErr);
}

- (void)testQ4V6SKESKDecryptAndWrongPassphrase {
    NSString *passphrase = @"skesk-v6-pass";
    PGPS2K *s2k = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierIteratedAndSalted hashAlgorithm:PGPHashSHA256];
    NSData *s2kBytes = [s2k export:nil];
    NSData *ikm = [s2k produceSessionKeyWithPassphrase:passphrase symmetricAlgorithm:PGPSymmetricAES256];
    XCTAssertNotNil(ikm);
    uint8_t sym = (uint8_t)PGPSymmetricAES256, aead = 2;
    NSMutableData *info = [NSMutableData dataWithBytes:(uint8_t[]){0xC3, 0x06, sym, aead} length:4];
    NSData *kek = [PGPAEAD hkdfSHA256WithIKM:ikm salt:nil info:info outputLength:32];
    NSData *iv = [PGPCryptoUtils randomData:15];
    NSData *sessionKey = [PGPCryptoUtils randomData:32];
    NSError *err = nil;
    NSData *ctWithTag = [PGPAEAD ocbEncrypt:sessionKey key:kek nonce:iv aad:info error:&err];
    XCTAssertNotNil(ctWithTag);

    NSMutableData *body = [NSMutableData data];
    uint8_t ver = 6;
    [body appendBytes:&ver length:1];
    uint8_t fieldsCount = (uint8_t)(3 + s2kBytes.length + iv.length);
    uint8_t s2kCount = (uint8_t)s2kBytes.length;
    [body appendBytes:&fieldsCount length:1];
    [body appendBytes:&sym length:1];
    [body appendBytes:&aead length:1];
    [body appendBytes:&s2kCount length:1];
    [body appendData:s2kBytes];
    [body appendData:iv];
    [body appendData:ctWithTag];
    NSData *skeskPkt = [PGPPacket buildPacketOfType:PGPSymetricKeyEncryptedSessionKeyPacketTag withBody:^{ return body; }];

    NSData *seipdData = [self q4SealSEIPDv2WithSessionKey:sessionKey message:[@"v6 SKESK message" dataUsingEncoding:NSUTF8StringEncoding]];
    XCTAssertNotNil(seipdData);
    NSMutableData *stream = [NSMutableData dataWithData:skeskPkt];
    [stream appendData:seipdData];

    __block NSUInteger promptCount = 0;
    NSError *decErr = nil;
    NSData *dec = [ObjectivePGP decrypt:stream andVerifySignature:NO usingKeys:@[] passphraseForKey:^NSString *(PGPKey *k) {
        promptCount++;
        return passphrase;
    } error:&decErr];
    XCTAssertEqualObjects(dec, [@"v6 SKESK message" dataUsingEncoding:NSUTF8StringEncoding], @"v6 SKESK decrypt failed: %@", decErr);
    XCTAssertEqual(promptCount, (NSUInteger)1);

    NSError *wrongErr = nil;
    NSData *wrong = [ObjectivePGP decrypt:stream andVerifySignature:NO usingKeys:@[] passphraseForKey:^NSString *(PGPKey *k) { return @"wrong-pass"; } error:&wrongErr];
    XCTAssertNil(wrong);
    XCTAssertNotNil(wrongErr);
    XCTAssertEqual(wrongErr.code, (NSInteger)PGPErrorPassphraseInvalid, @"wrong v6 SKESK passphrase must report PassphraseInvalid, got %@", wrongErr);

    // Malformed fieldsCount must be rejected cleanly without crash
    NSMutableData *badBody = [NSMutableData dataWithData:body];
    ((uint8_t *)badBody.mutableBytes)[1] = 1;
    NSData *badSkesk = [PGPPacket buildPacketOfType:PGPSymetricKeyEncryptedSessionKeyPacketTag withBody:^{ return badBody; }];
    NSMutableData *badStream = [NSMutableData dataWithData:badSkesk];
    [badStream appendData:seipdData];
    NSError *badFieldsErr = nil;
    NSData *badFieldsOut = nil;
    XCTAssertNoThrow(badFieldsOut = [ObjectivePGP decrypt:badStream andVerifySignature:NO usingKeys:@[] passphraseForKey:^NSString *(PGPKey *k){ return passphrase; } error:&badFieldsErr]);
    XCTAssertNil(badFieldsOut, @"malformed v6 SKESK fieldsCount must be rejected");
    XCTAssertNotNil(badFieldsErr);
}

- (void)testQ3AUnmatchedOpsDoesNotPoisonValidSignature {
    NSError *err = nil;
    PGPKey *v6key = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"OpsQ3 <ops@pqc.example>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    PGPKey *pubKey = [ObjectivePGP readKeysFromData:[v6key export:PGPKeyTypePublic error:nil] error:nil].firstObject;
    NSData *msg = [@"ops q3 decision test" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *signedMsg = [ObjectivePGP sign:msg detached:NO usingKeys:@[v6key] passphraseForKey:nil error:&err];
    XCTAssertNotNil(signedMsg);
    XCTAssertTrue([ObjectivePGP verify:signedMsg withSignature:nil usingKeys:@[pubKey] passphraseForKey:nil error:&err]);


    NSUInteger offset = 0;
    NSMutableData *mutated = [NSMutableData dataWithData:signedMsg];
    BOOL mutatedOps = NO;
    while (offset < signedMsg.length) {
        NSUInteger consumed = 0;
        PGPPacket *p = [PGPPacketFactory packetWithData:signedMsg offset:offset consumedBytes:&consumed];
        if (!p) { break; }
        if (p.tag == PGPOnePassSignaturePacketTag) {
            uint8_t *bytes = mutated.mutableBytes + offset;
            NSUInteger bodyOffset = 1 + 1; // new format tag + 1-octet length (OPS body is 39 bytes for SHA-256 v6: <192)
            if (bytes[0] == 0xC4) { bodyOffset = 2; }
            else if ((bytes[0] & 0x40) && bytes[1] >= 192) { bodyOffset = 3; }
            else { bodyOffset = 3; }
            bytes[bodyOffset + 5] ^= 0xFF;
            mutatedOps = YES;
            break;
        }
        offset += consumed;
    }
    XCTAssertTrue(mutatedOps);
    NSError *vErr = nil;
    BOOL ok = [ObjectivePGP verify:mutated withSignature:nil usingKeys:@[pubKey] passphraseForKey:nil error:&vErr];
    XCTAssertFalse(ok, @"RFC 9580 §5.4: mismatched OPS salt MUST NOT verify as valid");

    NSMutableData *badSigMsg = [NSMutableData dataWithData:mutated];
    for (PGPPacket *p in [ObjectivePGP readPacketsFromData:signedMsg]) {
        if (p.tag == PGPSignaturePacketTag) {
            NSData *sigExp = [p export:nil];
            NSRange r = [badSigMsg rangeOfData:sigExp options:0 range:NSMakeRange(0, badSigMsg.length)];
            XCTAssertNotEqual(r.location, NSNotFound);
            if (r.location != NSNotFound) { ((uint8_t *)badSigMsg.mutableBytes)[r.location + r.length - 1] ^= 0x01; }
        }
    }
    XCTAssertFalse([ObjectivePGP verify:badSigMsg withSignature:nil usingKeys:@[pubKey] passphraseForKey:nil error:nil], @"strict-all: invalid signature must still fail even when OPS ignored");
}


- (void)testPiR6V4AEAD253SecretKeyExportRoundtrip {
    PGPKeyGenerator *g = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    PGPKey *k = [g generateFor:@"R6Exp <r6e@example.com>" passphrase:nil];
    PGPSecretKeyPacket *sec = (PGPSecretKeyPacket *)k.secretKey.primaryKeyPacket;
    NSMutableData *rawMPIs = [NSMutableData data];
    for (PGPMPI *m in sec.secretMPIs) { [rawMPIs appendData:[m exportMPI]]; }

    PGPS2K *s2k = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierArgon2 hashAlgorithm:PGPHashSHA512];
    [s2k setValue:@(10) forKey:@"argon2EncodedMemory"];
    NSData *sessionKey = [s2k produceSessionKeyWithPassphrase:@"pw253" symmetricAlgorithm:PGPSymmetricAES256];
    uint8_t infoBytes[4] = {0xC5, 0x04, (uint8_t)PGPSymmetricAES256, 2};
    NSData *kek = [PGPAEAD hkdfSHA256WithIKM:sessionKey salt:nil info:[NSData dataWithBytes:infoBytes length:4] outputLength:32];
    NSData *nonce = [PGPCryptoUtils randomData:15];
    NSData *pubBody4 = [sec buildKeyBodyDataAndForceV4:YES];
    NSMutableData *aad = [NSMutableData dataWithBytes:(uint8_t[]){0xC5} length:1];
    [aad appendData:pubBody4];
    NSData *ct = [PGPAEAD ocbEncrypt:rawMPIs key:kek nonce:nonce aad:aad error:nil];
    NSData *s2kExport = [s2k export:nil];

    NSMutableData *b4 = [NSMutableData dataWithData:pubBody4];
    uint8_t hdr[3] = {253, (uint8_t)PGPSymmetricAES256, 2};
    [b4 appendBytes:hdr length:3];
    [b4 appendData:s2kExport];
    [b4 appendData:nonce];
    [b4 appendData:ct];
    NSData *pkt4 = [PGPPacket buildPacketOfType:PGPSecretKeyPacketTag withBody:^{ return b4; }];
    PGPSecretKeyPacket *sk253 = (PGPSecretKeyPacket *)[PGPPacketFactory packetWithData:pkt4 offset:0 consumedBytes:nil];
    XCTAssertNotNil(sk253);
    if (!sk253) { return; }

    NSError *expErr = nil;
    NSData *expLocked = [sk253 export:&expErr];
    XCTAssertNotNil(expLocked);
    PGPSecretKeyPacket *reLocked = (PGPSecretKeyPacket *)[PGPPacketFactory packetWithData:expLocked offset:0 consumedBytes:nil];
    XCTAssertNotNil(reLocked, @"re-exported locked v4 S2K-253 RSA secret key must re-parse (expErr=%@)", expErr);
    PGPSecretKeyPacket *u1 = [reLocked decryptedWithPassphrase:@"pw253" error:&expErr];
    XCTAssertEqual(u1.secretMPIs.count, (NSUInteger)4, @"re-exported locked v4 S2K-253 must still unlock with original passphrase");

    PGPSecretKeyPacket *unlocked = [sk253 decryptedWithPassphrase:@"pw253" error:&expErr];
    XCTAssertNotNil(unlocked);
    NSData *expUnlocked = [unlocked export:&expErr];
    PGPSecretKeyPacket *re2 = (PGPSecretKeyPacket *)[PGPPacketFactory packetWithData:expUnlocked offset:0 consumedBytes:nil];
    XCTAssertNotNil(re2, @"unlocked-then-exported v4 S2K-253 must re-parse cleanly");

    // Fixed-length raw secret (v4 ML-KEM-768+X25519 subkey wrapped with S2K-253 AEAD)
    PGPKey *mlkemV4 = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"mk <mk@e>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:nil];
    PGPSecretKeyPacket *mlSub = (PGPSecretKeyPacket *)mlkemV4.secretKey.subKeys.firstObject.primaryKeyPacket;
    XCTAssertNotNil(mlSub);
    NSData *mlPubBody4 = [mlSub buildKeyBodyDataAndForceV4:YES];
    uint8_t mlInfoBytes[4] = {0xC7, 0x04, (uint8_t)PGPSymmetricAES256, 2};
    NSData *mlKek = [PGPAEAD hkdfSHA256WithIKM:sessionKey salt:nil info:[NSData dataWithBytes:mlInfoBytes length:4] outputLength:32];
    NSData *mlNonce = [PGPCryptoUtils randomData:15];
    NSMutableData *mlAad = [NSMutableData dataWithBytes:(const uint8_t[]){0xC7} length:1];
    [mlAad appendData:mlPubBody4];
    NSData *mlCt = [PGPAEAD ocbEncrypt:mlSub.rawSecretKeyData key:mlKek nonce:mlNonce aad:mlAad error:nil];
    NSMutableData *mlB4 = [NSMutableData dataWithData:mlPubBody4];
    [mlB4 appendBytes:hdr length:3];
    [mlB4 appendData:s2kExport];
    [mlB4 appendData:mlNonce];
    [mlB4 appendData:mlCt];
    NSData *mlPkt4 = [PGPPacket buildPacketOfType:PGPSecretSubkeyPacketTag withBody:^{ return mlB4; }];
    PGPSecretKeyPacket *mlSk253 = (PGPSecretKeyPacket *)[PGPPacketFactory packetWithData:mlPkt4 offset:0 consumedBytes:nil];
    XCTAssertNotNil(mlSk253);
    XCTAssertEqual(mlSk253.s2kUsage, PGPS2KUsageAEAD);
    NSData *mlExp = [mlSk253 export:&expErr];
    XCTAssertNotNil(mlExp, @"export fixed-length v4 S2K-253 subkey failed: %@", expErr);
    PGPSecretKeyPacket *mlRe = (PGPSecretKeyPacket *)[PGPPacketFactory packetWithData:mlExp offset:0 consumedBytes:nil];
    XCTAssertNotNil(mlRe, @"re-exported fixed-length v4 253 subkey must re-parse");
    PGPSecretKeyPacket *mlUnlocked = [mlRe decryptedWithPassphrase:@"pw253" error:&expErr];
    XCTAssertNotNil(mlUnlocked, @"re-exported fixed-length v4 253 subkey must unlock: %@", expErr);
    XCTAssertEqualObjects(mlUnlocked.rawSecretKeyData, mlSub.rawSecretKeyData);
}

- (void)testPiR6V6WeakS2KHashRejected {
    for (NSNumber *hashID in @[@1, @2, @3]) {
        // Programmatic v6 254 secret packet with weak S2K hash but otherwise valid CFB stream
        PGPKeyGenerator *g = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
        PGPKey *k = [g generateFor:@"w <w@e>" passphrase:nil];
        PGPSecretKeyPacket *sec = (PGPSecretKeyPacket *)k.secretKey.primaryKeyPacket;
        NSMutableData *rawMPIs = [NSMutableData data];
        for (PGPMPI *m in sec.secretMPIs) { [rawMPIs appendData:[m exportMPI]]; }

        PGPS2K *weakS2K = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierIteratedAndSalted hashAlgorithm:(PGPHashAlgorithm)hashID.intValue];
        NSData *s2kBytes = [weakS2K export:nil];
        NSData *cfbKey = [weakS2K produceSessionKeyWithPassphrase:@"pw" symmetricAlgorithm:PGPSymmetricAES256];
        NSData *iv16 = [PGPCryptoUtils randomData:16];
        NSMutableData *plainWithHash = [NSMutableData dataWithData:rawMPIs];
        [plainWithHash appendData:rawMPIs.pgp_SHA1];
        NSData *ct = [PGPCryptoCFB encryptData:plainWithHash sessionKeyData:cfbKey symmetricAlgorithm:PGPSymmetricAES256 iv:iv16 syncCFB:NO];

        NSMutableData *params = [NSMutableData dataWithBytes:(uint8_t[]){9} length:1];
        uint8_t sc = (uint8_t)s2kBytes.length;
        [params appendBytes:&sc length:1]; [params appendData:s2kBytes]; [params appendData:iv16];
        NSMutableData *body = [NSMutableData dataWithData:[sec buildKeyBodyDataAndForceV4:NO]];
        uint8_t u254 = 254, pc = (uint8_t)params.length;
        [body appendBytes:&u254 length:1]; [body appendBytes:&pc length:1]; [body appendData:params]; [body appendData:ct];
        NSData *pkt = [PGPPacket buildPacketOfType:PGPSecretKeyPacketTag withBody:^{ return body; }];
        PGPPacket *parsed = [PGPPacketFactory packetWithData:pkt offset:0 consumedBytes:nil];
        XCTAssertNil(parsed, @"v6 secret key with S2K hash ID %d must be rejected at parse (RFC 9580 9.5)", hashID.intValue);

        PGPSecretKeyPacket *prog = [[PGPSecretKeyPacket alloc] init];
        prog.publicKeyAlgorithm = PGPPublicKeyAlgorithmRSA;
        prog.version = 0x06;
        prog.s2kUsage = PGPS2KUsageEncryptedAndHashed;
        prog.symmetricAlgorithm = PGPSymmetricAES256;
        prog.s2k = weakS2K;
        prog.ivData = iv16;
        prog.encryptedMPIPartData = ct;
        NSError *dErr = nil;
        PGPSecretKeyPacket *dec = [prog decryptedWithPassphrase:@"pw" error:&dErr];
        XCTAssertNil(dec, @"programmatic v6 secret key decrypt with S2K hash ID %d must refuse to derive key", hashID.intValue);
        XCTAssertNotNil(dErr);
    }

    // v6 SKESK with S2K SHA-1 but valid OCB tag must be rejected both at parse and at decrypt
    PGPS2K *sha1S2K = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierIteratedAndSalted hashAlgorithm:PGPHashSHA1];
    NSData *s2kBytes = [sha1S2K export:nil];
    NSData *ikm = [sha1S2K produceSessionKeyWithPassphrase:@"pw" symmetricAlgorithm:PGPSymmetricAES256];
    uint8_t infoB[4] = {0xC3, 0x06, 9, 2};
    NSData *info = [NSData dataWithBytes:infoB length:4];
    NSData *kek = [PGPAEAD hkdfSHA256WithIKM:ikm salt:nil info:info outputLength:32];
    NSData *iv = [PGPCryptoUtils randomData:15];
    NSData *sk32 = [PGPCryptoUtils randomData:32];
    NSData *ct = [PGPAEAD ocbEncrypt:sk32 key:kek nonce:iv aad:info error:nil];
    NSMutableData *body = [NSMutableData data];
    uint8_t fc = (uint8_t)(3 + s2kBytes.length + 15), sc = (uint8_t)s2kBytes.length, sym = 9, ae = 2, ver = 6;
    [body appendBytes:&ver length:1]; [body appendBytes:&fc length:1]; [body appendBytes:&sym length:1]; [body appendBytes:&ae length:1]; [body appendBytes:&sc length:1];
    [body appendData:s2kBytes]; [body appendData:iv]; [body appendData:ct];
    NSData *pkt = [PGPPacket buildPacketOfType:PGPSymetricKeyEncryptedSessionKeyPacketTag withBody:^{ return body; }];
    XCTAssertNil([PGPPacketFactory packetWithData:pkt offset:0 consumedBytes:nil], @"v6 SKESK with SHA-1 S2K must fail parse");

    PGPSymetricKeyEncryptedSessionKeyPacket *progSK = [[PGPSymetricKeyEncryptedSessionKeyPacket alloc] init];
    progSK.version = 6; progSK.symmetricAlgorithm = PGPSymmetricAES256; progSK.s2k = sha1S2K; progSK.v6AEADAlgorithm = 2; progSK.v6IVData = iv; progSK.encryptedSessionKey = ct;
    NSError *skErr = nil;
    NSData *decSK = [progSK decryptSessionKeyWithPassphrase:@"pw" sessionKeyAlgorithm:nil error:&skErr];
    XCTAssertNil(decSK, @"programmatic v6 SKESK decrypt with SHA-1 S2K must be refused even with valid OCB tag");
    XCTAssertNotNil(skErr);
}

- (void)testPiR6V6ECDHTable30KDFEnforced {
    NSData *pubPoint = [self hexData:@"044447f1b7c1453fba538f3d21483dfc643047e2d56596242d0bc63162089c471ec29ecb02f418bd8c37b6abe94cef2f5aca26ab36a4f269d4f6b7f33b84e364dc"];
    NSData *oidExp = [[[PGPCurveOID alloc] initWithCurveKind:PGPCurveP256] export:nil];
    PGPMPI *qMPI = [[PGPMPI alloc] initWithData:pubPoint identifier:@"Q"];

    // Non-conforming P-256 tuple (SHA-256, AES-256): Table 30 mandates AES-128 KEK on P-256
    NSData *badKdfExp = [[[PGPCurveKDFParameters alloc] initWithHashAlgorithm:PGPHashSHA256 symmetricAlgorithm:PGPSymmetricAES256] export:nil];
    NSMutableData *kmBad = [NSMutableData dataWithData:oidExp]; [kmBad appendData:[qMPI exportMPI]]; [kmBad appendData:badKdfExp];
    NSMutableData *pubBad = [NSMutableData dataWithBytes:(uint8_t[]){0x06, 0x65, 0, 0, 0, (uint8_t)PGPPublicKeyAlgorithmECDH} length:6];
    uint32_t l1 = CFSwapInt32HostToBig((uint32_t)kmBad.length); [pubBad appendBytes:&l1 length:4]; [pubBad appendData:kmBad];
    PGPPublicKeyPacket *pkBad = (PGPPublicKeyPacket *)[PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPPublicKeyPacketTag withBody:^{ return pubBad; }] offset:0 consumedBytes:nil];
    XCTAssertNotNil(pkBad);
    PGPPublicKeyEncryptedSessionKeyPacket *pk1 = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    pk1.publicKeyAlgorithm = PGPPublicKeyAlgorithmECDH;
    NSError *err = nil;
    BOOL okBad = [pk1 encrypt:pkBad sessionKeyData:[PGPCryptoUtils randomData:32] sessionKeyAlgorithm:PGPSymmetricAES256 error:&err];
    XCTAssertFalse(okBad, @"v6 ECDH P-256 with non-Table-30 KDF/KEK tuple must not be used for encryption");
    XCTAssertNotNil(err);

    // Conforming P-256 Table 30 tuple (SHA-256, AES-128) must round-trip
    NSData *goodKdfExp = [[[PGPCurveKDFParameters alloc] initWithHashAlgorithm:PGPHashSHA256 symmetricAlgorithm:PGPSymmetricAES128] export:nil];
    NSMutableData *kmGood = [NSMutableData dataWithData:oidExp]; [kmGood appendData:[qMPI exportMPI]]; [kmGood appendData:goodKdfExp];
    NSMutableData *pubGood = [NSMutableData dataWithBytes:(uint8_t[]){0x06, 0x65, 0, 0, 0, (uint8_t)PGPPublicKeyAlgorithmECDH} length:6];
    uint32_t l2 = CFSwapInt32HostToBig((uint32_t)kmGood.length); [pubGood appendBytes:&l2 length:4]; [pubGood appendData:kmGood];
    PGPPublicKeyPacket *pkGood = (PGPPublicKeyPacket *)[PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPPublicKeyPacketTag withBody:^{ return pubGood; }] offset:0 consumedBytes:nil];
    XCTAssertNotNil(pkGood);
    PGPPublicKeyEncryptedSessionKeyPacket *pk2 = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    pk2.publicKeyAlgorithm = PGPPublicKeyAlgorithmECDH;
    NSData *sess = [PGPCryptoUtils randomData:32];
    XCTAssertTrue([pk2 encrypt:pkGood sessionKeyData:sess sessionKeyAlgorithm:PGPSymmetricAES256 error:&err], @"conforming Table 30 P-256 tuple must encrypt: %@", err);

    // Weak KDF hash SHA-1 also rejected via PGPEcdhDeriveKek path
    NSData *weakKdfExp = [[[PGPCurveKDFParameters alloc] initWithHashAlgorithm:PGPHashSHA1 symmetricAlgorithm:PGPSymmetricAES128] export:nil];
    NSMutableData *kmW = [NSMutableData dataWithData:oidExp]; [kmW appendData:[qMPI exportMPI]]; [kmW appendData:weakKdfExp];
    NSMutableData *pubW = [NSMutableData dataWithBytes:(uint8_t[]){0x06, 0x65, 0, 0, 0, (uint8_t)PGPPublicKeyAlgorithmECDH} length:6];
    uint32_t l3 = CFSwapInt32HostToBig((uint32_t)kmW.length); [pubW appendBytes:&l3 length:4]; [pubW appendData:kmW];
    PGPPublicKeyPacket *pkW = (PGPPublicKeyPacket *)[PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPPublicKeyPacketTag withBody:^{ return pubW; }] offset:0 consumedBytes:nil];
    PGPPublicKeyEncryptedSessionKeyPacket *pk3 = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    pk3.publicKeyAlgorithm = PGPPublicKeyAlgorithmECDH;
    XCTAssertFalse([pk3 encrypt:pkW sessionKeyData:sess sessionKeyAlgorithm:PGPSymmetricAES256 error:nil], @"weak SHA-1 KDF hash on v6 ECDH must be rejected");
}

- (void)testPiR6V6OPSTable23SaltSizeEnforced {
    uint8_t fp32[32]; memset(fp32, 0x42, sizeof(fp32));
    // SHA-256 (8) mandates 16-byte salt; saltSize 3 is invalid
    NSMutableData *badSalt = [NSMutableData dataWithBytes:(uint8_t[]){6, 0, 8, 30, 3, 1, 2, 3} length:8];
    [badSalt appendBytes:fp32 length:32];
    uint8_t nested = 1; [badSalt appendBytes:&nested length:1];
    NSData *badPkt = [PGPPacket buildPacketOfType:PGPOnePassSignaturePacketTag withBody:^{ return badSalt; }];
    XCTAssertNil([PGPPacketFactory packetWithData:badPkt offset:0 consumedBytes:nil], @"v6 OPS with non-Table-23 salt size must be rejected");

    NSMutableData *trailing = [NSMutableData dataWithBytes:(uint8_t[]){6, 0, 8, 30, 16} length:5];
    uint8_t salt16[16]; memset(salt16, 0x11, sizeof(salt16));
    [trailing appendBytes:salt16 length:16];
    [trailing appendBytes:fp32 length:32];
    [trailing appendBytes:&nested length:1];
    uint8_t extra = 0x99; [trailing appendBytes:&extra length:1];
    NSData *trailingPkt = [PGPPacket buildPacketOfType:PGPOnePassSignaturePacketTag withBody:^{ return trailing; }];
    XCTAssertNil([PGPPacketFactory packetWithData:trailingPkt offset:0 consumedBytes:nil], @"v6 OPS with trailing octets beyond body fields must be rejected");

    NSMutableData *good = [NSMutableData dataWithBytes:(uint8_t[]){6, 0, 8, 30, 16} length:5];
    [good appendBytes:salt16 length:16]; [good appendBytes:fp32 length:32]; [good appendBytes:&nested length:1];
    NSData *goodPkt = [PGPPacket buildPacketOfType:PGPOnePassSignaturePacketTag withBody:^{ return good; }];
    XCTAssertNotNil([PGPPacketFactory packetWithData:goodPkt offset:0 consumedBytes:nil], @"conforming v6 OPS must still parse");
}


- (void)testReviewV6ECDH384And521Table30Roundtrips {
    NSArray<NSDictionary *> *vectors = @[
        @{ @"name": @"P384", @"curve": @(PGPCurveP384), @"priv": @"8869d4be92712ac33f1baee28353200b485cb8920229fd02ae882468914524b70a5824931bbad290a9073cfb7779b8b1", @"pub": @"04ca0d20275aa19c4e4cd286ab1eea0cd58818c6f81e62f2b801af4aeaad71f5aa8588ba0b55c3c7298bf8328578af853960e0e5d9cbdfb2e2327ead258c4e12d2a23eac5a76edd344caa1c2baa6f3cabed963de4872f58bd7d59df3cd8cc6bc39", @"hash": @(PGPHashSHA384), @"sym": @(PGPSymmetricAES192), @"badHash": @(PGPHashSHA256), @"badSym": @(PGPSymmetricAES128) },
        @{ @"name": @"P521", @"curve": @(PGPCurveP521), @"priv": @"01f2bbf17f2cc0609bfeae4d7d9575865f87a5ebea51d583b70f776f518722e22c83e8897bcba8e09a871f3c5dab5b42b18b4ed56f85ad8c267aa4c13c96d0394df6", @"pub": @"040153c6d767edaa31af81825432ad76a15f5e271336b3aed9023249479117d8727263934382e4428212a04316551da864a98eba22aa65130b463f888f35a6577739db0093f38854fbec592e8ce0c762a632cf79309ee758c571a56d378e6f9bab3612120bfb07467e484005aa646b2f97530ef703ece4541ab6e6c74e46d4c09eaae4b31e", @"hash": @(PGPHashSHA512), @"sym": @(PGPSymmetricAES256), @"badHash": @(PGPHashSHA384), @"badSym": @(PGPSymmetricAES192) }
    ];
    for (NSDictionary *v in vectors) {
        NSData *priv = [self hexData:v[@"priv"]], *pub = [self hexData:v[@"pub"]];
        NSData *oidExp = [[[PGPCurveOID alloc] initWithCurveKind:(PGPCurve)[v[@"curve"] intValue]] export:nil];
        PGPMPI *qMPI = [[PGPMPI alloc] initWithData:pub identifier:@"Q"];
        PGPMPI *dMPI = [[PGPMPI alloc] initWithData:priv identifier:@"D"];
        NSMutableData *keyMat = [NSMutableData dataWithData:oidExp];
        [keyMat appendData:[qMPI exportMPI]];
        [keyMat appendData:[[[PGPCurveKDFParameters alloc] initWithHashAlgorithm:(PGPHashAlgorithm)[v[@"hash"] intValue] symmetricAlgorithm:(PGPSymmetricAlgorithm)[v[@"sym"] intValue]] export:nil]];
        NSMutableData *pubBody = [NSMutableData dataWithBytes:(uint8_t[]){0x06, 0x65, 0, 0, 0, 18} length:6];
        uint32_t cb = CFSwapInt32HostToBig((uint32_t)keyMat.length); [pubBody appendBytes:&cb length:4]; [pubBody appendData:keyMat];
        NSMutableData *secBody = [NSMutableData dataWithData:pubBody]; uint8_t u0 = 0; [secBody appendBytes:&u0 length:1]; [secBody appendData:[dMPI exportMPI]];

        PGPPublicKeyPacket *pubPk = (PGPPublicKeyPacket *)[PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPPublicKeyPacketTag withBody:^{ return pubBody; }] offset:0 consumedBytes:nil];
        PGPSecretKeyPacket *secPk = (PGPSecretKeyPacket *)[PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPSecretKeyPacketTag withBody:^{ return secBody; }] offset:0 consumedBytes:nil];
        XCTAssertNotNil(pubPk, @"%@ pub parse", v[@"name"]);
        XCTAssertNotNil(secPk, @"%@ sec parse", v[@"name"]);
        XCTAssertEqual(pubPk.curveOID.curveKind, (PGPCurve)[v[@"curve"] intValue]);
        if (!pubPk || !secPk) { continue; }

        for (int k = 0; k < 2; k++) {
            PGPSymmetricAlgorithm sAlg = k == 0 ? PGPSymmetricAES128 : PGPSymmetricAES256;
            NSUInteger slen = k == 0 ? 16 : 32;
            NSData *sess = [PGPCryptoUtils randomData:slen];
            PGPPublicKeyEncryptedSessionKeyPacket *pk = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
            pk.publicKeyAlgorithm = PGPPublicKeyAlgorithmECDH;
            NSError *err = nil;
            XCTAssertTrue([pk encrypt:pubPk sessionKeyData:sess sessionKeyAlgorithm:sAlg error:&err], @"%@ encrypt: %@", v[@"name"], err);
            NSData *exp = [pk export:&err];
            PGPPublicKeyEncryptedSessionKeyPacket *pkRe = (PGPPublicKeyEncryptedSessionKeyPacket *)[PGPPacketFactory packetWithData:exp offset:0 consumedBytes:nil];
            XCTAssertNotNil(pkRe);
            PGPSymmetricAlgorithm outAlg = sAlg;
            NSData *decSk = [pkRe decryptSessionKeyData:secPk sessionKeyAlgorithm:&outAlg error:&err];
            XCTAssertEqualObjects(decSk, sess, @"%@ unwrap failed: %@", v[@"name"], err);
            XCTAssertEqual(outAlg, sAlg);
        }

        NSMutableData *badMat = [NSMutableData dataWithData:oidExp];
        [badMat appendData:[qMPI exportMPI]];
        [badMat appendData:[[[PGPCurveKDFParameters alloc] initWithHashAlgorithm:(PGPHashAlgorithm)[v[@"badHash"] intValue] symmetricAlgorithm:(PGPSymmetricAlgorithm)[v[@"badSym"] intValue]] export:nil]];
        NSMutableData *badPub = [NSMutableData dataWithBytes:(uint8_t[]){0x06, 0x65, 0, 0, 0, 18} length:6];
        uint32_t bb = CFSwapInt32HostToBig((uint32_t)badMat.length); [badPub appendBytes:&bb length:4]; [badPub appendData:badMat];
        PGPPublicKeyPacket *badPk = (PGPPublicKeyPacket *)[PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPPublicKeyPacketTag withBody:^{ return badPub; }] offset:0 consumedBytes:nil];
        PGPPublicKeyEncryptedSessionKeyPacket *pkBad = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
        pkBad.publicKeyAlgorithm = PGPPublicKeyAlgorithmECDH;
        NSError *bErr = nil;
        XCTAssertFalse([pkBad encrypt:badPk sessionKeyData:[PGPCryptoUtils randomData:32] sessionKeyAlgorithm:PGPSymmetricAES256 error:&bErr], @"%@ non-Table-30 tuple must be refused", v[@"name"]);
        XCTAssertNotNil(bErr);
    }
}

- (void)testReviewV6SKESKGCMKnownAnswerVector {
    NSData *skeskBody = [self hexData:@"061909030a01081020304050607080aabbccddeeff001122334455f14f3b7cba624e4fd3aba92972fcc3d032ef6f86f3d15557cd7c6f45d5f4158664480d5ad6707bd004fac8414235c713"];
    NSData *sessionKey = [self hexData:@"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"];
    NSString *pass = @"gcm-kat-pass-9980";
    NSData *skeskPkt = [PGPPacket buildPacketOfType:PGPSymetricKeyEncryptedSessionKeyPacketTag withBody:^{ return skeskBody; }];
    PGPPacket *parsedPkt = [PGPPacketFactory packetWithData:skeskPkt offset:0 consumedBytes:nil];
    XCTAssertNotNil(parsedPkt);

    NSData *msg = [@"v6 GCM SKESK KAT payload" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *seipd = [self q4SealSEIPDv2WithSessionKey:sessionKey message:msg];
    XCTAssertNotNil(seipd);
    NSMutableData *stream = [NSMutableData dataWithData:skeskPkt];
    [stream appendData:seipd];
    NSError *err = nil;
    NSData *dec = [ObjectivePGP decrypt:stream andVerifySignature:NO usingKeys:@[] passphraseForKey:^NSString *(PGPKey *k){ return pass; } error:&err];
    XCTAssertEqualObjects(dec, msg, @"Go-generated v6 GCM SKESK vector must decrypt in ObjectivePGP: %@", err);

    NSError *wErr = nil;
    NSData *wrong = [ObjectivePGP decrypt:stream andVerifySignature:NO usingKeys:@[] passphraseForKey:^NSString *(PGPKey *k){ return @"wrong-gcm-pass"; } error:&wErr];
    XCTAssertNil(wrong);
    XCTAssertEqual(wErr.code, (NSInteger)PGPErrorPassphraseInvalid);
}

- (void)testReviewPublicEncryptClassicV6RecipientsRoundtrip {
    NSError *err = nil;
    PGPKeyGenerator *g = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];

    NSArray<NSDictionary *> *subs = @[
        @{ @"name": @"ecdh256", @"alg": @(PGPPublicKeyAlgorithmECDH), @"priv": @"7ca82115b4f2924b94bf80f964a5215185564bb8c570e2a62612d8115331fbc6", @"pub": @"044447f1b7c1453fba538f3d21483dfc643047e2d56596242d0bc63162089c471ec29ecb02f418bd8c37b6abe94cef2f5aca26ab36a4f269d4f6b7f33b84e364dc", @"oidCurve": @(PGPCurveP256), @"hash": @(PGPHashSHA256), @"sym": @(PGPSymmetricAES128) },
        @{ @"name": @"ecdh384", @"alg": @(PGPPublicKeyAlgorithmECDH), @"priv": @"8869d4be92712ac33f1baee28353200b485cb8920229fd02ae882468914524b70a5824931bbad290a9073cfb7779b8b1", @"pub": @"04ca0d20275aa19c4e4cd286ab1eea0cd58818c6f81e62f2b801af4aeaad71f5aa8588ba0b55c3c7298bf8328578af853960e0e5d9cbdfb2e2327ead258c4e12d2a23eac5a76edd344caa1c2baa6f3cabed963de4872f58bd7d59df3cd8cc6bc39", @"oidCurve": @(PGPCurveP384), @"hash": @(PGPHashSHA384), @"sym": @(PGPSymmetricAES192) },
        @{ @"name": @"ecdh521", @"alg": @(PGPPublicKeyAlgorithmECDH), @"priv": @"01f2bbf17f2cc0609bfeae4d7d9575865f87a5ebea51d583b70f776f518722e22c83e8897bcba8e09a871f3c5dab5b42b18b4ed56f85ad8c267aa4c13c96d0394df6", @"pub": @"040153c6d767edaa31af81825432ad76a15f5e271336b3aed9023249479117d8727263934382e4428212a04316551da864a98eba22aa65130b463f888f35a6577739db0093f38854fbec592e8ce0c762a632cf79309ee758c571a56d378e6f9bab3612120bfb07467e484005aa646b2f97530ef703ece4541ab6e6c74e46d4c09eaae4b31e", @"oidCurve": @(PGPCurveP521), @"hash": @(PGPHashSHA512), @"sym": @(PGPSymmetricAES256) },
        @{ @"name": @"x25519", @"alg": @(PGPPublicKeyAlgorithmX25519), @"priv": @"77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", @"pub": @"8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a" }
    ];

    for (NSDictionary *sv in subs) {
        PGPKey *base = [g generateFor:@"ClassicV6" passphrase:nil];
        PGPSecretKeyPacket *secPrim = (PGPSecretKeyPacket *)base.secretKey.primaryKeyPacket;
        PGPPublicKeyPacket *pubPrim = (PGPPublicKeyPacket *)base.publicKey.primaryKeyPacket;
        secPrim.version = 0x06; pubPrim.version = 0x06;
        base.secretKey.subKeys = @[]; base.publicKey.subKeys = @[];

        NSMutableData *pubB = [NSMutableData dataWithBytes:(uint8_t[]){6, 0x65, 0, 0, 0, (uint8_t)[sv[@"alg"] intValue]} length:6];
        NSMutableData *keyMat = [NSMutableData data];
        if ([sv[@"alg"] intValue] == PGPPublicKeyAlgorithmECDH) {
            [keyMat appendData:[[[PGPCurveOID alloc] initWithCurveKind:(PGPCurve)[sv[@"oidCurve"] intValue]] export:nil]];
            PGPMPI *qMPI = [[PGPMPI alloc] initWithData:[self hexData:sv[@"pub"]] identifier:@"Q"];
            [keyMat appendData:[qMPI exportMPI]];
            [keyMat appendData:[[[PGPCurveKDFParameters alloc] initWithHashAlgorithm:(PGPHashAlgorithm)[sv[@"hash"] intValue] symmetricAlgorithm:(PGPSymmetricAlgorithm)[sv[@"sym"] intValue]] export:nil]];
        } else {
            [keyMat appendData:[self hexData:sv[@"pub"]]];
        }
        uint32_t cb = CFSwapInt32HostToBig((uint32_t)keyMat.length); [pubB appendBytes:&cb length:4]; [pubB appendData:keyMat];
        NSMutableData *secB = [NSMutableData dataWithData:pubB]; uint8_t u0 = 0; [secB appendBytes:&u0 length:1];
        NSData *priv = [self hexData:sv[@"priv"]];
        if ([sv[@"alg"] intValue] == PGPPublicKeyAlgorithmECDH) {
            PGPMPI *dMPI = [[PGPMPI alloc] initWithData:priv identifier:@"D"];
            [secB appendData:[dMPI exportMPI]];
        } else {
            [secB appendData:priv];
        }
        PGPPacket *pubSub = [PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPPublicSubkeyPacketTag withBody:^{ return pubB; }] offset:0 consumedBytes:nil];
        PGPPacket *secSub = [PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPSecretSubkeyPacketTag withBody:^{ return secB; }] offset:0 consumedBytes:nil];
        XCTAssertNotNil(pubSub); XCTAssertNotNil(secSub);
        if (!pubSub || !secSub) { continue; }

        PGPPartialKey *spPubPart = [[PGPPartialKey alloc] initWithPackets:@[pubSub]];
        PGPPartialKey *spSecPart = [[PGPPartialKey alloc] initWithPackets:@[secSub]];
        [spPubPart setValue:(PGPPublicKeyPacket *)pubSub forKey:@"primaryKeyPacket"];
        [spSecPart setValue:(PGPSecretKeyPacket *)secSub forKey:@"primaryKeyPacket"];
        PGPKey *subWrap = [[PGPKey alloc] initWithSecretKey:spSecPart publicKey:spPubPart];

        PGPSignaturePacket *d0 = [PGPSignaturePacket signaturePacket:PGPSignatureDirectlyOnKey hashAlgorithm:PGPHashSHA256];
        d0.version = 6;
        d0.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowCertifyOtherKeys), @(PGPSignatureFlagAllowSignData)]]];
        XCTAssertTrue([d0 signData:nil withKey:base subKey:nil passphrase:nil userID:nil error:&err], @"0x1F sign: %@", err);
        base.secretKey.directSignatures = @[d0];
        base.publicKey.directSignatures = @[d0];

        PGPSignaturePacket *b0 = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyBinding hashAlgorithm:PGPHashSHA256];
        b0.version = 6;
        b0.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowEncryptStorage), @(PGPSignatureFlagAllowEncryptCommunications)]]];
        XCTAssertTrue([b0 signData:nil withKey:base subKey:subWrap passphrase:nil userID:nil error:&err], @"0x18 sign: %@", err);

        PGPUserIDPacket *uPkt = [[PGPUserIDPacket alloc] initWithUserID:@"V6 Sub <vs@pqc.example>"];
        NSMutableData *pubStream = [NSMutableData data];
        for (NSData *part in @[[pubPrim export:nil], [d0 export:nil], [uPkt export:nil], [pubSub export:nil], [b0 export:nil]]) [pubStream appendData:part];
        NSMutableData *secStream = [NSMutableData data];
        for (NSData *part in @[[secPrim export:nil], [d0 export:nil], [uPkt export:nil], [secSub export:nil], [b0 export:nil]]) [secStream appendData:part];

        NSArray<PGPKey *> *readPub = [ObjectivePGP readKeysFromData:pubStream error:&err];
        NSArray<PGPKey *> *readSec = [ObjectivePGP readKeysFromData:secStream error:&err];
        XCTAssertEqual(readPub.count, (NSUInteger)1, @"%@ pub import err=%@", sv[@"name"], err);
        XCTAssertEqual(readSec.count, (NSUInteger)1, @"%@ sec import err=%@", sv[@"name"], err);
        if (readPub.count != 1 || readSec.count != 1) { continue; }

        PGPKey *pubOnly = [[PGPKey alloc] initWithSecretKey:nil publicKey:readPub.firstObject.publicKey];
        NSData *msg = [@"public classic v6 recipient roundtrip" dataUsingEncoding:NSUTF8StringEncoding];
        NSData *ct = [ObjectivePGP encrypt:msg addSignature:NO usingKeys:@[pubOnly] passphraseForKey:nil error:&err];
        XCTAssertNotNil(ct, @"%@ public encrypt failed: %@", sv[@"name"], err);
        NSData *pt = ct ? [ObjectivePGP decrypt:ct andVerifySignature:NO usingKeys:readSec passphraseForKey:nil error:&err] : nil;
        XCTAssertEqualObjects(pt, msg, @"%@ public decrypt failed: %@", sv[@"name"], err);
    }
}

- (void)testReviewAuditSEIPDv2RejectsEmptyChunk {
    NSData *key32 = [PGPCryptoUtils randomData:32];
    NSData *salt = [PGPCryptoUtils randomData:32];
    uint8_t infoBytes[5] = {0xD2, 0x02, (uint8_t)PGPSymmetricAES256, 2, 10};
    NSData *info = [NSData dataWithBytes:infoBytes length:5];
    NSData *okm = [PGPAEAD hkdfSHA256WithIKM:key32 salt:salt info:info outputLength:39];
    NSData *msgKey = [okm subdataWithRange:NSMakeRange(0, 32)];
    NSData *ivPrefix = [okm subdataWithRange:NSMakeRange(32, 7)];

    NSMutableData *nonce0 = [NSMutableData dataWithData:ivPrefix];
    uint64_t idx0 = CFSwapInt64HostToBig(0);
    [nonce0 appendBytes:&idx0 length:8];
    NSData *emptyChunkTag = [PGPAEAD ocbEncrypt:[NSData data] key:msgKey nonce:nonce0 aad:info error:nil];
    XCTAssertEqual(emptyChunkTag.length, (NSUInteger)16);

    NSMutableData *nonce1 = [NSMutableData dataWithData:ivPrefix];
    uint64_t idx1 = CFSwapInt64HostToBig(1);
    [nonce1 appendBytes:&idx1 length:8];
    NSMutableData *finalAAD = [NSMutableData dataWithData:info];
    uint64_t zeroTotal = CFSwapInt64HostToBig(0);
    [finalAAD appendBytes:&zeroTotal length:8];
    NSData *finalTag = [PGPAEAD ocbEncrypt:[NSData data] key:msgKey nonce:nonce1 aad:finalAAD error:nil];
    XCTAssertEqual(finalTag.length, (NSUInteger)16);

    NSMutableData *body = [NSMutableData dataWithBytes:(const uint8_t[]){2, (uint8_t)PGPSymmetricAES256, 2, 10} length:4];
    [body appendData:salt];
    [body appendData:emptyChunkTag];
    [body appendData:finalTag];

    NSError *err = nil;
    NSData *plain = [PGPAEAD seipdV2DecryptBody:body sessionKey:key32 error:&err];
    XCTAssertNil(plain, @"SEIPDv2 empty chunk before final tag must be rejected per RFC 9580 §5.13.2");
    XCTAssertNotNil(err);
}

- (void)testReviewAuditSubpacketBoundsAndLargeTwoOctetLength {
    // 1. Truncated {0x02, 0x02} in v6 hashed subpacket area must fail cleanly, never throw NSRangeException
    NSMutableData *truncV6Sig = [NSMutableData dataWithBytes:(const uint8_t[]){6, 0, 27, 8, 0, 0, 0, 2, 0x02, 0x02, 0, 0, 0, 0, 0, 0, 16} length:17];
    [truncV6Sig appendData:[NSMutableData dataWithLength:16 + 64]];
    NSError *err = nil;
    PGPSignaturePacket *sig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    XCTAssertNoThrow([sig parsePacketBody:truncV6Sig error:&err]);
    XCTAssertNotNil(err);

    // 2. Valid 2-octet subpacket length with first octet >= 224 (e.g. 9000 bytes: first=226, second=144 -> (226-192)*256+144+192 = 9040)
    NSUInteger subBodyLen = 9039;
    NSMutableData *largeV6Sig = [NSMutableData data];
    uint8_t hdr[4] = {6, 0, 27, 8};
    [largeV6Sig appendBytes:hdr length:4];
    uint32_t hashedLenBE = CFSwapInt32HostToBig((uint32_t)(2 + 1 + subBodyLen));
    [largeV6Sig appendBytes:&hashedLenBE length:4];
    uint8_t subHdr[3] = {226, 144, PGPSignatureSubpacketTypeNotationData};
    [largeV6Sig appendBytes:subHdr length:3];
    [largeV6Sig appendData:[NSMutableData dataWithLength:subBodyLen]];
    uint32_t zeroUnhashed = 0;
    [largeV6Sig appendBytes:&zeroUnhashed length:4];
    uint8_t hashPrefixAndSaltLen[3] = {0x12, 0x34, 16};
    [largeV6Sig appendBytes:hashPrefixAndSaltLen length:3];
    [largeV6Sig appendData:[NSMutableData dataWithLength:16 + 64]];
    err = nil;
    PGPSignaturePacket *largeSig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    [largeSig parsePacketBody:largeV6Sig error:&err];
    XCTAssertNil(err, @"2-octet subpacket length >= 8384 (first byte 224..254) must parse: %@", err);
    XCTAssertEqual(largeSig.hashedSubpackets.count, (NSUInteger)1);

    // 3. subpacketHeaderFromData: on 1-byte and 0-length inputs must return nil, never throw
    const uint8_t oneByte[1] = {0x05};
    const uint8_t zeroLenSub[2] = {0x00, 0x02};
    XCTAssertNil([PGPSignatureSubpacket subpacketHeaderFromData:[NSData dataWithBytes:oneByte length:1]]);
    XCTAssertNil([PGPSignatureSubpacket subpacketHeaderFromData:[NSData dataWithBytes:zeroLenSub length:2]]);

    // 4. isKnownSubpacketType with critical bit and copy/isEqual parity
    XCTAssertTrue([PGPSignatureSubpacket isKnownSubpacketType:(PGPSignatureSubpacketType)(0x80 | PGPSignatureSubpacketTypeSignatureCreationTime)]);
    PGPSignaturePacket *copiedLarge = [largeSig copy];
    XCTAssertEqualObjects(largeSig, copiedLarge, @"copied parsed signature must equal original");
}

- (void)testReviewAuditOPSFlagRoundTripAndShortBodyGuard {
    // Short OPS body (< 4 bytes) must return error without throwing
    NSError *err = nil;
    PGPOnePassSignaturePacket *shortOps = [[PGPOnePassSignaturePacket alloc] init];
    const uint8_t shortOpsBytes[2] = {6, 0};
    NSData *shortOpsData = [NSData dataWithBytes:shortOpsBytes length:2];
    XCTAssertNoThrow([shortOps parsePacketBody:shortOpsData error:&err]);
    XCTAssertNotNil(err);

    // v6 single inline signature emits wire nested byte 1 (isNested == NO) and round-trips cleanly
    PGPKey *k = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"ops <o@x>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(k);
    NSData *signedMsg = [ObjectivePGP sign:[@"ops check" dataUsingEncoding:NSUTF8StringEncoding] detached:NO usingKeys:@[k] passphraseForKey:nil error:&err];
    XCTAssertNotNil(signedMsg);
    PGPOnePassSignaturePacket *parsedOps = nil;
    for (PGPPacket *p in [ObjectivePGP readPacketsFromData:signedMsg]) {
        if (p.tag == PGPOnePassSignaturePacketTag) { parsedOps = (PGPOnePassSignaturePacket *)p; break; }
    }
    XCTAssertNotNil(parsedOps);
    XCTAssertFalse(parsedOps.isNested, @"single OPS must have isNested == NO (wire byte 1)");
    NSData *reExported = [parsedOps export:&err];
    XCTAssertNotNil(reExported);
    PGPOnePassSignaturePacket *reparsed = (PGPOnePassSignaturePacket *)[PGPPacketFactory packetWithData:reExported offset:0 consumedBytes:nil];
    XCTAssertEqualObjects(parsedOps, reparsed);
    XCTAssertEqual(((const uint8_t *)reExported.bytes)[reExported.length - 1], (uint8_t)1);
}

- (void)testReviewAuditMismatchedESKWithTrailingLiteralAndSignNullError {
    NSError *err = nil;
    PGPKey *k6 = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"k6 <k6@x>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(k6);

    // Encrypt v6 message, take v6 PKESK, pair with SEIPDv1 + trailing spoofed literal packet
    NSData *ct6 = [ObjectivePGP encrypt:[@"secret" dataUsingEncoding:NSUTF8StringEncoding] addSignature:NO usingKeys:@[k6] passphraseForKey:nil error:&err];
    PGPPacket *pkesk6 = [ObjectivePGP readPacketsFromData:ct6].firstObject;
    XCTAssertEqual(pkesk6.tag, PGPPublicKeyEncryptedSessionKeyPacketTag);
    PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *seipd1 = [[PGPSymmetricallyEncryptedIntegrityProtectedDataPacket alloc] init];
    XCTAssertTrue([seipd1 encrypt:[@"dummy" dataUsingEncoding:NSUTF8StringEncoding] symmetricAlgorithm:PGPSymmetricAES256 sessionKeyData:[PGPCryptoUtils randomData:32] error:nil]);
    PGPLiteralPacket *spoofedLit = [PGPLiteralPacket literalPacket:PGPLiteralPacketBinary withData:[@"SPOOFED" dataUsingEncoding:NSUTF8StringEncoding]];
    NSMutableData *crafted = [NSMutableData data];
    [crafted appendData:[pkesk6 export:nil]];
    [crafted appendData:[seipd1 export:nil]];
    [crafted appendData:[spoofedLit export:nil]];
    err = nil;
    NSData *dec = [ObjectivePGP decrypt:crafted andVerifySignature:NO usingKeys:@[k6] passphraseForKey:nil error:&err];
    XCTAssertNil(dec, @"mismatched v6 PKESK + SEIPDv1 must fail even with trailing literal packet");
    XCTAssertNotNil(err);

    // sign: and encrypt:addSignature:YES with error:NULL and public-only key must return nil
    PGPKey *pubOnly = [[PGPKey alloc] initWithSecretKey:nil publicKey:k6.publicKey];
    NSData *badSign = [ObjectivePGP sign:[@"data" dataUsingEncoding:NSUTF8StringEncoding] detached:NO usingKeys:@[pubOnly] passphraseForKey:nil error:NULL];
    XCTAssertNil(badSign, @"sign: with error:NULL must return nil on failure, not unsigned literal data");
    NSData *badEncSign = [ObjectivePGP encrypt:[@"data" dataUsingEncoding:NSUTF8StringEncoding] addSignature:YES usingKeys:@[pubOnly] passphraseForKey:nil error:NULL];
    XCTAssertNil(badEncSign, @"encrypt:addSignature:YES with error:NULL must return nil when signing fails");
}

- (void)testReviewAuditV6PKESKRejectsUnboundSubkeyAndS2KBounds {
    NSError *err = nil;
    PGPKey *k6 = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"k6 <k6@x>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(k6);
    NSData *ct = [ObjectivePGP encrypt:[@"bound check" dataUsingEncoding:NSUTF8StringEncoding] addSignature:NO usingKeys:@[k6] passphraseForKey:nil error:&err];
    XCTAssertNotNil(ct);

    // Strip binding signature from secret subkey and verify v6 PKESK decrypt does NOT bypass binding check
    PGPKey *stripped = [k6 copy];
    stripped.secretKey.subKeys.firstObject.bindingSignature = nil;
    err = nil;
    NSData *dec = [ObjectivePGP decrypt:ct andVerifySignature:NO usingKeys:@[stripped] passphraseForKey:nil error:&err];
    XCTAssertNil(dec, @"v6 PKESK decrypt must reject ML-KEM subkey with missing/invalid binding signature");

    // Truncated S2K inputs must not throw NSRangeException
    NSArray<NSData *> *badS2Ks = @[
        [NSData dataWithBytes:(const uint8_t[]){1, 8} length:2],
        [NSData dataWithBytes:(const uint8_t[]){3, 8, 1, 2, 3, 4, 5, 6, 7, 8} length:10],
        [NSData dataWithBytes:(const uint8_t[]){101, 8} length:2],
        [NSData dataWithBytes:(const uint8_t[]){4, 1, 2, 3} length:4]
    ];
    for (NSData *bad in badS2Ks) {
        NSUInteger len = 99;
        XCTAssertNoThrow([PGPS2K S2KFromData:bad atPosition:0 length:&len]);
        XCTAssertEqual(len, (NSUInteger)0);
    }

    // PGPS2K isEqual/hash parity
    PGPS2K *s1 = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierArgon2 hashAlgorithm:PGPHashSHA512];
    PGPS2K *s2 = [s1 copy];
    XCTAssertEqualObjects(s1, s2);
    XCTAssertEqual(s1.hash, s2.hash);

    // v4 SKESK with Argon2 S2K must be rejected (RFC 9580 §3.7.1.4)
    NSMutableData *v4Argon2Skesk = [NSMutableData dataWithBytes:(const uint8_t[]){4, (uint8_t)PGPSymmetricAES256} length:2];
    [v4Argon2Skesk appendData:[s1 export:nil]];
    PGPSymetricKeyEncryptedSessionKeyPacket *skesk = [[PGPSymetricKeyEncryptedSessionKeyPacket alloc] init];
    err = nil;
    [skesk parsePacketBody:v4Argon2Skesk error:&err];
    XCTAssertNotNil(err, @"v4 SKESK with Argon2 S2K must be rejected");

    // v6 SKESK with non-AES cipher (CAST5 = 3) must be rejected
    NSMutableData *v6Cast5Skesk = [NSMutableData dataWithBytes:(const uint8_t[]){6, 38, (uint8_t)PGPSymmetricCAST5, 2, 20} length:5];
    [v6Cast5Skesk appendData:[s1 export:nil]];
    [v6Cast5Skesk appendData:[NSMutableData dataWithLength:15 + 32 + 16]];
    PGPSymetricKeyEncryptedSessionKeyPacket *skesk6 = [[PGPSymetricKeyEncryptedSessionKeyPacket alloc] init];
    err = nil;
    [skesk6 parsePacketBody:v6Cast5Skesk error:&err];
    XCTAssertNotNil(err, @"v6 SKESK with non-AES cipher must be rejected");
}

- (void)testReviewAuditDetachedCertifyWithRootKeyAndPKESKEquality {
    NSError *err = nil;
    PGPKey *k = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"det <d@x>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(k);
    NSData *msg = [@"root certify check" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *sig = [ObjectivePGP sign:msg detached:YES usingKeys:@[k] passphraseForKey:nil error:&err];
    XCTAssertNotNil(sig);

    // Without third-party root cert, certifyWithRootKey:YES must fail on detached signature
    err = nil;
    BOOL ok = [ObjectivePGP verify:msg withSignature:sig usingKeys:@[k] certifyWithRootKey:YES passphraseForKey:nil error:&err];
    XCTAssertFalse(ok, @"detached verify with certifyWithRootKey:YES must fail when no root certification exists");

    // Distinct v6 ML-KEM PKESKs must not compare equal
    PGPPublicKeyPacket *encPk = (PGPPublicKeyPacket *)[k.publicKey encryptionKeyPacket:nil];
    PGPPublicKeyEncryptedSessionKeyPacket *p1 = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    PGPPublicKeyEncryptedSessionKeyPacket *p2 = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    XCTAssertTrue([p1 encrypt:encPk sessionKeyData:[PGPCryptoUtils randomData:32] sessionKeyAlgorithm:PGPSymmetricAES256 error:nil]);
    XCTAssertTrue([p2 encrypt:encPk sessionKeyData:[PGPCryptoUtils randomData:32] sessionKeyAlgorithm:PGPSymmetricAES256 error:nil]);
    XCTAssertNotEqualObjects(p1, p2, @"distinct v6 PKESKs must not compare equal");
}

- (void)testSecondPassPrependedLiteralAndReplayedSigCannotInject {
    NSError *err = nil;
    PGPKey *k = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"inj <inj@x>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(k);
    NSData *realPlain = [@"REAL SECRET PAYLOAD" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *ct = [ObjectivePGP encrypt:realPlain addSignature:NO usingKeys:@[k] passphraseForKey:nil error:&err];
    XCTAssertNotNil(ct);

    // 1. Prepended unencrypted Literal before [PKESK][SEIPD] must NOT override real plaintext
    PGPLiteralPacket *spoofedLit = [PGPLiteralPacket literalPacket:PGPLiteralPacketBinary withData:[@"SPOOFED" dataUsingEncoding:NSUTF8StringEncoding]];
    NSMutableData *prefixed = [NSMutableData dataWithData:[spoofedLit export:nil]];
    [prefixed appendData:ct];
    NSData *dec = [ObjectivePGP decrypt:prefixed andVerifySignature:NO usingKeys:@[k] passphraseForKey:nil error:&err];
    XCTAssertEqualObjects(dec, realPlain, @"prepended unencrypted literal must not replace decrypted SEIPD payload");

    // 2. Prepended replayed signed plaintext before unsigned [PKESK][SEIPD] must NOT pass verify
    NSData *oldSigned = [ObjectivePGP sign:[@"OLD SIGNED" dataUsingEncoding:NSUTF8StringEncoding] detached:NO usingKeys:@[k] passphraseForKey:nil error:&err];
    XCTAssertNotNil(oldSigned);
    NSMutableData *replayed = [NSMutableData dataWithData:oldSigned];
    [replayed appendData:ct];
    PGPVerification *ver = nil;
    NSData *dec2 = [ObjectivePGP decrypt:replayed verify:&ver usingDecryptionKeys:@[k] verificationKeys:@[k] passphraseForKey:nil decryptionError:&err];
    XCTAssertEqualObjects(dec2, realPlain);
    XCTAssertNotEqual(ver.verificationCode, PGPErrorNone, @"outer replayed signature must not verify an unsigned encrypted payload");

    // 3. [PKESK][Literal("SPOOFED")] without SEIPD must fail cleanly
    PGPPacket *pkesk = [ObjectivePGP readPacketsFromData:ct].firstObject;
    NSMutableData *noSeipd = [NSMutableData dataWithData:[pkesk export:nil]];
    [noSeipd appendData:[spoofedLit export:nil]];
    err = nil;
    NSData *dec3 = [ObjectivePGP decrypt:noSeipd andVerifySignature:NO usingKeys:@[k] passphraseForKey:nil error:&err];
    XCTAssertNil(dec3, @"PKESK without SEIPD must fail even if trailing literal exists");
    XCTAssertNotNil(err);
}

- (void)testSecondPassV6MLKEMAES128AndV3Rejection {
    NSError *err = nil;
    PGPKey *k6 = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"aes128 <a@x>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(k6);
    PGPPublicKeyPacket *pubSub = (PGPPublicKeyPacket *)k6.publicKey.subKeys.firstObject.primaryKeyPacket;
    PGPSecretKeyPacket *secSub = (PGPSecretKeyPacket *)k6.secretKey.subKeys.firstObject.primaryKeyPacket;

    // v6 ML-KEM PKESK must support AES-128 (16 bytes) and AES-192 (24 bytes) without clobbering or UB
    for (NSNumber *algNum in @[@(PGPSymmetricAES128), @(PGPSymmetricAES192), @(PGPSymmetricAES256)]) {
        PGPSymmetricAlgorithm sym = (PGPSymmetricAlgorithm)algNum.unsignedIntValue;
        NSData *sk = [PGPCryptoUtils randomData:[PGPCryptoUtils keySizeOfSymmetricAlgorithm:sym]];
        PGPPublicKeyEncryptedSessionKeyPacket *pk = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
        XCTAssertTrue([pk encrypt:pubSub sessionKeyData:sk sessionKeyAlgorithm:sym error:&err], @"v6 ML-KEM encrypt failed for alg %u: %@", sym, err);
        PGPSymmetricAlgorithm outAlg = (PGPSymmetricAlgorithm)0xFE; // intentionally uninitialized-like sentinel
        NSData *unwrapped = [pk decryptSessionKeyData:secSub sessionKeyAlgorithm:&outAlg error:&err];
        XCTAssertEqualObjects(unwrapped, sk);
        XCTAssertEqual(outAlg, sym);
    }

    // v3 PKESK parser must reject v6-only ML-KEM-1024+X448 (alg 36)
    const uint8_t v3Alg36Bytes[11] = {3, 1,2,3,4,5,6,7,8, (uint8_t)PGPPublicKeyAlgorithmMLKEM1024_X448, 0};
    PGPPublicKeyEncryptedSessionKeyPacket *badV3 = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    err = nil;
    [badV3 parsePacketBody:[NSData dataWithBytes:v3Alg36Bytes length:sizeof(v3Alg36Bytes)] error:&err];
    XCTAssertNotNil(err, @"v3 PKESK must reject MLKEM1024_X448");
}

- (void)testSecondPassNonPQCCertTypeConfusionAndV4SHA1Revocation {
    PGPKeyGenerator *gen = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    PGPKey *rsaKey = [gen generateFor:@"rsa <r@x>" passphrase:nil];
    XCTAssertNotNil(rsaKey);

    // 1. Standalone / binary document signature must NOT pass verifyCertificateSignature:
    NSError *err = nil;
    NSData *detSigData = [ObjectivePGP sign:[@"doc" dataUsingEncoding:NSUTF8StringEncoding] detached:YES usingKeys:@[rsaKey] passphraseForKey:nil error:&err];
    PGPSignaturePacket *docSig = (PGPSignaturePacket *)[ObjectivePGP readPacketsFromData:detSigData].firstObject;
    XCTAssertNotNil(docSig);
    XCTAssertFalse([docSig verifyCertificateSignature:rsaKey rootCert:rsaKey userID:@"rsa <r@x>" error:&err], @"document signature must never verify as a UID certification");

    // 2. v4 RSA key with SHA-1 primary key revocation (0x20) must be recognized as revoked
    PGPSignaturePacket *sha1Rev = [PGPSignaturePacket signaturePacket:PGPSignatureKeyRevocation hashAlgorithm:PGPHashSHA1];
    sha1Rev.version = 0x04;
    sha1Rev.publicKeyAlgorithm = PGPPublicKeyAlgorithmRSA;
    sha1Rev.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:NSDate.date]
    ];
    XCTAssertTrue([sha1Rev signData:nil withKey:rsaKey subKey:nil passphrase:nil userID:nil error:&err], @"SHA-1 v4 revocation sign failed: %@", err);
    PGPKey *revokedCopy = [rsaKey copy];
    revokedCopy.publicKey.revocationSignature = sha1Rev;
    revokedCopy.secretKey.revocationSignature = sha1Rev;
    XCTAssertNil([revokedCopy.publicKey encryptionKeyPacket:&err], @"v4 RSA key revoked with SHA-1 must not be usable for encryption");
    XCTAssertNil([revokedCopy.secretKey signingKeyPacket], @"v4 RSA key revoked with SHA-1 must not be usable for signing");
}

- (void)testSecondPassPaddingPacketInSEIPDv1AndV6Armor {
    NSError *err = nil;
    // 1. Tag 21 Padding packet in v6 armored signature must still omit CRC24
    PGPKey *k6 = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"pad <p@x>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    NSData *sig = [ObjectivePGP sign:[@"pad" dataUsingEncoding:NSUTF8StringEncoding] detached:YES usingKeys:@[k6] passphraseForKey:nil error:&err];
    const uint8_t padBytes[4] = {0xAA, 0xBB, 0xCC, 0xDD};
    NSData *padBody = [NSData dataWithBytes:padBytes length:4];
    NSData *padPkt = [PGPPacket buildPacketOfType:PGPPaddingPacketTag withBody:^{ return padBody; }];
    NSMutableData *sigWithPad = [NSMutableData dataWithData:sig];
    [sigWithPad appendData:padPkt];
    NSString *armored = [PGPArmor armored:sigWithPad as:PGPArmorSignature];
    XCTAssertFalse([armored containsString:@"\n="], @"v6 armor with Tag 21 padding packet must omit CRC24");

    // 2. SEIPDv1 containing Tag 21 Padding packet + Literal must still pass MDC verification
    PGPLiteralPacket *lit = [PGPLiteralPacket literalPacket:PGPLiteralPacketBinary withData:[@"MDC PAD OK" dataUsingEncoding:NSUTF8StringEncoding]];
    NSMutableData *inner = [NSMutableData dataWithData:padPkt];
    [inner appendData:[lit export:nil]];
    NSData *sk = [PGPCryptoUtils randomData:32];
    PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *seipd1 = [[PGPSymmetricallyEncryptedIntegrityProtectedDataPacket alloc] init];
    XCTAssertTrue([seipd1 encrypt:inner symmetricAlgorithm:PGPSymmetricAES256 sessionKeyData:sk error:&err]);
    NSArray<PGPPacket *> *decPkts = [seipd1 decryptWithSessionKeyAlgorithm:PGPSymmetricAES256 sessionKeyData:sk error:&err];
    XCTAssertNil(err, @"SEIPDv1 with Tag 21 padding must pass MDC: %@", err);
    XCTAssertGreaterThanOrEqual(decPkts.count, (NSUInteger)1);
}

- (void)testSecondPassS2KSimpleEqualityAndV6SKESKSessionCipher {
    // 1. Simple S2K parsed twice must compare equal with equal hashes
    const uint8_t simpleBytes[2] = {0x00, (uint8_t)PGPHashSHA256};
    NSData *simpleData = [NSData dataWithBytes:simpleBytes length:2];
    PGPS2K *a = [PGPS2K S2KFromData:simpleData atPosition:0 length:nil];
    PGPS2K *b = [PGPS2K S2KFromData:simpleData atPosition:0 length:nil];
    XCTAssertEqualObjects(a, b, @"Simple S2K parsed twice must be equal despite random init salt");
    XCTAssertEqual(a.hash, b.hash);

    // 2. v6 SKESK wrapping a 16-byte AES-128 session key under AES-256-OCB KEK must report AES-128
    PGPS2K *s2k = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierArgon2 hashAlgorithm:PGPHashSHA512];
    [s2k setValue:@(10) forKey:@"argon2EncodedMemory"];
    NSData *s2kExport = [s2k export:nil];
    NSData *s2kKey = [s2k produceSessionKeyWithPassphrase:@"pw" symmetricAlgorithm:PGPSymmetricAES256];
    uint8_t infoBytes[4] = {0xC3, 0x06, (uint8_t)PGPSymmetricAES256, 2};
    NSData *info = [NSData dataWithBytes:infoBytes length:4];
    NSData *kek = [PGPAEAD hkdfSHA256WithIKM:s2kKey salt:nil info:info outputLength:32];
    NSData *iv = [PGPCryptoUtils randomData:15];
    NSData *sk128 = [PGPCryptoUtils randomData:16];
    NSData *ct = [PGPAEAD ocbEncrypt:sk128 key:kek nonce:iv aad:info error:nil];
    NSMutableData *skeskBody = [NSMutableData data];
    uint8_t fieldsCount = (uint8_t)(1 + 1 + 1 + s2kExport.length + iv.length);
    uint8_t pre[5] = {6, fieldsCount, (uint8_t)PGPSymmetricAES256, 2, (uint8_t)s2kExport.length};
    [skeskBody appendBytes:pre length:5];
    [skeskBody appendData:s2kExport];
    [skeskBody appendData:iv];
    [skeskBody appendData:ct];
    PGPSymetricKeyEncryptedSessionKeyPacket *skesk = [[PGPSymetricKeyEncryptedSessionKeyPacket alloc] init];
    NSError *err = nil;
    [skesk parsePacketBody:skeskBody error:&err];
    XCTAssertNil(err);
    PGPSymmetricAlgorithm outAlg = PGPSymmetricPlaintext;
    NSData *decSk = [skesk decryptSessionKeyWithPassphrase:@"pw" sessionKeyAlgorithm:&outAlg error:&err];
    XCTAssertEqualObjects(decSk, sk128);
    XCTAssertEqual(outAlg, PGPSymmetricAES128, @"v6 SKESK must infer session cipher from unwrapped session key length, not KEK cipher");
}

- (void)testThirdPassRootCertBypassWithoutIssuerAndMultipleSEIPDRejected {
    NSError *err = nil;
    PGPKey *k = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"ca <ca@x>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(k);

    // 1. Dummy certification signature with NO issuer subpacket attached to user.otherSignatures MUST NOT bypass certifyWithRootKey:YES
    PGPKey *untrusted = [k copy];
    PGPSignaturePacket *dummyNoIssuer = [PGPSignaturePacket signaturePacket:PGPSignaturePositiveCertificationUserIDandPublicKey hashAlgorithm:PGPHashSHA256];
    dummyNoIssuer.hashedSubpackets = @[];
    dummyNoIssuer.unhashedSubpackets = @[];
    XCTAssertNil(dummyNoIssuer.issuerKeyID);
    PGPUser *u = untrusted.publicKey.users.firstObject;
    u.otherSignatures = @[dummyNoIssuer];

    NSData *msg = [@"cert bypass test" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *sig = [ObjectivePGP sign:msg detached:YES usingKeys:@[k] passphraseForKey:nil error:&err];
    XCTAssertNotNil(sig);
    err = nil;
    BOOL ok = [ObjectivePGP verify:msg withSignature:sig usingKeys:@[untrusted] certifyWithRootKey:YES passphraseForKey:nil error:&err];
    XCTAssertFalse(ok, @"certification signature with nil issuerKeyID must not bypass root CA verification");
    XCTAssertNotNil(err);

    // 2. Multiple SEIPD payload packets in a single encrypted message must be rejected (RFC 9580 §10.3)
    NSData *ct = [ObjectivePGP encrypt:[@"one" dataUsingEncoding:NSUTF8StringEncoding] addSignature:NO usingKeys:@[k] passphraseForKey:nil error:&err];
    NSArray<PGPPacket *> *pkts = [ObjectivePGP readPacketsFromData:ct];
    XCTAssertEqual(pkts.count, (NSUInteger)2);
    NSMutableData *doubleSeipd = [NSMutableData dataWithData:ct];
    [doubleSeipd appendData:[pkts.lastObject export:nil]];
    err = nil;
    NSData *dec = [ObjectivePGP decrypt:doubleSeipd andVerifySignature:NO usingKeys:@[k] passphraseForKey:nil error:&err];
    XCTAssertNil(dec, @"message with two SEIPD payload packets must be rejected");
    XCTAssertNotNil(err);
}

- (void)testThirdPassV3PKESKCannotDowngradeV6KeyAndTruncatedSEDSafe {
    NSError *err = nil;
    PGPKey *k6 = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"v6 <v6@x>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    PGPPublicKeyPacket *pubSub6 = (PGPPublicKeyPacket *)k6.publicKey.subKeys.firstObject.primaryKeyPacket;
    PGPSecretKeyPacket *secSub6 = (PGPSecretKeyPacket *)k6.secretKey.subKeys.firstObject.primaryKeyPacket;

    // 1. RFC 9580 §5.1.1/§10.3.2.1 & RFC 9980 §4.3.1: v3 PKESK targeting a v6 key is valid ONLY with SEIPDv1
    // (mixed v4+v6 recipients) and MUST be rejected when paired with SEIPDv2.
    NSData *sk = [PGPCryptoUtils randomData:32];
    NSData *v3Params = [PGPCompositeKEM encryptSessionKey:sk publicKeyData:pubSub6.rawPublicKeyData algorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 pkESKVersion:3 symmetricAlgorithm:PGPSymmetricAES256 error:&err];
    XCTAssertNotNil(v3Params);
    NSMutableData *v3PkeskBody = [NSMutableData data];
    const uint8_t v3Hdr[10] = {3, 0,0,0,0,0,0,0,0, (uint8_t)PGPPublicKeyAlgorithmMLKEM768_X25519};
    [v3PkeskBody appendBytes:v3Hdr length:10];
    [v3PkeskBody appendData:v3Params];
    PGPPublicKeyEncryptedSessionKeyPacket *v3Pkesk = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    [v3Pkesk parsePacketBody:v3PkeskBody error:&err];
    XCTAssertNil(err);
    PGPSymmetricAlgorithm outAlg = PGPSymmetricPlaintext;
    NSData *unwrapped = [v3Pkesk decryptSessionKeyData:secSub6 sessionKeyAlgorithm:&outAlg error:&err];
    XCTAssertEqualObjects(unwrapped, sk, @"v3 ML-KEM PKESK targeting v6 key must unwrap cleanly for mixed-recipient SEIPDv1 interop");
    XCTAssertEqual(outAlg, PGPSymmetricAES256);

    // Pairing that v3 PKESK with SEIPDv2 MUST fail at message decryption (RFC 9580 §5.1.1 / §10.3.2.1).
    PGPLiteralPacket *lit = [PGPLiteralPacket literalPacket:PGPLiteralPacketBinary withData:[@"v3-vs-seipdv2" dataUsingEncoding:NSUTF8StringEncoding]];
    PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *seipd2 = [[PGPSymmetricallyEncryptedIntegrityProtectedDataPacket alloc] init];
    XCTAssertTrue([seipd2 encryptV2WithData:[lit export:nil] symmetricAlgorithm:PGPSymmetricAES256 aeadAlgorithm:2 sessionKeyData:sk error:&err]);
    NSMutableData *badMixMsg = [NSMutableData dataWithData:[v3Pkesk export:nil]];
    [badMixMsg appendData:[seipd2 export:nil]];
    err = nil;
    XCTAssertNil([ObjectivePGP decrypt:badMixMsg andVerifySignature:NO usingKeys:@[k6] passphraseForKey:nil error:&err],
                 @"RFC 9580 §10.3.2.1: v3 PKESK preceding SEIPDv2 MUST be rejected");
    XCTAssertNotNil(err);

    // Pairing that v3 PKESK with SEIPDv1 MUST decrypt cleanly (GopenPGP mixed-recipient interop).
    PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *seipd1 = [[PGPSymmetricallyEncryptedIntegrityProtectedDataPacket alloc] init];
    XCTAssertTrue([seipd1 encrypt:[lit export:nil] symmetricAlgorithm:PGPSymmetricAES256 sessionKeyData:sk error:&err]);
    NSMutableData *goodMixMsg = [NSMutableData dataWithData:[v3Pkesk export:nil]];
    [goodMixMsg appendData:[seipd1 export:nil]];
    err = nil;
    XCTAssertEqualObjects([ObjectivePGP decrypt:goodMixMsg andVerifySignature:NO usingKeys:@[k6] passphraseForKey:nil error:&err],
                          [@"v3-vs-seipdv2" dataUsingEncoding:NSUTF8StringEncoding]);

    // 2. Truncated Tag 9 SED packet must not throw NSRangeException during decryption
    PGPSymmetricallyEncryptedDataPacket *shortSed = [[PGPSymmetricallyEncryptedDataPacket alloc] init];
    const uint8_t oneByte[1] = {0x42};
    [shortSed parsePacketBody:[NSData dataWithBytes:oneByte length:1] error:&err];
    err = nil;
    NSArray<PGPPacket *> *sedOut = nil;
    XCTAssertNoThrow(sedOut = [shortSed decryptWithSessionKeyAlgorithm:PGPSymmetricAES256 sessionKeyData:sk error:&err]);
    XCTAssertEqual(sedOut.count, (NSUInteger)0);
    XCTAssertNotNil(err);
}

- (void)testThirdPassECDHShortVAndS2KCountZeroAndLongPassphrase {
    // 1. 0-length ephemeral V in PGPEC Curve25519 must return nil without throwing NSRangeException
    NSData *emptyV = [NSData data];
    NSData *priv32 = [PGPCryptoUtils randomData:32];
    NSData *shared = nil;
    XCTAssertNoThrow(shared = [PGPEC generate25519PrivateEphemeralKeyWith:emptyV curveKind:PGPCurve25519 privateKey:priv32]);
    XCTAssertNil(shared);

    // 2. Iterated-and-Salted S2K with count octet 0 (codedCount=1024) must export cleanly and NOT truncate passphrases > 1024 bytes
    PGPS2K *s2k0 = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierIteratedAndSalted hashAlgorithm:PGPHashSHA256];
    s2k0.iterationsCount = 0;
    XCTAssertEqual([s2k0 codedIterationsCount], (UInt32)1024);
    NSError *err = nil;
    NSData *exp0 = [s2k0 export:&err];
    XCTAssertNotNil(exp0, @"S2K count octet 0 is valid per RFC 9580 §3.7.1.3: %@", err);
    XCTAssertEqual(exp0.length, (NSUInteger)11);

    NSString *prefix1024 = [@"" stringByPaddingToLength:1024 withString:@"a" startingAtIndex:0];
    NSString *pwA = [prefix1024 stringByAppendingString:@"XXXX"];
    NSString *pwB = [prefix1024 stringByAppendingString:@"YYYY"];
    NSData *keyA = [s2k0 produceSessionKeyWithPassphrase:pwA symmetricAlgorithm:PGPSymmetricAES256];
    NSData *keyB = [s2k0 produceSessionKeyWithPassphrase:pwB symmetricAlgorithm:PGPSymmetricAES256];
    XCTAssertNotNil(keyA);
    XCTAssertNotNil(keyB);
    XCTAssertNotEqualObjects(keyA, keyB, @"RFC 9580 §3.7.1.3 must hash full salt+passphrase when codedCount <= length");
}

- (void)testV6KeyWithoutValidDirectKeySignatureCannotSign {
    NSError *err = nil;
    PGPKey *k = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"v6sign <s@x>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(k);
    if (!k) { return; }

    // Strip all 0x1F direct key signatures from secret key
    NSMutableData *strippedWire = [NSMutableData data];
    for (PGPPacket *p in [ObjectivePGP readPacketsFromData:[k export:PGPKeyTypeSecret error:nil]]) {
        if (p.tag == PGPSignaturePacketTag && ((PGPSignaturePacket *)p).type == PGPSignatureDirectlyOnKey) {
            continue;
        }
        [strippedWire appendData:[p export:nil]];
    }
    PGPKey *strippedKey = [ObjectivePGP readKeysFromData:strippedWire error:&err].firstObject;
    XCTAssertNotNil(strippedKey);
    XCTAssertNil(strippedKey.signingSecretKey, @"v6 secret key without valid 0x1F must not expose signingSecretKey");
    NSData *sig = [ObjectivePGP sign:[@"hello" dataUsingEncoding:NSUTF8StringEncoding] detached:YES usingKeys:@[strippedKey] passphraseForKey:nil error:&err];
    XCTAssertNil(sig, @"signing with v6 key missing valid 0x1F must fail");
}

- (void)testMultiSKESKFallbackTriesSecondSKESKAfterDirectS2KMiss {
    NSData *msg = [@"multi-skesk fallback payload" dataUsingEncoding:NSUTF8StringEncoding];
    NSString *pass1 = @"wrong-first-skesk-pass";
    NSString *pass2 = @"target-second-skesk-pass";

    // Build two v4 direct-S2K SKESK packets; encrypt SEIPDv1 with SKESK #2's derived key.
    PGPSymetricKeyEncryptedSessionKeyPacket *skesk1 = [[PGPSymetricKeyEncryptedSessionKeyPacket alloc] init];
    skesk1.version = 4;
    skesk1.symmetricAlgorithm = PGPSymmetricAES256;
    skesk1.s2k = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierIteratedAndSalted hashAlgorithm:PGPHashSHA256];

    PGPSymetricKeyEncryptedSessionKeyPacket *skesk2 = [[PGPSymetricKeyEncryptedSessionKeyPacket alloc] init];
    skesk2.version = 4;
    skesk2.symmetricAlgorithm = PGPSymmetricAES256;
    skesk2.s2k = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierIteratedAndSalted hashAlgorithm:PGPHashSHA256];

    NSData *key2 = [skesk2.s2k produceSessionKeyWithPassphrase:pass2 symmetricAlgorithm:PGPSymmetricAES256];
    XCTAssertNotNil(key2);
    PGPLiteralPacket *lit = [PGPLiteralPacket literalPacket:PGPLiteralPacketBinary withData:msg];
    PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *seipd = [[PGPSymmetricallyEncryptedIntegrityProtectedDataPacket alloc] init];
    NSError *err = nil;
    XCTAssertTrue([seipd encrypt:[lit export:nil] symmetricAlgorithm:PGPSymmetricAES256 sessionKeyData:key2 error:&err]);

    NSMutableData *wire = [NSMutableData data];
    [wire appendData:[skesk1 export:nil]];
    [wire appendData:[skesk2 export:nil]];
    [wire appendData:[seipd export:nil]];
    (void)pass1;

    NSData *dec = [ObjectivePGP decrypt:wire andVerifySignature:NO usingKeys:@[] passphraseForKey:^NSString *(PGPKey *k) { return pass2; } error:&err];
    XCTAssertEqualObjects(dec, msg, @"decrypt must fall through to second v4 SKESK when first direct-S2K fails SEIPD: %@", err);
}

- (void)testEncryptionSubkeyWithSignFlagNotSelectedForSigningAndUnhashedBackSigAccepted {
    NSError *err = nil;
    PGPKey *k = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"subsign <s@x>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(k);
    if (!k) { return; }

    // 1. Even if the ML-KEM subkey binding carries AllowSignData, signingKeyPacket must skip it (encryption-only alg).
    PGPPartialSubKey *mlSub = k.secretKey.subKeys.firstObject;
    PGPSignaturePacket *badSignBind = [mlSub.bindingSignature copy];
    badSignBind.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowSignData)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[k.publicKey.fingerprint exportFingerprintSubpacketData]]
    ];
    PGPPublicKeyPacket *primPk = (PGPPublicKeyPacket *)k.publicKey.primaryKeyPacket;
    PGPPublicKeyPacket *subPk = (PGPPublicKeyPacket *)k.publicKey.subKeys.firstObject.primaryKeyPacket;
    NSData *toSign = [badSignBind buildPGCDataToSignForType:PGPSignatureSubkeyBinding inputData:nil primaryKeyPacket:primPk subKeyPacket:subPk userID:nil error:&err];
    NSData *digest = [badSignBind computePGCDigestForDataToSign:toSign];
    badSignBind.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];
    badSignBind.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:((PGPSecretKeyPacket *)k.secretKey.primaryKeyPacket).rawSecretKeyData algorithm:primPk.publicKeyAlgorithm error:&err];
    mlSub.bindingSignature = badSignBind;

    PGPSecretKeyPacket *selectedSign = k.signingSecretKey;
    XCTAssertEqual(selectedSign.publicKeyAlgorithm, PGPPublicKeyAlgorithmMLDSA65_Ed25519, @"ML-KEM encryption subkey must never be selected for signing");

    // 2. Valid v6 signing subkey whose 0x19 Primary Key Binding back-signature is in unhashedSubpackets must verify.
    NSData *subSecRaw = nil;
    NSData *subPubRaw = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 secretKeyData:&subSecRaw error:&err];
    XCTAssertNotNil(subPubRaw);
    PGPPublicSubKeyPacket *signSubPub = [[PGPPublicSubKeyPacket alloc] init];
    signSubPub.version = 6; signSubPub.createDate = [NSDate date]; signSubPub.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLDSA65_Ed25519; signSubPub.rawPublicKeyData = subPubRaw;
    PGPSecretSubKeyPacket *signSubSec = [[PGPSecretSubKeyPacket alloc] init];
    signSubSec.version = 6; signSubSec.createDate = signSubPub.createDate; signSubSec.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLDSA65_Ed25519; signSubSec.rawPublicKeyData = subPubRaw; signSubSec.rawSecretKeyData = subSecRaw;

    PGPSignaturePacket *backSig = [PGPSignaturePacket signaturePacket:PGPSignaturePrimaryKeyBinding hashAlgorithm:PGPHashSHA256];
    backSig.version = 6; backSig.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLDSA65_Ed25519; backSig.saltData = [PGPCryptoUtils randomData:16];
    backSig.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]]];
    NSData *bToSign = [backSig buildPGCDataToSignForType:PGPSignaturePrimaryKeyBinding inputData:nil primaryKeyPacket:primPk subKeyPacket:signSubPub userID:nil error:&err];
    NSData *bDigest = [backSig computePGCDigestForDataToSign:bToSign];
    backSig.signedHashValueData = [bDigest subdataWithRange:NSMakeRange(0, 2)];
    backSig.rawSignatureData = [PGPPQCSignatures signDataDigest:bDigest secretKeyData:subSecRaw algorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 error:&err];

    PGPSignaturePacket *subBind = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyBinding hashAlgorithm:PGPHashSHA256];
    subBind.version = 6; subBind.publicKeyAlgorithm = primPk.publicKeyAlgorithm; subBind.saltData = [PGPCryptoUtils randomData:16];
    subBind.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowSignData)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[primPk.fingerprint exportFingerprintSubpacketData]]
    ];
    subBind.unhashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeEmbeddedSignature andValue:[[PGPSignatureSubpacketEmbeddedSignature alloc] initWithSignature:backSig]]
    ];
    NSData *sbToSign = [subBind buildPGCDataToSignForType:PGPSignatureSubkeyBinding inputData:nil primaryKeyPacket:primPk subKeyPacket:signSubPub userID:nil error:&err];
    NSData *sbDigest = [subBind computePGCDigestForDataToSign:sbToSign];
    subBind.signedHashValueData = [sbDigest subdataWithRange:NSMakeRange(0, 2)];
    subBind.rawSignatureData = [PGPPQCSignatures signDataDigest:sbDigest secretKeyData:((PGPSecretKeyPacket *)k.secretKey.primaryKeyPacket).rawSecretKeyData algorithm:primPk.publicKeyAlgorithm error:&err];

    NSMutableArray<PGPPacket *> *pubPkts = [NSMutableArray arrayWithObject:primPk];
    [pubPkts addObjectsFromArray:k.publicKey.directSignatures];
    [pubPkts addObjectsFromArray:@[signSubPub, subBind]];
    NSMutableArray<PGPPacket *> *secPkts = [NSMutableArray arrayWithObject:k.secretKey.primaryKeyPacket];
    [secPkts addObjectsFromArray:k.secretKey.directSignatures];
    [secPkts addObjectsFromArray:@[signSubSec, subBind]];
    PGPKey *withSignSub = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:secPkts] publicKey:[[PGPPartialKey alloc] initWithPackets:pubPkts]];

    NSData *doc = [@"unhashed back-sig test" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *sigData = [ObjectivePGP sign:doc detached:YES usingKeys:@[withSignSub] passphraseForKey:nil error:&err];
    XCTAssertNotNil(sigData, @"signing with subkey having unhashed 0x19 back-sig failed: %@", err);
    XCTAssertTrue([ObjectivePGP verify:doc withSignature:sigData usingKeys:@[withSignSub] passphraseForKey:nil error:&err], @"verifying signature from subkey with unhashed 0x19 back-sig failed: %@", err);
}

- (void)testEd25519RejectsWeakHashesAndSubpacketEqualityAndSEIPDv1InvalidCipher {
    // 1. Ed25519 (alg 27) must reject SHA-1 (v4) and SHA-224 (v6) per RFC 9580 §12.7.
    PGPKey *v6Ed = [self fixtureKey:@"rfc9580_a4_v6_secret_key.asc"];
    PGPKey *v4Ed = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"ed4 <e@x>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:nil];
    XCTAssertNotNil(v6Ed);
    XCTAssertNotNil(v4Ed);

    NSError *err = nil;
    PGPSignaturePacket *sha1Sig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA1];
    XCTAssertFalse([sha1Sig signData:[@"x" dataUsingEncoding:NSUTF8StringEncoding] withKey:v4Ed subKey:nil passphrase:nil userID:nil error:&err], @"v4 Ed25519 must reject SHA-1");
    XCTAssertNotNil(err);

    err = nil;
    PGPSignaturePacket *sha224Sig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA224];
    XCTAssertFalse([sha224Sig signData:[@"x" dataUsingEncoding:NSUTF8StringEncoding] withKey:v6Ed subKey:nil passphrase:nil userID:nil error:&err], @"v6 Ed25519 must reject SHA-224");
    XCTAssertNotNil(err);

    // 2. PGPSignatureSubpacket isEqual/hash must distinguish different parsedBodyData when value is equal.
    const uint8_t hdrBytes[2] = {0x03, PGPSignatureSubpacketTypeTrustSignature};
    PGPSignatureSubpacketHeader *hdr = [PGPSignatureSubpacket subpacketHeaderFromData:[NSData dataWithBytes:hdrBytes length:2]];
    PGPSignatureSubpacket *t1 = [[PGPSignatureSubpacket alloc] initWithHeader:hdr body:[NSData dataWithBytes:(const uint8_t[]){1, 60} length:2]];
    PGPSignatureSubpacket *t2 = [[PGPSignatureSubpacket alloc] initWithHeader:hdr body:[NSData dataWithBytes:(const uint8_t[]){2, 120} length:2]];
    XCTAssertNotEqualObjects(t1, t2, @"subpackets with distinct parsedBodyData must not compare equal");

    // 3. SEIPDv1 encrypt must reject unsupported symmetric algorithm cleanly without VLA crash.
    PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *seipd = [[PGPSymmetricallyEncryptedIntegrityProtectedDataPacket alloc] init];
    err = nil;
    __block BOOL ok = YES;
    XCTAssertNoThrow(ok = [seipd encrypt:[@"x" dataUsingEncoding:NSUTF8StringEncoding] symmetricAlgorithm:PGPSymmetricMax sessionKeyData:[PGPCryptoUtils randomData:32] error:&err]);
    XCTAssertFalse(ok);
    XCTAssertNotNil(err);

    // 4. PGPArmor header-only scanner omits CRC24 on v6 armor without decompressing or rejecting unknown packets.
    PGPKey *v6Pub = [self fixtureKey:@"rfc9580_a3_public_key.asc"];
    NSData *v6KeyBin = [v6Pub export:PGPKeyTypePublic error:nil];
    XCTAssertNotNil(v6KeyBin);
    NSString *v6Arm = [PGPArmor armored:v6KeyBin as:PGPArmorPublicKey];
    XCTAssertFalse([v6Arm containsString:@"\n="], @"v6 public key armor must omit CRC24");
    NSData *v6SecBin = [v6Ed export:PGPKeyTypeSecret error:nil];
    XCTAssertNotNil(v6SecBin);
    NSString *v6SecArm = [PGPArmor armored:v6SecBin as:PGPArmorSecretKey];
    XCTAssertFalse([v6SecArm containsString:@"\n="], @"v6 secret key armor must omit CRC24");
    NSMutableData *withBogusComp = [NSMutableData data];
    uint8_t badComp[4] = {0xC8, 0x02, 0x02, 0xFF}; // compressed packet with corrupt zlib body
    [withBogusComp appendBytes:badComp length:4];
    NSString *badCompArm = nil;
    XCTAssertNoThrow(badCompArm = [PGPArmor armored:withBogusComp as:PGPArmorMessage]);
    XCTAssertNotNil(badCompArm);
    XCTAssertTrue([badCompArm containsString:@"\n="], @"non-SEIPDv2 message armor must include CRC24 without attempting decompression");

    // 5. Embedded signature subpacket rejects malformed body with nil and implements value isEqual/hash across copy.
    const uint8_t badEmbBytes[2] = {0xFF, 0x00};
    XCTAssertNil([PGPSignatureSubpacketEmbeddedSignature packetWithData:[NSData dataWithBytes:badEmbBytes length:2]]);
    PGPSignaturePacket *embSig = [PGPSignaturePacket signaturePacket:PGPSignaturePrimaryKeyBinding hashAlgorithm:PGPHashSHA256];
    PGPSignatureSubpacketEmbeddedSignature *emb1 = [[PGPSignatureSubpacketEmbeddedSignature alloc] initWithSignature:embSig];
    PGPSignatureSubpacketEmbeddedSignature *emb2 = [emb1 copy];
    XCTAssertEqualObjects(emb1, emb2);
    XCTAssertEqual(emb1.hash, emb2.hash);

    // 6. PKESK encrypt rejects unsupported v6 algorithms (e.g. v6 Elgamal) instead of silently emitting v3 PKESK.
    PGPPublicKeyPacket *v6Elgamal = [[PGPPublicKeyPacket alloc] init];
    v6Elgamal.version = 0x06;
    v6Elgamal.publicKeyAlgorithm = PGPPublicKeyAlgorithmElgamal;
    PGPPublicKeyEncryptedSessionKeyPacket *v6ElgamalPkesk = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    v6ElgamalPkesk.publicKeyAlgorithm = PGPPublicKeyAlgorithmElgamal;
    err = nil;
    XCTAssertFalse([v6ElgamalPkesk encrypt:v6Elgamal sessionKeyData:[PGPCryptoUtils randomData:32] sessionKeyAlgorithm:PGPSymmetricAES256 error:&err]);
    XCTAssertNotNil(err);

    // 7. v6 secret key packet with missing encryption metadata fails export cleanly instead of emitting truncated bytes.
    PGPSecretKeyPacket *incompleteV6Sec = [[PGPSecretKeyPacket alloc] init];
    incompleteV6Sec.version = 0x06;
    incompleteV6Sec.publicKeyAlgorithm = PGPPublicKeyAlgorithmEd25519;
    incompleteV6Sec.rawPublicKeyData = [PGPCryptoUtils randomData:32];
    incompleteV6Sec.s2kUsage = PGPS2KUsageAEAD;
    err = nil;
    XCTAssertNil([incompleteV6Sec export:&err]);
    XCTAssertNotNil(err);
}

- (void)testRFCAuditAllSeverityFixes {
    NSError *err = nil;

    // 1. RFC 9980 §7.2: v4 classic RSA primary binding v4 ML-KEM subkey with SHA-1 must be rejected directly and not overwrite valid SHA-256 binding.
    PGPKeyGenerator *rsaGen = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    PGPKey *rsaKey = [rsaGen generateFor:@"RSA <rsa@example.com>" passphrase:nil];
    NSData *mlSecRaw = nil;
    NSData *mlPubRaw = [PGPCompositeKEM generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 secretKeyData:&mlSecRaw error:&err];
    XCTAssertNotNil(mlPubRaw);
    PGPPublicSubKeyPacket *mlSubPub = [[PGPPublicSubKeyPacket alloc] init];
    mlSubPub.version = 4;
    mlSubPub.createDate = [NSDate date];
    mlSubPub.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLKEM768_X25519;
    mlSubPub.rawPublicKeyData = mlPubRaw;
    PGPKey *mlSubKeyWrap = [[PGPKey alloc] initWithSecretKey:nil publicKey:[[PGPPartialKey alloc] initWithPackets:@[mlSubPub]]];

    PGPSignaturePacket *sha1Bind = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyBinding hashAlgorithm:PGPHashSHA1];
    sha1Bind.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate dateWithTimeIntervalSinceNow:10]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowEncryptCommunications)]]
    ];
    XCTAssertTrue([sha1Bind signData:nil withKey:rsaKey subKey:mlSubKeyWrap passphrase:nil userID:nil error:&err]);
    XCTAssertFalse([sha1Bind verifyKeyBindingSignatureWithPrimaryKeyPacket:(PGPPublicKeyPacket *)rsaKey.publicKey.primaryKeyPacket subKeyPacket:mlSubPub], @"RFC 9980 §7.2: SHA-1 v4 subkey binding over ML-KEM MUST be rejected");

    PGPSignaturePacket *sha256Bind = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyBinding hashAlgorithm:PGPHashSHA256];
    sha256Bind.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowEncryptCommunications)]]
    ];
    XCTAssertTrue([sha256Bind signData:nil withKey:rsaKey subKey:mlSubKeyWrap passphrase:nil userID:nil error:&err]);
    XCTAssertTrue([sha256Bind verifyKeyBindingSignatureWithPrimaryKeyPacket:(PGPPublicKeyPacket *)rsaKey.publicKey.primaryKeyPacket subKeyPacket:mlSubPub]);
    PGPPartialKey *loadedWithBoth = [[PGPPartialKey alloc] initWithPackets:@[rsaKey.publicKey.primaryKeyPacket, mlSubPub, sha256Bind, sha1Bind]];
    XCTAssertEqual(loadedWithBoth.subKeys.firstObject.bindingSignature.hashAlgoritm, PGPHashSHA256, @"newer forbidden SHA-1 binding must not overwrite valid SHA-256 binding");

    // 2. RFC 9580 §5.5.5 / §5.2.3.3: Forbidden legacy algorithms in v6 keys/sigs, Curve25519Legacy in v6 ECDH, trailing bytes on v6 public key, malformed v6 unhashed subpackets.
    for (NSNumber *algNum in @[@(PGPPublicKeyAlgorithmRSAEncryptOnly), @(PGPPublicKeyAlgorithmRSASignOnly), @(PGPPublicKeyAlgorithmElgamal), @(PGPPublicKeyAlgorithmDSA), @(PGPPublicKeyAlgorithmEdDSA)]) {
        NSMutableData *badV6KeyBody = [NSMutableData dataWithBytes:(const uint8_t[]){6, 0x65, 0, 0, 0, (uint8_t)algNum.unsignedIntValue, 0, 0, 0, 4, 1, 2, 3, 4} length:14];
        NSData *badV6KeyPkt = [PGPPacket buildPacketOfType:PGPPublicKeyPacketTag withBody:^{ return badV6KeyBody; }];
        XCTAssertNil([PGPPacketFactory packetWithData:badV6KeyPkt offset:0 consumedBytes:nil], @"v6 public key with forbidden legacy alg %@ must be rejected", algNum);
    }
    // Curve25519Legacy in v6 ECDH key
    NSData *c25519OID = [[[PGPCurveOID alloc] initWithCurveKind:PGPCurve25519] export:nil];
    PGPMPI *qDummy = [[PGPMPI alloc] initWithData:[PGPCryptoUtils randomData:33] identifier:PGPMPIdentifierQ];
    NSData *kdfExp = [[[PGPCurveKDFParameters alloc] initWithHashAlgorithm:PGPHashSHA256 symmetricAlgorithm:PGPSymmetricAES128] export:nil];
    NSMutableData *ecdhMat = [NSMutableData dataWithData:c25519OID];
    [ecdhMat appendData:[qDummy exportMPI]];
    [ecdhMat appendData:kdfExp];
    NSMutableData *badV6ECDH = [NSMutableData dataWithBytes:(const uint8_t[]){6, 0x65, 0, 0, 0, PGPPublicKeyAlgorithmECDH} length:6];
    uint32_t ecdhLenBE = CFSwapInt32HostToBig((uint32_t)ecdhMat.length);
    [badV6ECDH appendBytes:&ecdhLenBE length:4];
    [badV6ECDH appendData:ecdhMat];
    XCTAssertNil([PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPPublicKeyPacketTag withBody:^{ return badV6ECDH; }] offset:0 consumedBytes:nil], @"Curve25519Legacy OID must be rejected in v6 ECDH key");

    // Trailing bytes on v6 Public-Key packet
    NSMutableData *trailingV6Pub = [NSMutableData dataWithBytes:(const uint8_t[]){6, 0x65, 0, 0, 0, PGPPublicKeyAlgorithmEd25519, 0, 0, 0, 32} length:10];
    [trailingV6Pub appendData:[PGPCryptoUtils randomData:33]]; // 1 extra trailing byte
    XCTAssertNil([PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPPublicKeyPacketTag withBody:^{ return trailingV6Pub; }] offset:0 consumedBytes:nil], @"v6 public key with trailing bytes must be rejected");

    // Forbidden EdDSALegacy (22) & RSAEncryptOnly (2) in v6 signature packet + malformed v6 unhashed subpacket
    for (NSNumber *sigAlg in @[@(PGPPublicKeyAlgorithmEdDSA), @(PGPPublicKeyAlgorithmRSAEncryptOnly)]) {
        NSMutableData *badV6Sig = [NSMutableData dataWithBytes:(const uint8_t[]){6, 0, (uint8_t)sigAlg.unsignedIntValue, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34, 16} length:15];
        [badV6Sig appendData:[NSMutableData dataWithLength:16 + 64]];
        XCTAssertNil([PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPSignaturePacketTag withBody:^{ return badV6Sig; }] offset:0 consumedBytes:nil], @"v6 sig with forbidden alg %@ must be rejected", sigAlg);
    }
    NSMutableData *badUnhashedV6Sig = [NSMutableData dataWithBytes:(const uint8_t[]){6, 0, 27, 8, 0, 0, 0, 0, 0, 0, 0, 2, 0x05, 0x10, 0x12, 0x34, 16} length:17]; // unhashed len=2, declares subpacket len=5 (truncated)
    [badUnhashedV6Sig appendData:[NSMutableData dataWithLength:16 + 64]];
    XCTAssertNil([PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPSignaturePacketTag withBody:^{ return badUnhashedV6Sig; }] offset:0 consumedBytes:nil], @"v6 sig with malformed unhashed subpackets must be rejected");

    // 3. RFC 9580 §5.2.3.35: v6 signature with mismatched hashed Issuer Fingerprint must be rejected.
    PGPKey *v6A = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"A <a@x>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    PGPKey *v6B = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"B <b@x>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(v6A); XCTAssertNotNil(v6B);
    PGPSignaturePacket *spoofFpSig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    spoofFpSig.version = 6;
    spoofFpSig.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[v6B.publicKey.fingerprint exportFingerprintSubpacketData]]
    ];
    XCTAssertTrue([spoofFpSig signData:[@"spoof" dataUsingEncoding:NSUTF8StringEncoding] withKey:v6A subKey:nil passphrase:nil userID:nil error:&err]);
    XCTAssertFalse([spoofFpSig verifyData:[@"spoof" dataUsingEncoding:NSUTF8StringEncoding] publicKey:v6A signingKeyPacket:(PGPPublicKeyPacket *)v6A.publicKey.primaryKeyPacket userID:nil error:nil], @"v6 signature whose hashed Issuer Fingerprint does not match verifying key MUST fail");

    // 4. RFC 9580 §5.2.3.1 & §5.2.3.9: v4 unhashed expiration/keyflags/primaryUserID ignored; duplicate hashed subpackets use last.
    PGPSignaturePacket *v4SubTest = [PGPSignaturePacket signaturePacket:PGPSignaturePositiveCertificationUserIDandPublicKey hashAlgorithm:PGPHashSHA256];
    v4SubTest.version = 4;
    v4SubTest.publicKeyAlgorithm = PGPPublicKeyAlgorithmEd25519;
    NSDate *t0 = [NSDate dateWithTimeIntervalSince1970:1700000000];
    v4SubTest.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:t0],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureExpirationTime andValue:@(100)],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureExpirationTime andValue:@(3600)]
    ];
    v4SubTest.unhashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureExpirationTime andValue:@(1)],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePrimaryUserID andValue:@(YES)],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowEncryptCommunications)]]
    ];
    XCTAssertEqualObjects(v4SubTest.expirationDate, [t0 dateByAddingTimeInterval:3600], @"duplicate hashed expiration must pick last subpacket and ignore unhashed");
    XCTAssertFalse(v4SubTest.isPrimaryUserID, @"v4 unhashed PrimaryUserID must be ignored");
    XCTAssertFalse(v4SubTest.canBeUsedToEncrypt, @"v4 unhashed KeyFlags must be ignored and Ed25519 fallback must be NO");

    // 5. Empty (0-byte) binary document sign & verify round-trip (v4 & v6).
    NSData *emptyDoc = [NSData data];
    NSData *v6EmptySig = [ObjectivePGP sign:emptyDoc detached:YES usingKeys:@[v6A] passphraseForKey:nil error:&err];
    XCTAssertNotNil(v6EmptySig, @"empty binary sign failed: %@", err);
    XCTAssertTrue([ObjectivePGP verify:emptyDoc withSignature:v6EmptySig usingKeys:@[v6A] passphraseForKey:nil error:&err], @"empty binary verify failed: %@", err);
    NSData *v4EmptySig = [ObjectivePGP sign:emptyDoc detached:YES usingKeys:@[rsaKey] passphraseForKey:nil error:&err];
    XCTAssertTrue([ObjectivePGP verify:emptyDoc withSignature:v4EmptySig usingKeys:@[rsaKey] passphraseForKey:nil error:&err], @"v4 empty binary verify failed: %@", err);

    // 6. SEIPDv2 AES-GCM (AEAD ID 3) multi-chunk round-trip + Preferred AEAD Ciphersuites (subpacket 39) negotiation.
    NSData *sk32 = [PGPCryptoUtils randomData:32];
    NSData *salt32 = [PGPCryptoUtils randomData:32];
    NSMutableData *multiChunkPlain = [NSMutableData dataWithLength:300];
    arc4random_buf(multiChunkPlain.mutableBytes, multiChunkPlain.length);
    NSData *gcmBody = [PGPAEAD seipdV2EncryptBodyForPlaintext:multiChunkPlain cipherAlgorithm:PGPSymmetricAES256 aeadAlgorithm:3 chunkSizeOctet:0 salt:salt32 sessionKey:sk32 error:&err];
    XCTAssertNotNil(gcmBody, @"SEIPDv2 AES-GCM encrypt failed: %@", err);
    NSData *gcmDec = [PGPAEAD seipdV2DecryptBody:gcmBody sessionKey:sk32 error:&err];
    XCTAssertEqualObjects(gcmDec, multiChunkPlain, @"SEIPDv2 AES-GCM decrypt failed: %@", err);

    // Negotiate GCM when recipient advertises (AES-256, GCM) in subpacket 39
    PGPKey *v6GcmKey = [v6A copy];
    PGPSignaturePacket *dk = v6GcmKey.publicKey.directSignatures.firstObject;
    NSMutableArray<PGPSignatureSubpacket *> *gcmSubs = [NSMutableArray array];
    for (PGPSignatureSubpacket *sp in dk.hashedSubpackets) {
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypePreferredAEADCiphersuites) {
            [gcmSubs addObject:[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePreferredAEADCiphersuites andValue:[NSData dataWithBytes:(const uint8_t[]){9, 3} length:2]]];
        } else {
            [gcmSubs addObject:sp];
        }
    }
    PGPSignaturePacket *newDK = [PGPSignaturePacket signaturePacket:PGPSignatureDirectlyOnKey hashAlgorithm:PGPHashSHA256];
    newDK.version = 6;
    newDK.hashedSubpackets = gcmSubs;
    XCTAssertTrue([newDK signData:nil withKey:v6A subKey:nil passphrase:nil userID:nil error:&err]);
    v6GcmKey.publicKey.directSignatures = @[newDK];
    NSData *gcmMsg = [ObjectivePGP encrypt:[@"gcm-pref-msg" dataUsingEncoding:NSUTF8StringEncoding] addSignature:NO usingKeys:@[v6GcmKey] passphraseForKey:nil error:&err];
    XCTAssertNotNil(gcmMsg, @"encrypt with GCM preference failed: %@", err);
    PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *gcmSeipd = nil;
    for (PGPPacket *p in [ObjectivePGP readPacketsFromData:gcmMsg]) {
        if (p.tag == PGPSymmetricallyEncryptedIntegrityProtectedDataPacketTag) { gcmSeipd = (id)p; }
    }
    XCTAssertNotNil(gcmSeipd);
    XCTAssertEqual(gcmSeipd.v2SymmetricAlgorithm, PGPSymmetricAES256);
    NSData *gcmSeipdBody = [gcmSeipd valueForKey:@"v2BodyData"];
    XCTAssertGreaterThan(gcmSeipdBody.length, (NSUInteger)3);
    XCTAssertEqual(((const uint8_t *)gcmSeipdBody.bytes)[0], (uint8_t)PGPSymmetricAES256, @"SEIPDv2 cipher must be AES-256");
    XCTAssertEqual(((const uint8_t *)gcmSeipdBody.bytes)[1], (uint8_t)3, @"SEIPDv2 must negotiate AEAD ID 3 (GCM) from subpacket 39");
    XCTAssertEqualObjects([ObjectivePGP decrypt:gcmMsg andVerifySignature:NO usingKeys:@[v6A] passphraseForKey:nil error:&err], [@"gcm-pref-msg" dataUsingEncoding:NSUTF8StringEncoding]);

    // 7. Multi-signature inline message verifies when caller holds only one signer's key (RFC 9580 §5.2.5 / RFC 9980 §3.3).
    NSData *dualSigned = [ObjectivePGP sign:[@"dual-sig" dataUsingEncoding:NSUTF8StringEncoding] detached:NO usingKeys:@[rsaKey, v6A] passphraseForKey:nil error:&err];
    XCTAssertNotNil(dualSigned);
    XCTAssertTrue([ObjectivePGP verify:dualSigned withSignature:nil usingKeys:@[v6A] passphraseForKey:nil error:&err], @"dual-signed inline message must verify with only PQC key: %@", err);
    XCTAssertTrue([ObjectivePGP verify:dualSigned withSignature:nil usingKeys:@[rsaKey] passphraseForKey:nil error:&err], @"dual-signed inline message must verify with only classical key: %@", err);

    // 8. v6 RSA PKESK (RFC 9580 §5.1.3), v3 X25519 PKESK (RFC 9580 §5.1.6), standalone Ed448 (ID 28), Compression alg 0, Embedded critical bit, v6 cert metadata cleanliness.
    PGPPublicKeyPacket *rsaPubV6 = [((PGPPublicKeyPacket *)rsaKey.publicKey.primaryKeyPacket) copy];
    rsaPubV6.version = 6;
    PGPSecretKeyPacket *rsaSecV6 = [((PGPSecretKeyPacket *)rsaKey.secretKey.primaryKeyPacket) copy];
    rsaSecV6.version = 6;
    PGPPublicKeyEncryptedSessionKeyPacket *v6RsaPk = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    XCTAssertTrue([v6RsaPk encrypt:rsaPubV6 version:6 sessionKeyData:sk32 sessionKeyAlgorithm:PGPSymmetricAES256 error:&err], @"v6 RSA PKESK encrypt failed: %@", err);
    NSData *v6RsaPkData = [v6RsaPk export:&err];
    PGPPublicKeyEncryptedSessionKeyPacket *v6RsaPkParsed = (id)[PGPPacketFactory packetWithData:v6RsaPkData offset:0 consumedBytes:nil];
    XCTAssertNotNil(v6RsaPkParsed);
    PGPSymmetricAlgorithm outSym = PGPSymmetricPlaintext;
    XCTAssertEqualObjects([v6RsaPkParsed decryptSessionKeyData:rsaSecV6 sessionKeyAlgorithm:&outSym error:&err], sk32);

    NSData *xPriv = [self hexData:@"77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"];
    NSData *xPub = [self hexData:@"8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"];
    PGPPublicKeyPacket *v4XPub = [[PGPPublicKeyPacket alloc] init];
    v4XPub.version = 4; v4XPub.publicKeyAlgorithm = PGPPublicKeyAlgorithmX25519; v4XPub.rawPublicKeyData = xPub;
    PGPSecretKeyPacket *v4XSec = [[PGPSecretKeyPacket alloc] init];
    v4XSec.version = 4; v4XSec.publicKeyAlgorithm = PGPPublicKeyAlgorithmX25519; v4XSec.rawPublicKeyData = xPub; v4XSec.rawSecretKeyData = xPriv; v4XSec.s2kUsage = PGPS2KUsageNonEncrypted;
    PGPPublicKeyEncryptedSessionKeyPacket *v3XPk = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    XCTAssertTrue([v3XPk encrypt:v4XPub version:3 sessionKeyData:sk32 sessionKeyAlgorithm:PGPSymmetricAES256 error:&err], @"v3 X25519 PKESK encrypt failed: %@", err);
    PGPPublicKeyEncryptedSessionKeyPacket *v3XPkParsed = (id)[PGPPacketFactory packetWithData:[v3XPk export:&err] offset:0 consumedBytes:nil];
    XCTAssertNotNil(v3XPkParsed);
    outSym = PGPSymmetricPlaintext;
    XCTAssertEqualObjects([v3XPkParsed decryptSessionKeyData:v4XSec sessionKeyAlgorithm:&outSym error:&err], sk32);
    XCTAssertEqual(outSym, PGPSymmetricAES256);

    // Ed448 standalone (ID 28)
    NSData *ed448Sec = nil;
    NSData *ed448Pub = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmEd448 secretKeyData:&ed448Sec error:&err];
    XCTAssertEqual(ed448Pub.length, (NSUInteger)57);
    XCTAssertEqual(ed448Sec.length, (NSUInteger)57);
    NSData *ed448Digest = [[@"ed448-test" dataUsingEncoding:NSUTF8StringEncoding] pgp_SHA512];
    NSData *ed448Sig = [PGPPQCSignatures signDataDigest:ed448Digest secretKeyData:ed448Sec algorithm:PGPPublicKeyAlgorithmEd448 error:&err];
    XCTAssertEqual(ed448Sig.length, (NSUInteger)114);
    XCTAssertTrue([PGPPQCSignatures verifyDataDigest:ed448Digest signatureData:ed448Sig publicKeyData:ed448Pub algorithm:PGPPublicKeyAlgorithmEd448]);

    // Compression alg 0 (Uncompressed)
    PGPCompressedPacket *uncomp = [[PGPCompressedPacket alloc] initWithData:[@"raw-uncompressed" dataUsingEncoding:NSUTF8StringEncoding] type:PGPCompressionUncompressed];
    NSData *uncompExp = [uncomp export:&err];
    XCTAssertNotNil(uncompExp);
    PGPCompressedPacket *uncompParsed = (id)[PGPPacketFactory packetWithData:uncompExp offset:0 consumedBytes:nil];
    XCTAssertEqualObjects(uncompParsed.decompressedData, [@"raw-uncompressed" dataUsingEncoding:NSUTF8StringEncoding]);

    // Embedded signature preserves critical bit on programmatic export
    PGPSignatureSubpacketEmbeddedSignature *embObj = [[PGPSignatureSubpacketEmbeddedSignature alloc] initWithSignature:v6A.publicKey.directSignatures.firstObject];
    PGPSignatureSubpacket *critEmb = [[PGPSignatureSubpacket alloc] initWithType:(PGPSignatureSubpacketType)(PGPSignatureSubpacketTypeEmbeddedSignature | 0x80) andValue:embObj];
    NSData *critEmbExp = [critEmb export:&err];
    XCTAssertNotNil(critEmbExp);
    PGPSignatureSubpacketHeader *critHdr = [PGPSignatureSubpacket subpacketHeaderFromData:critEmbExp];
    XCTAssertTrue((critHdr.type & 0x80) != 0, @"programmatic critical EmbeddedSignature must preserve critical bit 0x80");

    // Generated v6 User ID certification omits key-level metadata (lives on Direct Key 0x1F)
    PGPSignaturePacket *genCert = v6A.publicKey.users.firstObject.selfCertifications.firstObject;
    XCTAssertNotNil(genCert);
    for (PGPSignatureSubpacket *sp in genCert.hashedSubpackets) {
        PGPSignatureSubpacketType st = (PGPSignatureSubpacketType)(sp.type & 0x7F);
        XCTAssertNotEqual(st, PGPSignatureSubpacketTypeKeyFlags);
        XCTAssertNotEqual(st, PGPSignatureSubpacketTypePreferredSymetricAlgorithm);
        XCTAssertNotEqual(st, PGPSignatureSubpacketTypePreferredAEADCiphersuites);
    }
}

- (void)testRFCAuditSecondPassFixes {
    NSError *err = nil;

    // 1. RFC 9580 §11.5: ECDH 40-byte size-obfuscated AES-128 PKESK (padLen=21 > 8) must decrypt cleanly.
    // Construct a real Curve25519 ECDH keypair and wrap 40-byte padded m = alg(7)||sk(16)||cs(2)||0x15*21 using RFC 3394 AES-KW.
    {
        // Build a synthetic Curve25519 ECDH keypair (RFC 7748 test scalars).
        NSData *recipPrivLE = [self hexData:@"77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"];
        NSData *recipPrivBE = [recipPrivLE pgp_reversed];
        NSData *recipPubRaw = [self hexData:@"8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"];
        NSMutableData *qPoint = [NSMutableData dataWithBytes:(const uint8_t[]){0x40} length:1];
        [qPoint appendData:recipPubRaw];
        PGPSecretKeyPacket *ecdhSec = [[PGPSecretKeyPacket alloc] init];
        ecdhSec.version = 4;
        ecdhSec.createDate = [NSDate dateWithTimeIntervalSince1970:1700000000];
        ecdhSec.publicKeyAlgorithm = PGPPublicKeyAlgorithmECDH;
        ecdhSec.curveOID = [[PGPCurveOID alloc] initWithCurveKind:PGPCurve25519];
        ecdhSec.curveKDFParameters = [[PGPCurveKDFParameters alloc] initWithHashAlgorithm:PGPHashSHA256 symmetricAlgorithm:PGPSymmetricAES128];
        ecdhSec.publicMPIs = @[[[PGPMPI alloc] initWithData:qPoint identifier:PGPMPIdentifierQ]];
        ecdhSec.secretMPIs = @[[[PGPMPI alloc] initWithData:recipPrivBE identifier:PGPMPIdentifierD]];
        ecdhSec.s2kUsage = PGPS2KUsageNonEncrypted;

        // RFC 7748 §6.1 X25519 ephemeral public + known shared secret for deterministic ECDH KEK derivation.
        NSMutableData *ephPubPoint = [NSMutableData dataWithBytes:(const uint8_t[]){0x40} length:1];
        [ephPubPoint appendData:[self hexData:@"de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"]];
        NSData *shared = [self hexData:@"4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"];
        NSMutableData *kdfParam = [NSMutableData data];
        [kdfParam appendData:[ecdhSec.curveOID export:nil]];
        uint8_t alg18 = PGPPublicKeyAlgorithmECDH;
        [kdfParam appendBytes:&alg18 length:1];
        [kdfParam appendData:[ecdhSec.curveKDFParameters export:nil]];
        const uint8_t anon[20] = {0x41,0x6E,0x6F,0x6E,0x79,0x6D,0x6F,0x75,0x73,0x20,0x53,0x65,0x6E,0x64,0x65,0x72,0x20,0x20,0x20,0x20};
        [kdfParam appendBytes:anon length:20];
        [kdfParam appendData:ecdhSec.fingerprint.hashedData];
        NSMutableData *kdfInput = [NSMutableData dataWithBytes:(const uint8_t[]){0,0,0,1} length:4];
        [kdfInput appendData:shared];
        [kdfInput appendData:kdfParam];
        NSData *kek = [[kdfInput pgp_SHA256] subdataWithRange:NSMakeRange(0, 16)];

        NSData *sk16 = [PGPCryptoUtils randomData:16];
        NSMutableData *m40 = [NSMutableData dataWithCapacity:40];
        uint8_t aes128 = PGPSymmetricAES128;
        [m40 appendBytes:&aes128 length:1];
        [m40 appendData:sk16];
        UInt16 csBE = CFSwapInt16HostToBig(sk16.pgp_Checksum);
        [m40 appendBytes:&csBE length:2];
        uint8_t pad21[21];
        memset(pad21, 21, sizeof(pad21)); // RFC 9580 §11.5: 21 bytes of 0x15 to pad AES-128 to 40 octets
        [m40 appendBytes:pad21 length:sizeof(pad21)];
        XCTAssertEqual(m40.length, (NSUInteger)40);

        uint8_t wrappedBuf[48] = {0};
        size_t wrappedLen = sizeof(wrappedBuf);
        int wrapRc = CCSymmetricKeyWrap(kCCWRAPAES, CCrfc3394_iv, CCrfc3394_ivLen, kek.bytes, kek.length, m40.bytes, m40.length, wrappedBuf, &wrappedLen);
        XCTAssertEqual(wrapRc, 0);
        XCTAssertEqual(wrappedLen, (size_t)48);

        NSMutableData *pkeskBody = [NSMutableData data];
        uint8_t v3 = 3;
        [pkeskBody appendBytes:&v3 length:1];
        [pkeskBody appendData:[ecdhSec.keyID export:nil]];
        [pkeskBody appendBytes:&alg18 length:1];
        [pkeskBody appendData:[[[PGPMPI alloc] initWithData:ephPubPoint identifier:PGPMPIdentifierV] exportMPI]];
        uint8_t cLen = (uint8_t)wrappedLen;
        [pkeskBody appendBytes:&cLen length:1];
        [pkeskBody appendBytes:wrappedBuf length:wrappedLen];
        PGPPublicKeyEncryptedSessionKeyPacket *pkesk40 = (id)[PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPPublicKeyEncryptedSessionKeyPacketTag withBody:^{ return pkeskBody; }] offset:0 consumedBytes:nil];
        XCTAssertNotNil(pkesk40);
        PGPSymmetricAlgorithm decAlg = PGPSymmetricPlaintext;
        NSData *decSk = [pkesk40 decryptSessionKeyData:ecdhSec sessionKeyAlgorithm:&decAlg error:&err];
        XCTAssertEqualObjects(decSk, sk16, @"RFC 9580 §11.5 40-byte obfuscated ECDH AES-128 (padLen=21) must decrypt: %@", err);
        XCTAssertEqual(decAlg, PGPSymmetricAES128);
    }

    // 2. RFC 9580 §6.1: Armor with wrapped Base64 padding tail ("==" on last line, no CRC24) decodes via both readArmored: and readArmoredData:.
    // 52 bytes -> 72 base64 chars ending in "=="; wrap at 70 chars puts "==" alone on the last line!
    NSMutableData *raw52 = [NSMutableData dataWithLength:52];
    arc4random_buf(raw52.mutableBytes, raw52.length);
    NSString *b64_52 = [raw52 base64EncodedStringWithOptions:0];
    XCTAssertEqual(b64_52.length, (NSUInteger)72);
    XCTAssertTrue([b64_52 hasSuffix:@"=="]);
    NSString *wrappedArmor = [NSString stringWithFormat:@"-----BEGIN PGP MESSAGE-----\n\n%@\n%@\n-----END PGP MESSAGE-----\n",
                              [b64_52 substringToIndex:70], [b64_52 substringFromIndex:70]];
    XCTAssertEqualObjects([PGPArmor readArmored:wrappedArmor error:&err], raw52, @"readArmored: must not strip wrapped Base64 '==' padding tail: %@", err);
    XCTAssertEqualObjects([PGPArmor readArmoredData:[wrappedArmor dataUsingEncoding:NSUTF8StringEncoding] error:&err], raw52, @"readArmoredData: must not strip wrapped Base64 '==' padding tail: %@", err);

    // 3. RFC 9580 §5.4: v3 One-Pass Signature with mismatched keyID must be rejected.
    PGPKeyGenerator *rsaGen = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    PGPKey *rsa1 = [rsaGen generateFor:@"R1 <r1@x>" passphrase:nil];
    PGPKey *rsa2 = [rsaGen generateFor:@"R2 <r2@x>" passphrase:nil];
    NSData *signedV4 = [ObjectivePGP sign:[@"ops-v3-kid" dataUsingEncoding:NSUTF8StringEncoding] detached:NO usingKeys:@[rsa1] passphraseForKey:nil error:&err];
    XCTAssertNotNil(signedV4);
    NSArray<PGPPacket *> *v4Pkts = [ObjectivePGP readPacketsFromData:signedV4];
    NSMutableData *tamperedOpsMsg = [NSMutableData data];
    for (PGPPacket *p in v4Pkts) {
        if (p.tag == PGPOnePassSignaturePacketTag) {
            PGPOnePassSignaturePacket *ops = [(PGPOnePassSignaturePacket *)p copy];
            ops.keyID = rsa2.keyID; // mismatched keyID
            [tamperedOpsMsg appendData:[ops export:nil]];
        } else {
            [tamperedOpsMsg appendData:[p export:nil]];
        }
    }
    NSArray<PGPKey *> *rsaPair = @[rsa1, rsa2];
    XCTAssertFalse([ObjectivePGP verify:tamperedOpsMsg withSignature:nil usingKeys:rsaPair passphraseForKey:nil error:&err], @"v3 OPS with mismatched keyID MUST fail verification");

    // 4. RFC 9580 §5.2.3.35: v4 hashed IssuerFingerprint takes precedence over spoofed unhashed IssuerKeyID, and conflicting hashed IssuerKeyID fails verify.
    PGPSignaturePacket *v4FpSig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    v4FpSig.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[rsa1.publicKey.fingerprint exportFingerprintSubpacketData]]
    ];
    v4FpSig.unhashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerKeyID andValue:rsa2.keyID]
    ];
    XCTAssertEqualObjects(v4FpSig.issuerKeyID, rsa1.keyID, @"hashed IssuerFingerprint must beat spoofed unhashed IssuerKeyID");

    PGPSignaturePacket *v4ConflictSig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    v4ConflictSig.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[rsa1.publicKey.fingerprint exportFingerprintSubpacketData]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerKeyID andValue:rsa2.keyID]
    ];
    XCTAssertTrue([v4ConflictSig signData:[@"conflict" dataUsingEncoding:NSUTF8StringEncoding] withKey:rsa1 subKey:nil passphrase:nil userID:nil error:&err]);
    XCTAssertFalse([v4ConflictSig verifyData:[@"conflict" dataUsingEncoding:NSUTF8StringEncoding] publicKey:rsa1 error:nil], @"v4 signature with conflicting hashed IssuerFingerprint and IssuerKeyID must fail verify");

    // 5. RFC 9580 §10.3.2.1: Encrypting to pure v4 SEIPDv2-capable key (a2_public_key.asc) uses v6 PKESK + SEIPDv2 and decrypts.
    PGPKey *a2Pub = [self fixtureKey:@"a2_public_key.asc"];
    PGPKey *a2Sec = [self fixtureKey:@"a2_secret_key.asc"];
    NSData *a2Enc = [ObjectivePGP encrypt:[@"v4-seipdv2-pure" dataUsingEncoding:NSUTF8StringEncoding] addSignature:NO usingKeys:@[a2Pub] passphraseForKey:nil error:&err];
    XCTAssertNotNil(a2Enc, @"pure v4 SEIPDv2 encrypt failed: %@", err);
    PGPPublicKeyEncryptedSessionKeyPacket *a2Pkesk = nil;
    PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *a2Seipd = nil;
    for (PGPPacket *p in [ObjectivePGP readPacketsFromData:a2Enc]) {
        if (p.tag == PGPPublicKeyEncryptedSessionKeyPacketTag) { a2Pkesk = (id)p; }
        if (p.tag == PGPSymmetricallyEncryptedIntegrityProtectedDataPacketTag) { a2Seipd = (id)p; }
    }
    XCTAssertEqual(a2Pkesk.version, (UInt8)6);
    XCTAssertEqual(a2Seipd.version, (NSUInteger)2);
    XCTAssertEqualObjects([ObjectivePGP decrypt:a2Enc andVerifySignature:NO usingKeys:@[a2Sec] passphraseForKey:nil error:&err], [@"v4-seipdv2-pure" dataUsingEncoding:NSUTF8StringEncoding]);

    // 6. RFC 9580 §5.5.5.3: v6 ECDSA (alg 19) parses P-256 curveOID + Q MPI and rejects Curve25519Legacy OID.
    NSData *p256OID = [[[PGPCurveOID alloc] initWithCurveKind:PGPCurveP256] export:nil];
    NSData *qDummy = [self hexData:@"044447f1b7c1453fba538f3d21483dfc643047e2d56596242d0bc63162089c471ec29ecb02f418bd8c37b6abe94cef2f5aca26ab36a4f269d4f6b7f33b84e364dc"];
    NSMutableData *ecdsaMat = [NSMutableData dataWithData:p256OID];
    [ecdsaMat appendData:[[[PGPMPI alloc] initWithData:qDummy identifier:PGPMPIdentifierQ] exportMPI]];
    NSMutableData *ecdsaBody = [NSMutableData dataWithBytes:(const uint8_t[]){6, 0x65, 0, 0, 0, PGPPublicKeyAlgorithmECDSA} length:6];
    uint32_t ecdsaLenBE = CFSwapInt32HostToBig((uint32_t)ecdsaMat.length);
    [ecdsaBody appendBytes:&ecdsaLenBE length:4];
    [ecdsaBody appendData:ecdsaMat];
    PGPPublicKeyPacket *ecdsaPk = (id)[PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPPublicKeyPacketTag withBody:^{ return ecdsaBody; }] offset:0 consumedBytes:nil];
    XCTAssertNotNil(ecdsaPk);
    XCTAssertEqual(ecdsaPk.curveOID.curveKind, PGPCurveP256);
    XCTAssertNotNil([ecdsaPk publicMPI:PGPMPIdentifierQ]);

    NSMutableData *badEcdsaMat = [NSMutableData dataWithData:[[[PGPCurveOID alloc] initWithCurveKind:PGPCurve25519] export:nil]];
    [badEcdsaMat appendData:[[[PGPMPI alloc] initWithData:qDummy identifier:PGPMPIdentifierQ] exportMPI]];
    NSMutableData *badEcdsaBody = [NSMutableData dataWithBytes:(const uint8_t[]){6, 0x65, 0, 0, 0, PGPPublicKeyAlgorithmECDSA} length:6];
    uint32_t badEcdsaLenBE = CFSwapInt32HostToBig((uint32_t)badEcdsaMat.length);
    [badEcdsaBody appendBytes:&badEcdsaLenBE length:4];
    [badEcdsaBody appendData:badEcdsaMat];
    XCTAssertNil([PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPPublicKeyPacketTag withBody:^{ return badEcdsaBody; }] offset:0 consumedBytes:nil], @"v6 ECDSA with Curve25519Legacy OID must be rejected");
}

- (void)testCodeReviewThirdPassFixes {
    NSError *err = nil;

    // 1. addUserId: signs once, prompts passphrase once, and attaches an identical verified self-certification to both halves (v4 & v6).
    PGPKeyGenerator *rsaGen = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    PGPKey *v4Key = [rsaGen generateFor:@"Primary <p@example.com>" passphrase:@"pw"];
    __block NSUInteger v4PromptCount = 0;
    [v4Key addUserId:@"Added <a@example.com>" passphraseForKey:^NSString *(PGPKey *k) { v4PromptCount++; return @"pw"; }];
    XCTAssertEqual(v4PromptCount, (NSUInteger)1, @"addUserId must prompt passphrase at most once");
    PGPUser *v4SecAdded = v4Key.secretKey.users.lastObject;
    PGPUser *v4PubAdded = v4Key.publicKey.users.lastObject;
    XCTAssertEqualObjects(v4SecAdded.userID, @"Added <a@example.com>");
    XCTAssertEqual(v4SecAdded.selfCertifications.count, (NSUInteger)1, @"v4 added User ID must carry a self-certification");
    XCTAssertEqualObjects(v4SecAdded.selfCertifications.firstObject, v4PubAdded.selfCertifications.firstObject);

    PGPKey *v6Key = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"V6 <v6@example.com>" hashAlgorithm:PGPHashSHA256 passphrase:@"pw6" error:&err];
    XCTAssertNotNil(v6Key);
    __block NSUInteger v6PromptCount = 0;
    [v6Key addUserId:@"V6 Added <v6a@example.com>" passphraseForKey:^NSString *(PGPKey *k) { v6PromptCount++; return @"pw6"; }];
    XCTAssertEqual(v6PromptCount, (NSUInteger)1, @"v6 addUserId must prompt passphrase at most once");
    PGPSignaturePacket *v6SecCert = v6Key.secretKey.users.lastObject.selfCertifications.firstObject;
    PGPSignaturePacket *v6PubCert = v6Key.publicKey.users.lastObject.selfCertifications.firstObject;
    XCTAssertNotNil(v6SecCert);
    XCTAssertEqualObjects(v6SecCert, v6PubCert, @"v6 secret and public halves must receive identical self-certification");
    XCTAssertTrue([v6PubCert verifyUserIDCertificationWithPrimaryKeyPacket:(PGPPublicKeyPacket *)v6Key.publicKey.primaryKeyPacket userID:@"V6 Added <v6a@example.com>"]);

    // 2. Expired v6 root primary key (KeyExpirationTime in past) must not pass verifyCertificateSignature:.
    PGPKey *rootCA = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"Root <root@example.com>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    PGPKey *subject = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"Sub <sub@example.com>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(rootCA); XCTAssertNotNil(subject);
    PGPPublicKeyPacket *rootPubPk = [(PGPPublicKeyPacket *)rootCA.publicKey.primaryKeyPacket copy];
    rootPubPk.createDate = [NSDate dateWithTimeIntervalSince1970:1600000000];
    PGPSecretKeyPacket *rootSecPk = [(PGPSecretKeyPacket *)rootCA.secretKey.primaryKeyPacket copy];
    rootSecPk.createDate = rootPubPk.createDate;
    PGPKey *expRootTemp = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[rootSecPk]]
                                                  publicKey:[[PGPPartialKey alloc] initWithPackets:@[rootPubPk]]];
    PGPSignaturePacket *expDK = [PGPSignaturePacket signaturePacket:PGPSignatureDirectlyOnKey hashAlgorithm:PGPHashSHA256];
    expDK.version = 6;
    expDK.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:rootPubPk.createDate],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowCertifyOtherKeys)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyExpirationTime andValue:@(10)],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[rootPubPk.fingerprint exportFingerprintSubpacketData]]
    ];
    XCTAssertTrue([expDK signData:nil withKey:expRootTemp subKey:nil passphrase:nil userID:nil error:&err]);
    PGPKey *expiredRoot = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[rootSecPk, expDK]]
                                                  publicKey:[[PGPPartialKey alloc] initWithPackets:@[rootPubPk, expDK]]];
    PGPSignaturePacket *caCert = [PGPSignaturePacket signaturePacket:PGPSignaturePositiveCertificationUserIDandPublicKey hashAlgorithm:PGPHashSHA256];
    caCert.version = 6;
    caCert.publicKeyAlgorithm = rootPubPk.publicKeyAlgorithm;
    caCert.saltData = [PGPCryptoUtils randomData:16];
    caCert.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[rootPubPk.fingerprint exportFingerprintSubpacketData]]
    ];
    NSData *caToSign = [caCert buildPGCDataToSignForType:caCert.type inputData:nil primaryKeyPacket:(PGPPublicKeyPacket *)subject.publicKey.primaryKeyPacket subKeyPacket:nil userID:@"Sub <sub@example.com>" error:&err];
    NSData *caDigest = [caCert computePGCDigestForDataToSign:caToSign];
    caCert.signedHashValueData = [caDigest subdataWithRange:NSMakeRange(0, 2)];
    caCert.rawSignatureData = [PGPPQCSignatures signDataDigest:caDigest secretKeyData:rootSecPk.rawSecretKeyData algorithm:rootSecPk.publicKeyAlgorithm error:&err];
    XCTAssertFalse([caCert verifyCertificateSignature:subject rootCert:expiredRoot userID:@"Sub <sub@example.com>" error:&err], @"certification by expired v6 root primary key MUST fail");

    // 3. PGPLiteralPacket rejects truncated body and unknown format byte cleanly without throwing/asserting.
    NSData *truncLit = [PGPPacket buildPacketOfType:PGPLiteralDataPacketTag withBody:^{ return [NSData dataWithBytes:(const uint8_t[]){'b', 5, 'a'} length:3]; }];
    NSData *badFmtLit = [PGPPacket buildPacketOfType:PGPLiteralDataPacketTag withBody:^{ return [NSData dataWithBytes:(const uint8_t[]){'z', 0, 0, 0, 0, 0} length:6]; }];
    XCTAssertNoThrow(XCTAssertNil([PGPPacketFactory packetWithData:truncLit offset:0 consumedBytes:nil]));
    XCTAssertNoThrow(XCTAssertNil([PGPPacketFactory packetWithData:badFmtLit offset:0 consumedBytes:nil]));
}

- (void)testReviewLoopRound1Fixes {
    NSError *err = nil;

    // 1. Expired v6 primary key (and expired v6 signing subkey on direct verifyData:signingKeyPacket:) must reject document signatures.
    PGPKey *baseV6 = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"ExpV6 <exp@example.com>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(baseV6);
    PGPPublicKeyPacket *expPrimPub = [(PGPPublicKeyPacket *)baseV6.publicKey.primaryKeyPacket copy];
    expPrimPub.createDate = [NSDate dateWithTimeIntervalSince1970:1600000000];
    PGPSecretKeyPacket *expPrimSec = [(PGPSecretKeyPacket *)baseV6.secretKey.primaryKeyPacket copy];
    expPrimSec.createDate = expPrimPub.createDate;
    PGPKey *expTemp = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[expPrimSec]]
                                              publicKey:[[PGPPartialKey alloc] initWithPackets:@[expPrimPub]]];
    PGPSignaturePacket *expDK = [PGPSignaturePacket signaturePacket:PGPSignatureDirectlyOnKey hashAlgorithm:PGPHashSHA256];
    expDK.version = 6;
    expDK.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:expPrimPub.createDate],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowCertifyOtherKeys), @(PGPSignatureFlagAllowSignData)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyExpirationTime andValue:@(10)],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[expPrimPub.fingerprint exportFingerprintSubpacketData]]
    ];
    XCTAssertTrue([expDK signData:nil withKey:expTemp subKey:nil passphrase:nil userID:nil error:&err]);
    PGPKey *expiredV6 = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[expPrimSec, expDK]]
                                                publicKey:[[PGPPartialKey alloc] initWithPackets:@[expPrimPub, expDK]]];
    NSData *doc = [@"signed-after-expiry" dataUsingEncoding:NSUTF8StringEncoding];
    PGPSignaturePacket *postExpSig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    postExpSig.version = 6;
    postExpSig.publicKeyAlgorithm = expPrimPub.publicKeyAlgorithm;
    postExpSig.saltData = [PGPCryptoUtils randomData:16];
    postExpSig.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[expPrimPub.fingerprint exportFingerprintSubpacketData]]
    ];
    NSData *toSign = [postExpSig buildPGCDataToSignForType:PGPSignatureBinaryDocument inputData:doc primaryKeyPacket:expPrimPub subKeyPacket:nil userID:nil error:&err];
    NSData *digest = [postExpSig computePGCDigestForDataToSign:toSign];
    postExpSig.signedHashValueData = [digest subdataWithRange:NSMakeRange(0, 2)];
    postExpSig.rawSignatureData = [PGPPQCSignatures signDataDigest:digest secretKeyData:expPrimSec.rawSecretKeyData algorithm:expPrimSec.publicKeyAlgorithm error:&err];
    XCTAssertFalse([ObjectivePGP verify:doc withSignature:[postExpSig export:nil] usingKeys:@[expiredV6] passphraseForKey:nil error:&err], @"expired v6 primary key must reject document signature");
    XCTAssertFalse([postExpSig verifyData:doc publicKey:expiredV6 signingKeyPacket:expPrimPub userID:nil error:&err], @"direct verifyData with expired v6 primary key must fail");

    // Also verify expired v6 signing subkey fails direct verifyData:publicKey:signingKeyPacket:.
    NSData *subSecRaw = nil;
    NSData *subPubRaw = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 secretKeyData:&subSecRaw error:&err];
    XCTAssertNotNil(subPubRaw);
    PGPPublicSubKeyPacket *expSubPub = [[PGPPublicSubKeyPacket alloc] init];
    expSubPub.version = 6; expSubPub.createDate = [NSDate dateWithTimeIntervalSince1970:1600000000];
    expSubPub.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLDSA65_Ed25519; expSubPub.rawPublicKeyData = subPubRaw;
    PGPPublicKeyPacket *basePrimPub = (PGPPublicKeyPacket *)baseV6.publicKey.primaryKeyPacket;
    PGPSignaturePacket *expSubBackSig = [PGPSignaturePacket signaturePacket:PGPSignaturePrimaryKeyBinding hashAlgorithm:PGPHashSHA256];
    expSubBackSig.version = 6; expSubBackSig.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLDSA65_Ed25519; expSubBackSig.saltData = [PGPCryptoUtils randomData:16];
    expSubBackSig.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:expSubPub.createDate]];
    NSData *bsToSign = [expSubBackSig buildPGCDataToSignForType:PGPSignaturePrimaryKeyBinding inputData:nil primaryKeyPacket:basePrimPub subKeyPacket:expSubPub userID:nil error:&err];
    NSData *bsDig = [expSubBackSig computePGCDigestForDataToSign:bsToSign];
    expSubBackSig.signedHashValueData = [bsDig subdataWithRange:NSMakeRange(0, 2)];
    expSubBackSig.rawSignatureData = [PGPPQCSignatures signDataDigest:bsDig secretKeyData:subSecRaw algorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 error:&err];
    PGPSignaturePacket *expSubBind = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyBinding hashAlgorithm:PGPHashSHA256];
    expSubBind.version = 6; expSubBind.publicKeyAlgorithm = basePrimPub.publicKeyAlgorithm; expSubBind.saltData = [PGPCryptoUtils randomData:16];
    expSubBind.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:expSubPub.createDate],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowSignData)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyExpirationTime andValue:@(10)],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[basePrimPub.fingerprint exportFingerprintSubpacketData]]
    ];
    expSubBind.unhashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeEmbeddedSignature andValue:[[PGPSignatureSubpacketEmbeddedSignature alloc] initWithSignature:expSubBackSig]]];
    NSData *sbToSign = [expSubBind buildPGCDataToSignForType:PGPSignatureSubkeyBinding inputData:nil primaryKeyPacket:basePrimPub subKeyPacket:expSubPub userID:nil error:&err];
    NSData *sbDig = [expSubBind computePGCDigestForDataToSign:sbToSign];
    expSubBind.signedHashValueData = [sbDig subdataWithRange:NSMakeRange(0, 2)];
    expSubBind.rawSignatureData = [PGPPQCSignatures signDataDigest:sbDig secretKeyData:((PGPSecretKeyPacket *)baseV6.secretKey.primaryKeyPacket).rawSecretKeyData algorithm:basePrimPub.publicKeyAlgorithm error:&err];
    NSMutableArray<PGPPacket *> *withExpSubPkts = [NSMutableArray arrayWithObject:basePrimPub];
    [withExpSubPkts addObjectsFromArray:baseV6.publicKey.directSignatures];
    [withExpSubPkts addObjectsFromArray:@[expSubPub, expSubBind]];
    PGPKey *withExpSignSub = [[PGPKey alloc] initWithSecretKey:nil publicKey:[[PGPPartialKey alloc] initWithPackets:withExpSubPkts]];
    PGPSignaturePacket *subDocSig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    subDocSig.version = 6; subDocSig.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLDSA65_Ed25519; subDocSig.saltData = [PGPCryptoUtils randomData:16];
    subDocSig.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[expSubPub.fingerprint exportFingerprintSubpacketData]]
    ];
    NSData *sdToSign = [subDocSig buildPGCDataToSignForType:PGPSignatureBinaryDocument inputData:doc primaryKeyPacket:basePrimPub subKeyPacket:nil userID:nil error:&err];
    NSData *sdDig = [subDocSig computePGCDigestForDataToSign:sdToSign];
    subDocSig.signedHashValueData = [sdDig subdataWithRange:NSMakeRange(0, 2)];
    subDocSig.rawSignatureData = [PGPPQCSignatures signDataDigest:sdDig secretKeyData:subSecRaw algorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 error:&err];
    XCTAssertFalse([subDocSig verifyData:doc publicKey:withExpSignSub signingKeyPacket:expSubPub userID:nil error:&err], @"direct verifyData with expired v6 signing subkey must fail");

    // 2. RFC 9980 §7.1: PQC certificate with PreferredAEADCiphersuites omitting (AES-256, OCB) still implicitly negotiates (AES-256, OCB).
    PGPKey *v6No256Pref = [baseV6 copy];
    PGPSignaturePacket *dkOrig = v6No256Pref.publicKey.directSignatures.firstObject;
    NSMutableArray<PGPSignatureSubpacket *> *no256Subs = [NSMutableArray array];
    for (PGPSignatureSubpacket *sp in dkOrig.hashedSubpackets) {
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypePreferredAEADCiphersuites) {
            [no256Subs addObject:[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePreferredAEADCiphersuites andValue:[NSData dataWithBytes:(const uint8_t[]){7, 3} length:2]]]; // only (AES-128, GCM)
        } else {
            [no256Subs addObject:sp];
        }
    }
    PGPSignaturePacket *dkNo256 = [PGPSignaturePacket signaturePacket:PGPSignatureDirectlyOnKey hashAlgorithm:PGPHashSHA256];
    dkNo256.version = 6;
    dkNo256.hashedSubpackets = no256Subs;
    XCTAssertTrue([dkNo256 signData:nil withKey:baseV6 subKey:nil passphrase:nil userID:nil error:&err]);
    v6No256Pref.publicKey.directSignatures = @[dkNo256];
    PGPSymmetricAlgorithm negSym = PGPSymmetricPlaintext;
    UInt8 negAead = 0;
    XCTAssertTrue([PGPPartialKey preferredAEADCiphersuiteForKeys:@[v6No256Pref.publicKey] symmetricAlgorithmOut:&negSym aeadAlgorithmOut:&negAead]);
    XCTAssertEqual(negSym, PGPSymmetricAES256, @"RFC 9980 §7.1: PQC cert implicitly supports (AES-256, OCB)");
    XCTAssertEqual(negAead, (UInt8)2);

    // 3. supportsSEIPDv2 requires Features octet 0 bit 0x08 (ignores subpacket 39 alone and ignores bit 0x08 in octet 1).
    PGPKey *v4Test = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"V4Feat <f@x>" mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(v4Test);
    // 3a. Features=[0x01] + subpacket 39 must NOT claim SEIPDv2 support.
    PGPSignaturePacket *certNo08 = [PGPSignaturePacket signaturePacket:PGPSignaturePositiveCertificationUserIDandPublicKey hashAlgorithm:PGPHashSHA256];
    certNo08.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate dateWithTimeIntervalSinceNow:10]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeFeatures andValue:@[@(PGPFeatureModificationDetection)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePreferredAEADCiphersuites andValue:[NSData dataWithBytes:(const uint8_t[]){9, 2} length:2]]
    ];
    XCTAssertTrue([certNo08 signData:nil withKey:v4Test subKey:nil passphrase:nil userID:@"V4Feat <f@x>" error:&err]);
    PGPKey *v4With39Only = [v4Test copy];
    v4With39Only.publicKey.users.firstObject.selfCertifications = @[certNo08];
    XCTAssertFalse([v4With39Only.publicKey supportsSEIPDv2], @"v4 key without Features bit 0x08 must not claim SEIPDv2 support");

    // 3b. Parsed multi-octet Features=[0x01, 0x08] (bit 0x08 in octet 1, not octet 0) must NOT claim SEIPDv2 support.
    const uint8_t feat2Bytes[4] = {0x03, PGPSignatureSubpacketTypeFeatures, 0x01, 0x08};
    PGPSignatureSubpacketHeader *fHdr = [PGPSignatureSubpacket subpacketHeaderFromData:[NSData dataWithBytes:feat2Bytes length:2]];
    PGPSignatureSubpacket *parsedMultiFeat = [[PGPSignatureSubpacket alloc] initWithHeader:fHdr body:[NSData dataWithBytes:feat2Bytes + 2 length:2]];
    PGPSignaturePacket *certMultiFeat = [PGPSignaturePacket signaturePacket:PGPSignaturePositiveCertificationUserIDandPublicKey hashAlgorithm:PGPHashSHA256];
    certMultiFeat.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate dateWithTimeIntervalSinceNow:20]],
        parsedMultiFeat
    ];
    XCTAssertTrue([certMultiFeat signData:nil withKey:v4Test subKey:nil passphrase:nil userID:@"V4Feat <f@x>" error:&err]);
    PGPKey *v4MultiFeat = [v4Test copy];
    v4MultiFeat.publicKey.users.firstObject.selfCertifications = @[certMultiFeat];
    XCTAssertFalse([v4MultiFeat.publicKey supportsSEIPDv2], @"bit 0x08 in Features octet 1 must not trigger SEIPDv2");

    // 4. addUserId: works on v6 Ed448 primary key (uses SHA-512) and does not mutate key when passphrase fails.
    NSData *ed448Sec = nil;
    NSData *ed448Pub = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmEd448 secretKeyData:&ed448Sec error:&err];
    XCTAssertNotNil(ed448Pub);
    PGPPublicKeyPacket *ed448PubPk = [[PGPPublicKeyPacket alloc] init];
    ed448PubPk.version = 6; ed448PubPk.createDate = [NSDate date]; ed448PubPk.publicKeyAlgorithm = PGPPublicKeyAlgorithmEd448; ed448PubPk.rawPublicKeyData = ed448Pub;
    PGPSecretKeyPacket *ed448SecPk = [[PGPSecretKeyPacket alloc] init];
    ed448SecPk.version = 6; ed448SecPk.createDate = ed448PubPk.createDate; ed448SecPk.publicKeyAlgorithm = PGPPublicKeyAlgorithmEd448; ed448SecPk.rawPublicKeyData = ed448Pub; ed448SecPk.rawSecretKeyData = ed448Sec;
    PGPKey *ed448Key = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[ed448SecPk]]
                                               publicKey:[[PGPPartialKey alloc] initWithPackets:@[ed448PubPk]]];
    [ed448Key addUserId:@"Ed448 <e448@x>" passphraseForKey:nil];
    XCTAssertEqual(ed448Key.publicKey.users.count, (NSUInteger)1);
    XCTAssertEqual(ed448Key.publicKey.users.firstObject.selfCertifications.count, (NSUInteger)1);
    XCTAssertTrue([ed448Key.publicKey.users.firstObject.selfCertifications.firstObject verifyUserIDCertificationWithPrimaryKeyPacket:ed448PubPk userID:@"Ed448 <e448@x>"]);

    // Wrong passphrase must roll back addUserId (no uncertified PGPUser left attached).
    PGPKey *lockedV6 = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"Locked <l@x>" hashAlgorithm:PGPHashSHA256 passphrase:@"goodpw" error:&err];
    XCTAssertNotNil(lockedV6);
    [lockedV6 addUserId:@"ShouldNotStick <bad@x>" passphraseForKey:^NSString *(PGPKey *k) { return @"wrongpw"; }];
    XCTAssertEqual(lockedV6.publicKey.users.count, (NSUInteger)1, @"failed addUserId must not leave uncertified User ID on public key");
    XCTAssertEqual(lockedV6.secretKey.users.count, (NSUInteger)1, @"failed addUserId must not leave uncertified User ID on secret key");

    // 5. v4 fixed-length public key packet with trailing garbage byte must be rejected.
    NSMutableData *badV4Ed = [NSMutableData dataWithBytes:(const uint8_t[]){4, 0x65, 0, 0, 0, PGPPublicKeyAlgorithmEd25519} length:6];
    [badV4Ed appendData:[PGPCryptoUtils randomData:33]]; // 32 expected + 1 trailing byte
    XCTAssertNil([PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPPublicKeyPacketTag withBody:^{ return badV4Ed; }] offset:0 consumedBytes:nil], @"v4 fixed-length public key with trailing byte must be rejected");

    // 6. Issuer-less v6 RSA signature verifies via verifyData:publicKey:userID:error:.
    PGPKeyGenerator *rsaGen = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    PGPKey *v4Rsa = [rsaGen generateFor:@"RSA6 <r6@x>" passphrase:nil];
    PGPPublicKeyPacket *v6RsaPub = [(PGPPublicKeyPacket *)v4Rsa.publicKey.primaryKeyPacket copy];
    v6RsaPub.version = 6;
    PGPSecretKeyPacket *v6RsaSec = [(PGPSecretKeyPacket *)v4Rsa.secretKey.primaryKeyPacket copy];
    v6RsaSec.version = 6;
    PGPKey *v6RsaTemp = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[v6RsaSec]]
                                                publicKey:[[PGPPartialKey alloc] initWithPackets:@[v6RsaPub]]];
    PGPSignaturePacket *v6RsaDK = [PGPSignaturePacket signaturePacket:PGPSignatureDirectlyOnKey hashAlgorithm:PGPHashSHA256];
    v6RsaDK.version = 6;
    v6RsaDK.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowCertifyOtherKeys), @(PGPSignatureFlagAllowSignData)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[v6RsaPub.fingerprint exportFingerprintSubpacketData]]
    ];
    XCTAssertTrue([v6RsaDK signData:nil withKey:v6RsaTemp subKey:nil passphrase:nil userID:nil error:&err]);
    PGPKey *v6RsaKey = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[v6RsaSec, v6RsaDK]]
                                               publicKey:[[PGPPartialKey alloc] initWithPackets:@[v6RsaPub, v6RsaDK]]];
    PGPSignaturePacket *v6RsaSig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    v6RsaSig.version = 6;
    v6RsaSig.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]]];
    XCTAssertTrue([v6RsaSig signData:doc withKey:v6RsaKey subKey:nil passphrase:nil userID:nil error:&err]);
    // Re-sign manually without IssuerFingerprint to test issuer-less v6 RSA verify fallback.
    PGPSignaturePacket *issuerlessRsa = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    issuerlessRsa.version = 6;
    issuerlessRsa.publicKeyAlgorithm = PGPPublicKeyAlgorithmRSA;
    issuerlessRsa.saltData = [PGPCryptoUtils randomData:16];
    issuerlessRsa.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]]];
    NSData *rToSign = [issuerlessRsa buildPGCDataToSignForType:PGPSignatureBinaryDocument inputData:doc primaryKeyPacket:v6RsaPub subKeyPacket:nil userID:nil error:&err];
    NSMutableData *rHashInput = [NSMutableData dataWithData:issuerlessRsa.saltData];
    [rHashInput appendData:rToSign];
    NSData *rSignedPart = [issuerlessRsa buildSignedPart:issuerlessRsa.hashedSubpackets];
    [rHashInput appendData:rSignedPart];
    [rHashInput appendData:[issuerlessRsa calculateTrailerFor:rSignedPart]];
    NSData *rDigest = [rHashInput pgp_SHA256];
    issuerlessRsa.signedHashValueData = [rDigest subdataWithRange:NSMakeRange(0, 2)];
    NSUInteger ks = ([v6RsaSec publicMPI:PGPMPIdentifierN].bigNum.bitsCount + 7) / 8;
    NSData *em = [PGPPKCSEmsa encode:PGPHashSHA256 message:rHashInput encodedMessageLength:ks error:&err];
    NSData *encEm = [PGPRSA privateEncrypt:em withSecretKeyPacket:v6RsaSec];
    issuerlessRsa.signatureMPIs = @[[[PGPMPI alloc] initWithData:encEm identifier:PGPMPIdentifierM]];
    XCTAssertNil(issuerlessRsa.issuerKeyID);
    XCTAssertTrue([issuerlessRsa verifyData:doc publicKey:v6RsaKey userID:nil error:&err], @"issuer-less v6 RSA signature must verify via fallback: %@", err);

    // 7. Deeply nested PGPCompressedPacket (uncompressed alg 0, 2000 layers) must not stack-overflow.
    NSData *nested = [PGPPacket buildPacketOfType:PGPLiteralDataPacketTag withBody:^{ return [NSData dataWithBytes:(const uint8_t[]){'b', 0, 0, 0, 0, 0, 'x'} length:7]; }];
    for (int i = 0; i < 2000; i++) {
        NSMutableData *compBody = [NSMutableData dataWithCapacity:1 + nested.length];
        uint8_t alg0 = 0;
        [compBody appendBytes:&alg0 length:1];
        [compBody appendData:nested];
        nested = [PGPPacket buildPacketOfType:PGPCompressedDataPacketTag withBody:^{ return compBody; }];
    }
    NSArray<PGPPacket *> *nestedPkts = nil;
    XCTAssertNoThrow(nestedPkts = [ObjectivePGP readPacketsFromData:nested]);
    XCTAssertLessThanOrEqual(nestedPkts.count, (NSUInteger)17, @"nested compressed packets must stop at max recursion depth");
}

- (void)testReviewLoopRound2Fixes {
    NSError *err = nil;

    // 1. RFC 9580 §5.1.6: v3 X25519 PKESK MUST only use AES-128/192/256 on encrypt, parse/decrypt, and ObjectivePGP encrypt: negotiation.
    NSData *xPriv = [self hexData:@"77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"];
    NSData *xPub = [self hexData:@"8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"];
    PGPPublicSubKeyPacket *v4XPub = [[PGPPublicSubKeyPacket alloc] init];
    v4XPub.version = 4; v4XPub.createDate = [NSDate date]; v4XPub.publicKeyAlgorithm = PGPPublicKeyAlgorithmX25519; v4XPub.rawPublicKeyData = xPub;
    PGPSecretSubKeyPacket *v4XSec = [[PGPSecretSubKeyPacket alloc] init];
    v4XSec.version = 4; v4XSec.createDate = v4XPub.createDate; v4XSec.publicKeyAlgorithm = PGPPublicKeyAlgorithmX25519; v4XSec.rawPublicKeyData = xPub; v4XSec.rawSecretKeyData = xPriv; v4XSec.s2kUsage = PGPS2KUsageNonEncrypted;

    // 1a. Reject TripleDES (ID 2) on encrypt:version:3
    PGPPublicKeyEncryptedSessionKeyPacket *badX3 = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    XCTAssertFalse([badX3 encrypt:v4XPub version:3 sessionKeyData:[PGPCryptoUtils randomData:24] sessionKeyAlgorithm:PGPSymmetricTripleDES error:&err], @"v3 X25519 PKESK MUST reject TripleDES");

    // 1b. Reject crafted v3 X25519 PKESK with non-AES cipher (TripleDES ID 2) on parse AND decrypt
    NSMutableData *badXBody = [NSMutableData dataWithBytes:(const uint8_t[]){3} length:1];
    [badXBody appendData:[v4XPub.keyID export:nil]];
    uint8_t alg25 = PGPPublicKeyAlgorithmX25519;
    [badXBody appendBytes:&alg25 length:1];
    [badXBody appendData:[PGPCryptoUtils randomData:32]]; // eph pub
    uint8_t flen = 33; // 1 + 32
    uint8_t sym3des = PGPSymmetricTripleDES;
    [badXBody appendBytes:&flen length:1];
    [badXBody appendBytes:&sym3des length:1];
    [badXBody appendData:[PGPCryptoUtils randomData:32]];
    XCTAssertNil([PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPPublicKeyEncryptedSessionKeyPacketTag withBody:^{ return badXBody; }] offset:0 consumedBytes:nil], @"v3 X25519 PKESK with non-AES cipher must be rejected on parse");

    // 1c. Encrypting to v4 X25519 recipient preferring CAST5 (without SEIPDv2) must negotiate AES, not CAST5/3DES.
    PGPKeyGenerator *rsaGen = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricCAST5 hashAlgorithm:PGPHashSHA256];
    PGPKey *v4Cast = [rsaGen generateFor:@"X4 <x4@x>" passphrase:nil];
    PGPSignaturePacket *xBind = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyBinding hashAlgorithm:PGPHashSHA256];
    xBind.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowEncryptCommunications)]]
    ];
    PGPKey *xSubWrap = [[PGPKey alloc] initWithSecretKey:nil publicKey:[[PGPPartialKey alloc] initWithPackets:@[v4XPub]]];
    XCTAssertTrue([xBind signData:nil withKey:v4Cast subKey:xSubWrap passphrase:nil userID:nil error:&err]);
    PGPSignaturePacket *castCert = [PGPSignaturePacket signaturePacket:PGPSignaturePositiveCertificationUserIDandPublicKey hashAlgorithm:PGPHashSHA256];
    castCert.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate dateWithTimeIntervalSinceNow:5]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePreferredSymetricAlgorithm andValue:@[@(PGPSymmetricCAST5)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePrimaryUserID andValue:@(YES)]
    ];
    XCTAssertTrue([castCert signData:nil withKey:v4Cast subKey:nil passphrase:nil userID:@"X4 <x4@x>" error:&err]);
    PGPUserIDPacket *uidPkt = [[PGPUserIDPacket alloc] initWithUserID:@"X4 <x4@x>"];
    PGPKey *v4XKey = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[v4Cast.secretKey.primaryKeyPacket, uidPkt, castCert, v4XSec, xBind]]
                                             publicKey:[[PGPPartialKey alloc] initWithPackets:@[v4Cast.publicKey.primaryKeyPacket, uidPkt, castCert, v4XPub, xBind]]];
    NSData *xEnc = [ObjectivePGP encrypt:[@"v4-x25519-aes" dataUsingEncoding:NSUTF8StringEncoding] addSignature:NO usingKeys:@[v4XKey] passphraseForKey:nil error:&err];
    XCTAssertNotNil(xEnc, @"encrypt to v4 X25519 must negotiate AES cleanly: %@", err);
    XCTAssertEqualObjects([ObjectivePGP decrypt:xEnc andVerifySignature:NO usingKeys:@[v4XKey] passphraseForKey:nil error:&err], [@"v4-x25519-aes" dataUsingEncoding:NSUTF8StringEncoding]);

    // 2. Valid v6 inline signed message with v6 OPS + issuer-less v6 Signature must verify (RFC 9580 §5.2.3.35 & §5.4).
    PGPKey *v6Signer = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"InlineV6 <iv6@x>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(v6Signer);
    NSData *inlineMsg = [@"v6-issuerless-inline" dataUsingEncoding:NSUTF8StringEncoding];
    PGPPublicKeyPacket *v6PrimPub = (PGPPublicKeyPacket *)v6Signer.publicKey.primaryKeyPacket;
    PGPSecretKeyPacket *v6PrimSec = (PGPSecretKeyPacket *)v6Signer.secretKey.primaryKeyPacket;
    PGPSignaturePacket *issuerlessV6Sig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    issuerlessV6Sig.version = 6;
    issuerlessV6Sig.publicKeyAlgorithm = v6PrimPub.publicKeyAlgorithm;
    issuerlessV6Sig.saltData = [PGPCryptoUtils randomData:16];
    issuerlessV6Sig.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]]];
    NSData *iToSign = [issuerlessV6Sig buildPGCDataToSignForType:PGPSignatureBinaryDocument inputData:inlineMsg primaryKeyPacket:v6PrimPub subKeyPacket:nil userID:nil error:&err];
    NSData *iDig = [issuerlessV6Sig computePGCDigestForDataToSign:iToSign];
    issuerlessV6Sig.signedHashValueData = [iDig subdataWithRange:NSMakeRange(0, 2)];
    issuerlessV6Sig.rawSignatureData = [PGPPQCSignatures signDataDigest:iDig secretKeyData:v6PrimSec.rawSecretKeyData algorithm:v6PrimSec.publicKeyAlgorithm error:&err];
    XCTAssertNil(issuerlessV6Sig.issuerKeyID);

    PGPOnePassSignaturePacket *v6Ops = [[PGPOnePassSignaturePacket alloc] init];
    v6Ops.version = 6;
    v6Ops.signatureType = PGPSignatureBinaryDocument;
    v6Ops.hashAlgorithm = PGPHashSHA256;
    v6Ops.publicKeyAlgorithm = v6PrimPub.publicKeyAlgorithm;
    v6Ops.salt = issuerlessV6Sig.saltData;
    v6Ops.keyFingerprint = v6PrimPub.fingerprint.hashedData;
    v6Ops.isNested = NO;

    NSMutableData *inlineWire = [NSMutableData data];
    [inlineWire appendData:[v6Ops export:&err]];
    [inlineWire appendData:[[PGPLiteralPacket literalPacket:PGPLiteralPacketBinary withData:inlineMsg] export:&err]];
    [inlineWire appendData:[issuerlessV6Sig export:&err]];
    XCTAssertTrue([ObjectivePGP verify:inlineWire withSignature:nil usingKeys:@[v6Signer] passphraseForKey:nil error:&err], @"v6 inline message with v6 OPS + issuer-less v6 signature must verify: %@", err);

    // 3. 0-byte ciphertext in SEIPDv1 and v4 S2K-254 must fail cleanly without NSAssert crash.
    PGPPublicKeyEncryptedSessionKeyPacket *pk3 = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
    pk3.publicKeyAlgorithm = PGPPublicKeyAlgorithmRSA;
    XCTAssertTrue([pk3 encrypt:(PGPPublicKeyPacket *)v4Cast.publicKey.primaryKeyPacket version:3 sessionKeyData:[PGPCryptoUtils randomData:32] sessionKeyAlgorithm:PGPSymmetricAES256 error:&err]);
    NSMutableData *emptySeipdMsg = [NSMutableData dataWithData:[pk3 export:nil]];
    [emptySeipdMsg appendData:[PGPPacket buildPacketOfType:PGPSymmetricallyEncryptedIntegrityProtectedDataPacketTag withBody:^{ return [NSData dataWithBytes:(const uint8_t[]){0x01} length:1]; }]];
    __block NSData *emptyDec = nil;
    XCTAssertNoThrow(emptyDec = [ObjectivePGP decrypt:emptySeipdMsg andVerifySignature:NO usingKeys:@[v4Cast] passphraseForKey:nil error:&err]);
    XCTAssertNil(emptyDec);

    NSMutableData *emptyV4Sec = [NSMutableData dataWithBytes:(const uint8_t[]){4, 0x65, 0, 0, 0, PGPPublicKeyAlgorithmEd25519} length:6];
    [emptyV4Sec appendData:[PGPCryptoUtils randomData:32]];
    uint8_t s2k254Hdr[3] = {254, PGPSymmetricAES256, PGPS2KSpecifierSimple};
    [emptyV4Sec appendBytes:s2k254Hdr length:3];
    uint8_t sha256Byte = PGPHashSHA256;
    [emptyV4Sec appendBytes:&sha256Byte length:1];
    [emptyV4Sec appendData:[PGPCryptoUtils randomData:16]]; // IV, 0 ciphertext bytes
    XCTAssertNoThrow(XCTAssertNil([PGPPacketFactory packetWithData:[PGPPacket buildPacketOfType:PGPSecretKeyPacketTag withBody:^{ return emptyV4Sec; }] offset:0 consumedBytes:nil]));

    // 4. Wrong passphrase on signData: with error:nil must return NO without NSAssert crash.
    PGPKey *lockedSigKey = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"Lock <lk@x>" hashAlgorithm:PGPHashSHA256 passphrase:@"rightpw" error:&err];
    PGPSignaturePacket *sigNilErr = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    __block BOOL signedOK = YES;
    XCTAssertNoThrow(signedOK = [sigNilErr signData:inlineMsg withKey:lockedSigKey subKey:nil passphrase:@"wrongpw" userID:nil error:nil]);
    XCTAssertFalse(signedOK);
}

- (void)testReviewLoopRound3Fixes {
    NSError *err = nil;
    PGPKey *v6Cert = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519
                                                         mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519
                                                                 userID:@"R3Fix <r3@x>"
                                                          hashAlgorithm:PGPHashSHA256
                                                             passphrase:nil
                                                                  error:&err];
    XCTAssertNotNil(v6Cert);
    PGPPublicKeyPacket *primPub = (PGPPublicKeyPacket *)v6Cert.publicKey.primaryKeyPacket;
    PGPSecretKeyPacket *primSec = (PGPSecretKeyPacket *)v6Cert.secretKey.primaryKeyPacket;
    PGPPublicSubKeyPacket *encSubPub = (PGPPublicSubKeyPacket *)v6Cert.publicKey.subKeys.firstObject.primaryKeyPacket;
    XCTAssertNotNil(encSubPub);
    NSData *msg = [@"round3-regression-payload" dataUsingEncoding:NSUTF8StringEncoding];

    // 1. Finding 1: v6 OPS pointing to a non-signing subkey + issuer-less v6 signature signed by primary key MUST NOT verify or spoof result.keyID.
    PGPSignaturePacket *issuerlessPrimSig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    issuerlessPrimSig.version = 6;
    issuerlessPrimSig.publicKeyAlgorithm = primPub.publicKeyAlgorithm;
    issuerlessPrimSig.saltData = [PGPCryptoUtils randomData:16];
    issuerlessPrimSig.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]]];
    NSData *pToSign = [issuerlessPrimSig buildPGCDataToSignForType:PGPSignatureBinaryDocument inputData:msg primaryKeyPacket:primPub subKeyPacket:nil userID:nil error:&err];
    NSData *pDig = [issuerlessPrimSig computePGCDigestForDataToSign:pToSign];
    issuerlessPrimSig.signedHashValueData = [pDig subdataWithRange:NSMakeRange(0, 2)];
    issuerlessPrimSig.rawSignatureData = [PGPPQCSignatures signDataDigest:pDig secretKeyData:primSec.rawSecretKeyData algorithm:primSec.publicKeyAlgorithm error:&err];
    XCTAssertNil(issuerlessPrimSig.issuerKeyID);

    PGPOnePassSignaturePacket *spoofOps = [[PGPOnePassSignaturePacket alloc] init];
    spoofOps.version = 6;
    spoofOps.signatureType = PGPSignatureBinaryDocument;
    spoofOps.hashAlgorithm = PGPHashSHA256;
    spoofOps.publicKeyAlgorithm = primPub.publicKeyAlgorithm;
    spoofOps.salt = issuerlessPrimSig.saltData;
    spoofOps.keyFingerprint = encSubPub.fingerprint.hashedData; // encryption-only subkey fingerprint!
    spoofOps.isNested = NO;

    NSMutableData *spoofWire = [NSMutableData data];
    [spoofWire appendData:[spoofOps export:&err]];
    [spoofWire appendData:[[PGPLiteralPacket literalPacket:PGPLiteralPacketBinary withData:msg] export:&err]];
    [spoofWire appendData:[issuerlessPrimSig export:&err]];
    XCTAssertFalse([ObjectivePGP verify:spoofWire withSignature:nil usingKeys:@[v6Cert] passphraseForKey:nil error:&err],
                   @"v6 OPS referencing non-signing subkey MUST NOT fall back to primary key or spoof result.keyID");

    // 2. Finding 2: Direct verifyData:publicKey:signingKeyPacket: MUST enforce v6 Direct-Key 0x1F presence and Sign key flag.
    PGPKey *v6NoDirectKey = [[PGPKey alloc] initWithSecretKey:nil publicKey:[[PGPPartialKey alloc] initWithPackets:@[primPub]]];
    XCTAssertFalse([issuerlessPrimSig verifyData:msg publicKey:v6NoDirectKey signingKeyPacket:primPub userID:nil error:&err],
                   @"direct verifyData:signingKeyPacket: must reject v6 key without 0x1F Direct-Key self-signature");

    PGPSignaturePacket *certOnlyDK = [PGPSignaturePacket signaturePacket:PGPSignatureDirectlyOnKey hashAlgorithm:PGPHashSHA256];
    certOnlyDK.version = 6;
    certOnlyDK.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowCertifyOtherKeys)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[primPub.fingerprint exportFingerprintSubpacketData]]
    ];
    XCTAssertTrue([certOnlyDK signData:nil withKey:v6Cert subKey:nil passphrase:nil userID:nil error:&err]);
    PGPKey *v6CertOnly = [[PGPKey alloc] initWithSecretKey:nil publicKey:[[PGPPartialKey alloc] initWithPackets:@[primPub, certOnlyDK]]];
    XCTAssertFalse([issuerlessPrimSig verifyData:msg publicKey:v6CertOnly signingKeyPacket:primPub userID:nil error:&err],
                   @"direct verifyData:signingKeyPacket: must reject v6 primary key whose 0x1F lacks Sign flag");

    // 3. Finding 3: +verifySignature:usingKeys:passphraseForKey:error: must match v6 signatures by full 32-byte fingerprint, not 64-bit KeyID alone.
    NSData *goodV6Detached = [ObjectivePGP sign:msg detached:YES usingKeys:@[v6Cert] passphraseForKey:nil error:&err];
    XCTAssertTrue([ObjectivePGP verifySignature:goodV6Detached usingKeys:@[v6Cert] passphraseForKey:nil error:&err]);
    NSMutableData *collidingFpVal = [NSMutableData dataWithData:[primPub.fingerprint exportFingerprintSubpacketData]];
    XCTAssertEqual(collidingFpVal.length, (NSUInteger)33); // version(1) + 32-byte fp
    ((uint8_t *)collidingFpVal.mutableBytes)[32] ^= 0xFF; // same first 8 bytes (same KeyID), different trailing byte
    PGPSignaturePacket *collidingSig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    collidingSig.version = 6;
    collidingSig.publicKeyAlgorithm = primPub.publicKeyAlgorithm;
    collidingSig.saltData = [PGPCryptoUtils randomData:16];
    collidingSig.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:collidingFpVal]
    ];
    collidingSig.signedHashValueData = [NSData dataWithBytes:(const uint8_t[]){0, 0} length:2];
    collidingSig.rawSignatureData = [NSMutableData dataWithLength:3373];
    XCTAssertEqualObjects(collidingSig.issuerKeyID, primPub.keyID, @"precondition: 64-bit KeyID collides");
    XCTAssertFalse([ObjectivePGP verifySignature:[collidingSig export:&err] usingKeys:@[v6Cert] passphraseForKey:nil error:&err],
                   @"verifySignature: must not match a v6 key whose full 32-byte fingerprint differs");

    // 4. Finding 4: Issuer-less detached v6 signature created by a valid bound signing subkey MUST verify via verifyData:publicKey: and ObjectivePGP verify:.
    NSData *signSubSecRaw = nil;
    NSData *signSubPubRaw = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 secretKeyData:&signSubSecRaw error:&err];
    XCTAssertNotNil(signSubPubRaw);
    PGPPublicSubKeyPacket *signSubPub = [[PGPPublicSubKeyPacket alloc] init];
    signSubPub.version = 6; signSubPub.createDate = [NSDate date];
    signSubPub.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLDSA65_Ed25519; signSubPub.rawPublicKeyData = signSubPubRaw;

    PGPSignaturePacket *backSig = [PGPSignaturePacket signaturePacket:PGPSignaturePrimaryKeyBinding hashAlgorithm:PGPHashSHA256];
    backSig.version = 6; backSig.publicKeyAlgorithm = signSubPub.publicKeyAlgorithm; backSig.saltData = [PGPCryptoUtils randomData:16];
    backSig.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:signSubPub.createDate]];
    NSData *bToSign = [backSig buildPGCDataToSignForType:PGPSignaturePrimaryKeyBinding inputData:nil primaryKeyPacket:primPub subKeyPacket:signSubPub userID:nil error:&err];
    NSData *bDig = [backSig computePGCDigestForDataToSign:bToSign];
    backSig.signedHashValueData = [bDig subdataWithRange:NSMakeRange(0, 2)];
    backSig.rawSignatureData = [PGPPQCSignatures signDataDigest:bDig secretKeyData:signSubSecRaw algorithm:signSubPub.publicKeyAlgorithm error:&err];

    PGPSignaturePacket *subBind = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyBinding hashAlgorithm:PGPHashSHA256];
    subBind.version = 6; subBind.publicKeyAlgorithm = primPub.publicKeyAlgorithm; subBind.saltData = [PGPCryptoUtils randomData:16];
    subBind.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:signSubPub.createDate],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowSignData)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[primPub.fingerprint exportFingerprintSubpacketData]]
    ];
    subBind.unhashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeEmbeddedSignature andValue:[[PGPSignatureSubpacketEmbeddedSignature alloc] initWithSignature:backSig]]];
    NSData *sbToSign = [subBind buildPGCDataToSignForType:PGPSignatureSubkeyBinding inputData:nil primaryKeyPacket:primPub subKeyPacket:signSubPub userID:nil error:&err];
    NSData *sbDig = [subBind computePGCDigestForDataToSign:sbToSign];
    subBind.signedHashValueData = [sbDig subdataWithRange:NSMakeRange(0, 2)];
    subBind.rawSignatureData = [PGPPQCSignatures signDataDigest:sbDig secretKeyData:primSec.rawSecretKeyData algorithm:primPub.publicKeyAlgorithm error:&err];

    // Both: cert where primary has Sign+Certify AND cert where primary is Certify-only.
    NSMutableArray<PGPPacket *> *pktsWithSignPrim = [NSMutableArray arrayWithObject:primPub];
    [pktsWithSignPrim addObjectsFromArray:v6Cert.publicKey.directSignatures];
    [pktsWithSignPrim addObjectsFromArray:@[signSubPub, subBind]];
    PGPKey *certPrimAndSubSign = [[PGPKey alloc] initWithSecretKey:nil publicKey:[[PGPPartialKey alloc] initWithPackets:pktsWithSignPrim]];
    PGPKey *certOnlySubSign = [[PGPKey alloc] initWithSecretKey:nil publicKey:[[PGPPartialKey alloc] initWithPackets:@[primPub, certOnlyDK, signSubPub, subBind]]];

    PGPSignaturePacket *issuerlessSubSig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    issuerlessSubSig.version = 6;
    issuerlessSubSig.publicKeyAlgorithm = signSubPub.publicKeyAlgorithm;
    issuerlessSubSig.saltData = [PGPCryptoUtils randomData:16];
    issuerlessSubSig.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]]];
    NSData *ssToSign = [issuerlessSubSig buildPGCDataToSignForType:PGPSignatureBinaryDocument inputData:msg primaryKeyPacket:primPub subKeyPacket:nil userID:nil error:&err];
    NSData *ssDig = [issuerlessSubSig computePGCDigestForDataToSign:ssToSign];
    issuerlessSubSig.signedHashValueData = [ssDig subdataWithRange:NSMakeRange(0, 2)];
    issuerlessSubSig.rawSignatureData = [PGPPQCSignatures signDataDigest:ssDig secretKeyData:signSubSecRaw algorithm:signSubPub.publicKeyAlgorithm error:&err];
    NSData *issuerlessSubSigData = [issuerlessSubSig export:&err];
    XCTAssertNotNil(issuerlessSubSigData);

    XCTAssertTrue([ObjectivePGP verify:msg withSignature:issuerlessSubSigData usingKeys:@[certPrimAndSubSign] passphraseForKey:nil error:&err],
                  @"issuer-less detached v6 signature from bound signing subkey must verify when primary can also sign: %@", err);
    XCTAssertTrue([ObjectivePGP verify:msg withSignature:issuerlessSubSigData usingKeys:@[certOnlySubSign] passphraseForKey:nil error:&err],
                  @"issuer-less detached v6 signature from bound signing subkey must verify when primary is Certify-only: %@", err);

    // 5. Finding 5: encrypt:version:sessionKeyData:sessionKeyAlgorithm:error: must reject invalid PKESK versions (0, 4, 5).
    PGPKeyGenerator *rsaGen = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    PGPKey *v4Rsa = [rsaGen generateFor:@"V4Rsa <r@x>" passphrase:nil];
    PGPPublicKeyPacket *v4RsaPub = (PGPPublicKeyPacket *)v4Rsa.publicKey.primaryKeyPacket;
    for (NSNumber *badVer in @[@0, @4, @5]) {
        PGPPublicKeyEncryptedSessionKeyPacket *badPkesk = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
        badPkesk.publicKeyAlgorithm = PGPPublicKeyAlgorithmRSA;
        NSError *verErr = nil;
        XCTAssertFalse([badPkesk encrypt:v4RsaPub version:badVer.unsignedCharValue sessionKeyData:[PGPCryptoUtils randomData:32] sessionKeyAlgorithm:PGPSymmetricAES256 error:&verErr],
                       @"PKESK encrypt must reject invalid version %@", badVer);
        XCTAssertNotNil(verErr);
    }
}

- (void)testHardeningConsolidationAndUBSanFixes {
    NSError *err = nil;

    // 1. PGPPacketHeader: 5-octet length with high bit set (0xED) must not sign-extend or trigger signed-shift UB.
    const uint8_t highLenBytes[5] = {0xFF, 0xED, 0x00, 0x00, 0x01};
    NSUInteger parsedLen = 0;
    UInt8 consumed = 0;
    BOOL isPartial = NO;
    [PGPPacketHeader getLengthFromNewFormatOctets:[NSData dataWithBytes:highLenBytes length:5]
                                       bodyLength:&parsedLen
                                       bytesCount:&consumed
                                        isPartial:&isPartial];
    XCTAssertEqual(consumed, (UInt8)5);
    XCTAssertEqual(parsedLen, (NSUInteger)0xED000001UL);
    XCTAssertFalse(isPartial);

    // 2. PGPPKCSEme decodeMessage: handles empty, 1-byte, 2-byte, and missing-0x00 inputs safely without UB/underflow.
    for (NSData *badEme in @[
        [NSData data],
        [NSData dataWithBytes:(const uint8_t[]){0x00} length:1],
        [NSData dataWithBytes:(const uint8_t[]){0x00, 0x02} length:2],
        [NSData dataWithBytes:(const uint8_t[]){0x00, 0x02, 0xFF, 0xFE, 0xFD} length:5]
    ]) {
        NSError *emeErr = nil;
        XCTAssertNil([PGPPKCSEme decodeMessage:badEme error:&emeErr]);
        XCTAssertNotNil(emeErr);
    }

    // 3. PGPArmor rejects custom header keys with leading or trailing whitespace.
    NSString *armoredWs = [PGPArmor armored:[@"abc" dataUsingEncoding:NSUTF8StringEncoding]
                                         as:PGPArmorMessage
                                       part:NSUIntegerMax
                                         of:NSUIntegerMax
                                    headers:@{ @" Comment ": @"bad", @"Author ": @"bad2", @"Valid": @"ok" }
                                    options:PGPArmorOptionOmitChecksum];
    XCTAssertTrue([armoredWs containsString:@"Valid: ok\n"]);
    XCTAssertFalse([armoredWs containsString:@"Comment"]);
    XCTAssertFalse([armoredWs containsString:@"Author"]);

    // 4. Passphrase-protected classic RSA key signing with passphrase:nil returns PGPErrorPassphraseRequired,
    // and generated RSA secret keys satisfy p < q for GnuPG/libgcrypt interop (RFC 4880/9580 §5.5.3).
    PGPKeyGenerator *rsaGen = [[PGPKeyGenerator alloc] initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:2048 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
    PGPKey *lockedRsa = [rsaGen generateFor:@"LockedRSA <lr@x>" passphrase:@"secret"];
    XCTAssertNotNil(lockedRsa);
    PGPSecretKeyPacket *rsaPrimSec = (PGPSecretKeyPacket *)lockedRsa.secretKey.primaryKeyPacket;
    PGPSecretKeyPacket *rsaSubSec = (PGPSecretKeyPacket *)lockedRsa.secretKey.subKeys.firstObject.primaryKeyPacket;
    for (PGPSecretKeyPacket *skp in @[rsaPrimSec, rsaSubSec]) {
        NSData *pData = [skp secretMPI:PGPMPIdentifierP].bodyData;
        NSData *qData = [skp secretMPI:PGPMPIdentifierQ].bodyData;
        NSData *uData = [skp secretMPI:PGPMPIdentifierU].bodyData;
        XCTAssertTrue(pData.length > 0 && qData.length > 0 && uData.length > 0);
        BOOL pLessThanQ = (pData.length < qData.length) ||
                          (pData.length == qData.length && memcmp(pData.bytes, qData.bytes, pData.length) < 0);
        XCTAssertTrue(pLessThanQ, @"OpenPGP RSA secret key must satisfy p < q for GnuPG/libgcrypt interop");
    }
    PGPSignaturePacket *rsaSig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    err = nil;
    XCTAssertFalse([rsaSig signData:[@"hi" dataUsingEncoding:NSUTF8StringEncoding] withKey:lockedRsa subKey:nil passphrase:nil userID:nil error:&err]);
    XCTAssertEqual(err.code, PGPErrorPassphraseRequired);

    // 5. Consolidated v6 authorization gate rejects unbound key packet passed directly to verifyData:publicKey:signingKeyPacket:.
    PGPKey *kA = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"A <a@x>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    PGPKey *kB = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519 userID:@"B <b@x>" hashAlgorithm:PGPHashSHA256 passphrase:nil error:&err];
    XCTAssertNotNil(kA);
    XCTAssertNotNil(kB);
    NSData *doc = [@"unbound-key-test" dataUsingEncoding:NSUTF8StringEncoding];
    PGPSignaturePacket *sigByB = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    sigByB.version = 6;
    XCTAssertTrue([sigByB signData:doc withKey:kB subKey:nil passphrase:nil userID:nil error:&err]);
    // Strip issuer fingerprint so only the direct signingKeyPacket check guards against passing kB's packet with kA's cert.
    PGPPublicKeyPacket *pubB = (PGPPublicKeyPacket *)kB.publicKey.primaryKeyPacket;
    PGPSecretKeyPacket *secB = (PGPSecretKeyPacket *)kB.secretKey.primaryKeyPacket;
    PGPSignaturePacket *issuerlessByB = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    issuerlessByB.version = 6;
    issuerlessByB.publicKeyAlgorithm = pubB.publicKeyAlgorithm;
    issuerlessByB.saltData = [PGPCryptoUtils randomData:16];
    issuerlessByB.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:[NSDate date]]];
    NSData *toSign = [issuerlessByB buildPGCDataToSignForType:PGPSignatureBinaryDocument inputData:doc primaryKeyPacket:pubB subKeyPacket:nil userID:nil error:&err];
    NSData *dig = [issuerlessByB computePGCDigestForDataToSign:toSign];
    issuerlessByB.signedHashValueData = [dig subdataWithRange:NSMakeRange(0, 2)];
    issuerlessByB.rawSignatureData = [PGPPQCSignatures signDataDigest:dig secretKeyData:secB.rawSecretKeyData algorithm:secB.publicKeyAlgorithm error:&err];
    err = nil;
    XCTAssertFalse([issuerlessByB verifyData:doc publicKey:kA signingKeyPacket:pubB userID:nil error:&err],
                   @"consolidated gate must reject an unbound v6 key packet that does not belong to publicKey");
}

- (void)testExpiredKeyHistoricalSignaturesMatchGnuPGPolicy {
    NSError *err = nil;
    PGPKey *baseV6 = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519
                                                         mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519
                                                                 userID:@"HistExp <he@example.com>"
                                                          hashAlgorithm:PGPHashSHA256
                                                             passphrase:nil
                                                                  error:&err];
    XCTAssertNotNil(baseV6);

    // Build a v6 primary key created in 2020 that expired 100 seconds later.
    NSDate *t0 = [NSDate dateWithTimeIntervalSince1970:1600000000];
    NSDate *tBeforeExpiry = [t0 dateByAddingTimeInterval:50];
    NSDate *tAfterExpiry = [t0 dateByAddingTimeInterval:200];

    PGPPublicKeyPacket *expPrimPub = [(PGPPublicKeyPacket *)baseV6.publicKey.primaryKeyPacket copy];
    expPrimPub.createDate = t0;
    PGPSecretKeyPacket *expPrimSec = [(PGPSecretKeyPacket *)baseV6.secretKey.primaryKeyPacket copy];
    expPrimSec.createDate = t0;
    PGPKey *expTemp = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[expPrimSec]]
                                              publicKey:[[PGPPartialKey alloc] initWithPackets:@[expPrimPub]]];
    PGPSignaturePacket *expDK = [PGPSignaturePacket signaturePacket:PGPSignatureDirectlyOnKey hashAlgorithm:PGPHashSHA256];
    expDK.version = 6;
    expDK.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:t0],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowCertifyOtherKeys), @(PGPSignatureFlagAllowSignData)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyExpirationTime andValue:@(100)],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[expPrimPub.fingerprint exportFingerprintSubpacketData]]
    ];
    XCTAssertTrue([expDK signData:nil withKey:expTemp subKey:nil passphrase:nil userID:nil error:&err]);
    PGPKey *expiredPrimaryKey = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[expPrimSec, expDK]]
                                                        publicKey:[[PGPPartialKey alloc] initWithPackets:@[expPrimPub, expDK]]];

    // 1. New signing with the expired key must still be refused (matches GnuPG).
    XCTAssertNil(expiredPrimaryKey.secretKey.signingKeyPacket, @"expired v6 key must not be used to create new signatures");

    // 2. Historical signature created BEFORE primary key expiration MUST verify (matches GnuPG EXPKEYSIG+VALIDSIG).
    NSData *doc = [@"historical-signed-document" dataUsingEncoding:NSUTF8StringEncoding];
    PGPSignaturePacket *histPrimSig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    histPrimSig.version = 6;
    histPrimSig.publicKeyAlgorithm = expPrimPub.publicKeyAlgorithm;
    histPrimSig.saltData = [PGPCryptoUtils randomData:16];
    histPrimSig.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:tBeforeExpiry],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[expPrimPub.fingerprint exportFingerprintSubpacketData]]
    ];
    NSData *hToSign = [histPrimSig buildPGCDataToSignForType:PGPSignatureBinaryDocument inputData:doc primaryKeyPacket:expPrimPub subKeyPacket:nil userID:nil error:&err];
    NSData *hDig = [histPrimSig computePGCDigestForDataToSign:hToSign];
    histPrimSig.signedHashValueData = [hDig subdataWithRange:NSMakeRange(0, 2)];
    histPrimSig.rawSignatureData = [PGPPQCSignatures signDataDigest:hDig secretKeyData:expPrimSec.rawSecretKeyData algorithm:expPrimSec.publicKeyAlgorithm error:&err];
    XCTAssertTrue([ObjectivePGP verify:doc withSignature:[histPrimSig export:nil] usingKeys:@[expiredPrimaryKey] passphraseForKey:nil error:&err],
                  @"historical signature created before key expiration must verify (GnuPG policy): %@", err);
    XCTAssertTrue([histPrimSig verifyData:doc publicKey:expiredPrimaryKey signingKeyPacket:expPrimPub userID:nil error:&err]);

    // 3. Signature created AFTER primary key expiration MUST still be rejected.
    PGPSignaturePacket *postPrimSig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    postPrimSig.version = 6;
    postPrimSig.publicKeyAlgorithm = expPrimPub.publicKeyAlgorithm;
    postPrimSig.saltData = [PGPCryptoUtils randomData:16];
    postPrimSig.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:tAfterExpiry],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[expPrimPub.fingerprint exportFingerprintSubpacketData]]
    ];
    NSData *pToSign = [postPrimSig buildPGCDataToSignForType:PGPSignatureBinaryDocument inputData:doc primaryKeyPacket:expPrimPub subKeyPacket:nil userID:nil error:&err];
    NSData *pDig = [postPrimSig computePGCDigestForDataToSign:pToSign];
    postPrimSig.signedHashValueData = [pDig subdataWithRange:NSMakeRange(0, 2)];
    postPrimSig.rawSignatureData = [PGPPQCSignatures signDataDigest:pDig secretKeyData:expPrimSec.rawSecretKeyData algorithm:expPrimSec.publicKeyAlgorithm error:&err];
    XCTAssertFalse([ObjectivePGP verify:doc withSignature:[postPrimSig export:nil] usingKeys:@[expiredPrimaryKey] passphraseForKey:nil error:&err],
                   @"signature created after key expiration must be rejected");

    // 4. Historical signature whose OWN SignatureExpirationTime has passed MUST still be rejected.
    PGPSignaturePacket *expiredSelfSig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    expiredSelfSig.version = 6;
    expiredSelfSig.publicKeyAlgorithm = expPrimPub.publicKeyAlgorithm;
    expiredSelfSig.saltData = [PGPCryptoUtils randomData:16];
    expiredSelfSig.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:tBeforeExpiry],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureExpirationTime andValue:@(10)],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[expPrimPub.fingerprint exportFingerprintSubpacketData]]
    ];
    NSData *eToSign = [expiredSelfSig buildPGCDataToSignForType:PGPSignatureBinaryDocument inputData:doc primaryKeyPacket:expPrimPub subKeyPacket:nil userID:nil error:&err];
    NSData *eDig = [expiredSelfSig computePGCDigestForDataToSign:eToSign];
    expiredSelfSig.signedHashValueData = [eDig subdataWithRange:NSMakeRange(0, 2)];
    expiredSelfSig.rawSignatureData = [PGPPQCSignatures signDataDigest:eDig secretKeyData:expPrimSec.rawSecretKeyData algorithm:expPrimSec.publicKeyAlgorithm error:&err];
    XCTAssertFalse([ObjectivePGP verify:doc withSignature:[expiredSelfSig export:nil] usingKeys:@[expiredPrimaryKey] passphraseForKey:nil error:&err],
                   @"signature whose own SignatureExpirationTime has passed must be rejected");

    // 5. Historical v6 signing subkey signature created BEFORE subkey expiration MUST verify, while post-expiry MUST fail.
    NSData *subSecRaw = nil;
    NSData *subPubRaw = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519 secretKeyData:&subSecRaw error:&err];
    XCTAssertNotNil(subPubRaw);
    PGPPublicSubKeyPacket *expSubPub = [[PGPPublicSubKeyPacket alloc] init];
    expSubPub.version = 6; expSubPub.createDate = t0;
    expSubPub.publicKeyAlgorithm = PGPPublicKeyAlgorithmMLDSA65_Ed25519; expSubPub.rawPublicKeyData = subPubRaw;
    PGPPublicKeyPacket *basePrimPub = (PGPPublicKeyPacket *)baseV6.publicKey.primaryKeyPacket;
    PGPSignaturePacket *backSig = [PGPSignaturePacket signaturePacket:PGPSignaturePrimaryKeyBinding hashAlgorithm:PGPHashSHA256];
    backSig.version = 6; backSig.publicKeyAlgorithm = expSubPub.publicKeyAlgorithm; backSig.saltData = [PGPCryptoUtils randomData:16];
    backSig.hashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:t0]];
    NSData *bToSign = [backSig buildPGCDataToSignForType:PGPSignaturePrimaryKeyBinding inputData:nil primaryKeyPacket:basePrimPub subKeyPacket:expSubPub userID:nil error:&err];
    NSData *bDig = [backSig computePGCDigestForDataToSign:bToSign];
    backSig.signedHashValueData = [bDig subdataWithRange:NSMakeRange(0, 2)];
    backSig.rawSignatureData = [PGPPQCSignatures signDataDigest:bDig secretKeyData:subSecRaw algorithm:expSubPub.publicKeyAlgorithm error:&err];
    PGPSignaturePacket *subBind = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyBinding hashAlgorithm:PGPHashSHA256];
    subBind.version = 6; subBind.publicKeyAlgorithm = basePrimPub.publicKeyAlgorithm; subBind.saltData = [PGPCryptoUtils randomData:16];
    subBind.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:t0],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowSignData)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyExpirationTime andValue:@(100)],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[basePrimPub.fingerprint exportFingerprintSubpacketData]]
    ];
    subBind.unhashedSubpackets = @[[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeEmbeddedSignature andValue:[[PGPSignatureSubpacketEmbeddedSignature alloc] initWithSignature:backSig]]];
    NSData *sbToSign = [subBind buildPGCDataToSignForType:PGPSignatureSubkeyBinding inputData:nil primaryKeyPacket:basePrimPub subKeyPacket:expSubPub userID:nil error:&err];
    NSData *sbDig = [subBind computePGCDigestForDataToSign:sbToSign];
    subBind.signedHashValueData = [sbDig subdataWithRange:NSMakeRange(0, 2)];
    subBind.rawSignatureData = [PGPPQCSignatures signDataDigest:sbDig secretKeyData:((PGPSecretKeyPacket *)baseV6.secretKey.primaryKeyPacket).rawSecretKeyData algorithm:basePrimPub.publicKeyAlgorithm error:&err];
    NSMutableArray<PGPPacket *> *subCertPkts = [NSMutableArray arrayWithObject:basePrimPub];
    [subCertPkts addObjectsFromArray:baseV6.publicKey.directSignatures];
    [subCertPkts addObjectsFromArray:@[expSubPub, subBind]];
    PGPKey *certWithExpSub = [[PGPKey alloc] initWithSecretKey:nil publicKey:[[PGPPartialKey alloc] initWithPackets:subCertPkts]];

    PGPSignaturePacket *histSubSig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    histSubSig.version = 6; histSubSig.publicKeyAlgorithm = expSubPub.publicKeyAlgorithm; histSubSig.saltData = [PGPCryptoUtils randomData:16];
    histSubSig.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:tBeforeExpiry],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[expSubPub.fingerprint exportFingerprintSubpacketData]]
    ];
    NSData *hsToSign = [histSubSig buildPGCDataToSignForType:PGPSignatureBinaryDocument inputData:doc primaryKeyPacket:basePrimPub subKeyPacket:nil userID:nil error:&err];
    NSData *hsDig = [histSubSig computePGCDigestForDataToSign:hsToSign];
    histSubSig.signedHashValueData = [hsDig subdataWithRange:NSMakeRange(0, 2)];
    histSubSig.rawSignatureData = [PGPPQCSignatures signDataDigest:hsDig secretKeyData:subSecRaw algorithm:expSubPub.publicKeyAlgorithm error:&err];
    XCTAssertTrue([ObjectivePGP verify:doc withSignature:[histSubSig export:nil] usingKeys:@[certWithExpSub] passphraseForKey:nil error:&err],
                  @"historical signing subkey signature created before subkey expiration must verify: %@", err);

    PGPSignaturePacket *postSubSig = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:PGPHashSHA256];
    postSubSig.version = 6; postSubSig.publicKeyAlgorithm = expSubPub.publicKeyAlgorithm; postSubSig.saltData = [PGPCryptoUtils randomData:16];
    postSubSig.hashedSubpackets = @[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:tAfterExpiry],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[expSubPub.fingerprint exportFingerprintSubpacketData]]
    ];
    NSData *psToSign = [postSubSig buildPGCDataToSignForType:PGPSignatureBinaryDocument inputData:doc primaryKeyPacket:basePrimPub subKeyPacket:nil userID:nil error:&err];
    NSData *psDig = [postSubSig computePGCDigestForDataToSign:psToSign];
    postSubSig.signedHashValueData = [psDig subdataWithRange:NSMakeRange(0, 2)];
    postSubSig.rawSignatureData = [PGPPQCSignatures signDataDigest:psDig secretKeyData:subSecRaw algorithm:expSubPub.publicKeyAlgorithm error:&err];
    XCTAssertFalse([ObjectivePGP verify:doc withSignature:[postSubSig export:nil] usingKeys:@[certWithExpSub] passphraseForKey:nil error:&err],
                   @"signing subkey signature created after subkey expiration must be rejected");
}

@end
