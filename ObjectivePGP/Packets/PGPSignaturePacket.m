//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPSignaturePacket.h"
#import "PGPSignaturePacket+Private.h"
#import "PGPKey.h"
#import "PGPLiteralPacket.h"
#import "PGPMPI.h"
#import "PGPCryptoUtils.h"
#import "PGPPQCSignatures.h"
#import "PGPSecretKeyPacket+Private.h"
#import "PGPPublicKeyPacket+Private.h"
#import "PGPPKCSEmsa.h"
#import "PGPPartialKey.h"
#import "PGPPartialKey+Private.h"
#import "PGPSignatureSubpacketEmbeddedSignature.h"
#import "PGPPartialSubKey+Private.h"
#import "PGPPartialSubKey.h"
#import "PGPRSA.h"
#import "PGPDSA.h"
#import "PGPEC.h"
#import "PGPSecretKeyPacket.h"
#import "PGPSignatureSubpacket.h"
#import "PGPSignatureSubpacket+Private.h"
#import "PGPSignatureSubpacketHeader.h"
#import "PGPUser.h"
#import "PGPUserIDPacket.h"
#import "PGPS2K.h"
#import "PGPFoundation.h"
#import "NSMutableData+PGPUtils.h"
#import "NSArray+PGPUtils.h"
#import "NSData+PGPUtils.h"

#import "PGPLogging.h"
#import "PGPMacros+Private.h"

#import <openssl/bn.h>
#import <openssl/dsa.h>
#import <openssl/err.h>
#import <openssl/rsa.h>
#import <openssl/ssl.h>

NS_ASSUME_NONNULL_BEGIN

@interface PGPSignaturePacket ()

@property (nonatomic, copy, nullable) NSData *rawV6SignedPartData;
@property (nonatomic, strong, nullable) NSArray<PGPSignatureSubpacket *> *rawV6SignedSubpacketsRef;

- (instancetype)init NS_DESIGNATED_INITIALIZER;

@end

@implementation PGPSignaturePacket

- (BOOL)isValidPQCSubkeyBindingHash {
    return PGPRawHashAllowedForSignature(self.hashAlgoritm);
}

- (nullable NSData *)v6HashedIssuerFingerprint {
    return PGPSignatureHashedV6IssuerFingerprint(self);
}

static NSData * _Nullable PGPSignatureHashedV6IssuerFingerprint(PGPSignaturePacket *sig) {
    NSData *found = nil;
    for (PGPSignatureSubpacket *sp in sig.hashedSubpackets) {
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeIssuerFingerprint) {
            NSData *fp = PGPCast(sp.value, NSData);
            if ([fp isKindOfClass:NSData.class] && fp.length == 33 && ((const uint8_t *)fp.bytes)[0] == 0x06) {
                found = [fp subdataWithRange:NSMakeRange(1, 32)];
            } else {
                return nil;
            }
        }
    }
    return found;
}

static BOOL PGPSignatureIssuerFingerprintVersionValid(PGPSignaturePacket *sig) {
    NSArray<PGPSignatureSubpacket *> *source = (sig.version == 0x06) ? sig.hashedSubpackets : sig.subpackets;
    for (PGPSignatureSubpacket *sp in source) {
        if ((sp.type & 0x7F) != PGPSignatureSubpacketTypeIssuerFingerprint) {
            continue;
        }
        NSData *fp = PGPCast(sp.value, NSData);
        if (![fp isKindOfClass:NSData.class] || fp.length == 0) {
            return NO;
        }
        if (((const uint8_t *)fp.bytes)[0] != sig.version) {
            return NO;
        }
        if (sig.version == 0x04 && fp.length != 21) {
            return NO;
        }
        if (sig.version == 0x06 && fp.length != 33) {
            return NO;
        }
    }
    if (sig.version == 0x04) {
        // RFC 9580 §5.2.3.35: If both hashed Issuer Fingerprint (v4) and hashed Issuer Key ID
        // are present, the Key ID MUST match the low 64 bits of the fingerprint.
        NSData *hashedV4Fp = nil;
        PGPKeyID *hashedKeyID = nil;
        for (PGPSignatureSubpacket *sp in sig.hashedSubpackets) {
            PGPSignatureSubpacketType st = (PGPSignatureSubpacketType)(sp.type & 0x7F);
            if (st == PGPSignatureSubpacketTypeIssuerFingerprint) {
                NSData *fp = PGPCast(sp.value, NSData);
                if (fp.length == 21 && ((const uint8_t *)fp.bytes)[0] == 0x04) {
                    hashedV4Fp = fp;
                }
            } else if (st == PGPSignatureSubpacketTypeIssuerKeyID) {
                PGPKeyID *kid = PGPCast(sp.value, PGPKeyID);
                if (kid) {
                    hashedKeyID = kid;
                }
            }
        }
        if (hashedV4Fp && hashedKeyID) {
            PGPKeyID *fpKeyID = [[PGPKeyID alloc] initWithLongKey:[hashedV4Fp subdataWithRange:NSMakeRange(hashedV4Fp.length - 8, 8)]];
            if (!PGPEqualObjects(fpKeyID, hashedKeyID)) {
                return NO;
            }
        }
    }
    return YES;
}

static BOOL PGPSignatureHasHashedCreationTimeIfV6(PGPSignaturePacket *sig) {
    if (sig.version != 0x06) {
        return YES;
    }
    for (PGPSignatureSubpacket *sp in sig.hashedSubpackets) {
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeSignatureCreationTime && [sp.value isKindOfClass:NSDate.class]) {
            return YES;
        }
    }
    return NO;
}

static BOOL PGPSignatureHasUnknownCriticalHashedSubpacket(PGPSignaturePacket *sig) {
    for (PGPSignatureSubpacket *sp in sig.hashedSubpackets) {
        if (sp.isCritical && ![PGPSignatureSubpacket isSupportedCriticalSubpacketType:(PGPSignatureSubpacketType)(sp.type & 0x7F)]) {
            return YES;
        }
    }
    return NO;
}

static BOOL PGPAlgorithmIsRSAForSigning(PGPPublicKeyAlgorithm alg, UInt8 sigVersion) {
    if (sigVersion == 0x06) {
        return alg == PGPPublicKeyAlgorithmRSA;
    }
    return alg == PGPPublicKeyAlgorithmRSA ||
           alg == PGPPublicKeyAlgorithmRSASignOnly;
}

static BOOL PGPIsWeakPQCSubkeyBindingHash(PGPHashAlgorithm hashAlg) {
    return hashAlg == PGPHashMD5 || hashAlg == PGPHashSHA1 || hashAlg == PGPHashRIPEMD160 ||
           [PGPCryptoUtils hashSizeOfHashAlhorithm:hashAlg] == NSNotFound;
}

static BOOL PGPHashAllowedForSignature(PGPHashAlgorithm hashAlg, PGPPublicKeyAlgorithm pubAlg, UInt8 sigVersion) {
    if (PGPAlgorithmIsPQCSignature(pubAlg) || pubAlg == PGPPublicKeyAlgorithmEd25519) {
        return PGPRawHashAllowedForSignature(hashAlg);
    }
    if (pubAlg == PGPPublicKeyAlgorithmEd448) {
        NSUInteger hs = [PGPCryptoUtils hashSizeOfHashAlhorithm:hashAlg];
        return hs != NSNotFound && hs >= 64;
    }
    if (sigVersion == 0x06) {
        if (hashAlg == PGPHashMD5 || hashAlg == PGPHashSHA1 || hashAlg == PGPHashRIPEMD160) {
            return NO;
        }
        return [PGPCryptoUtils v6SaltSizeOfHashAlgorithm:hashAlg] > 0;
    }
    NSUInteger hs = (NSUInteger)[PGPCryptoUtils hashSizeOfHashAlhorithm:hashAlg];
    return hs != NSNotFound && hs >= 16;
}

- (nullable NSData *)buildHashInputForDataToSign:(NSData *)dataToSign {
    if (!dataToSign) {
        return nil;
    }
    NSData *signedPartData = [self buildSignedPart:self.hashedSubpackets];
    NSData *trailerData = [self calculateTrailerFor:signedPartData];
    if (!trailerData) {
        return nil;
    }
    NSMutableData *hashInput = [NSMutableData dataWithCapacity:self.saltData.length + dataToSign.length + signedPartData.length + trailerData.length];
    if (self.version == 0x06 && self.saltData) {
        [hashInput appendData:self.saltData];
    }
    [hashInput appendData:dataToSign];
    [hashInput appendData:signedPartData];
    [hashInput appendData:trailerData];
    return hashInput;
}

- (BOOL)verifyCryptographicSignatureWithHashInput:(NSData *)toHashData digest:(NSData *)hashedData publicKeyPacket:(PGPPublicKeyPacket *)signingKeyPacket error:(NSError * __autoreleasing _Nullable *)error {
    if (!toHashData || !hashedData || hashedData.length < 2 || !PGPEqualObjects(self.signedHashValueData, [hashedData subdataWithRange:NSMakeRange(0, 2)])) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Verification failed. Signature hash validation failed." }];
        }
        return NO;
    }

    PGPPublicKeyAlgorithm alg = signingKeyPacket.publicKeyAlgorithm;
    if ([PGPPQCSignatures supportsAlgorithm:alg]) {
        if (!self.rawSignatureData || !signingKeyPacket.rawPublicKeyData) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Missing signature or public key material." }];
            }
            return NO;
        }
        BOOL ok = [PGPPQCSignatures verifyDataDigest:hashedData signatureData:self.rawSignatureData publicKeyData:signingKeyPacket.rawPublicKeyData algorithm:alg];
        if (!ok && error && !*error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Signature verification failed." }];
        }
        return ok;
    }

    switch (alg) {
        case PGPPublicKeyAlgorithmRSA:
        case PGPPublicKeyAlgorithmRSASignOnly: {
            let signatureMPI = [self signatureMPI:PGPMPIdentifierN] ?: [self signatureMPI:PGPMPIdentifierM];
            let _Nullable encryptedEmData = [signatureMPI bodyData];
            let _Nullable decryptedEmData = [PGPRSA publicDecrypt:encryptedEmData withPublicKeyPacket:signingKeyPacket];
            let keySize = ([signingKeyPacket publicMPI:PGPMPIdentifierN].bigNum.bitsCount + 7) / 8;
            let emData = [PGPPKCSEmsa encode:self.hashAlgoritm message:toHashData encodedMessageLength:keySize error:error];
            if (!emData || !decryptedEmData || !PGPEqualObjects(emData, decryptedEmData)) {
                if (error && !*error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"em hash dont match" }];
                }
                return NO;
            }
            return YES;
        }
        case PGPPublicKeyAlgorithmDSA:
            return [PGPDSA verify:hashedData signature:self withPublicKeyPacket:signingKeyPacket error:error];
        case PGPPublicKeyAlgorithmECDSA:
        case PGPPublicKeyAlgorithmEdDSA: {
            let isValid = [PGPEC verify:toHashData signature:self withPublicKeyPacket:signingKeyPacket withHashAlgorithm:self.hashAlgoritm];
            if (!isValid && error && !*error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Invalid EC signature" }];
            }
            return isValid;
        }
        default:
            PGPLogWarning(@"Algorithm %@ is not supported.", @(alg));
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Signature algorithm is not supported." }];
            }
            return NO;
    }
}

- (BOOL)verifyPGCKeySignatureWithToSignData:(NSData *)toSignData primaryKeyPacket:(PGPPublicKeyPacket *)primaryPacket {
    if (!toSignData || !primaryPacket || self.publicKeyAlgorithm != primaryPacket.publicKeyAlgorithm || !PGPHashAllowedForSignature(self.hashAlgoritm, self.publicKeyAlgorithm, self.version) || !PGPSignatureIssuerFingerprintVersionValid(self) || PGPSignatureHasUnknownCriticalHashedSubpacket(self) || !PGPSignatureHasHashedCreationTimeIfV6(self)) {
        return NO;
    }
    if (self.version == 0x06) {
        NSData *issuerFp = PGPSignatureHashedV6IssuerFingerprint(self);
        if (issuerFp && !PGPEqualObjects(issuerFp, primaryPacket.fingerprint.hashedData)) {
            return NO;
        }
    }
    NSData *toHash = [self buildHashInputForDataToSign:toSignData];
    NSData *dataDigest = toHash ? [toHash pgp_HashedWithAlgorithm:self.hashAlgoritm] : nil;
    return [self verifyCryptographicSignatureWithHashInput:toHash digest:dataDigest publicKeyPacket:primaryPacket error:nil];
}

- (BOOL)verifyKeyBindingSignatureWithPrimaryKeyPacket:(PGPPublicKeyPacket *)primaryPacket subKeyPacket:(PGPPublicKeyPacket *)subKeyPacket {
    if (self.type != PGPSignatureSubkeyBinding || !primaryPacket || !subKeyPacket || primaryPacket.version != subKeyPacket.version || self.version != primaryPacket.version) {
        return NO;
    }
    if ((PGPAlgorithmIsPQC(primaryPacket.publicKeyAlgorithm) || PGPAlgorithmIsPQC(subKeyPacket.publicKeyAlgorithm)) &&
        PGPIsWeakPQCSubkeyBindingHash(self.hashAlgoritm)) {
        return NO;
    }
    NSData *toSignData = [self buildPGCDataToSignForType:PGPSignatureSubkeyBinding inputData:nil primaryKeyPacket:primaryPacket subKeyPacket:subKeyPacket userID:nil error:nil];
    return [self verifyPGCKeySignatureWithToSignData:toSignData primaryKeyPacket:primaryPacket];
}

- (BOOL)verifySubkeyRevocationSignatureWithPrimaryKeyPacket:(PGPPublicKeyPacket *)primaryPacket subKeyPacket:(PGPPublicKeyPacket *)subKeyPacket {
    if (self.type != PGPSignatureSubkeyRevocation || !primaryPacket || !subKeyPacket || primaryPacket.version != subKeyPacket.version || self.version != primaryPacket.version) {
        return NO;
    }
    NSData *toSignData = [self buildPGCDataToSignForType:PGPSignatureSubkeyRevocation inputData:nil primaryKeyPacket:primaryPacket subKeyPacket:subKeyPacket userID:nil error:nil];
    return [self verifyPGCKeySignatureWithToSignData:toSignData primaryKeyPacket:primaryPacket];
}

- (BOOL)verifyPrimaryKeyRevocationSignatureWithPrimaryKeyPacket:(PGPPublicKeyPacket *)primaryPacket {
    if (self.type != PGPSignatureKeyRevocation || !primaryPacket || self.version != primaryPacket.version) {
        return NO;
    }
    NSData *toSignData = [self buildPGCDataToSignForType:PGPSignatureKeyRevocation inputData:nil primaryKeyPacket:primaryPacket subKeyPacket:nil userID:nil error:nil];
    return [self verifyPGCKeySignatureWithToSignData:toSignData primaryKeyPacket:primaryPacket];
}

- (BOOL)verifyDirectKeySignatureWithPrimaryKeyPacket:(PGPPublicKeyPacket *)primaryPacket {
    if (self.type != PGPSignatureDirectlyOnKey || !primaryPacket || self.version != primaryPacket.version) {
        return NO;
    }
    NSData *toSignData = [self buildPGCDataToSignForType:PGPSignatureDirectlyOnKey inputData:nil primaryKeyPacket:primaryPacket subKeyPacket:nil userID:nil error:nil];
    return [self verifyPGCKeySignatureWithToSignData:toSignData primaryKeyPacket:primaryPacket];
}

- (BOOL)verifyUserIDCertificationWithPrimaryKeyPacket:(PGPPublicKeyPacket *)primaryPacket userID:(NSString *)userID {
    if (self.type < PGPSignatureGenericCertificationUserIDandPublicKey || self.type > PGPSignaturePositiveCertificationUserIDandPublicKey || !primaryPacket || self.version != primaryPacket.version) {
        return NO;
    }
    NSData *toSignData = [self buildPGCDataToSignForType:self.type inputData:nil primaryKeyPacket:primaryPacket subKeyPacket:nil userID:userID error:nil];
    return [self verifyPGCKeySignatureWithToSignData:toSignData primaryKeyPacket:primaryPacket];
}


static NSArray<PGPSignatureSubpacket *> * _Nullable PGPStrictParseV6SubpacketArray(NSData *data) {
    NSMutableArray<PGPSignatureSubpacket *> *out = [NSMutableArray array];
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    NSUInteger pos = 0;
    while (pos < data.length) {
        if (data.length - pos < 2) { return nil; }
        uint8_t first = bytes[pos];
        NSUInteger hdrLen = 0;
        uint64_t fullLength = 0;
        if (first < 192) {
            hdrLen = 2;
            fullLength = first;
        } else if (first < 255) {
            if (data.length - pos < 3) { return nil; }
            hdrLen = 3;
            fullLength = (uint64_t)((first - 192) * 256 + bytes[pos + 1] + 192);
        } else {
            if (data.length - pos < 6) { return nil; }
            hdrLen = 6;
            uint32_t be = 0;
            memcpy(&be, bytes + pos + 1, 4);
            fullLength = CFSwapInt32BigToHost(be);
        }
        if (fullLength < 1 || fullLength - 1 > data.length - pos - hdrLen) { return nil; }
        NSUInteger bodyLength = (NSUInteger)fullLength - 1;
        NSUInteger step = (hdrLen - 1) + (NSUInteger)fullLength;
        PGPSignatureSubpacketHeader *hdr = [[PGPSignatureSubpacketHeader alloc] init];
        hdr.type = (PGPSignatureSubpacketType)bytes[pos + hdrLen - 1];
        hdr.headerLength = hdrLen;
        hdr.bodyLength = bodyLength;
        NSData *subBody = [data subdataWithRange:NSMakeRange(pos + hdrLen, bodyLength)];
        PGPSignatureSubpacket *sp = [[PGPSignatureSubpacket alloc] initWithHeader:hdr body:subBody];
        if (!sp || sp.length != step) { return nil; }
        [out addObject:sp];
        pos += step;
    }
    return pos == data.length ? out : nil;
}

- (void)setHashedSubpackets:(NSArray<PGPSignatureSubpacket *> *)hashedSubpackets {
    _hashedSubpackets = [hashedSubpackets copy];
    self.rawV6SignedPartData = nil;
    self.rawV6SignedSubpacketsRef = nil;
}

static BOOL PGPRawHashAllowedForSignature(PGPHashAlgorithm hashAlg) {
    if (hashAlg == PGPHashMD5 || hashAlg == PGPHashSHA1 || hashAlg == PGPHashRIPEMD160) {
        return NO;
    }
    NSUInteger hs = (NSUInteger)[PGPCryptoUtils hashSizeOfHashAlhorithm:hashAlg];
    return hs != NSNotFound && hs >= 32;
}

static NSData *PGPSubpacketsWithVersionLength(NSArray *subpackets, UInt8 version) {
    NSData *v4Collection = [PGPSignaturePacket buildSubpacketsCollectionData:subpackets];
    NSData *rawBody = v4Collection.length >= 2 ? [v4Collection subdataWithRange:NSMakeRange(2, v4Collection.length - 2)] : [NSData data];
    if (version == 0x06) {
        NSMutableData *out = [NSMutableData dataWithCapacity:4 + rawBody.length];
        uint32_t lenBE = CFSwapInt32HostToBig((uint32_t)rawBody.length);
        [out appendBytes:&lenBE length:4];
        [out appendData:rawBody];
        return out;
    }
    return v4Collection;
}


- (instancetype)init {
    if (self = [super init]) {
        _version = 0x04;
        _type = PGPSignatureUnknown;
        _hashAlgoritm = PGPHashUnknown;
        _hashedSubpackets = [NSArray<PGPSignatureSubpacket *> array];
        _unhashedSubpackets = [NSArray<PGPSignatureSubpacket *> array];
        _signatureMPIs = [NSArray<PGPMPI *> array];
    }
    return self;
}

+ (PGPSignaturePacket *)signaturePacket:(PGPSignatureType)type hashAlgorithm:(PGPHashAlgorithm)hashAlgorithm {
    let signaturePacket = [[PGPSignaturePacket alloc] init];
    signaturePacket.type = type;
    signaturePacket.hashAlgoritm = hashAlgorithm;
    return signaturePacket;
}

- (PGPPacketTag)tag {
    return PGPSignaturePacketTag;
}

+ (NSUInteger)fixedSignatureLengthForAlgorithm:(PGPPublicKeyAlgorithm)alg {
    switch (alg) {
        case PGPPublicKeyAlgorithmEd25519:
            return 64;
        case PGPPublicKeyAlgorithmEd448:
            return 114;
        case PGPPublicKeyAlgorithmMLDSA65_Ed25519:
            return 3373;
        case PGPPublicKeyAlgorithmMLDSA87_Ed448:
            return 4741;
        case PGPPublicKeyAlgorithmSLHDSA128s:
            return 7856;
        case PGPPublicKeyAlgorithmSLHDSA128f:
            return 17088;
        case PGPPublicKeyAlgorithmSLHDSA256s:
            return 29792;
        default:
            return 0;
    }
}

#pragma mark - isEqual

- (BOOL)isEqual:(id)other {
    if (self == other) { return YES; }
    if ([super isEqual:other] && [other isKindOfClass:self.class]) {
        return [self isEqualToSignaturePacket:other];
    }
    return NO;
}

- (BOOL)isEqualToSignaturePacket:(PGPSignaturePacket *)packet {
    return self.version == packet.version &&
            self.type == packet.type &&
            self.publicKeyAlgorithm == packet.publicKeyAlgorithm &&
            self.hashAlgoritm == packet.hashAlgoritm &&
            PGPEqualObjects(self.signedHashValueData, packet.signedHashValueData) &&
            PGPEqualObjects(self.signatureMPIs, packet.signatureMPIs) &&
            PGPEqualObjects(self.hashedSubpackets, packet.hashedSubpackets) &&
            PGPEqualObjects(self.unhashedSubpackets, packet.unhashedSubpackets) &&
            PGPEqualObjects(self.rawSignatureData, packet.rawSignatureData) &&
            PGPEqualObjects(self.saltData, packet.saltData);
}

- (NSUInteger)hash __attribute__((no_sanitize("unsigned-integer-overflow"))) {
    NSUInteger prime = 31;
    NSUInteger result = [super hash];
    result = prime * result + self.version;
    result = prime * result + self.type;
    result = prime * result + self.publicKeyAlgorithm;
    result = prime * result + self.hashAlgoritm;
    result = prime * result + self.signedHashValueData.hash;
    result = prime * result + self.signatureMPIs.hash;
    result = prime * result + self.hashedSubpackets.hash;
    result = prime * result + self.unhashedSubpackets.hash;
    result = prime * result + self.rawSignatureData.hash;
    result = prime * result + self.saltData.hash;
    return result;
}

#pragma mark - NSCopying

- (instancetype)copyWithZone:(nullable NSZone *)zone {
    let duplicate = PGPCast([super copyWithZone:zone], PGPSignaturePacket);
    PGPAssertClass(duplicate, PGPSignaturePacket)
    duplicate.version = self.version;
    duplicate.type = self.type;
    duplicate.publicKeyAlgorithm = self.publicKeyAlgorithm;
    duplicate.hashAlgoritm = self.hashAlgoritm;
    duplicate.signedHashValueData = self.signedHashValueData;
    duplicate.signatureMPIs = [[NSArray alloc] initWithArray:self.signatureMPIs ?: @[] copyItems:YES];
    duplicate.hashedSubpackets = [[NSArray alloc] initWithArray:self.hashedSubpackets ?: @[] copyItems:YES];
    duplicate.unhashedSubpackets = [[NSArray alloc] initWithArray:self.unhashedSubpackets ?: @[] copyItems:YES];
    duplicate.rawSignatureData = self.rawSignatureData;
    duplicate.saltData = self.saltData;
    if (self.rawV6SignedPartData && self.hashedSubpackets == self.rawV6SignedSubpacketsRef) {
        duplicate.rawV6SignedPartData = self.rawV6SignedPartData;
        duplicate.rawV6SignedSubpacketsRef = duplicate.hashedSubpackets;
    }
    return duplicate;
}

#pragma mark - Helper properties

static PGPKeyID * _Nullable PGPKeyIDFromFingerprintSubpacket(PGPSignatureSubpacket * _Nullable fpSubpacket) {
    NSData *fpData = PGPCast(fpSubpacket.value, NSData);
    if (!fpData || fpData.length < 9) {
        return nil;
    }
    const uint8_t *bytes = (const uint8_t *)fpData.bytes;
    if (bytes[0] == 0x06) {
        if (fpData.length != 33) {
            return nil;
        }
        return [[PGPKeyID alloc] initWithLongKey:[fpData subdataWithRange:NSMakeRange(1, 8)]];
    }
    if (bytes[0] == 0x04) {
        if (fpData.length != 21) {
            return nil;
        }
        return [[PGPKeyID alloc] initWithLongKey:[fpData subdataWithRange:NSMakeRange(fpData.length - 8, 8)]];
    }
    return nil;
}

- (nullable PGPKeyID *)issuerKeyID {
    if (self.version == 0x06) {
        // RFC 9580 §5.2.3.35 & §5.2.3.1: v6 Issuer Fingerprint MUST be in hashedSubpackets; last wins.
        // RFC 9580 §5.2.3.12 forbids Issuer Key ID in v6 signatures.
        NSData *fp = PGPSignatureHashedV6IssuerFingerprint(self);
        return fp ? [[PGPKeyID alloc] initWithLongKey:[fp subdataWithRange:NSMakeRange(0, 8)]] : nil;
    }
    // RFC 9580 §5.2.3.1 & §5.2.3.35: Prefer hashed Issuer Fingerprint / Issuer Key ID over unhashed; last wins.
    PGPKeyID *hashedFpKeyID = nil;
    PGPKeyID *hashedIssuerKeyID = nil;
    for (PGPSignatureSubpacket *sp in self.hashedSubpackets) {
        PGPSignatureSubpacketType st = (PGPSignatureSubpacketType)(sp.type & 0x7F);
        if (st == PGPSignatureSubpacketTypeIssuerFingerprint) {
            PGPKeyID *kid = PGPKeyIDFromFingerprintSubpacket(sp);
            if (kid) { hashedFpKeyID = kid; }
        } else if (st == PGPSignatureSubpacketTypeIssuerKeyID) {
            PGPKeyID *kid = PGPCast(sp.value, PGPKeyID);
            if (kid) { hashedIssuerKeyID = kid; }
        }
    }
    if (hashedFpKeyID) { return hashedFpKeyID; }
    if (hashedIssuerKeyID) { return hashedIssuerKeyID; }

    PGPKeyID *unhashedFpKeyID = nil;
    PGPKeyID *unhashedIssuerKeyID = nil;
    for (PGPSignatureSubpacket *sp in self.unhashedSubpackets) {
        PGPSignatureSubpacketType st = (PGPSignatureSubpacketType)(sp.type & 0x7F);
        if (st == PGPSignatureSubpacketTypeIssuerFingerprint) {
            PGPKeyID *kid = PGPKeyIDFromFingerprintSubpacket(sp);
            if (kid) { unhashedFpKeyID = kid; }
        } else if (st == PGPSignatureSubpacketTypeIssuerKeyID) {
            PGPKeyID *kid = PGPCast(sp.value, PGPKeyID);
            if (kid) { unhashedIssuerKeyID = kid; }
        }
    }
    return unhashedFpKeyID ?: unhashedIssuerKeyID;
}

- (NSArray<PGPSignatureSubpacket *> *)subpackets {
    return [self.hashedSubpackets arrayByAddingObjectsFromArray:self.unhashedSubpackets ?: @[]];
}

- (NSArray<PGPSignatureSubpacket *> *)subpacketsOfType:(PGPSignatureSubpacketType)type {
    let filteredSubpackets = [NSMutableArray<PGPSignatureSubpacket *> array];
    for (PGPSignatureSubpacket *subPacket in self.subpackets) {
        if ((subPacket.type & 0x7F) == type) {
            [filteredSubpackets addObject:subPacket];
        }
    }
    return filteredSubpackets;
}

// Signature expiration date.
// Note: this is not a key expiration date.
- (nullable NSDate *)expirationDate {
    let _Nullable creationDate = self.creationDate;
    if (!creationDate) {
        return nil;
    }

    PGPSignatureSubpacket *validityPeriodSubpacket = nil;
    for (PGPSignatureSubpacket *sp in self.hashedSubpackets) {
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeSignatureExpirationTime) {
            validityPeriodSubpacket = sp;
        }
    }
    let _Nullable validityPeriod = PGPCast(validityPeriodSubpacket.value, NSNumber);
    if (!validityPeriod || validityPeriod.unsignedIntegerValue == 0) {
        return nil;
    }

    return [creationDate dateByAddingTimeInterval:(NSTimeInterval)validityPeriod.unsignedIntegerValue];
}

- (NSTimeInterval)keyExpirationTimeInterval {
  PGPSignatureSubpacket *foundExpiry = nil;
  for (PGPSignatureSubpacket *sp in self.hashedSubpackets) {
      if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeKeyExpirationTime) {
          foundExpiry = sp;
      }
  }
  let _Nullable validityPeriodSubpacket = foundExpiry;
  let _Nullable validityPeriod = PGPCast(validityPeriodSubpacket.value, NSNumber);
  if (!validityPeriod || validityPeriod.unsignedIntegerValue == 0) {
    return (NSTimeInterval)NSNotFound;
  }

  return validityPeriod.doubleValue;
}

/// Checks signature expiration. NOT key expiration.
- (BOOL)isExpired {
    // is no expiration date then signature never expires
    let _Nullable expirationDate = self.expirationDate;
    if (!expirationDate) {
        return NO;
    }

    if ([expirationDate compare:NSDate.date] == NSOrderedAscending) {
        return YES;
    }
    return NO;
}

- (nullable NSDate *)creationDate {
    PGPSignatureSubpacket *found = nil;
    for (PGPSignatureSubpacket *sp in self.hashedSubpackets) {
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeSignatureCreationTime) {
            found = sp;
        }
    }
    return PGPCast(found.value, NSDate);
}

- (BOOL)isPrimaryUserID {
    PGPSignatureSubpacket *found = nil;
    for (PGPSignatureSubpacket *sp in self.hashedSubpackets) {
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypePrimaryUserID) {
            found = sp;
        }
    }
    return PGPCast(found.value, NSNumber).boolValue;
}

static PGPSignatureSubpacket * _Nullable PGPKeyFlagsSubpacketForSignature(PGPSignaturePacket *sig) {
    PGPSignatureSubpacket *found = nil;
    for (PGPSignatureSubpacket *sp in sig.hashedSubpackets) {
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeKeyFlags) {
            found = sp;
        }
    }
    return found;
}

- (BOOL)canBeUsedToSign {
    BOOL result = PGPAlgorithmSupportsSigning(self.publicKeyAlgorithm);

    if (result) {
        PGPSignatureSubpacket * _Nullable subpacket = PGPKeyFlagsSubpacketForSignature(self);
        NSArray<NSNumber *> * _Nullable flags = PGPCast(subpacket.value, NSArray);
        if ([flags containsObject:@(PGPSignatureFlagAllowSignData)]) {
            return YES;
        }
    }
    return NO;
}

- (BOOL)canBeUsedToEncrypt {
    BOOL result = NO;
    PGPSignatureSubpacket * _Nullable subpacket = PGPKeyFlagsSubpacketForSignature(self);
    if (subpacket != nil) {
      // Check if subpackets allows for encryption
      NSArray<NSNumber *> * _Nullable subpacketFlags = PGPCast(subpacket.value, NSArray);
      if ([subpacketFlags containsObject:@(PGPSignatureFlagAllowEncryptStorage)] || [subpacketFlags containsObject:@(PGPSignatureFlagAllowEncryptCommunications)]) {
          result = YES;
      }
    } else {
      switch (self.publicKeyAlgorithm) {
          case PGPPublicKeyAlgorithmRSA:
          case PGPPublicKeyAlgorithmRSAEncryptOnly:
          case PGPPublicKeyAlgorithmElgamal:
          case PGPPublicKeyAlgorithmECDH:
          case PGPPublicKeyAlgorithmX25519:
          case PGPPublicKeyAlgorithmX448:
          case PGPPublicKeyAlgorithmMLKEM768_X25519:
          case PGPPublicKeyAlgorithmMLKEM1024_X448:
              result = YES;
              break;
          default:
              result = NO;
              break;
      }
    }

    return result;
}

- (NSString *)description {
    return [NSString stringWithFormat:@"%@, issuerKeyID: %@, canBeUsedToSign: %@, canBeUsedToEncrypt: %@", super.description, self.issuerKeyID,  @(self.canBeUsedToSign), @(self.canBeUsedToEncrypt)];
}

- (nullable PGPMPI *)signatureMPI:(NSString *)identifier {
    for (PGPMPI *mpi in self.signatureMPIs) {
        if (PGPEqualObjects(mpi.identifier, identifier)) {
            return mpi;
        }
    }

    return nil;
}

#pragma mark - Build packet

- (nullable NSData *)export:(NSError * __autoreleasing _Nullable *)error {
    NSData *body = [self buildFullSignatureBodyData];
    if (!body) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Cannot export incomplete signature packet"}];
        }
        return nil;
    }
    return [PGPPacket buildPacketOfType:self.tag withBody:^NSData * {
        return body;
    }];
}

- (NSData *)buildSignedPart:(NSArray *)hashedSubpackets {
    if (self.version == 0x06 && hashedSubpackets == self.hashedSubpackets && self.rawV6SignedPartData && self.hashedSubpackets == self.rawV6SignedSubpacketsRef) {
        uint8_t hdr[4] = {0x06, (uint8_t)self.type, (uint8_t)self.publicKeyAlgorithm, (uint8_t)self.hashAlgoritm};
        if (self.rawV6SignedPartData.length >= 8 && memcmp(self.rawV6SignedPartData.bytes, hdr, 4) == 0) {
            BOOL bodiesIntact = YES;
            for (PGPSignatureSubpacket *sp in self.hashedSubpackets) {
                if (!sp.parsedBodyData) { bodiesIntact = NO; break; }
            }
            if (bodiesIntact) {
                return self.rawV6SignedPartData;
            }
        }
    }
    let data = [NSMutableData data];
    UInt8 exportVersion = self.version == 0x06 ? 0x06 : 0x04;
    [data appendBytes:&exportVersion length:1];
    [data appendBytes:&_type length:1];
    [data appendBytes:&_publicKeyAlgorithm length:1];
    [data appendBytes:&_hashAlgoritm length:1];
    [data appendData:PGPSubpacketsWithVersionLength(hashedSubpackets, exportVersion)];
    return data;
}

- (nullable NSData *)buildFullSignatureBodyData {
    let data = [NSMutableData data];
    let signedPartData = [self buildSignedPart:self.hashedSubpackets];
    [data appendData:signedPartData];
    [data appendData:PGPSubpacketsWithVersionLength(self.unhashedSubpackets, self.version)];

    if (!self.signedHashValueData) {
        PGPLogError(@"Missing signed hash for the signature.");
        return nil;
    }
    [data pgp_appendData:self.signedHashValueData];

    if (self.version == 0x06) {
        uint8_t saltLen = (uint8_t)self.saltData.length;
        [data appendBytes:&saltLen length:1];
        if (self.saltData) {
            [data pgp_appendData:self.saltData];
        }
    }

    if (self.rawSignatureData != nil) {
        [data pgp_appendData:self.rawSignatureData];
        return data;
    }

    if (self.signatureMPIs.count == 0) {
        PGPLogError(@"Missing MPI for the signature.");
        return nil;
    }

    for (PGPMPI *mpi in self.signatureMPIs) {
        let exportMPI = [mpi exportMPI];
        [data pgp_appendData:exportMPI];
    }

    return data;
}

- (NSData *)calculateSignedHashForDataToSign:(NSData *)dataToSign {
    NSData *hashInput = [self buildHashInputForDataToSign:dataToSign];
    return hashInput ? [hashInput pgp_HashedWithAlgorithm:self.hashAlgoritm] : nil;
}

#pragma mark - Verify

- (BOOL)hasValidEmbeddedPrimaryKeyBindingForSubKeyPacket:(PGPPublicKeyPacket *)subPk primaryPacket:(PGPPublicKeyPacket *)pubPrimary {
    return [self hasValidEmbeddedPrimaryKeyBindingInBindingSignature:self subKeyPacket:subPk primaryPacket:pubPrimary];
}

- (BOOL)hasValidEmbeddedPrimaryKeyBindingInBindingSignature:(PGPSignaturePacket *)binding subKeyPacket:(PGPPublicKeyPacket *)subPk primaryPacket:(PGPPublicKeyPacket *)pubPrimary {
    if (!binding || !subPk || !pubPrimary) {
        return NO;
    }
    // RFC 4880 §5.2.3.26 / RFC 9580 §5.2.3.27 permit EmbeddedSignature in either hashed or unhashed subpackets.
    for (PGPSignatureSubpacket *sp in binding.subpackets) {
        if ((sp.type & 0x7F) != PGPSignatureSubpacketTypeEmbeddedSignature) {
            continue;
        }
        PGPSignatureSubpacketEmbeddedSignature *embVal = PGPCast(sp.value, PGPSignatureSubpacketEmbeddedSignature);
        if (!embVal) {
            continue;
        }
        PGPSignaturePacket *inner = embVal.signaturePacket;
        if (!inner || inner.type != PGPSignaturePrimaryKeyBinding || inner.version != subPk.version ||
            inner.publicKeyAlgorithm != subPk.publicKeyAlgorithm || inner.isExpired) {
            continue;
        }
        if (PGPAlgorithmIsPQCSignature(subPk.publicKeyAlgorithm) && ![inner isValidPQCSubkeyBindingHash]) {
            continue;
        }
        NSData *innerToSign = [inner buildPGCDataToSignForType:PGPSignaturePrimaryKeyBinding inputData:nil primaryKeyPacket:pubPrimary subKeyPacket:subPk userID:nil error:nil];
        if (innerToSign && [inner verifyPGCKeySignatureWithToSignData:innerToSign primaryKeyPacket:subPk]) {
            return YES;
        }
    }
    return NO;
}

- (BOOL)verifyData:(NSData *)inputData publicKey:(PGPKey *)publicKey error:(NSError * __autoreleasing _Nullable *)error {
    return [self verifyData:inputData publicKey:publicKey userID:nil error:error];
}

- (BOOL)verifyData:(NSData *)inputData publicKey:(PGPKey *)publicKey userID:(nullable NSString *)userID error:(NSError * __autoreleasing _Nullable *)error {
    NSData *v6Fp = (self.version == 0x06) ? PGPSignatureHashedV6IssuerFingerprint(self) : nil;
    PGPKeyID *issuerKeyID = self.issuerKeyID;
    PGPPublicKeyPacket *signingKeyPacket = (v6Fp || issuerKeyID)
        ? [publicKey.publicKey authorizedKeyPacketForFingerprint:v6Fp keyID:issuerKeyID usage:PGPKeyUsageSignData referenceDate:self.creationDate error:nil]
        : nil;
    if (!signingKeyPacket && (self.rawSignatureData != nil || self.version == 0x06) && !issuerKeyID) {
        NSMutableArray<PGPPublicKeyPacket *> *candidates = [NSMutableArray array];
        PGPPublicKeyPacket *primPk = PGPCast(publicKey.publicKey.primaryKeyPacket, PGPPublicKeyPacket);
        if (primPk && primPk.publicKeyAlgorithm == self.publicKeyAlgorithm && primPk.version == self.version) {
            [candidates addObject:primPk];
        }
        for (PGPPartialSubKey *sub in publicKey.publicKey.subKeys) {
            PGPPublicKeyPacket *subPk = PGPCast(sub.primaryKeyPacket, PGPPublicKeyPacket);
            if (subPk && subPk.publicKeyAlgorithm == self.publicKeyAlgorithm && subPk.version == self.version) {
                [candidates addObject:subPk];
            }
        }
        NSError *lastCandidateError = nil;
        for (PGPPublicKeyPacket *candidate in candidates) {
            NSError *candidateErr = nil;
            if ([self verifyData:inputData publicKey:publicKey signingKeyPacket:candidate userID:userID error:&candidateErr]) {
                return YES;
            }
            if (candidateErr) {
                lastCandidateError = candidateErr;
            }
        }
        if (error) {
            *error = lastCandidateError ?: [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPublicKeyMissingSigningPacketForSignatureIssuer userInfo:@{ NSLocalizedDescriptionKey: @"Public key is missing signing packet for signature issuer." }];
        }
        return NO;
    }
    if (!signingKeyPacket) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPublicKeyMissingSigningPacketForSignatureIssuer userInfo:@{ NSLocalizedDescriptionKey: @"Public key is missing signing packet for signature issuer." }];
        }
        return NO;
    }
    return [self verifyData:inputData publicKey:publicKey signingKeyPacket:signingKeyPacket userID:userID error:error];
}

- (BOOL)prepareV6SigningParametersForSigningKey:(PGPSecretKeyPacket *)signingKey error:(NSError * __autoreleasing _Nullable *)error {
    NSUInteger saltLen = [PGPCryptoUtils v6SaltSizeOfHashAlgorithm:self.hashAlgoritm];
    if (saltLen == 0) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Unsupported v6 salt hash" }];
        }
        return NO;
    }
    self.saltData = [PGPCryptoUtils randomData:saltLen];
    BOOL hasCreationTime = NO;
    BOOL hasHashedIssuerFp = NO;
    for (PGPSignatureSubpacket *sp in self.hashedSubpackets) {
        PGPSignatureSubpacketType st = (PGPSignatureSubpacketType)(sp.type & 0x7F);
        if (st == PGPSignatureSubpacketTypeSignatureCreationTime) { hasCreationTime = YES; }
        if (st == PGPSignatureSubpacketTypeIssuerFingerprint) { hasHashedIssuerFp = YES; }
    }
    if (!hasCreationTime) {
        PGPSignatureSubpacket *ctSub = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:NSDate.date];
        self.hashedSubpackets = [@[ctSub] arrayByAddingObjectsFromArray:self.hashedSubpackets];
    }
    if (!hasHashedIssuerFp) {
        PGPSignatureSubpacket *fpSub = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[signingKey.fingerprint exportFingerprintSubpacketData]];
        self.hashedSubpackets = [self.hashedSubpackets arrayByAddingObject:fpSub];
    }
    return YES;
}

// Opposite to sign, with readed data (not produced)
- (BOOL)verifyData:(NSData *)inputData publicKey:(PGPKey *)publicKey signingKeyPacket:(PGPPublicKeyPacket *)signingKeyPacket userID:(nullable NSString *)userID error:(NSError * __autoreleasing _Nullable *)error {
    if (!PGPSignatureIssuerFingerprintVersionValid(self)) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Malformed Issuer Fingerprint subpacket version" }];
        }
        return NO;
    }
    if (PGPSignatureHasUnknownCriticalHashedSubpacket(self)) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Signature contains an unknown critical hashed subpacket" }];
        }
        return NO;
    }
    if (!PGPSignatureHasHashedCreationTimeIfV6(self)) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"v6 signature is missing Creation Time in hashed area" }];
        }
        return NO;
    }
    if (self.type != PGPSignatureBinaryDocument && self.type != PGPSignatureCanonicalTextDocument) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Signature packet type is not a document signature" }];
        }
        return NO;
    }
    PGPAssertClass(inputData, NSData);
    PGPAssertClass(publicKey, PGPKey);
    PGPAssertClass(signingKeyPacket, PGPPublicKeyPacket);

    if (signingKeyPacket.publicKeyAlgorithm != self.publicKeyAlgorithm) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Signature public key algorithm mismatch" }];
        }
        return NO;
    }

    if (self.version == 0x06) {
        NSData *issuerFp = PGPSignatureHashedV6IssuerFingerprint(self);
        if (issuerFp && !PGPEqualObjects(issuerFp, signingKeyPacket.fingerprint.hashedData)) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"v6 signature Issuer Fingerprint does not match signing key" }];
            }
            return NO;
        }
    }

    BOOL isPQC = [PGPPQCSignatures supportsAlgorithm:signingKeyPacket.publicKeyAlgorithm];
    BOOL isV6RsaVerify = (!isPQC && self.version == 0x06 && PGPAlgorithmIsRSAForSigning(signingKeyPacket.publicKeyAlgorithm, 0x06));
    if (isPQC ? (signingKeyPacket.version != self.version) : ((signingKeyPacket.version == 0x06) != (self.version == 0x06))) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Signature version does not match signing key version" }];
        }
        return NO;
    }
    if (!isPQC && self.version != 0x04 && !isV6RsaVerify) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Unsupported signature version for verification" }];
        }
        return NO;
    }

    if (isPQC || isV6RsaVerify) {
        if (![publicKey.publicKey validateKeyPacket:signingKeyPacket forUsage:PGPKeyUsageSignData referenceDate:self.creationDate error:error]) {
            return NO;
        }
        if (self.isExpired) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Signature has expired" }];
            }
            return NO;
        }
        if (!PGPHashAllowedForSignature(self.hashAlgoritm, self.publicKeyAlgorithm, self.version)) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Hash algorithm too weak for signature" }];
            }
            return NO;
        }
    }

    NSData *toSignData = (isPQC || isV6RsaVerify)
        ? [self buildPGCDataToSignForType:self.type inputData:inputData primaryKeyPacket:PGPCast(publicKey.publicKey.primaryKeyPacket, PGPPublicKeyPacket) subKeyPacket:nil userID:userID error:error]
        : [self buildDataToSignForType:self.type inputData:inputData key:publicKey subKey:nil userID:userID error:error];
    if (!toSignData) {
        if (error && !*error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Invalid signature." }];
        }
        return NO;
    }

    NSData *toHashData = [self buildHashInputForDataToSign:toSignData];
    NSData *hashedData = toHashData ? [toHashData pgp_HashedWithAlgorithm:self.hashAlgoritm] : nil;
    if (!hashedData || hashedData.length < 2) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Unable to compute signature digest" }];
        }
        return NO;
    }

    return [self verifyCryptographicSignatureWithHashInput:toHashData digest:hashedData publicKeyPacket:signingKeyPacket error:error];
}

- (BOOL)verifyCertificateSignature:(PGPKey*)publicKey rootCert:(PGPKey*)rootKey userID:(nullable NSString*)userID error:(NSError* __autoreleasing _Nullable*) error {
    PGPAssertClass(publicKey, PGPKey);
    PGPAssertClass(rootKey, PGPKey);
    PGPAssertClass(userID, NSString);

    if (!PGPSignatureIssuerFingerprintVersionValid(self) || PGPSignatureHasUnknownCriticalHashedSubpacket(self) || !PGPSignatureHasHashedCreationTimeIfV6(self)) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{NSLocalizedDescriptionKey: @"Invalid certification signature subpackets"}];
        }
        return NO;
    }

    BOOL isCertificationType = (self.type == PGPSignatureGenericCertificationUserIDandPublicKey ||
                                self.type == PGPSignaturePersonalCertificationUserIDandPublicKey ||
                                self.type == PGPSignatureCasualCertificationUserIDandPublicKey ||
                                self.type == PGPSignaturePositiveCertificationUserIDandPublicKey);
    if (!isCertificationType) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{NSLocalizedDescriptionKey: @"Signature packet type is not a User ID certification"}];
        }
        return NO;
    }

    BOOL isPQC = [PGPPQCSignatures supportsAlgorithm:self.publicKeyAlgorithm];
    BOOL isV6RsaCert = (!isPQC && self.version == 0x06 && PGPAlgorithmIsRSAForSigning(self.publicKeyAlgorithm, 0x06));
    if (isPQC || isV6RsaCert) {
        if ((self.version != 0x04 && self.version != 0x06) || userID.length == 0 || self.isExpired || !PGPHashAllowedForSignature(self.hashAlgoritm, self.publicKeyAlgorithm, self.version)) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{NSLocalizedDescriptionKey: @"Invalid certification signature parameters"}];
            }
            return NO;
        }
    } else if (self.version != 0x04) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Unsupported signature version for verification" }];
        }
        return NO;
    }

    NSData *issuerFp = (self.version == 0x06) ? PGPSignatureHashedV6IssuerFingerprint(self) : nil;
    PGPKeyID *issuerKeyID = self.issuerKeyID;
    PGPPublicKeyPacket *rootSigner = nil;
    if (issuerFp || issuerKeyID) {
        rootSigner = [rootKey.publicKey authorizedKeyPacketForFingerprint:issuerFp keyID:issuerKeyID usage:PGPKeyUsageCertifyKeys referenceDate:self.creationDate error:error];
    } else {
        PGPPublicKeyPacket *prim = PGPCast(rootKey.publicKey.primaryKeyPacket, PGPPublicKeyPacket);
        if (prim && [rootKey.publicKey validateKeyPacket:prim forUsage:PGPKeyUsageCertifyKeys referenceDate:self.creationDate error:error]) {
            rootSigner = prim;
        }
    }

    if (!rootSigner || rootSigner.publicKeyAlgorithm != self.publicKeyAlgorithm ||
        (isPQC ? (rootSigner.version != self.version) : ((rootSigner.version == 0x06) != (self.version == 0x06)))) {
        if (error && !*error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Missing or mismatched root certifying key packet." }];
        }
        return NO;
    }
    if (issuerFp && !PGPEqualObjects(issuerFp, rootSigner.fingerprint.hashedData)) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{NSLocalizedDescriptionKey: @"v6 certification Issuer Fingerprint mismatch"}];
        }
        return NO;
    }

    NSData *toSignData = (isPQC || isV6RsaCert)
        ? [self buildPGCDataToSignForType:self.type inputData:nil primaryKeyPacket:PGPCast(publicKey.publicKey.primaryKeyPacket, PGPPublicKeyPacket) subKeyPacket:nil userID:userID error:error]
        : [self buildDataToVerifyForType:self.type key:publicKey userID:userID error:error];
    if (!toSignData) {
        if (error && !*error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Invalid signature." }];
        }
        return NO;
    }

    NSData *toHashData = [self buildHashInputForDataToSign:toSignData];
    NSData *hashedData = toHashData ? [toHashData pgp_HashedWithAlgorithm:self.hashAlgoritm] : nil;
    if (!hashedData || hashedData.length < 2) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Unable to compute signature digest" }];
        }
        return NO;
    }

    return [self verifyCryptographicSignatureWithHashInput:toHashData digest:hashedData publicKeyPacket:rootSigner error:error];
}


#pragma mark - Sign

// 5.2.4.  Computing Signatures
// http://tools.ietf.org/html/rfc4880#section-5.2.4
// @see https://github.com/singpolyma/openpgp-spec/blob/master/key-signatures

/// Sign the signature with the given key.
/// Set signatureMPIArray and updates signed hash.
///
/// Update sign related values. This method mutate the signature.
- (BOOL)signData:(nullable NSData *)inputData withKey:(PGPKey *)key subKey:(nullable PGPKey *)subKey passphrase:(nullable NSString *)passphrase userID:(nullable NSString *)userID error:(NSError * __autoreleasing _Nullable *)error {
    PGPAssertClass(key, PGPKey);

    if (!key.secretKey) {
        PGPLogDebug(@"Missing secret key.");
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Missing secret key" }];
        }
        return NO;
    }

    PGPAssertClass(key.secretKey.primaryKeyPacket, PGPSecretKeyPacket); // Signing key packet not found

    BOOL requiresPrimaryKey = (self.type == PGPSignatureDirectlyOnKey ||
                               self.type == PGPSignatureSubkeyBinding ||
                               self.type == PGPSignatureKeyRevocation ||
                               self.type == PGPSignatureSubkeyRevocation ||
                               self.type == PGPSignatureCertificationRevocation ||
                               (self.type >= PGPSignatureGenericCertificationUserIDandPublicKey &&
                                self.type <= PGPSignaturePositiveCertificationUserIDandPublicKey));
    PGPSecretKeyPacket * _Nullable resolvedSigningKey = requiresPrimaryKey
        ? PGPCast(key.secretKey.primaryKeyPacket, PGPSecretKeyPacket)
        : key.signingSecretKey;
    if (!resolvedSigningKey) {
        // As of PGP Desktop. The signing signature may be missing.
        PGPLogDebug(@"Missing signature for the secret key %@", key.secretKey.keyID);
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorMissingSignature userInfo:@{ NSLocalizedDescriptionKey: @"Missing signature for the secret key." }];
        }
        return NO;
    }

    // it this is right? set public key algorithm from secret key packet
    self.publicKeyAlgorithm = resolvedSigningKey.publicKeyAlgorithm;

    if (resolvedSigningKey.isEncryptedWithPassphrase) {
        if (!passphrase) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseRequired userInfo:@{ NSLocalizedDescriptionKey: @"Passphrase required to unlock signing key" }];
            }
            return NO;
        }
        NSError *decryptError;
        // Copy secret key instance, then decrypt on copy, not on the original (do not leave unencrypted instance around)
        key = [key decryptedWithPassphrase:passphrase error:&decryptError];
        resolvedSigningKey = requiresPrimaryKey
            ? PGPCast(key.secretKey.primaryKeyPacket, PGPSecretKeyPacket)
            : key.signingSecretKey;

        if (!resolvedSigningKey || decryptError) {
            if (error) {
                *error = decryptError ?: [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseInvalid userInfo:@{ NSLocalizedDescriptionKey: @"Failed to unlock signing key" }];
            }
            return NO;
        }
    }

    // signed part data
    if (self.hashedSubpackets.count == 0) {
        // add hashed subpacket - REQUIRED
        let creationTimeSubpacket = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:NSDate.date];
        self.hashedSubpackets = @[creationTimeSubpacket];
        PGPLogDebug(@"Signature without subpackets. Adding minimal set of subpackets.");
    }

    PGPPublicKeyAlgorithm signingAlg = resolvedSigningKey.publicKeyAlgorithm;
    if ([PGPPQCSignatures supportsAlgorithm:signingAlg]) {
        if (resolvedSigningKey.isEncryptedWithPassphrase && !resolvedSigningKey.rawSecretKeyData) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseRequired userInfo:@{NSLocalizedDescriptionKey: @"Passphrase required to unlock signing key"}];
            }
            return NO;
        }
        if (!PGPHashAllowedForSignature(self.hashAlgoritm, signingAlg, resolvedSigningKey.version)) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Hash algorithm too weak for PQC/Ed25519 signature"}];
            }
            return NO;
        }
        self.version = resolvedSigningKey.version;
        self.publicKeyAlgorithm = signingAlg;
        if (self.version == 0x06 && ![self prepareV6SigningParametersForSigningKey:resolvedSigningKey error:error]) {
            return NO;
        }
        PGPPublicKeyPacket *primaryPub = PGPCast(key.publicKey.primaryKeyPacket, PGPPublicKeyPacket) ?: PGPCast(key.secretKey.primaryKeyPacket, PGPPublicKeyPacket) ?: (PGPPublicKeyPacket *)resolvedSigningKey;
        PGPPublicKeyPacket *subPub = subKey ? (PGPCast(subKey.publicKey.primaryKeyPacket, PGPPublicKeyPacket) ?: PGPCast(subKey.secretKey.primaryKeyPacket, PGPPublicKeyPacket) ?: PGPCast(subKey.publicKey.subKeys.firstObject.primaryKeyPacket, PGPPublicKeyPacket) ?: PGPCast(subKey.secretKey.subKeys.firstObject.primaryKeyPacket, PGPPublicKeyPacket)) : nil;
        NSData *rawDataToSign = [self buildPGCDataToSignForType:self.type inputData:inputData primaryKeyPacket:primaryPub subKeyPacket:subPub userID:userID error:error];
        if (!rawDataToSign) {
            return NO;
        }
        NSData *dataDigest = [self calculateSignedHashForDataToSign:rawDataToSign];
        if (!dataDigest || dataDigest.length < 2) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Failed to compute signature digest"}]; }
            return NO;
        }
        NSData *rawSig = [PGPPQCSignatures signDataDigest:dataDigest secretKeyData:resolvedSigningKey.rawSecretKeyData algorithm:signingAlg error:error];
        if (!rawSig) {
            return NO;
        }
        self.rawSignatureData = rawSig;
        self.signatureMPIs = @[];
        self.signedHashValueData = [dataDigest subdataWithRange:NSMakeRange(0, 2)];
        if (self.version != 0x06 && self.unhashedSubpackets.count == 0) {
            PGPSignatureSubpacket *kidSub = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerKeyID andValue:[[PGPKeyID alloc] initWithFingerprint:resolvedSigningKey.fingerprint]];
            self.unhashedSubpackets = @[kidSub];
        } else if (!self.unhashedSubpackets) {
            self.unhashedSubpackets = @[];
        }
        return YES;
    }

    BOOL isV6Sign = (resolvedSigningKey.version == 0x06 || self.version == 0x06);
    if (isV6Sign && (!PGPAlgorithmIsRSAForSigning(signingAlg, 0x06) || resolvedSigningKey.version != 0x06 || !PGPHashAllowedForSignature(self.hashAlgoritm, signingAlg, 0x06))) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Version 6 non-PQC signature supports only RSA with RFC 9580 allowed hash algorithms" }];
        }
        return NO;
    }
    self.version = isV6Sign ? 0x06 : 0x04;
    if (isV6Sign) {
        self.rawSignatureData = nil;
        if (![self prepareV6SigningParametersForSigningKey:resolvedSigningKey error:error]) {
            return NO;
        }
    }

    PGPPublicKeyPacket *v6PrimaryPub = PGPCast(key.publicKey.primaryKeyPacket, PGPPublicKeyPacket) ?: PGPCast(key.secretKey.primaryKeyPacket, PGPPublicKeyPacket) ?: (PGPPublicKeyPacket *)resolvedSigningKey;
    PGPPublicKeyPacket *v6SubPub = subKey ? (PGPCast(subKey.publicKey.primaryKeyPacket, PGPPublicKeyPacket) ?: PGPCast(subKey.secretKey.primaryKeyPacket, PGPPublicKeyPacket) ?: PGPCast(subKey.publicKey.subKeys.firstObject.primaryKeyPacket, PGPPublicKeyPacket) ?: PGPCast(subKey.secretKey.subKeys.firstObject.primaryKeyPacket, PGPPublicKeyPacket)) : nil;
    let _Nullable toSignData = isV6Sign ? [self buildPGCDataToSignForType:self.type inputData:inputData primaryKeyPacket:v6PrimaryPub subKeyPacket:v6SubPub userID:userID error:error] : [self buildDataToSignForType:self.type inputData:inputData key:key subKey:subKey userID:userID error:error];
    NSData * _Nullable toHashData = toSignData ? [self buildHashInputForDataToSign:toSignData] : nil;
    if (!toHashData) {
        if (error && !*error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Can't sign" }];
        }
        return NO;
    }

    // == Computing Signatures ==
    // Encrypt hash data Packet signature MPIArray
    switch (self.publicKeyAlgorithm) {
        case PGPPublicKeyAlgorithmRSA:
        case PGPPublicKeyAlgorithmRSASignOnly: {
            // Encrypted m value (PKCS emsa encrypted)
            let keySize = ([resolvedSigningKey publicMPI:PGPMPIdentifierN].bigNum.bitsCount + 7) / 8; // ks;
            NSError *emErr = nil;
            let em = [PGPPKCSEmsa encode:self.hashAlgoritm message:toHashData encodedMessageLength:keySize error:&emErr];
            if (!em) {
                if (error) {
                    *error = emErr ?: [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"PKCS EMSA encoding failed" }];
                }
                return NO;
            }
            let encryptedEmData = [PGPRSA privateEncrypt:em withSecretKeyPacket:resolvedSigningKey];
            if (!encryptedEmData) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Sign Encryption failed" }];
                }
                return NO;
            }

            // store signature data as MPI
            self.signatureMPIs = @[[[PGPMPI alloc] initWithData:encryptedEmData identifier:PGPMPIdentifierM]];
        } break;
        case PGPPublicKeyAlgorithmDSA: {
            let hashedData = [toHashData pgp_HashedWithAlgorithm:self.hashAlgoritm];
            PGPKey *dsaKey = requiresPrimaryKey
                ? [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[resolvedSigningKey]]
                                          publicKey:(key.publicKey ? [[PGPPartialKey alloc] initWithPackets:@[key.publicKey.primaryKeyPacket]] : nil)]
                : key;
            let mpis = [PGPDSA sign:hashedData key:dsaKey];
            if (mpis.count == 0) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Sign Encryption failed" }];
                }
                return NO;
            }
            self.signatureMPIs = mpis;
        } break;
        case PGPPublicKeyAlgorithmEdDSA: {
            if (self.hashAlgoritm < PGPHashSHA256) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Hash algorithm too weak: sha256 or stronger is required for EdDSA." }];
                }
                return NO;
            }
            PGPKey *edKey = requiresPrimaryKey
                ? [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[resolvedSigningKey]]
                                          publicKey:(key.publicKey ? [[PGPPartialKey alloc] initWithPackets:@[key.publicKey.primaryKeyPacket]] : nil)]
                : key;
            let mpis = [PGPEC sign:toHashData key:edKey withHashAlgorithm:self.hashAlgoritm];
            if (mpis.count == 0) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Sign Encryption failed" }];
                }
                return NO;
            }
            self.signatureMPIs = mpis;
        } break;
        case PGPPublicKeyAlgorithmRSAEncryptOnly:
        case PGPPublicKeyAlgorithmECDH:
        case PGPPublicKeyAlgorithmElgamal:
        case PGPPublicKeyAlgorithmECDSA:
        case PGPPublicKeyAlgorithmElgamalEncryptorSign:
        case PGPPublicKeyAlgorithmDiffieHellman:
        case PGPPublicKeyAlgorithmX25519:
        case PGPPublicKeyAlgorithmX448:
        case PGPPublicKeyAlgorithmEd25519:
        case PGPPublicKeyAlgorithmEd448:
        case PGPPublicKeyAlgorithmMLDSA65_Ed25519:
        case PGPPublicKeyAlgorithmMLDSA87_Ed448:
        case PGPPublicKeyAlgorithmSLHDSA128s:
        case PGPPublicKeyAlgorithmSLHDSA128f:
        case PGPPublicKeyAlgorithmSLHDSA256s:
        case PGPPublicKeyAlgorithmMLKEM768_X25519:
        case PGPPublicKeyAlgorithmMLKEM1024_X448:
        case PGPPublicKeyAlgorithmPrivate1:
        case PGPPublicKeyAlgorithmPrivate2:
        case PGPPublicKeyAlgorithmPrivate3:
        case PGPPublicKeyAlgorithmPrivate4:
        case PGPPublicKeyAlgorithmPrivate5:
        case PGPPublicKeyAlgorithmPrivate6:
        case PGPPublicKeyAlgorithmPrivate7:
        case PGPPublicKeyAlgorithmPrivate8:
        case PGPPublicKeyAlgorithmPrivate9:
        case PGPPublicKeyAlgorithmPrivate10:
        case PGPPublicKeyAlgorithmPrivate11:
            PGPLogWarning(@"Algorithm %@ is not supported.", @(self.publicKeyAlgorithm));
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Algorithm not supported" }];
            }
            return NO;
        break;
    }

    if (self.version != 0x06 && self.unhashedSubpackets.count == 0) {
        // add unhashed PGPSignatureSubpacketTypeIssuer subpacket - REQUIRED
        let keyid = [[PGPKeyID alloc] initWithFingerprint:resolvedSigningKey.fingerprint];
        PGPSignatureSubpacket *issuerSubpacket = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerKeyID andValue:keyid];
        self.unhashedSubpackets = @[issuerSubpacket];
        PGPLogDebug(@"Signature without subpackets. Adding minimal set of subpackets.");
    } else if (!self.unhashedSubpackets) {
        self.unhashedSubpackets = @[];
    }

    // Checksum
    // Two-octet field holding the left 16 bits of the signed hash value.
    // Calculate hash value
    let hashValueData = [[self calculateSignedHashForDataToSign:toSignData] subdataWithRange:(NSRange){0, 2}];
    self.signedHashValueData = hashValueData;
    return YES;
}

- (nullable NSData *)buildDataToVerifyForType:(PGPSignatureType)type key:(nullable PGPKey *)key userID:(nullable NSString *)userID error:(NSError * __autoreleasing _Nullable *)error {
    let toSignData = [NSMutableData data];
    switch (type) {
        
        case PGPSignatureGenericCertificationUserIDandPublicKey: // 0x10
        case PGPSignaturePersonalCertificationUserIDandPublicKey: // 0x11
        case PGPSignatureCasualCertificationUserIDandPublicKey: // 0x12
        case PGPSignaturePositiveCertificationUserIDandPublicKey: // 0x13
        case PGPSignatureCertificationRevocation: // 0x30
        {
            if (!key.publicKey) {
                if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Missing key packet." }]; }
                return nil;
            }
            // A certification signature (type 0x10 through 0x13)
            
            // When a signature is made over a key, the hash data starts with the
            // octet 0x99, followed by a two-octet length of the key, and then body
            // of the key packet. (Note that this is an old-style packet header for
            // a key packet with two-octet length.)
            
            PGPPublicKeyPacket *publicKey = PGPCast(key.publicKey.primaryKeyPacket, PGPPublicKeyPacket);
            let signingKeyData = [publicKey keyHashDataForSignatureVersion:self.version];
            [toSignData appendData:signingKeyData];
            
            if (key.publicKey) {
                let secretPartialKey = key.publicKey;
                NSAssert(secretPartialKey.users.count > 0, @"Need at least one user for the key.");
                
                BOOL userIsValid = NO;
                for (PGPUser *user in secretPartialKey.users) {
                    if (PGPEqualObjects(user.userID, userID)) {
                        userIsValid = YES;
                        break;
                    }
                }
                
                if (!userIsValid) {
                    PGPLogDebug(@"Invalid user id");
                    if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Invalid user id" }]; }
                    return nil;
                }
            }
            
            if (userID.length > 0) {
                let _Nullable userIDData = [userID dataUsingEncoding:NSUTF8StringEncoding];
                if (!userIDData) {
                    if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Invalid user id" }]; }
                    return nil;
                }
                
                if (self.version == 0x04) {
                    // constant tag (1)
                    UInt8 userIDConstant = 0xB4;
                    [toSignData appendBytes:&userIDConstant length:1];
                    
                    // length (4)
                    UInt32 userIDLength = (UInt32)userIDData.length;
                    userIDLength = CFSwapInt32HostToBig(userIDLength);
                    [toSignData appendBytes:&userIDLength length:4];
                }
                // data
                [toSignData pgp_appendData:userIDData];
            }
            // TODO user attributes alternative
            // https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.4
            // UInt8 userAttributeConstant = 0xD1;
            //[data appendBytes:&userAttributeConstant length:sizeof(userAttributeConstant)];
            
        } break;
        default:
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Unsupported certification signature type." }];
            }
            return nil;
    }
    return toSignData;
}


- (nullable NSData *)buildDataToSignForType:(PGPSignatureType)type inputData:(nullable NSData *)inputData key:(nullable PGPKey *)key subKey:(nullable PGPKey *)subKey userID:(nullable NSString *)userID error:(NSError * __autoreleasing _Nullable *)error {
    let toSignData = [NSMutableData data];
    switch (type) {
        case PGPSignatureBinaryDocument:
        case PGPSignatureCanonicalTextDocument: {
            if (!inputData) {
                if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Missing input data" }]; }
                return nil;
            }
            [toSignData pgp_appendData:inputData];
        } break;
        case PGPSignatureDirectlyOnKey:
        case PGPSignatureKeyRevocation: { // 0x1F, 0x20
            PGPPublicKeyPacket *primaryPk = PGPCast(key.publicKey.primaryKeyPacket, PGPPublicKeyPacket) ?: PGPCast(key.secretKey.primaryKeyPacket, PGPPublicKeyPacket) ?: key.signingSecretKey;
            if (!primaryPk) {
                if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Missing key packet." }]; }
                return nil;
            }
            [toSignData appendData:[primaryPk exportKeyPacketOldStyle]];
        } break;
        case PGPSignatureSubkeyBinding:
        case PGPSignaturePrimaryKeyBinding:
        case PGPSignatureSubkeyRevocation: { // 0x18, 0x19, 0x28
            // the subkey using the same format as the main key (also using 0x99 as the first octet).
            PGPPublicKeyPacket *primaryPk = PGPCast(key.publicKey.primaryKeyPacket, PGPPublicKeyPacket) ?: PGPCast(key.secretKey.primaryKeyPacket, PGPPublicKeyPacket) ?: key.signingSecretKey;
            PGPPublicKeyPacket *subPk = PGPCast(subKey.publicKey.primaryKeyPacket, PGPPublicKeyPacket) ?: PGPCast(subKey.secretKey.primaryKeyPacket, PGPPublicKeyPacket) ?: PGPCast(subKey.publicKey.subKeys.firstObject.primaryKeyPacket, PGPPublicKeyPacket) ?: PGPCast(subKey.secretKey.subKeys.firstObject.primaryKeyPacket, PGPPublicKeyPacket);
            if (!primaryPk || !subPk) {
                if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Missing valid key packet." }]; }
                return nil;
            }

            [toSignData appendData:[primaryPk exportKeyPacketOldStyle]];
            [toSignData pgp_appendData:[subPk exportKeyPacketOldStyle]];
        } break;
        case PGPSignatureGenericCertificationUserIDandPublicKey: // 0x10
        case PGPSignaturePersonalCertificationUserIDandPublicKey: // 0x11
        case PGPSignatureCasualCertificationUserIDandPublicKey: // 0x12
        case PGPSignaturePositiveCertificationUserIDandPublicKey: // 0x13
        case PGPSignatureCertificationRevocation: // 0x30
        {
            PGPPublicKeyPacket *primaryPk = PGPCast(key.publicKey.primaryKeyPacket, PGPPublicKeyPacket) ?: PGPCast(key.secretKey.primaryKeyPacket, PGPPublicKeyPacket) ?: key.signingSecretKey;
            if (!primaryPk) {
                if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Missing key packet." }]; }
                return nil;
            }
            // A certification signature (type 0x10 through 0x13)

            // When a signature is made over a key, the hash data starts with the
            // octet 0x99, followed by a two-octet length of the key, and then body
            // of the key packet. (Note that this is an old-style packet header for
            // a key packet with two-octet length.)

            let signingKeyData = [primaryPk exportKeyPacketOldStyle];
            [toSignData appendData:signingKeyData];

            if (key.secretKey) {
                let secretPartialKey = key.secretKey;
                NSAssert(secretPartialKey.users.count > 0, @"Need at least one user for the key.");

                BOOL userIsValid = NO;
                for (PGPUser *user in secretPartialKey.users) {
                    if (PGPEqualObjects(user.userID, userID)) {
                        userIsValid = YES;
                    }
                }

                if (!userIsValid) {
                    PGPLogDebug(@"Invalid user id");
                    if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Invalid user id" }]; }
                    return nil;
                }
            }

            if (userID.length > 0) {
                let _Nullable userIDData = [userID dataUsingEncoding:NSUTF8StringEncoding];
                if (!userIDData) {
                    if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Invalid user id" }]; }
                    return nil;
                }

                if (self.version == 0x04) {
                    // constant tag (1)
                    UInt8 userIDConstant = 0xB4;
                    [toSignData appendBytes:&userIDConstant length:1];

                    // length (4)
                    UInt32 userIDLength = (UInt32)userIDData.length;
                    userIDLength = CFSwapInt32HostToBig(userIDLength);
                    [toSignData appendBytes:&userIDLength length:4];
                }
                // data
                [toSignData pgp_appendData:userIDData];
            }
            // TODO user attributes alternative
            // UInt8 userAttributeConstant = 0xD1;
            //[data appendBytes:&userAttributeConstant length:sizeof(userAttributeConstant)];

        } break;
        default:
            [toSignData pgp_appendData:inputData];
            break;
    }
    return toSignData;
}


- (nullable NSData *)buildPGCDataToSignForType:(PGPSignatureType)type inputData:(nullable NSData *)inputData primaryKeyPacket:(nullable PGPPublicKeyPacket *)primaryKeyPacket subKeyPacket:(nullable PGPPublicKeyPacket *)subKeyPacket userID:(nullable NSString *)userID error:(NSError * __autoreleasing _Nullable * _Nullable)error {
    switch (type) {
        case PGPSignatureBinaryDocument: {
            if (!inputData) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Missing input data"}];
                }
                return nil;
            }
            return inputData;
        }
        case PGPSignatureCanonicalTextDocument: {
            if (!inputData) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Missing text input data"}];
                }
                return nil;
            }
            if (![[NSString alloc] initWithData:inputData encoding:NSUTF8StringEncoding]) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Text input is not valid UTF-8"}];
                }
                return nil;
            }
            NSMutableData *normalized = [NSMutableData dataWithCapacity:inputData.length + 16];
            const uint8_t *bytes = inputData.bytes;
            for (NSUInteger i = 0; i < inputData.length; i++) {
                uint8_t b = bytes[i];
                if (b == '\r' || b == '\n') {
                    uint8_t crlf[2] = {'\r', '\n'};
                    [normalized appendBytes:crlf length:2];
                    if (b == '\r' && i + 1 < inputData.length && bytes[i + 1] == '\n') {
                        i++;
                    }
                } else {
                    [normalized appendBytes:&b length:1];
                }
            }
            return normalized;
        }
        case PGPSignatureDirectlyOnKey:
        case PGPSignatureKeyRevocation: {
            if (!primaryKeyPacket) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Missing primary key packet for direct-key signature"}];
                }
                return nil;
            }
            return [primaryKeyPacket keyHashDataForSignatureVersion:self.version];
        }
        case PGPSignatureSubkeyBinding:
        case PGPSignaturePrimaryKeyBinding:
        case PGPSignatureSubkeyRevocation: {
            if (!primaryKeyPacket || !subKeyPacket) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Missing primary or subkey packet for binding signature"}];
                }
                return nil;
            }
            NSMutableData *out = [NSMutableData dataWithData:[primaryKeyPacket keyHashDataForSignatureVersion:self.version]];
            [out appendData:[subKeyPacket keyHashDataForSignatureVersion:self.version]];
            return out;
        }
        default: {
            if ((type >= PGPSignatureGenericCertificationUserIDandPublicKey && type <= PGPSignaturePositiveCertificationUserIDandPublicKey) || type == PGPSignatureCertificationRevocation) {
                if (!primaryKeyPacket || (type != PGPSignatureCertificationRevocation && userID.length == 0)) {
                    if (error) {
                        *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Missing key or userID for certification signature"}];
                    }
                    return nil;
                }
                NSMutableData *out = [NSMutableData dataWithData:[primaryKeyPacket keyHashDataForSignatureVersion:self.version]];
                if (userID.length > 0) {
                    NSData *uidData = [userID dataUsingEncoding:NSUTF8StringEncoding];
                    uint8_t tagByte = 0xB4;
                    [out appendBytes:&tagByte length:1];
                    uint32_t lenBE = CFSwapInt32HostToBig((uint32_t)uidData.length);
                    [out appendBytes:&lenBE length:4];
                    [out appendData:uidData];
                }
                return out;
            }
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Unsupported signature type for raw digest builder"}];
            }
            return nil;
        }
    }
}

- (nullable NSData *)computePGCDigestForDataToSign:(NSData *)dataToSign {
    return [self calculateSignedHashForDataToSign:dataToSign];
}

- (nullable NSData *)calculateTrailerFor:(NSData *)signedPartData {
    if (self.version != 0x04 && self.version != 0x06) {
        PGPLogError(@"Unsupported signature version: %@, expected version 4 or 6", @(self.version));
        return nil;
    }

    let trailerData = [NSMutableData data];
    UInt8 prefix[2] = {self.version, 0xFF};
    [trailerData appendBytes:&prefix length:2];

    UInt32 signatureLength = (UInt32)signedPartData.length; // + 6; // ??? (note that this number does not include these final six octets)
    signatureLength = CFSwapInt32HostToBig(signatureLength);
    [trailerData appendBytes:&signatureLength length:4];

    return trailerData;
}

#pragma mark - Parse

/**
 *  5.2.  Signature Packet (Tag 2)
 *
 *  @param packetBody Packet body
 */

- (NSUInteger)parsePacketBody:(NSData *)packetBody error:(NSError * __autoreleasing _Nullable *)error {
    __unused NSUInteger position = [super parsePacketBody:packetBody error:error];
    NSUInteger startPosition = position;
    if (position >= packetBody.length) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Empty signature packet body" }];
        }
        return packetBody.length;
    }

    UInt8 parsedVersion = 0;
    // One-octet version number.
    [packetBody getBytes:&parsedVersion range:(NSRange){position, 1}];
    position = position + 1;

    self.version = parsedVersion;
    switch (parsedVersion) {
        case 0x06:
            position = [self parseV6PacketBody:packetBody error:error];
            break;
        case 0x04:
            position = [self parseV4PacketBody:packetBody error:error];
            break;
        case 0x03:
            position = [self parseV3PacketBody:packetBody error:error];
            break;
        default:
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: [NSString stringWithFormat:@"Signature version %@ is not supported at the moment", @(parsedVersion)] }];
            }
            return startPosition + packetBody.length;
            break;
    }
    return position;
}

// FIXME: V3 signatures fail somewehere (I don't know where yet) because everything is designed
// for V4 and uses V4 specific data to (for example) validate signature
- (NSUInteger)parseV3PacketBody:(NSData *)packetBody error:(NSError * __autoreleasing _Nullable *)error {
    PGPAssertClass(packetBody, NSData);
    NSUInteger position = [super parsePacketBody:packetBody error:error];
    if (packetBody.length - position < 19) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Truncated v3 signature packet" }];
        }
        return packetBody.length;
    }

    // V3
    // One-octet version number (3).
    UInt8 parsedVersion = 0;
    [packetBody getBytes:&parsedVersion range:(NSRange){position, 1}];
    position = position + 1;

    if (parsedVersion != 0x03) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Unexpected packed version. Expected version 3" }];
        }
        return position;
    }

    // One-octet length of following hashed material.  MUST be 5.
    UInt8 parsedLength = 0;
    [packetBody getBytes:&parsedLength range:(NSRange){position, 1}];
    position = position + 1;
    if (parsedLength != 5) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Invalid v3 signature hashed material length" }];
        }
        return packetBody.length;
    }

    // One-octet signature type.
    [packetBody getBytes:&_type range:(NSRange){position, 1}];
    position = position + 1;

    // Four-octet creation time
    UInt32 parsedCreationTimestamp = 0;
    [packetBody getBytes:&parsedCreationTimestamp range:(NSRange){position, 4}];
    parsedCreationTimestamp = CFSwapInt32BigToHost(parsedCreationTimestamp);
    position = position + 4;

    // Eight-octet Key ID of signer
    PGPKeyID *parsedkeyID = [[PGPKeyID alloc] initWithLongKey:[packetBody subdataWithRange:(NSRange){position, 8}]];
    position = position + 8;

    // One-octet public-key algorithm.
    [packetBody getBytes:&_publicKeyAlgorithm range:(NSRange){position, 1}];
    position = position + 1;

    // One-octet hash algorithm.
    [packetBody getBytes:&_hashAlgoritm range:(NSRange){position, 1}];
    position = position + 1;

    // Two-octet field holding the left 16 bits of the signed hash value.
    self.signedHashValueData = [packetBody subdataWithRange:(NSRange){position, 2}];
    position = position + 2;

    // 5.2.2. One or more multiprecision integers comprising the signature. This portion is algorithm specific
    // Signature
    switch (_publicKeyAlgorithm) {
        case PGPPublicKeyAlgorithmRSA:
        case PGPPublicKeyAlgorithmRSAEncryptOnly:
        case PGPPublicKeyAlgorithmRSASignOnly: {
            // multiprecision integer (MPI) of RSA signature value m**d mod n.
            // MPI of RSA public modulus n;
            let mpiN = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierN atPosition:position];
            position = position + mpiN.packetLength;

            self.signatureMPIs = @[mpiN];
        } break;
        case PGPPublicKeyAlgorithmDSA:
        case PGPPublicKeyAlgorithmECDSA:
        {
            // MPI of DSA value r.
            let mpiR = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierR atPosition:position];
            position = position + mpiR.packetLength;

            // MPI of DSA value s.
            let mpiS = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierS atPosition:position];
            position = position + mpiS.packetLength;

            self.signatureMPIs = @[mpiR, mpiS];
        } break;
        case PGPPublicKeyAlgorithmEdDSA: {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Version 3 signature must not be used with EdDSA" }];
            }
            return packetBody.length;
        } break;
        case PGPPublicKeyAlgorithmElgamalEncryptorSign: {
            // MPI of Elgamal (Diffie-Hellman) value g**k mod p.
            let mpiR = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierR atPosition:position];
            position = position + mpiR.packetLength;

            // MPI of Elgamal (Diffie-Hellman) value m * y**k mod p.
            let mpiS = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierS atPosition:position];
            position = position + mpiS.packetLength;

            self.signatureMPIs = @[mpiR, mpiS];
        } break;
        case PGPPublicKeyAlgorithmECDH:
        case PGPPublicKeyAlgorithmElgamal: // encrypt only. ignore.
        case PGPPublicKeyAlgorithmDiffieHellman:
        case PGPPublicKeyAlgorithmX25519:
        case PGPPublicKeyAlgorithmX448:
        case PGPPublicKeyAlgorithmEd25519:
        case PGPPublicKeyAlgorithmEd448:
        case PGPPublicKeyAlgorithmMLDSA65_Ed25519:
        case PGPPublicKeyAlgorithmMLDSA87_Ed448:
        case PGPPublicKeyAlgorithmSLHDSA128s:
        case PGPPublicKeyAlgorithmSLHDSA128f:
        case PGPPublicKeyAlgorithmSLHDSA256s:
        case PGPPublicKeyAlgorithmMLKEM768_X25519:
        case PGPPublicKeyAlgorithmMLKEM1024_X448:
        case PGPPublicKeyAlgorithmPrivate1:
        case PGPPublicKeyAlgorithmPrivate2:
        case PGPPublicKeyAlgorithmPrivate3:
        case PGPPublicKeyAlgorithmPrivate4:
        case PGPPublicKeyAlgorithmPrivate5:
        case PGPPublicKeyAlgorithmPrivate6:
        case PGPPublicKeyAlgorithmPrivate7:
        case PGPPublicKeyAlgorithmPrivate8:
        case PGPPublicKeyAlgorithmPrivate9:
        case PGPPublicKeyAlgorithmPrivate10:
        case PGPPublicKeyAlgorithmPrivate11:
            // noop
            break;
    }

    // convert V3 values to V4 subpackets
    let keyIDSubpacket = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerKeyID andValue:parsedkeyID];
    self.unhashedSubpackets = [self.unhashedSubpackets arrayByAddingObject:keyIDSubpacket];

    let creationDateTime = [NSDate dateWithTimeIntervalSince1970:parsedCreationTimestamp];
    let creationTimeSubpacket = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:creationDateTime];
    self.hashedSubpackets = [self.hashedSubpackets arrayByAddingObject:creationTimeSubpacket];

    return position;
}


- (NSUInteger)parseV6PacketBody:(NSData *)packetBody error:(NSError * __autoreleasing _Nullable *)error {
    NSUInteger position = 4;
    if (packetBody.length < 8) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated v6 signature header"}];
        }
        return packetBody.length;
    }
    _version = 0x06;
    self.version = 0x06;
    [packetBody getBytes:&_type range:(NSRange){1, 1}];
    [packetBody getBytes:&_publicKeyAlgorithm range:(NSRange){2, 1}];
    [packetBody getBytes:&_hashAlgoritm range:(NSRange){3, 1}];

    BOOL forbiddenV6SigAlg = (_publicKeyAlgorithm == PGPPublicKeyAlgorithmRSAEncryptOnly ||
                              _publicKeyAlgorithm == PGPPublicKeyAlgorithmRSASignOnly ||
                              _publicKeyAlgorithm == PGPPublicKeyAlgorithmElgamal ||
                              _publicKeyAlgorithm == PGPPublicKeyAlgorithmDSA ||
                              _publicKeyAlgorithm == PGPPublicKeyAlgorithmECDH ||
                              _publicKeyAlgorithm == PGPPublicKeyAlgorithmElgamalEncryptorSign ||
                              _publicKeyAlgorithm == PGPPublicKeyAlgorithmDiffieHellman ||
                              _publicKeyAlgorithm == PGPPublicKeyAlgorithmEdDSA ||
                              _publicKeyAlgorithm == PGPPublicKeyAlgorithmX25519 ||
                              _publicKeyAlgorithm == PGPPublicKeyAlgorithmX448 ||
                              _publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM768_X25519 ||
                              _publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM1024_X448);
    if (forbiddenV6SigAlg) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Forbidden legacy or encryption-only algorithm in v6 signature packet (RFC 9580)"}];
        }
        return packetBody.length;
    }

    uint32_t hashedBE = 0;
    memcpy(&hashedBE, (const uint8_t *)packetBody.bytes + position, 4);
    NSUInteger hashedCount = CFSwapInt32BigToHost(hashedBE);
    position += 4;
    if (position + hashedCount > packetBody.length) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 hashed subpacket length"}];
        }
        return packetBody.length;
    }
    NSData *hsData = [packetBody subdataWithRange:NSMakeRange(position, hashedCount)];
    NSArray<PGPSignatureSubpacket *> *strictHashed = PGPStrictParseV6SubpacketArray(hsData);
    if (!strictHashed) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 hashed subpacket data"}];
        }
        return packetBody.length;
    }
    self.hashedSubpackets = strictHashed;
    self.rawV6SignedPartData = [packetBody subdataWithRange:NSMakeRange(0, position + hashedCount)];
    self.rawV6SignedSubpacketsRef = self.hashedSubpackets;
    position += hashedCount;

    if (position + 4 > packetBody.length) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated v6 unhashed length"}];
        }
        return packetBody.length;
    }
    uint32_t unhashedBE = 0;
    memcpy(&unhashedBE, (const uint8_t *)packetBody.bytes + position, 4);
    NSUInteger unhashedCount = CFSwapInt32BigToHost(unhashedBE);
    position += 4;
    if (position + unhashedCount > packetBody.length) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 unhashed subpacket length"}];
        }
        return packetBody.length;
    }
    if (unhashedCount > 0) {
        NSData *usData = [packetBody subdataWithRange:NSMakeRange(position, unhashedCount)];
        NSArray<PGPSignatureSubpacket *> *strictUnhashed = PGPStrictParseV6SubpacketArray(usData);
        if (!strictUnhashed) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 unhashed subpacket data"}];
            }
            return packetBody.length;
        }
        self.unhashedSubpackets = strictUnhashed;
    } else {
        self.unhashedSubpackets = @[];
    }
    position += unhashedCount;

    if (position + 3 > packetBody.length) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated v6 signature salt header"}];
        }
        return packetBody.length;
    }
    self.signedHashValueData = [packetBody subdataWithRange:NSMakeRange(position, 2)];
    position += 2;

    uint8_t saltSize = 0;
    [packetBody getBytes:&saltSize range:(NSRange){position, 1}];
    position += 1;
    NSUInteger expectedSalt = [PGPCryptoUtils v6SaltSizeOfHashAlgorithm:self.hashAlgoritm];
    if (expectedSalt == 0 || saltSize != expectedSalt || position + saltSize > packetBody.length) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 signature salt size"}];
        }
        return packetBody.length;
    }
    self.saltData = [packetBody subdataWithRange:NSMakeRange(position, saltSize)];
    position += saltSize;

    if (PGPAlgorithmIsRSAForSigning(self.publicKeyAlgorithm, 0x06)) {
        const uint8_t *sb = (const uint8_t *)packetBody.bytes;
        if (position + 2 > packetBody.length) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated v6 RSA signature MPI"}]; }
            return packetBody.length;
        }
        uint16_t bitsBE = 0;
        memcpy(&bitsBE, sb + position, 2);
        NSUInteger mpiBytes = (CFSwapInt16BigToHost(bitsBE) + 7) / 8;
        if (position + 2 + mpiBytes != packetBody.length) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 RSA signature MPI length"}]; }
            return packetBody.length;
        }
        PGPMPI *mpiSig = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierN atPosition:position];
        self.signatureMPIs = @[mpiSig];
        self.rawSignatureData = nil;
        return packetBody.length;
    }

    self.rawSignatureData = [packetBody subdataWithRange:NSMakeRange(position, packetBody.length - position)];
    self.signatureMPIs = @[];
    NSUInteger fixedSigLen = [self.class fixedSignatureLengthForAlgorithm:self.publicKeyAlgorithm];
    if (fixedSigLen > 0 && self.rawSignatureData.length != fixedSigLen) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 signature octet length"}];
        }
    }
    return packetBody.length;
}

- (NSUInteger)parseV4PacketBody:(NSData *)packetBody error:(NSError * __autoreleasing _Nullable *)error {
    PGPAssertClass(packetBody, NSData);

    NSUInteger position = [super parsePacketBody:packetBody error:error];
    if (packetBody.length - position < 6) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Truncated v4 signature packet" }];
        }
        return packetBody.length;
    }

    // A V4 signature hashes the packet body
    // starting from its first field, the version number, through the end
    // of the hashed subpacket data.  Thus, the fields hashed are the
    // signature version, the signature type, the public-key algorithm, the
    // hash algorithm, the hashed subpacket length, and the hashed
    // subpacket body.

    UInt8 parsedVersion = 0;
    // V4
    // One-octet version number (4).
    [packetBody getBytes:&parsedVersion range:(NSRange){position, 1}];
    position = position + 1;

    if (parsedVersion != 0x04) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Unexpected packed version. Expected version 4" }];
        }
        return position;
    }

    // One-octet signature type.
    [packetBody getBytes:&_type range:(NSRange){position, 1}];
    position = position + 1;

    // One-octet public-key algorithm.
    [packetBody getBytes:&_publicKeyAlgorithm range:(NSRange){position, 1}];
    position = position + 1;
    if (_publicKeyAlgorithm == PGPPublicKeyAlgorithmMLDSA65_Ed25519 || _publicKeyAlgorithm == PGPPublicKeyAlgorithmMLDSA87_Ed448 ||
        _publicKeyAlgorithm == PGPPublicKeyAlgorithmSLHDSA128s || _publicKeyAlgorithm == PGPPublicKeyAlgorithmSLHDSA128f ||
        _publicKeyAlgorithm == PGPPublicKeyAlgorithmSLHDSA256s) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"RFC 9980 composite/SLH-DSA signature algorithms require v6 signatures"}];
        }
        return position;
    }

    // One-octet hash algorithm.
    [packetBody getBytes:&_hashAlgoritm range:(NSRange){position, 1}];
    position = position + 1;

    // Two-octet scalar octet count for following hashed subpacket data.
    UInt16 hashedOctetCount = 0;
    [packetBody getBytes:&hashedOctetCount range:(NSRange){position, 2}];
    hashedOctetCount = CFSwapInt16BigToHost(hashedOctetCount);
    position = position + 2;

    // Hashed subpacket data set (zero or more subpackets)
    NSData *hashedSubpacketsData = nil;
    if (hashedOctetCount > 0) {
        if (hashedOctetCount > packetBody.length - position) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Truncated v4 hashed subpackets" }];
            }
            return packetBody.length;
        }
        hashedSubpacketsData = [packetBody subdataWithRange:(NSRange){position, hashedOctetCount}];
        position = position + hashedOctetCount;

        NSMutableArray *hashedSubpackets = [NSMutableArray arrayWithCapacity:hashedOctetCount];

        NSUInteger positionSubpacket = 0;
        while (positionSubpacket < hashedSubpacketsData.length) {
            let _Nullable subpacket = [PGPSignaturePacket getSubpacketStartingAtPosition:positionSubpacket fromData:hashedSubpacketsData];
            if (subpacket) {
                [hashedSubpackets pgp_addObject:subpacket];
                positionSubpacket = positionSubpacket + subpacket.length;
            } else {
                positionSubpacket += 2; // move two bytes to next subpacket (header length)
            }
        }

        self.hashedSubpackets = hashedSubpackets;
    }

    if (packetBody.length - position < 2) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Truncated v4 unhashed subpacket count" }];
        }
        return packetBody.length;
    }
    // Two-octet scalar octet count for the following unhashed subpacket
    UInt16 unhashedOctetCount = 0;
    [packetBody getBytes:&unhashedOctetCount range:(NSRange){position, 2}];
    unhashedOctetCount = CFSwapInt16BigToHost(unhashedOctetCount);
    position = position + 2;

    // Unhashed subpacket data set (zero or more subpackets)
    NSData *unhashedSubpacketsData = nil;
    if (unhashedOctetCount > 0) {
        if (unhashedOctetCount > packetBody.length - position) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Truncated v4 unhashed subpackets" }];
            }
            return packetBody.length;
        }
        unhashedSubpacketsData = [packetBody subdataWithRange:(NSRange){position, unhashedOctetCount}];
        position = position + unhashedOctetCount;

        NSMutableArray *unhashedSubpackets = [NSMutableArray arrayWithCapacity:unhashedOctetCount];

        // Loop subpackets
        NSUInteger positionSubpacket = 0;
        while (positionSubpacket < unhashedSubpacketsData.length) {
            let _Nullable subpacket = [PGPSignaturePacket getSubpacketStartingAtPosition:positionSubpacket fromData:unhashedSubpacketsData];
            if (subpacket) {
                [unhashedSubpackets pgp_addObject:subpacket];
                positionSubpacket = positionSubpacket + subpacket.length;
            } else {
                positionSubpacket += 2; // move two bytes to next subpacket (header length)
            }
        }

        self.unhashedSubpackets = unhashedSubpackets;
    }

    if (packetBody.length - position < 2) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Truncated v4 signature hash prefix" }];
        }
        return packetBody.length;
    }
    // Two-octet field holding the left 16 bits of the signed hash value.
    self.signedHashValueData = [packetBody subdataWithRange:(NSRange){position, 2}];

    position = position + 2;

    // 5.2.2. One or more multiprecision integers comprising the signature. This portion is algorithm specific
    // Signature
    NSUInteger fixedSigLenV4 = [self.class fixedSignatureLengthForAlgorithm:self.publicKeyAlgorithm];
    if (fixedSigLenV4 > 0) {
        NSUInteger rem = packetBody.length - MIN(position, packetBody.length);
        if (rem != fixedSigLenV4) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v4 fixed signature length"}];
            }
            return packetBody.length;
        }
        self.rawSignatureData = [packetBody subdataWithRange:NSMakeRange(position, rem)];
        self.signatureMPIs = @[];
        return packetBody.length;
    }

    switch (_publicKeyAlgorithm) {
        case PGPPublicKeyAlgorithmRSA:
        case PGPPublicKeyAlgorithmRSAEncryptOnly:
        case PGPPublicKeyAlgorithmRSASignOnly: {
            // multiprecision integer (MPI) of RSA signature value m**d mod n.
            // MPI of RSA public modulus n;
            PGPMPI *mpiN = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierN atPosition:position];
            position = position + mpiN.packetLength;

            self.signatureMPIs = @[mpiN];
        } break;
        case PGPPublicKeyAlgorithmDSA:
        case PGPPublicKeyAlgorithmECDSA: {
            // MPI of DSA value r.
            PGPMPI *mpiR = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierR atPosition:position];
            position = position + mpiR.packetLength;

            // MPI of DSA value s.
            PGPMPI *mpiS = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierS atPosition:position];
            position = position + mpiS.packetLength;

            self.signatureMPIs = @[mpiR, mpiS];
        } break;
        case PGPPublicKeyAlgorithmEdDSA: {
            // MPI of an EC point r.
            let mpiR = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierR atPosition:position];
            position = position + mpiR.packetLength;

            // EdDSA value s, in MPI, in the little endian representation
            let mpiS = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierS atPosition:position];
            position = position + mpiS.packetLength;

            self.signatureMPIs = @[mpiR, mpiS];
        } break;
        case PGPPublicKeyAlgorithmElgamalEncryptorSign: {
            // MPI of Elgamal (Diffie-Hellman) value g**k mod p.
            PGPMPI *mpiR = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierR atPosition:position];
            position = position + mpiR.packetLength;

            // MPI of Elgamal (Diffie-Hellman) value m * y**k mod p.
            PGPMPI *mpiS = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierS atPosition:position];
            position = position + mpiS.packetLength;

            self.signatureMPIs = @[mpiR, mpiS];
        } break;
        case PGPPublicKeyAlgorithmECDH:
        case PGPPublicKeyAlgorithmElgamal: // encrypt only. ignore.
        case PGPPublicKeyAlgorithmDiffieHellman:
        case PGPPublicKeyAlgorithmX25519:
        case PGPPublicKeyAlgorithmX448:
        case PGPPublicKeyAlgorithmEd25519:
        case PGPPublicKeyAlgorithmEd448:
        case PGPPublicKeyAlgorithmMLDSA65_Ed25519:
        case PGPPublicKeyAlgorithmMLDSA87_Ed448:
        case PGPPublicKeyAlgorithmSLHDSA128s:
        case PGPPublicKeyAlgorithmSLHDSA128f:
        case PGPPublicKeyAlgorithmSLHDSA256s:
        case PGPPublicKeyAlgorithmMLKEM768_X25519:
        case PGPPublicKeyAlgorithmMLKEM1024_X448:
        case PGPPublicKeyAlgorithmPrivate1:
        case PGPPublicKeyAlgorithmPrivate2:
        case PGPPublicKeyAlgorithmPrivate3:
        case PGPPublicKeyAlgorithmPrivate4:
        case PGPPublicKeyAlgorithmPrivate5:
        case PGPPublicKeyAlgorithmPrivate6:
        case PGPPublicKeyAlgorithmPrivate7:
        case PGPPublicKeyAlgorithmPrivate8:
        case PGPPublicKeyAlgorithmPrivate9:
        case PGPPublicKeyAlgorithmPrivate10:
        case PGPPublicKeyAlgorithmPrivate11:
            // noop
            break;
    }

    return position;
}

#pragma mark - Private

// I don't like this part, really ugly
// This is because subpacket length is unknow and header need to be found first
// then subpacket can be parsed
+ (nullable PGPSignatureSubpacket *)getSubpacketStartingAtPosition:(NSUInteger)subpacketsPosition fromData:(NSData *)subpacketsData {
    if (subpacketsPosition >= subpacketsData.length) {
        return nil;
    }
    let headerRange = (NSRange){subpacketsPosition, MIN((NSUInteger)6, subpacketsData.length - subpacketsPosition)}; // up to 5+1 octets
    let guessHeaderData = [subpacketsData subdataWithRange:headerRange]; // this is "may be" header to be parsed
    let subpacketHeader = [PGPSignatureSubpacket subpacketHeaderFromData:guessHeaderData];

    if (!subpacketHeader || subpacketHeader.headerLength == 0 || subpacketHeader.bodyLength == NSNotFound) {
        // missing body, ignore.
        return nil;
    }
    if (subpacketHeader.headerLength > subpacketsData.length - subpacketsPosition ||
        subpacketHeader.bodyLength > subpacketsData.length - subpacketsPosition - subpacketHeader.headerLength) {
        return nil;
    }

    let subPacketBodyRange = (NSRange){subpacketsPosition + subpacketHeader.headerLength, subpacketHeader.bodyLength};
    let subPacketBody = [subpacketsData subdataWithRange:subPacketBodyRange];
    let subpacket = [[PGPSignatureSubpacket alloc] initWithHeader:subpacketHeader body:subPacketBody];

    return subpacket;
}

/// count + subpackets(count)
+ (NSData *)buildSubpacketsCollectionData:(NSArray <PGPSignatureSubpacket *> *)subpacketsCollection {
    let data = [NSMutableData data];
    if (subpacketsCollection.count == 0) {
        // 0x00 0x00
        UInt16 zeroZero = 0;
        [data appendBytes:&zeroZero length:2];
        return data;
    }

    let subpackets = [NSMutableData data];
    // Hashed subpacket data set (zero or more subpackets)
    for (PGPSignatureSubpacket *subpacket in subpacketsCollection) {
        NSError *error = nil;
        let subpacketData = [subpacket export:&error];
        [subpackets pgp_appendData:subpacketData];
    }
    // Two-octet scalar octet count for following hashed subpacket data.
    UInt16 countBE = CFSwapInt16HostToBig((UInt16)subpackets.length);
    [data appendBytes:&countBE length:2];
    // subackets data
    [data appendData:subpackets];
    return data;
}

@end

NS_ASSUME_NONNULL_END
