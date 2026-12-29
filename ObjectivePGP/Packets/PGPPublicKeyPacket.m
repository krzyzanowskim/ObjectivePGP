//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPPublicKeyPacket+Private.h"
#import "PGPPacket+Private.h"
#import "NSData+PGPUtils.h"
#import "NSArray+PGPUtils.h"
#import "PGPCurveOID.h"
#import "PGPMPI.h"
#import "PGPRSA.h"
#import "PGPElgamal.h"
#import "PGPEC.h"
#import "PGPCryptoUtils.h"
#import "PGPTypes.h"
#import "PGPFoundation.h"
#import "NSMutableData+PGPUtils.h"
#import "PGPMacros+Private.h"
#import "PGPLogging.h"

#import <CommonCrypto/CommonCrypto.h>
#import <CommonCrypto/CommonCryptor.h>
#import <CommonCrypto/CommonDigest.h>

#import <openssl/err.h>
#import <openssl/ssl.h>
#import <openssl/evp.h>
#import <openssl/aes.h>

#import <objc/runtime.h>

NS_ASSUME_NONNULL_BEGIN

@implementation PGPPublicKeyPacket

- (instancetype)init {
    if ((self = [super init])) {
        _version = 0x04;
        _createDate = NSDate.date;
        _publicMPIs = [NSArray<PGPMPI *> array];
    }
    return self;
}

- (PGPPacketTag)tag {
    return PGPPublicKeyPacketTag;
}

- (NSString *)description {
    return [NSString stringWithFormat:@"%@, algo: %@, keyID: %@", [super description], @(self.publicKeyAlgorithm), self.keyID];
}

- (nullable PGPMPI *)publicMPI:(NSString *)identifier {
    let mpi = [[self.publicMPIs pgp_objectsPassingTest:^BOOL(PGPMPI *obj, BOOL *stop) {
        *stop = PGPEqualObjects(obj.identifier, identifier);
        return *stop;
    }] firstObject];

    return mpi;
}

#pragma mark - Properties

/**
 *  12.2.  Key IDs and Fingerprints
 *
 *  @return keyID
 */
- (PGPKeyID *)keyID {
    return [[PGPKeyID alloc] initWithFingerprint:self.fingerprint];
}

/**
 *  12.2.  Key IDs and Fingerprints
 *  Calculate fingerprint
 *
 *  @return Fingerprint data
 */
- (PGPFingerprint *)fingerprint {
    if (self.version == 0x06) {
        NSData *hashInput = [self exportV6KeyHashData];
        NSData *body = [hashInput subdataWithRange:NSMakeRange(5, hashInput.length - 5)];
        NSData *digest = [hashInput pgp_HashedWithAlgorithm:PGPHashSHA256];
        return [[PGPFingerprint alloc] initWithVersion:6 hashedData:digest keyData:body];
    }
    return [[PGPFingerprint alloc] initWithData:[self exportKeyPacketOldStyle]];
}

- (BOOL) isSupported {
    switch (self.publicKeyAlgorithm) {
        case PGPPublicKeyAlgorithmRSA:
        case PGPPublicKeyAlgorithmRSAEncryptOnly:
        case PGPPublicKeyAlgorithmRSASignOnly:
        case PGPPublicKeyAlgorithmDSA:
        case PGPPublicKeyAlgorithmElgamal:
        case PGPPublicKeyAlgorithmElgamalEncryptorSign:
        case PGPPublicKeyAlgorithmECDH:
        case PGPPublicKeyAlgorithmECDSA:
        case PGPPublicKeyAlgorithmEdDSA:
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
            return YES;
        default:
            return NO;
    }
}

+ (NSUInteger)fixedPublicKeyLengthForAlgorithm:(PGPPublicKeyAlgorithm)alg {
    switch (alg) {
        case PGPPublicKeyAlgorithmX25519:
        case PGPPublicKeyAlgorithmEd25519:
            return 32;
        case PGPPublicKeyAlgorithmX448:
            return 56;
        case PGPPublicKeyAlgorithmEd448:
            return 57;
        case PGPPublicKeyAlgorithmMLDSA65_Ed25519:
            return 1984;
        case PGPPublicKeyAlgorithmMLDSA87_Ed448:
            return 2649;
        case PGPPublicKeyAlgorithmSLHDSA128s:
        case PGPPublicKeyAlgorithmSLHDSA128f:
            return 32;
        case PGPPublicKeyAlgorithmSLHDSA256s:
            return 64;
        case PGPPublicKeyAlgorithmMLKEM768_X25519:
            return 1216;
        case PGPPublicKeyAlgorithmMLKEM1024_X448:
            return 1624;
        default:
            return 0;
    }
}

+ (NSUInteger)fixedSecretKeyLengthForAlgorithm:(PGPPublicKeyAlgorithm)alg {
    switch (alg) {
        case PGPPublicKeyAlgorithmX25519:
        case PGPPublicKeyAlgorithmEd25519:
            return 32;
        case PGPPublicKeyAlgorithmX448:
            return 56;
        case PGPPublicKeyAlgorithmEd448:
            return 57;
        case PGPPublicKeyAlgorithmMLDSA65_Ed25519:
            return 64;
        case PGPPublicKeyAlgorithmMLDSA87_Ed448:
            return 89;
        case PGPPublicKeyAlgorithmSLHDSA128s:
        case PGPPublicKeyAlgorithmSLHDSA128f:
            return 64;
        case PGPPublicKeyAlgorithmSLHDSA256s:
            return 128;
        case PGPPublicKeyAlgorithmMLKEM768_X25519:
            return 96;
        case PGPPublicKeyAlgorithmMLKEM1024_X448:
            return 120;
        default:
            return 0;
    }
}

- (NSData *)keyHashDataForSignatureVersion:(UInt8)signatureVersion {
    return signatureVersion == 0x06 ? [self exportV6KeyHashData] : [self exportKeyPacketOldStyle];
}

- (NSData *)exportV6KeyHashData {
    NSData *body = [self buildKeyBodyDataAndForceV4:NO];
    NSMutableData *out = [NSMutableData dataWithCapacity:5 + body.length];
    uint8_t marker = 0x9B;
    [out appendBytes:&marker length:1];
    uint32_t lenBE = CFSwapInt32HostToBig((uint32_t)body.length);
    [out appendBytes:&lenBE length:4];
    [out appendData:body];
    return out;
}

#pragma mark - Parse data

- (BOOL)validateAlgorithmForPacketVersion:(NSError * __autoreleasing _Nullable *)error {
    if (self.version == 0x06) {
        BOOL isForbiddenV6Legacy = (_publicKeyAlgorithm == PGPPublicKeyAlgorithmRSAEncryptOnly ||
                                    _publicKeyAlgorithm == PGPPublicKeyAlgorithmRSASignOnly ||
                                    _publicKeyAlgorithm == PGPPublicKeyAlgorithmElgamal ||
                                    _publicKeyAlgorithm == PGPPublicKeyAlgorithmDSA ||
                                    _publicKeyAlgorithm == PGPPublicKeyAlgorithmElgamalEncryptorSign ||
                                    _publicKeyAlgorithm == PGPPublicKeyAlgorithmDiffieHellman ||
                                    _publicKeyAlgorithm == PGPPublicKeyAlgorithmEdDSA);
        if (isForbiddenV6Legacy) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Deprecated or legacy public key algorithm is forbidden in v6 key packets (RFC 9580)"}];
            }
            return NO;
        }
    }
    BOOL isV6OnlyPQCAlg = (_publicKeyAlgorithm == PGPPublicKeyAlgorithmMLDSA65_Ed25519 ||
                           _publicKeyAlgorithm == PGPPublicKeyAlgorithmMLDSA87_Ed448 ||
                           _publicKeyAlgorithm == PGPPublicKeyAlgorithmSLHDSA128s ||
                           _publicKeyAlgorithm == PGPPublicKeyAlgorithmSLHDSA128f ||
                           _publicKeyAlgorithm == PGPPublicKeyAlgorithmSLHDSA256s ||
                           _publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM1024_X448);
    if (isV6OnlyPQCAlg && self.version != 0x06) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"PQC algorithm ID requires a v6 key packet (RFC 9980)"}];
        }
        return NO;
    }
    if (_publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM768_X25519 && self.version != 0x06) {
        BOOL subkeyTag = (self.tag == PGPPublicSubkeyPacketTag || self.tag == PGPSecretSubkeyPacketTag);
        if (self.version != 0x04 || !subkeyTag) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"ML-KEM-768 in v4 is allowed only on v4 subkey packets (RFC 9980 §3.5)"}];
            }
            return NO;
        }
    }
    return YES;
}

- (BOOL)parseV6RSAKeyMaterial:(NSData *)keyMat error:(NSError * __autoreleasing _Nullable *)error {
    const uint8_t *kb = (const uint8_t *)keyMat.bytes;
    if (keyMat.length < 4) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 RSA modulus MPI"}]; }
        return NO;
    }
    uint16_t nBitsBE = 0;
    memcpy(&nBitsBE, kb, 2);
    NSUInteger offE = 2 + (CFSwapInt16BigToHost(nBitsBE) + 7) / 8;
    if (offE + 2 > keyMat.length) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 RSA modulus MPI"}]; }
        return NO;
    }
    uint16_t eBitsBE = 0;
    memcpy(&eBitsBE, kb + offE, 2);
    NSUInteger eLen = (CFSwapInt16BigToHost(eBitsBE) + 7) / 8;
    if (offE + 2 + eLen != keyMat.length) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 RSA exponent MPI"}]; }
        return NO;
    }
    PGPMPI *mpiN = [[PGPMPI alloc] initWithMPIData:keyMat identifier:PGPMPIdentifierN atPosition:0];
    PGPMPI *mpiE = [[PGPMPI alloc] initWithMPIData:keyMat identifier:PGPMPIdentifierE atPosition:offE];
    self.rawPublicKeyData = keyMat;
    self.publicMPIs = @[mpiN, mpiE];
    return YES;
}

- (BOOL)parseV6ECDHKeyMaterial:(NSData *)keyMat error:(NSError * __autoreleasing _Nullable *)error {
    const uint8_t *km = (const uint8_t *)keyMat.bytes;
    if (keyMat.length < 1) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Empty v6 ECDH public key material"}]; }
        return NO;
    }
    UInt8 oidSize = km[0];
    if (oidSize == 0 || oidSize == 0xFF || (NSUInteger)oidSize + 3 > keyMat.length) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 ECDH curve OID length"}]; }
        return NO;
    }
    PGPCurveOID *coid = [[PGPCurveOID alloc] initWithIdentifierData:[keyMat subdataWithRange:NSMakeRange(1, oidSize)]];
    if (!coid || coid.curveKind == PGPCurve25519 || coid.curveKind == PGPCurveEd25519) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Curve25519Legacy/Ed25519Legacy OID is forbidden in v6 ECDH keys (RFC 9580 §5.5.5.6.1.1)"}]; }
        return NO;
    }
    NSUInteger mpiPos = 1 + oidSize;
    uint16_t qBitsBE = 0;
    memcpy(&qBitsBE, km + mpiPos, 2);
    NSUInteger afterQ = mpiPos + 2 + (CFSwapInt16BigToHost(qBitsBE) + 7) / 8;
    if (!coid || afterQ > keyMat.length || keyMat.length - afterQ < 4) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 ECDH public point MPI"}]; }
        return NO;
    }
    uint8_t kdfLen = km[afterQ];
    if (kdfLen != 3 || afterQ + 1 + kdfLen != keyMat.length || km[afterQ + 1] != 0x01) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 ECDH KDF parameters"}]; }
        return NO;
    }
    self.curveOID = coid;
    self.publicMPIs = @[[[PGPMPI alloc] initWithMPIData:keyMat identifier:PGPMPIdentifierQ atPosition:mpiPos]];
    self.curveKDFParameters = [[PGPCurveKDFParameters alloc] initWithHashAlgorithm:(PGPHashAlgorithm)km[afterQ + 2] symmetricAlgorithm:(PGPSymmetricAlgorithm)km[afterQ + 3]];
    self.rawPublicKeyData = keyMat;
    return YES;
}

- (BOOL)parseV6ECDSAKeyMaterial:(NSData *)keyMat error:(NSError * __autoreleasing _Nullable *)error {
    const uint8_t *km = (const uint8_t *)keyMat.bytes;
    if (keyMat.length < 4) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Empty v6 ECDSA public key material"}]; }
        return NO;
    }
    UInt8 oidSize = km[0];
    if (oidSize == 0 || oidSize == 0xFF || (NSUInteger)oidSize + 3 > keyMat.length) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 ECDSA curve OID length"}]; }
        return NO;
    }
    PGPCurveOID *coid = [[PGPCurveOID alloc] initWithIdentifierData:[keyMat subdataWithRange:NSMakeRange(1, oidSize)]];
    if (!coid || coid.curveKind == PGPCurve25519 || coid.curveKind == PGPCurveEd25519) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Legacy Curve25519/Ed25519 OID is forbidden in v6 ECDSA keys (RFC 9580 §5.5.5.3)"}]; }
        return NO;
    }
    NSUInteger mpiPos = 1 + oidSize;
    uint16_t qBitsBE = 0;
    memcpy(&qBitsBE, km + mpiPos, 2);
    NSUInteger afterQ = mpiPos + 2 + (CFSwapInt16BigToHost(qBitsBE) + 7) / 8;
    if (afterQ != keyMat.length) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 ECDSA public point MPI length"}]; }
        return NO;
    }
    self.curveOID = coid;
    self.publicMPIs = @[[[PGPMPI alloc] initWithMPIData:keyMat identifier:PGPMPIdentifierQ atPosition:mpiPos]];
    self.curveKDFParameters = nil;
    self.rawPublicKeyData = keyMat;
    return YES;
}

- (NSUInteger)parseV6KeyMaterial:(NSData *)packetBody fromPosition:(NSUInteger)position fixedLength:(NSUInteger)fixedPubLen error:(NSError * __autoreleasing _Nullable *)error {
    if (position + 4 > packetBody.length) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated v6 key material length"}];
        }
        return packetBody.length;
    }
    uint32_t countBE = 0;
    memcpy(&countBE, (const uint8_t *)packetBody.bytes + position, 4);
    NSUInteger pubCount = CFSwapInt32BigToHost(countBE);
    position += 4;
    BOOL isPublicOnlyPacket = (self.tag == PGPPublicKeyPacketTag || self.tag == PGPPublicSubkeyPacketTag);
    if (position + pubCount > packetBody.length ||
        (isPublicOnlyPacket && position + pubCount != packetBody.length) ||
        (fixedPubLen > 0 && pubCount != fixedPubLen)) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 public key material length"}];
        }
        return packetBody.length;
    }

    NSData *keyMat = [packetBody subdataWithRange:NSMakeRange(position, pubCount)];
    if (fixedPubLen == 0 && self.publicKeyAlgorithm == PGPPublicKeyAlgorithmRSA) {
        return [self parseV6RSAKeyMaterial:keyMat error:error] ? (position + pubCount) : packetBody.length;
    }
    if (self.publicKeyAlgorithm == PGPPublicKeyAlgorithmECDH) {
        return [self parseV6ECDHKeyMaterial:keyMat error:error] ? (position + pubCount) : packetBody.length;
    }
    if (self.publicKeyAlgorithm == PGPPublicKeyAlgorithmECDSA) {
        return [self parseV6ECDSAKeyMaterial:keyMat error:error] ? (position + pubCount) : packetBody.length;
    }
    self.rawPublicKeyData = keyMat;
    self.publicMPIs = @[];
    self.curveOID = nil;
    self.curveKDFParameters = nil;
    return position + pubCount;
}

/**
 *  5.5.2.  Public-Key Packet Formats
 *
 *  @param packetBody Packet body
 */
- (NSUInteger)parsePacketBody:(NSData *)packetBody error:(NSError * __autoreleasing _Nullable *)error {
    NSUInteger position = [super parsePacketBody:packetBody error:error];
    if (position + 6 > packetBody.length) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated public key packet"}];
        }
        return packetBody.length;
    }

    [packetBody getBytes:&_version range:(NSRange){position, 1}];
    self.version = _version;
    position += 1;

    if (self.version != 0x03 && self.version != 0x04 && self.version != 0x06) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Unsupported public key packet version"}];
        }
        return packetBody.length;
    }

    UInt32 timestamp = 0;
    [packetBody getBytes:&timestamp range:(NSRange){position, 4}];
    self.createDate = [NSDate dateWithTimeIntervalSince1970:CFSwapInt32BigToHost(timestamp)];
    position += 4;

    if (self.version == 0x03) {
        if (position + 3 > packetBody.length) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated v3 key"}];
            }
            return packetBody.length;
        }
        [packetBody getBytes:&_V3validityPeriod range:(NSRange){position, 2}];
        _V3validityPeriod = CFSwapInt16BigToHost(_V3validityPeriod);
        position += 2;
    }

    [packetBody getBytes:&_publicKeyAlgorithm range:(NSRange){position, 1}];
    position += 1;

    if (![self validateAlgorithmForPacketVersion:error]) {
        return packetBody.length;
    }

    NSUInteger fixedPubLen = [self.class fixedPublicKeyLengthForAlgorithm:_publicKeyAlgorithm];
    if (self.version == 0x06) {
        return [self parseV6KeyMaterial:packetBody fromPosition:position fixedLength:fixedPubLen error:error];
    }

    if (fixedPubLen > 0) {
        if (self.version == 0x03) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Fixed-length key algorithm not allowed on v3 key packet"}];
            }
            return packetBody.length;
        }
        BOOL isPublicOnlyPacket = (self.tag == PGPPublicKeyPacketTag || self.tag == PGPPublicSubkeyPacketTag);
        if (position + fixedPubLen > packetBody.length ||
            (isPublicOnlyPacket && position + fixedPubLen != packetBody.length)) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid raw public key material length"}];
            }
            return packetBody.length;
        }
        self.rawPublicKeyData = [packetBody subdataWithRange:NSMakeRange(position, fixedPubLen)];
        self.publicMPIs = @[];
        self.curveOID = nil;
        self.curveKDFParameters = nil;
        return position + fixedPubLen;
    }

    // A series of multiprecision integers comprising the key material.
    switch (self.publicKeyAlgorithm) {
        case PGPPublicKeyAlgorithmRSA:
        case PGPPublicKeyAlgorithmRSAEncryptOnly:
        case PGPPublicKeyAlgorithmRSASignOnly: {
            // Algorithm-Specific Fields for RSA public keys:
            // MPI of RSA public modulus n;
            let mpiN = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierN atPosition:position];
            position = position + mpiN.packetLength;

            // MPI of RSA public encryption exponent e.
            let mpiE = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierE atPosition:position];
            position = position + mpiE.packetLength;

            self.publicMPIs = @[mpiN, mpiE];
        } break;
        case PGPPublicKeyAlgorithmDSA: {
            // - MPI of DSA prime p;
            let mpiP = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierP atPosition:position];
            position = position + mpiP.packetLength;

            // - MPI of DSA group order q (q is a prime divisor of p-1);
            let mpiQ = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierQ atPosition:position];
            position = position + mpiQ.packetLength;

            // - MPI of DSA group generator g;
            let mpiG = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierG atPosition:position];
            position = position + mpiG.packetLength;

            // - MPI of DSA public-key value y (= g**x mod p where x is secret).
            let mpiY = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierY atPosition:position];
            position = position + mpiY.packetLength;

            self.publicMPIs = @[mpiP, mpiQ, mpiG, mpiY];
        } break;
        case PGPPublicKeyAlgorithmElgamal:
        case PGPPublicKeyAlgorithmElgamalEncryptorSign: {
            // - MPI of Elgamal prime p;
            let mpiP = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierP atPosition:position];
            position = position + mpiP.packetLength;

            // - MPI of Elgamal group generator g;
            let mpiG = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierG atPosition:position];
            position = position + mpiG.packetLength;

            // - MPI of Elgamal public key value y (= g**x mod p where x is secret).
            let mpiY = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierY atPosition:position];
            position = position + mpiY.packetLength;

            self.publicMPIs = @[mpiP, mpiG, mpiY];
        } break;
        case PGPPublicKeyAlgorithmECDSA: {
            // a variable-length field containing a curve OID
            UInt8 oidSize = 0;
            [packetBody getBytes:&oidSize range:(NSRange){position, 1}];
            position = position + 1;

            let curveIdentifierData = [packetBody subdataWithRange:(NSRange){position, oidSize}];
            self.curveOID = [[PGPCurveOID alloc] initWithIdentifierData: curveIdentifierData];
            position = position + oidSize;

            // MPI of an EC point representing a public key
            let mpiQ = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierQ atPosition:position];
            position = position + mpiQ.packetLength;

            self.publicMPIs = @[mpiQ];
        } break;
        case PGPPublicKeyAlgorithmEdDSA: {
            // a variable-length field containing a curve OID
            UInt8 oidSize = 0;
            [packetBody getBytes:&oidSize range:(NSRange){position, 1}];
            position = position + 1;

            let curveIdentifierData = [packetBody subdataWithRange:(NSRange){position, oidSize}];
            self.curveOID = [[PGPCurveOID alloc] initWithIdentifierData: curveIdentifierData];
            position = position + oidSize;

            // MPI of an EC point representing a public key Q
            let mpiEC_Q = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierQ atPosition:position];
            position = position + mpiEC_Q.packetLength;

            self.publicMPIs = @[mpiEC_Q];
        } break;
        case PGPPublicKeyAlgorithmECDH: {
            // a variable-length field containing a curve OID

            // - a one-octet size of the following field; values 0 and 0xFF are reserved for future extensions
            UInt8 oidSize = 0;
            [packetBody getBytes:&oidSize range:(NSRange){position, 1}];
            position = position + 1;

            // - octets representing a curve OID
            let curveIdentifierData = [packetBody subdataWithRange:(NSRange){position, oidSize}];
            self.curveOID = [[PGPCurveOID alloc] initWithIdentifierData:curveIdentifierData];
            position = position + oidSize;

            // MPI of an EC point representing a public key
            let mpiEC_Q = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierQ atPosition:position];
            position = position + mpiEC_Q.packetLength;

            self.publicMPIs = @[mpiEC_Q];
            if (position < packetBody.length) {
                // KDF parameters
                // a variable-length field containing KDF parameters, formatted as follows

                // - a one-octet size of the following fields; values 0 and 0xff are reserved for future extensions
                UInt8 kdfSize = 0;
                [packetBody getBytes:&kdfSize range:(NSRange){position, 1}];
                position = position + 1;

                // - a one-octet value 01, reserved for future extensions
                position = position + 1;
                
                    // - a one-octet hash function ID used with a KDF
                PGPHashAlgorithm kdfHashAlgorithm = PGPHashUnknown;
                [packetBody getBytes:&kdfHashAlgorithm range:(NSRange){position, 1}];
                position = position + 1;

                // - a one-octet algorithm ID for the symmetric algorithm used to wrap the symmetric key used for the message encryption;
                PGPSymmetricAlgorithm kdfSymmetricAlgorithm = PGPSymmetricPlaintext;
                [packetBody getBytes:&kdfSymmetricAlgorithm range:(NSRange){position, 1}];
                position = position + 1;

                self.curveKDFParameters = [[PGPCurveKDFParameters alloc] initWithHashAlgorithm:kdfHashAlgorithm symmetricAlgorithm:kdfSymmetricAlgorithm];
            }
        } break;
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
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Public key algorithm is not supported" }];
            }
        break;
    }

    return position;
}

/**
 *  Build new style public key data
 *
 *  @return public key data starting with version octet
 */
- (NSData *)buildKeyBodyDataAndForceV4:(BOOL)forceV4 {
    if (self.rawPublicKeyData != nil) {
        NSMutableData *rawData = [NSMutableData dataWithCapacity:self.rawPublicKeyData.length + 12];
        UInt8 ver = self.version == 0x03 ? 0x04 : self.version;
        [rawData appendBytes:&ver length:1];
        UInt32 tsBE = CFSwapInt32HostToBig((UInt32)[self.createDate timeIntervalSince1970]);
        [rawData appendBytes:&tsBE length:4];
        UInt8 alg = (UInt8)_publicKeyAlgorithm;
        [rawData appendBytes:&alg length:1];
        if (ver == 0x06) {
            uint32_t countBE = CFSwapInt32HostToBig((uint32_t)self.rawPublicKeyData.length);
            [rawData appendBytes:&countBE length:4];
        }
        [rawData appendData:self.rawPublicKeyData];
        return rawData;
    }
    let data = [NSMutableData dataWithCapacity:128];
    [data appendBytes:&_version length:1];

    UInt32 timestamp = (UInt32)[self.createDate timeIntervalSince1970];
    UInt32 timestampBE = CFSwapInt32HostToBig(timestamp);
    [data appendBytes:&timestampBE length:4];

    if (!forceV4 && self.version == 0x03) {
        // implementation MUST NOT generate a V3 key, but MAY accept it.
        // however it have to be generated here to calculate the very same fingerprint
        UInt16 V3ValidityPeriodBE = CFSwapInt16HostToBig(_V3validityPeriod);
        [data appendBytes:&V3ValidityPeriodBE length:2];
    }

    [data appendBytes:&_publicKeyAlgorithm length:1];

    NSMutableData *keyMaterial = [NSMutableData data];
    if (self.publicKeyAlgorithm == PGPPublicKeyAlgorithmECDSA ||
        self.publicKeyAlgorithm == PGPPublicKeyAlgorithmEdDSA ||
        self.publicKeyAlgorithm == PGPPublicKeyAlgorithmECDH)
    {
        [keyMaterial pgp_appendData:[self.curveOID export:nil]];
    }

    // publicMPI is always available, no need to decrypt
    for (PGPMPI *mpi in self.publicMPIs) {
        let exportMPI = [mpi exportMPI];
        [keyMaterial pgp_appendData:exportMPI];
    }

    if (self.curveKDFParameters) {
        [keyMaterial pgp_appendData:[self.curveKDFParameters export:nil]];
    }

    if (self.version == 0x06) {
        uint32_t countBE = CFSwapInt32HostToBig((uint32_t)keyMaterial.length);
        [data appendBytes:&countBE length:4];
    }
    [data appendData:keyMaterial];

    return data;
}

// Old-style packet header for a key packet with two-octet length.
// Old but used by fingerprint and with signing
- (NSData *)exportKeyPacketOldStyle {
    let data = [NSMutableData data];

    let keyData = [self buildKeyBodyDataAndForceV4:NO];

    NSUInteger length = keyData.length;
    UInt8 upper = (UInt8)(length >> 8);
    UInt8 lower = length & 0xff;
    UInt8 headWithLength[3] = {0x99, upper, lower};
    [data appendBytes:&headWithLength length:3];
    [data appendData:keyData];
    return data;
}

#pragma mark - PGPExportable

/**
 *  Packet data. Header with body data.
 *
 *  @param error error
 *
 *  @return data
 */
- (nullable NSData *)export:(NSError * __autoreleasing _Nullable *)error {
    return [PGPPacket buildPacketOfType:self.tag withBody:^NSData * {
        return [self buildKeyBodyDataAndForceV4:NO];
    }];
}

#pragma mark - Encrypt & Decrypt

// data is mEMEEncoded
- (nullable NSArray<PGPMPI *> *)encryptData:(NSData *)data withPublicKeyAlgorithm:(PGPPublicKeyAlgorithm)publicKeyAlgorithm encodedSymmetricKey:(NSData * __autoreleasing _Nullable *)encodedSymmetricKey {
    switch (publicKeyAlgorithm) {
        case PGPPublicKeyAlgorithmRSA:
        case PGPPublicKeyAlgorithmRSAEncryptOnly:
        case PGPPublicKeyAlgorithmRSASignOnly: {
            // return encrypted m
            let encryptedMData = [PGPRSA publicEncrypt:data withPublicKeyPacket:self];
            let m = [[PGPMPI alloc] initWithData:encryptedMData identifier:PGPMPIdentifierM];
            return @[m];
        } break;
        case PGPPublicKeyAlgorithmElgamal: {
            let bigNums = [PGPElgamal publicEncrypt:data withPublicKeyPacket:self];
            let g_k = [[PGPMPI alloc] initWithBigNum:bigNums[0] identifier:PGPMPIdentifierG];
            let m = [[PGPMPI alloc] initWithBigNum:bigNums[1] identifier:PGPMPIdentifierM];
            return @[g_k, m];
        } break;
        case PGPPublicKeyAlgorithmECDH: {
            NSData *publicKey = nil; // V
            if (![PGPEC publicEncrypt:data withPublicKeyPacket:self publicKey:&publicKey encodedSymmetricKey:encodedSymmetricKey]) {
                return nil;
            }
            return @[[[PGPMPI alloc] initWithData:publicKey identifier:PGPMPIdentifierV]];
        } break;
        case PGPPublicKeyAlgorithmECDSA:
        case PGPPublicKeyAlgorithmDSA:
        case PGPPublicKeyAlgorithmElgamalEncryptorSign:
        case PGPPublicKeyAlgorithmDiffieHellman:
        case PGPPublicKeyAlgorithmEdDSA:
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
            PGPLogWarning(@"Algorithm %@ is not supported.", @(publicKeyAlgorithm));
        break;
    }
    return nil;
}

#pragma mark - isEqual

- (BOOL)isEqual:(id)other {
    if (self == other) { return YES; }
    if ([super isEqual:other] && [other isKindOfClass:self.class]) {
        return [self isEqualToKeyPacket:other];
    }
    return NO;
}

- (BOOL)isEqualToKeyPacket:(PGPPublicKeyPacket *)packet {
    return self.version == packet.version &&
           self.publicKeyAlgorithm == packet.publicKeyAlgorithm &&
           self.V3validityPeriod == packet.V3validityPeriod &&
           PGPEqualObjects(self.createDate, packet.createDate) &&
           PGPEqualObjects(self.publicMPIs, packet.publicMPIs) &&
           PGPEqualObjects(self.rawPublicKeyData, packet.rawPublicKeyData) &&
           PGPEqualObjects(self.curveOID, packet.curveOID) &&
           PGPEqualObjects(self.curveKDFParameters, packet.curveKDFParameters);
}

- (NSUInteger)hash __attribute__((no_sanitize("unsigned-integer-overflow"))) {
    NSUInteger prime = 31;
    NSUInteger result = [super hash];
    result = prime * result + self.version;
    result = prime * result + self.publicKeyAlgorithm;
    result = prime * result + self.V3validityPeriod;
    result = prime * result + self.createDate.hash;
    result = prime * result + self.publicMPIs.hash;
    result = prime * result + self.rawPublicKeyData.hash;
    result = prime * result + self.curveOID.hash;
    result = prime * result + self.curveKDFParameters.hash;
    return result;
}


#pragma mark - NSCopying

- (id)copyWithZone:(nullable NSZone *)zone {
    let _Nullable duplicate = PGPCast([super copyWithZone:zone], PGPPublicKeyPacket);
    if (!duplicate) {
        return nil;
    }
    duplicate.version = self.version;
    duplicate.publicKeyAlgorithm = self.publicKeyAlgorithm;
    duplicate.V3validityPeriod = self.V3validityPeriod;
    duplicate.createDate = self.createDate;
    duplicate.publicMPIs = [[NSArray alloc] initWithArray:self.publicMPIs ?: @[] copyItems:YES];
    duplicate.rawPublicKeyData = self.rawPublicKeyData;
    duplicate.curveOID = self.curveOID;
    duplicate.curveKDFParameters = self.curveKDFParameters;
    return duplicate;
}

@end

NS_ASSUME_NONNULL_END
