//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPKeyGenerator.h"
#import "PGPCompositeKEM.h"
#import "PGPPQCSignatures.h"
#import "PGPTypes.h"
#import "PGPPartialSubKey+Private.h"
#import "PGPPartialKey+Private.h"
#import "PGPPublicKeyPacket+Private.h"
#import "PGPSecretKeyPacket+Private.h"
#import "PGPSignaturePacket+Private.h"
#import "PGPPublicSubKeyPacket.h"
#import "PGPSecretSubKeyPacket.h"
#import "PGPSignatureSubpacketEmbeddedSignature.h"
#import "PGPUser+Private.h"
#import "PGPLogging.h"
#import "PGPUserIDPacket.h"
#import "PGPCryptoHash.h"
#import "PGPCryptoUtils.h"
#import "PGPFoundation.h"
#import "PGPRSA.h"
#import "PGPDSA.h"
#import "PGPEC.h"
#import "PGPCryptoCFB.h"
#import <openssl/crypto.h>
#import "PGPMacros+Private.h"
#import "NSData+PGPUtils.h"
#import "NSMutableData+PGPUtils.h"
#import "PGPKeySpec.h"

NS_ASSUME_NONNULL_BEGIN

@interface PGPKeyGenerator ()

@end

@implementation PGPKeyGenerator

+ (BOOL)isSupportedPQCHashAlgorithm:(PGPHashAlgorithm)hashAlgorithm {
    if (hashAlgorithm == PGPHashMD5 || hashAlgorithm == PGPHashSHA1 || hashAlgorithm == PGPHashRIPEMD160) {
        return NO;
    }
    NSUInteger hashSize = [PGPCryptoUtils hashSizeOfHashAlhorithm:hashAlgorithm];
    return hashSize != NSNotFound && hashSize >= 32;
}

+ (PGPPublicKeyPacket *)rawPublicKeyPacketWithVersion:(UInt8)version
                                            algorithm:(PGPPublicKeyAlgorithm)algorithm
                                           createDate:(NSDate *)createDate
                                               rawKey:(NSData *)rawKey
                                               subkey:(BOOL)subkey {
    PGPPublicKeyPacket *packet = subkey ? [[PGPPublicSubKeyPacket alloc] init] : [[PGPPublicKeyPacket alloc] init];
    packet.version = version;
    packet.createDate = createDate;
    packet.publicKeyAlgorithm = algorithm;
    packet.rawPublicKeyData = rawKey;
    packet.publicMPIs = @[];
    return packet;
}

+ (PGPSecretKeyPacket *)rawSecretKeyPacketWithVersion:(UInt8)version
                                            algorithm:(PGPPublicKeyAlgorithm)algorithm
                                           createDate:(NSDate *)createDate
                                            rawPublic:(NSData *)rawPublic
                                            rawSecret:(NSData *)rawSecret
                                               subkey:(BOOL)subkey {
    PGPSecretKeyPacket *packet = subkey ? [[PGPSecretSubKeyPacket alloc] init] : [[PGPSecretKeyPacket alloc] init];
    packet.version = version;
    packet.createDate = createDate;
    packet.publicKeyAlgorithm = algorithm;
    packet.rawPublicKeyData = rawPublic;
    packet.rawSecretKeyData = rawSecret;
    packet.publicMPIs = @[];
    packet.secretMPIs = @[];
    packet.s2kUsage = PGPS2KUsageNonEncrypted;
    return packet;
}

+ (nullable PGPSignaturePacket *)signedSelfSignatureOfType:(PGPSignatureType)type
                                                   version:(UInt8)version
                                                 algorithm:(PGPPublicKeyAlgorithm)algorithm
                                             hashAlgorithm:(PGPHashAlgorithm)hashAlgorithm
                                          hashedSubpackets:(NSArray<PGPSignatureSubpacket *> *)hashedSubpackets
                                                   withKey:(PGPKey *)signingKey
                                                    subKey:(nullable PGPKey *)subKey
                                                    userID:(nullable NSString *)userID
                                                     error:(NSError * __autoreleasing _Nullable * _Nullable)error {
    PGPSignaturePacket *sig = [PGPSignaturePacket signaturePacket:type hashAlgorithm:hashAlgorithm];
    sig.version = version;
    sig.publicKeyAlgorithm = algorithm;
    sig.hashedSubpackets = hashedSubpackets;
    sig.unhashedSubpackets = @[];
    if (![sig signData:nil withKey:signingKey subKey:subKey passphrase:nil userID:userID error:error]) {
        return nil;
    }
    return sig;
}

+ (BOOL)encryptV4RawSecretPacket:(PGPSecretKeyPacket *)secPkt
                      passphrase:(NSString *)passphrase
                   hashAlgorithm:(PGPHashAlgorithm)hashAlgorithm
                           error:(NSError * __autoreleasing _Nullable * _Nullable)error {
    secPkt.s2kUsage = PGPS2KUsageEncryptedAndHashed;
    secPkt.symmetricAlgorithm = PGPSymmetricAES256;
    PGPS2K *s2k = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierIteratedAndSalted hashAlgorithm:hashAlgorithm];
    secPkt.s2k = s2k;
    NSData *iv = [PGPCryptoUtils randomData:[PGPCryptoUtils blockSizeOfSymmetricAlhorithm:PGPSymmetricAES256]];
    secPkt.ivData = iv;

    NSData *sessionKey = [s2k produceSessionKeyWithPassphrase:passphrase symmetricAlgorithm:PGPSymmetricAES256];
    if (!sessionKey) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Failed to derive S2K key"}]; }
        return NO;
    }

    NSMutableData *plain = [secPkt.rawSecretKeyData mutableCopy];
    [plain appendData:[secPkt.rawSecretKeyData pgp_SHA1]];
    NSData *enc = [PGPCryptoCFB encryptData:plain sessionKeyData:sessionKey symmetricAlgorithm:PGPSymmetricAES256 iv:iv syncCFB:NO];
    OPENSSL_cleanse(plain.mutableBytes, plain.length);
    if ([sessionKey isKindOfClass:NSMutableData.class]) {
        OPENSSL_cleanse(((NSMutableData *)sessionKey).mutableBytes, sessionKey.length);
    }
    if (!enc) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Failed to encrypt v4 secret key material"}]; }
        return NO;
    }
    secPkt.encryptedMPIPartData = enc;
    secPkt.rawSecretKeyData = nil;
    return YES;
}

+ (nullable PGPKey *)generateV6KeyWithPrimaryAlgorithm:(PGPPublicKeyAlgorithm)primaryAlgorithm mlKemAlgorithm:(PGPPublicKeyAlgorithm)mlKemAlgorithm userID:(NSString *)userID hashAlgorithm:(PGPHashAlgorithm)hashAlgorithm passphrase:(nullable NSString *)passphrase error:(NSError * __autoreleasing _Nullable * _Nullable)error {
    BOOL validPrimary = primaryAlgorithm >= PGPPublicKeyAlgorithmMLDSA65_Ed25519 && primaryAlgorithm <= PGPPublicKeyAlgorithmSLHDSA256s && [PGPPQCSignatures supportsAlgorithm:primaryAlgorithm];
    if (!validPrimary || (mlKemAlgorithm != PGPPublicKeyAlgorithmMLKEM768_X25519 && mlKemAlgorithm != PGPPublicKeyAlgorithmMLKEM1024_X448)) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Unsupported v6 PQC primary or ML-KEM subkey algorithm"}];
        }
        return nil;
    }
    if (!userID.length || ![self isSupportedPQCHashAlgorithm:hashAlgorithm]) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Invalid userID or hash algorithm for v6 PQC key generation"}];
        }
        return nil;
    }

    // 1. Generate raw primary (PQC signing) and subkey (composite ML-KEM) keypairs.
    NSData *primSecRaw = nil;
    NSData *primPubRaw = [PGPPQCSignatures generatePublicKeyForAlgorithm:primaryAlgorithm secretKeyData:&primSecRaw error:error];
    if (!primPubRaw || !primSecRaw) {
        return nil;
    }
    NSData *subSecRaw = nil;
    NSData *subPubRaw = [PGPCompositeKEM generatePublicKeyForAlgorithm:mlKemAlgorithm secretKeyData:&subSecRaw error:error];
    if (!subPubRaw || !subSecRaw) {
        if ([primSecRaw isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)primSecRaw).mutableBytes, primSecRaw.length); }
        return nil;
    }

    // 2. Assemble key packets.
    NSDate *now = [NSDate dateWithTimeIntervalSince1970:(NSTimeInterval)(uint32_t)[[NSDate date] timeIntervalSince1970]];
    PGPPublicKeyPacket *pubPrim = [self rawPublicKeyPacketWithVersion:0x06 algorithm:primaryAlgorithm createDate:now rawKey:primPubRaw subkey:NO];
    PGPSecretKeyPacket *secPrim = [self rawSecretKeyPacketWithVersion:0x06 algorithm:primaryAlgorithm createDate:now rawPublic:primPubRaw rawSecret:primSecRaw subkey:NO];
    PGPPublicKeyPacket *pubSub = [self rawPublicKeyPacketWithVersion:0x06 algorithm:mlKemAlgorithm createDate:now rawKey:subPubRaw subkey:YES];
    PGPSecretKeyPacket *secSub = [self rawSecretKeyPacketWithVersion:0x06 algorithm:mlKemAlgorithm createDate:now rawPublic:subPubRaw rawSecret:subSecRaw subkey:YES];
    if ([primSecRaw isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)primSecRaw).mutableBytes, primSecRaw.length); }
    if ([subSecRaw isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)subSecRaw).mutableBytes, subSecRaw.length); }

    NSData *fpValue = [pubPrim.fingerprint exportFingerprintSubpacketData];
    PGPUserIDPacket *uidPacket = [[PGPUserIDPacket alloc] initWithUserID:userID];
    PGPKey *signingKeyPair = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[secPrim]]
                                                     publicKey:[[PGPPartialKey alloc] initWithPackets:@[pubPrim]]];
    PGPKey *subKeyPair = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[secSub]]
                                                 publicKey:[[PGPPartialKey alloc] initWithPackets:@[pubSub]]];

    // 3. Sign Direct Key (0x1F), User ID Certification (0x13), and Subkey Binding (0x18).
    NSArray<NSNumber *> *preferredHashes = (hashAlgorithm == PGPHashSHA256) ? @[@(PGPHashSHA256)] : @[@(hashAlgorithm), @(PGPHashSHA256)];
    NSData *aeadPrefs = [NSData dataWithBytes:(const UInt8[]){0x09, 0x02} length:2];

    PGPSignaturePacket *directSig = [self signedSelfSignatureOfType:PGPSignatureDirectlyOnKey
                                                            version:6
                                                          algorithm:primaryAlgorithm
                                                      hashAlgorithm:hashAlgorithm
                                                   hashedSubpackets:@[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:now],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowCertifyOtherKeys), @(PGPSignatureFlagAllowSignData)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePreferredSymetricAlgorithm andValue:@[@(PGPSymmetricAES256), @(PGPSymmetricAES128)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePreferredAEADCiphersuites andValue:aeadPrefs],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePreferredHashAlgorithm andValue:preferredHashes],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePreferredCompressionAlgorithm andValue:@[@(PGPCompressionUncompressed)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeFeatures andValue:@[@(PGPFeatureModificationDetection), @(0x08)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:fpValue]
    ]
                                                            withKey:signingKeyPair
                                                             subKey:nil
                                                             userID:nil
                                                              error:error];
    if (!directSig) { return nil; }

    // Attach the freshly signed 0x1F metadata signature so signingKeyPair is a complete v6 signing key.
    signingKeyPair = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[secPrim, directSig]]
                                             publicKey:[[PGPPartialKey alloc] initWithPackets:@[pubPrim, directSig]]];

    PGPSignaturePacket *certSig = [self signedSelfSignatureOfType:PGPSignaturePositiveCertificationUserIDandPublicKey
                                                          version:6
                                                        algorithm:primaryAlgorithm
                                                    hashAlgorithm:hashAlgorithm
                                                 hashedSubpackets:@[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:now],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePrimaryUserID andValue:@(YES)],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:fpValue]
    ]
                                                          withKey:signingKeyPair
                                                           subKey:nil
                                                           userID:userID
                                                            error:error];
    if (!certSig) { return nil; }

    PGPSignaturePacket *bindSig = [self signedSelfSignatureOfType:PGPSignatureSubkeyBinding
                                                          version:6
                                                        algorithm:primaryAlgorithm
                                                    hashAlgorithm:hashAlgorithm
                                                 hashedSubpackets:@[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:now],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowEncryptStorage), @(PGPSignatureFlagAllowEncryptCommunications)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:fpValue]
    ]
                                                          withKey:signingKeyPair
                                                           subKey:subKeyPair
                                                           userID:nil
                                                            error:error];
    if (!bindSig) { return nil; }

    // 4. Protect secret keys with Argon2 + OCB AEAD when a passphrase is provided.
    if (passphrase.length > 0) {
        if (![secPrim encryptRawSecretWithPassphrase:passphrase argon2EncodedMemory:16 error:error] ||
            ![secSub encryptRawSecretWithPassphrase:passphrase argon2EncodedMemory:16 error:error]) {
            return nil;
        }
    }

    PGPPartialKey *secretPartial = [[PGPPartialKey alloc] initWithPackets:@[secPrim, directSig, uidPacket, certSig, secSub, bindSig]];
    PGPPartialKey *publicPartial = [[PGPPartialKey alloc] initWithPackets:@[pubPrim, directSig, uidPacket, certSig, pubSub, bindSig]];
    return [[PGPKey alloc] initWithSecretKey:secretPartial publicKey:publicPartial];
}

+ (nullable PGPKey *)generateV4KeyWithMLKEMSubkeyForUserID:(NSString *)userID mlKemAlgorithm:(PGPPublicKeyAlgorithm)mlKemAlgorithm hashAlgorithm:(PGPHashAlgorithm)hashAlgorithm passphrase:(nullable NSString *)passphrase error:(NSError * __autoreleasing _Nullable * _Nullable)error {
    if (mlKemAlgorithm != PGPPublicKeyAlgorithmMLKEM768_X25519) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"v4 keys support only ML-KEM-768+X25519 (ID 35) subkeys per RFC 9980 §3.5"}];
        }
        return nil;
    }
    if (!userID.length || ![self isSupportedPQCHashAlgorithm:hashAlgorithm]) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Invalid userID or hash algorithm for ML-KEM key generation"}];
        }
        return nil;
    }

    // 1. Generate raw primary (Ed25519) and subkey (ML-KEM-768+X25519) keypairs.
    NSData *primSecRaw = nil;
    NSData *primPubRaw = [PGPPQCSignatures generatePublicKeyForAlgorithm:PGPPublicKeyAlgorithmEd25519 secretKeyData:&primSecRaw error:error];
    if (!primPubRaw || !primSecRaw) {
        return nil;
    }
    NSData *subSecRaw = nil;
    NSData *subPubRaw = [PGPCompositeKEM generatePublicKeyForAlgorithm:mlKemAlgorithm secretKeyData:&subSecRaw error:error];
    if (!subPubRaw || !subSecRaw) {
        if ([primSecRaw isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)primSecRaw).mutableBytes, primSecRaw.length); }
        return nil;
    }

    // 2. Assemble key packets.
    NSDate *now = [NSDate dateWithTimeIntervalSince1970:(NSTimeInterval)(uint32_t)[[NSDate date] timeIntervalSince1970]];
    PGPPublicKeyPacket *pubPrim = [self rawPublicKeyPacketWithVersion:0x04 algorithm:PGPPublicKeyAlgorithmEd25519 createDate:now rawKey:primPubRaw subkey:NO];
    PGPSecretKeyPacket *secPrim = [self rawSecretKeyPacketWithVersion:0x04 algorithm:PGPPublicKeyAlgorithmEd25519 createDate:now rawPublic:primPubRaw rawSecret:primSecRaw subkey:NO];
    PGPPublicKeyPacket *pubSub = [self rawPublicKeyPacketWithVersion:0x04 algorithm:mlKemAlgorithm createDate:now rawKey:subPubRaw subkey:YES];
    PGPSecretKeyPacket *secSub = [self rawSecretKeyPacketWithVersion:0x04 algorithm:mlKemAlgorithm createDate:now rawPublic:subPubRaw rawSecret:subSecRaw subkey:YES];
    if ([primSecRaw isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)primSecRaw).mutableBytes, primSecRaw.length); }
    if ([subSecRaw isKindOfClass:NSMutableData.class]) { OPENSSL_cleanse(((NSMutableData *)subSecRaw).mutableBytes, subSecRaw.length); }

    PGPUserIDPacket *uidPacket = [[PGPUserIDPacket alloc] initWithUserID:userID];
    PGPKey *signingKeyPair = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[secPrim, uidPacket]]
                                                     publicKey:[[PGPPartialKey alloc] initWithPackets:@[pubPrim, uidPacket]]];
    PGPKey *subKeyPair = [[PGPKey alloc] initWithSecretKey:[[PGPPartialKey alloc] initWithPackets:@[secSub]]
                                                 publicKey:[[PGPPartialKey alloc] initWithPackets:@[pubSub]]];

    // 3. Sign User ID Certification (0x13) and Subkey Binding (0x18).
    NSData *fpValue = [pubPrim.fingerprint exportFingerprintSubpacketData];
    NSArray<NSNumber *> *preferredHashes = (hashAlgorithm == PGPHashSHA256) ? @[@(PGPHashSHA256)] : @[@(hashAlgorithm), @(PGPHashSHA256)];

    PGPSignaturePacket *certSig = [self signedSelfSignatureOfType:PGPSignaturePositiveCertificationUserIDandPublicKey
                                                          version:4
                                                        algorithm:PGPPublicKeyAlgorithmEd25519
                                                    hashAlgorithm:hashAlgorithm
                                                 hashedSubpackets:@[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:now],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowCertifyOtherKeys), @(PGPSignatureFlagAllowSignData)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePreferredSymetricAlgorithm andValue:@[@(PGPSymmetricAES256), @(PGPSymmetricAES128)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePreferredHashAlgorithm andValue:preferredHashes],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeFeatures andValue:@[@(PGPFeatureModificationDetection)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePrimaryUserID andValue:@(YES)],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:fpValue]
    ]
                                                          withKey:signingKeyPair
                                                           subKey:nil
                                                           userID:userID
                                                            error:error];
    if (!certSig) { return nil; }

    PGPSignaturePacket *bindSig = [self signedSelfSignatureOfType:PGPSignatureSubkeyBinding
                                                          version:4
                                                        algorithm:PGPPublicKeyAlgorithmEd25519
                                                    hashAlgorithm:hashAlgorithm
                                                 hashedSubpackets:@[
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:now],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowEncryptStorage), @(PGPSignatureFlagAllowEncryptCommunications)]],
        [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:fpValue]
    ]
                                                          withKey:signingKeyPair
                                                           subKey:subKeyPair
                                                           userID:nil
                                                            error:error];
    if (!bindSig) { return nil; }

    // 4. Protect v4 secret keys with S2K 254 + AES-256-CFB when a passphrase is provided.
    if (passphrase.length > 0) {
        if (![self encryptV4RawSecretPacket:secPrim passphrase:passphrase hashAlgorithm:hashAlgorithm error:error] ||
            ![self encryptV4RawSecretPacket:secSub passphrase:passphrase hashAlgorithm:hashAlgorithm error:error]) {
            return nil;
        }
    }

    PGPPartialKey *secretPartial = [[PGPPartialKey alloc] initWithPackets:@[secPrim, uidPacket, certSig, secSub, bindSig]];
    PGPPartialKey *publicPartial = [[PGPPartialKey alloc] initWithPackets:@[pubPrim, uidPacket, certSig, pubSub, bindSig]];
    return [[PGPKey alloc] initWithSecretKey:secretPartial publicKey:publicPartial];
}

- (instancetype)init {
    return [self initWithAlgorithm:PGPPublicKeyAlgorithmRSA keyBitsLength:3072 cipherAlgorithm:PGPSymmetricAES256 hashAlgorithm:PGPHashSHA256];
}

- (instancetype)initWithAlgorithm:(PGPPublicKeyAlgorithm)algorithm keyBitsLength:(int)bits cipherAlgorithm:(PGPSymmetricAlgorithm)cipherAlgorithm hashAlgorithm:(PGPHashAlgorithm)hashAlgorithm {
    if ((self = [super init])) {
        _keyAlgorithm = algorithm;
        _keyBitsLength = bits;
        _createDate = NSDate.date;
        _version = 0x04;
        _cipherAlgorithm = cipherAlgorithm;
        _hashAlgorithm = hashAlgorithm;
        switch(algorithm) {
            case PGPPublicKeyAlgorithmEdDSA:
                _curveKind = PGPCurveEd25519;
                break;
            case PGPPublicKeyAlgorithmECDH:
                _curveKind = PGPCurve25519;
                break;
            default:
                // TODO: check other algorithms
                break;
        }
    }
    return self;
}

- (nullable PGPKeyMaterial *)fillMPIForPublic:(PGPPublicKeyPacket *)publicKeyPacket andSecret:(PGPSecretKeyPacket *)secretKeyPacket withKeyAlgorithm:(PGPPublicKeyAlgorithm)publicKeyAlgorithm bits:(int)bits {
    PGPKeyMaterial *keyMaterial = nil;

    switch (publicKeyAlgorithm) {
        case PGPPublicKeyAlgorithmRSA:
        case PGPPublicKeyAlgorithmRSAEncryptOnly:
        case PGPPublicKeyAlgorithmRSASignOnly: {
            keyMaterial = [PGPRSA generateNewKeyMPIArray:bits];
            publicKeyPacket.publicMPIs = @[keyMaterial.n, keyMaterial.e];
            secretKeyPacket.secretMPIs = @[keyMaterial.d, keyMaterial.p, keyMaterial.q, keyMaterial.u];
        } break;
        case PGPPublicKeyAlgorithmDSA:{
            keyMaterial = [PGPDSA generateNewKeyMPIArray:bits];
            publicKeyPacket.publicMPIs = @[keyMaterial.p, keyMaterial.q, keyMaterial.g, keyMaterial.y];
            secretKeyPacket.secretMPIs = @[keyMaterial.x];
        } break;
        case PGPPublicKeyAlgorithmElgamal:
        case PGPPublicKeyAlgorithmECDH: {
            keyMaterial = [PGPEC generateNewKeyMPIArray:PGPCurve25519];
            publicKeyPacket.publicMPIs = @[keyMaterial.q];
            secretKeyPacket.secretMPIs = @[keyMaterial.d];
        } break;
        case PGPPublicKeyAlgorithmECDSA:
        case PGPPublicKeyAlgorithmElgamalEncryptorSign:
        case PGPPublicKeyAlgorithmDiffieHellman:
            PGPLogWarning(@"Not implemented");
            break;
        case PGPPublicKeyAlgorithmEdDSA: {
            keyMaterial = [PGPEC generateNewKeyMPIArray:PGPCurveEd25519];
            publicKeyPacket.publicMPIs = @[keyMaterial.q];
            secretKeyPacket.secretMPIs = @[keyMaterial.d];
        } break;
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
            PGPLogWarning(@"Not supported");
            break;
    }

    secretKeyPacket.publicMPIs = publicKeyPacket.publicMPIs;
    return keyMaterial;
}

- (nullable PGPKey *)buildKeyWithPassphrase:(nullable NSString *)passphrase {
    // Public key
    let publicKeyPacket = [[PGPPublicKeyPacket alloc] init];
    publicKeyPacket.version = self.version;
    publicKeyPacket.publicKeyAlgorithm = self.keyAlgorithm;
    publicKeyPacket.createDate = self.createDate;
    publicKeyPacket.curveOID = [[PGPCurveOID alloc] initWithCurveKind:_curveKind];
    
    // Secret Key
    let secretKeyPacket = [[PGPSecretKeyPacket alloc] init];
    secretKeyPacket.version = self.version;
    secretKeyPacket.publicKeyAlgorithm = publicKeyPacket.publicKeyAlgorithm;
    secretKeyPacket.symmetricAlgorithm = self.cipherAlgorithm;
    secretKeyPacket.createDate = publicKeyPacket.createDate;
    secretKeyPacket.curveOID = [[PGPCurveOID alloc] initWithCurveKind:_curveKind];
    
    
    // Fill MPIs
    [self fillMPIForPublic:publicKeyPacket andSecret:secretKeyPacket withKeyAlgorithm:self.keyAlgorithm bits:self.keyBitsLength];

    // Encrypt with passphrase
    NSUInteger blockSize = [PGPCryptoUtils blockSizeOfSymmetricAlhorithm:secretKeyPacket.symmetricAlgorithm];
    if (!passphrase) {
        secretKeyPacket.s2kUsage = PGPS2KUsageNonEncrypted;
        secretKeyPacket.s2k = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierSimple hashAlgorithm:self.hashAlgorithm];
        secretKeyPacket.ivData = [NSMutableData dataWithLength:blockSize];
    } else {
        secretKeyPacket.ivData = [PGPCryptoUtils randomData:blockSize];
        secretKeyPacket.s2kUsage = PGPS2KUsageEncryptedAndHashed;

        let s2k = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierIteratedAndSalted hashAlgorithm:self.hashAlgorithm];
        secretKeyPacket.s2k = s2k;

        // build encryptedMPIPartData
        let plaintextMPIPartData = [NSMutableData data];

        for (PGPMPI *mpi in secretKeyPacket.secretMPIs) {
            [plaintextMPIPartData pgp_appendData:[mpi exportMPI]];
        }

        switch (secretKeyPacket.s2kUsage) {
            case PGPS2KUsageEncryptedAndHashed: {
                // a 20-octet SHA-1 hash of the plaintext of the algorithm-specific portion
                let hashData = plaintextMPIPartData.pgp_SHA1;
                [plaintextMPIPartData pgp_appendData:hashData];
            } break;
            case PGPS2KUsageEncrypted: {
                // a two-octet checksum of the plaintext of the algorithm-specific portion
                UInt16 checksum = CFSwapInt16HostToBig(plaintextMPIPartData.pgp_Checksum);
                [plaintextMPIPartData appendBytes:&checksum length:2];
            } break;
            default:
                break;
        }

        let sessionKeyData = [s2k produceSessionKeyWithPassphrase:PGPNN(passphrase) symmetricAlgorithm:self.cipherAlgorithm];
        if (sessionKeyData) {
            secretKeyPacket.encryptedMPIPartData = [PGPCryptoCFB encryptData:plaintextMPIPartData sessionKeyData:sessionKeyData symmetricAlgorithm:self.cipherAlgorithm iv:secretKeyPacket.ivData syncCFB:NO];
        }
    }

    // Create Key
    let partialPublicKey = [[PGPPartialKey alloc] initWithPackets:@[publicKeyPacket]];
    let partialSecretKey = [[PGPPartialKey alloc] initWithPackets:@[secretKeyPacket]];
    return [[PGPKey alloc] initWithSecretKey:partialSecretKey publicKey:partialPublicKey];
}

- (PGPKey *)addSubKeyTo:(PGPKey *)parentKey passphrase:(nullable NSString *)passphrase spec:(PGPKeySpec*)keySpec {
    let publicSubKeyPacket = [[PGPPublicSubKeyPacket alloc] init];
    publicSubKeyPacket.version = self.version;
    publicSubKeyPacket.publicKeyAlgorithm = keySpec.keyAlgorithm;
    publicSubKeyPacket.curveKDFParameters = keySpec.kdfParameters;
    publicSubKeyPacket.createDate = self.createDate;
    publicSubKeyPacket.curveOID = keySpec.curve;
    
    // Secret Key
    let secretSubKeyPacket = [[PGPSecretSubKeyPacket alloc] init];
    secretSubKeyPacket.version = self.version;
    secretSubKeyPacket.publicKeyAlgorithm = publicSubKeyPacket.publicKeyAlgorithm;
    secretSubKeyPacket.curveKDFParameters = publicSubKeyPacket.curveKDFParameters;
    secretSubKeyPacket.symmetricAlgorithm = self.cipherAlgorithm;
    secretSubKeyPacket.createDate = publicSubKeyPacket.createDate;
    secretSubKeyPacket.curveOID = publicSubKeyPacket.curveOID;
    
    // Fill MPIs
    [self fillMPIForPublic:publicSubKeyPacket andSecret:secretSubKeyPacket withKeyAlgorithm:keySpec.keyAlgorithm bits:keySpec.keyBitsLength];
    
    // TODO: refactor duplicated code
    NSUInteger blockSize = [PGPCryptoUtils blockSizeOfSymmetricAlhorithm:secretSubKeyPacket.symmetricAlgorithm];
    if (!passphrase) {
        secretSubKeyPacket.s2kUsage = PGPS2KUsageNonEncrypted;
        secretSubKeyPacket.s2k = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierSimple hashAlgorithm:self.hashAlgorithm];
        secretSubKeyPacket.ivData = [NSMutableData dataWithLength:blockSize];
    } else {
        secretSubKeyPacket.ivData = [PGPCryptoUtils randomData:blockSize];
        secretSubKeyPacket.s2kUsage = PGPS2KUsageEncryptedAndHashed;

        let s2k = [[PGPS2K alloc] initWithSpecifier:PGPS2KSpecifierIteratedAndSalted hashAlgorithm:self.hashAlgorithm];
        secretSubKeyPacket.s2k = s2k;

        // build encryptedMPIPartData
        let plaintextMPIPartData = [NSMutableData data];

        for (PGPMPI *mpi in secretSubKeyPacket.secretMPIs) {
            [plaintextMPIPartData pgp_appendData:[mpi exportMPI]];
        }

        switch (secretSubKeyPacket.s2kUsage) {
            case PGPS2KUsageEncryptedAndHashed: {
                // a 20-octet SHA-1 hash of the plaintext of the algorithm-specific portion
                let hashData = plaintextMPIPartData.pgp_SHA1;
                [plaintextMPIPartData pgp_appendData:hashData];
            } break;
            case PGPS2KUsageEncrypted: {
                // a two-octet checksum of the plaintext of the algorithm-specific portion
                UInt16 checksum = CFSwapInt16HostToBig(plaintextMPIPartData.pgp_Checksum);
                [plaintextMPIPartData appendBytes:&checksum length:2];
            } break;
            default:
                break;
        }

        let sessionKeyData = [s2k produceSessionKeyWithPassphrase:PGPNN(passphrase) symmetricAlgorithm:self.cipherAlgorithm];
        if (sessionKeyData) {
            secretSubKeyPacket.encryptedMPIPartData = [PGPCryptoCFB encryptData:plaintextMPIPartData sessionKeyData:sessionKeyData symmetricAlgorithm:self.cipherAlgorithm iv:secretSubKeyPacket.ivData syncCFB:NO];
        }
    }

    // Create Key
    let publicSubKey = [[PGPPartialSubKey alloc] initWithPacket:publicSubKeyPacket];
    let secretSubKey = [[PGPPartialSubKey alloc] initWithPacket:secretSubKeyPacket];

    parentKey.publicKey.subKeys = [parentKey.publicKey.subKeys arrayByAddingObject:publicSubKey];
    parentKey.secretKey.subKeys = [parentKey.secretKey.subKeys arrayByAddingObject:secretSubKey];

    return [[PGPKey alloc] initWithSecretKey:secretSubKey publicKey:publicSubKey];
}

// original solution for RSA key pair
- (PGPKey *)addSubKeyTo:(PGPKey *)parentKey passphrase:(nullable NSString *)passphrase {
    let spec = [[PGPKeySpec alloc] initWithKeyAlgorithm:self.keyAlgorithm withKeyBitsLength:3072];
    return [self addSubKeyTo:parentKey passphrase:passphrase spec:spec];
}

- (NSArray<PGPSignatureSubpacket *> *)signatureCommonHashedSubpackets {
    return @[
             [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:self.createDate],
             [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowSignData), @(PGPSignatureFlagAllowCertifyOtherKeys)]],
             [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePreferredHashAlgorithm andValue:@[@(PGPHashSHA256), @(PGPHashSHA384), @(PGPHashSHA512)]],
             [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePreferredSymetricAlgorithm andValue:@[@(PGPSymmetricAES256), @(PGPSymmetricAES192), @(PGPSymmetricAES128), @(PGPSymmetricCAST5), @(PGPSymmetricTripleDES), @(PGPSymmetricIDEA)]],
             [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePreferredCompressionAlgorithm andValue:@[@(PGPCompressionZLIB), @(PGPCompressionZIP), @(PGPCompressionBZIP2)]],
             [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeFeatures andValue:@[@(PGPFeatureModificationDetection)]],
             [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyServerPreference andValue:@[@(PGPKeyServerPreferenceNoModify)]]
     ];
}

- (nullable PGPSignaturePacket *)buildPublicSignaturePacketFor:(PGPKey *)key passphrase:(nullable NSString *)passphrase {
    let publicKeyPacket = PGPCast(key.publicKey.primaryKeyPacket, PGPPublicKeyPacket);

    let publicKeySignaturePacket = [PGPSignaturePacket signaturePacket:PGPSignaturePositiveCertificationUserIDandPublicKey hashAlgorithm:self.hashAlgorithm];
    publicKeySignaturePacket.version = publicKeyPacket.version;
    publicKeySignaturePacket.publicKeyAlgorithm = publicKeyPacket.publicKeyAlgorithm;

    let issuerKeyIDSubpacket = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerKeyID andValue:publicKeyPacket.keyID];
    
    let fingerprintSubpacket = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[publicKeyPacket.fingerprint exportV4HashedData]];
    
    publicKeySignaturePacket.hashedSubpackets = [self.signatureCommonHashedSubpackets arrayByAddingObject:[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePrimaryUserID andValue:@(YES)]];
    publicKeySignaturePacket.unhashedSubpackets = @[issuerKeyIDSubpacket, fingerprintSubpacket];

    // self sign the signature
    NSError *error;
    let userID = key.publicKey.users.firstObject.userID;
    if (![publicKeySignaturePacket signData:nil withKey:key subKey:nil passphrase:passphrase userID:userID error:&error]) {
        return nil;
    }

    return publicKeySignaturePacket;
}

- (nullable PGPSignaturePacket *)buildSecretSignaturePacketFor:(PGPKey *)key passphrase:(nullable NSString *)passphrase {
    let secretKeyPacket = PGPCast(key.secretKey.primaryKeyPacket, PGPSecretKeyPacket);

    let secretKeySignaturePacket = [PGPSignaturePacket signaturePacket:PGPSignaturePositiveCertificationUserIDandPublicKey hashAlgorithm:self.hashAlgorithm];
    secretKeySignaturePacket.version = secretKeyPacket.version;
    secretKeySignaturePacket.publicKeyAlgorithm = secretKeyPacket.publicKeyAlgorithm;

    let issuerKeyIDSubpacket = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerKeyID andValue:secretKeyPacket.keyID];
    let fingerprintSubpacket = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[secretKeyPacket.fingerprint exportV4HashedData]];
    
    secretKeySignaturePacket.hashedSubpackets = [self.signatureCommonHashedSubpackets arrayByAddingObject:[[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypePrimaryUserID andValue:@(YES)]];
    secretKeySignaturePacket.unhashedSubpackets = @[issuerKeyIDSubpacket, fingerprintSubpacket];

    // self sign the signature
    NSError *error;
    let userID = key.secretKey.users.firstObject.userID;
    if (![secretKeySignaturePacket signData:nil withKey:key subKey:nil passphrase:passphrase userID:userID error:&error]) {
        return nil;
    }

    return secretKeySignaturePacket;
}


- (nullable PGPSignaturePacket *)buildPublicSignaturePacketForSubKey:(PGPKey *)subKey parentKey:(PGPKey *)parentKey passphrase:(nullable NSString *)passphrase {
    NSError *error;

    let publicSubKeyPacket = PGPCast(subKey.publicKey.primaryKeyPacket, PGPPublicSubKeyPacket);

    let publicSubKeySignaturePacket = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyBinding hashAlgorithm:self.hashAlgorithm];
    publicSubKeySignaturePacket.version = publicSubKeyPacket.version;
    publicSubKeySignaturePacket.publicKeyAlgorithm = parentKey.signingSecretKey.publicKeyAlgorithm;

    let creationTimeSubpacket = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:NSDate.date];
    let keyFlagsSubpacket = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowEncryptCommunications), @(PGPSignatureFlagAllowEncryptStorage)]];
    let issuerKeyIDSubpacket = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerKeyID andValue:parentKey.signingSecretKey.keyID];

    // embeded signature
    let embeddedSignaturePacket = [PGPSignaturePacket signaturePacket:PGPSignaturePrimaryKeyBinding hashAlgorithm:self.hashAlgorithm];
    embeddedSignaturePacket.version = 0x04;
    embeddedSignaturePacket.publicKeyAlgorithm = parentKey.signingSecretKey.publicKeyAlgorithm; //publicSubKeyPacket.publicKeyAlgorithm;
    //[embeddedSignaturePacket signData:nil withKey:subKey subKey:nil passphrase:nil userID:nil error:&error];
    [embeddedSignaturePacket signData:nil withKey:parentKey subKey:subKey passphrase:passphrase userID:nil error:&error];
    let subpacketEmbeddedSignature = [[PGPSignatureSubpacketEmbeddedSignature alloc] initWithSignature:embeddedSignaturePacket];
    let embeddedSignatureSubpacket = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeEmbeddedSignature andValue:subpacketEmbeddedSignature];
    let fingerprintSubpacket = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[parentKey.signingSecretKey.fingerprint exportV4HashedData]];
    
    publicSubKeySignaturePacket.hashedSubpackets = @[creationTimeSubpacket, keyFlagsSubpacket, embeddedSignatureSubpacket];
    publicSubKeySignaturePacket.unhashedSubpackets = @[issuerKeyIDSubpacket, fingerprintSubpacket];

    // self sign the signature
    let userID = parentKey.publicKey.users.firstObject.userID;
    if (![publicSubKeySignaturePacket signData:nil withKey:parentKey subKey:subKey passphrase:passphrase userID:userID error:&error]) {
        return nil;
    }

    return publicSubKeySignaturePacket;
}

- (nullable PGPSignaturePacket *)buildSecretSignaturePacketForSubKey:(PGPKey *)subKey parentKey:(PGPKey *)parentKey passphrase:(nullable NSString *)passphrase {
    NSError *error;

    let secretSubKeyPacket = PGPCast(subKey.secretKey.primaryKeyPacket, PGPSecretSubKeyPacket);

    let secretSubKeySignaturePacket = [PGPSignaturePacket signaturePacket:PGPSignatureSubkeyBinding hashAlgorithm:PGPHashSHA256];//self.hashAlgorithm];
    secretSubKeySignaturePacket.version = secretSubKeyPacket.version;
    secretSubKeySignaturePacket.publicKeyAlgorithm = parentKey.signingSecretKey.publicKeyAlgorithm; // secretSubKeyPacket.publicKeyAlgorithm;

    let creationTimeSubpacket = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeSignatureCreationTime andValue:NSDate.date];
    let keyFlagsSubpacket = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeKeyFlags andValue:@[@(PGPSignatureFlagAllowEncryptCommunications), @(PGPSignatureFlagAllowEncryptStorage)]];
    let issuerKeyIDSubpacket = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerKeyID andValue:parentKey.signingSecretKey.keyID];

    // embeded signature
    let embeddedSignaturePacket = [PGPSignaturePacket signaturePacket:PGPSignaturePrimaryKeyBinding hashAlgorithm:self.hashAlgorithm];
    embeddedSignaturePacket.version = secretSubKeyPacket.version;
    embeddedSignaturePacket.publicKeyAlgorithm = parentKey.signingSecretKey.publicKeyAlgorithm; //secretSubKeyPacket.publicKeyAlgorithm;
    [embeddedSignaturePacket signData:nil withKey:parentKey subKey:subKey passphrase:passphrase userID:nil error:&error];
    let subpacketEmbeddedSignature = [[PGPSignatureSubpacketEmbeddedSignature alloc] initWithSignature:embeddedSignaturePacket];
    let embeddedSignatureSubpacket = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeEmbeddedSignature andValue:subpacketEmbeddedSignature];
    let fingerprintSubpacket = [[PGPSignatureSubpacket alloc] initWithType:PGPSignatureSubpacketTypeIssuerFingerprint andValue:[parentKey.signingSecretKey.fingerprint exportV4HashedData]];
    
    secretSubKeySignaturePacket.hashedSubpackets = @[creationTimeSubpacket, keyFlagsSubpacket, embeddedSignatureSubpacket];
    secretSubKeySignaturePacket.unhashedSubpackets = @[issuerKeyIDSubpacket, fingerprintSubpacket];

    // self sign the signature
    let userID = parentKey.secretKey.users.firstObject.userID;
    if (![secretSubKeySignaturePacket signData:nil withKey:parentKey subKey:subKey passphrase:passphrase userID:userID error:&error]) {
        return nil;
    }

    return secretSubKeySignaturePacket;
}

- (PGPKey *)generateFor:(NSString *)userID passphrase:(nullable NSString *)passphrase {
    let key = [self buildKeyWithPassphrase:passphrase];
    let subKey = (self.keyAlgorithm == PGPPublicKeyAlgorithmEdDSA) ?
        [self addSubKeyTo:key passphrase:passphrase spec:[[PGPKeySpec alloc] initWithKeyAlgorithm:PGPPublicKeyAlgorithmECDH withCurve:PGPCurve25519 withKdfParameters:[PGPCurveKDFParameters defaultParameters]]] :
        [self addSubKeyTo:key passphrase:passphrase];

    let userPublic = [[PGPUser alloc] initWithUserIDPacket:[[PGPUserIDPacket alloc] initWithUserID:userID]];
    let userSecret = [[PGPUser alloc] initWithUserIDPacket:[[PGPUserIDPacket alloc] initWithUserID:userID]];
    key.publicKey.users = @[userPublic];
    key.secretKey.users = @[userSecret];

    // Public

    let publicKeySignaturePacket = [self buildPublicSignaturePacketFor:key passphrase:passphrase];
    if (publicKeySignaturePacket) {
        userPublic.selfCertifications = [userPublic.selfCertifications arrayByAddingObject:publicKeySignaturePacket];
    }

    let publicSubKeySignaturePacket = [self buildPublicSignaturePacketForSubKey:subKey parentKey:key passphrase:passphrase];
    key.publicKey.subKeys.firstObject.bindingSignature = publicSubKeySignaturePacket;

    // Secret

    let secretKeySignaturePacket = [self buildSecretSignaturePacketFor:key passphrase:passphrase];
    if (secretKeySignaturePacket) {
        userSecret.selfCertifications = [userSecret.selfCertifications arrayByAddingObject:secretKeySignaturePacket];
    }

    let secretSubKeySignaturePacket = [self buildSecretSignaturePacketForSubKey:subKey parentKey:key passphrase:passphrase];
    key.secretKey.subKeys.firstObject.bindingSignature = secretSubKeySignaturePacket;
    
    return key;
}

@end

NS_ASSUME_NONNULL_END
