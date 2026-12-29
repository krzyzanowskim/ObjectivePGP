//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPPartialKey.h"
#import "PGPPartialKey+Private.h"
#import "PGPLogging.h"
#import "PGPPublicKeyPacket.h"
#import "PGPPublicSubKeyPacket.h"
#import "PGPSecretKeyPacket.h"
#import "PGPSecretSubKeyPacket.h"
#import "PGPSignaturePacket.h"
#import "PGPSignaturePacket+Private.h"
#import "PGPSignatureSubpacket.h"
#import "PGPSignatureSubpacket+Private.h"
#import "PGPPartialSubKey.h"
#import "PGPPartialSubKey+Private.h"
#import "PGPUser.h"
#import "PGPUser+Private.h"
#import "PGPUserAttributePacket.h"
#import "PGPUserAttributeSubpacket.h"
#import "PGPMacros+Private.h"
#import "PGPCryptoUtils.h"
#import "PGPFoundation.h"
#import "NSMutableData+PGPUtils.h"
#import "NSArray+PGPUtils.h"

NS_ASSUME_NONNULL_BEGIN

BOOL PGPAlgorithmIsPQC(PGPPublicKeyAlgorithm alg) {
    return alg >= PGPPublicKeyAlgorithmMLDSA65_Ed25519 && alg <= PGPPublicKeyAlgorithmMLKEM1024_X448;
}

BOOL PGPAlgorithmIsPQCSignature(PGPPublicKeyAlgorithm alg) {
    return alg >= PGPPublicKeyAlgorithmMLDSA65_Ed25519 && alg <= PGPPublicKeyAlgorithmSLHDSA256s;
}

BOOL PGPSymmetricAlgorithmIsAES(PGPSymmetricAlgorithm alg) {
    return alg == PGPSymmetricAES128 || alg == PGPSymmetricAES192 || alg == PGPSymmetricAES256;
}

BOOL PGPAlgorithmSupportsSigning(PGPPublicKeyAlgorithm alg) {
    switch (alg) {
        case PGPPublicKeyAlgorithmRSA:
        case PGPPublicKeyAlgorithmRSASignOnly:
        case PGPPublicKeyAlgorithmDSA:
        case PGPPublicKeyAlgorithmECDSA:
        case PGPPublicKeyAlgorithmEdDSA:
        case PGPPublicKeyAlgorithmEd25519:
        case PGPPublicKeyAlgorithmEd448:
        case PGPPublicKeyAlgorithmMLDSA65_Ed25519:
        case PGPPublicKeyAlgorithmMLDSA87_Ed448:
        case PGPPublicKeyAlgorithmSLHDSA128s:
        case PGPPublicKeyAlgorithmSLHDSA128f:
        case PGPPublicKeyAlgorithmSLHDSA256s:
            return YES;
        default:
            return NO;
    }
}

static NSArray<NSNumber *> *PGPEffectiveSymmetricPreferencesForKey(PGPPartialKey *key, BOOL * _Nullable keyHasPQCOut);

static BOOL PGPCertHasPQCAlgorithm(PGPPartialKey *partial) {
    PGPPublicKeyPacket *prim = PGPCast(partial.primaryKeyPacket, PGPPublicKeyPacket);
    if (prim && PGPAlgorithmIsPQC(prim.publicKeyAlgorithm)) {
        return YES;
    }
    for (PGPPartialSubKey *sub in partial.subKeys) {
        PGPPublicKeyPacket *pk = PGPCast(sub.primaryKeyPacket, PGPPublicKeyPacket);
        if (pk && PGPAlgorithmIsPQC(pk.publicKeyAlgorithm)) {
            return YES;
        }
    }
    return NO;
}

static BOOL PGPAlgorithmSupportsPKESKEncryptionAlg(PGPPublicKeyAlgorithm alg) {
    switch (alg) {
        case PGPPublicKeyAlgorithmRSA:
        case PGPPublicKeyAlgorithmRSAEncryptOnly:
        case PGPPublicKeyAlgorithmElgamal:
        case PGPPublicKeyAlgorithmECDH:
        case PGPPublicKeyAlgorithmX25519:
        case PGPPublicKeyAlgorithmMLKEM768_X25519:
        case PGPPublicKeyAlgorithmMLKEM1024_X448:
            return YES;
        default:
            return NO;
    }
}

BOOL PGPAlgorithmSupportsPKESKEncryptionForKeyVersion(PGPPublicKeyAlgorithm alg, UInt8 version) {
    if (version == 0x06) {
        return alg == PGPPublicKeyAlgorithmMLKEM768_X25519 || alg == PGPPublicKeyAlgorithmMLKEM1024_X448 ||
               alg == PGPPublicKeyAlgorithmECDH || alg == PGPPublicKeyAlgorithmX25519 ||
               alg == PGPPublicKeyAlgorithmRSA;
    }
    if (alg == PGPPublicKeyAlgorithmMLKEM1024_X448) {
        return NO;
    }
    if (alg == PGPPublicKeyAlgorithmMLKEM768_X25519 && version != 0x04) {
        return NO;
    }
    return PGPAlgorithmSupportsPKESKEncryptionAlg(alg);
}

static BOOL PGPSubkeyHasVerifiedRevocation(PGPPartialSubKey *subKey, PGPPublicKeyPacket *primaryPk) {
    PGPSignaturePacket *rev = subKey.revocationSignature;
    return rev && [rev verifySubkeyRevocationSignatureWithPrimaryKeyPacket:primaryPk subKeyPacket:PGPCast(subKey.primaryKeyPacket, PGPPublicKeyPacket)];
}

static BOOL PGPSignatureAllowsCertify(PGPSignaturePacket * _Nullable sig, BOOL allowMissingFlags) {
    if (!sig) {
        return allowMissingFlags;
    }
    PGPSignatureSubpacket *found = nil;
    for (PGPSignatureSubpacket *sp in sig.hashedSubpackets) {
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeKeyFlags) {
            found = sp;
        }
    }
    if (found) {
        NSArray<NSNumber *> *flags = PGPCast(found.value, NSArray);
        return [flags containsObject:@(PGPSignatureFlagAllowCertifyOtherKeys)];
    }
    return allowMissingFlags;
}

static BOOL PGPSubkeyIsExpiredAt(PGPPartialSubKey *subKey, NSDate * _Nullable referenceDate) {
    PGPPublicKeyPacket *pk = PGPCast(subKey.primaryKeyPacket, PGPPublicKeyPacket);
    PGPSignaturePacket *bind = subKey.bindingSignature;
    if (!pk || !bind) { return NO; }
    // Align with GnuPG / RFC 9580 §5.2.3.13: evaluate key expiration at signature creation time
    // when verifying historical signatures (referenceDate != nil), and at NSDate.date when creating
    // new signatures/encryptions or when referenceDate is absent.
    NSDate *evalDate = referenceDate ?: NSDate.date;
    if (bind.expirationDate && [bind.expirationDate compare:evalDate] == NSOrderedAscending) {
        return YES;
    }
    if (bind.keyExpirationTimeInterval != (NSTimeInterval)NSNotFound && pk.createDate) {
        NSDate *exp = [pk.createDate dateByAddingTimeInterval:bind.keyExpirationTimeInterval];
        if ([exp compare:evalDate] == NSOrderedAscending) {
            return YES;
        }
    }
    return NO;
}

static BOOL PGPSubkeyIsExpired(PGPPartialSubKey *subKey) {
    return PGPSubkeyIsExpiredAt(subKey, nil);
}

static BOOL PGPSignatureIsNewerOrSameDate(PGPSignaturePacket *candidate, PGPSignaturePacket *existing) {
    if (!candidate.creationDate) {
        return NO;
    }
    if (!existing.creationDate) {
        return YES;
    }
    return [candidate.creationDate timeIntervalSinceDate:existing.creationDate] >= 0;
}

static BOOL PGPShouldReplaceSignature(PGPSignaturePacket * _Nullable existing, BOOL existingVerified, PGPSignaturePacket *candidate, BOOL candidateVerified) {
    if (!existing) {
        return YES;
    }
    if (candidateVerified != existingVerified) {
        return candidateVerified;
    }
    return PGPSignatureIsNewerOrSameDate(candidate, existing);
}

static BOOL PGPIsValidPQCSubkeyForSelection(PGPPartialKey *partial, PGPPartialSubKey *subKey) {
    PGPPublicKeyPacket *pk = PGPCast(subKey.primaryKeyPacket, PGPPublicKeyPacket);
    if (!pk || !PGPAlgorithmIsPQC(pk.publicKeyAlgorithm)) {
        return YES;
    }
    PGPSignaturePacket *bind = subKey.bindingSignature;
    if (!bind || ![bind isValidPQCSubkeyBindingHash]) {
        return NO;
    }
    return [bind verifyKeyBindingSignatureWithPrimaryKeyPacket:PGPCast(partial.primaryKeyPacket, PGPPublicKeyPacket) subKeyPacket:pk];
}

static BOOL PGPIsValidV6SubkeyBinding(PGPPartialKey *partial, PGPPartialSubKey *subKey) {
    PGPPublicKeyPacket *primaryPk = PGPCast(partial.primaryKeyPacket, PGPPublicKeyPacket);
    PGPPublicKeyPacket *pk = PGPCast(subKey.primaryKeyPacket, PGPPublicKeyPacket);
    if (!primaryPk || !pk || pk.version != primaryPk.version) {
        return NO;
    }
    PGPSignaturePacket *bind = subKey.bindingSignature;
    if (!bind || bind.version != 0x06) {
        return NO;
    }
    if ((PGPAlgorithmIsPQC(pk.publicKeyAlgorithm) || PGPAlgorithmIsPQC(primaryPk.publicKeyAlgorithm)) && ![bind isValidPQCSubkeyBindingHash]) {
        return NO;
    }
    return [bind verifyKeyBindingSignatureWithPrimaryKeyPacket:primaryPk subKeyPacket:pk];
}

static BOOL PGPPrimaryKeyIsRevoked(PGPPartialKey *partial) {
    PGPPublicKeyPacket *primaryPk = PGPCast(partial.primaryKeyPacket, PGPPublicKeyPacket);
    return primaryPk && partial.revocationSignature && [partial.revocationSignature verifyPrimaryKeyRevocationSignatureWithPrimaryKeyPacket:primaryPk];
}

static BOOL PGPPrimaryKeyIsExpiredIfV6(PGPPartialKey *partial) {
    PGPPublicKeyPacket *primaryPk = PGPCast(partial.primaryKeyPacket, PGPPublicKeyPacket);
    if (primaryPk.version != 0x06) {
        return NO;
    }
    NSDate *primaryExpiry = partial.expirationDate;
    return primaryExpiry && [primaryExpiry compare:NSDate.date] == NSOrderedAscending;
}

static BOOL PGPSubkeyIsBoundAndActiveForSigning(PGPPartialKey *partial, PGPPartialSubKey *subKey, BOOL requirePQCValidation) {
    PGPPublicKeyPacket *primaryPk = PGPCast(partial.primaryKeyPacket, PGPPublicKeyPacket);
    PGPPublicKeyPacket *subPk = PGPCast(subKey.primaryKeyPacket, PGPPublicKeyPacket);
    if (!primaryPk || !subPk || subPk.version != primaryPk.version || !PGPAlgorithmSupportsSigning(subPk.publicKeyAlgorithm)) {
        return NO;
    }
    if (!subKey.bindingSignature.canBeUsedToSign || PGPSubkeyHasVerifiedRevocation(subKey, primaryPk)) {
        return NO;
    }
    if (requirePQCValidation && !PGPIsValidPQCSubkeyForSelection(partial, subKey)) {
        return NO;
    }
    if (primaryPk.version == 0x06) {
        if (!PGPIsValidV6SubkeyBinding(partial, subKey) || PGPSubkeyIsExpired(subKey)) {
            return NO;
        }
        if (![subKey.bindingSignature hasValidEmbeddedPrimaryKeyBindingForSubKeyPacket:subPk primaryPacket:primaryPk]) {
            return NO;
        }
    }
    return YES;
}

static BOOL PGPSubkeyIsBoundAndActiveForEncryption(PGPPartialKey *partial, PGPPartialSubKey *subKey) {
    PGPPublicKeyPacket *primaryPk = PGPCast(partial.primaryKeyPacket, PGPPublicKeyPacket);
    PGPPublicKeyPacket *pk = PGPCast(subKey.primaryKeyPacket, PGPPublicKeyPacket);
    if (!primaryPk || !pk || pk.version != primaryPk.version || !PGPAlgorithmSupportsPKESKEncryptionForKeyVersion(pk.publicKeyAlgorithm, pk.version)) {
        return NO;
    }
    if (!subKey.bindingSignature.canBeUsedToEncrypt || PGPSubkeyHasVerifiedRevocation(subKey, primaryPk)) {
        return NO;
    }
    if (primaryPk.version == 0x06) {
        return PGPIsValidV6SubkeyBinding(partial, subKey) && !PGPSubkeyIsExpired(subKey);
    }
    if (PGPAlgorithmIsPQC(pk.publicKeyAlgorithm)) {
        return PGPIsValidPQCSubkeyForSelection(partial, subKey) && !PGPSubkeyIsExpired(subKey);
    }
    return YES;
}

@implementation PGPPartialKey

- (instancetype)initWithPackets:(NSArray<PGPPacket *> *)packets {
    if ((self = [super init])) {
        _subKeys = [NSArray<PGPPartialSubKey *> array];
        _directSignatures = [NSArray<PGPSignaturePacket *> array];
        _users = [NSArray<PGPUser *> array];
        [self loadPackets:packets];
    }
    return self;
}

- (NSString *)description {
    return [NSString stringWithFormat:@"%@, primaryKeyPacket: %@", [super description], self.primaryKeyPacket];
}

#pragma mark - Properties

- (PGPKeyID *)keyID {
    let primaryKeyPacket = PGPCast(self.primaryKeyPacket, PGPPublicKeyPacket);
    NSParameterAssert(primaryKeyPacket);
    return [[PGPKeyID alloc] initWithFingerprint:primaryKeyPacket.fingerprint];
}

- (PGPFingerprint *)fingerprint {
    let primaryKeyPacket = PGPCast(self.primaryKeyPacket, PGPPublicKeyPacket);
    NSParameterAssert(primaryKeyPacket);
    return primaryKeyPacket.fingerprint;
}

- (BOOL)isEncryptedWithPassword {
    if (self.type == PGPKeyTypeSecret) {
        return PGPCast(self.primaryKeyPacket, PGPSecretKeyPacket).isEncryptedWithPassphrase;
    }
    return NO;
}

- (nullable NSDate *)creationDate {
    let _Nullable keyPacket = PGPCast(self.primaryKeyPacket, PGPPublicKeyPacket);
    return keyPacket.createDate;
}

// Key expiration date
- (nullable NSDate *)expirationDate {
    PGPPublicKeyPacket *primKey = PGPCast(self.primaryKeyPacket, PGPPublicKeyPacket);
    if (primKey.version == 0x06) {
        PGPSignaturePacket *meta = self.keyMetadataSignature;
        if (meta && meta.keyExpirationTimeInterval != (NSTimeInterval)NSNotFound) {
            return [primKey.createDate dateByAddingTimeInterval:meta.keyExpirationTimeInterval];
        }
        return nil;
    }
    let _Nullable primaryUserSelfCertificate = self.primaryUserSelfCertificate;
    if (primaryUserSelfCertificate && primaryUserSelfCertificate.keyExpirationTimeInterval != (NSTimeInterval)NSNotFound && !primaryUserSelfCertificate.isExpired) {
      let _Nullable keyPacket = PGPCast(self.primaryKeyPacket, PGPPublicKeyPacket);
      if (keyPacket) {
        return [keyPacket.createDate dateByAddingTimeInterval:primaryUserSelfCertificate.keyExpirationTimeInterval];
      }
    }

    for (PGPPartialSubKey *subKey in self.subKeys) {
        let _Nullable bindingSignaturePacket = subKey.bindingSignature;
        if (!bindingSignaturePacket.isExpired && bindingSignaturePacket && PGPEqualObjects(bindingSignaturePacket.issuerKeyID,self.keyID)) {
            if (bindingSignaturePacket.keyExpirationTimeInterval == (NSTimeInterval)NSNotFound) {
                return nil;
            }

            let _Nullable keyPacket = PGPCast(self.primaryKeyPacket, PGPPublicKeyPacket);
            if (keyPacket) {
                return [keyPacket.createDate dateByAddingTimeInterval:bindingSignaturePacket.keyExpirationTimeInterval];
            }
        }
    }
    return nil;
}

#pragma mark -

- (PGPKeyType)type {
    PGPKeyType t = PGPKeyTypeUnknown;

    switch (self.primaryKeyPacket.tag) {
        case PGPPublicKeyPacketTag:
        case PGPPublicSubkeyPacketTag:
            t = PGPKeyTypePublic;
            break;
        case PGPSecretKeyPacketTag:
        case PGPSecretSubkeyPacketTag:
            t = PGPKeyTypeSecret;
            break;
        default:
            break;
    }

    return t;
}

- (void)loadPackets:(NSArray<PGPPacket *> *)packets {
    PGPKeyID *primaryKeyID;
    PGPPartialSubKey *subKey;
    BOOL currentBindingVerified = NO;
    BOOL currentRevocationVerified = NO;
    BOOL currentPrimaryRevocationVerified = NO;

    // Current "context" user. The last parsed user packet.
    PGPUser *user;

    for (PGPPacket *packet in packets) {
        switch (packet.tag) {
            case PGPPublicKeyPacketTag:
                primaryKeyID = PGPCast(packet, PGPPublicKeyPacket).keyID;
                self.primaryKeyPacket = packet;
                self.type = PGPKeyTypePublic;
                break;
            case PGPSecretKeyPacketTag:
                primaryKeyID = PGPCast(packet, PGPSecretKeyPacket).keyID;
                self.primaryKeyPacket = packet;
                self.type = PGPKeyTypeSecret;
                break;
            case PGPUserAttributePacketTag:
                if (!user) {
                    continue;
                }
                user.userAttribute = PGPCast(packet, PGPUserAttributePacket);
                break;
            case PGPUserIDPacketTag: {
                subKey = nil;
                currentBindingVerified = NO;
                currentRevocationVerified = NO;
                let parsedUser = [[PGPUser alloc] initWithUserIDPacket:PGPCast(packet, PGPUserIDPacket)];
                user = parsedUser;
                self.users = [self.users arrayByAddingObject:parsedUser];
            } break;
            case PGPPublicSubkeyPacketTag:
            case PGPSecretSubkeyPacketTag:
                user = nil;
                currentBindingVerified = NO;
                currentRevocationVerified = NO;
                subKey = [[PGPPartialSubKey alloc] initWithPacket:packet];
                if (self.primaryKeyPacket &&
                    (PGPCast(self.primaryKeyPacket, PGPPublicKeyPacket).version == 0x06) !=
                    (PGPCast(subKey.primaryKeyPacket, PGPPublicKeyPacket).version == 0x06)) {
                    subKey = nil;
                    break;
                }
                self.subKeys = [self.subKeys arrayByAddingObject:subKey];
                break;
            case PGPSignaturePacketTag: {
                let signaturePacket = PGPCast(packet, PGPSignaturePacket);
                PGPAssertClass(signaturePacket, signaturePacket);
                switch (signaturePacket.type) {
                    case PGPSignatureGenericCertificationUserIDandPublicKey:
                    case PGPSignatureCasualCertificationUserIDandPublicKey:
                    case PGPSignaturePositiveCertificationUserIDandPublicKey:
                    case PGPSignaturePersonalCertificationUserIDandPublicKey:
                        if (!user) {
                            continue;
                        }
                        if (PGPEqualObjects(signaturePacket.issuerKeyID,primaryKeyID)) {
                            user.selfCertifications = [user.selfCertifications arrayByAddingObject:signaturePacket];
                        } else {
                            user.otherSignatures = [user.otherSignatures arrayByAddingObject:signaturePacket];
                        }
                        break;
                    case PGPSignatureCertificationRevocation:
                        if (user) {
                            user.revocationSignatures = [user.revocationSignatures arrayByAddingObject:signaturePacket];
                        } else {
                            self.directSignatures = [self.directSignatures arrayByAddingObject:signaturePacket];
                        }
                        break;
                    case PGPSignatureDirectlyOnKey:
                        self.directSignatures = [self.directSignatures arrayByAddingObject:signaturePacket];
                        break;
                    case PGPSignatureSubkeyBinding: {
                        if (!subKey) {
                            continue;
                        }
                        BOOL candidateVerified = NO;
                        @try {
                            candidateVerified = !signaturePacket.isExpired && [signaturePacket verifyKeyBindingSignatureWithPrimaryKeyPacket:PGPCast(self.primaryKeyPacket, PGPPublicKeyPacket) subKeyPacket:PGPCast(subKey.primaryKeyPacket, PGPPublicKeyPacket)];
                        } @catch (NSException *ignored) {
                            candidateVerified = NO;
                        }
                        if (PGPShouldReplaceSignature(subKey.bindingSignature, currentBindingVerified, signaturePacket, candidateVerified)) {
                            subKey.bindingSignature = signaturePacket;
                            currentBindingVerified = candidateVerified;
                        }
                        break;
                    }
                    case PGPSignatureKeyRevocation: {
                        BOOL candPRev = NO;
                        @try {
                            candPRev = [signaturePacket verifyPrimaryKeyRevocationSignatureWithPrimaryKeyPacket:PGPCast(self.primaryKeyPacket, PGPPublicKeyPacket)];
                        } @catch (NSException *ignored) {
                            candPRev = NO;
                        }
                        if (PGPShouldReplaceSignature(self.revocationSignature, currentPrimaryRevocationVerified, signaturePacket, candPRev)) {
                            self.revocationSignature = signaturePacket;
                            currentPrimaryRevocationVerified = candPRev;
                        }
                        break;
                    }
                    case PGPSignatureSubkeyRevocation: {
                        if (!subKey) {
                            continue;
                        }
                        BOOL candRevVerified = NO;
                        @try {
                            candRevVerified = [signaturePacket verifySubkeyRevocationSignatureWithPrimaryKeyPacket:PGPCast(self.primaryKeyPacket, PGPPublicKeyPacket) subKeyPacket:PGPCast(subKey.primaryKeyPacket, PGPPublicKeyPacket)];
                        } @catch (NSException *ignored) {
                            candRevVerified = NO;
                        }
                        if (PGPShouldReplaceSignature(subKey.revocationSignature, currentRevocationVerified, signaturePacket, candRevVerified)) {
                            subKey.revocationSignature = signaturePacket;
                            currentRevocationVerified = candRevVerified;
                        }
                        break;
                    }
                    default:
                        break;
                }
            } break;
            default:
                break;
        }
    }
}

// Authoritative key-level metadata self-signature (0x1F direct key signature for v6; primary user self-cert for v4).
- (nullable PGPSignaturePacket *)keyMetadataSignature {
    PGPPublicKeyPacket *prim = PGPCast(self.primaryKeyPacket, PGPPublicKeyPacket);
    if (prim.version == 0x06) {
        PGPSignaturePacket *best = nil;
        for (PGPSignaturePacket *s in self.directSignatures) {
            if (s.version != 0x06 || s.type != PGPSignatureDirectlyOnKey || s.isExpired || ![s verifyDirectKeySignatureWithPrimaryKeyPacket:prim]) {
                continue;
            }
            if (!best || PGPSignatureIsNewerOrSameDate(s, best)) {
                best = s;
            }
        }
        return best;
    }
    return self.primaryUserSelfCertificate;
}

// Secret key packet available for signing data.
- (nullable PGPPacket *)signingKeyPacket {
    NSAssert(self.type == PGPKeyTypeSecret, @"Need secret key to sign");
    if (self.type == PGPKeyTypePublic) {
        PGPLogDebug(@"Need secret key to sign\n %@", [NSThread callStackSymbols]);
        return nil;
    }

    PGPPublicKeyPacket *primaryPk = PGPCast(self.primaryKeyPacket, PGPPublicKeyPacket);
    if (PGPPrimaryKeyIsRevoked(self) || PGPPrimaryKeyIsExpiredIfV6(self)) {
        return nil;
    }
    let _Nullable keyMetaSignature = self.keyMetadataSignature;
    if (primaryPk.version == 0x06 && !keyMetaSignature &&
        (self.directSignatures.count > 0 || self.users.count > 0 || self.subKeys.count > 0)) {
        return nil;
    }

    // Favor subkey over primary key.
    for (PGPPartialSubKey *subKey in self.subKeys) {
        if (PGPSubkeyIsBoundAndActiveForSigning(self, subKey, YES)) {
            return subKey.primaryKeyPacket;
        }
    }

    if (keyMetaSignature && keyMetaSignature.canBeUsedToSign) {
        return self.primaryKeyPacket;
    }
    if (primaryPk.version == 0x06) {
        if (!keyMetaSignature && PGPAlgorithmSupportsSigning(primaryPk.publicKeyAlgorithm)) {
            return PGPCast(self.primaryKeyPacket, PGPSecretKeyPacket);
        }
        return nil;
    }

    // By convention, the top-level v4 key provides signature services when no key-flags subpacket restricts it.
    return PGPCast(self.primaryKeyPacket, PGPSecretKeyPacket);
}

- (BOOL)validateKeyPacket:(PGPPublicKeyPacket *)keyPacket
                 forUsage:(PGPKeyUsageCheck)usage
            referenceDate:(nullable NSDate *)referenceDate
                    error:(NSError * __autoreleasing _Nullable *)error {
    PGPPublicKeyPacket *pubPrimary = PGPCast(self.primaryKeyPacket, PGPPublicKeyPacket);
    if (!pubPrimary || !keyPacket) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Missing primary or signing key packet" }];
        }
        return NO;
    }
    if (PGPPrimaryKeyIsRevoked(self)) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Primary key is revoked" }];
        }
        return NO;
    }

    PGPSignaturePacket *meta = self.keyMetadataSignature;
    NSDate *evalDate = referenceDate ?: NSDate.date;
    if (pubPrimary.version == 0x06) {
        if (!meta || (meta.expirationDate && [meta.expirationDate compare:evalDate] == NSOrderedAscending)) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Primary key is missing a valid Direct-Key signature" }];
            }
            return NO;
        }
        // Align with GnuPG / RFC 9580 §5.2.3.13: evaluate primary key expiration at signature creation time
        // so historical signatures made before key expiration remain verifiable, while post-expiry signatures
        // and new signing/encryption operations are rejected.
        NSDate *primaryExpiry = self.expirationDate;
        if (primaryExpiry && [primaryExpiry compare:evalDate] == NSOrderedAscending) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Primary key was expired at signature creation time" }];
            }
            return NO;
        }
    }

    BOOL isPrimary = (keyPacket == pubPrimary) ||
        (pubPrimary.fingerprint && keyPacket.fingerprint && PGPEqualObjects(pubPrimary.fingerprint.hashedData, keyPacket.fingerprint.hashedData));
    if (isPrimary) {
        if (!PGPAlgorithmSupportsSigning(pubPrimary.publicKeyAlgorithm)) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Primary key algorithm does not support signing" }];
            }
            return NO;
        }
        if (usage == PGPKeyUsageSignData) {
            if (pubPrimary.version == 0x06 && !meta.canBeUsedToSign) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Primary key Direct-Key signature does not authorize signing" }];
                }
                return NO;
            }
        } else {
            if (!PGPSignatureAllowsCertify(meta, YES)) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Primary key is not authorized to certify keys" }];
                }
                return NO;
            }
        }
        return YES;
    }

    PGPPartialSubKey *matchedSub = nil;
    for (PGPPartialSubKey *sub in self.subKeys) {
        PGPPublicKeyPacket *subPk = PGPCast(sub.primaryKeyPacket, PGPPublicKeyPacket);
        if (!subPk) { continue; }
        BOOL fpMatch = (subPk.fingerprint && keyPacket.fingerprint && PGPEqualObjects(subPk.fingerprint.hashedData, keyPacket.fingerprint.hashedData));
        BOOL idMatch = (!fpMatch && subPk.version != 0x06 && keyPacket.version != 0x06 && keyPacket.keyID && PGPEqualObjects(subPk.keyID, keyPacket.keyID));
        if (subPk == keyPacket || fpMatch || idMatch) {
            matchedSub = sub;
            break;
        }
    }

    if (!matchedSub) {
        if (pubPrimary.version == 0x06 || PGPAlgorithmIsPQC(keyPacket.publicKeyAlgorithm)) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Key packet is not a bound subkey of this certificate" }];
            }
            return NO;
        }
        return YES;
    }

    PGPPublicKeyPacket *subPk = PGPCast(matchedSub.primaryKeyPacket, PGPPublicKeyPacket);
    PGPSignaturePacket *bind = matchedSub.bindingSignature;
    BOOL strictBinding = (pubPrimary.version == 0x06 || PGPAlgorithmIsPQC(subPk.publicKeyAlgorithm) || PGPAlgorithmIsPQC(pubPrimary.publicKeyAlgorithm) || usage == PGPKeyUsageCertifyKeys);
    BOOL flagOK = (usage == PGPKeyUsageSignData) ? bind.canBeUsedToSign : PGPSignatureAllowsCertify(bind, NO);
    if (!subPk || subPk.version != pubPrimary.version || !PGPAlgorithmSupportsSigning(subPk.publicKeyAlgorithm) ||
        !bind || !flagOK || PGPSubkeyHasVerifiedRevocation(matchedSub, pubPrimary)) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Subkey binding, flags, or revocation check failed" }];
        }
        return NO;
    }
    if (strictBinding) {
        if ((pubPrimary.version == 0x06 && bind.version != 0x06) ||
            PGPSubkeyIsExpiredAt(matchedSub, referenceDate) ||
            ((PGPAlgorithmIsPQC(subPk.publicKeyAlgorithm) || PGPAlgorithmIsPQC(pubPrimary.publicKeyAlgorithm)) && ![bind isValidPQCSubkeyBindingHash]) ||
            ![bind verifyKeyBindingSignatureWithPrimaryKeyPacket:pubPrimary subKeyPacket:subPk] ||
            ![bind hasValidEmbeddedPrimaryKeyBindingForSubKeyPacket:subPk primaryPacket:pubPrimary]) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Signing subkey binding, expiration, or back-signature is missing or invalid" }];
            }
            return NO;
        }
    }
    return YES;
}

- (nullable PGPPublicKeyPacket *)authorizedKeyPacketForFingerprint:(nullable NSData *)v6Fingerprint
                                                             keyID:(nullable PGPKeyID *)keyID
                                                             usage:(PGPKeyUsageCheck)usage
                                                     referenceDate:(nullable NSDate *)referenceDate
                                                             error:(NSError * __autoreleasing _Nullable *)error {
    PGPPublicKeyPacket *pubPrimary = PGPCast(self.primaryKeyPacket, PGPPublicKeyPacket);
    if (!pubPrimary) {
        return nil;
    }
    BOOL matchByV6Fp = (v6Fingerprint.length == 32);
    if (!matchByV6Fp && !keyID) {
        return nil;
    }

    // Check subkeys first.
    for (PGPPartialSubKey *subKey in self.subKeys) {
        PGPPublicKeyPacket *subPk = PGPCast(subKey.primaryKeyPacket, PGPPublicKeyPacket);
        if (!subPk) { continue; }
        BOOL matched = matchByV6Fp
            ? PGPEqualObjects(subPk.fingerprint.hashedData, v6Fingerprint)
            : PGPEqualObjects(subKey.keyID, keyID);
        if (matched) {
            if ([self validateKeyPacket:subPk forUsage:usage referenceDate:referenceDate error:error]) {
                return subPk;
            }
            return nil;
        }
    }

    // Check primary key.
    BOOL primaryMatched = matchByV6Fp
        ? PGPEqualObjects(pubPrimary.fingerprint.hashedData, v6Fingerprint)
        : PGPEqualObjects(self.keyID, keyID);
    if (primaryMatched) {
        if (usage == PGPKeyUsageSignData) {
            PGPSignaturePacket *meta = self.keyMetadataSignature;
            if (meta && !meta.canBeUsedToSign) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Primary key is not authorized for signing" }];
                }
                return nil;
            }
            if (!meta && pubPrimary.version != 0x06) {
                // Classic v4 key without self-cert: allow only if secret key fallback isn't needed
                return nil;
            }
        }
        if ([self validateKeyPacket:pubPrimary forUsage:usage referenceDate:referenceDate error:error]) {
            return pubPrimary;
        }
        return nil;
    }

    return nil;
}

// signature packet that is available for verifying signature with a keyID
- (nullable PGPPacket *)signingKeyPacketWithKeyID:(PGPKeyID *)keyID {
    if (!keyID) {
        return nil;
    }
    return [self authorizedKeyPacketForFingerprint:nil keyID:keyID usage:PGPKeyUsageSignData referenceDate:nil error:nil];
}

static NSArray<NSNumber *> *PGPEffectiveAESCandidateList(PGPPartialKey *key) {
    NSArray<NSNumber *> *prefs = PGPEffectiveSymmetricPreferencesForKey(key, NULL);
    if ([prefs containsObject:@(PGPSymmetricAES128)]) {
        return prefs;
    }
    return [prefs arrayByAddingObject:@(PGPSymmetricAES128)];
}

- (BOOL)supportsSEIPDv2 {
    PGPPublicKeyPacket *prim = PGPCast(self.primaryKeyPacket, PGPPublicKeyPacket);
    if (prim.version == 0x06) {
        return YES;
    }
    PGPSignaturePacket *meta = self.keyMetadataSignature;
    if (!meta) {
        return NO;
    }
    PGPSignatureSubpacket *featuresSub = nil;
    for (PGPSignatureSubpacket *sp in meta.hashedSubpackets) {
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeFeatures) {
            featuresSub = sp;
        }
    }
    if (!featuresSub) {
        return NO;
    }
    // RFC 9580 §5.2.3.32: SEIPDv2 support is bit 0x08 in octet 0 of Features.
    if (featuresSub.parsedBodyData) {
        return featuresSub.parsedBodyData.length > 0 && (((const uint8_t *)featuresSub.parsedBodyData.bytes)[0] & 0x08) != 0;
    }
    NSArray<NSNumber *> *features = PGPCast(featuresSub.value, NSArray);
    for (NSNumber *f in features) {
        if ((f.unsignedIntValue & 0x08) != 0) {
            return YES;
        }
    }
    return NO;
}

static NSArray<NSNumber *> *PGPEffectiveAEADCiphersuitesForKey(PGPPartialKey *key) {
    NSMutableArray<NSNumber *> *suites = [NSMutableArray array];
    PGPSignaturePacket *meta = key.keyMetadataSignature;
    PGPSignatureSubpacket *aeadSub = nil;
    if (meta) {
        for (PGPSignatureSubpacket *sp in meta.hashedSubpackets) {
            if ((sp.type & 0x7F) == PGPSignatureSubpacketTypePreferredAEADCiphersuites) {
                aeadSub = sp;
            }
        }
    }
    if (aeadSub) {
        NSData *raw = PGPCast(aeadSub.value, NSData);
        const uint8_t *bytes = (const uint8_t *)raw.bytes;
        for (NSUInteger i = 0; i + 1 < raw.length; i += 2) {
            PGPSymmetricAlgorithm sym = (PGPSymmetricAlgorithm)bytes[i];
            uint8_t aead = bytes[i + 1];
            BOOL supportedSym = (sym == PGPSymmetricAES128 || sym == PGPSymmetricAES192 || sym == PGPSymmetricAES256);
            BOOL supportedAEAD = (aead == 2 || aead == 3);
            if (supportedSym && supportedAEAD) {
                NSNumber *pair = @(((uint16_t)sym << 8) | (uint16_t)aead);
                if (![suites containsObject:pair]) {
                    [suites addObject:pair];
                }
            }
        }
    } else {
        // Fallback when Preferred AEAD Ciphersuites (subpacket 39) is absent:
        // derive AES preferences paired with mandatory OCB (2).
        for (NSNumber *symNum in PGPEffectiveAESCandidateList(key)) {
            PGPSymmetricAlgorithm sym = (PGPSymmetricAlgorithm)symNum.unsignedIntValue;
            if (sym == PGPSymmetricAES128 || sym == PGPSymmetricAES192 || sym == PGPSymmetricAES256) {
                NSNumber *pair = @(((uint16_t)sym << 8) | (uint16_t)2);
                if (![suites containsObject:pair]) {
                    [suites addObject:pair];
                }
            }
        }
    }
    // RFC 9980 §7.1: If the certificate contains a PQC algorithm, (AES-256, OCB) is implicitly
    // supported before the RFC 9580 §5.2.3.15 implicit (AES-128, OCB) entry.
    if (PGPCertHasPQCAlgorithm(key)) {
        NSNumber *implicitAES256OCB = @(((uint16_t)PGPSymmetricAES256 << 8) | (uint16_t)2);
        if (![suites containsObject:implicitAES256OCB]) {
            [suites addObject:implicitAES256OCB];
        }
    }
    // RFC 9580 §5.2.3.15: (AES-128, OCB) is implicitly supported at the end.
    NSNumber *implicitAES128OCB = @(((uint16_t)PGPSymmetricAES128 << 8) | (uint16_t)2);
    if (![suites containsObject:implicitAES128OCB]) {
        [suites addObject:implicitAES128OCB];
    }
    return suites;
}

+ (BOOL)preferredAEADCiphersuiteForKeys:(NSArray<PGPPartialKey *> *)keys symmetricAlgorithmOut:(PGPSymmetricAlgorithm *)symOut aeadAlgorithmOut:(UInt8 *)aeadOut {
    if (keys.count == 0) {
        return NO;
    }
    NSMutableOrderedSet<NSNumber *> *set = [NSMutableOrderedSet orderedSetWithArray:PGPEffectiveAEADCiphersuitesForKey(keys.firstObject)];
    for (NSUInteger i = 1; i < keys.count; i++) {
        [set intersectSet:[NSSet setWithArray:PGPEffectiveAEADCiphersuitesForKey(keys[i])]];
    }
    if (set.count == 0) {
        return NO;
    }
    NSNumber *chosen = set.firstObject;
    // RFC 9980 §7.1: prefer AES-256 when any recipient has PQC and an AES-256 AEAD suite is commonly supported.
    BOOL anyPQC = NO;
    for (PGPPartialKey *k in keys) {
        if (PGPCertHasPQCAlgorithm(k)) { anyPQC = YES; break; }
    }
    if (anyPQC && (chosen.unsignedIntValue >> 8) != PGPSymmetricAES256) {
        for (NSNumber *pair in set) {
            if ((pair.unsignedIntValue >> 8) == PGPSymmetricAES256) {
                chosen = pair;
                break;
            }
        }
    }
    if (symOut) { *symOut = (PGPSymmetricAlgorithm)(chosen.unsignedIntValue >> 8); }
    if (aeadOut) { *aeadOut = (UInt8)(chosen.unsignedIntValue & 0xFF); }
    return YES;
}

+ (PGPSymmetricAlgorithm)preferredAESCipherForKeys:(NSArray<PGPPartialKey *> *)keys {
    if (keys.count == 0) {
        return PGPSymmetricPlaintext;
    }
    NSMutableOrderedSet<NSNumber *> *set = [NSMutableOrderedSet orderedSetWithArray:PGPEffectiveAESCandidateList(keys.firstObject)];
    for (NSUInteger i = 1; i < keys.count; i++) {
        [set intersectSet:[NSSet setWithArray:PGPEffectiveAESCandidateList(keys[i])]];
    }
    if ([set containsObject:@(PGPSymmetricAES256)]) {
        return PGPSymmetricAES256;
    }
    for (NSNumber *algNum in set) {
        PGPSymmetricAlgorithm alg = (PGPSymmetricAlgorithm)algNum.unsignedIntValue;
        if (alg == PGPSymmetricAES128 || alg == PGPSymmetricAES192) {
            return alg;
        }
    }
    return PGPSymmetricPlaintext;
}

- (nullable PGPPacket *)encryptionKeyPacket:(NSError * __autoreleasing *)error {
    NSAssert(self.type == PGPKeyTypePublic, @"Need public key to encrypt");
    if (self.type == PGPKeyTypeSecret) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:0 userInfo:@{ NSLocalizedDescriptionKey: @"Wrong key type, require public key" }];
        }
        PGPLogDebug(@"Need public key to encrypt");
        return nil;
    }

    PGPPublicKeyPacket *primaryPk = PGPCast(self.primaryKeyPacket, PGPPublicKeyPacket);
    if (primaryPk.version == 0x06 && !self.keyMetadataSignature) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"v6 certificate has no valid Direct Key self-signature (RFC 9580 §5.2.3.10)" }];
        }
        return nil;
    }
    if (PGPPrimaryKeyIsRevoked(self)) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Primary key is revoked"}];
        }
        return nil;
    }
    if (PGPPrimaryKeyIsExpiredIfV6(self)) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Primary key has expired"}];
        }
        return nil;
    }

    // 1. Prefer ML-KEM encryption subkeys when present.
    for (PGPPartialSubKey *subKey in self.subKeys) {
        PGPPublicKeyPacket *pk = PGPCast(subKey.primaryKeyPacket, PGPPublicKeyPacket);
        if ((pk.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM768_X25519 || pk.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM1024_X448) &&
            PGPSubkeyIsBoundAndActiveForEncryption(self, subKey)) {
            return subKey.primaryKeyPacket;
        }
    }

    // 2. Otherwise pick the first bound, non-revoked, non-expired encryption subkey.
    for (PGPPartialSubKey *subKey in self.subKeys) {
        if (PGPSubkeyIsBoundAndActiveForEncryption(self, subKey)) {
            return subKey.primaryKeyPacket;
        }
    }

    // 3. Fall back to an encryption-capable primary key.
    let _Nullable keyMetaSig = self.keyMetadataSignature;
    if (keyMetaSig && keyMetaSig.canBeUsedToEncrypt && PGPAlgorithmSupportsPKESKEncryptionForKeyVersion(primaryPk.publicKeyAlgorithm, primaryPk.version)) {
        return self.primaryKeyPacket;
    }

    // 4. Legacy v4 fallback for non-PQC subkeys without explicit KeyFlags (or encryption-only legacy algorithms like issue #93).
    if (primaryPk.version == 0x04) {
        for (PGPPartialSubKey *subKey in self.subKeys) {
            PGPPublicKeyPacket *pk = PGPCast(subKey.primaryKeyPacket, PGPPublicKeyPacket);
            BOOL hasExplicitKeyFlags = NO;
            for (PGPSignatureSubpacket *sp in subKey.bindingSignature.hashedSubpackets) {
                if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeKeyFlags) {
                    hasExplicitKeyFlags = YES;
                    break;
                }
            }
            BOOL isEncryptOnlyLegacyAlg = (pk.publicKeyAlgorithm == PGPPublicKeyAlgorithmRSAEncryptOnly ||
                                           pk.publicKeyAlgorithm == PGPPublicKeyAlgorithmElgamal ||
                                           pk.publicKeyAlgorithm == PGPPublicKeyAlgorithmECDH);
            if ((!hasExplicitKeyFlags || isEncryptOnlyLegacyAlg) && pk.version == primaryPk.version &&
                PGPAlgorithmSupportsPKESKEncryptionForKeyVersion(pk.publicKeyAlgorithm, pk.version) &&
                !PGPAlgorithmIsPQC(pk.publicKeyAlgorithm) && !PGPSubkeyHasVerifiedRevocation(subKey, primaryPk)) {
                return subKey.primaryKeyPacket;
            }
        }
    }

    if (primaryPk.version >= 0x04) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Encryption key not found (no valid binding)" }];
        }
        return nil;
    }

    if (error) {
        *error = [NSError errorWithDomain:PGPErrorDomain code:0 userInfo:@{ NSLocalizedDescriptionKey: @"Encryption key not found" }];
    }

    return nil;
}

- (nullable PGPSecretKeyPacket *)decryptionPacketForKeyID:(PGPKeyID *)keyID error:(NSError * __autoreleasing _Nullable *)error {
    NSAssert(self.type == PGPKeyTypeSecret, @"Need secret key to decrypt");
    if (self.type != PGPKeyTypeSecret) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:0 userInfo:@{ NSLocalizedDescriptionKey: @"Wrong key type, require secret key" }];
        }
        PGPLogDebug(@"Need secret key to decrypt");
        return nil;
    }

    for (PGPPartialSubKey *subKey in self.subKeys) {
        let signaturePacket = subKey.bindingSignature;
        if (signaturePacket && signaturePacket.canBeUsedToEncrypt
                            && (!PGPAlgorithmIsPQC(PGPCast(subKey.primaryKeyPacket, PGPSecretKeyPacket).publicKeyAlgorithm) || PGPIsValidPQCSubkeyForSelection(self, subKey))
                            && PGPEqualObjects(PGPCast(subKey.primaryKeyPacket, PGPSecretKeyPacket).keyID, keyID))
        {
            return PGPCast(subKey.primaryKeyPacket, PGPSecretKeyPacket);
        }
    }

    // look for any subkey that can be used - assume there's one that can be used
    for (PGPPartialSubKey *subKey in self.subKeys) {
        if (PGPEqualObjects(PGPCast(subKey.primaryKeyPacket, PGPSecretKeyPacket).keyID, keyID)
            && (!PGPAlgorithmIsPQC(PGPCast(subKey.primaryKeyPacket, PGPSecretKeyPacket).publicKeyAlgorithm) || PGPIsValidPQCSubkeyForSelection(self, subKey))) {
            return PGPCast(subKey.primaryKeyPacket, PGPSecretKeyPacket);
        }
    }


    // last resort, assume primary key is always capable
    if (PGPEqualObjects(PGPCast(self.primaryKeyPacket, PGPSecretKeyPacket).keyID, keyID)) {
        return PGPCast(self.primaryKeyPacket, PGPSecretKeyPacket);
    }
    return nil;
}

- (NSArray<PGPSecretKeyPacket *> *)decryptionPacketsMatchingFingerprint:(nullable NSData *)fingerprint keyVersion:(UInt8)keyVersion {
    if (self.type != PGPKeyTypeSecret) {
        return @[];
    }
    PGPPublicKeyPacket *primaryPk = PGPCast(self.primaryKeyPacket, PGPPublicKeyPacket);
    NSMutableArray<PGPSecretKeyPacket *> *results = [NSMutableArray array];
    for (PGPPartialSubKey *subKey in self.subKeys) {
        PGPSecretKeyPacket *secPk = PGPCast(subKey.primaryKeyPacket, PGPSecretKeyPacket);
        if (!secPk || secPk.version != primaryPk.version) {
            continue;
        }
        if (keyVersion != 0 && secPk.version != keyVersion) {
            continue;
        }
        if ((PGPAlgorithmIsPQC(secPk.publicKeyAlgorithm) && !PGPIsValidPQCSubkeyForSelection(self, subKey)) ||
            (primaryPk.version == 0x06 && !PGPIsValidV6SubkeyBinding(self, subKey))) {
            continue;
        }
        if (fingerprint && !PGPEqualObjects(secPk.fingerprint.hashedData, fingerprint)) {
            continue;
        }
        [results addObject:secPk];
    }
    PGPSecretKeyPacket *primSec = PGPCast(self.primaryKeyPacket, PGPSecretKeyPacket);
    if (primSec && (keyVersion == 0 || primSec.version == keyVersion) &&
        (!fingerprint || PGPEqualObjects(primSec.fingerprint.hashedData, fingerprint)) &&
        ![results containsObject:primSec]) {
        [results addObject:primSec];
    }
    return results;
}

// TODO: return error
- (nullable PGPPartialKey *)decryptedWithPassphrase:(NSString *)passphrase error:(NSError * __autoreleasing _Nullable *)error {
    PGPAssertClass(passphrase, NSString);

    // decrypt copy of self
    let encryptedPartialKey = PGPCast(self.copy, PGPPartialKey);
    PGPAssertClass(encryptedPartialKey, PGPPartialKey);

    let primarySecretPacket = PGPCast(encryptedPartialKey.primaryKeyPacket, PGPSecretKeyPacket);
    if (!primarySecretPacket) {
        return nil;
    }

    // decrypt primary packet
    var decryptedPrimaryPacket = [primarySecretPacket decryptedWithPassphrase:passphrase error:error];
    if (!decryptedPrimaryPacket || (error && *error)) {
        return nil;
    }

    // decrypt subkeys packets
    for (PGPPartialSubKey *subKey in encryptedPartialKey.subKeys) {
        let subKeySecretPacket = PGPCast(subKey.primaryKeyPacket, PGPSecretKeyPacket);
        if (subKeySecretPacket) {
            let subKeyDecryptedPacket = [subKeySecretPacket decryptedWithPassphrase:passphrase error:error];
            if (!subKeyDecryptedPacket || (error && *error)) {
                return nil;
            }
            subKey.primaryKeyPacket = [subKeyDecryptedPacket copy];
        }
    }

    encryptedPartialKey.primaryKeyPacket = decryptedPrimaryPacket;
    return encryptedPartialKey;
}

#pragma mark - isEqual

- (BOOL)isEqual:(id)other {
    if (self == other) { return YES; }
    if ([other isKindOfClass:self.class]) {
        return [self isEqualToPartialKey:other];
    }
    return NO;
}

- (BOOL)isEqualToPartialKey:(PGPPartialKey *)other {
    return self.type == other.type &&
           PGPEqualObjects(self.primaryKeyPacket, other.primaryKeyPacket) &&
           PGPEqualObjects(self.users, other.users) &&
           PGPEqualObjects(self.subKeys, other.subKeys) &&
           PGPEqualObjects(self.directSignatures, other.directSignatures) &&
           PGPEqualObjects(self.revocationSignature, other.revocationSignature);
}

- (NSUInteger)hash __attribute__((no_sanitize("unsigned-integer-overflow"))) {
    NSUInteger prime = 31;
    NSUInteger result = 1;

    result = prime * result + self.type;
    result = prime * result + self.primaryKeyPacket.hash;
    result = prime * result + self.users.hash;
    result = prime * result + self.subKeys.hash;
    result = prime * result + self.directSignatures.hash;
    result = prime * result + self.revocationSignature.hash;

    return result;
}

#pragma mark - NSCopying

-(instancetype)copyWithZone:(nullable NSZone *)zone {
    let partialKey = PGPCast([[self.class allocWithZone:zone] initWithPackets:@[]], PGPPartialKey);
    PGPAssertClass(partialKey, PGPPartialKey);

    partialKey.type = self.type;
    partialKey.primaryKeyPacket = self.primaryKeyPacket;
    partialKey.users = [[NSArray alloc] initWithArray:self.users copyItems:YES];
    partialKey.subKeys = [[NSArray alloc] initWithArray:self.subKeys copyItems:YES];
    partialKey.directSignatures = [[NSArray alloc] initWithArray:self.directSignatures copyItems:YES];
    partialKey.revocationSignature = self.revocationSignature;
    return partialKey;
}

#pragma mark - PGPExportable

- (nullable NSData *)export:(NSError * __autoreleasing _Nullable *)error {
    let result = [NSMutableData data];

    for (PGPPacket *packet in self.allPacketsArray) {
        let exported = [packet export:error];
        if (!exported) {
            continue;
        }

        [result pgp_appendData:exported]; // TODO: decode secret key first
        if (error && *error) {
            PGPLogDebug(@"Problem while export public key: %@", [*error localizedDescription]);
            return nil;
        }
    }
    return result;
}

#pragma mark - Verification

- (nullable PGPUser *)primaryUser {
    let _Nullable primaryUsers = [[self.users pgp_objectsPassingTest:^BOOL(PGPUser *user, BOOL *stop) {
        *stop = NO;
        return user.userID && user.userID.length > 0;
    }] pgp_flatMap:^NSArray * _Nullable (PGPUser *user) {
        let _Nullable latestSelfCertificate = user.latestSelfCertificate;
        if (latestSelfCertificate && latestSelfCertificate.isPrimaryUserID) {
            return @[user];
        }
        return nil;
    }];

    // no selected primary users here and only one user? that's the primary one
    if (primaryUsers.count == 0 && self.users.count == 1) {
        return self.users.firstObject;
    }

    // it is RECOMMENDED that priority be given to the User ID with the most recent self-signature
    // Sort the primary users, or all users if there's no primary user selected.
    let users = primaryUsers.count > 0 ? primaryUsers : self.users;
    let sortedPrimaryUsers = [users sortedArrayUsingComparator:^NSComparisonResult(PGPUser *lhs, PGPUser *rhs) {
        let _Nullable LHSLatestSelfCertificateCreationDate = lhs.latestSelfCertificate.creationDate;
        let _Nullable RHSLatestSelfCertificateCreationDate = rhs.latestSelfCertificate.creationDate;

        if (LHSLatestSelfCertificateCreationDate && RHSLatestSelfCertificateCreationDate) {
            return [PGPNN(LHSLatestSelfCertificateCreationDate) compare:PGPNN(RHSLatestSelfCertificateCreationDate)];
        }
        return NSOrderedSame;
    }];

    return sortedPrimaryUsers.lastObject;
}

- (nullable PGPSignaturePacket *)primaryUserSelfCertificate {
    return self.primaryUser.latestSelfCertificate;
}

#pragma mark - Preferences

- (PGPSymmetricAlgorithm)preferredSymmetricAlgorithm {
    return [self.class preferredSymmetricAlgorithmForKeys:@[self]];
}

static NSArray<NSNumber *> *PGPEffectiveSymmetricPreferencesForKey(PGPPartialKey *key, BOOL * _Nullable keyHasPQCOut) {
    BOOL keyHasPQC = PGPCertHasPQCAlgorithm(key);
    if (keyHasPQCOut) {
        *keyHasPQCOut = keyHasPQC;
    }
    let keyAlgorithms = [NSMutableArray<NSNumber *> array];
    let _Nullable keyMetaSig = key.keyMetadataSignature;
    if (keyMetaSig) {
        PGPSignatureSubpacket *signatureSubpacket = nil;
        for (PGPSignatureSubpacket *sp in keyMetaSig.hashedSubpackets) {
            if ((sp.type & 0x7F) == PGPSignatureSubpacketTypePreferredSymetricAlgorithm) {
                signatureSubpacket = sp;
            }
        }
        NSArray<NSNumber *> * _Nullable preferredSymetricAlgorithms = PGPCast(signatureSubpacket.value, NSArray);
        if (preferredSymetricAlgorithms) {
            for (NSNumber *algNum in preferredSymetricAlgorithms) {
                PGPSymmetricAlgorithm alg = (PGPSymmetricAlgorithm)algNum.unsignedIntValue;
                if (alg != PGPSymmetricPlaintext && [PGPCryptoUtils keySizeOfSymmetricAlgorithm:alg] != NSNotFound) {
                    [keyAlgorithms addObject:algNum];
                }
            }
        }
    }
    if (keyHasPQC && ![keyAlgorithms containsObject:@(PGPSymmetricAES256)]) {
        [keyAlgorithms addObject:@(PGPSymmetricAES256)];
    }
    if (keyHasPQC && ![keyAlgorithms containsObject:@(PGPSymmetricAES128)]) {
        [keyAlgorithms addObject:@(PGPSymmetricAES128)];
    }
    return keyAlgorithms;
}

+ (PGPSymmetricAlgorithm)preferredSymmetricAlgorithmForKeys:(NSArray<PGPPartialKey *> *)keys {
    let preferecesArray = [NSMutableArray<NSArray<NSNumber *> *> array];
    BOOL anyPQC = NO;
    for (PGPPartialKey *key in keys) {
        BOOL keyHasPQC = NO;
        NSArray<NSNumber *> *keyAlgorithms = PGPEffectiveSymmetricPreferencesForKey(key, &keyHasPQC);
        anyPQC = anyPQC || keyHasPQC;
        if (keyAlgorithms.count > 0) {
            [preferecesArray addObject:keyAlgorithms];
        }
    }

    if (preferecesArray.count > 0) {
        let set = [NSMutableOrderedSet<NSNumber *> orderedSetWithArray:preferecesArray[0]];
        for (NSArray<NSNumber *> *prefArray in preferecesArray) {
            [set intersectSet:[NSSet setWithArray:prefArray]];
        }
        if (set.count > 0) {
            return (PGPSymmetricAlgorithm)[set[0] unsignedIntValue];
        }
    }

    return anyPQC ? PGPSymmetricAES256 : PGPSymmetricTripleDES;
}

#pragma mark - Private

/**
 *  Ordered list of packets. Trust Packet is not exported.
 *
 *  @return array
 */
- (NSArray<PGPPacket *> *)allPacketsArray {
    // TODO: handle trust packet somehow. The Trust packet is used only within keyrings and is not normally exported.
    let arr = [NSMutableArray<PGPPacket *> array];

    [arr pgp_addObject:self.primaryKeyPacket];
    [arr pgp_addObject:self.revocationSignature];

    for (PGPSignaturePacket *packet in self.directSignatures) {
        [arr addObject:packet];
    }

    for (PGPUser *user in self.users) {
        [arr addObjectsFromArray:[user allPackets]];
    }

    for (PGPPartialSubKey *subKey in self.subKeys) {
        [arr addObjectsFromArray:[subKey allPackets]];
    }

    return arr;
}

- (NSArray<PGPPacket *> *)allKeyPackets {
    let arr = [NSMutableArray<PGPPacket *> arrayWithObject:self.primaryKeyPacket];
    for (PGPPartialSubKey *subKey in self.subKeys) {
        [arr addObject:subKey.primaryKeyPacket];
    }
    return arr;
}

@end

NS_ASSUME_NONNULL_END
