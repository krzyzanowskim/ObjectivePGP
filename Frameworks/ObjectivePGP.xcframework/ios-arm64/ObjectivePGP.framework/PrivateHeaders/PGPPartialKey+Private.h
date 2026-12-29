//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPPartialKey.h"

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSUInteger, PGPKeyUsageCheck) {
    PGPKeyUsageSignData = 0,
    PGPKeyUsageCertifyKeys = 1,
};

@class PGPPublicKeyPacket;

@interface PGPPartialKey ()

@property (nonatomic, readwrite) PGPKeyType type;
@property (nonatomic, copy, readwrite) NSArray<PGPPartialSubKey *> *subKeys;
@property (nonatomic, copy, readwrite) NSArray<PGPSignaturePacket *> *directSignatures;
@property (nonatomic, nullable, copy, readwrite) PGPSignaturePacket *revocationSignature;

- (void)loadPackets:(NSArray<PGPPacket *> *)packets NS_REQUIRES_SUPER;

- (nullable PGPSignaturePacket *)primaryUserSelfCertificate;

- (nullable PGPSignaturePacket *)keyMetadataSignature;

/// Single authoritative validation gate for whether `keyPacket` (primary or subkey of `self`)
/// is valid and authorized for `usage` at `referenceDate` (optional signature creation date).
- (BOOL)validateKeyPacket:(PGPPublicKeyPacket *)keyPacket
                 forUsage:(PGPKeyUsageCheck)usage
            referenceDate:(nullable NSDate *)referenceDate
                    error:(NSError * __autoreleasing _Nullable *)error;

/// Resolves and validates the authorized key packet matching `v6Fingerprint` (exact 32-byte match)
/// or `keyID` for `usage`. Returns nil if no matching packet is authorized.
- (nullable PGPPublicKeyPacket *)authorizedKeyPacketForFingerprint:(nullable NSData *)v6Fingerprint
                                                             keyID:(nullable PGPKeyID *)keyID
                                                             usage:(PGPKeyUsageCheck)usage
                                                     referenceDate:(nullable NSDate *)referenceDate
                                                             error:(NSError * __autoreleasing _Nullable *)error;

- (NSArray<PGPSecretKeyPacket *> *)decryptionPacketsMatchingFingerprint:(nullable NSData *)fingerprint keyVersion:(UInt8)keyVersion;

+ (PGPSymmetricAlgorithm)preferredAESCipherForKeys:(NSArray<PGPPartialKey *> *)keys;
+ (BOOL)preferredAEADCiphersuiteForKeys:(NSArray<PGPPartialKey *> *)keys symmetricAlgorithmOut:(PGPSymmetricAlgorithm *)symOut aeadAlgorithmOut:(UInt8 *)aeadOut;
- (BOOL)supportsSEIPDv2;
@end

BOOL PGPAlgorithmIsPQC(PGPPublicKeyAlgorithm alg);
BOOL PGPAlgorithmIsPQCSignature(PGPPublicKeyAlgorithm alg);
BOOL PGPAlgorithmSupportsSigning(PGPPublicKeyAlgorithm alg);
BOOL PGPAlgorithmSupportsPKESKEncryptionForKeyVersion(PGPPublicKeyAlgorithm alg, UInt8 version);
BOOL PGPSymmetricAlgorithmIsAES(PGPSymmetricAlgorithm alg);

NS_ASSUME_NONNULL_END
