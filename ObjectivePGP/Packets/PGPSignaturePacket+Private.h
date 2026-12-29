//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPSignaturePacket.h"

NS_ASSUME_NONNULL_BEGIN

@interface PGPSignaturePacket ()

@property (nonatomic, copy, readwrite) NSArray<PGPSignatureSubpacket *> *hashedSubpackets;
@property (nonatomic, copy, readwrite) NSArray<PGPSignatureSubpacket *> *unhashedSubpackets;
@property (nonatomic, readwrite) PGPSignatureType type;

PGP_EMPTY_INIT_UNAVAILABLE

+ (PGPSignaturePacket *)signaturePacket:(PGPSignatureType)type hashAlgorithm:(PGPHashAlgorithm)hashAlgorithm;

- (nullable NSData *)buildDataToSignForType:(PGPSignatureType)type inputData:(nullable NSData *)inputData key:(nullable PGPKey *)key subKey:(nullable PGPKey *)subKey userID:(nullable NSString *)userID error:(NSError * __autoreleasing _Nullable *)error;
- (nullable NSData *)buildFullSignatureBodyData;
- (nullable PGPMPI *)signatureMPI:(NSString *)identifier;

@property (nonatomic, copy, nullable) NSData *rawSignatureData;
@property (nonatomic, copy, nullable) NSData *saltData;


+ (NSUInteger)fixedSignatureLengthForAlgorithm:(PGPPublicKeyAlgorithm)alg;
- (nullable NSData *)computePGCDigestForDataToSign:(NSData *)dataToSign;
- (nullable NSData *)buildPGCDataToSignForType:(PGPSignatureType)type inputData:(nullable NSData *)inputData primaryKeyPacket:(nullable PGPPublicKeyPacket *)primaryKeyPacket subKeyPacket:(nullable PGPPublicKeyPacket *)subKeyPacket userID:(nullable NSString *)userID error:(NSError * __autoreleasing _Nullable * _Nullable)error;
- (BOOL)isValidPQCSubkeyBindingHash;
- (nullable NSData *)v6HashedIssuerFingerprint;
- (BOOL)verifyKeyBindingSignatureWithPrimaryKeyPacket:(PGPPublicKeyPacket *)primaryPacket subKeyPacket:(PGPPublicKeyPacket *)subKeyPacket;
- (BOOL)verifySubkeyRevocationSignatureWithPrimaryKeyPacket:(PGPPublicKeyPacket *)primaryPacket subKeyPacket:(PGPPublicKeyPacket *)subKeyPacket;
- (BOOL)verifyPrimaryKeyRevocationSignatureWithPrimaryKeyPacket:(PGPPublicKeyPacket *)primaryPacket;
- (BOOL)verifyDirectKeySignatureWithPrimaryKeyPacket:(PGPPublicKeyPacket *)primaryPacket;
- (BOOL)verifyUserIDCertificationWithPrimaryKeyPacket:(PGPPublicKeyPacket *)primaryPacket userID:(NSString *)userID;
- (BOOL)hasValidEmbeddedPrimaryKeyBindingForSubKeyPacket:(PGPPublicKeyPacket *)subPk primaryPacket:(PGPPublicKeyPacket *)pubPrimary;
- (NSData *)buildSignedPart:(NSArray *)hashedSubpackets;
- (nullable NSData *)calculateTrailerFor:(NSData *)signedPartData;
+ (NSData *)buildSubpacketsCollectionData:(NSArray *)subpacketsCollection;

@end


NS_ASSUME_NONNULL_END
