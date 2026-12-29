//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import <Foundation/Foundation.h>
#import <ObjectivePGP/PGPTypes.h>
#import <ObjectivePGP/PGPKey.h>

NS_ASSUME_NONNULL_BEGIN

NS_SWIFT_NAME(KeyGenerator) @interface PGPKeyGenerator : NSObject

@property (nonatomic) int keyBitsLength;
@property (nonatomic) PGPPublicKeyAlgorithm keyAlgorithm;
@property (nonatomic) PGPSymmetricAlgorithm cipherAlgorithm;
@property (nonatomic) PGPHashAlgorithm hashAlgorithm;
@property (nonatomic) PGPCurve curveKind;
@property (nonatomic) UInt8 version;
@property (nonatomic) NSDate *createDate;

- (PGPKey *)generateFor:(NSString *)userID passphrase:(nullable NSString *)passphrase;

+ (nullable PGPKey *)generateV4KeyWithMLKEMSubkeyForUserID:(NSString *)userID mlKemAlgorithm:(PGPPublicKeyAlgorithm)mlKemAlgorithm hashAlgorithm:(PGPHashAlgorithm)hashAlgorithm passphrase:(nullable NSString *)passphrase error:(NSError * __autoreleasing _Nullable * _Nullable)error;

+ (nullable PGPKey *)generateV6KeyWithPrimaryAlgorithm:(PGPPublicKeyAlgorithm)primaryAlgorithm mlKemAlgorithm:(PGPPublicKeyAlgorithm)mlKemAlgorithm userID:(NSString *)userID hashAlgorithm:(PGPHashAlgorithm)hashAlgorithm passphrase:(nullable NSString *)passphrase error:(NSError * __autoreleasing _Nullable * _Nullable)error;

- (instancetype)initWithAlgorithm:(PGPPublicKeyAlgorithm)algorithm keyBitsLength:(int)bits cipherAlgorithm:(PGPSymmetricAlgorithm)cipherAlgorithm hashAlgorithm:(PGPHashAlgorithm)hashAlgorithm;

@end

NS_ASSUME_NONNULL_END
