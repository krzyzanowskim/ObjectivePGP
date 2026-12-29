//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import <Foundation/Foundation.h>
#import "PGPTypes.h"

NS_ASSUME_NONNULL_BEGIN

@interface PGPPQCSignatures : NSObject

+ (BOOL)supportsAlgorithm:(PGPPublicKeyAlgorithm)alg;

+ (nullable NSData *)generatePublicKeyForAlgorithm:(PGPPublicKeyAlgorithm)alg secretKeyData:(NSData * _Nullable __autoreleasing * _Nullable)secretOut error:(NSError * __autoreleasing _Nullable * _Nullable)error;

+ (nullable NSData *)signDataDigest:(NSData *)dataDigest secretKeyData:(NSData *)secretKeyData algorithm:(PGPPublicKeyAlgorithm)alg error:(NSError * __autoreleasing _Nullable * _Nullable)error;

+ (BOOL)verifyDataDigest:(NSData *)dataDigest signatureData:(NSData *)signatureData publicKeyData:(NSData *)publicKeyData algorithm:(PGPPublicKeyAlgorithm)alg;

@end

NS_ASSUME_NONNULL_END
