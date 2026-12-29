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

@interface PGPCompositeKEM : NSObject

+ (nullable NSData *)generatePublicKeyForAlgorithm:(PGPPublicKeyAlgorithm)alg secretKeyData:(NSData * _Nullable __autoreleasing * _Nullable)secretOut error:(NSError * __autoreleasing _Nullable * _Nullable)error;

+ (nullable NSData *)combineKEKWithMLKEMShare:(NSData *)mlkemShare ecdhShare:(NSData *)ecdhShare ecdhCipherText:(NSData *)ecdhCT ecdhPublicKey:(NSData *)ecdhPub algorithmID:(UInt8)algID;

+ (nullable NSData *)encryptSessionKey:(NSData *)sessionKey publicKeyData:(NSData *)publicKeyData algorithm:(PGPPublicKeyAlgorithm)alg pkESKVersion:(UInt8)pkESKVersion symmetricAlgorithm:(PGPSymmetricAlgorithm)symAlg error:(NSError * __autoreleasing _Nullable * _Nullable)error;

+ (nullable NSData *)decryptSessionKeyData:(NSData *)algoData publicKeyData:(NSData *)publicKeyData secretKeyData:(NSData *)secretKeyData algorithm:(PGPPublicKeyAlgorithm)alg pkESKVersion:(UInt8)pkESKVersion sessionKeyAlgorithmOut:(PGPSymmetricAlgorithm * _Nullable)outSymAlg error:(NSError * __autoreleasing _Nullable * _Nullable)error;

@end

NS_ASSUME_NONNULL_END
