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

@interface PGPAEAD : NSObject

+ (nullable NSData *)hkdfSHA256WithIKM:(NSData *)ikm salt:(nullable NSData *)salt info:(NSData *)info outputLength:(NSUInteger)outLen;

+ (nullable NSData *)ocbEncrypt:(NSData *)plaintext key:(NSData *)key nonce:(NSData *)nonce aad:(nullable NSData *)aad error:(NSError * __autoreleasing _Nullable * _Nullable)error;

+ (nullable NSData *)ocbDecrypt:(NSData *)ciphertextWithTag key:(NSData *)key nonce:(NSData *)nonce aad:(nullable NSData *)aad error:(NSError * __autoreleasing _Nullable * _Nullable)error;

+ (nullable NSData *)gcmEncrypt:(NSData *)plaintext key:(NSData *)key nonce:(NSData *)nonce aad:(nullable NSData *)aad error:(NSError * __autoreleasing _Nullable * _Nullable)error;

+ (nullable NSData *)gcmDecrypt:(NSData *)ciphertextWithTag key:(NSData *)key nonce:(NSData *)nonce aad:(nullable NSData *)aad error:(NSError * __autoreleasing _Nullable * _Nullable)error;

+ (nullable NSData *)seipdV2EncryptBodyForPlaintext:(NSData *)plaintext cipherAlgorithm:(PGPSymmetricAlgorithm)cipherAlg aeadAlgorithm:(UInt8)aeadAlg chunkSizeOctet:(UInt8)chunkOctet salt:(NSData *)salt sessionKey:(NSData *)sessionKey error:(NSError * __autoreleasing _Nullable * _Nullable)error;

+ (nullable NSData *)seipdV2DecryptBody:(NSData *)seipdBody sessionKey:(NSData *)sessionKey error:(NSError * __autoreleasing _Nullable * _Nullable)error;

@end

NS_ASSUME_NONNULL_END
