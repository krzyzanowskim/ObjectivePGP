//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import <Foundation/Foundation.h>

NS_SWIFT_NAME(Fingerprint) @interface PGPFingerprint : NSObject

@property (nonatomic, copy) NSData * _Null_unspecified hashedData;
@property (nonatomic, copy) NSData * _Null_unspecified keyData;
@property (nonatomic, assign) UInt8 version;

- (instancetype _Null_unspecified)initWithData:(NSData * _Null_unspecified)data;
- (NSString * _Null_unspecified)description;
- (NSUInteger)hashLength;

- (nullable NSData *)exportV4HashedData;
- (nonnull instancetype)initWithVersion:(UInt8)version hashedData:(nonnull NSData *)hashedData keyData:(nonnull NSData *)keyData;
- (nonnull NSData *)exportFingerprintSubpacketData;

@end
