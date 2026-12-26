//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import <Foundation/Foundation.h>
#import <ObjectivePGP/PGPTypes.h>

NS_ASSUME_NONNULL_BEGIN

@class PGPKeyID;

@interface PGPVerification : NSObject

@property (nonatomic) PGPErrorCode verificationCode;
@property (nonatomic, strong, nullable) PGPKeyID *keyID;
@property (nonatomic, strong, nullable) NSError *verificationError;

@end

NS_ASSUME_NONNULL_END
