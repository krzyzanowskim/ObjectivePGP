//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import <Foundation/Foundation.h>

@interface PGPSignatureSubpacket ()

@property (nonatomic, readwrite, nullable, copy) id<NSObject, NSCopying> value;
@property (nonatomic, readwrite, nullable, copy) NSData *parsedBodyData;

+ (BOOL)isKnownSubpacketType:(PGPSignatureSubpacketType)type;
+ (BOOL)isSupportedCriticalSubpacketType:(PGPSignatureSubpacketType)type;

@end
