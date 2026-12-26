//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPVerification.h"
#import "PGPKeyID.h"

@implementation PGPVerification

- (instancetype)init {
    if ((self = [super init])) {
        _verificationCode = PGPErrorNone;
    }
    return self;
}

- (NSString *)description {
    return [NSString stringWithFormat:@"%@ code: %d, keyID: %@, error: %@", [super description], (int)self.verificationCode, self.keyID.longIdentifier, self.verificationError];
}

@end
