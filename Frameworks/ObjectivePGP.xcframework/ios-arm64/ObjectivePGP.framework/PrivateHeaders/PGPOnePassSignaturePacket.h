//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "PGPPacket.h"
#import "PGPExportableProtocol.h"

NS_ASSUME_NONNULL_BEGIN

@class PGPKeyID;

@interface PGPOnePassSignaturePacket : PGPPacket <PGPExportable, NSCopying>

@property (nonatomic) UInt8 version; // Supported versions: 3 and 6.
@property (nonatomic) PGPSignatureType signatureType;
@property (nonatomic) PGPHashAlgorithm hashAlgorithm;
@property (nonatomic) PGPPublicKeyAlgorithm publicKeyAlgorithm;
@property (nonatomic, copy, nullable) PGPKeyID *keyID;
@property (nonatomic, copy, nullable) NSData *salt;
@property (nonatomic, copy, nullable) NSData *keyFingerprint;
@property (nonatomic) BOOL isNested;

@end

NS_ASSUME_NONNULL_END
