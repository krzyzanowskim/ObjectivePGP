//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import <Foundation/Foundation.h>

typedef NS_ENUM(NSUInteger, PGPArmorType) {
    PGPArmorMessage = 1,
    PGPArmorPublicKey = 2,
    PGPArmorSecretKey = 3,
    PGPArmorMultipartMessagePartXOfY = 4,
    PGPArmorMultipartMessagePartX = 5,
    PGPArmorSignature = 6,
    PGPArmorCleartextSignedMessage = 7, // TODO: -----BEGIN PGP SIGNED MESSAGE-----
};

typedef NS_OPTIONS(NSUInteger, PGPArmorOptions) {
    /// Automatic RFC 9580 §6.1 behavior: omit CRC24 for v6 objects (v6 keys, v6-only signatures,
    /// SEIPDv2 messages, v6-only signed messages) and include CRC24 for v4/legacy objects.
    PGPArmorOptionDefault = 0,
    /// Omit the optional CRC24 footer unconditionally (RFC 9580 §6.1).
    PGPArmorOptionOmitChecksum = 1 << 0,
    /// Omit all Armor Header lines (RFC 9580 §6.2.2 metadata minimization).
    PGPArmorOptionOmitHeaders = 1 << 1,
};

NS_ASSUME_NONNULL_BEGIN

/// ASCII Armor message.
NS_SWIFT_NAME(Armor) @interface PGPArmor : NSObject

+ (NSString *)armored:(NSData *)data as:(PGPArmorType)type part:(NSUInteger)part of:(NSUInteger)ofParts;

/// Convert binary PGP message to ASCII armored format.
+ (NSString *)armored:(NSData *)data as:(PGPArmorType)type;

/// Convert binary PGP message to ASCII armored format with explicit RFC 9580 options.
+ (NSString *)armored:(NSData *)data as:(PGPArmorType)type options:(PGPArmorOptions)options;

/// Convert binary PGP message to ASCII armored format with explicit headers and RFC 9580 options.
/// Pass nil or an empty dictionary for headers (or set PGPArmorOptionOmitHeaders) to emit no Armor Header lines.
+ (NSString *)armored:(NSData *)data
                   as:(PGPArmorType)type
                 part:(NSUInteger)part
                   of:(NSUInteger)ofParts
              headers:(nullable NSDictionary<NSString *, NSString *> *)headers
              options:(PGPArmorOptions)options;

/// Convert ASCII armored PGP message to binary format.
+ (nullable NSData *)readArmored:(NSString *)string error:(NSError * __autoreleasing _Nullable *)error;

/// Convert ASCII armored PGP data to binary format.
+ (nullable NSData *)readArmoredData:(NSData *)data error:(NSError * __autoreleasing _Nullable *)error;

/// Whether the data is PGP ASCII armored message.
+ (BOOL)isArmoredData:(NSData *)data;

/// Helper function to convert input data (ASCII or binary) to array of PGP messages.
+ (nullable NSArray<NSData *> *)convertArmoredMessage2BinaryBlocksWhenNecessary:(NSData *)binOrArmorData error:(NSError * __autoreleasing _Nullable *)error;

/// Helper function to convert input data (ASCII or binary) to array of PGP messages.
+ (nullable NSArray<NSData *> *)convertArmoredData2BinaryBlocksWhenNecessary:(NSData *)binOrArmorData error:(NSError * __autoreleasing _Nullable *)error;

@end

NS_ASSUME_NONNULL_END
