//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

#import "ObjectivePGPObject.h"
#import "PGPArmor.h"
#import "PGPCompressedPacket.h"
#import "PGPCryptoUtils.h"
#import "PGPKey+Private.h"
#import "PGPKey.h"
#import "PGPLiteralPacket.h"
#import "PGPMPI.h"
#import "PGPS2K.h"
#import "PGPModificationDetectionCodePacket.h"
#import "PGPOnePassSignaturePacket.h"
#import "PGPPacket.h"
#import "PGPPacketFactory.h"
#import "PGPPartialKey.h"
#import "PGPPartialKey+Private.h"
#import "PGPPublicKeyEncryptedSessionKeyPacket.h"
#import "PGPSymetricKeyEncryptedSessionKeyPacket.h"
#import "PGPPublicKeyPacket.h"
#import "PGPSecretKeyPacket.h"
#import "PGPSignaturePacket.h"
#import "PGPSignaturePacket+Private.h"
#import "PGPPartialSubKey.h"
#import "PGPSymmetricallyEncryptedDataPacket.h"
#import "PGPSymmetricallyEncryptedIntegrityProtectedDataPacket.h"
#import "PGPUser.h"
#import "PGPUserIDPacket.h"
#import "NSMutableData+PGPUtils.h"
#import "NSArray+PGPUtils.h"
#import "PGPKeyring.h"
#import "PGPKeyring+Private.h"

#import "PGPFoundation.h"
#import "PGPLogging.h"
#import "PGPMacros+Private.h"
#import "PGPUser+Private.h"
#import <openssl/crypto.h>

NS_ASSUME_NONNULL_BEGIN

static void PGPCleanseIfMutable(NSData * _Nullable data) {
    if ([data isKindOfClass:NSMutableData.class] && data.length > 0) {
        NSMutableData *m = (NSMutableData *)data;
        OPENSSL_cleanse(m.mutableBytes, m.length);
    }
}

@interface ObjectivePGP ()
+ (nullable NSData *)decryptData:(NSData *)data
             usingDecryptionKeys:(NSArray<PGPKey *> *)decryptionKeys
                verificationKeys:(nullable NSArray<PGPKey *> *)verificationKeys
                 verifySignature:(BOOL)verifySignature
              certifyWithRootKey:(BOOL)certifyWithRootKey
              passphraseForKey:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey * _Nullable key))passphraseForKeyBlock
             verificationResult:(PGPVerification * __autoreleasing _Nullable * _Nullable)verificationResult
                 decryptionError:(NSError * __autoreleasing _Nullable *)decryptionError;
+ (PGPVerification *)verifyPackets:(NSArray *)accumulatedPackets usingKeys:(NSArray<PGPKey *> *)keys certifyWithRootKey:(BOOL)certifyWithRootKey passphraseForKey:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey *key))passphraseForKeyBlock;
@end

static void PGPUpdateLastESKError(NSError * __strong *slot, NSError * _Nullable candidate) {
    if (!candidate) {
        return;
    }
    NSError *cur = *slot;
    if (!cur) {
        *slot = candidate;
        return;
    }
    if (cur.code == PGPErrorPassphraseInvalid) {
        return;
    }
    if (candidate.code == PGPErrorPassphraseInvalid) {
        *slot = candidate;
        return;
    }
    if (cur.code == PGPErrorPassphraseRequired && candidate.code != PGPErrorPassphraseRequired) {
        return;
    }
    *slot = candidate;
}

@implementation ObjectivePGP

- (instancetype)init {
    if ((self = [super init])) {
        //
    }
    return self;
}

+ (ObjectivePGP *)sharedInstance {
    static ObjectivePGP *_ObjectivePGP;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        _ObjectivePGP = [[ObjectivePGP alloc] init];
    });
    return _ObjectivePGP;
}

+ (PGPKeyring *)defaultKeyring {
    static PGPKeyring *_keyring;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        _keyring = [[PGPKeyring alloc] init];
    });
    return _keyring;
}

#pragma mark - Encrypt & Decrypt

+ (nullable NSData *)decrypt:(NSData *)data andVerifySignature:(BOOL)verifySignature usingKeys:(NSArray<PGPKey *> *)keys passphraseForKey:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey * _Nullable key))passphraseBlock error:(NSError * __autoreleasing _Nullable *)error {
    NSError *decryptError = nil;
    PGPVerification *verificationResult = nil;
    NSData *plaintext = [self decryptData:data usingDecryptionKeys:keys verificationKeys:keys verifySignature:verifySignature certifyWithRootKey:NO passphraseForKey:passphraseBlock verificationResult:&verificationResult decryptionError:&decryptError];
    if (error) {
        *error = decryptError ?: verificationResult.verificationError;
    }
    return plaintext;
}

+ (nullable NSData *)decrypt:(NSData *)data verified:(int * _Nullable)verified usingKeys:(NSArray<PGPKey *> *)keys passphraseForKey:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey * _Nullable key))passphraseForKeyBlock decryptionError:(NSError * __autoreleasing _Nullable *)decryptionError verificationError:(NSError * __autoreleasing _Nullable *)verificationError {
    return [self decrypt:data verified:verified certifyWithRootKey:YES usingKeys:keys passphraseForKey:passphraseForKeyBlock decryptionError:decryptionError verificationError:verificationError];
}

+ (nullable NSData *)decrypt:(NSData *)data verified:(int * _Nullable)verified certifyWithRootKey:(BOOL)certifyWithRootKey usingKeys:(NSArray<PGPKey *> *)keys passphraseForKey:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey * _Nullable key))passphraseForKeyBlock decryptionError:(NSError * __autoreleasing _Nullable *)decryptionError verificationError:(NSError * __autoreleasing _Nullable *)verificationError {
    PGPErrorCode verificationCode = PGPErrorNone;
    NSData *plaintext = [self decrypt:data verified:(verified ? &verificationCode : NULL) certifyWithRootKey:certifyWithRootKey usingDecryptionKeys:keys verificationKeys:keys passphraseForKey:passphraseForKeyBlock decryptionError:decryptionError verificationError:verificationError];
    if (verified) {
        *verified = (int)verificationCode;
    }
    return plaintext;
}

+ (nullable NSData *)decrypt:(NSData *)data usingKeys:(NSArray<PGPKey *> *)decryptionKeys andVerifyUsingKeys:(nullable NSArray<PGPKey *> *)verificationKeys passphraseForKey:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey * _Nullable key))passphraseBlock error:(NSError * __autoreleasing _Nullable *)error {
    NSError *decryptError = nil;
    PGPVerification *verificationResult = nil;
    NSData *plaintext = [self decryptData:data usingDecryptionKeys:decryptionKeys verificationKeys:verificationKeys verifySignature:(verificationKeys != nil) certifyWithRootKey:NO passphraseForKey:passphraseBlock verificationResult:&verificationResult decryptionError:&decryptError];
    if (error) {
        *error = decryptError ?: verificationResult.verificationError;
    }
    return plaintext;
}

+ (nullable NSData *)decrypt:(NSData *)data verified:(PGPErrorCode * _Nullable)verified usingDecryptionKeys:(NSArray<PGPKey *> *)decryptionKeys verificationKeys:(NSArray<PGPKey *> *)verificationKeys passphraseForKey:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey * _Nullable key))passphraseForKeyBlock decryptionError:(NSError * __autoreleasing _Nullable *)decryptionError verificationError:(NSError * __autoreleasing _Nullable *)verificationError {
    return [self decrypt:data verified:verified certifyWithRootKey:NO usingDecryptionKeys:decryptionKeys verificationKeys:verificationKeys passphraseForKey:passphraseForKeyBlock decryptionError:decryptionError verificationError:verificationError];
}

+ (nullable NSData *)decrypt:(NSData *)data verified:(PGPErrorCode * _Nullable)verified certifyWithRootKey:(BOOL)certifyWithRootKey usingDecryptionKeys:(NSArray<PGPKey *> *)decryptionKeys verificationKeys:(NSArray<PGPKey *> *)verificationKeys passphraseForKey:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey * _Nullable key))passphraseForKeyBlock decryptionError:(NSError * __autoreleasing _Nullable *)decryptionError verificationError:(NSError * __autoreleasing _Nullable *)verificationError {
    NSError *decryptError = nil;
    PGPVerification *verificationResult = nil;
    NSData *plaintext = [self decryptData:data usingDecryptionKeys:decryptionKeys verificationKeys:verificationKeys verifySignature:(verified != nil || verificationError != nil) certifyWithRootKey:certifyWithRootKey passphraseForKey:passphraseForKeyBlock verificationResult:&verificationResult decryptionError:&decryptError];
    if (decryptionError) {
        *decryptionError = decryptError;
    }
    if (verified) {
        *verified = (int)(plaintext ? verificationResult.verificationCode : (decryptError ? decryptError.code : PGPErrorInvalidMessage));
    }
    if (verificationError) {
        *verificationError = verificationResult.verificationError;
    }
    return plaintext;
}

+ (nullable NSData *)decrypt:(NSData *)data verify:(PGPVerification * __autoreleasing _Nullable * _Nullable)verification usingDecryptionKeys:(NSArray<PGPKey *> *)decryptionKeys verificationKeys:(nullable NSArray<PGPKey *> *)verificationKeys passphraseForKey:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey * _Nullable key))passphraseForKeyBlock decryptionError:(NSError * __autoreleasing _Nullable *)decryptionError {
    return [self decryptData:data usingDecryptionKeys:decryptionKeys verificationKeys:verificationKeys verifySignature:(verification != nil) certifyWithRootKey:NO passphraseForKey:passphraseForKeyBlock verificationResult:verification decryptionError:decryptionError];
}

+ (nullable NSData *)decryptData:(NSData *)data
             usingDecryptionKeys:(NSArray<PGPKey *> *)decryptionKeys
                verificationKeys:(nullable NSArray<PGPKey *> *)verificationKeys
                 verifySignature:(BOOL)verifySignature
              certifyWithRootKey:(BOOL)certifyWithRootKey
              passphraseForKey:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey * _Nullable key))passphraseForKeyBlock
             verificationResult:(PGPVerification * __autoreleasing _Nullable * _Nullable)verificationResult
                 decryptionError:(NSError * __autoreleasing _Nullable *)decryptionError {
    PGPAssertClass(data, NSData);
    PGPAssertClass(decryptionKeys, NSArray);
    if (verificationKeys) {
        PGPAssertClass(verificationKeys, NSArray);
    }
    if (verificationResult) {
        *verificationResult = nil;
    }

    NSError *armorError = nil;
    let binaryMessage = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:data error:&armorError].firstObject;
    if (!binaryMessage) {
        if (decryptionError) {
            *decryptionError = armorError ?: [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Unable to decrypt. Invalid message to decrypt." }];
        }
        return nil;
    }

    // Parse packets. Decrypt encrypted packages if needed
    let allPackets = [ObjectivePGP readPacketsFromData:binaryMessage];
    NSError *decryptError = nil;
    let decryptedPackets = [self decryptPacketsIfNeeded:allPackets usingKeys:decryptionKeys passphrase:passphraseForKeyBlock error:&decryptError];
    if (!decryptedPackets || decryptError) {
        if (decryptionError) {
            *decryptionError = decryptError ?: [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Unable to decrypt." }];
        }
        return nil;
    }

    // If the packet list of a message contains multiple literal packets, the first literal packet should
    // be considered as the correct one and any additional literal packets should be ignored.
    let literalPacket = PGPCast([[decryptedPackets pgp_objectsPassingTest:^BOOL(PGPPacket *packet, BOOL *stop) {
        *stop = packet.tag == PGPLiteralDataPacketTag;
        return *stop;
    }] firstObject], PGPLiteralPacket);

    // Plaintext is available if literalPacket is available
    let plaintextData = literalPacket.literalRawData;
    if (!literalPacket || !plaintextData) {
        if (decryptionError) {
            *decryptionError = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Unable to decrypt. Nothing to decrypt or missing private key." }];
        }
        return nil;
    }

    if (verifySignature) {
        PGPVerification *result = [self verifyPackets:decryptedPackets usingKeys:verificationKeys ?: @[] certifyWithRootKey:certifyWithRootKey passphraseForKey:passphraseForKeyBlock];
        if (verificationResult) {
            *verificationResult = result;
        }
    }

    return plaintextData;
}

+ (nullable NSData *)unwrapSessionKeyFromPKESK:(PGPPublicKeyEncryptedSessionKeyPacket *)pkESKPacket
                                 seipdV2Cipher:(PGPSymmetricAlgorithm)seipdV2CipherAlg
                                     usingKeys:(NSArray<PGPKey *> *)keys
                                    passphrase:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey * _Nullable key))passphraseBlock
                                  algorithmOut:(PGPSymmetricAlgorithm *)algorithmOut
                                     lastError:(NSError * __strong *)lastError {
    BOOL isWildcardV3 = (pkESKPacket.version == 3 && pkESKPacket.keyID.isWildcard);
    PGPKey *matchedKey = (pkESKPacket.keyID && !isWildcardV3) ? [PGPKeyring findKeyWithKeyID:pkESKPacket.keyID type:PGPKeyTypeSecret in:keys] : nil;

    NSMutableArray<PGPKey *> *candidateKeys = [NSMutableArray array];
    if (matchedKey && matchedKey.secretKey) {
        [candidateKeys addObject:matchedKey];
    }
    if (pkESKPacket.version == 6 || isWildcardV3) {
        for (PGPKey *k in keys) {
            if (k.secretKey && ![candidateKeys containsObject:k]) {
                [candidateKeys addObject:k];
            }
        }
    }

    // Collect (candidateKey, secretPacket) pairs across all candidate keys and try unencrypted ones first globally.
    NSMutableArray<NSArray *> *candidatePairs = [NSMutableArray array];
    for (PGPKey *candidate in candidateKeys) {
        NSMutableArray<PGPSecretKeyPacket *> *rawCandidates = [NSMutableArray array];
        if (pkESKPacket.version == 6) {
            [rawCandidates addObjectsFromArray:[candidate.secretKey decryptionPacketsMatchingFingerprint:pkESKPacket.recipientFingerprintData keyVersion:pkESKPacket.recipientKeyVersion]];
        } else if (isWildcardV3) {
            [rawCandidates addObjectsFromArray:[candidate.secretKey decryptionPacketsMatchingFingerprint:nil keyVersion:0]];
        } else if (pkESKPacket.keyID) {
            NSError *lookupErr = nil;
            PGPSecretKeyPacket *byID = [candidate.secretKey decryptionPacketForKeyID:pkESKPacket.keyID error:&lookupErr];
            if (byID) {
                [rawCandidates addObject:byID];
            }
        }

        for (PGPSecretKeyPacket *sp in rawCandidates) {
            if (sp.publicKeyAlgorithm != pkESKPacket.publicKeyAlgorithm) { continue; }
            if (pkESKPacket.version == 6 && sp.version != 0x04 && sp.version != 0x06) { continue; }
            [candidatePairs addObject:@[candidate, sp]];
        }
    }
    [candidatePairs sortUsingComparator:^NSComparisonResult(NSArray *a, NSArray *b) {
        PGPSecretKeyPacket *pa = a[1];
        PGPSecretKeyPacket *pb = b[1];
        return (NSInteger)pa.isEncryptedWithPassphrase - (NSInteger)pb.isEncryptedWithPassphrase;
    }];

    NSMapTable<PGPKey *, id> *cachedPassphrases = [NSMapTable strongToStrongObjectsMapTable];
    for (NSArray *pair in candidatePairs) {
        PGPKey *candidate = pair[0];
        PGPSecretKeyPacket *secPacket = pair[1];
        PGPSecretKeyPacket *usableSec = secPacket;
        if (secPacket.isEncryptedWithPassphrase) {
            id cached = [cachedPassphrases objectForKey:candidate];
            if (!cached) {
                NSString *fetched = passphraseBlock ? passphraseBlock(candidate) : nil;
                cached = fetched ?: [NSNull null];
                [cachedPassphrases setObject:cached forKey:candidate];
            }
            NSString *pass = (cached == [NSNull null]) ? nil : (NSString *)cached;
            if (!pass) {
                PGPUpdateLastESKError(lastError, [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseRequired userInfo:@{NSLocalizedDescriptionKey: @"Unable to decrypt with the encrypted key. Passphrase is required."}]);
                continue;
            }
            NSError *passErr = nil;
            usableSec = [secPacket decryptedWithPassphrase:pass error:&passErr];
            if (!usableSec) {
                PGPUpdateLastESKError(lastError, passErr);
                continue;
            }
        }

        PGPSymmetricAlgorithm candidateAlg = PGPSymmetricPlaintext;
        NSError *decErr = nil;
        NSData *candidateSessionKey = [pkESKPacket decryptSessionKeyData:usableSec sessionKeyAlgorithm:&candidateAlg error:&decErr];
        if (!candidateSessionKey || decErr || candidateAlg >= PGPSymmetricMax) {
            PGPUpdateLastESKError(lastError, decErr);
            continue;
        }
        PGPSymmetricAlgorithm resolvedAlg = candidateAlg;
        if (pkESKPacket.version == 6 && seipdV2CipherAlg != PGPSymmetricPlaintext) {
            NSUInteger expectedLen = [PGPCryptoUtils keySizeOfSymmetricAlgorithm:seipdV2CipherAlg];
            if (expectedLen == 0 || expectedLen == NSNotFound || candidateSessionKey.length != expectedLen) {
                PGPUpdateLastESKError(lastError, [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Unwrapped v6 session key length does not match SEIPDv2 cipher"}]);
                continue;
            }
            resolvedAlg = seipdV2CipherAlg;
        }
        if (algorithmOut) {
            *algorithmOut = resolvedAlg;
        }
        return candidateSessionKey;
    }
    return nil;
}

+ (nullable NSArray<PGPPacket *> *)decryptEncryptedPayloadPackets:(NSArray<PGPPacket *> *)packets
                                                          withESK:(id<PGPEncryptedSessionKeyPacketProtocol>)eskPacket
                                                       sessionKey:(NSData *)sessionKeyData
                                                        algorithm:(PGPSymmetricAlgorithm)sessionKeyAlgorithm
                                                            error:(NSError * __autoreleasing _Nullable *)error {
    NSMutableArray<PGPPacket *> *decryptedOutput = [NSMutableArray array];
    PGPPublicKeyEncryptedSessionKeyPacket *pkESK = PGPCast(eskPacket, PGPPublicKeyEncryptedSessionKeyPacket);
    PGPSymetricKeyEncryptedSessionKeyPacket *skESK = PGPCast(eskPacket, PGPSymetricKeyEncryptedSessionKeyPacket);
    BOOL isV6ESK = (pkESK && pkESK.version == 6) || (skESK && skESK.version == 6);

    for (PGPPacket *packet in packets) {
        if (packet.tag == PGPSymmetricallyEncryptedIntegrityProtectedDataPacketTag) {
            let symEncryptedDataPacket = PGPCast(packet, PGPSymmetricallyEncryptedIntegrityProtectedDataPacket);
            if (isV6ESK != (symEncryptedDataPacket.version == 2)) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"ESK version must match SEIPD version (RFC 9580 §5.1.2)"}];
                }
                return nil;
            }
            NSError *seipdErr = nil;
            let decryptedPackets = [symEncryptedDataPacket decryptWithSessionKeyAlgorithm:sessionKeyAlgorithm sessionKeyData:sessionKeyData error:&seipdErr];
            if (seipdErr || decryptedPackets.count == 0) {
                if (error) {
                    *error = seipdErr ?: [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Unable to decrypt SEIPD packet"}];
                }
                return nil;
            }
            [decryptedOutput addObjectsFromArray:decryptedPackets];
        } else if (packet.tag == PGPSymmetricallyEncryptedDataPacketTag) {
            if (isV6ESK || (pkESK && (pkESK.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM768_X25519 || pkESK.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM1024_X448))) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"v6 ESK and ML-KEM keys must not use obsolete SED tag 9 (RFC 9980 §4.3.1)"}];
                }
                return nil;
            }
            let symEncryptedDataPacket = PGPCast(packet, PGPSymmetricallyEncryptedDataPacket);
            NSError *sedErr = nil;
            let decryptedPackets = [symEncryptedDataPacket decryptWithSessionKeyAlgorithm:sessionKeyAlgorithm sessionKeyData:sessionKeyData error:&sedErr];
            if (sedErr || decryptedPackets.count == 0) {
                if (error) {
                    *error = sedErr ?: [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Unable to decrypt SED packet"}];
                }
                return nil;
            }
            [decryptedOutput addObjectsFromArray:decryptedPackets];
        }
    }

    if (decryptedOutput.count == 0) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Encrypted message contained no decryptable payload packet"}];
        }
        return nil;
    }
    return decryptedOutput;
}

+ (nullable NSData *)unwrapSessionKeyFromSKESK:(PGPSymetricKeyEncryptedSessionKeyPacket *)sESKPacket
                                 seipdV2Cipher:(PGPSymmetricAlgorithm)seipdV2CipherAlg
                                    passphrase:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey * _Nullable key))passphraseBlock
                                  algorithmOut:(PGPSymmetricAlgorithm *)algorithmOut
                                     lastError:(NSError * __strong *)lastError {
    NSString *passphrase = passphraseBlock ? passphraseBlock(nil) : nil;
    if (!passphrase) {
        return nil;
    }
    PGPSymmetricAlgorithm skAlg = sESKPacket.symmetricAlgorithm;
    NSError *skErr = nil;
    NSData *derivedKey = [sESKPacket decryptSessionKeyWithPassphrase:passphrase sessionKeyAlgorithm:&skAlg error:&skErr];
    PGPSymmetricAlgorithm useAlg = (sESKPacket.version == 6 && seipdV2CipherAlg != PGPSymmetricPlaintext) ? seipdV2CipherAlg : skAlg;
    NSUInteger expectedSize = (useAlg == PGPSymmetricPlaintext) ? 0 : [PGPCryptoUtils keySizeOfSymmetricAlgorithm:useAlg];
    if (expectedSize == NSNotFound) { expectedSize = 0; }
    if (derivedKey && expectedSize > 0 && derivedKey.length == expectedSize) {
        if (algorithmOut) {
            *algorithmOut = useAlg;
        }
        return derivedKey;
    }
    if (derivedKey && !skErr) {
        skErr = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Unwrapped SKESK session key length does not match SEIPD cipher"}];
    }
    PGPUpdateLastESKError(lastError, skErr);
    return nil;
}

+ (NSError *)errorForFailedSessionKeyUnwrap:(nullable NSError *)lastError
                       sawMismatchedVersion:(BOOL)sawMismatchedESKVersion
                              sawSEDPayload:(BOOL)sawSEDPayload
                                   sawSKESK:(BOOL)sawSkESK {
    if (lastError && (lastError.code == PGPErrorPassphraseInvalid || lastError.code == PGPErrorPassphraseRequired)) {
        return lastError;
    }
    if (sawMismatchedESKVersion) {
        NSString *msg = sawSEDPayload
            ? @"v6 ESK must not precede obsolete SED tag 9 (RFC 9580 §5.1.2)"
            : @"ESK packet version does not match SEIPD packet version (RFC 9580 §5.1.2)";
        return [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: msg}];
    }
    if (lastError) {
        return lastError;
    }
    if (sawSkESK) {
        return [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPassphraseRequired userInfo:@{NSLocalizedDescriptionKey: @"Passphrase is required to decrypt session key"}];
    }
    return [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Unable to decrypt encrypted message with provided keys"}];
}

// Decrypt packets. Passphrase may be related to the key or to the symmetric encrypted message (no key in that case).
+ (nullable NSArray<PGPPacket *> *)decryptPacketsIfNeeded:(NSArray<PGPPacket *> *)encryptedPackets usingKeys:(NSArray<PGPKey *> *)keys passphrase:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey * _Nullable key))passphraseBlock error:(NSError * __autoreleasing _Nullable *)error {
    NSArray<PGPPacket *> *packets = encryptedPackets;

    // 1. Inspect encrypted payload packet (at most one SEIPD/SED per RFC 9580 §10.3) and collect ESK packets.
    NSUInteger payloadSEIPDVersion = 1;
    PGPSymmetricAlgorithm seipdV2CipherAlg = PGPSymmetricPlaintext;
    BOOL sawEncryptedPayload = NO;
    BOOL sawSEDPayload = NO;
    NSUInteger encryptedPayloadCount = 0;
    NSMutableArray<PGPPacket *> *primaryESKs = [NSMutableArray array];
    NSMutableArray<PGPSymetricKeyEncryptedSessionKeyPacket *> *directV4SKESKs = [NSMutableArray array];

    for (PGPPacket *pkt in packets) {
        if (pkt.tag == PGPSymmetricallyEncryptedIntegrityProtectedDataPacketTag) {
            encryptedPayloadCount++;
            if (!sawEncryptedPayload) {
                sawEncryptedPayload = YES;
                PGPSymmetricallyEncryptedIntegrityProtectedDataPacket *seipd = PGPCast(pkt, PGPSymmetricallyEncryptedIntegrityProtectedDataPacket);
                payloadSEIPDVersion = seipd.version;
                if (payloadSEIPDVersion == 2) {
                    seipdV2CipherAlg = seipd.v2SymmetricAlgorithm;
                }
            }
        } else if (pkt.tag == PGPSymmetricallyEncryptedDataPacketTag) {
            encryptedPayloadCount++;
            if (!sawEncryptedPayload) {
                sawEncryptedPayload = YES;
                sawSEDPayload = YES;
            }
        } else if (pkt.tag == PGPPublicKeyEncryptedSessionKeyPacketTag) {
            [primaryESKs addObject:pkt];
        } else if (pkt.tag == PGPSymetricKeyEncryptedSessionKeyPacketTag) {
            PGPSymetricKeyEncryptedSessionKeyPacket *skesk = PGPCast(pkt, PGPSymetricKeyEncryptedSessionKeyPacket);
            if (skesk.version == 4 && skesk.encryptedSessionKey.length == 0) {
                [directV4SKESKs addObject:skesk];
            } else {
                [primaryESKs addObject:pkt];
            }
        }
    }

    if (encryptedPayloadCount > 1) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Encrypted message must contain at most one SEIPD/SED payload packet (RFC 9580 §10.3)"}];
        }
        return nil;
    }

    BOOL sawAnyESK = (primaryESKs.count > 0 || directV4SKESKs.count > 0);
    if (!sawEncryptedPayload && sawAnyESK) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Encrypted message contained no decryptable payload packet"}];
        }
        return nil;
    }

    if (!sawEncryptedPayload) {
        if (packets.count == 0) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Unable to find valid data to decrypt." }];
            }
            return encryptedPackets;
        }
        return packets;
    }

    // 2. Try each ESK packet (authenticated PKESKs / v6 SKESKs / v4-with-ESK SKESKs before direct-S2K v4 SKESKs)
    // and decrypt the payload strictly into a fresh array, returning on the first verified decryption.
    BOOL payloadNeedsV6ESK = (payloadSEIPDVersion == 2);
    NSArray<PGPPacket *> *orderedESKs = [primaryESKs arrayByAddingObjectsFromArray:directV4SKESKs];
    NSError *lastESKError = nil;
    NSError *lastPayloadError = nil;
    BOOL sawSkESK = NO;
    BOOL sawMismatchedESKVersion = NO;

    for (PGPPacket *packet in orderedESKs) {
        id<PGPEncryptedSessionKeyPacketProtocol> eskPacket = nil;
        NSData *sessionKeyData = nil;
        PGPSymmetricAlgorithm sessionKeyAlgorithm = PGPSymmetricPlaintext;

        if (packet.tag == PGPSymetricKeyEncryptedSessionKeyPacketTag) {
            let sESKPacket = PGPCast(packet, PGPSymetricKeyEncryptedSessionKeyPacket);
            if ((sESKPacket.version == 6) != payloadNeedsV6ESK) {
                sawMismatchedESKVersion = YES;
                continue;
            }
            sawSkESK = YES;
            sessionKeyData = [self unwrapSessionKeyFromSKESK:sESKPacket seipdV2Cipher:seipdV2CipherAlg passphrase:passphraseBlock algorithmOut:&sessionKeyAlgorithm lastError:&lastESKError];
            eskPacket = sESKPacket;
        } else if (packet.tag == PGPPublicKeyEncryptedSessionKeyPacketTag) {
            let pkESKPacket = PGPCast(packet, PGPPublicKeyEncryptedSessionKeyPacket);
            if ((pkESKPacket.version == 6) != payloadNeedsV6ESK) {
                sawMismatchedESKVersion = YES;
                continue;
            }
            sessionKeyData = [self unwrapSessionKeyFromPKESK:pkESKPacket seipdV2Cipher:seipdV2CipherAlg usingKeys:keys passphrase:passphraseBlock algorithmOut:&sessionKeyAlgorithm lastError:&lastESKError];
            eskPacket = pkESKPacket;
        }

        if (!sessionKeyData || !eskPacket) {
            continue;
        }

        NSError *payloadErr = nil;
        NSArray<PGPPacket *> *decrypted = [self decryptEncryptedPayloadPackets:packets withESK:eskPacket sessionKey:sessionKeyData algorithm:sessionKeyAlgorithm error:&payloadErr];
        PGPCleanseIfMutable(sessionKeyData);
        if (decrypted) {
            return decrypted;
        }
        if (payloadErr) {
            lastPayloadError = payloadErr;
        }
    }

    if (error) {
        if (lastPayloadError && !(lastESKError && (lastESKError.code == PGPErrorPassphraseInvalid || lastESKError.code == PGPErrorPassphraseRequired))) {
            *error = lastPayloadError;
        } else {
            *error = [self errorForFailedSessionKeyUnwrap:lastESKError sawMismatchedVersion:sawMismatchedESKVersion sawSEDPayload:sawSEDPayload sawSKESK:sawSkESK];
        }
    }
    return nil;
}

+ (BOOL)collectEncryptionRecipientsFromKeys:(NSArray<PGPKey *> *)keys
                                 shouldSign:(BOOL)shouldSign
                             partialKeysOut:(NSMutableArray<PGPPartialKey *> *)recipientPartialKeys
                              keyPacketsOut:(NSMutableArray<PGPPublicKeyPacket *> *)encryptionKeyPackets
                                      error:(NSError * __autoreleasing _Nullable *)error {
    for (PGPKey *key in keys) {
        PGPPartialKey *publicPartialKey = key.publicKey;
        if (!publicPartialKey) {
            if (shouldSign && key.signingSecretKey) {
                continue;
            }
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Recipient key has no public key for encryption"}];
            }
            return NO;
        }
        NSError *collectErr = nil;
        let ep = PGPCast([publicPartialKey encryptionKeyPacket:&collectErr], PGPPublicKeyPacket);
        if (!ep || !PGPAlgorithmSupportsPKESKEncryptionForKeyVersion(ep.publicKeyAlgorithm, ep.version)) {
            if (shouldSign && key.signingSecretKey) {
                continue;
            }
            if (error) {
                *error = collectErr ?: [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Recipient key has no usable public-key encryption subkey"}];
            }
            return NO;
        }
        [recipientPartialKeys addObject:publicPartialKey];
        [encryptionKeyPackets addObject:ep];
    }
    if (encryptionKeyPackets.count == 0) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"No recipient key supports public-key encryption"}];
        }
        return NO;
    }
    return YES;
}

+ (nullable NSData *)encrypt:(NSData *)dataToEncrypt addSignature:(BOOL)shouldSign usingKeys:(NSArray<PGPKey *> *)keys passphraseForKey:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey *key))passphraseForKeyBlock error:(NSError * __autoreleasing _Nullable *)error {
    if (error) {
        *error = nil;
    }
    let encryptedMessage = [NSMutableData data];

    let recipientPartialKeys = [NSMutableArray<PGPPartialKey *> array];
    let encryptionKeyPackets = [NSMutableArray<PGPPublicKeyPacket *> array];
    if (![self collectEncryptionRecipientsFromKeys:keys shouldSign:shouldSign partialKeysOut:recipientPartialKeys keyPacketsOut:encryptionKeyPackets error:error]) {
        return nil;
    }
    BOOL hasV6Recipient = NO;
    BOOL allSupportSEIPDv2 = YES;
    for (NSUInteger i = 0; i < recipientPartialKeys.count; i++) {
        PGPPublicKeyPacket *ep = encryptionKeyPackets[i];
        if (ep.version == 0x06) {
            hasV6Recipient = YES;
            continue;
        }
        BOOL algSupportsV6PKESK = (ep.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM768_X25519 ||
                                   ep.publicKeyAlgorithm == PGPPublicKeyAlgorithmX25519 ||
                                   ep.publicKeyAlgorithm == PGPPublicKeyAlgorithmECDH ||
                                   ep.publicKeyAlgorithm == PGPPublicKeyAlgorithmRSA);
        if (ep.version != 0x04 || !algSupportsV6PKESK || ![recipientPartialKeys[i] supportsSEIPDv2]) {
            allSupportSEIPDv2 = NO;
        }
    }
    if (hasV6Recipient && !allSupportSEIPDv2) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Cannot mix v4 recipients without SEIPDv2 support and v6 recipients in one message (RFC 9580 §10.3.2.1)"}];
        }
        return nil;
    }
    // RFC 9580 §10.3.2.1: Use v6 PKESK + SEIPDv2 whenever all recipients support SEIPDv2.
    BOOL useV6PKESK = allSupportSEIPDv2;

    BOOL requiresAESSymmetric = NO;
    for (PGPPublicKeyPacket *ep in encryptionKeyPackets) {
        if (ep.version != 0x06 &&
            (ep.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM768_X25519 ||
             ep.publicKeyAlgorithm == PGPPublicKeyAlgorithmX25519)) {
            requiresAESSymmetric = YES;
            break;
        }
    }
    PGPSymmetricAlgorithm preferredSymmeticAlgorithm = PGPSymmetricPlaintext;
    UInt8 seipdV2AEADAlg = 2;
    if (useV6PKESK) {
        if (![PGPPartialKey preferredAEADCiphersuiteForKeys:recipientPartialKeys symmetricAlgorithmOut:&preferredSymmeticAlgorithm aeadAlgorithmOut:&seipdV2AEADAlg]) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Recipients have no common AEAD ciphersuite"}];
            }
            return nil;
        }
    } else if (requiresAESSymmetric) {
        preferredSymmeticAlgorithm = [PGPPartialKey preferredAESCipherForKeys:recipientPartialKeys];
        if (preferredSymmeticAlgorithm == PGPSymmetricPlaintext) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Recipients have no common AES cipher"}];
            }
            return nil;
        }
    } else {
        preferredSymmeticAlgorithm = [PGPPartialKey preferredSymmetricAlgorithmForKeys:recipientPartialKeys];
    }

    // Random bytes as a string to be used as a key
    NSUInteger keySize = [PGPCryptoUtils keySizeOfSymmetricAlgorithm:preferredSymmeticAlgorithm];
    if (keySize == 0 || keySize == NSNotFound) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Unsupported negotiated symmetric cipher"}];
        }
        return nil;
    }
    let sessionKeyData = [PGPCryptoUtils randomData:keySize];

    for (PGPPublicKeyPacket *encryptionKeyPacket in encryptionKeyPackets) {

        let pkESKeyPacket = [[PGPPublicKeyEncryptedSessionKeyPacket alloc] init];
        pkESKeyPacket.keyID = encryptionKeyPacket.keyID;
        pkESKeyPacket.publicKeyAlgorithm = encryptionKeyPacket.publicKeyAlgorithm;
        NSError *pkEskErr = nil;
        BOOL encrypted = [pkESKeyPacket encrypt:encryptionKeyPacket version:(useV6PKESK ? 6 : 3) sessionKeyData:sessionKeyData sessionKeyAlgorithm:preferredSymmeticAlgorithm error:&pkEskErr];
        NSData *pkEskData = encrypted ? [pkESKeyPacket export:&pkEskErr] : nil;
        if (!encrypted || !pkEskData) {
            PGPCleanseIfMutable(sessionKeyData);
            PGPLogDebug(@"Failed to encrypt Public-key Encrypted Session Key packet. Error: %@", pkEskErr);
            if (error) {
                *error = pkEskErr ?: [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Failed to encrypt session key"}];
            }
            return nil;
        }
        [encryptedMessage pgp_appendData:pkEskData];

        // TODO: find the compression type most common to the used keys
    }

    NSData *content;
    if (shouldSign) {
        // sign data if requested
        content = [self sign:dataToEncrypt detached:NO usingKeys:keys passphraseForKey:passphraseForKeyBlock error:error];
        if (!content) {
            PGPCleanseIfMutable(sessionKeyData);
            return nil;
        }
        let compressedPacket = [[PGPCompressedPacket alloc] initWithData:content type:PGPCompressionZLIB];
        content = [compressedPacket export:error];
    } else {
        // Prepare literal packet
        let literalPacket = [PGPLiteralPacket literalPacket:PGPLiteralPacketBinary withData:dataToEncrypt];
        literalPacket.filename = nil;
        literalPacket.timestamp = NSDate.date;

        let literalPacketData = [literalPacket export:error];
        if (error && *error) {
            PGPCleanseIfMutable(sessionKeyData);
            PGPLogDebug(@"Missing literal packet data. Error: %@", *error);
            return nil;
        }
        // FIXME: do not use hardcoded value for compression type
        let compressedPacket = [[PGPCompressedPacket alloc] initWithData:literalPacketData type:PGPCompressionZLIB];
        content = [compressedPacket export:error];
    }
    
    if (!content) {
        PGPCleanseIfMutable(sessionKeyData);
        return nil;
    }

    let symEncryptedDataPacket = [[PGPSymmetricallyEncryptedIntegrityProtectedDataPacket alloc] init];
    NSError *seipdErr = nil;
    BOOL seipdOK = useV6PKESK
        ? [symEncryptedDataPacket encryptV2WithData:content symmetricAlgorithm:preferredSymmeticAlgorithm aeadAlgorithm:seipdV2AEADAlg sessionKeyData:sessionKeyData error:&seipdErr]
        : [symEncryptedDataPacket encrypt:content symmetricAlgorithm:preferredSymmeticAlgorithm sessionKeyData:sessionKeyData error:&seipdErr];
    PGPCleanseIfMutable(sessionKeyData);
    if (!seipdOK) {
        if (error) {
            *error = seipdErr ?: [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Symmetric encryption failed"}];
        }
        return nil;
    }

    NSData *seipdExport = [symEncryptedDataPacket export:&seipdErr];
    if (!seipdExport) {
        if (error) { *error = seipdErr; }
        return nil;
    }
    [encryptedMessage pgp_appendData:seipdExport];

    return encryptedMessage;
}

#pragma mark - Sign & Verify

+ (nullable NSData *)sign:(NSData *)data detached:(BOOL)detached usingKeys:(NSArray<PGPKey *> *)keys passphraseForKey:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey *key))passphraseBlock error:(NSError * __autoreleasing _Nullable *)error {
    PGPAssertClass(data, NSData);
    PGPAssertClass(keys, NSArray);

    // TODO: Use prefered hash alhorithm for key
    PGPHashAlgorithm preferedHashAlgorithm = PGPHashSHA512;

    // Calculate signatures
    let signatures = [NSMutableArray<PGPSignaturePacket *> array];
    NSError *lastSignError = nil;
    for (PGPKey *key in keys) {
        // Sign with the signing keys only
        if (!key.signingSecretKey) {
            continue;
        }
        // Signed Message :- Signature Packet, Literal Message
        let signaturePacket = [PGPSignaturePacket signaturePacket:PGPSignatureBinaryDocument hashAlgorithm:preferedHashAlgorithm];
        let passphrase = passphraseBlock ? passphraseBlock(key) : nil;
        NSError *signErr = nil;
        if (![signaturePacket signData:data withKey:key subKey:nil passphrase:passphrase userID:nil error:&signErr]) {
            PGPLogDebug(@"Can't sign data");
            lastSignError = signErr ?: lastSignError;
            continue;
        }

        [signatures pgp_addObject:signaturePacket];
    }

    if (signatures.count == 0) {
        if (error) {
            *error = lastSignError ?: [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Unable to sign. Can't create any signature for keys." }];
        }
        return nil;
    }

    let outputData = [NSMutableData data];

    // Detached - export only signatures
    if (detached) {
        for (PGPSignaturePacket *signaturePacket in signatures) {
            NSError *exportError = nil;
            let _Nullable signaturePacketData = [signaturePacket export:&exportError];
            if (exportError) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Unable to sign. Can't create signature packet." }];
                }
                continue;
            }
            [outputData appendData:signaturePacketData];
        }
        // Detached return early with just signature packets.
        return outputData;
    }

    // Otherwise create sequence of:
    // OnePassSignature-Literal-Signature
    // Order: 1,2,3-Literal-3,2,1

    // Add One Pass Signature in order
    for (PGPSignaturePacket *signaturePacket in signatures) {
        // One Pass signature
        let onePassPacket = [[PGPOnePassSignaturePacket alloc] init];
        onePassPacket.signatureType = signaturePacket.type;
        onePassPacket.publicKeyAlgorithm = signaturePacket.publicKeyAlgorithm;
        onePassPacket.hashAlgorithm = signaturePacket.hashAlgoritm;
        if (signaturePacket.version == 0x06) {
            onePassPacket.version = 6;
            onePassPacket.salt = signaturePacket.saltData;
            onePassPacket.keyFingerprint = signaturePacket.v6HashedIssuerFingerprint;
            onePassPacket.keyID = nil;
        } else {
            onePassPacket.keyID = PGPNN(signaturePacket.issuerKeyID);
        }
        onePassPacket.isNested = (signaturePacket != signatures.lastObject);
        NSError * _Nullable onePassExportError = nil;
        [outputData pgp_appendData:[onePassPacket export:&onePassExportError]];
        if (onePassExportError) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Missing one signature passphrase data" }];
            }
            return nil;
        }
    }

    // Literal
    let literalPacket = [PGPLiteralPacket literalPacket:PGPLiteralPacketBinary withData:data];
    literalPacket.filename = nil;
    literalPacket.timestamp = [NSDate date];

    NSError *literalExportError = nil;
    [outputData pgp_appendData:[literalPacket export:&literalExportError]];
    if (literalExportError) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Missing literal data" }];
        }
        return nil;
    }
    
    // Add in reversed-order
    for (PGPSignaturePacket *signaturePacket in [[signatures reverseObjectEnumerator] allObjects]) {
        // Signature coresponding to One Pass signature
        NSError *exportError = nil;
        let _Nullable signaturePacketData = [signaturePacket export:&exportError];
        if (exportError) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Unable to sign. Can't create signature packet." }];
            }
            return nil;
        }
        [outputData pgp_appendData:signaturePacketData];
    }

/*    // Compressed
    NSError *literalExportError = nil;
    let literalPacketData = [literalPacket export:&literalExportError];
    if (literalExportError) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Missing literal data" }];
        }
        return nil;
    }*/
   
    return outputData;
}

+ (BOOL)verifySignature:(NSData *)signature usingKeys:(NSArray<PGPKey *> *)keys passphraseForKey:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey *key))passphraseBlock error:(NSError * __autoreleasing _Nullable *)error {
    let binaryMessages = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:signature error:error];
    // TODO: Process all messages
    let binarySignature = binaryMessages.count > 0 ? binaryMessages.firstObject : nil;
    if (!binarySignature) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Invalid input data" }];
        }
        return NO;
    }

    // TODO: check expiration and revocation
    let packet = [PGPPacketFactory packetWithData:binarySignature offset:0 consumedBytes:nil];
    let signaturePacket = PGPCast(packet, PGPSignaturePacket);
    if (signaturePacket) {
        let issuerKey = [self findPublicKeyForSignature:signaturePacket inKeys:keys];
        return issuerKey != nil;
    }

    return NO;
}

+ (nullable PGPKey *)findPublicKeyWithV6Fingerprint:(NSData *)v6Fingerprint inKeys:(NSArray<PGPKey *> *)keys {
    if (v6Fingerprint.length != 32) {
        return nil;
    }
    for (PGPKey *candidate in keys) {
        PGPPartialKey *pub = candidate.publicKey;
        if (!pub) { continue; }
        PGPPublicKeyPacket *prim = PGPCast(pub.primaryKeyPacket, PGPPublicKeyPacket);
        if (prim && PGPEqualObjects(prim.fingerprint.hashedData, v6Fingerprint)) {
            return candidate;
        }
        for (PGPPartialSubKey *sub in pub.subKeys) {
            PGPPublicKeyPacket *subPk = PGPCast(sub.primaryKeyPacket, PGPPublicKeyPacket);
            if (subPk && PGPEqualObjects(subPk.fingerprint.hashedData, v6Fingerprint)) {
                return candidate;
            }
        }
    }
    return nil;
}

+ (nullable PGPKey *)findPublicKeyForSignature:(PGPSignaturePacket *)signaturePacket inKeys:(NSArray<PGPKey *> *)keys {
    // For v6 signatures, prefer full 32-byte hashed Issuer Fingerprint matching over 64-bit KeyID.
    if (signaturePacket.version == 0x06) {
        NSData *v6Fingerprint = signaturePacket.v6HashedIssuerFingerprint;
        if (v6Fingerprint) {
            return [self findPublicKeyWithV6Fingerprint:v6Fingerprint inKeys:keys];
        }
    }
    PGPKeyID *issuerKeyID = signaturePacket.issuerKeyID;
    return issuerKeyID ? [PGPKeyring findKeyWithKeyID:issuerKeyID type:PGPKeyTypePublic in:keys] : nil;
}

+ (BOOL)verifyDetachedSignature:(NSData *)detachedSignature
                        forData:(NSData *)binarySignedData
                      usingKeys:(NSArray<PGPKey *> *)keys
             certifyWithRootKey:(BOOL)certifyWithRootKey
                          error:(NSError * __autoreleasing _Nullable *)error {
    let binaryDetachedSignature = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:detachedSignature error:error].firstObject;
    if (binaryDetachedSignature) {
        NSArray<PGPPacket *> *sigPackets = [self readPacketsFromData:binaryDetachedSignature];
        BOOL sawSignaturePacket = NO;
        NSError *lastVerifyError = nil;
        for (PGPPacket *packet in sigPackets) {
            PGPSignaturePacket *signaturePacket = PGPCast(packet, PGPSignaturePacket);
            if (!signaturePacket) {
                continue;
            }
            sawSignaturePacket = YES;
            let issuerKeyID = signaturePacket.issuerKeyID;
            if (issuerKeyID) {
                let issuerKey = [self findPublicKeyForSignature:signaturePacket inKeys:keys];
                if (!issuerKey) {
                    lastVerifyError = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorSignatureVerificationMissingKey userInfo:@{ NSLocalizedDescriptionKey: @"Unable to check signature. No public key.", PGPMissingPublicKeyIdUserInfoKey: issuerKeyID }];
                    continue;
                }
                NSError *vErr = nil;
                BOOL isValid = [signaturePacket verifyData:binarySignedData publicKey:issuerKey error:&vErr];
                if (isValid && certifyWithRootKey) {
                    isValid = [self verifyCertification:issuerKey usingKeys:keys error:&vErr];
                }
                if (isValid) {
                    return YES;
                }
                lastVerifyError = vErr ?: [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Invalid signature." }];
            } else {
                for (PGPKey *candidateKey in keys) {
                    if (candidateKey.publicKey && [signaturePacket verifyData:binarySignedData publicKey:candidateKey error:nil]) {
                        if (!certifyWithRootKey || [self verifyCertification:candidateKey usingKeys:keys error:&lastVerifyError]) {
                            return YES;
                        }
                    }
                }
            }
        }
        if (sawSignaturePacket && error && !*error) {
            *error = lastVerifyError ?: [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Invalid signature." }];
        }
    }
    if (error && !*error) {
        *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Invalid signature." }];
    }
    return NO;
}

+ (BOOL)verify:(NSData *)signedData withSignature:(nullable NSData *)detachedSignature usingKeys:(NSArray<PGPKey *> *)keys certifyWithRootKey:(BOOL)certifyWithRootKey passphraseForKey:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey *key))passphraseForKeyBlock error:(NSError * __autoreleasing _Nullable *)error {
    PGPAssertClass(signedData, NSData);
    if (error) {
        *error = nil;
    }

    let binaryMessages = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:signedData error:error];
    // TODO: Process all messages
    let binarySignedData = binaryMessages.count > 0 ? binaryMessages.firstObject : nil;
    if (!binarySignedData) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Invalid input data" }];
        }
        return NO;
    }

    // Use detached signature if provided: treat input data as a raw blob, do not parse as packets.
    if (detachedSignature) {
        return [self verifyDetachedSignature:detachedSignature forData:binarySignedData usingKeys:keys certifyWithRootKey:certifyWithRootKey error:error];
    }

    // Otherwise treat input data as PGP Message and process for literal data.

    // Propably not the best solution when it comes to memory consumption.
    // Literal data is copied more than once (first at parse phase, then when is come to build signature packet data.
    // I belive this is unecessary but require more work. Schedule to v2.0.

    // search for signature packet
    var accumulatedPackets = [self readPacketsFromData:binarySignedData];

    //Try to decrypt first, in case of encrypted message inside
    //Not every message needs decryption though! Check for ESK to reason about it
    BOOL isEncrypted = [[accumulatedPackets pgp_objectsPassingTest:^BOOL(PGPPacket *packet, BOOL *stop) {
        BOOL found = (packet.tag == PGPPublicKeyEncryptedSessionKeyPacketTag) || (packet.tag == PGPSymetricKeyEncryptedSessionKeyPacketTag);
        *stop = found;
        return found;
    }] firstObject] != nil;

    if (isEncrypted) {
        NSError *decryptError = nil;
        accumulatedPackets = [[self.class decryptPacketsIfNeeded:accumulatedPackets usingKeys:keys passphrase:passphraseForKeyBlock error:&decryptError] mutableCopy];
        if (decryptError) {
            if (error) {
                *error = [decryptError copy];
            }
            return NO;
        }
    }

    PGPVerification *verificationResult = [self verifyPackets:accumulatedPackets usingKeys:keys certifyWithRootKey:certifyWithRootKey passphraseForKey:passphraseForKeyBlock];
    if (error) {
        *error = verificationResult.verificationError;
    }
    return verificationResult.verificationCode == PGPErrorNone;
}

+ (BOOL)verify:(NSData *)signedData withSignature:(nullable NSData *)detachedSignature usingKeys:(NSArray<PGPKey *> *)keys passphraseForKey:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey *key))passphraseForKeyBlock error:(NSError * __autoreleasing _Nullable *)error {
    return [self verify:signedData withSignature:detachedSignature usingKeys:keys certifyWithRootKey:NO passphraseForKey:passphraseForKeyBlock error:error];
}

+ (BOOL)onePassPacket:(PGPOnePassSignaturePacket *)ops matchesSignaturePacket:(PGPSignaturePacket *)signaturePacket {
    UInt8 expectedOpsVersion = (signaturePacket.version == 0x06) ? 6 : 3;
    BOOL matches = (ops.version == expectedOpsVersion) &&
                   ops.signatureType == signaturePacket.type &&
                   ops.publicKeyAlgorithm == signaturePacket.publicKeyAlgorithm &&
                   ops.hashAlgorithm == signaturePacket.hashAlgoritm;
    if (!matches) {
        return NO;
    }
    if (ops.version == 3) {
        PGPKeyID *sigKeyID = signaturePacket.issuerKeyID;
        if (ops.keyID && !ops.keyID.isWildcard && sigKeyID && !PGPEqualObjects(ops.keyID, sigKeyID)) {
            return NO;
        }
        return YES;
    }
    if (ops.salt.length == 0 || !PGPEqualObjects(ops.salt, signaturePacket.saltData)) {
        return NO;
    }
    if (ops.keyFingerprint.length != 32) {
        return NO;
    }
    BOOL hasHashedIssuerFpSubpacket = NO;
    for (PGPSignatureSubpacket *sp in signaturePacket.hashedSubpackets) {
        if ((sp.type & 0x7F) == PGPSignatureSubpacketTypeIssuerFingerprint) {
            hasHashedIssuerFpSubpacket = YES;
            break;
        }
    }
    if (!hasHashedIssuerFpSubpacket) {
        // RFC 9580 §5.2.3.35: Issuer Fingerprint is SHOULD; when omitted on the signature,
        // v6 OPS supplies the authoritative 32-byte key fingerprint.
        return YES;
    }
    NSData *sigFp = signaturePacket.v6HashedIssuerFingerprint;
    return sigFp && PGPEqualObjects(ops.keyFingerprint, sigFp);
}

+ (PGPVerification *)verifyPackets:(NSArray *)accumulatedPackets usingKeys:(NSArray<PGPKey *> *)keys certifyWithRootKey:(BOOL)certifyWithRootKey passphraseForKey:(nullable NSString * _Nullable(^NS_NOESCAPE)(PGPKey *key))passphraseForKeyBlock {
    PGPVerification *result = [PGPVerification new];
    let signatures = [NSMutableArray<PGPSignaturePacket *> array];
    let onePassPackets = [NSMutableArray<PGPOnePassSignaturePacket *> array];
    PGPLiteralPacket * _Nullable literalPacket = nil;

    int onePassSignatureCount = 0;
    int signatureCount = 0;
    for (PGPPacket *packet in accumulatedPackets) {
        switch (packet.tag) {
            case PGPCompressedDataPacketTag:
                break;
            case PGPOnePassSignaturePacketTag:
                onePassSignatureCount++;
                [onePassPackets pgp_addObject:PGPCast(packet, PGPOnePassSignaturePacket)];
                break;
            case PGPLiteralDataPacketTag:
                // Only first literal packet is considered as correct
                if (!literalPacket) {
                    literalPacket = PGPCast(packet, PGPLiteralPacket);
                }
                break;
            case PGPSignaturePacketTag: {
                let signaturePacket = PGPCast(packet, PGPSignaturePacket);
                [signatures pgp_addObject:signaturePacket];
                signatureCount++;
            }
                break;
            default:
                break;
        }
    }

    NSError *verificationError = nil;
    if (onePassSignatureCount != signatureCount) {
        verificationError = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorMissingSignature userInfo:@{ NSLocalizedDescriptionKey: @"Message is not properly signed." }];
    } else if (signatures.count == 0) {
        verificationError = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorNotSigned userInfo:@{ NSLocalizedDescriptionKey: @"Message is not signed." }];
    } else if (!literalPacket || !literalPacket.literalRawData) {
        verificationError = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Message is not valid. Missing literal data." }];
    }

    if (!verificationError) {
        BOOL anyValid = NO;
        NSError *lastSigError = nil;
        for (NSUInteger sigIdx = 0; sigIdx < signatures.count; sigIdx++) {
            PGPSignaturePacket *signaturePacket = signatures[sigIdx];
            PGPOnePassSignaturePacket * _Nullable matchedOps = nil;
            if (onePassPackets.count == signatures.count && sigIdx < onePassPackets.count) {
                matchedOps = onePassPackets[signatures.count - 1 - sigIdx];
                if (![self onePassPacket:matchedOps matchesSignaturePacket:signaturePacket]) {
                    lastSigError = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"One-Pass Signature packet does not match Signature packet (RFC 9580 §5.4)." }];
                    continue;
                }
            }
            PGPKeyID *issuerKeyID = signaturePacket.issuerKeyID;
            PGPKey * _Nullable issuerKey = nil;
            PGPPublicKeyPacket * _Nullable opsResolvedSigningPacket = nil;
            BOOL usedOpsFingerprint = NO;
            if (!issuerKeyID && matchedOps && matchedOps.version == 6 && matchedOps.keyFingerprint.length == 32) {
                usedOpsFingerprint = YES;
                issuerKeyID = [[PGPKeyID alloc] initWithLongKey:[matchedOps.keyFingerprint subdataWithRange:NSMakeRange(0, 8)]];
                issuerKey = [self findPublicKeyWithV6Fingerprint:matchedOps.keyFingerprint inKeys:keys];
                if (issuerKey) {
                    opsResolvedSigningPacket = [issuerKey.publicKey authorizedKeyPacketForFingerprint:matchedOps.keyFingerprint
                                                                                                keyID:nil
                                                                                                usage:PGPKeyUsageSignData
                                                                                        referenceDate:signaturePacket.creationDate
                                                                                                error:nil];
                }
            }
            if (!issuerKeyID) {
                lastSigError = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Signature has no issuer key ID." }];
                continue;
            }

            if (!usedOpsFingerprint && !issuerKey) {
                issuerKey = [self findPublicKeyForSignature:signaturePacket inKeys:keys];
            }
            if (!issuerKey) {
                lastSigError = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorSignatureVerificationMissingKey userInfo:@{ NSLocalizedDescriptionKey: @"Unable to check signature. No public key.", PGPMissingPublicKeyIdUserInfoKey: issuerKeyID }];
                continue;
            }
            if (usedOpsFingerprint && !opsResolvedSigningPacket) {
                lastSigError = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorPublicKeyMissingSigningPacketForSignatureIssuer userInfo:@{ NSLocalizedDescriptionKey: @"Public key is missing valid signing packet for One-Pass Signature issuer fingerprint." }];
                continue;
            }

            NSError *verifyError = nil;
            BOOL isValid = opsResolvedSigningPacket
                ? [signaturePacket verifyData:literalPacket.literalRawData publicKey:issuerKey signingKeyPacket:opsResolvedSigningPacket userID:nil error:&verifyError]
                : [signaturePacket verifyData:literalPacket.literalRawData publicKey:issuerKey error:&verifyError];
            if (isValid && certifyWithRootKey) {
                isValid = [self verifyCertification:issuerKey usingKeys:keys error:&verifyError];
            }
            if (!isValid) {
                PGPErrorCode code = verifyError ? (PGPErrorCode)verifyError.code : PGPErrorInvalidSignature;
                lastSigError = verifyError ?: [NSError errorWithDomain:PGPErrorDomain code:code userInfo:@{ NSLocalizedDescriptionKey: @"Signature verification failed." }];
                continue;
            }
            result.keyID = issuerKeyID;
            anyValid = YES;
            break;
        }
        if (!anyValid) {
            verificationError = lastSigError ?: [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Signature verification failed." }];
        }
    }

    if (verificationError) {
        result.verificationCode = (PGPErrorCode)verificationError.code;
        result.verificationError = verificationError;
        result.keyID = nil;
    }
    return result;
}

+ (BOOL)verifyCertification:(PGPKey*)issuerKey usingKeys:(NSArray<PGPKey *> *)keys error:(NSError * __autoreleasing _Nullable *)error {
    BOOL isValid = NO;
    if (issuerKey.publicKey.users.count == 0) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorMissingPublicKeySignature userInfo:@{ NSLocalizedDescriptionKey: @"Unable to check signature. Public key has no User ID." }];
        }
        return NO;
    }
    PGPUser* user = PGPCast(issuerKey.publicKey.users[0], PGPUser);
    if (user.otherSignatures.count > 0) {
        PGPSignaturePacket* userSignature = user.otherSignatures[0];
        if (!userSignature) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorMissingPublicKeySignature userInfo:@{ NSLocalizedDescriptionKey: @"Unable to check signature. User has not signed with trusted CA." }];
            }
            return NO;
        }

        PGPKeyID* rootKeyID = userSignature.issuerKeyID;
        if (!rootKeyID) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorMissingRootPublicKey userInfo:@{ NSLocalizedDescriptionKey: @"Unable to check signature. Certification signature is missing issuer key ID." }];
            }
            return NO;
        }
        let rootKey = [self findPublicKeyForSignature:userSignature inKeys:keys];
        if (!rootKey) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorMissingRootPublicKey userInfo:@{ NSLocalizedDescriptionKey: @"Unable to check signature. Root CA is not found or invalid." }];
            }
            return NO;
        }
        isValid = [userSignature verifyCertificateSignature:issuerKey rootCert:rootKey userID:user.userID error:error];
        if (isValid) {
            return YES;
        }
        if (error && !*error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidSignature userInfo:@{ NSLocalizedDescriptionKey: @"Unable to check signature. Signature is invalid." }];
        }
    }
    else {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorMissingPublicKeySignature userInfo:@{ NSLocalizedDescriptionKey: @"Unable to check signature. Public key signature is missing." }];
        }
    }

    return isValid;
}

+ (nullable NSArray<PGPKey *> *)readKeysFromPath:(NSString *)path error:(NSError * __autoreleasing _Nullable *)error {
    NSString *fullPath = [path stringByExpandingTildeInPath];

    BOOL isDirectory = NO;
    if (![[NSFileManager defaultManager] fileExistsAtPath:fullPath isDirectory:&isDirectory] || isDirectory) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Can't read keys. Invalid input."}];
        }
        return nil;
    }

    let fileData = [NSData dataWithContentsOfFile:fullPath options:NSDataReadingMappedIfSafe | NSDataReadingUncached error:error];
    if (!fileData || (error && *error)) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Can't read keys. Invalid input."}];
        }
        return nil;
    }

    return [self readKeysFromData:fileData error:error];
}

+ (nullable NSArray<PGPKey *> *)readKeysFromData:(NSData *)fileData error:(NSError * __autoreleasing _Nullable *)error {
    PGPAssertClass(fileData, NSData);

    var keys = [NSArray<PGPKey *> array];

    if (fileData.length == 0) {
        PGPLogError(@"Empty input data");
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Can't read keys. Invalid input."}];
        }
        return nil;
    };

    let binRingData = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:fileData error:error];
    if (!binRingData || binRingData.count == 0) {
        PGPLogError(@"Invalid input data");
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Can't read keys. Invalid input."}];
        }
        return nil;
    }

    for (NSData *data in binRingData) {
        let readPartialKeys = [self readPartialKeysFromData:data];
        for (PGPPartialKey *key in readPartialKeys) {
            keys = [PGPKeyring addOrUpdatePartialKey:key inContainer:keys];
        }
    }

    return keys;
}

+ (nullable NSArray<PGPKeyID *> *)recipientsKeyIDForMessage:(NSData *)data error:(NSError * __autoreleasing _Nullable *)error {
    PGPAssertClass(data, NSData);

    // TODO: Decrypt all messages
    let binaryMessage = [PGPArmor convertArmoredMessage2BinaryBlocksWhenNecessary:data error:error].firstObject;
    if (!binaryMessage) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Unable to decrypt. Invalid message to decrypt." }];
        }
        return nil;
    }

    // parse packets
    let foundKeys = [NSMutableOrderedSet<PGPKeyID *> orderedSetWithCapacity:1];
    var packets = [ObjectivePGP readPacketsFromData:binaryMessage];
    for (PGPPacket *packet in packets) {
        switch (packet.tag) {
            case PGPPublicKeyEncryptedSessionKeyPacketTag: {
                let publicKeyEncrypteSessionKey = PGPCast(packet, PGPPublicKeyEncryptedSessionKeyPacket);
                if (publicKeyEncrypteSessionKey.keyID) {
                    [foundKeys addObject:publicKeyEncrypteSessionKey.keyID];
                }
            } break;
            default:
                break;
        }
    }
    return foundKeys.count > 0 ? foundKeys.array : nil;
}

#pragma mark - Private

+ (NSArray<PGPPacket *> *)readPacketsFromData:(NSData *)data {
    return [self readPacketsFromData:data offset:0];
}

+ (NSArray<PGPPacket *> *)readPacketsFromData:(NSData *)data offset:(NSUInteger)offsetPosition {
    return [self readPacketsFromData:data offset:offsetPosition depth:0];
}

+ (NSArray<PGPPacket *> *)readPacketsFromData:(NSData *)data offset:(NSUInteger)offsetPosition depth:(NSUInteger)depth {
    PGPAssertClass(data, NSData);

    static const NSUInteger kMaxCompressionNestingDepth = 16;
    if (data.length == 0 || depth > kMaxCompressionNestingDepth) {
        return @[];
    }

    let accumulatedPackets = [NSMutableArray<PGPPacket *> array];
    NSUInteger offset = offsetPosition;
    NSUInteger consumedBytes = 0;
    while (offset < data.length) {
        @autoreleasepool {
            let packet = [PGPPacketFactory packetWithData:data offset:offset consumedBytes:&consumedBytes];
            [accumulatedPackets pgp_addObject:packet];

            // A compressed Packet contains more packets (bounded nesting depth prevents stack overflow).
            let _Nullable compressedPacket = PGPCast(packet, PGPCompressedPacket);
            if (compressedPacket && depth < kMaxCompressionNestingDepth) {
                let uncompressedPackets = [self readPacketsFromData:compressedPacket.decompressedData offset:0 depth:depth + 1];
                [accumulatedPackets addObjectsFromArray:uncompressedPackets ?: @[]];
            }

            // corrupted data. Move by one byte in hope we find some packet there, or EOF.
            if (consumedBytes == 0) {
                offset++;
            }
            offset += consumedBytes;
        }
    }

    return accumulatedPackets;
}

static void PGPFlushPartialKeyAccumulator(NSMutableArray<PGPPartialKey *> *partialKeys, NSMutableArray<PGPPacket *> *accumulatedPackets) {
    if (accumulatedPackets.count > 1) {
        PGPPacket *first = accumulatedPackets.firstObject;
        if ((first.tag == PGPPublicKeyPacketTag || first.tag == PGPSecretKeyPacketTag) && ((PGPPublicKeyPacket *)first).isSupported) {
            [partialKeys addObject:[[PGPPartialKey alloc] initWithPackets:accumulatedPackets]];
        }
    }
    [accumulatedPackets removeAllObjects];
}

static NSUInteger PGPPeekRawPacketTagAndSpan(NSData *data, NSUInteger position, PGPPacketTag *tagOut) {
    PGPPacketTag rawTag = 0;
    UInt32 rawHeaderLength = 0;
    NSUInteger rawSpan = 0;
    @try {
        NSData *framingBody = [PGPPacket readPacketBody:[data subdataWithRange:NSMakeRange(position, data.length - position)] headerLength:&rawHeaderLength consumedBytes:&rawSpan packetTag:&rawTag indeterminateLength:nil];
        if (!framingBody || rawSpan == 0) {
            rawSpan = 0;
        }
    } @catch (NSException *ignored) {
        rawSpan = 0;
    }
    if (tagOut) {
        *tagOut = rawTag;
    }
    return rawSpan;
}

static BOOL PGPShouldDiscardPacketAfterMalformedSubkey(PGPPacket *packet) {
    if ([packet isKindOfClass:PGPSignaturePacket.class]) {
        PGPSignatureType sigType = ((PGPSignaturePacket *)packet).type;
        return sigType == PGPSignatureSubkeyBinding ||
               sigType == PGPSignatureSubkeyRevocation ||
               sigType == PGPSignaturePrimaryKeyBinding;
    }
    return packet.tag == PGPTrustPacketTag || packet.tag == PGPMarkerPacketTag;
}

+ (NSArray<PGPPartialKey *> *)readPartialKeysFromData:(NSData *)messageData {
    let partialKeys = [NSMutableArray<PGPPartialKey *> array];
    let accumulatedPackets = [NSMutableArray<PGPPacket *> array];
    NSUInteger position = 0;
    BOOL discardUntilNextPrimary = NO;
    BOOL discardSubkeySignatures = NO;

    while (position < messageData.length) {
        @autoreleasepool {
            NSUInteger consumedBytes = 0;
            let _Nullable packet = [PGPPacketFactory packetWithData:messageData offset:position consumedBytes:&consumedBytes];
            NSUInteger advance = consumedBytes > 0 ? consumedBytes : 1;

            if (!packet) {
                PGPPacketTag rawTag = 0;
                NSUInteger rawSpan = PGPPeekRawPacketTagAndSpan(messageData, position, &rawTag);
                if (rawTag == PGPPublicKeyPacketTag || rawTag == PGPSecretKeyPacketTag) {
                    PGPFlushPartialKeyAccumulator(partialKeys, accumulatedPackets);
                    discardUntilNextPrimary = YES;
                    discardSubkeySignatures = NO;
                    if (rawSpan > 0) { advance = rawSpan; }
                } else if (rawTag == PGPPublicSubkeyPacketTag || rawTag == PGPSecretSubkeyPacketTag) {
                    discardSubkeySignatures = YES;
                    if (rawSpan > 0) { advance = rawSpan; }
                }
                position += MIN(advance, messageData.length - position);
                continue;
            }

            BOOL isPrimary = (packet.tag == PGPPublicKeyPacketTag || packet.tag == PGPSecretKeyPacketTag);
            BOOL isSubkey = (packet.tag == PGPPublicSubkeyPacketTag || packet.tag == PGPSecretSubkeyPacketTag);
            BOOL shouldAddPacket = YES;

            if (isPrimary) {
                PGPFlushPartialKeyAccumulator(partialKeys, accumulatedPackets);
                discardUntilNextPrimary = NO;
                discardSubkeySignatures = NO;
            } else if (discardUntilNextPrimary) {
                shouldAddPacket = NO;
            } else if (isSubkey) {
                discardSubkeySignatures = NO;
            } else if (discardSubkeySignatures) {
                if (PGPShouldDiscardPacketAfterMalformedSubkey(packet)) {
                    shouldAddPacket = NO;
                } else {
                    discardSubkeySignatures = NO;
                }
            }

            if (shouldAddPacket) {
                [accumulatedPackets pgp_addObject:packet];
            }
            position += advance;
        }
    }

    PGPFlushPartialKeyAccumulator(partialKeys, accumulatedPackets);

    return partialKeys;
}

@end

NS_ASSUME_NONNULL_END

