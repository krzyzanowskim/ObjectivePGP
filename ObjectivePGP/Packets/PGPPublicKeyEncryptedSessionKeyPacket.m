//
//  Copyright (c) Marcin Krzyżanowski. All rights reserved.
//
//  THIS SOURCE CODE AND ANY ACCOMPANYING DOCUMENTATION ARE PROTECTED BY
//  INTERNATIONAL COPYRIGHT LAW. USAGE IS BOUND TO THE LICENSE AGREEMENT.
//  This notice may not be removed from this file.
//

//  5.1.  Public-Key Encrypted Session Key Packets (Tag 1)

#import "PGPPublicKeyEncryptedSessionKeyPacket.h"
#import "PGPPartialKey+Private.h"
#import "PGPPublicKeyEncryptedSessionKeyParams.h"
#import "NSData+PGPUtils.h"
#import "NSArray+PGPUtils.h"
#import "PGPCryptoUtils.h"
#import "PGPFingerprint.h"
#import "PGPKeyID.h"
#import "PGPMPI.h"
#import "PGPPKCSEme.h"
#import "PGPPublicKeyPacket.h"
#import "PGPRSA.h"
#import "PGPEC.h"
#import "PGPCompositeKEM.h"
#import "PGPAEAD.h"
#import "PGPCurveOID.h"
#import "PGPCurveKDFParameters.h"
#import "PGPElgamal.h"
#import "PGPSecretKeyPacket.h"
#import "PGPSecretKeyPacket+Private.h"
#import "PGPMacros+Private.h"
#import "PGPFoundation.h"
#import "NSMutableData+PGPUtils.h"
#import "PGPLogging.h"

#import <openssl/err.h>
#import <openssl/core_names.h>
#import <openssl/crypto.h>
#import <openssl/evp.h>
#import <openssl/aes.h>
#import <openssl/ec.h>
#import <openssl/ecdh.h>
#import <openssl/ecdsa.h>
#import <openssl/ecerr.h>

NS_ASSUME_NONNULL_BEGIN

@interface PGPPublicKeyEncryptedSessionKeyPacket ()

@property (nonatomic, copy) PGPPublicKeyEncryptedSessionKeyParams *parameters;
@property (nonatomic, copy, nullable) NSData *rawPKESKParams;
@property (nonatomic, copy, nullable, readwrite) NSData *recipientFingerprintData;
@property (nonatomic, assign, readwrite) UInt8 recipientKeyVersion;

@end


static NSString * _Nullable PGPEcdhNistGroupName(PGPCurve curveKind) {
    switch (curveKind) {
        case PGPCurveP256: return @"prime256v1";
        case PGPCurveP384: return @"secp384r1";
        case PGPCurveP521: return @"secp521r1";
        default: return nil;
    }
}

static NSUInteger PGPEcdhFieldByteLength(PGPCurve curveKind) {
    switch (curveKind) {
        case PGPCurveP256: return 32;
        case PGPCurveP384: return 48;
        case PGPCurveP521: return 66;
        default: return 0;
    }
}

static EVP_PKEY * _Nullable PGPImportECPublicKey(NSString *groupName, NSData *pointBytes) {
    if (!groupName || pointBytes.length == 0) { return NULL; }
    EVP_PKEY *result = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (!ctx) { return NULL; }
    if (EVP_PKEY_fromdata_init(ctx) <= 0) { EVP_PKEY_CTX_free(ctx); return NULL; }
    OSSL_PARAM params[3];
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (void *)groupName.UTF8String, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pointBytes.bytes, pointBytes.length);
    params[2] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_fromdata(ctx, &result, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
        if (result) { EVP_PKEY_free(result); result = NULL; }
    }
    EVP_PKEY_CTX_free(ctx);
    return result;
}

static EVP_PKEY * _Nullable PGPImportECPrivateKey(NSString *groupName, NSData *scalarBE, NSData *publicPoint, NSUInteger expectedFieldBytes) {
    if (!groupName || expectedFieldBytes == 0 || expectedFieldBytes > 66 ||
        scalarBE.length == 0 || scalarBE.length > expectedFieldBytes ||
        publicPoint.length != 1 + 2 * expectedFieldBytes ||
        ((const uint8_t *)publicPoint.bytes)[0] != 0x04) {
        return NULL;
    }
    uint8_t leScalar[66];
    memset(leScalar, 0, sizeof(leScalar));
    const uint8_t *src = (const uint8_t *)scalarBE.bytes;
    for (NSUInteger i = 0; i < scalarBE.length; i++) {
        leScalar[i] = src[scalarBE.length - 1 - i];
    }
    EVP_PKEY *result = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (!ctx) {
        OPENSSL_cleanse(leScalar, sizeof(leScalar));
        return NULL;
    }
    if (EVP_PKEY_fromdata_init(ctx) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        OPENSSL_cleanse(leScalar, sizeof(leScalar));
        return NULL;
    }
    OSSL_PARAM params[4];
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (void *)groupName.UTF8String, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)publicPoint.bytes, publicPoint.length);
    params[2] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_PRIV_KEY, leScalar, expectedFieldBytes);
    params[3] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_fromdata(ctx, &result, EVP_PKEY_PRIVATE_KEY, params) <= 0) {
        if (result) { EVP_PKEY_free(result); result = NULL; }
    }
    EVP_PKEY_CTX_free(ctx);
    OPENSSL_cleanse(leScalar, sizeof(leScalar));
    return result;
}

static NSData * _Nullable PGPEVPKeyDeriveShared(EVP_PKEY *privKey, EVP_PKEY *peerPub, NSUInteger expectedLen) {
    if (!privKey || !peerPub) { return nil; }
    EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(privKey, NULL);
    if (!dctx) { return nil; }
    NSData *result = nil;
    size_t outLen = expectedLen;
    uint8_t buf[128];
    if (EVP_PKEY_derive_init(dctx) > 0 && EVP_PKEY_derive_set_peer(dctx, peerPub) > 0 &&
        EVP_PKEY_derive(dctx, buf, &outLen) > 0 && outLen == expectedLen && outLen <= sizeof(buf)) {
        uint8_t acc = 0;
        for (size_t i = 0; i < outLen; i++) { acc |= buf[i]; }
        if (acc != 0) { result = [NSData dataWithBytes:buf length:outLen]; }
    }
    OPENSSL_cleanse(buf, sizeof(buf));
    EVP_PKEY_CTX_free(dctx);
    return result;
}

static NSData * _Nullable PGPAesKw(NSData *kek, NSData *input, BOOL unwrap) {
    if (kek.length != 16 && kek.length != 24 && kek.length != 32) { return nil; }
    AES_KEY aes;
    uint8_t outBuf[256];
    int n = -1;
    NSData *result = nil;
    if (!unwrap) {
        if (input.length >= 8 && input.length % 8 == 0 && input.length <= sizeof(outBuf) - 8 &&
            AES_set_encrypt_key((const unsigned char *)kek.bytes, (int)kek.length * 8, &aes) == 0) {
            n = AES_wrap_key(&aes, NULL, outBuf, (const unsigned char *)input.bytes, (int)input.length);
            if (n > 0 && n <= (int)sizeof(outBuf)) {
                result = [NSData dataWithBytes:outBuf length:(NSUInteger)n];
            }
        }
    } else {
        if (input.length >= 16 && input.length % 8 == 0 && input.length <= sizeof(outBuf) &&
            AES_set_decrypt_key((const unsigned char *)kek.bytes, (int)kek.length * 8, &aes) == 0) {
            n = AES_unwrap_key(&aes, NULL, outBuf, (const unsigned char *)input.bytes, (int)input.length);
            if (n > 0 && n <= (int)sizeof(outBuf)) {
                result = [NSData dataWithBytes:outBuf length:(NSUInteger)n];
            }
        }
    }
    OPENSSL_cleanse(&aes, sizeof(aes));
    OPENSSL_cleanse(outBuf, sizeof(outBuf));
    return result;
}

static BOOL PGPEcdhKdfHashAllowed(PGPHashAlgorithm h) {
    return h != PGPHashMD5 && h != PGPHashSHA1 && h != PGPHashRIPEMD160;
}

static BOOL PGPV6Table30EcdhKdfValid(PGPCurve curveKind, PGPCurveKDFParameters *kdf) {
    if (!kdf) { return NO; }
    switch (curveKind) {
        case PGPCurveP256: return kdf.hashAlgorithm == PGPHashSHA256 && kdf.symmetricAlgorithm == PGPSymmetricAES128;
        case PGPCurveP384: return kdf.hashAlgorithm == PGPHashSHA384 && kdf.symmetricAlgorithm == PGPSymmetricAES192;
        case PGPCurveP521: return kdf.hashAlgorithm == PGPHashSHA512 && kdf.symmetricAlgorithm == PGPSymmetricAES256;
        default: return NO;
    }
}

static NSData * _Nullable PGPEcdhDeriveKek(NSData *shared, PGPCurveOID *curveOID, PGPPublicKeyAlgorithm pubAlg, PGPCurveKDFParameters *kdf, NSData *fingerprintBytes) {
    if (!shared || !curveOID || !kdf || !PGPEcdhKdfHashAllowed(kdf.hashAlgorithm) || !fingerprintBytes || (fingerprintBytes.length != 20 && fingerprintBytes.length != 32)) { return nil; }
    NSUInteger kekLen = [PGPCryptoUtils keySizeOfSymmetricAlgorithm:kdf.symmetricAlgorithm];
    if (kekLen == 0 || kekLen == NSNotFound || kekLen > 32) { return nil; }
    NSMutableData *kdfParam = [NSMutableData data];
    NSData *oidData = [curveOID export:nil];
    NSData *kdfData = [kdf export:nil];
    if (!oidData || !kdfData) { return nil; }
    [kdfParam appendData:oidData];
    uint8_t algByte = (uint8_t)pubAlg;
    [kdfParam appendBytes:&algByte length:1];
    [kdfParam appendData:kdfData];
    const uint8_t anon[20] = {0x41,0x6E,0x6F,0x6E,0x79,0x6D,0x6F,0x75,0x73,0x20,0x53,0x65,0x6E,0x64,0x65,0x72,0x20,0x20,0x20,0x20};
    [kdfParam appendBytes:anon length:20];
    [kdfParam appendData:fingerprintBytes];
    NSMutableData *kdfInput = [NSMutableData dataWithBytes:(const uint8_t[]){0x00, 0x00, 0x00, 0x01} length:4];
    [kdfInput appendData:shared];
    [kdfInput appendData:kdfParam];
    NSData *digest = [kdfInput pgp_HashedWithAlgorithm:kdf.hashAlgorithm];
    OPENSSL_cleanse(kdfInput.mutableBytes, kdfInput.length);
    if (!digest || digest.length < kekLen) { return nil; }
    return [digest subdataWithRange:NSMakeRange(0, kekLen)];
}

static NSData * _Nullable PGPX25519DeriveShared(NSData *priv32, NSData *pub32) {
    if (priv32.length != 32 || pub32.length != 32) { return nil; }
    EVP_PKEY *priv = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, (const unsigned char *)priv32.bytes, 32);
    EVP_PKEY *pub = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, (const unsigned char *)pub32.bytes, 32);
    NSData *out = nil;
    if (priv && pub) {
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv, NULL);
        if (ctx) {
            uint8_t buf[32]; size_t len = sizeof(buf); uint8_t acc = 0;
            if (EVP_PKEY_derive_init(ctx) > 0 && EVP_PKEY_derive_set_peer(ctx, pub) > 0 && EVP_PKEY_derive(ctx, buf, &len) > 0 && len == 32) {
                for (int i = 0; i < 32; i++) { acc |= buf[i]; }
                if (acc != 0) { out = [NSData dataWithBytes:buf length:32]; }
            }
            OPENSSL_cleanse(buf, sizeof(buf));
            EVP_PKEY_CTX_free(ctx);
        }
    }
    EVP_PKEY_free(priv);
    EVP_PKEY_free(pub);
    return out;
}

static NSData * _Nullable PGPX25519KeyWrap(NSData *input, NSData *priv32, NSData *ephPub, NSData *recipPub, NSData *peerPub, BOOL unwrap) {
    if (priv32.length != 32 || ephPub.length != 32 || recipPub.length != 32 || peerPub.length != 32) {
        return nil;
    }
    NSData *shared = PGPX25519DeriveShared(priv32, peerPub);
    if (!shared) { return nil; }
    NSMutableData *ikm = [NSMutableData dataWithCapacity:ephPub.length + recipPub.length + shared.length];
    [ikm appendData:ephPub];
    [ikm appendData:recipPub];
    [ikm appendData:shared];
    NSData *kek = [PGPAEAD hkdfSHA256WithIKM:ikm salt:nil info:[@"OpenPGP X25519" dataUsingEncoding:NSUTF8StringEncoding] outputLength:16];
    OPENSSL_cleanse(ikm.mutableBytes, ikm.length);
    if (!kek) { return nil; }
    NSData *out = PGPAesKw(kek, input, unwrap);
    if ([kek isKindOfClass:NSMutableData.class]) {
        NSMutableData *mutKek = (NSMutableData *)kek;
        OPENSSL_cleanse(mutKek.mutableBytes, mutKek.length);
    }
    return out;
}

@implementation PGPPublicKeyEncryptedSessionKeyPacket

- (instancetype)init {
    if (self = [super init]) {
        _version = 3;
        _publicKeyAlgorithm = PGPPublicKeyAlgorithmRSA;
        _parameters = [[PGPPublicKeyEncryptedSessionKeyParams alloc] init];
    }
    return self;
}

- (PGPPacketTag)tag {
    return PGPPublicKeyEncryptedSessionKeyPacketTag; // 1
}

- (NSUInteger)parsePacketBody:(NSData *)packetBody error:(NSError * __autoreleasing _Nullable *)error {
    NSUInteger position = [super parsePacketBody:packetBody error:error];
    if (packetBody.length < 3) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated PKESK packet"}];
        }
        return packetBody.length;
    }

    [packetBody getBytes:&_version range:(NSRange){position, 1}];
    self.version = _version;
    position = position + 1;

    if (_version == 6) {
        return [self parseV6PacketBody:packetBody fromPosition:position error:error];
    }

    if (_version != 3 || packetBody.length < 10) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v3 PKESK header length"}];
        }
        return packetBody.length;
    }

    self.keyID = [[PGPKeyID alloc] initWithLongKey:[packetBody subdataWithRange:(NSRange){position, 8}]];
    position = position + 8;

    [packetBody getBytes:&_publicKeyAlgorithm range:(NSRange){position, 1}];
    self.publicKeyAlgorithm = _publicKeyAlgorithm;
    position = position + 1;

    if (self.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM768_X25519 || self.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM1024_X448) {
        NSUInteger fixedPrefixLen = (self.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM768_X25519) ? (32 + 1088) : (56 + 1568);
        NSUInteger rem = packetBody.length - position;
        if (rem < fixedPrefixLen + 2) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated v3 ML-KEM PKESK packet"}];
            }
            return packetBody.length;
        }
        const uint8_t *remBytes = (const uint8_t *)packetBody.bytes + position;
        uint8_t fieldLen = remBytes[fixedPrefixLen];
        PGPSymmetricAlgorithm symAlg = (PGPSymmetricAlgorithm)remBytes[fixedPrefixLen + 1];
        if (fieldLen < 25 || (NSUInteger)fieldLen + fixedPrefixLen + 1 != rem || !PGPSymmetricAlgorithmIsAES(symAlg)) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v3 ML-KEM PKESK length or non-AES cipher (RFC 9980 §4.3.1)"}];
            }
            return packetBody.length;
        }
        self.rawPKESKParams = [packetBody subdataWithRange:NSMakeRange(position, rem)];
        return packetBody.length;
    }
    if (self.publicKeyAlgorithm == PGPPublicKeyAlgorithmX25519) {
        if (packetBody.length - position < 34) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated v3 X25519 PKESK"}]; }
            return packetBody.length;
        }
        const uint8_t *pb = (const uint8_t *)packetBody.bytes;
        uint8_t fieldLen = pb[position + 32];
        PGPSymmetricAlgorithm symAlg = (PGPSymmetricAlgorithm)pb[position + 33];
        if (fieldLen < 25 || (NSUInteger)fieldLen + 33 != packetBody.length - position || !PGPSymmetricAlgorithmIsAES(symAlg)) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v3 X25519 PKESK field length or non-AES cipher (RFC 9580 §5.1.6)"}]; }
            return packetBody.length;
        }
        self.rawPKESKParams = [packetBody subdataWithRange:NSMakeRange(position, packetBody.length - position)];
        return packetBody.length;
    }

    let encryptedMPI_Data = [packetBody subdataWithRange:(NSRange){position, packetBody.length - position}];
    switch (self.publicKeyAlgorithm) {
        case PGPPublicKeyAlgorithmRSAEncryptOnly:
        case PGPPublicKeyAlgorithmRSA: {
            let encryptedMPI_M = [[PGPMPI alloc] initWithMPIData:encryptedMPI_Data identifier:PGPMPIdentifierM atPosition:0];
            position = position + encryptedMPI_M.packetLength;
            self.parameters.MPIs = @[encryptedMPI_M];
        } break;
        case PGPPublicKeyAlgorithmElgamalEncryptorSign:
        case PGPPublicKeyAlgorithmElgamal: {
            let MPI_G_K = [[PGPMPI alloc] initWithMPIData:encryptedMPI_Data identifier:PGPMPIdentifierG atPosition:0];
            position = position + MPI_G_K.packetLength;
            let encryptedMPI_M = [[PGPMPI alloc] initWithMPIData:encryptedMPI_Data identifier:PGPMPIdentifierM atPosition:0 + MPI_G_K.packetLength];
            position = position + encryptedMPI_M.packetLength;
            self.parameters.MPIs = @[MPI_G_K, encryptedMPI_M];
        } break;
        case PGPPublicKeyAlgorithmECDH: {
            let MPI_V = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierV atPosition:position];
            position = position + MPI_V.packetLength;
            if (position + 1 > packetBody.length) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated ECDH PKESK"}];
                }
                return packetBody.length;
            }
            UInt8 keySize = 0;
            [packetBody getBytes:&keySize range:(NSRange){position, 1}];
            position = position + 1;
            if (position + keySize > packetBody.length) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated ECDH PKESK encrypted key"}];
                }
                return packetBody.length;
            }
            let encodedSymKey = [packetBody subdataWithRange:(NSRange){position, keySize}];
            position = position + keySize;
            self.parameters.EC_encodedSymmetricKey = encodedSymKey;
            self.parameters.MPIs = @[MPI_V];
        } break;
        default:
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Unsupported PKESK algorithm"}];
            }
            return packetBody.length;
    }
    return position;
}

- (NSUInteger)parseV6PacketBody:(NSData *)packetBody fromPosition:(NSUInteger)position error:(NSError * __autoreleasing _Nullable *)error {
    uint8_t sizeOctet = 0;
    [packetBody getBytes:&sizeOctet range:(NSRange){position, 1}];
    position += 1;
    if (sizeOctet > 0) {
        if (position + sizeOctet + 1 > packetBody.length || sizeOctet < 2) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 PKESK recipient size field"}];
            }
            return packetBody.length;
        }
        uint8_t keyVer = 0;
        [packetBody getBytes:&keyVer range:(NSRange){position, 1}];
        position += 1;
        NSUInteger fpLen = sizeOctet - 1;
        if ((keyVer == 4 && fpLen != 20) || (keyVer == 6 && fpLen != 32) || (keyVer != 4 && keyVer != 6)) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 PKESK recipient key version or fingerprint length"}];
            }
            return packetBody.length;
        }
        self.recipientKeyVersion = keyVer;
        self.recipientFingerprintData = [packetBody subdataWithRange:NSMakeRange(position, fpLen)];
        position += fpLen;
        NSRange keyIDRange = (keyVer == 6) ? NSMakeRange(0, 8) : NSMakeRange(self.recipientFingerprintData.length - 8, 8);
        self.keyID = [[PGPKeyID alloc] initWithLongKey:[self.recipientFingerprintData subdataWithRange:keyIDRange]];
    } else {
        self.recipientKeyVersion = 0;
        self.recipientFingerprintData = nil;
        self.keyID = nil;
    }

    if (position + 1 > packetBody.length) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated v6 PKESK algorithm field"}];
        }
        return packetBody.length;
    }
    [packetBody getBytes:&_publicKeyAlgorithm range:(NSRange){position, 1}];
    position += 1;
    self.publicKeyAlgorithm = _publicKeyAlgorithm;
    NSUInteger paramsStart = position;

    if (self.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM768_X25519 || self.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM1024_X448) {
        self.rawPKESKParams = [packetBody subdataWithRange:NSMakeRange(paramsStart, packetBody.length - paramsStart)];
        return packetBody.length;
    }
    if (self.publicKeyAlgorithm == PGPPublicKeyAlgorithmX25519) {
        if (packetBody.length - position < 33) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated v6 X25519 PKESK"}]; }
            return packetBody.length;
        }
        uint8_t fieldLen = ((const uint8_t *)packetBody.bytes)[position + 32];
        if ((NSUInteger)fieldLen + 33 != packetBody.length - position) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 X25519 PKESK field length"}]; }
            return packetBody.length;
        }
        self.rawPKESKParams = [packetBody subdataWithRange:NSMakeRange(paramsStart, packetBody.length - paramsStart)];
        return packetBody.length;
    }
    if (self.publicKeyAlgorithm == PGPPublicKeyAlgorithmRSA) {
        const uint8_t *pb = (const uint8_t *)packetBody.bytes;
        if (position + 2 > packetBody.length) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated v6 RSA PKESK MPI"}]; }
            return packetBody.length;
        }
        uint16_t bitsBE = 0;
        memcpy(&bitsBE, pb + position, 2);
        NSUInteger mBytes = (CFSwapInt16BigToHost(bitsBE) + 7) / 8;
        if (position + 2 + mBytes != packetBody.length) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 RSA PKESK MPI length"}]; }
            return packetBody.length;
        }
        PGPMPI *mpiM = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierM atPosition:position];
        self.parameters.MPIs = @[mpiM];
        self.rawPKESKParams = [packetBody subdataWithRange:NSMakeRange(paramsStart, packetBody.length - paramsStart)];
        return packetBody.length;
    }
    if (self.publicKeyAlgorithm == PGPPublicKeyAlgorithmECDH) {
        const uint8_t *pb = (const uint8_t *)packetBody.bytes;
        if (position + 2 > packetBody.length) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated v6 ECDH PKESK MPI"}]; }
            return packetBody.length;
        }
        uint16_t bitsBE = 0;
        memcpy(&bitsBE, pb + position, 2);
        NSUInteger vBytes = (CFSwapInt16BigToHost(bitsBE) + 7) / 8;
        if (position + 2 + vBytes + 1 > packetBody.length) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 ECDH PKESK MPI length"}]; }
            return packetBody.length;
        }
        PGPMPI *mpiV = [[PGPMPI alloc] initWithMPIData:packetBody identifier:PGPMPIdentifierV atPosition:position];
        position += 2 + vBytes;
        uint8_t cLen = pb[position];
        position += 1;
        if (cLen == 255 || cLen == 0 || position + cLen != packetBody.length) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v6 ECDH PKESK wrapped key length"}]; }
            return packetBody.length;
        }
        self.parameters.EC_encodedSymmetricKey = [packetBody subdataWithRange:NSMakeRange(position, cLen)];
        self.parameters.MPIs = @[mpiV];
        self.rawPKESKParams = [packetBody subdataWithRange:NSMakeRange(paramsStart, packetBody.length - paramsStart)];
        return position + cLen;
    }

    if (error) {
        *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Unsupported v6 PKESK algorithm in ObjectivePGP"}];
    }
    return packetBody.length;
}

// Helper
- (nullable PGPMPI *)parameterMPI:(NSString *)identifier {
    return [[self.parameters.MPIs pgp_objectsPassingTest:^BOOL(PGPMPI *obj, BOOL *stop) {
        *stop = PGPEqualObjects(obj.identifier, identifier);
        return *stop;
    }] firstObject];
}

- (void)encodeAndEncryptRSA:(PGPPublicKeyPacket *)publicKeyPacket data:(NSData *)data error:(NSError * __autoreleasing _Nullable *)error {
    let modulusMPI = [publicKeyPacket publicMPI:PGPMPIdentifierN];
    if (!modulusMPI) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Cannot encrypt. Missing required MPI. Invalid key."}];
        }
        return;
    }

    unsigned int k = (unsigned int)modulusMPI.bigNum.bytesCount;
    let encoded = [PGPPKCSEme encodeMessage:data keyModulusLength:k error:error];
    self.parameters.MPIs = [publicKeyPacket encryptData:encoded withPublicKeyAlgorithm:self.publicKeyAlgorithm encodedSymmetricKey:nil];
}

- (void)encodeAndEncryptElgamal:(PGPPublicKeyPacket *)publicKeyPacket data:(NSData *)data error:(NSError * __autoreleasing _Nullable *)error {
    let modulusMPI = [publicKeyPacket publicMPI:PGPMPIdentifierP];
    if (!modulusMPI) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Cannot encrypt. Missing required MPI. Invalid key."}];
        }
        return;
    }

    unsigned int k = (unsigned int)modulusMPI.bigNum.bytesCount;
    let encoded = [PGPPKCSEme encodeMessage:data keyModulusLength:k error:error];
    self.parameters.MPIs = [publicKeyPacket encryptData:encoded withPublicKeyAlgorithm:self.publicKeyAlgorithm encodedSymmetricKey:nil];
}

// ECDH only
- (void)encodeAndEncryptECDH:(PGPPublicKeyPacket *)publicKeyPacket data:(NSData *)data error:(NSError * __autoreleasing _Nullable *)error {
    NSData *encodedSymmetricKey = nil;
    self.parameters.MPIs = [publicKeyPacket encryptData:data withPublicKeyAlgorithm:self.publicKeyAlgorithm encodedSymmetricKey:&encodedSymmetricKey];
    self.parameters.EC_encodedSymmetricKey = encodedSymmetricKey;
}

- (BOOL)encryptMLKEM:(PGPPublicKeyPacket *)publicKeyPacket version:(UInt8)pkVersion sessionKeyData:(NSData *)sessionKeyData sessionKeyAlgorithm:(PGPSymmetricAlgorithm)sessionKeyAlgorithm error:(NSError * __autoreleasing _Nullable *)error {
    if ((publicKeyPacket.version != 4 && publicKeyPacket.version != 6) ||
        (publicKeyPacket.version == 4 && publicKeyPacket.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM1024_X448) ||
        (publicKeyPacket.version == 6 && pkVersion != 6) ||
        (pkVersion != 3 && pkVersion != 6)) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid key or PKESK version for ML-KEM"}];
        }
        return NO;
    }
    self.publicKeyAlgorithm = publicKeyPacket.publicKeyAlgorithm;
    self.version = pkVersion;
    self.keyID = publicKeyPacket.keyID;
    self.recipientKeyVersion = (pkVersion == 6) ? publicKeyPacket.version : 0;
    self.recipientFingerprintData = (pkVersion == 6) ? publicKeyPacket.fingerprint.hashedData : nil;

    NSData *paramsData = [PGPCompositeKEM encryptSessionKey:sessionKeyData publicKeyData:publicKeyPacket.rawPublicKeyData algorithm:self.publicKeyAlgorithm pkESKVersion:pkVersion symmetricAlgorithm:sessionKeyAlgorithm error:error];
    if (!paramsData) {
        return NO;
    }
    self.rawPKESKParams = paramsData;
    return YES;
}

- (BOOL)encryptX25519:(PGPPublicKeyPacket *)publicKeyPacket version:(UInt8)pkVersion sessionKeyData:(NSData *)sessionKeyData sessionKeyAlgorithm:(PGPSymmetricAlgorithm)sessionKeyAlgorithm error:(NSError * __autoreleasing _Nullable *)error {
    NSData *recipPub = publicKeyPacket.rawPublicKeyData;
    if (recipPub.length != 32) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Invalid X25519 public key length"}]; }
        return NO;
    }
    if ((pkVersion != 3 && pkVersion != 6) || (publicKeyPacket.version == 6 && pkVersion != 6)) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Invalid PKESK version for X25519"}]; }
        return NO;
    }
    if (pkVersion == 3) {
        NSUInteger expectedLen = [PGPCryptoUtils keySizeOfSymmetricAlgorithm:sessionKeyAlgorithm];
        if (!PGPSymmetricAlgorithmIsAES(sessionKeyAlgorithm) || expectedLen == NSNotFound || expectedLen == 0 || sessionKeyData.length != expectedLen) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"v3 X25519 PKESK requires AES-128, AES-192, or AES-256 (RFC 9580 §5.1.6)"}]; }
            return NO;
        }
    } else if ([PGPCryptoUtils aesAlgorithmForKeyLength:sessionKeyData.length] == PGPSymmetricPlaintext) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Invalid session key length for v6 X25519 PKESK"}]; }
        return NO;
    }
    EVP_PKEY_CTX *gctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY *eph = NULL;
    uint8_t ephPub[32], ephPriv[32];
    size_t ephPubLen = sizeof(ephPub), ephPrivLen = sizeof(ephPriv);
    BOOL okGen = (gctx && EVP_PKEY_keygen_init(gctx) > 0 && EVP_PKEY_generate(gctx, &eph) > 0 &&
                  EVP_PKEY_get_raw_public_key(eph, ephPub, &ephPubLen) > 0 && ephPubLen == 32 &&
                  EVP_PKEY_get_raw_private_key(eph, ephPriv, &ephPrivLen) > 0 && ephPrivLen == 32);
    if (gctx) { EVP_PKEY_CTX_free(gctx); }
    if (eph) { EVP_PKEY_free(eph); }
    if (!okGen) {
        OPENSSL_cleanse(ephPriv, sizeof(ephPriv));
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"X25519 ephemeral key generation failed"}]; }
        return NO;
    }
    NSData *ephPrivData = [NSData dataWithBytesNoCopy:ephPriv length:32 freeWhenDone:NO];
    NSData *ephPubData = [NSData dataWithBytesNoCopy:ephPub length:32 freeWhenDone:NO];
    NSData *wrapped = PGPX25519KeyWrap(sessionKeyData, ephPrivData, ephPubData, recipPub, recipPub, NO);
    OPENSSL_cleanse(ephPriv, sizeof(ephPriv));
    if (!wrapped) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"X25519 session key wrap failed"}]; }
        return NO;
    }
    NSMutableData *params = [NSMutableData dataWithCapacity:34 + wrapped.length];
    [params appendBytes:ephPub length:32];
    uint8_t fieldLen = (uint8_t)((pkVersion == 3 ? 1 : 0) + wrapped.length);
    [params appendBytes:&fieldLen length:1];
    if (pkVersion == 3) {
        uint8_t sym = (uint8_t)sessionKeyAlgorithm;
        [params appendBytes:&sym length:1];
    }
    [params appendData:wrapped];
    self.publicKeyAlgorithm = publicKeyPacket.publicKeyAlgorithm;
    self.version = pkVersion;
    self.rawPKESKParams = params;
    self.keyID = publicKeyPacket.keyID;
    self.recipientKeyVersion = (pkVersion == 6) ? publicKeyPacket.version : 0;
    self.recipientFingerprintData = (pkVersion == 6) ? publicKeyPacket.fingerprint.hashedData : nil;
    return YES;
}

- (BOOL)encryptV6RSA:(PGPPublicKeyPacket *)publicKeyPacket sessionKeyData:(NSData *)sessionKeyData error:(NSError * __autoreleasing _Nullable *)error {
    if ([PGPCryptoUtils aesAlgorithmForKeyLength:sessionKeyData.length] == PGPSymmetricPlaintext) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Invalid session key length for v6 RSA PKESK"}]; }
        return NO;
    }
    // RFC 9580 §5.1.3: v6 RSA PKESK encodes sessionKey || 2-octet checksum (no cipher octet).
    NSMutableData *m = [NSMutableData dataWithData:sessionKeyData];
    UInt16 checksumBE = CFSwapInt16HostToBig([sessionKeyData pgp_Checksum]);
    [m appendBytes:&checksumBE length:2];
    self.publicKeyAlgorithm = publicKeyPacket.publicKeyAlgorithm;
    NSError *rsaErr = nil;
    [self encodeAndEncryptRSA:publicKeyPacket data:m error:&rsaErr];
    OPENSSL_cleanse(m.mutableBytes, m.length);
    if (rsaErr || self.parameters.MPIs.count != 1) {
        if (error) { *error = rsaErr ?: [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"v6 RSA PKESK encryption failed"}]; }
        return NO;
    }
    NSData *mpiExport = [self.parameters.MPIs.firstObject exportMPI];
    if (!mpiExport) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"v6 RSA PKESK MPI export failed"}]; }
        return NO;
    }
    self.version = 6;
    self.keyID = publicKeyPacket.keyID;
    self.recipientKeyVersion = publicKeyPacket.version;
    self.recipientFingerprintData = publicKeyPacket.fingerprint.hashedData;
    self.rawPKESKParams = mpiExport;
    return YES;
}

- (BOOL)encryptV6ECDH:(PGPPublicKeyPacket *)publicKeyPacket sessionKeyData:(NSData *)sessionKeyData error:(NSError * __autoreleasing _Nullable *)error {
    if ([PGPCryptoUtils aesAlgorithmForKeyLength:sessionKeyData.length] == PGPSymmetricPlaintext) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Invalid session key length for v6 ECDH PKESK"}]; }
        return NO;
    }
    if (publicKeyPacket.version == 4 && publicKeyPacket.curveOID.curveKind == PGPCurve25519) {
        NSMutableData *m = [NSMutableData dataWithData:sessionKeyData];
        UInt16 checksumBE = CFSwapInt16HostToBig([sessionKeyData pgp_Checksum]);
        [m appendBytes:&checksumBE length:2];
        NSData *ephemeralPub = nil;
        NSData *wrapped = nil;
        BOOL ok = [PGPEC publicEncrypt:m withPublicKeyPacket:publicKeyPacket publicKey:&ephemeralPub encodedSymmetricKey:&wrapped];
        OPENSSL_cleanse(m.mutableBytes, m.length);
        if (!ok || !ephemeralPub || !wrapped || wrapped.length > 254) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"v4 Curve25519 ECDH v6 PKESK encryption failed"}]; }
            return NO;
        }
        PGPMPI *mpiV = [[PGPMPI alloc] initWithData:ephemeralPub identifier:PGPMPIdentifierV];
        self.publicKeyAlgorithm = publicKeyPacket.publicKeyAlgorithm;
        self.version = 6;
        self.keyID = publicKeyPacket.keyID;
        self.recipientKeyVersion = 4;
        self.recipientFingerprintData = publicKeyPacket.fingerprint.hashedData;
        self.parameters.MPIs = @[mpiV];
        self.parameters.EC_encodedSymmetricKey = wrapped;
        NSMutableData *params = [NSMutableData dataWithData:[mpiV exportMPI]];
        uint8_t cLen = (uint8_t)wrapped.length;
        [params appendBytes:&cLen length:1];
        [params appendData:wrapped];
        self.rawPKESKParams = params;
        return YES;
    }
    if (publicKeyPacket.version == 6 && !PGPV6Table30EcdhKdfValid(publicKeyPacket.curveOID.curveKind, publicKeyPacket.curveKDFParameters)) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"v6 ECDH KDF/KEK parameters must match RFC 9580 Table 30 for the curve"}]; }
        return NO;
    }
    NSString *groupName = PGPEcdhNistGroupName(publicKeyPacket.curveOID.curveKind);
    NSData *qPoint = [[publicKeyPacket publicMPI:PGPMPIdentifierQ] bodyData];
    if (!groupName || qPoint.length == 0) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Unsupported v6 ECDH curve (NIST P-256/P-384/P-521 required)"}]; }
        return NO;
    }
    NSData *recipientFp = publicKeyPacket.fingerprint.hashedData;
    EVP_PKEY *ephKey = NULL;
    EVP_PKEY *recipPubKey = PGPImportECPublicKey(groupName, qPoint);
    EVP_PKEY_CTX *gctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (gctx && EVP_PKEY_keygen_init(gctx) > 0) {
        OSSL_PARAM gp[2];
        gp[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (void *)groupName.UTF8String, 0);
        gp[1] = OSSL_PARAM_construct_end();
        EVP_PKEY_CTX_set_params(gctx, gp);
        EVP_PKEY_generate(gctx, &ephKey);
    }
    if (gctx) { EVP_PKEY_CTX_free(gctx); }
    if (!ephKey || !recipPubKey) {
        if (ephKey) { EVP_PKEY_free(ephKey); }
        if (recipPubKey) { EVP_PKEY_free(recipPubKey); }
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"ECDH ephemeral key generation failed"}]; }
        return NO;
    }
    uint8_t ephPointBuf[160];
    size_t ephPointLen = sizeof(ephPointBuf);
    NSUInteger fieldBytes = PGPEcdhFieldByteLength(publicKeyPacket.curveOID.curveKind);
    BOOL gotPoint = (EVP_PKEY_get_octet_string_param(ephKey, OSSL_PKEY_PARAM_PUB_KEY, ephPointBuf, sizeof(ephPointBuf), &ephPointLen) > 0);
    NSData *shared = gotPoint ? PGPEVPKeyDeriveShared(ephKey, recipPubKey, fieldBytes) : nil;
    EVP_PKEY_free(ephKey);
    EVP_PKEY_free(recipPubKey);
    NSData *kek = shared ? PGPEcdhDeriveKek(shared, publicKeyPacket.curveOID, publicKeyPacket.publicKeyAlgorithm, publicKeyPacket.curveKDFParameters, recipientFp) : nil;
    if (!kek) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"ECDH KDF failed"}]; }
        return NO;
    }
    NSMutableData *m = [NSMutableData dataWithData:sessionKeyData];
    UInt16 checksumBE = CFSwapInt16HostToBig([sessionKeyData pgp_Checksum]);
    [m appendBytes:&checksumBE length:2];
    NSData *padded = [m pgp_PKCS5Padded];
    OPENSSL_cleanse(m.mutableBytes, m.length);
    NSData *wrapped = PGPAesKw(kek, padded, NO);
    if ([padded isKindOfClass:NSMutableData.class]) {
        OPENSSL_cleanse(((NSMutableData *)padded).mutableBytes, padded.length);
    }
    if (!wrapped || wrapped.length > 254) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"ECDH key wrap failed"}]; }
        return NO;
    }
    PGPMPI *mpiV = [[PGPMPI alloc] initWithData:[NSData dataWithBytes:ephPointBuf length:ephPointLen] identifier:PGPMPIdentifierV];
    self.publicKeyAlgorithm = publicKeyPacket.publicKeyAlgorithm;
    self.version = 6;
    self.keyID = publicKeyPacket.keyID;
    self.recipientKeyVersion = publicKeyPacket.version;
    self.recipientFingerprintData = recipientFp;
    self.parameters.MPIs = @[mpiV];
    self.parameters.EC_encodedSymmetricKey = wrapped;
    NSMutableData *params = [NSMutableData dataWithData:[mpiV exportMPI]];
    uint8_t cLen = (uint8_t)wrapped.length;
    [params appendBytes:&cLen length:1];
    [params appendData:wrapped];
    self.rawPKESKParams = params;
    return YES;
}

- (BOOL)encrypt:(PGPPublicKeyPacket *)publicKeyPacket sessionKeyData:(NSData *)sessionKeyData sessionKeyAlgorithm:(PGPSymmetricAlgorithm)sessionKeyAlgorithm error:(NSError * __autoreleasing _Nullable *)error {
    UInt8 defaultVersion = (publicKeyPacket.version == 0x06) ? 6 : 3;
    return [self encrypt:publicKeyPacket version:defaultVersion sessionKeyData:sessionKeyData sessionKeyAlgorithm:sessionKeyAlgorithm error:error];
}

// encryption update self.encryptedMPIs
- (BOOL)encrypt:(PGPPublicKeyPacket *)publicKeyPacket version:(UInt8)pkESKVersion sessionKeyData:(NSData *)sessionKeyData sessionKeyAlgorithm:(PGPSymmetricAlgorithm)sessionKeyAlgorithm error:(NSError * __autoreleasing _Nullable *)error {
    if (pkESKVersion != 3 && pkESKVersion != 6) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Unsupported PKESK packet version"}];
        }
        return NO;
    }
    if (publicKeyPacket.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM768_X25519 || publicKeyPacket.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM1024_X448) {
        return [self encryptMLKEM:publicKeyPacket version:pkESKVersion sessionKeyData:sessionKeyData sessionKeyAlgorithm:sessionKeyAlgorithm error:error];
    }
    if (publicKeyPacket.publicKeyAlgorithm == PGPPublicKeyAlgorithmX25519) {
        return [self encryptX25519:publicKeyPacket version:pkESKVersion sessionKeyData:sessionKeyData sessionKeyAlgorithm:sessionKeyAlgorithm error:error];
    }
    if (pkESKVersion == 6) {
        if (publicKeyPacket.version != 0x04 && publicKeyPacket.version != 0x06) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"v6 PKESK requires a v4 or v6 recipient key"}]; }
            return NO;
        }
        if (publicKeyPacket.publicKeyAlgorithm == PGPPublicKeyAlgorithmRSA) {
            return [self encryptV6RSA:publicKeyPacket sessionKeyData:sessionKeyData error:error];
        }
        if (publicKeyPacket.publicKeyAlgorithm == PGPPublicKeyAlgorithmECDH) {
            return [self encryptV6ECDH:publicKeyPacket sessionKeyData:sessionKeyData error:error];
        }
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Unsupported public key algorithm for v6 PKESK encryption"}]; }
        return NO;
    }
    if (publicKeyPacket.version == 0x06) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"v6 key requires a v6 PKESK packet"}]; }
        return NO;
    }
    let data = [NSMutableData data];
    [data appendBytes:&sessionKeyAlgorithm length:1];
    [data appendData:sessionKeyData]; // keySize

    UInt16 checksum = [sessionKeyData pgp_Checksum];
    checksum = CFSwapInt16HostToBig(checksum);
    [data appendBytes:&checksum length:2];

    switch (self.publicKeyAlgorithm) {
        case PGPPublicKeyAlgorithmRSAEncryptOnly:
        case PGPPublicKeyAlgorithmRSA:
            [self encodeAndEncryptRSA:publicKeyPacket data:data error:error];
            break;
        case PGPPublicKeyAlgorithmElgamal:
        case PGPPublicKeyAlgorithmElgamalEncryptorSign:
            [self encodeAndEncryptElgamal:publicKeyPacket data:data error:error];
            break;
        case PGPPublicKeyAlgorithmECDH:
            [self encodeAndEncryptECDH:publicKeyPacket data:data error:error];
            break;
        default:
            OPENSSL_cleanse(data.mutableBytes, data.length);
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Public key algorithm is not supported for PKESK encryption"}];
            }
            return NO;
    }
    OPENSSL_cleanse(data.mutableBytes, data.length);

    if (error && *error) {
        return NO;
    }

    return YES;
}

- (nullable NSData *)decryptAndDecodeElgamal:(PGPSecretKeyPacket *)secretKeyPacket error:(NSError * __autoreleasing _Nullable *)error {
    // encrypted m value
    let encryptedM = [[self parameterMPI:PGPMPIdentifierM] bodyData];

    // encryptedMPIs has g^k as PGPMPIdentifierG
    let g_k_mpi = [self parameterMPI:PGPMPIdentifierG];
    if (!g_k_mpi) {
        PGPLogWarning(@"Invalid key, can't decrypt. Missing g^k.");
        return nil;
    }

    let mEMEEncoded = [PGPElgamal privateDecrypt:encryptedM withSecretKeyPacket:secretKeyPacket gk:g_k_mpi];
    let decoded = [PGPPKCSEme decodeMessage:mEMEEncoded error:error];
    if (error && *error) {
        return nil;
    }

    return decoded;
}

- (nullable NSData *)decryptAndDecodeRSA:(PGPSecretKeyPacket *)secretKeyPacket error:(NSError * __autoreleasing _Nullable *)error {
    // encrypted m value
    let encryptedM = [[self parameterMPI:PGPMPIdentifierM] bodyData];
    // decrypted m value
    let mEMEEncoded = [PGPRSA privateDecrypt:encryptedM withSecretKeyPacket:secretKeyPacket];

    let decoded = [PGPPKCSEme decodeMessage:mEMEEncoded error:error];
    if (error && *error) {
        return nil;
    }

    return decoded;
}

- (nullable NSData *)decryptAndDecodeECDH:(PGPSecretKeyPacket *)secretKeyPacket error:(NSError * __autoreleasing _Nullable *)error {
    let C = self.parameters.EC_encodedSymmetricKey; // C aka ECDH Symmetric Key
    let V = [[self parameterMPI:PGPMPIdentifierV] bodyData]; // V aka public encrypted

    // - Generate ECDHE secret from private key and public part of ephemeral key
    let D = [[secretKeyPacket secretMPI: PGPMPIdentifierD] bodyData]; // private key
    let sharedKey = [PGPEC generate25519PrivateEphemeralKeyWith:V curveKind:secretKeyPacket.curveOID.curveKind privateKey:D];
    if (!sharedKey) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"ECDH shared secret derivation failed"}];
        }
        return nil;
    }

    // - The KDF parameters https://datatracker.ietf.org/doc/html/rfc6637#section-8
    let kdfParam = [NSMutableData data];
    // one-octet size of the following field. the octets representing a curve OID
    [kdfParam pgp_appendData:[secretKeyPacket.curveOID export:error]];
    // one-octet public key algorithm ID
    [kdfParam pgp_appendByte:secretKeyPacket.publicKeyAlgorithm];
    // KDF params
    [kdfParam pgp_appendData:[secretKeyPacket.curveKDFParameters export:error]];
    // 20 octets representing the UTF-8 encoding of the string "Anonymous Sender    "
    const unsigned char anonymous_sender[] = {0x41, 0x6E, 0x6F, 0x6E, 0x79, 0x6D, 0x6F, 0x75, 0x73, 0x20, 0x53, 0x65, 0x6E, 0x64, 0x65, 0x72, 0x20, 0x20, 0x20, 0x20};
    [kdfParam appendBytes:anonymous_sender length:20];
    // 20 octets representing a recipient encryption subkey or a master key fingerprint
    [kdfParam pgp_appendData:secretKeyPacket.fingerprint.hashedData];
    // KDF produces a symmetric key that is used as a key-encryption key (KEK)
    // https://datatracker.ietf.org/doc/html/rfc6637#section-7
    const unsigned char prefix_bytes[] = {0x00, 0x00, 0x00, 0x01};
    let kdfInput =  [NSMutableData dataWithBytes:prefix_bytes length:4];
    [kdfInput pgp_appendData:sharedKey];
    [kdfInput pgp_appendData:kdfParam];
    NSData *digest = [kdfInput pgp_HashedWithAlgorithm:secretKeyPacket.curveKDFParameters.hashAlgorithm];
    OPENSSL_cleanse(kdfInput.mutableBytes, kdfInput.length);
    NSUInteger kekKeySize = [PGPCryptoUtils keySizeOfSymmetricAlgorithm:secretKeyPacket.curveKDFParameters.symmetricAlgorithm];
    if (!digest || kekKeySize == NSNotFound || kekKeySize == 0 || kekKeySize > digest.length) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid ECDH KDF parameters"}];
        }
        return nil;
    }
    // truncated KEK
    let KEK = [digest subdataWithRange:NSMakeRange(0, kekKeySize)];
    {
        // Key Unwrap https://datatracker.ietf.org/doc/html/rfc3394#section-2.2.2
        if (C.length < 16 || (C.length % 8) != 0) {
            return nil;
        }
        unsigned int unwrapped_buf_length = (unsigned int)(C.length - sizeof(UInt64));

        unsigned char *unwrapped_buf = OPENSSL_secure_malloc(unwrapped_buf_length);
        pgp_defer {
            OPENSSL_secure_clear_free(unwrapped_buf, unwrapped_buf_length);
        };

        AES_KEY *aes_key = OPENSSL_secure_malloc(sizeof(AES_KEY));
        pgp_defer {
            OPENSSL_secure_clear_free(aes_key, sizeof(AES_KEY));
        };
        AES_set_decrypt_key(KEK.bytes, (int)KEK.length * sizeof(UInt64), aes_key);

        if (AES_unwrap_key(aes_key, NULL, unwrapped_buf, C.bytes, (int)C.length) <= 0) {
            return nil;
        }

        let decodedPadded = [NSData dataWithBytes:unwrapped_buf length:unwrapped_buf_length];

        // Remove PKCS5 / RFC 9580 §11.5 size-obfuscation padding (may pad up to 40+ octets, e.g. 21/22 for AES-128)
        let c = unwrapped_buf[unwrapped_buf_length - 1];
        if (c < 1 || c > unwrapped_buf_length) {
            return nil;
        }
        for (unsigned int i = unwrapped_buf_length - c; i < unwrapped_buf_length; i++) {
            if (unwrapped_buf[i] != c) {
                return nil;
            }
        }
        return [decodedPadded subdataWithRange:NSMakeRange(0, unwrapped_buf_length - c)];
    }
}

- (nullable NSData *)decryptV6Classic:(PGPSecretKeyPacket *)secretKeyPacket sessionKeyAlgorithm:(PGPSymmetricAlgorithm *)sessionKeyAlgorithm error:(NSError * __autoreleasing _Nullable *)error {
    if (!secretKeyPacket || secretKeyPacket.isEncryptedWithPassphrase || secretKeyPacket.publicKeyAlgorithm != self.publicKeyAlgorithm || !self.rawPKESKParams) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Secret key state does not match v6 PKESK"}]; }
        return nil;
    }
    if (self.recipientFingerprintData && !PGPEqualObjects(self.recipientFingerprintData, secretKeyPacket.fingerprint.hashedData)) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"v6 PKESK recipient fingerprint mismatch"}]; }
        return nil;
    }
    if (self.publicKeyAlgorithm == PGPPublicKeyAlgorithmX25519) {
        NSData *raw = self.rawPKESKParams;
        if (raw.length < 33) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated X25519 PKESK"}]; }
            return nil;
        }
        uint8_t fieldLen = ((const uint8_t *)raw.bytes)[32];
        if ((NSUInteger)fieldLen + 33 != raw.length || fieldLen < 8) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid X25519 PKESK field length"}]; }
            return nil;
        }
        NSData *ephPub = [raw subdataWithRange:NSMakeRange(0, 32)];
        NSData *wrapped = [raw subdataWithRange:NSMakeRange(33, fieldLen)];
        NSData *sk = PGPX25519KeyWrap(wrapped, secretKeyPacket.rawSecretKeyData, ephPub, secretKeyPacket.rawPublicKeyData, ephPub, YES);
        PGPSymmetricAlgorithm inferred = sk ? [PGPCryptoUtils aesAlgorithmForKeyLength:sk.length] : PGPSymmetricPlaintext;
        if (!sk || inferred == PGPSymmetricPlaintext) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"X25519 session key unwrap failed"}]; }
            return nil;
        }
        if (sessionKeyAlgorithm) {
            *sessionKeyAlgorithm = inferred;
        }
        return sk;
    }
    if (self.publicKeyAlgorithm == PGPPublicKeyAlgorithmRSA) {
        NSData *body = [self decryptAndDecodeRSA:secretKeyPacket error:error];
        if (!body || body.length < 3) {
            if (error && !*error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"v6 RSA PKESK decryption failed"}]; }
            return nil;
        }
        NSData *sk = [body subdataWithRange:NSMakeRange(0, body.length - 2)];
        UInt16 expectedCs = 0;
        [body getBytes:&expectedCs range:NSMakeRange(body.length - 2, 2)];
        expectedCs = CFSwapInt16BigToHost(expectedCs);
        PGPSymmetricAlgorithm inferred = [PGPCryptoUtils aesAlgorithmForKeyLength:sk.length];
        if (sk.pgp_Checksum != expectedCs || inferred == PGPSymmetricPlaintext) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"v6 RSA session key checksum or length mismatch"}]; }
            return nil;
        }
        if (sessionKeyAlgorithm) { *sessionKeyAlgorithm = inferred; }
        return sk;
    }
    if (self.publicKeyAlgorithm == PGPPublicKeyAlgorithmECDH) {
        if (secretKeyPacket.version == 4 && secretKeyPacket.curveOID.curveKind == PGPCurve25519) {
            NSData *body = [self decryptAndDecodeECDH:secretKeyPacket error:error];
            if (!body || body.length < 3) {
                if (error && !*error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"v4 Curve25519 ECDH v6 PKESK decryption failed"}]; }
                return nil;
            }
            NSData *sk = [body subdataWithRange:NSMakeRange(0, body.length - 2)];
            UInt16 expectedCs = 0;
            [body getBytes:&expectedCs range:NSMakeRange(body.length - 2, 2)];
            expectedCs = CFSwapInt16BigToHost(expectedCs);
            PGPSymmetricAlgorithm inferred = [PGPCryptoUtils aesAlgorithmForKeyLength:sk.length];
            if (sk.pgp_Checksum != expectedCs || inferred == PGPSymmetricPlaintext) {
                if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"ECDH session key checksum or length mismatch"}]; }
                return nil;
            }
            if (sessionKeyAlgorithm) { *sessionKeyAlgorithm = inferred; }
            return sk;
        }
        NSData *C = self.parameters.EC_encodedSymmetricKey;
        NSData *V = [[self parameterMPI:PGPMPIdentifierV] bodyData];
        NSData *D = [[secretKeyPacket secretMPI:PGPMPIdentifierD] bodyData];
        NSData *qPoint = [[secretKeyPacket publicMPI:PGPMPIdentifierQ] bodyData];
        NSString *groupName = PGPEcdhNistGroupName(secretKeyPacket.curveOID.curveKind);
        NSUInteger fieldBytes = PGPEcdhFieldByteLength(secretKeyPacket.curveOID.curveKind);
        EVP_PKEY *privKey = PGPImportECPrivateKey(groupName, D, qPoint, fieldBytes);
        EVP_PKEY *ephPubKey = PGPImportECPublicKey(groupName, V);
        NSData *shared = PGPEVPKeyDeriveShared(privKey, ephPubKey, fieldBytes);
        if (privKey) { EVP_PKEY_free(privKey); }
        if (ephPubKey) { EVP_PKEY_free(ephPubKey); }
        NSData *kek = shared ? PGPEcdhDeriveKek(shared, secretKeyPacket.curveOID, secretKeyPacket.publicKeyAlgorithm, secretKeyPacket.curveKDFParameters, secretKeyPacket.fingerprint.hashedData) : nil;
        NSData *unwrapped = kek ? PGPAesKw(kek, C, YES) : nil;
        if (!unwrapped || unwrapped.length < 3) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"ECDH key unwrap failed"}]; }
            return nil;
        }
        const uint8_t *ub = (const uint8_t *)unwrapped.bytes;
        NSUInteger padLen = ub[unwrapped.length - 1];
        if (padLen < 1 || padLen > unwrapped.length) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"ECDH padding invalid"}]; }
            return nil;
        }
        for (NSUInteger i = unwrapped.length - padLen; i < unwrapped.length; i++) {
            if (ub[i] != padLen) {
                if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"ECDH padding invalid"}]; }
                return nil;
            }
        }
        NSData *body = [unwrapped subdataWithRange:NSMakeRange(0, unwrapped.length - padLen)];
        if (body.length < 2) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"ECDH unwrapped payload too short"}]; }
            return nil;
        }
        NSData *sk = [body subdataWithRange:NSMakeRange(0, body.length - 2)];
        UInt16 expectedCs = 0;
        [body getBytes:&expectedCs range:NSMakeRange(body.length - 2, 2)];
        expectedCs = CFSwapInt16BigToHost(expectedCs);
        PGPSymmetricAlgorithm inferred = [PGPCryptoUtils aesAlgorithmForKeyLength:sk.length];
        if (sk.pgp_Checksum != expectedCs || inferred == PGPSymmetricPlaintext) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"ECDH session key checksum or length mismatch"}]; }
            return nil;
        }
        if (sessionKeyAlgorithm) { *sessionKeyAlgorithm = inferred; }
        return sk;
    }
    if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Unsupported v6 PKESK algorithm"}]; }
    return nil;
}

- (nullable NSData *)decryptSessionKeyData:(PGPSecretKeyPacket *)secretKeyPacket sessionKeyAlgorithm:(PGPSymmetricAlgorithm *)sessionKeyAlgorithm error:(NSError * __autoreleasing _Nullable *)error {
    // RFC 9580 §5.1.2: v6 PKESK only identifies v4 or v6 keys (never v3).
    // Note: v3 PKESK targeting a v6 key is permitted when paired with SEIPDv1 (mixed v4+v6 recipients,
    // RFC 9580 §5.1.1/§10.3.2.1 & RFC 9980 §4.3.1); v3 PKESK + SEIPDv2 is rejected at the message layer.
    if (self.version == 6 && secretKeyPacket.version != 0x04 && secretKeyPacket.version != 0x06) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"v6 PKESK requires a v4 or v6 recipient secret key"}];
        }
        return nil;
    }
    if (self.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM768_X25519 || self.publicKeyAlgorithm == PGPPublicKeyAlgorithmMLKEM1024_X448) {
        if (secretKeyPacket.isEncryptedWithPassphrase || secretKeyPacket.publicKeyAlgorithm != self.publicKeyAlgorithm || self.rawPKESKParams == nil) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Secret key state does not match ML-KEM PKESK"}];
            }
            return nil;
        }
        if (self.version == 3 && self.keyID && !self.keyID.isWildcard && !PGPEqualObjects(self.keyID, secretKeyPacket.keyID)) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Wrong recipient key ID for ML-KEM PKESK"}];
            }
            return nil;
        }
        if (self.version == 6 && self.recipientFingerprintData && !PGPEqualObjects(self.recipientFingerprintData, secretKeyPacket.fingerprint.hashedData)) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"v6 ML-KEM PKESK recipient fingerprint mismatch"}];
            }
            return nil;
        }
        return [PGPCompositeKEM decryptSessionKeyData:self.rawPKESKParams publicKeyData:secretKeyPacket.rawPublicKeyData secretKeyData:secretKeyPacket.rawSecretKeyData algorithm:self.publicKeyAlgorithm pkESKVersion:self.version sessionKeyAlgorithmOut:sessionKeyAlgorithm error:error];
    }
    if (self.version == 6) {
        return [self decryptV6Classic:secretKeyPacket sessionKeyAlgorithm:sessionKeyAlgorithm error:error];
    }
    if (self.publicKeyAlgorithm == PGPPublicKeyAlgorithmX25519) {
        if (secretKeyPacket.isEncryptedWithPassphrase || secretKeyPacket.publicKeyAlgorithm != PGPPublicKeyAlgorithmX25519 || self.rawPKESKParams.length < 34) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Secret key state does not match v3 X25519 PKESK"}]; }
            return nil;
        }
        if (self.keyID && !self.keyID.isWildcard && !PGPEqualObjects(self.keyID, secretKeyPacket.keyID)) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Wrong recipient key ID for v3 X25519 PKESK"}]; }
            return nil;
        }
        const uint8_t *rawBytes = (const uint8_t *)self.rawPKESKParams.bytes;
        uint8_t fieldLen = rawBytes[32];
        if (fieldLen < 25 || (NSUInteger)fieldLen + 33 != self.rawPKESKParams.length) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Invalid v3 X25519 PKESK field length"}]; }
            return nil;
        }
        PGPSymmetricAlgorithm symAlg = (PGPSymmetricAlgorithm)rawBytes[33];
        NSUInteger expectedLen = [PGPCryptoUtils keySizeOfSymmetricAlgorithm:symAlg];
        if (!PGPSymmetricAlgorithmIsAES(symAlg) || expectedLen == NSNotFound || expectedLen == 0) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"v3 X25519 PKESK requires AES-128, AES-192, or AES-256 (RFC 9580 §5.1.6)"}]; }
            return nil;
        }
        NSData *ephPub = [self.rawPKESKParams subdataWithRange:NSMakeRange(0, 32)];
        NSData *wrapped = [self.rawPKESKParams subdataWithRange:NSMakeRange(34, fieldLen - 1)];
        NSData *sk = PGPX25519KeyWrap(wrapped, secretKeyPacket.rawSecretKeyData, ephPub, secretKeyPacket.rawPublicKeyData, ephPub, YES);
        if (!sk || sk.length != expectedLen) {
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"v3 X25519 session key unwrap or length check failed"}]; }
            return nil;
        }
        if (sessionKeyAlgorithm) { *sessionKeyAlgorithm = symAlg; }
        return sk;
    }
    NSAssert(!secretKeyPacket.isEncryptedWithPassphrase, @"Secret key can't be decrypted");

    if (secretKeyPacket.publicKeyAlgorithm != self.publicKeyAlgorithm) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:0 userInfo:@{ NSLocalizedDescriptionKey: [NSString stringWithFormat:@"Decryption error (algorithm mismatch)"] }];
        }
        return nil;
    }

    let _Nullable secretKeyKeyID = [[PGPKeyID alloc] initWithFingerprint:secretKeyPacket.fingerprint];
    if (!secretKeyKeyID || (!self.keyID.isWildcard && !PGPEqualObjects(self.keyID, secretKeyKeyID))) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:0 userInfo:@{ NSLocalizedDescriptionKey: [NSString stringWithFormat:@"Invalid secret key used to decrypt session key, expected %@, got %@", self.keyID, secretKeyKeyID] }];
        }
        return nil;
    }

    NSData * _Nullable decoded = nil;
    switch (self.publicKeyAlgorithm) {
        case PGPPublicKeyAlgorithmECDH:
            decoded = [self decryptAndDecodeECDH:secretKeyPacket error:error];
            break;
        case PGPPublicKeyAlgorithmRSA:
        case PGPPublicKeyAlgorithmRSASignOnly:
        case PGPPublicKeyAlgorithmRSAEncryptOnly:
            decoded = [self decryptAndDecodeRSA:secretKeyPacket error:error];
            break;
        case PGPPublicKeyAlgorithmElgamal:
        case PGPPublicKeyAlgorithmElgamalEncryptorSign:
            decoded = [self decryptAndDecodeElgamal:secretKeyPacket error:error];
            break;
        default:
            if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Unsupported PKESK algorithm" }]; }
            return nil;
    }

    if (!decoded || decoded.length < 3) {
        if (error && !*error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Failed to decode session key" }];
        }
        return nil;
    }

    NSUInteger position = 0;
    PGPSymmetricAlgorithm sessionKeyAlgorithmRead = PGPSymmetricPlaintext;
    [decoded getBytes:&sessionKeyAlgorithmRead range:(NSRange){position, 1}];
    if (sessionKeyAlgorithmRead >= PGPSymmetricMax) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Invalid session key algorithm" }];
        }
        return nil;
    }
    if (sessionKeyAlgorithm) {
        *sessionKeyAlgorithm = sessionKeyAlgorithmRead;
    }
    position = position + 1;

    NSUInteger sessionKeySize = [PGPCryptoUtils keySizeOfSymmetricAlgorithm:sessionKeyAlgorithmRead];
    if (sessionKeySize == NSNotFound || sessionKeySize == 0 || position + sessionKeySize + 2 > decoded.length) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:0 userInfo:@{ NSLocalizedDescriptionKey: @"Invalid session key size" }];
        }
        return nil;
    }

    let sessionKeyData = [decoded subdataWithRange:(NSRange){position, sessionKeySize}];
    position = position + sessionKeySize;

    UInt16 checksum = 0;
    [decoded getBytes:&checksum range:(NSRange){position, 2}];
    checksum = CFSwapInt16BigToHost(checksum);

    // validate checksum
    UInt16 calculatedChecksum = [sessionKeyData pgp_Checksum];
    if (calculatedChecksum != checksum) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:0 userInfo:@{ NSLocalizedDescriptionKey: @"Invalid session key, checksum mismatch" }];
        }
        return nil;
    }
    return sessionKeyData;
}

#pragma mark - PGPExportable

- (nullable NSData *)export:(NSError * __autoreleasing _Nullable *)error {
    if (self.rawPKESKParams != nil) {
        return [PGPPacket buildPacketOfType:self.tag withBody:^NSData * {
            NSMutableData *body = [NSMutableData data];
            UInt8 ver = self.version;
            [body appendBytes:&ver length:1];
            if (ver == 3) {
                NSData *kidData = [self.keyID export:nil];
                if (kidData.length == 8) {
                    [body appendData:kidData];
                } else {
                    uint8_t zeros[8] = {0};
                    [body appendBytes:zeros length:8];
                }
            } else if (ver == 6) {
                BOOL hasFp = (self.recipientFingerprintData.length > 0 && self.recipientFingerprintData.length <= 254);
                uint8_t sizeOct = hasFp ? (uint8_t)(1 + self.recipientFingerprintData.length) : 0;
                [body appendBytes:&sizeOct length:1];
                if (sizeOct > 0) {
                    UInt8 kv = self.recipientKeyVersion;
                    [body appendBytes:&kv length:1];
                    [body appendData:self.recipientFingerprintData];
                }
            }
            UInt8 alg = (UInt8)self.publicKeyAlgorithm;
            [body appendBytes:&alg length:1];
            [body appendData:self.rawPKESKParams];
            return body;
        }];
    }
    if (self.version == 6) {
        if (error) { *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"v6 PKESK export requires encrypted parameters"}]; }
        return nil;
    }
    let bodyData = [NSMutableData data];

    [bodyData appendBytes:&_version length:1]; // 1
    NSData *keyIDData = [self.keyID export:nil] ?: [NSMutableData dataWithLength:8];
    [bodyData appendData:keyIDData]; // 8
    [bodyData appendBytes:&_publicKeyAlgorithm length:1]; // 1

    switch (self.publicKeyAlgorithm) {
        case PGPPublicKeyAlgorithmRSAEncryptOnly:
        case PGPPublicKeyAlgorithmRSASignOnly:
        case PGPPublicKeyAlgorithmRSA: {
            let exportedMPIData = [[self parameterMPI:PGPMPIdentifierM] exportMPI];
            if (!exportedMPIData) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Cannot export session key packet"}];
                }
                return nil;
            }
            [bodyData appendData:exportedMPIData]; // m
        }
        break;
        case PGPPublicKeyAlgorithmElgamal: {
            let exportedMPI_GData = [[self parameterMPI:PGPMPIdentifierG] exportMPI];
            let exportedMPI_MData = [[self parameterMPI:PGPMPIdentifierM] exportMPI];
            if (!exportedMPI_GData || !exportedMPI_MData) {
                if (error) {
                    *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{NSLocalizedDescriptionKey: @"Cannot export session key packet"}];
                }
                return nil;
            }
            [bodyData appendData:exportedMPI_GData]; // g
            [bodyData appendData:exportedMPI_MData]; // m
        }
        break;
        case PGPPublicKeyAlgorithmECDH:
        case PGPPublicKeyAlgorithmEdDSA:
        case PGPPublicKeyAlgorithmECDSA: {
            let exportedMPI_VData = [[self parameterMPI:PGPMPIdentifierV] exportMPI];
            [bodyData appendData:exportedMPI_VData]; // v

            let keySize = self.parameters.EC_encodedSymmetricKey.length;
            [bodyData appendBytes:&keySize length:1];

            [bodyData pgp_appendData:self.parameters.EC_encodedSymmetricKey];
        }
        break;
        case PGPPublicKeyAlgorithmDSA:
        case PGPPublicKeyAlgorithmElgamalEncryptorSign:
        case PGPPublicKeyAlgorithmDiffieHellman:
        case PGPPublicKeyAlgorithmX25519:
        case PGPPublicKeyAlgorithmX448:
        case PGPPublicKeyAlgorithmEd25519:
        case PGPPublicKeyAlgorithmEd448:
        case PGPPublicKeyAlgorithmMLDSA65_Ed25519:
        case PGPPublicKeyAlgorithmMLDSA87_Ed448:
        case PGPPublicKeyAlgorithmSLHDSA128s:
        case PGPPublicKeyAlgorithmSLHDSA128f:
        case PGPPublicKeyAlgorithmSLHDSA256s:
        case PGPPublicKeyAlgorithmMLKEM768_X25519:
        case PGPPublicKeyAlgorithmMLKEM1024_X448:
        case PGPPublicKeyAlgorithmPrivate1:
        case PGPPublicKeyAlgorithmPrivate2:
        case PGPPublicKeyAlgorithmPrivate3:
        case PGPPublicKeyAlgorithmPrivate4:
        case PGPPublicKeyAlgorithmPrivate5:
        case PGPPublicKeyAlgorithmPrivate6:
        case PGPPublicKeyAlgorithmPrivate7:
        case PGPPublicKeyAlgorithmPrivate8:
        case PGPPublicKeyAlgorithmPrivate9:
        case PGPPublicKeyAlgorithmPrivate10:
        case PGPPublicKeyAlgorithmPrivate11:
            NSAssert(false, @"Cannot export ESK. Invalid or unsupported.");
            break;
    }

    return [PGPPacket buildPacketOfType:self.tag withBody:^NSData * {
        return bodyData;
    }];
}

#pragma mark - isEqual

- (BOOL)isEqual:(id)other {
    if (self == other) { return YES; }
    if ([super isEqual:other] && [other isKindOfClass:self.class]) {
        return [self isEqualToSessionKeyPacket:other];
    }
    return NO;
}

- (BOOL)isEqualToSessionKeyPacket:(PGPPublicKeyEncryptedSessionKeyPacket *)packet {
    return self.version == packet.version &&
           self.publicKeyAlgorithm == packet.publicKeyAlgorithm &&
           self.recipientKeyVersion == packet.recipientKeyVersion &&
           PGPEqualObjects(self.keyID, packet.keyID) &&
           PGPEqualObjects(self.recipientFingerprintData, packet.recipientFingerprintData) &&
           PGPEqualObjects(self.rawPKESKParams, packet.rawPKESKParams) &&
           PGPEqualObjects(self.parameters, packet.parameters);
}

- (NSUInteger)hash {
    NSUInteger prime = 31;
    NSUInteger result = [super hash];
    result = prime * result + self.version;
    result = prime * result + self.publicKeyAlgorithm;
    result = prime * result + self.recipientKeyVersion;
    result = prime * result + self.keyID.hash;
    result = prime * result + self.recipientFingerprintData.hash;
    result = prime * result + self.rawPKESKParams.hash;
    result = prime * result + self.parameters.hash;
    return result;
}

#pragma mark - NSCopying

- (instancetype)copyWithZone:(nullable NSZone *)zone {
    let duplicate = PGPCast([super copyWithZone:zone], PGPPublicKeyEncryptedSessionKeyPacket);
    PGPAssertClass(duplicate, PGPPublicKeyEncryptedSessionKeyPacket);
    duplicate.version = self.version;
    duplicate.publicKeyAlgorithm = self.publicKeyAlgorithm;
    duplicate.keyID = self.keyID;
    duplicate.parameters = self.parameters;
    duplicate.rawPKESKParams = self.rawPKESKParams;
    duplicate.recipientKeyVersion = self.recipientKeyVersion;
    duplicate.recipientFingerprintData = self.recipientFingerprintData;
    return duplicate;
}

@end

NS_ASSUME_NONNULL_END
