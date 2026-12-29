![objectivepgp](https://user-images.githubusercontent.com/758033/27697465-a355ca34-5cf4-11e7-9470-ee1ee98eedd9.png)

[![CocoaPods Compatible](https://img.shields.io/cocoapods/v/ObjectivePGP.svg)](https://cocoapods.org/pods/ObjectivePGP)
[![Swift Package Manager compatible](https://img.shields.io/badge/SPM-compatible-brightgreen.svg?style=flat&colorA=28a745&&colorB=4E4E4E)](https://github.com/apple/swift-package-manager)
[![Platform](https://img.shields.io/badge/Platforms-iOS%20%7C%20macOS-4E4E4E.svg?colorA=28a745)](#installation)
[![Twitter](https://img.shields.io/badge/twitter-@krzyzanowskim-blue.svg?style=flat)](http://twitter.com/krzyzanowskim)


**ObjectivePGP** is an implementation of the [OpenPGP](https://en.wikipedia.org/wiki/Pretty_Good_Privacy#OpenPGP) protocol ([RFC 4880](https://datatracker.ietf.org/doc/html/rfc4880), [RFC 9580](https://datatracker.ietf.org/doc/html/rfc9580), and [RFC 9980](https://datatracker.ietf.org/doc/html/rfc9980) post-quantum cryptography) for iOS and macOS. OpenPGP is the most widely used email encryption standard. It is defined by the OpenPGP Working Group of the Internet Engineering Task Force (IETF).

Supported standards and highlights:
- **OpenPGP v4 & v6 (RFC 9580)**: v4 and v6 keys and signatures, SEIPDv1 and SEIPDv2 AEAD (`OCB`, `GCM`, `EAX`), PKESK/SKESK v6, Argon2id S2K, and `Ed25519` / `Ed448` / `X25519`.
- **Post-Quantum OpenPGP (RFC 9980)**: `ML-KEM-768+X25519`, `ML-KEM-1024+X448`, `ML-DSA-65+Ed25519`, `ML-DSA-87+Ed448`, and `SLH-DSA-SHAKE-128s` / `128f` / `256s`.

Here is the [blog post](https://blog.krzyzanowskim.com/2014/07/31/short-story-about-openpgp-for-ios-and-os-x-objectivepgp/) story.

## How do I get involved?

You want to help, great! Go ahead and fork our repo, make your changes and send us a pull request.

## Contribution

You are welcome to contribute. See [CONTRIBUTING.md](https://github.com/krzyzanowskim/ObjectivePGP/blob/master/CONTRIBUTING.md)  
Please create [Pull Request](https://github.com/krzyzanowskim/ObjectivePGP/pulls).

## The license

The ObjectivePGP stays under a dual license:

- Free for non-commercial use, covered by the variant of BSD license. That means you have to mention Marcin Krzyżanowski as the original author of this code and reproduce the [LICENSE](./LICENSE.txt) text inside your app.

- Commercial-use license to use in commercial products. Please bear in mind that some free products remain commercial products. Please contact me via [email](https://www.krzyzanowskim.com) for details.


Not sure what to choose? check [FAQ](https://github.com/krzyzanowskim/ObjectivePGP/wiki/FAQ)

## Installation

Current release (`2.0.0`) requires iOS 15.0+ and macOS 12.0+.

### Swift Package Manager

```
dependencies: [
    .package(url: "https://github.com/krzyzanowskim/ObjectivePGP.git", .upToNextMajor(from: "2.0.0"))
]
```

### CocoaPods

````
pod 'ObjectivePGP'
````

If `2.0.0` is not yet available in CocoaPods trunk, point directly at the release tag:

```
pod 'ObjectivePGP', :git => 'https://github.com/krzyzanowskim/ObjectivePGP.git', :tag => '2.0.0'
```

### Frameworks

ObjectivePGP comes with the [Frameworks](./Frameworks) for the latest release, you can copy and embed in your project:

- [ObjectivePGP.xcframework](Frameworks/ObjectivePGP.xcframework)

## Usage

Objective-C
```objective-c
#import <ObjectivePGP/ObjectivePGP.h>
```

Swift
```swift
import ObjectivePGP
```

##### Read keys (private or public)

```objective-c
NSArray<PGPKey *> *keys = [ObjectivePGP readKeysFromPath:@"/path/to/key.asc" error:nil];
```

```swift
let keys = try ObjectivePGP.readKeys(fromPath: "/path/to/key.asc")
```

##### Keyring

Keyring is a storage (in memory or on disk) that keep all sorts of PGP keys.

```objective-c
PGPKeyring *keyring = ObjectivePGP.defaultKeyring;

NSArray<PGPKey *> *allKeys = keyring.keys;
[keyring importKeys:@[key]];
[keyring deleteKeys:@[key]];

[keyring importKey:@"979E4B03DFFE30C6" fromPath:@"/path/to/secring.gpg" error:nil];
PGPKey *key = [keyring findKeyWithIdentifier:@"979E4B03DFFE30C6"];
NSArray<PGPKey *> *keys = [keyring findKeysForUserID:@"Name <email@example.com>"];
```

```swift
let keyring = ObjectivePGP.defaultKeyring

let allKeys = keyring.keys
keyring.import(keys: [key])
keyring.delete(keys: [key])

try keyring.import(keyIdentifier: "979E4B03DFFE30C6", fromPath: "/path/to/secring.gpg")
if let key = keyring.findKey("979E4B03DFFE30C6") {
	// key found in keyring
}

keyring.findKeys("Name <email@example.com>").forEach { key in
	// process key
}
```

##### Export keys (private or public)

```objective-c
// Write keyring to file
[[keyring export:&error] writeToURL:[NSURL fileURLWithPath:@"keyring.gpg"] atomically:YES];

// Public keys data
NSData *publicKeys = [keyring exportKeysOfType:PGPKeyTypePublic error:nil];
```

```swift
// Write keyring to file
try keyring.export().write(to: URL(fileURLWithPath: "keyring.gpg"))

// Public keys (Data)
let publicKeys = try keyring.exportKeys(of: .public)
```

##### Sign & verify data (or file)

Sign a data with a key:

```objective-c
NSData *signature = [ObjectivePGP sign:fileContent detached:YES usingKeys:@[key] passphraseForKey:nil error:nil];
[ObjectivePGP verify:fileContent withSignature:signature usingKeys:@[key] passphraseForKey:nil error:nil];
```

```swift
let signature = try ObjectivePGP.sign(encryptedBin, detached:true, using: [key1])
try ObjectivePGP.verify(encryptedBin, withSignature: signature, using: [key1])
```

##### Encrypt & Decrypt

```objective-c
NSData *encrypted = [ObjectivePGP encrypt:fileContent addSignature:YES usingKeys:@[key] passphraseForKey:nil error:nil];
[ObjectivePGP decrypt:encrypted andVerifySignature:YES usingKeys:@[key] passphraseForKey:nil error:nil];
```

```swift
let encrypted = try ObjectivePGP.encrypt(fileContent, addSignature: true, using: [key1, key2])
let decrypted = try ObjectivePGP.decrypt(encrypted, andVerifySignature: true, using: [key1])
```

Decrypt and verify using separate keys, or get detailed signer information with `PGPVerification`:

```objective-c
PGPVerification *verification = nil;
NSData *plaintext = [ObjectivePGP decrypt:encrypted verify:&verification usingDecryptionKeys:decryptionKeys verificationKeys:verificationKeys passphraseForKey:nil decryptionError:nil];
// verification.keyID, verification.verificationCode, verification.verificationError
```

```swift
var verification: PGPVerification?
let plaintext = try ObjectivePGP.decrypt(encrypted, verify: &verification, usingDecryptionKeys: decryptionKeys, verificationKeys: verificationKeys, passphraseForKey: nil)
// verification?.keyID, verification?.verificationCode, verification?.verificationError
```

##### Generate new key pair

```objective-c
PGPKeyGenerator *generator = [[PGPKeyGenerator alloc] init];
PGPKey *key = [generator generateFor:@"Marcin <marcin@example.com>" passphrase:nil];
NSData *publicKeyData = [key export:PGPKeyTypePublic error:nil];
NSData *secretKeyData = [key export:PGPKeyTypeSecret error:nil];
```

```swift
let key = KeyGenerator().generate(for: "marcin@example.com", passphrase: "password")
let publicKey = try key.export(keyType: .public)
let secretKey = try key.export(keyType: .secret)
```

Generate a post-quantum OpenPGP v6 key (`ML-DSA-65+Ed25519` primary key with an `ML-KEM-768+X25519` encryption subkey) or a v4 `Ed25519` key with an `ML-KEM-768+X25519` encryption subkey (RFC 9980):

```objective-c
NSError *error = nil;
PGPKey *v6Key = [PGPKeyGenerator generateV6KeyWithPrimaryAlgorithm:PGPPublicKeyAlgorithmMLDSA65_Ed25519
                                                    mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519
                                                            userID:@"Marcin <marcin@example.com>"
                                                     hashAlgorithm:PGPHashSHA256
                                                        passphrase:@"password"
                                                             error:&error];

PGPKey *v4PQCKey = [PGPKeyGenerator generateV4KeyWithMLKEMSubkeyForUserID:@"Marcin <marcin@example.com>"
                                                           mlKemAlgorithm:PGPPublicKeyAlgorithmMLKEM768_X25519
                                                            hashAlgorithm:PGPHashSHA256
                                                               passphrase:@"password"
                                                                    error:&error];
```

```swift
let v6Key = try KeyGenerator.generateV6Key(
    withPrimaryAlgorithm: .mldsa65_Ed25519,
    mlKemAlgorithm: .MLKEM768_X25519,
    userID: "Marcin <marcin@example.com>",
    hashAlgorithm: .SHA256,
    passphrase: "password"
)

let v4PQCKey = try KeyGenerator.generateV4KeyWithMLKEMSubkey(
    forUserID: "Marcin <marcin@example.com>",
    mlKemAlgorithm: .MLKEM768_X25519,
    hashAlgorithm: .SHA256,
    passphrase: "password"
)
```

#### ASCII Armor

ASCII armor is a binary-to-textual encoding converter. ASCII armor involves encasing encrypted messaging in ASCII so that they can be sent in a standard messaging format such as email.

Example:

```
-----BEGIN PGP PUBLIC KEY BLOCK-----
Comment: For more info see https://www.objectivepgp.org

[...]
-----END PGP PUBLIC KEY BLOCK-----
```

Class `PGPArmor` can be used to convert binary format to ASCII format

```objective-c
NSString *armoredKey = [PGPArmor armored:encrypted as:PGPArmorPublicKey];
```

```swift
let armoredKey = Armor.armored(Data(), as: .publicKey)
```

When convert manually, it is important to use right `PGPArmorType` value that define the header. It may be a tricky part so here's the cheatsheet:

| Type data  | PGPArmorType          | Example |
| ---------- | --------------------- |-------- |
| Encrypted  | `PGPArmorMessage` | `Armor.armored(ObjectivePGP.encrypt(...), as: .message)` |
| Decrypted  | `PGPArmorMessage` | `Armor.armored(ObjectivePGP.decrypt(...), as: .message)` |
| Public key | `PGPArmorPublicKey` | `Armor.armored(try key.export(keyType: .public), as: .publicKey)` |
| Secret key | `PGPArmorSecretKey` | `Armor.armored(try key.export(keyType: .secret), as: .secretKey)` |

For any result of encryption the type is `PGPArmorMessage`.

By default (`PGPArmorOptionDefault`), ASCII armor follows RFC 9580 §6.1: the optional CRC24 checksum is omitted for v6 objects (v6 keys, v6 signatures, SEIPDv2 messages) and included for v4/legacy objects. Use `PGPArmorOptions` to control checksum and header emission explicitly:

```objective-c
NSString *armored = [PGPArmor armored:encrypted
                                   as:PGPArmorMessage
                              options:(PGPArmorOptionOmitChecksum | PGPArmorOptionOmitHeaders)];
```

```swift
let armored = Armor.armored(encrypted, as: .message, options: [.omitChecksum, .omitHeaders])
```

## Changelog

See [CHANGELOG](./CHANGELOG)

Known limitations:

- Cleartext signature.

## Security Audit

To date the ObjectivePGP code base has undergone a complete security audit from [Cure53](https://cure53.de/).

### Acknowledgment

This product uses software developed by the [OpenSSL](https://www.openssl.org/) Project for use in the OpenSSL Toolkit (https://www.openssl.org/). See [LICENSE-third-party.txt](./LICENSE-third-party.txt) for license details.

### Author

[Marcin Krzyżanowski](https://krzyzanowskim.com)
