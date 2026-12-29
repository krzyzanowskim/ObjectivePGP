//
//  NSData+zlib.m
//
// rfc1950 (zlib format)

#import "NSData+compression.h"
#import "PGPCompressedPacket.h"
#import "PGPMacros+Private.h"
#import <bzlib.h>
#import <zlib.h>

NS_ASSUME_NONNULL_BEGIN

static const NSUInteger PGPDecompressionOutputLimit = (NSUInteger)64 * 1024 * 1024;

@implementation NSData (compression)

- (nullable NSData *)zipCompressed:(NSError * __autoreleasing _Nullable *)error {
    return [self zlibCompressed:error compressionType:PGPCompressionZIP];
}

- (nullable NSData *)zlibCompressed:(NSError * __autoreleasing _Nullable *)error {
    return [self zlibCompressed:error compressionType:PGPCompressionZLIB];
}

- (nullable NSData *)zlibCompressed:(NSError * __autoreleasing _Nullable *)error compressionType:(PGPCompressionAlgorithm)compressionType {
    if (self.length == 0 || self.length > UINT_MAX) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Compression failed"}];
        }
        return nil;
    }

    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    strm.zalloc = Z_NULL;
    strm.zfree = Z_NULL;
    strm.opaque = Z_NULL;
    if (Z_OK != (compressionType == PGPCompressionZLIB ? deflateInit(&strm, Z_DEFAULT_COMPRESSION) : deflateInit2(&strm, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -13, 8, Z_DEFAULT_STRATEGY))) {
        if (error) {
            NSString *errorMsg = strm.msg ? [NSString stringWithCString:strm.msg encoding:NSASCIIStringEncoding] : @"deflateInit failed";
            *error = [NSError errorWithDomain:@"ZLIB" code:0 userInfo:@{NSLocalizedDescriptionKey: errorMsg ?: @"deflateInit failed"}];
        }
        return nil;
    }

    let compressed = [NSMutableData dataWithLength:deflateBound(&strm, self.length)];
    strm.next_out = compressed.mutableBytes;
    strm.avail_out = (uInt)compressed.length;
    strm.next_in = (void *)self.bytes;
    strm.avail_in = (uInt)self.length;

    int ret = 0;
    do {
        ret = deflate(&strm, Z_FINISH);
        if (ret == Z_STREAM_ERROR) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:ret userInfo:@{ NSLocalizedDescriptionKey: [NSString stringWithFormat:@"Deflate problem. %@", [NSString stringWithCString:strm.msg ?: "" encoding:NSASCIIStringEncoding]]}];
            }
            deflateEnd(&strm);
            return nil;
        }
        if (ret != Z_OK && ret != Z_STREAM_END) {
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:ret userInfo:@{ NSLocalizedDescriptionKey: @"Deflate problem" }];
            }
            deflateEnd(&strm);
            return nil;
        }
        if (ret != Z_STREAM_END) {
            compressed.length = compressed.length + (compressed.length / 2) + 64;
            strm.avail_out = (uInt)(compressed.length - strm.total_out);
            strm.next_out = compressed.mutableBytes + strm.total_out;
        }
    } while (ret != Z_STREAM_END);

    compressed.length = strm.total_out;

    if (deflateEnd(&strm) != Z_OK) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:0 userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithCString:strm.msg ?: ""  encoding:NSASCIIStringEncoding]}];
        }
        return nil;
    }

    return compressed;
}

- (nullable NSData *)zipDecompressed:(NSError * __autoreleasing _Nullable *)error {
    return [self zlibDecompressed:error compressionType:PGPCompressionZIP];
}

- (nullable NSData *)zlibDecompressed:(NSError * __autoreleasing _Nullable *)error {
    return [self zlibDecompressed:error compressionType:PGPCompressionZLIB];
}


- (nullable NSData *)zlibDecompressed:(NSError * __autoreleasing _Nullable *)error compressionType:(PGPCompressionAlgorithm)compressionType {
    if (self.length == 0 || self.length > UINT_MAX) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Decompression failed"}];
        }
        return nil;
    }

    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    strm.next_in = (void *)self.bytes;
    strm.avail_in = (uInt)self.length;
    strm.zalloc = Z_NULL;
    strm.zfree = Z_NULL;
    strm.opaque = Z_NULL;
    if (Z_OK != (compressionType == PGPCompressionZIP ? inflateInit2(&strm, -15) : inflateInit(&strm))) {
        if (error) {
            NSString *errorMsg = strm.msg ? [NSString stringWithCString:strm.msg encoding:NSASCIIStringEncoding] : @"inflateInit failed";
            *error = [NSError errorWithDomain:PGPErrorDomain code:0 userInfo:@{NSLocalizedDescriptionKey: errorMsg ?: @"inflateInit failed"}];
        }
        return nil;
    }

    NSMutableData *decompressed = [NSMutableData data];
    uint8_t chunk[16384];
    int ret = Z_OK;
    while (ret != Z_STREAM_END) {
        strm.next_out = chunk;
        strm.avail_out = (uInt)sizeof(chunk);
        ret = inflate(&strm, Z_NO_FLUSH);
        NSUInteger produced = sizeof(chunk) - strm.avail_out;
        if ((ret != Z_OK && ret != Z_STREAM_END) || produced > PGPDecompressionOutputLimit || decompressed.length > PGPDecompressionOutputLimit - produced) {
            BOOL exceededLimit = (ret == Z_OK || ret == Z_STREAM_END) && (produced > PGPDecompressionOutputLimit || decompressed.length > PGPDecompressionOutputLimit - produced);
            NSString *errorMsg = exceededLimit ? @"Decompressed data exceeds size limit" : (strm.msg ? [NSString stringWithCString:strm.msg encoding:NSASCIIStringEncoding] : @"Invalid or truncated compressed data");
            inflateEnd(&strm);
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:(exceededLimit ? PGPErrorInvalidMessage : ret) userInfo:@{NSLocalizedDescriptionKey: errorMsg ?: @"Decompression failed"}];
            }
            return nil;
        }
        if (produced > 0) {
            [decompressed appendBytes:chunk length:produced];
        }
        if (ret != Z_STREAM_END && produced == 0 && strm.avail_in == 0) {
            inflateEnd(&strm);
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{NSLocalizedDescriptionKey: @"Truncated compressed data"}];
            }
            return nil;
        }
    }

    int status = inflateEnd(&strm);
    if (status != Z_OK) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:0 userInfo:@{NSLocalizedDescriptionKey: @"inflateEnd failed"}];
        }
        return nil;
    }

    return decompressed;
}

- (nullable NSData *)bzip2Decompressed:(NSError * __autoreleasing _Nullable *)error {
    if (self.length == 0 || self.length > UINT_MAX) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Decompression failed" }];
        }
        return nil;
    }
    bz_stream stream;
    memset(&stream, 0, sizeof(stream));
    stream.next_in = (void *)[self bytes];
    stream.avail_in = (uInt)self.length;

    int bzret = BZ2_bzDecompressInit(&stream, 0, NO);
    if (bzret != BZ_OK) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:bzret userInfo:@{ NSLocalizedDescriptionKey: NSLocalizedString(@"BZ2_bzDecompressInit failed", nil) }];
        }
        return nil;
    }

    NSMutableData *decompressedData = [NSMutableData data];
    uint8_t chunk[16384];
    while (YES) {
        stream.next_out = (char *)chunk;
        stream.avail_out = (unsigned int)sizeof(chunk);
        bzret = BZ2_bzDecompress(&stream);
        NSUInteger produced = sizeof(chunk) - stream.avail_out;
        if (bzret != BZ_OK && bzret != BZ_STREAM_END) {
            BZ2_bzDecompressEnd(&stream);
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:bzret userInfo:@{ NSLocalizedDescriptionKey: NSLocalizedString(@"BZ2_bzDecompress failed", nil) }];
            }
            return nil;
        }
        if (decompressedData.length > PGPDecompressionOutputLimit - produced) {
            BZ2_bzDecompressEnd(&stream);
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Decompressed data exceeds size limit" }];
            }
            return nil;
        }
        if (produced > 0) {
            [decompressedData appendBytes:chunk length:produced];
        }
        if (bzret == BZ_STREAM_END) {
            break;
        }
        if (produced == 0 && stream.avail_in == 0) {
            BZ2_bzDecompressEnd(&stream);
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorInvalidMessage userInfo:@{ NSLocalizedDescriptionKey: @"Truncated bzip2 data" }];
            }
            return nil;
        }
    }

    BZ2_bzDecompressEnd(&stream);
    return decompressedData;
}

- (nullable NSData *)bzip2Compressed:(NSError * __autoreleasing _Nullable *)error {
    if (self.length > UINT_MAX) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:PGPErrorGeneral userInfo:@{ NSLocalizedDescriptionKey: @"Compression input too large" }];
        }
        return nil;
    }
    int bzret = 0;
    bz_stream stream;
    memset(&stream, 0, sizeof(stream));
    stream.next_in = (void *)[self bytes];
    stream.avail_in = (uInt)self.length;
    unsigned int compression = 9; // should be a value between 1 and 9 inclusive

    const int buffer_size = 10000;
    NSMutableData *buffer = [NSMutableData dataWithLength:buffer_size];
    stream.next_out = [buffer mutableBytes];
    stream.avail_out = buffer_size;

    bzret = BZ2_bzCompressInit(&stream, compression, 0, 0);
    if (bzret != BZ_OK) {
        if (error) {
            *error = [NSError errorWithDomain:PGPErrorDomain code:bzret userInfo:@{ NSLocalizedDescriptionKey: NSLocalizedString(@"BZ2_bzCompressInit failed", nil) }];
        }
        return nil;
    }

    NSMutableData *compressedData = [NSMutableData data];

    do {
        bzret = BZ2_bzCompress(&stream, (stream.avail_in) ? BZ_RUN : BZ_FINISH);
        if (bzret < BZ_OK) {
            BZ2_bzCompressEnd(&stream);
            if (error) {
                *error = [NSError errorWithDomain:PGPErrorDomain code:bzret userInfo:@{ NSLocalizedDescriptionKey: NSLocalizedString(@"BZ2_bzCompress failed", nil) }];
            }
            return nil;
        }
        [compressedData appendBytes:[buffer bytes] length:(buffer_size - stream.avail_out)];
        stream.next_out = [buffer mutableBytes];
        stream.avail_out = buffer_size;

    } while (bzret != BZ_STREAM_END);

    BZ2_bzCompressEnd(&stream);
    return compressedData;
}

@end

NS_ASSUME_NONNULL_END
