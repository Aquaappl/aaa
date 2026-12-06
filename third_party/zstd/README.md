# zstd (decoder only)

`zstddeclib.c` is zstd's official single-file decoder, generated from facebook/zstd
`e50cdb0d407f5db512ed377fbee6c9ba473fea8e` with `build/single_file_libs/combine.py -r ../../lib
-x legacy/zstd_legacy.h -o zstddeclib.c zstddeclib-in.c`. `zstd.h` is the public header.
BSD license (`LICENSE`). Escapist uses it to unpack the bootstrap (`.tar.zst`): iOS's libarchive
has no zstd filter.
