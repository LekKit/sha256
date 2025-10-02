/* 
   This is an example C program using LekKit' SHA256 library
   (https://github.com/LekKit/sha256)
   
   Produces a hash for a given file, much like sha256sum CLI utility
*/

#include "sha256.h"
#include <stdio.h>

int main(int argc, char** argv){
    if (argc < 2){
        fprintf(stderr, "Usage: %s [file]\n", argv[0]);
        return 1;
    }
    FILE* file = fopen(argv[1], "rb");
    if (!file){
        perror(argv[1]);
        return 1;
    }
    char buffer[1024];
    size_t size;
    struct sha256_buff buff;
    sha256_init(&buff);
    while ((size = fread(buffer, 1, sizeof(buffer), file)) > 0){
        /* Hash file by 1kb chunks, instead of loading into RAM at once */
        sha256_update(&buff, buffer, size);
    }
    if (ferror(file)) {
        perror("fread");
        fclose(file);
        return 1;
    }
    char hash[65] = {0}; /* hash[64] is null-byte */
    sha256_finalize(&buff);
    sha256_read_hex(&buff, hash);
    printf("%s\n", hash);
    fclose(file);
    return 0;
}
