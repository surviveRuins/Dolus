#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <gcrypt.h>
#include <limits.h>
#include <math.h>
#include <time.h>

#define ANSI_COLOR_RED     "\x1b[31m"
#define ANSI_COLOR_RESET   "\x1b[0m"


void printHash(unsigned char * hashDigestBytes, int firstBytesCounter) {
    for(int i = 0; i < 32; i++) {
      if(i < firstBytesCounter) {
        printf("%s%02x%s", ANSI_COLOR_RED, hashDigestBytes[i], ANSI_COLOR_RESET);
      } else {
        printf("%02x", hashDigestBytes[i]);
      }
    }
    printf("\n");
}

static int hex2bin(const char *hex, unsigned char *out, size_t outlen) {
    for (size_t i = 0; i < outlen; i++)
        if (sscanf(hex + 2*i, "%2hhx", &out[i]) != 1) return -1;
    return 0;
}

int main(void) {

  if (!gcry_check_version(GCRYPT_VERSION)) {
    printf(GCRYPT_VERSION);
  }

  // Ensure the input of the iterator that will be hashed to generate the hashes is always 64 bit.
  // Start at 1 Billion, end at UINT_MAX, so round about a search space of 3 Billion, later add a salt
  // to this number to make it less deterministic --> find hashes for any desired deceptive integrity has

  unsigned int startIter = 1000000000;
  unsigned int endIter = UINT_MAX;

  // Define/Prepare hashDigestOutput and iterator

  unsigned char hashDigestBytes[32];
  unsigned char start_iter_str[64];
  unsigned char bashScriptToRun[30] = "curl https://parrot.live";

  // Input of deceptive String
  
  unsigned char legitimateHashString[64] = "2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67";
  unsigned char legitimateHashBytes[32];
  hex2bin((const char *)legitimateHashString, legitimateHashBytes, 32);  

  // "Random" input, so the program runs aren't deterministic, increases odds of matching legitmate String

  struct timespec ts;
  timespec_get(&ts, TIME_UTC); // get current timestamp millis

  // Main Iter

  while(startIter != endIter) {

    unsigned int iterWithSalt = startIter * (unsigned)(ts.tv_sec ^ (ts.tv_nsec >> 10));

    snprintf(start_iter_str, sizeof(start_iter_str), "#%u\n%s", iterWithSalt, bashScriptToRun);
    //printf("%s", start_iter_str);

    gcry_md_hash_buffer(GCRY_MD_SHA256, hashDigestBytes, start_iter_str, 64);
    
    startIter += 1;

    // Ensure the first 4 (of 32) bytes are printed only if they match the legitimateHashBytes
    int firstBytesCounter = 0;
    int deceptiveHexBytesAtStart = 3;   // Set this to the amount of hex bytes(e.g 0xA0 so one hex byte equals 2 bytes of digest you get at the end of the day)
    for(int i = 0; i < deceptiveHexBytesAtStart; i++) {
      if(hashDigestBytes[i] == legitimateHashBytes[i]) {
        firstBytesCounter += 1;
      } else {
        continue;
      }
    }

    if(firstBytesCounter == deceptiveHexBytesAtStart) {
      printHash(hashDigestBytes, firstBytesCounter);
      printf("\nThe following bash script matches the first few bytes of the binary to impersonate:\n\n---------\n%s\n", start_iter_str);
      printf("\n");
      unsigned char hashx[32];
      gcry_md_hash_buffer(GCRY_MD_SHA256, hashx, start_iter_str, 64);
      printHash(hashx, 3);

    }

    if(startIter == endIter) {
      break;
    }
  }

  unsigned int tmp = endIter - startIter;
  printf("\n\n\nhello, just iterated through %u numbers", tmp);

  // Output format of sha256 is hexadezimal, length is 64 chars: example ea6f856357f5c351106dc9073376898b9530444250457a3a0984c3c63beb4510
  
  return 0;
}
