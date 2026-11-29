#ifndef DEMOS_LEDGER_FILES_H
#define DEMOS_LEDGER_FILES_H

/* Reading a file whole, for the tests and the vector generator. It is a
 * translation unit of its own, apart from the fixtures, so that the
 * vectors test can use it and still link the verifier alone, without the
 * test signer. */

#include <stddef.h>

/* The file's bytes in a new buffer, and their number in len; NULL (len 0) if
 * the file cannot be read or memory runs out. The caller frees the buffer. */
char *test_read_file(const char *path, size_t *len);

#endif
