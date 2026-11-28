#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Built like the library, with _FORTIFY_SOURCE at the level CMake probed
 * (DEMOS_FORTIFY_LEVEL). A copy one byte past the end of a buffer must stop
 * in the C library's check before the byte is written: at level 2 into a
 * buffer whose size the compiler knows, at level 3 also into one whose size
 * is known only at run time. The check then ends the program, glibc with
 * abort() and Apple's libc with a trap instruction; the test passes only
 * from that signal's handler. The buffers are static or on the heap, where
 * no stack protector stops an unchecked overflow and passes the test for
 * the wrong reason. */

#ifndef DEMOS_FORTIFY_LEVEL
#error DEMOS_FORTIFY_LEVEL must give the probed level
#endif

static void
stopped(const int signal_number)
{
  static const char message[]
      = "PASS: the C library stopped a copy one byte past the buffer\n";

  (void)signal_number;
  _exit(write(STDOUT_FILENO, message, sizeof message - 1) < 0 ? 2 : 0);
}

/* Only the copy may end in stopped: once it has returned, a later abort,
 * such as the heap check in free, ends the program as usual and fails the
 * test. */
static void
handle_signals(void (*handler)(int))
{
  signal(SIGABRT, handler);
  signal(SIGTRAP, handler);
  signal(SIGILL, handler);
}

int
main(void)
{
  static const char source[64] = { 0 };
  /* The compiler cannot know how much is copied. */
  volatile size_t extra = 1;

  printf("Expected next: the C library's report of a buffer overflow, which "
         "is the check this test wants\n");
  fflush(stdout);
  handle_signals(stopped);

#if DEMOS_FORTIFY_LEVEL >= 3
  /* Nor the size of the buffer. */
  volatile size_t length = 16;
  char *buffer = malloc(length);
  if (buffer == NULL) return 2;
  memcpy(buffer, source, length + extra);
  handle_signals(SIG_DFL);
  /* Reading the buffer keeps the compiler from dropping the copy. */
  printf("FAIL: level 3 let a copy of %zu bytes into a buffer of %zu bytes "
         "allocated at run time through (first byte %d)\n",
         (size_t)(length + extra), (size_t)length, buffer[0]);
  fflush(stdout);
  free(buffer);
#else
  static char buffer[16];
  memcpy(buffer, source, sizeof buffer + extra);
  handle_signals(SIG_DFL);
  printf("FAIL: level 2 let a copy of %zu bytes into a %zu-byte array "
         "through (first byte %d)\n",
         (size_t)(sizeof buffer + extra), sizeof buffer, buffer[0]);
#endif

  return 1;
}
