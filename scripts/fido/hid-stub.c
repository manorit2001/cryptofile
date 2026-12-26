#include <fido.h>
#include "extern.h"

void *fido_hid_open(const char *path) { (void)path; return NULL; }
void fido_hid_close(void *handle) { (void)handle; }
int fido_hid_read(void *handle, unsigned char *buf, size_t len, int ms)
{ (void)handle; (void)buf; (void)len; (void)ms; return -1; }
int fido_hid_write(void *handle, const unsigned char *buf, size_t len)
{ (void)handle; (void)buf; (void)len; return -1; }
int fido_hid_manifest(fido_dev_info_t *list, size_t len, size_t *count)
{ (void)list; (void)len; if (count) *count = 0; return -1; }
size_t fido_hid_report_in_len(void *handle) { (void)handle; return 0; }
size_t fido_hid_report_out_len(void *handle) { (void)handle; return 0; }
int fido_hid_set_sigmask(void *handle, const fido_sigset_t *mask)
{ (void)handle; (void)mask; return -1; }

#ifndef HAVE_EXPLICIT_BZERO
void explicit_bzero(void *ptr, size_t len)
{ volatile unsigned char *p = ptr; while (len--) *p++ = 0; }
#endif
