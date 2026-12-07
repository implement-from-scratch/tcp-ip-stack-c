#ifndef TAP_H
#define TAP_H

#include <stddef.h>
#include <sys/types.h>

/*
 * A TAP device is a virtual Ethernet interface whose "wire" is a file
 * descriptor: every frame the kernel sends out of the interface can be
 * read from it, and every frame written to it arrives at the kernel as if
 * from a network card. The user-space stack is the other host on that
 * wire.
 *
 *   kernel (10.0.0.1)  <== tap0 ==>  read()/write()  <==>  ustack (10.0.0.2)
 */

/* Creates (or attaches to) the TAP device name. Needs CAP_NET_ADMIN unless
 * the device was made for this user. Returns a file descriptor, or -1. */
int tap_open(const char *name);

#endif /* TAP_H */
