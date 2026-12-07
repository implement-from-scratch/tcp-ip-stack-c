# Tests

- `test_stack.c`: the stack driven with hand-built frames, checking every reply; no root needed.
- `integration.py` (run by `integration.sh` as root): `ustack` on a TAP device against the Linux kernel: ping, UDP, TCP echo (1 MiB, 20 connections at once), a refused connection, and a transfer with 10% of frames lost each way.

```bash
make test
make integration-test   # uses sudo
```
