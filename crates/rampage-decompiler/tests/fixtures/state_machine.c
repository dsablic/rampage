// SPDX-License-Identifier: Apache-2.0
// The state machine whose code tests/switches.rs holds, for x86-64 at -O1 and -O2 (Homebrew Clang 23.1.8, LLD):
//   clang --target=x86_64-linux-gnu -O1 -fomit-frame-pointer -fPIC -fvisibility=hidden \
//     -fno-asynchronous-unwind-tables -c state_machine.c
//   ld.lld -T state_machine.ld --defsym work=0x2000 --defsym add=0x2010 -e machine state_machine.o
int work(int), add(int);
int machine(int *s) {
  int state = 3, n = 0;
  for (;;) switch (state) {
    case 3: n += add(s[0]); state = s[1]; break;
    case 4: n ^= s[2]; state = s[3]; break;
    case 5: n -= s[4]; state = 3; break;
    case 6: n *= s[5]; state = s[6]; break;
    case 7: n |= s[7]; state = s[8]; break;
    case 8: n += work(n); state = s[9]; break;
    case 9: s[3] = n; state = 5; break;
    default: return n;
  }
}
