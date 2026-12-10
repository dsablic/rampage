# ARM ELF unwind discovery candidates

ARM ELF32 executable/shared images can supply discovery candidates through typed `SHT_ARM_EXIDX` sections.
The loader checks link-order flags, linked executable-section backing, ordered PREL31 addresses and ELF data
byte order. BE8 instruction byte order does not change unwind metadata byte order.

Supported descriptors are inline compact personality 0 and complete extab compact personalities 0/1. Function
discovery and `entry_diagnostics` expose admitted candidates through ordinary format-start metadata;
they are not renamed automatically and do not change ARM32 exact-entry decompilation support.

Function discovery also seeds every range whose descriptor points to an entry of its own in a readable
`.ARM.extab`, whatever its personality (C++ code that unwinds through `__gxx_personality_v0`, for example), in
Thumb mode when the range address has the Thumb bit. Linkers merge only adjacent ranges with equal inline
descriptors, so such a range starts a function and no other function starts inside it, though the range need not
cover all of that function (cold parts have ranges of their own). Discovery therefore takes no constant or formed
address strictly inside such a range for a function start. Each table's last range ends where the code the table
covers ends, so code linked after it (a PLT, `.fini`) is not inside it.

Limits: no unwinding, and the range is not a boundary proof: where a function ends is still found by exploring
it, and no interior range is expanded. `CantUnwind`, end sentinels, unsupported personalities and invalid backing
supply no format-start candidates (only the own-entry seeding above). Fragment/range metadata cannot certify
complete source functions; malformed prefixes and unsupported forms retain warnings rather than promising full
coverage.

The owned fixture build script produces distinct-record and coalesced controls under the linker's default
merging policy. Tests use the retained metadata—not copied symbol addresses—to seed the stripped positive;
the coalesced negative confirms that an interior address does not acquire a manufactured metadata origin.
