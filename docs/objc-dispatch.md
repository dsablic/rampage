# Objective-C message sends

On Apple binaries most calls go through `objc_msgSend`, so a plain call graph ends there. rampage resolves each send
site in arm64 and x86-64 Mach-O images to the selector it sends and, where the receiver's class is statically
evident, to the method implementations it reaches. `objc_sends` (MCP, `core` group) and `rampage language objc-sends`
(CLI) list them; the same resolutions appear as call edges in `xrefs`, `function_summary` callees, comments in
`function_graph`/`function_summary` listings, and comments in decompiled C.

## What counts as a send

- calls and tail jumps to `objc_msgSend` (`_fpret`, `_fp2ret`), `objc_msgSend_stret`, `objc_msgSendSuper2`
  (and `objc_msgSendSuper`, `_stret` variants): through a stub, an import slot (`call [rip+slot]`) or a register
  loaded from one (`mov r14, [slot]; call r14`);
- arm64 selector stubs (`objc_msgSend$selector` in `__objc_stubs`), whose selector is read from the stub's own code.
  Stripped images name these stubs `_objc_msgSend$<selector>`, as the linker's symbols do;
- the allocation fast paths `objc_alloc` (`+alloc`), `objc_alloc_init` (`-init` on a new instance) and
  `objc_opt_new` (`+new`).

`objc_opt_class`, `objc_opt_self` and the ARC retain/claim/autorelease entry points are followed as passing their
argument through (or its class), not reported as sends.

## Selector and receiver

The selector is the `__objc_selrefs` entry loaded into the selector register (x1, rsi; rdx for `_stret`), or the
stub's. The receiver register (x0, rdi; rsi for `_stret`) has a known class when it holds:

| `source` | Value | Exact class? |
| --- | --- | --- |
| `class_ref` | a class reference (`__objc_classrefs`, `__objc_superrefs`, a GOT entry or `_OBJC_CLASS_$_` import, or the class's address formed directly) | yes: the class object itself |
| `self` | `self` on entry to a method of a known class (the class object in a class method) | no: it may be a subclass |
| `super` | the method's class's superclass, for `objc_msgSendSuper2` | yes: super sends are static |
| `alloc` | the result of `+alloc` / `objc_alloc` on a known class | as the class was |
| `alloc` | the result of an initialiser (`-init…` in the ARC `init` family, `objc_alloc_init`, `+new`, `objc_opt_new`) on such an instance | no: an initialiser may return another object (a class cluster's subclass) |
| `class_of` | `-class` / `objc_opt_class` of a known instance | as the instance was |
| `ivar` | an instance variable, by the class in its type encoding (`@"NSString"`), reached through its offset variable or at a fixed offset of a known object | no: declared |
| `property` | the getter of a property of a class in the binary, by the class in the property's attributes | no: declared |
| `declared` | what a well-known framework method returns (`+[NSBundle mainBundle]`, `-[NSView window]`, `+[NSMutableArray array]`), and `NSApp` | no: declared |
| `returned` | what a function or method of the binary returns, when every path (and every implementation the send may reach) returns one class | as returned |
| `capture` | a variable a block captured, strongly or weakly, when all the block's literals agree on its class | as captured |
| `constant` | a constant `@"…"`, `@1`, `@[…]`, `@{…}` or date | no: a private subclass |

A variable declared `id`, or known only by its protocols (`id<P>`, `NSObject<P>`), has no known class.

Registers and the function's own eight-byte stack slots are followed by a forward dataflow over each function's
blocks: moves, address arithmetic, loads, stores and calls (which keep callee-saved registers). Where paths join, a
value is kept if they agree on its class; `nil` agrees with any object, since a send to it does nothing. A slot is
forgotten once something else may have written it: a call given its address or a lower one in the frame (it may write
the rest of a structure or array), or any later call or store through an unknown address once the slot's address is
kept elsewhere, as a `__block` variable's is. Three things a call is given are known to be smaller: a block literal,
which is only read, the state and buffer of a `for … in` loop, and an `NSError **`.

What functions return and blocks capture takes further rounds over the functions that use it, six at most.

The well-known methods are a table of 330 Foundation, AppKit, UIKit, Core Animation and Core Data classes with their
superclasses and what 1,400 of their methods return
(`crates/rampage-analysis/src/objc_dispatch/known.txt`), written from the public interfaces.

## Resolution

The receiver's class is looked up as the runtime does: instance or class methods (by receiver kind), categories
before the class's own methods, then up the superclass chain in the binary and the table above. `confidence` says what came of it:

| `confidence` | Meaning | Targets |
| --- | --- | --- |
| `resolved` | known class, exactly one implementation reachable | that implementation |
| `ambiguous` | known class, but a local subclass overrides the selector (receiver not exact), several categories define it, or the only implementation is a local category's method on a class outside the binary, which the class's framework subclasses may override (instance receivers) | the looked-up one first, then the overrides |
| `framework` | known class, no implementation in the binary: inherited from a class outside it | none |
| `candidates` | known class, but one whose own superclasses are not known, while a local category or subclass of another framework class has an implementation it may reach | those implementations |
| `candidates` | unknown class: every implementation of the selector in the binary, when there are at most 8 (`candidates` counts them all) | the implementations |
| `unknown_receiver` | unknown class, no implementation of the selector in the binary | none |
| `unknown_selector` | the selector register's value is not evident | none |

Nothing is guessed: a send of unknown receiver never gets a single target, and `resolved` requires both a known
class and a unique implementation. A function whose register dataflow does not settle within 16 passes over its
blocks has no sends resolved at all, rather than sends resolved from values some path may not have.

## Where it shows

- `objc_sends {path, at?, selector?, offset?, limit?}`: a summary (counts by confidence, with selector, with
  receiver class, selector stubs) over the selected sends, and a page of sends with targets named.
- `xrefs` gains rows: each target of a `resolved` or `ambiguous` send is a new `call` row from the send site to the
  method implementation, carrying an `objc` object (`selector`, `receiver` — `+Class` for a class object —,
  `confidence`, `alternatives`). Sends of unknown receiver (`candidates`) add no rows; `objc_sends` lists them.
  Existing rows are unchanged. `function_summary` references and callees include the new rows.
- Listings (`function_graph`, `function_summary`): the send's line comment gains
  `objc: [(Shape *) area] -> -[Shape area] | -[Circle area] (ambiguous)`.
- `decompile`: the C line holding the send ends with `/* objc: … */` (a `comment` token with the send's address).
- Method implementations are named `-[Class selector]` / `+[Class selector]` from the runtime metadata even when
  stripped (see `language_metadata`).
- A Swift class has a mangled name in the Objective-C runtime (`_TtC10Calculator11AppDelegate`) unless its source gives
  it another. Its methods, and the receivers above, read with the Swift name, `-[Calculator.AppDelegate init]`, as
  `swift-demangle` prints it; a private class goes without its file's discriminator unless two methods would then
  share a name, and a local class is named with its function (`Watcher #1 in main.run() -> ()`). A method is found by
  either name. `objc_sends` keeps the runtime's name as `receiver.class` beside `receiver_swift_class`, and
  `language_metadata` lists it as the class's `name` beside `swift_name`.

Images that are not Mach-O, or carry no selector references, skip all of this; their output is unchanged. In an
Objective-C image, sends are resolved for the whole binary at once, the first time a query can involve one: an
`xrefs` query to a method implementation, or an `xrefs`/listing/`decompile` of a function that references a send
entry point (other queries skip it). That first query pays up to half of discovery's time (0.6 s for the 113,310 sends
of Xcode's IDEKit, whose discovery takes 1.4 s); later ones reuse the result.

## Measurements

Owned fixtures (`tests/fixtures/objc-dispatch/dispatch.m`, built by `build.sh` for arm64 and x86-64, stripped and
unstripped): classes, a subclass calling `super`, class methods, `alloc`/`init` and `new`, a category on a local
superclass (merged into the class on arm64, kept separate on x86-64) and on an imported class (`NSString`), a
protocol method implemented by unrelated classes, overrides that make `self` and initialised-object sends
ambiguous, and a method (`initials`) whose name only starts with `init`. Each of the 42 sends is checked against the
implementations it reaches at run time (from the source) in `crates/rampage-analysis/tests/objc_dispatch.rs`:

| Fixture | Sends | Selector | Truth in binary | Resolved exactly | Ambiguous, truth included | Candidates, truth included | False resolutions |
| --- | --- | --- | --- | --- | --- | --- | --- |
| arm64 and x86-64, stripped and unstripped | 42 | 42 (100%) | 30 | 22 (73%) | 7 | 1 | 0 |

Every send whose implementation is in the binary has it among its targets. The one unknown receiver is a function's
parameter. A second program (`receivers.m`, arm64e and x86-64) has a receiver of each further kind, and beside it one
that only seems to have a known class.

Installed applications (measured locally, not committed):

| Binary | Sends | Selector | Receiver class | Resolved | Ambiguous | Framework | Candidates |
| --- | --- | --- | --- | --- | --- | --- | --- |
| TextEdit (macOS 27, arm64e) | 2538 | 99.9% | 63.1% | 367 | 11 | 1224 | 179 |
| TextEdit (macOS 27, x86-64) | 2519 | 98.4% | 64.5% | 339 | 11 | 1259 | 193 |
| Stickies (macOS 27, arm64e) | 2002 | 100.0% | 77.9% | 543 | 11 | 1005 | 166 |
| Chess (macOS 27, arm64e) | 4346 | 100.0% | 66.3% | 1048 | 9 | 1812 | 635 |
| Mail (macOS 27, x86-64) | 66678 | 95.8% | 66.1% | 15932 | 1032 | 25464 | 10919 |
| IDEKit (Xcode 27, arm64, 88k functions) | 113310 | 100.0% | 56.8% | 24037 | 1479 | 35187 | 28618 |

Two checks on eight of these applications, about 150,000 sends: compiled for arm64e and for x86-64, the same methods'
sends never get different classes; and asked at run time, the reported framework class answers the selector in 99% of
the sends. The rest are casts to a subclass in the source, properties Core Data adds, and class clusters such as
`NSAttributedString`, whose initialisers belong to a private class.

## Limits

- arm64 (including arm64e) and x86-64 only; 32-bit and legacy-runtime (`objc_msgSend` with fragile ivars) images
  are not resolved.
- Method parameters, elements of collections, `__block` variables and other memory leave the receiver unknown; so do
  most receivers in Swift code, where few objects are declared in Objective-C terms.
- A declared class is believed: where the source cast an object to an unrelated class, the sends follow the cast.
- Swift classes' Objective-C methods are found only when they are in the Objective-C class list; dynamically added
  methods, `forwardingTargetForSelector:` and method swizzling are not seen.
