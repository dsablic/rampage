# Checked debug-type import reference

Types-group `import_debug_types` previews named project-library declarations and scalar/pointer function
signatures from embedded DWARF or an explicitly selected PDB. Producer facts and native target measurements
remain separate; successful parsing alone is not layout proof.

| Input | Meaning |
| --- | --- |
| `pdb` | Explicit PDB path; omit for embedded DWARF. No recorded debug path or sidecar is opened automatically. |
| `types` | Embedded DWARF types by full name (`ns::Name`), with what they use; omit for all, or as many as fit. |
| `apply` | Defaults to false. True applies the complete reviewed batch, not a page. |
| `review_sha256` | Fresh whole-plan review hash required for apply. |
| `offset`, `limit` | Evidence paging only; never a subset of writes. |

```json
{
  "path": "target/phase1-6/debug-types.exe",
  "pdb": "target/phase1-6/debug-types.pdb",
  "apply": false,
  "limit": 16
}
```

The review binds source content, selected image, native target/specifications, retained producer evidence and
prospective edits. Changed inputs or eligibility require another review. PDB GUID/age matching establishes
linkage, not authentication. Library definitions, proof metadata and dependent signatures commit as one
checked annotation batch; invalid dependencies or oversized receipts do not produce partial edits.

## Choosing types in a large program

The whole-file reader checks every type and stops at its budgets (128 records, 256 KiB of DWARF read), which a
program of some size exceeds. `types` reads from the DWARF name index instead, whatever the image size:

```json
{ "path": "build/server.elf", "types": ["Connection", "http::Request"] }
```

The named types come with the types their members hold and, while there is room, the records their pointers lead
to: 192 types at most, then the functions that take or return a pointer to an imported record (those using a named
type first) up to 256 in all, with their parameter names. Without `types`, a file the whole-file reader refuses gives
its records in image order until the import is full; the warning `partial import` says how many of how many.

A definition is imported only if a C compiler lays it out exactly as DWARF states, so some of the source is
rewritten, and each kind of change is counted in `warnings`:

- a record behind a pointer that does not fit, has no definition or cannot be declared stays a name without members;
- a run of bit-fields becomes one integer or byte array (`bits_0x14`), unnamed members and base classes get a name
  (`unnamed_0x18`, `base_Shape`), and room C would not leave, as before an over-aligned member, a byte array
  (`padding_0x1c`);
- arrays without a length at the end of a record are left out, and qualifiers are dropped;
- an enum that is not 32 bits wide, or has values outside `int`, becomes its integer type;
- names keep to C: `ns::Tree<int>` is emitted as `ns_Tree_int_`.

A named type that cannot be declared (packed, or with members in a base class's padding) is an error that says why.
Choose everything you want in one import: a later one is refused if it defines a type name an earlier one holds. To
change the choice, undo the import and preview again.

## Layout evidence

Complete nested aggregates, arrays, enums and pointers are checked against the selected native target. Member
offsets, sizes and type references come from the producer; native measurements verify their consumer counterpart.
Missing producer alignment stays unknown even when native alignment can be measured.

Unsupported bitfields retain their source bit-size/offset evidence and reason. They are not erased to turn a
partial record into an apparently complete import. Unsupported calling conventions, aggregate argument ABI,
inheritance and ambiguous identities remain explicit rather than being guessed.

Existing analyst definitions and signatures are preserved. Reopening and native/worker replay check imported
library/proof consistency and image/target identity before dependent interpretations. Undo/redo operates on the
complete batch; unrelated proof groups are not silently cascaded away.

`import_pdb_names` imports names only. `import_debug_layouts` keeps its narrower checked flat/projection
workflow; it is not relaxed because the project-library importer supports more shapes.

Limits: bounded static producer records and native counterpart checks, not source authentication, full SDK or
arbitrary C++ class recovery, runtime object proof, symbol-server access, or executable-byte changes.
