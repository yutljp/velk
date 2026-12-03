# C++ classes and exception tables

Use `velk --classes app.elf` to list classes described by runtime type information (RTTI).
The result is JSON. In JavaScript, `velk.open("app.elf").classes()` returns the same array.
The MCP tool `velk_classes` takes `path` and an optional Mach-O `arch`, and `velk_run_script`
can filter a large class list before returning it.

## Classes

Each class has a `name`, a hexadecimal `typeInfo` address, `bases` and `vtables`. Each table
has its address point (the first method pointer), its subobject byte offset, and methods in slot
order. Method names missing from the binary are `null`. Secondary tables keep their adjustment
thunks as method addresses. In linked images, RTTI also adds method entry points missing from
symbols and unwind tables to the function list, with `rtti` as their source.

Each base records its name, public access and whether inheritance is virtual. A fixed byte
offset is `offset`; an unknown offset is `null`. For Itanium virtual inheritance,
`vtableOffset` is the signed byte displacement of the virtual-base offset entry from the
address point, and `offset` gives the resulting offset when the primary tables agree. For MSVC
virtual inheritance, `vbtable` records the vbptr offset, the vbtable entry's byte offset and the
member displacement, without asserting a fixed object offset. MSVC tables also report
`constructionDisplacement`, the displacement of a construction-time vtordisp field; Itanium
tables use `null`.

Class recovery supports little-endian 32-bit and 64-bit ELF and Mach-O Itanium descriptors
(`__class_type_info`, `__si_class_type_info`, `__vmi_class_type_info`), which must be
identified by symbols or relocation or binding names, and PE MSVC complete object locators and
class hierarchies on x86 and x64. MSVC simple class and namespace names are decoded;
unsupported decorated names are omitted. Unrecognized or malformed descriptors are skipped.

## Virtual calls

Virtual calls with unambiguous table ownership can use class-named C structure views for 64-bit
pointer loads; 32-bit object layouts are not modeled. These views describe only the
pointer-sized prefixes at the recorded base offsets, not the object's full size or data
members. Stores of table pointers use class names and mark object initialization or
destruction; a table store alone cannot tell a constructor from a destructor.

A parameter whose class is recovered restricts virtual-slot candidates to that class and its
derived classes. Adjacent table-pointer loads can print as `object->vtable->method(object, ...)`.
DWARF method declarations can provide member prototypes when all candidates agree, with
object-pointer parameters printed as `void *`. Missing or conflicting prototypes keep an
indirect call.

For example, the linked ELF fixture prints a typed `Multiple_vtable` member:

```sh
velk -D tests/fixtures/cpp/rtti.debug.elf dispatch_multiple
```

## Exception tables

Exception tables print comment blocks such as:

```c
/* try { protected code [0x201c33, 0x201c38) }
   catch (Error) { handler L_201c3f; }
   catch (int) { handler L_201c3f; }
   catch (...) { handler L_201c3f; }
   Exception dispatch is described by unwind metadata. */
```

The ranges are machine-code intervals with exclusive ends. Itanium clauses name the landing pad
that dispatches the selector, and several clauses can share that pad. Cleanup actions are kept
separate from catches. Nested source `try` blocks can share a call-site entry, so the comments
keep the table's ranges and action order rather than inventing source scopes. ELF and Mach-O
LSDA references are read, and Windows x64 `__CxxFrameHandler3` tables give protected ranges and
typed handler funclets; `__CxxFrameHandler4` tables are not decoded. The handler code itself
stays as machine-level C, since C has no exception dispatch.

## Tests

`tests/cases/cpp/rtti.cpp` covers single, multiple and virtual inheritance and typed, catch-all,
nested and cleanup handlers. `bash tests/scripts/make_cpp_fixtures.sh` builds ELF, PE when the
MSVC target is available, and Mach-O on macOS. [tests/cpp_classes.rs](../tests/cpp_classes.rs)
checks debug and stripped copies for names, offsets, exception comments and compilation of
every discovered function.
