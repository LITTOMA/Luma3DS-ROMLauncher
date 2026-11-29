# European NEW 3DS Process9: 10.x local archive survey

## Scope and result

This is a local, read-only inventory of the eight extracted European NEW 3DS
Process9 files in `analysis/firmware/10.*-E-NEW/`.  It covers the complete
10.0--10.7 sequence represented in that archive.  No binary, device file, or
runtime source was changed; the scope ends at mapping and evidence.

The archive contains two, not eight, byte-identical Process9 families:

| Family | Local versions | SHA-256 | File size | Load address | Exheader text range |
| --- | --- | --- | ---: | ---: | --- |
| A | 10.0.0-27, 10.1.0-27, 10.2.0-28, 10.3.0-28 | `12EAF8EC5DE56CD5DC0193623A9F4E2DB65653C6937C1396F2E4A15852E2446C` | 446,484 (`0x6D014`) | `0x08028000` | `[0x08028000, 0x0808DD90)` (`0x65D90`) |
| B | 10.4.0-29, 10.5.0-30, 10.6.0-31, 10.7.0-32 | `21DA04BE6AE52AF5ED595C414D6A0BA677BDD5A73C05E62BEADA4EAA3E7D3223` | 446,516 (`0x6D034`) | `0x08028000` | `[0x08028000, 0x0808DDAC)` (`0x65DAC`) |

The file-size region after the exheader-declared text range was not classified
as executable code by this survey.  It remains inside the extracted blob
(`0x0808DD90..0x08095013` for A; `0x0808DDAC..0x08095033` for B) and is
therefore not assigned a code/function identity here.

## Method and confidence

For each family, a representative (`10.0.0-27` and `10.4.0-29`) was imported
into Ghidra 12.1.2 as `ARM:LE:32:v5t`, default compiler specification, at
`0x08028000`.  The existing `Process9Pre118RawImgSurvey.java` was used to
inspect the nearest byte-identical counterparts of the named 11.x locations.
Its local disassembly, containing-function recovery, and inbound-reference
results were compared per family.

“Confirmed” below means Ghidra recovered the shown containing function and/or
direct reference at that exact local address.  “Byte-correspondent only” means
the local instruction sequence is an exact 11.x counterpart but this headless
analysis did not create a containing function or inbound reference.  It must
not be promoted to a semantic function identity without further analysis.

## Named-location matrix

All addresses are aligned virtual addresses.  The names are descriptive links
to the existing 11.x survey, not Nintendo symbol names.

| 11.x survey name | Family A: 10.0--10.3 | Family B: 10.4--10.7 | Ghidra result / caller summary |
| --- | ---: | ---: | --- |
| allocator veneer | `0x0802B134` | `0x0802B134` | Confirmed ARM veneer function, body `0x0802B134..0x0802B13F`.  Ghidra found many direct callers; the nearby open-family function calls it at A `0x08078B42`, B `0x08078B5E`. |
| no-op release | `0x080289A0` | `0x080289A0` | `bx lr` is present at both addresses.  No containing function or inbound reference was recovered: **unverified as a named function**. |
| open capture | `0x08078B52` | `0x08078B6E` | Confirmed inside A `FUN_08078AA0` (`0x08078AA0..0x08078C67`) and B `FUN_08078ABC` (`0x08078ABC..0x08078C83`).  Inbound conditional branches are A `0x08078B48`, B `0x08078B64`; both functions directly call the allocator above. |
| state post-init | `0x0805E97A` | `0x0805E97E` | Confirmed inside A `FUN_0805E760` (`0x0805E760..0x0805E9E7`) and B `FUN_0805E764` (`0x0805E764..0x0805E9EB`).  No inbound reference to this interior instruction was emitted. |
| state continuation | `0x0805E9A6` | `0x0805E9AA` | Same recovered function as state post-init.  The preceding conditional branch is A `0x0805E97C`, B `0x0805E980`.  Local sequence retains loads from `[r4]`, `[sp,#0x20]`, `[sp,#0x28]` before the following call. |
| size compare | `0x0806E3E2` | `0x0806E3E6` | Byte-correspondent only; both begin `eor r1,r6; orr r0,r1`.  Ghidra did not recover containment/callers, so semantic identity is **unverified**. |
| content check | `0x0806E2F0` | `0x0806E2F4` | Byte-correspondent only; both begin `ldr r1,[pc,#0x64]; cmp sp,r1`.  Ghidra did not recover containment/callers: **unverified**. |
| digest helper | `0x0806E464` | `0x0806E468` | Confirmed Thumb functions: A body `0x0806E464..0x0806E50B`, B `0x0806E468..0x0806E50F`.  Direct callers are A `0x0806E514` and `0x0806E678`; B `0x0806E518` and `0x0806E67C`. |
| digest mode 1 call | `0x0806E514` | `0x0806E518` | Exact `bl` byte-correspondent to the 11.x mode-1 site and direct caller of the recovered digest helper.  Ghidra did not assign a containing function: **unverified function boundary**. |
| digest mode 0 call | `0x0806E678` | `0x0806E67C` | Exact `bl` byte-correspondent to the 11.x mode-0 site and direct caller of the recovered digest helper.  Ghidra did not assign a containing function: **unverified function boundary**. |

## Observed family differences

The locations above show a small but non-uniform shift between the two
identical-file families:

- The allocator veneer and `bx lr` site are unchanged.
- Open-family locations move by `+0x1C` from A to B; their recovered function
  entries move by the same amount.
- State-family locations and their recovered function entries move by `+0x04`.
- The size/content/digest cluster moves by `+0x04`.

This is a mapping observation, not a derivation rule.  Other code may change
independently; any use beyond this archival survey needs exact per-family
validation and a fresh control-flow review.

## Coverage and limitations

The eight local paths were all hashed and each belongs exactly to one of the
two families above, so no additional representative is required for byte-level
coverage of this archive.  Ghidra analysis establishes that the open, state,
and digest-helper control-flow neighborhoods remain closely corresponding
within each family.  It does **not** establish names, ABI, or behavior for the
two orphaned comparison locations, the no-op `bx lr` site, or either caller
function around the digest call sites.  Those items are intentionally marked
unverified rather than inferred from address movement or instruction bytes.

## Boundary and OLD/NEW isomorphism addendum

This addendum repeats the analysis on the two NEW representatives and their
matching European OLD representatives (`10.0.0-27` for family A and
`10.4.0-29` for family B).  The temporary Ghidra projects were separate from
the workspace.  Ghidra 12.1.2 recovered the command dispatcher as one larger
function rather than splitting every command handler into a named function;
the reference counts below therefore classify references by the target range,
not by a guessed function name.

### Command-range references

| Family | Range | Containing dispatcher | External inbound references | Internal inbound references | Result |
| --- | --- | --- | --- | ---: | --- |
| A | `[0x08089470, 0x08089610)` | `FUN_0808730C` | `0x08087444` data/jump-table slot and `0x08087328` computed jump, both to `0x08089470` | 10 | No external reference targets an interior byte. |
| B | `[0x0808948C, 0x0808962C)` | `FUN_08087328` | `0x08087460` data/jump-table slot and `0x08087344` computed jump, both to `0x0808948C` | 10 | No external reference targets an interior byte. |

Each range is exactly `0x1A0` bytes.  All ten internal references in each
family are conditional or unconditional branches whose source and target are
inside the same range.  The only two external references are the dispatch
table data reference and the dispatcher computed jump at the range start.

### Backend-range references and definitions

| Family | Range | Bytes | Inbound references | Defined data | Function overlap |
| --- | --- | --- | ---: | ---: | ---: |
| A | `[0x08092D80, 0x08092E00)` | 128 zero bytes | 0 | 0 | 0 |
| B | `[0x08092D9C, 0x08092E1C)` | 128 zero bytes | 0 | 0 | 0 |

The ranges were checked one address at a time in Ghidra for inbound
references and defined data, not merely at their start addresses.  The raw
binary check also confirms the shared adjacent signatures: prefix
`0202020240000000`, 128 zero bytes, then suffix `1C00000043000000`.

### Matching OLD/NEW code spans

The table compares the raw bytes at identical virtual ranges after Ghidra
recovered the containing function where possible.  “Structural span” is a
manual code boundary (a Thumb `push` prologue through the byte before the next
recovered function), **not** a Ghidra-recovered function.

| Item | Family A range / result | Family B range / result | Interpretation |
| --- | --- | --- | --- |
| allocator veneer | `[0x0802B134,0x0802B140)`, `0x0C`, byte-identical | same, `0x0C`, byte-identical | Ghidra function in both models. |
| open owner | `[0x08078AA0,0x08078C68)`, `0x1C8`, byte-identical | `[0x08078ABC,0x08078C84)`, `0x1C8`, byte-identical | Ghidra function in both models. |
| state owner | `[0x0805E760,0x0805E9E8)`, `0x288`, byte-identical | `[0x0805E764,0x0805E9EC)`, `0x288`, byte-identical | Ghidra function in both models. |
| digest helper | `[0x0806E464,0x0806E50C)`, `0xA8`, byte-identical | `[0x0806E468,0x0806E510)`, `0xA8`, byte-identical | Ghidra function in both models. |
| content/size structural span | `[0x0806E2EC,0x0806E464)`, `0x178`, **not** byte-identical | `[0x0806E2F0,0x0806E468)`, `0x178`, **not** byte-identical | Ghidra did not recover a function boundary; retain unverified status. |
| no-op context | `[0x080289A0,0x080289C5)`, `0x25`, byte-identical | same, `0x25`, byte-identical | Starts with `bx lr`, but Ghidra found neither a function nor inbound reference; role name remains unverified. |

For each content/size structural span, exactly four bytes differ between NEW
and OLD: offsets `+0x56`, `+0x74`, `+0x75`, and `+0x76`.  The named content
and size instruction anchors themselves are byte-identical, but these nearby
differences prevent a whole-span identity claim.  This addendum therefore
strengthens OLD/NEW equivalence for allocator/open/state/digest only; it does
not upgrade the content/size or no-op semantic classifications.
