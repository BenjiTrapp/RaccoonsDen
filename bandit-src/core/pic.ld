/*
 * pic.ld — one output section, entry at offset 0.
 *
 * This file is the reason Bandit is a usable shellcode blob and the old
 * stub-src/shellcode artifact is not. Two faults it fixes, both MEASURED on
 * that artifact rather than assumed:
 *
 *   1. ENTRY AT OFFSET 0. Extracting `.text` with objcopy preserves the
 *      compiler's function order. In stub.o that order put sc_memcpy at 0x000
 *      and stub_entry at 0x21b, so a carrier jumping to the blob's first byte
 *      landed in a memcpy loop. Here .text$bandit_entry / .text.bandit_entry is
 *      placed first and build.sh asserts the symbol resolves to 0.
 *
 *   2. NO DROPPED .rdata. `--only-section=.text` silently discards .rdata, and
 *      clang puts every string literal and every jump table there, reached from
 *      .text by a REL32. Measured: adding one string literal to a freestanding
 *      file creates a 0x13-byte .rdata and a REL32 into it; extracting only
 *      .text leaves that relocation pointing past the end of the blob. No
 *      warning, no error, wrong behaviour at runtime. Everything alloc-able is
 *      merged into one section here, so a literal is simply part of the blob.
 *
 * .bcfg holds the operator config and is placed LAST on purpose: the generator
 * patches it by offset from the build manifest, so the artifact carries no
 * magic marker for a memory scan to anchor on.
 *
 * Unwind data is discarded. Shellcode has no SEH/exception contract, .pdata
 * carries image-relative (ADDR32NB) relocations that are meaningless in a flat
 * blob, and keeping it would also keep those relocations.
 */
ENTRY(bandit_entry)

SECTIONS
{
  .text :
  {
    /* COFF uses .text$sym with -ffunction-sections, ELF uses .text.sym */
    *(.text$bandit_entry)
    *(.text.bandit_entry)
    *(.text)
    *(.text$*)
    *(.text.*)

    *(.rdata)
    *(.rdata$*)
    *(.rdata.*)
    *(.rodata)
    *(.rodata.*)

    *(.data)
    *(.data$*)
    *(.data.*)

    /* The config goes last so its offset is stable and reportable. */
    *(.bcfg)
    *(.bcfg$*)
    *(.bcfg.*)
  }

  /DISCARD/ :
  {
    *(.pdata*)
    *(.xdata*)
    *(.eh_frame*)
    *(.debug*)
    *(.llvm_addrsig*)
    *(.comment*)
    *(.note*)
    *(.idata*)
    *(.CRT*)
    *(.tls*)
    *(.gnu.hash)
    *(.dynsym)
    *(.dynstr)
    *(.gnu.version*)
    *(.rela.*)
    *(.got*)
    *(.plt*)
    *(.interp)
    *(.dynamic)
    *(.hash)
  }
}

/*
 * .bss is NOT discarded here, and that is a deliberate correction rather than
 * an omission. The first version of this script listed *(.bss*) under
 * /DISCARD/, and a sabotage test exposed what that means: a mutable global does
 * not fail the build, it SILENTLY DISAPPEARS, leaving code that reads and
 * writes an address the linker threw away. The gate has to see it, so .bss is
 * left to land wherever the linker puts it and build.sh's G3 checks the object
 * files directly with nm for B/b/C/c symbols.
 */

