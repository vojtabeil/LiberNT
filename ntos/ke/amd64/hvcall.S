/*
 * PROJECT:     LiberNT Kernel
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Page the hypervisor overlays with its hypercall code
 * COPYRIGHT:   Copyright 2026 Vojta Beil <vojtabeil@centrum.cz>
 */

#include <asm.inc>

#ifdef _USE_ML
HVCALL SEGMENT ALIGN(4096) READ EXECUTE ALIAS(".text") 'CODE'
#else
.code64

.align 4096
#endif
PUBLIC KiHvHypercallPage
KiHvHypercallPage:
    mov rax, HEX(FFFF)
    ret
    .fill 4088, 1, HEX(CC)
#ifdef _USE_ML
HVCALL ENDS
#endif

END
