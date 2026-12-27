# A 32-bit Windows program most of whose functions only its data and instructions name, as the C runtime's initialisers
# are, beside code they name that is no function: the cases of a switch and the blocks of a `__try`. Without unwind data,
# x86 leaves nothing else to find them by. Built by ../build-relocated-tables-x86.sh.
    .intel_syntax noprefix

    .macro function name
    .def _\name
    .scl 3
    .type 32
    .endef
_\name:
    .endm

    .text
    .globl _entry
    .def _entry
    .scl 2
    .type 32
    .endef
_entry:
    push    esi
    push    edi
    mov     esi, offset initializers
again:
    mov     eax, [esi]
    test    eax, eax
    je      next
    call    eax
next:
    add     esi, 4
    cmp     esi, offset initializers_end
    jb      again
    pop     edi
    pop     esi
    ret

    # Only the table names the next ones: a leaf, a wrapper, one that makes a frame, one that saves a register.
function start_locks
    mov     dword ptr [state], 1
    xor     eax, eax
    ret
function start_heap
    push    3
    call    _outside
    pop     ecx
    ret
function start_streams
    push    ebp
    mov     ebp, esp
    push    dword ptr [state]
    call    _saves
    pop     ecx
    pop     ebp
    ret
    # The call does not return, and the code behind the `int3` is not its caller's.
function fail
    push    7
    call    dword ptr [handler]
    push    7
    call    _stop
    int3
function start_files
    mov     edi, edi
    push    esi
    xor     esi, esi
more:
    push    esi
    call    _outside
    pop     ecx
    inc     esi
    cmp     esi, 3
    jb      more
    xor     eax, eax
    pop     esi
    ret
    # Names a function in an instruction, and calls the one that never returns.
function start_handler
    mov     dword ptr [handler], offset _on_error
    call    _choose
    test    eax, eax
    jne     failed
    ret
failed:
    call    _fail

    # What only the functions above reach.
function on_error
    mov     eax, [esp+4]
    test    eax, eax
    je      nothing
    jmp     _report
nothing:
    ret
function saves
    push    ebx
    mov     ebx, [esp+8]
    push    ebx
    call    _outside
    pop     ecx
    add     eax, ebx
    pop     ebx
    ret
function outside
    mov     eax, [esp+4]
    imul    eax, [state]
    ret
function stop
    mov     eax, [esp+4]
    hlt

    # A switch whose bound the code does not show, so its cases are blocks nothing but the table names. One only jumps
    # to a function.
function choose
    push    ebp
    mov     ebp, esp
    push    esi
    mov     esi, [state]
    movzx   eax, byte ptr [kinds+esi]
    pop     esi
    mov     ecx, [cases_pointer]
    pop     ebp
    jmp     dword ptr [ecx+eax*4]
case_leaf:
    mov     eax, 5
    ret
case_saved:
    mov     eax, [ebp-8]
    add     eax, esi
    ret
case_jump:
    jmp     _report
case_spill:
    mov     [esp+20], edi
    mov     edi, [esp+12]
    ret
case_frame:
    pop     esi
    pop     ebp
    ret
    # Reached only by jumps, with a frame of its own.
function report
    push    ebp
    mov     ebp, esp
    push    dword ptr [ebp+8]
    call    _outside
    leave
    ret

    # `__try` with an `__except`: the filter and the handler are blocks of the function, which its scope table names.
function start_guarded
    push    ebp
    mov     ebp, esp
    push    -2
    .byte   0x68                    # push offset scopes
    .long   scopes
    push    dword ptr fs:[0]
    mov     dword ptr fs:[0], esp
    call    _outside
    mov     ecx, [ebp-12]
    mov     dword ptr fs:[0], ecx
    leave
    ret
filter:
    mov     eax, [ebp-20]
    ret
except:
    mov     esp, [ebp-24]
    mov     dword ptr [ebp-4], -2
    xor     eax, eax
    leave
    ret

    .section .rdata,"dr"
    .p2align 2
initializers:
    .long   _start_locks, _start_heap, 0, _start_streams, _start_files, _start_handler, 0, _start_guarded
initializers_end:
    .long   0
cases:
    .long   case_leaf, case_saved, case_jump, case_frame
    .long   0, case_spill
    .long   0
scopes:
    .long   -2, 0, -2, 0, -2, filter, except
kinds:
    .byte   0, 1, 2, 3, 0, 1, 2, 3

    .data
    .p2align 2
cases_pointer:
    .long   cases
state:
    .long   1
handler:
    .long   0
