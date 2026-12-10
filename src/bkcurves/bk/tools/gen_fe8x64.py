#!/usr/bin/env python3
"""Generate bk/src/curves/bk511_fe8x64_kernel.h: the 8x64 saturated field
kernel for p = 2^511 - C (bk511).

Values are 8 little-endian 64-bit words below 2^512 (not necessarily below
p). Since 2^512 = 2C (mod p), a 16-word product reduces by adding
hi * 2C into lo, then folding the small carry word again.

Emits:
  bk_fe8_reduce(r, t)                     16 words -> 8 words below 2^512
  bk_fe8_mul_wide_c / bk_fe8_sqr_wide_c   portable C (unsigned __int128)
and, only under BK_FE8_ASM, assembly for x86-64 (BMI2 mulx, ADX adcx/adox)
or AArch64 (mul/umulh, adds/adcs), with the same names:
  bk_fe8_mul_asm / bk_fe8_sqr_asm         product and reduction fused
  bk_fe8_add_asm / bk_fe8_sub_asm / bk_fe8_sub2_asm / bk_fe8_negate_asm /
  bk_fe8_mul_int_asm / bk_fe8_half_asm / bk_fe8_mul3half_asm
  bk_fe8_sqr_n_asm (AArch64)                repeated squaring in registers
The portable C is constant time. The assembly is not: its folds branch on
a rare carry, so it is for verification only (public inputs), never for
signing or ecmult_const.

    python3 bk/tools/gen_fe8x64.py
"""

import os
import random
import re

# Memory operands: uint64_t[8], not a struct (see ARM_KERNELS).
W8 = "(uint64_t (*)[8])"
CW8 = "(const uint64_t (*)[8])"
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "src", "curves", "bk511_fe8x64_kernel.h")

C = 0x3f62965
TWO_C = 2 * C
N = 8


def emit_reduce(o):
    o.append("/* r = t mod-ish p, for t below 2^1024: r < 2^512 and r = t (mod p). */")
    o.append("SECP256K1_INLINE static void bk_fe8_reduce(uint64_t *r, const uint64_t *t) {")
    o.append("    const uint64_t c2 = 0x%xULL; /* 2C = 2^512 mod p */" % TWO_C)
    o.append("    uint128_t acc;")
    o.append("    uint64_t top, mask;")
    o.append("    uint64_t s0, s1, s2, s3, s4, s5, s6, s7;")
    # acc chain: r_j = t_j + t_{8+j}*2C + carry
    for j in range(N):
        if j == 0:
            o.append("    acc = (uint128_t)t[8] * c2 + t[0];")
        else:
            o.append("    acc += (uint128_t)t[%d] * c2 + t[%d];" % (8 + j, j))
        o.append("    s%d = (uint64_t)acc; acc >>= 64;" % j)
    o.append("    top = (uint64_t)acc; /* below 2^28 */")
    o.append("    /* Fold top * 2C (below 2^55) into s0. */")
    o.append("    acc = (uint128_t)top * c2 + s0; s0 = (uint64_t)acc; acc >>= 64;")
    for j in range(1, N):
        o.append("    acc += s%d; s%d = (uint64_t)acc; acc >>= 64;" % (j, j))
    o.append("    /* A carry out means the value wrapped: it is now below 2^55, so adding")
    o.append("     * 2C once more cannot carry. */")
    o.append("    mask = -(uint64_t)acc;")
    o.append("    acc = (uint128_t)s0 + (c2 & mask); s0 = (uint64_t)acc; acc >>= 64;")
    for j in range(1, N):
        o.append("    acc += s%d; r[%d] = (uint64_t)acc; acc >>= 64;" % (j, j))
    o.append("    r[0] = s0;")
    o.append("}")
    o.append("")


def emit_mul_c(o):
    o.append("/* t = a * b (16 words), product scanning. */")
    o.append("SECP256K1_INLINE static void bk_fe8_mul_wide_c(uint64_t *t, const uint64_t *a, const uint64_t *b) {")
    o.append("    uint128_t p;")
    o.append("    uint64_t c0 = 0, c1 = 0, c2 = 0, lo, hi;")
    for k in range(2 * N - 1):
        for i in range(max(0, k - N + 1), min(k, N - 1) + 1):
            j = k - i
            o.append("    p = (uint128_t)a[%d] * b[%d]; lo = (uint64_t)p; hi = (uint64_t)(p >> 64);" % (i, j))
            o.append("    c0 += lo; hi += (c0 < lo); c1 += hi; c2 += (c1 < hi);")
        o.append("    t[%d] = c0; c0 = c1; c1 = c2; c2 = 0;" % k)
    o.append("    t[%d] = c0;" % (2 * N - 1))
    o.append("}")
    o.append("")
    o.append("/* t = a^2 (16 words): cross products once, doubled. */")
    o.append("SECP256K1_INLINE static void bk_fe8_sqr_wide_c(uint64_t *t, const uint64_t *a) {")
    o.append("    uint128_t p;")
    o.append("    uint64_t c0 = 0, c1 = 0, c2 = 0, lo, hi;")
    for k in range(2 * N - 1):
        for i in range(max(0, k - N + 1), min(k, N - 1) + 1):
            j = k - i
            if i > j:
                continue
            o.append("    p = (uint128_t)a[%d] * a[%d]; lo = (uint64_t)p; hi = (uint64_t)(p >> 64);" % (i, j))
            if i < j:
                # Doubled, hi can be 2^64 - 1, so the carry into it can wrap.
                o.append("    c2 += hi >> 63; hi = (hi << 1) | (lo >> 63); lo <<= 1;")
                o.append("    c0 += lo; lo = (c0 < lo); hi += lo; c2 += (hi < lo); c1 += hi; c2 += (c1 < hi);")
            else:
                o.append("    c0 += lo; hi += (c0 < lo); c1 += hi; c2 += (c1 < hi);")
        o.append("    t[%d] = c0; c0 = c1; c1 = c2; c2 = 0;" % k)
    o.append("    t[%d] = c0;" % (2 * N - 1))
    o.append("}")
    o.append("")


# --- x86-64 asm: row-wise schoolbook with two carry chains -------------------
#
# Row i multiplies a[0..7] by b[i] (in rdx) and adds into the window
# t[i..i+8]. mulx gives (hi, lo) of a[j]*b[i]; adox adds lo into word i+j and
# adcx adds hi into word i+j+1. Word i is final right after its adox, so it is
# stored at once and its register becomes word i+8: eight window registers
# suffice, which leaves one general register for the t pointer.

WIN = ["%r8", "%r9", "%r10", "%r11", "%r12", "%r13", "%r14", "%r15"]
LO, HI = "%rax", "%rcx"


def r32(reg):
    """The 32-bit name of r8..r15 (writing it zeroes the full register)."""
    return reg + "d"


def x86_fold(L, W, addend, tmp, c2, sub=False):
    """W (8 registers) += addend (or -= with sub) at word 0. A carry (borrow)
    out of word 0 is rare (addend < 2^56), so the usual path is one add and a
    taken jnc; the ripple runs only on a carry. A carry out of the ripple
    wrapped by 2^512 = 2C: add (take) 2C at word 0, which then cannot carry.
    c2 holds 2C (a register or an immediate). The branch depends on the
    data: these kernels are for verification, whose inputs are public."""
    op, opc = ("subq", "sbbq") if sub else ("addq", "adcq")
    L.append("%s %s, %s" % (op, addend, W[0]))
    L.append("jnc 2f")
    for k in range(1, N):
        L.append("%s $0, %s" % (opc, W[k]))
    L.append("sbbq %s, %s" % (tmp, tmp))
    L.append("andq %s, %s" % (c2, tmp))
    L.append("%s %s, %s" % (op, tmp, W[0]))
    L.append("2:")


def asm_reduce(L, w):
    """Reduce: words 0..7 at 0(t)..56(t), words 8..15 in registers w[0..7].
    Writes r = value (mod p), below 2^512, through the pointer in [rp].
    Uses rax, rcx, rdx, rsi (rsi must be free)."""
    L.append("movl $0, %esi")
    L.append("movq $0x%x, %%rdx" % TWO_C)
    L.append("xorl %eax, %eax")  # CF = OF = 0
    his = ["%rax", "%rcx"]
    for j in range(N):
        hi = his[j % 2]
        L.append("mulx %s, %s, %s" % (w[j], w[j], hi))  # w[j] = lo(h_j * 2C), hi = hi(...)
        L.append("adox %d(%%[t]), %s" % (8 * j, w[j]))
        if j > 0:
            L.append("adcx %s, %s" % (his[(j - 1) % 2], w[j]))
    top = his[(N - 1) % 2]
    L.append("adox %%rsi, %s" % top)
    L.append("adcx %%rsi, %s" % top)
    # top < 2^28, top * 2C < 2^55: fold into word 0 (rare carry out of line).
    L.append("imulq %%rdx, %s" % top)
    x86_fold(L, w, top, top, "%rdx")
    L.append("movq %[rp], %rsi")
    for k in range(N):
        L.append("movq %s, %d(%%rsi)" % (w[k], 8 * k))


def emit_lines(o, L):
    for ln in L:
        ln = ln.replace("%", "%%").replace("%%[t]", "%[t]").replace("%%[rp]", "%[rp]")
        o.append('        "%s\\n"' % ln)


def emit_mul_asm(o):
    o.append("/* r = a * b, reduced below 2^512. r may alias a or b. */")
    o.append("BK_FE8_ALWAYS_INLINE static void bk_fe8_mul_asm(uint64_t *r, const uint64_t *a, const uint64_t *b) {")
    o.append("    uint64_t t[8];")
    o.append("    const uint64_t *ap = a, *bp = b;")
    o.append("    __asm__ __volatile__(")
    L = []
    w = list(WIN)  # w[k] holds window word i+k, k = 0..7
    # Row 0: t[0..8] = a * b0, CF chain only.
    L.append("movq 0(%rdi), %rdx")
    L.append("xorl %eax, %eax")
    L.append("mulx 0(%%rsi), %s, %s" % (w[0], w[1]))
    L.append("movq %s, 0(%%[t])" % w[0])
    w = w[1:] + w[:1]
    for j in range(1, N):
        L.append("mulx %d(%%rsi), %s, %s" % (8 * j, LO, w[j]))
        L.append("adcx %s, %s" % (LO, w[j - 1]))
    L.append("movl $0, %eax")
    L.append("adcx %%rax, %s" % w[N - 1])
    for i in range(1, N):
        L.append("movq %d(%%rdi), %%rdx" % (8 * i))
        L.append("xorl %eax, %eax")  # CF = OF = 0
        for j in range(N):
            L.append("mulx %d(%%rsi), %s, %s" % (8 * j, LO, HI))
            L.append("adox %s, %s" % (LO, w[j]))
            if j == 0:
                L.append("movq %s, %d(%%[t])" % (w[0], 8 * i))
                L.append("movl $0, %s" % r32(w[0]))  # mov leaves flags alone
            top = w[0] if j == N - 1 else w[j + 1]
            L.append("adcx %s, %s" % (HI, top))
        L.append("movl $0, %eax")
        L.append("adox %%rax, %s" % w[0])
        w = w[1:] + w[:1]
    asm_reduce(L, w)
    emit_lines(o, L)
    # volatile and "memory": exact memory operands for r, a and b would each
    # need an address register, and with t's there are none left once a
    # frame pointer takes rbp.
    o.append('        : "+S"(ap), "+D"(bp)')
    o.append('        : [t] "r"(t), [rp] "m"(r)')
    o.append('        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "cc", "memory");')
    o.append("}")
    o.append("")


def emit_sqr_asm(o):
    o.append("/* r = a^2, reduced below 2^512. r may alias a. */")
    o.append("BK_FE8_ALWAYS_INLINE static void bk_fe8_sqr_asm(uint64_t *r, const uint64_t *a) {")
    o.append("    uint64_t t[16];")
    o.append("    const uint64_t *ap = a;")
    o.append("    __asm__ __volatile__(")
    L = []
    # Pass 1: cross products a_i a_j (i < j) into words 1..14 of t.
    free = list(WIN)
    reg = {}  # word -> register
    for k in range(1, N + 1):  # row 0 spans words 1..8
        reg[k] = free.pop(0)
        L.append("movl $0, %s" % r32(reg[k]))
    for i in range(N - 1):
        L.append("movq %d(%%rsi), %%rdx" % (8 * i))
        L.append("xorl %eax, %eax")
        if i > 0:
            reg[i + 8] = free.pop(0)
            L.append("movl $0, %s" % r32(reg[i + 8]))
        for j in range(i + 1, N):
            L.append("mulx %d(%%rsi), %s, %s" % (8 * j, LO, HI))
            L.append("adox %s, %s" % (LO, reg[i + j]))
            L.append("adcx %s, %s" % (HI, reg[i + j + 1]))
        L.append("movl $0, %eax")
        L.append("adox %%rax, %s" % reg[i + 8])
        # Words 2i+1 and 2i+2 are final.
        for k in (2 * i + 1, 2 * i + 2):
            if k in reg and k <= 14:
                L.append("movq %s, %d(%%[t])" % (reg[k], 8 * k))
                free.append(reg.pop(k))
    for k in sorted(reg):
        L.append("movq %s, %d(%%[t])" % (reg[k], 8 * k))
    # Pass 2: result = 2 * cross + sum a_i^2 * 2^(128 i). Doubling on the CF
    # chain, squares on the OF chain. Low words go back to t, high words stay
    # in w[0..7] for the reduction.
    w = list(WIN)
    L.append("xorl %eax, %eax")
    for i in range(N):
        L.append("movq %d(%%rsi), %%rdx" % (8 * i))
        L.append("mulx %rdx, %rax, %rcx")
        for half, sq in ((0, "%rax"), (1, "%rcx")):
            k = 2 * i + half
            x = w[k % 8] if k >= 8 else w[half]
            if k == 0 or k == 15:
                L.append("movl $0, %s" % r32(x))
            else:
                L.append("movq %d(%%[t]), %s" % (8 * k, x))
            L.append("adcx %s, %s" % (x, x))
            L.append("adox %s, %s" % (sq, x))
            if k < 8:
                L.append("movq %s, %d(%%[t])" % (x, 8 * k))
    asm_reduce(L, w)
    emit_lines(o, L)
    o.append('        : "+S"(ap)')
    o.append('        : [t] "r"(t), [rp] "m"(r)')
    o.append('        : "rax", "rcx", "rdx", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "cc", "memory");')
    o.append("}")
    o.append("")


def x86_kernel(o, name, args, L, outs, ins, clobber, pre=(), post=()):
    """Emit one x86-64 kernel. As on AArch64 (ARM_KERNELS), exact memory
    operands replace volatile and a "memory" clobber, so the compiler may
    keep other values in registers and overlap neighbouring operations.
    Every kernel reads its inputs before it stores r, so r may alias them.
    Unoptimized, GCC gives each memory operand its own address register
    and runs out, so without __OPTIMIZE__ the kernel is volatile with a
    "memory" clobber instead. outs and ins are lists; memory operands are
    the entries with an "m" constraint."""
    def regs(xs):
        return [x for x in xs if not re.match(r'^"[=+]?m"', x)]
    o.append("SECP256K1_INLINE static void %s(%s) {" % (name, args))
    o.extend("    " + x for x in pre)
    o.append("#ifdef __OPTIMIZE__")
    o.append("    __asm__(")
    o.append("#else")
    o.append("    __asm__ __volatile__(")
    o.append("#endif")
    emit_lines2(o, L)
    cl = ", ".join('"%s"' % r for r in clobber)
    o.append("#ifdef __OPTIMIZE__")
    o.append("        : %s" % ", ".join(outs))
    o.append("        : %s" % ", ".join(ins))
    o.append("        : %s, \"cc\");" % cl)
    o.append("#else")
    o.append("        : %s" % ", ".join(regs(outs)))
    o.append("        : %s" % ", ".join(regs(ins)))
    o.append("        : %s, \"cc\", \"memory\");" % cl)
    o.append("#endif")
    o.extend("    " + x for x in post)
    o.append("}")
    o.append("")


def x86_load(L, W, ptr):
    for k in range(N):
        L.append("movq %d(%%[%s]), %s" % (8 * k, ptr, W[k]))


def x86_store(L, W, ptr="r"):
    for k in range(N):
        L.append("movq %s, %d(%%[%s])" % (W[k], 8 * k, ptr))


WREGS = ["r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]


def x86_mul_int_body(L, W):
    """W = r * k (k in rdx, small): mulx row, top word below 2^6, fold
    top*2C at word 0. Uses rax, rcx."""
    L.append("xorl %eax, %eax")
    L.append("mulx 0(%%[r]), %s, %s" % (W[0], W[1]))
    for j in range(1, N):
        nxt = W[j + 1] if j + 1 < N else "%rcx"
        L.append("mulx %d(%%[r]), %%rax, %s" % (8 * j, nxt))
        L.append("adcx %%rax, %s" % W[j])
    L.append("movl $0, %eax")
    L.append("adcx %rax, %rcx")
    L.append("imulq $0x%x, %%rcx, %%rcx" % TWO_C)  # top * 2C < 2^35
    x86_fold(L, W, "%rcx", "%rcx", "$0x%x" % TWO_C)


def x86_half_body(L, W, p0="%rcx", mask="%rax", ptop="%rdx"):
    """W = W / 2: add p if odd (into a 513-bit value), then shift right."""
    P = [(2**511 - C) >> (64 * k) & (2**64 - 1) for k in range(N)]
    L.append("movq %s, %s" % (W[0], mask))
    L.append("andl $1, %s" % (mask.replace("%r", "%e")))
    L.append("negq %s" % mask)  # all ones if odd
    # p = [p0, ~0 x 6, 2^63 - 1]: add (p & mask) word by word.
    L.append("movq %s, %s" % (mask, ptop))
    L.append("shrq $1, %s" % ptop)
    L.append("movq $0x%x, %s" % (P[0], p0))
    L.append("andq %s, %s" % (mask, p0))
    L.append("addq %s, %s" % (p0, W[0]))
    for k in range(1, N - 1):
        L.append("adcq %s, %s" % (mask, W[k]))
    L.append("adcq %s, %s" % (ptop, W[N - 1]))
    L.append("sbbq %s, %s" % (p0, p0))  # all ones if the sum carried out
    for k in range(N - 1):
        L.append("shrdq $1, %s, %s" % (W[k + 1], W[k]))
    L.append("shrdq $1, %s, %s" % (p0, W[N - 1]))


def emit_small_asm(o):
    """add, sub, sub2, negate, mul_int, half and 3/2 as straight adc/sbb
    chains. Same arithmetic as the AArch64 kernels."""
    W = WIN
    C2 = "$0x%x" % TWO_C
    RW, RA, RB = '"=m"(*%sr)' % W8, '"m"(*%sa)' % CW8, '"m"(*%sb)' % CW8
    RRW = '"+m"(*%sr)' % W8

    # r += a
    L = []
    x86_load(L, W, "r")
    L.append("addq 0(%%[a]), %s" % W[0])
    for k in range(1, N):
        L.append("adcq %d(%%[a]), %s" % (8 * k, W[k]))
    L.append("sbbq %rax, %rax")
    L.append("andq %s, %%rax" % C2)
    x86_fold(L, W, "%rax", "%rax", C2)
    x86_store(L, W)
    x86_kernel(o, "bk_fe8_add_asm", "uint64_t *r, const uint64_t *a", L, [RRW],
               ['[r] "r"(r)', '[a] "r"(a)', RA], ["rax"] + WREGS)

    # r = -a: ~a - (2C - 1); a borrow means +2^512 = +2C, so take 2C from word 0.
    L = []
    for k in range(N):
        L.append("movq %d(%%[a]), %s" % (8 * k, W[k]))
        L.append("notq %s" % W[k])
    L.append("subq $0x%x, %s" % (TWO_C - 1, W[0]))
    for k in range(1, N):
        L.append("sbbq $0, %s" % W[k])
    L.append("sbbq %rax, %rax")
    L.append("andq %s, %%rax" % C2)
    L.append("subq %%rax, %s" % W[0])
    x86_store(L, W)
    x86_kernel(o, "bk_fe8_negate_asm", "uint64_t *r, const uint64_t *a", L, [RW],
               ['[r] "r"(r)', '[a] "r"(a)', RA], ["rax"] + WREGS)

    # r = a - b; a borrow means the result gained 2^512 = 2C, so take 2C
    # from word 0 (rarely borrowing through, out of line).
    L = []
    x86_load(L, W, "a")
    L.append("subq 0(%%[b]), %s" % W[0])
    for k in range(1, N):
        L.append("sbbq %d(%%[b]), %s" % (8 * k, W[k]))
    L.append("sbbq %rax, %rax")
    L.append("andq %s, %%rax" % C2)
    x86_fold(L, W, "%rax", "%rax", C2, sub=True)
    x86_store(L, W)
    x86_kernel(o, "bk_fe8_sub_asm", "uint64_t *r, const uint64_t *a, const uint64_t *b", L, [RW],
               ['[r] "r"(r)', '[a] "r"(a)', '[b] "r"(b)', RA, RB], ["rax"] + WREGS)

    # r = a - 2b: subtract b twice, count the borrows k (each a 2^512 = 2C
    # wrap), take k*2C from word 0.
    L = []
    x86_load(L, W, "a")
    L.append("xorl %eax, %eax")
    L.append("xorl %ecx, %ecx")
    for rep in range(2):
        L.append("subq 0(%%[b]), %s" % W[0])
        for k in range(1, N):
            L.append("sbbq %d(%%[b]), %s" % (8 * k, W[k]))
        L.append("sbbq $0, %s" % ("%rax" if rep == 0 else "%rcx"))
    L.append("addq %rcx, %rax")
    L.append("negq %rax")
    L.append("imulq %s, %%rax, %%rax" % C2)
    x86_fold(L, W, "%rax", "%rax", C2, sub=True)
    x86_store(L, W)
    x86_kernel(o, "bk_fe8_sub2_asm", "uint64_t *r, const uint64_t *a, const uint64_t *b", L, [RW],
               ['[r] "r"(r)', '[a] "r"(a)', '[b] "r"(b)', RA, RB], ["rax", "rcx"] + WREGS)

    # r *= k (k small)
    L = []
    x86_mul_int_body(L, W)
    x86_store(L, W)
    x86_kernel(o, "bk_fe8_mul_int_asm", "uint64_t *r, uint64_t k", L, ['"+d"(k)', RRW],
               ['[r] "r"(r)'], ["rax", "rcx"] + WREGS)

    # r /= 2
    L = []
    x86_load(L, W, "r")
    x86_half_body(L, W)
    x86_store(L, W)
    x86_kernel(o, "bk_fe8_half_asm", "uint64_t *r", L, [RRW], ['[r] "r"(r)'], ["rax", "rcx", "rdx"] + WREGS)

    # r = 3r/2: mul_int by 3 and half, without the store between.
    L = []
    x86_mul_int_body(L, W)
    x86_half_body(L, W)
    x86_store(L, W)
    x86_kernel(o, "bk_fe8_mul3half_asm", "uint64_t *r", L, ['"+d"(k)', RRW], ['[r] "r"(r)'],
               ["rax", "rcx"] + WREGS, pre=["uint64_t k = 3;"])


def emit_lines2(o, L):
    for ln in L:
        ln = re.sub(r"%%\[(\w+)\]", r"%[\1]", ln.replace("%", "%%"))
        o.append('        "%s\\n"' % ln)


# --- AArch64: mul/umulh product scanning, adds/adcs chains -------------------
#
# 24 work registers (x4-x17, x19-x28; x18 is reserved on Apple platforms).
# Pointer operands get x0-x3. The kernels are lists of instructions, emitted
# as inline asm and also run by sim_arm64() below against Python integers.

A_REGS = ["x%d" % i for i in range(4, 12)]
B_REGS = ["x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20"]
ACC0 = ["x21", "x22", "x23"]
LO_R, HI_R = "x24", "x25"
ARM_CLOBBER = ", ".join('"%s"' % r for r in A_REGS + B_REGS + ACC0 + [LO_R, HI_R]) + ', "cc", "memory"'


def arm_const(reg, v):
    out = ["movz %s, #0x%x" % (reg, v & 0xffff)]
    for sh in (16, 32, 48):
        if (v >> sh) & 0xffff:
            out.append("movk %s, #0x%x, lsl #%d" % (reg, (v >> sh) & 0xffff, sh))
    return out


def arm_columns(L, pairs_of, out_word):
    """Product scanning: pairs_of(k) gives [(x, y, times)] for column k, and
    out_word(k, reg) places the finished column word."""
    acc = list(ACC0)
    for r in acc:
        L.append("mov %s, xzr" % r)
    for k in range(2 * N - 1):
        for x, y, times in pairs_of(k):
            L.append("mul %s, %s, %s" % (LO_R, x, y))
            L.append("umulh %s, %s, %s" % (HI_R, x, y))
            for _ in range(times):
                L.append("adds %s, %s, %s" % (acc[0], acc[0], LO_R))
                L.append("adcs %s, %s, %s" % (acc[1], acc[1], HI_R))
                L.append("adc %s, %s, xzr" % (acc[2], acc[2]))
        out_word(k, acc[0])
        acc = acc[1:] + acc[:1]
        L.append("mov %s, xzr" % acc[2])
    out_word(2 * N - 1, acc[0])


def arm_reduce(L, H):
    """Words 0..7 at [t], words 8..15 in registers H[0..7]; result to [r]."""
    C2 = B_REGS[0]
    R = B_REGS[1:] + ["x23"]
    top, tmp = "x21", "x22"
    L.extend(arm_const(C2, TWO_C))
    for j in range(N):  # R = low + lo(h * 2C)
        L.append("mul %s, %s, %s" % (LO_R, H[j], C2))
        L.append("ldr %s, [%%[t], #%d]" % (R[j], 8 * j))
        L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", R[j], R[j], LO_R))
    L.append("adc %s, xzr, xzr" % top)
    for j in range(N):  # R += hi(h * 2C) << 64
        L.append("umulh %s, %s, %s" % (HI_R, H[j], C2))
        if j < N - 1:
            L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", R[j + 1], R[j + 1], HI_R))
        else:
            L.append("adc %s, %s, %s" % (top, top, HI_R))
    # top < 2^28: fold top * 2C, then a carry out adds 2C to word 0 alone.
    L.append("mul %s, %s, %s" % (tmp, top, C2))
    L.append("adds %s, %s, %s" % (R[0], R[0], tmp))
    for j in range(1, N):
        L.append("adcs %s, %s, xzr" % (R[j], R[j]))
    L.append("csel %s, %s, xzr, cs" % (tmp, C2))
    L.append("add %s, %s, %s" % (R[0], R[0], tmp))
    for j in range(0, N, 2):
        L.append("stp %s, %s, [%%[r], #%d]" % (R[j], R[j + 1], 8 * j))


def arm_load(L, regs, ptr):
    for j in range(0, N, 2):
        L.append("ldp %s, %s, [%%[%s], #%d]" % (regs[j], regs[j + 1], ptr, 8 * j))


def arm_mul():
    L = []
    arm_load(L, A_REGS, "a")
    arm_load(L, B_REGS, "b")
    def pairs(k):
        return [(A_REGS[i], B_REGS[k - i], 1) for i in range(max(0, k - N + 1), min(k, N - 1) + 1)]
    def out(k, reg):
        if k < N:
            L.append("str %s, [%%[t], #%d]" % (reg, 8 * k))
        else:  # a[k-8] is no longer needed by any later column
            L.append("mov %s, %s" % (A_REGS[k - N], reg))
    arm_columns(L, pairs, out)
    arm_reduce(L, A_REGS)
    return L


def arm_sqr():
    L = []
    arm_load(L, A_REGS, "a")
    def pairs(k):
        out = []
        for i in range(max(0, k - N + 1), min(k, N - 1) + 1):
            j = k - i
            if i < j:
                out.append((A_REGS[i], A_REGS[j], 2))
            elif i == j:
                out.append((A_REGS[i], A_REGS[i], 1))
        return out
    def out(k, reg):
        if k < N:
            L.append("str %s, [%%[t], #%d]" % (reg, 8 * k))
        else:
            L.append("mov %s, %s" % (A_REGS[k - N], reg))
    arm_columns(L, pairs, out)
    arm_reduce(L, A_REGS)
    return L


# --- AArch64 mul and sqr: operand scanning (rows) -----------------------------
#
# Measured on Neoverse-N2/V3 and Apple M1 (bk/lab), rows beat product
# scanning by 25-45%: each product costs 2 multiplies and about 2.2 flag
# operations instead of 3, and a row's 16 multiplies are independent.

ARM_WORK = ["x%d" % i for i in range(4, 18)] + ["x%d" % i for i in range(19, 29)] + ["x30"]
ARM_ROWS_CLOBBER = ", ".join('"%s"' % r for r in ARM_WORK) + ', "cc", "memory"'
WORK = ARM_WORK


class Pool:
    def __init__(self, regs):
        self.free = list(regs)

    def get(self):
        return self.free.pop(0)

    def put(self, r):
        assert r not in self.free
        self.free.append(r)



def ld(L, reg, ptr, i):
    L.append("ldr %s, [%%[%s], #%d]" % (reg, ptr, 8 * i))


def st(L, reg, ptr, i):
    L.append("str %s, [%%[%s], #%d]" % (reg, ptr, 8 * i))


def reduce_regs(L, H, low_ptr, low_off, pool, R=None, store=True):
    """Words 0..7 at [low_ptr + low_off], words 8..15 in registers H; r =
    the 512-bit fold, into registers R (from the pool unless given), then
    stored to [r] unless store is False."""
    if R is not None:
        pool.free = [x for x in pool.free if x not in R]
    C2 = pool.get()
    R = R or [pool.get() for _ in range(N)]
    top, tmp, lo, hi = pool.get(), pool.get(), pool.get(), pool.get()
    L.extend(arm_const(C2, TWO_C))
    for j in range(N):
        L.append("mul %s, %s, %s" % (lo, H[j], C2))
        ld(L, R[j], low_ptr, low_off + j)
        L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", R[j], R[j], lo))
    L.append("adc %s, xzr, xzr" % top)
    for j in range(N):
        L.append("umulh %s, %s, %s" % (hi, H[j], C2))
        if j < N - 1:
            L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", R[j + 1], R[j + 1], hi))
        else:
            L.append("adc %s, %s, %s" % (top, top, hi))
    L.append("mul %s, %s, %s" % (tmp, top, C2))
    arm_fold_store(L, R, tmp, C2, top, store)


def reduce_regs_madd(L, H, low_ptr, low_off, pool):
    """reduce_regs with one carry chain instead of two.

    Column j of H*2C is lo(H_j*2C) + hi(H_{j-1}*2C), formed without flags
    by madd. It wraps only when the sum passes 2^64, and then the wrapped
    s_j is below hi(H_{j-1}*2C) < 2C < 2^27, so s_j >> 27 == 0 flags every
    wrap (and, rarely, a harmless non-wrap). Flagged columns branch to the
    exact two-chain reduce_regs; H is still intact there."""
    free0 = list(pool.free)
    C2 = pool.get()
    S = [pool.get() for _ in range(N)]
    u, chk, top, ldr = pool.get(), pool.get(), pool.get(), pool.get()
    L.extend(arm_const(C2, TWO_C))
    L.append("mul %s, %s, %s" % (S[0], H[0], C2))
    for j in range(1, N):
        L.append("umulh %s, %s, %s" % (u, H[j - 1], C2))
        L.append("madd %s, %s, %s, %s" % (S[j], H[j], C2, u))
        L.append("lsr %s, %s, #27" % (chk, S[j]))
        L.append("cbz %s, 9f" % chk)
    L.append("umulh %s, %s, %s" % (top, H[N - 1], C2))
    for j in range(N):
        ld(L, ldr, low_ptr, low_off + j)
        L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", S[j], S[j], ldr))
    L.append("adc %s, %s, xzr" % (top, top))
    L.append("mul %s, %s, %s" % (u, top, C2))
    arm_fold_store(L, S, u, C2, top)
    L.append("b 8f")
    L.append("9:")
    reduce_regs(L, H, low_ptr, low_off, Pool(free0))
    L.append("8:")


def check_reduce(variant, trials=400):
    """Directed check of a reduce_regs-shaped routine: H words chosen so that
    lo(H_j*2C) sits just below 2^64 and the madd columns wrap."""
    rng = random.Random(7)
    Hr = ["x%d" % i for i in (4, 5, 6, 7, 8, 9, 10, 11)]
    pool = [r for r in WORK if r not in Hr]
    prog = []
    arm_load(prog, Hr, "h")
    variant(prog, Hr, "t", 0, Pool(pool))
    for t in range(trials):
        h = [rng.getrandbits(64) for _ in range(N)]
        if t % 2:
            for j in range(1, N):
                if rng.random() < 0.5:
                    m = rng.randrange(1, TWO_C)
                    h[j] = (m * 2**64 - 1) // TWO_C
                    h[j - 1] = M64 - rng.getrandbits(8)
        low = [rng.getrandbits(64) for _ in range(N)]
        mem = {"h": list(h), "t": list(low), "r": [0] * N}
        sim_arm64(prog, mem, {x: x for x in mem})
        want = (sum(w << (64 * i) for i, w in enumerate(low)) + (sum(w << (64 * i) for i, w in enumerate(h)) << 512)) % (2**511 - C)
        got = sum(w << (64 * i) for i, w in enumerate(mem["r"]))
        assert got < 2**512 and (got - want) % (2**511 - C) == 0, (variant.__name__, t)
    return prog



def arm_rows_mul(reduce=None):
    L = []
    Y = ["x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20"]
    arm_load(L, Y, "b")
    pool = Pool(["x%d" % i for i in range(4, 12)] + ["x21", "x22", "x23", "x26", "x27", "x28"])
    tmp = "x24"
    w = {}
    for i in range(N):
        ai = pool.get()
        ld(L, ai, "a", i)
        if i == 0:
            for j in range(N):
                w[j] = pool.get()
                L.append("mul %s, %s, %s" % (w[j], ai, Y[j]))
        else:
            for j in range(N):
                L.append("mul %s, %s, %s" % (tmp, ai, Y[j]))
                L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", w[i + j], w[i + j], tmp))
            w[i + N] = pool.get()
            L.append("cset %s, cs" % w[i + N])
        for j in range(N - 1):
            L.append("umulh %s, %s, %s" % (tmp, ai, Y[j]))
            L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", w[i + 1 + j], w[i + 1 + j], tmp))
        L.append("umulh %s, %s, %s" % (tmp, ai, Y[N - 1]))
        if i == 0:
            w[N] = pool.get()
            L.append("adc %s, %s, xzr" % (w[N], tmp))
        else:
            L.append("adc %s, %s, %s" % (w[i + N], w[i + N], tmp))
        pool.put(ai)
        # Low word i is final: park it in r[i]. a[i] is already read and b
        # is in registers, so this is safe when r aliases a or b.
        st(L, w[i], "r", i)
        pool.put(w[i])
    H = [w[k] for k in range(N, 2 * N)]
    pool2 = Pool([r for r in WORK if r not in H])
    (reduce or reduce_regs)(L, H, "r", 0, pool2)
    return L



def arm_rows_mul_hb(batch=4):
    """rows mul, but each row's high products are issued `batch` at a time
    into distinct registers ahead of the carry chain that consumes them
    (lab variant: N2 measured umulh -> adcs at 1.72 cycles per pair)."""
    L = []
    Y = ["x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20"]
    arm_load(L, Y, "b")
    pool = Pool(["x%d" % i for i in range(4, 12)] + ["x21", "x22", "x23", "x26", "x27", "x28"])
    HB = ["x24", "x25", "x30"] + [pool.free.pop() for _ in range(batch - 3)]
    tmp = "x24"
    w = {}
    for i in range(N):
        ai = pool.get()
        ld(L, ai, "a", i)
        if i == 0:
            for j in range(N):
                w[j] = pool.get()
                L.append("mul %s, %s, %s" % (w[j], ai, Y[j]))
        else:
            for j in range(N):
                L.append("mul %s, %s, %s" % (tmp, ai, Y[j]))
                L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", w[i + j], w[i + j], tmp))
            w[i + N] = pool.get()
            L.append("cset %s, cs" % w[i + N])
        for j0 in range(0, N, batch):
            js = list(range(j0, min(N, j0 + batch)))
            for n, j in enumerate(js):
                L.append("umulh %s, %s, %s" % (HB[n], ai, Y[j]))
            for n, j in enumerate(js):
                if j < N - 1:
                    L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", w[i + 1 + j], w[i + 1 + j], HB[n]))
                elif i == 0:
                    w[N] = pool.get()
                    L.append("adc %s, %s, xzr" % (w[N], HB[n]))
                else:
                    L.append("adc %s, %s, %s" % (w[i + N], w[i + N], HB[n]))
        pool.put(ai)
        st(L, w[i], "t", i)
        pool.put(w[i])
    H = [w[k] for k in range(N, 2 * N)]
    pool2 = Pool([r for r in WORK if r not in H])
    reduce_regs(L, H, "t", 0, pool2)
    return L


def arm_rows_sqr(reduce=None, loop=False):
    """r = a^2. With loop, r = a^(2^n): a is loaded once, each square's
    reduction folds straight back into the registers that held a, and r is
    stored once (repeated squaring in sqrt and inversion chains)."""
    L = []
    A = ["x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20"]
    arm_load(L, A, "a")
    if loop:
        L.append("9:")
    pool = Pool(["x%d" % i for i in range(4, 12)] + ["x21", "x22", "x23", "x26", "x27", "x28", "x30"])
    R = type("Rows", (), {})()
    R.w = {}
    lo, hi = "x24", "x25"
    # Cross products a_i a_j (i < j), row by row. Each value is computed
    # just before the add that uses it; renaming makes lo/hi reuse free.
    # Row 0 lands in empty words: lo products go straight into w[1..7], and
    # the hi chain ends in w[8] with an adc that cannot carry out.
    for j in range(1, N):
        R.w[j] = pool.get()
        L.append("mul %s, %s, %s" % (R.w[j], A[0], A[j]))
    for j in range(1, N):
        L.append("umulh %s, %s, %s" % (hi, A[0], A[j]))
        if j < N - 1:
            L.append("%s %s, %s, %s" % ("adds" if j == 1 else "adcs", R.w[j + 1], R.w[j + 1], hi))
        else:
            R.w[N] = pool.get()
            L.append("adc %s, %s, xzr" % (R.w[N], hi))
    for i in range(1, N - 1):
        js = list(range(i + 1, N))
        # chain 1: lo words into w[i+j]
        k0 = i + js[0]
        first = True
        for n, j in enumerate(js):
            L.append("mul %s, %s, %s" % (lo, A[i], A[j]))
            k = i + j
            if k not in R.w:
                R.w[k] = pool.get()
                L.append(("adds %s, %s, xzr" if first else "adcs %s, %s, xzr") % (R.w[k], lo))
            else:
                L.append("%s %s, %s, %s" % ("adds" if first else "adcs", R.w[k], R.w[k], lo))
            first = False
        k = i + N
        if k in R.w:
            L.append("adc %s, %s, xzr" % (R.w[k], R.w[k]))
        else:
            R.w[k] = pool.get()
            L.append("cset %s, cs" % R.w[k])
        # chain 2: hi words into w[i+j+1]
        first = True
        for n, j in enumerate(js):
            L.append("umulh %s, %s, %s" % (hi, A[i], A[j]))
            k = i + j + 1
            if k not in R.w:
                R.w[k] = pool.get()
                L.append(("adds %s, %s, xzr" if first else "adcs %s, %s, xzr") % (R.w[k], hi))
            else:
                L.append("%s %s, %s, %s" % ("adds" if first else "adcs", R.w[k], R.w[k], hi))
            first = False
        k = i + N + 1
        if k <= 2 * N - 1:
            if k in R.w:
                L.append("adc %s, %s, xzr" % (R.w[k], R.w[k]))
            else:
                R.w[k] = pool.get()
                L.append("cset %s, cs" % R.w[k])
    # w[1..14] hold the cross sum (w[15] may hold 0). Double it with extr,
    # from the top down, into w'[1..15]; then add the squares.
    w = R.w
    if 15 in w:
        L.append("extr %s, %s, %s, #63" % (w[15], w[15], w[14]))
    else:
        w[15] = pool.get()
        L.append("lsr %s, %s, #63" % (w[15], w[14]))
    for k in range(14, 1, -1):
        L.append("extr %s, %s, %s, #63" % (w[k], w[k], w[k - 1]))
    L.append("lsl %s, %s, #1" % (w[1], w[1]))
    # squares: a_i^2 -> (lo at 2i, hi at 2i+1), one chain over 16 words
    for i in range(N):
        L.append("mul %s, %s, %s" % (lo, A[i], A[i]))
        L.append("umulh %s, %s, %s" % (hi, A[i], A[i]))
        if i == 0:
            st(L, lo, "r", 0)  # a is in registers: r may alias it
            L.append("adds %s, %s, %s" % (w[1], w[1], hi))
        else:
            L.append("adcs %s, %s, %s" % (w[2 * i], w[2 * i], lo))
            L.append("adcs %s, %s, %s" % (w[2 * i + 1], w[2 * i + 1], hi))
    for k in range(1, N):
        st(L, w[k], "r", k)
    H = [w[k] for k in range(N, 2 * N)]
    pool2 = Pool([r for r in WORK if r not in H])
    if loop:
        reduce_regs(L, H, "r", 0, pool2, R=A, store=False)
        L.append("sub %[n], %[n], #1")
        L.append("cbnz %[n], 9b")
        for j in range(0, N, 2):
            L.append("stp %s, %s, [%%[r], #%d]" % (A[j], A[j + 1], 8 * j))
        return L
    (reduce or reduce_regs)(L, H, "r", 0, pool2)
    return L


def arm_fold_store(L, R, addend, C2, tmp, store=True):
    """R (8 registers) += addend at word 0, then store R to [r].

    A carry out of word 0 is rare (addend < 2^55, so at most ~2^-9 of the
    time), so it branches to an out-of-line ripple: the usual path has one
    adds instead of eight flag operations. A carry out of the ripple wraps
    to 2C at word 0, which then cannot carry. The inputs are public, so the
    data-dependent branch leaks nothing secret."""
    L.append("adds %s, %s, %s" % (R[0], R[0], addend))
    L.append("b.cs 1f")
    L.append("2:")
    if store:
        for j in range(0, N, 2):
            L.append("stp %s, %s, [%%[r], #%d]" % (R[j], R[j + 1], 8 * j))
    L.append("b 3f")
    L.append("1:")
    L.append("adds %s, %s, #1" % (R[1], R[1]))
    for j in range(2, N):
        L.append("adcs %s, %s, xzr" % (R[j], R[j]))
    L.append("csel %s, %s, xzr, cs" % (tmp, C2))
    L.append("add %s, %s, %s" % (R[0], R[0], tmp))
    L.append("b 2b")
    L.append("3:")


def arm_add():
    """r += a. a streams through two registers, so the kernel uses 13."""
    L, R = [], A_REGS
    X = ["x12", "x13"]
    C2, tmp = "x14", "x15"
    arm_load(L, R, "r")
    L.extend(arm_const(C2, TWO_C))
    for j in range(N):
        if j % 2 == 0:
            L.append("ldp %s, %s, [%%[a], #%d]" % (X[0], X[1], 8 * j))
        L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", R[j], R[j], X[j % 2]))
    L.append("csel %s, %s, xzr, cs" % (tmp, C2))
    arm_fold_store(L, R, tmp, C2, "x16")
    return L


def arm_fold_sub_store(L, R, sub, C2, tmp):
    """R -= sub at word 0 (sub is 0 or 2C), then store R to [r]. A borrow
    out of word 0 is rare (~2^-37), so it branches to an out-of-line ripple;
    a borrow out of the ripple wrapped by 2^512 = 2C, so take 2C once more
    from word 0, which then cannot borrow."""
    L.append("subs %s, %s, %s" % (R[0], R[0], sub))
    L.append("b.cc 1f")
    L.append("2:")
    for j in range(0, N, 2):
        L.append("stp %s, %s, [%%[r], #%d]" % (R[j], R[j + 1], 8 * j))
    L.append("b 3f")
    L.append("1:")
    L.append("subs %s, %s, #1" % (R[1], R[1]))
    for j in range(2, N):
        L.append("sbcs %s, %s, xzr" % (R[j], R[j]))
    L.append("csel %s, %s, xzr, cc" % (tmp, C2))
    L.append("sub %s, %s, %s" % (R[0], R[0], tmp))
    L.append("b 2b")
    L.append("3:")


def arm_sub():
    """r = a - b. A borrow out of the chain means the result gained 2^512,
    which is 2C mod p, so 2C comes off word 0. b streams through two
    registers."""
    L, R = [], A_REGS
    X = ["x12", "x13"]
    C2, tmp = "x14", "x15"
    arm_load(L, R, "a")
    L.extend(arm_const(C2, TWO_C))
    for j in range(N):
        if j % 2 == 0:
            L.append("ldp %s, %s, [%%[b], #%d]" % (X[0], X[1], 8 * j))
        L.append("%s %s, %s, %s" % ("subs" if j == 0 else "sbcs", R[j], R[j], X[j % 2]))
    L.append("csel %s, %s, xzr, cc" % (tmp, C2))
    arm_fold_sub_store(L, R, tmp, C2, "x16")
    return L


def arm_sub2():
    """r = a - 2b. 2b is formed with extr (no flags) as eight words plus a top
    bit; k = that top bit plus the chain's borrow counts the 2^512 = 2C
    wraps, so k*2C (k <= 2) comes off word 0, branching out of line on the
    rare borrow there."""
    L, R = [], A_REGS
    B = ["x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20"]
    C2, k, d = "x21", "x22", "x23"
    arm_load(L, R, "a")
    arm_load(L, B, "b")
    L.extend(arm_const(C2, TWO_C))
    L.append("lsr %s, %s, #63" % (k, B[N - 1]))
    for j in range(N - 1, 0, -1):
        L.append("extr %s, %s, %s, #63" % (B[j], B[j], B[j - 1]))
    L.append("lsl %s, %s, #1" % (B[0], B[0]))
    for j in range(N):
        L.append("%s %s, %s, %s" % ("subs" if j == 0 else "sbcs", R[j], R[j], B[j]))
    L.append("cinc %s, %s, cc" % (k, k))
    L.append("mul %s, %s, %s" % (d, k, C2))
    arm_fold_sub_store(L, R, d, C2, "x24")
    return L


def arm_negate():
    L, R = [], A_REGS
    C2m1, C2, tmp = "x21", "x22", "x23"
    arm_load(L, R, "a")
    L.extend(arm_const(C2m1, TWO_C - 1))
    L.append("add %s, %s, #1" % (C2, C2m1))
    for j in range(N):
        L.append("mvn %s, %s" % (R[j], R[j]))
    L.append("subs %s, %s, %s" % (R[0], R[0], C2m1))
    for j in range(1, N):
        L.append("sbcs %s, %s, xzr" % (R[j], R[j]))
    L.append("csel %s, %s, xzr, cc" % (tmp, C2))  # carry clear = borrow
    L.append("sub %s, %s, %s" % (R[0], R[0], tmp))
    for j in range(0, N, 2):
        L.append("stp %s, %s, [%%[r], #%d]" % (R[j], R[j + 1], 8 * j))
    return L


def arm_mul_int():
    L, R, H = [], A_REGS, B_REGS
    C2, top, tmp = "x21", "x22", "x23"
    arm_load(L, R, "r")
    for j in range(N):
        L.append("umulh %s, %s, %%[k]" % (H[j], R[j]))
        L.append("mul %s, %s, %%[k]" % (R[j], R[j]))
    for j in range(1, N):
        L.append("%s %s, %s, %s" % ("adds" if j == 1 else "adcs", R[j], R[j], H[j - 1]))
    L.append("adc %s, %s, xzr" % (top, H[N - 1]))
    L.extend(arm_const(C2, TWO_C))
    L.append("mul %s, %s, %s" % (tmp, top, C2))
    arm_fold_store(L, R, tmp, C2, top)
    return L


def arm_half_store(L, R, mask, p0, ptop, cy):
    """R (below 2^512) / 2: add p if odd, into 513 bits, shift right; store."""
    L.append("and %s, %s, #1" % (mask, R[0]))
    L.append("neg %s, %s" % (mask, mask))
    L.extend(arm_const(p0, C))
    L.append("neg %s, %s" % (p0, p0))  # p word 0 = 2^64 - C
    L.append("and %s, %s, %s" % (p0, p0, mask))
    L.append("lsr %s, %s, #1" % (ptop, mask))  # p word 7 = 2^63 - 1
    L.append("adds %s, %s, %s" % (R[0], R[0], p0))
    for j in range(1, N - 1):
        L.append("adcs %s, %s, %s" % (R[j], R[j], mask))
    L.append("adcs %s, %s, %s" % (R[N - 1], R[N - 1], ptop))
    L.append("cset %s, cs" % cy)
    for j in range(N - 1):
        L.append("extr %s, %s, %s, #1" % (R[j], R[j + 1], R[j]))
    L.append("extr %s, %s, %s, #1" % (R[N - 1], cy, R[N - 1]))
    for j in range(0, N, 2):
        L.append("stp %s, %s, [%%[r], #%d]" % (R[j], R[j + 1], 8 * j))


def arm_half():
    L, R = [], A_REGS
    arm_load(L, R, "r")
    arm_half_store(L, R, "x21", "x22", "x23", "x24")
    return L


def arm_mul3half():
    """r = 3r/2 in one pass: r + 2r (2r by extr), fold the top (<= 2) times
    2C into word 0 (branching out of line on the rare carry there), then
    halve as arm_half does."""
    L, R, D = [], A_REGS, B_REGS
    C2, top, d = "x21", "x22", "x23"
    arm_load(L, R, "r")
    L.append("lsr %s, %s, #63" % (top, R[N - 1]))
    for j in range(N - 1, 0, -1):
        L.append("extr %s, %s, %s, #63" % (D[j], R[j], R[j - 1]))
    L.append("lsl %s, %s, #1" % (D[0], R[0]))
    for j in range(N):
        L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", R[j], R[j], D[j]))
    L.append("adc %s, %s, xzr" % (top, top))
    L.extend(arm_const(C2, TWO_C))
    L.append("mul %s, %s, %s" % (d, top, C2))
    L.append("adds %s, %s, %s" % (R[0], R[0], d))
    L.append("b.cs 1f")
    L.append("2:")
    arm_half_store(L, R, "x24", "x25", "x26", "x27")
    L.append("b 3f")
    L.append("1:")
    L.append("adds %s, %s, #1" % (R[1], R[1]))
    for j in range(2, N):
        L.append("adcs %s, %s, xzr" % (R[j], R[j]))
    L.append("csel %s, %s, xzr, cs" % (d, C2))
    L.append("add %s, %s, %s" % (R[0], R[0], d))
    L.append("b 2b")
    L.append("3:")
    return L


# (name, args, generator, address operands, memory outputs, memory inputs,
# needs t). The memory operands tell the compiler exactly what each kernel
# reads and writes, so the asm is not volatile and has no "memory" clobber:
# the compiler may keep other values in registers and overlap neighbouring
# field operations. Every kernel reads all of its inputs before it stores r,
# so r may alias an input.
# uint64_t[8], not a struct: an array of uint64_t aliases every uint64_t
# access, so type-based alias analysis cannot separate the asm's memory
# effect from the field code's reads (a struct type here miscompiled
# under GCC and clang on Linux). "Q" (one base register, no offset) rather
# than "m": with mul and sqr inlined, GCC otherwise wanted a second address
# register per operand, and the kernels leave too few. mul and sqr park
# the low half of the product in r instead of a scratch t for the same
# reason.
ARM_KERNELS = [
    ("bk_fe8_mul_asm", "uint64_t *r, const uint64_t *a, const uint64_t *b", arm_rows_mul,
     '[r] "r"(r), [a] "r"(a), [b] "r"(b)',
     '"=Q"(*%sr)' % W8, '"Q"(*%sa), "Q"(*%sb)' % (CW8, CW8), False),
    ("bk_fe8_sqr_asm", "uint64_t *r, const uint64_t *a", arm_rows_sqr,
     '[r] "r"(r), [a] "r"(a)',
     '"=Q"(*%sr)' % W8, '"Q"(*%sa)' % CW8, False),
    ("bk_fe8_sqr_n_asm", "uint64_t *r, const uint64_t *a, uint64_t n", lambda: arm_rows_sqr(loop=True),
     '[r] "r"(r), [a] "r"(a)',
     '[n] "+r"(n), "=Q"(*%sr)' % W8, '"Q"(*%sa)' % CW8, False),
    ("bk_fe8_add_asm", "uint64_t *r, const uint64_t *a", arm_add, '[r] "r"(r), [a] "r"(a)',
     '"+Q"(*%sr)' % W8, '"Q"(*%sa)' % CW8, False),
    ("bk_fe8_sub_asm", "uint64_t *r, const uint64_t *a, const uint64_t *b", arm_sub,
     '[r] "r"(r), [a] "r"(a), [b] "r"(b)',
     '"=Q"(*%sr)' % W8, '"Q"(*%sa), "Q"(*%sb)' % (CW8, CW8), False),
    ("bk_fe8_sub2_asm", "uint64_t *r, const uint64_t *a, const uint64_t *b", arm_sub2,
     '[r] "r"(r), [a] "r"(a), [b] "r"(b)',
     '"=Q"(*%sr)' % W8, '"Q"(*%sa), "Q"(*%sb)' % (CW8, CW8), False),
    ("bk_fe8_negate_asm", "uint64_t *r, const uint64_t *a", arm_negate, '[r] "r"(r), [a] "r"(a)',
     '"=Q"(*%sr)' % W8, '"Q"(*%sa)' % CW8, False),
    ("bk_fe8_mul_int_asm", "uint64_t *r, uint64_t k", arm_mul_int, '[r] "r"(r), [k] "r"(k)',
     '"+Q"(*%sr)' % W8, None, False),
    ("bk_fe8_half_asm", "uint64_t *r", arm_half, '[r] "r"(r)', '"+Q"(*%sr)' % W8, None, False),
    ("bk_fe8_mul3half_asm", "uint64_t *r", arm_mul3half, '[r] "r"(r)', '"+Q"(*%sr)' % W8, None, False),
]


def emit_arm64(o):
    for name, args, fn, operands, mem_out, mem_in, needs_t in ARM_KERNELS:
        # sqr_n stays a function: it runs once per long chain of squares.
        inline = {"bk_fe8_mul_asm": "BK_FE8_ALWAYS_INLINE", "bk_fe8_sqr_asm": "BK_FE8_ALWAYS_INLINE",
                  "bk_fe8_sqr_n_asm": "__attribute__((noinline))"}.get(name, "SECP256K1_INLINE")
        o.append("%s static void %s(%s) {" % (inline, name, args))
        if needs_t:
            o.append("    uint64_t t[8];")
        # Unoptimized, compilers give each "Q" operand its own address
        # register; with x18 and x29 reserved (Apple) sqr_n has only four
        # left. So without __OPTIMIZE__ the kernel is volatile with a
        # "memory" clobber and no memory operands (as on x86, x86_kernel).
        def regs(xs):
            return ", ".join(x for x in xs.split(", ") if x and not re.match(r'^"[=+]?Q"', x))
        o.append("#ifdef __OPTIMIZE__")
        o.append("    __asm__(")
        o.append("#else")
        o.append("    __asm__ __volatile__(")
        o.append("#endif")
        prog = fn()
        for ln in prog:
            o.append('        "%s\\n"' % ln)
        # Clobber exactly the registers the kernel writes or reads.
        used = sorted({r for ln in prog for r in re.findall(r"\bx(\d+)\b", ln)}, key=int)
        cl = ", ".join('"x%s"' % r for r in used)
        o.append("#ifdef __OPTIMIZE__")
        o.append("        : %s" % mem_out)
        o.append("        : %s" % (operands + (", " + mem_in if mem_in else "")))
        o.append("        : %s, \"cc\");" % cl)
        o.append("#else")
        o.append("        : %s" % regs(mem_out))
        o.append("        : %s" % regs(operands))
        o.append("        : %s, \"cc\", \"memory\");" % cl)
        o.append("#endif")
        o.append("}")
        o.append("")


# --- A small AArch64 simulator for the instructions above -------------------

M64 = (1 << 64) - 1


SIM_TAKEN = {}


def _undef(ln):
    raise AssertionError("branch on undefined flags: " + ln)


def sim_arm64(prog, mem, ptrs, k=None):
    """Runs prog. mem: dict name -> list of words; ptrs: operand -> name."""
    import re
    reg = {"xzr": 0, "%[n]": k}
    c = None  # flags are undefined on entry: reading them first is a bug
    def val(x):
        x = x.strip()
        if x == "%[k]":
            return k
        if x.startswith("#"):
            return int(x[1:], 0)
        return reg[x] if x != "xzr" else 0
    def addr(m):
        mm = re.match(r"\[%\[(\w+)\], #(\d+)\]", m.strip())
        return ptrs[mm.group(1)], int(mm.group(2)) // 8
    labels = {}
    for i, ln in enumerate(prog):
        if re.fullmatch(r"\d+:", ln):
            labels.setdefault(ln[:-1], []).append(i)
    pc = 0
    while pc < len(prog):
        ln = prog[pc]
        pc += 1
        if re.fullmatch(r"\d+:", ln):
            continue
        op, rest = ln.split(" ", 1)
        if op in ("cbz", "cbnz"):
            rr, tgt = [x.strip() for x in rest.split(",")]
            if (reg[rr] == 0) == (op == "cbz"):
                n, d = tgt[:-1], tgt[-1]
                cands = labels[n]
                pc = (min(i for i in cands if i >= pc) if d == "f" else max(i for i in cands if i < pc)) + 1
                SIM_TAKEN[ln] = SIM_TAKEN.get(ln, 0) + 1
            continue
        if op in ("b", "b.cs", "b.cc"):
            take = op == "b" or (op == "b.cs") == bool(c if c is not None else _undef(ln))
            if take:
                n, d = rest[:-1], rest[-1]
                cands = labels[n]
                pc = (min(i for i in cands if i >= pc) if d == "f" else max(i for i in cands if i < pc)) + 1
                SIM_TAKEN[ln] = SIM_TAKEN.get(ln, 0) + 1
            continue
        if op in ("ldp", "stp"):
            r1, r2, m = re.match(r"(\w+), (\w+), (.*)", rest).groups()
            buf, i = addr(m)
            if op == "ldp":
                reg[r1], reg[r2] = mem[buf][i], mem[buf][i + 1]
            else:
                mem[buf][i], mem[buf][i + 1] = reg[r1], reg[r2]
            continue
        if op in ("ldr", "str"):
            r1, m = re.match(r"(\w+), (.*)", rest).groups()
            buf, i = addr(m)
            if op == "ldr":
                reg[r1] = mem[buf][i]
            else:
                mem[buf][i] = reg[r1]
            continue
        args = [x.strip() for x in rest.split(",")]
        d = args[0]
        if op == "movz":
            reg[d] = int(args[1][1:], 0)
        elif op == "movk":
            sh = int(args[2].split("#")[1])
            reg[d] = (reg[d] & ~(0xffff << sh) & M64) | (int(args[1][1:], 0) << sh)
        elif op == "mov":
            reg[d] = val(args[1])
        elif op == "mvn":
            reg[d] = ~val(args[1]) & M64
        elif op == "neg":
            reg[d] = -val(args[1]) & M64
        elif op == "mul":
            reg[d] = val(args[1]) * val(args[2]) & M64
        elif op == "madd":
            reg[args[0]] = (val(args[1]) * val(args[2]) + val(args[3])) & M64
        elif op == "umulh":
            reg[d] = val(args[1]) * val(args[2]) >> 64
        elif op in ("adds", "adcs", "adc", "add"):
            if op in ("adcs", "adc"):
                assert c is not None, "carry read before any flag write: " + ln
            s = val(args[1]) + val(args[2]) + (c if op in ("adcs", "adc") else 0)
            if op in ("adds", "adcs"):
                c = s >> 64
            reg[d] = s & M64
        elif op in ("subs", "sbcs", "sub"):
            if op == "sbcs":
                assert c is not None, "carry read before any flag write: " + ln
            s = val(args[1]) - val(args[2]) - ((1 - c) if op == "sbcs" else 0)
            if op in ("subs", "sbcs"):
                c = 1 if s >= 0 else 0
            reg[d] = s & M64
        elif op == "sbc":
            reg[d] = (val(args[1]) - val(args[2]) - (1 - c)) & M64
        elif op == "and":
            reg[d] = val(args[1]) & val(args[2])
        elif op == "eor":
            reg[d] = val(args[1]) ^ val(args[2])
        elif op == "orr":
            m2 = val(args[2])
            if len(args) == 4:  # shifted register: orr d, n, m, lsl #k
                m2 = (m2 << int(args[3].split("#")[1])) & M64
            reg[d] = val(args[1]) | m2
        elif op == "lsl":
            reg[d] = (val(args[1]) << val(args[2])) & M64
        elif op == "csetm":
            reg[d] = M64 if (c if args[1] == "cs" else 1 - c) else 0
        elif op == "lsr":
            reg[d] = val(args[1]) >> val(args[2])
        elif op == "cinc":
            if c is None:
                _undef(ln)
            cond = {"cs": c == 1, "cc": c == 0}[args[2]]
            reg[args[0]] = (val(args[1]) + (1 if cond else 0)) & M64
        elif op == "csel":
            reg[d] = val(args[1]) if (c if args[3] == "cs" else 1 - c) else val(args[2])
        elif op == "cset":
            reg[d] = c if args[1] == "cs" else 1 - c
        elif op == "extr":
            reg[d] = ((val(args[1]) << 64 | val(args[2])) >> val(args[3])) & M64
        else:
            raise ValueError(ln)
        if d == "xzr":
            reg["xzr"] = 0


def check_arm64(trials=3000):
    """The AArch64 kernels, simulated, against Python integers."""
    import random
    rng = random.Random(1)
    P = 2**511 - C
    edge = [0, 1, 1 << 63, M64]
    def rnd_val():
        return sum((rng.choice(edge) if rng.random() < 0.5 else rng.getrandbits(64)) << (64 * i) for i in range(N))
    def words(v):
        return [(v >> (64 * i)) & M64 for i in range(N)]
    def val(w):
        return sum(x << (64 * i) for i, x in enumerate(w))
    progs = {k[0]: k[2]() for k in ARM_KERNELS}
    slow = {}
    for t in range(trials):
        a, b = rnd_val(), rnd_val()
        if t % 7 == 0:
            a = 2**512 - 1
        if t % 11 == 0:
            b = 2**512 - 1
        if t % 13 == 0:  # second fold carries (see gen_testdata.sat_section)
            a, b = 2**512 - 1, -(-((t % 5 + 1) * 2**512) // (TWO_C - 1))
        k = rng.randrange(1, 33)
        cases = [
            ("bk_fe8_mul_asm", {"r": [0] * 8, "a": words(a), "b": words(b)}, a * b, None),
            ("bk_fe8_sqr_asm", {"r": [0] * 8, "a": words(a)}, a * a, None),
            ("bk_fe8_add_asm", {"r": words(a), "a": words(b)}, a + b, None),
            ("bk_fe8_negate_asm", {"r": [0] * 8, "a": words(a)}, -a, None),
            ("bk_fe8_sub_asm", {"r": [0] * 8, "a": words(a), "b": words(b)}, a - b, None),
            ("bk_fe8_sub_asm", {"r": [0] * 8, "a": words(b), "b": words(a)}, b - a, None),
            ("bk_fe8_sub2_asm", {"r": [0] * 8, "a": words(a), "b": words(b)}, a - 2 * b, None),
            ("bk_fe8_sub2_asm", {"r": [0] * 8, "a": words(b), "b": words(a)}, b - 2 * a, None),
            ("bk_fe8_mul_int_asm", {"r": words(a)}, a * k, k),
            ("bk_fe8_half_asm", {"r": words(a)}, a * pow(2, -1, P), None),
            ("bk_fe8_mul3half_asm", {"r": words(a)}, 3 * a * pow(2, -1, P), None),
            ("bk_fe8_sqr_n_asm", {"r": [0] * 8, "a": words(a)}, pow(a, 2 ** (t % 5 + 1), P), t % 5 + 1),
        ]
        for name, mem, want, kk in cases:
            before = SIM_TAKEN.get("b.cs 1f", 0) + SIM_TAKEN.get("b.cc 1f", 0)
            sim_arm64(progs[name], mem, {x: x for x in mem}, kk)
            slow[name] = slow.get(name, 0) + SIM_TAKEN.get("b.cs 1f", 0) + SIM_TAKEN.get("b.cc 1f", 0) - before
            got = val(mem["r"])
            assert got < 2**512 and (got - want) % P == 0, (name, hex(a), hex(b))
        # r aliasing an input (mul and sqr park partial products in r).
        for name, mem, ptrs, want, kk in [
                ("bk_fe8_mul_asm", {"a": words(a), "b": words(b)}, {"r": "a", "a": "a", "b": "b"}, a * b, None),
                ("bk_fe8_mul_asm", {"a": words(a), "b": words(b)}, {"r": "b", "a": "a", "b": "b"}, a * b, None),
                ("bk_fe8_mul_asm", {"a": words(a)}, {"r": "a", "a": "a", "b": "a"}, a * a, None),
                ("bk_fe8_sqr_asm", {"a": words(a)}, {"r": "a", "a": "a"}, a * a, None),
                ("bk_fe8_sqr_n_asm", {"a": words(a)}, {"r": "a", "a": "a"}, pow(a, 8, P), 3)]:
            sim_arm64(progs[name], mem, ptrs, kk)
            got = val(mem[ptrs["r"]])
            assert got < 2**512 and (got - want) % P == 0, (name, "aliased")
    for name, prog in progs.items():
        if "b.cs 1f" in prog or "b.cc 1f" in prog:
            assert slow.get(name, 0) > 0, "slow path never taken: " + name
    return trials


def main():
    o = ["/* Generated by bk/tools/gen_fe8x64.py. Do not edit. */",
         "#ifndef BK511_FE8X64_KERNEL_H",
         "#define BK511_FE8X64_KERNEL_H",
         "",
         "#include <stdint.h>",
         ""]
    emit_reduce(o)
    emit_mul_c(o)
    o.append("#ifdef BK_FE8_ASM")
    o.append("/* Kernels inlined at every call: out of line, each call saves and")
    o.append(" * restores the callee-saved registers they clobber (r12-r15, x19-x28),")
    o.append(" * and compilers judge the asm too large to inline on their own. */")
    o.append("#define BK_FE8_ALWAYS_INLINE __attribute__((always_inline)) SECP256K1_INLINE")
    o.append("#if defined(__x86_64__)")
    o.append("")
    emit_mul_asm(o)
    emit_sqr_asm(o)
    emit_small_asm(o)
    o.append("#elif defined(__aarch64__)")
    o.append("")
    emit_arm64(o)
    o.append("#else")
    o.append('#error "BK_FE8_ASM needs x86-64 or AArch64"')
    o.append("#endif")
    o.append("#endif")
    o.append("")
    o.append("#endif")
    with open(OUT, "w") as f:
        f.write("\n".join(o) + "\n")
    print("wrote", os.path.relpath(OUT))
    print("AArch64 kernels, simulated: %d trials match Python" % check_arm64())


if __name__ == "__main__":
    main()
