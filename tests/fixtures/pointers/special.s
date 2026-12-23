# SPDX-License-Identifier: Apache-2.0
# One function for each special symbol, which it takes the address of (special-lib.cpp defines them).
.macro user name, symbol
.globl \name
.type \name, @function
\name:
  movq \symbol@GOTPCREL(%rip), %rax
  ret
.size \name, . - \name
.endm
.text
user use_vtable, _ZTVN2ns1TE
user use_typeinfo, _ZTIN2ns1QE
user use_typeinfo_name, _ZTSN2ns1TE
user use_template_vtable, _ZTVN2ns1VIiEE
user use_guard, _ZGVZN2ns7counterEvE4kept
user use_static, _ZZN2ns7counterEvE4kept
user use_thunk, _ZThn16_N2ns1D1gEv
user use_abi_vtable, _ZTVN10__cxxabiv117__class_type_infoE
user use_new, _Znwm
user use_new_array, _Znam
user use_int, _ZN2ns1CcviEv
user use_long, _ZNK2ns1CcvmEv
user use_tagged, _ZN2ns1C6taggedB2v2Ev
.globl _start
.type _start, @function
_start:
  call use_vtable
  call use_typeinfo
  call use_typeinfo_name
  call use_template_vtable
  call use_guard
  call use_static
  call use_thunk
  call use_abi_vtable
  call use_new
  call use_new_array
  call use_int
  call use_long
  call use_tagged
  hlt
.size _start, . - _start
