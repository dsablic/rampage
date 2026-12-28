#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the inputs of the embedded Thumb signature set (rampage-builtin's scheme-3 Cortex-M library signatures).

Subcommands:
  fetch        download the pinned toolchains and source archives into WORK/dl, check their SHA-256 and unpack them
               into WORK/tc/<release> and WORK/src/<name>
  refs         link symbolized reference ELFs (WORK/refs/*.elf) from the training toolchains' newlib, newlib-nano,
               libm and libgcc archives, from Zephyr's picolibc, and from FreeRTOS, STM32F4 HAL/LL, Pico SDK, nrfx,
               MCUXpresso and picolibc sources compiled at several optimisation levels; `--config hooks` links the
               kernels with every application hook on (WORK/refs-hooks), which the operand tier and the call graph
               also train on
  compiler-rt  build LLVM compiler-rt builtins references with clang (--clang, default Homebrew llvm@22; LLVM's own
               22.1.8 release does as well)
  fixture      build the held-out firmware fixtures with a toolchain not used for training (14.3.rel1); with --eval,
               write their stripped twins, raw images and libid truth into tests/fixtures
  profiles     print the bundled index's build profiles (JSON) for signature_bundle_index
  dev          build the dev split (WORK/dev): the owned dev-app firmware with toolchains, options and a kernel
               configuration training does not use, each with a stripped twin and libid truth (`fetch --dev`
               first). Iterate on dev; the 14.3 fixtures are the final split
  negatives    build the negative references: Thumb builds of libraries no embedded signature covers (the
               flywheel corpus's LZ4, cJSON and tinyexpr; GCC 13.2, -Os and -O2) that the operand tier takes as
               tombstones (WORK/negatives); with --gate, the held-out negative gate instead (zlib and inih, which
               the tombstones never saw, built by GCC 12.2 at -O1 and -O3; WORK/negatives-gate), where any name
               is a false one

The whole regeneration (see docs/signature-corpus.md#embedded-firmware-set):

  python3 -I tools/embedded-signatures/build.py fetch
  python3 -I tools/embedded-signatures/build.py refs
  python3 -I tools/embedded-signatures/build.py compiler-rt
  target/debug/examples/embedded_signatures --output WORK/db.json --gzip WORK/db.json.gz \\
      WORK/refs/*.elf

Downloaded sources, toolchains and build outputs stay under WORK, never in the repository. Nothing that is built
is executed. Run with `python3 -I`.
"""

import argparse
import concurrent.futures
import hashlib
import itertools
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent

ARM_URL = "https://developer.arm.com/-/media/Files/downloads/gnu/{v}/binrel/arm-gnu-toolchain-{v}-darwin-arm64-arm-none-eabi.tar.xz"

# Arm published these releases for x86-64 macOS only; Rosetta runs them.
X86_64_URLS = {
    "10.3-2021.10": "https://developer.arm.com/-/media/Files/downloads/gnu-rm/10.3-2021.10/"
                    "gcc-arm-none-eabi-10.3-2021.10-mac.tar.bz2",
    "11.3.rel1": "https://developer.arm.com/-/media/Files/downloads/gnu/11.3.rel1/binrel/"
                 "arm-gnu-toolchain-11.3.rel1-darwin-x86_64-arm-none-eabi.tar.xz",
}


def toolchain_url(release):
    return X86_64_URLS.get(release) or ARM_URL.format(v=release)


# Pinned inputs: name -> (url, sha256, unpack directory).
TOOLCHAINS = {
    "10.3-2021.10": "fb613dacb25149f140f73fe9ff6c380bb43328e6bf813473986e9127e2bc283b",
    "11.3.rel1": "826353d45e7fbaa9b87c514e7c758a82f349cb7fc3fd949423687671539b29cf",
    "12.3.rel1": "3b2eee0bdf71c1bbeb3c3b7424fbf7bd9d5c3f0f5a3a4a78159c9e3ad219e7bd",
    "13.3.rel1": "fb6921db95d345dc7e5e487dd43b745e3a5b4d5c0c7ca4f707347148760317b4",
    "14.3.rel1": "30f4d08b219190a37cded6aa796f4549504902c53cfc3c7e044a8490b6eba1f7",
    "15.2.rel1": "1938a84b7105c192e3fb4fa5e893ba25f425f7ddab40515ae608cd40f68669a8",
}
SOURCES = {
    "freertos-V11.1.0": (
        "https://github.com/FreeRTOS/FreeRTOS-Kernel/archive/refs/tags/V11.1.0.tar.gz",
        "0e21928b3bcc4f9bcaf7333fb1c8c0299d97e2ec9e13e3faa2c5a7ac8a3bc573",
    ),
    "freertos-V10.6.2": (
        "https://github.com/FreeRTOS/FreeRTOS-Kernel/archive/refs/tags/V10.6.2.tar.gz",
        "219dfc5d6f51d1e7664cdb162c33725ea7e89703bb5a2becfa6a755a0f765c45",
    ),
    # ST's copy of the 10.3.1 kernel, which CubeMX projects carry, with the CMSIS-RTOS2 wrapper beside it.
    "freertos-st-V10.3.1": (
        "https://github.com/STMicroelectronics/stm32-mw-freertos/archive/refs/tags/v10.3.1_20230818.tar.gz",
        "fad329f1a87300e89abc30d5fa46a256e5a11acf06cacb55188e4f0c7375a3b9",
    ),
    "pico-sdk-1.5.1": (
        "https://github.com/raspberrypi/pico-sdk/archive/refs/tags/1.5.1.tar.gz",
        "95f5e522be3919e36a47975ffd3b208c38880c14468bd489ac672cfe3cec803c",
    ),
    "pico-sdk-2.2.0": (
        "https://github.com/raspberrypi/pico-sdk/archive/refs/tags/2.2.0.tar.gz",
        "dbd8db79015aced4ef35cbaa88051b0d451775010d20202e1c7d2bee69c25b35",
    ),
    "nrfx-v1.8.6": (
        "https://github.com/NordicSemiconductor/nrfx/archive/refs/tags/v1.8.6.tar.gz",
        "bce451fb2edca937c31efbad6507c054798ff36e421d20cb7d44e83fa134d9c9",
    ),
    "nrfx-v2.11.0": (
        "https://github.com/NordicSemiconductor/nrfx/archive/refs/tags/v2.11.0.tar.gz",
        "2f8132db721d8a6d2560cf285c34c3a7a91f68e36d2df9c8734b83e4a6e3b0a5",
    ),
    "nrfx-v3.5.0": (
        "https://github.com/NordicSemiconductor/nrfx/archive/refs/tags/v3.5.0.tar.gz",
        "6791e032d120476691a8c99985d93e5e970716d95e10c328d62d8d5f2d48bf77",
    ),
    "f4hal-v1.8.3": (
        "https://github.com/STMicroelectronics/stm32f4xx-hal-driver/archive/refs/tags/v1.8.3.tar.gz",
        "8e8a1a4872ab9617684806a6e7bd5aa82b71b5bfe0f88b6679760ca2933a8c02",
    ),
    "cmsis-device-f4-v2.6.10": (
        "https://github.com/STMicroelectronics/cmsis-device-f4/archive/refs/tags/v2.6.10.tar.gz",
        "b0566d2e07f6f38d69f3ba78ffa8bbac6f393c5b0fa31dd9e84f2ab42994fe7b",
    ),
    "mcux-2.11.0": (
        "https://github.com/nxp-mcuxpresso/legacy-mcux-sdk/archive/refs/tags/MCUX_2.11.0.tar.gz",
        "8b108d2437a21d46045f6bef7fe58502fde4f87011a20ec8fccb28e9f3d35dd2",
    ),
    "mcux-2.16.000": (
        "https://github.com/nxp-mcuxpresso/legacy-mcux-sdk/archive/refs/tags/MCUX_2.16.000.tar.gz",
        "9d301d9b1c7bc0c1c12d4552de69277b7aeb9a5ab9f6a553b9ea30df5379f032",
    ),
    "cmsis5": (
        "https://github.com/ARM-software/CMSIS_5/archive/refs/tags/5.9.0.tar.gz",
        "9ce693dd15c41f02506adda79323c077912b3211303ca0d9b28b8ebe735a7031",
    ),
}

# Development toolchains, used for the dev split only: never for training, and none is the held-out 14.3. The xPack
# build is the only arm64 macOS GCC 11 (Arm published 11.3.rel1 for x86-64 macOS only); its newlib is built from
# Arm's sources by the xPack project. release -> (url, sha256).
XPACK_URL = ("https://github.com/xpack-dev-tools/arm-none-eabi-gcc-xpack/releases/download/v11.3.1-1.1/"
             "xpack-arm-none-eabi-gcc-11.3.1-1.1-darwin-arm64.tar.gz")
DEV_TOOLCHAINS = {
    "xpack-11.3.1-1.1": (XPACK_URL, "99de78184f5548c65b980130c9438a31a602ddbbe9515f3d82bf000b67f8c835"),
    "12.2.rel1": (ARM_URL.format(v="12.2.rel1"), "21a9e875250bcb0db8df4cb23dd43c94c00a1d3b98ecba9cdd6ed51586b12248"),
    "13.2.rel1": (ARM_URL.format(v="13.2.rel1"), "39c44f8af42695b7b871df42e346c09fee670ea8dfc11f17083e296ea2b0d279"),
}

# Zephyr's SDK, whose toolchain holds picolibc prebuilt as Zephyr and nRF Connect firmware links it. 1.0.1, with GCC
# 14.3, is held out, and 0.17.0 serves the dev split. release -> (file, sha256).
ZEPHYR_URL = "https://github.com/zephyrproject-rtos/sdk-ng/releases/download/v{v}/{file}"
ZEPHYR_SDKS = {
    "zephyr-0.16.8": ("toolchain_macos-aarch64_arm-zephyr-eabi.tar.xz",
                      "91986ff78f4de0c401de7fb8cb4094ea6dc5112a9e60c8c757372ac54516baa2"),
    "zephyr-0.17.0": ("toolchain_macos-aarch64_arm-zephyr-eabi.tar.xz",
                      "1168c50a193a7d5b8ee583dad70bd33bbe43903551096f2e4854cd527c415d5c"),
    "zephyr-0.17.4": ("toolchain_macos-aarch64_arm-zephyr-eabi.tar.xz",
                      "c0fbf111d2232dd533d813f49ddfbcc45014c4e2da7f2a17bf80599ac5bfbdeb"),
    "zephyr-1.0.1": ("toolchain_gnu_macos-aarch64_arm-zephyr-eabi.tar.xz",
                     "4008edb5d4840cd994aedd7f1309bfb63e7243729d57839ebf1cc83c1f17c886"),
}
PICOLIBC_VERSIONS = {
    "zephyr-0.16.8": "1.8.6",
    "zephyr-0.17.0": "1.8.8",
    "zephyr-0.17.4": "1.8.10",
    "zephyr-1.0.1": "1.8.10",
}
PICOLIBC_TRAINING = ["zephyr-0.16.8", "zephyr-0.17.4"]
# Compiled from source too, as its SDK configures it, at the levels Zephyr's SDK builds it (-Os in 0.16 and 0.17, both
# in 1.0). The older release and the older training compilers add 700 KB of data for 12 names on the dev split.
PICOLIBC_SOURCE = "zephyr-0.17.4"
PICOLIBC_COMPILERS = ["12.3.rel1", "13.3.rel1", "15.2.rel1"]
PICOLIBC_OPTIMISATIONS = ["Os", "O2"]
PICOLIBC_URL = "https://github.com/picolibc/picolibc/archive/refs/tags/{v}.tar.gz"
PICOLIBC_SHA256 = {
    "1.8.8": "b7acd0094b3c2c265e0f41bfa9d29ab85a47e1a02d65cf4929b1886158e8c261",
    "1.8.10": "d1fc2a20f217472f8d9da084a519a25678e8d91852a41c7f3f1840d3508f7163",
}
# What picolibc's meson.build passes to GCC.
PICOLIBC_FLAGS = ["-std=c18", "-nostdlib", "-D_LIBC", "-U_FORTIFY_SOURCE", "-fno-common", "-frounding-math",
                  "-fsignaling-nans", "-fno-builtin-copysignl", "-fno-stack-protector", "-ffunction-sections",
                  "-fdata-sections", "-ftls-model=local-exec", "-w"]
PICOLIBC_DEV, PICOLIBC_HELD_OUT = "zephyr-0.17.0", "zephyr-1.0.1"

# Library releases training does not use, for the dev split.
DEV_SOURCES = {
    "pico-sdk-2.1.1": (
        "https://github.com/raspberrypi/pico-sdk/archive/refs/tags/2.1.1.tar.gz",
        "179c5531e75ac7f82d0679e70b6e8881f871738dc0ef17baf3b4ff4679291c41",
    ),
    "nrfx-v2.5.0": (
        "https://github.com/NordicSemiconductor/nrfx/archive/refs/tags/v2.5.0.tar.gz",
        "be1fc4e904cfdb071f0f86d5c0303c888d96635df2a7e7dcbb1093cacca9dafa",
    ),
    "mcux-2.13.0": (
        "https://github.com/nxp-mcuxpresso/legacy-mcux-sdk/archive/refs/tags/MCUX_2.13.0.tar.gz",
        "8cd0cea681b0f10263e69eb13b8db2a8b06d8a0259fe066fbd94967c7e907b96",
    ),
    "nrfx-v3.9.0": (
        "https://github.com/NordicSemiconductor/nrfx/archive/refs/tags/v3.9.0.tar.gz",
        "419a4df0c489011663ef89c944e7996b58b83eafcc13405c5284204c72dd5454",
    ),
}

COMPILER_RT_URL = "https://github.com/llvm/llvm-project/releases/download/llvmorg-22.1.8/llvm-project-22.1.8.src.tar.xz"
COMPILER_RT_SHA256 = "922f1817a0df7b1489272d18134ee0087a8b068828f87ac63b9861b1a9965888"

TRAINING = ["10.3-2021.10", "11.3.rel1", "12.3.rel1", "13.3.rel1", "15.2.rel1"]
HELD_OUT = "14.3.rel1"

# Core -> compiler flags. Each selects one of the toolchain's prebuilt multilibs.
CORES = {
    "m0": ["-mcpu=cortex-m0", "-mthumb", "-mfloat-abi=soft"],
    "m3": ["-mcpu=cortex-m3", "-mthumb", "-mfloat-abi=soft"],
    "m4": ["-mcpu=cortex-m4", "-mthumb", "-mfloat-abi=soft"],
    "m4f": ["-mcpu=cortex-m4", "-mthumb", "-mfpu=fpv4-sp-d16", "-mfloat-abi=hard"],
    "m7d": ["-mcpu=cortex-m7", "-mthumb", "-mfpu=fpv5-d16", "-mfloat-abi=hard"],
    "m33": ["-mcpu=cortex-m33", "-mthumb", "-mfpu=fpv5-sp-d16", "-mfloat-abi=hard"],
}
OPTIMISATIONS = ["Os", "O2", "O3", "Og", "O0"]
FREERTOS_PORTS = {"m0": "ARM_CM0", "m3": "ARM_CM3", "m4f": "ARM_CM4F", "m7d": "ARM_CM7/r0p1",
                  "m33": "ARM_CM33_NTZ/non_secure"}
# Kernel -> the configurations it is built with (tools/embedded-signatures/freertos-*; "cube-reent" is "cube" with
# newlib re-entrancy). ST's copy goes with CubeMX's configuration only.
FREERTOS_CONFIGS = {
    "freertos-V11.1.0": ["full", "small"],
    "freertos-V10.6.2": ["full", "small"],
    "freertos-st-V10.3.1": ["cube", "cube-reent"],
}
FREERTOS_FILES = ["tasks.c", "queue.c", "list.c", "timers.c", "event_groups.c", "stream_buffer.c"]
# HAL sources that are templates or need a board, not library code.
HAL_SKIP = re.compile(r"_template\.c$")

LINKER_SCRIPT = """MEMORY { FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 64M
         RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 64M }
SECTIONS {
  .text : { KEEP(*(.isr_vector)) *(.text .text.*) *(.rodata .rodata.*) } > FLASH
  .ARM.exidx : { *(.ARM.exidx*) } > FLASH
  .data : { *(.data .data.*) } > RAM AT > FLASH
  .bss (NOLOAD) : { *(.bss .bss.* COMMON) } > RAM
  /DISCARD/ : { *(.stab .stabstr) }
}
"""

STUB_PREFIX = "embsig_stub_"


def run(command, **kwargs):
    result = subprocess.run(command, capture_output=True, text=True, **kwargs)
    if result.returncode != 0:
        raise RuntimeError(f"{' '.join(map(str, command))}\n{result.stderr[-4000:]}")
    return result


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def zephyr_sdk(work, release):
    """What `fetch` needs of a release of Zephyr's SDK."""
    file, digest = ZEPHYR_SDKS[release]
    url = ZEPHYR_URL.format(v=release.removeprefix("zephyr-"), file=file)
    return f"{release}.tar.xz", url, digest, work / "tc" / release, 1


def picolibc_archive(work, version):
    """What `fetch` needs of picolibc's source."""
    name = f"picolibc-{version}"
    return f"{name}.tar.gz", PICOLIBC_URL.format(v=version), PICOLIBC_SHA256[version], work / "src" / name, 1


def fetch(work, dev=False):
    """The pinned training and held-out inputs; with `dev`, instead the dev toolchains, the 13.3 toolchain the dev
    split's configuration cells use and the negative libraries' sources."""
    downloads = work / "dl"
    downloads.mkdir(parents=True, exist_ok=True)
    if dev:
        items = [(f"{release}.tar.{url.rsplit('.', 1)[1]}", url, digest, work / "tc" / release, 1)
                 for release, (url, digest) in DEV_TOOLCHAINS.items()]
        items += [zephyr_sdk(work, PICOLIBC_DEV), picolibc_archive(work, PICOLIBC_VERSIONS[PICOLIBC_DEV])]
        items.append(("arm-13.3.rel1.tar.xz", ARM_URL.format(v="13.3.rel1"), TOOLCHAINS["13.3.rel1"],
                      work / "tc" / "13.3.rel1", 1))
        items += [(f"{name}.tar.gz", url, digest, work / "src" / name, 1)
                  for name, (url, digest, _) in negative_sources().items()]
        items += [(f"{name}.tar.gz", url, digest, work / "src" / name, 1) for name, (url, digest) in DEV_SOURCES.items()]
    else:
        items = [(f"arm-{v}.tar.{toolchain_url(v).rsplit('.', 1)[1]}", toolchain_url(v), digest, work / "tc" / v, 1)
                 for v, digest in TOOLCHAINS.items()]
        items += [(f"{name}.tar.gz", url, digest, work / "src" / name, 1) for name, (url, digest) in SOURCES.items()]
        items += [zephyr_sdk(work, release) for release in [*PICOLIBC_TRAINING, PICOLIBC_HELD_OUT]]
        items.append(picolibc_archive(work, PICOLIBC_VERSIONS[PICOLIBC_SOURCE]))
        # Only compiler-rt's directory of the LLVM monorepo archive is unpacked.
        items.append(("llvm-project-22.1.8.src.tar.xz", COMPILER_RT_URL, COMPILER_RT_SHA256,
                      work / "src" / "compiler-rt-22.1.8", 2))
    for file, url, digest, destination, strip in items:
        archive = downloads / file
        if not archive.exists():
            print(f"downloading {url}", file=sys.stderr)
            partial = archive.with_name(archive.name + ".part")
            urllib.request.urlretrieve(url, partial)
            partial.rename(archive)
        actual = sha256(archive)
        if actual != digest:
            archive.unlink()
            raise RuntimeError(f"{archive}: SHA-256 {actual}, pinned {digest}; the download was deleted")
        if destination.exists():
            continue
        unpack(archive, destination, strip)


def unpack(archive, destination, strip):
    """Extracts `archive` without its first `strip` path components (2: only the LLVM monorepo's compiler-rt; of an
    MCUXpresso SDK, only MCUX_UNPACK) into a temporary sibling directory, then renames it into place, so an
    interrupted run leaves no partial tree."""
    staging = destination.with_name(destination.name + ".partial")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)

    def stripped(name):
        parts = Path(name).parts
        if strip == 2 and (len(parts) < 2 or parts[1] != "compiler-rt"):
            return None
        parts = parts[strip:]
        if destination.name.startswith("mcux-") and not MCUX_UNPACK.match("/".join(parts)):
            return None
        return str(Path(*parts)) if parts else None

    with tarfile.open(archive) as tar:
        members = []
        for member in tar.getmembers():
            name = stripped(member.name)
            if name is None or member.issym() and Path(member.linkname).is_absolute():
                continue
            if member.islnk():
                # A hard link names another member by its archive path, which loses the same components.
                target = stripped(member.linkname)
                if target is None:
                    continue
                member.linkname = target
            member.name = name
            members.append(member)
        tar.extractall(staging, members=members, filter="data")
    staging.rename(destination)


class Toolchain:
    def __init__(self, work, release):
        self.release = release
        self.bin = work / "tc" / release / "bin"
        self.triple = "arm-zephyr-eabi" if release in ZEPHYR_SDKS else "arm-none-eabi"
        self.gcc = self.tool("gcc")
        self.ld = self.tool("ld")
        self.assembler = self.tool("as")
        self.version = run([self.gcc, "-dumpfullversion"]).stdout.strip()

    def tool(self, name):
        return self.bin / f"{self.triple}-{name}"

    def picolibc(self, core):
        """The directories of the core's picolibc in a Zephyr SDK toolchain: its headers and its archive."""
        multilib = run([self.gcc, *CORES[core], "-print-multi-directory"]).stdout.strip()
        # Beside the toolchain's newlib until SDK 1.0, whose only C library it is.
        beside = self.bin.parent / "picolibc"
        if beside.exists():
            return beside / "include", beside / self.triple / "lib" / multilib
        return self.bin.parent / self.triple / "include", self.bin.parent / self.triple / "lib" / multilib

    def libraries(self, core):
        """The core's multilib directory (newlib archives) and libgcc."""
        flags = CORES[core]
        libgcc = Path(run([self.gcc, *flags, "-print-libgcc-file-name"]).stdout.strip())
        multilib = run([self.gcc, *flags, "-print-multi-directory"]).stdout.strip()
        return self.gcc.parent.parent / "arm-none-eabi" / "lib" / multilib, libgcc


def link_reference(toolchain, output, inputs):
    """Links `inputs` into a symbolized ELF without garbage collection. Symbols nothing in the inputs defines get
    one-instruction stubs (their names prefixed in a section, never signed: the confidence gate rejects them)."""
    script = output.with_suffix(".ld")
    script.write_text(LINKER_SCRIPT)
    names = set()
    for _ in range(6):
        stub = output.with_suffix(".stubs.s")
        lines = [".syntax unified", ".thumb"]
        for name in sorted(names):
            lines += [
                f'.section .text.{STUB_PREFIX}{name},"ax",%progbits',
                f".weak {name}",
                f".type {name},%function",
                ".thumb_func",
                f"{name}: bx lr",
                f".size {name},.-{name}",
            ]
        stub.write_text("\n".join(lines) + "\n")
        run([toolchain.assembler, "-mthumb", "-march=armv6-m", stub, "-o", stub.with_suffix(".o")])
        command = [toolchain.ld, "-T", script, "-e", "0", "--no-gc-sections", "--allow-multiple-definition"]
        command += [stub.with_suffix(".o"), *inputs, "-o", output]
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode == 0:
            for path in (script, stub, stub.with_suffix(".o")):
                path.unlink()
            return
        missing = set(re.findall(r"\((\S+)\): Unknown destination type", result.stderr))
        missing |= set(re.findall(r"undefined reference to `([^']+)'", result.stderr))
        if not missing - names:
            raise RuntimeError(f"linking {output}:\n{result.stderr[-4000:]}")
        names |= missing
    raise RuntimeError(f"linking {output}: unresolved symbols did not converge")


def compile_objects(toolchain, flags, sources, build):
    build.mkdir(parents=True, exist_ok=True)
    objects = []
    for source in sources:
        obj = build / (source.stem + ".o")
        run([toolchain.gcc, *flags, "-c", source, "-o", obj])
        objects.append(obj)
    return objects


def size_functions(path):
    """Gives each function symbol of the 32-bit little-endian ELF object at `path` that has no size, as assembly
    without `.size` leaves them, the bytes up to the next function of its section or the section's end. The signature
    tools take only functions a symbol table delimits; they hash the extent discovery finds inside it."""
    data = bytearray(path.read_bytes())
    if data[:6] != b"\x7fELF\x01\x01":
        raise RuntimeError(f"{path}: not a 32-bit little-endian ELF object")
    sections_at, = struct.unpack_from("<I", data, 32)
    entry_size, count = struct.unpack_from("<HH", data, 46)
    # Of each section header: type, address, offset, size.
    sections = [struct.unpack_from("<IIIIII", data, sections_at + entry_size * index)[1:] for index in range(count)]
    for kind, _, _, offset, size in sections:
        if kind != 2:  # SHT_SYMTAB
            continue
        symbols = []
        for at in range(offset, offset + size, 16):
            _, value, length, info, _, section = struct.unpack_from("<IIIBBH", data, at)
            if info & 15 == 2 and 0 < section < count:  # STT_FUNC, defined here
                symbols.append((at, section, value & ~1, length))
        for at, section, start, length in symbols:
            if length == 0:
                later = [other for _, own, other, _ in symbols if own == section and other > start]
                struct.pack_into("<I", data, at + 8, min(later, default=sections[section][4]) - start)
    path.write_bytes(data)


def unsize_assertions(path):
    """Takes the size from each function GCC splits off (`X.part.0`) in the ELF object at `path` that only reports a
    failed assertion. Such functions differ in nothing but a line number, which another release's function can share,
    so no signature may learn them; the call graph still names them after their callers."""
    data = bytearray(path.read_bytes())
    sections_at, = struct.unpack_from("<I", data, 32)
    entry_size, count = struct.unpack_from("<HH", data, 46)
    # Of each section header: type, address, offset, size, link, info.
    sections = [struct.unpack_from("<IIIIIIII", data, sections_at + entry_size * index)[1:] for index in range(count)]
    table = next(section for section in sections if section[0] == 2)  # SHT_SYMTAB
    strings = sections[table[5]][3]

    def symbol(index):
        at = table[3] + 16 * index
        name, value, size, info, _, section = struct.unpack_from("<IIIBBH", data, at)
        return at, data[strings + name:data.index(b"\0", strings + name)].decode(), value & ~1, size, info & 15, section

    calls = {}
    for kind, _, _, offset, size, _, target in sections:
        if kind == 9:  # SHT_REL
            for at in range(offset, offset + size, 8):
                where, info = struct.unpack_from("<II", data, at)
                if info & 0xFF in (10, 30):  # R_ARM_THM_CALL, R_ARM_THM_JUMP24
                    calls.setdefault(target, []).append((where, symbol(info >> 8)[1]))
    for index in range(table[4] // 16):
        at, name, start, size, kind, section = symbol(index)
        if kind == 2 and ".part." in name and size <= 32:  # STT_FUNC
            called = [callee for where, callee in calls.get(section, []) if start <= where < start + size]
            if called == ["__assert_func"]:
                struct.pack_into("<I", data, at + 8, 0)
    path.write_bytes(data)


def library_refs(toolchain, out):
    jobs = []
    for core in CORES:
        multilib, libgcc = toolchain.libraries(core)
        group = lambda libc: ["--start-group", multilib / libc, multilib / "libm.a", libgcc, multilib / "libnosys.a", "--end-group"]
        for name, whole, libc in [
            ("newlib-nano", multilib / "libc_nano.a", "libc_nano.a"),
            ("newlib", multilib / "libc.a", "libc.a"),
            ("libm", multilib / "libm.a", "libc.a"),
            ("libgcc", libgcc, "libc_nano.a"),
        ]:
            output = out / f"{name}-gcc{toolchain.version}-{core}.elf"
            jobs.append((output, ["--whole-archive", whole, "--no-whole-archive", *group(libc)]))
    return jobs


def picolibc_refs(toolchain, out):
    """picolibc (libc and libm in one archive) and libgcc, as a release of Zephyr's SDK ships them for each core."""
    jobs = []
    for core in CORES:
        archive = toolchain.picolibc(core)[1] / "libc.a"
        libgcc = toolchain.libraries(core)[1]
        name = f"{PICOLIBC_VERSIONS[toolchain.release]}-gcc{toolchain.version}-{core}"
        jobs.append((out / f"picolibc-{name}.elf", ["--whole-archive", archive, "--no-whole-archive", libgcc]))
        jobs.append((out / f"libgcc-picolibc-{name}.elf", ["--whole-archive", libgcc, "--no-whole-archive", archive]))
    return jobs


def picolibc_source(root, member):
    """The source file of an archive member: meson names an object after its path, with underscores for slashes, or
    (the malloc and string functions built apart) after the file alone."""
    def walk(directory, name):
        if (directory / name).is_file():
            return directory / name
        for at in [index for index, letter in enumerate(name) if letter == "_"]:
            if (directory / name[:at]).is_dir():
                if found := walk(directory / name[:at], name[at + 1:]):
                    return found
        return None

    name = member.removesuffix(".o")
    newlib = root / "newlib"
    places = [newlib, *(newlib / "libc" / place for place in ("machine/arm", "stdlib", "string"))]
    return next((found for place in places if (found := walk(place, name))), None)


def picolibc_configuration(toolchain, headers, directory):
    """The include flags of the picolibc.h `toolchain` gets, before those of `headers`: a copy in `directory` without
    thread-local storage if the compiler only emulates it (Arm's), as picolibc's meson.build decides."""
    if toolchain.release in ZEPHYR_SDKS:
        return []
    text = (headers / "picolibc.h").read_text()
    text = re.sub(r"^#define (\w*(?:PICOLIBC_TLS|NEWLIB_TLS|THREAD_LOCAL_STORAGE)\w*)$", r"#undef \1", text, flags=re.M)
    (directory / "picolibc.h").write_text(text)
    return [f"-I{directory}"]


def build_picolibc(work, toolchain, release, core, optimisation, archive, skip=None):
    """Compiles picolibc from source with `toolchain` into `archive`, as `release` of Zephyr's SDK configures it: the
    files its archive holds, its generated picolibc.h and the architecture flags of the core's multilib (not a CPU's,
    which schedule differently), without the members `skip` matches. With the SDK's own compiler nearly every function
    is the archive's."""
    sdk = Toolchain(work, release)
    headers, prebuilt = sdk.picolibc(core)
    root = work / "src" / f"picolibc-{PICOLIBC_VERSIONS[release]}"
    multilib = prebuilt.relative_to(headers.parent / sdk.triple / "lib").as_posix()
    listing = run([toolchain.gcc, "-print-multi-lib"]).stdout.split()
    flags = next(line.split(";")[1] for line in listing if line.split(";")[0] == multilib)
    flags = [f"-{flag}" for flag in flags.split("@") if flag]
    build = archive.with_suffix(".obj")
    build.mkdir(parents=True, exist_ok=True)
    configuration = picolibc_configuration(toolchain, headers, build)
    flags += [f"-{optimisation}", *PICOLIBC_FLAGS, *configuration, f"-I{headers}"]
    places = ["libc/include", "libm/common", "libc/locale", "libc/tinystdio", "libc/stdlib", "libc/string", "libc/time",
              "libc/ctype"]
    flags += [f"-I{root / 'newlib' / place}" for place in places]
    objects = []
    for member in dict.fromkeys(run([sdk.tool("ar"), "t", prebuilt / "libc.a"]).stdout.split()):
        if skip and skip.match(member):
            continue
        source = picolibc_source(root, member)
        if source is None:
            raise RuntimeError(f"{root}: no source file for {member}")
        objects.append(build / member)
        run([toolchain.gcc, *flags, f"-I{source.parent}", "-c", source, "-o", objects[-1]])
    archive.unlink(missing_ok=True)
    run([toolchain.tool("ar"), "rcs", archive, *objects])
    shutil.rmtree(build)


def picolibc_source_ref(work, toolchain, release, core, optimisation, out):
    name = f"picolibc-{PICOLIBC_VERSIONS[release]}-source-{optimisation}-gcc{toolchain.version}-{core}"
    archive = work / "build" / f"{name}.a"
    # XDR's functions for types of one size are the same code, and firmware has no use for them.
    build_picolibc(work, toolchain, release, core, optimisation, archive, re.compile("libc_xdr_"))
    _, libgcc = toolchain.libraries(core)
    link_reference(toolchain, out / f"{name}.elf", ["--whole-archive", archive, "--no-whole-archive", libgcc])
    archive.unlink()


def configuration_flags(core):
    """What the FreeRTOSConfig.h files leave to the core: its interrupt priorities, whether tasks are selected with
    `clz` (ARMv7-M here), and the settings only the ARMv8-M port knows, which it refuses to build without."""
    flags = [f"-DEMBSIG_PRIO_BITS={3 if core in ('m0', 'm33') else 4}"]
    flags.append(f"-DEMBSIG_PORT_OPTIMISED={0 if core in ('m0', 'm33') else 1}")
    if core == "m33":
        flags += ["-DconfigENABLE_FPU=1", "-DconfigENABLE_TRUSTZONE=0", "-DconfigRUN_FREERTOS_SECURE_ONLY=0"]
    return flags


def freertos_flags(core, config, optimisation, includes):
    flags = [*CORES[core], f"-{optimisation}", "-ffunction-sections", "-fdata-sections", "-g0"]
    flags += configuration_flags(core)
    if config.endswith("-reent"):
        flags.append("-DEMBSIG_NEWLIB_REENTRANT")
    config = HERE / f"freertos-{config.removesuffix('-reent')}"
    return flags + [f"-I{path}" for path in [config, *includes]]


def kernel_source(work, kernel):
    """The kernel's directory, and the sources and include directories of the CMSIS-RTOS2 wrapper beside it."""
    source = work / "src" / kernel
    if not (source / "Source" / "CMSIS_RTOS_V2").exists():
        return source, [], []
    wrapper = source / "Source" / "CMSIS_RTOS_V2"
    core = work / "src" / "cmsis5" / "CMSIS" / "Core" / "Include"
    return source / "Source", [wrapper / "cmsis_os2.c"], [wrapper, core]


def port_sources(port):
    """The port's C files; FreeRTOS 11's ARMv6-M port keeps its context switch in portasm.c."""
    return [port / "port.c"] + ([port / "portasm.c"] if (port / "portasm.c").exists() else [])


def build_freertos(work, toolchain, kernel, core, config, optimisation, out):
    source, wrapper, wrapper_includes = kernel_source(work, kernel)
    port = source / "portable" / "GCC" / FREERTOS_PORTS[core]
    includes = [source / "include", port, *wrapper_includes]
    flags = freertos_flags(core, config, optimisation, includes)
    sources = [source / file for file in FREERTOS_FILES] + port_sources(port) + wrapper
    sources.append(source / "portable" / "MemMang" / "heap_4.c")
    name = f"{kernel}-{config}-gcc{toolchain.version}-{core}-{optimisation}"
    build = work / "build" / name
    objects = compile_objects(toolchain, flags, sources, build)
    link_reference(toolchain, out / f"{name}.elf", objects)
    shutil.rmtree(build)


def hal_configuration(work, destination):
    """stm32f4xx_hal_conf.h from the driver's template with every module enabled."""
    template = (work / "src" / "f4hal-v1.8.3" / "Inc" / "stm32f4xx_hal_conf_template.h").read_text()
    enabled = re.sub(r"/\* *#define (HAL_(?!\w*LEGACY)\w+_MODULE_ENABLED) *\*/", r"#define \1", template)
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "stm32f4xx_hal_conf.h").write_text(enabled)
    return destination


def hal_includes(work):
    return [
        work / "src" / "f4hal-v1.8.3" / "Inc",
        work / "src" / "cmsis-device-f4-v2.6.10" / "Include",
        work / "src" / "cmsis5" / "CMSIS" / "Core" / "Include",
    ]


def hal_sources(work):
    sources = sorted(path for path in (work / "src" / "f4hal-v1.8.3" / "Src").glob("*.c") if not HAL_SKIP.search(path.name))
    return sources + [work / "src" / "cmsis-device-f4-v2.6.10" / "Source" / "Templates" / "system_stm32f4xx.c"]


def build_hal(work, toolchain, optimisation, out):
    name = f"stm32f4-hal-v1.8.3-gcc{toolchain.version}-m4f-{optimisation}"
    build = work / "build" / name
    config = hal_configuration(work, build / "conf")
    flags = [*CORES["m4f"], f"-{optimisation}", "-ffunction-sections", "-fdata-sections", "-g0"]
    flags += ["-DSTM32F407xx", "-DUSE_HAL_DRIVER", "-DUSE_FULL_LL_DRIVER"]
    flags += [f"-I{path}" for path in [config, *hal_includes(work)]]
    objects = compile_objects(toolchain, flags, hal_sources(work), build / "obj")
    link_reference(toolchain, out / f"{name}.elf", objects)
    shutil.rmtree(build)


# Pico SDK chip -> (core tag in reference names, compiler flags as the SDK's own build passes them, board, definitions).
PICO_CHIPS = {
    "rp2040": ("m0", ["-mcpu=cortex-m0plus", "-mthumb"], "pico", ["PICO_RP2040=1"]),
    "rp2350": ("m33", ["-mcpu=cortex-m33", "-mthumb", "-march=armv8-m.main+fp+dsp", "-mfloat-abi=softfp", "-mcmse"],
               "pico2", ["PICO_RP2350=1", "PICO_RP2040=0", "PICO_ARM=1", "PICO_RISCV=0"]),
}
PICO_SDKS = {"pico-sdk-1.5.1": ["rp2040"], "pico-sdk-2.2.0": ["rp2040", "rp2350"]}
# Sources a default Arm build does not compile: other libraries the SDK wraps, RISC-V, the stand-ins that replace a
# library ("none", "compiler", floats without the FPU), optional ones, and the second-stage boot loader. Also the one
# source of 1.5.1 licensed only for use on a Raspberry Pi device (or under the GPL; 2.x has a BSD one instead), and the
# I2C slave library, whose copyright is not Raspberry Pi's.
PICO_SKIP = re.compile(r"btstack|cyw43|lwip|mbedtls|tinyusb|stdio_usb|stdio_rtt|stdio_semihosting|riscv|hazard3"
                       r"|async_context|status_led|bootsel_via|clib_interface/(llvm|picolibc)|_none\.S|_compiler\.c"
                       r"|boot_stage2|\.inc\.S|float_aeabi_dcp|float_sci_m33\.S"
                       r"|double_v1_rom_shim\.S|i2c_slave")
# Sources of one chip only.
PICO_ONLY = {
    "rp2040": re.compile(r"_rp2040|hardware_rtc|hardware_divider/|divider_hardware|mem_ops_aeabi|pico_int64_ops"),
    "rp2350": re.compile(r"_dcp|_m33|_vfp|_rp2350|hardware_powman|sha256|hardware_dcp|hardware_rcp|boot_lock"),
}


def compile_pico(work, toolchain, sdk, chip, optimisation, build):
    """Compiles the SDK's libraries for `chip` without its CMake: every library a default build can link, with the
    definitions and generated headers CMake gives them. Returns the objects and the flags."""
    source = work / "src" / sdk / "src"
    _, cpu, board, definitions = PICO_CHIPS[chip]
    version = sdk.rsplit("-", 1)[1]
    major, minor, revision = version.split(".")
    generated = build / "generated" / "pico"
    generated.mkdir(parents=True, exist_ok=True)
    (generated / "version.h").write_text(
        f"#pragma once\n#define PICO_SDK_VERSION_MAJOR {major}\n#define PICO_SDK_VERSION_MINOR {minor}\n"
        f'#define PICO_SDK_VERSION_REVISION {revision}\n#define PICO_SDK_VERSION_STRING "{version}"\n')
    (generated / "config_autogen.h").write_text(
        f'#include "boards/{board}.h"\n#include "cmsis/rename_exceptions.h"\n')
    others = [pattern for other, pattern in PICO_ONLY.items() if other != chip]
    tops = [source / top for top in ("common", "rp2_common")]
    sources = [path for top in tops for suffix in ("c", "S") for path in sorted(top.glob(f"*/*.{suffix}"))]
    sources += sorted((source / chip).glob("pico_platform/*.c"))
    wanted = lambda path: not PICO_SKIP.search(path) and not any(pattern.search(path) for pattern in others)
    sources = [path for path in sources if wanted(str(path.relative_to(source)))]
    includes = [path for top in [*tops, source / chip] for path in sorted(top.glob("*/include"))]
    includes = [path for path in includes if not re.search("riscv|hazard3", path.parent.name)]
    includes += [source / "boards" / "include"]
    cmsis = source / "rp2_common" / "cmsis" / "stub" / "CMSIS"
    includes += [cmsis / "Core" / "Include", *sorted(cmsis.glob(f"Device/{chip.upper()}/Include"))]
    includes += sorted(cmsis.glob("Device/RaspberryPi/RP2040/Include"))
    libraries = {path.parent.name for path in sources} | {"pico_stdlib", "cmsis_core"}
    definitions = [*definitions, "PICO_ON_DEVICE=1", "PICO_NO_HARDWARE=0", "PICO_BUILD=1", "PICO_32BIT=1",
                   f'PICO_BOARD="{board}"', "PICO_NO_FLASH=0", "PICO_COPY_TO_RAM=0", "PICO_USE_BLOCKED_RAM=0",
                   "PICO_CXX_ENABLE_EXCEPTIONS=0", 'PICO_TARGET_NAME="firmware"', 'PICO_CMAKE_BUILD_TYPE="Release"',
                   *(f"LIB_{name.upper()}=1" for name in sorted(libraries))]
    flags = [*cpu, f"-{optimisation}", "-ffunction-sections", "-fdata-sections", "-g0", "-w", f"-I{build / 'generated'}"]
    flags += [f"-I{path}" for path in includes] + [f"-D{definition}" for definition in definitions]
    # As CMake does: a debug build (-O0 and -Og here) keeps its assertions.
    flags += [] if optimisation in ("O0", "Og") else ["-DNDEBUG"]
    objects = []
    for path in sources:
        objects.append(build / f"{path.parent.name}-{path.name}.o")
        run([toolchain.gcc, *flags, "-c", path, "-o", objects[-1]])
        if path.suffix == ".S":
            size_functions(objects[-1])
    return objects, flags


def unwrap(toolchain, chip, paths):
    """Renames the functions `--wrap` puts in the place of a C library or libgcc one, in the objects or ELFs at
    `paths`, to the name they replace, which is the one their callers mean. libgcc defines most of its functions under
    two names (`__aeabi_dmul`, `__muldf3`); the one the signature tools prefer is taken."""
    _, libgcc = toolchain.libraries(PICO_CHIPS[chip][0])
    nm = toolchain.tool("nm")
    together = {}
    for member, value, name in re.findall(r":([^:\s]+\.o):([0-9a-f]+) T (\S+)$", run([nm, "-A", libgcc]).stdout, re.M):
        together.setdefault((member, value), []).append(name)
    # rampage_signatures::alias_rank.
    preferred = {name: min(names, key=lambda name: (name.startswith("_"), len(name), name))
                 for names in together.values() for name in names}
    wrapped = sorted(set(re.findall(r" [TtWw] __wrap_(\S+)$", run([nm, *paths]).stdout, re.M)))
    renamed = {}
    for name in wrapped:
        # One function only can take a name (libgcc has one where the SDK has `__aeabi_cdcmpeq` and `__aeabi_cdcmple`).
        choice = preferred.get(name, name)
        renamed[name] = name if choice in wrapped or choice in renamed.values() else choice
    names = paths[0].with_name("unwrap.txt")
    names.write_text("".join(f"__wrap_{name} {new}\n" for name, new in renamed.items()))
    for path in paths:
        run([toolchain.tool("objcopy"), f"--redefine-syms={names}", path])
    names.unlink()


def build_pico(work, toolchain, sdk, chip, optimisation, out):
    name = f"{sdk}-{chip}-gcc{toolchain.version}-{PICO_CHIPS[chip][0]}-{optimisation}"
    build = work / "build" / name
    objects, _ = compile_pico(work, toolchain, sdk, chip, optimisation, build)
    unwrap(toolchain, chip, objects)
    link_reference(toolchain, out / f"{name}.elf", objects)
    shutil.rmtree(build)


# nrfx chip -> (core, definitions, the names its template configuration and its system file go by).
# NXP's MCUXpresso SDK: chip -> (the core its flags are for, the part number its headers need, what its files' names
# add for the core). MK22F51212 is the dev split's.
MCUX_CHIPS = {
    "LPC845": ("m0", "LPC845M301JBD64", ""),
    "MK64F12": ("m4f", "MK64FN1M0VLL12", ""),
    "MIMXRT1062": ("m7d", "MIMXRT1062DVL6A", ""),
    "LPC55S69": ("m33", "LPC55S69JBD100_cm33_core0", "_cm33_core0"),
    "MK22F51212": ("m4f", "MK22FN512VLH12", ""),
}
MCUX_RELEASES = {
    "mcux-2.11.0": ["LPC845", "MK64F12", "MIMXRT1062", "LPC55S69"],
    "mcux-2.16.000": ["LPC845", "MK64F12", "MIMXRT1062", "LPC55S69"],
}
MCUX_OPTIMISATIONS = ["Os", "O2"]
# With the drivers' assertions, as projects without NDEBUG build them, and without.
MCUX_VARIANTS = {"assert": [], "ndebug": ["-DNDEBUG"]}
# Drivers over CMSIS-DSP, and one that needs the project's cache choice.
MCUX_SKIP = {"fsl_powerquad_cmsis.c", "fsl_dcp.c", "fsl_prince.c"}
# What `fetch` unpacks of an SDK archive: the drivers and these chips' directories.
MCUX_UNPACK = re.compile(rf"(drivers|devices/({'|'.join(MCUX_CHIPS)}))/|COPYING")
NRFX_CHIPS = {
    "nrf51822": ("m0", ["NRF51", "NRF51822_XXAA"], ["nrf51"]),
    "nrf52832": ("m4f", ["NRF52832_XXAA"], ["nrf52832", "nrf52"]),
    "nrf52840": ("m4f", ["NRF52840_XXAA"], ["nrf52840"]),
    "nrf5340": ("m33", ["NRF5340_XXAA_APPLICATION"], ["nrf5340_application"]),
    # Its programs run non-secure, beside a secure partition manager.
    "nrf9160": ("m33", ["NRF9160_XXAA", "NRF_TRUSTZONE_NONSECURE"], ["nrf91", "nrf9160"]),
}
# 1.8.6 is of the line Nordic's nRF5 SDK carries, which has no complete nRF5340 support.
NRFX_RELEASES = {
    "nrfx-v1.8.6": ["nrf51822", "nrf52832", "nrf52840", "nrf9160"],
    "nrfx-v2.11.0": list(NRFX_CHIPS),
    "nrfx-v3.5.0": list(NRFX_CHIPS),
}
# The project's part of the drivers (tools/embedded-signatures/nrfx): interrupts, critical sections, delays.
NRFX_GLUES = ["sdk", "rtos"]
# The levels Nordic's build systems use for release builds, and the one between; the drivers at -O0 and -Og would add
# another half to the data.
NRFX_OPTIMISATIONS = ["Os", "O2", "O3"]
# Drivers for series training leaves out (nRF54, nRF92).
NRFX_SKIP = re.compile(r"_lumos|_ppib|bellboard|grtc|rramc|_tbm|vevif")


def compile_nrfx(work, toolchain, release, chip, glue, optimisation, build, drivers=None):
    """Compiles nrfx's drivers for `chip`: every driver and instance the chip's template configuration lists, or
    those of them in `drivers`, with its other options left at their defaults. `glue` is a directory with an
    nrfx_glue.h. Returns the objects and the flags."""
    source = work / "src" / release
    core, definitions, names = NRFX_CHIPS[chip]
    # nRF51 has no RAM sections to control, and older releases' atomics need critical sections without a scope of
    # their own there.
    unbuildable = {("nrf51822", "nrfx_ram_ctrl.c")}
    if release in ("nrfx-v1.8.6", "nrfx-v2.5.0"):
        unbuildable.add(("nrf51822", "nrfx_atomic.c"))
    # One file per chip, or before 2.0 one directory (nRF52832).
    templates = [source / "templates" / f"nrfx_config_{name}.h" for name in names]
    templates += [path for path in sorted((source / "templates").glob("nRF*/nrfx_config.h"))
                  if path.parent.name.lower() in names]
    config = next(path for path in templates if path.exists())
    options = config.read_text()
    enabled = [name for name in re.findall(r"^#define (NRFX_\w+_ENABLED) +0$", options, re.M)
               if not re.search(r"_CONFIG_|_PRS_|_WORKAROUND_|_EXTENDED_", name)]
    if drivers:
        enabled = [name for name in enabled if name.removeprefix("NRFX_").removesuffix("_ENABLED") in drivers]
    flags = [*CORES[core], f"-{optimisation}", "-ffunction-sections", "-fdata-sections", "-g0", "-w"]
    flags += [f"-D{name}" for name in definitions] + [f"-D{name}=1" for name in enabled]
    includes = [glue, config.parent, source / "templates", source, source / "drivers" / "include", source / "hal",
                source / "mdk"]
    includes += [work / "src" / "cmsis5" / "CMSIS" / "Core" / "Include"]
    flags += [f"-I{path}" for path in includes]
    sources = [path for directory in ("drivers/src", "helpers", "soc")
               for path in sorted((source / directory).glob("*.c"))]
    sources = [path for path in sources if not NRFX_SKIP.search(path.name) and (chip, path.name) not in unbuildable]
    system = next(path for path in (source / "mdk" / f"system_{name}.c" for name in names) if path.exists())
    return compile_objects(toolchain, flags, [*sources, system], build), flags


def build_nrfx(work, toolchain, release, chip, glue, optimisation, out):
    core = NRFX_CHIPS[chip][0]
    name = f"{release}-{chip}-{glue}-gcc{toolchain.version}-{core}-{optimisation}"
    build = work / "build" / name
    objects, _ = compile_nrfx(work, toolchain, release, chip, HERE / "nrfx" / glue, optimisation, build)
    link_reference(toolchain, out / f"{name}.elf", objects)
    shutil.rmtree(build)


def compile_mcux(work, toolchain, release, chip, variant, optimisation, build):
    """Compiles the MCUXpresso drivers the SDK lists for `chip` (its all_lib_device CMake file), with their FreeRTOS
    and DMA layers, and the chip's system file. Returns the objects and the flags."""
    source = (work / "src" / release).resolve()
    core, part, suffix = MCUX_CHIPS[chip]
    device = source / "devices" / chip
    listing = (device / f"all_lib_device_{chip}{suffix}.cmake").read_text()
    listed = set(re.findall(r"include\((driver_[\w-]+)\)", listing))
    here = r"\$\{CMAKE_CURRENT_LIST_DIR\}/"
    directories = [source / path for path in re.findall(here + r"\.\./\.\./(drivers/[\w/]+)", listing)]
    directories.append(device / "drivers")
    sources = []
    for script in [path for directory in directories for path in sorted(directory.glob("driver_*.cmake"))]:
        if script.stem in listed:
            names = re.findall(here + r"(\S+\.c)\b", script.read_text())
            sources += [(script.parent / name).resolve() for name in names]
    sources = [path for path in dict.fromkeys(sources) if path.name not in MCUX_SKIP]
    kernel = work / "src" / "freertos-V10.6.2"
    port = kernel / "portable" / "GCC" / FREERTOS_PORTS[core]
    flags = [*CORES[core], f"-{optimisation}", "-ffunction-sections", "-fdata-sections", "-g0", "-w", f"-DCPU_{part}"]
    flags += [*configuration_flags(core), *variant]
    includes = [device, *directories, work / "src" / "cmsis5" / "CMSIS" / "Core" / "Include"]
    includes += [HERE / "freertos-full", kernel / "include", port]
    flags += [f"-I{path}" for path in includes]
    objects = compile_objects(toolchain, flags, [*sources, device / f"system_{chip}{suffix}.c"], build)
    return objects, flags


def build_mcux(work, toolchain, release, chip, variant, optimisation, out):
    core = MCUX_CHIPS[chip][0]
    name = f"{release}-{chip}-{variant}-gcc{toolchain.version}-{core}-{optimisation}"
    build = work / "build" / name
    objects, _ = compile_mcux(work, toolchain, release, chip, MCUX_VARIANTS[variant], optimisation, build)
    for path in objects:
        unsize_assertions(path)
    link_reference(toolchain, out / f"{name}.elf", objects)
    shutil.rmtree(build)


CLANG_TARGETS = {
    "m0": ["--target=thumbv6m-none-eabi", "-mfloat-abi=soft"],
    "m3": ["--target=thumbv7m-none-eabi", "-mfloat-abi=soft"],
    "m4": ["--target=thumbv7em-none-eabi", "-mfloat-abi=soft"],
    "m4f": ["--target=thumbv7em-none-eabihf", "-mfpu=fpv4-sp-d16", "-mfloat-abi=hard"],
}
# compiler-rt builtins that need an operating system, a hosted libc or 128-bit integers.
COMPILER_RT_SKIP = re.compile(r"^(emutls|enable_execute_stack|gcc_personality_v0|clear_cache|os_version_check|atomic"
                              r"|cpu_model|trampoline_setup|eprintf|apple_versioning|.*tf[0-9]?|.*ti[0-9]?|.*xf[0-9]?"
                              r"|.*xc[0-9]?|.*tc[0-9]?)\.c$")


def build_compiler_rt(work, clang, core, optimisation, ld_toolchain, out):
    """LLVM compiler-rt builtins for one core: the generic C sources, with the ARM assembly versions in place of
    the C files they replace (as compiler-rt's CMake selects them). Sources that do not build for the target
    are left out."""
    version = run([clang, "-dumpversion"]).stdout.strip()
    name = f"compiler-rt-22.1.8-clang{version}-{core}-{optimisation}"
    build = work / "build" / name
    build.mkdir(parents=True, exist_ok=True)
    builtins = work / "src" / "compiler-rt-22.1.8" / "lib" / "builtins"
    sysroot = ld_toolchain.gcc.parent.parent / "arm-none-eabi"
    flags = [*CLANG_TARGETS[core], f"-{optimisation}", "-ffreestanding", "-fno-builtin", "-ffunction-sections"]
    flags += ["-g0", f"--sysroot={sysroot}", f"-I{builtins}"]
    assembly = {path.stem: path for path in sorted((builtins / "arm").glob("*.S"))}
    sources = [path for path in sorted(builtins.glob("*.c")) if not COMPILER_RT_SKIP.match(path.name)]
    sources = [path for path in sources if path.stem not in assembly] + list(assembly.values())
    sources += sorted((builtins / "arm").glob("*.c"))
    objects = []
    for source in sources:
        obj = build / f"{source.parent.name}-{source.stem}.o"
        if subprocess.run([clang, *flags, "-c", source, "-o", obj], capture_output=True).returncode == 0:
            objects.append(obj)
    link_reference(ld_toolchain, out / f"{name}.elf", objects)
    shutil.rmtree(build)


def compiler_rt_refs(work, clangs, out):
    """compiler-rt builtins references from each clang (a path) for every core and optimisation level."""
    out.mkdir(parents=True, exist_ok=True)
    linker = Toolchain(work, TRAINING[-1])
    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        tasks = [
            pool.submit(build_compiler_rt, work, Path(clang), core, optimisation, linker, out)
            for clang in clangs
            for core in CLANG_TARGETS
            for optimisation in ["O2", "Os", "O3"]
        ]
        for task in tasks:
            task.result()
    print(f"{len(tasks)} compiler-rt references in {out}", file=sys.stderr)


def refs(work, releases, out, configs=None):
    """Every reference of `releases`; with `configs`, only the FreeRTOS kernels in those configurations (`hooks`
    builds the references the operand tier and the call graph add, into their own directory)."""
    out.mkdir(parents=True, exist_ok=True)
    tasks = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        if configs is None and releases == TRAINING:
            for toolchain in [Toolchain(work, release) for release in PICOLIBC_TRAINING]:
                for output, inputs in picolibc_refs(toolchain, out):
                    tasks.append(pool.submit(link_reference, toolchain, output, inputs))
        for release in releases:
            toolchain = Toolchain(work, release)
            if configs is None:
                zephyr = release in ZEPHYR_SDKS
                if release in PICOLIBC_COMPILERS:
                    for core, optimisation in itertools.product(CORES, PICOLIBC_OPTIMISATIONS):
                        tasks.append(pool.submit(picolibc_source_ref, work, toolchain, PICOLIBC_SOURCE, core,
                                                 optimisation, out))
                for output, inputs in (picolibc_refs if zephyr else library_refs)(toolchain, out):
                    tasks.append(pool.submit(link_reference, toolchain, output, inputs))
                for optimisation in OPTIMISATIONS:
                    tasks.append(pool.submit(build_hal, work, toolchain, optimisation, out))
                    if zephyr:  # The programs over a Zephyr toolchain bring their vendor library's own objects.
                        continue
                    for sdk, chips in PICO_SDKS.items():
                        for chip in chips:
                            tasks.append(pool.submit(build_pico, work, toolchain, sdk, chip, optimisation, out))
                for name, chips in ({} if zephyr else NRFX_RELEASES).items():
                    for chip, glue, optimisation in itertools.product(chips, NRFX_GLUES, NRFX_OPTIMISATIONS):
                        tasks.append(pool.submit(build_nrfx, work, toolchain, name, chip, glue, optimisation, out))
                for name, chips in ({} if zephyr else MCUX_RELEASES).items():
                    for chip, variant, optimisation in itertools.product(chips, MCUX_VARIANTS, MCUX_OPTIMISATIONS):
                        tasks.append(pool.submit(build_mcux, work, toolchain, name, chip, variant, optimisation, out))
            for kernel, own in FREERTOS_CONFIGS.items():
                if configs == ["hooks"] and "cube" in own:
                    continue
                for core in FREERTOS_PORTS:
                    for config in configs or own:
                        if release in ZEPHYR_SDKS and config == "cube-reent":  # Over newlib's struct _reent.
                            continue
                        for optimisation in OPTIMISATIONS:
                            tasks.append(pool.submit(build_freertos, work, toolchain, kernel, core, config, optimisation, out))
        for task in tasks:
            task.result()
    print(f"{len(tasks)} references in {out}", file=sys.stderr)


FIXTURES = {
    # name: (core, optimisation, libc, uses HAL)
    "embedded-libs-m4f": ("m4f", "Os", "nano", True),
    "embedded-libs-m0": ("m0", "O1", "full", False),
}
# The Pico fixture: dev-pico with the held-out toolchain. Training has neither that nor this SDK release.
PICO_FIXTURE = ("embedded-libs-pico", "rp2040", "O2")
# The nrfx fixture, dev-nrfx likewise.
NRFX_FIXTURE = ("embedded-libs-nrfx", "nrf52840", "nrfx-v3.9.0", "O2")
# The MCUXpresso program of the dev split, on a chip training has: chip, SDK release, optimisation.
MCUX_FIXTURE = ("embedded-libs-mcux", "MK64F12", "mcux-2.13.0", "O2")
# The dev split's FreeRTOS program over the picolibc of the held-out Zephyr SDK release (GCC 14.3): core, optimisation.
PICOLIBC_FIXTURE = ("embedded-libs-picolibc", "m33", "O2")


def fixture(work, release, destination, evaluator=None):
    toolchain = Toolchain(work, release)
    source = REPO / "tests" / "fixtures" / "firmware" / "embedded-libs"
    for name, (core, optimisation, libc, hal) in FIXTURES.items():
        build = work / "build" / name
        if build.exists():
            shutil.rmtree(build)
        kernel = work / "src" / "freertos-V11.1.0"
        port = kernel / "portable" / "GCC" / FREERTOS_PORTS[core]
        sources = [source / "main.c", source / "startup.c"]
        sources += [kernel / file for file in FREERTOS_FILES] + port_sources(port) + [kernel / "portable" / "MemMang" / "heap_4.c"]
        flags = [*CORES[core], f"-{optimisation}", "-ffunction-sections", "-fdata-sections", "-g0"]
        flags += configuration_flags(core)
        includes = [source, kernel / "include", port]
        if hal:
            config = hal_configuration(work, build / "conf")
            flags += ["-DSTM32F407xx", "-DUSE_HAL_DRIVER", "-DEMBSIG_HAL"]
            includes += [config, *hal_includes(work)]
            hal = work / "src" / "f4hal-v1.8.3" / "Src"
            sources += [hal / f"stm32f4xx_hal{module}.c" for module in ["", "_cortex", "_rcc", "_gpio", "_uart", "_dma", "_flash", "_pwr", "_tim", "_tim_ex"]]
            sources += [work / "src" / "cmsis-device-f4-v2.6.10" / "Source" / "Templates" / "system_stm32f4xx.c"]
        flags += [f"-I{path}" for path in includes]
        objects = compile_objects(toolchain, flags, sources, build / "obj")
        specs = ["--specs=nano.specs"] if libc == "nano" else []
        elf = destination / f"{name}.elf"
        link = [toolchain.gcc, *CORES[core], *specs, "--specs=nosys.specs", "-nostartfiles", "-Wl,--gc-sections"]
        link += ["-Wl,--build-id=none", f"-Wl,-T,{source / 'embedded-libs.ld'}", "-Wl,-e,Reset_Handler"]
        link += [*objects, "-lm", "-o", elf]
        run(link)
        # The fixture's own objects, which name its program (not library) functions for the eval truth.
        program = work / "program" / name
        program.mkdir(parents=True, exist_ok=True)
        for obj in objects[:2]:
            shutil.copy(obj, program / obj.name)
        objcopy = toolchain.tool("objcopy")
        # The headerless flash image a Raw Project opens (base 0x08000000, vector table first).
        run([objcopy, "-O", "binary", "--only-section=.isr_vector", "--only-section=.text", "--only-section=.ARM.exidx", "--only-section=.data", elf, destination / f"{name}.bin"])
        shutil.rmtree(build)
        print(f"{elf}: GCC {toolchain.version} {core} -{optimisation} newlib-{libc}", file=sys.stderr)
        if evaluator:
            commit(work, evaluator, name, elf, destination)
    name, chip, optimisation = PICO_FIXTURE
    elf = destination / name / f"{name}.elf"
    program, library = build_pico_firmware(work, toolchain, chip, optimisation, elf)
    commit_program(work, evaluator, name, elf, library, program)
    name, chip, sources, optimisation = NRFX_FIXTURE
    elf = destination / name / f"{name}.elf"
    program, library = build_nrfx_firmware(work, toolchain, chip, sources, optimisation, "nano", elf)
    commit_program(work, evaluator, name, elf, library, program)
    name, chip, sources, optimisation = MCUX_FIXTURE
    elf = destination / name / f"{name}.elf"
    program, library = build_mcux_firmware(work, toolchain, chip, sources, optimisation, "nano", elf)
    commit_program(work, evaluator, name, elf, library, program)
    name, core, optimisation = PICOLIBC_FIXTURE
    elf = destination / name / f"{name}.elf"
    zephyr = Toolchain(work, PICOLIBC_HELD_OUT)
    elf.parent.mkdir(parents=True, exist_ok=True)
    program = build_firmware(work, zephyr, core, optimisation, "picolibc", False, HERE / "dev-app", elf)
    commit_program(work, evaluator, name, elf, None, program, "refs-heldout-picolibc")


def commit_program(work, evaluator, name, elf, library, program, references="refs-heldout"):
    """The committed forms of a fixture whose vendor libraries were built with it (`library`): its stripped twin and
    its libid truth, over the toolchain's library references (WORK/refs-heldout-picolibc from `refs --toolchain
    zephyr-1.0.1 --output WORK/refs-heldout-picolibc`)."""
    if not evaluator:
        return
    stripped = REPO / "tests" / "fixtures" / "firmware" / f"{name}.elf"
    run([evaluator, "strip", elf, stripped])
    libraries = [*([library] if library else []), *sorted((work / references).glob("*.elf"))]
    short = name.removeprefix("embedded-libs-")
    (REPO / "tests" / "fixtures" / "data" / f"eval-truth-embedded-{short}.json").write_text(
        library_truth(evaluator, elf, stripped, libraries, program))


def library_truth(evaluator, elf, stripped, libraries, program):
    """The libid truth of an image: the functions of its symbol table that `libraries` also define, minus those of the
    program's own objects."""
    command = [evaluator, "truth", elf, "--stripped", stripped]
    for library in libraries:
        command += ["--library", library]
    for item in program:
        command += ["--program", item]
    return run(command).stdout


def commit(work, evaluator, name, elf, destination):
    """The committed forms of a fixture: a stripped twin of `elf` (same layout) and its libid truth, the functions
    of the unstripped build that the held-out toolchain's library references (WORK/refs-heldout, from `refs
    --toolchain 14.3.rel1 --output WORK/refs-heldout`) also define, minus the fixture's own program objects."""
    stripped = REPO / "tests" / "fixtures" / "firmware" / f"{name}.elf"
    run([evaluator, "strip", elf, stripped])
    libraries = sorted((work / "refs-heldout").glob("*.elf"))
    program = sorted((work / "program" / name).glob("*.o"))
    truth = library_truth(evaluator, elf, stripped, libraries, program)
    short = name.removeprefix("embedded-libs-")
    (REPO / "tests" / "fixtures" / "data" / f"eval-truth-embedded-{short}.json").write_text(truth)
    image = REPO / "tests" / "fixtures" / "firmware" / f"{name}.bin"
    shutil.copy(destination / f"{name}.bin", image)
    image.chmod(0o644)


# The dev split: cell -> (toolchain release, core, optimisation, libc, uses HAL, program). Every cell keeps GCC and
# changes what training has not seen: the GCC release (12.2 and 13.2 never train; xPack 11.3 is another build of one
# that does, with a newlib of its own), or, on a training toolchain (13.3), only the options and the kernel
# configuration. dev-app is built with a kernel configuration of its own (dev-app/FreeRTOSConfig.h), unlike training's
# and the fixture's; dev-cube with CubeMX's, which training has, over ST's kernel; dev-pico (whose core is the chip)
# with a Pico SDK release training does not have, and dev-nrfx (named by its nrfx release) with nrfx releases and glue
# training does not have.
DEV_CELLS = {
    f"dev-{tag}-{core}-{optimisation}": (release, core, optimisation, libc, core == "m4f", "dev-app")
    for release, tag in [("xpack-11.3.1-1.1", "gcc11.3"), ("12.2.rel1", "gcc12.2"), ("13.2.rel1", "gcc13.2")]
    for core, optimisation, libc in [("m4f", "Os", "nano"), ("m0", "O1", "full"), ("m3", "O2", "nano")]
}
DEV_CELLS.update({
    "dev-gcc13.3-m4f-O1": ("13.3.rel1", "m4f", "O1", "nano", True, "dev-app"),
    "dev-gcc13.3-m0-Os": ("13.3.rel1", "m0", "Os", "full", False, "dev-app"),
    "dev-gcc12.2-m7d-O2": ("12.2.rel1", "m7d", "O2", "full", False, "dev-app"),
    "dev-gcc13.2-m33-Os": ("13.2.rel1", "m33", "Os", "nano", False, "dev-app"),
    "dev-cube-gcc12.2-m4f-Os": ("12.2.rel1", "m4f", "Os", "nano", False, "dev-cube"),
    "dev-cube-gcc13.2-m0-O0": ("13.2.rel1", "m0", "O0", "nano", False, "dev-cube"),
    "dev-cube-gcc13.2-m7d-O2": ("13.2.rel1", "m7d", "O2", "nano", False, "dev-cube"),
    "dev-cube-gcc12.2-m33-O2": ("12.2.rel1", "m33", "O2", "nano", False, "dev-cube"),
    "dev-pico-gcc13.2-rp2040-O3": ("13.2.rel1", "rp2040", "O3", "full", False, "dev-pico"),
    "dev-pico-gcc12.2-rp2350-Os": ("12.2.rel1", "rp2350", "Os", "full", False, "dev-pico"),
    "dev-pico-gcc13.3-rp2350-O3": ("13.3.rel1", "rp2350", "O3", "full", False, "dev-pico"),
    "dev-nrfx-gcc12.2-nrf52840-Os": ("12.2.rel1", "nrf52840", "Os", "nano", False, "nrfx-v3.9.0"),
    "dev-nrfx-gcc13.2-nrf5340-O2": ("13.2.rel1", "nrf5340", "O2", "nano", False, "nrfx-v3.9.0"),
    "dev-nrfx-gcc13.3-nrf52832-O3": ("13.3.rel1", "nrf52832", "O3", "nano", False, "nrfx-v2.5.0"),
    "dev-nrfx-gcc12.2-nrf51822-Os": ("12.2.rel1", "nrf51822", "Os", "nano", False, "nrfx-v2.5.0"),
    "dev-mcux-gcc12.2-MK22F51212-Os": ("12.2.rel1", "MK22F51212", "Os", "nano", False, "mcux-2.13.0"),
    "dev-mcux-gcc13.2-LPC55S69-O2": ("13.2.rel1", "LPC55S69", "O2", "nano", False, "mcux-2.13.0"),
    "dev-mcux-gcc13.2-LPC845-Os": ("13.2.rel1", "LPC845", "Os", "nano", False, "mcux-2.13.0"),
    "dev-picolibc-nrf5340-Os": (PICOLIBC_DEV, "nrf5340", "Os", "picolibc", False, "nrfx-v3.9.0"),
    "dev-picolibc-m0-Os": (PICOLIBC_DEV, "m0", "Os", "picolibc", False, "dev-app"),
    "dev-picolibc-m4f-O2": (PICOLIBC_DEV, "m4f", "O2", "picolibc", True, "dev-app"),
    "dev-picolibc-gcc13.2-m4f-O2": ("13.2.rel1", "m4f", "O2", "picolibc-O2", False, "dev-app"),
    "dev-picolibc-gcc13.2-m0-Os": ("13.2.rel1", "m0", "Os", "picolibc-Os", False, "dev-app"),
})
DEV_HAL_MODULES = ["", "_cortex", "_rcc", "_gpio", "_spi", "_i2c", "_adc", "_adc_ex", "_crc", "_dma", "_pwr"]


def libc_flags(work, toolchain, core, libc):
    """The compiler flags, sources and linker flags of a program over `libc`: "nano" and "full" newlib as Arm's
    toolchain ships them, or with dev-picolibc for a platform "picolibc" as a Zephyr SDK ships it, or "picolibc-O2"
    (or another level), the dev release compiled with an Arm toolchain."""
    if libc.startswith("picolibc"):
        if libc == "picolibc":
            headers, directory = toolchain.picolibc(core)
            configuration = []
        else:
            headers, _ = Toolchain(work, PICOLIBC_DEV).picolibc(core)
            directory = work / "build" / f"{libc}-gcc{toolchain.version}-{core}"
            build_picolibc(work, toolchain, PICOLIBC_DEV, core, libc.split("-")[1], directory / "libc.a")
            configuration = picolibc_configuration(toolchain, headers, directory)
        link = ["-nostdlib", f"-L{directory}", "-lc", "-lgcc"]
        return [*configuration, f"-isystem{headers}"], [HERE / "dev-picolibc" / "platform.c"], link
    return [], [], [*(["--specs=nano.specs"] if libc == "nano" else []), "--specs=nosys.specs", "-nostartfiles", "-lm"]


def build_firmware(work, toolchain, core, optimisation, libc, hal, app, output):
    """Links one FreeRTOS firmware from `app`'s main.c and dev-app's startup.c and dev.ld, as `fixture` links the
    fixtures: dev-app over FreeRTOS 11 with its own FreeRTOSConfig.h, dev-cube over ST's 10.3.1 with CubeMX's. Returns
    copies of the program's own objects (main and startup), beside `output`."""
    cube = app.name == "dev-cube"
    build = work / "build" / output.stem
    if build.exists():
        shutil.rmtree(build)
    kernel, wrapper, wrapper_includes = kernel_source(work, "freertos-st-V10.3.1" if cube else "freertos-V11.1.0")
    port = kernel / "portable" / "GCC" / FREERTOS_PORTS[core]
    sources = [app / "main.c", HERE / "dev-app" / "startup.c"]
    sources += [kernel / file for file in FREERTOS_FILES] + port_sources(port) + wrapper
    sources += [kernel / "portable" / "MemMang" / "heap_4.c"]
    flags = [*CORES[core], f"-{optimisation}", "-ffunction-sections", "-fdata-sections", "-g0"]
    flags += configuration_flags(core)
    if cube:
        flags.append("-DEMBSIG_CUBE")
    includes = [HERE / "freertos-cube" if cube else app, kernel / "include", port, *wrapper_includes]
    if hal:
        flags += ["-DSTM32F407xx", "-DUSE_HAL_DRIVER", "-DEMBSIG_HAL"]
        includes += [hal_configuration(work, build / "conf"), *hal_includes(work)]
        hal_source = work / "src" / "f4hal-v1.8.3" / "Src"
        sources += [hal_source / f"stm32f4xx_hal{module}.c" for module in DEV_HAL_MODULES]
        sources += [work / "src" / "cmsis-device-f4-v2.6.10" / "Source" / "Templates" / "system_stm32f4xx.c"]
    headers, platform, libraries = libc_flags(work, toolchain, core, libc)
    flags += [*headers, *(f"-I{path}" for path in includes)]
    sources = [*sources[:2], *platform, *sources[2:]]
    objects = compile_objects(toolchain, flags, sources, build / "obj")
    link = [toolchain.gcc, *CORES[core], "-Wl,--gc-sections", "-Wl,--build-id=none"]
    link += [f"-Wl,-T,{HERE / 'dev-app' / 'dev.ld'}", "-Wl,-e,Reset_Handler", *objects, *libraries, "-o", output]
    run(link)
    program = output.parent / "program"
    program.mkdir(parents=True, exist_ok=True)
    kept = []
    for obj in objects[:2 + len(platform)]:
        kept.append(program / obj.name)
        shutil.copy(obj, kept[-1])
    shutil.rmtree(build)
    return kept


def build_pico_firmware(work, toolchain, chip, optimisation, output):
    """Links dev-pico as the SDK does: its start-up code and linker script, and `--wrap` for the C library and libgcc
    functions it replaces. Returns the program's own objects and a reference of the SDK's, kept beside `output`."""
    sdk = "pico-sdk-2.1.1"
    build = work / "build" / output.stem
    if build.exists():
        shutil.rmtree(build)
    objects, flags = compile_pico(work, toolchain, sdk, chip, optimisation, build)
    program = output.parent / "program"
    program.mkdir(parents=True, exist_ok=True)
    main = program / "main.o"
    run([toolchain.gcc, *flags, "-c", HERE / "dev-pico" / "main.c", "-o", main])
    extra = []
    if chip == "rp2040":
        # The linker script wants 256 bytes of boot loader; which one depends on the flash chip.
        (build / "boot2.s").write_text('.section .boot2,"ax",%progbits\n.space 256\n')
        extra.append(build / "boot2.o")
        run([toolchain.gcc, *PICO_CHIPS[chip][1], "-c", build / "boot2.s", "-o", extra[0]])
    (build / "pico_flash_region.ld").write_text("FLASH(rx) : ORIGIN = 0x10000000, LENGTH = 2048k\n")
    nm = toolchain.tool("nm")
    wrapped = sorted(set(re.findall(r" [TtWw] __wrap_(\S+)", run([nm, *objects]).stdout)))
    script = work / "src" / sdk / "src" / "rp2_common" / "pico_crt0" / chip / "memmap_default.ld"
    link = [toolchain.gcc, *PICO_CHIPS[chip][1], "--specs=nosys.specs", "-nostartfiles", "-Wl,--gc-sections"]
    link += ["-Wl,--build-id=none", f"-Wl,-T,{script}", f"-L{build}", *(f"-Wl,--wrap={name}" for name in wrapped)]
    run([*link, main, *objects, *extra, "-lm", "-o", output])
    # The truth takes the functions under the names training does.
    unwrap(toolchain, chip, [output])
    unwrap(toolchain, chip, objects)
    library = program / "pico-sdk.elf"
    link_reference(toolchain, library, objects)
    shutil.rmtree(build)
    return [main], library


def build_nrfx_firmware(work, toolchain, chip, release, optimisation, libc, output):
    """Links dev-nrfx over `release`'s drivers, with only the drivers and instances it uses switched on and glue of
    its own. Returns the program's own objects and a reference of the drivers', kept beside `output`."""
    build = work / "build" / output.stem
    if build.exists():
        shutil.rmtree(build)
    drivers = ["CLOCK", "NVMC", "TIMER", "TIMER1", "RTC", "RTC0", "WDT", "WDT0", "GPIOTE", "GPIOTE0", "PPI", "DPPI",
               "TEMP"]
    if chip == "nrf51822":
        drivers += ["UART", "UART0", "TWI", "TWI0", "SPI", "SPI1", "ADC"]
    else:
        drivers += ["UARTE", "UARTE0", "TWIM", "TWIM1", "SPIM", "SPIM2", "SAADC", "PWM", "PWM0"]
    objects, flags = compile_nrfx(work, toolchain, release, chip, HERE / "dev-nrfx", optimisation, build, drivers)
    core = NRFX_CHIPS[chip][0]
    return link_drivers(work, toolchain, core, libc, HERE / "dev-nrfx" / "main.c", objects, flags, build, output)


def build_mcux_firmware(work, toolchain, chip, release, optimisation, libc, output):
    """Links dev-mcux over `release`'s drivers for `chip`, as build_nrfx_firmware does dev-nrfx."""
    build = work / "build" / output.stem
    if build.exists():
        shutil.rmtree(build)
    objects, flags = compile_mcux(work, toolchain, release, chip, [], optimisation, build)
    family = "KINETIS" if chip.startswith("MK") else "LPC55" if chip.startswith("LPC55") else "LPC8"
    flags = [*flags, f"-DMETER_{family}"]
    main = HERE / "dev-mcux" / "main.c"
    return link_drivers(work, toolchain, MCUX_CHIPS[chip][0], libc, main, objects, flags, build, output)


def link_drivers(work, toolchain, core, libc, main, objects, flags, build, output):
    """Links the program `main` over a vendor's drivers (`objects`, compiled in `build`, which it removes) for a chip
    with its flash at 0. Returns the program's own objects and a reference of the drivers', kept beside `output`."""
    program = output.parent / "program"
    program.mkdir(parents=True, exist_ok=True)
    headers, platform, libraries = libc_flags(work, toolchain, core, libc)
    own = compile_objects(toolchain, [*headers, *flags], [main, *platform], program)
    script = build / "dev.ld"
    script.write_text((HERE / "dev-app" / "dev.ld").read_text().replace("0x08000000", "0x00000000"))
    link = [toolchain.gcc, *CORES[core], *(["-u", "_printf_float"] if libc == "nano" else [])]
    link += ["-Wl,--gc-sections", "-Wl,--build-id=none", f"-Wl,-T,{script}", "-Wl,-e,Reset_Handler"]
    run([*link, *own, *objects, *libraries, "-o", output])
    library = program / f"{main.parent.name.removeprefix('dev-')}.elf"
    link_reference(toolchain, library, objects)
    shutil.rmtree(build)
    return own, library


def dev(work, evaluator, cells):
    """The dev split under WORK/dev/<cell>/: the symbolized firmware, its stripped twin and its libid truth (the
    functions the same toolchain's library references define, minus the dev program's objects). A dev
    toolchain's references are linked first, into WORK/refs-dev/<release>; the 13.3 cells use training's."""
    for name in cells:
        release, core, optimisation, libc, hal, app = DEV_CELLS[name]
        toolchain = Toolchain(work, release)
        if release in DEV_TOOLCHAINS or release in ZEPHYR_SDKS:
            libraries = work / "refs-dev" / release
            if not libraries.exists():
                partial = libraries.with_name(release + ".partial")
                refs(work, [release], partial)
                partial.rename(libraries)
            libraries = sorted(libraries.glob("*.elf"))
        else:
            libraries = sorted((work / "refs").glob(f"*-gcc{toolchain.version}-*.elf"))
        if not libraries:
            raise RuntimeError(f"{name}: no library references for {release}")
        cell = work / "dev" / name
        if cell.exists():
            shutil.rmtree(cell)
        cell.mkdir(parents=True)
        elf = cell / f"{name}.elf"
        if app == "dev-pico":
            program, library = build_pico_firmware(work, toolchain, core, optimisation, elf)
            libraries = [library, *libraries]
        elif app.startswith("nrfx-"):
            program, library = build_nrfx_firmware(work, toolchain, core, app, optimisation, libc, elf)
            libraries = [library, *libraries]
        elif app.startswith("mcux-"):
            program, library = build_mcux_firmware(work, toolchain, core, app, optimisation, libc, elf)
            libraries = [library, *libraries]
        else:
            program = build_firmware(work, toolchain, core, optimisation, libc, hal, HERE / app, elf)
        if libc.startswith("picolibc-"):  # No reference of the toolchain holds the library built for this program.
            reference = cell / "picolibc.ref.elf"
            archive = work / "build" / f"{libc}-gcc{toolchain.version}-{core}" / "libc.a"
            link_reference(toolchain, reference, ["--whole-archive", archive, "--no-whole-archive",
                                                  toolchain.libraries(core)[1]])
            libraries = [reference, *libraries]
        stripped = cell / f"{name}.stripped.elf"
        run([evaluator, "strip", elf, stripped])
        truth = library_truth(evaluator, elf, stripped, libraries, program)
        (cell / f"{name}.truth.json").write_text(truth)
        print(f"{elf}: GCC {toolchain.version} {core} -{optimisation} {libc}", file=sys.stderr)


def negative_sources():
    """The negative libraries, pinned as the flywheel corpus pins them (tools/flywheel/corpus.json): name ->
    (url, sha256, (include directories, sources))."""
    corpus = json.loads((REPO / "tools" / "flywheel" / "corpus.json").read_text())
    wanted = {"zlib": "1.3.1", "lz4": "1.10.0", "cjson": "1.7.18", "inih": "r58", "tinyexpr": "1.1.1"}
    found = {}
    for library in corpus["libraries"]:
        version = wanted.get(library["name"].lower())
        for entry in library["versions"]:
            if entry["version"] == version:
                found[f"neg-{library['name'].lower()}-{version}"] = (
                    entry["url"], entry["sha256"], (library["include"], library["sources"]))
    if len(found) != len(wanted):
        raise RuntimeError(f"negative sources: found {sorted(found)} of {sorted(wanted)} in tools/flywheel/corpus.json")
    return found


# The negative libraries: the operand tier's tombstones, and the held-out gate (other libraries, another GCC
# release and other options): name -> (toolchain release, optimisation levels, libraries).
NEGATIVE_SETS = {
    "tombstones": ("13.2.rel1", ["Os", "O2"], ["lz4", "cjson", "tinyexpr"]),
    "gate": ("12.2.rel1", ["O1", "O3"], ["zlib", "inih"]),
}


def negatives(work, which, out):
    """Thumb references of one negative set (no embedded signature covers its libraries) for three cores, linked
    like the library references (stubs for the C library they call). Any name on them is false."""
    release, optimisations, libraries = NEGATIVE_SETS[which]
    out.mkdir(parents=True, exist_ok=True)
    toolchain = Toolchain(work, release)

    def build(root, flags, sources, output):
        objects = compile_objects(toolchain, flags, sources, work / "build" / output.stem)
        link_reference(toolchain, output, objects)
        shutil.rmtree(work / "build" / output.stem)

    tasks = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        for name, (_, _, (include, sources)) in negative_sources().items():
            if name.split("-")[1] not in libraries:
                continue
            root = work / "src" / name
            for core in ["m0", "m3", "m4f"]:
                for optimisation in optimisations:
                    flags = [*CORES[core], f"-{optimisation}", "-ffunction-sections", "-g0", "-w"]
                    flags += [f"-I{root / path}" for path in include]
                    output = out / f"{name}-gcc{toolchain.version}-{core}-{optimisation}.elf"
                    tasks.append(pool.submit(build, root, flags, [root / source for source in sources], output))
        for task in tasks:
            task.result()
    print(f"{len(tasks)} negative references in {out}", file=sys.stderr)


# 11.3.rel1's own header does not say (`_NEWLIB_VERSION` is an unfilled template there).
NEWLIB_VERSIONS = {"10.3-2021.10": "4.1.0", "11.3.rel1": "4.2.0", "12.3.rel1": "4.3.0", "13.3.rel1": "4.4.0",
                   "14.3.rel1": "4.5.0", "15.2.rel1": "4.5.0"}
GCC_VERSIONS = {"10.3-2021.10": "10.3.1", "11.3.rel1": "11.3.1", "12.3.rel1": "12.3.1", "13.3.rel1": "13.3.1",
                "14.3.rel1": "14.3.1", "15.2.rel1": "15.2.1"}
RECIPE = ("tools/embedded-signatures/build.py {step}; hashed by crates/rampage-eval/examples/embedded_signatures.rs "
          "(scheme 3 over discovered extents, collision-safe union, exact fallbacks withheld)")


OPERAND_RECIPE = ("tools/embedded-signatures/build.py {step}; hashed by "
                  "crates/rampage-eval/examples/embedded_operands.rs (scheme 4: scheme 3 with Thumb load/store offsets "
                  "and stack adjustments masked; collision-safe union, the negative split as tombstones)")


def profiles(releases, operands=False):
    """The bundled index's build profiles: one per library and toolchain (`operands`: the operand tier's, whose
    kernels also include the hooks configuration)."""
    recipe = OPERAND_RECIPE if operands else RECIPE
    multilibs = "thumb v6-m/nofp, v7-m/nofp, v7e-m/nofp, v7e-m+fp/hard, v7e-m+dp/hard, v8-m.main+fp/hard"
    rows = []
    for release in releases:
        gcc = GCC_VERSIONS[release]
        host = "darwin-x86_64" if release in X86_64_URLS else "darwin-arm64"
        compiler = f"Arm GNU Toolchain {release} (GCC {gcc}), {host} binary release"
        for library, version, license_, scope in [
            ("newlib-nano", NEWLIB_VERSIONS[release], "newlib (BSD-style; COPYING.NEWLIB)", "libc_nano.a"),
            ("newlib", NEWLIB_VERSIONS[release], "newlib (BSD-style; COPYING.NEWLIB)", "libc.a"),
            ("newlib-libm", NEWLIB_VERSIONS[release], "newlib (BSD-style; COPYING.NEWLIB)", "libm.a"),
            ("libgcc", gcc, "GPL-3.0-or-later WITH GCC-exception-3.1", "libgcc.a"),
        ]:
            rows.append({
                "id": f"{library}-{version}-gcc{gcc}-armv6m-armv7m",
                "library": library,
                "version": version,
                "target": f"arm-none-eabi {multilibs}",
                "compiler": compiler,
                "optimization": "prebuilt multilib archives as the toolchain ships them (build flags unrecorded)",
                "license": license_,
                "source": toolchain_url(release),
                "source_recipe": recipe.format(step=f"refs: whole-archive link of {scope} per multilib"),
                "archive_sha256": TOOLCHAINS[release],
                "archive_identity_unavailable": None,
            })
        for kernel, configs in FREERTOS_CONFIGS.items():
            url, digest = SOURCES[kernel]
            st = "cube" in configs
            configs = ", ".join(configs + (["hooks"] if operands and not st else []))
            wrapper = " and CMSIS-RTOS2 wrapper" if st else ""
            rows.append({
                "id": f"{kernel}-gcc{gcc}-cm0-cm3-cm4f-cm7-cm33",
                "library": f"freertos-kernel{' (STMicroelectronics copy) with cmsis_os2' if st else ''}",
                "version": kernel.split("-V")[1],
                "target": "arm-none-eabi cortex-m0 (ARM_CM0), cortex-m3 (ARM_CM3), cortex-m4 hard float (ARM_CM4F), "
                          "cortex-m7 hard float (ARM_CM7/r0p1), cortex-m33 hard float (ARM_CM33_NTZ)",
                "compiler": compiler,
                "optimization": " ".join(f"-{level}" for level in OPTIMISATIONS),
                "license": "MIT (kernel); Apache-2.0 (CMSIS-RTOS2 wrapper)" if st else "MIT",
                "source": url,
                "source_recipe": recipe.format(step=f"refs: kernel, port{wrapper} and heap_4 with the {configs} "
                                               "FreeRTOSConfig.h under tools/embedded-signatures"),
                "archive_sha256": digest,
                "archive_identity_unavailable": None,
            })
        for sdk, chips in PICO_SDKS.items():
            url, digest = SOURCES[sdk]
            targets = {"rp2040": "RP2040 (cortex-m0plus)", "rp2350": "RP2350 (cortex-m33, softfp)"}
            rows.append({
                "id": f"{sdk}-gcc{gcc}-{'-'.join(chips)}",
                "library": "pico-sdk (the libraries a default program can link)",
                "version": sdk.rsplit("-", 1)[1],
                "target": f"arm-none-eabi {', '.join(targets[chip] for chip in chips)}",
                "compiler": compiler,
                "optimization": " ".join(f"-{level}" for level in OPTIMISATIONS),
                "license": "BSD-3-Clause; MIT (pico_printf)",
                "source": url,
                "source_recipe": recipe.format(step="refs: the SDK's sources with its default configuration, without "
                                               "its CMake"),
                "archive_sha256": digest,
                "archive_identity_unavailable": None,
            })
        for name, chips in NRFX_RELEASES.items():
            url, digest = SOURCES[name]
            targets = {
                "nrf51822": "nRF51822 (cortex-m0)",
                "nrf52832": "nRF52832 (cortex-m4 hard float)",
                "nrf52840": "nRF52840 (cortex-m4 hard float)",
                "nrf5340": "nRF5340 application core (cortex-m33 hard float)",
                "nrf9160": "nRF9160 non-secure (cortex-m33 hard float)",
            }
            rows.append({
                "id": f"{name}-gcc{gcc}-{'-'.join(chip.removeprefix('nrf') for chip in chips)}",
                "library": "nrfx (Nordic Semiconductor's peripheral drivers and system files)",
                "version": name.split("-v")[1],
                "target": f"arm-none-eabi {', '.join(targets[chip] for chip in chips)}",
                "compiler": compiler,
                "optimization": " ".join(f"-{level}" for level in NRFX_OPTIMISATIONS),
                "license": "BSD-3-Clause; Apache-2.0 (CMSIS core)",
                "source": url,
                "source_recipe": recipe.format(step="refs: every driver of the chip's template configuration, with "
                                               "the glue headers under tools/embedded-signatures/nrfx"),
                "archive_sha256": digest,
                "archive_identity_unavailable": None,
            })
        for name, chips in MCUX_RELEASES.items():
            url, digest = SOURCES[name]
            targets = {
                "LPC845": "LPC845 (cortex-m0plus)",
                "MK64F12": "MK64F12 (cortex-m4 hard float)",
                "MIMXRT1062": "MIMXRT1062 (cortex-m7 hard float)",
                "LPC55S69": "LPC55S69 core 0 (cortex-m33 hard float)",
            }
            rows.append({
                "id": f"{name}-gcc{gcc}-{'-'.join(chip.lower() for chip in chips)}",
                "library": "mcux-sdk (NXP's MCUXpresso peripheral drivers and system files)",
                "version": name.removeprefix("mcux-"),
                "target": f"arm-none-eabi {', '.join(targets[chip] for chip in chips)}",
                "compiler": compiler,
                "optimization": " ".join(f"-{level}" for level in MCUX_OPTIMISATIONS),
                "license": "BSD-3-Clause; Apache-2.0 (CMSIS core)",
                "source": url,
                "source_recipe": recipe.format(step="refs: every driver the SDK lists for the chip, with assertions "
                                               "and with NDEBUG"),
                "archive_sha256": digest,
                "archive_identity_unavailable": None,
            })
        if release in PICOLIBC_COMPILERS:
            version = PICOLIBC_VERSIONS[PICOLIBC_SOURCE]
            rows.append({
                "id": f"picolibc-{version}-source-gcc{gcc}-armv6m-armv7m",
                "library": "picolibc",
                "version": version,
                "target": f"arm-none-eabi {multilibs}",
                "compiler": compiler,
                "optimization": " ".join(f"-{level}" for level in PICOLIBC_OPTIMISATIONS),
                "license": "BSD-style (COPYING.picolibc)",
                "source": PICOLIBC_URL.format(v=version),
                "source_recipe": recipe.format(step="refs: the sources of Zephyr SDK 0.17.4's archive with its "
                                               "picolibc.h, without thread-local storage"),
                "archive_sha256": PICOLIBC_SHA256[version],
                "archive_identity_unavailable": None,
            })
        url, digest = SOURCES["f4hal-v1.8.3"]
        rows.append({
            "id": f"stm32f4xx-hal-driver-1.8.3-gcc{gcc}-cm4f",
            "library": "stm32f4xx-hal-driver (HAL and LL, with cmsis-device-f4 2.6.10 system file, CMSIS 5.9.0 core)",
            "version": "1.8.3",
            "target": "arm-none-eabi cortex-m4 hard float, STM32F407xx, every HAL module enabled",
            "compiler": compiler,
            "optimization": " ".join(f"-{level}" for level in OPTIMISATIONS),
            "license": "BSD-3-Clause (HAL/LL); Apache-2.0 (cmsis-device-f4, CMSIS core)",
            "source": url,
            "source_recipe": recipe.format(step="refs: every Src/*.c except templates"),
            "archive_sha256": digest,
            "archive_identity_unavailable": None,
        })
    for release in PICOLIBC_TRAINING if releases == TRAINING else []:
        version = PICOLIBC_VERSIONS[release]
        file, digest = ZEPHYR_SDKS[release]
        sdk = release.removeprefix("zephyr-")
        for library, number, license_, scope in [
            ("picolibc", version, "BSD-style (COPYING.picolibc)", "picolibc's libc.a"),
            ("libgcc", "12.2.0", "GPL-3.0-or-later WITH GCC-exception-3.1", "libgcc.a"),
        ]:
            rows.append({
                "id": f"{library}-{number}-{release}-armv6m-armv7m",
                "library": library,
                "version": number,
                "target": f"arm-zephyr-eabi {multilibs}",
                "compiler": f"Zephyr SDK {sdk} (GCC 12.2.0), darwin-arm64 binary release",
                "optimization": "prebuilt multilib archives as the toolchain ships them (build flags unrecorded)",
                "license": license_,
                "source": ZEPHYR_URL.format(v=sdk, file=file),
                "source_recipe": recipe.format(step=f"refs: whole-archive link of {scope} per multilib"),
                "archive_sha256": digest,
                "archive_identity_unavailable": None,
            })
    rows.append({
        "id": "compiler-rt-builtins-22.1.8-clang22.1.8-armv6m-armv7m",
        "library": "LLVM compiler-rt builtins",
        "version": "22.1.8",
        "target": "thumbv6m-none-eabi, thumbv7m-none-eabi, thumbv7em-none-eabi, thumbv7em-none-eabihf",
        "compiler": "Homebrew clang 22.1.8",
        "optimization": "-O2 -Os -O3",
        "license": "Apache-2.0 WITH LLVM-exception",
        "source": COMPILER_RT_URL,
        "source_recipe": recipe.format(step="compiler-rt: generic C builtins with the ARM assembly replacing them"),
        "archive_sha256": COMPILER_RT_SHA256,
        "archive_identity_unavailable": None,
    })
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["fetch", "refs", "compiler-rt", "fixture", "profiles", "dev", "negatives"])
    parser.add_argument("--dev", action="store_true", help="fetch: the dev split's toolchains and negative sources")
    parser.add_argument("--operands", action="store_true", help="profiles: the operand tier's index profiles")
    parser.add_argument("--gate", action="store_true", help="negatives: the held-out negative gate")
    parser.add_argument("--cell", action="append", help="dev: build only these cells (default: all)")
    parser.add_argument("--config", action="append", choices=["full", "small", "hooks"],
                        help="refs: only the FreeRTOS kernels in these configurations (hooks: the operand tier's and "
                        "call graph's extra references, into WORK/refs-hooks)")
    parser.add_argument("--work", type=Path, default=Path("/private/var/tmp/rampage-embsig-work"))
    parser.add_argument("--toolchain", action="append", help="toolchain release (refs: default the training set)")
    parser.add_argument("--clang", action="append", help="compiler-rt: clang executable (default: Homebrew llvm@22)")
    parser.add_argument("--output", type=Path, help="refs: default WORK/refs; fixture: default WORK/fixtures")
    parser.add_argument("--eval", type=Path, help="fixture: rampage-eval, to write the committed stripped ELFs, raw "
                        "images and truth into tests/fixtures; dev: rampage-eval (required)")
    arguments = parser.parse_args()
    work = arguments.work.resolve()
    if arguments.command == "fetch":
        fetch(work, arguments.dev)
    elif arguments.command == "dev":
        if not arguments.eval:
            parser.error("dev needs --eval PATH-TO-rampage-eval")
        dev(work, arguments.eval.resolve(), arguments.cell or list(DEV_CELLS))
    elif arguments.command == "negatives":
        which = "gate" if arguments.gate else "tombstones"
        default = work / ("negatives-gate" if arguments.gate else "negatives")
        negatives(work, which, arguments.output or default)
    elif arguments.command == "refs":
        default = work / ("refs-hooks" if arguments.config == ["hooks"] else "refs")
        refs(work, arguments.toolchain or TRAINING, arguments.output or default, arguments.config)
    elif arguments.command == "compiler-rt":
        clangs = arguments.clang or ["/opt/homebrew/opt/llvm@22/bin/clang"]
        compiler_rt_refs(work, clangs, arguments.output or work / "refs")
    elif arguments.command == "profiles":
        print(json.dumps(profiles(arguments.toolchain or TRAINING, arguments.operands), indent=2))
    else:
        destination = arguments.output or work / "fixtures"
        destination.mkdir(parents=True, exist_ok=True)
        fixture(work, (arguments.toolchain or [HELD_OUT])[0], destination, arguments.eval)


if __name__ == "__main__":
    main()
