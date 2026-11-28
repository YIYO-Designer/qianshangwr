#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Kiikoread-Personal-Study-1.0
"""中文：用归档里的 Python 参考实现（libencrypt.so GenSignature 的等价实现）逐条对照 C 内核，
覆盖 ASCII、中文、空串与 1~5 个元素的组合；同时校验 SHA-256 与标准向量一致。
English: Cross-check the C GenSignature kernel against the archive's Python reference over ASCII,
Chinese, empty strings and 1-5 element sets, and verify plain SHA-256 against known vectors.
"""
import base64, hashlib, random, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "main/book/weread_sign.c"

TABLE = base64.b64decode(
    "NMpVQB22k8YxMCk1Mqe4EcK1FvqLsSSkEJAE6Qj4O4qcjET5vFxp4qHa0tN1ifceLVBW13JTvyL7IA8BLkWH"
    "bmZI8uDN/mepQ/SUUc6lSu4TJo7MqjMUXQ45u8+RK4FN6pnsGiyFxdk2dEsY4fE9nUGftBcN1ky+3K+XK"
    "HfwYv9xwcgnj2xoqJvmWRwbEgmYTj8GNwC6HwoZL8nV0FdJb/0l5GEMQsuWZF/brWAjjZptw8RePrmSar"
    "1bB392le1Pq4R6gOd4x+Xrc4Nr/DhGfUdls1JjOgXR76Om3p48Aq6ye6D28yrArIYDWlQL9YLUfuPfsNj"
    "dIeh8iKJ5WHC3FQ=="
)
SALT = b"5a6f1"
assert len(TABLE) == 256


def gen_signature(elements):
    items = [bytes(TABLE[b] for b in e.encode("utf-8")) for e in elements] + [SALT]
    items.sort()
    src = b"".join(items)

    def mix(data):
        key = 0
        for b in data:
            key ^= b
        key %= 11
        n = len(data)
        out = bytearray(n)
        for i, b in enumerate(data):
            out[(key + i) % n] = b
        return hashlib.sha256(bytes(out)).hexdigest()

    return mix(bytes.fromhex(mix(src)))


CASES = [
    ["397844434", "0123456789abcdef0123456789abcdef", "1795860000123", "123", "refresh-token-示例"],
    ["guest", "device", "1795860000", "42", "payload"],
    ["浅殇°", "微读"],
    [""],
    ["a", "b", "c"],
    ["vid", "device", "app", "book", "0", "Asia/Shanghai", "180", "0", "1795856400", "Asia/Shanghai", "180", "0"],
]

rng = random.Random(20261128)
alphabet = "abcdefghijklmnopqrstuvwxyz0123456789-_./+=中文测试°"
for _ in range(40):
    n = rng.randint(1, 5)
    CASES.append(["".join(rng.choice(alphabet) for _ in range(rng.randint(0, 24))) for _ in range(n)])

probe = r"""
#include <stdio.h>
#include <string.h>
#include "weread_sign.h"
int main(void){
    char line[4096];
    while (fgets(line, sizeof(line), stdin)) {
        line[strcspn(line, "\r\n")] = 0;
        char raw[4096];
        snprintf(raw, sizeof(raw), "%s", line);
        char *fields[32]; unsigned n = 0;
        char *p = line;
        /* 元素用 \x1f 分隔，空串也保留位置 */
        fields[n++] = p;
        while (*p && n < 32) {
            if (*p == '\x1f') { *p = 0; fields[n++] = p + 1; }
            ++p;
        }
        char sig[65];
        if (!wr_gen_signature((const char *const *)fields, n, sig)) { puts("ERR"); continue; }
        char sha[65];
        wr_sha256_hex(raw, sha);
        printf("%s %s\n", sig, sha);
    }
    return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    Path(tmp, "probe.c").write_text(probe)
    binary = Path(tmp, "probe")
    subprocess.run(
        ["gcc", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-I", str(SOURCE.parent),
         str(SOURCE), str(Path(tmp, "probe.c")), "-o", str(binary)],
        check=True,
    )
    payload = "".join("\x1f".join(case) + "\n" for case in CASES)
    result = subprocess.run([str(binary)], input=payload, text=True, capture_output=True, check=True)
    lines = result.stdout.strip().splitlines()
    assert len(lines) == len(CASES), (len(lines), len(CASES))
    for case, line in zip(CASES, lines):
        expected_sig, expected_sha = line.split()
        assert expected_sig == gen_signature(case), (case, expected_sig)
        assert expected_sha == hashlib.sha256("\x1f".join(case).encode()).hexdigest(), case

# 标准 SHA-256 向量：空串与 "abc"
assert hashlib.sha256(b"").hexdigest() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
assert hashlib.sha256(b"abc").hexdigest() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
print(f"ok: {len(CASES)} signature cases match the reference, sha256 vectors ok")
