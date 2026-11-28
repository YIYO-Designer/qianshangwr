/* SPDX-License-Identifier: MIT
 * 微信读书 App 通道签名内核（GenSignature）。
 * WeRead App-channel signature kernel: the native `weread::GenSignature` (libencrypt.so)
 * reproduced byte-for-byte, plus a dependency-free SHA-256.
 *
 * 与网页通道的 `sign_query()` 完全无关：那一套只用于 weread.qq.com 的 /web 接口。
 * Nothing here is shared with the web channel's `sign_query()`; that one only serves
 * weread.qq.com's /web endpoints.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>

/*
 * GenSignature：256 字节替换表逐字节重映射 → 追加盐 "5a6f1" → 无符号字典序排序 →
 * 无分隔拼接 → XOR 取键左旋 + SHA-256，连做两轮。输出 64 位小写 hex。
 *
 * elements 是字符串数组；count 为元素个数（盐由函数自己追加，调用方不要传）。
 * 失败（内存不足 / count 为 0）返回 false，out 保持不变。out 至少 65 字节。
 *
 * GenSignature: remap every UTF-8 byte through a 256-byte table, append the salt
 * "5a6f1", sort the remapped items by unsigned byte order, concatenate without
 * separators, then run XOR-key byte rotation + SHA-256 twice. 64 lowercase hex.
 */
bool wr_gen_signature(const char *const *elements, unsigned count, char out[65]);

/* 普通 SHA-256，小写 hex（登录首包 signature 与上报 sg 都用它）。
 * Plain SHA-256 as lowercase hex: the first-packet login signature and the report `sg`. */
bool wr_sha256_hex(const char *text, char out[65]);
