#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
通用多层对称加密/解密/无痕验密引擎 (vault.py v2.1)
- 仅依赖 pyca/cryptography (>= 44.0.0)
- 支持 6 个现代主力 AEAD:
    AES-256-GCM / CHACHA20-POLY1305 / AES-256-GCM-SIV / AES-256-SIV / AES-256-OCB3 / AES-256-CCM
- 支持 16 个哈希算法（含 SHAKE128/SHAKE256 可扩展输出，已排除 SM3；低于 256 bit 需 allow_legacy_hash = true）
- 默认 key_binding = bound_all（全层密钥耦合绑定，乘法级破解门槛）
- 默认 Argon2id = 1 GiB (1048576 KiB)
- 支持流式无痕验密 (verify 命令 & 加密自检均不落地明文)、外层文件头预检、自动分片与 .sha256 清单
"""

from __future__ import annotations

import argparse
import base64
import configparser
from dataclasses import dataclass
import getpass
import hashlib
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tarfile
import tempfile
from typing import Dict, List, Optional, Tuple

try:
    from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import (
        AESCCM,
        AESGCM,
        AESGCMSIV,
        AESOCB3,
        AESSIV,
        ChaCha20Poly1305,
    )
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError as exc:
    print(
        '缺少或版本过低的依赖库，请先执行: pip install "cryptography>=44.0.0"\n'
        f"详细错误: {exc}",
        file=sys.stderr,
    )
    sys.exit(1)


MAGIC = b"PYVLT001"
# 固定 40 字节密文头：8s(magic) + B(cipher_id) + I(chunk_size) + I(mem_kib) + H(iters) + B(lanes) + 4s(reserved) + 16s(salt)
HEADER_STRUCT = struct.Struct(">8sBIIHB4s16s")

CIPHER_NAME_TO_ID: Dict[str, int] = {
    "AES-256-GCM": 1,
    "CHACHA20-POLY1305": 2,
    "AES-256-GCM-SIV": 3,
    "AES-256-SIV": 4,       # 64字节 (512位) 双密钥模式
    "AES-256-OCB3": 5,
    "AES-256-CCM": 6,       # 11字节 Nonce + 16字节完整认证标签
}
CIPHER_ID_TO_NAME: Dict[int, str] = {v: k for k, v in CIPHER_NAME_TO_ID.items()}

# 满 256 bit 及以上强哈希（已排除 SM3）
STRONG_HASHES = {
    "none",
    "sha256",
    "sha384",
    "sha512",
    "sha512_256",
    "sha3_256",
    "sha3_384",
    "sha3_512",
    "blake2b",
    "blake2s",
    "shake_256",
}
# 低于 256 bit（128 / 160 / 224 bit）全部归入旧/低位哈希，需显式开启 allow_legacy_hash = true 才放行
LEGACY_HASHES = {
    "md5",
    "sha1",
    "sha224",
    "sha512_224",
    "sha3_224",
    "shake_128",
}
ALL_HASHES = STRONG_HASHES | LEGACY_HASHES

HASH_ALIASES = {
    "shake256": "shake_256",
    "shake128": "shake_128",
}

CRYPTO_HASH_FACTORIES = {
    "sha224": lambda _xof: hashes.SHA224(),
    "sha256": lambda _xof: hashes.SHA256(),
    "sha384": lambda _xof: hashes.SHA384(),
    "sha512": lambda _xof: hashes.SHA512(),
    "sha512_224": lambda _xof: hashes.SHA512_224(),
    "sha512_256": lambda _xof: hashes.SHA512_256(),
    "sha3_224": lambda _xof: hashes.SHA3_224(),
    "sha3_256": lambda _xof: hashes.SHA3_256(),
    "sha3_384": lambda _xof: hashes.SHA3_384(),
    "sha3_512": lambda _xof: hashes.SHA3_512(),
    "blake2b": lambda _xof: hashes.BLAKE2b(64),
    "blake2s": lambda _xof: hashes.BLAKE2s(32),
    "shake_128": lambda xof: hashes.SHAKE128(xof),
    "shake_256": lambda xof: hashes.SHAKE256(xof),
    "md5": lambda _xof: hashes.MD5(),
    "sha1": lambda _xof: hashes.SHA1(),
}

DEFAULT_ARGON2_MEM_KIB = 1048576  # 1 GiB (1024 * 1024 KiB)


@dataclass
class GlobalConfig:
    compress: bool = True
    split_size_mb: int = 80
    verify_after_encrypt: bool = True
    verify_reenter: bool = False
    key_binding: str = "bound_all"   # bound_all | independent
    write_manifest: bool = True
    exclude_git: bool = True
    tmp_dir: Optional[str] = None


@dataclass
class LayerConfig:
    name: str
    source_file: Path
    passphrase: Optional[str]
    prompt_passphrase: bool
    encoding: str
    strip_input: bool
    hash_algo: str
    xof_bytes: int
    allow_legacy_hash: bool
    hash_rounds: int
    hash_format: str
    slice_len: int
    enable_tweak: bool
    global_map: Dict[str, str]
    seq_map: Dict[str, List[str]]
    overflow_mode: str     # stop | cycle | error
    case_sensitive: bool
    single_pass: bool
    cipher: str
    chunk_size_mb: int
    argon2_mem_kib: int
    argon2_iters: int
    argon2_lanes: int


def parse_bool(val: str, default: bool = False) -> bool:
    if val is None or val == "":
        return default
    v = val.strip().lower()
    if v in {"1", "true", "yes", "on"}:
        return True
    if v in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"无效的布尔值: {val}")


def parse_global_map(raw: str) -> Dict[str, str]:
    """解析全量映射规则，格式示例: 3:9, 7:0"""
    result: Dict[str, str] = {}
    if not raw or not raw.strip():
        return result
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        if ":" not in item:
            raise ValueError(f"global_map 格式错误（应为 原字符:目标字符）: {item}")
        src, dst = item.split(":", 1)
        if len(src) != 1 or dst == "":
            raise ValueError(f"global_map 源字符必须为单字符且目标不能为空: {item}")
        if src in result:
            raise ValueError(f"global_map 存在重复源字符: {src}")
        result[src] = dst
    return result


def parse_seq_map(raw: str) -> Dict[str, List[str]]:
    """解析按出现顺序替换规则，格式示例: a:b,c,d | f:X,Y"""
    result: Dict[str, List[str]] = {}
    if not raw or not raw.strip():
        return result
    for entry in raw.split("|"):
        entry = entry.strip()
        if not entry:
            continue
        if ":" not in entry:
            raise ValueError(f"seq_map 格式错误（应为 原字符:替身1,替身2,...）: {entry}")
        src, dst_list_raw = entry.split(":", 1)
        if len(src) != 1:
            raise ValueError(f"seq_map 源字符必须为单字符: {entry}")
        dsts = [x.strip() for x in dst_list_raw.split(",") if x.strip() != ""]
        if not dsts:
            raise ValueError(f"seq_map 目标列表不能为空: {entry}")
        if src in result:
            raise ValueError(f"seq_map 存在重复源字符: {src}")
        result[src] = dsts
    return result


def validate_tweak_rules(
    layer_name: str,
    global_map: Dict[str, str],
    seq_map: Dict[str, List[str]],
    case_sensitive: bool,
) -> None:
    if case_sensitive:
        overlap = set(global_map.keys()) & set(seq_map.keys())
        if overlap:
            raise ValueError(f"[{layer_name}] global_map 与 seq_map 存在冲突字符: {overlap}")
        return

    seen_g: Dict[str, str] = {}
    for k in global_map:
        lk = k.lower()
        if lk in seen_g:
            raise ValueError(
                f"[{layer_name}] case_sensitive=false 时 global_map 存在重复字符 '{k}' 与 '{seen_g[lk]}'"
            )
        seen_g[lk] = k

    seen_s: Dict[str, str] = {}
    for k in seq_map:
        lk = k.lower()
        if lk in seen_s:
            raise ValueError(
                f"[{layer_name}] case_sensitive=false 时 seq_map 存在重复字符 '{k}' 与 '{seen_s[lk]}'"
            )
        seen_s[lk] = k

    overlap = set(seen_g.keys()) & set(seen_s.keys())
    if overlap:
        raise ValueError(f"[{layer_name}] 忽略大小写后 global_map 与 seq_map 存在冲突字符: {overlap}")


def parse_layer_section(
    name: str,
    sec: configparser.SectionProxy,
    source_file: Path,
) -> LayerConfig:
    passphrase_raw = sec.get("passphrase", fallback="")
    prompt_flag = parse_bool(sec.get("prompt_passphrase", fallback="false"))

    if passphrase_raw != "" and not prompt_flag:
        print(
            f"[安全警告] [{name}] 在 {source_file.name} 中检测到明文 passphrase！"
            "正式封存建议清空 passphrase 并设置 prompt_passphrase = true。",
            file=sys.stderr,
        )
        passphrase: Optional[str] = passphrase_raw
    else:
        passphrase = None

    encoding = sec.get("encoding", fallback="utf-8").strip()
    strip_input = parse_bool(sec.get("strip_input", fallback="false"))

    hash_algo = sec.get("hash_algo", fallback="sha3_512").strip().lower()
    hash_algo = HASH_ALIASES.get(hash_algo, hash_algo)
    if hash_algo not in ALL_HASHES:
        raise ValueError(f"[{name}] 不支持的 hash_algo: {hash_algo}（可选: {sorted(ALL_HASHES)}）")

    xof_bytes = sec.getint("xof_bytes", fallback=64)
    if not (1 <= xof_bytes <= 1024):
        raise ValueError(f"[{name}] xof_bytes 必须在 1~1024 字节之间")

    allow_legacy_hash = parse_bool(sec.get("allow_legacy_hash", fallback="false"))
    is_short_shake256 = (hash_algo == "shake_256" and xof_bytes < 32)
    if hash_algo in LEGACY_HASHES or is_short_shake256:
        if not allow_legacy_hash:
            raise ValueError(
                f"[{name}] {hash_algo}（xof_bytes={xof_bytes}）强度低于 256 bit。"
                "若确定仅用于假随机洗牌，请在该层显式设置 allow_legacy_hash = true"
            )
        print(
            f"[提示] [{name}] 已通过 allow_legacy_hash=true 启用低位配置 {hash_algo}（xof_bytes={xof_bytes}）。",
            file=sys.stderr,
        )

    hash_rounds = sec.getint("hash_rounds", fallback=1)
    if hash_rounds < 1:
        raise ValueError(f"[{name}] hash_rounds 必须 >= 1")

    hash_format = sec.get("hash_format", fallback="hex_lower").strip().lower()
    if hash_format not in {"hex_lower", "hex_upper", "base64"}:
        raise ValueError(f"[{name}] 不支持的 hash_format: {hash_format}")

    slice_len = sec.getint("slice_len", fallback=0)
    if slice_len < 0:
        raise ValueError(f"[{name}] slice_len 不能为负数")

    enable_tweak = parse_bool(sec.get("enable_tweak", fallback="false"))
    global_map = parse_global_map(sec.get("global_map", fallback=""))
    seq_map = parse_seq_map(sec.get("seq_map", fallback=""))

    overflow_mode = sec.get("overflow_mode", fallback="stop").strip().lower()
    if overflow_mode not in {"stop", "cycle", "error"}:
        raise ValueError(f"[{name}] 不支持的 overflow_mode: {overflow_mode}（可选: stop/cycle/error）")

    case_sensitive = parse_bool(sec.get("case_sensitive", fallback="true"), default=True)
    single_pass = parse_bool(sec.get("single_pass", fallback="true"), default=True)

    if enable_tweak:
        validate_tweak_rules(name, global_map, seq_map, case_sensitive)

    cipher = sec.get("cipher", fallback="AES-256-GCM").strip().upper()
    if cipher not in CIPHER_NAME_TO_ID:
        raise ValueError(f"[{name}] 不支持的 cipher: {cipher}（可选: {list(CIPHER_NAME_TO_ID.keys())}）")

    chunk_size_mb = sec.getint("chunk_size_mb", fallback=4)
    if not (1 <= chunk_size_mb <= 256):
        raise ValueError(f"[{name}] chunk_size_mb 必须在 1~256 之间")

    argon2_mem_kib = sec.getint("argon2_mem_kib", fallback=DEFAULT_ARGON2_MEM_KIB)
    argon2_iters = sec.getint("argon2_iters", fallback=3)
    argon2_lanes = sec.getint("argon2_lanes", fallback=4)

    if not (1024 <= argon2_mem_kib <= 4294967295):
        raise ValueError(f"[{name}] argon2_mem_kib 超出有效范围 (1024 ~ 4294967295)")
    if not (1 <= argon2_iters <= 65535):
        raise ValueError(f"[{name}] argon2_iters 必须在 1~65535 之间")
    if not (1 <= argon2_lanes <= 64):
        raise ValueError(f"[{name}] argon2_lanes 必须在 1~64 之间")
    if argon2_mem_kib < 8 * argon2_lanes:
        raise ValueError(f"[{name}] argon2_mem_kib 必须 >= 8 * argon2_lanes")

    return LayerConfig(
        name=name,
        source_file=source_file,
        passphrase=passphrase,
        prompt_passphrase=(passphrase is None),
        encoding=encoding,
        strip_input=strip_input,
        hash_algo=hash_algo,
        xof_bytes=xof_bytes,
        allow_legacy_hash=allow_legacy_hash,
        hash_rounds=hash_rounds,
        hash_format=hash_format,
        slice_len=slice_len,
        enable_tweak=enable_tweak,
        global_map=global_map,
        seq_map=seq_map,
        overflow_mode=overflow_mode,
        case_sensitive=case_sensitive,
        single_pass=single_pass,
        cipher=cipher,
        chunk_size_mb=chunk_size_mb,
        argon2_mem_kib=argon2_mem_kib,
        argon2_iters=argon2_iters,
        argon2_lanes=argon2_lanes,
    )


def load_configs(ini_paths: List[Path]) -> Tuple[GlobalConfig, List[LayerConfig]]:
    gcfg = GlobalConfig()
    layers: List[LayerConfig] = []

    for ini_path in ini_paths:
        if not ini_path.is_file():
            raise FileNotFoundError(f"找不到配置文件: {ini_path}")

        cp = configparser.ConfigParser(interpolation=None)
        cp.optionxform = str  # 保留替换规则中的大小写
        cp.read(ini_path, encoding="utf-8")

        if cp.has_section("global"):
            gs = cp["global"]
            if "compress" in gs:
                gcfg.compress = parse_bool(gs["compress"], True)
            if "split_size_mb" in gs:
                gcfg.split_size_mb = gs.getint("split_size_mb")
                if gcfg.split_size_mb < 0:
                    raise ValueError("[global] split_size_mb 不能为负数")
            if "verify_after_encrypt" in gs:
                gcfg.verify_after_encrypt = parse_bool(gs["verify_after_encrypt"], True)
            if "verify_reenter" in gs:
                gcfg.verify_reenter = parse_bool(gs["verify_reenter"], False)
            if "key_binding" in gs:
                kb = gs["key_binding"].strip().lower()
                if kb not in {"bound_all", "independent"}:
                    raise ValueError(f"[global] 不支持的 key_binding: {kb}（可选: bound_all / independent）")
                gcfg.key_binding = kb
            if "write_manifest" in gs:
                gcfg.write_manifest = parse_bool(gs["write_manifest"], True)
            if "exclude_git" in gs:
                gcfg.exclude_git = parse_bool(gs["exclude_git"], True)
            if "tmp_dir" in gs and gs["tmp_dir"].strip():
                gcfg.tmp_dir = gs["tmp_dir"].strip()

        numbered_layers: List[Tuple[int, str]] = []
        has_single_layer = cp.has_section("layer")
        for sec_name in cp.sections():
            m = re.fullmatch(r"layer_?(\d+)", sec_name, flags=re.IGNORECASE)
            if m:
                numbered_layers.append((int(m.group(1)), sec_name))

        if has_single_layer and numbered_layers:
            raise ValueError(f"{ini_path} 不能同时包含 [layer] 和 [layer_N]")

        if has_single_layer:
            layers.append(parse_layer_section(f"{ini_path.name}:layer", cp["layer"], ini_path))
        elif numbered_layers:
            numbered_layers.sort(key=lambda x: x[0])
            for _, sec_name in numbered_layers:
                layers.append(parse_layer_section(f"{ini_path.name}:{sec_name}", cp[sec_name], ini_path))
        else:
            raise ValueError(f"{ini_path} 中未找到 [layer] 或 [layer_1] 等加密层配置节")

    if not layers:
        raise ValueError("未加载到任何有效的加密层")
    return gcfg, layers


def apply_tweaks(text: str, cfg: LayerConfig) -> str:
    if not cfg.enable_tweak:
        return text

    if cfg.case_sensitive:
        gmap = cfg.global_map
        smap = cfg.seq_map
        norm = lambda c: c
    else:
        gmap = {k.lower(): v for k, v in cfg.global_map.items()}
        smap = {k.lower(): v for k, v in cfg.seq_map.items()}
        norm = lambda c: c.lower()

    def pick_seq(key: str, count_idx: int) -> Optional[str]:
        choices = smap[key]
        if count_idx < len(choices):
            return choices[count_idx]
        if cfg.overflow_mode == "stop":
            return None
        if cfg.overflow_mode == "cycle":
            return choices[count_idx % len(choices)]
        raise ValueError(
            f"[{cfg.name}] 字符 '{key}' 出现次数超过预设替换数量 ({len(choices)})，"
            "已按 overflow_mode=error 中止"
        )

    if cfg.single_pass:
        counts: Dict[str, int] = {k: 0 for k in smap}
        out: List[str] = []
        for ch in text:
            k = norm(ch)
            if k in gmap:
                out.append(gmap[k])
            elif k in smap:
                rep = pick_seq(k, counts[k])
                counts[k] += 1
                out.append(ch if rep is None else rep)
            else:
                out.append(ch)
        return "".join(out)

    current = text
    for k, dst in gmap.items():
        if cfg.case_sensitive:
            current = current.replace(k, dst)
        else:
            current = "".join(dst if norm(c) == k else c for c in current)

    for k in smap:
        cnt = 0
        buf: List[str] = []
        for ch in current:
            if norm(ch) == k:
                rep = pick_seq(k, cnt)
                cnt += 1
                buf.append(ch if rep is None else rep)
            else:
                buf.append(ch)
        current = "".join(buf)

    return current


def compute_hash(algo: str, data: bytes, xof_bytes: int = 64) -> bytes:
    try:
        h = hashes.Hash(CRYPTO_HASH_FACTORIES[algo](xof_bytes))
        h.update(data)
        return h.finalize()
    except UnsupportedAlgorithm:
        if algo in {"shake_128", "shake_256"}:
            return hashlib.new(algo, data).digest(xof_bytes)
        try:
            return hashlib.new(algo, data, usedforsecurity=False).digest()
        except TypeError:
            return hashlib.new(algo, data).digest()


def derive_layer_raw_secret(cfg: LayerConfig, confirm_prompt: bool) -> bytes:
    if cfg.passphrase is not None:
        raw_str = cfg.passphrase
    else:
        while True:
            p1 = getpass.getpass(f"请输入 [{cfg.name}] 的原短字符串: ")
            if confirm_prompt:
                p2 = getpass.getpass(f"请再次确认 [{cfg.name}] 的原短字符串: ")
                if p1 != p2:
                    print("两次输入不一致，请重试。")
                    continue
            raw_str = p1
            break

    if cfg.strip_input:
        raw_str = raw_str.strip()

    if cfg.hash_algo == "none":
        text_out = raw_str
    else:
        try:
            data = raw_str.encode(cfg.encoding)
        except (UnicodeEncodeError, LookupError) as exc:
            raise ValueError(
                f"[{cfg.name}] 无法使用编码 '{cfg.encoding}' 转换输入字符串: {exc}"
            ) from exc

        for _ in range(cfg.hash_rounds):
            data = compute_hash(cfg.hash_algo, data, xof_bytes=cfg.xof_bytes)

        if cfg.hash_format == "hex_lower":
            text_out = data.hex()
        elif cfg.hash_format == "hex_upper":
            text_out = data.hex().upper()
        else:
            text_out = base64.b64encode(data).decode("ascii")

    if cfg.slice_len > 0:
        text_out = text_out[: cfg.slice_len]

    final_text = apply_tweaks(text_out, cfg)
    return final_text.encode("utf-8")


def bind_layer_secrets(raw_secrets: List[bytes], key_binding: str) -> List[bytes]:
    if key_binding == "independent":
        return list(raw_secrets)

    if key_binding == "bound_all":
        total = len(raw_secrets)
        bound: List[bytes] = []
        for layer_idx in range(total):
            h = hashlib.blake2b(digest_size=64)
            h.update(b"PYVLT_BOUND_ALL_V1")
            h.update(struct.pack(">II", total, layer_idx))
            for idx, sec in enumerate(raw_secrets):
                h.update(struct.pack(">II", idx, len(sec)))
                h.update(sec)
            bound.append(h.digest())
        return bound

    raise ValueError(f"未知的 key_binding 模式: {key_binding}")


def collect_effective_secrets(
    layers: List[LayerConfig],
    key_binding: str,
    confirm_prompt: bool,
) -> List[bytes]:
    raw_secrets = [derive_layer_raw_secret(layer, confirm_prompt=confirm_prompt) for layer in layers]
    return bind_layer_secrets(raw_secrets, key_binding=key_binding)


def build_aead(cipher_name: str, key: bytes) -> Tuple[object, bool, int]:
    """返回: (AEAD实例, 是否为SIV双参数模式, nonce字节长度)"""
    try:
        if cipher_name == "AES-256-GCM":
            return AESGCM(key), False, 12
        if cipher_name == "CHACHA20-POLY1305":
            return ChaCha20Poly1305(key), False, 12
        if cipher_name == "AES-256-GCM-SIV":
            return AESGCMSIV(key), False, 12
        if cipher_name == "AES-256-OCB3":
            return AESOCB3(key), False, 12
        if cipher_name == "AES-256-SIV":
            return AESSIV(key), True, 16
        if cipher_name == "AES-256-CCM":
            # 11字节 Nonce 允许单块最高 4 GiB，兼容 chunk_size_mb=1..256；固定 16 字节完整认证标签
            return AESCCM(key, tag_length=16), False, 11
    except UnsupportedAlgorithm as exc:
        raise RuntimeError(
            f"当前系统 OpenSSL 不支持 {cipher_name}，请升级 cryptography 或换用 AES-256-GCM / CHACHA20-POLY1305"
        ) from exc
    raise ValueError(f"未知加密算法: {cipher_name}")


def derive_aead_key(
    secret_bytes: bytes,
    salt: bytes,
    cipher_name: str,
    mem_kib: int,
    iters: int,
    lanes: int,
) -> bytes:
    key_len = 64 if cipher_name == "AES-256-SIV" else 32
    try:
        kdf = Argon2id(
            salt=salt,
            length=key_len,
            iterations=iters,
            lanes=lanes,
            memory_cost=mem_kib,
        )
        return kdf.derive(secret_bytes)
    except MemoryError as exc:
        raise MemoryError(
            f"Argon2id 内存分配失败：当前设备可用内存不足以分配 {mem_kib // 1024} MiB"
        ) from exc


def read_exact(fp, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = fp.read(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def read_header_from_parts(parts: List[Path]) -> bytes:
    buf = bytearray()
    need = HEADER_STRUCT.size
    for p in parts:
        with p.open("rb") as f:
            chunk = f.read(need - len(buf))
            buf.extend(chunk)
        if len(buf) >= need:
            break
    return bytes(buf)


def peek_outer_header(parts: List[Path], expected_outer: LayerConfig) -> None:
    header = read_header_from_parts(parts)
    if len(header) != HEADER_STRUCT.size:
        raise ValueError("输入文件过短，不是有效的 PYVLT001 密文文件")

    magic, cipher_id, _chunk_size, mem_kib, iters, lanes, _reserved, _salt = HEADER_STRUCT.unpack(header)
    if magic != MAGIC:
        raise ValueError("密文文件头魔数不匹配，请确认是否选择了正确的密文文件")

    header_cipher = CIPHER_ID_TO_NAME.get(cipher_id)
    if header_cipher != expected_outer.cipher:
        raise ValueError(
            f"最外层算法不匹配：密文实际使用 {header_cipher}，"
            f"而配置最外层 [{expected_outer.name}] 为 {expected_outer.cipher}（请检查 .ini 层顺序）"
        )
    print(
        f"外层文件头预检通过 (最外层算法: {header_cipher}, "
        f"Argon2id 内存需求: {mem_kib // 1024} MiB, 轮数: {iters}, 并行: {lanes})"
    )


def encrypt_layer(in_path: Path, out_path: Path, cfg: LayerConfig, secret_bytes: bytes) -> None:
    cipher_id = CIPHER_NAME_TO_ID[cfg.cipher]
    chunk_size = cfg.chunk_size_mb * 1024 * 1024
    salt = os.urandom(16)

    key = derive_aead_key(
        secret_bytes=secret_bytes,
        salt=salt,
        cipher_name=cfg.cipher,
        mem_kib=cfg.argon2_mem_kib,
        iters=cfg.argon2_iters,
        lanes=cfg.argon2_lanes,
    )
    aead, is_siv, nonce_len = build_aead(cfg.cipher, key)

    header = HEADER_STRUCT.pack(
        MAGIC,
        cipher_id,
        chunk_size,
        cfg.argon2_mem_kib,
        cfg.argon2_iters,
        cfg.argon2_lanes,
        b"\x00\x00\x00\x00",
        salt,
    )

    def write_encrypted_chunk(fout, idx: int, is_final: int, data: bytes) -> None:
        nonce = os.urandom(nonce_len)
        aad = header + struct.pack(">QB", idx, is_final)
        if is_siv:
            ct = aead.encrypt(data, [nonce, aad])
        else:
            ct = aead.encrypt(nonce, data, aad)
        fout.write(struct.pack(">B", is_final))
        fout.write(nonce)
        fout.write(struct.pack(">I", len(ct)))
        fout.write(ct)

    with in_path.open("rb") as fin, out_path.open("wb") as fout:
        fout.write(header)
        cur = fin.read(chunk_size)
        if not cur:
            write_encrypted_chunk(fout, 0, 1, b"")
        else:
            idx = 0
            while cur:
                nxt = fin.read(chunk_size)
                is_final = 1 if len(nxt) == 0 else 0
                write_encrypted_chunk(fout, idx, is_final, cur)
                cur = nxt
                idx += 1


def decrypt_layer(
    in_path: Path,
    out_path: Optional[Path],
    cfg: LayerConfig,
    secret_bytes: bytes,
    hash_only: bool = False,
) -> Tuple[int, str, bytes]:
    """
    解密单层密文。
    当 hash_only=True 时，解密后的明文仅在内存中流经 SHA-256 校验，绝不写入硬盘。
    返回: (总字节数, SHA-256十六进制, 前512字节样本)
    """
    if not hash_only and out_path is None:
        raise ValueError("非 hash_only 模式下必须提供 out_path")

    sha = hashlib.sha256()
    total_bytes = 0
    head_sample = bytearray()

    fout = out_path.open("wb") if (not hash_only and out_path is not None) else None
    try:
        with in_path.open("rb") as fin:
            header = read_exact(fin, HEADER_STRUCT.size)
            if len(header) != HEADER_STRUCT.size:
                raise ValueError(f"[{cfg.name}] 文件过短，不是有效的密文文件")

            magic, cipher_id, chunk_size, mem_kib, iters, lanes, _reserved, salt = HEADER_STRUCT.unpack(header)
            if magic != MAGIC:
                raise ValueError(f"[{cfg.name}] 魔数不匹配，请确认是否为本脚本加密的文件或层序是否正确")

            header_cipher = CIPHER_ID_TO_NAME.get(cipher_id)
            if header_cipher != cfg.cipher:
                raise ValueError(
                    f"[{cfg.name}] 算法与密文头不一致：密文实际使用 {header_cipher}，"
                    f"而当前 .ini 配置为 {cfg.cipher}（请检查 .ini 顺序是否倒置或配错）"
                )

            key = derive_aead_key(
                secret_bytes=secret_bytes,
                salt=salt,
                cipher_name=header_cipher,
                mem_kib=mem_kib,
                iters=iters,
                lanes=lanes,
            )
            aead, is_siv, nonce_len = build_aead(header_cipher, key)

            idx = 0
            while True:
                flag_byte = read_exact(fin, 1)
                if not flag_byte:
                    raise ValueError(f"[{cfg.name}] 密文被意外截断，未找到结束块")
                is_final = flag_byte[0]
                if is_final not in (0, 1):
                    raise ValueError(f"[{cfg.name}] 块标志位损坏")

                nonce = read_exact(fin, nonce_len)
                ct_len_raw = read_exact(fin, 4)
                if len(nonce) != nonce_len or len(ct_len_raw) != 4:
                    raise ValueError(f"[{cfg.name}] 密文块头被截断")

                ct_len = struct.unpack(">I", ct_len_raw)[0]
                if ct_len > chunk_size + 1024:
                    raise ValueError(f"[{cfg.name}] 密文块长度异常 ({ct_len} 字节)")

                ct = read_exact(fin, ct_len)
                if len(ct) != ct_len:
                    raise ValueError(f"[{cfg.name}] 密文块数据被截断")

                aad = header + struct.pack(">QB", idx, is_final)
                try:
                    if is_siv:
                        pt = aead.decrypt(ct, [nonce, aad])
                    else:
                        pt = aead.decrypt(nonce, ct, aad)
                except InvalidTag as exc:
                    raise ValueError(
                        f"[{cfg.name}] 解密认证失败 (InvalidTag)：密码错误、.ini 派生/绑定规则不匹配，或密文已被篡改"
                    ) from exc

                sha.update(pt)
                total_bytes += len(pt)
                if len(head_sample) < 512:
                    need = 512 - len(head_sample)
                    head_sample.extend(pt[:need])
                if fout is not None:
                    fout.write(pt)

                if is_final == 1:
                    if fin.read(1) != b"":
                        raise ValueError(f"[{cfg.name}] 密文结束块之后存在多余未认证数据")
                    break
                idx += 1
    finally:
        if fout is not None:
            fout.close()

    return total_bytes, sha.hexdigest(), bytes(head_sample)


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def pack_input_to_tar(
    src_path: Path,
    tar_path: Path,
    compress: bool,
    excluded_exact: List[Path],
    out_base: Path,
    exclude_git: bool,
) -> None:
    src_resolved = src_path.resolve()
    excluded_set = {p.resolve() for p in excluded_exact}
    out_resolved = out_base.resolve()
    excluded_set.add(out_resolved)
    excluded_set.add(Path(f"{out_resolved}.sha256"))

    if src_resolved in excluded_set:
        raise ValueError(f"不能将配置文件或目标输出文件作为待加密输入: {src_resolved}")

    mode = "w:gz" if compress else "w:"
    base_name = src_resolved.name

    def tar_filter(tarinfo: tarfile.TarInfo) -> Optional[tarfile.TarInfo]:
        parts = Path(tarinfo.name).parts
        if src_resolved.is_dir() and len(parts) > 1:
            rel_parts = parts[1:]
            if exclude_git and ".git" in rel_parts:
                print(f"[安全防护] 已自动跳过 Git 目录项: {tarinfo.name}")
                return None
            candidate = (src_resolved / Path(*rel_parts)).resolve()
        else:
            candidate = src_resolved

        if candidate in excluded_set or (
            candidate.parent == out_resolved.parent
            and re.fullmatch(re.escape(out_resolved.name) + r"\.part\d{3,}", candidate.name)
        ):
            print(f"[安全防护] 已自动跳过敏感配置或输出文件: {candidate}")
            return None
        return tarinfo

    with tarfile.open(tar_path, mode) as tf:
        tf.add(src_resolved, arcname=base_name, filter=tar_filter)


def safe_extract_tar(tar_path: Path, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    out_resolved = out_dir.resolve()

    with tarfile.open(tar_path, "r:*") as tf:
        if hasattr(tarfile, "data_filter"):
            tf.extractall(path=out_resolved, filter="data")
        else:
            for member in tf.getmembers():
                target = (out_resolved / member.name).resolve()
                if not str(target).startswith(str(out_resolved) + os.sep) and target != out_resolved:
                    raise ValueError(f"检测到非法路径穿越归档项: {member.name}")
                if member.issym() or member.islnk():
                    raise ValueError(f"出于安全考虑拒绝解包链接文件: {member.name}")
            tf.extractall(path=out_resolved)


def split_file_if_needed(src_file: Path, out_base: Path, split_mb: int) -> List[Path]:
    file_size = src_file.stat().st_size
    limit = split_mb * 1024 * 1024
    out_base.parent.mkdir(parents=True, exist_ok=True)

    if split_mb <= 0 or file_size <= limit:
        shutil.move(str(src_file), str(out_base))
        return [out_base]

    parts: List[Path] = []
    idx = 0
    with src_file.open("rb") as fin:
        while True:
            part_path = Path(f"{out_base}.part{idx:03d}")
            written = 0
            with part_path.open("wb") as fout:
                while written < limit:
                    to_read = min(4 * 1024 * 1024, limit - written)
                    buf = fin.read(to_read)
                    if not buf:
                        break
                    fout.write(buf)
                    written += len(buf)
            if written == 0:
                part_path.unlink(missing_ok=True)
                break
            parts.append(part_path)
            idx += 1

    src_file.unlink(missing_ok=True)
    return parts


def collect_parts(base_path: Path) -> List[Path]:
    parts: List[Path] = []
    idx = 0
    while True:
        p = Path(f"{base_path}.part{idx:03d}")
        if not p.is_file():
            break
        parts.append(p)
        idx += 1
    return parts


def resolve_input_parts(in_path: Path) -> List[Path]:
    if in_path.is_file():
        m = re.fullmatch(r"(.+)\.part\d{3,}", str(in_path))
        if m:
            parts = collect_parts(Path(m.group(1)))
            if not parts:
                raise FileNotFoundError(f"找不到分片序列: {in_path}")
            return parts
        return [in_path]

    parts = collect_parts(in_path)
    if parts:
        return parts
    raise FileNotFoundError(f"找不到待解密文件或分片: {in_path}")


def concat_parts(parts: List[Path], merged_path: Path) -> None:
    if len(parts) == 1:
        shutil.copyfile(parts[0], merged_path)
        return
    with merged_path.open("wb") as fout:
        for p in parts:
            with p.open("rb") as fin:
                while True:
                    buf = fin.read(4 * 1024 * 1024)
                    if not buf:
                        break
                    fout.write(buf)


def check_target_not_exists(out_base: Path, split_mb: int, write_manifest: bool, force: bool) -> None:
    if force:
        return
    if out_base.exists():
        raise FileExistsError(f"输出文件已存在（如需覆盖请加 --force）: {out_base}")
    if split_mb > 0 and Path(f"{out_base}.part000").exists():
        raise FileExistsError(f"输出分片已存在（如需覆盖请加 --force）: {out_base}.part000")
    if write_manifest and Path(f"{out_base}.sha256").exists():
        raise FileExistsError(f"校验清单已存在（如需覆盖请加 --force）: {out_base}.sha256")


def prepare_tmp_root(tmp_dir_str: Optional[str]) -> Optional[Path]:
    if not tmp_dir_str:
        return None
    p = Path(tmp_dir_str)
    p.mkdir(parents=True, exist_ok=True)
    return p


def run_verify_chain(
    in_parts: List[Path],
    layers: List[LayerConfig],
    secrets: List[bytes],
    tmp_root: Optional[Path],
) -> Tuple[int, str, bytes]:
    with tempfile.TemporaryDirectory(prefix="pyvault_vrf_", dir=tmp_root) as tmp_str:
        tmp_dir = Path(tmp_str)
        cur_file = tmp_dir / "verify_merged.bin"
        concat_parts(in_parts, cur_file)

        for i in range(len(layers) - 1, 0, -1):
            next_file = tmp_dir / f"verify_dec_{i}.bin"
            print(f"正在校验第 {i + 1} 层 ({layers[i].cipher})...")
            decrypt_layer(cur_file, next_file, layers[i], secrets[i], hash_only=False)
            cur_file.unlink(missing_ok=True)
            cur_file = next_file

        print(f"正在内存中流式校验第 1 层 ({layers[0].cipher}，明文不落地)...")
        return decrypt_layer(cur_file, None, layers[0], secrets[0], hash_only=True)


def cmd_encrypt(args: argparse.Namespace) -> None:
    src_path = Path(args.input)
    if not src_path.exists():
        raise FileNotFoundError(f"输入路径不存在: {src_path}")

    ini_paths = [Path(p) for p in args.ini]
    gcfg, layers = load_configs(ini_paths)

    if args.split_mb is not None:
        gcfg.split_size_mb = args.split_mb
    if args.no_compress:
        gcfg.compress = False
    if args.no_verify:
        gcfg.verify_after_encrypt = False
    if args.verify_reenter:
        gcfg.verify_reenter = True
    if args.key_binding is not None:
        gcfg.key_binding = args.key_binding
    if args.no_manifest:
        gcfg.write_manifest = False
    if args.include_git:
        gcfg.exclude_git = False
    if args.tmp_dir is not None:
        gcfg.tmp_dir = args.tmp_dir

    tmp_root = prepare_tmp_root(gcfg.tmp_dir)
    out_base = Path(args.output)
    check_target_not_exists(out_base, gcfg.split_size_mb, gcfg.write_manifest, args.force)

    print(f"已加载 {len(layers)} 层配置（密钥绑定模式: {gcfg.key_binding}）。")
    secrets = collect_effective_secrets(layers, key_binding=gcfg.key_binding, confirm_prompt=True)
    for i, layer in enumerate(layers, start=1):
        print(f"  - 第 {i} 层密钥准备就绪 (算法: {layer.cipher}, Argon2id: {layer.argon2_mem_kib // 1024} MiB)")

    with tempfile.TemporaryDirectory(prefix="pyvault_", dir=tmp_root) as tmp_str:
        tmp_dir = Path(tmp_str)
        tar_name = "archive.tar.gz" if gcfg.compress else "archive.tar"
        cur_file = tmp_dir / tar_name

        print("正在打包原始文件...")
        pack_input_to_tar(
            src_path,
            cur_file,
            gcfg.compress,
            excluded_exact=ini_paths,
            out_base=out_base,
            exclude_git=gcfg.exclude_git,
        )
        orig_sha256 = file_sha256(cur_file)

        for i, (layer, sec) in enumerate(zip(layers, secrets), start=1):
            next_file = tmp_dir / f"enc_layer_{i}.bin"
            print(f"正在加密第 {i}/{len(layers)} 层 ({layer.cipher})...")
            encrypt_layer(cur_file, next_file, layer, sec)
            cur_file.unlink(missing_ok=True)
            cur_file = next_file

        if args.force:
            out_base.unlink(missing_ok=True)
            Path(f"{out_base}.sha256").unlink(missing_ok=True)
            for old_part in collect_parts(out_base):
                old_part.unlink(missing_ok=True)

        outputs = split_file_if_needed(cur_file, out_base, gcfg.split_size_mb)

        manifest_lines: List[str] = []
        print("\n加密完成，输出产物：")
        for p in outputs:
            digest = file_sha256(p)
            manifest_lines.append(f"{digest}  {p.name}")
            print(f"  - {p}  ({p.stat().st_size / (1024 * 1024):.2f} MiB)  SHA-256: {digest}")

        if gcfg.write_manifest:
            manifest_path = Path(f"{out_base}.sha256")
            manifest_path.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")
            print(f"  - 校验清单已生成: {manifest_path}")

        if gcfg.verify_after_encrypt:
            print("\n正在执行反向解密闭环自检（第 1 层仅内存流式校验，明文绝不落地）...")
            if gcfg.verify_reenter:
                print("已开启 --verify-reenter，请重新对照记忆与助记输入原短字符串以核验输入无误：")
                secrets.clear()
                secrets = collect_effective_secrets(layers, key_binding=gcfg.key_binding, confirm_prompt=False)

            _size, restored_sha256, _head = run_verify_chain(outputs, layers, secrets, tmp_root)
            if restored_sha256 != orig_sha256:
                raise RuntimeError("自检失败：反向解密产物与原始打包 SHA-256 不一致！")
            print("自检通过：完整反向解密校验 100% 一致，可以安全上传 GitHub。")


def cmd_verify(args: argparse.Namespace) -> None:
    in_parts = resolve_input_parts(Path(args.input))
    ini_paths = [Path(p) for p in args.ini]
    gcfg, layers = load_configs(ini_paths)

    if args.key_binding is not None:
        gcfg.key_binding = args.key_binding
    if args.tmp_dir is not None:
        gcfg.tmp_dir = args.tmp_dir
    tmp_root = prepare_tmp_root(gcfg.tmp_dir)

    print(f"检测到 {len(in_parts)} 个密文文件，已加载 {len(layers)} 层配置（密钥绑定模式: {gcfg.key_binding}）。")
    peek_outer_header(in_parts, layers[-1])

    secrets = collect_effective_secrets(layers, key_binding=gcfg.key_binding, confirm_prompt=False)
    total_bytes, restored_sha256, head_bytes = run_verify_chain(in_parts, layers, secrets, tmp_root)

    archive_hint = "未知格式"
    if head_bytes[:2] == b"\x1f\x8b":
        archive_hint = "gzip 压缩归档 (.tar.gz)"
    elif len(head_bytes) >= 262 and head_bytes[257:262] == b"ustar":
        archive_hint = "标准 TAR 归档 (.tar)"

    print("\n无痕验密全部通过！")
    print(f"  - 解密后归档体积: {total_bytes / (1024 * 1024):.2f} MiB ({total_bytes} 字节)")
    print(f"  - 内层归档格式识别: {archive_hint}")
    print(f"  - 内层归档 SHA-256: {restored_sha256}")


def cmd_decrypt(args: argparse.Namespace) -> None:
    in_parts = resolve_input_parts(Path(args.input))
    ini_paths = [Path(p) for p in args.ini]
    gcfg, layers = load_configs(ini_paths)

    if args.key_binding is not None:
        gcfg.key_binding = args.key_binding
    if args.tmp_dir is not None:
        gcfg.tmp_dir = args.tmp_dir
    tmp_root = prepare_tmp_root(gcfg.tmp_dir)

    out_dir = Path(args.output)
    print(f"检测到 {len(in_parts)} 个密文文件，已加载 {len(layers)} 层配置（密钥绑定模式: {gcfg.key_binding}）。")
    peek_outer_header(in_parts, layers[-1])

    secrets = collect_effective_secrets(layers, key_binding=gcfg.key_binding, confirm_prompt=False)

    with tempfile.TemporaryDirectory(prefix="pyvault_dec_", dir=tmp_root) as tmp_str:
        tmp_dir = Path(tmp_str)
        cur_file = tmp_dir / "merged_cipher.bin"
        print("正在读取密文...")
        concat_parts(in_parts, cur_file)

        for i in range(len(layers) - 1, -1, -1):
            layer_num = i + 1
            next_file = tmp_dir / f"dec_layer_{layer_num}.bin"
            print(f"正在解密第 {layer_num} 层 ({layers[i].cipher})...")
            decrypt_layer(cur_file, next_file, layers[i], secrets[i], hash_only=False)
            cur_file.unlink(missing_ok=True)
            cur_file = next_file

        print(f"正在安全解包至目录: {out_dir}")
        safe_extract_tar(cur_file, out_dir)
        print("全部解密并还原完成！")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="通用分层对称加解密工具 v2.1（支持 6 种 AEAD 与 16 种哈希）"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_enc = sub.add_parser("encrypt", help="打包并多层加密文件或目录")
    p_enc.add_argument("-i", "--input", required=True, help="待加密的文件或文件夹路径")
    p_enc.add_argument("-o", "--output", required=True, help="输出密文文件路径（如 ./release.vault）")
    p_enc.add_argument("--ini", required=True, nargs="+", help="一个或多个 .ini 配置文件")
    p_enc.add_argument("--split-mb", type=int, default=None, help="覆盖切片阈值(MB)，0 为不切片")
    p_enc.add_argument("--key-binding", choices=["bound_all", "independent"], default=None, help="覆盖密钥绑定模式")
    p_enc.add_argument("--no-compress", action="store_true", help="归档时不压缩（适合大视频/压缩包）")
    p_enc.add_argument("--no-verify", action="store_true", help="跳过加密后自动反向解密校验")
    p_enc.add_argument("--verify-reenter", action="store_true", help="自检时强制重新手动输入密码以核验记忆与手误")
    p_enc.add_argument("--no-manifest", action="store_true", help="不生成 .sha256 密文校验清单")
    p_enc.add_argument("--include-git", action="store_true", help="默认会跳过 .git 目录，加此参数则包含")
    p_enc.add_argument("--tmp-dir", default=None, help="指定中转临时目录（如 /dev/shm 或加密盘）")
    p_enc.add_argument("--force", action="store_true", help="允许覆盖已存在的输出文件/分片")
    p_enc.set_defaults(func=cmd_encrypt)

    p_vrf = sub.add_parser("verify", help="无痕验密（全量校验所有层与密码，明文不写入硬盘）")
    p_vrf.add_argument("-i", "--input", required=True, help="密文文件或 .part000 路径")
    p_vrf.add_argument("--ini", required=True, nargs="+", help="按加密时相同顺序传入 .ini 配置文件")
    p_vrf.add_argument("--key-binding", choices=["bound_all", "independent"], default=None, help="覆盖密钥绑定模式")
    p_vrf.add_argument("--tmp-dir", default=None, help="指定中转临时目录（如 /dev/shm）")
    p_vrf.set_defaults(func=cmd_verify)

    p_dec = sub.add_parser("decrypt", help="多层解密并还原目录")
    p_dec.add_argument("-i", "--input", required=True, help="密文文件或 .part000 路径")
    p_dec.add_argument("-o", "--output", required=True, help="还原输出目录路径")
    p_dec.add_argument("--ini", required=True, nargs="+", help="按加密时相同顺序传入 .ini 配置文件")
    p_dec.add_argument("--key-binding", choices=["bound_all", "independent"], default=None, help="覆盖密钥绑定模式")
    p_dec.add_argument("--tmp-dir", default=None, help="指定中转临时目录（如 /dev/shm）")
    p_dec.set_defaults(func=cmd_decrypt)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    try:
        args.func(args)
    except KeyboardInterrupt:
        print("\n操作已被用户取消。", file=sys.stderr)
        sys.exit(130)
    except Exception as exc:
        print(f"\n[错误] {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()