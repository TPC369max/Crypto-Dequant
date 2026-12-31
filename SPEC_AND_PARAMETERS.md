# Crypto-Dequant 参数字典与技术规范（对应 `vault.py v2.1`）

本文档为 `vault.py` 的完整技术字典，涵盖命令行参数、`.ini` 配置文件全字段、哈希与 AEAD 算法规格、二进制封装格式及核心函数逻辑。

---

## 一、命令行接口（CLI）参数字典

`vault.py` 提供三个子命令：`encrypt`（加密）、`verify`（无痕验密）、`decrypt`（解密）。

### 1. `encrypt`（打包并多层加密）

```bash
python vault.py encrypt -i <输入路径> -o <输出基础路径> --ini <ini路径...> [可选参数]
```

| 参数 | 类型 / 必填 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `-i`, `--input` | 路径 / **必填** | — | 待加密的文件或文件夹路径（严禁直接传入 `.ini` 配置文件或目标输出文件本身） |
| `-o`, `--output` | 路径 / **必填** | — | 输出密文基础路径（如 `./release.vault`）；若触发切片会生成 `.part000` 等文件 |
| `--ini` | 路径列表 / **必填** | — | 一个或多个 `.ini` 配置文件。传入多个时按顺序**从内层到外层**依次生效 |
| `--split-mb` | `int` | 读 `[global]`（默认 `80`） | 覆盖分片阈值（单位 MiB，1 MiB = 1048576 字节）；设为 `0` 表示不切片 |
| `--key-binding` | `bound_all` \| `independent` | 读 `[global]`（默认 `bound_all`） | 覆盖层间密钥绑定模式 |
| `--no-compress` | 开关 | `false` | 覆盖 `compress = false`，打包时不做 gzip 压缩（适合视频/已压缩归档） |
| `--no-verify` | 开关 | `false` | 跳过加密结束后的反向解密闭环自检 |
| `--verify-reenter` | 开关 | `false` | 覆盖 `verify_reenter = true`，自检时清空内存密钥并要求人工重输原口令 |
| `--no-manifest` | 开关 | `false` | 覆盖 `write_manifest = false`，不生成 `.sha256` 校验清单 |
| `--include-git` | 开关 | `false` | 默认打包目录时自动跳过 `.git` 目录；加此参数则一并打包 |
| `--tmp-dir` | 路径 | 读 `[global]`（系统临时目录） | 指定中间层临时文件目录（如 Linux 内存盘 `/dev/shm` 或加密盘路径） |
| `--force` | 开关 | `false` | 允许覆盖已存在的目标密文、分片及 `.sha256` 清单 |

### 2. `verify`（无痕验密：全量校验，明文不落地）

```bash
python vault.py verify -i <密文或.part000> --ini <ini路径...> [可选参数]
```

| 参数 | 类型 / 必填 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `-i`, `--input` | 路径 / **必填** | — | 密文文件、基础路径或首个分片 `.part000` 路径（均会自动识别并拼接全部分片） |
| `--ini` | 路径列表 / **必填** | — | 必须按加密时完全相同的从内到外顺序传入 `.ini` |
| `--key-binding` | `bound_all` \| `independent` | 读 `[global]` | 覆盖密钥绑定模式 |
| `--tmp-dir` | 路径 | 读 `[global]` | 指定中间解密层临时目录；**最内层（第 1 层）始终纯内存流式校验，绝不写出明文文件** |

### 3. `decrypt`（多层解密并还原目录）

```bash
python vault.py decrypt -i <密文或.part000> -o <输出目录> --ini <ini路径...> [可选参数]
```

| 参数 | 类型 / 必填 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `-i`, `--input` | 路径 / **必填** | — | 密文文件、基础路径或 `.part000` 路径 |
| `-o`, `--output` | 路径 / **必填** | — | 还原后的目录输出路径（内置路径穿越与外链解包安全拦截） |
| `--ini` | 路径列表 / **必填** | — | 必须按加密时完全相同的从内到外顺序传入 `.ini` |
| `--key-binding` | `bound_all` \| `independent` | 读 `[global]` | 覆盖密钥绑定模式 |
| `--tmp-dir` | 路径 | 读 `[global]` | 指定中间解密层与归档中转临时目录 |

---

## 二、`.ini` 配置文件语法与全局节 `[global]` 字典

### 1. 文件语法规范
- **文件编码**：必须以 **UTF-8（无 BOM）** 保存。
- **注释规则**：仅支持英文半角 `;` 或 `#` 作为行首非空白字符的**整行注释**；**不支持行尾注释**（行尾的 `;` 或 `#` 会被当成参数值的一部分）。
- **布尔值字面量**：`1 / true / yes / on` 为真；`0 / false / no / off` 为假（不区分大小写）。
- **配置节组织方式**：
  - 单层文件模式：使用 `[layer]`（不能与 `[layer_N]` 混用）。
  - 多层文件模式：使用 `[layer_1]`、`[layer_2]`、`[layer_3]`……（支持 `layer1` 或 `layer_1`，按数字升序从小到大依次作为“第 1 层最内层 → 第 N 层最外层”）。
  - 多文件传入（`--ini a.ini b.ini`）：各层按文件传入顺序叠加；若后传入文件也含有 `[global]`，会按字段覆盖前者。

### 2. `[global]` 全字段说明

| 字段名 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `compress` | `bool` | `true` | `true` 打包为 `.tar.gz`；`false` 打包为未压缩 `.tar` |
| `split_size_mb` | `int` | `80` | 密文超过该体积（MiB）时自动切分为 `.part000`、`.part001`……；`0` 为禁用切片 |
| `verify_after_encrypt` | `bool` | `true` | 加密结束后是否自动反向全量流式自检（第 1 层在内存中校验 SHA-256，不落盘明文） |
| `verify_reenter` | `bool` | `false` | 开启自检时是否清空内存密钥，强制要求人工重新敲入一遍交互口令做核验 |
| `key_binding` | `str` | `bound_all` | `bound_all`：使用带长度前缀与层号域隔离的 `BLAKE2b-512` 绑定融合所有层派密结果；`independent`：各层密钥完全独立 |
| `write_manifest` | `bool` | `true` | 加密后是否生成 `<输出路径>.sha256` 公开校验清单（仅记录密文文件或各分片哈希） |
| `exclude_git` | `bool` | `true` | 打包目录时自动跳过 `.git` 目录（无论设为何值，程序始终强制跳过传入的 `.ini` 文件与输出密文/清单自身） |
| `tmp_dir` | `path` | 空 | 自定义中间临时文件目录；留空则使用操作系统默认临时目录 |

---

## 三、加密层 `[layer]` / `[layer_N]` 全字段字典

### 1. 口令输入与字符编码

| 字段名 | 类型 | 默认值 | 取值/约束与优先级说明 |
| :--- | :--- | :--- | :--- |
| `passphrase` | `str` | 空 | 可选写死原口令。**安全约定**：仅当该项非空 **且** `prompt_passphrase = false` 时才直接使用并打印安全警告；生产环境建议留空 |
| `prompt_passphrase` | `bool` | `false` | 设 `true` 时无视 `passphrase` 内容强制走 `getpass` 隐藏输入；当 `passphrase` 为空时，无论此项设为何值均自动触发交互输入 |
| `encoding` | `str` | `utf-8` | 将原字符串转为字节流进行预哈希的编码名称（见下文“常见编码差异”）；`hash_algo = none` 时不生效 |
| `strip_input` | `bool` | `false` | 是否在编码/哈希前调用 `.strip()` 去除原口令首尾空白符 |

**常用 `encoding`（全语种稳定推荐）**：
- `utf-8`（默认基准）、`utf-8-sig`（首部强加 3 字节 BOM `EF BB BF`，中英文全变）
- `utf-16-le` / `utf-16-be`（固定 2/4 字节，高低字节序反转）
- `utf-32-le` / `utf-32-be`（所有字符固定 4 字节）
- `utf-7` / `unicode_escape` / `raw_unicode_escape` / `punycode`（非 ASCII 转义或可逆 ASCII 编码）
- 东亚区域编码（有字库限制，遇到生僻字/Emoji 可能报错）：`gb18030`、`gbk`、`gb2312`、`hz`、`big5`、`shift_jis`、`euc_jp`、`euc_kr`（不建议使用无 `-le/-be` 的 `utf-16`/`utf-32`、`mbcs`、`idna` 或 `ascii`）。

### 2. 预哈希流水线参数

| 字段名 | 类型 | 默认值 | 取值与说明 |
| :--- | :--- | :--- | :--- |
| `hash_algo` | `str` | `sha3_512` | 见第四节“支持哈希全表”；`none` 表示跳过预哈希、编码、轮数与格式转换，直接进切片/微调 |
| `xof_bytes` | `int` | `64` | 范围 `1 ~ 1024`。仅对可扩展输出函数 `shake_256`、`shake_128` 生效，指定输出字节长度。注：若 `shake_256` 设置 `xof_bytes < 32`，同样视为低位配置受 `allow_legacy_hash` 限制 |
| `allow_legacy_hash` | `bool` | `false` | 为 `false` 时拒绝任何安全强度低于 `256 bit` 的哈希配置；设为 `true` 后显式放行并打印日志提示 |
| `hash_rounds` | `int` | `1` | `>= 1`。对同一组输入套娃连续哈希的次数（第 2 轮起直接拿上一轮原始二进制摘要继续哈希）；**注意连续哈希不会增加哈希位数上限** |
| `hash_format` | `str` | `hex_lower` | `hex_lower`（小写十六进制）/ `hex_upper`（大写十六进制）/ `base64`（标准 Base64 ASCII 编码） |
| `slice_len` | `int` | `0` | `>= 0`。`0` 表示保留全长；正整数 `N` 表示截取输出文本的前 `N` 个字符后再进入微调 |

### 3. 局部微调规则（`apply_tweaks`）

| 字段名 | 类型 | 默认值 | 语法与边界规则 |
| :--- | :--- | :--- | :--- |
| `enable_tweak` | `bool` | `false` | 总开关。`false` 时跳过全部字符替换及规则合法性检查 |
| `global_map` | `str` | 空 | 全量映射规则，多条以 `,` 分隔。格式：`原单字符:目标字符串`（如 `3:9, 7:0`）。源字符长度必须为 1，目标不可为空且同图内不可重复源字符 |
| `seq_map` | `str` | 空 | 按出现顺序替换规则，多组以 `\|` 分隔。格式：`原单字符:替身1,替身2,...`（如 `a:b,c,d \| f:X,Y`）。同层内 `global_map` 与 `seq_map` 的源字符不可重叠 |
| `overflow_mode` | `str` | `stop` | **仅对 `seq_map` 生效**。当源字符出现次数超过替身列表长度时：`stop`（超出部分保持原样）、`cycle`（按出现次数取模从头循环）、`error`（直接报错中止） |
| `case_sensitive` | `bool` | `true` | **对 `global_map` 和 `seq_map` 同时生效**。决定源字符匹配与冲突校验时是否区分大小写 |
| `single_pass` | `bool` | `true` | **对 `global_map` 和 `seq_map` 同时生效**。`true`：单遍从左到右扫描原串，每个原始位置只查表替换一次，防止替换结果触发下一条规则；`false`：先依次跑完所有 `global_map` 全串替换，再依次扫描跑完所有 `seq_map`（强依赖规则书写顺序） |

### 4. AEAD 加密算法与 Argon2id 参数

| 字段名 | 类型 | 默认值 | 取值与硬约束 |
| :--- | :--- | :--- | :--- |
| `cipher` | `str` | `AES-256-GCM` | 支持 6 个主力 AEAD，见第五节完整规格表（不区分大小写） |
| `chunk_size_mb` | `int` | `4` | 范围 `1 ~ 256`（单位 MiB）。流式加密的明文分块上限，写入 40 字节文件头 |
| `argon2_mem_kib` | `int` | `1048576` | Argon2id 内存开销（KiB，模板默认 `1048576 KiB = 1 GiB`）。约束：`1024 <= mem <= 4294967295` 且 `mem >= 8 * argon2_lanes` |
| `argon2_iters` | `int` | `3` | 范围 `1 ~ 65535`。Argon2id 遍历内存矩阵迭代轮数（`bound_all` 模式下可在外层重点调高，如 `8~10`，内层保持 `2` 即可） |
| `argon2_lanes` | `int` | `4` | 范围 `1 ~ 64`。Argon2id 并行通道数（建议匹配 CPU 核心数设为 `4` 或 `8`；总内存占用仍由 `argon2_mem_kib` 决定，不随 `lanes` 翻倍） |

---

## 四、支持的 16 种哈希算法全表（已排除 SM3）

底层优先调用 `cryptography.hazmat.primitives.hashes`；若宿主 OpenSSL 在严格模式下（如 FIPS）禁用旧算法，自动降级调用标准库 `hashlib(..., usedforsecurity=False)` 兜底。

### 1. 强哈希集合（`STRONG_HASHES`，无需额外开关）

| `hash_algo` 配置值 | 算法家族 | 安全强度 | 摘要字节 | `hex` 长度 | `base64` 长度 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `none` | — | 保留原输入 | — | — | — | 跳过预哈希步骤，直接将原输入送去切片/微调/派生 |
| `sha256` | SHA-2 | 256 bit | 32 B | 64 | 44 | 经典 256 位标准 |
| `sha384` | SHA-2 | 384 bit | 48 B | 96 | 64 | SHA-512 专用初值截断变体 |
| `sha512` | SHA-2 | 512 bit | 64 B | 128 | 88 | 经典 512 位标准（64 位 CPU 速度快） |
| `sha512_256` | SHA-2 | 256 bit | 32 B | 64 | 44 | 64 位优化的 SHA-512-256 变体（专用 IV，抗长度扩展） |
| `sha3_256` | SHA-3 | 256 bit | 32 B | 64 | 44 | Keccak 海绵结构，与 SHA-2 数学结构无关 |
| `sha3_384` | SHA-3 | 384 bit | 48 B | 96 | 64 | Keccak 海绵结构 |
| `sha3_512` | SHA-3 | 512 bit | 64 B | 128 | 88 | Keccak 海绵结构 |
| `blake2b` | BLAKE2 | 512 bit | 64 B | 128 | 88 | 面向 64 位平台，12 轮压缩 |
| `blake2s` | BLAKE2 | 256 bit | 32 B | 64 | 44 | 面向 32 位平台，10 轮压缩（与 `blake2b` 结果完全不同） |
| `shake_256`（别名 `shake256`） | SHA-3 (XOF) | 256 bit | `xof_bytes`（默认 64 B） | `2 * xof_bytes` | `4 * ceil(N/3)` | 可变长输出；要求 `xof_bytes >= 32` 才归为强哈希 |

### 2. 低位 / 旧哈希集合（`LEGACY_HASHES`，需设 `allow_legacy_hash = true`）

| `hash_algo` 配置值 | 算法家族 | 安全强度 | 摘要字节 | `hex` 长度 | `base64` 长度 | 风险提示 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `sha224` | SHA-2 | 224 bit | 28 B | 56 | 40 | 输出宽度低于 256 bit |
| `sha512_224` | SHA-2 | 224 bit | 28 B | 56 | 40 | 输出宽度低于 256 bit |
| `sha3_224` | SHA-3 | 224 bit | 28 B | 56 | 40 | 输出宽度低于 256 bit |
| `shake_128`（别名 `shake128`） | SHA-3 (XOF) | **128 bit** | `xof_bytes`（默认 64 B） | `2 * xof_bytes` | `4 * ceil(N/3)` | 基础安全强度上限仅 128 bit，调大 `xof_bytes` 也无法突破 |
| `sha1` | SHA-1 | 160 bit | 20 B | 40 | 28 | 已存在实用碰撞攻击 |
| `md5` | MD5 | 128 bit | 16 B | 32 | 24 | 已完全破除碰撞抗性 |

---

## 五、支持的 6 种 AEAD 认证加密算法规格

| `cipher` 名称 | 文件头 ID | 密钥长度 | Nonce 长度 | Tag 长度 | 每块固定开销 | 核心特性与兼容注意 |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `AES-256-GCM` | `1` | 256 bit (32 B) | 12 B | 16 B | 33 B | 硬件指令加速极快，全平台最通用标准 |
| `CHACHA20-POLY1305` | `2` | 256 bit (32 B) | 12 B | 16 B | 33 B | 非 AES 的 ARX 流密码，最核心的跨血统异构防线 |
| `AES-256-GCM-SIV` | `3` | 256 bit (32 B) | 12 B | 16 B | 33 B | GCM 抗 Nonce 误用强化版（需 OpenSSL 3.2+，`pip` 轮子自带） |
| `AES-256-SIV` | `4` | **512 bit (64 B)** | 16 B | 16 B | 37 B | 原生双 256 位密钥（AES-CMAC + CTR），抗误用、不用 GHASH |
| `AES-256-OCB3` | `5` | 256 bit (32 B) | 12 B | 16 B | 33 B | 单遍认证加密模式，非 OpenSSL 生态较罕见 |
| `AES-256-CCM` | `6` | 256 bit (32 B) | 11 B | 16 B | 32 B | CBC-MAC + CTR 两遍模式，速度较慢 |

---

## 六、二进制密文结构与安全绑定规范

### 1. 40 字节文件头布局（大端序 `>8sBIIHB4s16s`）

每一层密文文件的最开头固定写入 **40 字节** 头部：

| 字节偏移 | 长度 | 格式符 | 字段名 | 内容说明 |
| :--- | :---: | :---: | :--- | :--- |
| `0 ~ 7` | 8 B | `8s` | `magic` | 固定魔数 `PYVLT001` |
| `8` | 1 B | `B` | `cipher_id` | 该层算法编号（`1 ~ 6`） |
| `9 ~ 12` | 4 B | `I` | `chunk_size` | 单块明文最大字节数（`chunk_size_mb * 1048576`） |
| `13 ~ 16` | 4 B | `I` | `argon2_mem_kib` | 当年派生该层密钥的 Argon2id 内存（KiB） |
| `17 ~ 18` | 2 B | `H` | `argon2_iters` | Argon2id 迭代轮数 |
| `19` | 1 B | `B` | `argon2_lanes` | Argon2id 并行通道数 |
| `20 ~ 23` | 4 B | `4s` | `reserved` | 保留扩展位，当前固定为 `00 00 00 00` |
| `24 ~ 39` | 16 B | `16s` | `salt` | 每次加密独立生成的 CSPRNG 随机盐（`os.urandom(16)`） |

> 注：文件头**刻意不记录**总层数、当前层号、密钥绑定模式（`bound_all`/`independent`）及任何 `.ini` 派密规则。

### 2. 流式数据块格式与 AAD 认证绑定

文件头第 40 字节之后紧跟连续的数据块，每个数据块记录如下：

```text
[1B is_final (0x00=中间块, 0x01=结束块)]
+ [Nonce (11B / 12B / 16B 随机生成)]
+ [4B uint32 ct_len (密文+Tag总字节数)]
+ [ct_len B 密文数据 (含末尾 16B 认证Tag)]
```

- **关联认证数据（`AAD`）**：每块均把 `header(40B) + uint64(chunk_idx) + uint8(is_final)`（合计 49 字节）送入 AEAD 认证（`AES-256-SIV` 以 `[nonce, aad]` 列表形式传入），确保：
  1. 文件头 40 字节不可被篡改（改 1 bit 即报错 `InvalidTag`）；
  2. 数据块不可被调换顺序、重复插入或中间删除；
  3. 密文末尾不可被截断或追加未认证垃圾字节（读取到 `is_final == 1` 后校验文件必须严格到达 EOF）。

---

## 七、`vault.py` 核心执行流水线速查

```text
[load_configs] 读取并校验 .ini 全部语法/范围约束（含 Argon2id >= 8*lanes）
       │
       ▼
[peek_outer_header] （仅 decrypt / verify）预检最外层 40B 文件头魔数与算法是否匹配
       │
       ▼
[collect_effective_secrets]
  ├─ [derive_layer_raw_secret] 隐藏输入/读取原串 -> 编码 -> 迭代哈希 -> 截断 -> [apply_tweaks] 单/多遍微调
  └─ [bind_layer_secrets]      若为 bound_all，使用 PYVLT_BOUND_ALL_V1 + BLAKE2b-512 生成各层耦合密钥
       │
       ▼
[encrypt_layer / decrypt_layer]
  ├─ [derive_aead_key]         用文件头 salt + Argon2id 派生 32B（或 SIV 64B）真密钥
  └─ [build_aead]              流式逐块加解密并检验 AAD（verify/自检第1层启用 hash_only=True 仅内存校验）
       │
       ▼
[split_file_if_needed / safe_extract_tar]
  ├─ encrypt: 超过 split_size_mb 自动切片，输出各分片 SHA-256 并写入 .sha256 清单
  └─ decrypt: 合并分片还原全部层后，启用路径穿越与符号链接拦截安全解包
```