# libbili.so `sign` 算法还原报告

> 对象：哔哩哔哩 Android 客户端 `lib/arm64-v8a/libbili.so`
> 样本：834 760 字节，SHA256 `8e89db7d5a78e06ea97873734521e75ea80c0c925890953ba400bc397a79bf18`
> 方法：IDA 静态分析 + Unicorn aarch64 模拟执行，全流程可复现
> 说明：本文只讨论"算法怎么算"，不涉及绕过风控或批量抓取

---

## 0. 结论先行（TL;DR）

1. Java 侧 `LibBili.s(SortedMap)` 是签名入口，等价于 native 的 `so(map, 0, 0)`。
2. 签名公式：

   ```
   sign = MD5( rawParams + "%08x%08x%08x%08x" % key ).hex()      // 32 位小写
   ```

   - `rawParams`：Java 侧 `TreeMap` 拼出的排序 query，**不含 `sign` 本身**
   - `key`：按 `appkey` 查表得到的 4 个 **小端 u32**
3. `s()` 走 `names_d85c0` + `keys_c0cc0` 这对表；`t1 == 1` 时切到 `names_d8528` + `keys_c0b90`；`t2` 无关。
4. 库是 OLLVM 混淆（控制流平坦化 + 不透明谓词 + 数据加密），583 个函数里 173 个带 CFF 特征；`.data` 有 9 345 字节被 45 个 `.datadiv_decode` 函数在 `init_array` 里解密。

---

## 1. 样本与总体链路

```
Java: LibBili.s(TreeMap)
  │
  ├─ 0x9050 (thunk)  MOV X1, X2 ; B loc_1629C
  │     └─ 0x1629C   MOV W2,#0 ; MOV W3,#0 ; B 0x162A8      ← t1 = t2 = 0
  │
  └─ 0x162A8  so(map, t1, t2)
       ├─ sub_155A4(env)                初始化检查，失败抛 ClassNotFoundException
       ├─ map == NULL                   → NullPointerException("Null params!")
       ├─ sub_BA3A8(env, map)           map 为空 → return new SignedQuery()
       ├─ map.get("appkey")             → 16 位 hex 字符串
       ├─ sub_17B20(env, map)           map.put(<ts>, sprintf(<time 格式>, time(NULL)))
       ├─ sub_17DE4(env, map)           CallStaticObjectMethod → Java 侧拼出 rawParams
       ├─ sub_18188(appkey, t1, t2)     strcmp 查 19 项名字表 → idx（失败 -1）
       ├─ sub_1605C(t1, t2)             选密钥表
       ├─ key = tab[idx], tab[idx+19], tab[idx+38], tab[idx+57]
       ├─ sub_18FF0(out, rawParams, len, key)      ← MD5
       └─ NewObject(SignedQuery, ctor, rawParams, sign)
```

`SignedQuery` 的两个字段（Java 侧）就是 `rawParams` 与 `sign`。

---

## 2. 工具链

| 工具 | 用途 |
|---|---|
| IDA Pro 9.5 + ida-domain (MCP) | 反编译、CFG、JNI 表定位、重命名 |
| uv / Python 3.12 | 跑脚本、装依赖 |
| Unicorn (ARM64) | 模拟 `.datadiv_decode`、MD5 包装函数、表选择函数 |
| pyelftools | 解析 PT_LOAD / 重定位 |
| 自写小解释器（IDA Python） | 走 dispatcher，做状态解析 |

前置坑（与本课题无关但会挡路）：

- 机器上原本没有 `uvx`，用 Astral 官方脚本安装；`uvx` 默认拉的 CPython 3.15 编不出 `zstandard` 的 wheel，需要 `--python 3.12`。
- IDA 的 `Python3TargetDLL` 未配置时 `idat` 启动即失败；本机用 `idapyswitch -s Q:\Python314\python3.dll` 指过去。
- **不要**把全库反编译放在 IDA GUI 主线程上跑（583 个函数会卡死界面），批量分析建议开 headless worker 或严格限时。

---

## 3. 混淆形态

### 3.1 控制流平坦化（CFF）

典型函数骨架（实际反编译输出）：

```c
v3 = -196911161;                 // 状态变量初值
while (1) {
  while (1) {
    if (v3 > 408283011) break;
    if (v3 > -846529530) {
      if (v3 <= -440778619) {
        switch (v3) { case -846529529: goto LABEL_2; ... }
      }
      ...
```

dispatcher 是**二分查找树**而不是一次 switch，比较对象是寄存器里的常量：

```asm
0x1635c  MOV   W8, W9            ; W9 = 状态
0x16360  CMP   W8, W23           ; W23 = 0xFEC4745E
0x16364  B.GT  loc_163E0
```

### 3.2 不透明谓词

```c
v26 = ((((x.70 - 1) * x.70) ^ 0xFFFFFFFE) & ((x.70 - 1) * x.70)) != 0;
if ( ((y.71 > 9) ^ v26 | (y.71 <= 9 && !v26)) != 0 ) ...
```

`(x-1)*x` 恒为偶数，低比特恒 0，因此谓词恒真/恒假；`x.70`、`y.71` 是 `.data` 里的全局，配合 `TST`/`CSET` 生成 `_BOOL4` 型临时变量。

### 3.3 数据加密

`.init_array`（`0xD6EB8`–`0xD7028`）里挂了 **45 个** `.datadiv_decode*` 函数，把 `.data` 的 9 345 字节在加载时解密。字符串常量（类名、签名、appkey、密钥、格式化串）全部是密文。

### 3.4 量化

用「大立即数」作代理指标（状态常量都是 ±10⁹ 级），扫描 583 个函数只需 0.74 秒：

| 函数 | 大小 | 大立即数 | 条件跳转 |
|---|---|---|---|
| `sub_693F8` | 157 KB | 5190 | 205 |
| `sub_A71C` | 21 KB | 610 | 3 |
| `sub_96A44` | 12.8 KB | 466 | 5 |
| `sub_54214` | 13 KB | 396 | 8 |

共 **173/583** 个函数带 CFF 特征。

---

## 4. 数据解密（Unicorn 模拟）

### 4.1 为什么不能硬读

解密函数是**完全展开的直线代码**——逐字节 `STRB`、32 字节一组用 SIMD 拼：

```asm
0xa330  LDP   Q3, Q4, [X6]        ; 取 32 字节
0xa33c  MVN   V7.16B, V3.16B
0xa344  BSL   V1.16B, V7.16B, V3.16B
0xa34c  EOR   V1.16B, V1.16B, V2.16B
0xa358  STP   Q1, Q2, [X6]        ; 写回 32 字节
```

没有循环、没有可读的密钥数组，静态还原成本极高。直接模拟执行最快。

### 4.2 三个必须处理的细节

1. **`p_offset != p_vaddr`**
   第二个 PT_LOAD：`p_offset = 0xC6EB8`，`p_vaddr = 0xD6EB8`，差 0x1000。按 vaddr 写内存，数据要取文件里对应段的内容。

2. **`.init_array` 在文件里全是 0**
   靠 `R_AARCH64_ABS64`（type 257）重定位填充，值来自符号表 `st_value`，不是 addend。
   （`R_AARCH64_RELATIVE` 是 1027，值才取 addend。）

3. **PLT 索引**
   import 桩地址是 `0x7FC0 + 16*i`（i 为 `.rela.plt` 中的序号），不是 `0x7FA0 + 16*(i+1)`；用 `printf@0x8010`、`memset@0x83D0` 反查可确认。

### 4.3 结果

```
init_array entries: 45
ran ok=45 failed=0
changed ranges: 501
changed bytes: 9345
```

解出来的字符串（节选）：

```
0xd8150  com/bilibili/nativelibrary/LibBili
0xd8180  (Ljava/lang/String;)Ljava/lang/String;
0xd8780  appkey
0xd8844  %08x
0xd8850  android / android_i / android_b / android_tv / biliLink_Android ...
0xd89c0  57263273bc6b67f6  8e16697a1b4f8121  7d336ec01856996b ...
0xd83b0  /proc/self/cmdline    0xd83d0  /proc/self/maps
0xd83f0  META-INF/CERT.RSA     0xd8470  0123456789ABCDEF
```

（`/proc/self/maps`、`CERT.RSA` 说明另有反调试/签名校验逻辑，不在本文范围。）

---

## 5. JNI 注册表还原

`JNI_OnLoad` 里 `(*(*env + 48))(env, &xmmword_D8150)` 一开始被我误判成 `RegisterNatives`，实际上是 **`FindClass`**（offset 48，字符串 `com/bilibili/nativelibrary/LibBili`）。真正的表在 `.data` 的 `0xD8010`，标准 `JNINativeMethod{char* name; char* sig; void* fn;}`，24 字节一项：

| 名称 | 签名 | thunk | 实现 |
|---|---|---|---|
| `a` | `(Ljava/lang/String;)Ljava/lang/String;` | 0x9030 | 0x19CA4 |
| `ao` | `(Ljava/lang/String;II)Ljava/lang/String;` | 0x9038 | 0x19E44 |
| `b` | `(Ljava/lang/String;)Ljavax/crypto/spec/IvParameterSpec;` | 0x9048 | 0x19324 |
| `s` | `(Ljava/util/SortedMap;)Lcom/bilibili/nativelibrary/SignedQuery;` | 0x9050 | 0x1629C → 0x162A8 |
| `so` | `(Ljava/util/SortedMap;II)...SignedQuery;` | 0x9058 | 0x162A8 |
| `so` | `(Ljava/util/SortedMap;[B)...SignedQuery;` | 0x9068 | 0x16CE8 |
| `getCpuCount` | `()I` | 0x9074 | `android_getCpuCount` |
| `getCpuId` | `()I` | 0x9078 | `return -1` |
| `d` | `(JLcom/bilibili/nativelibrary/Rt;)V` | 0x9080 | 自身（CFF） |
| `dp` | `(Z)[B` | 0x9228 | 0x1DC00 |
| `st` | `([BLjava/util/SortedMap;Ljava/lang/String;)[B` | 0x9230 | 自身 |

已在 IDA 中按 Java 方法名重命名（`Java_com_bilibili_nativelibrary_LibBili_*`）。

> 注意 `s` 与 `so` 共用同一个实现：`s` 的 thunk 先 `MOV X1, X2`（把 map 挪到第二个参数），再进 12 字节的桩：

```asm
0x1629c  MOV  W2, WZR
0x162a0  MOV  W3, WZR
0x162a4  B    LibBili_so_II_impl
```

即 **`s(map) ≡ so(map, 0, 0)`**。

---

## 6. sign 算法

### 6.1 MD5 管道（`sub_18FF0`，0x18FF0）

```c
void sub_18FF0(char *out, char *data, uint32 len, uint32 *key)
{
    char ctx[88];
    memset(ctx, 0, 88);
    sub_FFAC(ctx);                    // md5_init
    sub_FFC0(ctx, data, len);         // update #1：rawParams

    for (int i = 0; i < 4; i++) {     // update #2..#5：每轮 8 字节
        sprintf(buf, "%08x", key[i]);
        sub_FFC0(ctx, buf, 8);
    }

    sub_12DD0(digest, ctx);           // md5_final → 16 字节
    for (int i = 0; i < 16; i++)
        sprintf(out + 2*i, "%02x", digest[i]);   // 32 位小写 hex
}
```

MD5 的证据：`sub_FFAC` 把 `xmmword_C0A50` 写进上下文，内容正是
`0x67452301 / 0xefcdab89 / 0x98badcfe / 0x10325476`。

### 6.2 密钥取值（汇编为准）

```asm
0x16778  BL   sub_1605C            ; tab = 选中的密钥表
0x1677c  LDRSW X8, [SP,var_94]     ; idx
0x16784  ADD  X8, X0, X8,LSL#2     ; tab + idx*4
0x16788  LDR  W9, [X8]             ; key[0]
0x16794  LDR  W9, [X8,#0x4C]       ; key[1]  = +19 dword
0x167a0  LDR  W9, [X8,#0x98]       ; key[2]  = +38 dword
0x167ac  LDR  W9, [X8,#0xE4]       ; key[3]  = +57 dword
```

⚠️ 反编译器把这里显示成 `p[1] = v27[19]`（把 `int*` 误判成 `char*`），照抄会算错。

### 6.3 `%08x` 的小端陷阱

`key[i]` 是按小端加载的 u32，`%08x` 打印的是数值，所以**每 4 字节在十六进制里是反序的**：

```
内存:  48 8e 48 a0 | b7 03 dd f5 | ...
u32:   0xA0488E48    0xF5DD03B7
打印:  a0488e48      f5dd03b7
```

等价写法（有原始 16 字节 `raw` 时）：

```python
hex32 = "".join(raw[4*i:4*i+4][::-1].hex() for i in range(4))
# 或
key = [int.from_bytes(raw[4*i:4*i+4], "little") for i in range(4)]
hex32 = "".join(f"{k:08x}" for k in key)
```

直接 `raw.hex()` 会得到 `488e48a0...`，与 native 不一致。

### 6.4 表结构

三张名字表（各 19 项）：

| 表地址 | 选择条件 | [0] | [1] | [2] | [3..17] | [18] |
|---|---|---|---|---|---|---|
| `0xD8490` | 本版本不可达 | 57263273bc6b67f6 | 8e16697a1b4f8121 | 7d336ec01856996b | 共用 | = [4] |
| `0xD8528` | `t1 == 1` | 783bbb7264451d82 | ae57252b0c09105d | 191c3b6b975af184 | 共用 | = [4] |
| `0xD85C0` | 否则（`s()`） | **1d8b6e7d45233436** | bb3101000e232e27 | 07da50c9a0bf829f | 共用 | = [4] |

三张密钥表（各 19 项 × 4 个 u32）：`0xC0A60` / `0xC0B90` / `0xC0CC0`，取法与上节一致。

- 三张表只有下标 0–2 不同，3–17 完全共享，18 是 4 的副本；
- 密钥表的 18 与 4 也相同；
- `t2` 对选择**没有影响**；`names_d8490` + `keys_c0a60` 这一对在本版本不可达（旧版遗留）。

`sub_15C10`（名字）与 `sub_1605C`（密钥）都只判断 `t1 == 1`。用 Unicorn 直接调这两个函数实测：

```
t1 t2 | names        | keys
 0  0 | names_d85c0  | keys_c0cc0     ← s(map)
 0  1 | names_d85c0  | keys_c0cc0
 1  0 | names_d8528  | keys_c0b90
 1  1 | names_d8528  | keys_c0b90
```

---

## 7. 在 HTTP 包里的位置

`so()` 返回的是 `SignedQuery(rawParams, sign)` **两个独立字符串**，而哈希输入只包含 `rawParams`，因此 `sign` 必然是调用方追加的独立参数：

```
GET /x/v2/feed/index?access_key=…&appkey=1d8b6e7d45233436&build=…
    &mobi_app=android&ts=1786939135&sign=b9798bbb…
    └──────────── 参与 MD5（按 key 字典序）────────────┘└ 不参与 ─┘
```

- `sign` 自身不参与计算；
- GET 时在 query 里，POST 表单时在 body 里，都在末尾；
- 参与签名的只有 `rawParams`，**拼接用的 `&`、`=` 以及 URL 编码规则由 Java 侧决定**（本文未覆盖）。

---

## 8. 复现

### 8.1 最小实现

```python
import hashlib, json

T = json.load(open("bili_tables.json", encoding="utf-8"))
NAMES, KEYS = T["names"], T["keys"]

def sign(raw_params: str, appkey: str, variant: str = "s") -> str:
    nt, kt = {"s": ("names_d85c0", "keys_c0cc0"),
              "t1": ("names_d8528", "keys_c0b90")}[variant]
    idx = NAMES[nt].index(appkey)
    key = KEYS[kt][idx]
    data = raw_params + "".join(f"{k & 0xffffffff:08x}" for k in key)
    return hashlib.md5(data.encode()).hexdigest()
```

### 8.2 算例（与看雪文中 appkey 一致）

```
appkey : 1d8b6e7d45233436 → names_d85c0[0]
key    : 560c52cc d288fed0 45859ed1 8bffd973
raw    : appkey=1d8b6e7d45233436&build=8000200&mobi_app=android&ts=1786939135
输入   : <raw>560c52ccd288fed045859ed18bffd973
sign   : b9798bbbb843f8a6d5f294cc51d53ed8
```

### 8.3 验证手段

- **MD5 管道**：把 `sub_18FF0` 单独放进 Unicorn 执行（stub 掉 `memset/memcpy/sprintf`），与 `hashlib` 对拍，输出逐字节一致；
- **表选择**：直接调 `sub_15C10` / `sub_1605C` 读返回值；
- **数据解密**：跑完 45 个 decoder 后 diff 内存镜像，看变化范围；
- **版本一致性**：APK 内 `lib/arm64-v8a/libbili.so` 与样本 SHA256 相同，结论可直接套用。

---

## 9. 踩坑清单（建议照着走）

1. 别在 IDA GUI 主线程跑全库反编译（583 个函数直接把界面卡死）。
2. `.init_array` 在文件里是 0，必须做 `ABS64` 重定位才能拿到函数指针。
3. `p_offset != p_vaddr` 的段要按 vaddr 写、按 offset 读。
4. PLT 索引是 `0x7FC0 + 16*i`，错 16 字节就会调用到隔壁 import。
5. 反编译器的 `int*`/`char*` 推断不可信，跨 19 dword 的取值要看汇编。
6. `%08x` 打印的是数值，小端加载会反转每组 4 字节。
7. 先用「大立即数」做 0.74 秒的粗筛，再决定要不要反编译，别一上来就全量。
8. 自洽的验证不等于正确的验证：早期我用 `tab[0..3]` 当密钥，MD5 对拍也"通过"，但那是自己跟自己对；真正的取法要到汇编里确认。

---

## 10. 未覆盖 / 待验证

| 项目 | 说明 |
|---|---|
| 真实包对拍 | 缺一条带 `sign` 的线上请求，验证 `rawParams` 的排序与编码规则 |
| Java 侧组包 | `sub_17DE4` 回调 `CallStaticObjectMethod`，排序/URL encode 在 APK 里，未展开 |
| `ts` 常量 | `0xD8CB4` / `0xD8CB8` 所在区域未被 45 个 decoder 覆盖，推测为 `ts` 与 `%lld`，未实证 |
| 其它 native | `a` / `ao` / `b` / `dp` / `st` 仅定位未还原 |
| 反调试 | `/proc/self/maps`、`CERT.RSA` 相关逻辑未分析 |

---

## 11. 免责声明

本文为二进制静态分析的学习记录，样本与结论仅用于安全研究与协议兼容性分析。不提供完整的线上调用工具，不涉及绕过风控、批量采集或商业牟利；沿用此类结论时请自行确认所在司法辖区法律与平台服务条款的边界。
