# libbili sign 分析工具包 — 使用说明

这个包是把 `libbili.so` 的 `sign` 算法分析过程与结果整理成的可复现交付物。
包含：一份报告、一份可直接调用的签名实现、三份用于验证的模拟器脚本。

---

## 一、包里有什么

```
libbili-sign-kit/
├─ README.md                      ← 本文件
├─ LICENSE                        MIT 许可证
├─ pyproject.toml                 Python 包与开发依赖配置
├─ .gitignore                     Git 忽略规则
├─ docs/
│  ├─ libbili_sign_report.html    报告（双击用浏览器打开，推荐）
│  └─ libbili_sign_report.md       报告源文件（Markdown，便于修改/放 Git）
├─ src/
│  └─ libbili_sign/               ← 可 import 的 Python 包
│     ├─ __init__.py              包入口，导出 sign / key_of 等 API
│     ├─ __main__.py              CLI 入口（python -m libbili_sign）
│     ├─ core.py                  签名实现
│     └─ bili_tables.json         三张 appkey 表 + 三张密钥表 + 选择规则
├─ tests/
│  └─ test_sign.py                pytest 测试用例
├─ examples/
│  └─ basic_usage.py              基础用法示例
├─ tools/
│  ├─ emu_all.py                  解密 .data（跑 45 个 init_array decoder）并导出表
│  ├─ emu_md5.py                  单独执行 MD5 包装函数，与 hashlib 对拍
│  └─ emu_sel.py                  调用两个选择函数，验证 t1/t2 → 表的映射
└─ reference/
   └─ libbili_decrypted.bin       解密后的内存镜像（0x0–0xC7000 + 0xD6000–0xDD000）
```

**不含**：原始 `libbili.so` / APK。请自备样本，见下节"四、换成你自己的样本"。

---

## 二、30 秒上手（只想算 sign）

```powershell
# 1) 以可编辑模式安装包（只需一次）
uv venv .venv
uv pip install -e ".[dev]"

# 2) 跑 CLI 示例：会打印表名、密钥、以及一个完整算例
python -m libbili_sign

# 3) 跑测试
pytest

# 4) 跑独立用法示例
python examples\basic_usage.py
```

预期输出（节选）：

```
1d8b6e7d45233436: idx=0 key=560c52cc d288fed0 45859ed1 8bffd973
sign: b9798bbbb843f8a6d5f294cc51d53ed8
```

在自己的代码里用：

```python
from libbili_sign import sign

raw = "appkey=1d8b6e7d45233436&build=8000200&mobi_app=android&ts=1786939135"
print(sign(raw, "1d8b6e7d45233436"))        # variant 默认 "s"，即 LibBili.s() 的路径
```

`sign()` 的参数说明：

| 参数 | 说明 |
|---|---|
| `raw_params` | 排序后的 query 字符串，**不含 `sign`**，即 Java 侧 `SignedQuery.rawParams` |
| `appkey` | 16 位 hex 字符串，须存在于 `names_d85c0`（默认）或 `names_d8528` 中 |
| `variant` | `"s"`（默认，对应 `LibBili.s()`）或 `"t1"`（对应 `so(map,1,*)`） |

---

## 三、只想看结论

打开 `docs/libbili_sign_report.html`，第 0 节 TL;DR 三行给出：

```
sign = MD5( rawParams + "%08x%08x%08x%08x" % key ).hex()      # 32 位小写
key  = 密钥表[idx], [idx+19], [idx+38], [idx+57]              # 小端 u32
idx  = appkey 在名字表中的下标（19 项）
```

`s()` 走 `names_d85c0` + `keys_c0cc0` 这对表。

---

## 四、换成你自己的样本

三个模拟器脚本顶部都有这一行，改成你的 `libbili.so` 路径即可：

```python
SO = r"C:\Users\Administrator\Desktop\libbili.so"
```

运行方式（`unicorn` + `pyelftools` 用 uv 临时装，不污染环境）：

```powershell
uv run --no-project --python 3.12 --with unicorn --with pyelftools python tools\emu_all.py
uv run --no-project --python 3.12 --with unicorn --with pyelftools python tools\emu_md5.py
uv run --no-project --python 3.12 --with unicorn --with pyelftools python tools\emu_sel.py
```

三个脚本各自的作用：

| 脚本 | 做什么 | 成功的样子 |
|---|---|---|
| `emu_all.py` | 映射 ELF（含重定位）→ 依次调 45 个 `.datadiv_decode` → diff 内存 → 导出被解密的字符串、appkey 表、密钥表 | `ran ok=45 failed=0`，`changed bytes: 9345`，写出 `bili_tables.json` |
| `emu_md5.py` | 只跑 `sub_18FF0`（MD5 包装），桩掉 `memset/memcpy/sprintf` | `MATCH: True`，native 与 hashlib 输出一致 |
| `emu_sel.py` | 用 (t1,t2) 调 `sub_15C10` / `sub_1605C`，看返回哪张表 | 打印 `names_d85c0 / keys_c0cc0` 等 |

注意：`emu_all.py` 会覆盖 `src/libbili_sign/bili_tables.json`，如果你已经改过表，先备份。

---

## 五、依赖与环境

| 项 | 版本/说明 |
|---|---|
| Python | 3.12（3.15 下 `zstandard` 等包可能没有预编译 wheel） |
| unicorn | 模拟 aarch64，`uv run --with unicorn` 自动装 |
| pyelftools | 解析 ELF 段与重定位 |
| markdown | 仅 `docs/*.html` 的生成需要（包内已附成品 HTML，一般不用重跑） |

Windows 上用 `uv` 最省事：`uv run --no-project --python 3.12 --with <pkg> python <script>`。

---

## 六、常见问题

**Q：`uvx`/`uv` 找不到？**
用 Astral 官方脚本安装。注意它会下载 Python，若遇到 `zstandard` 编译失败（缺 MSVC），显式指定 `--python 3.12`。

**Q：算出来的 sign 和抓包不一致？**
先排除这三处（按概率排序）：

1. `raw_params` 的**排序/URL 编码**是 Java 侧决定的，本包不覆盖；确认你手里的 `raw` 与 App 实际发送的完全一致（含大小写、空格、`&` 位置）。
2. **`%08x` 小端反转**：`key` 是 u32，若你从原始 16 字节自己拼 hex，需要每组 4 字节反序（见报告 6.3）。
3. **appkey 不在默认表里**：`sign()` 默认只用 `names_d85c0`；查不到会抛 `KeyError`，此时该请求可能走的是 `t1==1` 那条路径。

**Q：表下标 18 为什么和 4 一样？**
样本里 18 本来就是 4 的副本（三张表都如此），属于兜底别名，不是解析错误。

**Q：`names_d8490` / `keys_c0a60` 这组怎么用不了？**
这一对在当前样本的两个选择函数里都不可达（旧版遗留），`57263273bc6b67f6` 等 appkey 已不再被 `s()` 使用。

**Q：`libbili_decrypted.bin` 怎么读？**
它是按页对齐的两段内存拼接：`0x0–0xC7000` 然后 `0xD6000–0xDD000`。
地址换算：`offset = addr - 0xC7000 + 0xD6000`（对 ≥ 0xD6000 的地址）。

---

## 七、可信度说明（重要）

| 结论 | 依据 | 可信度 |
|---|---|---|
| MD5 管道与输出编码 | 汇编 + Unicorn 执行，与 hashlib 逐字节对拍 | 实证 |
| 密钥取值 `+0x4C/+0x98/+0xE4` | 汇编 `LDR` 偏移 | 实证 |
| `s(map) → so(map,0,0)` | `0x1629C` 的 12 字节桩 | 实证 |
| 表选择 `t1==1` 分支 | 两个选择函数模拟执行 | 实证 |
| 表内容（19 项 ×3 / 密钥 ×3） | 解密后内存 + `.rodata` 直读 | 实证 |
| `rawParams` 的排序与编码规则 | 回调到 Java，未展开 | **未验证** |
| `ts` 参数名与格式 | 依据 `time()` + `sprintf` + `put` 推断 | **未验证** |

即：**算法核心已实证，输入串的构造规则需要一条真实抓包来最终确认**。报告第 10 节列了完整待办。

---

## 八、免责声明

本包为二进制静态分析与协议兼容性研究的学习记录。请勿用于绕过风控、批量采集或任何违反平台服务条款与当地法律的用途；引用结论时请自行判断合规边界。

---

## 九、致谢名单

https://github.com/zhkl0228/unidbg

---
