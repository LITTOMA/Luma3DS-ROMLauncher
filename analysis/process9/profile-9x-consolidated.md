# 欧洲 3DS 9.x Process9 raw-image 兼容性分析

## 结论

本批次完成了欧洲 OLD/NEW 3DS 9.x 更新包中可取得的 NATIVE_FIRM / Process9
样本提取、SHA 聚类、候选地址扫描、Ghidra 12.1.2 控制流核对，以及 command 45
和 backend 两个覆盖区的逐地址引用审计。

结论是：9.x 需要 **6 个运行时 profile**，并存在一个必须体现在 payload 中的 ABI
分界：

- 9.0–9.5 使用早期 content-size compare ABI，state 对象在 `r5`；
- 9.6–9.9 使用后期 ABI，state 对象在 `r4`，与当前 10.x/11.x payload 相同；
- 9.0–9.5 的 command 45 原区间长 `0x1A8`，9.6–9.9 为 `0x1A0`；
- 六个 profile 的 `0x80` backend 区均为完整零区，Ghidra 未发现引用、定义数据或
  函数重叠；
- command 45 都只有 dispatcher/jump table 两条外部入边，且只指向区间起点，
  没有外部引用进入内部地址。

因此，9.6–9.9 可以复用后期 payload 语义并重定位地址；9.0–9.5 不能只换固定
地址，必须增加一个早期 size hook 入口。9.6–9.9 OLD/NEW 的两个 profile 已于
后续实现阶段汇入 `patches.c` 并通过 Docker clean build；尚未在 9.x 实机验证。

## 更新包覆盖与 FIRM 继承

上游固件归档中 9.1.0-20J 与 9.4.0-21E 的更新包没有 NATIVE_FIRM CIA，因而
不能从这两个包中提取新的 Process9。它们应分别继承之前系统版本的 FIRM：

- 9.1 继承 9.0；
- 9.4 继承 9.3。

这不是缺失样本的地址推断，而是更新包没有替换该系统模块。其余本批次样本均保留
`process9.bin` 和提取 `report.json`；中间 FIRM/CXI/exheader 已由自动流程清理。

## 样本与 SHA 家族

Process9 加载基址均为 `0x08028000`。完整文件有 8 个 SHA 家族，但 9.3 与 9.5
的 OLD 对、NEW 对在本补丁使用的所有代码和覆盖区中分别逐字节相同，因此合并为
同一运行时 profile。

| 样本范围 | 机型 | 大小 | SHA-256 | 运行时 profile |
| --- | --- | ---: | --- | --- |
| 9.0、9.2（9.1 继承） | OLD | `0x6DDF4` | `3CB3348BF0A86D1CC9151A9D6AB5CA3F04445A84EF4A4F92289A592411A5E916` | P1 |
| 9.0 | NEW | `0x6EFF4` | `F8CF2B6D51583207E7579C549978FDDF28B775B8E3F21037244FF08BC74728E7` | P2 |
| 9.3 | OLD | `0x6DED4` | `CE5F0BEC289451E2A716231173A20238890D31DD62D2FFC0B312AB91E2C2F450` | P3 |
| 9.5（9.4 继承 9.3） | OLD | `0x6DED4` | `9B22976C7C85E81E3BF4B2BE6D9EF744751A7CA34F05616AEDE2A9561C3E2B9D` | P3 |
| 9.3 | NEW | `0x6DF54` | `AF007E27FF5CBBEB17A0A921AB8BD00D10568DFAACAF56D996B7C9CE7A9D8509` | P4 |
| 9.5 | NEW | `0x6DF54` | `48D003AA5203F61D0AD0CF20F8BBC0ADDF0F29904E1C6C96CB42DB01CFC289A0` | P4 |
| 9.6–9.9 | OLD | `0x6E034` | `841590C4E15655226F9F83B1A30931D2886E7685526BA220BA7212A0ECED8FC0` | P5 |
| 9.6–9.9 | NEW | `0x6E0B4` | `6FFA9ABD32983396702E9246DA80661AC40C8197F3A310B111DCB74703E1CD6A` | P6 |

## 精确 profile 矩阵

下表地址均为对齐代码地址；需要作为 Thumb 函数指针写入 payload 的 helper/no-op
目标必须加 bit 0。`site` 是函数内部覆写点，不是函数入口。

| 依赖 | P1 OLD 9.0–9.2 | P2 NEW 9.0 | P3 OLD 9.3–9.5 | P4 NEW 9.3–9.5 | P5 OLD 9.6–9.9 | P6 NEW 9.6–9.9 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| command 45 | `0808A328` | `0808B280` | `0808A400` | `0808A464` | `0808A478` | `0808A4E8` |
| command 46 / 原区间末端 | `0808A4D0` | `0808B428` | `0808A5A8` | `0808A60C` | `0808A618` | `0808A688` |
| 原 command span | `1A8` | `1A8` | `1A8` | `1A8` | `1A0` | `1A0` |
| backend 零区 | `08093B60` | `08094D5C` | `08093C58` | `08093CBC` | `08093DB4` | `08093E24` |
| allocator (ARM) | `0802B140` | `0802B140` | `0802B140` | `0802B140` | `0802B12C` | `0802B12C` |
| no-op Release (Thumb) | `08028978` | `08028978` | `08028978` | `08028978` | `08028978` | `08028978` |
| outer-IFile capture site | `080796C6` | `08079F7A` | `0807971E` | `0807971E` | `080797CE` | `080797CE` |
| state post-init site | `0805F8EE` | `080607AE` | `0805F93E` | `0805F93E` | `0805F2AA` | `0805F2AA` |
| state continuation (Thumb) | `0805F91A` | `080607DA` | `0805F96A` | `0805F96A` | `0805F2D6` | `0805F2D6` |
| size compare site | `0806EDAA` | `0806F6AE` | `0806EE02` | `0806EE02` | `0806EDEA` | `0806EDEA` |
| content selector site | `0806ECA4` | `0806F5A8` | `0806ECFC` | `0806ECFC` | `0806ECF8` | `0806ECF8` |
| digest helper (Thumb) | `0806EE28` | `0806F72C` | `0806EE80` | `0806EE80` | `0806EE6C` | `0806EE6C` |
| digest mode-1 call | `0806EEE0` | `0806F7E4` | `0806EF38` | `0806EF38` | `0806EF1C` | `0806EF1C` |
| digest mode-0 call | `0806F058` | `0806F95C` | `0806F0B0` | `0806F0B0` | `0806F080` | `0806F080` |

## ABI 分界

### 9.0–9.5：early-r5

早期 size site 的原始逻辑起始为：

```text
4A40104300D0194C0299002903D0686A
eors r2, r1
orrs r0, r2
```

其 owner 后续清理路径从 `r5` 读取状态字段，证明此处 raw tag 检查应沿
`[r5,#0x24] -> [object,#0x20]` 取对象。早期 payload 入口必须保留原寄存器语义：

```text
eors r2, r1
orrs r0, r2
if (raw tag on state reached through r5) force equal/success
```

不能把当前后期 hook 的 `r4` 直接套到这些版本。

早期 digest helper 和两个 wrapper call 也有独立但唯一的签名：

```text
helper: F3B50600006897B0026F300004A99047
mode 1: FFF7A2FF10BDF0B50D00012191B02970
mode 0: FFF7E6FE10BD10B500F004F83C21EBF7
```

Ghidra 控制流仍确认 wrapper 分别设置 mode 1/0 并调用同一 helper；其业务语义
没有改变。

### 9.6–9.9：late-r4

后期 size site 为当前 10.x/11.x payload 已使用的形状：

```text
7140084300D01A4F0299002903D0606A
eors r1, r6
orrs r0, r1
```

state 对象经 `r4` 访问，所以现有 hook 逻辑可复用。需要变化的是 profile 地址、
payload 中 allocator/no-op/continuation/digest helper 字槽，以及按 profile 验证的
签名；不能保留 11.x 的绝对值。

## command 45 与 backend 覆盖区审计

六个代表样本均用 `ARM:LE:32:v5t:default`、基址 `0x08028000` 完整导入
Ghidra 12.1.2，并逐地址审计入站引用、listing 定义和函数重叠。

| profile | command 区间长度 | 内部入边 | 外部入边 | 外部入边到内部地址 | backend 入边/定义/函数 |
| --- | ---: | ---: | ---: | ---: | ---: |
| P1 | `0x1A8` | 10 | 2 | 0 | `0 / 0 / 0` |
| P2 | `0x1A8` | 10 | 2 | 0 | `0 / 0 / 0` |
| P3 | `0x1A8` | 10 | 2 | 0 | `0 / 0 / 0` |
| P4 | `0x1A8` | 10 | 2 | 0 | `0 / 0 / 0` |
| P5 | `0x1A0` | 10 | 2 | 0 | `0 / 0 / 0` |
| P6 | `0x1A0` | 10 | 2 | 0 | `0 / 0 / 0` |

每个 command 区的两条外部入边均为 jump-table DATA 引用与 dispatcher computed
jump，目标都只是 command 45 起点。早期原 handler 虽长 `0x1A8`，但当前 payload
只需覆盖前 `0x1A0`；最后 8 字节没有外部入口。安装器仍必须用 profile 的显式
command 46 地址验证真实边界，不能继续假定 `command45 + 0x1A0` 必为 command 46。

六个 backend 均满足：前缀 `0202020240000000`、连续 `0x80` 个零字节、后缀
`1C00000043000000`。这不是仅检查起点；完整范围内没有 Ghidra 引用、已定义
instruction/data 或重叠函数。

外部 command 引用的代表证据：

| profile | jump-table DATA | dispatcher computed jump |
| --- | --- | --- |
| P1 | `080882E4 -> 0808A328` | `080881C8 -> 0808A328` |
| P2 | `0808923C -> 0808B280` | `08089120 -> 0808B280` |
| P3 | `080883BC -> 0808A400` | `080882A0 -> 0808A400` |
| P4 | `08088420 -> 0808A464` | `08088304 -> 0808A464` |
| P5 | `0808844C -> 0808A478` | `08088330 -> 0808A478` |
| P6 | `080884BC -> 0808A4E8` | `080883A0 -> 0808A4E8` |

## 可重复扫描与剩余实装要求

`tools/firmware/Find-Process9ProfileCandidates.ps1` 现在同时识别 early/late
size、digest 和 command-span 变体。本批次 8 个 SHA 家族的 allocator、no-op、
open、state、size、selector、digest、command 和 backend 候选均为唯一匹配；机器
可读结果见 `profile-9x-candidates.json`。

9.6–9.9 已使用现有 `late-r4` payload 汇入。逐字节复核发现 state continuation
末尾的相对 BL 会随布局移动：9.6 为 `D0F7`，10.x/11.x 为 `D1F7`。安装器现在
验证 BL 之前唯一匹配的 14 字节不变量前缀，不把布局相关的相对偏移误当成 ABI。

9.0–9.5 汇入运行时代码时所要求的条件为：

1. descriptor 增加显式 `commandSpan` 或 `command46Address`，不能以固定 `0x1A0`
   推导早期边界；
2. profile 增加 `contentSizeAbi`，在安装时选择 `early-r5` 或 `late-r4` hook；
3. 每个 profile 重定位 allocator、no-op、state continuation 与 digest helper 的
   payload 字槽；
4. 签名校验允许 state hook/continuation 后的相对 BL 随版本移动，但保持足够长的
   唯一 invariant prefix；
5. 保留完整 command/backend 边界验证，任何不匹配都应安全拒绝安装；
6. 未取得对应早期系统实机证据前，不能宣称已经完成 9.x 实机支持。

这些条件现已全部落实到运行时安装器和离线矩阵。9.x 的 15 份已提取样本均恰好
命中一个 descriptor；矩阵显式检查 9.0–9.5 的 `+0x1A0` handler 尾部以及
`+0x1A8` command 46，而不是用晚期固定跨度推断。故障注入中破坏 9.0 command
尾部或 9.6 size compare 后，匹配数均由 1 降为 0。当前仍缺的是 9.x 真机测试与
更多地区二进制样本，不是源码/矩阵入口。

## 范围限制与下一批

本报告只覆盖当前归档能取得的欧洲 9.x Process9。区域版本若 Process9 哈希不同，
仍需单独聚类；不能按系统版本号盲目共用地址。

Luma 当前源码还包含比 9.x 更早的 NATIVE_FIRM 路径，并对 1.x/2.x 有专门分支，
所以“覆盖 Luma 本身支持的所有版本”不能止于本报告。下一批应继续 8.x，随后按
Process9 实际 ABI/二进制家族向下推进，直到触及 Luma 的旧 FIRM 专用路径；若早期
版本不再存在本方案依赖的 archive/Process9 接口，应把它记录为架构边界，而不是
伪造 profile。
