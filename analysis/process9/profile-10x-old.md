# 欧洲 OLD 3DS 10.0–10.7 Process9：只读兼容性考古

## 结论与范围

本报告只比较工作区内提取的欧洲 OLD 3DS `10.0.0-27` 至
`10.7.0-32` 的 `Process9`，并把其控制流与已有 11.x 报告中已命名的
raw-image 依赖接口对应起来。没有修改 Process9、运行时代码、构建产物或
设备文件。

全部八个本地样本归为两个**逐字节相同**的二进制家族，而不是仅按地址差值
推测：

- 家族 A：10.0–10.3；
- 家族 B：10.4–10.7。

两家族均保留了已知的 allocator、空 Release、outer-IFile 分配、
InstalledTitleState 成功续接、内容选择/64 位大小比较，以及两个 digest
wrapper 到同一 helper 的控制流。对这些已审计接口，Ghidra 12.1.2 的反汇编、
函数归属和反编译结果与 11.x 的语义对应一致；地址本身均发生过移动，不能与
11.x descriptor 互换。

这是一项静态二进制兼容性结论，不替代启动、文件读取或设备上的行为验证。

## 样本覆盖与聚类

Process9 的加载基址均为 `0x08028000`。`text` 末端由各样本的 exheader/report
给出，故 code 区间为 `[0x08028000, text_end)`。

| 系统 | Process9 大小 | text 末端 | SHA-256 | 家族 |
| --- | ---: | ---: | --- | --- |
| 10.0.0-27-E-OLD | `0x6CF94` | `0x0808DD20` | `ACD32516545DFDA6127CE409D00AACE72975A132979706A8072766BB06EF73F2` | A |
| 10.1.0-27-E-OLD | `0x6CF94` | `0x0808DD20` | 同 A | A |
| 10.2.0-28-E-OLD | `0x6CF94` | `0x0808DD20` | 同 A | A |
| 10.3.0-28-E-OLD | `0x6CF94` | `0x0808DD20` | 同 A | A |
| 10.4.0-29-E-OLD | `0x6CFB4` | `0x0808DD3C` | `EE2C718BAD315137612CEC518E5D7A759AEF0D2F63D35A22F41C61E89915A3CB` | B |
| 10.5.0-30-E-OLD | `0x6CFB4` | `0x0808DD3C` | 同 B | B |
| 10.6.0-31-E-OLD | `0x6CFB4` | `0x0808DD3C` | 同 B | B |
| 10.7.0-32-E-OLD | `0x6CFB4` | `0x0808DD3C` | 同 B | B |

因此只对 `10.0.0-27-E-OLD`（A）和 `10.4.0-29-E-OLD`（B）进行了独立
Ghidra 控制流审计；其结论覆盖表中的同哈希成员。没有把区域、NEW 机型或
未列出的版本外推进来。

## 已知接口位置矩阵

下表的地址是二进制中对齐的内存地址，用于读取签名、反汇编和引用审计。
`T` 表示 Thumb 代码：如果某消费者需要函数指针，指针值应为表中地址 `+1`；
`A` 表示 ARM，保持偶数地址。`site` 是函数内部指令位置，不能当作函数入口。

| 11.x 已命名依赖/语义 | A（10.0–10.3） | B（10.4–10.7） | 状态 |
| --- | ---: | ---: | --- |
| command 45 起点（A） | `0x08089400` | `0x0808941C` | 入口/ARM |
| command 45 末端、command 46 起点（A） | `0x080895A0` | `0x080895BC` | 边界/ARM |
| backend 零区起点 | `0x08092D10` | `0x08092D2C` | data |
| backend 零区末端 | `0x08092D90` | `0x08092DAC` | data 边界 |
| allocator veneer | `0x0802B134` (A) | `0x0802B134` (A) | 已验证 |
| no-op Release | `0x080289A0` (T) | `0x080289A0` (T) | 已验证 |
| outer-IFile allocation capture site | `0x08078B52` (site) | `0x08078B6E` (site) | 已验证 |
| InstalledTitleState post-init | `0x0805E97A` (site) | `0x0805E97E` (site) | 已验证 |
| state 成功 continuation | `0x0805E9A6` (T) | `0x0805E9AA` (T) | 已验证 |
| installed-content 64 位 size compare | `0x0806E3E2` (site) | `0x0806E3E6` (site) | 已验证 |
| installed-content selector | `0x0806E2F0` (T) | `0x0806E2F4` (T) | 已验证 |
| digest helper | `0x0806E464` (T) | `0x0806E468` (T) | 已验证 |
| digest mode-1 wrapper call | `0x0806E514` (site) | `0x0806E518` (site) | 已验证 |
| digest mode-0 wrapper call | `0x0806E678` (site) | `0x0806E67C` (site) | 已验证 |

两家族的 16-byte 锚点在表中各自只出现一次（`state post-init` 的四字节
前缀另有非目标匹配，因而以完整上下文及控制流判定）：

```text
allocator:      0000A0E101C08FE21CFF2FE110B50249
noop Release:   7047FFFF04210160
open capture:   0028039026D04D20C000391806A80291
continuation:   2268089C0A996D46D0C516A805ABD1F7
size compare:   7140084300D01A4F0299002903D0606A
selector:       19498D4201D919487CBD2830060003C8
digest helper:  F0B5040000680D00026F93B0200004A9
digest mode 1:  FFF7A6FF10BDF0B50D0089B001212970
digest mode 0:  FFF7F4FE10BD10B500F004F83C21EBF7
command 45:     F0089FE5001094E50080A0E3010050E1
command 46:     5C079FE5001094E50490A0E3010050E1
```

两个家族的 post-init 完整上下文相同，分别从 `0x0805E97A` 和
`0x0805E97E` 开始：

```text
051E13DA08A8D1F79FFB0EA802F0FBF9
```

## Ghidra 12.1.2 控制流核对

代表样本以 `ARM:LE:32:v5t:default`、基址 `0x08028000` 完整分析，再用
仓库已有的 `Process9Pre118RawImgSurvey.java` 对矩阵中的位置做只读调查。
调查输出未写入仓库，以保持本任务只新增本报告。

### 可对应的函数入口与调用关系

| 语义 | A 代表的 Ghidra 函数 | B 代表的 Ghidra 函数 | 观察 |
| --- | --- | --- | --- |
| allocator veneer | `FUN_0802B134` | `FUN_0802B134` | ARM veneer 转入 Thumb allocator；反编译为将 `r0` 尺寸交给 `FUN_0803AD0A`，返回值仍在 `r0`。两个代表各有 40 个识别到的 call xref。 |
| outer program file owner | `FUN_08078AA0` | `FUN_08078ABC` | 分配 `0x0C`，写 wrapper 三个 word，再继续 official program/outer-file 路径；capture site 是该函数内的 `cmp r0,#0; str r0,[sp,#0xC]`。 |
| InstalledTitleState owner | `FUN_0805E760` | `FUN_0805E764` | 调用 `0x0802EDF8` 后执行 `sub r5,r0,#0; bge continuation`；失败支路清理，成功续接读取 state/stack 值并继续构造。 |
| digest helper | `FUN_0806E464` | `FUN_0806E468` | 两个 wrapper 的直接 callee；helper 从对象/状态取得 provider，进行 mode 相关 digest 路径。mode-1/mode-0 wrapper 分别设 `r1=1`/`r1=0` 后 `bl` 此 helper。 |
| FSPXI dispatcher | `FUN_0808729C` | `FUN_080872B8` | computed jump 进入 command 45，且 jump-table slot 有一条 data xref 指向 command 45 起点。 |

`no-op Release` 在两个代表中都是单条 Thumb `bx lr`（`0x080289A0`）；自动
函数发现未把它建模为函数，且该裸地址没有官方入站 xref。这与 11.x 报告中
对这一小 thunk 的解释一致。

selector site 从 `ldr r1,=0xFFFF; cmp r5,r1` 开始；size-comparison site 为
`eor r0,r5; eor r1,r6; orr r0,r1; beq ...`。在两个代表样本中，Ghidra 均将
它们保留在 owner 的内部 basic block，故矩阵把它们列为 `site` 而非伪造函数
入口。

## 两段边界与引用审计

每个家族都存在长度恰为 `0x1A0` 的 command 45 区间，以及长度恰为 `0x80`
的连续零字节数据区：

| 家族 | command 45 区间 | backend 前缀 | 零字节区间 | backend 后缀 |
| --- | --- | ---: | --- | ---: |
| A | `[0x08089400, 0x080895A0)` | `0x08092D08` | `[0x08092D10, 0x08092D90)` | `0x08092D90` |
| B | `[0x0808941C, 0x080895BC)` | `0x08092D24` | `[0x08092D2C, 0x08092DAC)` | `0x08092DAC` |

边界字节在两家族相同：command 45 开头为
`F0089FE5001094E5`，command 46 开头为 `5C079FE5001094E5`；零区相邻前缀为
`0202020240000000`，后缀为 `1C00000043000000`。

这里需要精确地区分二者：backend 是未引用的零填充数据区；command 45 则
**不是**未引用填充区，而是 dispatcher 的真实 command handler。完整范围
xref/定义审计的精确计数见下一节。

### 全范围 inbound-reference 与定义审计

两份代表二进制均已以 Ghidra 12.1.2 完整分析。审计逐地址枚举每个范围的
`ReferenceManager.getReferencesTo`，并检查 listing/重叠函数；下列计数因而
覆盖范围内的每个地址，而不只是区间起点。

| 家族及范围 | 入站总数 | 内部入站 | 外部入站 | 外部入站到内部地址 | 已定义指令/数据 | 重叠函数 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A command 45 | 12 | 10 | 2 | 0 | 104 条 ARM 指令 | 1 |
| B command 45 | 12 | 10 | 2 | 0 | 104 条 ARM 指令 | 1 |
| A backend | 0 | 0 | 0 | 0 | 0（128 个 `?? 00h` 未定义字节） | 0 |
| B backend | 0 | 0 | 0 | 0 | 0（128 个 `?? 00h` 未定义字节） | 0 |

command 45 的两条外部入边均只落在 handler 起点：

| 家族 | jump-table data xref | dispatcher computed-jump xref |
| --- | --- | --- |
| A | `0x080873D4 -> 0x08089400` | `0x080872B8 -> 0x08089400` |
| B | `0x080873F0 -> 0x0808941C` | `0x080872D4 -> 0x0808941C` |

其余十条均为 handler 内部 basic-block 分支。A 为
`8956C→8948C, 894C8→894D4, 894D0→894D8, 894B8→894F8,
894A0→89508, 89524→89530, 8952C→89534, 89514→89554,
89470→89570, 89504→89570`；B 为
`89588→894A8, 894E4→894F0, 894EC→894F4, 894D4→89514,
894BC→89524, 89540→8954C, 89548→89550, 89530→89570,
8948C→8958C, 89520→8958C`。因此两家族都没有外部控制流或数据引用进入
command 45 的内部地址。

backend 两段均逐字节为 `0x00`，不存在入站引用、已定义 instruction/data 或
重叠函数；这个“整区无引用/定义”的结论现已完成验证。

## 接口差异与兼容性边界

- A 与 B 的共同 ABI/控制流已核对：allocator 的 `r0` 传入/返回约定、outer
  wrapper 的 `0x0C` 分配和三字段初始化、state 成功分支的 `r5=Result`、64 位
  size 比较的寄存器对，以及 digest helper 的 `r0` 对象/状态、`r1` mode。
- A 到 B 的可见差异是位置移动（常见为 `+0x04`、`+0x1C` 或家族相关偏移），
  text 大小也从 `0x65D20` 变为 `0x65D3C`；没有观测到上述接口的参数或分支
  结构变化。
- 所有地址都须按本家族的完整字节签名、控制流和两段边界重新识别。仅以 A/B
  之间的地址差、或以 11.x 地址平移推断，均不足以证明另一个二进制兼容。
- 本报告未验证非欧洲、NEW 3DS、10.x 之外的固件，也没有运行时/设备行为证据；
  对这些范围应保持未验证状态。
