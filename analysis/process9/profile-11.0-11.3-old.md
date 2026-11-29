# OLD 3DS 11.0–11.3 Process9 raw-image profile

## 结论

欧洲版 OLD 3DS `11.0.0-33` 至 `11.3.0-36` 可以纳入现有 raw-image
实现，没有发现需要新 payload、扩大 Process9 注入区或改变对象布局的阻断点。
四个样本应归并成三个 profile：

- `11.0` 与 `11.1` 共用同一 raw-image 相关布局；
- `11.2` 是第二个布局；
- `11.3` 是第三个布局。

现有 late-retail payload 的指令本体可以复用，`command 45` 的 `0x1A0`
覆盖区和 backend 的 `0x80` 空洞也都成立。但是只把三个
`{command45HandlerAddress, backendAddress}` 二元组加进当前表并不够：六个
hook site、四种 Process9 helper/continuation 地址都发生了移动，而且 payload
内部的六个物理字槽必须在复制前按 profile 重定位。

下文给出的签名在对应样本中均通过校验。未知 Process9 布局仍应 fail closed；
欧洲样本的结果不能在没有签名验证的情况下外推到其他地区包。

## 样本与布局归并

加载基址均为 `0x08028000`。

| 系统 | Process9 大小 | SHA-256 | raw-image profile |
| --- | ---: | --- | --- |
| `11.0.0-33-E-OLD` | `447252` (`0x6D314`) | `762B06012868931E09E2374BDF20739031E4DEE74728E729D58605BD885E9B2D` | `retail-o3ds-11.0-11.1-layout-v1` |
| `11.1.0-34-E-OLD` | `447252` (`0x6D314`) | `47B4108CD4B3F5438CA0CCA4936AAB385C661EFA2AAA02891A0427D2634D0843` | `retail-o3ds-11.0-11.1-layout-v1` |
| `11.2.0-35-E-OLD` | `447348` (`0x6D374`) | `53F1D19CFD2A712A3BFF2335F2E178854987AFB0157E2E388CC1E94570AF0E0E` | `retail-o3ds-11.2-layout-v1` |
| `11.3.0-36-E-OLD` | `447572` (`0x6D454`) | `764E148E71C488EC33D1229061C5AEF1170C0416D48D5EA7B97EAD8DE6D10CC1` | `retail-o3ds-11.3-layout-v1` |

`11.0` 与 `11.1` 虽然整文件哈希不同，但只相差 19 个孤立字节，全部位于
`0x0808E28C..0x0808E4EE` 的版本/更新数据区域；所有本报告锚点、函数和控制流
完全相同。两份独立 Ghidra 输出也逐字节相同，SHA-256 均为
`BE9D1CA56CC2C645E5F1DEA3BC4D053EBBF9DA3B6F89BDC98D2EB91789290E7B`。

## 可直接实施的 descriptor

地址为偶数的 Thumb 项用于读取和校验原始 Process9；写入 payload literal 或
vtable 的 Thumb 运行目标须将最低位置 1。三个完整 descriptor 如下：

```c
{
    .name = "retail-o3ds-11.0-11.1-layout-v1",
    .command45HandlerAddress = 0x080894D8,
    .backendAddress = 0x08093A28,
    .allocatorVeneerAddress = 0x0802B134,
    .factoryNoopReleaseAddress = 0x080289A0,
    .openAllocationCaptureCallAddress = 0x08078C02,
    .installedStatePostInitAddress = 0x0805E992,
    .installedStateContinuationAddress = 0x0805E9BE,
    .contentSizeCompareAddress = 0x0806E47A,
    .installedContentCheckAddress = 0x0806E388,
    .installedDigestHelperAddress = 0x0806E4FC,
    .installedDigestMode1CallAddress = 0x0806E5AC,
    .installedDigestMode0CallAddress = 0x0806E710,
},
{
    .name = "retail-o3ds-11.2-layout-v1",
    .command45HandlerAddress = 0x08089524,
    .backendAddress = 0x08093A74,
    .allocatorVeneerAddress = 0x0802B134,
    .factoryNoopReleaseAddress = 0x080289A0,
    .openAllocationCaptureCallAddress = 0x08078C42,
    .installedStatePostInitAddress = 0x0805E97A,
    .installedStateContinuationAddress = 0x0805E9A6,
    .contentSizeCompareAddress = 0x0806E4BA,
    .installedContentCheckAddress = 0x0806E3C8,
    .installedDigestHelperAddress = 0x0806E53C,
    .installedDigestMode1CallAddress = 0x0806E5EC,
    .installedDigestMode0CallAddress = 0x0806E750,
},
{
    .name = "retail-o3ds-11.3-layout-v1",
    .command45HandlerAddress = 0x08089560,
    .backendAddress = 0x08093B50,
    .allocatorVeneerAddress = 0x0802B134,
    .factoryNoopReleaseAddress = 0x080289A0,
    .openAllocationCaptureCallAddress = 0x08078C46,
    .installedStatePostInitAddress = 0x0805EA56,
    .installedStateContinuationAddress = 0x0805EA82,
    .contentSizeCompareAddress = 0x0806E4BE,
    .installedContentCheckAddress = 0x0806E3CC,
    .installedDigestHelperAddress = 0x0806E540,
    .installedDigestMode1CallAddress = 0x0806E5F0,
    .installedDigestMode0CallAddress = 0x0806E754,
},
```

`rawImgMakeThumbBl[x]` 可以继续从上述 site 生成到各 profile payload 地址的
分支；所有距离均在 ARMv5 Thumb BL/BLX 编码范围内。

## 精确签名

除 `state-post-init` 外，三个布局在各语义锚点上的 16 字节上下文相同：

| 锚点 | 精确字节（小端内存顺序） |
| --- | --- |
| allocator ARM veneer | `0000A0E101C08FE21CFF2FE110B50249` |
| no-op Release（8 字节） | `7047FFFF04210160` |
| open allocation capture | `0028039026D04D20C000391806A80291` |
| state continuation | `2268089C0A996D46D0C516A805ABD1F7` |
| content-size compare | `7140084300D01A4F0299002903D0606A` |
| installed-content selector | `19498D4201D919487CBD2830060003C8` |
| digest helper | `F0B5040000680D00026F93B0200004A9` |
| digest mode 1 call | `FFF7A6FF10BDF0B50D0089B001212970` |
| digest mode 0 call | `FFF7F4FE10BD10B500F004F83C21EBF7` |

`state-post-init` 的前两条被替换指令始终是 `051E13DA`，后方相对调用因布局
移动而不同，故 descriptor 应验证对应的完整上下文：

| profile | 地址 | 16 字节签名 |
| --- | ---: | --- |
| `11.0–11.1` | `0x0805E992` | `051E13DA08A8D1F795FB0EA802F0FBF9` |
| `11.2` | `0x0805E97A` | `051E13DA08A8D1F7A1FB0EA802F0FBF9` |
| `11.3` | `0x0805EA56` | `051E13DA08A8D1F733FB0EA802F0FBF9` |

上述 16 字节签名及 8 字节 no-op 签名在各自 Process9 中均只出现一次。
只验证 allocator 的 12 字节 veneer 会命中 15 次，只验证 no-op 的
`7047FFFF` 会命中 73 次，因此实现时不应缩短这两个签名。

两个 payload 覆盖区还应同时验证：

| 边界 | 精确字节 |
| --- | --- |
| command 45 起点 | `F0089FE5001094E50080A0E3010050E1` |
| command 46 起点 | `5C079FE5001094E50490A0E3010050E1` |
| backend 前缀 | `0202020240000000` |
| backend 后缀 | `1C00000043000000` |

## 六个 hook 的语义与 ABI

### 1. SD outer IFile 捕获

三个布局在 hook site 都是：

```text
mov r0,#0x0c
blx 0802B134             // 分配 0x0c 字节 wrapper
...                      // 初始化 vtable、+4、+8
cmp r0,#0
str r0,[sp,#0x0c]        // payload 重放的两条指令
```

对应 site 分别为 `0x08078C02`、`0x08078C42`、`0x08078C46`。成功分配的
wrapper 随后进入与 late-retail 相同的 program outer-file 链；hook 捕获它的
同时保持原来的局部变量和条件标志。

### 2. InstalledTitleState 初始化结果

四个样本都调用同一个初始化函数 `0x0802EDF8`，紧随其后的控制流为：

```text
bl   0802EDF8
sub  r5,r0,#0
bge  <profile state continuation>
     ...官方失败清理...
```

continuation 分别是 `0x0805E9BE`、`0x0805E9A6`、`0x0805EA82`，进入时约定
仍为 `r5 = Result`。成功路径随后从 `[sp,#0x20]` 取 state，并继续使用
`state+4` factory、`state+0x14` enable 字段和 `state+0x20` provider/sentinel；
这些正是现有 payload 设置的偏移。

### 3. installed-content selector

三个 hook site 都以 `ldr r1,=0x0000ffff; cmp r5,r1` 开始。现有 fallback
按 `r5 >> 16 == 0` 重建 `r5 <= 0xffff` 的条件，寄存器约定未变，故
`rawImgInstalledContentCheckHook` 可原样复用。

### 4. installed-content 大小比较

官方路径仍通过 provider 打开 source，经 IFile vtable `+0x10` 读取 64 位
大小，然后执行：

```text
eor r0,r5
eor r1,r6              // hook site
orr r0,r1
beq <identity-success>
```

现有 hook 对普通安装标题保留比较结果，只在 `state+0x20` 带 raw sentinel
时强制相等。`r4` 的 backend/state 布局及后续 Z 标志消费均未改变。

### 5–6. digest mode 1/0

每个布局的两个 wrapper 都仅设置 `r1` 后调用同一 helper：

```text
push {r4,lr}; mov r1,#1; bl <digest-helper>; pop {r4,pc}
push {r4,lr}; mov r1,#0; bl <digest-helper>; pop {r4,pc}
```

Ghidra 伪 C 与反汇编确认 helper 的 ABI 是 `r0 = backend/state`、
`r1 = mode`。它仍通过 `param_1+0x24` 的 source provider 打开 type `5`，
生成 `0x20` 字节 marker，经 IFile vtable `+0x0c` 写入并提交。因此现有
digest hook 可以继续对 raw state 返回成功、对正常 state 尾调用对应
profile 的官方 helper。

## 四种 helper/continuation 的核对

| 语义目标 | `11.0–11.1` | `11.2` | `11.3` | ABI 结论 |
| --- | ---: | ---: | ---: | --- |
| allocator veneer | `0x0802B134` ARM | `0x0802B134` ARM | `0x0802B134` ARM | `r0=size`，`r0=pointer`；40 个 Ghidra call xref |
| no-op Release | `0x080289A1` Thumb | `0x080289A1` Thumb | `0x080289A1` Thumb | 函数体只有 `bx lr`，无官方 xref |
| state continuation | `0x0805E9BF` Thumb | `0x0805E9A7` Thumb | `0x0805EA83` Thumb | `r5=Result`，继续官方 state/backend 构造 |
| digest helper | `0x0806E4FD` Thumb | `0x0806E53D` Thumb | `0x0806E541` Thumb | `r0=backend`、`r1=mode`，两个 wrapper xref |

allocator 的 ARM veneer 是：

```text
mov r0,r0
adr r12,<thumb allocator + 1>
bx  r12
```

它在四个样本中均位于 `0x0802B134`，由包括 open owner 和 state owner 在内
的 40 个位置调用，尺寸参数与返回寄存器和 late-retail 一致。旧 Process9
的 `0x0802B0CC` 并不是该 allocator；同样，旧版 `0x08028938` 也不是安全的
no-op thunk，因此不能保留当前 late-retail literal。

## payload 绝对字槽：六个物理字、五个逻辑写组

当前 payload 内的 Process9 绝对地址只有下列六个 32 位字槽。这里把根任务
所说的五个值理解为五个逻辑写组：RawFactory 两个 release/open 槽是一组，
backend release 是另一组，此外是 allocator、state continuation、digest
helper 三组。五组全部必须 profile 化；从物理字槽看，六个字也全部必须写。

| payload 字槽 | late-retail 当前值 | `11.0–11.1` | `11.2` | `11.3` | 用途 |
| --- | ---: | ---: | ---: | ---: | --- |
| diag `+0x170` | `0x08028939` | `0x080289A1` | `0x080289A1` | `0x080289A1` | RawFactory vtable no-op target 1 |
| diag `+0x174` | `0x08028939` | `0x080289A1` | `0x080289A1` | `0x080289A1` | RawFactory vtable no-op target 2 |
| backend `+0x08` | `0x08028939` | `0x080289A1` | `0x080289A1` | `0x080289A1` | RawFile vtable no-op destructor |
| diag `+0x184` | `0x0802B0CC` | `0x0802B134` | `0x0802B134` | `0x0802B134` | ARM allocator veneer |
| diag `+0x190` | `0x0805ECB7` | `0x0805E9BF` | `0x0805E9A7` | `0x0805EA83` | state success continuation |
| diag `+0x19C` | `0x0806E84D` | `0x0806E4FD` | `0x0806E53D` | `0x0806E541` | digest helper |

没有任何一个旧布局可保留 late-retail 值。即使三个 no-op 槽写入同一个目标，
也不能只改 RawFactory 而漏掉 backend `+0x08`。建议先把两个 payload 模板
复制到临时缓冲区，再按已匹配 profile 写入这六个字，避免一次失败的 profile
尝试污染后续探测。

## 覆盖区安全性

| profile | command 45 覆盖区 | command 46 起点 | backend 覆盖区 |
| --- | --- | ---: | --- |
| `11.0–11.1` | `[0x080894D8,0x08089678)` | `0x08089678` | `[0x08093A28,0x08093AA8)` |
| `11.2` | `[0x08089524,0x080896C4)` | `0x080896C4` | `[0x08093A74,0x08093AF4)` |
| `11.3` | `[0x08089560,0x08089700)` | `0x08089700` | `[0x08093B50,0x08093BD0)` |

三个 command 45 handler 均满足：

- 覆盖区长度精确为 `0x1A0`，下一 command 46 从 exclusive end 开始；
- Ghidra 各识别到 12 个入边，其中 10 个是 command 45 内部分支；
- 仅有两个外部入边，分别是 dispatcher computed jump 和 jump-table data
  reference，而且两者都只指向覆盖区起点；没有外部控制流进入内部 block；
- 最后 8 字节均为 `5FDF8DE2F08FBDE8`，即
  `add sp,#0x17c; pop {r4-r11,pc}`，与当前 payload 的 command 返回 ABI 一致。

外部起点引用可直接复核：

| profile | jump-table data ref | dispatcher ref |
| --- | ---: | ---: |
| `11.0–11.1` | `0x080874AC -> 0x080894D8` | `0x08087390 -> 0x080894D8` |
| `11.2` | `0x080874F8 -> 0x08089524` | `0x080873DC -> 0x08089524` |
| `11.3` | `0x08087534 -> 0x08089560` | `0x08087418 -> 0x08089560` |

三个 backend range 都是精确 `0x80` 个零字节，Ghidra 没有发现 function/data
定义或任何入站 xref；相邻前后缀也与 late-retail 相同。因此现有 `0x80`
backend payload 可以安全复用。

## Result 与 IPC 常量

四个样本得到完全相同的 literal 计数：

| 常量 | 每个旧 Process9 的出现次数 | 结论 |
| --- | ---: | --- |
| `0xC8804478` | 5 | Permanent / NotFound / FS / description 120；raw state 精确失败筛选保持不变 |
| `0xC8804464` | 25 | Permanent / NotFound / FS / description 100；factory-open 失败保持不变 |
| `0xD9004586` | 17 | Usage / InvalidArgument / FS / description 390；raw read 越界保持不变 |
| `0x00450040` | 0 | 私有 command 45 的新 IPC header，见下文；保持不变 |
| `0x00450041` | 2 | 官方 command 45 响应 header |

前三个是稳定的 3DS Result 编码，相关官方错误路径和 late-retail 语义一致，
无需按旧版本替换。`0x00450040` 解码为 command `0x45`、1 个 normal word
（Result）、0 个 translate word；旧官方 handler 使用 `0x00450041` 是因为它
还返回 handle/translate 描述。raw-image 私有 command 只返回 Result，故
payload 的 `0x00450040` 是刻意定义的新响应，不是缺失或版本漂移。

## 实施要求

1. 将当前二字段 `RawImgProcess9Profile` 扩展为上文 descriptor 中的全部
   hook/helper 字段；不要再在函数局部保留 late-retail 固定地址。
2. 先按完整签名和两处覆盖区边界匹配 profile，再生成六个 BL/BLX hook。
3. 复制 payload 模板到本次安装缓冲区，重定位六个物理字槽，然后才写入
   Process9；未知或多重匹配一律拒绝安装。
4. `11.0` 和 `11.1` 可共用一项；`11.2`、`11.3` 必须各自保留独立项。
5. 本报告证明了静态布局与 ABI 兼容；合入后仍需在对应实机/模拟环境验证
   启动、图标/banner、游戏读取、目录存档和 HOME 返回完整闭环。

## 可复核产物

- Ghidra 脚本：`tools/ghidra/Process9Old110113ProfileAudit.java`
- 完整输出：
  - `analysis/process9/profile-audit-11.0-old.txt`
  - `analysis/process9/profile-audit-11.1-old.txt`
  - `analysis/process9/profile-audit-11.2-old.txt`
  - `analysis/process9/profile-audit-11.3-old.txt`
- 脚本 SHA-256：
  `1C3EBC7E74ED878DBD2BB3B7945757ED2B95B912ABDCC045A07CB77353578E5E`
- 输出 SHA-256：
  - `11.0`: `BE9D1CA56CC2C645E5F1DEA3BC4D053EBBF9DA3B6F89BDC98D2EB91789290E7B`
  - `11.1`: `BE9D1CA56CC2C645E5F1DEA3BC4D053EBBF9DA3B6F89BDC98D2EB91789290E7B`
  - `11.2`: `41F58DF31ABDBB968AB2883BBD7AC1B6643AD2E8F85485EBE504CDC436E78594`
  - `11.3`: `DBFB8B3BA64E38807CB095AB8DB83C1986A9CB17D24ECD494945F1E92A8EBFE2`

### Ghidra 12.1.2 headless 复跑

```powershell
$env:JAVA_HOME = '<path-to-jdk-21>'
$repo = (Resolve-Path '.').Path
$ghidra = Join-Path '<path-to-ghidra-12.1.2>' 'support\analyzeHeadless.bat'
$projectRoot = Join-Path $repo 'analysis\ghidra\old110113-profile-audit'
$targets = @(
    @('11.0', '11.0.0-33-E-OLD'),
    @('11.1', '11.1.0-34-E-OLD'),
    @('11.2', '11.2.0-35-E-OLD'),
    @('11.3', '11.3.0-36-E-OLD')
)

foreach ($target in $targets) {
    $version = $target[0]
    $directory = $target[1]
    $inputPath = Join-Path $repo "analysis\firmware\$directory\process9.bin"
    $outputPath = Join-Path $repo "analysis\process9\profile-audit-$version-old.txt"
    $projectName = 'P9Old' + $version.Replace('.', '') + '-' + [guid]::NewGuid().ToString('N')

    & $ghidra $projectRoot $projectName `
      -import $inputPath -overwrite `
      -loader BinaryLoader -loader-baseAddr 0x08028000 `
      -processor ARM:LE:32:v5t -cspec default `
      -scriptPath (Join-Path $repo 'tools\ghidra') `
      -preScript Process9Old110113ProfileAudit.java seed $version `
      -postScript Process9Old110113ProfileAudit.java audit $version $outputPath `
      -analysisTimeoutPerFile 900 -deleteProject
}
```

本分析没有修改 `patches.c` 或 `large_patches.s`，没有构建，也没有更新
`boot.firm`。
