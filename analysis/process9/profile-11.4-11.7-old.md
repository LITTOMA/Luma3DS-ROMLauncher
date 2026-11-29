# OLD 3DS 11.4–11.7 Process9 raw-image profile

## 结论

欧洲版 OLD 3DS 的 `11.4.0-37`、`11.5.0-38`、`11.6.0-39`、
`11.7.0-40` 使用完全相同的 Process9：

- 大小：`447604` (`0x6D474`) 字节；
- SHA-256：`09CE60B560EF27224695D1607F0BA9FC081A3BB3914D36E2699E555E40BCC4FD`；
- 加载基址：`0x08028000`。

这个布局可以复用 11.8+ payload 的逻辑、ABI 和 `0x1A0`/`0x80` 两个
payload 尺寸，但不能直接复用其原始字节：六个 32 位字槽中的四种
Process9 绝对目标必须按 profile 重定位。所有六个 hook 的被替换指令及
相关对象偏移均与 11.8+ 相同，因此不需要第二份汇编实现，也不需要扩大
Process9 注入区。

仅把 `{0x08089590, 0x08093B80}` 加进当前二字段 profile 表是不够的。
当前 `patches.c` 会先按 11.8+ 固定地址校验全部 hook/helper，并且
`large_patches.s` 仍内嵌四种 11.8+ 目标。实现时必须把下面所有地址纳入
profile，并在复制 payload 前重定位列出的字槽；未知布局继续 fail closed。

本结论直接覆盖上述同 SHA 的四个欧洲样本。它不自动证明其他地区固件
拥有同一 Process9，其他地区仍应经过同样的精确签名检查。

## 可直接录入的 profile 数据

地址为偶数的 Thumb 项用于读取/校验原始指令；写入 payload vtable 或
literal 的实际 Thumb 目标须置最低位，即表中“运行目标”一列。

| 字段 | 校验地址 | 运行目标 | 精确原始字节（小端内存顺序） |
| --- | ---: | ---: | --- |
| `allocatorVeneer` | `0x0802B134` | `0x0802B134` (ARM) | `0000A0E101C08FE21CFF2FE1` |
| `factoryNoopRelease` | `0x080289A0` | `0x080289A1` (Thumb) | `7047FFFF` |
| `openAllocationCapture` | `0x08078C5A` | hook site | `00280390` |
| `installedStatePostInit` | `0x0805EA6A` | hook site | `051E13DA` |
| `installedStateContinuation` | `0x0805EA96` | `0x0805EA97` (Thumb) | `2268089C0A996D46D0C516A805ABD1F7` |
| `installedContentCheck` | `0x0806E3E0` | hook site | `19498D42` |
| `contentSizeCompare` | `0x0806E4D2` | hook site | `71400843` |
| `installedDigestHelper` | `0x0806E554` | `0x0806E555` (Thumb) | `F0B5040000680D00026F93B0200004A9` |
| `installedDigestMode1Call` | `0x0806E604` | hook site | `FFF7A6FF` |
| `installedDigestMode0Call` | `0x0806E768` | hook site | `FFF7F4FE` |
| `command45Handler` | `0x08089590` | payload base | `F0089FE5001094E5` |
| `command46Boundary` | `0x08089730` | boundary | `5C079FE5001094E5` |
| `backendPrefix` | `0x08093B78` | boundary | `0202020240000000` |
| `backendAddress` | `0x08093B80` | payload base | `0x80` 个 `00` |
| `backendSuffix` | `0x08093C00` | boundary | `1C00000043000000` |

扩展后的 descriptor 等价于：

```c
{
    .name = "retail-o3ds-11.4-11.7-layout-v1",
    .command45HandlerAddress = 0x08089590,
    .backendAddress = 0x08093B80,
    .allocatorVeneerAddress = 0x0802B134,
    .factoryNoopReleaseAddress = 0x080289A0,
    .openAllocationCaptureCallAddress = 0x08078C5A,
    .installedStatePostInitAddress = 0x0805EA6A,
    .installedStateContinuationAddress = 0x0805EA96,
    .installedContentCheckAddress = 0x0806E3E0,
    .contentSizeCompareAddress = 0x0806E4D2,
    .installedDigestHelperAddress = 0x0806E554,
    .installedDigestMode1CallAddress = 0x0806E604,
    .installedDigestMode0CallAddress = 0x0806E768,
}
```

`rawImgMakeThumbBl[x]` 可继续按这些 site 和 profile payload 地址生成分支，
所有距离仍在 ARMv5 Thumb BL/BLX 的范围内。

## 六个 hook 的语义证据

### 1. SD outer IFile 捕获

Ghidra 把 `0x08078BA8..0x08078D6F` 识别为同一完整 Thumb 函数。相关链为：

```text
Old114_OpenProgramOuterFile@08078BA8
  08078C48  mov r0,#0x0c
  08078C4A  blx 0802B134       // 分配 0x0c 字节 wrapper
  08078C52..58                 // 初始化 vtable/+4/+8
  08078C5A  cmp r0,#0
  08078C5C  str r0,[sp,#0x0c] // payload 原样重放的两条指令
```

伪 C 中该对象随后进入与晚期版本相同的 program outer-file 包装链。hook 在
保存局部变量的同时捕获成功分配的对象，不改变正常标题路径。

### 2. InstalledTitleState 初始化结果

`Old114_GetOrCreateInstalledTitleState@0x0805E850` 的关键控制流为：

```text
0805EA66  bl 0802EDF8          // InstalledTitleState initialize
0805EA6A  sub r5,r0,#0
0805EA6C  bge 0805EA96
          ...失败清理并返回 r5...
0805EA96  ldr r2,[r4,#0]
          ...继续建立 archive backend...
```

因此旧版的 continuation 确实是 `0x0805EA97`，进入时约定仍为
`r5 = Result`；后续对象仍使用 `state+0x20` provider/sentinel，与 payload
的判断一致。

### 3. installed-content selector

`Old114_ValidateInstalledContentSelector@0x0806E3DC` 的开头是：

```text
0806E3DE  mov r5,r1
0806E3E0  ldr r1,[0806E448]    // 0x0000ffff
0806E3E2  cmp r5,r1
0806E3E4  bls 0806E3EA
```

这与晚期版本完全同构。payload 的 fallback 用 `r5 >> 16 == 0` 重建
`r5 <= 0xffff` 的条件标志，故无需修改 hook 本体。

### 4. installed-content 大小比较

`Old114_GetInstalledContentIdentity@0x0806E488` 通过 provider `+0x54`
打开 source，再调用 source vtable `+0x10` 取得 64 位大小：

```text
0806E4CC  ldr r0,[sp,#0]
0806E4CE  ldr r1,[sp,#4]
0806E4D0  eor r0,r5
0806E4D2  eor r1,r6
0806E4D4  orr r0,r1
0806E4D6  beq 0806E4DA
```

payload 替换后仍先执行 `eors r1,r6; orrs r0,r1`，只对带 raw sentinel 的
state 强制相等；正常安装内容保持官方比较结果。

### 5–6. digest mode 1/0

旧版 helper 是 `Old114_InstalledDigestHelper@0x0806E554`。Ghidra 伪 C
显示它仍打开 source type `5`，生成 `0x20` 字节 marker，经 IFile
vtable `+0x0c` 写入并提交。两个 wrapper 仅设置 mode 后调用同一 helper：

```text
0806E600 push {r4,lr}; 0806E602 mov r1,#1; 0806E604 bl 0806E554
0806E764 push {r4,lr}; 0806E766 mov r1,#0; 0806E768 bl 0806E554
```

因此 payload 对 raw state 返回成功、对正常 state 尾调用官方 helper 的
逻辑可原样复用；只需把 helper literal 改为 `0x0806E555`。

## 四种绝对目标与 payload 重定位

Docker 中的 `arm-none-eabi-objdump` 证明当前 payload 的所有 Process9
绝对地址只有以下四种，共占六个 32 位字槽：

| payload 字槽 | 11.8+ 当前值 | 11.4–11.7 值 | 数量/用途 |
| --- | ---: | ---: | --- |
| diag `+0x170`, `+0x174` | `0x08028939` | `0x080289A1` | RawFactory vtable Open/Release no-op |
| backend `+0x08` | `0x08028939` | `0x080289A1` | RawFile no-op destructor |
| diag `+0x184` | `0x0802B0CC` | `0x0802B134` | ARM allocator veneer |
| diag `+0x190` | `0x0805ECB7` | `0x0805EA97` | state-init success continuation |
| diag `+0x19C` | `0x0806E84D` | `0x0806E555` | digest helper |

`0x0802B134` 的 12 字节 ARM veneer有 40 个 Ghidra call xref，并在上述
两个关键 owner 中分别以 `0x0c`、`0x1c`、`0x38` 等尺寸调用；伪 C 最终
转发到同一 heap allocator。`0x080289A1` 对应的完整函数仅 `bx lr`，是
可复核的 no-op Release/destructor。

实现建议是导出上述 payload word，或先将两个 payload 复制到临时缓冲区
再按 profile 写入。不能在原共享模板上永久改值后继续尝试下一个 profile，
否则多 profile 探测会受前一次改写污染。

## 覆盖区安全性

### command 45：`[0x08089590, 0x08089730)`

- 长度精确为 `0x1A0`。
- Ghidra 识别成单一完整 ARM 函数
  `Old114_FspxiCommand45@0x08089590`，函数体最后一字节为
  `0x0808972F`。
- 下一函数 `Old114_FspxiCommand46` 精确从 `0x08089730` 开始，首 8 字节
  为预期边界签名。
- 外部入边只有两个，而且都指向 range 起点：dispatcher 在
  `0x08087448` 的 computed jump，以及 jump-table slot `0x08087564` 的
  data reference。range 内其余十个入边均为 command 45 自身的局部分支；
  没有外部调用跳入内部。
- `0x08087564 = 0x08089590`，相邻的 command 46 slot
  `0x08087568 = 0x08089730`，边界可独立验证。
- 官方函数和 payload 都用 `r4` 指向 IPC buffer、`r5` 指向 service
  state，并以 `add sp,#0x17c; pop {r4-r11,pc}` 返回，入口/退出 ABI 一致。

所以完整替换 command 45 不会截断下一 handler，也不会留下可从外部进入的
旧内部 basic block。

### backend：`[0x08093B80, 0x08093C00)`

- 精确 `0x80` 字节全部为零；
- 无 function overlap、无 instruction/data 定义、无入站 xref；
- 前缀 `0202020240000000` 和后缀 `1C00000043000000` 与晚期 profile
  相同；
- 后缀内部 `0x08093C04` 有来自 `0x08085628` 的参数引用，但它位于
  exclusive end 之后，payload 不覆盖它。后缀签名正好保证这一邻接数据
  未移动。

因此该 `0x80` 区域可安全承载现有 backend payload。

## Result 与 IPC 常量

| payload 常量 | 旧 Process9 证据 | 结论 |
| --- | --- | --- |
| `0xC8804478` | 旧版出现 5 次；晚期也出现 5 次，逐项映射。旧 `0x0805F484` 对应晚期 `0x0805F6A4` 的 FS 错误映射路径。Result 解码为 Permanent / NotFound / FS / description 120。 | 保持不变 |
| `0xC8804464` | 旧版与晚期均出现 25 次且按各代码段位移一一对应。解码为 Permanent / NotFound / FS / description 100。 | 保持不变 |
| `0xD9004586` | 旧版与晚期均出现 17 次且一一对应。解码为 Usage / InvalidArgument / FS / description 390；用于 raw read 越界。 | 保持不变 |
| `0x00450040` | IPC header 解码为 command `0x45`、1 个 normal word（Result）、0 个 translate word。 | 保持不变 |

旧官方 command 45 的返回 header 是 `0x00450041`，因为它除 Result 外还
返回一组 translate/handle 描述；raw-image 私有 command 只返回 Result，
所以 payload 使用 `0x00450040` 是刻意定义的较小响应，不是版本不兼容。

## 可复核产物

- Ghidra 脚本：`tools/ghidra/Process9Old114ProfileSurvey.java`
- 完整 Ghidra 输出：`analysis/process9/profile-11.4-11.7-old-ghidra.txt`
- Ghidra 输出 SHA-256：
  `18AE1A8F5D6894606A04408AAE6BC2E1FE51055F5D2F64360064D486A9641B2E`
- Ghidra 脚本 SHA-256（本次分析时）：
  `4BB62E9998CFF520DA4D45246FB7DAA19299A74610D58B9BC231C8543DD07293`

### 样本哈希

```powershell
Get-ChildItem analysis\firmware -Directory |
  Where-Object { $_.Name -match '^11\.[4-7].*-E-OLD$' } |
  Sort-Object Name |
  ForEach-Object {
    Get-FileHash (Join-Path $_.FullName 'process9.bin') -Algorithm SHA256
  }
```

### Ghidra 12.1.2 headless

运行时把 `APPDATA`、`LOCALAPPDATA`、`TEMP` 指向工作区内的
`.ghidra-headless-profile`，并把 `JAVA_HOME` 和 `GHIDRA_HOME` 分别指向
JDK 21 与 Ghidra 12.1.2，然后执行：

```powershell
& (Join-Path $env:GHIDRA_HOME 'support\analyzeHeadless.bat') `
  (Resolve-Path 'GhidraProjects').Path Old114ProfileAudit `
  -import analysis\firmware\11.4.0-37-E-OLD\process9.bin -overwrite `
  -loader BinaryLoader -loader-baseAddr 0x08028000 `
  -processor ARM:LE:32:v5t -cspec default `
  -scriptPath tools\ghidra `
  -preScript Process9Old114ProfileSurvey.java seed `
  -postScript Process9Old114ProfileSurvey.java `
    analysis\process9\profile-11.4-11.7-old-ghidra.txt `
  -analysisTimeoutPerFile 900 -deleteProject
```

### payload 字槽

```powershell
docker run --rm -v "${PWD}:/work" -w /work `
  luma3ds-build:rawimg-trace arm-none-eabi-objdump `
  -s -j .large_patch.rawimg_diag -j .large_patch.rawimg_backend `
  arm9/build/large_patches.o
```

本分析没有修改 `patches.c` 或 `large_patches.s`，没有构建，也没有更新
`boot.firm`。
