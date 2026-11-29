# Old 3DS 2.0/2.1 Process9 raw-image 运行时实现

## 状态

2.0/2.1 已不再尝试复用 4.x 以后的 `0x1A0` 主载荷，而是使用独立的
`legacy2` ABI 与固定为 `0x15C + 0x80` 的两段载荷。代码已汇入：

- `arm9/source/large_patches.s`
- `arm9/source/large_patches.h`
- `arm9/source/patches.c`
- `tools/firmware/Process9ProfileMatrix.psm1`

截至 2026-08-12，Docker ARM9 clean build 和完整 Luma3DS clean build 均通过，
三份 2.x 样本在自动 profile 矩阵中全部唯一匹配。尚未在真实 2.x 主机上验证，
因此当前结论是“静态实现完成、保持 fail-closed、等待实机”，不是实机兼容承诺。

## 二进制家族

| profile | 样本 | Process9 SHA-256 | load base |
| --- | --- | --- | ---: |
| `retail-o3ds-2.0-layout-v1` | 2.0.0-2E | `630201E6FAE3CB4BB694018B2A77FCE6FBE301A8E3CEADFB9844F682A9A6595F` | `08030000` |
| `retail-o3ds-2.1-layout-v1` | 2.1.0-3E、2.1.0-4E | `CB5849EEFEC325691C1F0C4D801A2F8B38F88F34090B8E6C59AC38626820024A` | `08030000` |

New 3DS 在 2.x 时期尚不存在。地区兼容按实际锚点匹配，不按版本标签外推。

## Profile 地址

| 接口 | 2.0 | 2.1 |
| --- | ---: | ---: |
| command 45 | `08089650` | `0808973C` |
| backend | `08092958` | `08092A44` |
| allocator (ARM) | `08068C00` | `08068BF8` |
| no-op (Thumb) | `08055460` | `080554F8` |
| SD IFile 捕获点 | `080752C8` | `08075374` |
| InstalledState post-init | `08064F6E` | `08064EE6` |
| success continuation | `08064F88` | `08064F00` |
| installed-content check | `0804930A` | `0804931E` |
| content-size compare | `08049434` | `08049448` |
| digest helper | `080494CA` | `080494DE` |
| digest vtable cell | `08091540` | `0809162C` |

安装器同时验证 allocator、no-op、六个语义 hook/helper、digest vtable 原指针、
command 返回序列、command 45 起点、共享 literal pool、command 46 边界、backend
前后缀以及完整 `0x80` 零区。任一字节不符均不安装。

## 为什么需要单独载荷

2.x command 45 的完整跨度为 `0x244`，但从 `start + 0x15C` 起是其他 handler
仍会读取的共享 literal pool。旧的 `0x1A0` 载荷会覆盖其中 `0x44` 字节。

新实现把主段强制为恰好 `0x15C`：

- 实际代码和可重定位字槽截至 `+0x148`；
- `+0x148..+0x15B` 补零；
- `+0x15C` 后的官方共享 literal 完全保留；
- command 46 仍位于 `+0x244`；
- 返回路径使用 2.x 原生的 `add sp, #0x184; pop {r4-r11,pc}`。

backend 使用经引用审计的独占 `0x80` 零区。汇编中的 `.space` 是硬边界；代码
一旦膨胀就会在构建期失败，不能静默越界。

## 2.x 文件 ABI

2.x 的官方 SD 文件 wrapper 是 8 字节 `{vtable, inner}`。它在完全初始化后被捕获，
由 ARM11 持有的文件 handle 一直保活到重启。它不是卡带对象，也不走 media=2。

2.x NCCH parser 使用：

- `IFile vtable + 0x08`：release；
- `IFile vtable + 0x10`：Read；
- `IFile vtable + 0x14`：GetSize。

Read ABI 为：

- `r0=file`
- `r1=&bytesRead`
- `r2:r3=offset`
- `stack[0]=destination`
- `stack[4]=size`
- `stack[8]=buffer descriptor`

`RawFile::Read` 先验证 `offset + size <= logicalNcchSize`，再把 NCCH 基址加入
`r2`，明确恢复 `r3=0` 后尾调用被捕获官方对象的 `vtable+0x10`。越界时清零
`bytesRead` 并返回 `0xD9004586`。`GetSize` 只报告逻辑 NCCH 大小。

## 标题加载链

1. Rosalina 仍用普通 SDMC 文件接口打开 `.3ds` 文件；
2. command 45 为每个 ROM 建立 `{TitleID, RawFactory, RawFile}` 常驻项；
3. InstalledTitleState 仅在官方初始化返回精确 `0xC8804478` 且 TitleID 命中时，
   把 `state+4` 指向该项的 RawFactory；
4. 官方 parser 通过 RawFactory 得到带偏移的 RawFile；
5. installed-content、size 和 digest 三个安装内容专属检查只对带 raw sentinel 的
   state 做最小旁路，普通已安装标题保持原逻辑；
6. icon/banner/code/RomFS 仍由官方 NCCH parser 和 archive 逻辑读取。

## 验证结果

- `make -C arm9 clean all`（Docker）：通过；
- `make clean all`（Docker）：通过；
- `rawImgLegacy2DiagPatchSize == 0x15C`；
- `rawImgLegacy2BackendPatchSize == 0x80`；
- objdump 确认 Read 尾调用前 `r3=0`，错误路径写 `*bytesRead=0`；
- 2.0/2.1 三份样本 profile matrix：`3/3 PASS`，每份恰好一个匹配；
- 将 2.1 command 起始锚点在内存中翻转一 bit：匹配数由 1 变为 0。

加入 2.2 profile 后重新 clean build 的工作区 `boot.firm` 仍为 332800 字节，
SHA-256：`6EB90C5A31231DD427177CE4E76ECD1829FC6EC8A633CEBE829AE998963EB95A`。

工作区生成的 `boot.firm` 没有复制到 SD 卡或设备。真实 2.x 主机测试仍是下一层
证据；未知 1.x、3.x 继续保持不安装。2.2 已确认复用同一 ABI，但使用第三组地址
profile，详见 `profile-2.2-runtime.md`。
