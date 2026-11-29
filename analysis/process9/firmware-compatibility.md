# Process9 raw-image 固件兼容性总览

## 当前结论

兼容性必须按 Process9 二进制布局和 ABI 选择，不能按系统版本号或完整文件 SHA
直接推断。截至本轮，项目状态如下：

| 系统范围 | Process9 状态 | raw-image 运行时状态 |
| --- | --- | --- |
| 1.0/1.1 OLD 已取得样本 | 旧 IFile、installed-state、内容枚举方法及 15 个精确安全零区已验证；2/2 离线矩阵唯一命中 | 已汇入专用碎片化 `legacy1` 后端；静态审计与 Docker build 为主，尚无 1.x 实机证据 |
| 3.0 OLD Process9 等价样本 | 从任天堂 CDN 的初始 SAFE_MODE_FIRM 提取并验证；旧 ABI、15 个精确零区和 profile 特有状态虚表已确认；1/1 唯一命中 | 已作为独立 profile 汇入碎片化 `legacy1` 后端；尚无 3.x 实机证据 |
| 4.0–11.17 已取得的 OLD/NEW 样本 | 地址、ABI 与覆盖区已按二进制家族验证；81/81 离线矩阵唯一命中 | 已汇入通用 `0x1A0 + 0x80` 载荷；11.17 有实机成功基线，其余早期族仍以静态/build 证据为主 |
| 2.2 OLD 可取得样本 | 从日版卡带更新分区取得真实 Process9；卡头 CVer、旧 IFile ABI、state/content/digest 链和共享 literal 边界已验证；1/1 唯一命中 | 已作为第三个地址 profile 汇入 `0x15C + 0x80` legacy 载荷；Docker clean build 通过，尚无 2.2 实机证据 |
| 2.0–2.1 OLD 可取得样本 | 旧 IFile ABI、状态/content/digest 链和共享 literal 边界已验证 | 已汇入独立 `0x15C + 0x80` legacy2 载荷；Docker clean build 与 3/3 样本矩阵通过，尚无 2.x 实机证据 |

当前工作区 `boot.firm` 已由 Docker clean build 生成，包含 1.0/1.1/3.0
legacy1、2.0/2.1/2.2 legacy2 与 4.x–11.17 通用运行时 profile。大小
336384 bytes，SHA-256 为
`BFC0BF99813AC9890CC02AD2475795F17BD8D75627A68F74FEE7750F076A57BB`。
它没有复制到 SD 卡或设备。工作区构建产物会随后续兼容开发继续变化。

## Luma 支持边界

Luma 源码在 `arm9/source/firm.c` 中显式识别 `NATIVE_FIRM1X2X`，正常 NATIVE_FIRM
启动支持 1.x/2.x；限制的是这些 FIRM 上的 SAFE_MODE，而不是正常启动。因此“兼容
Luma 本身支持的所有版本”不能把 2.x 当作最低边界。

旧版 `patch1x2xNativeAndSafeFirm()` 原本不调用 `patchFirmlaunches()`，所以仅把
1.x/2.x descriptor 加进安装器并不会在实机生效。当前实现已把 raw backend 安装
拆成独立 `patchRawImageBackend()`：正常 `NATIVE_FIRM1X2X` 会调用它，而旧版明确
不安全的 firmlaunch 改写仍保持关闭；SAFE_FIRM/SYSUPDATER_FIRM 也不注入 raw
后端。该接线已通过 Docker clean build。

1.0/1.1 已取得真实 Process9，2.2 已通过本地卡带 update partition 补齐。3.0
则由任天堂 CDN 的初始 SAFE_MODE_FIRM Process9 等价内容补齐，并同时钉住和校验
对应 NATIVE_FIRM/SAFE_MODE_FIRM 的签名 TMD。分析器支持本地完整 ZIP、
CCI/`.3ds` 更新分区和这项受限的 CDN 等价映射，三者进入同一聚类和检查流程。

## 已验证的 ABI 家族

### `late-r4`

10.x/11.x 以及 9.6–9.9 使用当前运行时 payload 的寄存器形态。profile 仍需重定位
command/backend、六个 hook site 和四类 helper 字槽，并逐项验证指令与边界。

### `early-r5`

4.x–9.5 的 content-size compare 通过 `r5` 到达 state owner。它们不能只把现有
`late-r4` hook 移到新地址；需要独立入口，保留早期原始算术与寄存器语义。

### digest hook 形态

- 5.x 以后：`shared-helper-two-call-sites`，mode 1 / mode 0 wrapper 各有一个 BL；
- 4.x：`single-vtable-helper`，只有一个直接 helper vtable cell；
- 2.x：单一直接 helper vtable cell，但 helper/对象 ABI 与 4.x 不同，使用
  legacy 2.x 专用 hook。

## 覆盖区分界

| 范围 | command 45 可用情况 | backend |
| --- | --- | --- |
| 1.0–1.1 | 官方分派器只到 command `0x42`；专用实现新增私有 command 45，载荷拆入 15 个逐段审计的零区 | entry 在运行时 heap；被捕获 SD IFile 固定到重启 |
| 3.0 已验证二进制 | 与 1.x 相同，新增私有 command 45 并使用 15 个独立审计零区 | 复用 `legacy1` heap entry 与 pin 生命周期 |
| 4.x–8.x | 独占 `0x1A0`，外部入边只到起点 | 独占 `0x80` 零区 |
| 9.0–9.5 | 原 handler `0x1A8`，前 `0x1A0` 可安全覆盖 | 独占 `0x80` 零区 |
| 9.6–11.17 | 独占 `0x1A0` | 独占 `0x80` 零区 |
| 2.x | 原 handler `0x244`，从 `+0x15C` 起是外部共享 literal pool；专用载荷严格止于 `0x15C` | 独占 `0x80` 零区 |

所以 2.x 不能放宽安装器上限覆盖共享数据。当前实现已经采用单独缩小的主载荷，
没有改动共享 literal。

## 实装优先级

1. 审计 Luma 源码中的最低/最高正常 NATIVE_FIRM 支持边界和硬件分界；
2. 补齐 3.x 后续修订及尚缺地区的 1.x/2.x 样本，继续以锚点唯一匹配而非版本号外推；
3. 在真实 1.x/2.x/3.x 主机上验证专用后端；
4. 在对应真实早期系统上分族验证，优先 4.x、9.0/9.6 边界版本；
5. 获取区域不同但 Process9 SHA 不同的样本，验证是否命中现有二进制家族；
6. 保持未知样本 fail closed，并记录第一个失败锚点。

每一步都应继续保持 fail closed：任何 hook 指令、helper、command 边界、backend
前后缀或完整零区不匹配时拒绝安装，并记录第一个失败锚点。

## 资料索引

- 10.x：`profile-10x-consolidated.md`
- 11.0–11.7：`profile-11.0-11.3-old.md`、`profile-11.4-11.7-old.md`、
  `profile-pre-11.8-new.md`
- 9.x：`profile-9x-consolidated.md`
- 9.2J 实机组合：`profile-9.2j-device.md`（SysNAND 9.2J Process9 +
  EmuNAND 11.6J HOME Menu）
- 4.x–8.x：`profile-4x-8x-consolidated.md`
- 2.x：`profile-2x-boundary.md`、`profile-2x-runtime.md`
- 2.2：`profile-2.2-runtime.md`
- 3.0：`profile-3x-runtime.md`、`profile-3.0-legacy1-final-ranges.txt`
- 1.x：`profile-1x-runtime.md`、`profile-1.0-legacy1-final-ranges.txt`、
  `profile-1.1-legacy1-final-ranges.txt`
- 机器可读候选：`profile-2x-candidates.json`、`profile-2.2-candidates.json`、`profile-4x-candidates.json` 至
  `profile-9x-candidates.json`
- 自动矩阵闭环：`profile-matrix-4x-9x.md`

区域兼容仍需按 Process9 实际哈希/锚点验证。当前早期样本主要来自欧洲 OLD
更新包；新增的日版 New 3DS 9.2.0-20J 实机 dump 已证明其 Process9 与 9.0 NEW
样本的有效映像逐字节相同，因此 NEW profile 的实证范围已扩展为 9.0–9.2；其余
尚未取得样本的 U/K/T/C 组合仍不能仅按版本号外推。

## 停止点

截至本批，公开零售 NATIVE_FIRM 1.0–11.17 已有 33 个 fail-closed runtime
descriptor，现有 89 份 Process9 样本全部唯一命中。Luma 还显式识别少量外部
factory/beta prototype FIRM；这些并非公开零售系统版本，本批未为其 raw-image
后端建立 profile。早期版本也仍缺对应实机验证。因此这里是按用户要求停止开发的
稳定检查点，不把整个“所有 Luma 支持对象”目标声明为已经最终完成。
