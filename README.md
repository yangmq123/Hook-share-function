适用于江苏天翼校宽认证客户端的插件，可突破ESurfingSvr服务对Windows热点功能的限制。 </br>
工作原理采用Minhook库对关键函数进行HOOK使其永远返回为0 </br>
仅作学习逆向分析技术使用，不得用于非法用途 </br>
适用于天翼校宽认证客户端v3.0.69 </br>
演示方法： </br>
下载exe和dll放在同一个文件夹，以管理员身份运行注入器（那个exe），尝试打开Windows热点，发现客户端无共享限制弹窗即可认为插件已经生效 </br>

 </br>
# 共享检测模块定位补充

## 结论

共享检测的**实际实现不在 `app.asar` 内**，也不在普通的未加密 EXE/DLL 中，而是由外置认证服务加载的内存解密模块完成：

| 层次 | 磁盘文件 | 解包后的原始模块名 | 共享检测职责 |
|---|---|---|---|
| 服务宿主 | `ESurfingSvr.exe` | `ESurfingSvr.exe` | 通过 `CFileMod<ZemDeCoder>` 读取并解密 `Mods\*.zem`，加载到内存执行 |
| 检测规则/环境扫描 | `Mods\Helper.zem` | `Helper.DLL` | `CServicesStatusScanner::IsValidEnvironment` / `IsInvalidShared_P`；检查共享软件进程、共享服务/驱动、Windows 网络共享属性等 |
| 定时检测/状态上报 | `Mods\PortalServer.zem` | `PortalServer.dll` | `WifiScanner` / `CheckWifi` / `CheckWifiResp`；按 `againstList`、`against-interval` 定时检测并上报 `<shared>` 状态 |
| 拨号/认证主模块 | `Mods\DialServer.zem` | `DialServer.dll` | 与本次问题无关；未发现共享检测特征串 |

本机安装目录：`C:\Program Files\Chinatelecom_JSPortal\Mods`。磁盘上**没有**直接叫 `Helper.dll` 或 `PortalServer.dll` 的文件；它们以加密容器 `Helper.zem`、`PortalServer.zem` 存放，内部镜像的 PE/PDB 标识才显示原名。

## 静态证据

1. `ESurfingSvr.exe` 的 RTTI 包含 `CFileMod<ZemDeCoder>`、`CMemMod`、`CInnerMod`；导入表包含文件映射/进程/线程相关 API。反编译的 ZEM 解包流程包含：动态密钥 TEA 变体（32 轮）+ LZ4 风格块解压。
2. 解密后的 `PortalServer.unpacked.bin` 含有以下 UTF-16 字符串（节区虚拟地址对应）：
   - `WifiScanner`、`CheckWifi`、`CheckWifiResp`
   - `againstList`、`<shared>%d</shared>`、`<against-interval>`
   - 日志 `CheckWifi Start`、`CheckWifi End`、`Wifi name is %s`
   - 原模块标识 `PortalServer.dll` 及 PDB `...\PortalServer.pdb`
3. 解密后的 `Helper.unpacked.bin` 含有：
   - `[CServicesStatusScanner::IsValidEnvironment] Entering...`
   - `[CServicesStatusScanner::IsInvalidShared_P] ...` 多个网络共享 COM 接口检查日志
   - `againstList`、`against-interval`、`shared`、`public`、`private`、`virtual`、`sandbox`
   - 检测目标：`Liebao WiFi NAT Driver`、`360 WiFi NAT Service`、`WifiMaster NAT Driver`、`kwifi.exe`、`360AP.exe`、`Wi-Fi.exe`、`160WiFi.exe`、`WiFiMaster.exe` 等
   - 原模块标识 `Helper.DLL` 及 PDB `...\Helper\x64\Release\Helper.pdb`
4. `DialServer.unpacked.bin` 中没有 `CheckWifi` / `shared` / `IsValidEnvironment` 等特征；`NetwordUtil.dll`、`IOUtil.dll`、`DataSubmit.dll` 也没有共享检测字符串。
5. 应用层只负责显示服务返回的 `CheckWifiResp`：
   - `src/main/define.js`：`CHECK_WIFI_RESP: "CheckWifiResp"`，注释“Wifi共享软件检测结果”
   - `home.vue` 的 `handleWifiScan()` 解析 `{Code, displayName}` 并调用 `showErrorWnd()`
   - `code.js` 只保存 `20010101`–`20010105` 等共享冲突提示语
6. 本机服务日志中也观察到 `ESurfingSvr` 登录后周期性输出 `CheckWifi Start` / `CheckWifi End`（约每 10 秒）。

## 容易混淆的模块

- `SelfDebugTool\cleanApp\ShareAppCleaner.exe`：UI 的“WiFi清理”按钮主动启动的清理工具，不是在线共享检测器。
- `NetwordUtil.dll`：网络诊断/修复和 WiFi 扫描（`get_local_data`）；不是共享检测逻辑所在。
- `WndInterface.node`：Electron 与 `ESurfingSvr`、插件的通用桥，不含共享检测代码。

## 相关文件（分析副本）

- `analysis/installed-binaries/ESurfingSvr.exe`
- `analysis/installed-binaries/Mods/Helper.zem` → `analysis/installed-binaries/Mods/Helper.unpacked.bin`
- `analysis/installed-binaries/Mods/PortalServer.zem` → `analysis/installed-binaries/Mods/PortalServer.unpacked.bin`
- `tools/decode_zem.py`：ZEM 解包脚本（TEA + LZ4）

## 关键检测函数地址和返回类型（追加）

以下地址针对解包后的 Helper 镜像，不是 `ESurfingSvr.exe` 宿主的首选基址：

| 项目 | 值 |
|---|---|
| Helper 镜像首选基址（PE `ImageBase`） | `0x180000000` |
| DllCharacteristics | `0x160`（含 ASLR：`DYNAMIC_BASE` + `HIGH_ENTROPY_VA`） |
| `CServicesStatusScanner::IsValidEnvironment` 函数入口 RVA | `0x1C130` |
| 按 Helper 首选基址计算的静态地址（IDA 显示） | `0x18001C130` |
| 实际运行地址 | `ESurfingSvr.exe` 进程内 Helper 模块实际装载基址 + `0x1C130`；不是固定值 |
| 顶层返回类型 | 32 位 `unsigned int`/`DWORD`，源码/日志中变量名为 `dwErrorCode`（编译器用 `EAX` 返回） |
| 环境正常（未命中） | 返回 `0` |
| 命中异常 | 返回非零错误码 `20010101`～`20010105`（仍为 unsigned int/DWORD） |

IDA 反编译：`__int64 __fastcall sub_18001C130(__int64 a1, __int64 a2)`，实际返回值是 `v5 = sub_18001A360(...)` 的 32 位值；日志格式为
`[CServicesStatusScanner::IsValidEnvironment] dwErrorCode = %d`。

下级检测函数的返回类型：

- `sub_18001B3B0`（日志名 `CServicesStatusScanner::IsInvalidShared_P`，函数 RVA `0x1B3B0`）：返回 `char`/byte 布尔值，命中 ICS 共享条件返回 `1`，否则返回 `0`。
- `sub_18001A720`（`CConcernedFunction::IsHooked`，RVA `0x1A720`）：返回 `unsigned __int8` 布尔值，命中 hooked 条件返回 `1`。
- `sub_18001DC10`（RVA `0x1DC10`，进程扫描）：返回 `unsigned __int8` 布尔值。
- `sub_18001E1C0`（RVA `0x1E1C0`，设备扫描）：返回 `unsigned __int8` 布尔值。
- `sub_18001A360`（RVA `0x1A360`）：把内部原因编号 1～5 映射到错误码 20010101～20010105，返回 `unsigned int`/`DWORD`。

注意：`sub_18001C130` 在环境正常时返回 `0`；`IsInvalidShared_P` / `IsHooked` 这类下级谓词在“满足条件”时返回 `1`。不要把顶层的 `0` 当作“条件满足/失败”。
