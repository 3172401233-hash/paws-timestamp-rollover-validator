# paws-timestamp-rollover-validator

离线 TCP 时间戳（PAWS, RFC 7323）状态模型，用确定性 Node.js 24.16.0 ESM 回放连接与报文事件，判定每个报文应接受还是丢弃，并报告被错误接受/错误拒绝的报文。覆盖三类故障：32 位 TSval 回绕、设备重启导致的时间戳纪元回退、新 NAT 路径带来的额外偏移；同时保证真正过期的迟到/重复/旧纪元报文零进入接收窗口，正常流量误丢率低于 0.1%，恢复后吞吐不低于故障前 85%，模型常驻内存不随连接时长增长。

本仓库只建模协议状态：不抓真实流量、不读 pcap、不修改主机网络栈，所有输入都是确定性合成事件脚本，零第三方依赖。

## 四条硬指标与实测结果

运行 `npm run acceptance`（固定种子 69611，full 规模，每趟 133,154 个事件、132,000 个正常 bulk 段，连续跑三种模式）的结果：

| 指标 | 门槛 | 实测（三趟模式一致） |
| --- | --- | --- |
| 过期报文进入接收窗口次数 | `= 0` | **0**（1,154 个带 `stale` 标记的过期报文全部被拒，`staleAccepted=0`） |
| 正常流量误丢率 | `< 0.1%` | **0 / 132,000 = 0.00000%** |
| 重启后吞吐 / 故障前 | `>= 85%` | **100.00%**（两个等长 1 小时模拟窗口各 3,000 段 × 1000 B） |
| NAT 偏移后吞吐 / 故障前 | `>= 85%` | **100.00%** |
| 模型常驻内存 | 不随时长增长 | 收尾 `retainedBytes = 56,832 B`（约 55.5 KiB）；`--expose-gc` 下检查点堆增长 0.07–0.09 MB；200,000 包压测后状态量不变 |

三种回放模式分别是：带纪元/真值标签 + 生命周期事件（`labeled+lifecycle`）、剥掉 `epoch` 标签但保留 `reboot/nat` 事件（`epoch-stripped+lifecycle`）、连生命周期事件也不喂、只靠报文信号推断（`epoch-stripped+inferred`）。三种模式四项门槛全部 PASS，验收进程退出码为 0；机器可读报告写到 `artifacts/long-replay-report.json`。

测试：`node --test` 共 **46 个测试全部通过**（约 2.5 秒），覆盖串行运算、序号窗口、回绕、迟到、重复、乱序、重启恢复、新 SYN/ISN 重连、NAT 双向偏移、半模陷阱、4 个随机种子的长时序不变量、200k 包内存边界和 CLI 端到端。

## 为什么朴素 PAWS 不够

RFC 1982 半模比较只在两个时间戳差值小于 2^31 tick 时正确。连接跑过一天多后，对端设备重启会把 TSval 从约 9,360 万（26 小时 × 1200 tick/段）打回几十；朴素 PAWS 看到 `TSval < TS.Recent` 就丢弃所有后续报文，连接停滞、吞吐归零。NAT 换路径还会再叠加一个大的负偏移（本回放取 `-1,500,000` tick），造成第二次误丢。

更隐蔽的是旧化身迟到报文：重启后新基线是 102，一个重启前的旧段携带 `tsval=9001`，串行差为 +8899，半模比较反而认为它“更新”，纯 PAWS 会把过期报文误收。因此判定不能只靠时间戳，必须分层设防，并把恢复动作限制在“已经通过序号窗口的报文”上。

## 判定流水线

`PawsConnection.handlePacket(pkt, now)` 按固定顺序执行：

1. **纪元门（epoch）**：`reboot` / `reconnect` / `syn` 事件推进连接代际；报文携带 `epoch` 标签时，小于当前纪元的包直接判 `STALE_EPOCH`。NAT 是路径/偏移变化，不推进对端纪元。
2. **序号接收窗口门**：32 位回绕感知的窗口分类。整段序号区间已在 `RCV.NXT` 左侧 → `SEQ_BELOW_RCV_NEXT`（迟到/重复/旧化身）；起点越过 `RCV.NXT + RCV.WND` 右沿 → `SEQ_BEYOND_WINDOW`；与窗口重叠才进入时间戳检查。乱序段进入有界 extent 表，缺口补齐时合并并推进 `RCV.NXT`。
3. **回绕感知 PAWS**：全部比较走 RFC 1982 串行算术，`0xfffffff0 → 5` 这类回绕正常接受并标注 `ROLLOVER`。`TS.Recent` 只从连续前沿（in-order）段推进，乱序未来段只缓存、不拉高基线，与 Linux `tcp_replace_ts_recent` 的语义一致，避免相邻乱序造成误丢。
4. **回退分类与有界再基线**：
   - 小的向后移动（默认 `< 10,000` tick，且没有待处理的 reboot/NAT 事件）是真正的迟到/乱序前沿差，判 `PAWS_TSVAL_OLDER_THAN_TS_RECENT` 丢弃，不动基线、不触发恢复；
   - 大回退（达到 `jumpTriggerTicks`）或存在已宣告的 `reboot/nat/reconnect` 待处理事件时，认定为对端时钟纪元重置或 NAT 偏移，执行 `REBASELINE_TS_RECENT`，把触发包本身接受（恢复边界误丢为 0），记录 `TIME_JUMP` / `NAT_OFFSET_SHIFT`，状态短暂进入 `RECOVERING`，下一个正常包回到 `ESTABLISHED`。

核心安全不变量：恢复只能由通过纪元门和窗口门的报文触发；旧化身过期包携带旧纪元标签或旧序号坐标，在第 1/2 道就被拦截，既不会进入接收窗口，也不会污染 `TS.Recent`。

## 事件格式

```js
{ type: 'connect', tuple, now, options? }   // tuple: { srcIp, srcPort, dstIp, dstPort, protocol? }
{ type: 'send',    tuple, now }              // 本端发送，登记 TSval 供 TSecr 测 RTT
{ type: 'packet',  tuple, now, tsval, tsecr?, seq?, ack?, len? | payload?, syn?, fin?,
   epoch?, id?, rtt?, expect?, stale?, kind?, stream?, throughputWindow?, windowMs? }
{ type: 'reboot',   tuple, now, reason?, epoch? }
{ type: 'nat',      tuple, now, offset }     // 新 NAT 路径对 TSval 的带符号绝对偏移
{ type: 'syn',      tuple, now, seq|isn, epoch? }
{ type: 'reconnect',tuple, now, reason? }
```

每个 packet 返回紧凑判定对象：`{ accepted, enteredWindow, decision, reason, windowClass, pawsPass, state, anomalies[], recovery[], rtt, tsRecent, epoch, ... }`。稳定的 `reason` 取值：`ACCEPT`、`SYN_ANCHOR`、`STALE_EPOCH`、`SEQ_BELOW_RCV_NEXT`、`SEQ_BEYOND_WINDOW`、`PAWS_TSVAL_OLDER_THAN_TS_RECENT`、`PAWS_BACKWARD_JUMP_REBASELINED`。

`expect: 'accept' | 'drop'`、`stale`、`epoch`、`throughputWindow` 等是回放脚本的真值/评分注解，决策核心不读取 `expect`/`stale`，因此同一套引擎既可以消费带标注的轨迹，也可以消费只有协议字段的轨迹。`src/validator.js` 的 `validateEvents` 会按 `expect` 产出 `ERRONEOUS_DROP` / `ERRONEOUS_ACCEPT` 统计与明细。

## 模块与命令

- `src/serial.js`：uint32 与 RFC 1982 串行比较、回绕距离、回绕跃迁检测。
- `src/window.js`：序号接收窗口分类、`RCV.NXT` 推进、有界乱序 extent 表。
- `src/bounded.js`：`BoundedMap` 固定容量 FIFO，保证辅助表不随时长增长。
- `src/rttm.js`：Jacobson/Karels RTT 估计（RFC 6298）。
- `src/paws.js`：核心 `PawsConnection`（`Connection` 为兼容别名）、常量与判定流水线。
- `src/simulator.js`：`runScenario(events)` 按五元组驱动事件脚本。
- `src/validator.js`：`validateEvents(events)` 与 `scoreExpectations`，输出错误接受/拒绝报告。
- `src/replay.js`：确定性 `mulberry32` 生成器、26 小时长时序脚本与内置剧情脚本。
- `src/metrics.js`：在线计数器、吞吐窗口与四项门槛判定。
- `src/acceptance.js`：`runAcceptance({ scale })` / `runPass(...)`，三模式重放与内存采样。
- `src/cli.js` 与 `demo.js`：命令行入口和剧情演示。
- `test/`：46 个 `node:test` 用例。

```sh
npm test                  # node --test，全部用例
npm run demo              # 重启 + NAT 偏移 + 半模陷阱 + 回绕 + 迟到的剧情回放
npm run acceptance        # full 长时序 + 四门槛，写 artifacts/long-replay-report.json，失败退出码 3
node src/cli.js acceptance --scale test --json   # 测试规模，机器可读输出
node demo.js
```

程序化使用：

```js
import { PawsConnection, validateEvents } from './src/index.js';

const conn = new PawsConnection({ srcIp: '203.0.113.5', srcPort: 443, dstIp: '192.0.2.20', dstPort: 51000 });
conn.handleReboot({ reason: 'device power cycle' }, 93_600_000);
const verdict = conn.handlePacket({ tsval: 24, seq: 100_000, len: 1000, epoch: 1 }, 93_600_001);
console.log(verdict.accepted, verdict.reason); // true PAWS_BACKWARD_JUMP_REBASELINED

const report = validateEvents(events); // report.score.erroneousDrops / erroneousAccepts
```

## 长时序脚本设计

full 脚本的时间线（`src/replay.js`，种子 69611，可复现）：

- PRE 阶段 78,000 个 bulk 段，每段 TSval 推进 1,200 tick（1 ms tick 下约 1.2 秒），时间戳时钟跨度 93,600,000 ms ≈ **26 小时**，序号从 `100000` 起每段 +1000 字节。
- 重启事件后注入 24 个重启前旧纪元 straggler（保留旧 `epoch=0`、旧序号、旧 TSval）。
- RB 恢复阶段 full 18,000 段（test 4,000），TSval 从 `24` 重新计时。
- NAT 事件设置偏移 `-1,500,000`，随后注入 16 个 NAT 前体制 straggler；NAT 阶段 full 36,000 段（test 8,000）。
- 全程按概率注入相邻乱序（0.6%）、重复段（0.5%）、深度迟到（0.4%）；测量窗口取故障后稳定段起的 3,000 段（模拟 1 小时）对比故障前最后 3,000 段。

验收器用流式生成器逐事件驱动，指标只累加计数器和固定窗口；模型自身只保留定长环形诊断（256 条）、容量上限 1024 的发送时间戳表和上限 1024 的乱序 extent 表。`test/memory-bound.test.js` 以 200,000 个单向包验证这些上界和“50k 与 200k 时常驻量同阶”。

## 边界与限制

- 串行比较要求两个时间戳/序号差小于 2^31；本仓库所有轨迹都满足。
- 吞吐指标是决策层准入好put：被接受的 bulk 字节按模拟时间折算的速率比；模型不模拟 RTO、重传调度和拥塞控制，因此不引入额外的重传时序损耗。
- 模型只做离线状态判定与报告，不接入真实套接字；`expect`/`stale` 等真值字段仅用于评分。
- 对于完全没有纪元标签、且旧包序号与新窗口坐标发生歧义重叠的极端轨迹，判定依赖事件顺序与窗口坐标；内置长时序生成器保证过期包坐标可被纪元或窗口区分，随机种子测试覆盖该不变量。
