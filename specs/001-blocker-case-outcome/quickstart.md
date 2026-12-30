# Quickstart: 如何驗證第一版

**這些指令要等對應階段完成後才能使用**，目前還沒有程式。指令格式見 [engine.md](./contracts/engine.md)。

## 準備

- 階段 A～E 的測試：Python 與 `requirements.txt` 即可，不需要憑證。
- 真實執行：Docker、OSS-Fuzz build、專案的 corpus 與 GCP 憑證。

## 1. 舊版沒有改變（階段 A）

```bash
python -m pytest unitest -q
```

預期：與修改前相同。升級前的基準是 218 通過、1 失敗（環境缺標頭檔）、3 略過；階段 1 完成後（2026-12-30）是 253 通過，失敗與略過相同。

## 2. 五種結束方式（階段 B、C）

```bash
python -m pytest unitest/agentic -q
```

用假模型涵蓋：

| 情境 | 預期 |
| --- | --- |
| 第一次編譯失敗，第二次翻轉 | `solved`；第二次修改前已收到編譯錯誤 |
| agent 說已解開，但 coverage 沒翻轉 | 不算成功 |
| 判定沒有附執行結果，或證據來自改過的 harness | 退回，agent 繼續 |
| 判定被接受 | 現有 solver 從原本的 harness 開始 |
| 主張不可解 | 有理由，沒有歸檔 |
| 用完 40 次，或連續 3 次沒進步 | `unsolved`，不交給現有 solver |
| 中途中斷，再次啟動 | 專案中沒有殘留的候選 |

## 3. 單獨檢查工具（階段 D）

對一個已知答案的 blocker 逐一執行 25 個工具，核對結果（SC-001）。工具規則見 [tools.md](./contracts/tools.md)。

## 4. 真實執行一個 blocker（S3，會花費，需先同意）

```bash
python main.py run_blocker_once cjson --prepare-artifacts --blocker-engine agentic
```

預期：`experiments/<run>/blockers/<blocker>/agentic/` 有 `trace.jsonl` 與 `outcome.json`，而且能看出每次修改停在哪一項、為什麼（SC-003）。

同一個 blocker 改用舊版：

```bash
python main.py run_blocker_once cjson --prepare-artifacts --blocker-engine legacy
```

## 5. 24 個案例的試驗（階段 F，會花費，需先同意）

1. 還原每個案例的起始狀態，確認 blocker 仍然卡住。
2. 兩個版本各執行一次，每次都從同一份快照開始。
3. 產生比較表，人工檢視每個成功的 harness。

通過標準是 SC-004：每個案例都有完整紀錄，且新版成功數不低於舊版。
