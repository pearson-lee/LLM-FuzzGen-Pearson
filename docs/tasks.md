# Tasks

記錄**過去與現在**：完成了什麼、正在做什麼、什麼被卡住。要不要做、先做哪個，見 [planning.md](planning.md)。

最後核對：2026-12-28

狀態：`待辦`（條件不足）→ `可開工` → `進行中` → `待驗證`（做了但還沒證明）→ `完成`。另有 `受阻`。

## 現況摘要

- **程式**：`blocker_process/agentic/` 尚未建立，正式流程仍是舊版
- **需求**：[spec 001](../specs/001-blocker-case-outcome/spec.md) 是草稿，有 3 個問題待使用者回答
- **文件**：初版完成，待協作者確認
- **最大的缺口**：固定案例需要的 corpus 不在 repo，影響 T0.4 與 S1

## 進行中

| 編號 | 內容 | 下一步 |
| --- | --- | --- |
| 001 | [每個 blocker 都有可信的結局](../specs/001-blocker-case-outcome/spec.md) | 回答 FR-013、FR-018、SC-004，再執行 `/speckit-clarify` |

## 受阻

| 編號 | 內容 | 卡在哪裡 | 誰能解除 |
| --- | --- | --- | --- |
| T0.4 | 固定案例組 | corpus 不在 repo。需確認實驗機是否還留著 `external/oss-fuzz/build/corpus` 與 `experiments/*/blocker_sessions` | 使用者 |
| S1 | agent spike | 等 T0.4 的前 6 個案例、模型選擇（D9）、GCP 憑證與 Docker | 使用者 |
| X1 | `experiments/20260912_204239_run_all_fuzzer/run.log` 改存 Git LFS | 雲端環境擋住 `lfs.github.com`。檔案內容沒有變更 | 使用者在本機提交，或開放該網域 |

## 可開工

| 編號 | 內容 | 類型 | 驗收 | 規格 |
| --- | --- | --- | --- | --- |
| T0.1 | 測試在乾淨環境可重現，加上 CI | Refactor | 全新環境執行 `python -m pytest unitest` 零失敗，PR 會自動執行 | [T0](tasks/T0-foundation.md) |
| T0.2 | 記錄每次 LLM 呼叫的 token 與耗時 | Slice | 跑一個 blocker 後能依階段列出用量 | [T0](tasks/T0-foundation.md) |
| T0.3 | 基準報表指令 | Slice | 一個指令重現 EV-001 的表格 | [T0](tasks/T0-foundation.md) |

## 待辦

| 編號 | 內容 | 類型 | 等待 | 規格 |
| --- | --- | --- | --- | --- |
| T0.5 | 升級 LangChain／LangGraph v1 | Refactor | T0.1；驗收需要 GCP 憑證 | [T0](tasks/T0-foundation.md) |
| T1.1 | 領域型別與狀態轉移 | Slice | spec 001 確認 | [T1](tasks/T1-walking-skeleton.md) |
| T1.2 | Ports、fakes、session runner | Slice | T1.1 | [T1](tasks/T1-walking-skeleton.md) |
| T1.3 | 把舊 solver 包成 adapter | Refactor | T1.2 | [T1](tasks/T1-walking-skeleton.md) |
| T1.4 | `--blocker-engine` 切換指令 | Slice | T1.3 | [T1](tasks/T1-walking-skeleton.md) |
| T2.x～T5.x | 後續各輪 | | 前一輪結論 | 只在 planning 列方向，輪到時才拆 |

## 待驗證

| 內容 | 還缺什麼 |
| --- | --- |
| LangChain v1 可以同時支援新舊版 | 真實 Vertex AI 呼叫（T0.5） |
| 只替換一個分派點就能切換 | 真實 Docker 與多專案平行（T1.4） |
| domain_spec 的名詞、不變量與生命週期 | 使用者與協作者確認 |

## 完成

| 日期 | 內容 | 結果 |
| --- | --- | --- |
| 2026-12-28 | 導入 Spec Kit v1.5.1 | [ADR-0006](decisions/0006-adopt-spec-kit.md) |
| 2026-12-26 | 建立 AI 輔助開發的文件機制 | `AGENTS.md` 與 `docs/` |
| 2026-12-26 | 評估新舊版切換的可行性 | [EV-003](evidence/EV-003-switch-feasibility.md) |
| 2026-12-25 | 分析 354 筆歷史嘗試 | [EV-001](evidence/EV-001-legacy-baseline.md) |
| 2026-12-25 | 領域規格初稿 | [domain_spec.md](domain_spec.md) |

## 寫 task 的原則

三種 task 不要混在一張：

| 類型 | 產出 | 完成條件 |
| --- | --- | --- |
| Spike | 一個問題的答案 | 有時限，結論寫成 evidence，程式碼丟掉 |
| Slice | 看得到的新行為 | 對應的 B 情境通過 |
| Refactor | 行為不變、結構改變 | 先補特徵測試，改前改後都綠 |

- 照行為切，不照技術層切。「寫好所有 tool」不是好 task，「Solver 能看到 build 錯誤並修正一次」才是
- 1～3 天做完，超過就再切
- 驗收寫成別人也能執行的指令或測試
- 寫清楚不做什麼
- 一列寫得完就不要另開規格檔

**算完成**：先寫的測試由紅轉綠、全部測試通過、另一人 review 過、開關預設值沒有改變、相關文件已更新。

規格檔模板：

```markdown
## [編號] 標題
類型：　　負責人：　　依賴：
為什麼：（連到 EV、D 或 ADR）
行為：（B、INV 編號，或新的 Given-When-Then）
做法提示：
不做：
先寫的測試：
驗收：
```
