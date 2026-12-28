# Data Model: 第一版

**Spec**: [spec.md](./spec.md) | **決定的理由**: [research.md](./research.md)

## Case（一個 blocker 的一次求解）

| 欄位 | 說明 |
| --- | --- |
| `case_id` | run 加上 blocker 編號，也是 checkpoint 的 `thread_id` |
| `project`、`function`、`source_file` | blocker 位置 |
| `branch_line`、`blocked_side_line` | 分支行與沒執行的那側 |
| `original_harness` | 進場時的 harness，整個過程不變 |
| `candidates`、`evidence` | 見下方 |
| `usage` | LLM 呼叫次數、token、各步驟耗時 |
| `outcome` | 結束時填入，只能填一次 |

## Candidate（一次提交的 harness）

| 欄位 | 說明 |
| --- | --- |
| `candidate_id` | 依提交順序編號 |
| `code_path` | 保留在紀錄目錄的程式碼 |
| `target_name` | 建立時的暫時名稱，以 `llm_fuzzgen` 開頭，現有的 build 與清理才認得 |
| `seeds` | 附帶的輸入，可以是空的 |
| `checks` | 依序為 `build`、`semantic`、`runtime`、`coverage` 的結果與原因 |
| `progress` | （通過的檢查數，路徑檢查點，blocked side 次數），用來判斷停滯 |

- 某項檢查沒通過，後面的就不執行。
- 只有四項都通過且 coverage 顯示翻轉，才能寫回（FR-017～020）。

## Evidence（一個工具結果）

| 欄位 | 說明 |
| --- | --- |
| `evidence_id` | `E1`、`E2`… |
| `tool`、`args` | 哪個工具、什麼參數 |
| `kind` | `source`（讀程式碼）或 `execution`（實際執行） |
| `harness` | `original`、某個 `candidate_id`，或不適用 |
| `content_path` | 完整內容的位置；對話中只放精簡版本 |

## Verdict（輸入相關或無關的判定）

| 欄位 | 規則 |
| --- | --- |
| `dependency` | `Input Dependent` 或 `Input Independent`，與現有程式的字串相同 |
| `value_source` | 分支條件的值從哪裡來，不可空白 |
| `reason` | 不可空白 |
| `evidence_ids` | 至少一個 `kind=execution` 且 `harness=original` |

不符合就退回並說明缺什麼，Case 繼續進行。

## Outcome（結束方式）

| `kind` | 何時發生 | 計為成功 |
| --- | --- | --- |
| `solved` | 翻轉並通過檢查，已寫回 | 是 |
| `handed_off` | 判定被接受，交給現有 solver | 看現有 solver 的結果 |
| `infeasible_claim` | 主 agent 主張不可解 | 否 |
| `unsolved` | 達到上限或停滯 | 否 |
| `interrupted` | 中斷或系統錯誤 | 否，之後可重新選中 |

另記 `reason`（例如 `call_limit`、`stalled`）與 `solved_by`：`main_agent`、`seed_probe`、`legacy_solver`，沒有成功時為空（FR-035）。

`solved_by` 看翻轉所用的輸入由誰提供：只靠 seed_probe 找到的輸入，在原本的 harness 上翻轉，記為 `seed_probe`；用了主 agent 改過的 harness，記為 `main_agent`。

## 狀態變化

```text
進場 ──► 分析／修改 ──► 提交候選 ──► 四項檢查
             ▲                          │
             ├──── 沒通過，附原因 ◄─────┤
             │                          └─ 翻轉 ──► 寫回 ──► solved
             ├─ 判定 ─ 退回 ──► 繼續
             │        └ 接受 ──► 清理候選 ──► 現有 solver ──► handed_off
             ├─ 主張不可解 ──► 清理候選 ──► infeasible_claim
             ├─ 上限／停滯 ──► 清理候選 ──► unsolved
             └─ 中斷 ──► 清理候選 ──► interrupted
```

除了 `solved`，每條路都先清理候選，才結束或交接（FR-021）。
