# Contract: 紀錄格式

## `blocker_attempts.jsonl`

沿用現有檔案與欄位，舊的分析程式仍可讀取。兩個版本都新增：

| 欄位 | 說明 |
| --- | --- |
| `engine` | `legacy` 或 `agentic`。舊紀錄沒有這個欄位，視為 `legacy` |
| `model` | 實際使用的模型 |
| `llm_calls`、`input_tokens`、`output_tokens` | 這個 blocker 的總用量；拿不到時為 `null`，不能填 0 |
| `step_seconds` | 各步驟耗時 |
| `solved_by` | `main_agent`、`seed_probe`、`legacy_solver` 或 `null` |

只有新版會有：

| 欄位 | 說明 |
| --- | --- |
| `outcome_kind`、`outcome_reason` | 見 [data-model.md](../data-model.md) |
| `candidates_submitted`、`furthest_check` | 提交幾次、最遠通過哪一項 |
| `solved_at_call` | 第幾次 LLM 呼叫時翻轉，用來調整 D6 |
| `case_dir` | 詳細紀錄的位置 |

## 每個 Case 的目錄

放在現有的 `experiments/<run>/blockers/<blocker>/agentic/`：

| 檔案 | 內容 |
| --- | --- |
| `trace.jsonl` | 每次 LLM 呼叫與工具，含 token 與耗時 |
| `evidence/` | 工具的完整結果 |
| `candidates/` | 每次提交的程式碼與檢查結果，包含沒通過的 |
| `verdict.json` | 有判定時才有，也是交給現有 solver 的內容 |
| `outcome.json` | 結束方式 |
| `workspace.json` | 暫時放進專案的檔案登記，用於清理 |
| `checkpoint.sqlite` | 只供除錯 |

`trace.jsonl` 含有 prompt 與專案程式碼，只留在本機。

## 試驗比較

24 個案例的比較表每列一個 blocker，兩個版本各有：結果、`solved_by`、耗時、LLM 次數、token、停在哪裡（SC-004）。
任何一個版本的起始狀態與快照不同時，該列標為無效，不計入成功數。
