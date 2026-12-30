# Contract: 紀錄格式

## `blocker_attempts.jsonl`

沿用現有檔案與欄位，舊的分析程式仍可讀取。兩個版本都新增：

| 欄位 | 說明 |
| --- | --- |
| `engine` | `legacy` 或 `agentic`。舊紀錄沒有這個欄位，視為 `legacy` |
| `model` | 實際使用的模型 |
| `llm_calls`、`input_tokens`、`output_tokens`、`max_call_input_tokens` | 這個 blocker 的總用量，以及單次呼叫最大的輸入；拿不到時為 `null`，不能填 0 |
| `step_seconds` | 各步驟耗時。舊版只有「分類」與「求解」兩段；新版細到每次呼叫與每項檢查 |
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
| `checkpoint.sqlite` | 只供除錯 |

`previous/<n>/` 保留同一個 blocker 先前幾次（例如被中斷）的紀錄，不會覆蓋。

暫時放進專案的候選登記在 `external/oss-fuzz/build/agentic_workspace/<專案>.json`，不在這個目錄：程式被強制結束後，下一次通常是新的實驗目錄，登記跟著 build 目錄才找得到殘留。同一個專案一次只能有一個 Case。

兩個版本的每次 LLM 呼叫另記在 `experiments/<run>/blockers/<blocker>/llm_usage.jsonl`，上表的用量由它加總。`run_all_fuzzer` 用執行緒同時跑多個專案，所以輸出位置跟著執行緒走，子行程才用環境變數 `LLM_FUZZGEN_USAGE_LOG`。只要有一次呼叫拿不到 token，總數就是 `null`，不給部分加總。

`trace.jsonl` 含有 prompt 與專案程式碼，只留在本機。

## 查看 token 用量

```text
python -m blocker_process.agentic.records usage <實驗目錄> [--blocker <blocker>]
```

- 預設每個 blocker 一列：呼叫次數、輸入與輸出 token、單次呼叫最大的輸入。兩個版本都能查。
- 指定 `--blocker` 時，新版列出每次呼叫的 token，可以看出 context 從哪裡開始變大。
- 只讀紀錄，不呼叫 LLM。拿不到的數字顯示「無紀錄」，不顯示 0。

## 試驗比較

24 個案例的比較表每列一個 blocker，兩個版本各有：結果、`solved_by`、耗時、LLM 次數、token、停在哪裡（SC-004）。
任何一個版本的起始狀態與快照不同時，該列標為無效，不計入成功數。
