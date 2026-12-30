# Contract: 25 個工具

## 共同規則

- 每個工具先是純 Python 函式，可以單獨執行（FR-012），再包一層給 agent 使用。
- 專案、blocker 與 harness 由系統帶入，agent 不能指定別的專案。
- **不丟例外。** 回傳固定格式：

| 欄位 | 說明 |
| --- | --- |
| `status` | `ok`、`not_found`、`tool_error`、`timeout`、`denied` |
| `evidence_id` | 結果編號 |
| `summary` | 給 agent 的精簡內容，超過長度時截斷並註明 |
| `data` | 完整內容，存在本機 |

- `tool_error`、`timeout` 不能解讀成「沒有翻轉」。

## 權限（FR-013、FR-030）

| 類別 | 主 agent | seed_probe | Verifier（程式） |
| --- | --- | --- | --- |
| 只讀（9） | 全部 | 全部 | — |
| 執行（6） | 只有 `run_inputs`、`gdb_eval` | 全部 | `run_inputs` |
| 寫入（4） | 全部 | — | `build_candidate`、`check_candidate`、`evaluate_candidate` |
| 內部（6） | 全部 | `budget_status` | — |

沒有權限的工具不會出現在該 agent 的清單中；仍被呼叫時回傳 `denied`。

## 只讀

| 工具 | 作法 | 證據類型 |
| --- | --- | --- |
| `search_function` | 包裝 `tools.py::search_function`，結果可能很長，要限制筆數 | source |
| `read_source` | 包裝 `project_source_code`，一定要指定行範圍 | source |
| `xref` | 包裝 `function_cross_references` | source |
| `line_coverage` | 包裝 `get_line_coverage_report` 與 `get_line_execution_count` | execution |
| `branch_status`（新） | 解析 `llvm-cov show -show-branches=count`，現有指令已輸出這項資料 | execution |
| `def_use`（新） | 函式內分析，追不到就回報不確定 | source |
| `callpath` | 包裝 `run_gdb` 與 `extract_runtime_segment_between_functions` | execution |
| `symbol_evidence` | 包裝 `collect_symbol_evidence` | source |
| `harness_examples` | 從 `collect_prompt_context` 拆出 | source |

## 執行

| 工具 | 作法 |
| --- | --- |
| `run_inputs` | 同一個 container 內執行一批，回傳每個輸入走到哪一步、有沒有翻轉。一次最多 64 個，逐一執行並以 KILL 強制逾時（很多 harness 寫入固定的 `/tmp` 路徑，見 D11） |
| `exec_python`（新） | 在 OSS-Fuzz container 內執行，不接網路，有逾時與輸出大小限制。runner 映像檔有 Python 3.10.14（已實際執行確認） |
| `baseline_seeds` | 包裝 `find_matching_seeds` |
| `gdb_eval` | 在分支行讀取運算式的值；只允許讀取，拒絕賦值與函式呼叫。需要帶 `-g -O0` 的 build，標準 build 讀不到變數（S2） |
| `focused_fuzz` | 包裝 `run_fuzzer`，最多 120 秒（總覽 L179），用暫時的 corpus |
| `symcc_explore` | 包裝 `symcc_blocker_solver.py`，條件見 D12 |

都屬於 `execution` 證據。

## 寫入（共用一個鎖，一次只執行一個）

| 工具 | 作法 |
| --- | --- |
| `write_harness`（新） | 只寫入這個 Case 的工作目錄，不進專案目錄 |
| `build_candidate` | 登記後暫時放進專案目錄再 build，回傳整理過的錯誤 |
| `check_candidate` | 語意規則（D10）與執行健全性 |
| `evaluate_candidate` | 執行 coverage，回報是否翻轉 |

後三個是主 agent 用來快速試驗的。**`submit_candidate` 會由 Verifier 從頭檢查一次**，不採用先前的結果。

## 內部

| 工具 | 作法 |
| --- | --- |
| `case_notes` | 讀寫筆記 |
| `budget_status` | 剩餘呼叫次數，以及已連續幾次沒有進步 |
| `submit_candidate` | 交給 Verifier，回傳停在哪一項與原因 |
| `submit_infeasibility_claim` | 記錄主張與理由後結束，不歸檔（FR-028） |
| `lessons` | 只讀同一函式或檔案的過去紀錄；試驗時必須排除該案例自己的歷史結果 |
| `seed_probe` | 呼叫子 agent，回傳摘要與最好的輸入 |

提出判定（FR-007）用結束動作 `submit_verdict`，格式見 [data-model.md](../data-model.md)。它不在總覽的 25 個工具內，是使用者新增判定責任後才需要的。
