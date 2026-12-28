# P0 可觀測性：`solved_by` 與階段耗時（2026-11-09）

對應 `1109/plan_and_tbd.md` 的 P0。原則：**只新增欄位，不改控制流程、不新增 LLM 呼叫**。

## 1. 為什麼要做

- `success_stage = symcc_generated_harness` 會把 LLM harness 的功勞記給 SymCC（toml 427、lcms 1590 的 `symcc_executions = 0`）。
- `/experiments/*/blockers/` 在 `.gitignore`，摘要事實只存在 `summary.json` 時，換機器或重 clone 就遺失；被追蹤的只有 `blocker_attempts.jsonl` 與 `events.jsonl`。
- `classify_elapsed_seconds` 實際包含 solver 執行時間（兩者差約 0.0006 秒），分類 LLM 的耗時看不出來；各 stage 也沒有耗時。

## 2. 調用鏈（已查證）

1. `main.py:run_blocker_pipeline` → `classify_blocker(args, execute_pipeline=True)`（`blocker_classifier.py`）。
2. `classify_blocker`：LLM 分類 → `run_program(<solver>.py)` 子程序 → 解析 stdout 最後的 JSON 成 `pipeline_output["parsed_output"]`（不過濾欄位）。
3. Dependent：`input_dependent_solver.py:run_input_dependent_solver` 依序呼叫 `run_program`（本檔案自己的版本）執行 seed generator、SymCC probe、harness 生成、fidelity preflight、SymCC on harness；libFuzzer pass 另外呼叫 `run_libfuzzer_focused_pass`。`main()` 把完整 `result` 印到 stdout 並寫 `summary.json`。
4. Independent：`input_independent_solver.py:run_input_independent_solver` 依序做 baseline 評估、reference_guided、dedicated_generation；`main()` 同樣印出完整 `result` 並寫 `summary.json`。
5. `main.py:1425-1435` 只取 `success`、`output_dir`、`summary_path`、`success_stage`、`failure_stage`，寫入 `_log_experiment_event("blocker_pipeline_result")` 與 `_append_blocker_attempt_record`（`blocker_attempts.jsonl`）。

## 3. `solved_by` 判定規則

只在 `success == True` 時填值；失敗為 `null`。證據放 `solved_by_evidence`（小字典）。

### Dependent（依 `success_stage`）

| `success_stage` | 條件 | `solved_by` |
|---|---|---|
| `llm_seed_generator` | — | `llm_seed_generator` |
| `symcc_probe_original_target` | 該 stage 的 `symcc.exploration.stop_reason == baseline_already_reached` | `probe_baseline` |
| 同上 | `supplement_already_reached` | `probe_corpus_supplement` |
| 同上 | `blocked_side_reached` | `probe_symcc_flip` |
| `symcc_generated_harness*`（含 `_replan_02`） | `baseline_already_reached` | `harness_baseline` |
| 同上 | `supplement_already_reached` | `harness_corpus_supplement` |
| 同上 | `blocked_side_reached` | `harness_symcc_flip` |
| 上述兩類 | 缺 `exploration` 或 `stop_reason` 不在表內 | `symcc_unclassified` |

`solved_by_evidence`：`success_stage`、`stop_reason`、`symcc_executions`、`generations_completed`、`libfuzzer_pass_ran`（該次 harness 嘗試是否有對應的 `libfuzzer_focused_pass*` stage）、`replan`（是否為 replan 嘗試）。

### Independent（依 `success_stage`）

| `success_stage` | `solved_by` | 證據 |
|---|---|---|
| `baseline_evaluation` | `independent_baseline` | — |
| `reference_guided_generation` | `independent_reference_guided` | 成功的迭代編號 |
| `dedicated_generation` | `independent_dedicated` | 成功的迭代編號 |

### 另外新增（皆為追加欄位）
- `stage_timings`：stage 名稱 → 秒數（四捨五入到 0.01）。Dependent 含 `llm_seed_generator`、`symcc_probe_original_target`、`symcc_harness_generation[ _replan_02]`、`symcc_harness_fidelity_preflight[…]`、`libfuzzer_focused_pass[…]`、`symcc_generated_harness[…]`；Independent 含 `baseline_evaluation`、`reference_guided_generation`、`dedicated_generation`。
- `classification_seconds`、`solver_seconds`：由 `classify_blocker` 量測（分類 LLM 不含 solver／solver 子程序牆鐘時間）。

## 4. 反思（動手前的檢討）

1. **`harness_baseline` 不等於「LLM harness 一定是功臣」**：baseline 階段使用的 seed 包含原 seed、LLM seed 與 libFuzzer pass 的 corpus，現有輸出的 `solved_seed` 在 baseline 情況為 `null`，無法分辨是哪一類 seed 先到達。所以只標 `harness_baseline` 並附 `libfuzzer_pass_ran`，**不聲稱歸因到 LLM**。要精確區分需要額外評估，不在 P0 範圍。
2. **`supplement_already_reached` 是 OSS-Fuzz 既有 corpus 補充**，與 LLM 無關，要獨立標示，不能併入 baseline。
3. **名稱沿用的陷阱**：`success_stage` 維持原值，不改名，避免打壞既有統計腳本；`solved_by` 是新欄位。
4. **舊紀錄沒有這些欄位**：分析時要把缺值視為「未知」，不能當成 `null`＝失敗。success 為 true 而 `solved_by` 缺漏的，代表舊格式。
5. **逾時路徑**：Dependent 的 `run_program` 逾時時沒有頂層 `elapsed_seconds`（只在 `parsed_output` 內），要在兩條回傳路徑都補。
6. **不能依賴 `blockers/` 目錄**：所有新欄位直接進 `blocker_attempts.jsonl`；`run.log` 的 LFS 問題另案處理。
7. **分類失敗的例外分支**（`main.py` 約 1470–1530 行）沒有 solver 輸出，新欄位為 `null`，但仍保持欄位齊全以利統計。
8. **輸出大小**：新增欄位各約數百位元組，不會顯著增加 stdout JSON。
9. **Independent 的 `baseline_evaluation` 成功**代表原 target 重新評估時已到達 blocked side（live revalidation 與 baseline 評估不一致或隨機性），單獨標示後可統計這種情況的比例。
10. **範圍刻意縮小**：Independent 只記三個大 stage 的耗時，不記每個迭代的生成／編譯／評估細項（需要深入 `run_strategy_iterations`，風險較高，列為後續）。

## 5. 變更清單

- 新增 `blocker_process/solver_observability.py`：判定函式與計時小工具（純函式，方便單元測試）。
- `input_dependent_solver.py`：`run_program` 回傳補 `elapsed_seconds`（兩條路徑）；`run_input_dependent_solver` 記錄 `stage_timings`；`main()` 附加 `solved_by*`；`build_solver_summary` 寫入新欄位。
- `input_independent_solver.py`：記錄三個 stage 的耗時；`main()` 附加 `solved_by*`；`build_solver_summary` 寫入新欄位。
- `blocker_classifier.py`：量測並回傳 `classification_seconds`、`solver_seconds`。
- `main.py`：從 `pipeline_parsed_output` 與 classifier 結果取出新欄位，寫入事件與 `blocker_attempts.jsonl`（含分類失敗分支的 `null`）。
- 新增 `unitest/test_solver_observability.py`。

## 6. 驗證計畫

- **靜態**：核對 `main.py` 三個寫入點欄位一致；搜尋所有使用 `run_program` 回傳值與 `parsed_output` 鍵集合的程式，確認只新增不移除。
- **單元**：用真實 `summary.json`（toml 427、lcms 1590、可讀的 Independent 成功與失敗案例）做 fixture，檢查 `solved_by` 判定。
- **回歸**：既有 `unitest/` 中相關測試改前改後都要通過。
- **動態**：實際跑 blocker pipeline，比對 `blocker_attempts.jsonl` 新舊欄位。

（結果記錄見第 7 節，實作後填寫。）

## 7. 結果與遇到的問題

### 7.1 離線驗證（已完成）
- **回歸**：`unitest/` 改前 230 passed、1 skipped；改後 252 passed、1 skipped（新增 `test_solver_observability.py` 22 項）。
- **判定規則**：真實 `summary.json`（toml 427、lcms 1590，產物在本機）判為 `harness_baseline`、`symcc_executions = 0`，與先前人工結論一致；單元測試涵蓋各 `stop_reason`、replan 階段不誤算第一次的 libFuzzer pass、缺 `exploration` 時為 `symcc_unclassified`（不拋例外）。
- **`main.py` 寫入**：以假的 `classify_blocker` 跑 `run_blocker_pipeline`，確認 `blocker_attempts.jsonl` 同時含全部舊欄位與 6 個新欄位；舊 solver 輸出時新欄位為 `null`；分類失敗分支欄位齊全。
- **歷史回填**（可讀摘要 94 個成功案例，無例外）：`independent_reference_guided` 69（第 1 次）＋12（第 2 次）、`independent_dedicated` 7＋3、`harness_baseline` 2、`llm_seed_generator` 1。與先前獨立統計的 Independent 成功階段分佈完全一致。

### 7.2 動態驗證
- 第一次嘗試（`run_blocker_once --blocker-json-path` 指向 1028 的 `branch_blockers` JSON，index 1 與 14）在進入 solver 前就中止：`missing_project_target_linecov`。原因是該 JSON 引用的 target（如 `llm_fuzzgen0728050935`）已不在目前的 `build/out`，沒有對應行覆蓋報告；與本次改動無關（是 `run_blocker_pipeline` 執行前的檢查）。
- 改用 `--prepare-artifacts` 的完整流程重跑（toml，index 0，`gemini-2.5-pro`）：artifacts 重新產生成功（約 20 分鐘），16:43 起進入分類（17:04）後，**每一次 LLM 呼叫都回 `403 PermissionDenied: This API method requires billing to be enabled`**（專案 `project-7593333e-…`，137 次重試警告）。環境變數 `VERTEXAI_PROJECT_ID`／`GOOGLE_CLOUD_PROJECT` 未設定，程式退回 `config.py` 寫死的舊專案，該專案的計費已停用。
- 已手動終止該程序（約 45 分鐘，其中約 25 分鐘耗在無效的 LLM 重試）。分類階段尚未產出結果，所以 solver 與 `main.py` 的真實寫入**沒有被動態驗證到**。
- 已保留本次產生的 artifacts：`experiments/20261109_164309_tomlplusplus/`（`branch_blockers/`、`blocker_sessions/`），Vertex 恢復後可免重新 refresh。

### 7.3 遇到的問題
- 歷史 Independent `summary.json` 沒有 `success_stage`，回填時 91 個成功全判成 `independent_unclassified`。修正：摘要檔改寫入 `success_stage`／`failure_stage`，且判定函式在缺值時由迭代結果推斷。
- 直接用舊 blocker JSON 重跑會因 target 已不存在而中止，動態驗證必須重新準備 artifacts。

### 7.4 限制與後續
- Independent 只有三個大 stage 的耗時，不含每個迭代的生成／編譯／評估細項。
- `harness_baseline` 無法分辨 LLM seed、原 seed 與 libFuzzer corpus 誰先到達。
- 尚未做：`.log` 的 LFS 上傳問題（另案）。

### 7.5 動態驗證補記（2026-11-16）
- libtiff 24 小時流程（`20261115_133355_run_all_fuzzer`，`gemini-3.1-pro-preview`＋`global`）已在真實 solver 路徑上寫出 P0 欄位：18 筆 `blocker_pipeline_result` 皆含 `solved_by`、`stage_timings`、`classification_seconds`、`context_collection_seconds`、`solver_seconds`；Independent 的 `independent_reference_guided`／`independent_dedicated`、Dependent 的 `llm_seed_generator` 皆如預期；各階段耗時加總與 `solver_seconds` 吻合（誤差 < 1%）。
- 尚未在真實流程覆蓋到：`harness_baseline`／`harness_*` 成功路徑、`failure.kind` 與 `observability` 新結構（規劃中的批次 A 之後項目）。

