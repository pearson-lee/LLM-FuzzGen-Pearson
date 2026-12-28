# 可觀測性規劃（第二版）：要觀測什麼、怎麼存、怎麼驗證、能得到什麼結論（2026-11-15）

延續 `1109/p0_observability.md`（P0，已實作、離線驗證完成）與 `1115/dependent_cases.md`（17 次 Dependent 嘗試與三個個案調查）。本文件**只有規劃，尚未實作新項目**。

## 0. 與第一版的差異（依你的決定）

| 移除項目 | 原因 | 連帶調整 |
|---|---|---|
| LLM 用量統計（呼叫數、重試、token、錯誤類別） | 不是改進 24 小時 fuzzing 的主要資訊來源 | 移除 `observability.llm`；失敗分類碼只保留既有的 `llm_timeout` 與泛用 `llm_error`（附 `detail`），不再細分 404／403／429 |
| 啟動前 LLM 預檢與 404／403 快速失敗 | 同上 | **不再有任何改變行為的批次**；故障注入測試少一項；`plan_and_tbd.md` 對應待辦標為取消 |
| 輸入解碼軌跡（FDP／切片的 `Consume*` 記錄） | 目前不確定這個功能是否必要 | 若之後 O4、O5、O7 的結果顯示「排版或長度閘門」是主要卡關類型，再重新評估 |

保留的 seed generator 內部 LLM 秒數（`llm_s`）只是**階段耗時**（用來判斷 900 秒逾時是 LLM 還是容器評估），不是用量統計。

## 1. 目的與原則

- 目的：回答「時間與失敗到底卡在哪」「LLM 缺什麼資訊」「SymCC 到底有沒有貢獻」，並讓證據**留在 git 追蹤的檔案裡**。
- 原則：
  - **只記錄，不改行為**（不 gating、不回饋給 LLM；那是後續工具工作）。
  - **附加欄位、相容既有**：舊欄位與型別不變；舊 solver 輸出缺欄位時一律 `null`。
  - **有大小上限**：每筆嘗試新增內容目標 < 8 KB，字串與列表截斷。
  - **證據進 `blocker_attempts.jsonl`**，不依賴 `.gitignore` 的 `blockers/` 與 LFS 的 `*.log`。
  - 觀測失敗時降級為 `null`，不能影響 solver 結果。

## 2. 現況

| 項目 | 狀態 |
|---|---|
| P0：`solved_by`、`solved_by_evidence`、`stage_timings`（粗粒度）、`classification_seconds`、`context_collection_seconds`、`solver_seconds` | 已實作；單元測試 252 passed；歷史回填與假分類器寫入已驗證 |
| P0 動態驗證（真實 solver 跑完寫入） | **尚未完成**；前置條件現已具備（`gemini-3.1-pro-preview`＋`global` 已驗證可用、Docker 恢復），列為第 0 步 |

## 3. 觀測項目

| ID | 觀測什麼 | 來源（調用位置） | 回答的問題 | 成本／風險 |
|---|---|---|---|---|
| O1 | **版本與設定戳**：`git_commit`、是否 dirty、模型名稱、solver 參數（迭代數、各逾時、SymCC 預算） | `main.py` 寫紀錄時；`config` | 避免像 10-18 前後資料混用；模型更換後的可比性 | 極低 |
| O2 | **真實失敗原因**：`failure.kind`（分類碼）＋`failure.detail`（輸出最後錯誤行，≤200 字） | `run_symcc_blocker.py` 的 `else: symcc_no_new_outputs` 兜底；各 stage 的 stdout 與例外 | 環境錯誤、LLM 逾時、真實未翻轉各占多少 | 低；需定義分類碼 |
| O3 | **seed generator 迭代內耗時**：每輪 LLM 秒數、生成器驗證、baseline、代表 seed（含個數）、post-merge 各自秒數；並寫 `progress.json`，逾時時由父程序讀回「最後完成階段」 | `input_dependent_seed_generator.py`；`run_program` 的逾時路徑 | 900 秒逾時究竟是 LLM 還是容器評估；逾時時丟掉了什麼 | 低到中（要加進度檔） |
| O4 | **native seed 自檢帳本**：harness 生成後，對每個 native seed 記錄「能否解析、有無到 branch、有無到 blocked side」（只記錄，不 gating） | 新增唯讀函式 `eval_seed`，重用 `_measure_seed_coverage`（單次約 0.04 秒） | 有多少 harness 的 native seed 根本無效（2865 型失敗） | 中；需 replay binary |
| O5 | **子條件計數**：`llvm-cov show -show-branches=count` 的 `Branch (行:欄): [True: a, False: b]` | 同 O4（正控制組 `FUZX` 已實測可得「卡在第 4 個子條件」） | 卡在哪個子條件；SymCC frontier 細排序是否有區分度 | 低（解析器） |
| O6 | **SymCC 查詢統計**：目標條件是否有查詢、SAT／UNSAT／timeout（在現有 `exploration` 摘要之上補充） | `symcc_blocker_solver.py` | 區分「SymCC 沒碰到目標條件」與「碰到但解不出」 | 中；需先確認現有輸出是否已含求解記錄 |
| O7 | **謂詞運算元取值**（有上限）：運算式、觀察到的值集合、是否隨輸入變化 | 新增 `predicate_probe`（原始碼插樁，用正規化副本） | 卡關類型分布（長度閘門、排版、運算元耦合） | 高（要編譯 probe binary）；**有條件**：看 O4、O5 的結果再決定 |
| O8 | Independent 每個迭代的生成、編譯嘗試次數、sanity、coverage 評估耗時與診斷 | `input_independent_solver.py` 的 `run_strategy_iterations` | Independent 失敗時間（115.9 h）花在哪 | 中（要進迭代內部）；**有條件** |
| O9 | 成功與失敗的**證據摘要**直接放進紀錄（不依賴 `blockers/`） | 彙總 O2、O3、O4、O5 的精簡版 | 換機器、重 clone 後仍可分析 | 低 |

分批：
- **批次 A（不改行為，風險低）**：P0 動態驗證 → O1、O2、O3、O9。
- **批次 B（不改行為，需 replay binary）**：O4、O5、O6。
- **批次 C（有條件，依 B 的結果決定）**：O7、O8。

## 4. 資訊結構

舊欄位全部保留；P0 的扁平欄位（`solved_by` 等）維持不動。新增內容放在單一鍵 `observability` 之下，避免與既有鍵衝突：

```json
"observability": {
  "schema": 2,
  "code": {"git_commit": "378254e", "dirty": true, "model": "gemini-3.1-pro-preview",
           "solver": {"max_iterations": 2, "seed_stage_timeout_sec": 900,
                      "harness_stage_timeout_sec": 300, "symcc_wall_clock_sec": 300,
                      "symcc_eval_budget": 200}},
  "failure": {"kind": "include_not_found", "stage": "symcc_harness_generation",
              "retryable": false, "detail": "'tomlplusplus/toml.hpp' file not found"},
  "seedgen": {"timed_out": false, "last_phase": "post_merge",
              "iterations": [{"i": 1, "llm_s": 52.1, "validate_s": 0.8, "baseline_eval_s": 41.0,
                              "rep_eval_s": 160.4, "rep_count": 5, "post_merge_eval_s": 43.2,
                              "diagnosis": "format_mismatch_seed", "max_seed_bytes": 169,
                              "families": {"F01": {"branch": 0, "blocked": 0}}}]},
  "harness": {"attempts": [{"gen_s": 88.0, "gate_failures": [],
                            "native_seeds": {"n": 3, "load_ok": 0, "branch": 0, "blocked": 0}}]},
  "predicate": {"subconditions": [{"loc": "8:54", "true": 0, "false": 1}],
                "operands": [{"expr": "str2", "values": ["", ""], "varies_with_input": false}]},
  "symcc": {"queried_target_condition": null, "solver_results": {"sat": 0, "unsat": 0, "timeout": 0}}
}
```

- **失敗分類碼（草案）**：`llm_timeout`、`llm_error`、`include_not_found`、`tool_missing`、`build_error`、`unsupported_source_ext`、`preflight_incompatible`、`no_flip`、`baseline_unreached`、`unknown`；`detail` 一律截斷。
- 集結方式：solver 子程序結束時把本階段內容放進 `result["observability"]`（與 `stage_timings` 同機制）；`main.py` 的 `_solver_observability_fields` 取出，寫入 `blocker_pipeline_result` 事件與 `blocker_attempts.jsonl`；分類失敗分支維持欄位齊全、值為 `null`。
- 跨子程序合併：seed generator 與 harness generator 是 `input_dependent_solver` 的子程序，各自在結果 JSON 帶 `observability`，由 solver 合併。
- 逾時恢復：子程序被終止時結果 JSON 會遺失，因此 O3 改由 `progress.json`（每個階段完成時覆寫）補回。

## 5. 驗證方式與驗收標準

| 層級 | 做法 | 驗收 |
|---|---|---|
| 靜態 | 追蹤每個欄位的產生點與 `main.py` 的三個寫入點（事件、紀錄、分類失敗分支）；檢查有無程式依賴 `parsed_output` 的鍵集合 | 欄位一致、舊欄位未變動 |
| 單元 | 分類碼對照表（輸入訊息 → 碼）；截斷與大小上限；`progress.json` 讀回 | 全部通過；既有 252 項不退化 |
| **歷史回填** | 把 O2 的分類規則套到 10-18 之後的 15 次失敗（`dependent_cases.md` 已人工標好原因） | 15/15 與人工結果一致；不一致的逐一列出 |
| 離線重播（不用 LLM） | O4、O5：對 GT 2865 的 POC 與 LLM seed 重現 `dependent_cases.md` §8.2 的表；對正控制組 `FUZX` 回報「卡在 (8:54)」；對 toml 427、lcms 1590 回報的 baseline 結果與 §9 一致 | 與已人工驗證的結果逐筆相同 |
| 故障注入 | (a) 讓 seed generator 睡過 900 秒：父程序應讀回 `last_phase`；(b) 假造 include 錯誤：應得到 `include_not_found` | 兩項符合預期 |
| 動態（真實流程） | `run_blocker_once --prepare-artifacts`（toml，`gemini-3.1-pro-preview`＋`global`），對照上一次紀錄 | 新欄位齊全、舊欄位一致；階段耗時加總 ≈ `pipeline_elapsed_seconds` |
| 開銷 | 量測 O4 的單 seed 成本、每次嘗試增加的牆鐘時間、紀錄大小 | 單 seed < 0.1 秒；牆鐘增加 < 2%；新增紀錄 < 8 KB |

## 6. 預期可以知道的事，與對應決策

下面的門檻是**我提議的判讀規則**，不是已驗證的標準；數據出來後再與你確認。

| 問題 | 由哪些觀測回答 | 可能結果 → 決策 |
|---|---|---|
| Dependent 的時間花在哪（seed generator、probe、harness、SymCC、libFuzzer） | O3、粗粒度 `stage_timings` | 某階段占比最高 → 先優化該階段 |
| 900 秒逾時是 LLM 還是容器評估 | O3 的 `llm_s` 與各評估秒數 | LLM 秒數 < 30% → 原因在容器評估，考慮減少代表 seed 數或跳過 post-merge；LLM 為主 → 調整逾時 |
| 失敗原因的真實分布 | O2 | 環境／工具類占比高 → 先修工具（例如 `resolve_include`）；`no_flip` 為主 → 才值得投入求解層面的工具 |
| native seed 的有效率 | O4 | 無效率 ≥ 30% → 實作「harness 生成後自檢並回饋」；< 10% → 降低優先度 |
| 卡在哪個子條件、frontier 細排序有無區分度 | O5 | 候選的子條件通過數幾乎相同 → 細排序不值得做；有明顯差異 → 值得 |
| SymCC 是「沒碰到」還是「碰到但解不出」 | O6 | 多數沒有查詢 → 先修符號化；多數 UNSAT／逾時 → 條件本身不適合 |
| 卡關類型（長度閘門、排版、運算元耦合、需要建構關鍵字） | O4、O5，必要時 O7 | 以長度／排版為主 → 重新評估是否需要解碼軌跡；以運算元值為主 → `predicate_probe`；以深層關鍵字建構為主 → SymCC 該階段可降級 |
| 版本或模型換了之後結果是否可比 | O1 | 以 `code` 分群統計，避免混用 |

## 7. 風險與限制

- O4、O7 需要 replay／probe binary，建置失敗要降級為 `null`。
- O7 的插樁對 C++ 模板、巨集、最佳化後變數可能失敗，需把失敗原因也記錄下來。
- 分類碼由訊息文字判斷，會有漏判；未知情況記為 `unknown` 並保留 `detail`。
- 目前樣本集中在 toml 與 lcms；新模型（`gemini-3.1-pro-preview`）與舊實驗不可直接比較。
- 觀測不會自動提升解出率；價值在讓下一輪工具的選擇有數據依據。

## 8. 待你決定

1. 是否依批次 A → B 實作，並先做 P0 的動態驗證。
2. `observability` 用巢狀鍵（本文件做法），或改成全部扁平。
3. 驗收門檻（8 KB、2%、0.1 秒）是否合適。
4. 批次 C（O7、O8）是否維持「看 B 的結果再決定」。

## 9. 批次 A 實作狀態（2026-11-16）

### 9.1 已實作（皆為附加欄位，不改 solver 行為）
| 項目 | 內容 | 位置 |
|---|---|---|
| O1 版本與設定戳 | `observability.code`：`git_commit`、`dirty`（只看 solver 會載入的路徑：`blocker_process`、`main.py`、`config`、`llm_interface`、`prompts`、`external/*.py`）、`dirty_files`、`model`；`code.solver` 為各 solver 實際的迭代數與逾時等參數（Dependent 11 項、Independent 2 項）。**不含區域**（依你的決定移除 LLM 相關資訊） | `solver_observability.py`（`git_state`、`code_stamp`、`solver_settings`）、`main.py`（`_solver_observability_fields`） |
| O2 真實失敗原因 | `observability.failure = {kind, stage, retryable, detail}`；分類碼：`llm_timeout`、`llm_error`、`include_not_found`、`tool_missing`、`build_error`、`unsupported_source_ext`、`preflight_incompatible`、`preflight_unknown`、`no_flip`、`oracle_unavailable`、`harness_invalid`、`seed_budget_exceeded`、`dispatch_error`、`runtime_sanity_failed`、`classification_failed`、`unknown`；會穿透兜底標籤 `symcc_no_new_outputs` 取得真實錯誤；`detail` ≤ 200 字，取「最後一個」符合的錯誤片段 | `classify_dependent_failure`、`classify_independent_failure`；分類失敗時由 `main.py` 寫入 |
| O3 seed generator 迭代耗時＋進度檔 | `SeedgenTimeline` 記錄每輪 `llm_s`、`validate_s`、`baseline_eval_s`、`rep_eval_s`、`post_merge_eval_s`，並加上診斷碼、生成 seed 數、代表 seed 數、修復次數、最大 seed 大小、前 4 個家族的 [branch, blocked] 命中；**每個階段結束即寫 `progress.json`**，solver 在子程序逾時或崩潰時讀回（`timed_out`、`last_phase`、已完成的迭代） | `input_dependent_seed_generator.py`（以 `timeline.call(...)` 包住既有呼叫）、`input_dependent_solver.py`（讀回進度） |
| O9 證據摘要 | `observability.digest`：Dependent 為 seedgen 結果、原 target probe 的探索摘要、每次 harness 嘗試（生成／preflight／libFuzzer／SymCC 的結果）；Independent 為 baseline 與每個迭代的診斷與命中 | `build_dependent_digest`、`build_independent_digest` |
| 大小上限 | 超過 8000 位元組時分階段縮減（先縮迭代列表，再丟 `digest`、`seedgen`），`code` 與 `failure` 不會被丟掉 | `cap_observability` |
| 寫入 | solver 的 `summary.json` 與 stdout JSON、`blocker_pipeline_result` 事件、`blocker_attempts.jsonl`；分類失敗分支也會寫入失敗原因與版本戳 | 兩個 solver 的 `main()`、`main.py` |

### 9.2 驗證結果（截至目前）
| 層級 | 結果 |
|---|---|
| 單元／回歸 | `unitest/` **280 passed、1 skipped**（改前 249 passed；新增 31 項；唯一 skip 是既有的 libpcap 建置產物） |
| **歷史回填** | 10-18 之後的 19 筆 Dependent（含 libtiff 24 小時流程）**19/19 與人工標註一致**（15 次失敗加 4 次成功為 `null`）；`detail` 為真正的錯誤片段，例如 `'tomlplusplus/toml.hpp' file not found` |
| 全部歷史摘要 | 210 份可讀摘要（35 Dependent、175 Independent）：**0 例外、0 截斷**；新增內容中位數 0.6–0.8 KB、最大 1.1 KB（上限 8 KB）；舊時代 Dependent 失敗分布 `tool_missing` 9（clang 找不到）、`harness_invalid` 6、`no_flip` 6、`llm_timeout` 4、`include_not_found` 4、`preflight_incompatible` 1、`unsupported_source_ext` 1 |
| 故障注入：子程序被終止 | 以真實子程序（睡過逾時）驗證：父程序的 `run_program` 回報逾時，並由 `latest_progress` 讀回 `last_phase = baseline_eval_s` 與已完成的迭代；過期檔案會被忽略 |
| 動態（真實流程） | **通過**（2026-11-16）：重播 lcms 2865 的整個 Dependent solver（`gemini-3.1-pro-preview`，約 5 分鐘）。`summary.json` 帶 `observability`（1188 位元組、schema 2）：`failure = null`、`seedgen` 1 輪（`llm_s` 273.6、`validate_s` 0.1、`baseline_eval_s` 8.7、`rep_eval_s` 4.9、`post_merge_eval_s` 0.7，加總 288.1 秒 ≈ `elapsed_s` 289.0 ≈ `stage_timings.llm_seed_generator` 294.2）、`digest` 與診斷碼、家族命中均正確。**這次實跑也印證了逾時歸因的價值：該階段 95% 的時間是 LLM 呼叫**。`main.py` 端到端（`blocker_attempts.jsonl`）仍要等你的下一次實驗 |

### 9.3 與規劃的差異與限制
- O1 的 `dirty` 是對「solver 會載入的路徑」判斷，不含實驗資料與文件；目前工作樹本來就有大量未提交修改，所以這個欄位在你提交之前恆為 `true`，價值要等提交後才顯現。
- Independent 的失敗分類較粗：`predicate_state_failure` 與 `route_failure` 都歸為 `no_flip`，區別放在 `detail`（例如 `predicate_state_failure=4, route_failure=1`）與 `digest.iterations`。
- 失敗分類由訊息文字判斷，新型錯誤會落到 `unknown`（`detail` 仍保留最後一個錯誤行）。
- `scratchpad` 在今天重新開始時被清空，先前的小程式（`check`、`llm_smoke`、`measure_replay` 等）都不在了；結論已記在 `backlog/`，重播 wrapper 已重建。
- 批次 B（native seed 自檢、子條件計數、SymCC 查詢統計）尚未開始。

### 9.4 失敗預覽發現的已知限制（2026-11-16，簡要）
1. 舊紀錄（逾時的 seed generator）的 `digest.seedgen` 欄位是空的，因為舊程式沒有 `timing_summary`；新版以 `progress.json` 補回，但無法回填歷史。
2. `failure.detail` 截斷在 200 字，很長的路徑會看不到檔名（例如 `.inl` 的 `ValueError`）；可能改成只保留檔名，**待決定**。
3. `no_flip` 的 `detail` 只有 `coverage_no_blocked_side`，有用的數字（候選數、branch 命中、子條件）在 `digest`，判讀不能只看 `failure`。
4. `failure` 只描述**最終停止**的階段，較早階段的失敗不會反映（例如 #10：seed generator 逾時，但 `kind` 是 `preflight_incompatible`）；建議補一個「較早階段是否已失敗」的標記，**待決定**。
5. 預覽直接餵 `summary.json`，所以沒有 `main.py` 才會加上的版本戳（`git_commit`、`dirty`、`model`）。

## 10. 批次 B 實作狀態（2026-11-16）

### 10.1 已實作（附加欄位，不改 solver 行為）
| 項目 | 內容 | 位置 |
|---|---|---|
| O5 子條件結果 | 解析 `llvm-cov show -show-branches=count` 已輸出的 `Branch (行:欄): [True: a, False: b]`；`CoverageResult.regions`（預設空，既有建構不受影響）；以**與極性無關**的「觀察到的 (子條件, 真／假) 結果」表示，例如 `9:T`、`54:F` | `symcc_blocker_solver.py`：`parse_branch_regions`、`region_outcomes` |
| O4 native seed 自檢帳本 | fidelity preflight 完成後，另外評估 harness 自己的 native seed（最多 8 個，只認 `harness_native_seeds/` 目錄），每個 seed 記錄大小、branch／blocked 命中、觀察到的子條件結果；寫入 `harness_fidelity.native_seed_ledger`；任何錯誤只記在該 seed，不影響 preflight 的判定 | `evaluate_native_seed_ledger`；`main()` 的 fidelity 區塊 |
| O6（改定義）SymCC 在目標行的進展 | `exploration.subcondition`：起始 seed 觀察到的結果、候選中到達目標行的數量與未到達的數量、**出現起始 seed 從未見過的結果的候選數**（`progressed`）、最大新結果數、結果覆蓋 `possible／baseline／after` | `summarize_subconditions`；寫在 `SYMCC_EXPLORATION_JSON` |
| 摘要 | `digest.harness_attempts[].native_seeds`（n、measured、branch、blocked、結果、前 4 個 seed）與 `symcc.subcondition` | `solver_observability.py` |

### 10.2 與規劃的差異
- **O6 原定義（目標條件是否有 SAT／UNSAT 查詢）不可觀測**：`SYMCC_LOG_FILE` 只在 simple backend 記錄 solver 輸出，且記錄不含原始碼位置，無法對應到目標 branch。改以 O5 的資料推導「SymCC 有沒有讓目標條件出現新結果」，不需要 SymCC 的 log。
- **深度的極性錯誤（已修正）**：一開始用「為真的子條件數」當深度；真實重跑 lcms 1590（`if (v == NULL)`，blocked side 在條件為**假**時到達）得到 `depth: 0` 卻已成功，才發現不能假設極性。改成與極性無關的結果集合。
- 沒執行到目標行的 seed，`llvm-cov` 仍會印出全為 0 的子條件；摘要只對確實到達的候選計算，其餘計入 `not_reached`。

### 10.3 驗證結果
| 層級 | 結果 |
|---|---|
| 單元／回歸 | `unitest/` **288 passed、1 skipped**（含用真實 clang-14／llvm-cov-14 編譯執行的端到端測試：`FUZX` 的結果為 `9:T 24:T 39:T 54:F`，`FUZZ` 到達 blocked side 且全為 T，過短的 seed 沒有任何結果） |
| 真實 preflight 重跑 | 以日誌中的真實指令重跑 lcms 1590 harness 的 fidelity-only（6 秒）：`native_seed_ledger` **3 個 native seed 全部 branch 與 blocked 皆命中，結果皆為 `9:F`**，與先前人工檢查完全一致 |
| 真實 SymCC 探索重跑 | 重跑 lcms 1590 原 target 的 probe（30 秒）：評估 200、走到 branch 83、沒到 117，與封存結果相同；`subcondition`：起始 seed 結果 `9:T`、**`progressed: 0`**（83 個到達的候選沒有一個出現 `9:F`）；整個探索 JSON 819 位元組 |
| 開銷 | 約 0.06 秒／seed（手動計時的參數與真實流程略有不同，作為量級參考） |

### 10.4 限制
- 跨多行的條件只會歸到起始行，只取得該行的子條件。
- 帳本只在 fidelity preflight 執行（每次 harness 嘗試一次），不在之後的 SymCC 執行。
- 只在 lcms 1590 的真實資料上驗證；2865 的 harness 因 OSS-Fuzz 的 coverage 目標已被清除而無法重跑。
- 沒有分支區域的目標行（例如單純的函式呼叫）不會有 `regions`，摘要為 `null`。
- `main.py` 把這些欄位寫入 `blocker_attempts.jsonl` 的端到端流程，仍要等下一次實驗。

## 11. 第一次真實端到端結果（`20261116_192647_run_all_fuzzer`，截至 11-17 07:59，進行中）

- 設定：libtiff、`gemini-3.1-pro-preview`（`global`），程式為批次 A＋B（全部修改都早於實驗開始時間）。已跑 12.5 小時。
- **寫入驗證通過**：`blocker_attempts.jsonl` 的 13 筆 `blocker_pipeline_result` **全部**帶 schema-2 的 `observability`，稽核零違規；版本戳正常（`git_commit` 378254e、`dirty: true`、8 個檔案、`model`）。
- 13 次嘗試**全是 Independent，0 次 Dependent**；成功 4（31%）、失敗 9。所以 seed generator 耗時、native seed 帳本、SymCC 子條件進展**尚未在端到端流程中被觀察到**（只在 solver 層級的真實重播驗證過）。

### 11.1 新欄位實際提供的資訊
| 發現 | 證據 | 以前能看到嗎 |
|---|---|---|
| 分類與求解的時間比 | 13 次共 7.7 h：分類 0.66 h（9%）、求解 7.0 h（91%）；**分類有兩次離群值 1153 s、877 s** | 否（`classify_elapsed` 把兩者加在一起） |
| 失敗比成功貴 | 失敗平均 2369 s（9 次共 5.9 h），成功平均 1582 s（4 次共 1.8 h） | 可由總耗時算出，但分不出階段 |
| 失敗迭代的診斷分布 | 36 個迭代中 `predicate_state_failure` 29、`route_failure` 6、建置失敗 1 | 需逐檔讀 `summary.json` |
| **`route_failure` 全部發生在 `dedicated_generation`** | 6/6；4 個失敗嘗試中 `reference_guided` 原本已走到 branch，`dedicated_generation` 重寫後 branch 命中變 0（#1、#4、#6、#13） | 否 |
| `reference_guided` 第 2 輪經常白做 | 9 次失敗中 7 次第 2 輪被 `rolled_back`（沒比最佳好）；其中 6 次兩輪的 branch 命中字串相同 | 部分（`summary.json` 有 `rolled_back`，但不在 digest） |
| 階段耗時 | 例如 #3：baseline 43 s、reference_guided 849 s；#8：baseline 56 s、reference_guided 1366 s、dedicated 727 s | 否 |

### 11.2 暴露出的缺口（待決定，實驗結束後再改）
1. 9 次失敗的 `failure.kind` **全是 `no_flip`**，分辨力在 `detail` 與 `digest`；Independent 的種類可再細分（例如「dedicated 丟掉了 route」）。
2. `digest.iterations` 沒有 `rolled_back`／`accepted_as_best`，要讀 `summary.json` 才知道某輪被丟棄。
3. Independent 只有三個大階段的耗時；`reference_guided` 一個階段就 849–1366 s，但不知道花在 LLM 生成、編譯、sanity 還是 coverage 評估（即 O8，現在有數據支持要做）。
4. 這次到目前為止都沒有 Dependent，Dependent 專屬的觀測還需要等到有 Dependent 嘗試。

### 11.3 其他觀察
- fuzz 預算只用了 18041／86400 秒（21%），牆鐘 12.5 小時；第一次完整 refresh 6105 秒（約 1.7 小時）。照目前速度整個 24 小時預算要跑超過兩天。
- Independent 成功率 31%，上一次 libtiff 實驗是 11/16（69%）；blocker 與順序不同，不能直接比較。

