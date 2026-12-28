# TBD：Blocker 解題 pipeline 的改進（2026-11-01 整理）

範圍：lcms 全新實驗 `experiments/20261030_133142_run_all_fuzzer`（20.2 小時，40 次 blocker 嘗試、24 次成功）中，Input Independent 的 `dedicated_generation` 與 Input Dependent 的 SymCC harness 階段所發現的問題。分支：`fix/solver-pipeline`（基於 `modified_selector`）。

優先度：**高** = 影響實驗結論或下一次實驗是否可信；**中** = 能明顯提升解題率或效率；**低** = 整理、可觀測性或小瑕疵。

與 `backlog/TBD.md` 的關係：本文件的 H1、H2、M4 分別延續舊 TBD 的 M3、H4、H5，並以 lcms 1030 的資料更新；舊 TBD 的 H6（full refresh OOM）在 WSL 調為 23 GB RAM + 16 GB swap 後，本次 3 次 full refresh 皆成功。

---

## 實驗摘要（lcms 1030）

| 類型 | 嘗試 | 成功 | 失敗耗時 |
|---|---|---|---|
| Input Independent | 34 | 23 | 11 次皆在 `dedicated_generation` 失敗，每次 800–3500 秒 |
| Input Dependent | 6 | 1 | 5 次失敗；唯一成功並非由 SymCC 解出（見 M4） |

- 進入 `dedicated_generation` 的 12 個案例只成功 1 個（`_cmsReadFloatDevicelinkTag:685`）。23 次 dedicated iteration：`route_failure` 8、`predicate_state_failure` 5、API 保留檢查作廢 5、sanity 逾時 3、編譯失敗 1、成功 1。
- SymCC 共執行 8 次（6 次原 harness probe + 2 次新 harness），全部因 `candidate_eval_budget_exhausted` 停止。

---

## 高優先

### H1. SymCC 候選評估額度遠低於時間預算

> **【2026-11-09 關閉】** 驗證（`backlog/solver/1102/h1_validation.md`）：評估額度放大 7–40 倍（deadline 仍為 300 秒），11 個案例 blocked side 全為 0；世代上限提高到 10 重跑 494、422、2827 仍為 0。「額度太小導致 SymCC 結果被丟棄」的假設不成立。歷史上也沒有任何可驗證的 SymCC 翻轉成功。下方原文保留作為紀錄，其中「每次都只完成第 1 代」不精確（實際 1–2 代，未到第 3 代）。後續 SymCC 的去留改由 `1109/plan_and_tbd.md` 的 P2-b（觀測與消融）處理。

- **背景**：`--symcc-max-candidate-evaluations 200` 在每次執行的 10–66 秒內就用完，300 秒的 deadline 從未用到；每次都只完成第 1 代（`--max-generations` 預設 3）。

  | 執行 | SymCC 產生 | 實際評估 | 比例 | 耗時 |
  |---|---|---|---|---|
  | 272 probe | 6248 | 200 | 3% | 66 秒 |
  | 2865 新 harness | 2188 | 200 | 9% | 30 秒 |
  | 2827 新 harness | 1019 | 200 | 20% | 16 秒 |
  | 2827 probe | 349 | 200 | 57% | 30 秒 |

  200 個候選由 `deterministic_stratified_sample` 平均抽樣（`symcc_blocker_solver.py:1097`），不會優先挑翻轉目標 branch 的 input。
- **做法**：
  1. 先把上限提高到 1000–2000，或改為「在 deadline 內持續評估」，讓第 2 代有機會執行。
  2. 再評估候選排序：優先評估目標 branch 附近條件被翻轉的 input（SymCC 的 branch filter，或依 coverage 回饋排序）。
- **驗收**：用 `run_blocker_once` 重跑 2865、2827、272，比較評估比例、完成的代數與是否解出。

### H2. SymCC harness 產生的 300 秒上限不夠修一次

- **背景**：`llm_harness_stage_timeout_sec`（`input_dependent_solver.py:1029`，300 秒）包含 LLM 產生、建置、ASan sanity 與 repair。gemini-2.5-pro 搭配 55–62 KB 的 prompt，單次呼叫就要 80–180 秒：

  | 案例 | 送出 prompt | LLM 回應 | sanity | 送出 repair | 結果 |
  |---|---|---|---|---|---|
  | 2865 | 19:41:27 | 19:44:26 | 19:45:08 崩潰 | 19:45:10 | 約 19:46:27 被切掉 |
  | 272 | 09:22:48 | 09:25:23 | 09:26:56 崩潰 | 09:26:58 | 約 09:27:48 被切掉 |
  | 272 replan | 04:24:16 | 300 秒內無回應 | — | — | 被切掉 |

  被切掉的 harness 錯誤都很單純：272 寫了 `cmsDetectDestinationBlackPoint(NULL, ...)`（null-deref），2865 讓 `cmsIT8LoadFromMem` 觸發 assert（`cmscgats.c:2558`）。
- **連帶問題**：`llm_timeout` 被視為 retryable infrastructure error（`main.py:2075`），272 與 2865 都在之後的 session 原樣重試、再次失敗，多花約 2915 秒（1294 + 1621）。
- **做法**：
  1. stage 上限提高到 600–900 秒，或改為每次 LLM 呼叫各自計時，保證至少能 repair 一次。
  2. 同一 blocker 因 `llm_timeout` 重試時，放寬上限或直接標為失敗，不要原樣重跑。
  3. 與舊 TBD H4（Vertex AI 單次請求 90 秒）一起處理。
- **驗收**：harness 產生階段的 `llm_timeout` 次數；被切掉的 repair 是否能完成。

### H3. dedicated_generation 丟掉已經走得到 branch 的路徑

- **背景**：reference_guided 已走到 branch（只是條件未滿足）的案例，進入 dedicated 後反而完全走不到：

  | 案例 | reference_guided branch 次數 | dedicated branch 次數 |
  |---|---|---|
  | `_cmsReadInputLUT:343` | 5.79k | 0、0 |
  | `ComputeAbsoluteIntent:308` | 837 | 0 |
  | `AllocateDataFormat:1644` | 16.9k / 30.4k | 0 |
  | `cmsDeleteTransform:162` | 7.42k | 0 |
  | `cmsDetectDestinationBlackPoint:442` | 62 / 63 | 482k → 0 |

  343 為例：reference_guided 用 `cmsGetPostScriptCSA`（方向正確）；dedicated 改用 `cmsGetPostScriptCRD`，並宣稱它會呼叫 `_cmsReadInputLUT`，實際上 CRD 走輸出端。
- **原因**：
  - `blocker_dedicated_generation_template:97` 把前一階段的呼叫路徑一律標為 FAILED，並要求「避開失敗的路徑」，不分「路徑走不到」與「走得到但條件未滿足」。
  - `build_ref_handoff_summary()`（`input_independent_solver.py:863`）只傳次數與 hit count，不傳 reference_guided 最好的程式碼；dedicated 第 1 輪從空白開始。
- **做法**：
  - 依 reference_guided 的 `runtime_diagnosis` 分流：`route_failure` 才要求換路徑；`predicate_state_failure` 時提供最佳程式碼與 branch hit count，要求保留呼叫路徑、只改狀態建構。
  - 在 contract 加入「trigger API 是否確實呼叫目標函式」的檢查（例如用 Introspector 的 call graph），在建置前擋掉幻覺路徑。
- **驗收**：dedicated 的 `route_failure` 比例；重跑 343、308、1644、162。

### H4. 函式庫內的 crash 被當成編譯錯誤

- **背景**：`generate_and_build_target()` 以「建置後跑 1 秒」判斷是否編譯成功（`input_independent_solver.py:1021`），跑的時候 crash 會被當成編譯錯誤，ASan 訊息交給 LLM 當作「編譯錯誤」修。
- **案例**：`cmsGetProfileInfoUTF8:1036`（2538 秒）。`encodeUTF8`（`cmsnamed.c:277`）的 `while (*in && len_w < max_wchars)` 先讀 `*in` 再檢查長度，MLU 字串沒有結尾 NUL 時多讀 4 bytes，越過 `Type_MLU_Read` 配置的緩衝區。目標函式就在這條路徑上，所以每個用 fuzz 資料呼叫它的 harness 都會在 1 秒內崩潰：reference_guided 8 次修復全失敗，dedicated 2 輪又被 API 保留檢查作廢（見 M2）。本次 run.log 中約 40 次 `encodeUTF8` crash 與 23 次「Failed to run fuzzer」大多來自這個 blocker。
- **做法**：
  - 建置檢查區分「編譯／連結失敗」與「執行時 crash」。
  - crash 堆疊的頂端在專案程式碼（而非 harness）時，保存 crash input、標記為 Crash-Revealing Path（GT 分類），不再交給 LLM 修。
  - 堆疊頂端在 harness 時，以「runtime crash」的回饋要求修正，不使用編譯錯誤的 prompt。
- **驗收**：1036 類案例不再消耗修復次數；`blocker_attempts.jsonl` 能統計找到的函式庫 crash。

---

## 中優先

### M1. sanity check 逾時被誤判為 lifetime bug

- **背景**：`cmsCreateExtendedTransform:1265`（3529 秒，本次最久）的 4 次 iteration 全部 sanity 失敗。target 做 gamut check，每秒只跑約 1 個 input；複製過來的 corpus 有 414 個 seed，初始 replay 要 136 秒，超過 `run_fuzzer` 的 130 秒上限（10 秒 + `DEFAULT_FUZZER_TIMEOUT_BUFFER_SECONDS` 120，`external/oss_fuzz.py:88`）。回饋給 LLM 的卻是「請修正 ownership/object-lifetime bug」。
- **其他**：dedicated 的 `preserve_seed_compatibility=False`，輸入格式可以完全不同，卻仍複製原 harness 的 corpus（`input_independent_solver.py:1219`）。
- **做法**：
  - sanity 逾時回報為「target 太慢」，並附上 exec/s。
  - dedicated 不複製舊 corpus，或限制 seed 數量（例如前 20 個）。
- **驗收**：重跑 1265，sanity 能通過並進入 coverage 評估。

### M2. API 保留檢查誤判 static 函式

- **背景**：`strategy_contract_anchors()`（`input_independent_solver.py:189`）把 contract 中出現、且程式碼有呼叫的識別字都當成必須保留的 API。contract 寫了 static 函式（例如 `BlackPointUsingPerceptualBlack`）時，編譯修復必然刪掉這個呼叫，於是整個 iteration 被判為 `strategy_replan_required` 作廢。本次 dedicated 有 5 次 iteration 因此作廢。
- **做法**：anchor 只保留公開 API（Introspector 的函式清單中非 static、或出現在公開 header 的函式）；或修復後刪掉的 anchor 若是 static 函式則放行。

### M3. `<fuzz_target>` tag 擷取錯誤

- **背景**：`llm_client.py:213` 的 regex 要同時有開頭與結尾的 tag；LLM 只輸出開頭 `<fuzz_target>` 時，整段回應連同 tag 被當成程式碼編譯（`error: expected identifier or '('`）。105 份候選中有 9 份如此，浪費 `GetTable:1152`（reference_guided 第 1 輪）與 `ComputeAbsoluteIntent:308`（dedicated 第 2 輪）兩個完整 iteration。
- **做法**：沒有成對 tag 時，移除單獨出現的 `<fuzz_target>`／`</fuzz_target>` 行；可放在 `strip_standalone_markdown_fences()` 旁一起處理，並補單元測試。

### M4. 解題來源的紀錄（延續舊 TBD H5）

- **背景**：`cmsIT8GetPropertyDbl:1590` 記為 `symcc_generated_harness` 成功，但 SymCC 的 `stop_reason = baseline_already_reached`、執行 0 次；真正走到 blocked side 的是 LLM 寫的 harness 本身（含自帶 seed 與 libFuzzer 短跑）。
- **做法**：summary 新增 `solved_by`（`llm_seed_generator` / `harness_native_seed` / `libfuzzer` / `symcc`），由實際走到 blocked side 的 input 來源決定。

### M5. Seed generator 耗時長且未解出任何案例

- **背景**：6 次 Dependent 嘗試中，seed generator 有 2 次撞到 900 秒上限（`input_dependent_solver.py:890`），其他 4 次也都沒解出；它是每次 Dependent 嘗試中最耗時的階段。
- **做法**：統計歷次實驗 seed generator 的解出率與耗時；若長期接近 0，縮短上限或在 harness 產生階段之後才執行。

### M6. 走得到 branch 但條件未滿足

- **背景**：`_cmsReadOutputLUT:595` 的 dedicated branch 執行 66k 次，blocked side 0 次；`--blocker-fuzz-seconds 15` 可能太短。
- **做法**：`predicate_state_failure` 時延長下一輪的 fuzz 秒數，或把這類案例交給 SymCC（需先有走到 branch 的 seed）。

---

## 低優先

### L1. 確認 `encodeUTF8` 是否為 lcms 上游 bug

- 用 `llm_fuzzgen_reference_guided_1031064112_596732_crash-*` 重現，並與 lcms 上游最新版比對 `cmsnamed.c` 的 `encodeUTF8`。若為上游 bug，可整理成回報；同時把 1036 加入 GT 的 Crash-Revealing Path 案例。

### L2. GT 案例在本次的表現

- `cmsDetectDestinationBlackPoint:442`：GT 為 Input Dependent / Bounded Extreme Value，本次 triage 判為 Independent，未進入 SymCC（屬舊 TBD H2 分類器 FP 評估的範圍）。
- `cmsIT8GetData:2865`：GT 可解，本次兩次都失敗在 H1／H2 描述的問題，修正後應優先重跑。

### L3. 分析腳本

- 本次用到的分析（dedicated iteration 結果表、trigger API 列表、SymCC 執行統計）整理到 `tools/`，與舊 TBD L3 合併處理。
