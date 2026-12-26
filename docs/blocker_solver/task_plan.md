# Blocker Solver 任務計畫

這份文件回答：**誰先做、做到什麼程度算完成、怎麼把工作寫成 task**。
名詞、不變量（INV）、情境（B）、決策（D）的編號都來自 [domain_spec.md](domain_spec.md)。

## 1. 先看資料，再排順序

下表由 `experiments/*/blocker_attempts.jsonl` 的 354 筆 `blocker_pipeline_result` 算出（8 個專案的 353 筆，加上 9/12 單獨跑的 1 筆），總計 129.5 小時。

| 路線與結果 | 筆數 | 耗時 | 占比 |
| --- | ---: | ---: | ---: |
| Independent 成功 | 152 | 27.5 h | 21% |
| **Independent 失敗** | **127** | **76.8 h** | **59%** |
| Dependent 成功 | 6 | 1.9 h | 1% |
| Dependent 失敗 | 64 | 22.8 h | 18% |
| 基礎設施錯誤 | 5 | 0.5 h | <1% |

對原規格的影響：

1. **最大的浪費在 Independent 失敗，不是 Dependent。** 但 ground truth 的 66 個案例（19 個已審、47 個待審）全部來自 Dependent 失敗。Gate 要省到錢，得先替 Independent 失敗案例標註。
2. **Park／Archive 省不到「重做」的錢。** 354 筆中只有 3 個 blocker 重複出現，而且都是先遇到錯誤才重試；同一次執行內已有 `attempted_blocker_keys` 擋住。它的價值在跨次執行與留下原因，可以晚點做。
3. **triage 沒有出現在這批資料裡。** 354 筆的 triage 欄位全是空的（`enable_blocker_triage` 預設關閉），所以「現行 triage 的效果」沒有基準，Gate 必須自己量。
4. **seed_probe 的預期收益最小。** 只有 1 個成功來自純 seed，放後面是對的。
5. **光加時間上限就有效果。** 事後回推，單一 blocker 上限 45 分鐘會保留 155/158 個成功、省 28.3 小時；30 分鐘保留 149 個、省 37.7 小時。

所以最大的未知數是：**多輪 agent 改 harness，真的比現在的 3 輪 × 4 次編譯好嗎？** 原順序把它排在第 5 步，前面要先蓋好三個 MCP server 和整個骨架。這裡改成一開始就用拋棄式 spike 回答。

## 2. 迭代順序

每一輪結束都要能跑、能跟現行版本比較、能用開關切回舊版。

| 輪次 | 目標 | 結束時可以展示 | 對應原順序 |
| --- | --- | --- | --- |
| **0 地基** | 量得到、測得準 | 一個指令印出基準報表；CI 綠燈 | 1 |
| **S1 spike** | agent 改 harness 是否可行 | 6 個 blocker 的對照結果，以及繼續或調整的結論 | 新增 |
| **1 會走的骨架（prototype）** | 新流程從頭走到尾，裡面仍是舊 solver | `--blocker-engine agentic` 跑完一個 session，結果與舊版一致 | 4 |
| **2 Solver＋Verifier** | 換掉 harness 生成 | 固定案例組上與舊版的成對比較 | 5 |
| **3 Gate** | 擋掉不值得解的 | shadow mode 報表：省多少、誤殺多少 | 2 |
| **4 輸入搜尋** | SeedPrecheck＋seed_probe | 只改輸入就解開的案例 | 6 |
| **5 收尾** | Reviewer、喚醒、SymCC 條件化、MCP 決策、刪除舊路線 | 舊程式碼移除 | 3、6、7 |

S1 與第 1 輪可以同時進行。第 2、3 輪也可以同時進行，因為介面在第 1 輪就固定了。

## 3. 怎麼寫一張 task

### 三種 task，不要混在一張

| 類型 | 產出 | 完成條件 |
| --- | --- | --- |
| **Spike** | 一個問題的答案 | 有時限，結束時寫下結論。程式碼丟掉，不合併 |
| **Slice** | 使用者或下游看得到的新行為 | 對應的 BDD 情境通過 |
| **Refactor** | 行為不變、結構改變 | 先補特徵測試（characterization test），改前改後都綠 |

### 切分原則

- **照行為切，不照技術層切。**「寫好所有 tool」不是好 task，「Solver 能看到 build 錯誤並修正一次」才是。
- **1～3 天做完**，超過就再切。
- **驗收條件要能由別人執行**，寫成指令或測試，不寫「運作正常」。
- **寫清楚不做什麼。** 協作時最常見的衝突是兩個人都以為某件事歸自己。
- **只細寫目前與下一輪。** 更後面的只留一句目標，因為 S1 的結論會改變它們。

### 模板

```markdown
## [編號] 動詞開頭的標題
類型：Spike / Slice / Refactor　　負責人：　　依賴：
為什麼：一到兩句，連到數據或決策編號
行為：對應的 B / INV 編號，或新的 Given-When-Then
做法提示：要動的檔案、可沿用的函式
不做：
先寫的測試：列出測試名稱，這些要先紅
驗收：可以直接執行的指令與預期結果
```

**可以開工**：依賴已合併、驗收條件看得懂、需要的資料拿得到。
**算完成**：先寫的測試由紅轉綠、全部測試通過、另一人 review 過、開關預設值沒有改變、規格有變動時一起更新。

### TDD 分三層

| 層級 | 測什麼 | 用什麼 | 何時跑 |
| --- | --- | --- | --- |
| 領域 | 狀態轉移、預算、不變量 | 純 Python 與 fake ports | 每次存檔，全部 1 秒內 |
| 契約 | 每個 adapter 是否符合 port | 錄下來的 build 輸出、coverage 報告、LLM 回覆 | 每個 PR |
| 評測 | 成功率、誤殺率、成本 | 真的 Docker 與 LLM，固定案例組 | 每輪結束 |

LLM 的輸出品質不要用 TDD 測，那屬於評測層，看比例不看單次對錯。TDD 測的是「LLM 回了某種內容時，程式怎麼反應」。

## 4. 第 0 輪：地基

### T0.1 讓測試在乾淨環境可重現

- 類型：Refactor　依賴：無
- 為什麼：沒有 CI，也沒有列出測試相依套件。乾淨環境裝完 `requirements.txt` 與 pytest 後，218 個測試通過、1 個失敗、3 個略過
- 做法提示：失敗的是 `test_symcc_harness_fidelity.py::test_oss_fuzz_build_defaults_supply_target_name_and_fuzzer_headers`，它需要本機有 `compiler-rt/include/fuzzer`。改用 `tmp_path` 建假目錄，不要直接 skip
- 不做：不補新測試、不升級套件
- 驗收：全新 venv 執行 `python -m pytest unitest` 零失敗；GitHub Actions 在 PR 上自動執行

### T0.2 記錄每次 LLM 呼叫的 token 與耗時

- 類型：Slice　依賴：無
- 為什麼：目前沒有任何 token 紀錄，「不超過現行 1.1 倍」無從驗證
- 做法提示：solver 是由 `run_program` 開的**子行程**，記在記憶體裡會遺失。改為每次呼叫附加一行 JSONL，路徑與 case id 用環境變數傳給子行程。掛點在 `llm_client.py` 的 `_generate_node`、`generate_seeds`、`generate_dict`
- 先寫的測試：
  - `test_usage_recorded_for_each_llm_call`
  - `test_usage_from_child_process_is_attributed_to_same_blocker`
  - `test_missing_usage_metadata_recorded_as_unknown_not_zero`
  - `test_recorder_failure_does_not_break_generation`
- 不做：不算金額、不接 LangSmith
- 驗收：跑一個 blocker 後，報表能依階段列出 token 與秒數

### T0.3 基準報表指令

- 類型：Slice　依賴：無
- 為什麼：第 1 節的數字現在是手動算的，之後每一輪都要重算
- 先寫的測試：用現有 experiments 當 golden data
  - `test_baseline_counts`：354 筆、158 成功、191 失敗、5 個錯誤
  - `test_only_pipeline_result_events_are_counted`：同一個 blocker 會另外寫一筆 `blocker_breakthrough_validation`，不能重複計算
- 驗收：`python tools/blocker_baseline.py experiments/` 印出第 1 節的表格

### T0.4 固定案例組

- 類型：Slice　依賴：無
- 為什麼：每次執行選到的 blocker 都不同，拿新版總成功數跟 158/353 比沒有意義，必須在同一批 blocker 上成對比較
- 行為：約 30 個案例。10 個歷史成功（防退步）、10 個失敗但應該可解、10 個確定不可解，至少橫跨 5 個專案
- 做法提示：每個案例要能還原 harness、corpus、專案版本。`blocker_sessions/` 與 `blockers/` 被 gitignore，**先確認跑實驗的機器上是否還留著**；沒有的話，corpus 得重新產生
- 先寫的測試：`test_every_case_has_harness_corpus_and_pinned_revision`
- 驗收：對每個案例執行 live revalidation，結果都是「分支行已執行、blocked side 為 0」

### T0.5 升級 LangChain／LangGraph v1

- 類型：Refactor　依賴：T0.1
- 為什麼：新舊版要能用同一個環境切換，所以要先確認舊版在 v1 上能跑
- 做法提示：只有兩處 import 會壞，改從 `langchain_core` 匯入：`llm_client.py:12` 的 `langchain.schema`、`prompt_generator.py:3` 的 `langchain.prompts`
- 已驗證：在拋棄式副本改完這兩行後，現有測試在 0.3 與 v1 的結果相同（218 通過、同一個測試失敗），用假模型跑舊的 tool loop 也正常
- **尚未驗證**：真的呼叫 Vertex AI。`langchain-google-vertexai` 會從 2.x 跳到 3.x，`thinking_budget`、`safety_settings` 與 `timeout` 的行為要實測
- 驗收：`requirements.txt` 鎖定新版本；用舊版 engine 對 2 個歷史成功案例各跑一次，流程正常完成

## 5. S1 spike：agent 改 harness 可行嗎

- 時限：3 個工作天，到時間就停
- 依賴：T0.4 至少先有 6 個案例（2 個歷史成功、4 個應可解的失敗案例，以 Independent 為主）
- 問題：
  1. 給 agent 工具與多輪回饋，能否翻轉現行解不開的案例？
  2. 平均需要幾次 LLM 呼叫與 build？D3 的預算合理嗎？
  3. 它卡住時長什麼樣子？D1 的停滯定義抓得到嗎？
- 做法提示：T0.5 完成後直接用主環境，否則先用獨立 venv 裝 LangChain v1。用 `create_agent` 加 5 個 local tools：`search_function`、`read_source`、`line_coverage`、`build_candidate`、`evaluate_candidate`。直接包現有函式，不處理錯誤邊界、不寫測試、不接 `main.py`
- 判讀：

| 結果 | 下一步 |
| --- | --- |
| 4 個失敗案例翻轉 ≥ 2 個 | 照計畫進第 2 輪 |
| 翻轉 1 個 | 再加 6 個案例後判斷 |
| 0 個 | 停下來看對話紀錄：是缺資訊、缺工具，還是案例本身不可解。第 3 輪 Gate 提前 |

6 個案例只能用來決定方向，不能當作論文數據。

## 6. 第 1 輪：會走的骨架（prototype）

完成的樣子：新流程從入口走到結局，舊 solver 被包成一個 adapter，行為與現在相同。之後每一輪只是換掉其中一格。

### T1.1 領域型別與狀態轉移

- 類型：Slice　依賴：無
- 行為：INV-1、2、4、6，B2、B7、B8
- 做法提示：新增 `blocker_process/agentic/domain/`，只用標準函式庫。`transition(case, event)` 為純函式，非法轉移要拋錯
- 先寫的測試：
  - `test_inv1_every_terminal_case_has_exactly_one_outcome`
  - `test_inv2_only_flipped_verdict_can_promote`
  - `test_inv4_no_event_accepted_after_budget_exhausted`
  - `test_inv6_llm_only_infeasibility_is_parked`
  - `test_stall_after_three_identical_failure_signatures`
- 不做：不 import LangGraph、不讀設定檔
- 驗收：測試 1 秒內跑完；有一個測試確認 domain 沒有 import 專案其他模組

### T1.2 Ports、fakes 與 session runner

- 類型：Slice　依賴：T1.1
- 行為：B1、B3，INV-3、INV-5
- 做法提示：依規格第 5 節定義 ports，每個 port 配一個可以預先寫好劇本的 fake。runner 先用普通迴圈，LangGraph 等第 2 輪需要 checkpoint 時再接
- 先寫的測試：
  - `test_b1_feedback_from_failed_build_reaches_next_proposal`
  - `test_b3_infra_error_parks_without_counting_attempt`
  - `test_inv3_unpromoted_candidates_are_discarded_even_on_exception`
  - `test_inv5_gate_exception_admits_blocker`
- 驗收：不需要 Docker 與 LLM，就能跑完 B1～B3
- **合併後 ports 凍結**，要改需雙方同意

### T1.3 把舊 solver 包成 adapter

- 類型：Refactor　依賴：T1.2
- 做法提示：寫在 `agentic/legacy_bridge.py`，包住 `classify_blocker(args, execute_pipeline=True)`，把回傳 dict 轉成 `Verdict` 與 `Outcome`。它內部已自行驗證並寫回，所以這個 adapter 暫時跨過 Solver 與 Verifier 兩格，在程式中註明是過渡
- 先寫的測試：用歷史紀錄做表格測試，每種 `attempt_result` 與 `pipeline_failure_stage` 組合都有對應的 Outcome，並特別確認 `pipeline_error`、`llm_error` 不算嘗試
- 驗收：354 筆歷史紀錄全部能轉換，沒有落入 unknown

### T1.4 接上 `main.py` 開關

- 類型：Slice　依賴：T1.3
- 做法提示：
  - 分派點只有一個：`main.py:1357` 的 `classify_blocker(...)`。它前面的 live revalidation、後面的紀錄與 build state 失效處理，兩版共用
  - 參數加在 `run_all_fuzzer` 與 `run_blocker_once`：`--blocker-engine {legacy,agentic}`，預設 `legacy`
  - 值存成 module 層級變數，比照現有的 `experiment_logger`。不要一層層往下傳：`enable_blocker_triage` 就因此在 `main.py` 出現 14 次，其中還有超過 30 個位置參數的 `executor.submit`
  - 每筆事件與嘗試紀錄加上 `engine` 欄位，否則事後分不出是哪一版的結果
  - 依規格第 8 節處理 `harness_promoted`
- 先寫的測試：
  - `test_default_engine_is_legacy`
  - `test_v2_returns_same_result_keys_as_legacy`
  - `test_v2_invalidates_build_state_after_run`：沿用現有的 `invalidate_project_build_state`
  - `test_legacy_run_never_imports_agentic`
  - `test_agentic_crash_or_timeout_is_retryable`
  - `test_harness_promoted_marks_artifacts_dirty`
- 不做：不改 Selector、不改 fuzzing loop。`blocker_classifier.py` 與 `blocker_callpath_extractor.py` 的獨立指令維持只走舊版
- 已驗證：在副本中只改這個分派點並接上假 solver，兩版的回傳欄位相同，原有 17 個 session 測試仍通過
- 驗收：現有 `test_blocker_session_lifecycle.py` 在兩種 engine 下都通過；對 1 個真實 blocker 各跑一次，事件紀錄欄位一致

## 7. 之後各輪（輪到時再細寫）

**第 2 輪：Solver＋Verifier**

- T2.1（Refactor）抽出 Verifier，回傳規格第 5 節的關卡與失敗特徵；沿用 `run_harness_frontend_gate`、`validate_target_runtime_sanity`、`evaluate_target_with_coverage`
- T2.2 已提前為 T0.5
- T2.3（Slice）Solver 只提交一次就能走完流程
- T2.4（Slice）Solver 根據 Verdict 修正，直到翻轉、停滯或預算用完
- T2.5（Slice）中斷後從 checkpoint 繼續（INV-8）
- T2.6（評測）固定案例組上與舊版成對比較

**第 3 輪：Gate**

- T3.1（標註）從 127 個 Independent 失敗案例隨機抽 30 個人工標註，並補齊已審案例缺少的 `include_in_solver_evaluation`（19 個中缺 3 個）
- T3.2（Slice）規則層：已翻轉、骨架程式可直接 Archived；資源不足是字串比對，可能誤中，先導向 Parked，等 shadow 資料再決定
- T3.3（Slice）LLM 層：以現有 `blocker_triage.py` 為底，合併 classifier 的分析，理由傳給 Solver
- T3.4（評測）shadow mode：只記錄決定，不真的擋
- T3.5（Slice）開啟阻擋。條件是 158 個歷史成功案例誤擋 0 個；即使 0 個，真實誤殺率的 95% 上限仍約 1.9%

**第 4 輪：輸入搜尋**

- S2（Spike，2 天）能否在分支處穩定取得運算元的值並算出距離（D2）
- 之後才寫 SeedPrecheck 的路由表與 seed_probe

**第 5 輪：收尾**

- Reviewer、Park 喚醒與經驗回饋、SymCC 條件化、是否改用 MCP、刪除舊路線

## 8. 分工

以兩人為例，照情境切，不照檔案切：

| | A：流程與判斷 | B：求解與驗證 |
| --- | --- | --- |
| 第 0 輪 | T0.2、T0.3 | T0.1、T0.4、T0.5 |
| 第 1 輪 | T1.1、T1.2 | S1，完成後接 T1.3 |
| 第 1 輪尾 | T1.4 | review T1.4，準備 T2.1 |
| 第 2／3 輪 | Gate（T3.x） | Solver＋Verifier（T2.x） |

- T1.2 的 ports 兩人一起設計，這是唯一一定要同步討論的 task
- 真機評測要排時間：build 目錄是共用的，同一個 project 不能兩人同時跑
- 每輪結束開一次會：看展示、看評測數字、更新規格的決策表，再細寫下一輪

## 9. 建議修改的驗收標準

原規格要求「成功數不低於 158/353、token 不超過 1.1 倍、時間不增加」。建議改為：

| 指標 | 標準 | 量測方式 |
| --- | --- | --- |
| 不退步 | 10 個歷史成功案例至少翻轉 9 個 | 固定案例組 |
| 有進步 | 應可解的失敗案例，翻轉數高於舊版 | 固定案例組，兩版各跑 3 次 |
| 成本 | 每個翻轉平均花費的 token 與時間不高於舊版 | T0.2 紀錄 |
| 完整實驗 | 全專案成功率與舊版比較 | 只在第 3 輪後與最終版各跑一次 |

### 切換版本時的資料隔離

開關只切換程式，不切換資料。兩版都會寫入同一個 `external/oss-fuzz/projects/<project>/` 與 corpus，所以先跑舊版再切新版，新版會直接受益於舊版留下的 harness，比較就不公平。

- 日常開發：可以隨時來回切換
- 做比較：每個案例開始前，都要從 T0.4 的固定案例還原 project 目錄與 corpus，兩版起點一致
- 新版 harness 以 `llm_fuzzgen_agentic_` 開頭，看檔名就知道來源

舊版也要在固定案例組上重跑，因為 LLM 有隨機性，歷史上成功一次不代表每次都會成功。
