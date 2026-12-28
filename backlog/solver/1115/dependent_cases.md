# Input Dependent 案例紀錄（10-18 之後，2026-11-15）

只記錄資料與觀察，**沒有修改任何程式碼**。分界點：2026-10-18 的修正（commit `2e8e602`，讓 Dependent 的 SymCC 階段真正執行並驗證 harness）；之前的資料混有環境問題（例如 clang 找不到），不納入。

## 1. 範圍與來源

- 17 次 Dependent 嘗試、2 次成功、15 次失敗；產物皆可讀。
- 來源實驗：`20261018_205808`（toml）、`20261028_132915`（toml）、`20261029_105001`（lcms）、`20261030_133142`（lcms）。
- 資料位置：各實驗的 `blocker_attempts.jsonl`，以及 `blockers/blocker_*/symbolic_run/*/summary.json`（`stages`、`stage_statuses`、`symcc.exploration`）。`blockers/` 在 `.gitignore`，換機器就不存在。
- 「走到 branch」＝候選在 branch 行的命中次數 > 0，**不代表接近條件**（`_candidate_rank` 只分「blocked side／branch／未知／其他」四桶）。

## 2. 17 次嘗試逐筆

| # | 實驗 | 專案 blocker（行） | 耗時 | seed generator | probe 走到 branch（/200） | 結果與停止位置 |
|---|---|---|---|---|---|---|
| 1 | 1018 | toml `at_path`（494） | 1220 s | 900 s 逾時 | — | harness 就緒後失敗：SymCC 建置 `ValueError: Unsupported source extension .inl`（已由 1019 修正），被標成 `symcc_no_new_outputs` |
| 2 | 1028 | toml `utf8_reader::read_next_block`（12885） | 615 s | 完成，未解 | 0 | harness 生成 `llm_timeout`（300 s） |
| 3 | 1028 | 同上（12885，重選） | 607 s | 完成 | 1 | harness 生成：`'tomlplusplus/toml.hpp' file not found` |
| 4 | 1028 | toml `array::equal`（12168） | 936 s | 完成 | 18 | harness 生成：include 路徑錯誤 |
| 5 | 1028 | toml `print_floating_point_to_stream`（10567） | 645 s | 完成 | 19 | harness 生成：include 路徑錯誤 |
| 6 | 1028 | toml `operator<=`（427） | 493 s | 完成 | 167 | **成功**（`harness_baseline`，`symcc_executions = 0`） |
| 7 | 1028 | toml `print_to_stream`（10780） | 435 s | 完成 | 194 | harness 生成：include 路徑錯誤 |
| 8 | 1028 | toml `print_to_stream`（422） | 1230 s | 900 s 逾時 | 194 | SymCC（harness）：評估滿 200，走到 branch **195**，blocked 0 |
| 9 | 1028 | toml `at_path`（494） | 1245 s | 900 s 逾時 | 169 | SymCC（harness）：走到 branch **0**，blocked 0 |
| 10 | 1029 | lcms `cmsDetectDestinationBlackPoint`（442） | 1539 s | 900 s 逾時 | 67 | preflight：`harness_seed_incompatible`，replan 後仍不相容 |
| 11 | 1029 | lcms `cmsIT8GetData`（2865） | 1482 s | 900 s 逾時 | 107 | SymCC（harness）：走到 branch **42**，blocked 0 |
| 12 | 1030 | lcms `cmsIT8GetData`（2865） | 1175 s | 完成 | 86 | harness 生成 `llm_timeout`（300 s） |
| 13 | 1030 | lcms `cmsIT8GetData`（2865） | 1621 s | 900 s 逾時 | 94 | preflight 不相容 → replan 通過 → SymCC：走到 branch **48**，blocked 0 |
| 14 | 1030 | lcms `_cmsReadFloatInputTag`（272） | 1971 s | 完成 | 75 | preflight 不相容 → replan 時 harness 生成 `llm_timeout` |
| 15 | 1030 | lcms `cmsIT8GetPropertyDbl`（1590） | 1395 s | 完成 | 83 | **成功**（`harness_baseline`，`symcc_executions = 0`） |
| 16 | 1030 | lcms `_cmsReadFloatInputTag`（272） | 1294 s | 完成 | 75 | harness 生成 `llm_timeout`（300 s） |
| 17 | 1030 | lcms `cmsIT8GetDataRowColDbl`（2827） | 1463 s | 900 s 逾時 | 148 | SymCC（harness）：走到 branch **51**，blocked 0 |

註：#1 的專案是 **tomlplusplus**（先前對話中的某個表格誤寫成 cjson，在此更正）。

## 3. 歸納（15 次失敗）

| 類別 | 次數 | 嘗試編號 | 總耗時 | 性質 |
|---|---|---|---|---|
| harness 生成：include 路徑錯誤 | 4 | 3、4、5、7 | 約 0.73 h | 確定性的建置環境問題（同一個錯誤） |
| harness 生成：LLM 逾時（300 s） | 4 | 2、12、14、16 | 約 1.4 h | 延遲，原因未查 |
| preflight 不相容 | 3 次出現 | 10（失敗）、13（replan 後通過）、14（replan 時逾時） | #10 為 1539 s | harness 重現不了已知 seed 的路徑 |
| harness 就緒後 | 6 | 1、8、9、11、13、17 | 約 2.3 h | 1 次是已修的建置 bug；4 次走到 branch 卻不翻轉；1 次候選全未走到 branch |

- **seed generator 的 900 s 逾時**：7 次（#1、8、9、10、11、13、17），其中**沒有任何一次成功**；2 個成功案例的 seed generator 都有完成。樣本小，只能當線索。
- 注意：「逾時 900 s」涵蓋**整個子程序**（LLM 生成加每輪的覆蓋率容器評估），訊息雖寫 `LLM generation stage exceeded`，原因是否為 LLM 延遲**未查明**；逾時時已完成的 seed 全部丟失，後面的 SymCC 只用原始 seed。
- 原始 probe：17 次**全部**以 `candidate_eval_budget_exhausted` 結束，blocked side 皆為 0。

## 4. 「走到 branch 卻不翻轉」的案例

### 4.1 新 harness 上的 SymCC（5 次、4 個 blocker）

| # | blocker | SymCC 評估 | 走到 branch | blocked side |
|---|---|---|---|---|
| 8 | toml `print_to_stream:422` | 200（用滿） | 195 | 0 |
| 11 | lcms `cmsIT8GetData:2865` | 200 | 42 | 0 |
| 13 | lcms `cmsIT8GetData:2865`（replan 後） | 200 | 48 | 0 |
| 17 | lcms `cmsIT8GetDataRowColDbl:2827` | 200 | 51 | 0 |
| 9 | toml `at_path:494` | 200 | **0** | 0 |

- #9 不屬於「走到 branch」：fidelity 通過，但 SymCC 候選完全沒到 branch。矛盾待查（見第 6 節）。

### 4.2 原 harness 的 probe（17 次中走到 branch 數量較多者）
- toml：`print_to_stream:10780`＝194、`print_to_stream:422`＝194、`at_path:494`＝169、`operator<=:427`＝167。
- lcms：`cmsIT8GetDataRowColDbl:2827`＝148、`cmsIT8GetData:2865`＝107／86／94、`cmsIT8GetPropertyDbl:1590`＝83、`_cmsReadFloatInputTag:272`＝75（兩次）、`cmsDetectDestinationBlackPoint:442`＝67。
- 較少：`print_floating_point_to_stream:10567`＝19、`array::equal:12168`＝18、`utf8_reader::read_next_block:12885`＝0／1。

### 4.3 H1 離線重播（評估額度放大後，見 `1102/h1_validation.md`）
- 走到 branch 的候選數有記錄的三個：494 為 6248/8089、10780 為 4808/4829、272 為 2891/7070；其餘案例當時未保留此數字。
- 11 個案例 blocked side 全為 0。

## 5. 與 Ground Truth（`ground_truth/cases/selected_cases`）對照

| blocker | GT 標籤 | GT 精細標籤 | 有 `verify_poc` | 對照意義 |
|---|---|---|---|---|
| lcms `cmsIT8GetData:2865` | Input Dependent | Bounded Extreme Value | 有 | **理論上可解**，SymCC 3 次都沒翻轉，最適合先看 |
| lcms `cmsDetectDestinationBlackPoint:442` | Input Dependent | Bounded Extreme Value | 無 | preflight 重寫後仍不相容 |
| toml `at_path:494` | Input Independent | Internal Invariant Guard | 有（`.cc`） | 被送到 Dependent，屬於**誤路由**（#1、#9） |
| toml `print_floating_point_to_stream:10567` | Input Independent | Internal Invariant Guard | 有 | 誤路由（#5，且 harness 生成就失敗） |

- 不在 GT 的：toml 422、427、10780、12168、12885，lcms 272、1590、2827。
- 兩個成功案例（427、1590）都是 harness 一開始就到達 blocked side，**SymCC 沒有執行**；至今沒有任何可驗證的 SymCC 翻轉成功。

## 6. 待查（皆不需要 LLM）

- [ ] `cmsIT8GetData:2865`：對照 `verify_poc.c` 需要的輸入值與 SymCC 候選實際走到的子條件。
- [ ] #9（toml 494）：fidelity 通過但 SymCC 候選 branch 全為 0，確認是評估的 binary 不一致，還是 SymCC 根本沒碰到。
- [ ] 4 個 include 錯誤：比對原 fuzz target 的 `#include` 寫法與 `build_context` 的 include 目錄。
- [ ] 對 4.1／4.2 的候選重播，統計 branch 行附近的**子條件分布**，判斷 `eval_seed` 子條件解析是否有區分度（若幾乎全相同，frontier 細排序就不值得做）。
- [ ] 900 s 與 300 s 逾時的實際原因（LLM 延遲、工具迴圈，或容器評估）：需要階段耗時（P0 的 `stage_timings`）與 LLM 呼叫層紀錄。

## 7. 限制

- 樣本只有 17 次，集中在 toml（9 次）、lcms（7 次）、cjson 0 次、其餘專案 0 次。
- 走到 branch 的數量來自每次 SymCC 前 200 個評估，不是全部輸出。
- 模型與環境在這段期間有變動（逾時是否與 Vertex 狀態有關未查證）。
- 10-18 之前的 Dependent 資料（91 次、成功 7 次）未納入，因為混有已修正的環境問題。

## 8. 個案調查：lcms `cmsIT8GetData:2865`（2026-11-15）

> **2026-11-16 更正**：本節的機制判斷不完整，見第 12 節。下方「必須超過 255 位元組」只適用於 fuzz target **直接呼叫** `cmsIT8GetData` 這條路徑（GT 的 POC 走的路）；另有一條經 `cmsIT8SetTableByLabel` 的路徑不需要。

對應嘗試 #11、#12、#13（GT：Input Dependent／Bounded Extreme Value，有 `verify_poc.c`）。

### 8.1 條件與 POC 要求
- 分支：`if (iField < 0) return NULL;`，其中 `iField = LocateSample(it8, cSample)`；blocked side 為下一行 `iSet = LocatePatch(...)`。
- 原 fuzz target：整個輸入先給 `cmsIT8LoadFromMem`；再以**固定 255 位元組一段**切成 `str1`、`str2`、`str3`；呼叫 `cmsIT8GetData(hIT8, str1, str2)`。
- 所以要到達 blocked side，需同時滿足：(1) 整個輸入能被 IT8 解析；(2) `str2`（**第 255 個位元組起**）剛好等於表中已定義的欄位名稱，因此輸入長度必須 > 255，且名稱後要有字串結尾（POC 用 260 位元組、名稱 `MYCOL` 放在偏移 255，前面用註解行 `# ----` 墊到 252）。

### 8.2 實測（以與 fuzz target 相同的切片邏輯執行實際 seed，腳本在 scratchpad）
| 輸入 | 大小 | `cmsIT8LoadFromMem` | `len(str2)` | `LocateSample` |
|---|---|---|---|---|
| GT POC（`verify_poc.c` 的輸入） | 260 | OK | 5（`MYCOL`） | 1 → **到達 blocked side** |
| corpus 觸發 seed | 785 | OK | 255（亂碼） | −1 |
| 第 1 輪 LLM seed（5 個） | 119–169 | **FAIL** | 0 | — |
| 第 2 輪 LLM seed（5 個） | 127–170 | 3 個 OK、2 個 FAIL | **0** | −1 |

### 8.3 失敗機制（已驗證）
- **第 1 輪**：LLM 把 `str1`、`str2` 的前綴字串直接黏在 IT8 關鍵字同一行（例如 `A1RGB_Rdummy_valueNUMBER_OF_FIELDS`），解析失敗，5 個 seed 全部連 branch 都沒走到（`branch_hits=0`）。
- **第 2 輪**：LLM 自行診斷出「缺少換行」並修正，解析成功、走到 branch（診斷變為 `reaches_branch_but_condition_not_satisfied`，標為 SymCC 候選）。但所有 seed 都 **< 255 位元組**，`str2` 恆為空字串，`LocateSample("")` 永遠 −1。
- LLM 的分析把切片當成「依前綴長度切分」（`str1` 是前 `len1` 位元組），沒有意識到固定 255 的邊界，因此**從不產生超過 255 位元組的 seed**。
- 回饋只有「branch 命中 3、blocked 0」與診斷碼，沒有 `str2` 的長度或內容，LLM 無從發現。

### 8.4 新 harness（#13，LLM 簡化版）
- 改成固定 32 位元組窗口（`name1 = data[0..32)`、`name2 = data[32..64)`），且 `size < 64` 直接返回。
- harness 自己產生的 native seeds（232、176 位元組）**連解析都失敗**；fidelity 通過是因為使用原 corpus 的 785 位元組亂碼 seed（能解析、能到 branch）。
- SymCC 在這個 harness 上：1 代、評估 200、走到 branch 48、blocked 0。
- **手工構造驗證**：在 32 位元組窗口下，196 位元組的 seed（標頭 30 位元組、第 30–31 位元組為 `# `、第 32–63 位元組為 32 字元欄位名、再於欄位定義中使用同一名稱）→ 解析 OK、`len(name2)=32`、`LocateSample = 1`，**到達 blocked side**。

### 8.5 結論與含意
- 這個 blocker 在**原 harness 與新 harness 兩種切片下都能構造出解**，問題不在「條件算不出來」，而在 seed 的**排版知識**（長度閘門、偏移對齊、名稱等值）。
- SymCC 不是合適的工具：起點 seed 若 < 255 位元組，SymCC 只翻轉現有位元組，無法延長輸入（推論：依我對 SymCC 的理解輸入長度固定，本專案未單獨驗證）；起點為 785 位元組亂碼 seed 時，要憑空造出 `BEGIN_DATA_FORMAT` 等整段關鍵字，深度遠超 3 代。
- 能立刻拆穿這個問題的回饋是**謂詞的實際值**：例如 `str2=""（長度 0）`、`size=157 < 255`。這支持 `predicate_probe`／`eval_seed` 的設計，也支持把「輸入長度與切片邊界」列為 seed 生成的必要資訊。
- 與「SymCC 去留」的關係：這又是一個 **LLM 構造才能解、SymCC 無貢獻**的案例，與 §5 中兩個成功案例一致。

### 8.6 未驗證與限制
- #11（1029）與 #12（1030 第一次）我只依產物結構推論與 #13 相同，沒有逐一重跑。
- 只在 lcms 這一個函式上驗證；「長度閘門」是否普遍存在於其他 blocker 未知。
- 手工構造的 seed 證明的是**可解性**，不代表 LLM 在補上回饋後一定能自行構造出來。

## 9. 成功案例回顧：toml 427、lcms 1590，以及 LLM 需要哪些資訊（2026-11-15）

### 9.1 兩個成功案例的共同機制（已驗證）
- 兩者都是 **LLM 重寫 harness 的輸入格式，讓 blocker 的運算元直接由輸入決定**，再寫出「構造即滿足」的 native seed；`symcc_executions = 0`，SymCC 沒有貢獻。
- 驗證方式：用與各 harness 相同的邏輯重寫小程式，對 `symcc_harness_run/symcc/baseline/` 的 30 個 seed 逐一檢查（腳本在 scratchpad，非 repo；toml 版是對 harness 邏輯的近似，沒有跑 coverage binary）。

| 案例 | 原 fuzz target 的輸入 | LLM harness 的輸入 | 30 個 baseline seed 的結果 |
|---|---|---|---|
| toml `operator<=:427`（需要兩個 date_time 日期相同、時間不同） | `FuzzedDataProvider`：TOML 字串從前面讀（`ConsumeRandomLengthString`，反斜線有特殊意義）；各 `ConsumeBool()` 從尾端讀並**逐一控制是否執行每個比較**；日期時間多來自 target 自己附加的固定字串 | 整個輸入直接 `toml::parse`，取鍵 `dt1`、`dt2` 做 `<=` | LLM native 1 個到達（`dt1 = 1979-05-27T07:32:00Z`、`dt2 = ...T08:00:00Z`）；另 2 個 native 刻意涵蓋其他結果（日期不同、時間相同）；其餘 27 個全是 `parse_error` |
| lcms `cmsIT8GetPropertyDbl:1590`（需要屬性名稱存在於已解析的表） | 屬性名稱取自**同一份檔案內容的前綴**（名稱與檔案耦合，幾乎不可能對上） | 長度前綴的屬性名稱 ＋ CGATS 內容（兩者脫鉤） | 3 個 LLM native 全部到達（例如 `ORIGINATOR "llm-fuzzer"`）；libFuzzer 另變異出 1 個到達；其餘 26 個不到（17 個解析失敗、6 個屬性為 NULL 等） |

- 對照失敗的 `cmsIT8GetData:2865`（§8）：harness 仍把名稱視窗放在檔案內容上（固定 32 位元組，未脫鉤），native seed 又寫錯 IT8 語法（解析失敗），所以 baseline 不成立。
- 同一族問題：**運算元來自「解析內容」與「解碼輸入的那一層」的耦合**（FDP 排版、固定視窗切片、前綴複用）。

### 9.2 LLM 目前拿到的資訊（已查證：2865 seed generator 的 prompt）
- 有：fuzz target 全碼、標頭、原始碼、blocker 所在函式與前後視窗、謂詞描述、**執行期堆疊（只有函式名稱與行號，沒有任何參數值）**、CFG 呼叫鏈、呼叫點、觸發 seed 的原始預覽、推測的輸入格式。
- 沒有：任何動態**值**——`cSample` 內容或長度、`iField`、FDP 各次消耗的結果、兩個 date_time 的日期與時間、`GetProperty` 的回傳。
- 回饋（迭代後）：branch／blocked 命中次數與家族摘要，沒有「為何沒到」。

### 9.3 需要補的資訊與對應做法（提案，未實作）
| 資訊 | 能避免的失敗 | 做法 | 現有基礎 |
|---|---|---|---|
| ① 每個 native seed 在新 harness 上的結果：能否解析、有無到 branch／blocked、卡在哪個子條件 | 2865：5 個 native seed 全部解析失敗，卻要等到 SymCC 階段才被間接發現 | `eval_seed`，在 harness 生成後、進 fidelity／SymCC 前**立刻**對 native seed 跑，失敗就回給 LLM 修 | `_measure_seed_coverage`（約 0.04 秒） |
| ② 謂詞運算元的實際值 | 2865：`str2` 長度為 0；toml：日期不同或時間相同；1590：屬性是否存在 | `predicate_probe`（插樁取值或 GDB），輸出「要求 vs 觀察」 | 無 |
| ③ 輸入如何被解碼成參數（解碼軌跡） | toml 原 target：FDP 的 bool 閘門與消耗順序；2865：255 位元組邊界 | `input_layout_trace`：FDP 以 shim 標頭記錄每次 `Consume*`（位置、長度、回傳值）；切片式則在呼叫點印參數長度與前綴 | 無；GDB 執行期堆疊可擴充為帶參數值 |
| ④ 「必要條件」與觀察值的對照 | 讓 LLM 直接看到差在哪（例：需要日期相同，觀察到日期不同） | 把分類器已有的 `llm_required_condition` 與 ② 的值並列 | `llm_required_condition` 已存在於 blocker payload |
| ⑤ native seed 失敗後的 harness 重寫迴路 | 目前只有 `harness_seed_incompatible` 能觸發一次 replan | 把 ① 的失敗納入 replan 的回饋 | `run_input_dependent_solver` 的 replan 機制 |

- 建議順序：① →（同時做）② → ⑤ → ③。① 成本最低，且直接對應 2865 的失敗；③ 需要依 target 型態寫 shim，成本最高。

### 9.4 限制
- 成功只有 2 例、對照失敗 1 例（2865），其他失敗（toml 422、lcms 2827 等）的 harness 與 native seed 還沒逐一檢查。
- 「LLM 缺這些資訊所以失敗」是由 prompt 內容與實測結果推得，**沒有做補資訊後的對照實驗**（需要 LLM）。
- toml 的檢查程式是近似，沒有實際跑 SymCC 的 coverage binary。

## 10. 只驗證 Input Dependent 的本地重現方式（2026-11-15）

### 10.1 可行的層級（由便宜到昂貴）
| 層級 | 做什麼 | 需要 LLM／Docker | 現況 |
|---|---|---|---|
| L0 | 重建 seed generator／solver 的 prompt 上下文，逐段與封存比對（`scripts/replay_blocker_seed_generation.py --verify-only`） | 否／否 | 已驗證：lcms 2865 的 15 個上下文區段全部 `ok`、`PASSED`；**需先繞過工具的資料夾命名問題**（見 10.2） |
| L1 | 用封存的 harness 與 native seed，以相同邏輯在本地執行，判斷 seed 是否解析、是否滿足條件（§8、§9 的小程式） | 否／否 | 已驗證；程式在 scratchpad，未入 repo |
| L2 | 重播 SymCC 探索（`scripts/replay_symcc_exploration.py`） | 否／否 | H1 已用 11 個案例驗證 |
| L3 | 重跑 seed generator 階段（`--stage seedgen --run`） | 是／是 | 未執行 |
| L4 | 重跑整個 Dependent solver（`--stage solver --run`，可用 `--model` 覆寫） | 是／是 | 已確認 `--print` 能產出完整指令（含模型覆寫），未執行 |
| L5 | `run_blocker_once --prepare-artifacts`（重新 refresh 約 20 分鐘） | 是／是 | 動態驗證用，見 P0 |

### 10.2 發現的工具問題
- `replay_blocker_seed_generation.py --list` 對 10-18 之後的實驗全部顯示 `argv=N`（還原不出指令）。
- 原因：(1) 指令行（`Dispatching: ... input_dependent_solver.py ...`、`... seed_generator.py ...`）現在記在各 blocker 的 `logs/*_classifier.log`，不在頂層 `run.log`；(2) 工具以**資料夾名稱**對應 blocker，而新實驗的資料夾是短代號 `blocker_<行>_<hash>`，對不上。
- 以不改專案的 wrapper 驗證：讀取各 blocker 的 log，並改由 `blocker_metadata.json` 取得函式名與行號，之後 `--list` 全部變成 `argv=Y`，lcms 1030 的 4 個案例都可還原。
- 建議的專案修正（尚未做）：`discover_cases` 改讀 `blocker_metadata.json`，並把 `blockers/*/logs/*.log` 納入指令搜尋。

### 10.3 限制
- 重現的是**上下文與非 LLM 階段**；LLM 階段的結果無法逐位元重現（模型已換，`gemini-2.5-pro` 下架；輸出本來就非確定）。
- `blockers/` 在 `.gitignore`、`*.log` 走 LFS 且未上傳，這些重現只在產生實驗的機器上可行。
- 重播工具會在 `replays/`（已被 `.gitignore`）建立資料夾；這次產生了兩個。
- 若要在**不花 LLM** 的情況下回歸測試流程改動，需要「LLM 回應錄製／重播」機制（依 prompt 雜湊快取回應），專案目前沒有。

## 11. libtiff 24 小時流程（`20261115_133355_run_all_fuzzer`）中的 Dependent 結果（2026-11-16）

- 設定：libtiff、`gemini-3.1-pro-preview`（`global`）、`--blocker-max-iterations 2`、`run_fuzzers 86400`。
- 狀態：最後事件 11-16 06:07（約 16.5 小時），**沒有 `run_aborted`／`run_finished` 事件**，目前沒有程序在跑；fuzz 預算只用了 46889／86400 秒（54%），blocker session 4 次開始、3 次結束。
- 全部 blocker 嘗試 18 次（`blocker_pipeline_result`）：Independent 16 次（**11 成功**，更正：先前誤記為 10）、**Dependent 2 次（1 成功）**，合計 12 次成功。流程自己的覆蓋率重新驗證（`blocker_breakthrough_validation`）有 17 筆（最後一筆成功的 `Luv32fromLuv48:1287` 在中止前尚未驗證），其中 11 筆 `blocked_side_newly_reached`，Dependent 佔 1 筆。

| Dependent 嘗試 | 結果 | 證據 |
|---|---|---|
| `OJPEGPreDecode:721` | **成功**（`solved_by = llm_seed_generator`） | seed generator 第 1 輪 `no_branch_signal`／`format_mismatch_seed`；第 2 輪 `solved`：兩個 LLM 生成的 TIFF seed（`F01_ojpeg_separate_planes_base`、`F02_ojpeg_embedded_strips`）各自到達 blocked side 2 次；專案層級重新驗證 blocked 命中 0→4，branch 覆蓋 +29、line 覆蓋 +86。流程在 seed generator 就結束，**SymCC 沒有執行** |
| `_Fax3Close:1238` | 失敗（`symcc_generated_harness`） | probe：評估 200，走到 branch 138、blocked 0；新 harness 的 SymCC：評估 200，走到 branch 200、blocked 0（1 代）；沒有任何翻轉 |

- **這次 Dependent 沒有任何 SymCC 翻轉**；唯一成功仍來自 LLM（這次是 seed generator 直接解開，而不是 harness）。與 §5、§8、§9 的結論一致。
- 這次真實流程同時完成了 P0 的動態驗證：18 筆 `blocker_pipeline_result` 都含新欄位；`classification_seconds + solver_seconds` ≈ `classify_elapsed_seconds`（OJPEGPreDecode：595 + 840 ≈ 1437；_Fax3Close：122 + 1433 ≈ 1558）；`_Fax3Close` 的各階段耗時加總約 1420 秒 ≈ `solver_seconds`。
- 時間分布（_Fax3Close）：seed generator 262 s、原 target probe 464 s、harness 生成 139 s、preflight 101 s、libFuzzer 64 s、harness 上的 SymCC 390 s。其中兩次 SymCC 探索（854 s）佔 solver 時間約 60%，且皆無翻轉。

## 12. 更正與新證據：lcms `cmsIT8GetData:2865` 在新模型下一輪解開（2026-11-16）

### 12.1 新證據（動態驗證時得到）
- 以重播工具重跑整個 Dependent solver（同一份封存的 prompt 上下文，15 個區段與封存逐段一致；模型換成 `gemini-3.1-pro-preview`），**seed generator 在第 1 輪就解開**，約 5 分鐘：`solved_by = llm_seed_generator`、`terminal_reason = blocked_side_reached`。
- 7 個生成的 seed 全部到達 blocked side：
  - `F01_small_label_*`（4 個，175–176 位元組，**小於 255**）：欄位定義為 `SAMPLE_ID LABEL`，blocked 命中 1。
  - `F02_padded_comment_*`（3 個，260–261 位元組，欄位名 `MYCOL`／`RGB_R`／`CMYK_C`）：blocked 命中 2；這是 GT POC 的路線（名稱放在偏移 255）。
- 舊模型（`gemini-2.5-pro`）最好的 seed 欄位是 `SAMPLE_ID RGB_R RGB_G`，沒有 `LABEL`。

### 12.2 我先前分析的錯誤
- 我只分析了 fuzz target **直接呼叫** `cmsIT8GetData(hIT8, str1, str2)` 的路徑，並據此斷言「`str2` 一定要從第 255 位元組開始，輸入必須超過 255」，又推論「舊 LLM 失敗是因為 seed 都小於 255」。
- 實際上還有第二條路徑：fuzz target 也呼叫 `cmsIT8SetTableByLabel(hIT8, str1, str2, str3)`；原始碼（`cmscgats.c:2988`）在 `cField` 為空字串時**預設改成 `"LABEL"`**，再呼叫 `cmsIT8GetData(hIT8, cSet, "LABEL")`。所以只要表格有一個名為 `LABEL` 的欄位，輸入不到 255 位元組（`str2` 為空）也能到達 blocked side。而 prompt 裡的**執行期堆疊本來就顯示 blocker 是經由 `cmsIT8SetTableByLabel`（cmscgats.c:3002）呼叫的**。
- 因此舊模型失敗的主因**不是「長度閘門」**，而是沒有注意到 `SetTableByLabel` 的預設欄位名 `LABEL`（相關原始碼在 prompt 的上下文中，屬於推理未用上，不是缺資訊）。
- 我先前把失敗歸因於「序列長度」是錯的；先前實測的「LLM seed 長度 < 255、`str2` 長度為 0」本身是真的，但它不是失敗原因。

### 12.3 對其他結論的影響
- §9.3 的資訊需求：**②謂詞運算元取值仍成立，而且更直接**——若在 `cmscgats.c:2865` 取真實運算元，會看到 `cSample = "LABEL"`、可用欄位為 `{SAMPLE_ID, RGB_R, RGB_G}`，立刻指向「缺少 `LABEL` 欄位」；我先前挑錯呼叫路徑，正說明需要在**實際發生的路徑上**取值，而不是靠人讀程式推論。
- ③（解碼軌跡）的依據變弱：2865 的「255 邊界」並不是唯一瓶頸。
- §8.5 中「SymCC 不適合」的推論只對「直接呼叫路徑需要延長輸入」成立；`LABEL` 路線的結論我沒有重新評估。
- **模型更換會明顯改變結果**：同一份上下文，舊模型 3 次失敗、新模型 1 次成功（單次、非確定性，不能當成解開率）。比較跨模型的實驗結果時必須註明模型（O1 的 `code.model` 正好記錄這點）。

### 12.4 限制
- 只有一次重跑；沒有重複，無法估計新模型的解開率。
- 重播使用的是封存的 prompt 與目前的 coverage 建置，不是完整的 `run_all_fuzzer` 流程（沒有經過 `main.py`、selector、分類器）。

