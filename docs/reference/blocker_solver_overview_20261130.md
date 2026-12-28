# Blocker Solver 架構改版總覽

2026年11月30日 · @Pearson

## 改變主軸

**先判斷值不值得解、先試便宜的方法，再讓一個能多輪試錯的 agent 去改 harness**

現在的問題：

- **成功幾乎都來自改 harness**：158 個成功裡有 157 個是 harness 改動，但流程沒有以 harness 為中心設計。
- **預算花在解不開的 blocker 上**：Dependent 路線 74 次只成功 6 次；libpcap 沒解開的 9 個裡，有 8 個本來就不是靠生成能解的。
- **失敗的 blocker ？**：目前雖有有降分數處理 ，但下一輪 Selector 可能又選中它，從頭再跑一遍。
- **資訊在步驟之間遺失**：分類器的分析理由沒有傳給 solver，solver 每次都要重新理解。
- **流程太死、迭代太少**：每次呼叫塞進大量 context（截斷後最多約 10 萬字元），而且最多只能試 3 輪 × 4 次編譯。

改Agent想達成的四件事：

1. 進場前先篩選，解不開的不要花錢。
2. 動 harness 之前，可能先用最小試試看只改輸入能不能解。
   1. 最小成本應是用幾種條件有沒有滿足來決定要不要先試seed probe agent
   2. Harness階段若經過skill的agent臨時判定目前harness可以嘗試seed probe再轉去做
3. 用一個 agent 負責「分析＋改 harness」，看著回饋多輪修正。
4. 每個 blocker 都有明確結局，解不開的記下來先前原因（可能結合那些原因重做（future work）

## 改動範圍

只改 Selector 選完之後的部分，fuzzing 完全不動。

- **不變**：fuzzing loop、FI refresh、Selector、解 blocker 時暫停 fuzzing、build 方式和輸出目錄。
- **改掉**：原本的 triage → classify → dependent／independent 兩條路，換成下面的新流程。
- **一次處理一個 blocker**：因為 build 目錄是共用的。
- **成功後怎麼寫回不變**：harness 一樣用 `save_named_target`，seed 一樣寫進原 target 的 corpus。

## 整體流程

*Diagram: 先篩、先試輸入，再讓 agent 改 harness (blocker session 流程 · 七個階段，三種結果)*

+ Selector（不變） · 選出 Top-K blocker (沿用既有)
+ Gate · 規則＋1 次 LLM · 判斷值不值得解、走哪條路 (新增程式碼（非 agent）)
+ SeedPrecheck · 改 harness 前先看 · 只改輸入能不能解 (新增程式碼（非 agent）)
+ Solver（主 agent） · 分析＋改 harness · 看回饋多輪修正
+ seed\_probe（子 agent） · 寫程式批次產生輸入 · 挑最接近的繼續改
+ Verifier（程式碼） · build＋coverage 判定 · 失敗原因回給 Solver (新增程式碼（非 agent）)
+ Reviewer（獨立 agent） · 看不到 Solver 對話 · 審查作弊與不可解主張
+ 每個 blocker 一定落在其中一個
  + Promote · 沿用既有寫回 (沿用既有)
  + Park · 條件變了再喚醒 (新增程式碼（非 agent）)
  + Archive · 確認解不開，不再試 (新增程式碼（非 agent）)
+ Selector（不變） → Gate
+ Gate → SeedPrecheck
+ SeedPrecheck → Solver（主 agent）: skip
+ SeedPrecheck → seed\_probe（子 agent）: probe / micro\_probe
+ Solver（主 agent） ↔ seed\_probe（子 agent）
+ Solver（主 agent） ↔ Verifier（程式碼）
+ seed\_probe（子 agent） → Verifier（程式碼）: solved
+ Verifier（程式碼） → Reviewer（獨立 agent）: pass
+ Solver（主 agent） → Reviewer（獨立 agent）: 不可解主張
+ Reviewer（獨立 agent） → 每個 blocker 一定落在其中一個 (in line with Promote): 審查結果
+ Verifier（程式碼） → 每個 blocker 一定落在其中一個 (in line with Park): seed 通過

Selector 選完後依序經過七個階段，每個 blocker 最後一定是 Promote、Park、Archive 其中之一。Gate 擋下的會直接進 Park 或 Archive；Solver 預算用完或卡住時進 Park。

## 每個階段做什麼

**1. Gate（規則＋1 次 LLM 呼叫，非 agent）**

- 做什麼：先用規則擋掉「已經翻轉」「生成骨架」「資源不足」這類；再用一次 LLM 判斷 blocker 類型、該走哪條路、控制它的值可能是什麼。
  - 生成骨架、資源不足即為現有的global\_blocker\_selector.py內兩大判定規則
    - 骨架：blocker 那一行如果出現 `yyerrstatus`、`yyerrlab`、`yyerrlab1`、`yy_fill_buffer`、`YY_CURRENT_BUFFER` 這類變數就算。這些變數只會出現在工具自動產生的 parser 裡。
    - 資源：被擋住那一側的程式碼出現 `ENOMEM`、`out of memory`、`cannot allocate memory`、`allocation failed` 等字樣；
- 為什麼：不先篩，預算大多花在解不開的 blocker 上。原本 triage 和 classifier 兩段合成一次，判斷理由也會一路帶給後面。
- 拿不準時一律放行，不會誤殺可解的 blocker。

**2. SeedPrecheck（程式碼，不花 LLM，基本上只是gate 的判定做決定）**

- 做什麼：第一次改 harness 之前，先判斷「只改輸入」有沒有機會解。
- 三種決定：
  - **skip**：只改輸入不可能解，直接交給 Solver 改 harness。
  - **micro\_probe**：不確定，先花一點點試（1 輪、最多 16 個輸入）；有進展就升級成 probe。
  - **probe**：有證據顯示改輸入有機會，完整試一輪（最多 5 輪、每輪最多 64 個輸入）。
- 需要 probe 時，流程直接呼叫 seed\_probe：翻轉了就送 Verifier，沒翻轉就把結果交給 Solver。
- 為什麼：改 harness 要 build，慢且可能破壞語意；改輸入雖然實際可達成案例少 但可花一點時間先是，不夠再送主agent

**3. Solver（主 agent）**

- 做什麼：同一個 agent 負責分析 blocker 和改 harness，改完交給 Verifier，看回饋再修正，且在agent自行判定目前階段是否可送seed\_probe。
- Tools : Fuzz - Intel, build
- 為什麼：成功幾乎都來自 harness；分析和動手在同一個 agent，資訊不會在交接時丟失。
- 一開始只給精簡的資料（8k tokens 以內），其他要用工具自己查；可以多輪試錯（最多 24～40 次呼叫），卡住沒進展就停(but how?)。

**4. seed\_probe（子 agent）**

- 做什麼：LLM 寫程式批次產生輸入，**依照「走到 blocker 前哪一步」排序**，挑最接近的繼續改。
  - **(12/1) 一定得設計，走到blocker的實作細節要用哪種方法**
- Tools : Fuzz exec
- Precheck 可以呼叫它，Solver 在分析中或改完 harness 後也可以呼叫。
- 為什麼：取代原本固定的兩種 seed 模板，讓搜尋有方向，不是盲試。

**5. Verifier（程式碼）**

- 做什麼：build 檢查 → 語意檢查 → 執行健全性 → coverage 確認分支真的翻轉。
- 目前就能達成跟對接
- 為什麼：成功與否只能由 coverage 判定，不信 LLM 自己說成功。失敗原因會回傳給 Solver。

**6. （優先低先不思考可性度 主要是提供判段給7. 結果）Reviewer（ ＲＣＡ）（獨立 agent）**

- 做什麼：在看不到 Solver 對話的情況下，審查 harness 有沒有作弊（例如直接設定內部狀態），以及「確認解不開」的主張是否可信。
- Tools : Fuzz intel
- 為什麼：避免 Solver 自己幫自己背書；歸檔後就不再嘗試，所以要多一道確認。

**7. 結果：Promote／Park／Archive**

- **Promote**：成功，用既有方式寫回。
- **Park**：現在解不開，或預算用完；之後條件變了（例如 fuzzing 走得更近）再喚醒，最多 2 次。
  - **寫成經驗回饋給下一次執行主agent**
- **Archive**：確認解不開，不再嘗試。
- 為什麼：每個 blocker 一定有結局，不會每輪重做。

## 技術選型與理由

**外層流程：LangGraph v1 or newer version**

- 已經在用 LangGraph，升級就好，不用換框架。
- 上面的分支和迴圈可以直接寫成一張圖，流程由程式碼控制，不交給 LLM 決定。
- blocker session 跑很久，中斷後可以從 checkpoint（SQLite）接著跑。
- 內建 agent 的呼叫上限、清除舊工具輸出、自動摘要，不用自己寫。

**Agent 架構：一個主 agent，不做多 agent 對話**

- 主 agent 只有 Solver；seed\_probe 是它的子 agent，Reviewer 只在需要時獨立叫一下。
- 從 patching 架構的研究看，固定流程太僵硬；多 agent 也不保證比單一 agent 好，token 卻多 1～2 個數量級。單一 agent 是中間點。
- 判定、寫回、預算都由程式碼做，agent 只能提議。

**工具層：Native tools or MCP?，分成三個 server**

- 目前：暫時用local tools即可
- 若用 MCP：工具跑在獨立行程，可以重啟、設逾時；也可以單獨測試每個工具。
  - 但不確定會有什麼side affect
- 分成三個，依據是「會不會改東西、要不要長時間持有資源、給誰用」：
  - **fuzz-intel**：只讀，隨時可重啟，什麼角色都能用。
  - **fuzz-exec**：整個 session 持有同一個 OSS-Fuzz container，會執行 LLM 寫的程式。
  - **fuzz-build**：會寫檔、會覆蓋 build 目錄，必須一次一個。
- 分開的好處：
  - 權限由連線決定：Reviewer 只連 fuzz-intel，結構上就不可能改東西。
  - container 掛掉只要重啟 fuzz-exec，不影響讀程式碼。
  - 每個 agent 只載入需要的工具，省 token。

**模型**

- Solver、seed\_probe、Reviewer 維持現行的 Gemini Flash 等級。

## 工具一覽

大部分工具是把現有函式包裝起來，標「新」的才需要新寫。

**fuzz-intel（只讀）— 給 Solver、Reviewer、Precheck 用**

| 工具 | 用途 | 對應現有函式 |
| --- | --- | --- |
| `search_function` | 用名稱找函式定義在哪裡 | `tools.py::search_function` |
| `read_source` | 讀指定行範圍，取代整個檔案塞進 prompt | `tools.py::project_source_code` |
| `xref` | 找誰呼叫它、它呼叫誰，判斷 harness 從哪裡能到 blocker | `tools.py::function_cross_references` |
| `line_coverage` | 某一行被執行幾次，找出「最後到達點」 | `get_line_coverage_report`、`get_line_execution_count` |
| `branch_status`（新） | 分支兩邊各被走了幾次，判斷有沒有翻轉 | `llvm-cov show -show-branches` |
| `def_use`（新） | 找控制分支的值是誰設定的，Precheck 判斷 skip 靠它 | introspector／clang AST |
| `callpath` | 執行時的呼叫路徑，用來定出「走到哪一步」的檢查點 | `run_gdb`、`extract_runtime_segment_between_functions` |
| `symbol_evidence` | 符號的定義、使用處、相關巨集 | `collect_symbol_evidence` |
| `harness_examples` | 專案中其他 harness 怎麼呼叫同一個 API，當改 harness 的參考 | 從 `collect_prompt_context` 拆出 |

**fuzz-exec（有狀態）— 給 seed\_probe、Verifier、Precheck 用**

| 工具 | 用途 | 對應現有函式 |
| --- | --- | --- |
| `run_inputs` | 一次跑一批輸入，回傳每個輸入走到哪一步、有沒有翻轉 | `run_in_existing_ossfuzz_container`＋`evaluate_seed_with_coverage_in_ossfuzz` |
| `exec_python`（新） | 在 container 裡執行 LLM 寫的產生器程式，不再在 host 上跑 | 取代 `validate_generator` |
| `baseline_seeds` | 從 corpus 找最接近 blocker 的 seed 當起點 | `find_matching_seeds` |
| `gdb_eval` | 在控制分支的那一行讀實際的值 | `run_gdb` |
| `focused_fuzz` | 用 probe 找到的最好輸入當語料，短時間 fuzz（最多 120 秒） | `run_fuzzer -max_total_time` |
| `symcc_explore` | 只在數值或 magic 比對類、且 library 用 SymCC 編譯時開放 | `symcc_blocker_solver.py` |

**fuzz-build（寫入）— 給 Solver、Verifier 用**

| 工具 | 用途 | 對應現有函式 |
| --- | --- | --- |
| `write_harness`（新） | 寫入候選 harness，只能寫允許的路徑 | — |
| `build_candidate` | build 候選 target，跑 frontend／native 檢查，回傳整理過的錯誤 | `generate_and_build_target`、`run_harness_frontend_gate`、`run_harness_native_build_gate` |
| `check_candidate` | 檢查語意規則與執行健全性 | `validate_harness_semantics`、`validate_target_runtime_sanity` |
| `evaluate_candidate` | 跑 coverage 看 blocker 有沒有翻轉 | `evaluate_target_with_coverage` |

**內部工具（不走 MCP）— 給 Solver 用**

| 工具 | 用途 |
| --- | --- |
| `case_notes` | 記計畫和筆記，不佔 context |
| `budget_status` | 看剩下多少預算 |
| `submit_candidate` | 把 harness 交給 Verifier |
| `submit_infeasibility_claim` | 提出「解不開」，交給 Reviewer 審查 |
| `lessons` | 讀同一個函式／檔案以前留下的經驗 |
| `seed_probe` | 叫子 agent 去試輸入 |

寫回（`save_named_target`、寫入 corpus）不開放給任何 agent，只有流程最後一步會執行。

## (沒想過 先跳）成本如何維持？

總預算不增加，只是把錢從解不開的 blocker 移到有機會的 blocker。

- **先量現況**：目前程式沒有記錄 token，第一步先補上，量出現行每個 blocker 平均花多少。
- **總預算** = 現行平均 × blocker 數。
- **省下來的地方**：
  - Gate 擋下的 blocker 只花一次呼叫。
  - Park／Archive 過的不再從頭重做。
  - 每次呼叫的 context 從約 10 萬字元降到 8k tokens 以內。
  - SymCC 只在適合的時候才跑。
- **花出去的地方**：把省下的預算給最有價值的 blocker 多跑幾輪。
- **驗收標準**：token 不超過現行的 1.1 倍、時間不增加、成功數不低於現行的 158/353。

## 實作順序

每一步都可以單獨和現行版本比較。

1. **量基準**：加上 token 與各步驟耗時的記錄。
2. **Gate＋Park／Archive**：先把解不開的擋下來、不再重做。
3. **三個 MCP server**：先包裝現有函式，再加新工具。
4. **LangGraph 骨架**：先接回現有 solver，確認行為和現在一樣。
5. **Solver 主 agent**：取代現有 independent／dependent 的生成部分。
6. **SeedPrecheck＋seed\_probe＋Reviewer**。
7. **SymCC 改成條件式工具**。

**Still in disscussion:**

1. Seed generator 改為 Seed encoder/decoder 在probe agent該如何運作
2. symcc何時入
3. 兩大主 子 Agent如何交互
   1. 命名問題 主的話聽器來很像controller 前提是主agent貢獻要最大
   2. 什麼時候送主agent 送seed\_probe 可能判斷條件如下:
      1. 數值範圍、長度、位移、checksum 之類的
      2. branch 有打到、blocked side 是 0
      3. 專案在 symcc\_library 的 allowlist 裡（who knows?)，也就是函式庫本身有插樁。
      4. 沒有太多 FDP 或 STL 包裝
4. Agent 及其memory 種類 跟記得重點是什麼
   1. langchain 全家桶 但注意使用v1後寫法
   2. ChatGoogleGenerativeAI 可以把 Gemini 包裝成 LangChain 的 Chat Model
   3. memory用處
      1. **做Conversation-based Memory for solver agent ReAct**\
**LangGraph Checkpointer, LangGraph :**
         1. MessagesState：維護 Agent 的對話歷史
         2. Checkpointer：持久化 Graph State。
         3. thread\_id：識別並恢復特定 Blocker 的執行某脈絡過程
   4. 先寫小型tools的Solver 驗證
   5. 引入langsmith observability可以實際調用狀況   不單純靠落落長log
   6. agent skill規範流程 ->langchain做法似乎是
      1. 將每次階段的固定限制寫在每次呼叫的prompt
      2. 對於工具使用指引或是 遇到問題時建議的解決方法 寫tool 讓Solver 可以根據目前遇到的問題，自行決定是否讀取某個 Skill
5. 目前沒想到：
   1. park 之後如何回饋給solver agent
   2. 分層架構的queue要如何處理（in detail)
