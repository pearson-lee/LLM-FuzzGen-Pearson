# Research: 第一版的技術決定

**Date**: 2026-12-28 | **Spec**: [spec.md](./spec.md) | **Plan**: [plan.md](./plan.md)

使用者已於 2026-12-28 同意全部採用。標明「未驗證」或「推測值」的部分，仍要依小實驗的結果調整；調整前先告知使用者。
「已驗證」指在 2026-12-28 於雲端環境實際執行過；當時沒有 GCP 憑證、corpus 與 OSS-Fuzz build，所以沒有任何真實 LLM 或真實 blocker 的結果。

| # | 議題 | 決定 | 狀態 |
| --- | --- | --- | --- |
| D1 | 套件版本 | 整個專案升到 LangChain／LangGraph v1，舊版只做相容修正 | 已確認 |
| D2 | agent 建立與呼叫 | `create_agent` 加自訂停止規則；seed_probe 包成一個工具 | 已確認 |
| D3 | 模型與後端 | 新舊版用同一個 Flash 等級模型，確切型號由 S1 決定 | 已確認 |
| D4 | 記憶 | 只做單一 blocker 內的記憶，跨次只讀歷史紀錄 | 已確認 |
| D5 | local tools 或 MCP | local tools | 已確認 |
| D6 | 呼叫上限 | 主 agent 40 次，seed_probe 另計 | 已確認 |
| D7 | 停滯判斷 | 連續 3 次提交沒有進步就停 | 已確認 |
| D8 | 判定證據的檢查 | 引用工具結果編號，由程式核對 | 已確認 |
| D9 | 理由傳給現有 solver | 兩個 solver 各加一個選填參數 | 已確認 |
| D10 | 語意檢查 | 沿用現有規則，格式常數一項改為警告 | 已確認 |
| D11 | seed_probe 排序 | 先比路徑進度，再比分支數值差距 | 已確認；S2 顯示第二層少有作用，調整建議待使用者決定 |
| D12 | SymCC 介入時機 | 只由 seed_probe 在沒有進步時使用 | 已確認 |
| D13 | 中斷後接續 | 第一版不接續，清理後重來 | 已確認 |
| D14 | 觀察工具 | 本機 JSONL 紀錄，LangSmith 預設關閉 | 已確認 |
| D15 | prompt 與 skill | 規則放 system prompt，不做 skill 工具 | 已確認 |
| D16 | 預設版本 | 沒指定時用舊版 | 已確認 |

## D1 套件版本

**決定**：升到 LangChain 1.x、LangGraph 1.x。舊版只做相容修正，不改流程。

**理由**

- 總覽要求使用 v1（L122、L242）。`create_agent` 與它的 middleware 只在 v1 提供。
- 已驗證：以 langchain 1.7.1、langgraph 1.3.6 執行 `unitest/`，結果與現行版本相同，都是 218 通過、1 失敗、3 略過。失敗的都是 `test_oss_fuzz_build_defaults_supply_target_name_and_fuzzer_headers`，原因是環境缺少標頭檔。
- 已完成的相容修正，共五處（T005，2026-12-30）。前三處在規劃時已知，**後兩處是實作時才發現，原有的測試抓不到**：
  1. `prompts/prompt_generator.py` 的 `langchain.prompts` 改為 `langchain_core.prompts`
  2. `llm_interface/llm_client.py` 的 `langchain.schema` 改為 `langchain_core.messages`
  3. 新套件沒有 `HARM_CATEGORY_TOXICITY` 等 6 個舊分類，`gemini` 後端無法建立，所以移除
  4. 查詢工具出錯時，舊套件把錯誤交回模型，新套件預設中斷整次呼叫。改為明確指定 `handle_tool_errors=True`
  5. 回應帶有 thought signature 時，舊套件給文字，新套件給一包 dict，兩個後端都會發生。舊程式會把 dict 直接轉成字串，混進產生的程式碼，改為只取出文字
- 修正後在全新環境執行完整測試，結果見下方「T006 結果」。
- `vertexai` 後端可以建立，但 `ChatVertexAI` 已標示棄用，會在 langchain-google-vertexai 4.0 移除，所以要釘住 3.x。

**T006 結果**（2026-12-30，Python 3.13）：253 通過、1 失敗、3 略過。原有測試與升級前相同（218／1／3），其餘 35 項是新增的。相依套件沒有衝突，Python 3.11 也能安裝同一組版本（只解析，沒有執行測試）。`setup.sh` 接著安裝的 Fuzz Introspector 釘住的版本，也符合新套件的需求。

**S1 結果**（2026-12-30，實驗機，Python 3.11，`vertexai` 後端）：**以 `gemini-3.8-flash` 四項全部通過**（`llm-fuzzgen` 專案、`global`），新舊版可以共用同一個環境，不必分成兩個。

| 檢查 | 結果 | 輸入／輸出 token | 秒 |
| --- | --- | --- | --- |
| reachable | 通過，內容格式是 list | 7／88 | 3.15 |
| legacy_text | 通過 | 1252／14 | 7.58 |
| legacy_tool | 通過，工具呼叫 1 次 | 2596／35 | 23.29 |
| new_agent | 通過，工具呼叫 1 次 | 175／92 | 4.34 |

只各跑一次，是連線與格式的檢查，不代表 harness 品質。

先前以 `gemini-helium` 測試的經過：前兩次用設定檔中的專案，都在第一項 `reachable` 收到 `403 PERMISSION_DENIED`，原因是設定檔中的 GCP 專案沒有啟用計費；其餘三項（`legacy_text`、`legacy_tool`、`new_agent`）略過。

- 第三次改用 `llm-fuzzgen` 專案：執行 580 秒後因時限中止，輸出留在緩衝區而遺失，**不知道停在哪一項**。之後不經 LangChain 直接呼叫 API，8 次都是 `429 RESOURCE_EXHAUSTED`（見 D3）；舊版 client 會自動重試，推測是跑很久的原因。
- 重跑時要用 `python -u`，每項結果才會立即顯示。

**未驗證**：`gemini` 後端仍會送出 `HARM_CATEGORY_UNSPECIFIED`，API 是否接受也沒有驗證；預設的 `vertexai` 後端沒有這個設定。

**替代方案**

- 分成兩個 Python 環境：舊版完全不變，隔離最好；但要維護兩套環境，交接時還要跨環境呼叫。**S1 失敗時改用這個。**
- 留在 0.3：不影響舊版；但呼叫上限、清除舊輸出等都要自己寫，也違背總覽。

## D2 agent 的建立與呼叫

**決定**：主 agent 與 seed_probe 都用 `create_agent`。外層流程（判定、寫回、交接）是一般 Python 函式，不畫成 LangGraph 圖。

**理由**：外層只有「主 agent 結束後看結果分流」一個分支，用函式較容易測試。Reviewer、Park 等加入後，再改成圖也不影響工具。

**已驗證的行為**（用假模型）

| 行為 | 對設計的影響 |
| --- | --- |
| 判定工具可以退回，讓 agent 繼續；接受後由停止規則結束，模型不會再被呼叫 | FR-008、FR-009 可行 |
| `ModelCallLimitMiddleware` 達到上限會正常結束 | FR-004 可行；結束時要由程式記為未解開 |
| 同一輪的多個工具會**同時執行** | build 類工具一定要加鎖（FR-015） |
| 工具丟出例外會讓整個 agent 中止 | 工具一律回傳錯誤內容，不丟例外（User Story 3） |
| 模型只回文字、不呼叫工具時，agent 會直接結束 | 要提醒它繼續，連續 2 次才結束 |

seed_probe 包成一個工具：主 agent 給目標與線索，它回傳摘要與最好的幾個輸入。兩者不共用對話，避免主 agent 的 context 變大。

**替代方案**：自己用 `StateGraph` 寫迴圈，控制最細但要重寫 v1 已有的功能；多 agent 對話，總覽已排除（L129–132）。

**命名**：程式中用 `main_agent` 與 `seed_probe`。總覽提到主 agent 像 controller（L235），但流程控制在程式碼，不在 agent。

## D3 模型與後端

**決定**：新舊版使用相同模型與設定，等級維持 Flash（總覽 L151）。新程式用 `ChatGoogleGenerativeAI` 連 Vertex AI。

**注意**

- 原本的預設是 `gemini-2.5-flash`，而歷史 353 筆用的是 `gemini-2.5-pro`。24 個案例的舊版會重跑，所以比較仍然公平，但**不能拿來和 158/353 直接比**。
- Google 的文件把 2.5 系列在 Vertex AI 的停用日期列為「不早於 2026-10-16」，這個日期已經過了。2.5 沒有用 S1 測試，直接換掉。
  [Model versions and lifecycle](https://docs.cloud.google.com/vertex-ai/generative-ai/docs/learn/model-versions)
- 換型號時，`thinking_budget` 等參數可能也要調整。

**S1 可用型號：`gemini-3.8-flash`**（2026-12-30，`llm-fuzzgen` 專案、`global`，四項通過，數據見 D1）。使用者 2026-12-30 決定三項預設值都改成這個組合，寫在 `config/config.yaml`；各指令的 `--model` 預設也改為讀這個設定，不再各自寫死。`us-central1` 沒有測試。

**候選型號 `gemini-helium`**（使用者 2026-12-30 指定，**已嘗試呼叫，尚未得到模型回應**）

- S1 結果（2026-12-30，`VERTEXAI_LOCATION=global`，兩次）：因專案未啟用計費而被拒絕（403），沒有 token 用量。**可行性仍未知**：啟用計費或改用其他專案後要重跑 S1。
- 改用 `llm-fuzzgen` 專案後（同日，`global`）：沒有再出現計費錯誤；`countTokens` 回 200，表示這個專案在 `global` 找得到這個型號。但 `generateContent` 直接呼叫 8 次（數分鐘內）都是 429，**目前無法使用**。是暫時流量限制，還是專案沒有這個型號的額度，**未驗證**（Cloud Quotas API 未啟用，查不到額度）。
- 2026-12-18 正式推出，型號 ID 是 `gemini-helium`，名稱沒有版本數字（[Google：What's new in Gemini Helium](https://aistudio.google.com/docs/whats-new-gemini-helium)）。以下由搜尋結果得知，沒有讀到原頁全文。
- Vertex AI：Google 的說明是提供給「通過驗證的企業客戶、特定區域」（[release notes](https://docs.cloud.google.com/gemini-enterprise-agent-platform/release-notes)）；第三方資料指出只有 `global` 與 `us`。目前設定的 `us-central1` 可能不能用，要改設 `VERTEXAI_LOCATION=global`。
- Gemini 4 系列會忽略 `temperature`，目前各階段的溫度設定會失效；新舊版都受影響，比較仍然公平。
- `thinking_budget` 已棄用，會換算成最接近的等級並提出警告；預設等級是 high，費用可能較高。
- langchain-google-genai 4.4.4 與 4.6.1 都靠名稱中的數字判斷新舊款，認不出 `gemini-helium`。工具呼叫是否受影響，由 S1 的 `legacy_tool` 與 `new_agent` 確認。
- `gemini-2.5-flash`：Google 文件列出的停用日期已過（2026-10-16 或 10-20，兩處不一致）。4.6.1 的原始碼註解寫著，2026-12-01 起改由 `gemini-3.5-flash-lite` 回應。所以舊型號即使還能呼叫，也可能不是原本的模型。

**替代方案**：沿用 Pro，和歷史較接近，但費用較高，也和總覽不同。

## D4 記憶

**決定**

| 記憶 | 內容 | 作法 |
| --- | --- | --- |
| 對話歷史 | 同一個 blocker 的訊息與工具結果 | `create_agent` 內建 |
| 筆記 | 計畫、已排除的方向、目前最佳候選 | `case_notes` 工具，存在 agent 狀態中 |
| 清除舊輸出 | 太舊的工具輸出換成編號，需要時再查 | `ContextEditingMiddleware`；編號對應的完整內容留在本機 |
| checkpoint | 每一步的狀態 | `SqliteSaver`，`thread_id` 為 run 加 blocker |
| 過去的紀錄 | 同一個函式或檔案的求解紀錄 | `lessons` 只讀 `blocker_attempts.jsonl` |

第一版不做自動摘要（會多花 LLM 呼叫，也可能漏掉細節），也不做跨次的長期記憶（FR-029）。

**理由**：判定需要引用工具結果（D8），所以原始結果一定要保留，不能只留摘要。

**token 用量**（使用者 2026-12-30 決定）：不採用總覽 L90 的 8k tokens 上限。用量仍受這些限制：呼叫次數（D6）、單一工具輸出的長度、清除舊輸出。
記錄每次呼叫的 token，需要時用指令查看。用量異常時由人判斷，不會自動停止。

**未驗證**：清除舊輸出的門檻。先記錄每次呼叫的 token，再依 S3 的結果設定。

## D5 local tools 或 MCP

**決定**：local tools。每個工具分兩層：純 Python 函式，加一層很薄的 agent 包裝。

**理由**：總覽寫「暫時用 local tools 即可」（L137）。純函式可以單獨執行（FR-012），之後要改 MCP 只需換包裝。
權限分開（FR-013）由「每個角色拿到哪些工具」控制，不需要獨立行程。

**替代方案**：三個 MCP server，可以單獨重啟，但多了行程管理，而第一版還不需要。總覽的實作順序把它排在第 3 步（L224），與 L137 不一致，以較簡單的為準。

## D6 呼叫上限

**決定**：主 agent 最多 40 次 LLM 呼叫，取總覽範圍（24～40）的上限。seed_probe 另計：每次最多 5 輪、每輪 64 個輸入（總覽 L81）、每輪最多 2 次 LLM 呼叫；每個 blocker 最多呼叫 2 次。

**理由**：第一版要知道多輪有沒有用。先放寬並記錄第幾次翻轉，再用數據收緊；一開始就訂 24 次會看不到後段的效果。

**推測值**：「每輪 2 次」與「每個 blocker 2 次」沒有依據，S3 後調整。不設總時間上限，只設各工具的逾時。

## D7 停滯判斷

**決定**：連續 3 次提交候選都沒有進步就停止。「進步」依序比較：通過到第幾項檢查 → 走到 blocker 前哪一步 → blocked side 次數。

**理由**

- 現有 independent solver 已用同樣的次數（`BLOCKER_NO_GROWTH_STOP_THRESHOLD: 3`），新舊版一致。
- 由程式比較，不靠 agent 自己說有沒有進展。
- 只看提交，不看查資料；一直查資料不提交時，由呼叫上限處理。

**替代方案**：比較錯誤訊息是否相同，容易因為行號不同而誤判；讓 LLM 判斷，多花呼叫，也不可靠。

## D8 判定證據的檢查

**決定**：每個工具結果都有編號（例如 `E12`），並記錄來自哪一份 harness。判定時要列出編號，程式檢查：

1. 編號存在，而且是執行結果，不是讀程式碼的結果
2. 來自原本的 harness（FR-032）
3. 有填分支條件的值從哪裡來

一開始就提供的命中次數**不算**證據，否則每個判定都會自動通過。

**限制**：只能確認「有證據」，不能確認「推論正確」。正確率在 24 個案例的結果中人工檢視。

## D9 判定理由傳給現有 solver

**決定**：dependent 與 independent solver 各加一個選填參數 `--agent-evidence-file`。有給時，把理由附加在 prompt 最後；沒給時，prompt 必須和現在完全相同，由測試保證。

**理由**：符合憲章第二項，也解決總覽 L14 的資訊遺失。

**影響比較**：現有 solver 在新版中會多看到理由，表現可能和舊版不同。這是新版的一部分，紀錄中會標明有沒有附上。

**替代方案**：不傳，只留在紀錄，完全不動舊程式，但資訊仍然遺失；塞進既有的參數，不用加參數，但會混淆原本的內容。

## D10 語意檢查

**決定**：沿用 `validate_harness_semantics`，但「改變格式常數」只提出警告，不擋下。

**理由**

- 這個函式是為 SymCC harness 寫的，目的是保持和原本相同；independent 路線目前沒有使用。主 agent 的工作卻是**改變** harness。
- 已驗證：用 repo 中的歷史 harness 檢查，158 個成功中能配對的有 143 個，被擋下 3 個，全部是格式常數這一項。
- 少掉一項後不會誤擋這 143 個；但「丟掉所有 SUT 呼叫」這一項需要執行時的呼叫路徑，這次**沒有驗證**。

**缺口**：現有規則抓不到作弊，例如直接設定內部狀態。總覽把這交給 Reviewer，第一版沒有，所以寫回的 harness 都要保留（FR-020），24 個案例的成功逐一人工檢視。

## D11 seed_probe 的排序

**決定**：分兩層比較，先做 S2 再定案。

1. **路徑進度**：沿著呼叫路徑走到第幾個檢查點，以及分支行有沒有執行
2. **分支數值差距**：都到達分支行時，用 `gdb_eval` 讀實際值，比較和目標值的差距

**理由**：blocker 的定義是「分支行已經有輸入走到」，所以只看路徑時，很多輸入會並列最前面，必須有第二層才分得出高下。

讀不到值時退回只看路徑，再以新增覆蓋排序。

**S2 結果**（2026-12-30，實驗機，`scripts/spikes/s2_build_and_replay.py`）：每個專案取過去 blocker 最多的 3 個 harness，每個 harness 從 corpus 抽 64 個輸入。

| 專案 | blocker | 至少 2 個輸入到達 | 有可讀取的運算元 | 標準 build 全部讀得到 | `-g -O0` build 全部讀得到 | 運算元是數字 | 數字在輸入間有差異 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| cjson | 21 | 21 | 19 | 0 | 19 | 2 | 1 |
| lcms | 12 | 11 | 10 | 0 | 10 | 1 | 0 |
| libtiff | 16 | 16 | 11 | 0 | 11 | 7 | 2 |
| tomlplusplus | 9 | 7 | 5 | 2 | 5 | 2 | 0 |
| 合計 | 58 | 55 | 45 | 2 | 45 | 12 | 3 |

- 執行很快：64 個輸入逐一執行 1.3～4.3 秒，產生每個輸入的 coverage 再加 0.1～1.0 秒（8 個同時）。`gdb` 每個輸入約 0.4～1.1 秒。
- 只看「有沒有到達分支行」分不出高下：58 個中有 55 個至少 2 個輸入同時到達。
- `gdb_eval` 需要另做帶 `-g -O0` 的 build。OSS-Fuzz 標準的 `-O1 -gline-tables-only` 沒有變數資訊。
- 數值差距只在 45 個中的 3 個有差異。多數分支是在檢查指標是否為空，位址的差距沒有意義。
- 不能在同一個容器同時執行多個輸入：很多 harness 寫入固定的 `/tmp` 路徑（libtiff 69／70、lcms 62／121、tomlplusplus 40／51、cjson 0／55）。同時執行時，libtiff 有一個輸入停住 11 分鐘，`timeout` 的一般終止訊號無效；改成逐一執行並用 KILL 後沒有再發生。推測是互相覆寫檔案後當掉，沒有單獨重現。

**限制**：每個分支最多只讀 5 個輸入；只驗證讀得到，沒有核對值是否正確；函式呼叫、`*ptr` 與位元運算的條件沒有讀；列舉值不算數字；樣本來自 blocker 最多的 harness，不是隨機抽樣。沒有量測「到達前走到第幾個檢查點」。

**調整建議（待使用者決定）**：保留數值差距，但只在運算元是數字時使用；其餘改用新增覆蓋排序。`gdb_eval` 仍有價值，用來告訴 agent 實際的值，而不是用來排序。

**替代方案**：在編譯時加入距離計算，最準，但要改 build 方式，不在範圍內；只看總覆蓋率，便宜，但和 blocker 沒有直接關係。

**encoder／decoder**（總覽 L232）：第一版由 LLM 寫產生器程式，不另外設計轉換格式。

## D12 SymCC 介入時機

**決定**：只有 seed_probe 能用，而且同時符合以下條件：

- 專案在現有的允許清單中（`_SYMCC_LIBRARY_PROJECTS`，7 個專案，不含 tomlplusplus）
- 已有輸入能走到分支行
- 條件是數值或 magic 比對
- 已試過一輪但沒有進步

**理由**：依總覽 L180、L237–239。判定輸入相關後，現有的 dependent solver 也會用 SymCC，所以這裡不必積極使用。

## D13 中斷後接續

**決定**：第一版不從中斷處接續。中斷時清理候選並記為中斷，下次重新開始。

**理由**：已驗證 checkpoint 可以接續，但中斷時正在執行的工具會**重跑一次**。build 目錄已經清掉，接續後的狀態不可靠。checkpoint 仍保留，用來除錯。

程式被強制結束時來不及清理，所以候選要先登記再建立；下次啟動時，依登記清掉殘留。

## D14 觀察工具

**決定**：每個 blocker 寫一份本機 JSONL，記錄每次 LLM 呼叫、工具、token 與耗時。LangSmith 預設關閉，想用時自行設定環境變數。

**理由**：LangSmith 會把 prompt 與程式碼送到外部服務，應由使用者決定。論文也需要可以留存的原始紀錄。

舊版的 token 也要記錄（FR-023）：在 `LLMClient` 加一個記錄點，只在指定輸出位置時才寫檔，不影響回應。

## D15 prompt 與 skill

**決定**：固定規則（權限、停止條件、判定格式）放在 system prompt，不做讓 agent 自行讀取的 skill 工具。

**理由**：第一版已有 25 個工具。先從紀錄看出常卡在哪裡，再決定哪些經驗值得寫成 skill。

## D16 預設版本

**決定**：沒有指定時使用舊版，既有的實驗指令不受影響。

## 小實驗（spike）

依憲章第五項，討論無法回答的問題先做小實驗。**S1、S3 會呼叫真實 LLM，執行前要取得同意。**

| # | 要回答的問題 | 需要 | 會影響 |
| --- | --- | --- | --- |
| S1 | 新套件能不能呼叫 Vertex AI？哪個 Flash 型號可用？工具呼叫與 token 紀錄正不正常？ | GCP 憑證，每個型號約 6 次短呼叫；呼叫失敗時舊版會自動重試，次數會增加 | D1、D3 |
| S2 | 批次執行輸入多快？路徑與數值能不能分出高下？每個候選的 build 要多久？ | 實驗機的 OSS-Fuzz build 與 corpus，不用 LLM | D6、D11 |
| S3 | 只用少數工具的主 agent，能不能在 1 個 blocker 上完整跑完？ | 以上兩者 | D4、D6、D7 |

## 仍未解決

- 每個候選要做兩次專案 build（執行檢查與 coverage 各一次），而且會連同既有的 harness 一起編譯。S2 確認**時間主要花在 build，不是執行輸入**。改一個 harness 後重新 build 的秒數（address＋coverage，各量一次，編譯快取已有內容）：

  | 專案 | 全部 harness | 只留 3 個 |
  | --- | --- | --- |
  | cjson（55 個） | 20.4＋16.4＝36.8 | 10.0＋7.8＝17.8 |
  | lcms（121 個） | 40.7＋34.3＝75.0 | 13.6＋11.7＝25.3 |
  | libtiff（70 個） | 80.4＋72.1＝152.5 | 57.3＋51.5＝108.8 |
  | tomlplusplus（51 個） | 18.2＋18.9＝37.1 | 5.3＋5.5＝10.8 |

  第一次 build（快取沒有內容）每種 47～393 秒。只編必要的 harness 可省 29～71%，libtiff 省最少，因為函式庫本身每次都重編。**要不要這樣做待使用者決定**。帶 `-g -O0` 的 build 另需 11～65 秒，但函式庫不變時不必每個候選都做（後半句未驗證）。
- `def_use` 要用哪種分析方式：先做函式內的分析，追不到就回報「不確定」。準確度未驗證。
- 24 個案例能否還原：harness 檔名帶有時間，可以依時間篩選；實驗機目前只保留 cjson、lcms、libtiff、tomlplusplus 四個專案的 corpus。
