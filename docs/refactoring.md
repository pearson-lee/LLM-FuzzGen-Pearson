# Refactoring

從已完成的程式**回頭看**，累積改善機會。這裡是候選清單，不是待辦；決定要做時才在 [tasks.md](tasks.md) 開 task。

- 現在只有舊程式的觀察，因為新架構還沒有程式碼。每完成一輪就補上新架構的觀察
- 舊 solver 是對照組，**預設不修**（R3）。它的問題主要用來提醒新架構不要重蹈覆轍
- 行號以 commit `453c000` 為準

**處理時機**：`新版避免`＝不改舊程式，新架構別這樣寫；`順手修`＝動到附近時一起改；`刪舊版時`＝第 5 輪隨舊版消失；`需要決定`＝可能影響對照組或行為。

## 會影響正確性或成本

| 編號 | 觀察 | 影響 | 處理時機 |
| --- | --- | --- | --- |
| RF-01 | `llm_error`、`pipeline_error` 可重試但沒有次數上限（`main.py:1022`、`main.py:1965`） | 同一個 blocker 可能反覆消耗預算，過去發生過（EV-004） | 新版避免（INV-9）；舊版需要決定 |
| RF-02 | `run_program` 沒有逾時（`blocker_classifier.py:630`）。`dependent/input_dependent_solver.py:107` 的同名函式則有 | solver 卡住時，整個專案跟著停 | 新版避免（ADR-0002）；舊版需要決定 |
| RF-04 | `blocker_attempts.jsonl` 的 `project` 欄位一律是 `run_all_fuzzer`，沒有真正的專案名稱（`main.py:3676`） | 一次跑多個專案時，分不出紀錄屬於誰 | T1.4 補上 `project_name` 與 `engine` |
| RF-05 | `artifacts_dirty` 由 `dependency_result == "Input Independent"` 這個字串決定（`main.py:1993`） | 分類結果與「有沒有新 harness」綁在一起，新版不分類就會失效 | T1.4 |
| RF-06 | 執行次數無法解析時一律當成 0，例如 `1.5E`、`1,234` | 格式若改變，會無聲地判成「沒翻轉」 | 新版避免：解析失敗要回報錯誤 |

## 會拖慢開發

| 編號 | 觀察 | 影響 | 處理時機 |
| --- | --- | --- | --- |
| RF-03 | 參數逐層傳遞。`run_all_fuzzer` 有 35 個參數，並以位置參數傳給 `executor.submit`（`main.py:2779`） | 加一個選項要改十幾處，順序錯了也不會報錯 | 新版避免（ADR-0001） |
| RF-07 | 三個 context 函式依序修改同一個 `args`，欄位多達 20 個 | 看不出哪一步需要什麼、產生什麼 | 由 `legacy_bridge` 隔開 |
| RF-08 | `generate_and_build_target`（`input_independent_solver.py:913`）混合 LLM、策略檢查與 build | 無法單獨重用 build 步驟 | 新版避免 |
| RF-09 | 巨大函式：`run_seed_generation` 約 835 行、`run_blocker_session` 約 570 行、`run_blocker_pipeline` 約 500 行 | 難以單獨測試 | 前者刪舊版時；後兩者動到時逐步抽出 |
| RF-10 | 小工具重複定義：`load_text` 5 份、`normalize_count` 4 份、`run_cmd` 5 份、`sanitize_name` 4 份 | 修一處會漏其他處。`normalize_count` 已出現差異：輸入 `None` 時，兩份會拋錯、兩份回傳 0 | 新版不複製，經 bridge 取用；其餘刪舊版時 |
| RF-11 | 6 個模組在 import 時呼叫 `logging.basicConfig` | log 設定取決於 import 順序 | 新版避免 |
| RF-12 | 沿用拼錯的鍵名 `blocked_side_line_numder`，共 16 行 | 新程式容易漏掉相容處理 | 新版只在入口轉換一次 |

## 測試與文件

| 編號 | 觀察 | 影響 | 處理時機 |
| --- | --- | --- | --- |
| RF-13 | 沒有 CI；一個測試依賴本機的 LLVM 目錄 | 乾淨環境一定失敗，紅燈會被習慣性忽略 | T0.1 |
| RF-14 | `config.yaml` 預設 Flash，README 與歷史實驗用 Pro | 沒指定 `--model` 時，結果會和基準不可比 | 需要決定（D9） |
| RF-15 | `TODO_MD/` 的筆記新舊混雜，部分問題已修好但文件仍寫待辦 | AI 可能把過時內容當成現況 | 引用時逐份查證並寫成 evidence，不一次整理 |

## 已處理

目前沒有。

## 新增一筆

寫清楚四件事：**在哪裡**（檔案與行號）、**看到什麼**、**有什麼影響**、**什麼時候處理**。只是不喜歡的寫法、說不出影響的，不要記。
