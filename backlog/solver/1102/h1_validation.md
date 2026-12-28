# H1 驗證紀錄：SymCC 候選評估額度（2026-11-02）

對應 `backlog/solver/TBD.md` 的 H1。本文件只記錄驗證，**沒有修改任何程式碼**。

## 1. 要驗證的假設

- 假設：`--symcc-max-candidate-evaluations 200` 讓 SymCC 產生的輸出被大量丟棄，丟掉的輸出裡可能有能翻轉目標條件的 input。
- 做法：先量測重播成本，再用既有工具比較「額度 200」與「額度不設限、只受 300 秒 deadline 限制」。
- 限制：不動 300 秒的 `wall_clock_budget`。

## 2. 調用鏈（相關部分）

- `input_dependent_solver.py` 的兩個 SymCC stage（原 target probe、generated harness）→ `run_symcc_blocker.py` → `symcc_blocker_solver.py:explore_with_symcc`。
- 每代：對 frontier 的每個 seed 跑一次 SymCC → 以 `fair_quota = 剩餘額度 ÷ 剩餘 frontier seed 數` 抽樣輸出 → 重播（coverage binary + `llvm-profdata merge` + `llvm-cov show`）→ 取已評估的前 60 個當下一代 frontier。
- 沒被抽到的輸出：下一個 seed 前 `rmtree(symcc_out)` 刪除，且已在抽樣前加進 `seen_hashes`，之後不會再被評估。
- 程式碼註解寫「wall-clock 才是限制，次數上限只防候選暴增」，與實際行為不符。

## 3. 驗證 A：離線量測單次重播成本

- 原本的 coverage binary（OSS-Fuzz `*_replay`）已不存在，改用 `build_context.json` 的設定、`clang-14`、`-O0 -fprofile-instr-generate -fcoverage-mapping` 在 scratchpad 重建；lcms 編 `src/*.c` 全部（28 個物件），toml 編 target 並加 `-std=c++17`。
- 對實驗保存的 200 個 `evaluated_candidates` 各重播一次，分步計時，複製 `_measure_seed_coverage` 的步驟。

| 案例 | 執行 binary | `merge` | `llvm-cov show` | 總計（平均） | 報告大小 |
|---|---|---|---|---|---|
| lcms 272 | 0.0014 秒 | 0.0152 秒 | 0.0263 秒 | 0.043 秒 | 64 KB |
| lcms 2865 | 0.0018 秒 | 0.0149 秒 | 0.0278 秒 | 0.045 秒 | 170 KB |
| lcms 1590 | 0.0017 秒 | 0.0146 秒 | 0.0272 秒 | 0.044 秒 | 170 KB |
| toml 12885 | 0.0043 秒 | 0.0160 秒 | 0.0318 秒 | 0.052 秒 | 829 KB |

- 佔比：`llvm-cov show` 約 61%、`merge` 約 31–36%、執行 binary 3–8%；最大值不超過 0.06 秒。
- 正確性檢查：`branch_missing = 0`、`blocked_reached = 0`（與實驗記錄的失敗一致）。
- 對照實際耗時：各次 SymCC 階段扣掉「重播次數 × 量測成本」後，每次 SymCC 執行約 0.7–0.8 秒（中位數）；重播約佔 SymCC 階段 40% 時間。
- 結論：單次重播約為一次 SymCC 執行的 1/15 到 1/20。

## 4. 驗證 B：控制組 vs 實驗組（`scripts/replay_symcc_exploration.py`）

- 對象：lcms 1030 與 tomlplusplus 1028 實驗中所有可重播的原 harness probe，共 11 個案例。
- 兩組唯一的差別是 `--max-candidate-evaluations`：控制組 200；實驗組 `輸出數 × 50`（工具預設是 3 倍，見第 6 節）。
- 兩組都固定 `--wall-clock-budget-sec 300`，其他參數沿用封存的指令。

| 案例 | 控制組評估數 / 耗時 | 實驗組評估數 | 實驗組停止原因 | 實驗組世代 | blocked side（控制 / 實驗） |
|---|---|---|---|---|---|
| 10567 | 200 / 143 秒 | 4649 | deadline | 1 | 0 / 0 |
| 10780 | 200 / 33 秒 | 4829 | deadline | 3 | 0 / 0 |
| 12168 | 200 / 266 秒 | 3613 | deadline | 1 | 0 / 0 |
| 12885 | 200 / 27 秒 | 5447 | deadline | 3 | 0 / 0 |
| 1590 | 200 / 46 秒 | 6587 | deadline | 2 | 0 / 0 |
| 272 | 200 / 33 秒 | 7070 | deadline | 2 | 0 / 0 |
| 2827 | 200 / 32 秒 | 1481 | 世代上限（164 秒） | 3 | 0 / 0 |
| 2865 | 200 / 32 秒 | 6335 | deadline | 2 | 0 / 0 |
| 422 | 200 / 15 秒 | 3865 | 世代上限（153 秒） | 3 | 0 / 0 |
| 427 | 200 / 173 秒 | 7688 | deadline | 1 | 0 / 0 |
| 494 | 200 / 10 秒 | 8089 | 世代上限（269 秒） | 3 | 0 / 0 |

- 結果：**11 個案例的兩組 blocked side 都是 0**，工具判定全部 `budget not it`。實驗組評估量是控制組的 7–40 倍。
- 實驗組走到 branch 的候選很多：494 為 6248/8089、10780 為 4808/4829、272 為 2891/7070；但沒有任何一個翻轉目標條件。

## 5. 結論

- 「丟棄 99% 的輸出」是事實，但在這 11 個案例（lcms、tomlplusplus 的原 harness probe）中沒有觀察到解題收益；H1 原本的假設沒有得到支持。
- 若直接放寬額度，失敗的 SymCC stage 會從數十秒增加到最多 300 秒（實驗組有 8/11 用滿 deadline）。
- SymCC 大量輸出都走到 branch、卻沒有翻轉條件，這才是 Dependent 解題失敗的線索，應另開事項追查。

## 6. 遇到的問題

- 重播工具預設 `--wall-clock-budget-sec 1800`，需改成 300 才符合限制。
- 工具預設實驗組額度為「封存輸出數的 3 倍」，冒煙測試（2865）中重播發現 2262 個輸出、額度只有 855，仍被次數上限截斷；改用 `--eval-multiplier 50` 讓 deadline 決定停止。
- `--case fuzzer:<blocker>` 在同一 blocker 出現於多個實驗時會報歧義（2865 同時在 1029 與 1030）；用 scratchpad 的包裝腳本限制只掃描兩個目標實驗，工具本身未修改。
- 第一次量測的 `llvm-cov show` 報告是空的：重建的 binary 內嵌的是 normalized 副本的路徑，而不是原始路徑；改以 normalized 副本過濾後正常（行號相同）。
- 等待重播結束時，我用 `pgrep -f` 比對程序名，卻比對到等待用的 shell 自己，誤判重播仍在執行；改用直接檢查程序後確認已結束。
- 控制組在重播時有些比封存時久（12168：266 秒、427：173 秒、10567：143 秒，封存分別約 45 秒、11 秒、17 秒），原因未查；與 toml 另有一次 14 秒的離群值可能同源。

## 7. 限制

- 只涵蓋 lcms 與 tomlplusplus；工具 preset 提到的 zlib、cjson、libvpx、libtiff 案例在目前的實驗目錄中沒有可重播的 SymCC 產物。
- 單次執行、沒有重複；實驗組是「在 300 秒內評估到的量」，並非所有輸出都評估完。
- 重播成本的 binary 是重建的，絕對值可能和原本的 OSS-Fuzz replay binary 有差異。

## 8. 後續（2026-11-09 更新）

- `backlog/solver/TBD.md` 的 H1 已標註關閉，並註明原文「每次都只完成第 1 代」不精確（實際 1–2 代，未到第 3 代）。
- 另有發現：`select_diverse_frontier` 只被單元測試呼叫，`explore_with_symcc` 實際使用 `ranked_candidates[:60]`，可獨立評估。
- `replays/` 已在 `.gitignore`（第 25 行），無需處理。
- 腳本在 session scratchpad（未納入 repo）：`measure_replay.py`（重播成本）、`run_replay_h1.py`（工具包裝）、`run_gen_depth.py`（提高世代上限重跑）。

## 9. 補充驗證與結案（2026-11-09）

### 9.1 提高世代上限重跑（評估額度不設限、deadline 仍為 300 秒）
- 對 494、422、2827 將 `--max-generations` 由 3 提高到 10。

| 案例 | 完成世代 | 停止原因 | 評估數 | 走到 branch | blocked side |
|---|---|---|---|---|---|
| 494 | 4 | deadline | 9162 | 7085 | 0 |
| 422 | 6 | deadline | 7735 | 7298 | 0 |
| 2827 | 6 | deadline | 2754 | 2312 | 0 |

- 三個案例都被 300 秒 deadline 截斷（先前口頭說「兩個」不正確），仍為 0。

### 9.2 正控制組（確認工具鏈在本環境可運作）
- 自製 4 byte 串接條件（`FUZZ`）：全 LLVM-14 與混合（LLVM-18 library archive 於 Docker 建置 + LLVM-14 harness）兩種環境，皆在第 4 代解開；預設 3 代解不開（每個串接條件需一代）。
- 遇到的問題：clang-14 的 coverage 檔被 LLVM-18 profdata 讀取會 `oracle_unavailable`；clang-18 無法載入 SymCC plugin。解法：`--clang clang-14 --clangxx clang++-14 --llvm-profdata llvm-profdata-14 --llvm-cov llvm-cov-14`。

### 9.3 歷史掃描
- 所有實驗的 `blocker_attempts.jsonl` 中沒有任何 `blocked_side_reached`。
- `success_stage` 為 SymCC 相關階段的 7 個成功中，保留產物的 2 個（toml 427、lcms 1590）是 `baseline_already_reached`、`symcc_executions = 0`，功勞屬於 LLM 寫的 harness；其餘 5 個（libtiff、cjson、libvpx）產物遺失，無法驗證。

### 9.4 結案
- **H1 關閉**：評估額度與世代上限都不是瓶頸；放大後未觀察到任何翻轉。
- SymCC 是否對真實 blocker 有邊際貢獻，改由 `1109/plan_and_tbd.md` 的 P2-b（先補觀測再做消融）回答。
