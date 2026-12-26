# ADR-0002 新版用子行程執行

狀態：提議　日期：2026-12-26

## 背景

agent 會長時間執行，可能卡住。`run_all_fuzzer` 又用 thread pool 同時處理多個專案，而 `LLMClient` 與 log handler 由整個行程共用。

## 決策

`engine.solve(args)` 把 `args` 寫成 `request.json`，執行 `python -m blocker_process.agentic`，再讀回 `result.json`。設定逾時，逾時或崩潰都視為 `infra_error`。

## 後果

- 與舊 solver 的執行方式一致，`main.py` 後續處理可以沿用
- 專案之間互不干擾，可以強制中止
- 資料必須能轉成 JSON（R4）。已確認現有 `args` 可以（EV-003）
- token 紀錄不能只放記憶體，要寫檔（T0.2）
- 中止子行程不會自動停掉 Docker container，需要另外清理

## 沒選的做法

- **同行程呼叫**：最簡單，但無法強制中止，也會共用全域狀態
