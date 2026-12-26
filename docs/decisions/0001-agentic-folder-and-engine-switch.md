# ADR-0001 新架構放獨立資料夾，用指令切換新舊版

狀態：已接受　日期：2026-12-26　決定者：使用者（資料夾與可切換）；資料夾名稱 `agentic` 與參數名稱為提議

## 背景

需要逐步重構，同時保留舊版當實驗對照組。實測確認只需要一個分派點（[EV-003](../evidence/EV-003-switch-feasibility.md)）。

## 決策

- 新程式全部放在 `blocker_process/agentic/`，舊檔案不搬動
- `run_all_fuzzer` 與 `run_blocker_once` 加上 `--blocker-engine {legacy,agentic}`，預設 `legacy`
- 開關值存成 `main.py` 的 module 層級變數，比照現有的 `experiment_logger`，不逐層傳遞
- `blocker_classifier.py` 與 `blocker_callpath_extractor.py` 的獨立指令維持只走舊版

## 後果

- 相依規則 R1～R4 要靠測試維持（architecture 第 3 節）
- 切換版本不會切換資料。公平比較必須先還原 harness 目錄與 corpus
- 嘗試紀錄要加上 `engine` 欄位，否則事後分不出來源

## 沒選的做法

- **在舊檔案裡加 if/else**：新舊邏輯混在一起，對照組會被動到
- **開新分支取代舊版**：無法在同一份環境下比較
- **逐層傳遞參數**：`enable_blocker_triage` 因此在 `main.py` 出現 14 次，見 RF-03
