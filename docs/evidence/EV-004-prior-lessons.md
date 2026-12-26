# EV-004 舊系統踩過的坑

查證日期：2026-12-26　強度：二手，部分已對照程式　用於：INV-9、D10、D11、S1、S2、第 2 與第 4 輪

## 出處與結論

| 教訓 | 出處（`TODO_MD/`） | 目前程式的狀態 | 對新架構的意義 |
| --- | --- | --- | --- |
| **最深的問題是 API 幻覺**：LLM 用不存在的 API，修編譯錯誤時又把關鍵的建構步驟刪掉 | `target_gen_compile_repair_priority_alignment_20260615.md` | 已加入 symbol evidence、strategy contract 與策略保留檢查 | Solver 要能查真實的函式簽章；修正時要確認原本的策略還在 |
| **輸入順序與表示法會影響結果**：`geneve and ether host …` 可到達，順序相反就不行，`ip proto geneve` 是語法錯誤 | `poc_gen_prevlinkhdr_RESULT_20260614.md` | prompt 已加入相關規則 | seed_probe 不能只看有沒有包含某個元素 |
| **拿整個歷史 corpus 評估會逾時** | `focused_solver_final_assessment_20260615.md` | 已有 `prepare_isolated_corpus_snapshot` | Verifier 與 seed_probe 用獨立的小 corpus |
| **無上限重試很貴**：`cmsIT8GetData` 被試 10 次，另一個 6 次，每次約 15 分鐘逾時 | `run_all_fuzzer_20260702_effectiveness_review.md` | LLM seed 逾時已改為交給 SymCC；但 `llm_error` 仍可重試且沒有上限（`main.py:1022`、`main.py:1965`） | INV-9 |
| **一個卡住的 container 讓整個執行停了 5 小時** | `run_all_fuzzer_hang_rootcause_for_codex_20260618.md` | `run_fuzzer` 已限制逾時；`run_program`（`blocker_classifier.py:630`）仍沒有 | 每個外部呼叫都要有逾時 |
| **整體覆蓋率變化看不出 blocker 的貢獻**，應改看 blocked side 到達率 | `thesis_direction_and_goals_20260614.md` | 事件紀錄已有 blocked side 數值 | D11 |
| **一次完整 refresh 要 13～23 分鐘** | `blocker_selector_converged_design_for_codex_20260620.md` | 已改為依成長門檻觸發 | 不要每翻轉一個 blocker 就 refresh |

## 限制

- 「目前程式的狀態」以靜態閱讀確認，沒有重新執行
- 上述實驗的原始資料大多不在 repo，數字引自當時的筆記
- 逾時與重試的案例發生在 7 月 2 日的版本，之後的 354 筆沒有再出現大量重試（EV-001）
