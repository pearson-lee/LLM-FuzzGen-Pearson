# S1 spike：agent 改 harness 可行嗎

狀態見 [tasks.md](../tasks.md)。結束後結論寫成 evidence，刪除這個檔案與程式碼。

- **時限**：3 個工作天，到時間就停
- **依賴**：6 個可還原的案例（2 個歷史成功、4 個應可解的失敗，以 Independent 為主）、D9、GCP 憑證與 Docker

## 要回答的問題

1. 給 agent 工具與多輪回饋，能否翻轉舊版解不開的案例？
2. 平均需要幾次 LLM 呼叫與 build？D3 的預算合理嗎？
3. 它卡住時長什麼樣子？D1 的定義抓得到嗎？

## 做法

用 LangChain v1 的 `create_agent` 加 5 個 local tools：`search_function`、`read_source`、`line_coverage`、`build_candidate`、`evaluate_candidate`，直接包現有函式。

- 模型用 D9 決定的那一個，跟舊版相同
- 每個案例開始前還原到起點
- 舊版也對同樣 6 個案例各跑一次

**不做**：不寫測試、不處理錯誤邊界、不接 `main.py`、不調整 prompt 超過一輪。

## 判讀

| 4 個失敗案例中翻轉幾個 | 下一步 |
| --- | --- |
| 2 個以上，且多於舊版 | 照計畫進第 2 輪 |
| 1 個，或與舊版相同 | 再加 6 個案例後判斷 |
| 0 個 | 看對話紀錄：缺資訊、缺工具，還是案例本身不可解。第 3 輪 Gate 提前 |

6 個案例只能用來決定方向，不能當作論文數據。

## 要留下的紀錄

每個案例：每次提交停在哪一關、LLM 呼叫數、build 數、時間、最後結果。
